//! Every test runs in a temporary home with fake apps. Nothing touches the real `~/Library`, `~/.codex`,
//! `~/.local/bin` or the Keychain.

use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::Arc;

use super::*;
use crate::adapters::chatgpt_desktop::ChatgptDesktop;
use crate::adapters::claude_desktop::{backups_dir, parked_default_dir, profiles_root, ClaudeDesktop, ProfileEntry, TESTED_CLAUDE_DESKTOP};
use crate::adapters::codex::tests::Fixture;
use crate::adapters::codex::write_shallow_auth;
use crate::adapters::codex_cli::CodexCli;
use crate::config::{Account, Binding, Provider};
use crate::keychain::MemoryKeychain;
use crate::macos_apps::fake::FakeSystem;
use crate::paths::Paths;
use crate::state::{now_secs, UsageRecord};
use crate::surface::{Identity, Staged};
use crate::vault::Vault;

const U_PERSONAL: &str = "11111111-aaaa-4aaa-8aaa-111111111111";
const U_TEAM: &str = "22222222-bbbb-4bbb-8bbb-222222222222";
const MAIN: &str = "/Applications/Claude.app/Contents/MacOS/Claude";
const CHATGPT_MAIN: &str = "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT";
const T0: &str = "2026-10-27T07:32:17.000000Z";

fn ctx<'a>(env: &'a Env<'a>, sys: &'a dyn System) -> Ctx<'a> {
    Ctx { env, sys, agent_switch: None, may_quit: true, may_repair: true }
}

/// A background check: it may repair, but never quits ChatGPT (and the watcher withholds the quit of a
/// Claude repair that gave up).
fn background<'a>(env: &'a Env<'a>, sys: &'a dyn System) -> Ctx<'a> {
    Ctx { may_quit: false, ..ctx(env, sys) }
}

// ---------------------------------------------------------------------------------------------
// A surface that records what is done to it
// ---------------------------------------------------------------------------------------------

struct Fake {
    kind: SurfaceKind,
    live: RefCell<Option<String>>,
    note: RefCell<Option<String>>,
    running: Cell<Option<bool>>,
    applied: Cell<u32>,
    restarts: Cell<u32>,
    apply_fails: RefCell<Option<Error>>,
}

impl Fake {
    fn on(live: Option<&str>) -> Fake {
        Fake {
            kind: SurfaceKind::ClaudeCli,
            live: RefCell::new(live.map(str::to_string)),
            note: RefCell::new(None),
            running: Cell::new(None),
            applied: Cell::new(0),
            restarts: Cell::new(0),
            apply_fails: RefCell::new(None),
        }
    }
}

impl Surface for Fake {
    fn kind(&self) -> SurfaceKind {
        self.kind
    }

    fn current_identity(&self, _env: &Env) -> Result<Option<Identity>> {
        Ok(self.live.borrow().clone().map(|id| Identity { account_id: Some(id), note: self.note.borrow().clone(), ..Identity::default() }))
    }

    fn stage(&self, _env: &Env, account: &Account) -> Result<Staged> {
        Ok(Staged::new(account.id.clone(), Vec::new()))
    }

    fn apply(&self, _env: &Env, staged: Staged) -> Result<()> {
        if let Some(e) = self.apply_fails.borrow_mut().take() {
            return Err(e);
        }
        self.applied.set(self.applied.get() + 1);
        self.live.replace(Some(staged.account_id));
        self.note.replace(None);
        Ok(())
    }

    fn is_running(&self, _env: &Env) -> Result<Option<bool>> {
        Ok(self.running.get())
    }

    fn restart(&self, _env: &Env) -> Result<()> {
        self.restarts.set(self.restarts.get() + 1);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// A temporary home with two Claude accounts
// ---------------------------------------------------------------------------------------------

struct Base {
    _home: tempfile::TempDir,
    paths: Paths,
    vault: Vault,
}

impl Base {
    fn new() -> Base {
        let home = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(fs::canonicalize(home.path()).unwrap());
        let mut config = Config::default();
        for (id, uuid) in [("personal", U_PERSONAL), ("team", U_TEAM)] {
            config
                .add_account(Account { id: id.into(), provider: Provider::Claude, label: id.into(), email: Some(format!("{id}@x.com")), uuid: Some(uuid.into()) })
                .unwrap();
        }
        config.save(&paths).unwrap();
        Base { _home: home, vault: Vault::new(Arc::new(MemoryKeychain::new())), paths }
    }

    fn env(&self) -> Env<'_> {
        Env { paths: &self.paths, vault: &self.vault }
    }

    fn bind(&self, kind: SurfaceKind, binding: &str) {
        let mut config = Config::load(&self.paths).unwrap();
        config.bind(kind, Binding::parse(binding)).unwrap();
        config.save(&self.paths).unwrap();
    }

    fn active(&self, kind: SurfaceKind) -> Option<String> {
        State::load(&self.paths).unwrap().active(kind).map(str::to_string)
    }
}

fn future() -> i64 {
    now_secs() as i64 + 86_400
}

fn past() -> i64 {
    now_secs() as i64 - 86_400
}

/// A Chromium profile folder: `config.json` with the account uuid and a `Cookies` database that holds a
/// claude.ai `sessionKey` row expiring at `expiry`.
fn make_profile(dir: &Path, uuid: &str, expiry: i64) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("config.json"), serde_json::json!({ "lastKnownAccountUuid": uuid }).to_string()).unwrap();
    let db = dir.join("Cookies");
    fs::remove_file(&db).ok();
    let micros = (expiry + 11_644_473_600) * 1_000_000;
    let sql = format!(
        "create table cookies(host_key text, name text, value text, expires_utc integer, has_expires integer);\
         insert into cookies values('.claude.ai','sessionKey','v',{micros},1);"
    );
    let out = Command::new("/usr/bin/sqlite3").arg(&db).arg(sql).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn register(paths: &Paths, id: &str, dir: &Path, protected: bool) {
    Registry::update(paths, |r| {
        r.profiles.insert(id.into(), ProfileEntry { dir: dir.to_path_buf(), protected, from: None });
        Ok(())
    })
    .unwrap();
}

/// Claude Desktop with the personal account in the app's own folder and the team account in a managed
/// profile, both signed in, bound to `bound`.
fn desktop(bound: &str) -> (Base, PathBuf) {
    let b = Base::new();
    let default = default_profile(&b.paths);
    make_profile(&default, U_PERSONAL, future());
    register(&b.paths, "personal", &default, true);
    let team = profiles_root(&b.paths).join("team");
    make_profile(&team, U_TEAM, future());
    register(&b.paths, "team", &team, false);
    b.bind(SurfaceKind::ClaudeDesktop, bound);
    (b, team)
}

fn desktop_surface(sys: &Rc<FakeSystem>) -> ClaudeDesktop {
    let quick = QuitOpts { timeout: Duration::from_millis(300), poll: Duration::from_millis(5) };
    ClaudeDesktop::with_system(Box::new(sys.clone()))
        .with_timing(quick, Duration::from_millis(15), Duration::from_millis(300), Duration::ZERO)
        .with_desktop_version(TESTED_CLAUDE_DESKTOP)
        .with_restart()
}

fn app(spawns: bool) -> Rc<FakeSystem> {
    let mut sys = FakeSystem::new(true);
    sys.spawn_on_open = spawns;
    Rc::new(sys)
}

fn put_busy_session(profile: &Path, uuid: &str) {
    let dir = profile.join("claude-code-sessions").join(uuid).join("org");
    fs::create_dir_all(&dir).unwrap();
    let id = "local_11111111-0000-4000-8000-0000000000a1";
    let value = serde_json::json!({
        "sessionId": id, "cliSessionId": "cli", "lastTurnEdgeAt": 200, "completedTurns": 2, "isArchived": false,
        "createdAt": 1, "lastActivityAt": 200, "title": "the long job", "latestUserFrameAt": 999_999
    });
    fs::write(dir.join(format!("{id}.json")), serde_json::to_vec(&value).unwrap()).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Any surface: identity
// ---------------------------------------------------------------------------------------------

#[test]
fn an_unmanaged_surface_is_never_read_or_changed() {
    let b = Base::new();
    let (env, sys) = (b.env(), FakeSystem::new(true));
    b.bind(SurfaceKind::ClaudeCli, "unmanaged");
    let surface = Fake::on(Some("team"));
    assert_eq!(heal(&ctx(&env, &sys), &surface), Outcome::Unmanaged);
    assert_eq!((surface.applied.get(), surface.restarts.get()), (0, 0));
    assert_eq!(b.active(SurfaceKind::ClaudeCli), None);
}

#[test]
fn a_login_that_matches_is_verified_without_any_write() {
    let b = Base::new();
    b.bind(SurfaceKind::ClaudeCli, "personal");
    let (env, sys) = (b.env(), FakeSystem::new(true));
    let surface = Fake::on(Some("personal"));
    assert_eq!(heal(&ctx(&env, &sys), &surface), Outcome::Verified { account: "personal".into() });
    assert_eq!(surface.applied.get(), 0);
}

#[test]
fn a_login_for_another_account_is_switched_back_and_checked_again() {
    let b = Base::new();
    b.bind(SurfaceKind::ClaudeCli, "personal");
    let (env, sys) = (b.env(), FakeSystem::new(true));
    let surface = Fake::on(Some("team"));
    let out = heal(&ctx(&env, &sys), &surface);
    let Outcome::Repaired { account, fixed } = out else { panic!("{out:?}") };
    assert_eq!(account, "personal");
    assert!(fixed[0].contains("should be on `personal`") && fixed[0].contains("`team` is live"), "{fixed:?}");
    assert_eq!(surface.applied.get(), 1);
    assert_eq!(b.active(SurfaceKind::ClaudeCli).as_deref(), Some("personal"));
}

#[test]
fn nobody_logged_in_counts_as_drift() {
    let b = Base::new();
    b.bind(SurfaceKind::ClaudeCli, "personal");
    let (env, sys) = (b.env(), FakeSystem::new(true));
    let surface = Fake::on(None);
    assert!(matches!(heal(&ctx(&env, &sys), &surface), Outcome::Repaired { .. }));
    assert_eq!(surface.applied.get(), 1);
}

#[test]
fn the_expected_account_is_the_active_one_after_an_automatic_switch() {
    let b = Base::new();
    b.bind(SurfaceKind::ClaudeCli, "personal");
    State::update(&b.paths, |s| s.set_active(SurfaceKind::ClaudeCli, Some("team".into()))).unwrap();
    let (env, sys) = (b.env(), FakeSystem::new(true));
    let surface = Fake::on(Some("team"));
    assert_eq!(heal(&ctx(&env, &sys), &surface), Outcome::Verified { account: "team".into() });
    assert_eq!(surface.applied.get(), 0);
}

#[test]
fn a_split_state_note_is_drift_even_when_the_account_matches() {
    let b = Base::new();
    b.bind(SurfaceKind::ClaudeCli, "personal");
    let (env, sys) = (b.env(), FakeSystem::new(true));
    let surface = Fake::on(Some("personal"));
    surface.note.replace(Some("split state: the login belongs to `personal` but ~/.claude.json names another account".into()));
    assert!(matches!(heal(&ctx(&env, &sys), &surface), Outcome::Repaired { .. }));
    assert_eq!(surface.applied.get(), 1);
}

#[test]
fn a_busy_apply_is_deferred_and_a_vetoed_or_real_failure_is_not() {
    let b = Base::new();
    b.bind(SurfaceKind::ClaudeCli, "personal");
    let (env, sys) = (b.env(), FakeSystem::new(true));
    let surface = Fake::on(Some("team"));

    surface.apply_fails.replace(Some(Error::Invalid(format!("{BUSY_PREFIX}a job. Nothing was quit. Wait."))));
    assert!(matches!(heal(&ctx(&env, &sys), &surface), Outcome::Deferred(why) if why.contains("a job")));
    // A vetoed quit is a failure, not a wait: the caller backs off instead of asking again at once.
    surface.apply_fails.replace(Some(Error::QuitVetoed { app: "Claude", exited: vec![] }));
    assert!(matches!(heal(&ctx(&env, &sys), &surface), Outcome::Failed(_)));
    surface.apply_fails.replace(Some(Error::LockBusy("account lock".into())));
    assert!(matches!(heal(&ctx(&env, &sys), &surface), Outcome::Deferred(_)));
    assert_eq!(b.active(SurfaceKind::ClaudeCli), None, "a deferred repair records no switch");

    surface.apply_fails.replace(Some(Error::Invalid("the keychain refused".into())));
    assert_eq!(heal(&ctx(&env, &sys), &surface), Outcome::Failed("the keychain refused".into()));
}

#[test]
fn the_app_is_reopened_only_when_it_was_running_before_the_repair() {
    let b = Base::new();
    b.bind(SurfaceKind::ClaudeCli, "personal");
    let (env, sys) = (b.env(), FakeSystem::new(true));
    for (running, restarts) in [(Some(true), 1), (Some(false), 0), (None, 0)] {
        let surface = Fake::on(Some("team"));
        surface.running.set(running);
        assert!(matches!(heal(&ctx(&env, &sys), &surface), Outcome::Repaired { .. }));
        assert_eq!(surface.restarts.get(), restarts, "running before: {running:?}");
        State::update(&b.paths, |s| s.set_active(SurfaceKind::ClaudeCli, None)).unwrap();
    }
}

// ---------------------------------------------------------------------------------------------
// Claude Desktop
// ---------------------------------------------------------------------------------------------

#[test]
fn desktop_that_matches_is_verified_whether_or_not_it_runs() {
    let (b, team) = desktop("personal");
    let env = b.env();
    let idle = app(false);
    assert_eq!(heal(&ctx(&env, &*idle), &desktop_surface(&idle)), Outcome::Verified { account: "personal".into() });

    let running = app(false);
    running.add(10, MAIN);
    assert_eq!(heal(&ctx(&env, &*running), &desktop_surface(&running)), Outcome::Verified { account: "personal".into() });
    assert_eq!(*running.quit_calls.borrow(), 0);

    // A second copy that the user opened on another profile stays while the bound one runs too.
    running.add(11, &format!("{MAIN} --user-data-dir={}", team.display()));
    assert_eq!(heal(&ctx(&env, &*running), &desktop_surface(&running)), Outcome::Verified { account: "personal".into() });
    assert_eq!(*running.quit_calls.borrow(), 0);
}

#[test]
fn a_signed_out_profile_needs_the_user_and_nothing_is_quit_or_opened() {
    let (b, team) = desktop("team");
    make_profile(&team, U_TEAM, past());
    let env = b.env();
    let sys = app(true);
    sys.add(10, MAIN);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    let Outcome::NeedsUser { sign_in, detail } = out else { panic!("{out:?}") };
    assert!(sign_in && detail.contains("signed out"), "{detail}");
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert!(sys.opened_args.borrow().is_empty());
    assert_eq!(b.active(SurfaceKind::ClaudeDesktop), None);
}

#[test]
fn a_profile_that_is_missing_or_unregistered_needs_attention_not_a_sign_in() {
    let (b, _) = desktop("team");
    Registry::update(&b.paths, |r| Ok(r.profiles.remove("team"))).unwrap();
    let env = b.env();
    let sys = app(false);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(&out, Outcome::NeedsUser { sign_in: false, detail } if detail.contains("add claude-desktop team")), "{out:?}");
}

#[test]
fn desktop_on_the_wrong_profile_is_relaunched_on_the_bound_one() {
    let (b, team) = desktop("team");
    let env = b.env();
    let sys = app(true);
    sys.add(10, MAIN); // the app's own folder, which holds the personal account
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    let Outcome::Repaired { account, fixed } = out else { panic!("{out:?}") };
    assert_eq!(account, "team");
    assert!(fixed.iter().any(|f| f.contains("not on the profile of `team`")), "{fixed:?}");
    assert_eq!(*sys.quit_calls.borrow(), 1);
    assert_eq!(*sys.opened_args.borrow(), vec![vec![format!("--user-data-dir={}", team.display())]]);
    assert_eq!(b.active(SurfaceKind::ClaudeDesktop).as_deref(), Some("team"));
}

#[test]
fn a_busy_claude_session_defers_the_repair_and_ends_nothing() {
    let (b, _) = desktop("team");
    put_busy_session(&default_profile(&b.paths), U_PERSONAL);
    let env = b.env();
    let sys = app(true);
    sys.add(10, MAIN);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(&out, Outcome::Deferred(why) if why.contains("the long job")), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 0, "a busy session is never quit");
    assert!(sys.opened_args.borrow().is_empty());
    assert_eq!(b.active(SurfaceKind::ClaudeDesktop), None);
}

/// The personal profile moves to its own folder and the app's folder becomes a link to it.
fn link_to_personal(b: &Base) -> PathBuf {
    let default = default_profile(&b.paths);
    let personal = profiles_root(&b.paths).join("personal");
    fs::rename(&default, &personal).unwrap();
    symlink(&personal, &default).unwrap();
    Registry::update(&b.paths, |r| {
        r.profiles.get_mut("personal").unwrap().dir = personal.clone();
        r.link = true;
        Ok(())
    })
    .unwrap();
    personal
}

#[test]
fn a_link_that_points_at_another_profile_is_repointed_without_opening_anything() {
    let (b, team) = desktop("team");
    link_to_personal(&b);
    let env = b.env();
    let sys = app(true);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    let Outcome::Repaired { fixed, .. } = out else { panic!("{out:?}") };
    assert!(fixed[0].contains("default folder links to"), "{fixed:?}");
    assert_eq!(fs::read_link(default_profile(&b.paths)).unwrap(), team);
    assert!(sys.opened_args.borrow().is_empty(), "the app was not running, so it stays closed");
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "team".into() });
}

#[test]
fn a_link_that_is_gone_is_made_again() {
    let (b, team) = desktop("team");
    link_to_personal(&b);
    fs::remove_file(default_profile(&b.paths)).unwrap();
    let env = b.env();
    let sys = app(false);
    assert!(matches!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Repaired { .. }));
    assert_eq!(fs::read_link(default_profile(&b.paths)).unwrap(), team);
}

#[test]
fn a_real_folder_where_the_link_belongs_is_left_for_the_user() {
    let (b, _) = desktop("team");
    link_to_personal(&b);
    fs::remove_file(default_profile(&b.paths)).unwrap();
    fs::create_dir_all(default_profile(&b.paths)).unwrap();
    let env = b.env();
    let sys = app(false);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(&out, Outcome::NeedsUser { sign_in: false, detail } if detail.contains("real folder")), "{out:?}");
    assert!(default_profile(&b.paths).read_dir().unwrap().next().is_none(), "the folder is not touched");
}

/// The app's own folder holds an account that no profile owns, and the link is off.
fn unowned_default(bound: &str) -> (Base, PathBuf) {
    let (b, team) = desktop(bound);
    Registry::update(&b.paths, |r| Ok(r.profiles.remove("personal"))).unwrap();
    (b, team)
}

#[test]
fn a_default_folder_that_no_profile_owns_is_linked_to_the_bound_profile() {
    let (b, team) = unowned_default("team");
    let env = b.env();
    let sys = app(false);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    let Outcome::Repaired { fixed, .. } = out else { panic!("{out:?}") };
    assert!(fixed[0].contains("not a registered profile"), "{fixed:?}");
    let registry = Registry::load(&b.paths).unwrap();
    assert!(registry.link);
    assert_eq!(fs::read_link(default_profile(&b.paths)).unwrap(), team);
    assert!(parked_default_dir(&b.paths).is_dir(), "the old folder is parked, not deleted");
    assert_eq!(*sys.quit_calls.borrow(), 0, "the app was not running");
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "team".into() });
}

#[test]
fn linking_the_default_folder_waits_for_a_busy_session_and_changes_nothing() {
    let (b, _) = unowned_default("team");
    put_busy_session(&default_profile(&b.paths), U_PERSONAL);
    let env = b.env();
    let sys = app(true);
    sys.add(10, MAIN);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(&out, Outcome::Deferred(why) if why.contains("the long job")), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert!(!Registry::load(&b.paths).unwrap().link);
    assert!(fs::symlink_metadata(default_profile(&b.paths)).unwrap().is_dir(), "still the real folder");
}

#[test]
fn a_registered_signed_in_default_folder_is_a_valid_launcher_setup() {
    let (b, _) = desktop("personal");
    let env = b.env();
    let sys = app(false);
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "personal".into() });
    assert!(!Registry::load(&b.paths).unwrap().link, "the link is not turned on when nothing is wrong");
}

// ---------------------------------------------------------------------------------------------
// Claude Desktop: a sign-in under way, a veto, the opt-out of the link, an interrupted enable
// ---------------------------------------------------------------------------------------------

fn quick() -> QuitOpts {
    QuitOpts { timeout: Duration::from_millis(300), poll: Duration::from_millis(5) }
}

const REASK: Duration = Duration::from_millis(5);

#[test]
fn claude_opened_on_a_new_profile_for_its_first_sign_in_is_left_alone_until_the_sign_in_ends() {
    let (b, team) = desktop("personal");
    manage::begin_sign_in(&b.paths, "team", &team).unwrap();
    let env = b.env();
    let sys = app(true);
    sys.add(11, &format!("{MAIN} --user-data-dir={}", team.display()));
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "personal".into() });
    assert_eq!(*sys.quit_calls.borrow(), 0, "the sign-in window stays open");

    // Once the sign-in is over, Claude on a profile that is not the bound one is a stale mismatch again.
    manage::end_sign_in(&b.paths).unwrap();
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 1);
}

#[test]
fn a_copy_started_on_a_folder_that_is_no_profile_is_never_judged() {
    let (b, _) = desktop("personal");
    let env = b.env();
    let sys = app(true);
    let elsewhere = b.paths.home().join("somewhere/else");
    sys.add(11, &format!("{MAIN} --user-data-dir={}", elsewhere.display()));
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "personal".into() });
    assert_eq!(*sys.quit_calls.borrow(), 0);
}

#[test]
fn a_sign_in_under_way_defers_a_repair_that_would_quit_claude() {
    let (b, team) = unowned_default("team");
    manage::begin_sign_in(&b.paths, "personal", &team).unwrap();
    let env = b.env();
    let sys = app(true);
    sys.add(10, MAIN);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(&out, Outcome::Deferred(why) if why.contains("signs in")), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert!(!Registry::load(&b.paths).unwrap().link);
}

#[test]
fn a_vetoed_quit_is_a_failure_that_sent_exactly_one_request() {
    let (b, _) = desktop("team");
    let env = b.env();
    let mut fake = FakeSystem::new(true);
    fake.quit_vetoed = true;
    fake.spawn_on_open = true;
    let sys = Rc::new(fake);
    sys.add(10, MAIN);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(out, Outcome::Failed(_)), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 1);
}

#[test]
fn a_background_check_that_may_not_quit_waits_for_a_click_when_claude_runs() {
    let (b, _) = desktop("team");
    let env = b.env();
    let sys = app(true);
    sys.add(10, MAIN);
    let out = heal(&background(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(&out, Outcome::Deferred(why) if why.contains("does not quit it by itself")), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert!(sys.opened_args.borrow().is_empty());
    assert_eq!(b.active(SurfaceKind::ClaudeDesktop), None);

    // With Claude closed nothing needs a quit, so the repair goes ahead.
    let idle = app(false);
    let out = heal(&background(&env, &*idle), &desktop_surface(&idle));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert_eq!(*idle.quit_calls.borrow(), 0);
}

#[test]
fn a_check_that_may_not_repair_reports_a_recurring_drift_and_changes_nothing() {
    let b = Base::new();
    b.bind(SurfaceKind::ClaudeCli, "personal");
    let (env, sys) = (b.env(), FakeSystem::new(true));
    let surface = Fake::on(Some("team"));
    let frozen = Ctx { may_repair: false, ..ctx(&env, &sys) };
    let out = heal(&frozen, &surface);
    assert!(matches!(&out, Outcome::Recurring(why) if why.contains("drifted again")), "{out:?}");
    assert_eq!(surface.applied.get(), 0);
    assert!(out.summary(SurfaceKind::ClaudeCli).contains("not repaired again"));

    let right = Fake::on(Some("personal"));
    assert_eq!(heal(&frozen, &right), Outcome::Verified { account: "personal".into() }, "nothing to repair, nothing to report");
}

#[test]
fn an_account_whose_login_was_rejected_is_not_written_again() {
    let b = Base::new();
    b.bind(SurfaceKind::ClaudeCli, "personal");
    State::update(&b.paths, |s| {
        s.usage.insert("personal".into(), UsageRecord { state: UsageState::Dead, ..UsageRecord::default() });
    })
    .unwrap();
    let (env, sys) = (b.env(), FakeSystem::new(true));
    let surface = Fake::on(Some("team"));
    let out = heal(&ctx(&env, &sys), &surface);
    assert!(matches!(&out, Outcome::NeedsUser { sign_in: true, detail } if detail.contains("needs a new sign-in")), "{out:?}");
    assert_eq!(surface.applied.get(), 0);
}

#[test]
fn a_default_folder_owned_by_another_signed_in_account_gets_the_link_once() {
    let (b, team) = desktop("team"); // the app's own folder is `personal`'s, signed in, and the link is off
    let env = b.env();
    let sys = app(false);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    let Outcome::Repaired { fixed, .. } = out else { panic!("{out:?}") };
    assert!(fixed.iter().any(|f| f.contains("profile of `personal`") && f.contains("a Dock launch opens")), "{fixed:?}");
    assert!(Registry::load(&b.paths).unwrap().link);
    assert_eq!(fs::read_link(default_profile(&b.paths)).unwrap(), team);
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "team".into() });
    assert_eq!(*sys.quit_calls.borrow(), 0);
}

#[test]
fn turning_the_link_off_is_respected_until_it_is_asked_for_again() {
    let (b, _) = unowned_default("team");
    let env = b.env();
    let sys = app(false);
    assert!(matches!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Repaired { .. }));
    assert!(Registry::load(&b.paths).unwrap().link);

    manage::disable_default_link(&env, &*sys, &quick(), REASK, false).unwrap();
    assert!(manage::link_declined(&b.paths), "disable records the choice");
    assert!(!Registry::load(&b.paths).unwrap().link);
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "team".into() });
    assert!(!Registry::load(&b.paths).unwrap().link, "the check did not turn it on again");

    for backup in manage::default_backups(&b.paths) {
        fs::remove_dir_all(backup).unwrap(); // backups are named by the second, and this test is faster than that
    }
    manage::enable_default_link(&env, &*sys, &quick(), REASK, false).unwrap();
    assert!(!manage::link_declined(&b.paths), "asking for the link again lifts it");
    assert!(Registry::load(&b.paths).unwrap().link);

    // A dry run records nothing either way.
    manage::disable_default_link(&env, &*sys, &quick(), REASK, true).unwrap();
    assert!(!manage::link_declined(&b.paths));
}

#[test]
fn the_backup_of_an_automatic_link_is_recorded_and_the_oldest_ones_are_pruned() {
    let (b, _) = unowned_default("team");
    let env = b.env();
    let sys = app(false);
    assert!(matches!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Repaired { .. }));
    let made = manage::default_backups(&b.paths);
    assert_eq!(made.len(), 1, "{made:?}");
    assert!(manage::prune_auto_backups(&b.paths, 1).unwrap().is_empty(), "the newest is kept");
    let manual = made[0].with_file_name("claude-default-19990101-000000");
    fs::create_dir_all(&manual).unwrap();
    let deleted = manage::prune_auto_backups(&b.paths, 0).unwrap();
    assert_eq!(deleted, made, "only the automatic backup goes");
    assert!(manual.is_dir(), "a backup that no automatic run made is never deleted");
    assert!(parked_default_dir(&b.paths).is_dir(), "the parked original is never deleted");
}

#[test]
fn an_enable_that_stopped_after_moving_the_folder_is_finished_by_the_check() {
    let (b, team) = desktop("team");
    let default = default_profile(&b.paths);
    let moved = profiles_root(&b.paths).join("personal");
    fs::rename(&default, &moved).unwrap(); // moved, never recorded: the default path is missing
    let env = b.env();
    let sys = app(false);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    let Outcome::Repaired { fixed, .. } = out else { panic!("{out:?}") };
    assert!(fixed.iter().any(|f| f.contains("stopped after it moved")), "{fixed:?}");
    let registry = Registry::load(&b.paths).unwrap();
    assert!(registry.link);
    assert_eq!(fs::read_link(&default).unwrap(), team);
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "team".into() });
}

#[test]
fn an_interrupted_enable_is_reversed_when_the_user_turned_the_link_off() {
    let (b, _) = desktop("team");
    let default = default_profile(&b.paths);
    let moved = profiles_root(&b.paths).join("personal");
    fs::rename(&default, &moved).unwrap();
    fs::create_dir_all(b.paths.support_dir()).unwrap();
    fs::write(manage::link_declined_file(&b.paths), "").unwrap();
    let env = b.env();
    let sys = app(false);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert!(fs::symlink_metadata(&default).unwrap().is_dir(), "the folder is back where Claude keeps it");
    assert!(!Registry::load(&b.paths).unwrap().link);
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "team".into() });
}

fn decline_the_link(b: &Base) {
    fs::create_dir_all(b.paths.support_dir()).unwrap();
    fs::write(manage::link_declined_file(&b.paths), "").unwrap();
}

#[test]
fn a_dock_launch_is_accepted_and_never_quit_while_the_link_is_turned_off() {
    // The default folder is `personal`'s, the binding is `team`, and the user turned the link off on purpose.
    for owned in [true, false] {
        let (b, _) = if owned { desktop("team") } else { unowned_default("team") };
        decline_the_link(&b);
        let env = b.env();
        let sys = app(true);
        sys.add(10, MAIN); // a Dock launch: no --user-data-dir
        assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "team".into() }, "owned={owned}");
        assert_eq!(*sys.quit_calls.borrow(), 0, "owned={owned}");
        assert!(sys.opened_args.borrow().is_empty());
        assert!(!Registry::load(&b.paths).unwrap().link);
    }
}

#[test]
fn with_the_link_off_a_copy_on_the_profile_of_another_account_is_still_a_mismatch() {
    let (b, _) = desktop("team");
    decline_the_link(&b);
    let env = b.env();
    let sys = app(true);
    sys.add(11, &format!("{MAIN} --user-data-dir={}", default_profile(&b.paths).display())); // `personal`'s folder, by path
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 1);
}

#[test]
fn a_click_lifts_the_opt_out_and_the_dock_launch_is_judged_again() {
    let (b, _) = desktop("team");
    decline_the_link(&b);
    manage::clear_link_declined(&b.paths).unwrap(); // what a click on the checked item does first
    let env = b.env();
    let sys = app(true);
    sys.add(10, MAIN);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 1);
}

#[test]
fn a_confirmed_sign_in_keeps_claude_on_the_new_profile_until_an_account_is_bound() {
    let (b, team) = desktop("personal");
    manage::begin_sign_in(&b.paths, "team", &team).unwrap();
    manage::finish_sign_in(&b.paths).unwrap();
    let env = b.env();
    let sys = app(true);
    sys.add(11, &format!("{MAIN} --user-data-dir={}", team.display()));
    for _ in 0..3 {
        assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "personal".into() });
    }
    assert_eq!(*sys.quit_calls.borrow(), 0, "the window the user just signed in to stays open");
    assert!(manage::signed_in_unbound(&b.paths).is_some());

    // Binding Claude Desktop (any account) ends the exemption: the binding decides what is right.
    switch::bind(&b.paths, SurfaceKind::ClaudeDesktop, Binding::parse("personal")).unwrap();
    assert!(manage::signed_in_unbound(&b.paths).is_none());
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 1);
}

#[test]
fn a_confirmed_sign_in_has_no_time_limit_and_ends_when_that_claude_exits() {
    let (b, team) = desktop("personal");
    let old = manage::SignInMarker { account: "team".into(), dir: team.clone(), since: 1, signed_in: true };
    fs::write(profiles_root(&b.paths).join("sign-in-in-progress.json"), serde_json::to_string(&old).unwrap()).unwrap();
    let env = b.env();
    let sys = app(true);
    sys.add(11, &format!("{MAIN} --user-data-dir={}", team.display()));
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "personal".into() });
    assert_eq!(*sys.quit_calls.borrow(), 0, "a marker from long ago still holds");

    sys.procs.borrow_mut().clear(); // the user closed that Claude
    assert_eq!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Verified { account: "personal".into() });
    assert!(manage::signed_in_unbound(&b.paths).is_none(), "the marker went with the instance");
    sys.add(12, &format!("{MAIN} --user-data-dir={}", team.display())); // opened again by hand: judged as usual
    assert!(matches!(heal(&ctx(&env, &*sys), &desktop_surface(&sys)), Outcome::Repaired { .. }));
}

#[test]
fn a_switch_of_claude_desktop_also_ends_the_wait_for_a_binding() {
    let (b, team) = desktop("personal");
    manage::begin_sign_in(&b.paths, "team", &team).unwrap();
    manage::finish_sign_in(&b.paths).unwrap();
    let env = b.env();
    let sys = app(false);
    let config = Config::load(&b.paths).unwrap();
    switch::activate(&env, &config, &desktop_surface(&sys), "personal").unwrap();
    assert!(manage::signed_in_unbound(&b.paths).is_none());
}

#[test]
fn a_rejected_saved_login_does_not_block_claude_desktop_which_never_reads_it() {
    let (b, team) = desktop("team");
    State::update(&b.paths, |s| {
        s.usage.insert("team".into(), UsageRecord { state: UsageState::Dead, ..UsageRecord::default() });
    })
    .unwrap();
    let env = b.env();
    let sys = app(true);
    sys.add(10, MAIN); // the app's own folder, not the profile of `team`
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert_eq!(*sys.opened_args.borrow(), vec![vec![format!("--user-data-dir={}", team.display())]]);

    // Only the profile's own session can ask for a sign-in, and it does not name the saved login.
    make_profile(&team, U_TEAM, past());
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    let Outcome::NeedsUser { sign_in, detail } = out else { panic!("{out:?}") };
    assert!(sign_in && detail.contains("signed out") && !detail.contains("saved login"), "{detail}");
}

#[test]
fn an_interrupted_manual_enable_is_finished_not_reversed_even_after_an_older_opt_out() {
    let (b, team) = desktop("team");
    decline_the_link(&b); // `default-link disable` some time ago
    let env = b.env();
    let stubborn = FakeSystem::new(false);
    stubborn.add(1, MAIN);
    assert!(manage::enable_default_link(&env, &stubborn, &quick(), REASK, false).is_err());
    assert!(!manage::link_declined(&b.paths), "asking for the link ends the opt-out before anything moves");

    // The process died right after it moved the folder.
    let default = default_profile(&b.paths);
    fs::rename(&default, profiles_root(&b.paths).join("personal")).unwrap();
    let sys = app(false);
    let out = heal(&ctx(&env, &*sys), &desktop_surface(&sys));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert!(Registry::load(&b.paths).unwrap().link, "the link was finished");
    assert_eq!(fs::read_link(&default).unwrap(), team);
}

#[test]
fn an_automatic_enable_leaves_the_opt_out_alone_and_records_only_its_own_backup() {
    let (b, _) = unowned_default("team");
    let env = b.env();
    let sys = app(false);
    let manual = backups_dir(&b.paths).join("claude-default-19990101-000000");
    fs::create_dir_all(&manual).unwrap();
    manage::enable_default_link_automatically(&env, &*sys, &quick(), REASK).unwrap();
    let made: Vec<PathBuf> = manage::default_backups(&b.paths).into_iter().filter(|p| *p != manual).collect();
    assert_eq!(made.len(), 1, "{made:?}");
    assert_eq!(manage::prune_auto_backups(&b.paths, 0).unwrap(), made, "only the run's own backup is on the list");
    assert!(manual.is_dir());
}

// ---------------------------------------------------------------------------------------------
// ChatGPT Desktop
// ---------------------------------------------------------------------------------------------

/// The app is bound to `a` while `~/.codex` holds the login of `b`.
fn chatgpt_drift() -> Fixture {
    let f = Fixture::new();
    f.account("a", "a@x.com", "acct-a", "rt-a", T0);
    let text_b = f.account("b", "b@x.com", "acct-b", "rt-b", T0);
    let mut config = Config::load(&f.paths).unwrap();
    config.bind(SurfaceKind::ChatgptDesktop, Binding::parse("a")).unwrap();
    config.save(&f.paths).unwrap();
    crate::adapters::codex::write_auth(&f.homes.primary, &text_b).unwrap();
    f
}

fn chatgpt(sys: &Rc<FakeSystem>, may_quit: bool) -> ChatgptDesktop {
    let app = ChatgptDesktop::with_system(Box::new(sys.clone())).with_quit_opts(quick());
    if may_quit {
        app.with_quit(Box::new(|_| false))
    } else {
        app
    }
}

#[test]
fn chatgpt_is_never_quit_by_a_background_check_and_is_repaired_once_it_is_closed() {
    let f = chatgpt_drift();
    let env = f.env();
    let sys = app(false);
    sys.add(10, CHATGPT_MAIN);
    let out = heal(&background(&env, &*sys), &chatgpt(&sys, false));
    assert!(matches!(&out, Outcome::Deferred(why) if why.contains("waiting for ChatGPT to close")), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert_eq!(State::load(&f.paths).unwrap().active(SurfaceKind::ChatgptDesktop), None, "nothing was written");

    sys.procs.borrow_mut().clear(); // the user closed the app
    let out = heal(&background(&env, &*sys), &chatgpt(&sys, false));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert!(sys.opened.borrow().is_empty(), "the app stays closed");
    assert_eq!(heal(&background(&env, &*sys), &chatgpt(&sys, false)), Outcome::Verified { account: "a".into() });
}

#[test]
fn the_in_use_refusal_of_the_chatgpt_adapter_is_a_wait_not_a_failure() {
    let f = chatgpt_drift();
    let env = f.env();
    let sys = app(false);
    sys.add(10, CHATGPT_MAIN);
    // `may_quit` is set but the adapter has no consent, so it refuses.
    let out = heal(&ctx(&env, &*sys), &chatgpt(&sys, false));
    assert!(matches!(&out, Outcome::Deferred(why) if why.contains("waiting for ChatGPT to close")), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 0);
}

#[test]
fn a_codex_process_alone_is_named_when_chatgpt_is_closed() {
    let f = chatgpt_drift();
    let env = f.env();
    let sys = app(false);
    sys.add(50, "/Users/me/.vscode/codex app-server"); // an IDE extension; the ChatGPT app is closed
    let out = heal(&background(&env, &*sys), &chatgpt(&sys, false));
    let Outcome::Deferred(why) = out else { panic!("{out:?}") };
    assert!(why.contains("running Codex CLI process") && !why.contains("ChatGPT to close"), "{why}");
    assert_eq!(*sys.quit_calls.borrow(), 0);

    // With the app open the text names the app and offers the click.
    sys.add(10, CHATGPT_MAIN);
    let out = heal(&background(&env, &*sys), &chatgpt(&sys, false));
    assert!(matches!(&out, Outcome::Deferred(why) if why.contains("waiting for ChatGPT to close")), "{out:?}");
}

#[test]
fn a_click_quits_chatgpt_repairs_the_login_and_opens_the_app_again() {
    let f = chatgpt_drift();
    let env = f.env();
    let sys = app(false);
    sys.add(10, CHATGPT_MAIN);
    let out = heal(&ctx(&env, &*sys), &chatgpt(&sys, true));
    assert!(matches!(out, Outcome::Repaired { .. }), "{out:?}");
    assert_eq!(*sys.quit_calls.borrow(), 1);
    assert_eq!(sys.opened.borrow().len(), 1, "the app is reopened");
}

// ---------------------------------------------------------------------------------------------
// Codex CLI
// ---------------------------------------------------------------------------------------------

fn executable(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Codex CLI on its own account `b`, the ChatGPT app on `a`, the wrapper installed, a Codex to run.
struct Codex {
    f: Fixture,
    cli: PathBuf,
    standalone: PathBuf,
}

impl Codex {
    fn separate() -> Codex {
        let f = Fixture::new();
        f.account("a", "a@x.com", "acct-a", "rt-a", T0);
        let text_b = f.account("b", "b@x.com", "acct-b", "rt-b", T0);
        let mut config = Config::load(&f.paths).unwrap();
        config.bind(SurfaceKind::ChatgptDesktop, Binding::parse("a")).unwrap();
        config.bind(SurfaceKind::CodexCli, Binding::parse("b")).unwrap();
        config.save(&f.paths).unwrap();
        let standalone = f.paths.home().join(".codex/packages/standalone/current/bin/codex");
        executable(&standalone, "#!/bin/sh\nexit 0\n");
        shallow_home::ensure(&f.paths).unwrap();
        write_shallow_auth(&f.homes.shallow, &text_b).unwrap();
        let cli = f.paths.home().join("fake/agent-switch");
        executable(&cli, "#!/bin/sh\nexit 0\n");
        codex_shim::install(&f.paths, Some(&cli), false).unwrap();
        Codex { f, cli, standalone }
    }

    fn heal(&self, sys: &dyn System) -> Outcome {
        self.heal_with(sys, &self.cli)
    }

    fn heal_with(&self, sys: &dyn System, agent_switch: &Path) -> Outcome {
        let env = self.f.env();
        heal(&Ctx { env: &env, sys, agent_switch: Some(agent_switch), may_quit: true, may_repair: true }, &CodexCli)
    }
}

#[test]
fn codex_cli_sharing_the_chatgpt_home_has_nothing_of_its_own_to_verify() {
    let f = Fixture::new();
    f.account("a", "a@x.com", "acct-a", "rt-a", T0);
    let mut config = Config::load(&f.paths).unwrap();
    config.bind(SurfaceKind::ChatgptDesktop, Binding::parse("a")).unwrap();
    config.bind(SurfaceKind::CodexCli, Binding::parse("a")).unwrap();
    config.save(&f.paths).unwrap();
    let (env, sys) = (f.env(), FakeSystem::new(true));
    assert_eq!(heal(&ctx(&env, &sys), &CodexCli), Outcome::Verified { account: "a".into() });
    assert!(!codex_shim::launcher_path(&f.paths).exists(), "no wrapper is written while the home is shared");
}

#[test]
fn codex_cli_on_its_own_account_with_everything_in_place_is_verified() {
    let c = Codex::separate();
    assert_eq!(c.heal(&FakeSystem::new(true)), Outcome::Verified { account: "b".into() });
}

#[test]
fn the_wrapper_comes_back_after_a_codex_update_replaced_it() {
    let c = Codex::separate();
    let launcher = codex_shim::launcher_path(&c.f.paths);
    fs::remove_file(&launcher).unwrap();
    symlink(&c.standalone, &launcher).unwrap(); // what an update leaves

    let out = c.heal(&FakeSystem::new(true));
    let Outcome::Repaired { fixed, .. } = out else { panic!("{out:?}") };
    assert!(fixed[0].contains("replaced the wrapper"), "{fixed:?}");
    assert_eq!(codex_shim::status(&c.f.paths).unwrap(), codex_shim::Status::Installed { outdated: false });
    assert_eq!(c.heal(&FakeSystem::new(true)), Outcome::Verified { account: "b".into() });
}

#[test]
fn a_deliberate_uninstall_of_the_wrapper_is_respected() {
    let c = Codex::separate();
    codex_shim::uninstall(&c.f.paths, false).unwrap();
    assert!(codex_shim::declined(&c.f.paths));
    assert_eq!(c.heal(&FakeSystem::new(true)), Outcome::Verified { account: "b".into() });
    assert_ne!(codex_shim::status(&c.f.paths).unwrap(), codex_shim::Status::Installed { outdated: false });

    // The user asking again lifts the opt-out, and the next check puts the wrapper back.
    codex_shim::clear_declined(&c.f.paths).unwrap();
    assert!(matches!(c.heal(&FakeSystem::new(true)), Outcome::Repaired { .. }));
    assert_eq!(codex_shim::status(&c.f.paths).unwrap(), codex_shim::Status::Installed { outdated: false });
}

#[test]
fn a_wrapper_that_names_an_agent_switch_that_is_gone_is_written_again_with_the_new_path() {
    let c = Codex::separate();
    let moved = c.f.paths.home().join("elsewhere/agent-switch");
    fs::remove_file(&c.cli).unwrap();
    executable(&moved, "#!/bin/sh\nexit 0\n");

    let out = c.heal_with(&FakeSystem::new(true), &moved);
    let Outcome::Repaired { fixed, .. } = out else { panic!("{out:?}") };
    assert!(fixed[0].contains("out of date or names an agent-switch that is gone"), "{fixed:?}");
    let text = fs::read_to_string(codex_shim::launcher_path(&c.f.paths)).unwrap();
    assert!(text.contains(&moved.display().to_string()) && !text.contains(&c.cli.display().to_string()), "{text}");
}

#[test]
fn a_missing_link_in_the_cli_home_is_linked_again_even_while_codex_runs() {
    let c = Codex::separate();
    let link = c.f.homes.shallow.join("config.toml");
    fs::remove_file(&link).unwrap();
    let sys = FakeSystem::new(true);
    sys.add(5, CHATGPT_MAIN);
    let out = c.heal(&sys);
    assert!(matches!(&out, Outcome::Repaired { fixed, .. } if fixed[0].contains("out of step")), "{out:?}");
    assert_eq!(fs::read_link(&link).unwrap(), c.f.homes.primary.join("config.toml"));
}

#[test]
fn a_copy_that_replaced_a_link_waits_for_codex_to_stop_and_is_then_relinked() {
    let c = Codex::separate();
    let (primary, copy) = (c.f.homes.primary.join("notes.txt"), c.f.homes.shallow.join("notes.txt"));
    fs::write(&primary, "same\n").unwrap();
    shallow_home::ensure(&c.f.paths).unwrap();
    fs::remove_file(&copy).unwrap();
    fs::write(&copy, "same\n").unwrap(); // identical, so the repair may relink it

    let busy = FakeSystem::new(true);
    busy.add(5, CHATGPT_MAIN);
    let out = c.heal(&busy);
    assert!(matches!(&out, Outcome::Deferred(why) if why.contains("Codex is running")), "{out:?}");
    assert!(!fs::symlink_metadata(&copy).unwrap().file_type().is_symlink(), "nothing changed while Codex ran");

    assert!(matches!(c.heal(&FakeSystem::new(true)), Outcome::Repaired { .. }));
    assert!(fs::symlink_metadata(&copy).unwrap().file_type().is_symlink());
}

#[test]
fn drift_that_only_a_person_can_resolve_is_not_reported_as_repairable() {
    let c = Codex::separate();
    let (primary, copy) = (c.f.homes.primary.join("notes.txt"), c.f.homes.shallow.join("notes.txt"));
    fs::write(&primary, "one\n").unwrap();
    shallow_home::ensure(&c.f.paths).unwrap();
    fs::remove_file(&copy).unwrap();
    fs::write(&copy, "two\n").unwrap(); // differs: repair would lose data, so it leaves the file alone
    assert_eq!(c.heal(&FakeSystem::new(true)), Outcome::Verified { account: "b".into() });
    assert_eq!(fs::read_to_string(&copy).unwrap(), "two\n");
}

#[test]
fn an_unmanaged_codex_cli_leaves_the_wrapper_alone() {
    let c = Codex::separate();
    let mut config = Config::load(&c.f.paths).unwrap();
    config.bind(SurfaceKind::CodexCli, Binding::Unmanaged).unwrap();
    config.save(&c.f.paths).unwrap();
    fs::remove_file(codex_shim::launcher_path(&c.f.paths)).unwrap();
    assert_eq!(c.heal(&FakeSystem::new(true)), Outcome::Unmanaged);
    assert!(fs::symlink_metadata(codex_shim::launcher_path(&c.f.paths)).is_err(), "nothing was written");
}

#[test]
fn outcomes_read_as_one_line_each() {
    let k = SurfaceKind::ClaudeDesktop;
    assert_eq!(Outcome::Verified { account: "team".into() }.summary(k), "verified: claude-desktop is on team");
    assert_eq!(
        Outcome::Repaired { account: "team".into(), fixed: vec!["a".into(), "b".into()] }.summary(k),
        "repaired claude-desktop, now on team: a; b"
    );
    assert!(Outcome::Deferred("busy".into()).summary(k).contains("repair waits"));
    assert!(Outcome::Failed("no".into()).summary(k).contains("could not repair"));
    assert!(Outcome::NeedsUser { sign_in: true, detail: "sign in".into() }.summary(k).ends_with("sign in"));
}
