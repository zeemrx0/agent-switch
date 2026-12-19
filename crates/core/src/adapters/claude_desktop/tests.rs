use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::rc::Rc;

use super::manage::*;
use super::*;
use crate::apfs_clone::{tree_stats, BUNDLE};
use crate::config::{Binding, Provider};
use crate::keychain::MemoryKeychain;
use crate::macos_apps::fake::FakeSystem;
use crate::state::State;
use crate::switch;
use crate::vault::Vault;

const U_PERSONAL: &str = "11111111-aaaa-4aaa-8aaa-111111111111";
const U_TEAM: &str = "22222222-bbbb-4bbb-8bbb-222222222222";
const MAIN: &str = "/Applications/Claude.app/Contents/MacOS/Claude";
const COOKIE_VALUE: &str = "sk-ant-sid01-THE-COOKIE-VALUE";

fn quick() -> QuitOpts {
    QuitOpts { timeout: Duration::from_millis(300), poll: Duration::from_millis(5) }
}

fn reask() -> Duration {
    Duration::from_millis(15)
}

fn future() -> i64 {
    now_secs() as i64 + 86_400
}

fn past() -> i64 {
    now_secs() as i64 - 86_400
}

/// A Chromium profile: `config.json` with a uuid (and a token cache that must never be read out) and, when
/// `cookie_expiry` is given, a `Cookies` database with a claude.ai `sessionKey` row.
fn make_profile(dir: &Path, uuid: Option<&str>, cookie_expiry: Option<i64>) {
    fs::create_dir_all(dir).unwrap();
    let mut cfg = serde_json::json!({"oauth:tokenCache": "TOKEN-CACHE-SECRET"});
    if let Some(u) = uuid {
        cfg["lastKnownAccountUuid"] = u.into();
    }
    fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
    if let Some(expiry) = cookie_expiry {
        let db = dir.join("Cookies");
        fs::remove_file(&db).ok();
        let micros = (expiry + 11_644_473_600) * 1_000_000;
        let sql = format!(
            "create table cookies(host_key text, name text, value text, expires_utc integer, has_expires integer);\
             insert into cookies values('.claude.ai','sessionKey','{COOKIE_VALUE}',{micros},1);\
             insert into cookies values('.claude.ai','other','x',{micros},1);"
        );
        let out = Command::new("/usr/bin/sqlite3").arg(&db).arg(sql).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
}

struct Fx {
    _home: tempfile::TempDir,
    paths: Paths,
    vault: Vault,
}

impl Fx {
    fn new() -> Fx {
        let home = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(fs::canonicalize(home.path()).unwrap());
        let mut config = Config::default();
        for (id, uuid) in [("personal", U_PERSONAL), ("team", U_TEAM)] {
            config
                .add_account(Account { id: id.into(), provider: Provider::Claude, label: id.into(), email: Some(format!("{id}@x.com")), uuid: Some(uuid.into()) })
                .unwrap();
        }
        config.save(&paths).unwrap();
        Fx { _home: home, vault: Vault::new(Arc::new(MemoryKeychain::new())), paths }
    }

    fn env(&self) -> Env<'_> {
        Env { paths: &self.paths, vault: &self.vault }
    }

    fn default(&self) -> PathBuf {
        default_profile(&self.paths)
    }

    fn root(&self) -> PathBuf {
        profiles_root(&self.paths)
    }

    /// The app's own profile holding the personal account, with a runtime and an MCP config.
    fn default_with_runtime(&self) {
        let d = self.default();
        make_profile(&d, Some(U_PERSONAL), Some(future()));
        let bundle = d.join(BUNDLE);
        fs::create_dir_all(&bundle).unwrap();
        fs::write(bundle.join("rootfs.img"), vec![1u8; 2048]).unwrap();
        fs::write(bundle.join("machineIdentifier"), b"vm-identity").unwrap();
        fs::create_dir_all(d.join("claude-code/2.1.0")).unwrap();
        fs::write(d.join("claude-code/2.1.0/claude"), vec![2u8; 512]).unwrap();
        fs::create_dir_all(d.join("Cache")).unwrap();
        fs::write(d.join("Cache/blob"), vec![3u8; 1024]).unwrap();
        fs::write(
            d.join("claude_desktop_config.json"),
            r#"{"mcpServers":{"fs":{"command":"x","env":{"API_TOKEN":"tok-123","REGION":"eu"}},"plain":{"command":"y"}},"preferences":{"a":1}}"#,
        )
        .unwrap();
        fs::set_permissions(d.join("claude_desktop_config.json"), fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn adapter(&self, sys: &Rc<FakeSystem>) -> ClaudeDesktop {
        ClaudeDesktop::with_system(Box::new(sys.clone()))
            .with_timing(quick(), reask(), Duration::from_millis(300), Duration::ZERO)
            .with_desktop_version(TESTED_CLAUDE_DESKTOP)
    }

    fn account(&self, id: &str) -> Account {
        Config::load(&self.paths).unwrap().account(id).unwrap().clone()
    }

    fn register(&self, id: &str, dir: &Path, protected: bool) {
        Registry::update(&self.paths, |r| {
            r.profiles.insert(id.into(), ProfileEntry { dir: dir.to_path_buf(), protected, from: None });
            Ok(())
        })
        .unwrap();
    }

    /// A managed team profile, signed in with a good session.
    fn team_profile(&self) -> PathBuf {
        let dir = self.root().join("team");
        make_profile(&dir, Some(U_TEAM), Some(future()));
        self.register("team", &dir, false);
        dir
    }
}

use std::sync::Arc;

fn req<'a>(account: &'a str, from: Option<&'a Path>, dry_run: bool) -> AddRequest<'a> {
    AddRequest { account, from_profile: from, dry_run }
}

// ---------------------------------------------------------------------------------------------
// Session cookie and identity
// ---------------------------------------------------------------------------------------------

#[test]
fn session_rows_are_judged_by_expiry() {
    let now = 1_800_000_000;
    let chromium = |unix: i64| ((unix + 11_644_473_600) * 1_000_000).to_string();
    assert_eq!(parse_session_rows(&format!("1|{}\n", chromium(now + 10)), now), Session::Valid);
    assert_eq!(parse_session_rows(&format!("1|{}\n", chromium(now - 10)), now), Session::Expired);
    assert_eq!(parse_session_rows("0|0\n", now), Session::Valid, "a session cookie has no expiry");
    assert_eq!(parse_session_rows("", now), Session::Missing);
    // The newest of several rows decides.
    assert_eq!(parse_session_rows(&format!("1|{}\n1|{}\n", chromium(now - 10), chromium(now + 10)), now), Session::Valid);
}

#[test]
fn the_cookie_database_is_read_by_name_and_expiry_only() {
    let d = tempfile::tempdir().unwrap();
    let now = now_secs() as i64;
    assert_eq!(session_state(d.path(), now), Session::Missing, "no Cookies file");
    make_profile(d.path(), Some(U_TEAM), Some(future()));
    let state = session_state(d.path(), now);
    assert_eq!(state, Session::Valid);
    assert!(!format!("{state:?} {}", state.describe()).contains(COOKIE_VALUE));

    let e = tempfile::tempdir().unwrap();
    make_profile(e.path(), Some(U_TEAM), Some(past()));
    assert_eq!(session_state(e.path(), now), Session::Expired);

    // Other cookies do not count as a login.
    let f = tempfile::tempdir().unwrap();
    make_profile(f.path(), Some(U_TEAM), Some(future()));
    Command::new("/usr/bin/sqlite3").arg(f.path().join("Cookies")).arg("delete from cookies where name = 'sessionKey'").output().unwrap();
    assert_eq!(session_state(f.path(), now), Session::Missing);
}

#[test]
fn identity_needs_a_matching_uuid_and_reports_the_session() {
    let fx = Fx::new();
    let personal = fx.account("personal");
    let d = fx.root().join("p");

    make_profile(&d, Some(U_PERSONAL), Some(future()));
    assert_eq!(check_profile(&personal, &d).unwrap(), Session::Valid);

    // A matching uuid with an expired web session is "signed out", not a success.
    make_profile(&d, Some(U_PERSONAL), None);
    fs::remove_file(d.join("Cookies")).ok();
    assert_eq!(check_profile(&personal, &d).unwrap(), Session::Missing);

    make_profile(&d, Some(U_TEAM), Some(future()));
    let err = check_profile(&personal, &d).unwrap_err().to_string();
    assert!(err.contains("another account") && err.contains("22222222"), "{err}");

    make_profile(&d, None, None);
    assert!(check_profile(&personal, &d).unwrap_err().to_string().contains("no signed-in account"));
    assert!(check_profile(&personal, &fx.root().join("missing")).is_err());

    let mut no_uuid = personal.clone();
    no_uuid.uuid = None;
    make_profile(&d, Some(U_PERSONAL), None);
    assert!(check_profile(&no_uuid, &d).unwrap_err().to_string().contains("no uuid recorded"));
}

// ---------------------------------------------------------------------------------------------
// add: new profile
// ---------------------------------------------------------------------------------------------

#[test]
fn a_new_profile_gets_the_config_as_is_the_runtime_and_a_sign_in_window() {
    let fx = Fx::new();
    fx.default_with_runtime();
    let sys = Rc::new(FakeSystem::new(true));
    let report = add_profile(&fx.env(), sys.as_ref(), &req("team", None, false)).unwrap();

    let dir = fx.root().join("team");
    assert_eq!(report.dir, dir);
    assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    // The MCP config is copied byte for byte at 0600; only key names are listed.
    let copied = fs::read(dir.join("claude_desktop_config.json")).unwrap();
    assert_eq!(copied, fs::read(fx.default().join("claude_desktop_config.json")).unwrap());
    assert_eq!(fs::metadata(dir.join("claude_desktop_config.json")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(report.config_copied);
    assert_eq!(report.mcp_env_keys, vec!["fs.API_TOKEN", "fs.REGION"]);
    assert!(!format!("{report:?}").contains("tok-123"));
    // Runtime: images and versions travel; identity files and caches do not.
    let rt = report.runtime.unwrap();
    assert_eq!(rt.cloned, 2);
    assert!(dir.join(BUNDLE).join("rootfs.img").exists() && dir.join("claude-code/2.1.0/claude").exists());
    assert!(!dir.join(BUNDLE).join("machineIdentifier").exists() && !dir.join("Cache").exists());
    // Never copies the default profile's login.
    assert!(!dir.join("config.json").exists() && !dir.join("Cookies").exists());
    // Registered, unprotected, and Claude opened on the absolute path.
    let reg = Registry::load(&fx.paths).unwrap();
    assert_eq!(reg.profiles["team"], ProfileEntry { dir: dir.clone(), protected: false, from: None });
    assert!(report.opened_for_sign_in);
    assert_eq!(sys.opened_args.borrow().as_slice(), &[vec![format!("--user-data-dir={}", dir.display())]]);
    // The default profile is untouched.
    assert_eq!(profile_uuid(&fx.default()).unwrap().as_deref(), Some(U_PERSONAL));
}

#[test]
fn the_sign_in_marker_covers_the_wait_and_ends_with_it_or_with_a_failure() {
    let fx = Fx::new();
    fx.default_with_runtime();
    let sys = Rc::new(FakeSystem::new(true));
    assert!(sign_in_in_progress(&fx.paths, now_secs()).is_none());
    add_profile(&fx.env(), sys.as_ref(), &req("team", None, false)).unwrap();
    let marker = sign_in_in_progress(&fx.paths, now_secs()).expect("Claude is open for a sign-in");
    assert_eq!((marker.account.as_str(), marker.dir.as_path()), ("team", fx.root().join("team").as_path()));
    assert!(sign_in_in_progress(&fx.paths, marker.since + SIGN_IN_MARKER_TTL_S).is_none(), "a marker nobody cleared expires");
    end_sign_in(&fx.paths).unwrap();
    end_sign_in(&fx.paths).unwrap(); // nothing to clear is fine
    assert!(sign_in_in_progress(&fx.paths, now_secs()).is_none());

    // A dry run writes no marker, and an app that cannot open leaves none behind.
    let fx = Fx::new();
    fx.default_with_runtime();
    add_profile(&fx.env(), sys.as_ref(), &req("team", None, true)).unwrap();
    assert!(sign_in_in_progress(&fx.paths, now_secs()).is_none());
    let mut broken = FakeSystem::new(true);
    broken.open_fails = true;
    assert!(add_profile(&fx.env(), &broken, &req("team", None, false)).is_err());
    assert!(sign_in_in_progress(&fx.paths, now_secs()).is_none(), "the failure clears the marker");
}

#[test]
fn a_confirmed_sign_in_moves_the_marker_to_signed_in_not_bound_and_it_does_not_expire() {
    let fx = Fx::new();
    let team = fx.root().join("team");
    finish_sign_in(&fx.paths).unwrap(); // no marker: nothing to do
    assert!(signed_in_unbound(&fx.paths).is_none());

    begin_sign_in(&fx.paths, "team", &team).unwrap();
    assert!(signed_in_unbound(&fx.paths).is_none(), "still waiting for the sign-in");
    finish_sign_in(&fx.paths).unwrap();
    let marker = signed_in_unbound(&fx.paths).expect("signed in, not bound yet");
    assert_eq!((marker.account.as_str(), marker.dir.as_path()), ("team", team.as_path()));
    assert!(sign_in_in_progress(&fx.paths, marker.since).is_none(), "the wait is over");
    end_sign_in(&fx.paths).unwrap();
    assert!(signed_in_unbound(&fx.paths).is_none());
}

#[test]
fn an_automatic_enable_that_loses_the_lock_records_no_backup_a_terminal_enable_made_meanwhile() {
    let (fx, _team, _) = unowned_default();
    let sys = FakeSystem::new(true);
    let held = session_mirror::lock(&fx.paths).unwrap(); // a terminal `default-link enable` holds the lock
    let err = enable_default_link_automatically(&fx.env(), &sys, &quick(), reask()).unwrap_err();
    assert!(matches!(err, Error::LockBusy(_)), "{err}");
    let terminals = backups_dir(&fx.paths).join("claude-default-20300101-000000");
    fs::create_dir_all(&terminals).unwrap(); // the terminal's backup appears in that window
    drop(held);
    assert!(prune_auto_backups(&fx.paths, 0).unwrap().is_empty());
    assert!(terminals.is_dir(), "a backup of the user's own enable is never on the automatic list");
}

#[test]
fn asking_for_the_link_lifts_the_opt_out_at_the_start_but_an_automatic_enable_does_not() {
    let (fx, _team, _) = unowned_default();
    fs::create_dir_all(fx.paths.support_dir()).unwrap();
    fs::write(link_declined_file(&fx.paths), "").unwrap();
    let stubborn = FakeSystem::new(false);
    stubborn.add(1, MAIN);
    assert!(enable_default_link_automatically(&fx.env(), &stubborn, &quick(), reask()).is_err());
    assert!(link_declined(&fx.paths), "the self-check never lifts it");
    enable_default_link(&fx.env(), &stubborn, &quick(), reask(), true).unwrap();
    assert!(link_declined(&fx.paths), "a dry run lifts nothing");
    assert!(enable_default_link(&fx.env(), &stubborn, &quick(), reask(), false).is_err(), "Claude will not quit");
    assert!(!link_declined(&fx.paths), "the request itself ended the opt-out, though nothing moved");
}

#[test]
fn pruning_keeps_the_newest_automatic_backups_and_never_touches_any_other_folder() {
    let fx = Fx::new();
    let root = backups_dir(&fx.paths);
    let stamps = ["19990101-000000", "20250101-000000", "20250201-000000", "20250301-000000", "20250401-000000"];
    for s in stamps {
        fs::create_dir_all(root.join(format!("claude-default-{s}"))).unwrap();
    }
    fs::create_dir_all(root.join("something-else")).unwrap();
    let dir = |i: usize| root.join(format!("claude-default-{}", stamps[i]));
    // 0 and 4 were made by hand; 1, 2 and 3 by the self-check.
    record_auto_backups(&fx.paths, &[dir(1), dir(2), dir(3)]).unwrap();
    record_auto_backups(&fx.paths, &[]).unwrap();
    assert_eq!(default_backups(&fx.paths).len(), 5);

    assert_eq!(prune_auto_backups(&fx.paths, 2).unwrap(), vec![dir(1)]);
    assert!(!dir(1).exists() && dir(0).is_dir() && dir(2).is_dir() && dir(3).is_dir() && dir(4).is_dir());
    assert!(root.join("something-else").is_dir());
    assert!(prune_auto_backups(&fx.paths, 2).unwrap().is_empty(), "nothing more to prune");
    assert_eq!(prune_auto_backups(&fx.paths, 0).unwrap(), vec![dir(2), dir(3)]);
    assert!(dir(0).is_dir() && dir(4).is_dir(), "a manual backup is never deleted");

    // With nothing recorded there is nothing to delete, whatever the folders are called.
    let bare = Fx::new();
    fs::create_dir_all(backups_dir(&bare.paths).join("claude-default-20250101-000000")).unwrap();
    assert!(prune_auto_backups(&bare.paths, 0).unwrap().is_empty());
}

#[test]
fn a_new_profile_registers_the_default_folder_for_the_account_it_holds() {
    let fx = Fx::new();
    fx.default_with_runtime(); // signed in as personal, not registered
    let sys = Rc::new(FakeSystem::new(true));
    let dry = add_profile(&fx.env(), sys.as_ref(), &req("team", None, true)).unwrap();
    assert_eq!(dry.default_registered_for.as_deref(), Some("personal"));
    assert!(Registry::load(&fx.paths).unwrap().profiles.is_empty(), "a dry run registers nothing");

    let report = add_profile(&fx.env(), sys.as_ref(), &req("team", None, false)).unwrap();
    assert_eq!(report.default_registered_for.as_deref(), Some("personal"));
    let reg = Registry::load(&fx.paths).unwrap();
    assert_eq!(reg.profiles["personal"], ProfileEntry { dir: canon(&fx.default()), protected: true, from: None });
    assert!(reg.profiles.contains_key("team"));
    assert_eq!(profile_uuid(&fx.default()).unwrap().as_deref(), Some(U_PERSONAL), "the folder is untouched");
}

#[test]
fn a_new_profile_leaves_a_default_folder_of_an_unknown_account_alone() {
    let fx = Fx::new();
    make_profile(&fx.default(), Some("99999999-cccc-4ccc-8ccc-999999999999"), Some(future()));
    let sys = Rc::new(FakeSystem::new(true));
    let report = add_profile(&fx.env(), sys.as_ref(), &req("team", None, false)).unwrap();
    assert_eq!(report.default_registered_for, None);
    let reg = Registry::load(&fx.paths).unwrap();
    assert_eq!(reg.profiles.keys().collect::<Vec<_>>(), vec!["team"]);
}

#[test]
fn the_signed_in_default_folder_is_adopted_for_its_account_only() {
    let fx = Fx::new();
    fx.default_with_runtime();
    let sys = Rc::new(FakeSystem::new(true));
    let config = Config::load(&fx.paths).unwrap();
    let owner = unregistered_default_owner(&fx.paths, &config, &Registry::load(&fx.paths).unwrap());
    assert_eq!(owner.map(|a| a.id.as_str()), Some("personal"));

    assert!(!adopt_default_folder(&fx.env(), sys.as_ref(), "team").unwrap(), "another account does not adopt it");
    assert!(Registry::load(&fx.paths).unwrap().profiles.is_empty());
    assert!(adopt_default_folder(&fx.env(), sys.as_ref(), "personal").unwrap());
    let reg = Registry::load(&fx.paths).unwrap();
    assert_eq!(reg.profiles["personal"], ProfileEntry { dir: canon(&fx.default()), protected: true, from: None });
    assert!(unregistered_default_owner(&fx.paths, &config, &reg).is_none(), "once registered it has no unregistered owner");
    assert!(!adopt_default_folder(&fx.env(), sys.as_ref(), "personal").unwrap());
}

#[test]
fn add_refuses_while_claude_runs_and_names_the_processes() {
    let fx = Fx::new();
    fx.default_with_runtime();
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(77, MAIN);
    let err = add_profile(&fx.env(), sys.as_ref(), &req("team", None, false)).unwrap_err().to_string();
    assert!(err.contains("Claude is running") && err.contains("pid 77"), "{err}");
    assert!(!fx.root().join("team").exists());
    assert!(sys.opened_args.borrow().is_empty());

    // A dry run reports the refusal without failing or writing.
    let report = add_profile(&fx.env(), sys.as_ref(), &req("team", None, true)).unwrap();
    assert!(report.notes.iter().any(|n| n.contains("would refuse")), "{:?}", report.notes);
    assert!(!fx.root().join("team").exists());
}

#[test]
fn a_new_profile_for_the_account_the_default_folder_already_holds_is_refused() {
    let fx = Fx::new();
    fx.default_with_runtime();
    let sys = Rc::new(FakeSystem::new(true));
    let err = add_profile(&fx.env(), sys.as_ref(), &req("personal", None, false)).unwrap_err().to_string();
    assert!(err.contains("--from-profile"), "{err}");
}

#[test]
fn unknown_and_foreign_accounts_are_rejected() {
    let fx = Fx::new();
    let sys = Rc::new(FakeSystem::new(true));
    assert!(matches!(add_profile(&fx.env(), sys.as_ref(), &req("ghost", None, false)), Err(Error::NotFound(_))));
    let mut config = Config::load(&fx.paths).unwrap();
    config.add_account(Account { id: "gpt".into(), provider: Provider::Openai, label: "g".into(), email: None, uuid: None }).unwrap();
    config.save(&fx.paths).unwrap();
    assert!(add_profile(&fx.env(), sys.as_ref(), &req("gpt", None, false)).is_err());
}

// ---------------------------------------------------------------------------------------------
// add: existing profiles
// ---------------------------------------------------------------------------------------------

#[test]
fn from_profile_clones_into_the_managed_folder_and_leaves_the_original() {
    let fx = Fx::new();
    let src = fx._home.path().join("tmp/desktop-b");
    let src = {
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        make_profile(&src, Some(U_TEAM), Some(future()));
        fs::write(src.join("extra.txt"), b"keep me").unwrap();
        fs::canonicalize(&src).unwrap()
    };
    let sys = Rc::new(FakeSystem::new(true));

    let dry = add_profile(&fx.env(), sys.as_ref(), &req("team", Some(&src), true)).unwrap();
    assert!(dry.dry_run && !fx.root().join("team").exists());

    let report = add_profile(&fx.env(), sys.as_ref(), &req("team", Some(&src), false)).unwrap();
    let dir = fx.root().join("team");
    assert_eq!(report.dir, dir);
    assert_eq!(report.clone_stats, Some(tree_stats(&src).unwrap()));
    assert_eq!(tree_stats(&dir).unwrap(), tree_stats(&src).unwrap());
    assert_eq!(fs::read(dir.join("extra.txt")).unwrap(), b"keep me");
    assert!(src.join("extra.txt").exists(), "the original is not deleted");
    assert_eq!(report.session, Some(Session::Valid));
    let entry = &Registry::load(&fx.paths).unwrap().profiles["team"];
    assert_eq!((entry.protected, entry.from.as_deref()), (false, Some(src.as_path())));

    // Repeating the same request changes nothing; a different folder is refused.
    let again = add_profile(&fx.env(), sys.as_ref(), &req("team", Some(&src), false)).unwrap();
    assert!(again.already_registered && again.dir == dir);
    let other = fx._home.path().join("other");
    make_profile(&other, Some(U_TEAM), None);
    let err = add_profile(&fx.env(), sys.as_ref(), &req("team", Some(&other), false)).unwrap_err().to_string();
    assert!(err.contains("already has the profile"), "{err}");
}

#[test]
fn from_profile_refuses_a_folder_signed_in_as_someone_else() {
    let fx = Fx::new();
    let src = fx._home.path().join("tmp/wrong");
    make_profile(&src, Some(U_PERSONAL), Some(future()));
    let sys = Rc::new(FakeSystem::new(true));
    let err = add_profile(&fx.env(), sys.as_ref(), &req("team", Some(&src), false)).unwrap_err().to_string();
    assert!(err.contains("another account"), "{err}");
    assert!(Registry::load(&fx.paths).unwrap().profiles.is_empty() && !fx.root().join("team").exists());
}

#[test]
fn registering_the_default_profile_is_in_place_protected_and_idempotent() {
    let fx = Fx::new();
    fx.default_with_runtime();
    let before = tree_stats(&fx.default()).unwrap();
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(5, MAIN); // registering in place touches no data, so a running Claude is fine
    let default = fx.default();
    let report = add_profile(&fx.env(), sys.as_ref(), &req("personal", Some(&default), false)).unwrap();
    assert!(report.in_place && report.dir == default);
    assert_eq!(tree_stats(&default).unwrap(), before);
    let entry = &Registry::load(&fx.paths).unwrap().profiles["personal"];
    assert!(entry.protected && entry.dir == default);

    assert!(add_profile(&fx.env(), sys.as_ref(), &req("personal", Some(&default), false)).unwrap().already_registered);
    // A different folder can never replace the protected one.
    let other = fx._home.path().join("other");
    make_profile(&other, Some(U_PERSONAL), None);
    let err = add_profile(&fx.env(), sys.as_ref(), &req("personal", Some(&other), false)).unwrap_err().to_string();
    assert!(err.contains("protected"), "{err}");
    assert_eq!(tree_stats(&default).unwrap(), before);
}

#[test]
fn two_accounts_cannot_share_one_folder() {
    let fx = Fx::new();
    fx.default_with_runtime();
    fx.register("personal", &fx.default(), true);
    let err = register(&fx.paths, "team", ProfileEntry { dir: fx.default(), protected: false, from: None }).unwrap_err().to_string();
    assert!(err.contains("already the profile of `personal`"), "{err}");
}

// ---------------------------------------------------------------------------------------------
// remove
// ---------------------------------------------------------------------------------------------

#[test]
fn removing_the_original_folder_releases_it_and_deletes_a_managed_one() {
    let fx = Fx::new();
    fx.default_with_runtime();
    fx.register("personal", &fx.default(), true);
    let before = tree_stats(&fx.default()).unwrap();
    let config_before = fs::read(fx.default().join("config.json")).unwrap();
    let sys = FakeSystem::new(true);
    sys.add(5, MAIN); // nothing moves, so a running Claude is no obstacle

    let plan = plan_remove(&fx.paths, &sys, "personal").unwrap().unwrap();
    let RemovePlan::Release(entry) = &plan else { panic!("expected a release, got {plan:?}") };
    assert!(entry.protected && entry.dir == fx.default());
    finish_remove(&fx.paths, "personal", &plan).unwrap();
    assert!(!Registry::load(&fx.paths).unwrap().profiles.contains_key("personal"));
    assert_eq!(tree_stats(&fx.default()).unwrap(), before, "the original folder is untouched");
    assert_eq!(fs::read(fx.default().join("config.json")).unwrap(), config_before);

    // Even a forged delete of a protected entry is refused.
    assert!(finish_remove(&fx.paths, "personal", &RemovePlan::Delete(entry.clone())).is_err());
    assert!(fx.default().join("config.json").exists());

    let team = fx.team_profile();
    assert_eq!(plan_remove(&fx.paths, &sys, "ghost").unwrap(), None);
    let planned = plan_remove(&fx.paths, &sys, "team").unwrap().unwrap();
    assert!(matches!(planned, RemovePlan::Delete(_)));
    finish_remove(&fx.paths, "team", &planned).unwrap();
    assert!(!team.exists() && !Registry::load(&fx.paths).unwrap().profiles.contains_key("team"));
}

#[test]
fn removing_the_original_folder_is_refused_while_the_default_link_is_on() {
    let fx = Fx::new();
    // Link mode: the original lives in the managed folder and the default folder is a symlink to it.
    let original = fx.root().join("personal");
    make_profile(&original, Some(U_PERSONAL), Some(future()));
    fx.register("personal", &original, true);
    Registry::update(&fx.paths, |r| {
        r.link = true;
        Ok(())
    })
    .unwrap();
    let sys = FakeSystem::new(true);
    let err = plan_remove(&fx.paths, &sys, "personal").unwrap_err().to_string();
    assert!(err.contains(REFUSAL_LINK_ON) && err.contains("default-link disable"), "{err}");
    assert!(!releases_original_folder(&fx.paths, "personal"));

    // A forged release changes nothing either.
    let entry = Registry::load(&fx.paths).unwrap().profiles["personal"].clone();
    assert!(finish_remove(&fx.paths, "personal", &RemovePlan::Release(entry)).is_err());
    assert!(Registry::load(&fx.paths).unwrap().profiles.contains_key("personal"));
    assert!(original.join("config.json").exists());
}

#[test]
fn a_protected_entry_whose_account_is_gone_does_not_block_registering_the_folder_again() {
    let fx = Fx::new();
    fx.default_with_runtime();
    fx.register("personal", &fx.default(), true);
    let entry = || ProfileEntry { dir: fx.default(), protected: true, from: None };
    // The account still exists: the folder stays taken.
    assert!(register(&fx.paths, "team", entry()).is_err());
    // The account is gone, as after a release that stopped halfway: the orphan entry gives way.
    Config::update(&fx.paths, |c| {
        c.bind(SurfaceKind::ClaudeCli, crate::config::Binding::Unmanaged)?;
        c.bind(SurfaceKind::ClaudeDesktop, crate::config::Binding::Unmanaged)?;
        c.remove_account("personal").map(|_| ())
    }).unwrap();
    register(&fx.paths, "team", entry()).unwrap();
    let profiles = Registry::load(&fx.paths).unwrap().profiles;
    assert!(!profiles.contains_key("personal") && profiles["team"].dir == fx.default());
    assert!(fx.default().join("config.json").exists());
}

fn mirror_entry(origin: &str, copies: &[(&str, &str)]) -> session_mirror::Entry {
    let copies = copies.iter().map(|(p, h)| (p.to_string(), session_mirror::CopyState { hash: h.to_string(), present: true })).collect();
    session_mirror::Entry { origin: origin.into(), copies, deleted: false }
}

fn mirror_state(id: &str, folder: &str, sessions: &[(&str, &str)]) -> session_mirror::ProfileState {
    let seen = sessions
        .iter()
        .map(|(s, h)| (s.to_string(), session_mirror::Seen { hash: h.to_string(), key: (1, 1, 1), born: None }))
        .collect();
    session_mirror::ProfileState { id: id.into(), folder: folder.into(), seen, blocked: Default::default() }
}

#[test]
fn releasing_the_original_folder_renames_its_mirror_record_to_default() {
    let fx = Fx::new();
    fx.default_with_runtime();
    fx.register("personal", &fx.default(), true);
    let manifest = session_mirror::Manifest {
        version: 1,
        enabled: true,
        profiles: [("personal".to_string(), "acct/org".to_string()), ("team".to_string(), "acct2/org2".to_string())].into(),
        sessions: [
            ("local_a".to_string(), mirror_entry("personal", &[("personal", "h1"), ("team", "h1")])),
            ("local_b".to_string(), mirror_entry("team", &[("personal", "h2"), ("team", "h2")])),
        ]
        .into(),
    };
    let file = session_mirror::Manifest::file(&fx.paths);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, serde_json::to_string(&manifest).unwrap()).unwrap();

    let sys = FakeSystem::new(true);
    let plan = plan_remove(&fx.paths, &sys, "personal").unwrap().unwrap();
    finish_remove(&fx.paths, "personal", &plan).unwrap();

    let after = session_mirror::Manifest::load(&file).unwrap();
    assert_eq!(after.profiles.keys().collect::<Vec<_>>(), ["default", "team"]);
    assert_eq!(after.profiles["default"], "acct/org");
    assert_eq!(after.sessions["local_a"].origin, "default");
    assert!(after.sessions.values().all(|e| !e.copies.contains_key("personal") && e.copies.contains_key("default")));

    // The next sync sees the same folder under its new id and finds nothing to do.
    let states = [mirror_state("default", "acct/org", &[("local_a", "h1"), ("local_b", "h2")]), mirror_state("team", "acct2/org2", &[("local_a", "h1"), ("local_b", "h2")])];
    let next = session_mirror::plan(&after, &states, Some("default"));
    assert!(next.writes.is_empty() && next.backups.is_empty() && next.moves.is_empty(), "{next:?}");
    assert_eq!(next.manifest.as_ref().unwrap().sessions, after.sessions);

    // Releasing with no manifest at all writes none.
    let fx = Fx::new();
    fx.default_with_runtime();
    fx.register("personal", &fx.default(), true);
    let plan = plan_remove(&fx.paths, &sys, "personal").unwrap().unwrap();
    finish_remove(&fx.paths, "personal", &plan).unwrap();
    assert!(!session_mirror::Manifest::file(&fx.paths).exists());
}

#[test]
fn remove_refuses_the_profile_the_default_link_points_at() {
    let fx = Fx::new();
    let team = fx.team_profile();
    fs::create_dir_all(fx.default().parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&team, fx.default()).unwrap();
    let sys = FakeSystem::new(true);
    let err = plan_remove(&fx.paths, &sys, "team").unwrap_err().to_string();
    assert!(err.contains("points at the profile of `team`") && err.contains("dangling"), "{err}");
    assert!(team.exists(), "nothing was deleted");

    // Once the link points elsewhere the profile can go.
    fs::remove_file(fx.default()).unwrap();
    assert!(plan_remove(&fx.paths, &sys, "team").unwrap().is_some());
}

#[test]
fn remove_waits_for_a_running_profile_and_never_follows_links_or_leaves_the_managed_folder() {
    let fx = Fx::new();
    let team = fx.team_profile();
    let sys = FakeSystem::new(true);
    sys.add(9, &format!("{MAIN} --user-data-dir={}", team.display()));
    assert!(plan_remove(&fx.paths, &sys, "team").unwrap_err().to_string().contains("running"));

    let outside = fx._home.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let entry = ProfileEntry { dir: outside.clone(), protected: false, from: None };
    assert!(finish_remove(&fx.paths, "team", &RemovePlan::Delete(entry)).is_err());
    assert!(outside.exists());

    let linked = fx.root().join("linked");
    std::os::unix::fs::symlink(&outside, &linked).unwrap();
    let entry = ProfileEntry { dir: linked.clone(), protected: false, from: None };
    assert!(finish_remove(&fx.paths, "team", &RemovePlan::Delete(entry)).is_err());
    assert!(outside.exists(), "a symlinked profile is never followed");
}

// ---------------------------------------------------------------------------------------------
// The link
// ---------------------------------------------------------------------------------------------

#[test]
fn swapping_the_link_is_atomic_and_fails_closed_on_a_real_folder() {
    let d = tempfile::tempdir().unwrap();
    let (a, b) = (d.path().join("a"), d.path().join("b"));
    fs::create_dir_all(&a).unwrap();
    fs::create_dir_all(&b).unwrap();
    let at = d.path().join("Claude");

    swap_symlink(&at, &a).unwrap(); // nothing there yet
    assert_eq!(link_state(&at).unwrap(), LinkState::Symlink(a.clone()));
    swap_symlink(&at, &b).unwrap();
    assert_eq!(link_state(&at).unwrap(), LinkState::Symlink(b.clone()));
    swap_symlink(&at, &b).unwrap(); // same target: no-op
    let names: Vec<_> = fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(names.iter().all(|n| !n.contains("agent-switch-link")), "temporary link left behind: {names:?}");

    fs::remove_file(&at).unwrap();
    fs::create_dir_all(at.join("data")).unwrap();
    fs::write(at.join("data/keep"), b"real").unwrap();
    let err = swap_symlink(&at, &a).unwrap_err().to_string();
    assert!(err.contains("real folder"), "{err}");
    assert_eq!(fs::read(at.join("data/keep")).unwrap(), b"real", "the real folder is untouched");
    assert_eq!(link_state(&at).unwrap(), LinkState::Real);
}

fn registered_default(fx: &Fx) -> TreeStats {
    fx.default_with_runtime();
    let sys = Rc::new(FakeSystem::new(true));
    let default = fx.default();
    add_profile(&fx.env(), sys.as_ref(), &req("personal", Some(&default), false)).unwrap();
    tree_stats(&fx.default()).unwrap()
}

use crate::apfs_clone::TreeStats;

#[test]
fn enabling_the_link_backs_up_verifies_moves_and_links() {
    let fx = Fx::new();
    let before = registered_default(&fx);
    let sys = FakeSystem::new(true);
    sys.add(1, MAIN);

    let dry = enable_default_link(&fx.env(), &sys, &quick(), reask(), true).unwrap();
    assert!(!dry.changed && link_state(&fx.default()).unwrap() == LinkState::Real && *sys.quit_calls.borrow() == 0);

    let report = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    let target = fx.root().join("personal");
    assert!(report.changed && report.target == target);
    // Claude was quit first, the backup matches, the data moved, the link points at it.
    assert!(*sys.quit_calls.borrow() >= 1);
    let backup = report.backup.unwrap();
    assert!(backup.starts_with(backups_dir(&fx.paths)) && backup.file_name().unwrap().to_string_lossy().starts_with("claude-default-"));
    assert_eq!(tree_stats(&backup).unwrap(), before);
    assert_eq!(tree_stats(&target).unwrap(), before);
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(target.clone()));
    assert_eq!(profile_uuid(&fx.default()).unwrap().as_deref(), Some(U_PERSONAL), "the app still finds its data through the link");
    let reg = Registry::load(&fx.paths).unwrap();
    assert!(reg.link && reg.profiles["personal"].protected && reg.profiles["personal"].dir == target);

    // Running it again changes nothing.
    let again = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    assert!(!again.changed && again.notes.iter().any(|n| n.contains("already")));
}

#[test]
fn enabling_changes_nothing_when_claude_will_not_quit() {
    let fx = Fx::new();
    let before = registered_default(&fx);
    let sys = FakeSystem::new(false);
    sys.add(1, MAIN);
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("did not quit"), "{err}");
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);
    assert_eq!(tree_stats(&fx.default()).unwrap(), before);
    assert!(!backups_dir(&fx.paths).join("x").exists() && fs::read_dir(backups_dir(&fx.paths)).unwrap().next().is_none());
    assert!(!Registry::load(&fx.paths).unwrap().link);
}

#[test]
fn enabling_waits_out_processes_still_running_from_the_folder() {
    let fx = Fx::new();
    let before = registered_default(&fx);
    let sys = FakeSystem::new(true);
    sys.add(42, &format!("{}/claude-code/2.1.0/claude --output-format stream-json", fx.default().display()));
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("still run from") && err.contains("42"), "{err}");
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);
    assert_eq!(tree_stats(&fx.default()).unwrap(), before);
}

#[test]
fn a_failure_after_the_move_puts_the_real_folder_back() {
    let fx = Fx::new();
    let before = registered_default(&fx);
    let sys = FakeSystem::new(true);
    // Hold the registry lock so the final registry write fails after the folder was moved and linked.
    let _held = FlockGuard::lock(&fx.paths.locks_dir().join("claude-desktop.lock"), Duration::from_secs(1)).unwrap();
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("real folder is back"), "{err}");
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);
    assert_eq!(tree_stats(&fx.default()).unwrap(), before);
    assert!(!fx.root().join("personal").exists());
    // The backup stays, as evidence.
    assert_eq!(fs::read_dir(backups_dir(&fx.paths)).unwrap().count(), 1);
}

#[test]
fn enabling_refuses_an_unowned_folder_with_nothing_to_link_to_and_foreign_links() {
    let fx = Fx::new();
    fx.default_with_runtime();
    let sys = FakeSystem::new(true);
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("not registered"), "{err}");
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);

    let elsewhere = fx._home.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::remove_dir_all(fx.default()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, fx.default()).unwrap();
    assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string().contains("did not create"));
    assert!(disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string().contains("did not create"));
    assert!(elsewhere.exists());
}

#[test]
fn disabling_moves_the_protected_folder_back_to_the_default_path() {
    let fx = Fx::new();
    let before = registered_default(&fx);
    let sys = FakeSystem::new(true);
    enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    // Point the link at the team profile, as a switch would.
    let team = fx.team_profile();
    swap_symlink(&fx.default(), &team).unwrap();

    let dry = disable_default_link(&fx.env(), &sys, &quick(), reask(), true).unwrap();
    assert!(!dry.changed && link_state(&fx.default()).unwrap() == LinkState::Symlink(team.clone()));

    let report = disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    assert!(report.changed);
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);
    assert_eq!(tree_stats(&fx.default()).unwrap(), before);
    assert!(!fx.root().join("personal").exists() && team.exists(), "team data is not touched");
    let reg = Registry::load(&fx.paths).unwrap();
    assert!(!reg.link && reg.profiles["personal"].dir == fx.default() && reg.profiles["personal"].protected);
    assert!(!disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap().changed);
}

// ---------------------------------------------------------------------------------------------
// The surface
// ---------------------------------------------------------------------------------------------

fn bound_fixture() -> (Fx, PathBuf, Config) {
    let fx = Fx::new();
    fx.default_with_runtime();
    fx.register("personal", &fx.default(), true);
    let team = fx.team_profile();
    let mut config = Config::load(&fx.paths).unwrap();
    config.bind(SurfaceKind::ClaudeDesktop, Binding::parse("personal")).unwrap();
    config.save(&fx.paths).unwrap();
    (fx, team, config)
}

#[test]
fn stage_checks_the_profile_without_side_effects() {
    let (fx, team, _) = bound_fixture();
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(1, MAIN);
    let a = fx.adapter(&sys);
    let staged = a.stage(&fx.env(), &fx.account("team")).unwrap();
    assert_eq!(staged.payload, team.to_str().unwrap().as_bytes());
    assert_eq!(*sys.quit_calls.borrow(), 0);

    // Unknown profile, and a profile that signs in as someone else.
    let mut config = Config::load(&fx.paths).unwrap();
    config.add_account(Account { id: "third".into(), provider: Provider::Claude, label: "t".into(), email: None, uuid: Some("33333333-x".into()) }).unwrap();
    config.save(&fx.paths).unwrap();
    assert!(matches!(a.stage(&fx.env(), &fx.account("third")), Err(Error::NotFound(_))));
    make_profile(&team, Some(U_PERSONAL), Some(future()));
    assert!(a.stage(&fx.env(), &fx.account("team")).unwrap_err().to_string().contains("another account"));
}

#[test]
fn switching_while_claude_runs_needs_consent_and_names_the_pids() {
    let (fx, team, config) = bound_fixture();
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(10, MAIN);
    sys.add(11, "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=gpu-process");
    let a = fx.adapter(&sys);
    let err = switch::activate(&fx.env(), &config, &a, "team").unwrap_err().to_string();
    assert!(err.contains("Claude is running") && err.contains("pid 10") && err.contains("--restart"), "{err}");
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert_eq!(State::load(&fx.paths).unwrap().active(SurfaceKind::ClaudeDesktop), None, "a refused switch is not journaled");
    let _ = team;
}

#[test]
fn a_restart_quits_every_instance_then_opens_the_target_profile() {
    let (fx, team, config) = bound_fixture();
    let mut fake = FakeSystem::new(true);
    fake.quit_one_per_request = true; // one request reaches one instance
    fake.spawn_on_open = true;
    let sys = Rc::new(fake);
    sys.add(10, MAIN);
    sys.add(20, &format!("{MAIN} --user-data-dir={}", team.display()));
    sys.add(21, "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=renderer");
    let a = fx.adapter(&sys).with_restart();

    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(bundle_pids(&sys.processes().unwrap(), &CLAUDE).is_empty(), "every PID is gone before the reopen");
    a.restart(&fx.env()).unwrap();
    assert_eq!(sys.opened_args.borrow().as_slice(), &[vec![format!("--user-data-dir={}", team.display())]]);
    assert_eq!(State::load(&fx.paths).unwrap().active(SurfaceKind::ClaudeDesktop), Some("team"));
    // A second restart call opens nothing more.
    a.restart(&fx.env()).unwrap();
    assert_eq!(sys.opened_args.borrow().len(), 1);
}

#[test]
fn a_switch_onto_a_signed_out_profile_is_reported_not_celebrated() {
    let (fx, team, config) = bound_fixture();
    fs::remove_file(team.join("Cookies")).unwrap();
    let mut fake = FakeSystem::new(true);
    fake.spawn_on_open = true;
    let sys = Rc::new(fake);
    sys.add(10, MAIN);
    let a = fx.adapter(&sys).with_restart();
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    let err = a.restart(&fx.env()).unwrap_err().to_string();
    assert!(err.contains("not signed in") && err.contains("signed out"), "{err}");

    // An expired cookie is the same.
    make_profile(&team, Some(U_TEAM), Some(past()));
    switch::activate(&fx.env(), &config, &a, "personal").unwrap();
    a.restart(&fx.env()).unwrap();
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(a.restart(&fx.env()).unwrap_err().to_string().contains("expired"));
}

#[test]
fn switching_to_the_profile_already_running_quits_nothing() {
    let (fx, _team, config) = bound_fixture();
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(10, MAIN); // no argument: the default profile, which is personal's
    let a = fx.adapter(&sys).with_restart();
    switch::activate(&fx.env(), &config, &a, "personal").unwrap();
    a.restart(&fx.env()).unwrap();
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert!(sys.opened_args.borrow().is_empty());
}

#[test]
fn with_the_link_enabled_a_switch_repoints_it_and_a_real_folder_stops_everything() {
    let (fx, team, config) = bound_fixture();
    let sys = Rc::new(FakeSystem::new(true));
    let a = fx.adapter(&sys);
    enable_default_link(&fx.env(), sys.as_ref(), &quick(), reask(), false).unwrap();
    let personal = fx.root().join("personal");
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(personal.clone()));

    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team.clone()));
    assert_eq!(profile_uuid(&fx.default()).unwrap().as_deref(), Some(U_TEAM));
    switch::activate(&fx.env(), &config, &a, "personal").unwrap();
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(personal.clone()));

    // Claude made a fresh real folder in the meantime: fail closed before quitting anything.
    fs::remove_file(fx.default()).unwrap();
    fs::create_dir_all(fx.default()).unwrap();
    fs::write(fx.default().join("fresh"), b"new data").unwrap();
    sys.add(10, MAIN);
    let a = fx.adapter(&sys).with_restart();
    let err = switch::activate(&fx.env(), &config, &a, "team").unwrap_err().to_string();
    assert!(err.contains("real folder"), "{err}");
    assert_eq!(*sys.quit_calls.borrow(), 0);
    assert_eq!(fs::read(fx.default().join("fresh")).unwrap(), b"new data");
}

#[test]
fn current_identity_reads_the_running_profile_and_warns_about_a_mismatch() {
    let (fx, team, _) = bound_fixture();
    let sys = Rc::new(FakeSystem::new(true));
    let a = fx.adapter(&sys);

    // Not running: the default folder, i.e. personal.
    let id = a.current_identity(&fx.env()).unwrap().unwrap();
    assert_eq!((id.account_id.as_deref(), id.uuid.as_deref()), (Some("personal"), Some(U_PERSONAL)));
    assert!(id.note.unwrap().contains("not running"));

    // Running on the team profile while the binding says personal.
    sys.add(20, &format!("{MAIN} --user-data-dir={}", team.display()));
    let id = a.current_identity(&fx.env()).unwrap().unwrap();
    assert_eq!((id.account_id.as_deref(), id.email.as_deref()), (Some("team"), Some("team@x.com")));
    assert!(id.note.unwrap().contains("differs from the binding `personal`"));

    // Two instances, one signed out.
    sys.add(21, MAIN);
    fs::remove_file(fx.default().join("Cookies")).unwrap();
    sys.procs.borrow_mut().retain(|p| p.pid != 20);
    let id = a.current_identity(&fx.env()).unwrap().unwrap();
    assert!(id.note.unwrap().contains("signed out"));
}

#[test]
fn a_profile_that_was_never_signed_in_has_no_identity() {
    let fx = Fx::new();
    make_profile(&fx.default(), None, None);
    let sys = Rc::new(FakeSystem::new(true));
    assert_eq!(fx.adapter(&sys).current_identity(&fx.env()).unwrap(), None);
    fs::remove_dir_all(fx.default()).unwrap();
    assert_eq!(fx.adapter(&sys).current_identity(&fx.env()).unwrap(), None);
}

// ---------------------------------------------------------------------------------------------
// Smaller pieces
// ---------------------------------------------------------------------------------------------

#[test]
fn confirm_sign_in_waits_for_the_right_account() {
    let fx = Fx::new();
    let team = fx.account("team");
    let dir = fx.root().join("team");
    fs::create_dir_all(&dir).unwrap();
    let short = Duration::from_millis(60);
    let err = confirm_sign_in(&team, &dir, short, Duration::from_millis(5)).unwrap_err().to_string();
    assert!(err.contains("not confirmed"), "{err}");

    make_profile(&dir, Some(U_TEAM), Some(future()));
    assert_eq!(confirm_sign_in(&team, &dir, short, Duration::from_millis(5)).unwrap(), Session::Valid);

    make_profile(&dir, Some(U_PERSONAL), Some(future()));
    let err = confirm_sign_in(&team, &dir, short, Duration::from_millis(5)).unwrap_err().to_string();
    assert!(err.contains("another account"), "{err}");

    // The right uuid with no session cookie yet is not enough.
    make_profile(&dir, Some(U_TEAM), None);
    fs::remove_file(dir.join("Cookies")).ok();
    assert!(confirm_sign_in(&team, &dir, short, Duration::from_millis(5)).unwrap_err().to_string().contains("not confirmed"));
}

#[test]
fn only_env_key_names_are_listed() {
    let keys = mcp_env_keys(br#"{"mcpServers":{"a":{"env":{"K1":"secret-1","K2":"secret-2"}},"b":{}}}"#);
    assert_eq!(keys, vec!["a.K1", "a.K2"]);
    assert!(mcp_env_keys(b"not json").is_empty() && mcp_env_keys(b"{}").is_empty());
}

#[test]
fn backup_names_use_a_utc_stamp() {
    assert_eq!(stamp(0), "19700101-000000");
    assert_eq!(stamp(1_793_939_033), "20261106-042353");
    assert_eq!(stamp(951_782_400), "20000229-000000"); // leap day
}

#[test]
fn the_registry_survives_a_round_trip_and_finds_folders_by_identity() {
    let fx = Fx::new();
    assert_eq!(Registry::load(&fx.paths).unwrap(), Registry::default());
    let dir = fx.root().join("team");
    fs::create_dir_all(&dir).unwrap();
    fx.register("team", &dir, false);
    let reg = Registry::load(&fx.paths).unwrap();
    assert_eq!(reg.entry_for_dir(&dir).map(|(id, _)| id.as_str()), Some("team"));
    assert_eq!(fs::metadata(profiles_root(&fx.paths).join("profiles.json")).unwrap().permissions().mode() & 0o777, 0o600);
    // A failed change saves nothing.
    assert!(Registry::update(&fx.paths, |r| -> Result<()> {
        r.link = true;
        Err(Error::Invalid("no".into()))
    })
    .is_err());
    assert!(!Registry::load(&fx.paths).unwrap().link);
}

#[test]
fn profile_paths_must_be_absolute_for_the_launcher() {
    let sys = FakeSystem::new(true);
    assert!(open_profile(&sys, Path::new("~/relative")).is_err());
    assert!(sys.opened_args.borrow().is_empty());
}

#[test]
fn open_account_profile_opens_once_and_never_twice_on_one_folder() {
    let fx = Fx::new();
    let dir = profiles_root(&fx.paths).join("team");
    fs::create_dir_all(&dir).unwrap();
    fx.register("team", &dir, false);
    let sys = FakeSystem::new(true);
    // Another profile is open: a new instance on the team folder is started.
    sys.add(10, &format!("{MAIN} --user-data-dir=/somewhere/else"));
    assert!(open_account_profile(&sys, &fx.paths, "team").unwrap());
    assert_eq!(sys.opened_args.borrow().len(), 1);
    assert_eq!(sys.opened_args.borrow()[0], [format!("--user-data-dir={}", canon(&dir).display())]);
    // One already runs on the team folder: nothing is opened.
    sys.add(11, &format!("{MAIN} --user-data-dir={}", dir.display()));
    assert!(!open_account_profile(&sys, &fx.paths, "team").unwrap());
    assert_eq!(sys.opened_args.borrow().len(), 1);
    // No profile for the account.
    assert!(open_account_profile(&sys, &fx.paths, "personal").is_err());
}

#[test]
fn doctor_reports_each_registered_profile() {
    let (fx, _team, _) = bound_fixture();
    let checks = doctor_checks(&fx.env());
    let text: Vec<String> = checks.iter().map(|c| c.detail.clone()).collect();
    assert!(text.iter().any(|t| t.contains("profile `personal`: signed in") && t.contains("protected")), "{text:?}");
    assert!(text.iter().any(|t| t.contains("profile `team`: signed in")), "{text:?}");
    assert!(text.iter().any(|t| t.contains("default folder")), "{text:?}");
    assert!(checks.iter().all(|c| !c.detail.contains(COOKIE_VALUE)));
}

// ---------------------------------------------------------------------------------------------
// Session mirror and busy guard
// ---------------------------------------------------------------------------------------------

const S1: &str = "local_11111111-0000-4000-8000-0000000000a1";
const S2: &str = "local_22222222-0000-4000-8000-0000000000a2";

fn session(id: &str, turns: i64) -> serde_json::Value {
    serde_json::json!({
        "sessionId": id, "cliSessionId": format!("cli-{id}"), "lastTurnEdgeAt": turns * 100, "completedTurns": turns,
        "isArchived": false, "createdAt": 1, "lastActivityAt": turns * 100, "title": format!("title {id}")
    })
}

fn session_folder(profile: &Path, uuid: &str) -> PathBuf {
    let dir = profile.join("claude-code-sessions").join(uuid).join("org");
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn put_session(profile: &Path, uuid: &str, value: &serde_json::Value) {
    let id = value["sessionId"].as_str().unwrap();
    fs::write(session_folder(profile, uuid).join(format!("{id}.json")), serde_json::to_vec(value).unwrap()).unwrap();
}

fn has_session(profile: &Path, uuid: &str, id: &str) -> bool {
    session_folder(profile, uuid).join(format!("{id}.json")).exists()
}

fn busy_session(id: &str) -> serde_json::Value {
    let mut v = session(id, 2);
    v["latestUserFrameAt"] = serde_json::json!(999_999);
    v
}

#[test]
fn apply_refuses_when_busy() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &busy_session(S1));
    put_session(&team, U_TEAM, &session(S2, 1));
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(10, MAIN);
    let a = fx.adapter(&sys).with_restart();
    let err = switch::activate(&fx.env(), &config, &a, "team").unwrap_err().to_string();
    assert!(err.contains(&format!("title {S1}")) && err.contains("--force") && err.contains("Switch anyway"), "{err}");
    assert_eq!(*sys.quit_calls.borrow(), 0, "nothing is quit");
    assert!(!has_session(&team, U_TEAM, S1), "nothing is mirrored either");
    assert_eq!(State::load(&fx.paths).unwrap().active(SurfaceKind::ClaudeDesktop), None);
}

#[test]
fn apply_force_quits_when_busy() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &busy_session(S1));
    session_folder(&team, U_TEAM);
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(10, MAIN);
    let a = fx.adapter(&sys).with_restart().with_force();
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(*sys.quit_calls.borrow() > 0);
    assert!(has_session(&team, U_TEAM, S1));
}

fn vetoing_system() -> Rc<FakeSystem> {
    let mut fake = FakeSystem::new(true);
    fake.quit_vetoed = true;
    let sys = Rc::new(fake);
    sys.add(10, MAIN);
    sys
}

#[test]
fn quit_veto_is_a_busy_refusal_that_names_sessions() {
    let (fx, team, _config) = bound_fixture();
    // The file guard sees nothing busy; Claude's own dialog is what stops the quit. The record that does
    // carry a pending user frame is named in the refusal.
    put_session(&fx.default(), U_PERSONAL, &busy_session(S1));
    put_session(&team, U_TEAM, &session(S2, 1));
    let sys = vetoing_system();
    let a = fx.adapter(&sys).with_restart();
    // The pre-check cannot fire for a record Claude stamps late, so the veto path rescans the files itself.
    let err = a.veto_refusal(&a.running().unwrap(), &fx.default());
    assert!(err.contains(&format!("title {S1}")), "{err}");
    assert!(err.contains("Nothing was quit") && err.contains("Choose Cancel") && err.contains("run the switch again"), "{err}");
    assert!(err.contains("Switch anyway") && err.contains("--force"), "{err}");
    assert_eq!(session_mirror::busy_titles_in(&err).as_deref(), Some(&format!("title {S1}")[..]));
}

#[test]
fn quit_veto_without_busy_records_still_refuses() {
    let (fx, _team, config) = bound_fixture();
    let sys = vetoing_system();
    let a = fx.adapter(&sys).with_restart();
    let err = switch::activate(&fx.env(), &config, &a, "team").unwrap_err().to_string();
    assert!(err.starts_with(session_mirror::BUSY_PREFIX) && err.contains("a session Claude reports as working"), "{err}");
    assert_eq!(session_mirror::busy_titles_in(&err).as_deref(), Some("a session Claude reports as working"));
    assert!(sys.terminated.borrow().is_empty());
    assert_eq!(State::load(&fx.paths).unwrap().active(SurfaceKind::ClaudeDesktop), None, "a refused switch is not recorded");
}

#[test]
fn quit_veto_never_mirrors() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &session(S1, 3));
    put_session(&team, U_TEAM, &session(S2, 1));
    let sys = vetoing_system();
    let a = fx.adapter(&sys).with_restart();
    assert!(switch::activate(&fx.env(), &config, &a, "team").is_err());
    assert!(!has_session(&team, U_TEAM, S1) && !has_session(&fx.default(), U_PERSONAL, S2));
    assert!(!session_mirror::Manifest::file(&fx.paths).exists());
    assert_eq!(a.mirror_summary(), None);
}

#[test]
fn quit_veto_after_one_instance_left_reopens_it() {
    let (fx, _team, config) = bound_fixture();
    let mut fake = FakeSystem::new(true);
    fake.quit_vetoed = true;
    fake.quit_one_per_request = true;
    fake.veto_after = 1;
    let sys = Rc::new(fake);
    sys.add(10, MAIN);
    sys.add(20, &format!("{MAIN} --user-data-dir={}", fx.default().display()));
    let a = fx.adapter(&sys).with_restart();
    assert!(switch::activate(&fx.env(), &config, &a, "team").is_err());
    assert_eq!(sys.opened_args.borrow().len(), 1, "the instance that already quit is opened again");
}

#[test]
fn forced_switch_after_veto_mirrors_and_reopens() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &session(S1, 3));
    put_session(&team, U_TEAM, &session(S2, 1));
    let mut fake = FakeSystem::new(true);
    fake.quit_vetoed = true;
    fake.spawn_on_open = true;
    let sys = Rc::new(fake);
    sys.add(10, MAIN);
    let a = fx.adapter(&sys).with_restart().with_force();
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert_eq!(*sys.terminated.borrow(), vec![10], "SIGTERM after the veto");
    assert!(has_session(&team, U_TEAM, S1) && has_session(&fx.default(), U_PERSONAL, S2));
    a.restart(&fx.env()).unwrap();
    assert_eq!(sys.opened_args.borrow().len(), 1);
    assert_eq!(State::load(&fx.paths).unwrap().active(SurfaceKind::ClaudeDesktop), Some("team"));
}

#[test]
fn apply_skips_mirror_on_untested_version() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &session(S1, 1));
    session_folder(&team, U_TEAM);
    let sys = Rc::new(FakeSystem::new(true));
    let a = fx.adapter(&sys).with_desktop_version("0.0.1");
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(!has_session(&team, U_TEAM, S1));
    assert_eq!(a.mirror_summary(), None);
    let warning = a.mirror_warning().unwrap();
    assert!(warning.contains("0.0.1") && warning.contains(TESTED_CLAUDE_DESKTOP), "{warning}");
    assert!(!session_mirror::Manifest::file(&fx.paths).exists());
}

#[test]
fn apply_mirrors_on_newer_version() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &session(S1, 1));
    session_folder(&team, U_TEAM);
    let sys = Rc::new(FakeSystem::new(true));
    let a = fx.adapter(&sys).with_desktop_version("7.37095.0");
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(has_session(&team, U_TEAM, S1));
    assert_eq!(a.mirror_warning(), None);
}

#[test]
fn desktop_version_comparison() {
    assert!(desktop_version_supported(TESTED_CLAUDE_DESKTOP));
    assert!(desktop_version_supported("5.0.0"));
    assert!(desktop_version_supported("4.23119.0"));
    assert!(desktop_version_supported("7.37095.0"));
    assert!(!desktop_version_supported("4.23117.9"));
    assert!(!desktop_version_supported("0.0.1"));
    assert!(!desktop_version_supported("garbage"));
    assert!(!desktop_version_supported(""));
}

#[test]
fn apply_mirrors_before_reopen() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &session(S1, 3));
    put_session(&team, U_TEAM, &session(S2, 1));
    let mut fake = FakeSystem::new(true);
    fake.spawn_on_open = true;
    let sys = Rc::new(fake);
    sys.add(10, MAIN);
    let a = fx.adapter(&sys).with_restart();
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    // Both lists are complete and the app has not been reopened yet.
    assert!(has_session(&team, U_TEAM, S1) && has_session(&fx.default(), U_PERSONAL, S2));
    assert!(sys.opened_args.borrow().is_empty());
    assert_eq!(a.mirror_summary().as_deref(), Some("sessions: 2 mirrored, 0 backed up"));
    assert_eq!(a.mirror_warning(), None);
    assert_eq!(fs::read(team.join("claude-code-sessions").join(U_TEAM).join("org").join(format!("{S1}.json"))).unwrap(), serde_json::to_vec(&session(S1, 3)).unwrap());
    a.restart(&fx.env()).unwrap();
    assert_eq!(sys.opened_args.borrow().len(), 1);
}

#[test]
fn mirror_off_restores_origin_lists() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &session(S1, 3));
    put_session(&team, U_TEAM, &session(S2, 1));
    let sys = Rc::new(FakeSystem::new(true));
    let a = fx.adapter(&sys);
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(has_session(&team, U_TEAM, S1) && has_session(&fx.default(), U_PERSONAL, S2));
    // The team copy of S1 gains a turn while mirrored.
    put_session(&team, U_TEAM, &session(S1, 4));

    // Refused while Claude runs.
    sys.add(10, MAIN);
    assert!(session_mirror::mirror_off(&fx.paths, sys.as_ref()).unwrap_err().to_string().contains("running"));
    sys.procs.borrow_mut().clear();

    session_mirror::mirror_off(&fx.paths, sys.as_ref()).unwrap();
    // Each profile lists exactly its original sessions; origins hold the newest content.
    assert!(has_session(&fx.default(), U_PERSONAL, S1) && !has_session(&fx.default(), U_PERSONAL, S2));
    assert!(has_session(&team, U_TEAM, S2) && !has_session(&team, U_TEAM, S1));
    let newest: serde_json::Value = serde_json::from_slice(&fs::read(session_folder(&fx.default(), U_PERSONAL).join(format!("{S1}.json"))).unwrap()).unwrap();
    assert_eq!(newest["completedTurns"], 4);
    assert!(!session_mirror::Manifest::load(&session_mirror::Manifest::file(&fx.paths)).unwrap().enabled);
    // The removed copies are in the backup folder, not unlinked.
    let backups = backups_dir(&fx.paths).join("sessions");
    let moved = fs::read_dir(&backups).unwrap().map(|e| e.unwrap().path()).any(|stamp| stamp.join("team").join(format!("{S1}.json")).exists());
    assert!(moved);
}

#[test]
fn mirror_off_stays_off_on_next_sync() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &session(S1, 3));
    put_session(&team, U_TEAM, &session(S2, 1));
    let sys = Rc::new(FakeSystem::new(true));
    let a = fx.adapter(&sys);
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    session_mirror::mirror_off(&fx.paths, sys.as_ref()).unwrap();
    assert!(!has_session(&team, U_TEAM, S1));

    switch::activate(&fx.env(), &config, &a, "personal").unwrap();
    assert_eq!(a.mirror_summary().as_deref(), Some("session mirroring is off"));
    assert!(!has_session(&team, U_TEAM, S1) && !has_session(&fx.default(), U_PERSONAL, S2), "the next switch mirrors nothing");

    session_mirror::mirror_on(&fx.paths).unwrap();
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(has_session(&team, U_TEAM, S1) && has_session(&fx.default(), U_PERSONAL, S2));
}

#[test]
fn registering_the_default_folder_moves_its_mirror_records_so_mirror_off_restores_them() {
    let fx = Fx::new();
    fx.default_with_runtime(); // signed in as personal, not registered: the mirror calls it `default`
    put_session(&fx.default(), U_PERSONAL, &session(S1, 3));
    let team = fx.team_profile();
    put_session(&team, U_TEAM, &session(S2, 1));
    let mut config = Config::load(&fx.paths).unwrap();
    config.bind(SurfaceKind::ClaudeDesktop, Binding::parse("team")).unwrap();
    config.save(&fx.paths).unwrap();
    let sys = Rc::new(FakeSystem::new(true));
    let a = fx.adapter(&sys);
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(has_session(&team, U_TEAM, S1) && has_session(&fx.default(), U_PERSONAL, S2));
    let manifest = || session_mirror::Manifest::load(&session_mirror::Manifest::file(&fx.paths)).unwrap();
    assert_eq!(manifest().sessions[S1].origin, "default");

    assert!(adopt_default_folder(&fx.env(), sys.as_ref(), "personal").unwrap());
    let after = manifest();
    assert_eq!(after.sessions[S1].origin, "personal");
    assert!(after.sessions[S1].copies.contains_key("personal") && !after.sessions[S1].copies.contains_key("default"));
    assert!(after.profiles.contains_key("personal") && !after.profiles.contains_key("default"));

    session_mirror::mirror_off(&fx.paths, sys.as_ref()).unwrap();
    assert!(has_session(&fx.default(), U_PERSONAL, S1) && !has_session(&fx.default(), U_PERSONAL, S2));
    assert!(has_session(&team, U_TEAM, S2) && !has_session(&team, U_TEAM, S1), "the mirrored copy leaves the other profile");
}

#[test]
fn stale_switch_anyway_rechecks_busy_set() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &busy_session(S1));
    session_folder(&team, U_TEAM);

    // The user saw a different busy session in the offer: the one busy now is refused, nothing is quit.
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(10, MAIN);
    let a = fx.adapter(&sys).with_restart().with_force_if_only("title some-other-session");
    let err = switch::activate(&fx.env(), &config, &a, "team").unwrap_err().to_string();
    assert_eq!(session_mirror::busy_titles_in(&err).as_deref(), Some(&format!("title {S1}")[..]), "{err}");
    assert!(err.contains("changed since Switch anyway was offered"), "{err}");
    assert_eq!(*sys.quit_calls.borrow(), 0, "nothing is quit");
    assert!(sys.terminated.borrow().is_empty());

    // The same session, inside a longer offer, may be forced.
    let a = fx.adapter(&sys).with_restart().with_force_if_only(format!("title other, title {S1}"));
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(*sys.quit_calls.borrow() > 0);

    // A title that merely contains an offered one is not the same session.
    assert!(session_mirror::titles_within(&["a, b".to_string()], "x, a, b"));
    assert!(!session_mirror::titles_within(&["a".to_string()], "ab, c"));
    assert!(!session_mirror::titles_within(&["b".to_string()], "a, bc"));
}

#[test]
fn unreadable_sessions_of_a_running_profile_are_reported_not_fatal() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &session(S1, 1));
    // A second organization folder: the app's folder cannot be told apart.
    fs::create_dir_all(fx.default().join("claude-code-sessions").join(U_PERSONAL).join("org-two")).unwrap();
    session_folder(&team, U_TEAM);
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(10, MAIN);
    let a = fx.adapter(&sys).with_restart();
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    let warning = a.mirror_warning().unwrap();
    assert!(warning.contains("could not read sessions of Claude") && warning.contains("relying on Claude's own quit prompt"), "{warning}");

    // The Claude veto refusal carries the note after the parsed markers.
    let sys = vetoing_system();
    let a = fx.adapter(&sys).with_restart();
    let text = a.veto_refusal(&a.running().unwrap(), &fx.default());
    assert!(text.contains("Note: could not read sessions of Claude"), "{text}");
    assert_eq!(session_mirror::busy_titles_in(&text).as_deref(), Some("a session Claude reports as working"));
}

#[test]
fn busy_refusal_text_does_not_promise_a_menu_force_everywhere() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &busy_session(S1));
    session_folder(&team, U_TEAM);
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(10, MAIN);
    let a = fx.adapter(&sys).with_restart();
    let err = switch::activate(&fx.env(), &config, &a, "team").unwrap_err().to_string();
    assert!(err.contains("--force (CLI) or use Switch anyway in the menu where offered"), "{err}");
}

const AGENT: &str = "claude-code/2.1.50/abc123/claude.app/Contents/MacOS/claude --output-format stream-json";

#[test]
fn claude_code_agents_under_a_profile_are_found_and_terminal_claude_is_not() {
    let (fx, team, _config) = bound_fixture();
    let dirs = known_profile_dirs(&fx.paths);
    let procs = vec![
        ProcInfo { pid: 30, command: format!("{}/{AGENT}", fx.default().display()) },
        ProcInfo { pid: 31, command: format!("{}/{AGENT}", team.display()) },
        ProcInfo { pid: 40, command: "claude --resume".into() },
        ProcInfo { pid: 41, command: "/opt/homebrew/bin/claude".into() },
        ProcInfo { pid: 42, command: format!("{}/claude-code/2.1.50/claude", fx.default().display()) },
        ProcInfo { pid: 43, command: format!("/elsewhere/{AGENT}") },
    ];
    // Both profile folders are known; a path elsewhere, a plain `claude` and a non-agent file are not matched.
    assert_eq!(claude_code_pids(&procs, &dirs), vec![30, 31]);
    assert_eq!(claude_code_pids(&procs, &[fx.default()]), vec![30]);
}

#[test]
fn the_quit_waits_for_claude_code_agents_and_force_ends_them_after_the_app() {
    let (fx, team, config) = bound_fixture();
    session_folder(&team, U_TEAM);
    // Normal quit: the app leaves, its agent stays, so the switch times out naming the agent only.
    let sys = Rc::new(FakeSystem::new(true));
    sys.add(10, MAIN);
    sys.add(30, &format!("{}/{AGENT}", fx.default().display()));
    sys.add(40, "claude --resume");
    let a = fx.adapter(&sys).with_restart();
    let err = switch::activate(&fx.env(), &config, &a, "team").unwrap_err().to_string();
    assert!(err.contains("did not quit") && err.contains("30") && !err.contains("40"), "{err}");
    assert!(session_mirror::claude_alive(sys.as_ref(), &fx.paths), "an agent alone keeps the mirror from running");

    // Forced after a veto: the app first, then the agent, never the terminal claude.
    let mut fake = FakeSystem::new(true);
    fake.quit_vetoed = true;
    let sys = Rc::new(fake);
    sys.add(10, MAIN);
    sys.add(30, &format!("{}/{AGENT}", fx.default().display()));
    sys.add(40, "claude --resume");
    let a = fx.adapter(&sys).with_restart().with_force();
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert_eq!(*sys.terminated.borrow(), vec![10, 30]);
    assert!(sys.processes().unwrap().iter().any(|p| p.pid == 40));
    assert!(!session_mirror::claude_alive(sys.as_ref(), &fx.paths), "only the terminal claude is left");
}

#[test]
fn a_failed_reopen_after_a_partial_veto_is_reported() {
    let (fx, _team, config) = bound_fixture();
    let mut fake = FakeSystem::new(true);
    fake.quit_vetoed = true;
    fake.quit_one_per_request = true;
    fake.veto_after = 1;
    fake.open_fails = true;
    let sys = Rc::new(fake);
    sys.add(10, MAIN);
    sys.add(20, &format!("{MAIN} --user-data-dir={}", fx.default().display()));
    let a = fx.adapter(&sys).with_restart();
    let err = switch::activate(&fx.env(), &config, &a, "team").unwrap_err().to_string();
    assert!(err.contains("Nothing was quit") && err.contains("Could not reopen Claude on") && err.contains("open it yourself"), "{err}");
    assert!(session_mirror::busy_titles_in(&err).is_some());
}

#[test]
fn mirror_off_with_pending_deletion_completes() {
    let (fx, team, config) = bound_fixture();
    put_session(&fx.default(), U_PERSONAL, &session(S1, 3));
    put_session(&team, U_TEAM, &session(S2, 1));
    let sys = Rc::new(FakeSystem::new(true));
    let a = fx.adapter(&sys);
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert!(has_session(&team, U_TEAM, S1));
    // The session is deleted in its origin profile; the other copy is still waiting to be moved away.
    fs::remove_file(session_folder(&fx.default(), U_PERSONAL).join(format!("{S1}.json"))).unwrap();
    session_mirror::mirror_off(&fx.paths, sys.as_ref()).unwrap();
    assert!(!has_session(&team, U_TEAM, S1) && !has_session(&fx.default(), U_PERSONAL, S1));
    let backups = backups_dir(&fx.paths).join("sessions");
    let moved = fs::read_dir(&backups).unwrap().map(|e| e.unwrap().path()).any(|stamp| stamp.join("team").join(format!("{S1}.json")).exists());
    assert!(moved, "the surviving copy is in the backup folder");
}

// ---------------------------------------------------------------------------------------------
// A default folder that no account owns
// ---------------------------------------------------------------------------------------------

const U_STRANGER: &str = "b485aecf-cccc-4ccc-8ccc-333333333333";

/// The app's own folder holds an account that agent-switch does not know and is signed out. The managed
/// `team` profile is signed in and bound to Claude Desktop. Returns the team profile and the folder's stats.
fn unowned_default() -> (Fx, PathBuf, TreeStats) {
    let fx = Fx::new();
    fx.default_with_runtime();
    make_profile(&fx.default(), Some(U_STRANGER), None);
    fs::remove_file(fx.default().join("Cookies")).unwrap();
    let team = fx.team_profile();
    let mut config = Config::load(&fx.paths).unwrap();
    config.bind(SurfaceKind::ClaudeDesktop, Binding::parse("team")).unwrap();
    config.save(&fx.paths).unwrap();
    let before = tree_stats(&fx.default()).unwrap();
    (fx, team, before)
}

fn backup_count(fx: &Fx) -> usize {
    fs::read_dir(backups_dir(&fx.paths)).map(|d| d.count()).unwrap_or(0)
}

#[test]
fn an_unowned_default_folder_is_backed_up_parked_and_replaced_by_a_link_to_the_bound_profile() {
    let (fx, team, before) = unowned_default();
    let sys = FakeSystem::new(true);
    sys.add(1, MAIN);
    let parked = parked_default_dir(&fx.paths);

    let dry = enable_default_link(&fx.env(), &sys, &quick(), reask(), true).unwrap();
    assert!(!dry.changed && dry.target == team && dry.parked.as_ref() == Some(&parked));
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);
    assert!(*sys.quit_calls.borrow() == 0 && backup_count(&fx) == 0 && !parked.exists());

    let report = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    assert!(report.changed && report.target == team && report.parked.as_ref() == Some(&parked));
    assert!(*sys.quit_calls.borrow() >= 1, "Claude was quit first");
    let backup = report.backup.unwrap();
    assert!(backup.starts_with(backups_dir(&fx.paths)) && backup.file_name().unwrap().to_string_lossy().starts_with("claude-default-"));
    assert_eq!(tree_stats(&backup).unwrap(), before, "a verified backup exists");
    assert_eq!(tree_stats(&parked).unwrap(), before, "nothing was deleted: the real folder is parked whole");
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team.clone()));
    assert_eq!(profile_uuid(&fx.default()).unwrap().as_deref(), Some(U_TEAM), "a Dock launch now reaches the bound account");
    let reg = Registry::load(&fx.paths).unwrap();
    assert!(reg.link && reg.parked_default.as_ref() == Some(&parked));
    assert_eq!(reg.profiles.keys().collect::<Vec<_>>(), ["team"], "the parked folder is not a profile");
    assert!(!reg.profiles["team"].protected, "the bound profile is still an ordinary managed one");

    let again = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    assert!(!again.changed && again.notes.iter().any(|n| n.contains("already")));
    assert_eq!(backup_count(&fx), 1);
}

#[test]
fn disabling_puts_the_parked_folder_back_and_forgets_it() {
    let (fx, team, before) = unowned_default();
    let sys = FakeSystem::new(true);
    enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    let parked = parked_default_dir(&fx.paths);

    let dry = disable_default_link(&fx.env(), &sys, &quick(), reask(), true).unwrap();
    assert!(!dry.changed && dry.target == parked);
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team.clone()));

    let report = disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    assert!(report.changed);
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);
    assert_eq!(tree_stats(&fx.default()).unwrap(), before, "the original folder is back as it was");
    assert!(!parked.exists() && team.exists(), "the bound profile is not touched");
    let reg = Registry::load(&fx.paths).unwrap();
    assert!(!reg.link && reg.parked_default.is_none() && !reg.profiles.contains_key("default"));
    assert!(!disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap().changed);

    // It can be linked again afterwards (a backup name is per second, so clear the first one).
    fs::remove_dir_all(backups_dir(&fx.paths)).unwrap();
    assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap().changed);
}

#[test]
fn a_failure_after_the_move_puts_an_unowned_folder_back() {
    let (fx, _team, before) = unowned_default();
    let sys = FakeSystem::new(true);
    // Hold the registry lock so the last registry write fails after the folder was moved and linked.
    let _held = FlockGuard::lock(&fx.paths.locks_dir().join("claude-desktop.lock"), Duration::from_secs(1)).unwrap();
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("real folder is back"), "{err}");
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);
    assert_eq!(tree_stats(&fx.default()).unwrap(), before);
    assert!(!parked_default_dir(&fx.paths).exists());
    assert_eq!(backup_count(&fx), 1, "the backup stays, as evidence");
}

#[test]
fn an_unowned_folder_is_not_linked_when_claude_will_not_quit_or_the_parking_place_is_taken() {
    let (fx, _team, before) = unowned_default();
    let stubborn = FakeSystem::new(false);
    stubborn.add(1, MAIN);
    let err = enable_default_link(&fx.env(), &stubborn, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("did not quit"), "{err}");
    assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before));
    assert!(backup_count(&fx) == 0 && Registry::load(&fx.paths).unwrap().parked_default.is_none());

    fs::create_dir_all(parked_default_dir(&fx.paths)).unwrap();
    let err = enable_default_link(&fx.env(), &FakeSystem::new(true), &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("already exists"), "{err}");
    assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before));
    assert_eq!(backup_count(&fx), 0);
}

#[test]
fn an_unowned_folder_is_refused_before_anything_changes_without_a_bound_profile() {
    let (fx, team, before) = unowned_default();
    let sys = FakeSystem::new(true);
    let untouched = |why: &str| {
        assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before), "{why}");
        assert!(backup_count(&fx) == 0 && !parked_default_dir(&fx.paths).exists() && *sys.quit_calls.borrow() == 0, "{why}");
    };

    // Unmanaged and never active.
    let mut config = Config::load(&fx.paths).unwrap();
    config.bind(SurfaceKind::ClaudeDesktop, Binding::Unmanaged).unwrap();
    config.save(&fx.paths).unwrap();
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("not registered") && err.contains("no account bound"), "{err}");
    untouched("unmanaged");

    // Bound to an account that has no registered profile.
    config.bind(SurfaceKind::ClaudeDesktop, Binding::parse("personal")).unwrap();
    config.save(&fx.paths).unwrap();
    assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), true).unwrap_err().to_string().contains("no account bound"));
    untouched("no profile");

    // Bound profile signed in as someone else.
    make_profile(&team, Some(U_PERSONAL), Some(future()));
    config.bind(SurfaceKind::ClaudeDesktop, Binding::parse("team")).unwrap();
    config.save(&fx.paths).unwrap();
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("signed in as another account"), "{err}");
    untouched("wrong account");

    // A profile that was never signed in.
    make_profile(&team, None, None);
    assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), false).is_err());
    untouched("never signed in");
}

#[test]
fn an_unowned_folder_links_to_the_active_profile_when_the_bound_account_has_none() {
    let (fx, team, _) = unowned_default();
    let mut config = Config::load(&fx.paths).unwrap();
    config.bind(SurfaceKind::ClaudeDesktop, Binding::parse("personal")).unwrap();
    config.save(&fx.paths).unwrap();
    crate::state::State::update(&fx.paths, |s| s.set_active(SurfaceKind::ClaudeDesktop, Some("team".into()))).unwrap();
    let report = enable_default_link(&fx.env(), &FakeSystem::new(true), &quick(), reask(), false).unwrap();
    assert!(report.changed);
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team));
}

#[test]
fn a_recorded_link_over_a_real_folder_is_not_linked_again() {
    let (fx, _team, before) = unowned_default();
    Registry::update(&fx.paths, |r| {
        r.link = true;
        r.parked_default = Some(parked_default_dir(&fx.paths));
        Ok(())
    })
    .unwrap();
    let err = enable_default_link(&fx.env(), &FakeSystem::new(true), &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("real folder"), "{err}");
    assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before));
}

#[test]
fn disabling_refuses_when_the_parked_folder_is_missing() {
    let (fx, team, _) = unowned_default();
    let sys = FakeSystem::new(true);
    enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    fs::rename(parked_default_dir(&fx.paths), fx._home.path().join("moved-by-hand")).unwrap();
    let err = disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("missing"), "{err}");
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team), "the link is left alone");
    assert!(Registry::load(&fx.paths).unwrap().link);
}

#[test]
fn a_registry_without_a_parked_folder_reads_and_writes_as_before() {
    let fx = Fx::new();
    fs::create_dir_all(fx.root()).unwrap();
    fs::write(fx.root().join("profiles.json"), r#"{"version":1,"link":true,"profiles":{"a":{"dir":"/x","protected":true}}}"#).unwrap();
    let reg = Registry::load(&fx.paths).unwrap();
    assert!(reg.link && reg.parked_default.is_none());
    Registry::update(&fx.paths, |_| Ok(())).unwrap();
    assert!(!fs::read_to_string(fx.root().join("profiles.json")).unwrap().contains("parked_default"));
}

#[test]
fn a_switch_repoints_the_link_of_an_unowned_folder_and_status_names_the_linked_profile() {
    let (fx, team, _) = unowned_default();
    let personal = fx.root().join("personal");
    make_profile(&personal, Some(U_PERSONAL), Some(future()));
    fx.register("personal", &personal, false);
    let sys = Rc::new(FakeSystem::new(true));
    let a = fx.adapter(&sys);
    enable_default_link(&fx.env(), sys.as_ref(), &quick(), reask(), false).unwrap();
    let config = Config::load(&fx.paths).unwrap();

    // Not running: the identity is the linked profile's, and the note says so instead of "default folder".
    let id = a.current_identity(&fx.env()).unwrap().unwrap();
    assert_eq!((id.account_id.as_deref(), id.uuid.as_deref()), (Some("team"), Some(U_TEAM)));
    let note = id.note.unwrap();
    assert!(note.contains("links to the profile of `team`") && !note.contains("shows the default folder"), "{note}");

    assert!(a.stage(&fx.env(), &fx.account("personal")).is_ok());
    switch::activate(&fx.env(), &config, &a, "personal").unwrap();
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(personal.clone()));
    let id = a.current_identity(&fx.env()).unwrap().unwrap();
    assert_eq!(id.account_id.as_deref(), Some("personal"));
    assert!(id.note.unwrap().contains("links to the profile of `personal`"));
    switch::activate(&fx.env(), &config, &a, "team").unwrap();
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team));
    assert!(parked_default_dir(&fx.paths).is_dir(), "switching never touches the parked folder");

    // A Dock launch opens the default path with no profile argument: it resolves through the link.
    sys.add(5, MAIN);
    let id = a.current_identity(&fx.env()).unwrap().unwrap();
    assert_eq!(id.account_id.as_deref(), Some("team"));
    assert!(!id.note.unwrap_or_default().contains("differs from the binding"));

    // A real folder at the default path stops a switch before anything is quit.
    fs::remove_file(fx.default()).unwrap();
    fs::create_dir_all(fx.default()).unwrap();
    let a = fx.adapter(&sys).with_restart();
    assert!(a.stage(&fx.env(), &fx.account("personal")).unwrap_err().to_string().contains("real folder"));
    assert_eq!(*sys.quit_calls.borrow(), 0);
}

#[test]
fn the_mirror_counts_a_linked_default_once_and_keeps_the_parked_folders_sessions_in_the_sync() {
    let (fx, team, _) = unowned_default();
    put_session(&fx.default(), U_STRANGER, &session(S1, 3));
    put_session(&team, U_TEAM, &session(S2, 1));
    let sys = FakeSystem::new(true);
    enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    let parked = parked_default_dir(&fx.paths);

    let profiles = session_mirror::profiles(&fx.paths).unwrap();
    let ids: Vec<(&str, bool)> = profiles.iter().map(|p| (p.id.as_str(), p.is_default)).collect();
    assert_eq!(ids, [("team", true), ("default", false)], "the default path and the team profile are one folder");
    assert_eq!(profiles[1].dir, parked);

    session_mirror::sync(&fx.paths, || false).unwrap();
    assert!(has_session(&team, U_TEAM, S1), "the parked folder's session reaches the linked account");
    assert!(has_session(&parked, U_STRANGER, S2) && has_session(&parked, U_STRANGER, S1), "its own sessions stay");
    // The linked path is not mirrored onto itself: the team profile holds each record once.
    let count = |dir: &Path| fs::read_dir(session_folder(dir, U_TEAM)).unwrap().count();
    assert_eq!(count(&team), 2);

    // A later sync (a switch) is stable, and a new session in the linked profile reaches the parked one.
    let s3 = "local_33333333-0000-4000-8000-0000000000a3";
    put_session(&fx.default(), U_TEAM, &session(s3, 1));
    let again = session_mirror::sync(&fx.paths, || false).unwrap();
    assert!(again.notes.is_empty(), "{:?}", again.notes);
    assert!(has_session(&parked, U_STRANGER, s3));

    // After the link is off the folder is the default again and is still `default` in the manifest.
    disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    let ids: Vec<String> = session_mirror::profiles(&fx.paths).unwrap().into_iter().map(|p| p.id).collect();
    assert_eq!(ids, ["team", "default"]);
    let manifest = session_mirror::Manifest::load(&session_mirror::Manifest::file(&fx.paths)).unwrap();
    assert!(manifest.sessions[S1].copies.contains_key("default") && manifest.sessions[S1].copies.contains_key("team"));
}

#[test]
fn removing_the_linked_profile_is_refused_until_the_link_is_off() {
    let (fx, _team, _) = unowned_default();
    let personal = fx.root().join("personal");
    make_profile(&personal, Some(U_PERSONAL), Some(future()));
    fx.register("personal", &personal, false);
    let sys = FakeSystem::new(true);
    enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();

    let err = plan_remove(&fx.paths, &sys, "team").unwrap_err().to_string();
    assert!(err.contains(REFUSAL_LINK_POINTS) && err.contains("dangling") && err.contains("default-link disable"), "{err}");
    assert!(fx.root().join("team").exists(), "nothing was deleted");
    // A profile the link does not point at can go.
    assert!(matches!(plan_remove(&fx.paths, &sys, "personal"), Ok(Some(RemovePlan::Delete(_)))));

    disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    assert!(matches!(plan_remove(&fx.paths, &sys, "team"), Ok(Some(RemovePlan::Delete(_)))));
}

#[test]
fn doctor_warns_when_the_dock_opens_a_folder_that_is_not_the_bound_account() {
    let (fx, _team, _) = unowned_default();
    let details = || -> Vec<(Level, String)> { doctor_checks(&fx.env()).into_iter().map(|c| (c.level, c.detail)).collect() };

    let warn = details().into_iter().find(|(l, d)| *l == Level::Warn && d.contains("Dock or Spotlight")).expect("a warning");
    assert!(warn.1.contains("not a registered profile") && warn.1.contains("signed out") && warn.1.contains("`team`") && warn.1.contains("default-link enable"), "{}", warn.1);

    enable_default_link(&fx.env(), &FakeSystem::new(true), &quick(), reask(), false).unwrap();
    let now = details();
    assert!(!now.iter().any(|(_, d)| d.contains("Dock or Spotlight")), "{now:?}");
    let linked = now.iter().find(|(_, d)| d.contains("the default folder is a link to")).expect("link line");
    assert!(linked.0 == Level::Ok && linked.1.contains("parked at") && linked.1.contains("_original-default"), "{linked:?}");

    fs::rename(parked_default_dir(&fx.paths), fx._home.path().join("elsewhere")).unwrap();
    assert!(details().iter().any(|(l, d)| *l == Level::Warn && d.contains("parked original folder") && d.contains("missing")));
}

#[test]
fn doctor_stays_quiet_about_a_signed_in_registered_default_and_an_unbound_surface() {
    let (fx, _team, _) = bound_fixture(); // default = personal, registered and signed in; bound to personal
    assert!(!doctor_checks(&fx.env()).iter().any(|c| c.detail.contains("Dock or Spotlight")));

    let (fx, _team, _) = unowned_default();
    let mut config = Config::load(&fx.paths).unwrap();
    config.bind(SurfaceKind::ClaudeDesktop, Binding::Unmanaged).unwrap();
    config.save(&fx.paths).unwrap();
    assert!(!doctor_checks(&fx.env()).iter().any(|c| c.detail.contains("Dock or Spotlight")));
}

// ---------------------------------------------------------------------------------------------
// The link opens the bound account, whoever owns the default folder
// ---------------------------------------------------------------------------------------------

/// The app's own folder is the registered, signed-in profile of `personal`; Claude Desktop is bound to the
/// managed `team` profile. Returns the team profile and the folder's stats.
fn owned_by_personal_bound_to_team() -> (Fx, PathBuf, TreeStats) {
    let fx = Fx::new();
    let before = registered_default(&fx);
    let team = fx.team_profile();
    let mut config = Config::load(&fx.paths).unwrap();
    config.bind(SurfaceKind::ClaudeDesktop, Binding::parse("team")).unwrap();
    config.save(&fx.paths).unwrap();
    (fx, team, before)
}

fn set_active(fx: &Fx, id: &str) {
    crate::state::State::update(&fx.paths, |s| s.set_active(SurfaceKind::ClaudeDesktop, Some(id.into()))).unwrap();
}

#[test]
fn an_owned_default_folder_moves_to_its_owner_and_the_link_opens_the_bound_account() {
    let (fx, team, before) = owned_by_personal_bound_to_team();
    let sys = FakeSystem::new(true);
    let personal = fx.root().join("personal");
    assert_eq!(planned_link_account(&fx.paths), Some("team".to_string()), "the dialog can name the account before anything happens");

    let dry = enable_default_link(&fx.env(), &sys, &quick(), reask(), true).unwrap();
    assert!(!dry.changed && dry.target == team && dry.linked.as_deref() == Some("team") && dry.moved_to.as_ref() == Some(&personal));
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);

    let report = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    assert!(report.changed && report.target == team && report.linked.as_deref() == Some("team") && report.parked.is_none());
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team.clone()), "a Dock launch reaches the bound account, not the folder's owner");
    assert_eq!(profile_uuid(&fx.default()).unwrap().as_deref(), Some(U_TEAM));
    assert_eq!(tree_stats(&personal).unwrap(), before, "the owner's data moved whole and stays its protected profile");
    let reg = Registry::load(&fx.paths).unwrap();
    assert!(reg.link && reg.parked_default.is_none() && reg.profiles["personal"].protected && reg.profiles["personal"].dir == personal);

    let again = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    assert!(!again.changed && again.linked.as_deref() == Some("team") && again.notes.iter().any(|n| n.contains("already")));

    // Doctor names the account the link opens.
    let linked = doctor_checks(&fx.env()).into_iter().find(|c| c.detail.contains("the default folder is a link to")).unwrap();
    assert!(linked.level == Level::Ok && linked.detail.contains("the profile of `team`"), "{}", linked.detail);

    // Disabling puts the owner's folder back at the default path.
    assert!(disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap().changed);
    assert_eq!(tree_stats(&fx.default()).unwrap(), before);
    assert!(!personal.exists() && team.exists());
    let reg = Registry::load(&fx.paths).unwrap();
    assert!(!reg.link && reg.profiles["personal"].dir == fx.default());
}

#[test]
fn an_owned_default_folder_bound_to_its_owner_links_to_the_moved_folder() {
    let fx = Fx::new();
    let before = registered_default(&fx);
    let mut config = Config::load(&fx.paths).unwrap();
    config.bind(SurfaceKind::ClaudeDesktop, Binding::parse("personal")).unwrap();
    config.save(&fx.paths).unwrap();
    let report = enable_default_link(&fx.env(), &FakeSystem::new(true), &quick(), reask(), false).unwrap();
    let personal = fx.root().join("personal");
    assert!(report.changed && report.linked.as_deref() == Some("personal") && report.target == personal);
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(personal.clone()));
    assert_eq!(tree_stats(&personal).unwrap(), before);
}

#[test]
fn the_link_needs_a_signed_in_profile_and_falls_back_to_the_active_account() {
    let (fx, team, before) = owned_by_personal_bound_to_team();
    let sys = FakeSystem::new(true);
    let untouched = |why: &str| {
        assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before), "{why}");
        assert!(backup_count(&fx) == 0 && !fx.root().join("personal").exists() && *sys.quit_calls.borrow() == 0, "{why}");
        assert!(!Registry::load(&fx.paths).unwrap().link, "{why}");
    };

    // The bound profile is signed out and nothing else is active: refuse, and name the account to sign in.
    make_profile(&team, Some(U_TEAM), Some(past()));
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("`team`") && err.contains("signed out") && err.contains("sign in"), "{err}");
    untouched("expired cookie");
    assert_eq!(planned_link_account(&fx.paths), None);

    // No session cookie at all.
    fs::remove_file(team.join("Cookies")).unwrap();
    assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string().contains("`team`"));
    untouched("no cookie");

    // The active account is tried next. Here it owns the folder, so the link follows it.
    set_active(&fx, "personal");
    assert_eq!(planned_link_account(&fx.paths), Some("personal".to_string()));
    let report = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    let personal = fx.root().join("personal");
    assert!(report.changed && report.linked.as_deref() == Some("personal") && report.target == personal);
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(personal));
}

#[test]
fn an_unowned_folder_follows_the_active_account_when_the_bound_one_is_signed_out_and_refuses_when_none_is_signed_in() {
    let (fx, team, before) = unowned_default();
    let personal = fx.root().join("personal");
    make_profile(&personal, Some(U_PERSONAL), Some(future()));
    fx.register("personal", &personal, false);
    make_profile(&team, Some(U_TEAM), Some(past()));
    set_active(&fx, "personal");
    let sys = FakeSystem::new(true);

    // Both signed out: the first account named is the bound one.
    make_profile(&personal, Some(U_PERSONAL), Some(past()));
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("`team`") && err.contains("`personal`") && err.contains("profile of `team`"), "{err}");
    assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before));
    assert!(backup_count(&fx) == 0 && *sys.quit_calls.borrow() == 0);

    make_profile(&personal, Some(U_PERSONAL), Some(future()));
    let report = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    assert!(report.changed && report.linked.as_deref() == Some("personal") && report.target == personal);
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(personal));
}

#[test]
fn doctor_warns_when_the_dock_opens_the_folder_of_an_account_that_is_not_the_bound_one() {
    let (fx, _team, _) = owned_by_personal_bound_to_team();
    let details = || -> Vec<(Level, String)> { doctor_checks(&fx.env()).into_iter().map(|c| (c.level, c.detail)).collect() };
    let warn = details().into_iter().find(|(l, d)| *l == Level::Warn && d.contains("Dock or Spotlight")).expect("a warning");
    assert!(warn.1.contains("the profile of `personal`") && warn.1.contains("(`team`)") && warn.1.contains("default-link enable"), "{}", warn.1);

    enable_default_link(&fx.env(), &FakeSystem::new(true), &quick(), reask(), false).unwrap();
    assert!(!details().iter().any(|(_, d)| d.contains("Dock or Spotlight")), "{:?}", details());

    // An owner that is the bound account but signed out is told to sign in, not to link.
    let (fx, _team, _) = bound_fixture();
    make_profile(&fx.default(), Some(U_PERSONAL), Some(past()));
    let warn = doctor_checks(&fx.env()).into_iter().find(|c| c.detail.contains("Dock or Spotlight")).expect("a warning");
    assert!(warn.detail.contains("not signed in") && warn.detail.contains("sign in to `personal`"), "{}", warn.detail);
}

// ---------------------------------------------------------------------------------------------
// Claude reopened during the move, and the shared lock
// ---------------------------------------------------------------------------------------------

/// A machine where Claude starts once `when` says so, like a person clicking the Dock during the backup.
/// With `blind`, the process list cannot be read from then on.
struct Reopens<'a> {
    inner: FakeSystem,
    when: Box<dyn Fn() -> bool + 'a>,
    fired: std::cell::Cell<bool>,
    blind: bool,
}

impl<'a> Reopens<'a> {
    fn new(when: impl Fn() -> bool + 'a) -> Self {
        Reopens { inner: FakeSystem::new(true), when: Box::new(when), fired: std::cell::Cell::new(false), blind: false }
    }
}

impl System for Reopens<'_> {
    fn processes(&self) -> Result<Vec<ProcInfo>> {
        if !self.fired.get() && (self.when)() {
            self.fired.set(true);
            self.inner.add(77, MAIN);
            if self.blind {
                return Err(Error::Invalid("ps failed".into()));
            }
        }
        self.inner.processes()
    }
    fn env_var(&self, pid: u32, key: &str) -> Result<Option<String>> {
        self.inner.env_var(pid, key)
    }
    fn request_quit(&self, target: &macos_apps::AppTarget) -> Result<macos_apps::QuitReply> {
        self.inner.request_quit(target)
    }
    fn open(&self, target: &macos_apps::AppTarget) -> Result<()> {
        self.inner.open(target)
    }
    fn open_new_with_args(&self, target: &macos_apps::AppTarget, args: &[String]) -> Result<()> {
        self.inner.open_new_with_args(target, args)
    }
    fn terminate(&self, pid: u32) -> Result<()> {
        self.inner.terminate(pid)
    }
}

#[test]
fn a_claude_opened_during_the_backup_stops_the_move_before_anything_is_renamed() {
    let (fx, team, before) = owned_by_personal_bound_to_team();
    let sys = Reopens::new(|| backup_count(&fx) > 0);
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("opened again while the folder was backed up") && err.contains("77") && err.contains("Nothing was moved"), "{err}");
    assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before));
    assert!(!fx.root().join("personal").exists() && team.exists() && !Registry::load(&fx.paths).unwrap().link);

    // Once Claude is closed again the same command goes through.
    fs::remove_dir_all(backups_dir(&fx.paths)).unwrap();
    assert!(enable_default_link(&fx.env(), &FakeSystem::new(true), &quick(), reask(), false).unwrap().changed);
}

#[test]
fn a_claude_opened_just_after_the_link_swap_puts_the_real_folder_back() {
    let (fx, team, before) = owned_by_personal_bound_to_team();
    let default = fx.default();
    let sys = Reopens::new(|| link_state(&default).is_ok_and(|s| matches!(s, LinkState::Symlink(_))));
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("opened again while the folder was moved") && err.contains("real folder is back"), "{err}");
    assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before));
    assert!(!fx.root().join("personal").exists() && team.exists());
    let reg = Registry::load(&fx.paths).unwrap();
    assert!(!reg.link && reg.profiles["personal"].dir == fx.default());
}

#[test]
fn an_unreadable_process_list_after_the_swap_counts_as_a_running_claude() {
    let (fx, _team, before) = owned_by_personal_bound_to_team();
    let default = fx.default();
    let mut sys = Reopens::new(|| link_state(&default).is_ok_and(|s| matches!(s, LinkState::Symlink(_))));
    sys.blind = true;
    let err = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string();
    assert!(err.contains("process list could not be read") && err.contains("real folder is back"), "{err}");
    assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before));
}

#[test]
fn enable_and_disable_hold_the_session_mirror_lock_and_a_dry_run_does_not_need_it() {
    let (fx, team, before) = owned_by_personal_bound_to_team();
    let sys = FakeSystem::new(true);
    let held = session_mirror::lock(&fx.paths).unwrap();
    assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), false).is_err());
    assert!(disable_default_link(&fx.env(), &sys, &quick(), reask(), false).is_err());
    assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), true).is_ok(), "a dry run writes nothing");
    assert_eq!((link_state(&fx.default()).unwrap(), tree_stats(&fx.default()).unwrap()), (LinkState::Real, before));
    assert!(backup_count(&fx) == 0 && !Registry::load(&fx.paths).unwrap().link);
    drop(held);

    enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    // While a mirror run holds the lock, the link cannot be taken apart either.
    let held = session_mirror::lock(&fx.paths).unwrap();
    assert!(disable_default_link(&fx.env(), &sys, &quick(), reask(), false).is_err());
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team));
    drop(held);
    assert!(disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap().changed);
}

// ---------------------------------------------------------------------------------------------
// A registry that an older build rewrote
// ---------------------------------------------------------------------------------------------

#[test]
fn a_lost_parked_record_is_found_again_by_the_usual_parking_place() {
    let (fx, team, before) = unowned_default();
    let sys = FakeSystem::new(true);
    enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
    let parked = parked_default_dir(&fx.paths);
    // An older agent-switch saves the registry without the field it does not know.
    Registry::update(&fx.paths, |r| {
        r.parked_default = None;
        Ok(())
    })
    .unwrap();
    assert!(!fs::read_to_string(fx.root().join("profiles.json")).unwrap().contains("parked_default"));
    let reg = Registry::load(&fx.paths).unwrap();
    assert_eq!(reg.parked(&fx.paths), Some(parked.clone()));
    assert_eq!(Registry { link: false, ..reg }.parked(&fx.paths), None, "with the link off a leftover folder is not claimed");

    // The mirror still syncs it and doctor says what it found.
    let ids: Vec<(String, PathBuf)> = session_mirror::profiles(&fx.paths).unwrap().into_iter().map(|p| (p.id, p.dir)).collect();
    assert!(ids.contains(&("default".to_string(), parked.clone())), "{ids:?}");
    let line = doctor_checks(&fx.env()).into_iter().find(|c| c.detail.contains("the default folder is a link to")).unwrap();
    assert!(line.detail.contains("parked at") && line.detail.contains("record was lost"), "{}", line.detail);

    let dry = disable_default_link(&fx.env(), &sys, &quick(), reask(), true).unwrap();
    assert!(!dry.changed && dry.target == parked);
    assert!(disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap().changed);
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);
    assert_eq!(tree_stats(&fx.default()).unwrap(), before, "the original folder is back whole");
    assert!(!parked.exists() && team.exists());
    let reg = Registry::load(&fx.paths).unwrap();
    assert!(!reg.link && reg.parked_default.is_none());
}

// ---------------------------------------------------------------------------------------------
// A crash between the move and the registry write
// ---------------------------------------------------------------------------------------------

/// `enable` moved the unowned default folder to the parking place and stopped there: with `linked` it had
/// also made the link. The registry is as it was.
fn crashed_unowned(linked: bool) -> (Fx, PathBuf, TreeStats) {
    let (fx, team, before) = unowned_default();
    fs::create_dir_all(fx.root()).unwrap();
    fs::rename(fx.default(), parked_default_dir(&fx.paths)).unwrap();
    if linked {
        std::os::unix::fs::symlink(&team, fx.default()).unwrap();
    }
    (fx, team, before)
}

/// The same for the folder of `personal`, which moves to its managed folder.
fn crashed_owned(linked: bool) -> (Fx, PathBuf, TreeStats) {
    let (fx, team, before) = owned_by_personal_bound_to_team();
    fs::rename(fx.default(), fx.root().join("personal")).unwrap();
    if linked {
        std::os::unix::fs::symlink(&team, fx.default()).unwrap();
    }
    (fx, team, before)
}

#[test]
fn enable_finishes_a_move_that_stopped_before_the_registry_was_saved() {
    for linked in [false, true] {
        let (fx, team, before) = crashed_unowned(linked);
        let parked = parked_default_dir(&fx.paths);
        let sys = FakeSystem::new(true);

        let dry = enable_default_link(&fx.env(), &sys, &quick(), reask(), true).unwrap();
        assert!(!dry.changed && dry.target == team && dry.notes.iter().any(|n| n.contains("earlier enable")), "linked={linked}");
        assert!(!Registry::load(&fx.paths).unwrap().link);

        let report = enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
        assert!(report.changed && report.linked.as_deref() == Some("team") && report.parked.as_ref() == Some(&parked), "linked={linked}");
        assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team.clone()));
        assert_eq!(tree_stats(&parked).unwrap(), before, "nothing was copied or lost");
        let reg = Registry::load(&fx.paths).unwrap();
        assert!(reg.link && reg.parked_default.as_ref() == Some(&parked));
        assert_eq!(backup_count(&fx), 0, "the move was already backed up before the stop");
        assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap().notes.iter().any(|n| n.contains("already")));
    }
}

#[test]
fn enable_finishes_an_interrupted_move_of_an_owned_folder_and_opens_the_bound_account() {
    for linked in [false, true] {
        let (fx, team, before) = crashed_owned(linked);
        let personal = fx.root().join("personal");
        let report = enable_default_link(&fx.env(), &FakeSystem::new(true), &quick(), reask(), false).unwrap();
        assert!(report.changed && report.linked.as_deref() == Some("team"), "linked={linked}");
        assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team.clone()));
        assert_eq!(tree_stats(&personal).unwrap(), before);
        let reg = Registry::load(&fx.paths).unwrap();
        assert!(reg.link && reg.profiles["personal"].protected && reg.profiles["personal"].dir == personal);
    }
}

#[test]
fn disable_reverses_a_move_that_stopped_before_the_registry_was_saved() {
    for owned in [false, true] {
        for linked in [false, true] {
            let (fx, team, before) = if owned { crashed_owned(linked) } else { crashed_unowned(linked) };
            let sys = FakeSystem::new(true);
            let dry = disable_default_link(&fx.env(), &sys, &quick(), reask(), true).unwrap();
            assert!(!dry.changed && dry.notes.iter().any(|n| n.contains("moving it back")), "owned={owned} linked={linked}");
            assert_eq!(link_state(&fx.default()).unwrap(), if linked { LinkState::Symlink(team.clone()) } else { LinkState::Missing });

            let report = disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap();
            assert!(report.changed, "owned={owned} linked={linked}");
            assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Real);
            assert_eq!(tree_stats(&fx.default()).unwrap(), before, "owned={owned} linked={linked}");
            assert!(!parked_default_dir(&fx.paths).exists() && !fx.root().join("personal").exists() && team.exists());
            let reg = Registry::load(&fx.paths).unwrap();
            assert!(!reg.link && reg.parked_default.is_none());
            assert!(!disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap().changed);
            // The folder is whole again, so the link can be enabled again from scratch.
            fs::remove_dir_all(backups_dir(&fx.paths)).ok();
            assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap().changed, "owned={owned} linked={linked}");
        }
    }
}

#[test]
fn a_recovery_waits_for_claude_and_never_touches_a_link_it_did_not_make() {
    let (fx, team, before) = crashed_unowned(true);
    let parked = parked_default_dir(&fx.paths);
    let stubborn = FakeSystem::new(false);
    stubborn.add(1, MAIN);
    assert!(enable_default_link(&fx.env(), &stubborn, &quick(), reask(), false).unwrap_err().to_string().contains("did not quit"));
    assert!(disable_default_link(&fx.env(), &stubborn, &quick(), reask(), false).unwrap_err().to_string().contains("did not quit"));
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(team));
    assert_eq!(tree_stats(&parked).unwrap(), before);
    assert!(!Registry::load(&fx.paths).unwrap().link);

    // A link to a folder that no profile owns is somebody else's, even with a folder at the parking place.
    let elsewhere = fx._home.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::remove_file(fx.default()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, fx.default()).unwrap();
    let sys = FakeSystem::new(true);
    assert!(enable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string().contains("did not create"));
    assert!(disable_default_link(&fx.env(), &sys, &quick(), reask(), false).unwrap_err().to_string().contains("did not create"));
    assert_eq!(link_state(&fx.default()).unwrap(), LinkState::Symlink(elsewhere));
    assert_eq!(tree_stats(&parked).unwrap(), before);
}
