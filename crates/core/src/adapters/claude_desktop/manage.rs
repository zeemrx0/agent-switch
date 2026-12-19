//! Creating, registering, linking and removing Claude Desktop profiles.
//!
//! The app's own folder (`~/Library/Application Support/Claude`) holds the personal account's data. No
//! function here deletes or rewrites it. Registering it records its path (protected); the optional link
//! step backs it up first, verifies the backup, moves it into the managed folder and leaves a symlink.

use std::time::{Duration, Instant};

use super::*;
use crate::apfs_clone::{clone_runtime, clone_tree_verified, same_filesystem, tree_stats, RuntimeReport, TreeStats};
use crate::config::{Binding, Provider};
use crate::macos_apps::ProcInfo;
use crate::state::State;

// ---------------------------------------------------------------------------------------------
// add
// ---------------------------------------------------------------------------------------------

pub struct AddRequest<'a> {
    pub account: &'a str,
    /// Register this existing profile folder instead of creating a new one.
    pub from_profile: Option<&'a Path>,
    pub dry_run: bool,
}

#[derive(Debug)]
pub struct AddReport {
    pub account_id: String,
    pub dir: PathBuf,
    pub dry_run: bool,
    pub already_registered: bool,
    /// The folder was registered where it is (the app's own profile), not copied.
    pub in_place: bool,
    pub cloned_from: Option<PathBuf>,
    pub clone_stats: Option<TreeStats>,
    pub config_copied: bool,
    /// `server.KEY` names from the copied MCP config. Values are never read out.
    pub mcp_env_keys: Vec<String>,
    pub runtime: Option<RuntimeReport>,
    pub notes: Vec<String>,
    /// Claude was opened on the new profile and waits for a sign-in.
    pub opened_for_sign_in: bool,
    /// The app's own folder holds another account's sessions, so it was registered in place for that
    /// account first (or, in a dry run, would be). Later switches then mirror the sessions between the two.
    pub default_registered_for: Option<String>,
    pub session: Option<Session>,
}

/// The claude account that the app's own folder is signed in as, when neither the folder nor the account
/// has a registered profile. Such a folder holds that account's local sessions and can be registered in
/// place for it without any sign-in.
pub fn unregistered_default_owner<'a>(paths: &Paths, config: &'a Config, registry: &Registry) -> Option<&'a Account> {
    let default = default_profile(paths);
    if registry.entry_for_dir(&default).is_some() {
        return None;
    }
    let uuid = profile_uuid(&default).ok().flatten()?;
    config
        .accounts
        .iter()
        .find(|a| a.provider == Provider::Claude && a.uuid.as_deref() == Some(uuid.as_str()))
        .filter(|a| !registry.profiles.contains_key(&a.id))
}

/// Register the app's own folder in place for `id` when it is signed in as that account and nothing else
/// owns it yet (see `unregistered_default_owner`). Returns whether it did. This is what lets "Use for
/// Desktop" work on an account that signed in to Desktop before agent-switch.
pub fn adopt_default_folder(env: &Env, sys: &dyn System, id: &str) -> Result<bool> {
    let config = Config::load(env.paths)?;
    let registry = Registry::load(env.paths)?;
    if unregistered_default_owner(env.paths, &config, &registry).is_none_or(|a| a.id != id) {
        return Ok(false);
    }
    let default = default_profile(env.paths);
    add_profile(env, sys, &AddRequest { account: id, from_profile: Some(&default), dry_run: false })?;
    Ok(true)
}

fn running_error(sys: &dyn System, paths: &Paths) -> Result<Option<Error>> {
    let procs = sys.processes()?;
    let pids = bundle_pids(&procs, &CLAUDE);
    if pids.is_empty() {
        return Ok(None);
    }
    let running = instances(&procs, &CLAUDE);
    let who = if running.is_empty() { format!("pids {}", join_pids(&pids)) } else { running_summary(&running, &default_profile(paths)) };
    Ok(Some(Error::Invalid(format!(
        "Claude is running ({who}). Quit every instance first: the sign-in link is handed to a running copy, and a profile cannot be cloned while it is open"
    ))))
}

/// Names of the `env` variables of each MCP server in a `claude_desktop_config.json`.
pub fn mcp_env_keys(bytes: &[u8]) -> Vec<String> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else { return Vec::new() };
    let Some(servers) = value.get("mcpServers").and_then(|v| v.as_object()) else { return Vec::new() };
    servers
        .iter()
        .flat_map(|(name, server)| {
            server
                .get("env")
                .and_then(|e| e.as_object())
                .into_iter()
                .flat_map(move |env| env.keys().map(move |k| format!("{name}.{k}")))
        })
        .collect()
}

/// Copy the MCP servers and preferences as they are, at mode 0600 (it can hold server credentials).
fn copy_desktop_config(from_profile: &Path, to_profile: &Path) -> Result<Option<Vec<String>>> {
    let src = from_profile.join("claude_desktop_config.json");
    let bytes = match fs::read(&src) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io(format!("read {}", src.display()), e)),
    };
    safe_write(&to_profile.join("claude_desktop_config.json"), &bytes, &WriteOpts::secret())?;
    Ok(Some(mcp_env_keys(&bytes)))
}

pub(super) fn register(paths: &Paths, id: &str, entry: ProfileEntry) -> Result<()> {
    let config = Config::load(paths)?;
    Registry::update(paths, |r| {
        // A protected entry whose account is gone is what an interrupted release leaves behind. It owns
        // nothing, so it must not block the folder from being registered again.
        let orphan = r.entry_for_dir(&entry.dir).filter(|(other, e)| *other != id && e.protected && config.account(other).is_none()).map(|(other, _)| other.clone());
        if let Some(orphan) = orphan {
            r.profiles.remove(&orphan);
        }
        if let Some((other, _)) = r.entry_for_dir(&entry.dir) {
            if other != id {
                return Err(Error::Invalid(format!("the folder {} is already the profile of `{other}`", entry.dir.display())));
            }
        }
        r.profiles.insert(id.to_string(), entry);
        Ok(())
    })?;
    Config::update(paths, |config| {
        if config.surfaces.get(SurfaceKind::ClaudeDesktop) == &Binding::Unmanaged
            && config
                .account(id)
                .is_some_and(|a| a.provider == Provider::Claude)
        {
            config.bind(SurfaceKind::ClaudeDesktop, Binding::Account(id.to_string()))?;
        }
        Ok(())
    })
}

/// Create or register the Claude Desktop profile of `req.account`. Idempotent: an account that already has
/// a profile is reported, never touched, and a protected profile is never replaced.
pub fn add_profile(env: &Env, sys: &dyn System, req: &AddRequest) -> Result<AddReport> {
    let config = Config::load(env.paths)?;
    let account = config.account(req.account).ok_or_else(|| Error::NotFound(format!("account `{}`", req.account)))?;
    if account.provider != Provider::Claude {
        return Err(Error::Invalid(format!("`{}` is a {} account; Claude Desktop needs a claude account", account.id, account.provider)));
    }
    let default = default_profile(env.paths);
    let mut report = AddReport {
        account_id: account.id.clone(),
        dir: PathBuf::new(),
        dry_run: req.dry_run,
        already_registered: false,
        in_place: false,
        cloned_from: None,
        clone_stats: None,
        config_copied: false,
        mcp_env_keys: Vec::new(),
        runtime: None,
        notes: Vec::new(),
        opened_for_sign_in: false,
        default_registered_for: None,
        session: None,
    };

    let registry = Registry::load(env.paths)?;
    if let Some(entry) = registry.profiles.get(&account.id) {
        let same_request = req.from_profile.is_none_or(|src| same_dir(src, &entry.dir) || entry.from.as_deref().is_some_and(|f| same_dir(f, src)));
        if !same_request {
            return Err(Error::Invalid(format!(
                "`{}` already has the profile {}{}; agent-switch does not replace it",
                account.id,
                entry.dir.display(),
                if entry.protected { " (protected: original Claude data)" } else { "" }
            )));
        }
        report.already_registered = true;
        report.dir = entry.dir.clone();
        report.session = check_profile(account, &entry.dir).ok();
        return Ok(report);
    }

    match req.from_profile {
        Some(src) if same_dir(src, &default) => register_in_place(env, account, &default, req.dry_run, &mut report)?,
        Some(src) => clone_existing(env, sys, account, src, req.dry_run, &mut report)?,
        None => create_new(env, sys, &config, account, &default, req.dry_run, &mut report)?,
    }
    Ok(report)
}

/// The app's own profile: record where it is. Nothing is copied, moved or rewritten.
fn register_in_place(env: &Env, account: &Account, default: &Path, dry_run: bool, report: &mut AddReport) -> Result<()> {
    let dir = canon(default);
    report.session = Some(check_profile(account, &dir)?);
    report.dir = dir.clone();
    report.in_place = true;
    if !dry_run {
        register_default(env.paths, &account.id, dir)?;
    }
    Ok(())
}

/// Record the app's own folder as the protected profile of `id`. The session mirror knew the folder as
/// `default` until now, so its records move to `id`; without that, `mirror_off` would not find the sessions
/// whose origin is this folder.
fn register_default(paths: &Paths, id: &str, dir: PathBuf) -> Result<()> {
    register(paths, id, ProfileEntry { dir, protected: true, from: None })?;
    session_mirror::rename_profile(paths, "default", id)
        .map_err(|e| Error::Invalid(format!("`{id}` was registered, but its session-mirror record could not be renamed from `default`: {e}")))
}

/// A profile that is already signed in elsewhere (for example `~/.agent-switch/tmp/desktop-b`): clone the
/// whole folder into the managed location. The original is left in place.
fn clone_existing(env: &Env, sys: &dyn System, account: &Account, src: &Path, dry_run: bool, report: &mut AddReport) -> Result<()> {
    let src = canon(src);
    report.session = Some(check_profile(account, &src)?);
    let target = profiles_root(env.paths).join(&account.id);
    if fs::symlink_metadata(&target).is_ok() {
        return Err(Error::Invalid(format!("{} already exists but is not registered; move it away first", target.display())));
    }
    if !same_filesystem(&src, &target)? {
        return Err(Error::Invalid(format!(
            "{} and the managed folder are on different disks; a clone would be a full copy. Move the profile onto the same disk first",
            src.display()
        )));
    }
    report.dir = target.clone();
    report.cloned_from = Some(src.clone());
    if let Some(e) = running_error(sys, env.paths)? {
        if dry_run {
            report.notes.push(format!("would refuse: {e}"));
            return Ok(());
        }
        return Err(e);
    }
    if dry_run {
        report.clone_stats = Some(tree_stats(&src)?);
        return Ok(());
    }
    ensure_private_dir(&profiles_root(env.paths))?;
    report.clone_stats = Some(clone_tree_verified(&src, &target)?);
    if let Err(e) = register(env.paths, &account.id, ProfileEntry { dir: target.clone(), protected: false, from: Some(src) }) {
        let _ = fs::remove_dir_all(&target); // we created it a moment ago
        return Err(e);
    }
    Ok(())
}

/// A fresh profile: private folder, the MCP config copied as is, the runtime cloned, then Claude opened on it
/// for the sign-in.
fn create_new(env: &Env, sys: &dyn System, config: &Config, account: &Account, default: &Path, dry_run: bool, report: &mut AddReport) -> Result<()> {
    if account.uuid.is_some() && profile_uuid(default).ok().flatten() == account.uuid {
        return Err(Error::Invalid(format!(
            "the app's own profile {} already holds `{}`; register it instead: \
             `agent-switch add claude-desktop {} --from-profile \"{}\"`",
            default.display(),
            account.id,
            account.id,
            default.display()
        )));
    }
    let target = profiles_root(env.paths).join(&account.id);
    if fs::symlink_metadata(&target).is_ok() {
        return Err(Error::Invalid(format!("{} already exists but is not registered; move it away first", target.display())));
    }
    report.dir = target.clone();
    if let Some(e) = running_error(sys, env.paths)? {
        if dry_run {
            report.notes.push(format!("would refuse: {e}"));
        } else {
            return Err(e);
        }
    }
    // The app's own folder may hold another account's sessions. Register it for that account first, so the
    // switches between the two accounts mirror them.
    if let Some(owner) = unregistered_default_owner(env.paths, config, &Registry::load(env.paths)?) {
        report.default_registered_for = Some(owner.id.clone());
        if !dry_run {
            register_default(env.paths, &owner.id, canon(default))?;
        }
    }
    if dry_run {
        report.notes.push("would create the profile, copy claude_desktop_config.json, clone the runtime, then open Claude to sign in".into());
        return Ok(());
    }

    ensure_private_dir(&target)?;
    let source = canon(default);
    let built = (|| -> Result<()> {
        if let Some(keys) = copy_desktop_config(&source, &target)? {
            report.config_copied = true;
            report.mcp_env_keys = keys;
        }
        match clone_runtime(&source, &target) {
            Ok(r) => report.runtime = Some(r),
            // A runtime on another disk is not worth a full copy; the app downloads its own.
            Err(e @ Error::Invalid(_)) => report.notes.push(e.to_string()),
            Err(e) => return Err(e),
        }
        // Claude is about to run on a profile that is not the bound one, on purpose. The self-check must
        // not take that for drift and quit it, so the marker goes down before the app opens.
        begin_sign_in(env.paths, &account.id, &target)?;
        register(env.paths, &account.id, ProfileEntry { dir: target.clone(), protected: false, from: None })
    })();
    if let Err(e) = built {
        let _ = end_sign_in(env.paths);
        let _ = fs::remove_dir_all(&target); // created above, holds nothing of the user's
        return Err(e);
    }
    if let Err(e) = open_profile(sys, &target) {
        let _ = end_sign_in(env.paths);
        return Err(e);
    }
    report.opened_for_sign_in = true;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// the sign-in marker
// ---------------------------------------------------------------------------------------------

const SIGN_IN_MARKER: &str = "sign-in-in-progress.json";
/// How long a marker counts. `add` waits at most 10 minutes for the sign-in, so an older marker belongs to
/// a command that was killed before it could clear it.
pub const SIGN_IN_MARKER_TTL_S: u64 = 15 * 60;

/// "Claude is open on a new profile and its owner is signing in": written by `add_profile` before it opens
/// the app and cleared when the wait fails. When the sign-in is confirmed, `finish_sign_in` keeps the marker
/// as "signed in, not bound yet": the instance on the new profile is left alone until the user binds an
/// account to Claude Desktop (`end_sign_in`, called by every bind and switch of it) or that instance exits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInMarker {
    pub account: String,
    pub dir: PathBuf,
    pub since: u64,
    /// The sign-in is confirmed. There is no time limit from here on.
    #[serde(default)]
    pub signed_in: bool,
}

fn sign_in_file(paths: &Paths) -> PathBuf {
    profiles_root(paths).join(SIGN_IN_MARKER)
}

pub(crate) fn begin_sign_in(paths: &Paths, account: &str, dir: &Path) -> Result<()> {
    ensure_private_dir(&profiles_root(paths))?;
    let marker = SignInMarker { account: account.to_string(), dir: dir.to_path_buf(), since: now_secs(), signed_in: false };
    let text = serde_json::to_string(&marker).map_err(|e| Error::Config(e.to_string()))?;
    safe_write(&sign_in_file(paths), text.as_bytes(), &WriteOpts::secret())
}

/// Forget the sign-in marker. Nothing is wrong when there is none.
pub fn end_sign_in(paths: &Paths) -> Result<()> {
    match fs::remove_file(sign_in_file(paths)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io("clear the sign-in marker", e)),
    }
}

fn read_sign_in_marker(paths: &Paths) -> Option<SignInMarker> {
    let text = fs::read_to_string(sign_in_file(paths)).ok()?;
    serde_json::from_str(&text).ok()
}

/// The sign-in that is under way at `now`: the marker, unless the sign-in is confirmed already, the marker is
/// older than `SIGN_IN_MARKER_TTL_S`, or it cannot be read.
pub fn sign_in_in_progress(paths: &Paths, now: u64) -> Option<SignInMarker> {
    read_sign_in_marker(paths).filter(|m| !m.signed_in && now < m.since.saturating_add(SIGN_IN_MARKER_TTL_S))
}

/// The sign-in was confirmed: keep the marker as "signed in, not bound yet". Nothing is wrong when there is
/// no marker.
pub fn finish_sign_in(paths: &Paths) -> Result<()> {
    let Some(mut marker) = read_sign_in_marker(paths) else { return Ok(()) };
    marker.signed_in = true;
    let text = serde_json::to_string(&marker).map_err(|e| Error::Config(e.to_string()))?;
    safe_write(&sign_in_file(paths), text.as_bytes(), &WriteOpts::secret())
}

/// The profile whose first sign-in is confirmed and that no account is bound to yet, if the marker says so.
pub fn signed_in_unbound(paths: &Paths) -> Option<SignInMarker> {
    read_sign_in_marker(paths).filter(|m| m.signed_in)
}

// ---------------------------------------------------------------------------------------------
// the opt-out of the default-folder link
// ---------------------------------------------------------------------------------------------

/// Next to `codex-shim-declined`, outside the profiles folder, where an account id could collide with it.
pub(crate) fn link_declined_file(paths: &Paths) -> PathBuf {
    paths.support_dir().join("claude-default-link-declined")
}

/// Whether the user turned the default-folder link off on purpose (`default-link disable`) and has not
/// asked for it since. The self-check leaves the folder alone while this holds.
pub fn link_declined(paths: &Paths) -> bool {
    link_declined_file(paths).exists()
}

fn set_link_declined(paths: &Paths) -> Result<()> {
    ensure_private_dir(&paths.support_dir())?;
    safe_write(&link_declined_file(paths), b"the default-folder link was turned off on purpose; agent-switch makes it again only on request\n", &WriteOpts::secret())
}

/// Forget the opt-out: the user asked for the link again.
pub fn clear_link_declined(paths: &Paths) -> Result<()> {
    match fs::remove_file(link_declined_file(paths)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io("clear the link opt-out", e)),
    }
}

// ---------------------------------------------------------------------------------------------
// backups made by the self-check
// ---------------------------------------------------------------------------------------------

const DEFAULT_BACKUP_PREFIX: &str = "claude-default-";
const AUTO_BACKUPS_FILE: &str = "auto-default-backups.json";

/// Every `backups/claude-default-<stamp>` folder, oldest first (the stamp sorts by date).
pub fn default_backups(paths: &Paths) -> Vec<PathBuf> {
    let Ok(read) = fs::read_dir(backups_dir(paths)) else { return Vec::new() };
    let mut found: Vec<PathBuf> = read
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(DEFAULT_BACKUP_PREFIX) && e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

fn load_auto_backups(paths: &Paths) -> Vec<String> {
    fs::read_to_string(backups_dir(paths).join(AUTO_BACKUPS_FILE)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_auto_backups(paths: &Paths, names: &[String]) -> Result<()> {
    ensure_private_dir(&backups_dir(paths))?;
    let text = serde_json::to_string(names).map_err(|e| Error::Config(e.to_string()))?;
    safe_write(&backups_dir(paths).join(AUTO_BACKUPS_FILE), text.as_bytes(), &WriteOpts::secret())
}

/// Remember backup folders that an automatic `enable` made, so only those can be pruned later. A backup
/// the user made with `default-link enable` is never in this list.
pub fn record_auto_backups(paths: &Paths, made: &[PathBuf]) -> Result<()> {
    if made.is_empty() {
        return Ok(());
    }
    let mut names = load_auto_backups(paths);
    for dir in made {
        if let Some(name) = dir.file_name().map(|n| n.to_string_lossy().into_owned()) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    save_auto_backups(paths, &names)
}

/// Delete the oldest automatic backups, keeping the newest `keep`. Only folders in the automatic list, named
/// `claude-default-*` and directly inside `backups/`, are candidates, and never one that is a registered
/// profile or the parked original. Returns what was deleted.
pub fn prune_auto_backups(paths: &Paths, keep: usize) -> Result<Vec<PathBuf>> {
    let names = load_auto_backups(paths);
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let registry = Registry::load(paths)?;
    let protected = |dir: &Path| registry.profiles.values().any(|e| same_dir(&e.dir, dir)) || registry.parked(paths).is_some_and(|p| same_dir(&p, dir));
    let root = backups_dir(paths);
    let mut alive: Vec<String> = names
        .into_iter()
        .filter(|n| n.starts_with(DEFAULT_BACKUP_PREFIX) && !n.contains('/') && fs::symlink_metadata(root.join(n)).is_ok_and(|m| m.is_dir()))
        .collect();
    alive.sort();
    let doomed = alive.len().saturating_sub(keep);
    let mut deleted = Vec::new();
    let mut kept = Vec::new();
    for (i, name) in alive.into_iter().enumerate() {
        let dir = root.join(&name);
        if i < doomed && !protected(&dir) && fs::remove_dir_all(&dir).is_ok() {
            deleted.push(dir);
        } else {
            kept.push(name);
        }
    }
    save_auto_backups(paths, &kept)?;
    Ok(deleted)
}

/// Wait until the profile at `dir` shows the account's uuid and an unexpired session cookie. Fails at once
/// when the profile signs in as a different account.
pub fn confirm_sign_in(account: &Account, dir: &Path, timeout: Duration, poll: Duration) -> Result<Session> {
    let deadline = Instant::now() + timeout;
    loop {
        // A half-written config.json is a read error for a moment; keep waiting.
        if profile_uuid(dir).ok().flatten().is_some() {
            let session = check_profile(account, dir)?;
            if session.is_valid() {
                return Ok(session);
            }
        }
        if Instant::now() >= deadline {
            return Err(Error::Invalid(format!(
                "sign-in on {} was not confirmed within {}s (needs the account's uuid and an unexpired claude.ai session cookie). \
                 Finish signing in, then run `agent-switch doctor`",
                dir.display(),
                timeout.as_secs()
            )));
        }
        std::thread::sleep(poll);
    }
}

// ---------------------------------------------------------------------------------------------
// the default-folder link
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
pub struct LinkReport {
    pub changed: bool,
    pub dry_run: bool,
    pub default: PathBuf,
    pub target: PathBuf,
    /// The account whose profile the link points at (`enable` only): the one a Dock launch opens.
    pub linked: Option<String>,
    /// Where the real default folder went (`enable`) or comes from (`disable`).
    pub moved_to: Option<PathBuf>,
    pub backup: Option<PathBuf>,
    /// Where the real default folder was (or would be) moved aside when no account owned it.
    pub parked: Option<PathBuf>,
    pub stats: Option<TreeStats>,
    pub notes: Vec<String>,
}

/// `YYYYMMDD-HHMMSS` in UTC.
pub fn stamp(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let rem = unix % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}-{:02}{:02}{:02}", rem / 3_600, rem % 3_600 / 60, rem % 60)
}

/// Processes other than the app's bundle that run from inside `dir` (the embedded Claude Code sessions).
fn users_of(procs: &[ProcInfo], dir: &Path) -> Vec<u32> {
    let needle = format!("{}/", dir.display());
    procs.iter().filter(|p| p.command.contains(&needle)).map(|p| p.pid).collect()
}

/// Quit Claude and wait for every process that still runs from `dir`. Moving a folder under a live process
/// would split its writes between two places.
fn quiesce(sys: &dyn System, dir: &Path, quit: &QuitOpts, reask: Duration) -> Result<()> {
    quit_all_instances(sys, &CLAUDE, quit, reask, false)?;
    let deadline = Instant::now() + quit.timeout;
    loop {
        let users = users_of(&sys.processes()?, dir);
        if users.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::Invalid(format!(
                "processes still run from {} (pids {}); stop them and run the command again. Nothing was changed",
                dir.display(),
                join_pids(&users)
            )));
        }
        std::thread::sleep(quit.poll);
    }
}

/// How `enable_default_link` turns the real default folder into a link.
struct LinkPlan {
    /// The account whose protected profile the folder becomes (it moves to `claude-desktop/<account>/`), or
    /// `None` when no account owns it (it moves to the parking place).
    owner: Option<String>,
    /// Where the real folder goes.
    moved: PathBuf,
    /// What the link points at: the profile of the bound (else active) account.
    link: PathBuf,
    /// The account whose profile `link` is. A Dock launch opens this account.
    linked: String,
}

/// Decide what the link points at. The bound account's profile comes first, then the active account's. The
/// profile must be signed in. The owner's own profile is the folder itself: it is read at `data_now` and
/// linked at its new place. With no bound and no active account, an owner is linked to itself.
fn plan_link(paths: &Paths, registry: &Registry, default: &Path, owner: Option<String>, data_now: &Path) -> Result<LinkPlan> {
    let config = Config::load(paths)?;
    let state = State::load(paths)?;
    let moved = match &owner {
        Some(id) => profiles_root(paths).join(id),
        None => parked_default_dir(paths),
    };
    let bound = config.surfaces.get(SurfaceKind::ClaudeDesktop).account_id().map(str::to_string);
    let mut candidates: Vec<String> = bound.into_iter().chain(state.active(SurfaceKind::ClaudeDesktop).map(str::to_string)).collect();
    candidates.dedup();
    let mut unusable: Vec<(String, String)> = Vec::new();
    let mut any_registered = false;
    for id in &candidates {
        let Some(account) = config.account(id) else { continue };
        let (data, link) = if owner.as_deref() == Some(id.as_str()) {
            (data_now.to_path_buf(), moved.clone())
        } else if let Some(entry) = registry.profiles.get(id) {
            (entry.dir.clone(), entry.dir.clone())
        } else {
            continue;
        };
        any_registered = true;
        match check_profile(account, &data) {
            Ok(session) if session.is_valid() => return Ok(LinkPlan { owner, moved, link, linked: id.clone() }),
            Ok(session) => unusable.push((id.clone(), session.describe())),
            Err(e) => unusable.push((id.clone(), e.to_string())),
        }
    }
    if let Some((first, _)) = unusable.first() {
        let reasons: Vec<String> = unusable.iter().map(|(id, why)| format!("`{id}`: {why}")).collect();
        return Err(Error::Invalid(format!(
            "{} cannot be linked to a profile that is not signed in ({}). Open Claude on the profile of `{first}`, sign in there, then run this again. Nothing was changed",
            default.display(),
            reasons.join("; ")
        )));
    }
    if let (false, true, Some(id)) = (any_registered, candidates.is_empty(), &owner) {
        return Ok(LinkPlan { owner: owner.clone(), link: moved.clone(), moved, linked: id.clone() });
    }
    let lead = if owner.is_none() { format!("{} is not registered as a profile, and no", default.display()) } else { "No".to_string() };
    Err(Error::Invalid(format!(
        "{lead} account bound to (or active on) Claude Desktop has a registered profile to link {} to. \
         Run `agent-switch add claude-desktop <account>` and `agent-switch bind claude-desktop <account>` first. Nothing was changed",
        default.display()
    )))
}

/// The account that `default-link enable` would link the Dock to, for the dialog that asks first. `None`
/// when enabling would be refused.
pub fn planned_link_account(paths: &Paths) -> Option<String> {
    let default = default_profile(paths);
    let registry = Registry::load(paths).ok()?;
    let owner = registry.entry_for_dir(&default).map(|(id, _)| id.clone());
    plan_link(paths, &registry, &default, owner, &default).ok().map(|p| p.linked)
}

/// A folder that agent-switch moved aside before a crash, or a quit, kept it from recording the move.
struct Interrupted {
    owner: Option<String>,
    moved: PathBuf,
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// Whether `dir` is the default path itself. Only the parent is resolved, so a link at the default path
/// does not turn into its target.
fn names_default_path(dir: &Path, default: &Path) -> bool {
    dir.file_name() == default.file_name() && matches!((dir.parent(), default.parent()), (Some(a), Some(b)) if canon(a) == canon(b))
}

/// Find the leftover of an `enable_default_link` that stopped between moving the folder and saving the
/// registry. The registry still says the link is off, the default path is missing or a link into a
/// registered profile, and the folder sits at its new place: the protected owner's managed folder, or the
/// parking place that no profile uses.
fn interrupted_enable(paths: &Paths, registry: &Registry, default: &Path, state: &LinkState) -> Option<Interrupted> {
    if registry.link || registry.parked_default.is_some() {
        return None;
    }
    let owned = registry.profiles.iter().find(|(_, e)| e.protected && names_default_path(&e.dir, default)).map(|(id, _)| (id.clone(), profiles_root(paths).join(id)));
    let found = match owned {
        Some((id, moved)) if is_real_dir(&moved) => Interrupted { owner: Some(id), moved },
        _ => {
            let parked = parked_default_dir(paths);
            if !is_real_dir(&parked) || registry.entry_for_dir(&parked).is_some() {
                return None;
            }
            Interrupted { owner: None, moved: parked }
        }
    };
    let ours = match state {
        LinkState::Missing => true,
        LinkState::Symlink(to) => {
            let to = if to.is_absolute() { to.clone() } else { default.parent().map_or_else(|| to.clone(), |p| p.join(to)) };
            same_dir(&to, &found.moved) || registry.profiles.values().any(|e| same_dir(&e.dir, &to))
        }
        LinkState::Real => false,
    };
    ours.then_some(found)
}

/// Whether an `enable` stopped after it moved the folder and never recorded it (see `interrupted_enable`).
pub fn has_interrupted_enable(paths: &Paths, registry: &Registry, default: &Path, state: &LinkState) -> bool {
    interrupted_enable(paths, registry, default, state).is_some()
}

/// Refuse while Claude, or a process that runs from one of `dirs`, is alive. An unreadable process list
/// counts as alive.
fn ensure_idle(sys: &dyn System, dirs: &[&Path], when: &str) -> Result<()> {
    let busy = sys.processes().map(|procs| {
        let mut pids = bundle_pids(&procs, &CLAUDE);
        for dir in dirs {
            pids.extend(users_of(&procs, dir));
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    });
    match busy {
        Ok(pids) if pids.is_empty() => Ok(()),
        Ok(pids) => Err(Error::Invalid(format!("Claude was opened again {when} (pids {}), so its files may be in use", join_pids(&pids)))),
        Err(e) => Err(Error::Invalid(format!("the process list could not be read {when} ({e}), so Claude may be running"))),
    }
}

/// Record the plan in the registry: the owner's profile is now the moved folder, or the parked folder is known.
fn record_link(paths: &Paths, plan: &LinkPlan) -> Result<()> {
    Registry::update(paths, |r| {
        match &plan.owner {
            Some(id) => {
                let entry = r.profiles.get_mut(id).ok_or_else(|| Error::NotFound(format!("registry entry `{id}`")))?;
                entry.dir = plan.moved.clone();
                entry.protected = true;
            }
            None => r.parked_default = Some(plan.moved.clone()),
        }
        r.link = true;
        Ok(())
    })
}

/// Turn the default folder into a link to the active profile. In order: quit every instance and wait for
/// the processes that run from the folder; clone the folder to `backups/claude-default-<date>/` and verify
/// file count and logical size; move the real folder, verify it again and create the symlink. Any failure
/// puts the real folder back. The session-mirror lock is held throughout, and Claude is checked again just
/// before the move and just after the link swap: a Claude opened during the backup would write into the
/// wrong folder, so that also puts the folder back.
///
/// The link points at the profile of the bound (else active) account, which must be signed in. A default
/// folder that an account owns moves to `claude-desktop/<account>/` and stays that account's protected
/// profile, whichever account the link points at. A default folder that no account owns (a signed-out or
/// unsaved account) moves to `claude-desktop/_original-default/`, and `parked_default` in the registry
/// records that.
///
/// A crash between the move and the registry write leaves the folder at its new place with the registry
/// unchanged. Running `enable` again finishes that move.
pub fn enable_default_link(env: &Env, sys: &dyn System, quit: &QuitOpts, reask: Duration, dry_run: bool) -> Result<LinkReport> {
    enable_link(env, sys, quit, reask, dry_run, LinkRequest::User)
}

/// `enable_default_link` for the self-check. It does not lift the opt-out (the check never runs this while one
/// holds), and it records the backup it makes in the automatic list, so that `prune_auto_backups` may delete
/// it later and never a backup the user made.
pub fn enable_default_link_automatically(env: &Env, sys: &dyn System, quit: &QuitOpts, reask: Duration) -> Result<LinkReport> {
    enable_link(env, sys, quit, reask, false, LinkRequest::SelfCheck)
}

/// Who asked for an enable.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkRequest {
    /// The user, by the command, the menu or a click.
    User,
    SelfCheck,
}

fn enable_link(env: &Env, sys: &dyn System, quit: &QuitOpts, reask: Duration, dry_run: bool, by: LinkRequest) -> Result<LinkReport> {
    let default = default_profile(env.paths);
    let _lock = if dry_run { None } else { Some(session_mirror::lock(env.paths)?) };
    if by == LinkRequest::User && !dry_run {
        // Asking for the link ends an earlier "no link", before anything moves. An enable that stops halfway
        // is then finished by the self-check, and never reversed because the old opt-out is still recorded.
        clear_link_declined(env.paths)?;
    }
    let registry = Registry::load(env.paths)?;
    let mut report = LinkReport { changed: false, dry_run, default: default.clone(), target: PathBuf::new(), linked: None, moved_to: None, backup: None, parked: None, stats: None, notes: Vec::new() };
    let state = link_state(&default)?;
    match &state {
        LinkState::Symlink(to) if registry.link => {
            report.target = to.clone();
            report.linked = registry.profiles.iter().find(|(_, e)| same_dir(&e.dir, to)).map(|(id, _)| id.clone());
            report.notes.push("the default folder is already a managed link".into());
            return Ok(report);
        }
        LinkState::Symlink(_) | LinkState::Missing => {
            if let Some(found) = interrupted_enable(env.paths, &registry, &default, &state) {
                return finish_interrupted_enable(env, sys, quit, reask, &registry, found, report);
            }
            return Err(Error::Invalid(match &state {
                LinkState::Symlink(to) => format!("{} is already a symlink to {} that agent-switch did not create; not touching it", default.display(), to.display()),
                _ => format!("{} does not exist; there is nothing to move", default.display()),
            }));
        }
        LinkState::Real => {}
    }
    let owner = registry.entry_for_dir(&default).map(|(id, _)| id.clone());
    // The link is recorded as on, or a folder was parked, yet the default path is real again.
    if owner.is_none() && (registry.link || registry.parked_default.is_some()) {
        return Err(real_folder_error(&default));
    }
    let plan = plan_link(env.paths, &registry, &default, owner, &default)?;
    if fs::symlink_metadata(&plan.moved).is_ok() {
        return Err(Error::Invalid(format!("{} already exists; refusing to move the default folder onto it", plan.moved.display())));
    }
    ensure_private_dir(&backups_dir(env.paths))?;
    if !same_filesystem(&default, &plan.moved)? || !same_filesystem(&default, &backups_dir(env.paths))? {
        return Err(Error::Invalid("the default folder, the managed folder and the backup folder must be on one disk (clones and the move need it)".into()));
    }
    let backup = backups_dir(env.paths).join(format!("claude-default-{}", stamp(now_secs())));
    report.target = plan.link.clone();
    report.linked = Some(plan.linked.clone());
    report.moved_to = Some(plan.moved.clone());
    report.backup = Some(backup.clone());
    if plan.owner.is_none() {
        report.parked = Some(plan.moved.clone());
    }
    if dry_run {
        report.stats = Some(tree_stats(&default)?);
        return Ok(report);
    }

    quiesce(sys, &default, quit, reask)?;
    // The lock is held, so a folder that is not there yet is this run's own. A clone that fails halfway leaves
    // one too, and it belongs in the list.
    if by == LinkRequest::SelfCheck && fs::symlink_metadata(&backup).is_err() {
        if let Err(e) = record_auto_backups(env.paths, std::slice::from_ref(&backup)) {
            eprintln!("agent-switch: cannot record the automatic backup {}: {e}; it is never pruned", backup.display());
        }
    }
    let stats = clone_tree_verified(&default, &backup)?;
    report.stats = Some(stats);

    let moved = plan.moved.clone();
    ensure_private_dir(&profiles_root(env.paths))?;
    // The backup can take long. A Claude opened meanwhile holds files in the folder that is about to move.
    ensure_idle(sys, &[&default], "while the folder was backed up")
        .map_err(|e| Error::Invalid(format!("{e}. Nothing was moved; the backup is {}. Quit Claude and run the command again", backup.display())))?;
    fs::rename(&default, &moved).map_err(|e| Error::io(format!("move {} to {}", default.display(), moved.display()), e))?;
    let put_back = |why: Error| -> Error {
        let _ = fs::remove_file(&default); // only ever our own link
        match fs::rename(&moved, &default) {
            Ok(()) => Error::Invalid(format!("{why}. The real folder is back at {}; the backup is {}", default.display(), backup.display())),
            Err(e) => Error::Invalid(format!(
                "{why}. Restoring failed too ({e}): the real folder is at {} and a verified backup is at {}. Move it back by hand",
                moved.display(),
                backup.display()
            )),
        }
    };
    if let Err(e) = swap_symlink(&default, &plan.link) {
        return Err(put_back(e));
    }
    let idle = || ensure_idle(sys, &[&default, &moved], "while the folder was moved");
    if let Err(e) = idle() {
        return Err(put_back(e));
    }
    match tree_stats(&moved) {
        Ok(after) if after == stats => {}
        Ok(after) => {
            return Err(put_back(Error::Invalid(format!(
                "the moved folder holds {} files / {} bytes but the backup holds {} / {}",
                after.files, after.bytes, stats.files, stats.bytes
            ))))
        }
        Err(e) => return Err(put_back(e)),
    }
    if let Err(e) = idle() {
        return Err(put_back(e));
    }
    if let Err(e) = record_link(env.paths, &plan) {
        return Err(put_back(e));
    }
    report.changed = true;
    Ok(report)
}

/// Finish an enable that stopped after the folder moved: point the link at the profile to open and record the
/// move. Nothing is copied or moved.
fn finish_interrupted_enable(env: &Env, sys: &dyn System, quit: &QuitOpts, reask: Duration, registry: &Registry, found: Interrupted, mut report: LinkReport) -> Result<LinkReport> {
    let default = report.default.clone();
    let plan = plan_link(env.paths, registry, &default, found.owner, &found.moved)?;
    report.target = plan.link.clone();
    report.linked = Some(plan.linked.clone());
    report.moved_to = Some(plan.moved.clone());
    if plan.owner.is_none() {
        report.parked = Some(plan.moved.clone());
    }
    report.notes.push(format!("an earlier enable stopped after it moved the folder to {}; finishing it", plan.moved.display()));
    if report.dry_run {
        return Ok(report);
    }
    quiesce(sys, &plan.moved, quit, reask)?;
    ensure_idle(sys, &[&default, &plan.moved], "before the link was made")?;
    swap_symlink(&default, &plan.link)?;
    ensure_idle(sys, &[&default, &plan.moved], "while the link was made")?;
    record_link(env.paths, &plan)?;
    report.changed = true;
    Ok(report)
}

/// Reverse an enable that stopped after the folder moved: drop our link and put the folder back at the
/// default path. The registry never changed, so it needs no repair.
fn reverse_interrupted_enable(sys: &dyn System, quit: &QuitOpts, reask: Duration, found: &Interrupted, mut report: LinkReport) -> Result<LinkReport> {
    let default = report.default.clone();
    report.target = found.moved.clone();
    report.moved_to = Some(found.moved.clone());
    if found.owner.is_none() {
        report.parked = Some(found.moved.clone());
    }
    report.notes.push(format!("an earlier enable stopped after it moved the folder to {}; moving it back", found.moved.display()));
    if report.dry_run {
        return Ok(report);
    }
    quiesce(sys, &found.moved, quit, reask)?;
    ensure_idle(sys, &[&default, &found.moved], "before the folder was moved back")?;
    let link = match link_state(&default)? {
        LinkState::Symlink(to) => {
            fs::remove_file(&default).map_err(|e| Error::io(format!("remove link {}", default.display()), e))?;
            Some(to)
        }
        _ => None,
    };
    if let Err(e) = fs::rename(&found.moved, &default) {
        if let Some(to) = link {
            let _ = std::os::unix::fs::symlink(to, &default);
        }
        return Err(Error::io(format!("move {} back to {}", found.moved.display(), default.display()), e));
    }
    report.changed = true;
    Ok(report)
}

/// Undo `enable_default_link`: remove the link and move the folder back to the default path. That folder is
/// the protected profile of its account, or the parked original when no account owned it. The session-mirror
/// lock is held throughout. An enable that stopped halfway is reversed the same way.
pub fn disable_default_link(env: &Env, sys: &dyn System, quit: &QuitOpts, reask: Duration, dry_run: bool) -> Result<LinkReport> {
    let report = disable_link(env, sys, quit, reask, dry_run)?;
    if !dry_run {
        // The user does not want the link, so the self-check must not make it again.
        set_link_declined(env.paths).map_err(|e| {
            Error::Invalid(format!("the link is off, but recording that you turned it off failed ({e}); the self-check may turn it on again"))
        })?;
    }
    Ok(report)
}

fn disable_link(env: &Env, sys: &dyn System, quit: &QuitOpts, reask: Duration, dry_run: bool) -> Result<LinkReport> {
    let default = default_profile(env.paths);
    let _lock = if dry_run { None } else { Some(session_mirror::lock(env.paths)?) };
    let registry = Registry::load(env.paths)?;
    let mut report = LinkReport { changed: false, dry_run, default: default.clone(), target: PathBuf::new(), linked: None, moved_to: None, backup: None, parked: None, stats: None, notes: Vec::new() };
    let state = link_state(&default)?;
    if !registry.link && !matches!(state, LinkState::Real) {
        if let Some(found) = interrupted_enable(env.paths, &registry, &default, &state) {
            return reverse_interrupted_enable(sys, quit, reask, &found, report);
        }
    }
    let link_target = match state {
        LinkState::Symlink(to) if registry.link => to,
        LinkState::Symlink(_) => return Err(Error::Invalid(format!("{} is a symlink that agent-switch did not create; not touching it", default.display()))),
        LinkState::Real | LinkState::Missing => {
            report.notes.push("the default folder is not a managed link; nothing to do".into());
            return Ok(report);
        }
    };
    // The account whose protected profile goes back, or `None` when the parked original does.
    let (owner, original_dir) = match registry.parked(env.paths) {
        Some(parked) => (None, parked),
        None => {
            let protected: Vec<(&String, &ProfileEntry)> = registry.profiles.iter().filter(|(_, e)| e.protected).collect();
            let [(id, original)] = protected.as_slice() else {
                return Err(Error::Invalid(format!("expected exactly one protected profile to move back, found {}", protected.len())));
            };
            (Some((*id).clone()), original.dir.clone())
        }
    };
    if !original_dir.is_dir() {
        return Err(Error::Invalid(format!("the original folder {} is missing; leaving the link alone", original_dir.display())));
    }
    report.target = original_dir.clone();
    report.moved_to = Some(original_dir.clone());
    if owner.is_none() {
        report.parked = Some(original_dir.clone());
    }
    if dry_run {
        return Ok(report);
    }

    quiesce(sys, &default, quit, reask)?;
    quiesce(sys, &original_dir, quit, reask)?;
    quiesce(sys, &link_target, quit, reask)?;
    fs::remove_file(&default).map_err(|e| Error::io(format!("remove link {}", default.display()), e))?;
    if let Err(e) = fs::rename(&original_dir, &default) {
        // Put the link back so the app still finds a profile.
        let _ = std::os::unix::fs::symlink(&link_target, &default);
        return Err(Error::io(format!("move {} back to {}", original_dir.display(), default.display()), e));
    }
    let saved = Registry::update(env.paths, |r| {
        if let Some(id) = &owner {
            let entry = r.profiles.get_mut(id).ok_or_else(|| Error::NotFound(format!("registry entry `{id}`")))?;
            entry.dir = default.clone();
            entry.protected = true;
        }
        r.parked_default = None;
        r.link = false;
        Ok(())
    });
    if let Err(e) = saved {
        let fix = match &owner {
            Some(id) => format!("`link` to false and the dir of `{id}` to that path"),
            None => "`link` to false and remove `parked_default`".to_string(),
        };
        return Err(Error::Invalid(format!(
            "the folder is back at {} but the registry could not be updated: {e}. Set {fix} in claude-desktop/profiles.json",
            default.display()
        )));
    }
    report.changed = true;
    Ok(report)
}

// ---------------------------------------------------------------------------------------------
// remove
// ---------------------------------------------------------------------------------------------

/// Fragments of the refusals `plan_remove` returns. Callers that reword a refusal match on these, and the
/// messages are built from them, so the two cannot drift apart.
pub const REFUSAL_LINK_ON: &str = "default-link is on";
pub const REFUSAL_LINK_POINTS: &str = "currently points at the profile of";
pub const REFUSAL_RUNNING: &str = "Claude is running on the profile of";

/// What removing an account does with its Desktop profile folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemovePlan {
    /// A managed folder that agent-switch created: `finish_remove` deletes it.
    Delete(ProfileEntry),
    /// The app's own original folder: `finish_remove` only forgets it. The folder stays as it is.
    Release(ProfileEntry),
}

/// Whether removing `id` releases the app's original folder instead of deleting a managed one.
pub fn releases_original_folder(paths: &Paths, id: &str) -> bool {
    Registry::load(paths).is_ok_and(|r| !r.link && r.profiles.get(id).is_some_and(|e| e.protected))
}

/// Run before `remove` deletes an account: refuse while its profile is in use. A protected entry (the app's
/// original folder) is released, not deleted, unless the default-link is on. The result tells `finish_remove`
/// what to do with the folder.
pub fn plan_remove(paths: &Paths, sys: &dyn System, id: &str) -> Result<Option<RemovePlan>> {
    let registry = Registry::load(paths)?;
    let Some(entry) = registry.profiles.get(id) else { return Ok(None) };
    if entry.protected {
        if registry.link {
            return Err(Error::Invalid(format!(
                "`{id}` owns Claude Desktop's original data folder, now at {}, and {REFUSAL_LINK_ON} (the default folder is linked to the active profile). \
                 Turn default-link off first (`agent-switch default-link disable`), then remove `{id}` again",
                entry.dir.display()
            )));
        }
        return Ok(Some(RemovePlan::Release(entry.clone())));
    }
    let default = default_profile(paths);
    if let Ok(LinkState::Symlink(to)) = link_state(&default) {
        if same_dir(&to, &entry.dir) {
            return Err(Error::Invalid(format!(
                "the Claude default folder {} {REFUSAL_LINK_POINTS} `{id}`. Deleting it would leave the link dangling. Switch Claude Desktop to another account first, or turn default-link off (`agent-switch default-link disable`), then remove `{id}`",
                default.display()
            )));
        }
    }
    let busy = instances(&sys.processes()?, &CLAUDE).iter().any(|i| same_dir(i.profile.as_deref().unwrap_or(&default), &entry.dir));
    if busy {
        return Err(Error::Invalid(format!("{REFUSAL_RUNNING} `{id}`; quit it before removing the account")));
    }
    Ok(Some(RemovePlan::Delete(entry.clone())))
}

/// Carry out a `RemovePlan`. `Delete` removes a managed, unprotected profile folder (directly inside the
/// managed folder, not a symlink) and its registry entry. `Release` removes the registry entry only and
/// never touches the folder; the session-mirror record of the folder moves to the id `default`, the name the
/// mirror gives a default folder that no account owns.
pub fn finish_remove(paths: &Paths, id: &str, plan: &RemovePlan) -> Result<()> {
    match plan {
        RemovePlan::Delete(entry) => delete_managed(paths, id, entry),
        RemovePlan::Release(entry) => release_original(paths, id, entry),
    }
}

fn delete_managed(paths: &Paths, id: &str, entry: &ProfileEntry) -> Result<()> {
    let root = canon(&profiles_root(paths));
    let managed = entry.dir.parent().is_some_and(|p| canon(p) == root);
    let real = fs::symlink_metadata(&entry.dir).map(|m| m.is_dir() && !m.file_type().is_symlink());
    if entry.protected || !managed {
        return Err(Error::Invalid(format!("refusing to delete {}: it is protected or outside the managed folder", entry.dir.display())));
    }
    match real {
        Ok(true) => fs::remove_dir_all(&entry.dir).map_err(|e| Error::io(format!("delete {}", entry.dir.display()), e))?,
        Ok(false) => return Err(Error::Invalid(format!("refusing to delete {}: not a plain folder", entry.dir.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::io(format!("stat {}", entry.dir.display()), e)),
    }
    Registry::update(paths, |r| {
        r.profiles.remove(id);
        Ok(())
    })
}

fn release_original(paths: &Paths, id: &str, entry: &ProfileEntry) -> Result<()> {
    Registry::update(paths, |r| {
        if r.link {
            return Err(Error::Invalid(format!("`{id}` owns the original folder and {REFUSAL_LINK_ON}; turn default-link off first")));
        }
        r.profiles.remove(id);
        Ok(())
    })?;
    // Only the app's default folder is known to the mirror as `default`.
    if canon(&entry.dir) == canon(&default_profile(paths)) {
        session_mirror::rename_profile(paths, id, "default")
            .map_err(|e| Error::Invalid(format!("`{id}` was released, but its session-mirror record could not be renamed to `default`: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod auto_bind_tests {
    use super::*;

    #[test]
    fn registration_binds_only_unmanaged_desktop() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(dir.path());
        Config::update(&paths, |c| {
            for id in ["first", "second"] {
                c.add_account(Account {
                    id: id.into(),
                    provider: Provider::Claude,
                    label: id.into(),
                    email: None,
                    uuid: None,
                })?;
            }
            Ok(())
        })
        .unwrap();
        begin_sign_in(&paths, "first", &dir.path().join("first")).unwrap();
        for id in ["first", "second"] {
            register(
                &paths,
                id,
                ProfileEntry {
                    dir: dir.path().join(id),
                    protected: false,
                    from: None,
                },
            )
            .unwrap();
            assert!(sign_in_in_progress(&paths, now_secs()).is_some());
            assert_eq!(
                Config::load(&paths)
                    .unwrap()
                    .surfaces
                    .get(SurfaceKind::ClaudeDesktop)
                    .account_id(),
                Some("first")
            );
        }
    }
}
