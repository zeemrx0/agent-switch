//! Compare a surface with the account it is bound to, as it is live now, and put it right.
//!
//! The menu and the binding say what should be live. This module reads what is live (the login, the
//! running Claude Desktop profile, the default-folder link, the Codex wrapper), lists each difference as a
//! `Drift`, and repairs it with the same adapter calls a manual switch uses:
//!
//! * Nothing is changed when everything matches, and nothing is quit just to look.
//! * A surface set to unmanaged is never touched.
//! * A busy Claude Desktop session is never ended: the repair waits (`Outcome::Deferred`) and the caller
//!   tries again later. A quit that Claude vetoed is a failure, not a wait, so the caller backs off.
//! * ChatGPT Desktop is never quit by a background check (`Ctx::may_quit`): the repair waits until the app
//!   has closed. Only a click quits it.
//! * Claude opened on a new profile for its first sign-in (until an account is bound or that Claude exits), or
//!   on another profile on purpose, is not drift. With the default-folder link turned off on purpose, a Dock
//!   launch on the default folder is not drift either, and is never quit.
//! * A signed-out Claude Desktop profile cannot be repaired by agent-switch. That is `Outcome::NeedsUser`,
//!   and no repair is attempted. Neither is a surface whose account has a rejected saved login
//!   (`UsageState::Dead`), except Claude Desktop, which never reads that login and judges only its profile.
//! * A drift that keeps coming back after repairs is left alone (`Outcome::Recurring`) once the caller says so
//!   (`Ctx::may_repair`).
//!
//! The caller decides when to run `heal` and how often to retry. `watcher` does that on its tick, and the
//! menu runs it on demand when a checked item is clicked.

use std::path::PathBuf;
use std::time::Duration;

use crate::adapters::chatgpt_desktop::IN_USE;
use crate::adapters::claude_desktop::manage::{self, disable_default_link, enable_default_link_automatically};
use crate::adapters::claude_desktop::session_mirror::{busy_sessions, BUSY_PREFIX};
use crate::adapters::claude_desktop::{canon, check_profile, default_profile, link_state, profile_uuid, same_dir, session_state, LinkState, Registry, Session, VETO_MARK};
use crate::adapters::codex::{busy_pids, cli_separate};
use crate::codex_shim;
use crate::config::{Config, SurfaceKind};
use crate::error::{Error, Result};
use crate::macos_apps::{bundle_pids, instances, join_pids, QuitOpts, System, CHATGPT, CLAUDE};
use crate::policy;
use crate::shallow_home;
use crate::state::{now_secs, State, UsageState};
use crate::surface::{Env, Surface};
use crate::switch::{self, Activation};

/// How long a repair waits for Claude to answer a quit request before it asks again.
const QUIT_REASK: Duration = Duration::from_secs(2);

/// How many backups of the Claude default folder that the self-check made on its own are kept.
const KEEP_AUTO_BACKUPS: usize = 2;

/// One way a surface differs from its account. The text says what is wrong, in words for the notice line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    /// The live login is not the account's (or `~/.claude.json` names another account).
    Identity(String),
    /// The Codex CLI's own home no longer links the shared `~/.codex` files.
    HomeOutOfSync(String),
    /// The Codex wrapper is missing, replaced by a Codex update, or out of date.
    Wrapper(String),
    /// Claude Desktop runs, but not on the profile of the account.
    WrongProfile(String),
    /// The default-folder link points at another profile.
    LinkElsewhere(String),
    /// A Dock launch opens a folder that is not the profile of the account (and the link is not turned off).
    DefaultFolder(String),
    /// A `default-link enable` stopped after it moved the folder, and the link was never recorded.
    LinkInterrupted(String),
    /// The profile of the account is signed out. Only the user can sign in.
    SignedOut(String),
    /// Something agent-switch cannot repair by itself.
    Manual(String),
}

impl Drift {
    pub fn detail(&self) -> &str {
        match self {
            Drift::Identity(t)
            | Drift::HomeOutOfSync(t)
            | Drift::Wrapper(t)
            | Drift::WrongProfile(t)
            | Drift::LinkElsewhere(t)
            | Drift::DefaultFolder(t)
            | Drift::LinkInterrupted(t)
            | Drift::SignedOut(t)
            | Drift::Manual(t) => t,
        }
    }

    /// No repair can succeed until the user acts.
    pub fn needs_user(&self) -> bool {
        matches!(self, Drift::SignedOut(_) | Drift::Manual(_))
    }

    /// Repair by switching the surface to its account again.
    fn needs_switch(&self) -> bool {
        matches!(self, Drift::Identity(_) | Drift::WrongProfile(_) | Drift::LinkElsewhere(_) | Drift::DefaultFolder(_) | Drift::LinkInterrupted(_))
    }
}

/// What one run of `heal` found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The surface is unmanaged. Nothing was read or changed.
    Unmanaged,
    /// Live state matches the account. Nothing was changed.
    Verified { account: String },
    /// Live state differed. `fixed` says what was repaired, and a second look found nothing wrong.
    Repaired { account: String, fixed: Vec<String> },
    /// A repair is needed but waits for a busy app or a held lock. Nothing was ended.
    Deferred(String),
    /// A repair was tried and did not work, or the state is still wrong after it.
    Failed(String),
    /// The surface was repaired several times lately and drifted again each time. Nothing was changed: the
    /// cause is something else, and repairing it again would only start the loop over.
    Recurring(String),
    /// Only the user can fix it. `sign_in` is true when the cause is a signed-out login.
    NeedsUser { sign_in: bool, detail: String },
}

impl Outcome {
    /// One line for the notice area and the log.
    pub fn summary(&self, kind: SurfaceKind) -> String {
        match self {
            Outcome::Unmanaged => format!("{kind} is unmanaged; there is nothing to verify"),
            Outcome::Verified { account } => format!("verified: {kind} is on {account}"),
            Outcome::Repaired { account, fixed } => format!("repaired {kind}, now on {account}: {}", fixed.join("; ")),
            Outcome::Deferred(why) => format!("{kind}: repair waits. {why}"),
            Outcome::Failed(why) => format!("{kind}: could not repair. {why}"),
            Outcome::Recurring(why) => format!("{kind}: not repaired again. {why}"),
            Outcome::NeedsUser { detail, .. } => format!("{kind}: {detail}"),
        }
    }
}

/// What `heal` needs besides the surface itself.
pub struct Ctx<'a> {
    pub env: &'a Env<'a>,
    /// Reads the running apps and runs the quit that a default-link repair needs.
    pub sys: &'a dyn System,
    /// The `agent-switch` executable that a rewritten Codex wrapper should call.
    pub agent_switch: Option<&'a std::path::Path>,
    /// This check may quit a running desktop app. A click sets it. A background check never sets it for
    /// ChatGPT Desktop, and not for Claude Desktop once a repair of it has been given up on.
    pub may_quit: bool,
    /// This check may repair a drift. A background check clears it for a surface that was repaired again and
    /// again in a short time; a click always sets it.
    pub may_repair: bool,
}

/// Verify `surface` against the account it should show, and repair what differs. Never panics and never
/// returns an error: a failure is an `Outcome`.
pub fn heal(ctx: &Ctx, surface: &dyn Surface) -> Outcome {
    match run(ctx, surface) {
        Ok(outcome) => outcome,
        Err(e @ Error::ClaudeLoginIncomplete(_)) => Outcome::NeedsUser { sign_in: true, detail: e.to_string() },
        Err(e) => match deferral(ctx, &e) {
            Some(why) => Outcome::Deferred(why),
            None => Outcome::Failed(e.to_string()),
        },
    }
}

/// Errors that mean "not now" rather than "did not work": a busy Claude session that agent-switch found, a
/// lock another process holds, ChatGPT or Codex still running. A quit that Claude vetoed is not among them:
/// a quit request went out, so asking again has a cost and the caller backs off like for any failure.
fn deferral(ctx: &Ctx, e: &Error) -> Option<String> {
    match e {
        Error::LockBusy(_) => Some(e.to_string()),
        Error::Invalid(m) if m.contains(VETO_MARK) => None,
        Error::Invalid(m) if m.contains(BUSY_PREFIX) => Some(m.clone()),
        Error::Invalid(m) if m.starts_with(IN_USE) => Some(waiting_for_codex_home_users(ctx)),
        _ => None,
    }
}

fn waiting_for_chatgpt() -> String {
    "waiting for ChatGPT to close. agent-switch never quits ChatGPT by itself; it repairs this once the app has quit. \
     Click \"Use for Desktop\" to quit it and repair now"
        .to_string()
}

/// The refusal of the ChatGPT adapter lists every user of `~/.codex`: the app, and any Codex process. Name
/// the one that is there. With the app closed, a click cannot help, so the text does not offer it. A process
/// list that cannot be read names the app, as the refusal itself did.
fn waiting_for_codex_home_users(ctx: &Ctx) -> String {
    let app_open = ctx.sys.processes().map_or(true, |procs| !bundle_pids(&procs, &CHATGPT).is_empty());
    if app_open {
        return waiting_for_chatgpt();
    }
    "waiting for a running Codex CLI process to exit. agent-switch never quits a Codex process by itself; it repairs this once none runs"
        .to_string()
}

fn waiting_for_click(kind: SurfaceKind) -> String {
    if kind == SurfaceKind::ChatgptDesktop {
        return waiting_for_chatgpt();
    }
    format!("{kind} needs a quit to be repaired, and agent-switch does not quit it by itself again for this problem. Click the checked \"Use for Desktop\" item to repair it now")
}

fn run(ctx: &Ctx, surface: &dyn Surface) -> Result<Outcome> {
    let kind = surface.kind();
    let config = Config::load(ctx.env.paths)?;
    let state = State::load(ctx.env.paths)?;
    let Some(account) = policy::current_account(&config, &state, kind) else { return Ok(Outcome::Unmanaged) };

    let drifts = detect(ctx, &config, surface, &account)?;
    if drifts.is_empty() {
        return Ok(Outcome::Verified { account });
    }
    if let Some(user) = user_outcome(&drifts) {
        return Ok(user);
    }
    // `Dead` is the state of the saved OAuth login. Claude Desktop never reads it: it keeps its own session in
    // its profile folder, which `claude_desktop_drift` judges. So a rejected login never blocks that surface.
    if kind != SurfaceKind::ClaudeDesktop && state.usage.get(&account).is_some_and(|r| r.state == UsageState::Dead) {
        // Writing a login that was rejected only signs the app out again, and the next check would write it again.
        return Ok(Outcome::NeedsUser {
            sign_in: true,
            detail: format!("`{account}` needs a new sign-in (its saved login was rejected), so {kind} is not repaired until then: {}", join_details(&drifts)),
        });
    }
    if kind == SurfaceKind::ClaudeDesktop {
        if let Some(marker) = manage::sign_in_in_progress(ctx.env.paths, now_secs()) {
            return Ok(Outcome::Deferred(format!("Claude is open on a new profile while `{}` signs in; {kind} is checked again afterwards", marker.account)));
        }
    }
    if !ctx.may_repair {
        return Ok(Outcome::Recurring(format!(
            "{kind} drifted again after it was repaired several times in the last half hour, so agent-switch stopped repairing it. \
             Something else changes it back: {}. Click the checked \"Use for ...\" item to repair it once more",
            join_details(&drifts)
        )));
    }

    let was_running = surface.is_running(ctx.env)?;
    if kind.is_desktop() && was_running == Some(true) && !ctx.may_quit && drifts.iter().any(Drift::needs_switch) {
        return Ok(Outcome::Deferred(waiting_for_click(kind)));
    }
    for drift in &drifts {
        if let Some(why) = prepare(ctx, &config, drift)? {
            return Ok(Outcome::Deferred(why));
        }
    }
    if drifts.iter().any(Drift::needs_switch) {
        let config = Config::load(ctx.env.paths)?; // `prepare` may have changed the registry, never the config
        // The lock wait can be long. A switch from the terminal that lands meanwhile must not be undone.
        let wanted = |c: &Config, s: &State| policy::current_account(c, s, kind).as_deref() == Some(account.as_str());
        if switch::activate_checked(ctx.env, &config, surface, &account, wanted)? == Activation::Superseded {
            return Ok(Outcome::Deferred(format!("the account of {kind} changed while the repair waited for its lock; it is checked again")));
        }
        if was_running == Some(true) {
            surface.restart(ctx.env)?;
        }
    }

    let config = Config::load(ctx.env.paths)?;
    let left = detect(ctx, &config, surface, &account)?;
    if left.is_empty() {
        return Ok(Outcome::Repaired { account, fixed: drifts.iter().map(|d| d.detail().to_string()).collect() });
    }
    Ok(user_outcome(&left).unwrap_or_else(|| Outcome::Failed(format!("still wrong after the repair: {}", join_details(&left)))))
}

fn join_details(drifts: &[Drift]) -> String {
    drifts.iter().map(Drift::detail).collect::<Vec<_>>().join("; ")
}

/// `NeedsUser` for a list that holds something only the user can fix.
fn user_outcome(drifts: &[Drift]) -> Option<Outcome> {
    drifts.iter().any(Drift::needs_user).then(|| Outcome::NeedsUser {
        sign_in: drifts.iter().any(|d| matches!(d, Drift::SignedOut(_))),
        detail: join_details(drifts),
    })
}

// ---------------------------------------------------------------------------------------------
// Detect
// ---------------------------------------------------------------------------------------------

fn detect(ctx: &Ctx, config: &Config, surface: &dyn Surface, account: &str) -> Result<Vec<Drift>> {
    match surface.kind() {
        SurfaceKind::ClaudeDesktop => claude_desktop_drift(ctx, config, account),
        SurfaceKind::CodexCli => codex_cli_drift(ctx, config, surface, account),
        _ => Ok(identity_drift(ctx.env, surface, account)?.into_iter().collect()),
    }
}

/// The live login against the account. A login that names the right account but disagrees with
/// `~/.claude.json` (`split state`) counts too.
pub(crate) fn identity_drift(env: &Env, surface: &dyn Surface, account: &str) -> Result<Option<Drift>> {
    let kind = surface.kind();
    let live = surface.current_identity(env)?;
    let live_id = live.as_ref().and_then(|i| i.account_id.as_deref());
    if live_id == Some(account) {
        let split = live.as_ref().and_then(|i| i.note.as_deref()).filter(|n| n.starts_with("split state"));
        return Ok(split.map(|n| Drift::Identity(format!("{kind}: {n}"))));
    }
    let what = match (&live, live_id) {
        (None, _) => "nobody is logged in".to_string(),
        (Some(_), Some(id)) => format!("`{id}` is live"),
        (Some(i), None) => match &i.email {
            Some(email) => format!("{email} is live, a login agent-switch has not saved"),
            None => "an unknown login is live".to_string(),
        },
    };
    Ok(Some(Drift::Identity(format!("{kind} should be on `{account}`, but {what}"))))
}

fn codex_cli_drift(ctx: &Ctx, config: &Config, surface: &dyn Surface, account: &str) -> Result<Vec<Drift>> {
    let paths = ctx.env.paths;
    // While it shares `~/.codex` the ChatGPT app owns that login, so there is nothing of the CLI's own to check.
    if !cli_separate(paths, config) {
        return Ok(Vec::new());
    }
    let mut out: Vec<Drift> = identity_drift(ctx.env, surface, account)?.into_iter().collect();
    // A dry run lists only what `repair` can fix; differing copies and folders are left for a person.
    let fixable = shallow_home::repair(paths, true)?.fixed;
    if !fixable.is_empty() {
        out.push(Drift::HomeOutOfSync(format!(
            "the Codex CLI's own home is out of step with ~/.codex ({})",
            fixable.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        )));
    }
    if let Some(why) = codex_shim::auto_repairable(paths) {
        out.push(Drift::Wrapper(why));
    }
    Ok(out)
}

fn claude_desktop_drift(ctx: &Ctx, config: &Config, account: &str) -> Result<Vec<Drift>> {
    let paths = ctx.env.paths;
    let registry = Registry::load(paths)?;
    let (Some(entry), Some(acct)) = (registry.profiles.get(account), config.account(account)) else {
        return Ok(vec![Drift::Manual(format!(
            "`{account}` has no Claude Desktop profile; run `agent-switch add claude-desktop {account}`"
        ))]);
    };
    let mut out = Vec::new();
    match check_profile(acct, &entry.dir) {
        Err(e) => out.push(Drift::SignedOut(e.to_string())),
        Ok(Session::Valid | Session::Unreadable(_)) => {}
        Ok(session) => out.push(Drift::SignedOut(format!("the Claude Desktop profile of `{account}` is {}", session.describe()))),
    }

    // Running on another profile is drift only when no instance runs on the bound one: a second copy that
    // the user opened on purpose (Open Claude) stays. Two kinds of instance count at all: one on the default
    // folder, which a Dock launch opened, and one on the profile of another saved account (a stale binding).
    // A copy started with some other `--user-data-dir` is never judged, and neither is a copy on a profile
    // while its first sign-in is under way (`add` and "Set up for Desktop" open one on purpose). After the
    // sign-in, the copy on the new profile stays out until an account is bound or that copy exits. With the
    // default-folder link turned off on purpose, a Dock launch is not judged either: the user accepted it.
    let default = default_profile(paths);
    let declined = manage::link_declined(paths);
    let signing_in = manage::sign_in_in_progress(paths, now_secs()).is_some();
    let procs = ctx.sys.processes()?;
    let running = instances(&procs, &CLAUDE);
    let new_profile = unbound_new_profile(paths, &running);
    let dirs: Vec<PathBuf> = running
        .iter()
        .filter_map(|i| match &i.profile {
            None => (!declined).then(|| canon(&default)),
            Some(dir) if new_profile.as_deref().is_some_and(|p| same_dir(&canon(dir), p)) => None,
            Some(dir) => (!signing_in && registry.entry_for_dir(&canon(dir)).is_some()).then(|| canon(dir)),
        })
        .collect();
    if !dirs.is_empty() && !dirs.iter().any(|d| same_dir(d, &entry.dir)) {
        let names: Vec<String> = dirs
            .iter()
            .map(|d| registry.entry_for_dir(d).map_or_else(|| d.display().to_string(), |(id, _)| format!("the profile of `{id}`")))
            .collect();
        out.push(Drift::WrongProfile(format!("Claude Desktop runs on {}, not on the profile of `{account}`", names.join(" and "))));
    }

    let link = link_state(&default)?;
    match (registry.link, link) {
        (true, LinkState::Symlink(to)) if !same_dir(&to, &entry.dir) => out.push(Drift::LinkElsewhere(format!(
            "the default folder links to {}, so a Dock launch does not open the profile of `{account}`",
            to.display()
        ))),
        (true, LinkState::Missing) => out.push(Drift::LinkElsewhere(format!("the default-folder link {} is gone", default.display()))),
        (true, LinkState::Real) => out.push(Drift::Manual(format!(
            "{} is a real folder where agent-switch keeps its link (Claude may have created a fresh one); check it by hand",
            default.display()
        ))),
        // Same rule as `doctor`: with the link off, a Dock launch must open the bound account's own folder.
        // Turning the link off on purpose (`default-link disable`) is respected.
        (false, LinkState::Real) if !declined => {
            let owner = registry.entry_for_dir(&default).map(|(id, _)| id.clone());
            if owner.as_deref() != Some(account) {
                let what = match owner {
                    Some(id) => format!("the profile of `{id}`"),
                    None => format!("not a registered profile ({})", session_state(&default, now_secs() as i64).describe()),
                };
                out.push(Drift::DefaultFolder(format!(
                    "a Dock launch opens {}, which is {what}, instead of the profile of `{account}`",
                    default.display()
                )));
            }
        }
        (false, state @ (LinkState::Symlink(_) | LinkState::Missing)) if manage::has_interrupted_enable(paths, &registry, &default, &state) => {
            let next = if declined { "moving the folder back" } else { "finishing the link" };
            out.push(Drift::LinkInterrupted(format!(
                "an earlier `default-link enable` stopped after it moved the default folder, so a Dock launch opens the wrong folder; {next}"
            )));
        }
        _ => {}
    }
    Ok(out)
}

/// The profile of a first sign-in that is confirmed and not bound yet, while a Claude instance still runs on
/// it. Once that instance has exited, the marker is cleared (a failure to clear is logged: the marker then only
/// shields an instance that does not exist) and there is no such profile.
fn unbound_new_profile(paths: &crate::paths::Paths, running: &[crate::macos_apps::Instance]) -> Option<PathBuf> {
    let marker = manage::signed_in_unbound(paths)?;
    let dir = canon(&marker.dir);
    if running.iter().any(|i| i.profile.as_deref().is_some_and(|p| same_dir(&canon(p), &dir))) {
        return Some(dir);
    }
    if let Err(e) = manage::end_sign_in(paths) {
        eprintln!("agent-switch: cannot clear the new-profile marker of Claude Desktop: {e}");
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Repair
// ---------------------------------------------------------------------------------------------

/// The repair steps that come before a switch. `Some(reason)` means the repair must wait.
fn prepare(ctx: &Ctx, config: &Config, drift: &Drift) -> Result<Option<String>> {
    let paths = ctx.env.paths;
    match drift {
        Drift::Wrapper(_) => {
            codex_shim::ensure_auto(paths, config, ctx.agent_switch)?;
        }
        Drift::HomeOutOfSync(_) => {
            shallow_home::ensure(paths)?; // links what is missing; safe while Codex runs
            if !shallow_home::repair(paths, true)?.fixed.is_empty() {
                let busy = busy_pids(ctx.sys, paths)?;
                if !busy.is_empty() {
                    return Ok(Some(format!("Codex is running (pids {}); its files are linked again once it quits", join_pids(&busy))));
                }
                shallow_home::repair(paths, false)?;
            }
        }
        Drift::DefaultFolder(_) | Drift::LinkInterrupted(_) => {
            // Both quit Claude without looking at its sessions, so look first.
            if let Some(busy) = claude_busy(ctx)? {
                return Ok(Some(busy));
            }
            if matches!(drift, Drift::LinkInterrupted(_)) && manage::link_declined(paths) {
                disable_default_link(ctx.env, ctx.sys, &QuitOpts::default(), QUIT_REASK, false)?;
            } else {
                enable_link_automatically(ctx)?;
            }
        }
        Drift::Identity(_) | Drift::WrongProfile(_) | Drift::LinkElsewhere(_) | Drift::SignedOut(_) | Drift::Manual(_) => {}
    }
    Ok(None)
}

/// `default-link enable` for a repair. The clone it makes first belongs to this automatic run, a failed run
/// included (a failure after the quit leaves one). The enable records it under its own lock, and only the
/// newest few recorded backups are kept.
fn enable_link_automatically(ctx: &Ctx) -> Result<()> {
    let paths = ctx.env.paths;
    let result = enable_default_link_automatically(ctx.env, ctx.sys, &QuitOpts::default(), QUIT_REASK);
    if let Err(e) = manage::prune_auto_backups(paths, KEEP_AUTO_BACKUPS) {
        eprintln!("agent-switch: cannot prune the automatic Claude folder backups: {e}");
    }
    result.map(|_| ())
}

/// The sessions that are mid-reply or waiting for a person on every running Claude profile, worded like the
/// adapter's own refusal. A profile whose sessions cannot be read adds nothing: Claude's own quit prompt
/// still protects it, and a vetoed quit is a deferral too.
fn claude_busy(ctx: &Ctx) -> Result<Option<String>> {
    let default = default_profile(ctx.env.paths);
    let mut dirs: Vec<PathBuf> = Vec::new();
    for instance in instances(&ctx.sys.processes()?, &CLAUDE) {
        let dir = canon(instance.profile.as_deref().unwrap_or(&default));
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    let mut titles = Vec::new();
    for dir in &dirs {
        if let Ok(Some(uuid)) = profile_uuid(dir) {
            if let Ok(found) = busy_sessions(dir, &uuid) {
                titles.extend(found);
            }
        }
    }
    Ok((!titles.is_empty()).then(|| format!("{BUSY_PREFIX}{}. Nothing was quit.", titles.join(", "))))
}

#[cfg(test)]
mod tests;
