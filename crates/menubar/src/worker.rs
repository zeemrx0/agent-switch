//! The background thread that hosts the watcher and runs every action that changes accounts.
//!
//! Only this thread touches the vault, the config and the state files for writing, so a menu click, a
//! notification button and an automatic switch never overlap. The UI thread sends `Cmd`s in and receives
//! `Report`s back; it never calls into the core directly.
//!
//! Quitting or restarting an app needs the user's consent. The watcher's adapter factory hands out adapters
//! that can quit an app only while `consent` is set, and `consent` is set only around a call that answers a
//! click (`Action::Relaunch`). An automatic switch therefore cannot quit Claude or ChatGPT; it asks first.
//!
//! The self-check is the one exception, and only for Claude Desktop. Its adapter may quit and reopen that
//! app, but still refuses a session that is mid-reply: the repair waits and tries again. The self-check never
//! quits ChatGPT Desktop. It repairs that app once the user has closed it, and a click on the checked item
//! (which sets `consent`) is what quits and reopens it.

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use agent_switch_core::adapters::chatgpt_desktop::ChatgptDesktop;
use agent_switch_core::adapters::claude_code::ClaudeCode;
use agent_switch_core::adapters::claude_desktop::manage::{RemovePlan, REFUSAL_LINK_ON, REFUSAL_LINK_POINTS, REFUSAL_RUNNING};
use agent_switch_core::adapters::claude_desktop::{self, ClaudeDesktop};
use agent_switch_core::adapters::surface_for;
use agent_switch_core::codex_shim::{self, Change};
use agent_switch_core::config::{Binding, Config, SurfaceKind};
use agent_switch_core::macos_apps::{QuitOpts, SystemApps};
use agent_switch_core::paths::Paths;
use agent_switch_core::policy;
use agent_switch_core::security_cli::SecurityCli;
use agent_switch_core::state::{now_secs, State};
use agent_switch_core::surface::{Env, Surface};
use agent_switch_core::usage::LiveApi;
use agent_switch_core::vault::Vault;
use agent_switch_core::watcher::{Event, Relaunch, Watcher};
use agent_switch_core::{switch, verify, Error, Result};

use crate::add_account::{self, Flow};
use crate::first_launch::{self, Outcome};
use crate::menu::{label_of, provider_title, surface_name, switch_target, Action};

/// How long `default-link enable` waits before it asks Claude to quit again.
const DEFAULT_LINK_REASK: Duration = Duration::from_secs(2);

pub enum Cmd {
    Do(Action),
    Stop,
}

/// What the worker tells the UI thread.
#[derive(Debug)]
pub enum Report {
    /// A watcher event, already written to the event log.
    Event(Event),
    /// Something the user should read: the result of a click, or why it did nothing. `dialog` also shows it in
    /// a dialog, for a click the user confirmed in one.
    Notice { title: String, body: String, dialog: bool },
    Failure { title: String, body: String, dialog: bool, button: Option<(&'static str, Action)> },
    /// A Desktop switch was refused because these sessions are mid-reply; the menu offers "Switch anyway".
    Busy { kind: SurfaceKind, account: Option<String>, titles: String },
    /// Config or state may have changed.
    Changed,
    /// The worker finished one action, whatever its outcome. `switch` names the switch (Desktop or CLI) the action was,
    /// so the menu can stop showing it as in progress.
    Done { switch: Option<(SurfaceKind, String)> },
    /// The thread ended; the text says why.
    Exited(String),
}

pub enum StartError {
    /// Another process holds the watcher lock.
    Busy(String),
    Failed(String),
}

pub struct Handle {
    tx: Sender<Cmd>,
    join: JoinHandle<()>,
}

impl Handle {
    pub fn send(&self, action: Action) {
        let _ = self.tx.send(Cmd::Do(action));
    }

    /// Ask the thread to finish its current job and stop; wait up to `wait` for it.
    pub fn stop(self, wait: Duration) -> bool {
        let _ = self.tx.send(Cmd::Stop);
        let deadline = std::time::Instant::now() + wait;
        while !self.join.is_finished() {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.join.join();
        true
    }
}

/// Start the thread and wait until it holds the watcher lock (or learns that it cannot).
pub fn spawn(report: impl Fn(Report) + Send + Sync + 'static) -> std::result::Result<Handle, StartError> {
    let report: Arc<dyn Fn(Report) + Send + Sync> = Arc::new(report);
    let (tx, rx) = mpsc::channel();
    let (ready_tx, ready_rx) = mpsc::channel();
    let join = std::thread::Builder::new()
        .name("watcher".into())
        .spawn(move || run(report, rx, ready_tx))
        .map_err(|e| StartError::Failed(format!("cannot start the watcher thread: {e}")))?;
    match ready_rx.recv() {
        Ok(Ok(())) => Ok(Handle { tx, join }),
        Ok(Err(start)) => {
            let _ = join.join();
            Err(start)
        }
        Err(_) => Err(StartError::Failed("the watcher thread ended before it started".into())),
    }
}

/// Claude Desktop, allowed to quit because the user clicked. `force` holds the session titles the user
/// agreed to end; a different busy session still refuses the switch.
fn claude_desktop_surface(force: Option<&str>) -> ClaudeDesktop {
    let desktop = ClaudeDesktop::production().with_restart();
    match force {
        Some(titles) => desktop.with_force_if_only(titles),
        None => desktop,
    }
}

/// The adapter of the background self-check. Claude Desktop may be quit (never mid-reply). ChatGPT Desktop
/// may not: its adapter refuses while the app runs, and the check waits for the app to close.
fn background_repair_surface(kind: SurfaceKind) -> Box<dyn Surface> {
    match kind {
        SurfaceKind::ChatgptDesktop => surface_for(kind),
        other => consenting_surface(other),
    }
}

/// An adapter that may quit and reopen its app, because the user clicked for it.
fn consenting_surface(kind: SurfaceKind) -> Box<dyn Surface> {
    match kind {
        SurfaceKind::ClaudeDesktop => Box::new(claude_desktop_surface(None)),
        // Other programs that use ~/.codex (an IDE extension, for example) are never stopped from here.
        SurfaceKind::ChatgptDesktop => Box::new(ChatgptDesktop::production().with_quit(Box::new(|_| false))),
        other => surface_for(other),
    }
}

fn run(report: Arc<dyn Fn(Report) + Send + Sync>, rx: mpsc::Receiver<Cmd>, ready: Sender<std::result::Result<(), StartError>>) {
    let setup = || -> Result<(Paths, Vault)> {
        let paths = Paths::from_env()?;
        Ok((paths, Vault::new(Arc::new(SecurityCli::default()))))
    };
    let (paths, vault) = match setup() {
        Ok(v) => v,
        Err(e) => {
            let _ = ready.send(Err(StartError::Failed(e.to_string())));
            return;
        }
    };
    let env = Env { paths: &paths, vault: &vault };
    let api = LiveApi::production();
    let consent = Cell::new(false);
    let factory = |kind: SurfaceKind| -> Box<dyn Surface> {
        if consent.get() {
            consenting_surface(kind)
        } else {
            surface_for(kind)
        }
    };
    // A click on a checked item sets `consent`, and only then may the check quit ChatGPT.
    let repair = |kind: SurfaceKind| -> Box<dyn Surface> {
        if consent.get() {
            consenting_surface(kind)
        } else {
            background_repair_surface(kind)
        }
    };
    let mut watcher = match Watcher::start(&env, &api, &factory) {
        Ok(w) => w,
        Err(Error::LockBusy(m)) => {
            let _ = ready.send(Err(StartError::Busy(m)));
            return;
        }
        Err(e) => {
            let _ = ready.send(Err(StartError::Failed(e.to_string())));
            return;
        }
    };
    {
        let report = report.clone();
        watcher.on_event(move |e| report(Report::Event(e.clone())));
    }
    watcher.self_heal(&repair, Box::new(SystemApps), agent_switch_path(&paths));
    let _ = ready.send(Ok(()));

    // Only the copy that holds the watcher lock gets here, so a second copy never takes the first launch.
    match first_launch::check(&env, &ClaudeCode::production()) {
        Outcome::NotFirst => {}
        Outcome::NothingSaved(why) => crate::log_line(&why),
        Outcome::Saved { notice: body, skipped } => {
            for why in skipped {
                crate::log_line(&why);
            }
            report(Report::Notice { title: "agent-switch".into(), body, dialog: false });
            report(Report::Changed);
        }
    }

    let mut job = Job { env: &env, consent: &consent, watcher };
    let mut next_tick = 0u64;
    let reason = loop {
        let now = now_secs();
        if now >= next_tick {
            let result = catch_unwind(AssertUnwindSafe(|| job.watcher.tick(now)));
            match result {
                Ok(Ok(())) => {}
                Ok(Err(e)) => crate::log_line(&format!("watcher pass failed: {e}")),
                Err(_) => break "the watcher pass panicked".to_string(),
            }
            next_tick = now_secs() + job.watcher.wait_secs(now_secs());
            report(Report::Changed);
        }
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Cmd::Do(action)) => {
                let wakes_watcher = matches!(action, Action::SetSurfaceAuto(_, true));
                let forceable = forceable_kind(&action);
                let confirmed = matches!(action, Action::LogOut(_) | Action::EnableDefaultLink);
                let switch = switch_target(&action);
                let outcome = catch_unwind(AssertUnwindSafe(|| job.handle(action.clone())));
                match outcome {
                    Ok(Ok(Some(body))) => report(Report::Notice { title: "agent-switch".into(), body, dialog: confirmed }),
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => {
                        crate::log_line(&format!("menu action {action:?} failed: {e}"));
                        if let (Some((kind, account)), Some(titles)) = (forceable, claude_desktop::session_mirror::busy_titles_in(&e.to_string())) {
                            report(Report::Busy { kind, account, titles });
                            report(Report::Failure {
                                title: "Claude is still working".into(),
                                body: "Wait for Claude to finish and try again, or choose Switch anyway from the menu to end the current reply.".into(),
                                dialog: false,
                                button: None,
                            });
                        } else {
                            report(action_failure(&paths, &action, &e, confirmed));
                        }
                    }
                    Err(_) => break "an action panicked".to_string(),
                }
                if wakes_watcher {
                    next_tick = 0;
                }
                report(Report::Done { switch });
                report(Report::Changed);
            }
            Ok(Cmd::Stop) | Err(RecvTimeoutError::Disconnected) => break "stopped".to_string(),
            Err(RecvTimeoutError::Timeout) => {}
        }
    };
    report(Report::Exited(reason));
}

fn action_failure(paths: &Paths, action: &Action, error: &Error, confirmed: bool) -> Report {
    let sign_in = match (error, action) {
        (Error::ClaudeLoginIncomplete(_), _) => Some(SurfaceKind::ClaudeCli),
        (Error::SignInRequired(_), Action::Verify(kind)) => Some(*kind),
        _ => None,
    };
    if let Some(kind) = sign_in {
        let config = Config::load(paths).ok();
        let account = config.as_ref().and_then(|c| policy::current_account(c, &State::load(paths).unwrap_or_default(), kind));
        let name = config.as_ref().zip(account.as_deref()).map(|(c, id)| label_of(c, id));
        let who = name.map_or_else(|| "your account".to_string(), |name| format!("“{name}”"));
        let place = if kind == SurfaceKind::ClaudeDesktop { "Claude Desktop" } else { "the Terminal window that opens" };
        return Report::Failure {
            title: format!("Sign in to {} again", surface_name(kind)),
            body: format!("Choose Sign In and follow the prompts in {place} to sign in as {who}."),
            dialog: true,
            button: Some(("Sign In", Action::SignIn { kind, account })),
        };
    }

    let body = match (error, action) {
        (Error::LockBusy(_) | Error::Timeout(_), _) => "Wait for the current operation to finish, then try again.",
        (Error::Keychain(_), _) => "Unlock your login keychain and approve any Keychain prompt, then try again.",
        (Error::QuitVetoed { .. }, _) => "Answer the app’s open dialog, then try again.",
        (Error::Config(_), _) => "Open Logs to find the config entry that needs attention. Correct it, then try again.",
        (Error::Io { source, .. }, _) if source.kind() == std::io::ErrorKind::PermissionDenied => {
            "Open Logs to find which file Agent Switch needs to access. Check its permissions, then try again."
        }
        (Error::SymlinkedFile(_) | Error::SymlinkedParent(_), _) => {
            "Open Logs to find the linked settings file or folder. Use a regular file or folder there, then try again."
        }
        (Error::Invalid(why), _) if why.contains("waiting for a running Codex CLI process") => {
            "Exit the running Codex CLI sessions, then select the account again."
        }
        (Error::Invalid(why), _) if why.contains("waiting for ChatGPT to close") || why.contains(agent_switch_core::adapters::chatgpt_desktop::IN_USE) => {
            "Quit ChatGPT and exit any Codex CLI sessions using the same login. Then select the account again."
        }
        (Error::Invalid(why), Action::LogOut(_)) if why.contains("default folder is linked") => {
            "Switch Claude Desktop to another account, or run `agent-switch default-link disable` in Terminal. Then try logging out again."
        }
        (_, Action::SignIn { kind: SurfaceKind::ClaudeDesktop, .. }) => "Open Claude Desktop from its account in the Claude menu and sign in there. Open Logs if it still won’t open.",
        (_, Action::SignIn { .. } | Action::AddAccount(_) | Action::SaveCurrentLogin(_) | Action::SetUpDesktop(_)) => {
            "Open Terminal and try again from the Agent Switch menu. Open Logs if Terminal still doesn’t open."
        }
        (_, Action::LogOut(_)) => "If Claude Desktop is using this account, switch it to another account before retrying. Open Logs for the reason this attempt failed.",
        (_, Action::EnableDefaultLink) => "Quit Claude Desktop and try again. If the Dock setup still fails, open Logs for the reason.",
        (_, Action::Verify(_) | Action::Bind(..) | Action::RelaunchApp(_) | Action::SwitchApp(..) | Action::ForceRelaunch { .. } | Action::Relaunch { .. }) => {
            "Finish any work in the app you’re switching, then select the account again. If it still fails, open Logs for the reason."
        }
        _ => "Try the action again. If it still fails, open Logs for the reason.",
    };
    let title = match action {
        Action::LogOut(_) => "Could not finish logging out",
        Action::EnableDefaultLink => "Could not set up the Dock shortcut",
        Action::SignIn { .. } => "Could not open sign-in",
        Action::Verify(_) => "Could not check the account",
        _ => "Could not finish the action",
    };
    Report::Failure { title: title.into(), body: body.into(), dialog: confirmed, button: Some(("Open Logs", Action::OpenLogs)) }
}

/// The `agent-switch` executable that a Codex wrapper calls: the one next to this app, else one installed
/// on the machine.
fn agent_switch_path(paths: &Paths) -> Option<std::path::PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("agent-switch")))
        .filter(|p| p.is_file())
        .or_else(|| codex_shim::find_cli(paths))
}

/// The surface (and, for an account click, the account) of a click whose busy refusal can be forced from
/// the menu. A refused account click is rolled back to the previous binding, so the offer must name the
/// account for "Switch anyway" to switch to it.
fn forceable_kind(action: &Action) -> Option<(SurfaceKind, Option<String>)> {
    match action {
        Action::RelaunchApp(kind @ SurfaceKind::ClaudeDesktop) | Action::Verify(kind @ SurfaceKind::ClaudeDesktop) => Some((*kind, None)),
        Action::SwitchApp(kind @ SurfaceKind::ClaudeDesktop, id) => Some((*kind, Some(id.clone()))),
        Action::ForceRelaunch { kind: kind @ SurfaceKind::ClaudeDesktop, account, .. } => Some((*kind, account.clone())),
        _ => None,
    }
}

struct Job<'a> {
    env: &'a Env<'a>,
    consent: &'a Cell<bool>,
    watcher: Watcher<'a>,
}

/// What a pick leaves once the switch is over. The priority follows the binding: a switch that went through
/// makes `id` the surface's first priority, and so does a failure that leaves the binding on `id` (the app
/// did not come up signed in, or putting the previous binding back failed). A binding that was put back
/// leaves the priority alone.
fn settle_pick(paths: &Paths, kind: SurfaceKind, id: &str, label: &str, switched: Result<Option<String>>) -> Result<Option<String>> {
    let cause = match switched {
        Ok(mirrored) => {
            switch::promote(paths, kind, id)?;
            return Ok(mirrored);
        }
        Err(cause) => cause,
    };
    let stays = Config::load(paths).is_ok_and(|c| c.surfaces.get(kind).account_id() == Some(id));
    let promoted = if stays { switch::promote(paths, kind, id).err().map_or_else(String::new, |e| format!(" {e}")) } else { String::new() };
    let text = match cause {
        // A failed switch already says what happened to the binding.
        Error::Invalid(text) if text.starts_with("Switching ") => text,
        other => format!("{} is bound to {label}, but switching failed: {other}", surface_name(kind)),
    };
    Err(Error::Invalid(format!("{text}{promoted}")))
}

impl Job<'_> {
    /// After a pick for the Codex CLI: when the CLI now has its own home, make sure the `codex` launcher is the
    /// wrapper that gives it that login. Does nothing after `codex-shim uninstall` (only `codex-shim install`
    /// or a click on the checked Codex CLI item lifts that), and a pick for the ChatGPT app never installs it.
    /// Returns the line for `menubar.log`, or `None` when there is nothing to say. A failure is only logged;
    /// it never blocks the switch.
    fn ensure_codex_shim(&self, kind: SurfaceKind) -> Option<String> {
        if kind != SurfaceKind::CodexCli {
            return None;
        }
        let config = Config::load(self.env.paths).ok()?;
        let cli = agent_switch_path(self.env.paths);
        let launcher = codex_shim::launcher_path(self.env.paths);
        match codex_shim::ensure_auto(self.env.paths, &config, cli.as_deref()) {
            Ok(None | Some(Change::Unchanged)) => None,
            Ok(Some(Change::Installed { .. })) => Some(format!("codex wrapper installed at {}: the Codex CLI uses its own login", launcher.display())),
            Ok(Some(Change::Refreshed)) => Some(format!("codex wrapper at {} was written again", launcher.display())),
            Err(e) => Some(format!("codex wrapper not installed at {}: {e}", launcher.display())),
        }
    }

    fn note_codex_shim(&self, kind: SurfaceKind) {
        if let Some(line) = self.ensure_codex_shim(kind) {
            crate::log_line(&line);
        }
    }

    /// Point the app at `id` and restart it. The caller holds the user's consent for the restart.
    /// `force` holds the session titles the user agreed to end (Claude Desktop). When `rollback` is set and
    /// the switch is refused or fails before the app is touched, the binding goes back to it.
    /// Returns what session mirroring did (Claude Desktop only), for the message to the user.
    fn switch_and_restart(&self, config: &Config, kind: SurfaceKind, id: &str, force: Option<&str>, rollback: Option<&Binding>) -> Result<Option<String>> {
        let env = self.env;
        let activate = |surface: &dyn Surface| switch::activate(env, config, surface, id).map_err(|e| self.restore_binding(config, kind, id, rollback, e));
        if kind == SurfaceKind::ClaudeDesktop {
            let desktop = claude_desktop_surface(force);
            activate(&desktop)?;
            desktop.restart(env)?;
            return Ok(desktop.mirror_summary().or_else(|| desktop.mirror_warning().map(|w| format!("warning: {w}"))));
        }
        let surface = consenting_surface(kind);
        activate(surface.as_ref())?;
        surface.restart(env)?;
        Ok(None)
    }

    /// A failed switch must not leave the binding on an account the app never moved to. Returns the error
    /// to show, which says what happened to the binding.
    fn restore_binding(&self, config: &Config, kind: SurfaceKind, id: &str, rollback: Option<&Binding>, cause: Error) -> Error {
        let Some(previous) = rollback else { return cause };
        let label = label_of(config, id);
        let reason = cause.to_string();
        let reason = reason.trim_end_matches('.');
        let outcome = match switch::bind(self.env.paths, kind, previous.clone()) {
            Ok(restored) => {
                let was = previous.account_id().map_or_else(|| "unmanaged".to_string(), |p| label_of(&restored, p));
                format!("The binding was put back on {was}.")
            }
            Err(e) => format!("The binding stays on {label} because putting the previous one back failed: {e}."),
        };
        Error::Invalid(format!("Switching {} to {label} failed: {reason}. {outcome}", surface_name(kind)))
    }

    /// Bind `id` and switch the running app to it; a refusal restores the previous binding. Only a switch that
    /// went through makes `id` the surface's first priority, so a rollback has no priority to restore.
    fn switch_to(&self, kind: SurfaceKind, id: &str, force: Option<&str>) -> Result<Option<String>> {
        let paths = self.env.paths;
        if kind == SurfaceKind::ClaudeDesktop {
            claude_desktop::manage::adopt_default_folder(self.env, &SystemApps, id)?;
        }
        let previous = Config::load(paths)?.surfaces.get(kind).clone();
        let config = switch::bind(paths, kind, Binding::Account(id.to_string()))?;
        let label = label_of(&config, id);
        let settled = settle_pick(paths, kind, id, &label, self.switch_and_restart(&config, kind, id, force, Some(&previous)));
        self.note_codex_shim(kind);
        Ok(Some(on_account(kind, &label, settled?)))
    }

    fn relaunch_bound(&self, kind: SurfaceKind, force: Option<&str>) -> Result<Option<String>> {
        let config = Config::load(self.env.paths)?;
        let id = bound_account(&config, kind)?;
        let mirrored = self.switch_and_restart(&config, kind, &id, force, None)?;
        Ok(Some(on_account(kind, &label_of(&config, &id), mirrored)))
    }

    /// Remove `id` from agent-switch like `agent-switch remove`, in one locked step. Every surface that is
    /// bound to the account or has it active becomes unmanaged, because the plain removal refuses an
    /// account in use. The login that the provider's own app holds is not touched, and neither is Claude
    /// Desktop's original data folder. The text starts with the verdict, so a cut-off keeps it.
    fn log_out(&self, id: &str) -> Result<String> {
        let paths = self.env.paths;
        let label = label_of(&Config::load(paths)?, id);
        // Refuses, before anything changes, while Claude Desktop holds the account's profile.
        let plan = || claude_desktop::manage::plan_remove(paths, &SystemApps, id).map_err(|e| desktop_refusal(&label, e));
        let (_, profile) = switch::remove_account_unmanaging(paths, self.env.vault, id, plan).map_err(|e| not_logged_out(&label, &e))?;
        let mut said = format!("{label} was logged out: its saved login was removed from agent-switch.");
        if let Some(plan) = profile {
            let released = matches!(plan, RemovePlan::Release(_));
            claude_desktop::manage::finish_remove(paths, id, &plan).map_err(|e| Error::Invalid(format!("{label} was logged out, but a follow-up step failed: {e}")))?;
            if released {
                said.push_str(&format!(" Claude Desktop's own data folder was kept. It stays signed in as {label} until you sign out inside Claude."));
            }
        }
        Ok(said)
    }

    /// Make the default folder a link to the bound (else active) account's profile, like `agent-switch
    /// default-link enable`: Claude quits, the folder is backed up and verified, then moved aside. Only a click that the
    /// user confirmed in a dialog reaches this. The text starts with the verdict, so a cut-off keeps it.
    fn enable_default_link(&self) -> Result<String> {
        let paths = self.env.paths;
        let report = claude_desktop::manage::enable_default_link(self.env, &SystemApps, &QuitOpts::default(), DEFAULT_LINK_REASK, false)
            .map_err(|e| Error::Invalid(format!("The Dock launch was not changed: {e}")))?;
        if !report.changed {
            return Ok(format!("Nothing changed: {}.", report.notes.join("; ").trim_end_matches('.')));
        }
        Ok(dock_link_message(&Config::load(paths)?, &report))
    }

    /// Do what a click asked for. `Ok(Some(text))` is a message for the user.
    fn handle(&mut self, action: Action) -> Result<Option<String>> {
        let paths = self.env.paths;
        match action {
            Action::Bind(kind, binding) => {
                // The user's pick: bound and made the first priority, even if the activation below fails.
                let config = switch::choose(paths, kind, binding.clone())?;
                self.note_codex_shim(kind);
                let Some(id) = binding.account_id() else {
                    return Ok(Some(format!("{} is unmanaged now; agent-switch will not touch it.", surface_name(kind))));
                };
                let label = label_of(&config, id);
                if kind.is_desktop() {
                    // Switching a Desktop app means quitting it, which only a Relaunch click may do.
                    return Ok(Some(format!("{} is bound to {label}. Choose Relaunch to switch the running app.", surface_name(kind))));
                }
                switch::activate(self.env, &config, surface_for(kind).as_ref(), id).map_err(|e| match e {
                    Error::ClaudeLoginIncomplete(_) | Error::Keychain(_) | Error::LockBusy(_) => e,
                    other => Error::Invalid(format!("{} is bound to {label}, but switching failed: {other}", surface_name(kind))),
                })?;
                Ok(Some(format!("{} now uses {label}.", surface_name(kind))))
            }
            Action::SetSurfaceAuto(kind, on) => {
                Config::update(paths, |config| {
                    config.auto.set_enabled_for(kind, on);
                    Ok(())
                })?;
                Ok(None)
            }
            Action::MovePriority { kind, account, up } => {
                Config::update(paths, |config| config.move_priority(kind, &account, up))?;
                Ok(None)
            }
            Action::SetCodexMode(mode) => {
                Config::update(paths, |config| {
                    config.auto.codex_cli_mode = mode;
                    Ok(())
                })?;
                Ok(None)
            }
            Action::RelaunchApp(kind) => self.relaunch_bound(kind, None),
            Action::ForceRelaunch { kind, account: None, titles } => self.relaunch_bound(kind, Some(&titles)),
            Action::ForceRelaunch { kind, account: Some(id), titles } => self.switch_to(kind, &id, Some(&titles)),
            Action::SwitchApp(kind, id) => self.switch_to(kind, &id, None),
            Action::OpenClaude => {
                let config = Config::load(paths)?;
                let id = bound_account(&config, SurfaceKind::ClaudeDesktop)?;
                let label = label_of(&config, &id);
                let opened = claude_desktop::open_account_profile(&SystemApps, paths, &id)?;
                Ok(Some(if opened { format!("Opened Claude on {label}.") } else { format!("Claude is already open on {label}.") }))
            }
            Action::EnableDefaultLink => self.enable_default_link().map(Some),
            Action::AddAccount(provider) => {
                add_account::open_terminal(paths, provider, Flow::New)?;
                Ok(Some(format!("Opened Terminal to add a {} account.", provider_title(provider))))
            }
            Action::SetUpDesktop(id) => {
                add_account::open_desktop_setup(paths, &id)?;
                Ok(Some(format!("Opened Terminal to set up Claude Desktop for {}.", label_of(&Config::load(paths)?, &id))))
            }
            Action::SaveCurrentLogin(provider) => {
                add_account::open_terminal(paths, provider, Flow::Current)?;
                Ok(Some(format!("Opened Terminal to save the current {} login.", provider_title(provider))))
            }
            Action::SignIn { kind, account } => {
                let config = Config::load(paths)?;
                let account = account.as_deref().or(config.surfaces.get(kind).account_id());
                if let Some(id) = account {
                    if !config.account(id).is_some_and(|a| a.provider == kind.provider()) {
                        return Err(Error::NotFound(format!("account `{id}` for {kind}")));
                    }
                }
                if kind == SurfaceKind::ClaudeDesktop {
                    let id = account.ok_or_else(|| Error::NotFound("a Claude Desktop account".into()))?;
                    claude_desktop::open_account_profile(&SystemApps, paths, id)?;
                    return Ok(None);
                }
                let live_claude = kind == SurfaceKind::ClaudeCli
                    && matches!(ClaudeCode::production().current_identity(self.env), Ok(None) | Err(Error::ClaudeLoginIncomplete(_)));
                add_account::open_sign_in(paths, kind, account, live_claude)?;
                Ok(None)
            }
            Action::LogOut(id) => self.log_out(&id).map(Some),
            Action::Relaunch { kind, event_id } => {
                self.consent.set(true);
                let result = self.watcher.relaunch(kind, &event_id, now_secs());
                self.consent.set(false);
                let config = Config::load(paths)?;
                Ok(Some(match result? {
                    Relaunch::Done { to, .. } => format!("{} is on {}.", surface_name(kind), label_of(&config, &to)),
                    Relaunch::Stale(why) => format!("Nothing changed: {why}."),
                }))
            }
            Action::Verify(kind) => {
                // The click is the user's consent to quit the app, ChatGPT included.
                self.consent.set(true);
                let result = self.verify(kind);
                self.consent.set(false);
                result.map(Some)
            }
            Action::OpenLogs | Action::SetLoginItem(_) | Action::Quit => Ok(None), // handled on the UI thread
        }
    }

    /// The click on a "Use for ..." item that is already checked: look at the surface now and repair what
    /// differs. The text is the result for the notice line. A repair that waits or fails is an error, so the
    /// click is not mistaken for a success, and a busy Claude session reaches the "Switch anyway" offer.
    fn verify(&mut self, kind: SurfaceKind) -> Result<String> {
        let outcome = self.watcher.verify_now(kind, now_secs())?;
        verdict(kind, outcome)
    }
}

/// The message of a check: the text for a surface that is right or was repaired, an error for one that is not.
fn verdict(kind: SurfaceKind, outcome: verify::Outcome) -> Result<String> {
    let said = outcome.summary(kind);
    match outcome {
        verify::Outcome::Unmanaged | verify::Outcome::Verified { .. } | verify::Outcome::Repaired { .. } => Ok(said),
        verify::Outcome::NeedsUser { sign_in: true, .. } => Err(Error::SignInRequired(said)),
        verify::Outcome::Deferred(_) | verify::Outcome::Failed(_) | verify::Outcome::Recurring(_) | verify::Outcome::NeedsUser { .. } => Err(Error::Invalid(said)),
    }
}

/// The refusal of `plan_remove`, worded for the menu: what stopped the log out and what to do.
fn desktop_refusal(label: &str, cause: Error) -> Error {
    let Error::Invalid(text) = &cause else { return cause };
    if text.contains(REFUSAL_LINK_ON) {
        Error::Invalid(format!("Claude's default folder is linked to {label}'s data (default-link is on). Run `agent-switch default-link disable` in Terminal, then log out {label} again."))
    } else if text.contains(REFUSAL_LINK_POINTS) {
        Error::Invalid(format!("Claude Desktop is using this account (the default folder is linked to its profile). Switch Claude Desktop to another account, or run `agent-switch default-link disable` in Terminal, then log out {label} again."))
    } else if text.contains(REFUSAL_RUNNING) {
        Error::Invalid(format!("Claude Desktop is using this account. Switch Claude Desktop to another account and quit Claude, then log out {label} again."))
    } else {
        cause
    }
}

/// "Personal was not logged out: <reason>", the verdict first.
fn not_logged_out(label: &str, cause: &Error) -> Error {
    let reason = cause.to_string();
    Error::Invalid(format!("{label} was not logged out: {}.", reason.trim_end_matches('.')))
}

/// "Claude Desktop is on Team." plus the session-mirroring result when there is one.
/// What the user reads after the Dock link was made. It names the account the link actually points at,
/// which can be the active one when the bound account could not be used.
fn dock_link_message(config: &Config, report: &claude_desktop::manage::LinkReport) -> String {
    let linked = report.linked.as_deref().map_or_else(|| "the linked account".to_string(), |id| label_of(config, id));
    let mut said = format!("Dock and Spotlight now open Claude on {linked}. Claude was closed; open it from the Dock.");
    if let Some(bound) = bound_account(config, SurfaceKind::ClaudeDesktop).ok().filter(|id| report.linked.as_deref().is_some_and(|l| l != id)) {
        said.push_str(&format!(" {} is the bound account, but it was not usable, so the link follows the active one.", label_of(config, &bound)));
    }
    if let Some(parked) = &report.parked {
        said.push_str(&format!(" The signed-out folder was backed up and parked at {}; `agent-switch default-link disable` puts it back.", parked.display()));
    }
    said
}

fn on_account(kind: SurfaceKind, label: &str, mirrored: Option<String>) -> String {
    match mirrored {
        Some(m) => format!("{} is on {label}. {m}", surface_name(kind)),
        None => format!("{} is on {label}.", surface_name(kind)),
    }
}

fn bound_account(config: &Config, kind: SurfaceKind) -> Result<String> {
    match config.surfaces.get(kind) {
        Binding::Account(id) => Ok(id.clone()),
        Binding::Unmanaged => Err(Error::Invalid(format!("{} is unmanaged; choose an account for it first", surface_name(kind)))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_switch_core::config::{Account, Provider};
    use agent_switch_core::keychain::MemoryKeychain;
    use agent_switch_core::state::State;
    use agent_switch_core::usage::LiveApi;

    /// A real home in a temp folder with fake keychain; the worker's pure handlers run against it.
    struct Home {
        _dir: tempfile::TempDir,
        paths: Paths,
        vault: Vault,
    }

    fn home() -> Home {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(dir.path());
        let mut config = Config::default();
        for (id, provider) in [("a", Provider::Claude), ("b", Provider::Claude)] {
            config.add_account(Account { id: id.into(), provider, label: id.to_uppercase(), email: None, uuid: None }).unwrap();
        }
        config.surfaces = Default::default();
        config.save(&paths).unwrap();
        Home { _dir: dir, paths, vault: Vault::new(Arc::new(MemoryKeychain::new())) }
    }

    fn with_job<T>(h: &Home, body: impl FnOnce(&mut Job) -> T) -> T {
        let env = Env { paths: &h.paths, vault: &h.vault };
        let api = LiveApi::production();
        let consent = Cell::new(false);
        let factory = |k: SurfaceKind| surface_for(k);
        let watcher = Watcher::new(&env, &api, &factory);
        let mut job = Job { env: &env, consent: &consent, watcher };
        body(&mut job)
    }

    #[test]
    fn surface_auto_switch_priority_and_codex_mode_are_saved_to_the_config() {
        let h = home();
        with_job(&h, |job| {
            job.handle(Action::SetSurfaceAuto(SurfaceKind::ClaudeCli, true)).unwrap();
            job.handle(Action::MovePriority { kind: SurfaceKind::ClaudeCli, account: "b".into(), up: true }).unwrap();
            job.handle(Action::SetCodexMode(agent_switch_core::config::CodexCliMode::Notify)).unwrap();
            // An account that is not in the list (here: the wrong provider's surface) changes nothing.
            assert!(job.handle(Action::MovePriority { kind: SurfaceKind::CodexCli, account: "a".into(), up: true }).is_err());
        });
        let c = Config::load(&h.paths).unwrap();
        assert!(c.auto.enabled_for(SurfaceKind::ClaudeCli));
        assert!(!c.auto.enabled_for(SurfaceKind::ClaudeDesktop), "the other surfaces keep their value");
        assert_eq!(c.priority(SurfaceKind::ClaudeCli), ["b", "a"]);
        assert_eq!(c.priority(SurfaceKind::ClaudeDesktop), ["a", "b"], "each surface has its own order");
        assert_eq!(c.auto.codex_cli_mode, agent_switch_core::config::CodexCliMode::Notify);
    }

    #[test]
    fn choosing_unmanaged_and_a_desktop_account_only_change_the_binding() {
        let h = home();
        with_job(&h, |job| {
            let said = job.handle(Action::Bind(SurfaceKind::ClaudeDesktop, Binding::parse("b"))).unwrap().unwrap();
            assert!(said.contains("bound to B") && said.contains("Relaunch"), "{said}");
            let said = job.handle(Action::Bind(SurfaceKind::ClaudeCli, Binding::Unmanaged)).unwrap().unwrap();
            assert!(said.contains("unmanaged"), "{said}");
        });
        let c = Config::load(&h.paths).unwrap();
        assert_eq!(c.surfaces.claude_desktop, Binding::parse("b"));
        assert_eq!(c.priority.claude_desktop, ["b", "a"], "a pick is the first priority");
    }

    #[test]
    fn picking_a_cli_account_makes_it_the_first_priority_even_if_activation_fails() {
        let h = home();
        with_job(&h, |job| {
            // No saved login in the fake keychain, so the activation fails; the choice stays.
            assert!(job.handle(Action::Bind(SurfaceKind::ClaudeCli, Binding::parse("b"))).is_err());
        });
        let c = Config::load(&h.paths).unwrap();
        assert_eq!(c.surfaces.claude_cli, Binding::parse("b"));
        assert_eq!(c.priority.claude_cli, ["b", "a"]);
    }

    #[test]
    fn a_desktop_pick_that_switched_but_did_not_come_up_keeps_the_binding_and_is_the_first_priority() {
        let h = home();
        switch::bind(&h.paths, SurfaceKind::ClaudeDesktop, Binding::parse("b")).unwrap();
        let came_up_late = Err(Error::Invalid("Claude did not come up signed in".into()));
        let said = settle_pick(&h.paths, SurfaceKind::ClaudeDesktop, "b", "B", came_up_late).unwrap_err().to_string();
        assert!(said.starts_with("Claude Desktop is bound to B, but switching failed"), "{said}");
        assert_eq!(Config::load(&h.paths).unwrap().priority.claude_desktop, ["b", "a"]);

        // A refused switch put the binding back, so nothing moves up.
        let refused = Err(Error::Invalid("Switching Claude Desktop to A failed: no saved login. The binding was put back on B.".into()));
        assert!(settle_pick(&h.paths, SurfaceKind::ClaudeDesktop, "a", "A", refused).is_err());
        assert_eq!(Config::load(&h.paths).unwrap().priority.claude_desktop, ["b", "a"]);
    }

    #[test]
    fn a_desktop_pick_whose_binding_could_not_be_put_back_is_the_first_priority() {
        let h = home();
        switch::bind(&h.paths, SurfaceKind::ClaudeDesktop, Binding::parse("b")).unwrap();
        let stuck = Err(Error::Invalid(
            "Switching Claude Desktop to B failed: no saved login. The binding stays on B because putting the previous one back failed: locked.".into(),
        ));
        let said = settle_pick(&h.paths, SurfaceKind::ClaudeDesktop, "b", "B", stuck).unwrap_err().to_string();
        assert!(said.starts_with("Switching Claude Desktop to B failed"), "{said}");
        assert_eq!(Config::load(&h.paths).unwrap().priority.claude_desktop, ["b", "a"]);
    }

    #[test]
    fn relaunch_and_open_need_a_bound_app_and_a_click_for_a_stale_event_changes_nothing() {
        let h = home();
        with_job(&h, |job| {
            assert!(job.handle(Action::RelaunchApp(SurfaceKind::ChatgptDesktop)).unwrap_err().to_string().contains("unmanaged"));
            assert!(job.handle(Action::OpenClaude).unwrap_err().to_string().contains("unmanaged"));
            let said = job.handle(Action::Relaunch { kind: SurfaceKind::ClaudeDesktop, event_id: "gone".into() }).unwrap().unwrap();
            assert!(said.starts_with("Nothing changed:") && said.contains("no longer current"), "{said}");
            assert!(!job.consent.get(), "consent is given only during the click");
        });
    }

    #[test]
    fn switching_a_desktop_app_to_an_account_of_the_wrong_provider_is_refused_before_anything_restarts() {
        let h = home();
        with_job(&h, |job| {
            assert!(job.handle(Action::SwitchApp(SurfaceKind::ChatgptDesktop, "a".into())).is_err());
            assert!(job.handle(Action::SwitchApp(SurfaceKind::ClaudeDesktop, "missing".into())).is_err());
        });
        let c = Config::load(&h.paths).unwrap();
        assert_eq!(c.surfaces.chatgpt_desktop, Binding::Unmanaged);
        assert_eq!(c.surfaces.claude_desktop, Binding::Unmanaged);
    }

    #[test]
    fn binding_a_surface_to_an_account_of_the_wrong_provider_is_refused() {
        let h = home();
        with_job(&h, |job| {
            assert!(job.handle(Action::Bind(SurfaceKind::CodexCli, Binding::parse("a"))).is_err());
        });
        assert_eq!(Config::load(&h.paths).unwrap().surfaces.codex_cli, Binding::Unmanaged);
    }

    #[test]
    fn force_relaunch_uses_forced_surface() {
        assert!(claude_desktop_surface(Some("Fix login")).is_forced());
        assert!(!claude_desktop_surface(None).is_forced(), "a plain relaunch never ends work in progress");
        let h = home();
        with_job(&h, |job| {
            // It needs a bound account, like Relaunch, and only a busy refusal of Claude Desktop is forceable.
            let force = Action::ForceRelaunch { kind: SurfaceKind::ClaudeDesktop, account: None, titles: "Fix login".into() };
            assert!(job.handle(force).unwrap_err().to_string().contains("unmanaged"));
        });
        let desktop = SurfaceKind::ClaudeDesktop;
        assert_eq!(forceable_kind(&Action::RelaunchApp(desktop)), Some((desktop, None)));
        assert_eq!(forceable_kind(&Action::SwitchApp(desktop, "a".into())), Some((desktop, Some("a".into()))));
        let again = Action::ForceRelaunch { kind: desktop, account: Some("a".into()), titles: "t".into() };
        assert_eq!(forceable_kind(&again), Some((desktop, Some("a".into()))));
        assert_eq!(forceable_kind(&Action::RelaunchApp(SurfaceKind::ChatgptDesktop)), None);
        assert_eq!(forceable_kind(&Action::Relaunch { kind: desktop, event_id: "e".into() }), None);
    }

    #[test]
    fn a_failed_account_click_puts_the_previous_binding_back() {
        let h = home();
        with_job(&h, |job| {
            // No Desktop profile exists for `a` or `b`, so the switch fails before anything is quit.
            job.handle(Action::Bind(SurfaceKind::ClaudeDesktop, Binding::parse("b"))).unwrap();
            let err = job.handle(Action::SwitchApp(SurfaceKind::ClaudeDesktop, "a".into())).unwrap_err().to_string();
            assert!(err.contains("Switching Claude Desktop to A failed") && err.contains("put back on B"), "{err}");
            let c = Config::load(&h.paths).unwrap();
            assert_eq!(c.surfaces.claude_desktop, Binding::parse("b"));
            assert_eq!(c.priority(SurfaceKind::ClaudeDesktop), ["b", "a"], "a failed pick is not promoted");
        });
        let h = home();
        with_job(&h, |job| {
            let err = job.handle(Action::SwitchApp(SurfaceKind::ClaudeDesktop, "a".into())).unwrap_err().to_string();
            assert!(err.contains("put back on unmanaged"), "{err}");
            let c = Config::load(&h.paths).unwrap();
            assert_eq!(c.surfaces.claude_desktop, Binding::Unmanaged);
            assert!(c.priority.claude_desktop.is_empty(), "a failed pick writes no priority");
        });
    }

    #[test]
    fn logging_out_removes_the_account_and_leaves_the_surfaces_it_used_unmanaged() {
        let h = home();
        with_job(&h, |job| {
            job.handle(Action::Bind(SurfaceKind::ClaudeDesktop, Binding::parse("a"))).unwrap();
            State::update(&h.paths, |s| s.set_active(SurfaceKind::ClaudeCli, Some("a".into()))).unwrap();

            let said = job.handle(Action::LogOut("a".into())).unwrap().unwrap();
            assert!(said.starts_with("A was logged out"), "{said}");
            assert!(!said.contains("data folder"), "{said}");
            let c = Config::load(&h.paths).unwrap();
            assert!(c.account("a").is_none() && c.account("b").is_some());
            assert_eq!(c.surfaces.claude_desktop, Binding::Unmanaged);
            assert!(!c.priority(SurfaceKind::ClaudeDesktop).contains(&"a".to_string()));
            assert!(State::load(&h.paths).unwrap().is_active_anywhere("a").is_empty());
        });
    }

    #[test]
    fn logging_out_also_unmanages_a_surface_that_only_has_the_account_active() {
        let h = home();
        with_job(&h, |job| {
            switch::bind(&h.paths, SurfaceKind::ClaudeCli, Binding::parse("b")).unwrap();
            State::update(&h.paths, |s| s.set_active(SurfaceKind::ClaudeCli, Some("a".into()))).unwrap();
            job.handle(Action::LogOut("a".into())).unwrap();
            assert_eq!(Config::load(&h.paths).unwrap().surfaces.claude_cli, Binding::Unmanaged);
            assert_eq!(State::load(&h.paths).unwrap().active(SurfaceKind::ClaudeCli), None);
        });
    }

    #[test]
    fn a_desktop_refusal_says_why_and_what_to_do_in_menu_words() {
        for marker in [REFUSAL_LINK_POINTS, REFUSAL_RUNNING] {
            let in_use = Error::Invalid(format!("the Claude default folder /x {marker} `a`. Switch Claude Desktop to another account first, then remove `a`"));
            let said = desktop_refusal("Alpha", in_use).to_string();
            assert!(said.contains("Claude Desktop is using this account") && said.contains("log out Alpha again") && !said.contains("remove"), "{said}");
        }
        let pointed = Error::Invalid(format!("the Claude default folder /x {REFUSAL_LINK_POINTS} `a`. Switch first"));
        let said = desktop_refusal("Alpha", pointed).to_string();
        assert!(said.contains("default folder is linked to its profile") && said.contains("agent-switch default-link disable"), "{said}");
        let linked = Error::Invalid(format!("`a` owns Claude Desktop's original data folder, and {REFUSAL_LINK_ON}. Turn default-link off first"));
        let said = desktop_refusal("Alpha", linked).to_string();
        assert!(said.contains("default-link is on") && said.contains("agent-switch default-link disable") && said.contains("log out Alpha again"), "{said}");
        let other = Error::NotFound("account `a`".into());
        assert!(matches!(desktop_refusal("Alpha", other), Error::NotFound(_)));
    }

    #[test]
    fn the_verdict_comes_first_in_a_refusal() {
        let said = not_logged_out("Alpha", &Error::Invalid("Claude Desktop is using this account.".into())).to_string();
        assert_eq!(said, "Alpha was not logged out: Claude Desktop is using this account.");
    }

    /// The original Claude Desktop folder with a file in it, registered in place for account `a`.
    fn register_original(h: &Home) -> std::path::PathBuf {
        use agent_switch_core::adapters::claude_desktop::{default_profile, ProfileEntry, Registry};
        let original = default_profile(&h.paths);
        std::fs::create_dir_all(&original).unwrap();
        std::fs::write(original.join("config.json"), b"keep me").unwrap();
        Registry::update(&h.paths, |r| {
            r.profiles.insert("a".into(), ProfileEntry { dir: original.clone(), protected: true, from: None });
            Ok(())
        })
        .unwrap();
        original
    }

    #[test]
    fn logging_out_the_original_folders_account_keeps_the_folder_and_says_so() {
        use agent_switch_core::adapters::claude_desktop::Registry;
        let h = home();
        let original = register_original(&h);
        with_job(&h, |job| {
            let said = job.handle(Action::LogOut("a".into())).unwrap().unwrap();
            assert!(said.starts_with("A was logged out"), "{said}");
            assert!(said.contains("Claude Desktop's own data folder was kept") && said.contains("signed in as A until you sign out inside Claude"), "{said}");
        });
        assert_eq!(std::fs::read(original.join("config.json")).unwrap(), b"keep me");
        assert!(Config::load(&h.paths).unwrap().account("a").is_none());
        assert!(!Registry::load(&h.paths).unwrap().profiles.contains_key("a"));
    }

    #[test]
    fn logging_out_while_the_default_link_is_on_changes_nothing_and_says_why() {
        use agent_switch_core::adapters::claude_desktop::Registry;
        let h = home();
        let original = register_original(&h);
        Registry::update(&h.paths, |r| {
            r.link = true;
            Ok(())
        })
        .unwrap();
        with_job(&h, |job| {
            let err = job.handle(Action::LogOut("a".into())).unwrap_err().to_string();
            assert!(err.starts_with("A was not logged out: "), "{err}");
            assert!(err.contains("default-link is on") && err.contains("agent-switch default-link disable"), "{err}");
        });
        assert!(Config::load(&h.paths).unwrap().account("a").is_some());
        assert!(Registry::load(&h.paths).unwrap().profiles.contains_key("a"));
        assert_eq!(std::fs::read(original.join("config.json")).unwrap(), b"keep me");
    }

    #[test]
    fn the_dock_link_is_refused_with_the_reason_before_claude_is_touched() {
        use agent_switch_core::adapters::claude_desktop::{default_profile, link_state, LinkState, Registry};
        let h = home();
        with_job(&h, |job| {
            // No default folder at all.
            let err = job.handle(Action::EnableDefaultLink).unwrap_err().to_string();
            assert!(err.starts_with("The Dock launch was not changed: ") && err.contains("does not exist"), "{err}");

            // A real default folder that no account owns, and no account bound to Claude Desktop.
            let default = default_profile(&h.paths);
            std::fs::create_dir_all(&default).unwrap();
            std::fs::write(default.join("config.json"), b"keep me").unwrap();
            let err = job.handle(Action::EnableDefaultLink).unwrap_err().to_string();
            assert!(err.starts_with("The Dock launch was not changed: ") && err.contains("no account bound"), "{err}");
            assert_eq!(link_state(&default).unwrap(), LinkState::Real);
            assert_eq!(std::fs::read(default.join("config.json")).unwrap(), b"keep me");
            assert!(!Registry::load(&h.paths).unwrap().link);
        });
    }

    #[test]
    fn logging_out_an_unknown_account_changes_nothing() {
        let h = home();
        with_job(&h, |job| {
            let err = job.handle(Action::LogOut("nope".into())).unwrap_err().to_string();
            assert!(err.contains("was not logged out") && err.contains("nope"), "{err}");
            assert_eq!(Config::load(&h.paths).unwrap().accounts.len(), 2);
        });
    }

    /// Two OpenAI accounts: the app on `team`, the CLI on `personal` (its own home), and a fake Codex binary.
    fn own_home_setup(h: &Home) {
        use std::os::unix::fs::PermissionsExt;
        let mut config = Config::load(&h.paths).unwrap();
        for id in ["team", "personal"] {
            config.add_account(Account { id: id.into(), provider: Provider::Openai, label: id.into(), email: None, uuid: None }).unwrap();
        }
        config.bind(SurfaceKind::ChatgptDesktop, Binding::parse("team")).unwrap();
        config.bind(SurfaceKind::CodexCli, Binding::parse("personal")).unwrap();
        config.save(&h.paths).unwrap();
        let real = h.paths.home().join(".codex/packages/standalone/current/bin/codex");
        std::fs::create_dir_all(real.parent().unwrap()).unwrap();
        std::fs::write(&real, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn a_cli_with_its_own_home_gets_the_codex_wrapper_and_a_second_pick_changes_nothing() {
        let h = home();
        own_home_setup(&h);
        with_job(&h, |job| {
            let said = job.ensure_codex_shim(SurfaceKind::CodexCli).unwrap();
            assert!(said.contains("codex wrapper installed"), "{said}");
            assert!(matches!(codex_shim::status(&h.paths).unwrap(), codex_shim::Status::Installed { outdated: false }));
            assert_eq!(job.ensure_codex_shim(SurfaceKind::CodexCli), None, "a second pick changes nothing");
            // Other surfaces never touch the launcher.
            assert_eq!(job.ensure_codex_shim(SurfaceKind::ChatgptDesktop), None);
            assert_eq!(job.ensure_codex_shim(SurfaceKind::ClaudeCli), None);
        });
    }

    #[test]
    fn a_pick_never_reinstalls_a_wrapper_the_user_removed_and_a_chatgpt_pick_never_installs_one() {
        let h = home();
        own_home_setup(&h);
        with_job(&h, |job| {
            // The app's pick is no request for the wrapper.
            assert_eq!(job.ensure_codex_shim(SurfaceKind::ChatgptDesktop), None);
            assert!(std::fs::symlink_metadata(codex_shim::launcher_path(&h.paths)).is_err(), "nothing was written");

            job.ensure_codex_shim(SurfaceKind::CodexCli).unwrap();
            codex_shim::uninstall(&h.paths, false).unwrap();
            assert!(codex_shim::declined(&h.paths));
            std::fs::remove_file(codex_shim::launcher_path(&h.paths)).ok();
            // Picking an account for either surface honours the opt-out and keeps it.
            assert_eq!(job.ensure_codex_shim(SurfaceKind::CodexCli), None);
            assert_eq!(job.ensure_codex_shim(SurfaceKind::ChatgptDesktop), None);
            assert!(codex_shim::declined(&h.paths), "the opt-out stays");
            assert!(std::fs::symlink_metadata(codex_shim::launcher_path(&h.paths)).is_err());

            // `codex-shim install` is a request, and ends the opt-out.
            codex_shim::install(&h.paths, None, false).unwrap();
            assert!(!codex_shim::declined(&h.paths));
        });
    }

    #[test]
    fn binding_the_codex_cli_honours_the_opt_out_of_the_wrapper() {
        let h = home();
        own_home_setup(&h);
        Config::update(&h.paths, |c| c.bind(SurfaceKind::CodexCli, Binding::Unmanaged)).unwrap();
        std::fs::create_dir_all(h.paths.support_dir()).unwrap();
        std::fs::write(h.paths.support_dir().join("codex-shim-declined"), "").unwrap();
        with_job(&h, |job| {
            // The binding is saved even when activating fails (the fake keychain holds no login).
            let _ = job.handle(Action::Bind(SurfaceKind::CodexCli, Binding::parse("personal")));
        });
        assert_eq!(Config::load(&h.paths).unwrap().surfaces.codex_cli, Binding::parse("personal"));
        assert!(codex_shim::declined(&h.paths));
        assert!(std::fs::symlink_metadata(codex_shim::launcher_path(&h.paths)).is_err(), "no wrapper came back");
    }

    #[test]
    fn a_cli_that_shares_the_app_home_leaves_the_launcher_alone() {
        let h = home();
        own_home_setup(&h);
        Config::update(&h.paths, |c| c.bind(SurfaceKind::CodexCli, Binding::parse("team"))).unwrap();
        with_job(&h, |job| {
            assert_eq!(job.ensure_codex_shim(SurfaceKind::CodexCli), None);
        });
        assert!(std::fs::symlink_metadata(codex_shim::launcher_path(&h.paths)).is_err());
    }

    #[test]
    fn a_wrapper_that_cannot_be_installed_is_reported_for_the_log_and_never_fails_the_pick() {
        let h = home();
        own_home_setup(&h);
        std::fs::remove_file(h.paths.home().join(".codex/packages/standalone/current/bin/codex")).unwrap();
        with_job(&h, |job| {
            let said = job.ensure_codex_shim(SurfaceKind::CodexCli).unwrap();
            assert!(said.contains("codex wrapper not installed") && said.contains("install Codex first"), "{said}");
        });
    }

    fn link_report(linked: Option<&str>, parked: Option<&str>) -> claude_desktop::manage::LinkReport {
        claude_desktop::manage::LinkReport {
            changed: true,
            dry_run: false,
            default: "/d".into(),
            target: "/t".into(),
            linked: linked.map(str::to_string),
            moved_to: None,
            backup: None,
            parked: parked.map(Into::into),
            stats: None,
            notes: Vec::new(),
        }
    }

    #[test]
    fn the_dock_link_message_names_the_account_the_link_points_at() {
        let h = home();
        let mut config = Config::load(&h.paths).unwrap();
        config.bind(SurfaceKind::ClaudeDesktop, Binding::parse("a")).unwrap();

        let said = dock_link_message(&config, &link_report(Some("a"), None));
        assert!(said.starts_with("Dock and Spotlight now open Claude on A.") && !said.contains("not usable") && !said.contains("parked"), "{said}");

        // The bound account could not be used, so the link follows another one. The text must not claim A.
        let said = dock_link_message(&config, &link_report(Some("b"), Some("/p/_original-default")));
        assert!(said.starts_with("Dock and Spotlight now open Claude on B."), "{said}");
        assert!(said.contains("A is the bound account, but it was not usable") && said.contains("parked at /p/_original-default"), "{said}");
    }

    #[test]
    fn a_check_reports_a_right_or_repaired_surface_and_fails_for_one_that_is_still_wrong() {
        let cli = SurfaceKind::ClaudeCli;
        let ok = |o| verdict(cli, o).unwrap();
        assert_eq!(ok(verify::Outcome::Verified { account: "a".into() }), "verified: claude-cli is on a");
        assert!(ok(verify::Outcome::Repaired { account: "a".into(), fixed: vec!["the login moved".into()] }).starts_with("repaired claude-cli"));
        assert!(ok(verify::Outcome::Unmanaged).contains("unmanaged"));
        for bad in [
            verify::Outcome::Failed("no".into()),
            verify::Outcome::Recurring("it keeps coming back".into()),
            verify::Outcome::NeedsUser { sign_in: true, detail: "signed out".into() },
            verify::Outcome::Deferred("later".into()),
        ] {
            assert!(verdict(cli, bad).is_err());
        }
    }

    #[test]
    fn an_incomplete_claude_login_offers_sign_in_without_exposing_the_diagnostic() {
        let h = home();
        let kind = SurfaceKind::ClaudeCli;
        Config::update(&h.paths, |c| c.bind(kind, Binding::Account("a".into()))).unwrap();
        let err = verdict(kind, verify::Outcome::NeedsUser {
            sign_in: true,
            detail: Error::ClaudeLoginIncomplete("missing refresh token").to_string(),
        }).unwrap_err();
        assert!(matches!(
            action_failure(&h.paths, &Action::Verify(kind), &err, false),
            Report::Failure { title, body, dialog: true, button: Some(("Sign In", Action::SignIn { kind: SurfaceKind::ClaudeCli, account: Some(id) })) }
                if title == "Sign in to Claude CLI again" && body.contains("“A”") && !body.contains("refresh token") && id == "a"
        ));
    }

    #[test]
    fn a_check_that_waits_for_a_busy_claude_session_reaches_the_switch_anyway_offer() {
        let busy = format!("{}Fix login. Nothing was quit; the session would end.", claude_desktop::session_mirror::BUSY_PREFIX);
        let err = verdict(SurfaceKind::ClaudeDesktop, verify::Outcome::Deferred(busy)).unwrap_err().to_string();
        assert_eq!(claude_desktop::session_mirror::busy_titles_in(&err).as_deref(), Some("Fix login"));
        assert_eq!(forceable_kind(&Action::Verify(SurfaceKind::ClaudeDesktop)), Some((SurfaceKind::ClaudeDesktop, None)));
        assert_eq!(forceable_kind(&Action::Verify(SurfaceKind::ClaudeCli)), None);
    }

    #[test]
    fn a_click_on_a_checked_unmanaged_surface_changes_nothing_and_says_so() {
        let h = home();
        with_job(&h, |job| {
            job.watcher.self_heal(&surface_for, Box::new(SystemApps), None);
            let said = job.handle(Action::Verify(SurfaceKind::ClaudeCli)).unwrap().unwrap();
            assert!(said.contains("unmanaged"), "{said}");
        });
    }

    #[test]
    fn only_a_click_gives_the_self_check_the_consent_to_quit_an_app() {
        let h = home();
        let env = Env { paths: &h.paths, vault: &h.vault };
        let api = LiveApi::production();
        let consent = Cell::new(false);
        let factory = |k: SurfaceKind| surface_for(k);
        let seen = std::cell::RefCell::new(Vec::new());
        let repair = |k: SurfaceKind| -> Box<dyn Surface> {
            seen.borrow_mut().push(consent.get());
            surface_for(k)
        };
        let mut watcher = Watcher::new(&env, &api, &factory);
        watcher.self_heal(&repair, Box::new(SystemApps), None);
        let mut job = Job { env: &env, consent: &consent, watcher };
        job.handle(Action::Verify(SurfaceKind::ClaudeCli)).unwrap(); // unmanaged: nothing is read or changed
        assert_eq!(*seen.borrow(), [true], "the adapter of a click is built with the consent");
        assert!(!consent.get(), "the consent ends with the click");
        assert_eq!(background_repair_surface(SurfaceKind::ChatgptDesktop).kind(), SurfaceKind::ChatgptDesktop);
        assert_eq!(background_repair_surface(SurfaceKind::ClaudeDesktop).kind(), SurfaceKind::ClaudeDesktop);
    }

    #[test]
    fn a_click_needs_the_self_check_to_be_set_up() {
        let h = home();
        with_job(&h, |job| assert!(job.handle(Action::Verify(SurfaceKind::ClaudeCli)).is_err()));
    }

    #[test]
    fn a_session_summary_follows_the_switch_message() {
        assert_eq!(on_account(SurfaceKind::ClaudeDesktop, "Team", Some("sessions: 2 mirrored, 0 backed up".into())), "Claude Desktop is on Team. sessions: 2 mirrored, 0 backed up");
        assert_eq!(on_account(SurfaceKind::ChatgptDesktop, "Team", None), "ChatGPT is on Team.");
    }
}
