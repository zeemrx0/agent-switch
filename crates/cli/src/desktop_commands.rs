//! Claude Desktop commands: `add claude-desktop` and `default-link`.

use std::time::Duration;

use agent_switch_core::adapters::claude_desktop::manage::{self, AddRequest};
use agent_switch_core::config::Config;
use agent_switch_core::macos_apps::{QuitOpts, SystemApps};
use agent_switch_core::{Error, Result};

use crate::commands::{AddOptions, App};

const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(600);
const SIGN_IN_POLL: Duration = Duration::from_secs(2);
const REASK: Duration = Duration::from_secs(2);

fn gib(bytes: u64) -> String {
    format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

/// `agent-switch add claude-desktop <account> [--from-profile <dir>] [--dry-run]`.
pub fn add(opts: &AddOptions) -> Result<i32> {
    let account = opts
        .account
        .as_deref()
        .or(opts.id.as_deref())
        .ok_or_else(|| Error::Invalid("name the account: `agent-switch add claude-desktop <account>` (add it first with `add claude-cli`)".into()))?;
    let app = App::open()?;
    let env = app.env();
    let report = manage::add_profile(&env, &SystemApps, &AddRequest { account, from_profile: opts.from_profile.as_deref(), dry_run: opts.dry_run })?;

    let id = &report.account_id;
    if report.already_registered {
        println!("claude-desktop: `{id}` already has the profile {} (nothing changed)", report.dir.display());
        if let Some(s) = &report.session {
            println!("  session: {}", s.describe());
        }
        return Ok(0);
    }
    let verb = if report.dry_run { "would register" } else { "registered" };
    if report.in_place {
        println!("claude-desktop: {verb} the app's own profile {} as `{id}` (in place, protected: it is never deleted or rewritten)", report.dir.display());
    } else if let Some(from) = &report.cloned_from {
        println!("claude-desktop: {verb} `{id}` at {} (cloned from {}; the original is left in place)", report.dir.display(), from.display());
        if let Some(s) = report.clone_stats {
            println!("  {} files, {} logical", s.files, gib(s.bytes));
        }
    } else {
        println!("claude-desktop: {} a new profile for `{id}` at {}", if report.dry_run { "would create" } else { "created" }, report.dir.display());
    }
    if let Some(s) = &report.session {
        println!("  session: {}", s.describe());
    }
    if let Some(owner) = &report.default_registered_for {
        println!("  {} the app's own profile as `{owner}` (in place, protected) so its sessions are mirrored to `{id}`", if report.dry_run { "would also register" } else { "also registered" });
    }
    if report.config_copied {
        println!("  copied claude_desktop_config.json as is (mode 0600)");
        if !report.mcp_env_keys.is_empty() {
            println!("  warning: these MCP `env` variables were copied with their values, so their tokens are now usable from this account's chats: {}", report.mcp_env_keys.join(", "));
        }
    }
    if let Some(rt) = &report.runtime {
        let cost = rt.on_disk.map(|b| format!(", {} of free space used", gib(b))).unwrap_or_default();
        println!("  runtime: cloned {} item(s), {} logical{cost}; {} already present", rt.cloned, gib(rt.logical), rt.skipped_existing);
    }
    for n in &report.notes {
        println!("  note: {n}");
    }
    if report.opened_for_sign_in {
        let config = Config::load(&app.paths)?;
        let acct = config.account(id).ok_or_else(|| Error::NotFound(format!("account `{id}`")))?;
        println!("Claude opened on the new profile. Sign in with the account for `{id}` in that window; waiting for the sign-in (up to 10 minutes)...");
        let confirmed = manage::confirm_sign_in(acct, &report.dir, SIGN_IN_TIMEOUT, SIGN_IN_POLL);
        // A failed wait ends the protection of the new profile. A confirmed sign-in keeps it until the user binds
        // an account to Claude Desktop or this Claude window is closed, so the window just signed in to stays open.
        let session = match confirmed {
            Ok(session) => {
                manage::finish_sign_in(&app.paths)?;
                session
            }
            Err(e) => {
                manage::end_sign_in(&app.paths)?;
                return Err(e);
            }
        };
        println!("  confirmed: the profile matches `{id}` and {}", session.describe());
    }
    if !report.dry_run {
        println!("bind it with `agent-switch bind claude-desktop {id}`");
    }
    Ok(0)
}

/// `agent-switch default-link enable|disable [--dry-run]`.
pub fn default_link(action: &str, dry_run: bool) -> Result<i32> {
    let app = App::open()?;
    let env = app.env();
    let quit = QuitOpts::default();
    let report = match action {
        "enable" => manage::enable_default_link(&env, &SystemApps, &quit, REASK, dry_run)?,
        "disable" => manage::disable_default_link(&env, &SystemApps, &quit, REASK, dry_run)?,
        other => return Err(Error::Invalid(format!("unknown action `{other}`; use `enable` or `disable`"))),
    };
    for n in &report.notes {
        println!("claude-desktop: {n}");
    }
    let verb = |done: &str, plan: &str| if report.dry_run { plan.to_string() } else { done.to_string() };
    if report.changed || report.dry_run {
        if action == "enable" {
            if let (Some(backup), Some(stats)) = (&report.backup, report.stats) {
                println!("claude-desktop: {} {} ({} files, {} logical)", verb("backed up to", "would back up to"), backup.display(), stats.files, gib(stats.bytes));
            }
            if let Some(parked) = &report.parked {
                println!("claude-desktop: {} the default folder (no account owns it) to {}", verb("parked", "would park"), parked.display());
            }
            let opens = report.linked.as_deref().map(|id| format!(" (a Dock launch opens `{id}`)")).unwrap_or_default();
            println!("claude-desktop: {} {} -> {}{opens}", verb("linked", "would link"), report.default.display(), report.target.display());
            let original = report.moved_to.as_ref().unwrap_or(&report.target);
            println!("Undo with `agent-switch default-link disable`. By hand: quit Claude, remove the link {0}, and move {1} back to {0}.", report.default.display(), original.display());
        } else {
            println!("claude-desktop: {} {} back to {}", verb("moved", "would move"), report.target.display(), report.default.display());
        }
    }
    if action == "disable" && !report.dry_run {
        println!("The menu bar app's self-check leaves the Dock launch alone now. `agent-switch default-link enable` ends this.");
    }
    Ok(0)
}

/// `agent-switch desktop-sessions on|off [--dry-run]`. Both refuse while Claude runs, because the session
/// folders are in use. `--dry-run` checks that and says what would happen; it writes nothing.
pub fn desktop_sessions(action: &str, dry_run: bool) -> Result<i32> {
    use agent_switch_core::adapters::claude_desktop::session_mirror::{self, Manifest};

    if !matches!(action, "on" | "off") {
        return Err(Error::Invalid(format!("unknown action `{action}`; use `on` or `off`")));
    }
    let app = App::open()?;
    let manifest = Manifest::load(&Manifest::file(&app.paths))?;
    if session_mirror::claude_alive(&SystemApps, &app.paths) {
        return Err(Error::Invalid(format!("Claude is running; quit it before turning session mirroring {action}")));
    }
    let tracked = manifest.sessions.values().filter(|e| !e.deleted).count();
    match (action, manifest.enabled) {
        ("off", false) => println!("claude-desktop: session mirroring is already off (turn it back on with `agent-switch desktop-sessions on`)"),
        ("off", true) if dry_run => println!(
            "claude-desktop: would turn session mirroring off: {tracked} tracked session(s) go back to the profile they came from with their newest content, other copies move to the backup folder, and later switches stop mirroring"
        ),
        ("off", true) => {
            let outcome = session_mirror::mirror_off(&app.paths, &SystemApps)?;
            println!("claude-desktop: session mirroring is off ({})", outcome.line());
            println!("turn it back on with `agent-switch desktop-sessions on`");
        }
        (_, true) => println!("claude-desktop: session mirroring is already on"),
        (_, false) if dry_run => println!("claude-desktop: would turn session mirroring on; the next switch syncs the sessions each profile has"),
        (_, false) => {
            session_mirror::mirror_on(&app.paths)?;
            println!("claude-desktop: session mirroring is on; the next switch syncs the sessions each profile has");
        }
    }
    Ok(0)
}
