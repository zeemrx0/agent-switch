//! Codex-specific commands: `add openai`, `repair codex`, `shell-init`, `codex-home`, `codex-shim`.

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

use agent_switch_core::adapters::chatgpt_desktop::ChatgptDesktop;
use agent_switch_core::adapters::codex::{self, Copy, LiveUpdate};
use agent_switch_core::codex_shim::{self, Change, Removal, Status};
use agent_switch_core::config::{mask_email, Config, SurfaceKind};
use agent_switch_core::macos_apps::SystemApps;
use agent_switch_core::paths::Paths;
use agent_switch_core::{Error, Result};

use crate::commands::{AddOptions, App};
use crate::registry::surface_for;

/// `agent-switch add openai [--from-file <auth.json>...]`.
pub fn add(opts: &AddOptions) -> Result<i32> {
    let app = App::open()?;
    let sources = if opts.from_file.is_empty() {
        if opts.dry_run {
            return Err(Error::Invalid("--dry-run needs --from-file; the interactive login has nothing to preview".into()));
        }
        let bin = codex::find_codex_bin()?;
        vec![codex::login_interactive(&app.paths, &bin)?]
    } else {
        opts.from_file.iter().map(|p| read_source(p)).collect::<Result<Vec<_>>>()?
    };
    let done = codex::import(&app.env(), sources, opts.id.as_deref(), opts.label.as_deref(), opts.dry_run)?;

    let who = done.login.email.as_deref().map(mask_email).unwrap_or_else(|| "unknown email".into());
    let plan = done.login.plan.as_deref().map(|p| format!(", plan {p}")).unwrap_or_default();
    let verb = match (opts.dry_run, done.created) {
        (true, true) => "would add",
        (true, false) => "would keep",
        (false, true) => "added",
        (false, false) => "kept",
    };
    println!("openai: {verb} `{}` ({who}{plan})", done.id);
    println!("  used: {}", done.chosen);
    if done.considered.len() > 1 {
        println!("  considered: {}", done.considered.join("; "));
    }
    println!(
        "  saved login: {}",
        match (opts.dry_run, done.vault_written) {
            (true, true) => "would be updated",
            (true, false) => "already newer or equal; would be left alone",
            (false, true) => "updated",
            (false, false) => "already newer or equal; left alone",
        }
    );
    if !opts.dry_run && done.created {
        println!("bind it with `agent-switch bind chatgpt-desktop {0}` or `agent-switch bind codex-cli {0}`", done.id);
    }
    if !opts.dry_run && !done.created {
        // The login is saved. A surface that could not take it yet is reported, not an error.
        let env = app.env();
        for (kind, update) in codex::update_live_surfaces(&env, &done.id, &|k| surface_for(k))? {
            println!("{}", live_update_line(kind, &done.id, &update));
        }
    }
    Ok(0)
}

fn live_update_line(kind: SurfaceKind, id: &str, update: &LiveUpdate) -> String {
    match update {
        LiveUpdate::Updated => format!("{kind}: now uses the saved login of `{id}`"),
        LiveUpdate::Current => format!("{kind}: already uses the newest login of `{id}`"),
        LiveUpdate::NeedsRestart { command } => format!(
            "{kind}: still holds the old login because the ChatGPT app or a Codex process is using ~/.codex; agent-switch did not quit it. Run `{command}` to finish"
        ),
        LiveUpdate::Failed { error, command } => format!("{kind}: the saved login was not put on the surface ({error}). Run `{command}` to retry"),
    }
}

fn read_source(path: &Path) -> Result<Copy> {
    let text = std::fs::read_to_string(path).map_err(|e| Error::io(format!("read {}", path.display()), e))?;
    Copy::parse(path.display().to_string(), text).map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))
}

/// `agent-switch repair codex [--dry-run]`.
pub fn repair(target: &str, dry_run: bool) -> Result<i32> {
    if target != "codex" {
        return Err(Error::Invalid(format!("unknown repair target `{target}`; the only one is `codex`")));
    }
    let app = App::open()?;
    let report = codex::repair(&SystemApps, &app.paths, dry_run)?;
    if report.fixed.is_empty() && report.attention.is_empty() {
        println!("codex: the shallow home is in sync; nothing to repair");
        return Ok(0);
    }
    for f in &report.fixed {
        println!("{} {f}", if dry_run { "would:" } else { "done: " });
    }
    for d in &report.attention {
        println!("needs a person: {d}");
    }
    if dry_run {
        println!("dry run: nothing was changed");
    }
    Ok(if report.attention.is_empty() { 0 } else { 2 })
}

/// `agent-switch shell-init`: the text a shell evaluates. Empty when the CLI shares `~/.codex`.
pub fn shell_init() -> Result<i32> {
    let app = App::open()?;
    let config = Config::load(&app.paths)?;
    print!("{}", codex::shell_init(&app.paths, &config));
    Ok(0)
}

/// `agent-switch codex-home`: the Codex CLI's own `CODEX_HOME` and a newline, or nothing when it shares `~/.codex`.
pub fn codex_home() -> Result<i32> {
    let app = App::open()?;
    let config = Config::load(&app.paths)?;
    if let Some(home) = codex::cli_home(&app.paths, &config) {
        println!("{}", home.display());
    }
    Ok(0)
}

/// `agent-switch codex-shim install|uninstall|status [--dry-run]`.
pub fn codex_shim(action: &str, dry_run: bool) -> Result<i32> {
    let paths = Paths::from_env()?;
    let launcher = codex_shim::launcher_path(&paths);
    let would = if dry_run { "would be " } else { "" };
    match action {
        "install" => {
            let cli = std::env::current_exe().ok().filter(|p| p.is_absolute());
            match codex_shim::install(&paths, cli.as_deref(), dry_run)? {
                Change::Installed { original } => {
                    println!("codex-shim: {would}installed at {}", launcher.display());
                    match original {
                        Some(t) => println!("  the original link to {t} {}saved; `agent-switch codex-shim uninstall` puts it back", if dry_run { "would be " } else { "is " }),
                        None => println!("  there was no launcher before; `agent-switch codex-shim uninstall` removes the wrapper"),
                    }
                }
                Change::Refreshed => println!("codex-shim: the wrapper at {} {would}written again", launcher.display()),
                Change::Unchanged => println!("codex-shim: already installed at {}; nothing changed", launcher.display()),
            }
            if Config::load(&paths).is_ok_and(|c| codex::cli_home(&paths, &c).is_none()) {
                println!("  note: codex-cli shares ~/.codex now, so the wrapper changes nothing until the CLI has its own account");
            }
        }
        "uninstall" => match codex_shim::uninstall(&paths, dry_run)? {
            Removal::Restored { target } => println!("codex-shim: {would}removed; {} {would}link{} to {target} again", launcher.display(), if dry_run { "" } else { "s" }),
            Removal::Removed => println!("codex-shim: {would}removed; there was no original launcher to restore"),
            Removal::NotInstalled => println!("codex-shim: not installed; nothing changed"),
        },
        "status" => match codex_shim::status(&paths)? {
            Status::Installed { outdated: false } => println!("codex-shim: installed at {}", launcher.display()),
            Status::Installed { outdated: true } => println!("codex-shim: an older wrapper is installed at {}; run `agent-switch codex-shim install` to refresh it", launcher.display()),
            Status::NotInstalled { launcher_is } => println!("codex-shim: not installed ({} is {launcher_is})", launcher.display()),
            Status::Replaced { launcher_is } => println!("codex-shim: replaced ({} is now {launcher_is}); run `agent-switch codex-shim install`", launcher.display()),
        },
        other => return Err(Error::Invalid(format!("unknown codex-shim action `{other}`; use install, uninstall or status"))),
    }
    Ok(0)
}

/// The ChatGPT adapter for `switch chatgpt-desktop --restart`: the flag is consent to quit the app. Other
/// processes using `~/.codex` are stopped only after a yes on the terminal.
pub fn chatgpt_with_quit() -> ChatgptDesktop {
    ChatgptDesktop::production().with_quit(Box::new(|procs| {
        if !std::io::stdin().is_terminal() {
            return false;
        }
        let list: Vec<String> = procs.iter().map(|p| p.label()).collect();
        eprint!("These also use ~/.codex and must exit first: {}. Stop them (SIGTERM)? [y/N] ", list.join(", "));
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).is_ok() && matches!(line.trim(), "y" | "Y" | "yes")
    }))
}
