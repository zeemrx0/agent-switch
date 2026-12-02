//! The `codex` launcher wrapper (`~/.local/bin/codex`).
//!
//! The Codex CLI reads its login from `$CODEX_HOME`. `shell-init` and `codex-home` cover terminals and
//! programs that leave the variable alone, but an app such as Orca starts `codex` with an explicit
//! `CODEX_HOME=~/.codex`, which is the ChatGPT app's login. The wrapper replaces the launcher symlink (the
//! Codex standalone install puts `~/.local/bin/codex` there) with a small `sh` script. When `CODEX_HOME` is
//! unset, empty or the real `~/.codex`, and the CLI has its own home, the script exports that home and then
//! `exec`s the real binary. Any other `CODEX_HOME` is the caller's choice and stays.
//!
//! The wrapper must never keep Codex from starting. It asks `agent-switch codex-home` (the same rule as
//! `shell-init`) only when the variable needs a decision, and runs Codex unchanged when anything is missing.
//! It runs the recorded original binary first (when that is a link through `current`, a Codex self-update
//! keeps working) and then the standalone install. The original link target is recorded in `codex-shim.json`
//! so `uninstall` can put the link back. `uninstall` also records that the user opted out, so the menu bar
//! does not install the wrapper again on its own; `install` clears that record. A regular file at the launcher path
//! that this module did not write is never touched. A hand-made wrapper from before this module existed
//! (header `# agent-switch temporary codex wrapper`, link target in `.codex-original-target` beside it) counts
//! as ours: `install` replaces it and takes over the recorded target.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::adapters::codex::{cli_home, sh_quote};
use crate::config::Config;
use crate::doctor::{Check, Level};
use crate::error::{Error, Result};
use crate::fsutil::{ensure_private_dir, safe_write, WriteOpts};
use crate::paths::Paths;
use crate::shallow_home::primary_dir;

/// The first words of the header comment that identify a wrapper written by agent-switch.
const MARKER_PREFIX: &str = "# agent-switch codex-shim";
/// The header line of the current wrapper text. A wrapper with another version is reported as outdated.
const MARKER: &str = "# agent-switch codex-shim v2";
/// The header of the hand-made wrapper that this module replaces, and the file beside it with the link target.
const LEGACY_MARKER_PREFIX: &str = "# agent-switch temporary codex wrapper";
const LEGACY_TARGET_FILE: &str = ".codex-original-target";
/// A wrapper is a short script. A larger file at the launcher path is not one.
const MAX_WRAPPER_BYTES: u64 = 64 * 1024;

const TEMPLATE: &str = r#"#!/bin/sh
# agent-switch codex-shim v2
# Written by `agent-switch codex-shim install`; `agent-switch codex-shim uninstall` puts the original launcher back.
# When the Codex CLI has its own login, point CODEX_HOME at its home. Programs such as Orca pass
# CODEX_HOME=~/.codex, which would use the ChatGPT app's account. Any problem here runs codex unchanged.
as_bin=@AGENT_SWITCH@
original=@ORIGINAL@
resolve() { (cd "$1" 2>/dev/null && pwd -P); }
if [ -n "${HOME:-}" ]; then
  want=
  if [ -z "${CODEX_HOME:-}" ]; then
    want=1
  else
    cur=$(resolve "$CODEX_HOME")
    shared=$(resolve "$HOME/.codex")
    [ -n "$cur" ] && [ "$cur" = "$shared" ] && want=1
  fi
  if [ -n "$want" ]; then
    for bin in "$as_bin" "$(command -v agent-switch 2>/dev/null)" "$HOME/.local/bin/agent-switch" /opt/homebrew/bin/agent-switch "$HOME/Applications/Agent Switch.app/Contents/MacOS/agent-switch" "/Applications/Agent Switch.app/Contents/MacOS/agent-switch"; do
      if [ -n "$bin" ] && [ -x "$bin" ]; then
        own=$("$bin" codex-home 2>/dev/null) || own=
        if [ -n "$own" ] && [ -d "$own" ]; then
          CODEX_HOME=$own
          export CODEX_HOME
          break
        fi
      fi
    done
  fi
fi
if [ -n "$original" ] && [ -f "$original" ] && [ -x "$original" ]; then
  exec "$original" "$@"
fi
if [ -n "${HOME:-}" ]; then
  real=$HOME/.codex/packages/standalone/current/bin/codex
  if [ -f "$real" ] && [ -x "$real" ]; then
    exec "$real" "$@"
  fi
fi
echo 'codex: the agent-switch wrapper found no Codex binary (looked in ~/.codex/packages/standalone/current/bin and at the original launcher). Reinstall Codex, or run: agent-switch codex-shim uninstall' >&2
exit 127
"#;

/// Where the Codex CLI launcher lives: `~/.local/bin/codex`.
pub fn launcher_path(paths: &Paths) -> PathBuf {
    paths.home().join(".local/bin/codex")
}

/// What `install` recorded: the launcher link target to put back.
fn state_file(paths: &Paths) -> PathBuf {
    paths.support_dir().join("codex-shim.json")
}

/// Present while the user has removed the wrapper on purpose (`uninstall`): automatic repair leaves it out.
fn declined_file(paths: &Paths) -> PathBuf {
    paths.support_dir().join("codex-shim-declined")
}

/// Whether the user removed the wrapper on purpose and has not asked for it since.
pub fn declined(paths: &Paths) -> bool {
    declined_file(paths).exists()
}

fn set_declined(paths: &Paths) -> Result<()> {
    ensure_private_dir(&paths.support_dir())?;
    safe_write(&declined_file(paths), b"the wrapper was removed on purpose; agent-switch installs it again only on request\n", &WriteOpts::secret())
}

/// Forget the opt-out: the user asked for the wrapper again (`install`, or a click on the checked Codex CLI item).
pub fn clear_declined(paths: &Paths) -> Result<()> {
    match std::fs::remove_file(declined_file(paths)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io("clear the wrapper opt-out", e)),
    }
}

/// The standalone install's Codex binary, which the wrapper runs when the recorded original is gone: `current`
/// is repointed by every Codex self-update.
fn current_binary(paths: &Paths) -> PathBuf {
    primary_dir(paths).join("packages/standalone/current/bin/codex")
}

/// The wrapper text. `agent_switch` is the CLI the wrapper asks first (`~/.local/bin/agent-switch` is the
/// fallback), `original` the real binary to run when the standalone install is not there.
fn script(agent_switch: Option<&Path>, original: Option<&Path>) -> Result<String> {
    let quote = |p: Option<&Path>| -> Result<String> {
        match p {
            None => Ok("''".into()),
            Some(p) => p.to_str().map(sh_quote).ok_or_else(|| Error::Invalid(format!("{} is not valid UTF-8", p.display()))),
        }
    };
    Ok(TEMPLATE.replace("@AGENT_SWITCH@", &quote(agent_switch)?).replace("@ORIGINAL@", &quote(original)?))
}

/// What sits at the launcher path.
enum Launcher {
    Absent,
    Symlink(PathBuf),
    /// A wrapper that this module wrote, with its text.
    Wrapper(String),
    /// Anything else, described for a message ("a regular file", "a folder").
    Foreign(&'static str),
}

fn inspect(launcher: &Path) -> Result<Launcher> {
    let meta = match std::fs::symlink_metadata(launcher) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Launcher::Absent),
        Err(e) => return Err(Error::io(format!("read {}", launcher.display()), e)),
    };
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(launcher).map_err(|e| Error::io(format!("read the link {}", launcher.display()), e))?;
        return Ok(Launcher::Symlink(target));
    }
    if !meta.is_file() {
        return Ok(Launcher::Foreign("a folder or special file"));
    }
    if meta.len() > MAX_WRAPPER_BYTES {
        return Ok(Launcher::Foreign("a regular file"));
    }
    let mut bytes = Vec::new();
    File::open(launcher)
        .and_then(|f| f.take(MAX_WRAPPER_BYTES).read_to_end(&mut bytes))
        .map_err(|e| Error::io(format!("read {}", launcher.display()), e))?;
    match String::from_utf8(bytes) {
        Ok(text) if text.lines().take(3).any(|l| l.starts_with(MARKER_PREFIX) || l.starts_with(LEGACY_MARKER_PREFIX)) => {
            Ok(Launcher::Wrapper(text))
        }
        _ => Ok(Launcher::Foreign("a regular file")),
    }
}

fn describe(l: &Launcher) -> String {
    match l {
        Launcher::Absent => "missing".into(),
        Launcher::Symlink(t) => format!("a link to {}", t.display()),
        Launcher::Wrapper(_) => "the agent-switch wrapper".into(),
        Launcher::Foreign(what) => (*what).into(),
    }
}

/// The link target that `install` recorded. `None` when nothing was recorded or the record is unreadable.
struct Recorded {
    original: Option<String>,
}

/// The link target that the hand-made wrapper left beside the launcher (one line), if any.
fn legacy_target(launcher: &Path) -> Option<String> {
    let text = std::fs::read_to_string(launcher.parent()?.join(LEGACY_TARGET_FILE)).ok()?;
    // A hand-written file may hold `~/...` or a relative path; neither means what it says to the wrapper.
    text.lines().next().map(str::trim).filter(|t| Path::new(t).is_absolute()).map(str::to_string)
}

/// Where a recorded link target points, when it can be put back: it exists and is not the launcher itself.
/// A relative target is read against the launcher's folder, as a link would be.
fn usable_target(launcher: &Path, target: &str) -> Option<PathBuf> {
    if target.is_empty() || target.starts_with('~') {
        return None;
    }
    let t = Path::new(target);
    let abs = if t.is_absolute() { t.to_path_buf() } else { launcher.parent()?.join(t) };
    // A link that loops back through the launcher fails to resolve; a wrapper file resolves to itself.
    let found = std::fs::canonicalize(&abs).ok()?;
    let launcher_is_link = std::fs::symlink_metadata(launcher).is_ok_and(|m| m.file_type().is_symlink());
    let is_launcher = abs == launcher || (!launcher_is_link && std::fs::canonicalize(launcher).is_ok_and(|me| me == found));
    (!is_launcher).then_some(abs)
}

/// The agent-switch path that a wrapper text embeds (`as_bin=`), `None` when it embeds none.
fn embedded_cli(text: &str) -> Option<PathBuf> {
    let value = text.lines().find_map(|l| l.strip_prefix("as_bin="))?;
    let inner = value.strip_prefix('\'')?.strip_suffix('\'')?;
    (!inner.is_empty()).then(|| PathBuf::from(inner.replace("'\\''", "'")))
}

/// The `agent-switch` binary installed on this machine: on `PATH`, else in the usual places. The wrapper
/// embeds it, and searches the same places at launch when the embedded path goes stale.
pub fn find_cli(paths: &Paths) -> Option<PathBuf> {
    let on_path: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).map(|d| d.join("agent-switch")).collect()).unwrap_or_default();
    let home = paths.home();
    let usual = [
        PathBuf::from("/opt/homebrew/bin/agent-switch"),
        home.join(".local/bin/agent-switch"),
        home.join("Applications/Agent Switch.app/Contents/MacOS/agent-switch"),
        PathBuf::from("/Applications/Agent Switch.app/Contents/MacOS/agent-switch"),
    ];
    on_path.into_iter().chain(usual).find(|p| p.is_absolute() && is_executable_file(p))
}

fn clear_legacy_target(launcher: &Path) {
    if let Some(dir) = launcher.parent() {
        let _ = std::fs::remove_file(dir.join(LEGACY_TARGET_FILE));
    }
}

fn load_state(paths: &Paths) -> Option<Recorded> {
    let text = std::fs::read_to_string(state_file(paths)).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    Some(Recorded { original: v.get("original_target").and_then(Value::as_str).map(str::to_string) })
}

fn write_state(paths: &Paths, launcher: &Path, original: Option<&str>) -> Result<()> {
    ensure_private_dir(&paths.support_dir())?;
    let body = json!({ "launcher": launcher.display().to_string(), "original_target": original });
    let text = serde_json::to_string_pretty(&body).map_err(|e| Error::Invalid(format!("encode the wrapper record: {e}")))?;
    safe_write(&state_file(paths), text.as_bytes(), &WriteOpts::secret())
}

fn clear_state(paths: &Paths) -> Result<()> {
    match std::fs::remove_file(state_file(paths)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::io("remove the wrapper record", e)),
    }
}

fn is_executable_file(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// The launcher is the agent-switch wrapper; `outdated` when its text is an older version.
    Installed { outdated: bool },
    /// No wrapper was installed, and the launcher is `launcher_is`.
    NotInstalled { launcher_is: String },
    /// A wrapper was installed, but the launcher is now `launcher_is` (a Codex update rewrites the link).
    Replaced { launcher_is: String },
}

pub fn status(paths: &Paths) -> Result<Status> {
    let launcher = inspect(&launcher_path(paths))?;
    Ok(match &launcher {
        Launcher::Wrapper(text) => {
            let stale_cli = embedded_cli(text).is_some_and(|p| !is_executable_file(&p));
            Status::Installed { outdated: stale_cli || !text.lines().any(|l| l == MARKER) }
        }
        other if load_state(paths).is_some() => Status::Replaced { launcher_is: describe(other) },
        other => Status::NotInstalled { launcher_is: describe(other) },
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The launcher is now the wrapper. `original` is the link target kept for `uninstall`.
    Installed { original: Option<String> },
    /// The wrapper was already there and was written again (older version, or another agent-switch path).
    Refreshed,
    Unchanged,
}

/// Put the wrapper at the launcher path. `agent_switch` is the CLI binary the wrapper asks first. With
/// `dry_run` nothing is written. Refuses a launcher that is a regular file agent-switch did not write, and
/// refuses when no Codex binary exists for the wrapper to run.
pub fn install(paths: &Paths, agent_switch: Option<&Path>, dry_run: bool) -> Result<Change> {
    let launcher = launcher_path(paths);
    let (original, existing) = match inspect(&launcher)? {
        Launcher::Absent => (None, None),
        Launcher::Symlink(target) => {
            let target = target.to_string_lossy().into_owned();
            (usable_target(&launcher, &target).map(|_| target), None)
        }
        Launcher::Wrapper(text) => {
            let recorded = load_state(paths).and_then(|r| r.original).or_else(|| legacy_target(&launcher));
            (recorded.filter(|t| usable_target(&launcher, t).is_some()), Some(text))
        }
        Launcher::Foreign(what) => {
            return Err(Error::Invalid(format!(
                "{} is {what} that agent-switch did not write, so it will not overwrite it. Move it aside, then run `agent-switch codex-shim install` again",
                launcher.display()
            )))
        }
    };
    let original_abs = original.as_deref().and_then(|t| usable_target(&launcher, t));
    let dynamic = current_binary(paths);
    if !is_executable_file(&dynamic) && !original_abs.as_deref().is_some_and(is_executable_file) {
        return Err(Error::NotFound(format!(
            "a Codex binary for the wrapper to run (looked at {}{}); install Codex first",
            dynamic.display(),
            original_abs.as_ref().map(|o| format!(" and {}", o.display())).unwrap_or_default()
        )));
    }

    let text = script(agent_switch, original_abs.as_deref())?;
    let recorded_same = load_state(paths).is_some_and(|r| r.original == original);
    let change = match &existing {
        Some(old) if *old == text && recorded_same => Change::Unchanged,
        Some(_) => Change::Refreshed,
        None => Change::Installed { original: original.clone() },
    };
    if dry_run || change == Change::Unchanged {
        return Ok(change);
    }

    // The record goes first: it holds the only copy of the link target, and the launcher write replaces the link.
    let previous = load_state(paths);
    write_state(paths, &launcher, original.as_deref())?;
    let written = (|| -> Result<()> {
        if let Some(dir) = launcher.parent() {
            std::fs::create_dir_all(dir).map_err(|e| Error::io(format!("create {}", dir.display()), e))?;
        }
        safe_write(&launcher, text.as_bytes(), &WriteOpts::secret().with_mode(0o755).replace_symlink())
    })();
    if let Err(e) = written {
        // The launcher is untouched, so the record must not claim an install.
        let _ = match previous {
            Some(p) => write_state(paths, &launcher, p.original.as_deref()),
            None => clear_state(paths),
        };
        return Err(e);
    }
    // The target is in the record now, so the hand-made wrapper's copy is redundant.
    clear_legacy_target(&launcher);
    clear_declined(paths)?;
    Ok(change)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removal {
    /// The original link is back at the launcher path.
    Restored { target: String },
    /// The wrapper is gone and there was no link to restore.
    Removed,
    /// The launcher is not the wrapper; it was left alone.
    NotInstalled,
}

/// Remove the wrapper and put the recorded link back. Without a record it links to the standalone install's
/// `current` binary when that exists. A launcher that is not the wrapper is left alone.
pub fn uninstall(paths: &Paths, dry_run: bool) -> Result<Removal> {
    let launcher = launcher_path(paths);
    if !matches!(inspect(&launcher)?, Launcher::Wrapper(_)) {
        if !dry_run {
            clear_state(paths)?;
        }
        return Ok(Removal::NotInstalled);
    }
    let dynamic = current_binary(paths);
    // A recorded target that is gone, or that points back at the launcher, would leave `codex` broken.
    let target = load_state(paths)
        .and_then(|r| r.original)
        .filter(|t| usable_target(&launcher, t).is_some())
        .or_else(|| legacy_target(&launcher).filter(|t| usable_target(&launcher, t).is_some()))
        .or_else(|| is_executable_file(&dynamic).then(|| dynamic.to_string_lossy().into_owned()));
    if !dry_run {
        match &target {
            Some(t) => replace_with_link(&launcher, t)?,
            None => std::fs::remove_file(&launcher).map_err(|e| Error::io(format!("remove {}", launcher.display()), e))?,
        }
        clear_state(paths)?;
        clear_legacy_target(&launcher);
        set_declined(paths)?;
    }
    Ok(match target {
        Some(target) => Removal::Restored { target },
        None => Removal::Removed,
    })
}

/// Replace `launcher` with a symlink to `target` in one rename, so `codex` never goes missing in between.
fn replace_with_link(launcher: &Path, target: &str) -> Result<()> {
    let dir = launcher.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".codex.link-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    symlink(target, &tmp).map_err(|e| Error::io(format!("create a link at {}", tmp.display()), e))?;
    std::fs::rename(&tmp, launcher).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Error::io(format!("restore {}", launcher.display()), e)
    })
}

/// When the CLI has its own home, make sure the wrapper is installed, whatever the user chose before: a real
/// install lifts the opt-out, so only an explicit request may call this (a pick or a background repair uses
/// `ensure_auto`). Returns `None` when the CLI shares `~/.codex` (the wrapper has nothing to do). An
/// up-to-date wrapper is not rewritten.
pub fn ensure(paths: &Paths, config: &Config, agent_switch: Option<&Path>) -> Result<Option<Change>> {
    if cli_home(paths, config).is_none() {
        return Ok(None);
    }
    if status(paths)? == (Status::Installed { outdated: false }) {
        return Ok(Some(Change::Unchanged));
    }
    install(paths, agent_switch, false).map(Some)
}

/// Why the wrapper needs to be installed or written again, when automatic repair may do that: the launcher
/// is missing, a link (a Codex update replaces the wrapper with one) or an out-of-date wrapper, and an
/// install would succeed. `None` when the wrapper is current, the user removed it on purpose, the launcher
/// is a file agent-switch did not write, or there is no Codex for the wrapper to run.
pub fn auto_repairable(paths: &Paths) -> Option<String> {
    if declined(paths) {
        return None;
    }
    let launcher = launcher_path(paths);
    let reason = match status(paths).ok()? {
        Status::Installed { outdated: false } => return None,
        Status::Installed { outdated: true } => format!("the wrapper at {} is out of date or names an agent-switch that is gone", launcher.display()),
        Status::NotInstalled { launcher_is } => format!("{} is {launcher_is}, not the agent-switch wrapper", launcher.display()),
        Status::Replaced { launcher_is } => format!("a Codex update replaced the wrapper: {} is now {launcher_is}", launcher.display()),
    };
    install(paths, None, true).ok()?;
    Some(reason)
}

/// Like `ensure`, for automatic repair: does nothing after the user removed the wrapper on purpose.
pub fn ensure_auto(paths: &Paths, config: &Config, agent_switch: Option<&Path>) -> Result<Option<Change>> {
    if declined(paths) {
        return Ok(None);
    }
    ensure(paths, config, agent_switch)
}

/// The `doctor` line. Only reported when it matters: the CLI has its own home, or a wrapper is installed.
pub fn doctor_check(paths: &Paths, config: &Config) -> Option<Check> {
    const NAME: &str = "codex wrapper";
    const FIX: &str = "run `agent-switch codex-shim install`";
    let launcher = launcher_path(paths);
    let own = cli_home(paths, config).is_some();
    let status = match status(paths) {
        Ok(s) => s,
        Err(e) => return own.then(|| Check { level: Level::Warn, name: NAME, detail: e.to_string() }),
    };
    let (level, detail) = match (own, status) {
        (true, Status::Installed { outdated: false }) => {
            (Level::Ok, format!("{} is the agent-switch wrapper: the Codex CLI gets its own login even from programs that set CODEX_HOME=~/.codex", launcher.display()))
        }
        (true, Status::Installed { outdated: true }) => (Level::Warn, format!("{} is an older wrapper; {FIX} to refresh it", launcher.display())),
        (true, Status::NotInstalled { launcher_is }) => (
            Level::Warn,
            format!(
                "codex-cli has its own login, but {} is {launcher_is}, not the agent-switch wrapper. A program that sets CODEX_HOME=~/.codex (Orca, for example) would use the ChatGPT app's account; {FIX}",
                launcher.display()
            ),
        ),
        (true, Status::Replaced { launcher_is }) => (
            Level::Warn,
            format!("the agent-switch wrapper was replaced: {} is now {launcher_is} (a Codex update rewrites it). A program that sets CODEX_HOME=~/.codex would use the ChatGPT app's account; {FIX}", launcher.display()),
        ),
        (false, Status::Installed { .. }) => (Level::Ok, format!("{} is the agent-switch wrapper; codex-cli shares ~/.codex, so it changes nothing now (`agent-switch codex-shim uninstall` removes it)", launcher.display())),
        (false, _) => return None,
    };
    Some(Check { level, name: NAME, detail })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Account, Binding, Provider, SurfaceKind};
    use std::process::{Command, Output};

    struct Fx {
        _dir: tempfile::TempDir,
        paths: Paths,
        home: PathBuf,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        Fx { paths: Paths::from_home(&home), home, _dir: dir }
    }

    fn executable(path: &Path, body: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A fake Codex that prints its `CODEX_HOME` (or `unset`) and its arguments.
    const FAKE_CODEX: &str = "#!/bin/sh\nprintf 'home=%s args=' \"${CODEX_HOME-unset}\"\nprintf '[%s]' \"$@\"\nprintf '\\n'\n";

    impl Fx {
        fn standalone(&self) -> PathBuf {
            let bin = current_binary(&self.paths);
            executable(&bin, FAKE_CODEX);
            bin
        }

        /// The launcher as an install of Codex leaves it: a link to the shallow home's copy.
        fn linked_launcher(&self, target: &Path) {
            let l = launcher_path(&self.paths);
            std::fs::create_dir_all(l.parent().unwrap()).unwrap();
            symlink(target, &l).unwrap();
        }

        /// A fake `agent-switch` whose `codex-home` prints `answer` (nothing when empty).
        fn fake_cli(&self, answer: &str) -> PathBuf {
            let cli = self.home.join("fake/agent-switch");
            executable(&cli, &format!("#!/bin/sh\n[ \"$1\" = codex-home ] && printf '%s' '{answer}'\nexit 0\n"));
            cli
        }

        fn run_launcher(&self, codex_home: Option<&str>, args: &[&str]) -> Output {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg(launcher_path(&self.paths)).args(args).env_clear().env("HOME", &self.home).env("PATH", "/usr/bin:/bin");
            if let Some(h) = codex_home {
                cmd.env("CODEX_HOME", h);
            }
            cmd.output().unwrap()
        }
    }

    fn out(o: &Output) -> String {
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    #[test]
    fn install_replaces_the_link_records_it_and_uninstall_puts_it_back() {
        let f = fx();
        let real = f.standalone();
        f.linked_launcher(&real);
        let cli = f.fake_cli("");

        let change = install(&f.paths, Some(&cli), false).unwrap();
        assert_eq!(change, Change::Installed { original: Some(real.display().to_string()) });
        let launcher = launcher_path(&f.paths);
        let meta = std::fs::symlink_metadata(&launcher).unwrap();
        assert!(meta.is_file() && meta.permissions().mode() & 0o777 == 0o755, "a regular executable file");
        assert!(std::fs::read_to_string(&launcher).unwrap().contains(MARKER));
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: false });

        assert_eq!(install(&f.paths, Some(&cli), false).unwrap(), Change::Unchanged, "install twice changes nothing");

        let back = uninstall(&f.paths, false).unwrap();
        assert_eq!(back, Removal::Restored { target: real.display().to_string() });
        assert_eq!(std::fs::read_link(&launcher).unwrap(), real);
        assert!(!state_file(&f.paths).exists());
        assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::NotInstalled, "uninstall twice changes nothing");
        assert_eq!(std::fs::read_link(&launcher).unwrap(), real);
    }

    #[test]
    fn install_creates_the_launcher_when_none_exists_and_uninstall_links_the_standalone_binary() {
        let f = fx();
        let real = f.standalone();
        assert!(matches!(status(&f.paths).unwrap(), Status::NotInstalled { .. }));
        assert_eq!(install(&f.paths, None, false).unwrap(), Change::Installed { original: None });
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: false });
        assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::Restored { target: real.display().to_string() });
    }

    #[test]
    fn uninstall_removes_the_wrapper_when_there_is_nothing_to_link_back_to() {
        let f = fx();
        let real = f.standalone();
        install(&f.paths, None, false).unwrap();
        std::fs::remove_file(&real).unwrap();
        assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::Removed);
        assert!(std::fs::symlink_metadata(launcher_path(&f.paths)).is_err());
    }

    #[test]
    fn a_regular_file_or_folder_at_the_launcher_path_is_never_overwritten() {
        let f = fx();
        f.standalone();
        let launcher = launcher_path(&f.paths);
        executable(&launcher, "#!/bin/sh\necho mine\n");
        let err = install(&f.paths, None, false).unwrap_err().to_string();
        assert!(err.contains("will not overwrite"), "{err}");
        assert_eq!(std::fs::read_to_string(&launcher).unwrap(), "#!/bin/sh\necho mine\n");
        assert!(!state_file(&f.paths).exists());
        assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::NotInstalled);
        assert!(launcher.is_file(), "uninstall leaves a foreign file alone");

        std::fs::remove_file(&launcher).unwrap();
        std::fs::create_dir(&launcher).unwrap();
        assert!(install(&f.paths, None, false).unwrap_err().to_string().contains("will not overwrite"));
    }

    #[test]
    fn install_refuses_when_there_is_no_codex_for_the_wrapper_to_run() {
        let f = fx();
        f.linked_launcher(&f.home.join("gone/codex"));
        let err = install(&f.paths, None, false).unwrap_err().to_string();
        assert!(err.contains("install Codex first"), "{err}");
        assert!(std::fs::symlink_metadata(launcher_path(&f.paths)).unwrap().file_type().is_symlink(), "the link stays");
        assert!(!state_file(&f.paths).exists());
    }

    #[test]
    fn a_dry_run_writes_nothing() {
        let f = fx();
        let real = f.standalone();
        f.linked_launcher(&real);
        assert_eq!(install(&f.paths, None, true).unwrap(), Change::Installed { original: Some(real.display().to_string()) });
        assert!(std::fs::symlink_metadata(launcher_path(&f.paths)).unwrap().file_type().is_symlink());
        assert!(!state_file(&f.paths).exists());

        install(&f.paths, None, false).unwrap();
        assert!(matches!(uninstall(&f.paths, true).unwrap(), Removal::Restored { .. }));
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: false }, "dry run kept the wrapper");
    }

    #[test]
    fn a_codex_update_that_rewrites_the_link_shows_as_replaced_and_install_records_the_new_target() {
        let f = fx();
        let real = f.standalone();
        f.linked_launcher(&real);
        install(&f.paths, None, false).unwrap();
        let launcher = launcher_path(&f.paths);
        std::fs::remove_file(&launcher).unwrap();
        let newer = f.home.join("new/codex");
        executable(&newer, FAKE_CODEX);
        symlink(&newer, &launcher).unwrap();
        match status(&f.paths).unwrap() {
            Status::Replaced { launcher_is } => assert!(launcher_is.contains("new/codex"), "{launcher_is}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(install(&f.paths, None, false).unwrap(), Change::Installed { original: Some(newer.display().to_string()) });
        assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::Restored { target: newer.display().to_string() });
    }

    #[test]
    fn the_hand_made_wrapper_is_replaced_and_its_recorded_target_is_kept() {
        let f = fx();
        f.standalone();
        let original = f.home.join(".agent-switch/codex-cli/packages/standalone/current/bin/codex");
        executable(&original, FAKE_CODEX);
        let launcher = launcher_path(&f.paths);
        executable(&launcher, "#!/bin/sh\n# agent-switch temporary codex wrapper\nexec true\n");
        let side = launcher.parent().unwrap().join(LEGACY_TARGET_FILE);
        std::fs::write(&side, format!("{}\n", original.display())).unwrap();
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: true });

        assert_eq!(install(&f.paths, None, true).unwrap(), Change::Refreshed);
        assert!(side.exists(), "a dry run keeps the file");

        install(&f.paths, None, false).unwrap();
        assert!(!side.exists(), "the file is gone once the target is recorded");
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: false });
        assert!(std::fs::read_to_string(&launcher).unwrap().contains(MARKER));
        assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::Restored { target: original.display().to_string() });
        assert_eq!(std::fs::read_link(&launcher).unwrap(), original);
    }

    #[test]
    fn uninstall_restores_the_target_of_a_hand_made_wrapper_too() {
        let f = fx();
        f.standalone();
        let original = f.home.join("orig/codex");
        executable(&original, FAKE_CODEX);
        let launcher = launcher_path(&f.paths);
        executable(&launcher, "#!/bin/sh\n# agent-switch temporary codex wrapper\n");
        std::fs::write(launcher.parent().unwrap().join(LEGACY_TARGET_FILE), format!("{}\n", original.display())).unwrap();
        assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::Restored { target: original.display().to_string() });
        assert!(!launcher.parent().unwrap().join(LEGACY_TARGET_FILE).exists());
    }

    #[test]
    fn an_older_wrapper_is_reported_outdated_and_install_refreshes_it() {
        let f = fx();
        f.standalone();
        install(&f.paths, None, false).unwrap();
        let launcher = launcher_path(&f.paths);
        let old = std::fs::read_to_string(&launcher).unwrap().replace(MARKER, "# agent-switch codex-shim v0");
        std::fs::write(&launcher, old).unwrap();
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: true });
        assert_eq!(install(&f.paths, None, false).unwrap(), Change::Refreshed);
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: false });
    }

    #[test]
    fn the_wrapper_sets_codex_home_only_when_it_is_unset_empty_or_the_shared_home() {
        let f = fx();
        f.standalone();
        let shallow = f.home.join(".agent-switch/codex-cli");
        std::fs::create_dir_all(&shallow).unwrap();
        std::fs::create_dir_all(f.home.join(".codex")).unwrap();
        symlink(f.home.join(".codex"), f.home.join("alias")).unwrap();
        let cli = f.fake_cli(&shallow.display().to_string());
        install(&f.paths, Some(&cli), false).unwrap();
        let own = format!("home={} args=[a b][c]", shallow.display());
        let args = ["a b", "c"];

        assert_eq!(out(&f.run_launcher(None, &args)), own, "unset");
        assert_eq!(out(&f.run_launcher(Some(""), &args)), own, "empty");
        assert_eq!(out(&f.run_launcher(Some(&f.home.join(".codex").display().to_string()), &args)), own, "the shared home");
        assert_eq!(out(&f.run_launcher(Some(&format!("{}/", f.home.join(".codex").display())), &args)), own, "with a trailing slash");
        assert_eq!(out(&f.run_launcher(Some(&f.home.join("alias").display().to_string()), &args)), own, "through a link");

        let other = f.home.join("other-home");
        std::fs::create_dir_all(&other).unwrap();
        assert_eq!(out(&f.run_launcher(Some(&other.display().to_string()), &args)), format!("home={} args=[a b][c]", other.display()), "another home stays");
        assert_eq!(out(&f.run_launcher(Some("/does/not/exist"), &args)), "home=/does/not/exist args=[a b][c]", "a missing home stays");
    }

    #[test]
    fn the_wrapper_leaves_codex_home_alone_when_the_cli_has_no_home_or_agent_switch_is_unusable() {
        let f = fx();
        f.standalone();
        let args = ["x"];

        // The CLI shares ~/.codex: codex-home prints nothing.
        let silent = f.fake_cli("");
        install(&f.paths, Some(&silent), false).unwrap();
        assert_eq!(out(&f.run_launcher(None, &args)), "home=unset args=[x]");

        // The printed home does not exist (shallow home missing).
        let missing = f.fake_cli(&f.home.join("no-such-home").display().to_string());
        install(&f.paths, Some(&missing), false).unwrap();
        assert_eq!(out(&f.run_launcher(None, &args)), "home=unset args=[x]");

        // agent-switch is missing, not executable or failing.
        install(&f.paths, Some(&f.home.join("nowhere/agent-switch")), false).unwrap();
        assert_eq!(out(&f.run_launcher(None, &args)), "home=unset args=[x]");
        let failing = f.home.join("fake/failing");
        executable(&failing, "#!/bin/sh\nprintf '%s' /tmp\nexit 3\n");
        install(&f.paths, Some(&failing), false).unwrap();
        assert_eq!(out(&f.run_launcher(None, &args)), "home=unset args=[x]", "a failing agent-switch is ignored");
    }

    #[test]
    fn the_wrapper_falls_back_to_the_original_binary_and_then_reports_a_missing_codex() {
        let f = fx();
        let kept = f.home.join("kept/codex");
        executable(&kept, FAKE_CODEX);
        f.linked_launcher(&kept);
        install(&f.paths, None, false).unwrap();
        assert!(!current_binary(&f.paths).exists());
        assert_eq!(out(&f.run_launcher(None, &["y"])), "home=unset args=[y]", "the recorded target runs");

        // The recorded original wins while it exists; the standalone binary runs once it is gone.
        executable(&current_binary(&f.paths), "#!/bin/sh\necho standalone\n");
        assert_eq!(out(&f.run_launcher(None, &[])), "home=unset args=[]", "the recorded original wins");
        std::fs::remove_file(&kept).unwrap();
        assert_eq!(out(&f.run_launcher(None, &[])), "standalone");

        std::fs::remove_file(current_binary(&f.paths)).unwrap();
        let o = f.run_launcher(None, &[]);
        assert_eq!(o.status.code(), Some(127));
        assert!(String::from_utf8_lossy(&o.stderr).contains("found no Codex binary"), "{}", String::from_utf8_lossy(&o.stderr));
    }

    fn own_home_config(f: &Fx) -> Config {
        let mut cfg = Config::default();
        for id in ["team", "personal"] {
            cfg.add_account(Account { id: id.into(), provider: Provider::Openai, label: id.into(), email: None, uuid: None }).unwrap();
        }
        cfg.bind(SurfaceKind::ChatgptDesktop, Binding::parse("team")).unwrap();
        cfg.bind(SurfaceKind::CodexCli, Binding::parse("personal")).unwrap();
        cfg.save(&f.paths).unwrap();
        cfg
    }

    #[test]
    fn ensure_installs_only_when_the_cli_has_its_own_home_and_keeps_a_current_wrapper() {
        let f = fx();
        let real = f.standalone();
        f.linked_launcher(&real);
        let mut cfg = own_home_config(&f);

        let first = ensure(&f.paths, &cfg, None).unwrap();
        assert_eq!(first, Some(Change::Installed { original: Some(real.display().to_string()) }));
        assert_eq!(ensure(&f.paths, &cfg, None).unwrap(), Some(Change::Unchanged));

        // Sharing the home makes ensure do nothing.
        uninstall(&f.paths, false).unwrap();
        cfg.bind(SurfaceKind::CodexCli, Binding::parse("team")).unwrap();
        assert_eq!(ensure(&f.paths, &cfg, None).unwrap(), None);
        assert!(std::fs::symlink_metadata(launcher_path(&f.paths)).unwrap().file_type().is_symlink());
    }

    #[test]
    fn a_deliberate_uninstall_is_respected_until_install_or_an_explicit_ensure() {
        let f = fx();
        let real = f.standalone();
        f.linked_launcher(&real);
        let cfg = own_home_config(&f);
        assert!(!declined(&f.paths));

        install(&f.paths, None, false).unwrap();
        uninstall(&f.paths, false).unwrap();
        assert!(declined(&f.paths), "uninstall records the choice");
        assert_eq!(ensure_auto(&f.paths, &cfg, None).unwrap(), None, "automatic repair stays away");
        assert!(std::fs::symlink_metadata(launcher_path(&f.paths)).unwrap().file_type().is_symlink());
        assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::NotInstalled);
        assert!(declined(&f.paths), "a second uninstall keeps the record");

        // An explicit request: `ensure` installs and forgets the choice.
        assert!(matches!(ensure(&f.paths, &cfg, None).unwrap(), Some(Change::Installed { .. })));
        assert!(!declined(&f.paths));
        assert_eq!(ensure_auto(&f.paths, &cfg, None).unwrap(), Some(Change::Unchanged));

        // `install` clears it too, and a dry run changes nothing.
        uninstall(&f.paths, true).unwrap();
        assert!(!declined(&f.paths), "a dry run records nothing");
        uninstall(&f.paths, false).unwrap();
        install(&f.paths, None, true).unwrap();
        assert!(declined(&f.paths), "a dry run clears nothing");
        install(&f.paths, None, false).unwrap();
        assert!(!declined(&f.paths));
    }

    #[test]
    fn automatic_repair_puts_the_wrapper_back_after_a_codex_update_replaced_it() {
        let f = fx();
        let real = f.standalone();
        f.linked_launcher(&real);
        let cfg = own_home_config(&f);
        ensure_auto(&f.paths, &cfg, None).unwrap();
        let launcher = launcher_path(&f.paths);
        std::fs::remove_file(&launcher).unwrap();
        symlink(&real, &launcher).unwrap();
        assert!(matches!(status(&f.paths).unwrap(), Status::Replaced { .. }));
        assert!(matches!(ensure_auto(&f.paths, &cfg, None).unwrap(), Some(Change::Installed { .. })));
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: false });
    }

    #[test]
    fn a_stale_embedded_agent_switch_path_is_outdated_and_ensure_writes_the_new_one() {
        let f = fx();
        let real = f.standalone();
        f.linked_launcher(&real);
        let cfg = own_home_config(&f);
        let old = f.fake_cli("");
        install(&f.paths, Some(&old), false).unwrap();
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: false });
        assert_eq!(embedded_cli(&std::fs::read_to_string(launcher_path(&f.paths)).unwrap()), Some(old.clone()));

        std::fs::remove_file(&old).unwrap();
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: true }, "the embedded path is gone");
        let newer = f.home.join("moved/agent-switch");
        executable(&newer, "#!/bin/sh\nexit 0\n");
        assert_eq!(ensure(&f.paths, &cfg, Some(&newer)).unwrap(), Some(Change::Refreshed));
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: false });
        assert_eq!(embedded_cli(&std::fs::read_to_string(launcher_path(&f.paths)).unwrap()), Some(newer.clone()));

        // With no candidate at all, the stale path is dropped, so the wrapper is not outdated forever.
        std::fs::remove_file(&newer).unwrap();
        assert_eq!(ensure(&f.paths, &cfg, None).unwrap(), Some(Change::Refreshed));
        assert_eq!(status(&f.paths).unwrap(), Status::Installed { outdated: false });
        assert_eq!(embedded_cli(&std::fs::read_to_string(launcher_path(&f.paths)).unwrap()), None);
    }

    #[test]
    fn a_path_with_a_quote_survives_the_round_trip_through_the_wrapper_text() {
        let text = script(Some(Path::new("/tmp/it's here/agent-switch")), None).unwrap();
        assert_eq!(embedded_cli(&text), Some(PathBuf::from("/tmp/it's here/agent-switch")));
    }

    #[test]
    fn the_wrapper_finds_agent_switch_in_the_usual_places_when_the_embedded_path_is_stale() {
        let f = fx();
        f.standalone();
        let shallow = f.home.join(".agent-switch/codex-cli");
        std::fs::create_dir_all(&shallow).unwrap();
        let answer = format!("#!/bin/sh\n[ \"$1\" = codex-home ] && printf '%s' '{}'\nexit 0\n", shallow.display());
        let own = format!("home={} args=[]", shallow.display());
        install(&f.paths, Some(&f.home.join("stale/agent-switch")), false).unwrap();

        assert_eq!(out(&f.run_launcher(None, &[])), "home=unset args=[]", "nothing to ask yet");
        let app = f.home.join("Applications/Agent Switch.app/Contents/MacOS/agent-switch");
        executable(&app, &answer);
        assert_eq!(out(&f.run_launcher(None, &[])), own, "the app bundle in ~/Applications");
        std::fs::remove_file(&app).unwrap();
        executable(&f.home.join(".local/bin/agent-switch"), &answer);
        assert_eq!(out(&f.run_launcher(None, &[])), own, "~/.local/bin");
        std::fs::remove_file(f.home.join(".local/bin/agent-switch")).unwrap();

        // A binary on PATH is found by name.
        let bin = f.home.join("onpath/agent-switch");
        executable(&bin, &answer);
        let mut cmd = Command::new("/bin/sh");
        cmd.arg(launcher_path(&f.paths)).env_clear().env("HOME", &f.home).env("PATH", format!("{}:/usr/bin:/bin", f.home.join("onpath").display()));
        assert_eq!(out(&cmd.output().unwrap()), own, "on PATH");
    }

    #[test]
    fn find_cli_returns_an_executable_absolute_path_when_one_exists() {
        let f = fx();
        let home_bin = f.home.join(".local/bin/agent-switch");
        executable(&home_bin, "#!/bin/sh\n");
        let found = find_cli(&f.paths).expect("the one in ~/.local/bin at least");
        assert!(found.is_absolute() && is_executable_file(&found), "{found:?}");
    }

    #[test]
    fn uninstall_restores_only_a_target_that_exists_and_is_not_the_launcher() {
        let f = fx();
        let real = f.standalone();
        let launcher = launcher_path(&f.paths);

        // The recorded target was deleted since: the standalone binary is linked instead.
        let gone = f.home.join("gone/codex");
        executable(&gone, FAKE_CODEX);
        f.linked_launcher(&gone);
        install(&f.paths, None, false).unwrap();
        std::fs::remove_file(&gone).unwrap();
        assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::Restored { target: real.display().to_string() });

        // A hand-made record that holds `~/...`, a relative path or the launcher itself is not trusted.
        for bad in ["~/gone/codex".to_string(), "relative/codex".to_string(), launcher.display().to_string()] {
            std::fs::remove_file(&launcher).unwrap();
            executable(&launcher, "#!/bin/sh\n# agent-switch temporary codex wrapper\n");
            std::fs::write(launcher.parent().unwrap().join(LEGACY_TARGET_FILE), format!("{bad}\n")).unwrap();
            clear_state(&f.paths).unwrap();
            assert_eq!(uninstall(&f.paths, false).unwrap(), Removal::Restored { target: real.display().to_string() }, "{bad}");
        }
    }

    #[test]
    fn install_does_not_adopt_an_untrusted_original_target() {
        let f = fx();
        f.standalone();
        let launcher = launcher_path(&f.paths);
        executable(&launcher, "#!/bin/sh\n# agent-switch temporary codex wrapper\n");
        std::fs::write(launcher.parent().unwrap().join(LEGACY_TARGET_FILE), format!("{}\n", launcher.display())).unwrap();
        assert_eq!(install(&f.paths, None, false).unwrap(), Change::Refreshed);
        assert_eq!(load_state(&f.paths).unwrap().original, None, "a target that is the launcher is not recorded");
        assert!(!std::fs::read_to_string(&launcher).unwrap().contains(&format!("original='{}'", launcher.display())));

        // A link that points at itself is no original either.
        std::fs::remove_file(&launcher).unwrap();
        symlink(&launcher, &launcher).unwrap();
        assert!(matches!(install(&f.paths, None, false).unwrap(), Change::Installed { original: None }));
    }

    #[test]
    fn doctor_reports_installed_missing_replaced_and_outdated_with_the_fix() {
        let f = fx();
        let real = f.standalone();
        f.linked_launcher(&real);
        let cfg = own_home_config(&f);

        let c = doctor_check(&f.paths, &cfg).unwrap();
        assert_eq!(c.level, Level::Warn);
        assert!(c.detail.contains("a link to") && c.detail.contains("agent-switch codex-shim install"), "{}", c.detail);

        install(&f.paths, None, false).unwrap();
        assert_eq!(doctor_check(&f.paths, &cfg).unwrap().level, Level::Ok);

        let launcher = launcher_path(&f.paths);
        std::fs::remove_file(&launcher).unwrap();
        symlink(&real, &launcher).unwrap();
        let c = doctor_check(&f.paths, &cfg).unwrap();
        assert_eq!(c.level, Level::Warn);
        assert!(c.detail.contains("was replaced") && c.detail.contains("codex-shim install"), "{}", c.detail);

        std::fs::remove_file(&launcher).unwrap();
        let c = doctor_check(&f.paths, &cfg).unwrap();
        assert!(c.detail.contains("was replaced") && c.detail.contains("missing"), "{}", c.detail);
        clear_state(&f.paths).unwrap();
        let c = doctor_check(&f.paths, &cfg).unwrap();
        assert!(c.detail.contains("is missing") && c.detail.contains("codex-shim install"), "{}", c.detail);

        // Sharing the home: nothing to report unless a wrapper is installed.
        let mut shared = cfg.clone();
        shared.bind(SurfaceKind::CodexCli, Binding::parse("team")).unwrap();
        assert!(doctor_check(&f.paths, &shared).is_none());
        install(&f.paths, None, false).unwrap();
        let c = doctor_check(&f.paths, &shared).unwrap();
        assert!(c.level == Level::Ok && c.detail.contains("changes nothing"), "{}", c.detail);
    }
}
