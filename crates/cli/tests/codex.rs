//! End-to-end checks of the Codex commands against a temporary HOME. Nothing here writes a saved login: the
//! real Keychain is only asked about items that do not exist, and `add` runs with `--dry-run`.

use std::path::Path;
use std::process::{Command, Output};

const JWT: &str = "eyJhbGciOiJub25lIn0.eyJlbWFpbCI6ICJ6ZWVAd29yay5jb20iLCAiZXhwIjogMTg5MzQ1NjAwMCwgImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6IHsiY2hhdGdwdF9hY2NvdW50X2lkIjogImFjY3QtdGVhbSIsICJjaGF0Z3B0X3BsYW5fdHlwZSI6ICJ0ZWFtIiwgImNoYXRncHRfdXNlcl9pZCI6ICJ1c2VyLTEifX0.c2ln";

fn run(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agent-switch"))
        .args(args)
        .env("HOME", home)
        .env("CLAUDE_SECURESTORAGE_CONFIG_DIR", "/nonexistent/agent-switch-test")
        .env("AGENT_SWITCH_ANTIGRAVITY_SERVICE", "agent-switch-test-nonexistent")
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("run agent-switch")
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn auth(refresh_token: &str, last_refresh: &str) -> String {
    format!(
        r#"{{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{{"id_token":"{JWT}","access_token":"{JWT}","refresh_token":"{refresh_token}","account_id":"acct-team"}},"last_refresh":"{last_refresh}"}}"#
    )
}

fn write_config(home: &Path, body: &str) {
    let file = home.join(".config/agent-switch/config.toml");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, body).unwrap();
}

const ACCOUNTS: &str = r#"
[[accounts]]
id = "team-openai"
provider = "openai"
label = "Team"

[[accounts]]
id = "personal-openai"
provider = "openai"
label = "Personal"
"#;

#[test]
fn shell_init_exports_codex_home_only_when_the_cli_has_its_own_account() {
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), &format!("{ACCOUNTS}\n[surfaces]\nchatgpt-desktop = \"team-openai\"\ncodex-cli = \"personal-openai\"\n"));
    let o = run(home.path(), &["shell-init"]);
    assert!(o.status.success(), "{}", text(&o));
    let out = text(&o);
    let want = format!("export CODEX_HOME='{}'", home.path().join(".agent-switch/codex-cli").display());
    assert!(out.contains(&want), "{out}");
    assert!(!out.contains("refresh_token"));

    write_config(home.path(), &format!("{ACCOUNTS}\n[surfaces]\nchatgpt-desktop = \"team-openai\"\ncodex-cli = \"team-openai\"\n"));
    let o = run(home.path(), &["shell-init"]);
    assert!(o.status.success() && o.stdout.is_empty(), "bound together: nothing to export: {}", text(&o));

    write_config(home.path(), ACCOUNTS);
    let o = run(home.path(), &["shell-init"]);
    assert!(o.status.success() && o.stdout.is_empty(), "unmanaged: nothing to export: {}", text(&o));
}

#[test]
fn codex_home_prints_the_cli_home_only_when_the_cli_has_its_own_account() {
    let home = tempfile::tempdir().unwrap();
    write_config(home.path(), &format!("{ACCOUNTS}\n[surfaces]\nchatgpt-desktop = \"team-openai\"\ncodex-cli = \"personal-openai\"\n"));
    let o = run(home.path(), &["codex-home"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(text(&o), format!("{}\n", home.path().join(".agent-switch/codex-cli").display()));

    write_config(home.path(), &format!("{ACCOUNTS}\n[surfaces]\nchatgpt-desktop = \"team-openai\"\ncodex-cli = \"team-openai\"\n"));
    let o = run(home.path(), &["codex-home"]);
    assert!(o.status.success() && o.stdout.is_empty(), "bound together: nothing: {}", text(&o));

    write_config(home.path(), ACCOUNTS);
    let o = run(home.path(), &["codex-home"]);
    assert!(o.status.success() && o.stdout.is_empty(), "unmanaged: nothing: {}", text(&o));
}

#[test]
fn add_openai_dry_run_picks_the_newest_copy_and_writes_nothing() {
    let home = tempfile::tempdir().unwrap();
    let old = home.path().join("old.json");
    let new = home.path().join("new.json");
    std::fs::write(&old, auth("rt-old", "2026-10-27T07:32:17.000000Z")).unwrap();
    std::fs::write(&new, auth("rt-new", "2026-11-06T03:04:59.000000Z")).unwrap();
    let o = run(
        home.path(),
        &["add", "openai", "--id", "team-openai", "--from-file", old.to_str().unwrap(), new.to_str().unwrap(), "--dry-run"],
    );
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("would add `team-openai`") && out.contains("used:") && out.contains("new.json"), "{out}");
    assert!(out.contains("considered:") && out.contains("old.json"), "{out}");
    assert!(!out.contains("rt-new") && !out.contains(JWT), "no token in the output: {out}");
    assert!(!home.path().join(".config/agent-switch/config.toml").exists(), "dry run must not create the config");
}

#[test]
fn add_openai_rejects_a_file_that_is_not_a_chatgpt_login() {
    let home = tempfile::tempdir().unwrap();
    let bad = home.path().join("bad.json");
    std::fs::write(&bad, r#"{"OPENAI_API_KEY":"sk-secret-value"}"#).unwrap();
    let o = run(home.path(), &["add", "openai", "--from-file", bad.to_str().unwrap(), "--dry-run"]);
    assert!(!o.status.success());
    assert!(!text(&o).contains("sk-secret-value"), "{}", text(&o));
}

#[test]
fn repair_dry_run_reports_without_changing_the_shallow_home() {
    let home = tempfile::tempdir().unwrap();
    let primary = home.path().join(".codex");
    let shallow = home.path().join(".agent-switch/codex-cli");
    std::fs::create_dir_all(&primary).unwrap();
    std::fs::create_dir_all(&shallow).unwrap();
    std::fs::write(primary.join("history.jsonl"), "a\n").unwrap();
    let o = run(home.path(), &["repair", "codex", "--dry-run"]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("history.jsonl") && out.contains("dry run"), "{out}");
    assert!(std::fs::symlink_metadata(shallow.join("history.jsonl")).is_err(), "dry run linked nothing");

    let o = run(home.path(), &["repair", "claude"]);
    assert!(!o.status.success());
}

/// A fake Codex that prints the `CODEX_HOME` it was started with.
fn fake_codex(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "#!/bin/sh\nprintf 'home=%s\\n' \"${CODEX_HOME-unset}\"\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Run the installed launcher with an empty environment except `HOME`, `PATH` and the given `CODEX_HOME`.
fn launch(home: &Path, codex_home: Option<&Path>) -> String {
    let mut launcher = Command::new("/bin/sh");
    launcher.arg(home.join(".local/bin/codex")).env_clear().env("HOME", home).env("PATH", "/usr/bin:/bin");
    if let Some(h) = codex_home {
        launcher.env("CODEX_HOME", h);
    }
    String::from_utf8_lossy(&launcher.output().unwrap().stdout).trim().to_string()
}

#[test]
fn codex_shim_installs_a_wrapper_that_follows_codex_home_and_uninstall_restores_the_link() {
    let home = tempfile::tempdir().unwrap();
    let real = home.path().join(".codex/packages/standalone/current/bin/codex");
    fake_codex(&real);
    let launcher = home.path().join(".local/bin/codex");
    std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&real, &launcher).unwrap();
    let shallow = home.path().join(".agent-switch/codex-cli");
    std::fs::create_dir_all(&shallow).unwrap();
    write_config(home.path(), &format!("{ACCOUNTS}\n[surfaces]\nchatgpt-desktop = \"team-openai\"\ncodex-cli = \"personal-openai\"\n"));

    let o = run(home.path(), &["codex-shim", "install", "--dry-run"]);
    assert!(o.status.success() && text(&o).contains("would be installed"), "{}", text(&o));
    assert!(launcher.is_symlink(), "a dry run changes nothing");

    let o = run(home.path(), &["codex-shim", "install"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(launcher.is_file() && !launcher.is_symlink());
    let o = run(home.path(), &["codex-shim", "status"]);
    assert!(text(&o).starts_with("codex-shim: installed"), "{}", text(&o));
    assert!(text(&run(home.path(), &["codex-shim", "install"])).contains("nothing changed"));

    // The wrapper asks the agent-switch binary that installed it, so the real `codex-home` rule applies.
    let want = format!("home={}", shallow.display());
    assert_eq!(launch(home.path(), None), want);
    assert_eq!(launch(home.path(), Some(&home.path().join(".codex"))), want);
    let other = home.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    assert_eq!(launch(home.path(), Some(&other)), format!("home={}", other.display()));

    // Bound together: `codex-home` prints nothing, so CODEX_HOME stays unset.
    write_config(home.path(), &format!("{ACCOUNTS}\n[surfaces]\nchatgpt-desktop = \"team-openai\"\ncodex-cli = \"team-openai\"\n"));
    assert_eq!(launch(home.path(), None), "home=unset");

    let o = run(home.path(), &["codex-shim", "uninstall"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(std::fs::read_link(&launcher).unwrap(), real);
    assert!(text(&run(home.path(), &["codex-shim", "uninstall"])).contains("not installed"));
    assert!(!run(home.path(), &["codex-shim", "frobnicate"]).status.success());
}

#[test]
fn codex_shim_install_refuses_a_launcher_that_agent_switch_did_not_write() {
    let home = tempfile::tempdir().unwrap();
    fake_codex(&home.path().join(".codex/packages/standalone/current/bin/codex"));
    let launcher = home.path().join(".local/bin/codex");
    fake_codex(&launcher);
    let before = std::fs::read_to_string(&launcher).unwrap();
    let o = run(home.path(), &["codex-shim", "install"]);
    assert!(!o.status.success() && text(&o).contains("will not overwrite"), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&launcher).unwrap(), before);
}
