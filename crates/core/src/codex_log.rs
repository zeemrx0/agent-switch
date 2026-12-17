//! Finding a revoked login in Codex's own log.
//!
//! agent-switch never refreshes a login that a Codex surface is using, so it cannot learn from the token
//! endpoint that such a login was revoked. Codex can: when its refresh fails, it logs an error to
//! `logs_<n>.sqlite` in its home. This module reads that log (read only, no network, no token touched) and
//! says which saved account holds a login that Codex found dead.
//!
//! The attribution is conservative, because a wrong answer would mark a working login dead. A log entry
//! counts for a home only when all of these hold:
//!
//! * it is newer than the last write of that home's `auth.json` (a new sign-in or a successful refresh
//!   writes the file, so an older entry says nothing about the login that is there now),
//! * its process can be tied to the home: a line of that process names the home's path. No tie is needed
//!   when only one home is managed or every managed home holds the same saved account. A process that is
//!   tied to another home is never used for this one, and
//! * the `Reloading auth for account <id>` lines of that process, when it has any, all name this login's
//!   ChatGPT account id. Two saved users can share that id, so it only rules a process out, never in.
//!
//! A missing log, a locked log, a missing `sqlite3` or an unknown schema gives no result.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use crate::adapters::codex::{cli_separate, find_account, read_live, Copy, Homes};
use crate::config::Config;
use crate::state::{State, UsageState};
use crate::surface::Env;

const SQLITE: &str = "/usr/bin/sqlite3";
const TIMEOUT: Duration = Duration::from_secs(5);
/// Only entries from this many seconds back are read.
const WINDOW_S: u64 = 24 * 3600;
const MAX_ERRORS: usize = 20;
const MAX_HINTS: usize = 500;
/// What Codex logs when a refresh is refused: `... because your refresh token was revoked. Please log out ...`.
const REFUSED: &str = "could not be refreshed because your refresh token";
const REASON_AFTER: &str = "your refresh token was ";
const RELOADING: &str = "Reloading auth for account ";

/// A refresh that Codex logged as refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub ts: u64,
    pub process: String,
    /// `revoked`, `expired`, `already used`, or `rejected` when the text names none.
    pub reason: String,
}

/// A line of a process that says which home or which account it works for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hint {
    pub process: String,
    pub body: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct LogReading {
    pub refused: Vec<Refused>,
    pub hints: Vec<Hint>,
}

/// The login in one managed Codex home and the saved account that owns it.
#[derive(Debug, Clone)]
pub struct HomeLogin {
    pub dir: PathBuf,
    pub account: String,
    /// The ChatGPT account id of the login.
    pub chatgpt_account: String,
    pub fingerprint: String,
    /// Unix seconds of the newest sign of life of this `auth.json`: its mtime or its `last_refresh`.
    pub written_at: u64,
}

/// A saved account whose login in a Codex home was found dead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dead {
    pub account: String,
    /// The refresh-token fingerprint of the dead login.
    pub fingerprint: String,
    pub detail: String,
}

fn secs(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The managed homes that hold a saved account's login: `~/.codex`, and the CLI's own home while it has one.
pub fn managed_homes(env: &Env, config: &Config) -> Vec<HomeLogin> {
    let homes = Homes::new(env.paths);
    let Ok(live) = read_live(&homes) else { return Vec::new() };
    let own_home = cli_separate(env.paths, config);
    let candidates: [(&PathBuf, Option<Copy>); 2] = [(&homes.primary, live.primary), (&homes.shallow, live.shallow.filter(|_| own_home))];
    candidates
        .into_iter()
        .filter_map(|(dir, copy)| {
            let copy = copy?;
            let account = find_account(config, &copy.login)?;
            let mtime = std::fs::metadata(dir.join(crate::adapters::codex::AUTH_FILE)).and_then(|m| m.modified()).map(secs).unwrap_or(0);
            let refreshed = copy.login.last_refresh_us.map(|us| (us / 1_000_000).max(0) as u64).unwrap_or(0);
            Some(HomeLogin { dir: dir.clone(), account: account.id.clone(), chatgpt_account: copy.login.account_id, fingerprint: copy.login.fingerprint, written_at: mtime.max(refreshed) })
        })
        .collect()
}

/// The log databases of `homes`, newest schema first, without duplicates (the CLI's home links to the app's).
fn log_files(homes: &[HomeLogin]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for h in homes {
        let Ok(entries) = std::fs::read_dir(&h.dir) else { continue };
        let newest = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let n: u32 = name.strip_prefix("logs_")?.strip_suffix(".sqlite")?.parse().ok()?;
                Some((n, e.path()))
            })
            .max_by_key(|(n, _)| *n);
        if let Some(path) = newest.and_then(|(_, p)| std::fs::canonicalize(p).ok()) {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

/// Run one read-only query and return its rows. `None` for any failure.
fn query(db: &Path, sql: &str) -> Option<Vec<Value>> {
    if !Path::new(SQLITE).is_file() {
        return None;
    }
    let db = db.to_str()?;
    let out = crate::proc::run(Path::new(SQLITE), &["-readonly", "-json", "-cmd", ".timeout 1000", db, sql], None, TIMEOUT).ok()?;
    if out.code != 0 {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    if text.trim().is_empty() {
        return Some(Vec::new());
    }
    match serde_json::from_str::<Value>(&text).ok()? {
        Value::Array(rows) => Some(rows),
        _ => None,
    }
}

fn plain_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_'))
}

fn reason_of(body: &str) -> String {
    body.split_once(REASON_AFTER)
        .map(|(_, rest)| rest.split(['.', '\n']).next().unwrap_or("").trim())
        .filter(|r| !r.is_empty() && r.len() <= 40)
        .map_or_else(|| "rejected".to_string(), str::to_string)
}

/// The refused refreshes of the last day in `db`, and the lines of those processes that name a home or an
/// account. `None` when the log cannot be read.
fn read_log(db: &Path, homes: &[HomeLogin], now: u64) -> Option<LogReading> {
    let since = now.saturating_sub(WINDOW_S);
    let rows = query(
        db,
        &format!(
            "SELECT ts, process_uuid, feedback_log_body FROM logs WHERE ts >= {since} AND level = 'ERROR' \
             AND instr(feedback_log_body, '{REFUSED}') > 0 ORDER BY id DESC LIMIT {MAX_ERRORS}"
        ),
    )?;
    let refused: Vec<Refused> = rows
        .iter()
        .filter_map(|r| {
            let process = r.get("process_uuid")?.as_str().filter(|p| plain_id(p))?.to_string();
            Some(Refused { ts: r.get("ts")?.as_u64()?, process, reason: reason_of(r.get("feedback_log_body")?.as_str()?) })
        })
        .collect();
    if refused.is_empty() {
        return Some(LogReading::default());
    }
    let mut processes: Vec<&str> = refused.iter().map(|r| r.process.as_str()).collect();
    processes.dedup();
    let in_list = processes.iter().map(|p| format!("'{p}'")).collect::<Vec<_>>().join(",");
    let mut wanted = vec![format!("instr(feedback_log_body, '{RELOADING}') > 0")];
    for h in homes {
        if let Some(path) = h.dir.to_str().filter(|p| !p.contains('\'')) {
            wanted.push(format!("instr(feedback_log_body, '{path}/') > 0"));
        }
    }
    let rows = query(
        db,
        &format!(
            "SELECT process_uuid, feedback_log_body FROM logs WHERE ts >= {since} AND process_uuid IN ({in_list}) \
             AND ({}) ORDER BY id DESC LIMIT {MAX_HINTS}",
            wanted.join(" OR ")
        ),
    )?;
    let hints = rows
        .iter()
        .filter_map(|r| Some(Hint { process: r.get("process_uuid")?.as_str()?.to_string(), body: r.get("feedback_log_body")?.as_str()?.to_string() }))
        .collect();
    Some(LogReading { refused, hints })
}

/// The paths a log line may use for `dir`: as given and with links resolved.
fn spellings(dir: &Path) -> Vec<String> {
    let mut out = vec![format!("{}/", dir.display())];
    if let Ok(real) = std::fs::canonicalize(dir) {
        let real = format!("{}/", real.display());
        if !out.contains(&real) {
            out.push(real);
        }
    }
    out
}

/// Decide which accounts hold a login that the log shows as refused. Pure: see the module text for the rules.
pub fn attribute(homes: &[HomeLogin], log: &LogReading) -> Vec<Dead> {
    let same_account = homes.iter().all(|h| h.account == homes[0].account);
    let mut out: Vec<Dead> = Vec::new();
    for home in homes {
        let mine = spellings(&home.dir);
        let found = log.refused.iter().filter(|r| r.ts > home.written_at).find(|r| {
            let lines: Vec<&str> = log.hints.iter().filter(|h| h.process == r.process).map(|h| h.body.as_str()).collect();
            let names = |spellings: &[String]| lines.iter().any(|l| spellings.iter().any(|s| l.contains(s.as_str())));
            let tied = names(&mine);
            let tied_elsewhere = homes.iter().filter(|o| o.dir != home.dir).any(|o| names(&spellings(&o.dir)));
            let home_ok = tied || (!tied_elsewhere && (homes.len() == 1 || same_account));
            let accounts: Vec<&str> = lines.iter().filter_map(|l| l.split_once(RELOADING).map(|(_, id)| id.split_whitespace().next().unwrap_or(""))).collect();
            home_ok && accounts.iter().all(|id| *id == home.chatgpt_account)
        });
        if let Some(r) = found {
            if !out.iter().any(|d| d.account == home.account && d.fingerprint == home.fingerprint) {
                out.push(Dead {
                    account: home.account.clone(),
                    fingerprint: home.fingerprint.clone(),
                    detail: format!("Codex could not refresh this login: its refresh token was {} (from the Codex log); sign in to this account again", r.reason),
                });
            }
        }
    }
    out
}

/// The accounts whose login in a managed Codex home Codex's log shows as dead. Empty when nothing can be read.
pub fn dead_logins(env: &Env, config: &Config, now: u64) -> Vec<Dead> {
    let homes = managed_homes(env, config);
    if homes.is_empty() {
        return Vec::new();
    }
    let mut all = Vec::new();
    for db in log_files(&homes) {
        if let Some(log) = read_log(&db, &homes, now) {
            for d in attribute(&homes, &log) {
                if !all.contains(&d) {
                    all.push(d);
                }
            }
        }
    }
    all
}

/// Mark the accounts of `dead_logins` dead in `state.json`, the same state a refused refresh leaves. A login that
/// is already marked is left as it is. Returns every dead login found, so a caller can name them.
pub fn record(env: &Env, config: &Config, now: u64) -> Vec<Dead> {
    let found = dead_logins(env, config, now);
    let fresh: Vec<&Dead> = found
        .iter()
        .filter(|d| State::load(env.paths).is_ok_and(|s| !s.usage.get(&d.account).is_some_and(|r| r.state == UsageState::Dead && r.dead_fp.as_deref() == Some(d.fingerprint.as_str()))))
        .collect();
    if !fresh.is_empty() {
        // A state file that cannot be written only means the next pass finds the same entry again.
        let _ = State::update(env.paths, |s| {
            for d in &fresh {
                crate::token_refresh::mark_dead(s, &d.account, &d.fingerprint, &d.detail, now);
            }
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::codex::{write_auth, write_shallow_auth};
    use crate::adapters::codex::tests::Fixture;
    use crate::config::{Binding, SurfaceKind};
    use crate::providers::openai::tests::auth_json;

    const THEN: &str = "2026-11-25T03:04:59.000000Z";
    /// Unix seconds of `THEN`.
    const THEN_S: u64 = 1_795_575_899;
    const NOW: u64 = THEN_S + 3600;

    fn sqlite_available() -> bool {
        Path::new(SQLITE).is_file()
    }

    /// A Codex log database with the columns Codex uses. Each row is `(ts, level, process, body)`.
    fn write_log(path: &Path, rows: &[(u64, &str, &str, String)]) {
        let mut sql = String::from(
            "CREATE TABLE logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, ts_nanos INTEGER NOT NULL DEFAULT 0, level TEXT NOT NULL, \
             target TEXT NOT NULL DEFAULT 'codex_login::auth::manager', feedback_log_body TEXT, process_uuid TEXT);\n",
        );
        for (ts, level, process, body) in rows {
            sql.push_str(&format!("INSERT INTO logs (ts, level, process_uuid, feedback_log_body) VALUES ({ts}, '{level}', '{process}', '{}');\n", body.replace('\'', "''")));
        }
        let out = crate::proc::run(Path::new(SQLITE), &[path.to_str().unwrap()], Some(sql.as_bytes()), TIMEOUT).unwrap();
        assert_eq!(out.code, 0, "{}", String::from_utf8_lossy(&out.stderr));
    }

    const REVOKED: &str = "auth: Failed to refresh token: Your access token could not be refreshed because your refresh token was revoked. Please log out and sign in again.";

    fn reloading(acct: &str) -> String {
        format!("Reloading auth for account {acct}")
    }

    /// The app on `team` in `~/.codex` and the CLI on `personal` in its own home, both signed in at `THEN`.
    /// The shallow home's log is a link to the app's, as on a real machine.
    fn two_homes() -> (Fixture, Config) {
        let f = Fixture::new();
        let team = f.account("team", "zee@work.com", "acct-team", "rt-team", THEN);
        let personal = f.account("personal", "me@home.com", "acct-me", "rt-me", THEN);
        write_auth(&f.homes.primary, &team).unwrap();
        std::fs::create_dir_all(&f.homes.shallow).unwrap();
        write_shallow_auth(&f.homes.shallow, &personal).unwrap();
        let mut cfg = Config::load(&f.paths).unwrap();
        cfg.bind(SurfaceKind::ChatgptDesktop, Binding::parse("team")).unwrap();
        cfg.bind(SurfaceKind::CodexCli, Binding::parse("personal")).unwrap();
        cfg.save(&f.paths).unwrap();
        // Make every auth.json older than the log entries that follow.
        for dir in [&f.homes.primary, &f.homes.shallow] {
            let old = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(THEN_S);
            std::fs::File::options().write(true).open(dir.join("auth.json")).unwrap().set_modified(old).unwrap();
        }
        (f, cfg)
    }

    fn link_logs(f: &Fixture) {
        std::os::unix::fs::symlink(f.homes.primary.join("logs_2.sqlite"), f.homes.shallow.join("logs_2.sqlite")).unwrap();
    }

    fn cli_line(f: &Fixture) -> String {
        format!("user ({}/config.toml): loaded", f.homes.shallow.display())
    }

    fn found(f: &Fixture, cfg: &Config) -> Vec<String> {
        dead_logins(&f.env(), cfg, NOW).into_iter().map(|d| d.account).collect()
    }

    #[test]
    fn a_refused_refresh_of_the_cli_process_marks_the_cli_account_dead_and_the_other_home_stays_alive() {
        if !sqlite_available() {
            return;
        }
        let (f, cfg) = two_homes();
        write_log(
            &f.homes.primary.join("logs_2.sqlite"),
            &[
                (THEN_S + 100, "INFO", "pid:7:aaa", cli_line(&f)),
                (THEN_S + 101, "INFO", "pid:7:aaa", reloading("acct-me")),
                (THEN_S + 200, "ERROR", "pid:7:aaa", REVOKED.to_string()),
            ],
        );
        link_logs(&f);
        let dead = dead_logins(&f.env(), &cfg, NOW);
        assert_eq!(dead.iter().map(|d| d.account.as_str()).collect::<Vec<_>>(), ["personal"]);
        assert!(dead[0].detail.contains("revoked") && dead[0].detail.contains("sign in"), "{}", dead[0].detail);

        // The result is recorded as the dead state that list and doctor already show.
        let recorded = record(&f.env(), &cfg, NOW);
        assert_eq!(recorded.len(), 1);
        let rec = State::load(&f.paths).unwrap().usage["personal"].clone();
        assert_eq!((rec.state, rec.dead_fp.as_deref()), (UsageState::Dead, Some(dead[0].fingerprint.as_str())));
        let check = crate::doctor::run(&crate::doctor::DoctorInput { paths: &f.paths, vault: &f.vault }).into_iter().find(|c| c.name == "vault" && c.detail.starts_with("personal")).unwrap();
        assert!(check.detail.contains("signed out") && check.detail.contains("`agent-switch add openai --id personal`"), "{}", check.detail);
        assert!(!State::load(&f.paths).unwrap().usage.contains_key("team"));
    }

    #[test]
    fn an_entry_older_than_the_auth_json_write_proves_nothing() {
        if !sqlite_available() {
            return;
        }
        let (f, cfg) = two_homes();
        write_log(
            &f.homes.primary.join("logs_2.sqlite"),
            &[(THEN_S - 500, "INFO", "pid:7:aaa", cli_line(&f)), (THEN_S - 400, "ERROR", "pid:7:aaa", REVOKED.to_string())],
        );
        link_logs(&f);
        assert!(found(&f, &cfg).is_empty());
    }

    #[test]
    fn a_process_that_cannot_be_tied_to_a_home_is_ignored_when_the_homes_hold_different_accounts() {
        if !sqlite_available() {
            return;
        }
        let (f, cfg) = two_homes();
        write_log(&f.homes.primary.join("logs_2.sqlite"), &[(THEN_S + 200, "ERROR", "pid:9:bbb", REVOKED.to_string())]);
        link_logs(&f);
        assert!(found(&f, &cfg).is_empty(), "no line names a home");

        // A process tied to the app's home counts for the app's account only, never for the CLI's.
        let (f, cfg) = two_homes();
        write_log(
            &f.homes.primary.join("logs_2.sqlite"),
            &[
                (THEN_S + 100, "INFO", "pid:9:bbb", format!("user ({}/config.toml): loaded", f.homes.primary.display())),
                (THEN_S + 200, "ERROR", "pid:9:bbb", REVOKED.to_string()),
            ],
        );
        link_logs(&f);
        assert_eq!(found(&f, &cfg), ["team"], "tied to the app's home: only that account");
    }

    #[test]
    fn a_process_that_reloaded_another_chatgpt_account_does_not_count() {
        if !sqlite_available() {
            return;
        }
        let (f, cfg) = two_homes();
        write_log(
            &f.homes.primary.join("logs_2.sqlite"),
            &[
                (THEN_S + 100, "INFO", "pid:7:aaa", cli_line(&f)),
                (THEN_S + 101, "INFO", "pid:7:aaa", reloading("acct-someone-else")),
                (THEN_S + 200, "ERROR", "pid:7:aaa", REVOKED.to_string()),
            ],
        );
        link_logs(&f);
        assert!(found(&f, &cfg).is_empty());
    }

    #[test]
    fn with_one_managed_home_no_tie_is_needed_and_other_levels_and_texts_are_ignored() {
        if !sqlite_available() {
            return;
        }
        let f = Fixture::new();
        let team = f.account("team", "zee@work.com", "acct-team", "rt-team", THEN);
        write_auth(&f.homes.primary, &team).unwrap();
        let old = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(THEN_S);
        std::fs::File::options().write(true).open(f.homes.primary.join("auth.json")).unwrap().set_modified(old).unwrap();
        let cfg = Config::load(&f.paths).unwrap();
        let db = f.homes.primary.join("logs_2.sqlite");
        write_log(&db, &[(THEN_S + 200, "WARN", "pid:1:x", REVOKED.to_string()), (THEN_S + 201, "ERROR", "pid:1:x", "something else failed".to_string())]);
        assert!(found(&f, &cfg).is_empty());
        std::fs::remove_file(&db).unwrap();
        write_log(&db, &[(THEN_S + 200, "ERROR", "pid:1:x", REVOKED.to_string())]);
        assert_eq!(found(&f, &cfg), ["team"]);
    }

    #[test]
    fn a_new_login_or_a_refresh_after_the_entry_prevents_and_clears_the_dead_state() {
        if !sqlite_available() {
            return;
        }
        let (f, cfg) = two_homes();
        write_log(
            &f.homes.primary.join("logs_2.sqlite"),
            &[(THEN_S + 100, "INFO", "pid:7:aaa", cli_line(&f)), (THEN_S + 200, "ERROR", "pid:7:aaa", REVOKED.to_string())],
        );
        link_logs(&f);
        record(&f.env(), &cfg, NOW);
        assert_eq!(State::load(&f.paths).unwrap().usage["personal"].state, UsageState::Dead);

        // A new `add` clears the record, and the entry no longer applies once `auth.json` is written after it.
        let fresh = auth_json("me@home.com", "acct-me", "team", "rt-me-new", "2026-11-26T00:00:00.000000Z");
        crate::adapters::codex::import(&f.env(), vec![Copy::parse("new", fresh).unwrap()], Some("personal"), None, false).unwrap();
        assert!(!State::load(&f.paths).unwrap().usage.contains_key("personal"));
        write_shallow_auth(&f.homes.shallow, &auth_json("me@home.com", "acct-me", "team", "rt-me-new", "2026-11-26T00:00:00.000000Z")).unwrap();
        assert!(found(&f, &cfg).is_empty(), "the file was written after the entry");
        assert!(record(&f.env(), &cfg, NOW).is_empty());
        assert!(!State::load(&f.paths).unwrap().usage.contains_key("personal"));
    }

    #[test]
    fn a_usage_reading_of_the_live_cli_account_reports_the_dead_login_without_a_request() {
        use crate::surface::Surface;
        use crate::usage::{poll_account, testkit::FakeApi, Ctx};
        if !sqlite_available() {
            return;
        }
        let (f, cfg) = two_homes();
        write_log(
            &f.homes.primary.join("logs_2.sqlite"),
            &[(THEN_S + 100, "INFO", "pid:7:aaa", cli_line(&f)), (THEN_S + 200, "ERROR", "pid:7:aaa", REVOKED.to_string())],
        );
        link_logs(&f);
        State::update(&f.paths, |s| s.set_active(SurfaceKind::CodexCli, Some("personal".into()))).unwrap();
        let env = f.env();
        let api = FakeApi::default();
        let factory = |_: SurfaceKind| -> Box<dyn Surface> { Box::new(crate::adapters::codex_cli::CodexCli) };
        let ctx = Ctx { env: &env, config: &cfg, api: &api, surfaces: &factory };
        let rec = poll_account(&ctx, cfg.account("personal").unwrap(), NOW).unwrap();
        assert_eq!(rec.state, UsageState::Dead);
        assert!(rec.detail.as_deref().is_some_and(|d| d.contains("revoked")) && rec.dead_fp.is_some(), "{rec:?}");
        assert!(api.calls().is_empty(), "no request was made");
    }

    #[test]
    fn an_unreadable_log_gives_no_result() {
        let (f, cfg) = two_homes();
        assert!(found(&f, &cfg).is_empty(), "no log file");
        std::fs::write(f.homes.primary.join("logs_2.sqlite"), "not a database").unwrap();
        assert!(found(&f, &cfg).is_empty(), "not a database");
        if sqlite_available() {
            std::fs::remove_file(f.homes.primary.join("logs_2.sqlite")).unwrap();
            let sql = b"CREATE TABLE logs (x INTEGER);";
            crate::proc::run(Path::new(SQLITE), &[f.homes.primary.join("logs_2.sqlite").to_str().unwrap()], Some(sql), TIMEOUT).unwrap();
            assert!(found(&f, &cfg).is_empty(), "unknown schema");
        }
    }

    #[test]
    fn the_reason_comes_from_the_log_text() {
        assert_eq!(reason_of(REVOKED), "revoked");
        assert_eq!(reason_of("Your access token could not be refreshed because your refresh token was already used. Please"), "already used");
        assert_eq!(reason_of("could not be refreshed because your refresh token"), "rejected");
    }
}
