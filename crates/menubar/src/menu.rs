//! The menu as data. `build` turns the saved config and state into `Entry` values; `render` turns those
//! into a `muda` menu. Keeping the two apart lets the tests check every label and action without a screen.
//!
//! Account labels and server-side names are shown as plain text. A `muda` title treats `&` as a mnemonic
//! marker, so `escape_title` doubles it; nothing here is ever passed to a shell or to AppleScript.

use std::collections::{HashMap, HashSet};

use agent_switch_core::config::{Account, Binding, CodexCliMode, Config, Provider, SurfaceKind};
use agent_switch_core::policy;
use agent_switch_core::state::{Health, HealthStatus, State, UsageRecord, UsageState, REASON_SWITCH_NEEDED};
use muda::{CheckMenuItem, ContextMenu, IsMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu};

use crate::login_item::LoginStatus;

/// Longest account label shown in a menu row.
const MAX_LABEL_CHARS: usize = 48;
/// Longest notice line shown at the top of the menu.
const MAX_NOTICE_CHARS: usize = 100;
const RELAUNCH_SUFFIX: &str = " (relaunches)";

/// What a menu click asks for.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Choose the account of a surface, or `unmanaged`.
    Bind(SurfaceKind, Binding),
    /// Turn auto-switch on or off for one surface.
    SetSurfaceAuto(SurfaceKind, bool),
    /// Move `account` one place up or down in the auto-switch priority of `kind`.
    MovePriority { kind: SurfaceKind, account: String, up: bool },
    SetCodexMode(CodexCliMode),
    /// Quit the app, switch it to its bound account and open it again.
    RelaunchApp(SurfaceKind),
    /// Desktop surfaces: bind the account, then quit and reopen the app on it. Clicking the account is the
    /// user's consent to the relaunch.
    SwitchApp(SurfaceKind, String),
    /// Like `RelaunchApp` (or `SwitchApp` when `account` is set), but also ends work in progress (a Claude
    /// Desktop session that is mid-reply). `titles` are the sessions the user saw offered; the worker
    /// refuses again if a different one is busy by then.
    ForceRelaunch { kind: SurfaceKind, account: Option<String>, titles: String },
    /// Open Claude on the profile of its bound account.
    OpenClaude,
    /// Make the default folder (what the Dock and Spotlight open) a link to the bound account's profile, like
    /// `agent-switch default-link enable`. It quits Claude, so the UI thread asks for confirmation first.
    EnableDefaultLink,
    /// Open Terminal on the `agent-switch add` command of a provider, to sign in a new account.
    AddAccount(Provider),
    /// Open Terminal on `agent-switch add claude-desktop <account>`, to register the Claude Desktop profile
    /// that "Use for Desktop" needs.
    SetUpDesktop(String),
    /// Open Terminal on the `agent-switch add` command that saves the login the provider's own app holds.
    SaveCurrentLogin(Provider),
    SignIn { kind: SurfaceKind, account: Option<String> },
    OpenLogs,
    /// Remove an account from agent-switch, like `agent-switch remove`: its saved login leaves the vault and
    /// the config. The login that the provider's own app holds is not touched. The UI thread asks for
    /// confirmation before it sends this to the worker.
    LogOut(String),
    /// Answer a pending switch-needed event, like the notification button does.
    Relaunch { kind: SurfaceKind, event_id: String },
    /// Check that a surface really runs on its account and repair it when it does not. This is the click
    /// on a "Use for ..." item that is already checked.
    Verify(SurfaceKind),
    SetLoginItem(bool),
    Quit,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    Separator,
    /// A heading or a note; never clickable.
    Label(String),
    Item { text: String, action: Option<Action>, checked: Option<bool>, enabled: bool },
    Submenu { text: String, entries: Vec<Entry> },
    /// One saved account: a one-line row that shows which surfaces use it and its usage, and opens a submenu.
    Account(AccountRow),
}

/// An account row: `name [CLI][APP]   5h ▬── 10%   wk ▬── 16%`. The native row draws the icons and the bars;
/// `row_text` is its plain form, for `to_text` and as the title when the drawing cannot be done. The row has
/// no action of its own; its `children` choose the account for a surface and show the usage in words.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountRow {
    /// The provider's CLI (Claude CLI, Codex CLI) currently uses this account.
    pub cli: bool,
    /// The provider's desktop app (Claude Desktop, ChatGPT) currently uses this account.
    pub app: bool,
    /// The saved email, or the label, or the id.
    pub name: String,
    pub usage: Usage,
    /// The submenu of the row.
    pub children: Vec<Entry>,
}

/// What an account row shows about its usage.
#[derive(Debug, Clone, PartialEq)]
pub enum Usage {
    /// One bar per window that was read.
    Bars(Vec<Bar>),
    /// Why there are no bars: `no reading yet`, `refreshes on use`, `sign in again`, `rate limited` or `unreadable`.
    Note(&'static str),
}

/// How much of a usage window is left, as the color of its bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Green.
    Plenty,
    /// Yellow.
    Low,
    /// Red: auto-switch moves surfaces away from the account at this point.
    Critical,
}

/// One usage window as a level bar. The fill and the number show `used`; the color shows what is left.
#[derive(Debug, Clone, PartialEq)]
pub struct Bar {
    /// `5h` or `wk` (the weekly window).
    pub window: &'static str,
    /// The used percent, 0-100.
    pub used: u8,
    pub tier: Tier,
}

impl Bar {
    /// The percent left, which sets the color.
    pub fn remaining(&self) -> u8 {
        100 - self.used
    }
}

/// How many points above the red limit a bar turns yellow.
const LOW_MARGIN: u8 = 20;

/// The color of a bar with `remaining` percent left. Red when it is at or below what auto-switch leaves
/// (`100 - threshold`, so 10% for the default threshold of 90); yellow up to `LOW_MARGIN` points above
/// that; green otherwise.
pub fn tier(remaining: u8, threshold: u8) -> Tier {
    let critical = 100u8.saturating_sub(threshold);
    if remaining <= critical {
        Tier::Critical
    } else if remaining <= critical.saturating_add(LOW_MARGIN) {
        Tier::Low
    } else {
        Tier::Plenty
    }
}

/// Whether the last poll was refused with HTTP 429. The record then still holds the reading before it.
fn rate_limited(rec: Option<&UsageRecord>) -> bool {
    rec.is_some_and(|r| r.state == UsageState::Unreadable && r.detail.as_deref() == Some("http-429"))
}

/// The bars of a reading: one per window it has. An expired record keeps the bars of its last reading at
/// any age, since it only waits for the next use to refresh; a rate-limited one keeps them while the reading
/// is fresh. None when there is no reading or it is not a clean one (dead, unreadable, or rate limited with
/// an old reading); `usage` then gives the note instead.
pub fn usage_bars(rec: Option<&UsageRecord>, now: u64, threshold: u8) -> Vec<Bar> {
    let keeps_last_reading = |r: &UsageRecord| r.state == UsageState::Expired || (rate_limited(Some(r)) && !policy::is_stale(Some(r), now));
    let Some(r) = rec.filter(|r| r.state == UsageState::Ok || keeps_last_reading(r)) else { return Vec::new() };
    [("5h", &r.windows.five_hour), ("wk", &r.windows.weekly)]
        .into_iter()
        .filter_map(|(window, snap)| {
            // Ties round to even, as `{:.0}` would.
            let used = snap.as_ref()?.pct_at(now).round_ties_even().clamp(0.0, 100.0) as u8;
            Some(Bar { window, used, tier: tier(100 - used, threshold) })
        })
        .collect()
}

/// The usage of an account row: its bars, or the note that says why there are none.
pub fn usage(rec: Option<&UsageRecord>, now: u64, threshold: u8) -> Usage {
    let bars = usage_bars(rec, now, threshold);
    if !bars.is_empty() {
        return Usage::Bars(bars);
    }
    Usage::Note(match rec.map(|r| r.state) {
        None | Some(UsageState::Ok) => "no reading yet",
        Some(UsageState::Expired) => "refreshes on use",
        Some(UsageState::Dead) => "sign in again",
        Some(UsageState::Unreadable) if rate_limited(rec) => "rate limited",
        Some(UsageState::Unreadable) => "unreadable",
    })
}

/// `5h 7% · wk 16%`, or the note.
pub fn usage_text(usage: &Usage) -> String {
    match usage {
        Usage::Bars(bars) => bars.iter().map(|b| format!("{} {}%", b.window, b.used)).collect::<Vec<_>>().join(" · "),
        Usage::Note(note) => (*note).to_string(),
    }
}

/// The plain form of an account row: `[CLI][APP] name · 5h 7% · wk 16%`, with blanks for a surface that
/// uses another account, so the names line up.
pub fn row_text(row: &AccountRow) -> String {
    let cli = if row.cli { "[CLI]" } else { "     " };
    let app = if row.app { "[APP]" } else { "     " };
    format!("{cli}{app} {} · {}", row.name, usage_text(&row.usage))
}

impl Entry {
    fn item(text: impl Into<String>, action: Action) -> Entry {
        Entry::Item { text: text.into(), action: Some(action), checked: None, enabled: true }
    }

    fn disabled(text: impl Into<String>) -> Entry {
        Entry::Item { text: text.into(), action: None, checked: None, enabled: false }
    }

    /// A check item. Clicking the one that is already checked does nothing.
    fn choice(text: impl Into<String>, checked: bool, action: Action) -> Entry {
        Entry::Item { text: text.into(), action: (!checked).then_some(action), checked: Some(checked), enabled: true }
    }

    /// The "Use for ..." item of `kind`. Clicking it while it is unchecked makes `pick`. Clicking it while it
    /// is checked checks the surface again. A surface with an unresolved problem shows it in place of the
    /// check mark, because the check would claim more than is true.
    fn pick(text: &str, kind: SurfaceKind, checked: bool, health: Option<&Health>, pick: Action) -> Entry {
        match (checked, health) {
            (true, Some(h)) => Entry::Item { text: format!("{text} ({})", health_mark(h)), action: Some(Action::Verify(kind)), checked: Some(false), enabled: true },
            (true, None) => Entry::Item { text: text.into(), action: Some(Action::Verify(kind)), checked: Some(true), enabled: true },
            (false, _) => Entry::choice(text, false, pick),
        }
    }
}

/// The short form of a problem, for a menu item.
fn health_mark(health: &Health) -> &'static str {
    match health.status {
        HealthStatus::Repairing => "\u{26A0} repairing\u{2026}",
        HealthStatus::NeedsSignIn => "\u{26A0} needs sign-in",
        HealthStatus::NeedsAttention => "\u{26A0} needs attention",
    }
}

/// The status or recovery action for each surface with an unresolved problem, then a separator.
fn health_lines(state: &State, kinds: &[SurfaceKind]) -> Vec<Entry> {
    let mut out: Vec<Entry> = kinds
        .iter()
        .filter_map(|kind| {
            let h = state.health.get(kind)?;
            let surface = surface_name(*kind);
            match h.status {
                HealthStatus::NeedsSignIn => Some(Entry::item(
                    format!("Sign in to {surface}…"),
                    Action::SignIn { kind: *kind, account: h.account.clone() },
                )),
                HealthStatus::NeedsAttention => Some(Entry::disabled(format!("{surface} needs attention. Select its account to retry."))),
                HealthStatus::Repairing => Some(Entry::disabled(format!("Checking {surface}…"))),
            }
        })
        .collect();
    if !out.is_empty() {
        out.push(Entry::Separator);
    }
    out
}

/// How long a refused switch can still be forced from the menu.
pub const FORCE_OFFER_SECS: u64 = 600;

/// A Desktop switch that was refused because work is in progress; the menu offers to force it.
#[derive(Debug, Clone, PartialEq)]
pub struct ForceOffer {
    pub kind: SurfaceKind,
    /// The account of the refused `SwitchApp` click; `None` for a relaunch of the bound account.
    pub account: Option<String>,
    /// The titles of the sessions that would end.
    pub titles: String,
    /// When the refusal happened (unix seconds).
    pub since: u64,
}

/// How long the menu keeps showing a switch that the worker has not reported finished. It only
/// guards against a lost completion signal; a switch takes seconds to a minute.
pub const SWITCHING_SECS: u64 = 120;

/// A switch the worker is carrying out: the menu already shows `account` as the account of `kind`.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingSwitch {
    pub kind: SurfaceKind,
    pub account: String,
    /// When the click was dispatched (unix seconds).
    pub since: u64,
}

/// The switch that `action` starts, if it is one that targets an account: a Desktop `SwitchApp` or forced
/// relaunch, or a CLI pick (`Bind` to an account).
pub fn switch_target(action: &Action) -> Option<(SurfaceKind, String)> {
    match action {
        Action::SwitchApp(kind, id) | Action::ForceRelaunch { kind, account: Some(id), .. } if kind.is_desktop() => Some((*kind, id.clone())),
        Action::Bind(kind, Binding::Account(id)) if !kind.is_desktop() => Some((*kind, id.clone())),
        _ => None,
    }
}

/// What the menu needs besides the config and the state.
pub struct Ctx {
    pub now: u64,
    pub login: LoginStatus,
    /// False once the watcher thread has ended.
    pub watcher_running: bool,
    /// A refused busy switch that the user may force; ignored once it is older than `FORCE_OFFER_SECS`.
    pub force_offer: Option<ForceOffer>,
    /// A switch in progress; ignored once it is older than `SWITCHING_SECS`.
    pub switching: Option<PendingSwitch>,
    /// Accounts that have a registered Claude Desktop profile, or that the app's own folder is signed in as
    /// (the switch registers it). Without either, "Use for Desktop" cannot work.
    pub desktop_profiles: HashSet<String>,
    /// The Claude default folder is a managed link to the bound account's profile (the registry's `link`).
    pub desktop_link: bool,
}

/// Whether the tray menu must be rebuilt. A click forces it: the native check item flips by itself when
/// clicked, so only a rebuild puts its check mark back in line with the model.
pub fn should_rebuild(new: &[Entry], shown: &[Entry], forced: bool) -> bool {
    forced || new != shown
}

pub fn surface_name(kind: SurfaceKind) -> &'static str {
    match kind {
        SurfaceKind::ClaudeCli => "Claude CLI",
        SurfaceKind::ClaudeDesktop => "Claude Desktop",
        SurfaceKind::CodexCli => "Codex CLI",
        SurfaceKind::ChatgptDesktop => "ChatGPT",
        SurfaceKind::AntigravityCli => "Antigravity CLI",
    }
}

/// The label of an account, or its id when it has none. Control characters become spaces and a long
/// label is cut, so one row stays one line.
pub fn account_label(account: &Account) -> String {
    let label = account.label.trim();
    clean(if label.is_empty() { &account.id } else { label })
}

/// The label of the account `id`, or the id itself when the account is gone.
pub fn label_of(config: &Config, id: &str) -> String {
    config.account(id).map_or_else(|| clean(id), account_label)
}

fn clean(text: &str) -> String {
    clean_to(text, MAX_LABEL_CHARS)
}

fn clean_to(text: &str, max: usize) -> String {
    let flat: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let flat = flat.trim();
    if flat.chars().count() > max {
        let cut: String = flat.chars().take(max - 1).collect();
        format!("{cut}…")
    } else {
        flat.to_string()
    }
}

pub fn provider_title(provider: Provider) -> &'static str {
    match provider {
        Provider::Claude => "Claude",
        Provider::Openai => "ChatGPT and Codex",
        Provider::Antigravity => "Antigravity",
    }
}

/// The name of an account row: the saved email, else the label, else the id.
pub fn account_name(account: &Account) -> String {
    match account.email.as_deref().map(str::trim) {
        Some(email) if !email.is_empty() => clean(email),
        _ => account_label(account),
    }
}

/// The CLI surface of `provider` and its desktop surface, when it has one.
fn surfaces(provider: Provider) -> (SurfaceKind, Option<SurfaceKind>) {
    match provider {
        Provider::Claude => (SurfaceKind::ClaudeCli, Some(SurfaceKind::ClaudeDesktop)),
        Provider::Openai => (SurfaceKind::CodexCli, Some(SurfaceKind::ChatgptDesktop)),
        Provider::Antigravity => (SurfaceKind::AntigravityCli, None),
    }
}

/// The row of `account`, with its submenu. `cli` and `app` are the provider's surfaces, and `cli_current` and
/// `app_current` their current accounts.
fn account_entry(state: &State, account: &Account, surfaces: (SurfaceKind, Option<SurfaceKind>), currents: (Option<&str>, Option<&str>), threshold: u8, now: u64, desktop_profiles: &HashSet<String>) -> Entry {
    let id = account.id.as_str();
    let (cli, app) = surfaces;
    let (cli_current, app_current) = currents;
    let rec = state.usage.get(id);
    let usage = usage(rec, now, threshold);
    let (cli_on, app_on) = (cli_current == Some(id), app_current == Some(id));
    let cli_health = cli_on.then(|| state.health.get(&cli)).flatten();
    let mut app_health = None;
    let mut children = vec![Entry::pick("Use for CLI", cli, cli_on, cli_health, Action::Bind(cli, Binding::Account(id.to_string())))];
    if let Some(app) = app {
        let on = app_on;
        app_health = on.then(|| state.health.get(&app)).flatten();
        if app == SurfaceKind::ClaudeDesktop && !desktop_profiles.contains(id) {
            // The switch would fail for want of a profile, so offer the setup instead.
            children.push(Entry::item("Set up for Desktop…", Action::SetUpDesktop(id.to_string())));
        } else {
            // Clicking it quits and reopens the app, so the row says so unless the app already uses the account.
            children.push(Entry::pick(&format!("Use for Desktop{}", if on { "" } else { RELAUNCH_SUFFIX }), app, on, app_health, Action::SwitchApp(app, id.to_string())));
        }
    }
    children.push(Entry::Separator);
    if rec.is_some_and(|r| r.state == UsageState::Dead) {
        children.push(Entry::item("Sign in again…", Action::SignIn { kind: cli, account: Some(id.to_string()) }));
    } else {
        children.extend(info_lines(rec, &usage, now));
    }
    children.push(Entry::Separator);
    children.push(Entry::item("Log out", Action::LogOut(id.to_string())));
    // The row says so when a surface that uses the account does not really run on it.
    let mut name = account_name(account);
    if cli_health.is_some() || app_health.is_some() {
        name.push_str(" \u{26A0}");
    }
    Entry::Account(AccountRow { cli: cli_on, app: app_on, name, usage, children })
}

/// The usage of an account in words, as disabled lines: each window with its reset time, then the age of the
/// reading. Times are whole minutes, so the menu changes at most once a minute.
fn info_lines(rec: Option<&UsageRecord>, usage: &Usage, now: u64) -> Vec<Entry> {
    let bars = match usage {
        Usage::Bars(bars) => bars,
        Usage::Note(note) => return vec![Entry::disabled(*note)],
    };
    let Some(rec) = rec else { return Vec::new() };
    let mut out = Vec::new();
    for (name, key, snap) in [("5h", "5h", &rec.windows.five_hour), ("Week", "wk", &rec.windows.weekly)] {
        let Some(bar) = bars.iter().find(|b| b.window == key) else { continue };
        let reset = snap
            .and_then(|s| s.resets_at)
            .and_then(|t| u64::try_from(t).ok())
            .filter(|t| *t > now)
            .map(|t| format!(", resets in {}", span(t - now)))
            .unwrap_or_default();
        out.push(Entry::disabled(format!("{name}: {}% used{reset}", bar.used)));
    }
    if let Some(at) = rec.fetched_at {
        let age = now.saturating_sub(at);
        let ago = if age < 60 { "just now".to_string() } else { format!("{} ago", span(age)) };
        out.push(Entry::disabled(if rate_limited(Some(rec)) {
            format!("Rate limited · last read {ago}")
        } else if rec.state == UsageState::Expired && policy::is_stale(Some(rec), now) {
            format!("Refreshes on use · last read {ago}")
        } else {
            format!("Updated {ago}")
        }));
    }
    out
}

/// `3d 4h`, `2h 10m` or `5m`, rounded to whole minutes.
fn span(secs: u64) -> String {
    let mins = ((secs + 30) / 60).max(1);
    let (days, hours, minutes) = (mins / 1440, mins % 1440 / 60, mins % 60);
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}

/// The name of account `id` as the rows show it, or the id itself when the account is gone.
fn name_of(config: &Config, id: &str) -> String {
    config.account(id).map_or_else(|| clean(id), account_name)
}

/// The entries of one surface in the provider submenu: auto-switch, its priority and "leave unmanaged".
fn surface_entries(config: &Config, kind: SurfaceKind, current: Option<&str>) -> Vec<Entry> {
    let prefix = if kind.is_desktop() { "Desktop" } else { "CLI" };
    let auto = config.auto.enabled_for(kind);
    vec![
        toggle(&format!("{prefix} auto-switch"), auto, Action::SetSurfaceAuto(kind, !auto)),
        Entry::Submenu { text: format!("{prefix} priority"), entries: priority_entries(config, kind) },
        Entry::choice(format!("Leave {prefix} unmanaged"), current.is_none(), Action::Bind(kind, Binding::Unmanaged)),
    ]
}

/// The submenu of a provider: both surfaces' settings and, for a desktop app, relaunching it.
/// `desktop_link` is whether the Claude default folder is already a link to the bound account's profile.
fn provider_entry(config: &Config, state: &State, provider: Provider, currents: (Option<&str>, Option<&str>), desktop_link: bool) -> Entry {
    let (cli, app) = surfaces(provider);
    let kinds: Vec<SurfaceKind> = std::iter::once(cli).chain(app).collect();
    let mut entries = health_lines(state, &kinds);
    entries.extend(surface_entries(config, cli, currents.0));
    if let Some(app) = app {
        entries.push(Entry::Separator);
        entries.extend(surface_entries(config, app, currents.1));
        entries.push(Entry::Separator);
        match app {
            SurfaceKind::ClaudeDesktop => {
                entries.push(app_row(config, app, "Relaunch Claude", Action::RelaunchApp(app)));
                entries.push(app_row(config, app, "Open Claude (bound profile)", Action::OpenClaude));
                // A Dock or Spotlight launch opens the default folder, not the bound account's profile.
                if !desktop_link && config.surfaces.get(app).account_id().is_some() {
                    entries.push(Entry::item("Make Dock open the bound account…", Action::EnableDefaultLink));
                }
            }
            _ => entries.push(app_row(config, app, "Relaunch ChatGPT", Action::RelaunchApp(app))),
        }
    }
    Entry::Submenu { text: provider_title(provider).into(), entries }
}

/// `1. name`, `2. name`, ... each with "Move up" and "Move down"; a move past either end is disabled.
fn priority_entries(config: &Config, kind: SurfaceKind) -> Vec<Entry> {
    let order = config.priority(kind);
    if order.is_empty() {
        return vec![Entry::disabled("No saved accounts")];
    }
    let step = |text: &str, possible: bool, id: &str, up: bool| {
        if possible {
            Entry::item(text, Action::MovePriority { kind, account: id.to_string(), up })
        } else {
            Entry::disabled(text)
        }
    };
    order
        .iter()
        .enumerate()
        .map(|(i, id)| Entry::Submenu {
            text: format!("{}. {}", i + 1, name_of(config, id)),
            entries: vec![step("Move up", i > 0, id, true), step("Move down", i + 1 < order.len(), id, false)],
        })
        .collect()
}

/// The open question for `kind`, as a row that does what the notification button does.
fn pending_entry(config: &Config, state: &State, kind: SurfaceKind, now: u64) -> Option<Entry> {
    let p = state.pending(kind).filter(|p| p.reason == REASON_SWITCH_NEEDED && !p.is_expired(now))?;
    let target = label_of(config, &p.target_account);
    let text = if kind.is_desktop() {
        format!("Relaunch {} as {target}…", surface_name(kind))
    } else {
        format!("Switch {} to {target}…", surface_name(kind))
    };
    Some(Entry::item(text, Action::Relaunch { kind, event_id: p.id.clone() }))
}

fn app_row(config: &Config, kind: SurfaceKind, text: &str, action: Action) -> Entry {
    if config.surfaces.get(kind).account_id().is_some() {
        Entry::item(text, action)
    } else {
        Entry::disabled(format!("{text} (bind {} first)", surface_name(kind)))
    }
}

/// A check item whose click flips it, so it stays clickable while checked.
fn toggle(text: &str, checked: bool, action: Action) -> Entry {
    Entry::Item { text: text.into(), action: Some(action), checked: Some(checked), enabled: true }
}

fn login_entry(login: &LoginStatus) -> Entry {
    match login {
        LoginStatus::Enabled => toggle("Start at login", true, Action::SetLoginItem(false)),
        LoginStatus::Disabled => toggle("Start at login", false, Action::SetLoginItem(true)),
        LoginStatus::NeedsApproval => toggle("Start at login (approve in System Settings)", false, Action::SetLoginItem(true)),
        LoginStatus::Unavailable(_) => Entry::disabled("Start at login (unavailable)"),
    }
}

fn footer(config: &Config, ctx: &Ctx) -> Vec<Entry> {
    let auto = &config.auto;
    let mode = |mode: CodexCliMode, text: &str| Entry::choice(text, auto.codex_cli_mode == mode, Action::SetCodexMode(mode));
    let settings = vec![
        Entry::Submenu {
            text: "Codex CLI auto mode".into(),
            entries: vec![
                mode(CodexCliMode::NewSessions, "New sessions only"),
                mode(CodexCliMode::Notify, "Notify only"),
                mode(CodexCliMode::Force, "Force (running sessions may need a new sign-in)"),
            ],
        },
        Entry::Separator,
        login_entry(&ctx.login),
        Entry::item("Open Logs", Action::OpenLogs),
    ];
    vec![Entry::Submenu { text: "Settings".into(), entries: settings }, version_entry(), Entry::item("Quit", Action::Quit)]
}

/// The detail of the Log out dialog. `keeps_folder` is true for the account that owns Claude Desktop's own
/// data folder, which a log out leaves in place.
pub fn log_out_detail(label: &str, keeps_folder: bool) -> String {
    let base = "Its saved login is deleted from agent-switch, and surfaces that use it become unmanaged. The login that Claude, Codex or agy holds is not touched.";
    if keeps_folder {
        format!("{base} Claude Desktop's own data folder is kept, and it stays signed in as {label} until you sign out inside Claude.")
    } else {
        base.to_string()
    }
}

/// The detail of the dialog that asks before the Claude default folder becomes a link. `label` is the
/// account the link will point at.
pub fn enable_default_link_detail(label: &str) -> String {
    format!(
        "Claude quits now. Its default data folder, which the Dock and Spotlight open, is backed up and checked, then replaced by a link to the profile of {label}. \
         The folder itself is kept, not deleted: it moves into agent-switch's folder, as the profile of the account that owns it or parked when none does. \
         `agent-switch default-link disable` puts it back."
    )
}

/// The whole menu.
pub fn build(config: &Config, state: &State, ctx: &Ctx) -> Vec<Entry> {
    let mut out = Vec::new();
    if let Some(offer) = ctx.force_offer.as_ref().filter(|o| ctx.now.saturating_sub(o.since) < FORCE_OFFER_SECS) {
        let titles = clean_to(&offer.titles, MAX_NOTICE_CHARS - 30);
        out.push(Entry::item(format!("Switch anyway (ends: {titles})"), Action::ForceRelaunch { kind: offer.kind, account: offer.account.clone(), titles: offer.titles.clone() }));
        out.push(Entry::Separator);
    }
    let switching = ctx.switching.as_ref().filter(|p| ctx.now.saturating_sub(p.since) < SWITCHING_SECS);
    if let Some(p) = switching {
        out.push(Entry::disabled(format!("Switching {} to {}…", surface_name(p.kind), label_of(config, &p.account))));
        out.push(Entry::Separator);
    }
    if !ctx.watcher_running {
        out.push(Entry::Label("The watcher stopped; quit and open agent-switch again".into()));
        out.push(Entry::Separator);
    }
    let mut any = false;
    for provider in Provider::ALL {
        let (cli, app) = surfaces(provider);
        // Open questions stay at the top level: they ask for an answer.
        let pending: Vec<Entry> = std::iter::once(cli).chain(app).filter_map(|kind| pending_entry(config, state, kind, ctx.now)).collect();
        let accounts: Vec<&Account> = config.accounts.iter().filter(|a| a.provider == provider).collect();
        if accounts.is_empty() && pending.is_empty() {
            continue;
        }
        any = true;
        // A switch in progress shows its target right away; the real state catches up when it ends.
        let cli_current = match switching {
            Some(p) if p.kind == cli => Some(p.account.clone()),
            _ => policy::current_account(config, state, cli),
        };
        let app_current = app.and_then(|app| match switching {
            Some(p) if p.kind == app => Some(p.account.clone()),
            _ => policy::current_account(config, state, app),
        });
        let currents = (cli_current.as_deref(), app_current.as_deref());
        out.push(provider_entry(config, state, provider, currents, ctx.desktop_link));
        for account in accounts {
            out.push(account_entry(state, account, (cli, app), currents, config.auto.threshold, ctx.now, &ctx.desktop_profiles));
        }
        out.extend(pending);
        out.push(Entry::Separator);
    }
    if !any {
        out.push(Entry::disabled("No saved accounts"));
        out.push(Entry::disabled("Signed in already? Add account > Import current login"));
        out.push(Entry::Separator);
    }
    let mut add: Vec<Entry> = Provider::ALL.into_iter().map(|p| Entry::item(format!("{}…", provider_title(p)), Action::AddAccount(p))).collect();
    add.push(Entry::Separator);
    add.push(Entry::item("Import current Claude Code login", Action::SaveCurrentLogin(Provider::Claude)));
    add.push(Entry::item("Import current ChatGPT and Codex login", Action::SaveCurrentLogin(Provider::Openai)));
    add.push(Entry::item("Import current Antigravity login", Action::SaveCurrentLogin(Provider::Antigravity)));
    out.push(Entry::Submenu { text: "Add account".into(), entries: add });
    out.extend(footer(config, ctx));
    out
}

/// The menu when the config or the state cannot be read: the problem and the way out.
pub fn error_menu(ctx: &Ctx) -> Vec<Entry> {
    vec![
        Entry::Label("agent-switch cannot read its files".into()),
        Entry::Label("Open Logs to find the file that needs attention.".into()),
        Entry::item("Open Logs", Action::OpenLogs),
        Entry::Separator,
        login_entry(&ctx.login),
        version_entry(),
        Entry::item("Quit", Action::Quit),
    ]
}

/// The app version, as a disabled line above "Quit".
fn version_entry() -> Entry {
    Entry::Label(format!("Version {}", agent_switch_core::VERSION))
}

/// Plain text of the menu, for `--print-menu` and for reading test failures.
pub fn to_text(entries: &[Entry]) -> String {
    fn walk(entries: &[Entry], depth: usize, out: &mut String) {
        let pad = "  ".repeat(depth);
        for e in entries {
            match e {
                Entry::Separator => out.push_str(&format!("{pad}--------\n")),
                Entry::Label(t) => out.push_str(&format!("{pad}{t}\n")),
                Entry::Item { text, checked, enabled, action } => {
                    let mark = match checked {
                        Some(true) => "[x] ",
                        Some(false) => "[ ] ",
                        None => "",
                    };
                    let state = if !enabled {
                        " (disabled)"
                    } else if action.is_none() {
                        " (current)"
                    } else {
                        ""
                    };
                    out.push_str(&format!("{pad}{mark}{text}{state}\n"));
                }
                Entry::Submenu { text, entries } => {
                    out.push_str(&format!("{pad}{text} >\n"));
                    walk(entries, depth + 1, out);
                }
                Entry::Account(row) => {
                    out.push_str(&format!("{pad}{} >\n", row_text(row)));
                    walk(&row.children, depth + 1, out);
                }
            }
        }
    }
    let mut out = String::new();
    walk(entries, 0, &mut out);
    out
}

/// The text `muda` should be given so that `text` appears as written: `&` would start a mnemonic, and
/// `muda` also uses the sequence `[~~]` internally as its stand-in for an escaped `&`.
pub fn escape_title(text: &str) -> String {
    text.replace('&', "&&").replace("[~~]", "[~\u{200B}~]")
}

pub struct Rendered {
    pub menu: Menu,
    pub actions: HashMap<MenuId, Action>,
}

pub fn render(entries: &[Entry]) -> muda::Result<Rendered> {
    let menu = Menu::new();
    let mut actions = HashMap::new();
    let mut counter = 0usize;
    for item in items(entries, &mut actions, &mut counter)? {
        menu.append(item.as_ref())?;
    }
    // Each `Entry` became exactly one native item, so the account rows can be found by position, at any depth.
    crate::account_row::attach(menu.ns_menu(), entries);
    Ok(Rendered { menu, actions })
}

fn items(entries: &[Entry], actions: &mut HashMap<MenuId, Action>, counter: &mut usize) -> muda::Result<Vec<Box<dyn IsMenuItem>>> {
    let mut out: Vec<Box<dyn IsMenuItem>> = Vec::new();
    for e in entries {
        match e {
            Entry::Separator => out.push(Box::new(PredefinedMenuItem::separator())),
            Entry::Label(t) => out.push(Box::new(MenuItem::with_id(next_id(counter), escape_title(t), false, None))),
            Entry::Item { text, action, checked, enabled } => {
                let id = next_id(counter);
                if let Some(a) = action {
                    actions.insert(id.clone(), a.clone());
                }
                let text = escape_title(text);
                match checked {
                    Some(c) => out.push(Box::new(CheckMenuItem::with_id(id, text, *enabled, *c, None))),
                    None => out.push(Box::new(MenuItem::with_id(id, text, *enabled, None))),
                }
            }
            Entry::Submenu { text, entries } => out.push(submenu(text, entries, actions, counter)?),
            // `account_row::attach` draws the icons and bars over this plain title (it stays if that fails).
            Entry::Account(row) => out.push(submenu(&row_text(row), &row.children, actions, counter)?),
        }
    }
    Ok(out)
}

fn next_id(counter: &mut usize) -> MenuId {
    *counter += 1;
    MenuId::new(format!("as-{counter}"))
}

fn submenu(text: &str, entries: &[Entry], actions: &mut HashMap<MenuId, Action>, counter: &mut usize) -> muda::Result<Box<dyn IsMenuItem>> {
    let sub = Submenu::with_id(next_id(counter), escape_title(text), true);
    for child in items(entries, actions, counter)? {
        sub.append(child.as_ref())?;
    }
    Ok(Box::new(sub))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_switch_core::state::{Pending, Windows, WindowSnap};

    const NOW: u64 = 1_800_000_000;

    fn account(id: &str, provider: Provider, label: &str) -> Account {
        Account { id: id.into(), provider, label: label.into(), email: None, uuid: None }
    }

    fn config() -> Config {
        let mut c = Config::default();
        c.add_account(account("personal", Provider::Claude, "Personal")).unwrap();
        c.add_account(account("team", Provider::Claude, "Team")).unwrap();
        c.add_account(account("oa", Provider::Openai, "OpenAI Personal")).unwrap();
        c.surfaces = Default::default();
        c.bind(SurfaceKind::ClaudeCli, Binding::parse("personal")).unwrap();
        c.bind(SurfaceKind::ClaudeDesktop, Binding::parse("team")).unwrap();
        c
    }

    fn reading(five: f64, week: f64) -> UsageRecord {
        UsageRecord {
            windows: Windows {
                five_hour: Some(WindowSnap { pct: five, resets_at: Some(NOW as i64 + 3600) }),
                weekly: Some(WindowSnap { pct: week, resets_at: Some(NOW as i64 + 86_400) }),
            },
            fetched_at: Some(NOW),
            ..UsageRecord::default()
        }
    }

    fn ctx() -> Ctx {
        Ctx { now: NOW, login: LoginStatus::Disabled, watcher_running: true, force_offer: None, switching: None, desktop_profiles: ["personal".to_string(), "team".to_string()].into(), desktop_link: false }
    }

    fn find_row<'a>(entries: &'a [Entry], name: &str) -> &'a AccountRow {
        entries
            .iter()
            .find_map(|e| match e {
                Entry::Account(row) if row.name == name => Some(row),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no account row `{name}` in\n{}", to_text(entries)))
    }

    fn bars(five: (u8, Tier), week: (u8, Tier)) -> Usage {
        Usage::Bars(vec![Bar { window: "5h", used: five.0, tier: five.1 }, Bar { window: "wk", used: week.0, tier: week.1 }])
    }

    #[test]
    fn each_provider_lists_every_account_once_with_icons_for_the_surfaces_that_use_it() {
        let c = config(); // Claude CLI is bound to Personal, Claude Desktop to Team
        let mut s = State::default();
        s.usage.insert("personal".into(), reading(32.0, 40.0));
        s.usage.insert("team".into(), reading(9.0, 6.0));
        s.set_active(SurfaceKind::ClaudeCli, Some("team".into())); // auto mode moved it; the binding stays
        let menu = build(&c, &s, &ctx());
        let personal = find_row(&menu, "Personal");
        assert_eq!((personal.cli, personal.app), (false, false));
        assert_eq!(personal.usage, bars((32, Tier::Plenty), (40, Tier::Plenty)));
        let team = find_row(&menu, "Team");
        assert_eq!((team.cli, team.app), (true, true), "the active account, not the binding, gets the icon");
        // Nothing uses the OpenAI account; it is listed under its own provider.
        let oa = find_row(&menu, "OpenAI Personal");
        assert_eq!((oa.cli, oa.app, &oa.usage), (false, false, &Usage::Note("no reading yet")));

        let text = to_text(&menu);
        assert!(text.contains("Claude >\n"), "{text}");
        let rows: Vec<String> = menu.iter().filter_map(|e| if let Entry::Account(r) = e { Some(row_text(r)) } else { None }).collect();
        assert_eq!(rows, ["           Personal · 5h 32% · wk 40%", "[CLI][APP] Team · 5h 9% · wk 6%", "           OpenAI Personal · no reading yet"]);
        assert!(!text.contains("CLI: ") && !text.contains("Desktop: "), "the old surface submenus are gone: {text}");
    }

    #[test]
    fn the_top_level_stays_short_with_three_providers_and_five_accounts() {
        let mut c = config();
        c.add_account(account("g1", Provider::Antigravity, "G One")).unwrap();
        c.add_account(account("g2", Provider::Antigravity, "G Two")).unwrap();
        let menu = build(&c, &State::default(), &ctx());
        // 3 providers + 5 accounts + 3 separators + Add account + Settings + Version + Quit.
        assert_eq!(menu.len(), 15, "{}", to_text(&menu));
    }

    #[test]
    fn a_claude_account_without_a_desktop_profile_offers_the_setup_instead_of_a_switch() {
        let c = config();
        let menu = build(&c, &State::default(), &Ctx { desktop_profiles: ["team".to_string()].into(), ..ctx() });
        let personal = &find_row(&menu, "Personal").children;
        assert_eq!(personal[1], Entry::item("Set up for Desktop…", Action::SetUpDesktop("personal".into())));
        let team = &find_row(&menu, "Team").children;
        assert_eq!(team[1], Entry::Item { text: "Use for Desktop".into(), action: Some(Action::Verify(SurfaceKind::ClaudeDesktop)), checked: Some(true), enabled: true }, "a profiled account keeps its switch");
        let other = build(&c, &State::default(), &Ctx { desktop_profiles: HashSet::new(), ..ctx() });
        let oa = &find_row(&other, "OpenAI Personal").children;
        assert!(matches!(&oa[1], Entry::Item { action: Some(Action::SwitchApp(SurfaceKind::ChatgptDesktop, _)), .. }), "ChatGPT Desktop rows are unchanged: {oa:?}");
    }

    #[test]
    fn an_account_submenu_chooses_the_account_for_each_surface_and_reads_the_usage_in_words() {
        let c = config(); // Claude CLI is bound to Personal, Claude Desktop to Team
        let mut s = State::default();
        let mut r = reading(32.0, 40.0);
        r.windows.five_hour = Some(WindowSnap { pct: 32.0, resets_at: Some(NOW as i64 + 2 * 3600 + 10 * 60) });
        r.windows.weekly = Some(WindowSnap { pct: 40.0, resets_at: Some(NOW as i64 + 3 * 86_400 + 4 * 3600) });
        r.fetched_at = Some(NOW - 125);
        s.usage.insert("personal".into(), r);
        let menu = build(&c, &s, &ctx());

        let personal = &find_row(&menu, "Personal").children;
        assert_eq!(personal[0], Entry::Item { text: "Use for CLI".into(), action: Some(Action::Verify(SurfaceKind::ClaudeCli)), checked: Some(true), enabled: true }, "the current account checks the surface again");
        assert_eq!(personal[1], Entry::choice("Use for Desktop (relaunches)", false, Action::SwitchApp(SurfaceKind::ClaudeDesktop, "personal".into())));
        assert_eq!(personal[2], Entry::Separator);
        assert_eq!(personal[3], Entry::disabled("5h: 32% used, resets in 2h 10m"));
        assert_eq!(personal[4], Entry::disabled("Week: 40% used, resets in 3d 4h"));
        assert_eq!(personal[5], Entry::disabled("Updated 2m ago"));
        assert_eq!(personal[6..], [Entry::Separator, Entry::item("Log out", Action::LogOut("personal".into()))], "Log out comes last");

        let team = &find_row(&menu, "Team").children;
        assert_eq!(team[0], Entry::choice("Use for CLI", false, Action::Bind(SurfaceKind::ClaudeCli, Binding::Account("team".into()))));
        assert_eq!(team[1], Entry::Item { text: "Use for Desktop".into(), action: Some(Action::Verify(SurfaceKind::ClaudeDesktop)), checked: Some(true), enabled: true });
        assert_eq!(team[3..5], [Entry::disabled("no reading yet"), Entry::Separator], "no reading: only the note");

        // A window that already reset has no reset time; a failed reading shows only its note.
        s.usage.insert("team".into(), UsageRecord { state: UsageState::Expired, ..UsageRecord::default() });
        s.usage.insert("personal".into(), reading(10.0, 20.0));
        let later = build(&c, &s, &Ctx { now: NOW + 86_400 + 60, ..ctx() });
        assert_eq!(find_row(&later, "Personal").children[3], Entry::disabled("5h: 0% used"));
        assert_eq!(find_row(&later, "Team").children[3..5], [Entry::disabled("refreshes on use"), Entry::Separator]);
        // The account of a provider without a desktop has no desktop choice.
        let mut g = config();
        g.add_account(account("g1", Provider::Antigravity, "G One")).unwrap();
        g.bind(SurfaceKind::AntigravityCli, Binding::Unmanaged).unwrap();
        let menu = build(&g, &State::default(), &ctx());
        let kids = &find_row(&menu, "G One").children;
        assert_eq!(kids[0], Entry::choice("Use for CLI", false, Action::Bind(SurfaceKind::AntigravityCli, Binding::Account("g1".into()))));
        assert_eq!(kids[1], Entry::Separator);
    }

    #[test]
    fn times_are_whole_minutes_so_the_menu_changes_at_most_once_a_minute() {
        assert_eq!(span(0), "1m");
        assert_eq!(span(29), "1m");
        assert_eq!(span(90), "2m");
        assert_eq!(span(3600 + 10 * 60), "1h 10m");
        assert_eq!(span(86_400 + 4 * 3600 + 50), "1d 4h");
    }

    #[test]
    fn a_provider_submenu_with_a_desktop_has_both_surfaces_and_the_relaunch_rows() {
        let mut c = config(); // Claude CLI is bound to Personal, Claude Desktop to Team
        c.auto.set_enabled_for(SurfaceKind::ClaudeCli, true);
        let text = to_text(&build(&c, &State::default(), &ctx()));
        let claude = "\
Claude >
  [x] CLI auto-switch
  CLI priority >
    1. Personal >
      Move up (disabled)
      Move down
    2. Team >
      Move up
      Move down (disabled)
  [ ] Leave CLI unmanaged
  --------
  [ ] Desktop auto-switch
  Desktop priority >
    1. Team >
      Move up (disabled)
      Move down
    2. Personal >
      Move up
      Move down (disabled)
  [ ] Leave Desktop unmanaged
  --------
  Relaunch Claude
  Open Claude (bound profile)
  Make Dock open the bound account…
";
        assert!(text.starts_with(claude), "{text}");
        assert!(!text.contains("Options"), "{text}");
    }

    #[test]
    fn the_dock_link_item_shows_only_while_claude_desktop_is_bound_and_the_link_is_off() {
        let make = Entry::item("Make Dock open the bound account…", Action::EnableDefaultLink);
        let claude_items = |c: &Config, ctx: &Ctx| match build(c, &State::default(), ctx).into_iter().find(|e| matches!(e, Entry::Submenu { text, .. } if text == "Claude")) {
            Some(Entry::Submenu { entries, .. }) => entries,
            other => panic!("no Claude submenu: {other:?}"),
        };
        let c = config(); // Claude Desktop is bound to Team
        assert!(claude_items(&c, &ctx()).contains(&make), "bound, link off");
        assert!(!claude_items(&c, &Ctx { desktop_link: true, ..ctx() }).contains(&make), "link on: nothing to offer");
        let mut unbound = c.clone();
        unbound.bind(SurfaceKind::ClaudeDesktop, Binding::Unmanaged).unwrap();
        let items = claude_items(&unbound, &ctx());
        assert!(!items.contains(&make) && !items.iter().any(|e| matches!(e, Entry::Item { text, .. } if text.contains("Dock"))), "unbound: {items:?}");
        let text = to_text(&build(&c, &State::default(), &Ctx { desktop_link: true, ..ctx() }));
        assert!(!text.contains("Make Dock open"), "{text}");
        let chatgpt = to_text(&build(&c, &State::default(), &ctx()));
        assert_eq!(chatgpt.matches("Make Dock open").count(), 1, "only the Claude submenu has it: {chatgpt}");
    }

    #[test]
    fn the_dock_link_dialog_names_the_account_and_the_way_back() {
        let detail = enable_default_link_detail("Team");
        assert!(detail.contains("Claude quits now") && detail.contains("profile of Team") && detail.contains("not deleted") && detail.contains("account that owns it") && detail.contains("default-link disable"), "{detail}");
    }

    #[test]
    fn the_provider_submenus_carry_the_actions_of_each_choice() {
        let mut c = config(); // Claude CLI is bound to Personal, Claude Desktop to Team
        c.auto.enabled = true;
        c.priority.claude_desktop = vec!["team".into()];
        let menu = build(&c, &State::default(), &ctx());

        let claude = submenu_of(&menu, "Claude");
        assert_eq!(claude[0], toggle("CLI auto-switch", true, Action::SetSurfaceAuto(SurfaceKind::ClaudeCli, false)), "old `enabled = true` means on");
        assert_eq!(claude[2], Entry::choice("Leave CLI unmanaged", false, Action::Bind(SurfaceKind::ClaudeCli, Binding::Unmanaged)));
        assert_eq!(claude[6], Entry::choice("Leave Desktop unmanaged", false, Action::Bind(SurfaceKind::ClaudeDesktop, Binding::Unmanaged)));
        // The desktop's bound account (Team) leads its order; the CLI's (Personal) leads the CLI's.
        let order = |entries: &[Entry], title: &str| -> Vec<String> {
            let Some(Entry::Submenu { entries, .. }) = entries.iter().find(|e| matches!(e, Entry::Submenu { text, .. } if text == title)) else { panic!("no {title}") };
            entries.iter().map(|e| if let Entry::Submenu { text, .. } = e { text.clone() } else { panic!("{e:?}") }).collect()
        };
        assert_eq!(order(claude, "CLI priority"), ["1. Personal", "2. Team"]);
        assert_eq!(order(claude, "Desktop priority"), ["1. Team", "2. Personal"]);
        let actions: Vec<Action> = flatten(claude).into_iter().filter_map(|e| if let Entry::Item { action, .. } = e { action.clone() } else { None }).collect();
        assert!(actions.contains(&Action::MovePriority { kind: SurfaceKind::ClaudeDesktop, account: "team".into(), up: false }));
        assert!(actions.contains(&Action::MovePriority { kind: SurfaceKind::ClaudeDesktop, account: "personal".into(), up: true }));
        assert!(!actions.contains(&Action::MovePriority { kind: SurfaceKind::ClaudeDesktop, account: "team".into(), up: true }), "the top cannot move up");
        assert!(!actions.contains(&Action::MovePriority { kind: SurfaceKind::ClaudeDesktop, account: "personal".into(), up: false }), "the bottom cannot move down");

        // Unmanaged OpenAI surfaces: "Leave unmanaged" is the checked row, and auto-switch has its own toggle.
        let openai = submenu_of(&menu, "ChatGPT and Codex");
        assert_eq!(openai[2], Entry::Item { text: "Leave CLI unmanaged".into(), action: None, checked: Some(true), enabled: true });
        assert_eq!(openai[6], Entry::Item { text: "Leave Desktop unmanaged".into(), action: None, checked: Some(true), enabled: true });
        assert!(openai.contains(&toggle("Desktop auto-switch", true, Action::SetSurfaceAuto(SurfaceKind::ChatgptDesktop, false))));
        assert!(openai.contains(&Entry::disabled("Relaunch ChatGPT (bind ChatGPT first)")));
    }

    #[test]
    fn the_antigravity_provider_has_only_cli_settings_and_rows_with_the_cli_badge_and_bars() {
        let mut c = config();
        c.add_account(account("g1", Provider::Antigravity, "G One")).unwrap();
        c.add_account(account("g2", Provider::Antigravity, "G Two")).unwrap();
        c.bind(SurfaceKind::AntigravityCli, Binding::parse("g2")).unwrap();
        let mut s = State::default();
        s.usage.insert("g2".into(), reading(32.0, 95.0));
        let menu = build(&c, &s, &ctx());
        let row = find_row(&menu, "G Two");
        assert_eq!((row.cli, row.app), (true, false));
        assert_eq!(row.usage, bars((32, Tier::Plenty), (95, Tier::Critical)));
        assert_eq!((find_row(&menu, "G One").cli, find_row(&menu, "G One").app), (false, false));

        let at = menu.iter().position(|e| matches!(e, Entry::Submenu { text, .. } if text == "Antigravity")).unwrap_or_else(|| panic!("{}", to_text(&menu)));
        let section: Vec<&Entry> = menu[at..].iter().take_while(|e| **e != Entry::Separator).collect();
        assert!(matches!(section.as_slice(), [Entry::Submenu { .. }, Entry::Account(_), Entry::Account(_)]), "{}", to_text(&menu));
        let text = to_text(&menu[at..at + 3]);
        assert!(!text.contains("Desktop") && !text.contains("Relaunch") && !text.contains("relaunches"), "{text}");
        let antigravity = submenu_of(&menu, "Antigravity");
        assert_eq!(antigravity.len(), 3, "{antigravity:?}");
        assert_eq!(antigravity[2], Entry::choice("Leave CLI unmanaged", false, Action::Bind(SurfaceKind::AntigravityCli, Binding::Unmanaged)));
        assert!(antigravity.contains(&toggle("CLI auto-switch", false, Action::SetSurfaceAuto(SurfaceKind::AntigravityCli, true))));
    }

    #[test]
    fn a_provider_without_accounts_is_hidden_unless_it_has_a_pending_row() {
        let mut c = Config::default();
        c.add_account(account("p", Provider::Claude, "P")).unwrap();
        let text = to_text(&build(&c, &State::default(), &ctx()));
        assert!(text.starts_with("Claude >\n") && !text.contains("ChatGPT and Codex >") && !text.contains("Antigravity >"), "{text}");

        let mut s = State::default();
        s.set_pending(
            SurfaceKind::CodexCli,
            Some(Pending { id: "e2".into(), target_account: "gone".into(), reason: REASON_SWITCH_NEEDED.into(), from: None, created_at: NOW, expires_at: Some(NOW + 900) }),
        );
        let text = to_text(&build(&c, &s, &ctx()));
        assert!(text.contains("ChatGPT and Codex >") && text.contains("Switch Codex CLI to gone…"), "{text}");
    }

    #[test]
    fn without_any_account_the_menu_says_so_and_still_offers_add_account() {
        let text = to_text(&build(&Config::default(), &State::default(), &ctx()));
        assert!(
            text.starts_with("No saved accounts (disabled)\nSigned in already? Add account > Import current login (disabled)\n--------\nAdd account >\n"),
            "{text}"
        );
        assert!(text.contains("Import current Claude Code login") && text.contains("Import current ChatGPT and Codex login"), "{text}");
    }

    #[test]
    fn every_account_submenu_ends_with_log_out_which_removes_only_that_account() {
        let mut c = config();
        c.add_account(account("g1", Provider::Antigravity, "G One")).unwrap();
        let menu = build(&c, &State::default(), &ctx());
        for id in ["personal", "team", "oa", "g1"] {
            let row = menu.iter().find_map(|e| match e {
                Entry::Account(r) if r.children.contains(&Entry::item("Log out", Action::LogOut(id.into()))) => Some(r),
                _ => None,
            });
            let row = row.unwrap_or_else(|| panic!("no Log out for {id}: {}", to_text(&menu)));
            assert_eq!(row.children.last(), Some(&Entry::item("Log out", Action::LogOut(id.into()))));
        }
        assert_eq!(to_text(&menu).matches("Log out").count(), 4, "one per account");
    }

    #[test]
    fn one_add_account_submenu_lists_every_provider_before_settings() {
        let menu = build(&config(), &State::default(), &ctx());
        let at = menu.iter().position(|e| matches!(e, Entry::Submenu { text, .. } if text == "Add account")).expect("Add account");
        assert!(matches!(&menu[at + 1], Entry::Submenu { text, .. } if text == "Settings"));
        assert_eq!(
            submenu_of(&menu, "Add account"),
            &[
                Entry::item("Claude…", Action::AddAccount(Provider::Claude)),
                Entry::item("ChatGPT and Codex…", Action::AddAccount(Provider::Openai)),
                Entry::item("Antigravity…", Action::AddAccount(Provider::Antigravity)),
                Entry::Separator,
                Entry::item("Import current Claude Code login", Action::SaveCurrentLogin(Provider::Claude)),
                Entry::item("Import current ChatGPT and Codex login", Action::SaveCurrentLogin(Provider::Openai)),
                Entry::item("Import current Antigravity login", Action::SaveCurrentLogin(Provider::Antigravity)),
            ]
        );
        assert!(!to_text(&menu).contains("Add account…"), "no per-provider rows");
    }

    #[test]
    fn a_row_is_named_by_its_email_then_its_label_then_its_id() {
        let mut a = account("id1", Provider::Claude, "Work");
        assert_eq!(account_name(&a), "Work");
        a.email = Some("  me@example.com \n".into());
        assert_eq!(account_name(&a), "me@example.com");
        a.email = Some("   ".into());
        assert_eq!(account_name(&a), "Work", "a blank email falls back to the label");
        a.label = String::new();
        assert_eq!(account_name(&a), "id1");
        a.email = Some(format!("{}@example.com", "x".repeat(100)));
        assert_eq!(account_name(&a).chars().count(), MAX_LABEL_CHARS, "a long email is cut like a label");
    }

    #[test]
    fn a_row_without_bars_shows_a_short_note_and_a_new_reading_triggers_a_rebuild() {
        let mut r = reading(32.0, 40.0);
        assert_eq!(usage(Some(&r), NOW, 90), bars((32, Tier::Plenty), (40, Tier::Plenty)));
        assert_eq!(usage_text(&usage(Some(&r), NOW, 90)), "5h 32% · wk 40%");
        for (state, note) in [(UsageState::Dead, "sign in again"), (UsageState::Unreadable, "unreadable")] {
            r.state = state;
            r.fetched_at = Some(NOW - policy::STALE_AFTER_S - 1);
            assert_eq!(usage(Some(&r), NOW, 90), Usage::Note(note), "{state:?}");
        }
        assert_eq!(usage(None, NOW, 90), Usage::Note("no reading yet"));
        assert_eq!(usage(Some(&UsageRecord::default()), NOW, 90), Usage::Note("no reading yet"), "a clean reading with no windows");

        let c = config();
        let mut s = State::default();
        s.usage.insert("personal".into(), reading(85.0, 10.0));
        let menu = build(&c, &s, &ctx());
        assert!(to_text(&menu).contains("[CLI]      Personal · 5h 85% · wk 10% >\n"), "{}", to_text(&menu));
        s.usage.insert("personal".into(), reading(86.0, 10.0));
        assert!(should_rebuild(&build(&c, &s, &ctx()), &menu, false), "a new reading redraws the row");
    }


    fn desktop_checked(menu: &[Entry], name: &str) -> (bool, bool) {
        let row = find_row(menu, name);
        let checked = row.children.iter().any(|e| matches!(e, Entry::Item { text, checked: Some(true), .. } if text.starts_with("Use for Desktop")));
        (row.app, checked)
    }

    #[test]
    fn a_switch_in_progress_shows_its_target_as_the_desktop_account() {
        let c = config();
        let plain = build(&c, &State::default(), &ctx());
        assert_eq!(desktop_checked(&plain, "Team"), (true, true));
        assert_eq!(desktop_checked(&plain, "Personal"), (false, false));
        assert!(!to_text(&plain).contains("Switching"), "no switch, no line");

        let pending = PendingSwitch { kind: SurfaceKind::ClaudeDesktop, account: "personal".into(), since: NOW };
        let menu = build(&c, &State::default(), &Ctx { switching: Some(pending.clone()), ..ctx() });
        assert_eq!(menu[0], Entry::disabled("Switching Claude Desktop to Personal…"));
        assert_eq!(menu[1], Entry::Separator);
        assert_eq!(desktop_checked(&menu, "Personal"), (true, true));
        assert_eq!(desktop_checked(&menu, "Team"), (false, false));

        // A lost completion signal cannot leave the menu stuck.
        let late = build(&c, &State::default(), &Ctx { now: NOW + SWITCHING_SECS, switching: Some(pending), ..ctx() });
        assert_eq!(late, plain);
    }

    fn cli_checked(menu: &[Entry], name: &str) -> (bool, bool) {
        let row = find_row(menu, name);
        let checked = row.children.iter().any(|e| matches!(e, Entry::Item { text, checked: Some(true), .. } if text == "Use for CLI"));
        (row.cli, checked)
    }

    #[test]
    fn a_cli_switch_in_progress_shows_its_target_as_the_cli_account() {
        let c = config();
        let plain = build(&c, &State::default(), &ctx());
        assert_eq!(cli_checked(&plain, "Personal"), (true, true));
        assert_eq!(cli_checked(&plain, "Team"), (false, false));
        assert!(!to_text(&plain).contains("Switching"), "no switch, no line");

        let pending = PendingSwitch { kind: SurfaceKind::ClaudeCli, account: "team".into(), since: NOW };
        let menu = build(&c, &State::default(), &Ctx { switching: Some(pending.clone()), ..ctx() });
        assert_eq!(menu[0], Entry::disabled("Switching Claude CLI to Team…"));
        assert_eq!(cli_checked(&menu, "Team"), (true, true));
        assert_eq!(cli_checked(&menu, "Personal"), (false, false));
        assert_eq!(desktop_checked(&menu, "Team"), desktop_checked(&plain, "Team"), "the Desktop account is untouched");

        let late = build(&c, &State::default(), &Ctx { now: NOW + SWITCHING_SECS, switching: Some(pending), ..ctx() });
        assert_eq!(late, plain);
    }

    #[test]
    fn a_chatgpt_desktop_switch_moves_only_that_apps_account() {
        let mut c = config();
        c.add_account(account("oa2", Provider::Openai, "OpenAI Work")).unwrap();
        c.bind(SurfaceKind::ChatgptDesktop, Binding::parse("oa")).unwrap();
        let pending = PendingSwitch { kind: SurfaceKind::ChatgptDesktop, account: "oa2".into(), since: NOW };
        let menu = build(&c, &State::default(), &Ctx { switching: Some(pending), ..ctx() });
        assert_eq!(menu[0], Entry::disabled("Switching ChatGPT to OpenAI Work…"));
        assert_eq!(desktop_checked(&menu, "OpenAI Work"), (true, true));
        assert_eq!(desktop_checked(&menu, "OpenAI Personal"), (false, false));
        assert_eq!(desktop_checked(&menu, "Team"), (true, true), "the Claude row is untouched");
    }

    fn health(status: HealthStatus, detail: &str) -> Health {
        Health { status, detail: detail.into(), since: NOW, failures: 0, retry_at: NOW, escalated: false, waiting_since: None, wait_announced: false, account: None }
    }

    #[test]
    fn a_checked_item_checks_the_surface_again_and_an_unchecked_one_still_switches() {
        let c = config(); // Claude CLI is bound to Personal, Claude Desktop to Team
        let menu = build(&c, &State::default(), &ctx());
        let cli = SurfaceKind::ClaudeCli;
        let desktop = SurfaceKind::ClaudeDesktop;
        let item = |name: &str, i: usize| find_row(&menu, name).children[i].clone();
        assert_eq!(item("Personal", 0), Entry::Item { text: "Use for CLI".into(), action: Some(Action::Verify(cli)), checked: Some(true), enabled: true });
        assert_eq!(item("Team", 0), Entry::choice("Use for CLI", false, Action::Bind(cli, Binding::Account("team".into()))));
        assert_eq!(item("Team", 1), Entry::Item { text: "Use for Desktop".into(), action: Some(Action::Verify(desktop)), checked: Some(true), enabled: true });
        assert_eq!(item("Personal", 1), Entry::choice("Use for Desktop (relaunches)", false, Action::SwitchApp(desktop, "personal".into())));
        assert_eq!(switch_target(&Action::Verify(cli)), None, "a check is not a switch, so the menu shows no switch in progress");
    }

    #[test]
    fn a_surface_with_an_unresolved_problem_shows_it_instead_of_a_plain_check() {
        let c = config();
        let mut s = State::default();
        s.health.insert(SurfaceKind::ClaudeCli, health(HealthStatus::Repairing, "the login is on another account"));
        s.health.insert(SurfaceKind::ClaudeDesktop, health(HealthStatus::NeedsSignIn, "Team is signed out"));
        let menu = build(&c, &s, &ctx());

        let personal = find_row(&menu, "Personal \u{26A0}");
        assert_eq!(
            personal.children[0],
            Entry::Item { text: "Use for CLI (\u{26A0} repairing\u{2026})".into(), action: Some(Action::Verify(SurfaceKind::ClaudeCli)), checked: Some(false), enabled: true }
        );
        let team = find_row(&menu, "Team \u{26A0}");
        assert_eq!(
            team.children[1],
            Entry::Item { text: "Use for Desktop (\u{26A0} needs sign-in)".into(), action: Some(Action::Verify(SurfaceKind::ClaudeDesktop)), checked: Some(false), enabled: true }
        );
        // Only the account that the surface should be on carries the marker.
        assert_eq!(find_row(&menu, "Team \u{26A0}").children[0], Entry::choice("Use for CLI", false, Action::Bind(SurfaceKind::ClaudeCli, Binding::Account("team".into()))));

        // The provider submenu says what differs, above the settings.
        let claude = submenu_of(&menu, "Claude");
        assert_eq!(claude[0], Entry::disabled("Checking Claude CLI…"));
        assert_eq!(claude[1], Entry::item("Sign in to Claude Desktop…", Action::SignIn { kind: SurfaceKind::ClaudeDesktop, account: None }));
        assert_eq!(claude[2], Entry::Separator);
        assert!(to_text(&menu).contains("Personal \u{26A0}"), "the plain form of the row carries the marker too");

        // A surface without a problem, and an unmanaged one, show no marker.
        let clean = build(&c, &State::default(), &ctx());
        assert!(!to_text(&clean).contains('\u{26A0}'));
        let mut other = State::default();
        other.health.insert(SurfaceKind::CodexCli, health(HealthStatus::NeedsAttention, "x"));
        let menu = build(&c, &other, &ctx());
        assert_eq!(find_row(&menu, "OpenAI Personal").name, "OpenAI Personal", "no account is on the Codex CLI, so no row carries the marker");
    }

    #[test]
    fn only_a_click_that_names_an_account_is_a_switch() {
        let claude = SurfaceKind::ClaudeDesktop;
        assert_eq!(switch_target(&Action::SwitchApp(claude, "a".into())), Some((claude, "a".into())));
        assert_eq!(switch_target(&Action::SwitchApp(SurfaceKind::ChatgptDesktop, "a".into())), Some((SurfaceKind::ChatgptDesktop, "a".into())));
        let forced = Action::ForceRelaunch { kind: claude, account: Some("a".into()), titles: "t".into() };
        assert_eq!(switch_target(&forced), Some((claude, "a".into())));
        assert_eq!(switch_target(&Action::ForceRelaunch { kind: claude, account: None, titles: "t".into() }), None);
        assert_eq!(switch_target(&Action::RelaunchApp(claude)), None);
        assert_eq!(switch_target(&Action::Bind(SurfaceKind::ClaudeCli, Binding::parse("a"))), Some((SurfaceKind::ClaudeCli, "a".into())));
        assert_eq!(switch_target(&Action::Bind(SurfaceKind::CodexCli, Binding::parse("a"))), Some((SurfaceKind::CodexCli, "a".into())));
        assert_eq!(switch_target(&Action::Bind(SurfaceKind::ClaudeCli, Binding::Unmanaged)), None);
    }

    #[test]
    fn busy_refusal_offers_switch_anyway() {
        let c = config();
        let offer = ForceOffer { kind: SurfaceKind::ClaudeDesktop, account: None, titles: "Fix login, Refactor".into(), since: NOW };
        let menu = build(&c, &State::default(), &Ctx { force_offer: Some(offer.clone()), ..ctx() });
        assert_eq!(menu[0], Entry::item(
                "Switch anyway (ends: Fix login, Refactor)",
                Action::ForceRelaunch { kind: SurfaceKind::ClaudeDesktop, account: None, titles: "Fix login, Refactor".into() }
            ), "top item");
        assert_eq!(menu[1], Entry::Separator);
        // The offer lapses after ten minutes and is absent when there was no refusal.
        let late = build(&c, &State::default(), &Ctx { now: NOW + FORCE_OFFER_SECS, force_offer: Some(offer), ..ctx() });
        assert!(!to_text(&late).contains("Switch anyway"));
        assert!(!to_text(&build(&c, &State::default(), &ctx())).contains("Switch anyway"));
    }

    #[test]
    fn a_quit_veto_refusal_produces_the_switch_anyway_offer() {
        // The text `ClaudeDesktop::apply` returns when Claude's own dialog vetoed the quit.
        let text = agent_switch_core::error::Error::Invalid(format!(
            "{}a session Claude reports as working. Nothing was quit. Claude is asking whether to interrupt its work.",
            agent_switch_core::adapters::claude_desktop::session_mirror::BUSY_PREFIX
        ))
        .to_string();
        let titles = agent_switch_core::adapters::claude_desktop::session_mirror::busy_titles_in(&text).expect("the veto refusal parses as busy");
        let offer = ForceOffer { kind: SurfaceKind::ClaudeDesktop, account: None, titles, since: NOW };
        let menu = build(&config(), &State::default(), &Ctx { force_offer: Some(offer), ..ctx() });
        assert_eq!(
            menu[0],
            Entry::item(
                "Switch anyway (ends: a session Claude reports as working)",
                Action::ForceRelaunch {
                    kind: SurfaceKind::ClaudeDesktop,
                    account: None,
                    titles: "a session Claude reports as working".into()
                }
            )
        );
    }

    #[test]
    fn a_bar_turns_yellow_then_red_as_the_window_runs_out_following_the_auto_threshold() {
        // Default threshold 90: red at 10% left or less, yellow up to 30% left.
        assert_eq!(tier(100, 90), Tier::Plenty);
        assert_eq!(tier(31, 90), Tier::Plenty);
        assert_eq!(tier(30, 90), Tier::Low);
        assert_eq!(tier(11, 90), Tier::Low);
        assert_eq!(tier(10, 90), Tier::Critical);
        assert_eq!(tier(0, 90), Tier::Critical);
        // A lower threshold moves both limits up; the extremes never overflow.
        assert_eq!(tier(40, 60), Tier::Critical);
        assert_eq!(tier(41, 60), Tier::Low);
        assert_eq!(tier(61, 60), Tier::Plenty);
        assert_eq!(tier(0, 100), Tier::Critical);
        assert_eq!(tier(1, 100), Tier::Low);
        assert_eq!(tier(99, 1), Tier::Critical);
        assert_eq!(tier(100, 1), Tier::Low);
    }

    #[test]
    fn bars_come_only_from_a_clean_reading_and_follow_its_windows() {
        let r = reading(72.0, 95.4);
        assert_eq!(
            usage_bars(Some(&r), NOW, 90),
            vec![Bar { window: "5h", used: 72, tier: Tier::Low }, Bar { window: "wk", used: 95, tier: Tier::Critical }]
        );
        assert_eq!(usage_bars(Some(&r), NOW, 90)[1].remaining(), 5);
        // A reset window is empty again.
        assert_eq!(usage_bars(Some(&r), NOW + 4000, 90)[0], Bar { window: "5h", used: 0, tier: Tier::Plenty });
        // Ties round to even.
        assert_eq!(usage_bars(Some(&reading(32.5, 0.0)), NOW, 90)[0].used, 32);
        assert_eq!(usage_bars(Some(&reading(33.5, 0.0)), NOW, 90)[0].used, 34);
        // Only the windows that were read.
        let mut one = reading(10.0, 20.0);
        one.windows.five_hour = None;
        assert_eq!(usage_bars(Some(&one), NOW, 90), vec![Bar { window: "wk", used: 20, tier: Tier::Plenty }]);
        // No reading, or one that is not clean: no bars.
        assert!(usage_bars(None, NOW, 90).is_empty());
        for bad in [UsageState::Dead, UsageState::Unreadable] {
            assert!(usage_bars(Some(&UsageRecord { state: bad, ..reading(10.0, 20.0) }), NOW, 90).is_empty(), "{bad:?}");
        }
        let stale_expired = UsageRecord { state: UsageState::Expired, fetched_at: Some(NOW - policy::STALE_AFTER_S - 1), ..reading(10.0, 20.0) };
        assert_eq!(usage_bars(Some(&stale_expired), NOW, 90).len(), 2, "an expired account keeps its last reading at any age");
        assert!(usage_bars(Some(&UsageRecord::default()), NOW, 90).is_empty());
    }

    #[test]
    fn the_footer_shows_the_app_version_right_above_quit() {
        let version = Entry::Label(format!("Version {}", agent_switch_core::VERSION));
        for menu in [build(&config(), &State::default(), &ctx()), error_menu(&ctx())] {
            let n = menu.len();
            assert_eq!(menu[n - 2], version, "{}", to_text(&menu));
            assert_eq!(menu[n - 1], Entry::item("Quit", Action::Quit));
        }
        assert!(!to_text(&build(&config(), &State::default(), &ctx())).contains("Last:"));
    }

    #[test]
    fn the_log_out_dialog_says_when_claude_desktops_own_folder_is_kept() {
        let plain = log_out_detail("Team", false);
        assert!(!plain.contains("data folder"), "{plain}");
        let kept = log_out_detail("Personal", true);
        assert!(kept.starts_with(&plain) && kept.contains("Claude Desktop's own data folder is kept") && kept.contains("signed in as Personal until you sign out inside Claude"), "{kept}");
    }

    #[test]
    fn a_click_forces_a_rebuild_even_when_the_model_is_unchanged() {
        let c = config();
        let a = build(&c, &State::default(), &ctx());
        assert!(!should_rebuild(&a, &a, false), "a periodic refresh skips an unchanged menu");
        assert!(should_rebuild(&a, &a, true), "a click rebuilds so the native check state matches");
        assert!(should_rebuild(&a, &[], false));
    }

    #[test]
    fn the_footer_has_the_codex_mode_login_item_and_quit() {
        let mut c = config();
        c.auto.enabled = true;
        c.auto.codex_cli_mode = CodexCliMode::Notify;
        let menu = build(&c, &State::default(), &Ctx { login: LoginStatus::Enabled, ..ctx() });
        let text = to_text(&menu);
        let settings = to_text(submenu_of(&menu, "Settings"));
        assert!(!settings.contains("Auto-switch"), "auto-switch is set per surface: {settings}");
        assert!(text.contains("[x] Notify only"), "{text}");
        assert!(text.contains("[ ] New sessions only") && text.contains("[ ] Force"), "{text}");
        assert!(text.contains("[x] Start at login"), "{text}");
        assert!(text.lines().any(|l| l.trim() == "Quit"), "{text}");

        let actions: Vec<Action> = flatten(&menu).into_iter().filter_map(|e| if let Entry::Item { action, .. } = e { action.clone() } else { None }).collect();
        assert!(actions.contains(&Action::SetCodexMode(CodexCliMode::Force)));
        assert!(actions.contains(&Action::SetLoginItem(false)));
        assert!(actions.contains(&Action::Quit));
        assert!(!actions.contains(&Action::SetCodexMode(CodexCliMode::Notify)), "the current mode is not clickable");
    }

    /// The entries of the top-level submenu titled `title`.
    fn submenu_of<'a>(entries: &'a [Entry], title: &str) -> &'a Vec<Entry> {
        entries
            .iter()
            .find_map(|e| match e {
                Entry::Submenu { text, entries } if text == title => Some(entries),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no submenu `{title}` in\n{}", to_text(entries)))
    }

    fn flatten(entries: &[Entry]) -> Vec<&Entry> {
        let mut out = Vec::new();
        for e in entries {
            out.push(e);
            match e {
                Entry::Submenu { entries, .. } => out.extend(flatten(entries)),
                Entry::Account(row) => out.extend(flatten(&row.children)),
                _ => {}
            }
        }
        out
    }

    #[test]
    fn relaunch_and_open_rows_need_a_bound_app() {
        let c = config();
        let text = to_text(&build(&c, &State::default(), &ctx()));
        assert!(text.contains("Relaunch Claude\n") && text.contains("Open Claude (bound profile)\n"), "{text}");
        assert!(text.contains("Relaunch ChatGPT (bind ChatGPT first) (disabled)"), "{text}");
    }

    #[test]
    fn a_pending_event_shows_as_a_row_until_it_expires() {
        let c = config();
        let mut s = State::default();
        s.set_pending(
            SurfaceKind::ClaudeDesktop,
            Some(Pending {
                id: "e1".into(),
                target_account: "personal".into(),
                reason: REASON_SWITCH_NEEDED.into(),
                from: Some("team".into()),
                created_at: NOW,
                expires_at: Some(NOW + 900),
            }),
        );
        let menu = build(&c, &s, &ctx());
        let row = flatten(&menu).into_iter().find(|e| matches!(e, Entry::Item { text, .. } if text.starts_with("Relaunch Claude Desktop as"))).expect("row");
        assert!(matches!(row, Entry::Item { text, action: Some(Action::Relaunch { kind: SurfaceKind::ClaudeDesktop, event_id }), .. } if text == "Relaunch Claude Desktop as Personal…" && event_id == "e1"));
        let later = build(&c, &s, &Ctx { now: NOW + 900, ..ctx() });
        assert!(!to_text(&later).contains("Relaunch Claude Desktop as"));
    }

    #[test]
    fn a_label_with_quotes_and_applescript_is_shown_literally() {
        let evil = r#"Team" & do shell script "touch /tmp/pwned" & "x"#;
        let mut c = Config::default();
        c.add_account(account("team", Provider::Claude, evil)).unwrap();
        c.bind(SurfaceKind::ClaudeCli, Binding::parse("team")).unwrap();
        let menu = build(&c, &State::default(), &ctx());
        let text = to_text(&menu);
        let shown: String = evil.chars().take(MAX_LABEL_CHARS - 1).collect();
        assert!(text.contains(&shown), "{text}");
        // What muda gets: `&` doubled, so it renders as `&` and starts no mnemonic.
        assert_eq!(escape_title(r#"a" & b"#), r#"a" && b"#);
        assert_eq!(escape_title("a [~~] b"), "a [~\u{200B}~] b");
        // No action carries a label.
        for e in flatten(&menu) {
            if let Entry::Item { action: Some(a), .. } = e {
                assert!(!format!("{a:?}").contains("shell script"), "{a:?}");
            }
        }
    }

    #[test]
    fn long_and_multi_line_labels_stay_on_one_short_line() {
        let a = account("x", Provider::Claude, "Line one\nLine two\u{7}");
        assert_eq!(account_label(&a), "Line one Line two");
        let long = account("y", Provider::Claude, &"w".repeat(200));
        assert_eq!(account_label(&long).chars().count(), MAX_LABEL_CHARS);
        assert_eq!(account_label(&account("z", Provider::Claude, "  ")), "z", "an empty label falls back to the id");
    }

    #[test]
    fn a_rate_limited_account_keeps_a_fresh_reading_and_says_why() {
        let mut r = reading(32.0, 40.0);
        r.state = UsageState::Unreadable;
        r.detail = Some("http-429".into());
        r.fetched_at = Some(NOW - 300);
        assert_eq!(usage(Some(&r), NOW, 90), bars((32, Tier::Plenty), (40, Tier::Plenty)));
        let mut s = State::default();
        s.usage.insert("personal".into(), r);
        let entries = build(&config(), &s, &ctx());
        let row = find_row(&entries, "Personal");
        assert!(matches!(row.usage, Usage::Bars(_)));
        let text = to_text(&row.children);
        assert!(text.contains("Rate limited · last read 5m ago"), "{text}");
        assert!(!text.contains("Updated"), "{text}");
    }

    #[test]
    fn a_rate_limited_account_without_a_usable_reading_says_rate_limited() {
        let mut stale = reading(32.0, 40.0);
        stale.state = UsageState::Unreadable;
        stale.detail = Some("http-429".into());
        stale.fetched_at = Some(NOW - policy::STALE_AFTER_S - 1);
        assert_eq!(usage(Some(&stale), NOW, 90), Usage::Note("rate limited"));
        let none = UsageRecord { state: UsageState::Unreadable, detail: Some("http-429".into()), ..UsageRecord::default() };
        assert_eq!(usage(Some(&none), NOW, 90), Usage::Note("rate limited"));
    }

    #[test]
    fn an_expired_account_keeps_a_fresh_reading() {
        let mut r = reading(32.0, 40.0);
        r.state = UsageState::Expired;
        r.fetched_at = Some(NOW - 300);
        assert_eq!(usage(Some(&r), NOW, 90), bars((32, Tier::Plenty), (40, Tier::Plenty)));
        let mut s = State::default();
        s.usage.insert("personal".into(), r);
        let entries = build(&config(), &s, &ctx());
        let row = find_row(&entries, "Personal");
        assert!(matches!(row.usage, Usage::Bars(_)));
        assert!(to_text(&row.children).contains("Updated 5m ago"));
    }

    #[test]
    fn an_expired_account_with_an_old_reading_shows_that_reading_and_says_it_refreshes_on_use() {
        let mut r = reading(32.0, 40.0);
        r.state = UsageState::Expired;
        r.fetched_at = Some(NOW - 2 * 86_400);
        assert_eq!(usage(Some(&r), NOW, 90), bars((32, Tier::Plenty), (40, Tier::Plenty)), "the last status, not a note");
        let mut s = State::default();
        s.usage.insert("personal".into(), r);
        let text = to_text(&find_row(&build(&config(), &s, &ctx()), "Personal").children);
        assert!(text.contains("Refreshes on use · last read 2d"), "{text}");
        assert_eq!(usage(Some(&UsageRecord { state: UsageState::Expired, ..UsageRecord::default() }), NOW, 90), Usage::Note("refreshes on use"), "no reading at all");
    }

    #[test]
    fn another_unreadable_detail_shows_no_bars() {
        let mut r = reading(32.0, 40.0);
        r.state = UsageState::Unreadable;
        r.detail = Some("http-503".into());
        assert_eq!(usage(Some(&r), NOW, 90), Usage::Note("unreadable"));
        r.detail = None;
        assert_eq!(usage(Some(&r), NOW, 90), Usage::Note("unreadable"));
    }

    #[test]
    fn a_stopped_watcher_and_an_unreadable_state_are_said_plainly() {
        let c = config();
        let text = to_text(&build(&c, &State::default(), &Ctx { watcher_running: false, ..ctx() }));
        assert!(text.starts_with("The watcher stopped"), "{text}");
        let err = to_text(&error_menu(&ctx()));
        assert!(err.contains("cannot read its files") && err.contains("Open Logs") && err.contains("Quit"), "{err}");
    }

    #[test]
    fn login_item_states_map_to_clicks() {
        for (status, checked, action) in [
            (LoginStatus::Enabled, Some(true), Some(Action::SetLoginItem(false))),
            (LoginStatus::Disabled, Some(false), Some(Action::SetLoginItem(true))),
        ] {
            assert!(matches!(login_entry(&status), Entry::Item { checked: c, action: a, .. } if c == checked && a == action));
        }
        assert!(matches!(login_entry(&LoginStatus::Unavailable("x".into())), Entry::Item { enabled: false, .. }));
    }
}
