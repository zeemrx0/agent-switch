# agent-switch

A Rust CLI and a macOS menu bar app that switch Claude, ChatGPT and Antigravity accounts per surface, keep your history and settings in place, and can switch by itself when an account nears its usage limit.

| Surface | What a switch does |
|---|---|
| `claude-cli` (Claude Code) | Swaps the login in the Keychain item `Claude Code-credentials` and `oauthAccount` in `~/.claude.json`. A running session follows within about 30 seconds. |
| `claude-desktop` | One Claude Desktop profile folder per account. A switch quits the app, then reopens it on the target profile. |
| `chatgpt-desktop` (ChatGPT app) | Quits the app, saves the login back, swaps `~/.codex/auth.json`, reopens. |
| `codex-cli` | Its own `CODEX_HOME` (a "shallow home": links to `~/.codex` plus its own `auth.json`), or the same swap as the app when bound with it. |
| `antigravity-cli` (`agy`) | Saves the current login back, then swaps the login in the Keychain item `gemini` / `antigravity`. New `agy` sessions use the new account. |

Each surface is bound to an account or left `unmanaged`. A switch touches only the surfaces you bound. macOS only. Design, mechanics and test evidence are in [docs/architecture.md](docs/architecture.md).

## Install

Two ways. Both install a prebuilt, ad-hoc signed `Agent Switch.app` for Apple silicon Macs on macOS 13 or later. Neither needs Rust.

### Homebrew

```sh
brew install zeemrx0/tap/agent-switch
```

This downloads the prebuilt app, so it is fast and needs no Rust. It shows no "unidentified developer" prompt, because the cask clears the download quarantine flag. It then:

- puts `Agent Switch.app` in `~/Applications`;
- links the `agent-switch` command onto your `PATH` from inside that app;
- opens the app.

Upgrade with `brew upgrade`. This quits the running app and opens the new one. Remove the app and the command with `brew uninstall --cask agent-switch`. Your saved accounts in the Keychain vault and the app data stay on the Mac.

### Manual download

1. Download `Agent-Switch-<version>-arm64.dmg` (or the `.zip`) from the [releases page](https://github.com/ZeeMRx0/agent-switch/releases).
2. Drag `Agent Switch.app` to `/Applications` or `~/Applications`.
3. Open it. macOS blocks the first launch because the app has no Apple certificate. Open **System Settings > Privacy & Security**, find the message about "Agent Switch" and click **Open Anyway**. You do this once.
4. To use the `agent-switch` command, link it from inside the app into `~/.local/bin`. Use `~/Applications` instead of `/Applications` if you put the app there. Add `~/.local/bin` to your `PATH` if it is not there yet.

```sh
mkdir -p ~/.local/bin
ln -sf "/Applications/Agent Switch.app/Contents/MacOS/agent-switch" ~/.local/bin/agent-switch
```

The vault keeps logins in the Keychain through `/usr/bin/security`. A login larger than about 4 KB is split into parts. Each release has a new ad-hoc signature, so macOS may ask again for notification or Keychain permission after an upgrade.

### Coming from a script install

The Homebrew install removes `~/Applications/AgentSwitch.app` and `~/.local/bin/agent-switch` for you. If the old app is running, the install stops and asks you to quit it from its menu. Run the command again after that. Your saved accounts stay in the vault.

### Coming from the Homebrew formula

An earlier release came as a Homebrew formula. Remove it first, then install the cask:

```sh
brew uninstall --formula agent-switch
brew install zeemrx0/tap/agent-switch
```

### Build from a checkout

For development, run `scripts/dev-install.sh` to build and start a separate bundle. Its version includes `-dev.` and the Git commit.

To build and install from a checkout without Homebrew:

```sh
scripts/install.sh
```

This needs no certificate. It needs a Rust toolchain (`rustup`) and the Xcode command line tools. A local install refuses while the Homebrew cask is installed. It builds in release mode, copies `agent-switch` to `~/.local/bin` (make sure that folder is on `PATH`) and installs an ad-hoc signed `Agent Switch.app` to `~/Applications`. It also removes a legacy `AgentSwitch.app`.

Open the app with `open "$HOME/Applications/Agent Switch.app"` and answer the notification prompt. Quit it from its menu before you reinstall. The line above "Quit" shows the app version.

### First launch

The first time the app starts, it saves the logins that Claude Code and ChatGPT/Codex already hold, as if you had chosen "Import current Claude Code login" and "Import current ChatGPT and Codex login". "First time" means that `~/.config/agent-switch/config.toml` does not exist yet. The app creates that file at once, so the check runs only once. Each login is saved on its own: if one is missing or the save fails, the other is still saved. The Claude Code login comes from the "Claude Code-credentials" Keychain item. The ChatGPT login comes from `~/.codex/auth.json`. If nothing is saved, nothing is shown. The reason for each login that was not saved goes to `~/Library/Logs/agent-switch/menubar.log`. If something is saved, a notification says (and `menubar.log` records), for example, "Imported your Claude Code login (...) and ChatGPT login (...)." The menu lists the accounts. First accounts receive default bindings as described under adding accounts. First launch does not import logins from Claude Desktop or Antigravity. Use the "Add account" menu to save those. macOS may ask once to let the app read the Keychain item. If a login was not saved (for example, you did not answer that prompt in time), choose **Add account > Import current Claude Code login** or **Import current ChatGPT and Codex login**.

### Shell setup

Add to `~/.zshrc` so a new terminal points the Codex CLI at its own login:

```sh
eval "$(agent-switch shell-init)"
```

It prints nothing when the Codex CLI shares `~/.codex`. The export applies only to terminal shells, so the ChatGPT app, which reads your shell environment, keeps `~/.codex`. Shells that are already open keep their old environment.

A program that starts the Codex CLI without a terminal can run `agent-switch codex-home`. It prints the CLI's own `CODEX_HOME` path, or nothing when the CLI shares `~/.codex`.

### Codex wrapper (apps that set `CODEX_HOME`)

Some apps, such as Orca, start `codex` with `CODEX_HOME=~/.codex` set on purpose. `shell-init` and `codex-home` cannot change that, so the app's Codex uses the ChatGPT app's account instead of the CLI's. The fix is a small `sh` wrapper at `~/.local/bin/codex`, where the Codex standalone install puts its launcher link:

```sh
agent-switch codex-shim install [--dry-run]    # replace the launcher link with the wrapper
agent-switch codex-shim status
agent-switch codex-shim uninstall [--dry-run]  # put the original link back
```

- **What it does.** When `CODEX_HOME` is unset, empty or the real `~/.codex`, and the CLI has its own home (the rule of `codex-home`), the wrapper exports the CLI's home. Any other `CODEX_HOME` stays as the caller set it. Then it runs the real Codex with your arguments. It asks `agent-switch codex-home` only in those cases.
- **Updates keep working.** The wrapper runs `~/.codex/packages/standalone/current/bin/codex`, which Codex repoints on each self-update, and falls back to the original link target. If anything is missing it runs Codex unchanged. If no Codex binary exists it prints a message and exits 127.
- **Safe install.** The original link target is saved in `~/Library/Application Support/agent-switch/codex-shim.json`. A regular file at `~/.local/bin/codex` that agent-switch did not write is refused, never overwritten. `install` and `uninstall` refuse a target that is not an absolute path to an existing file, or that is the wrapper itself. Running either twice changes nothing.
- **Finding agent-switch.** The wrapper calls the `agent-switch` path that `install` found: on `PATH`, else `/opt/homebrew/bin`, `~/.local/bin`, or the app bundle in `~/Applications` or `/Applications`. If that path goes stale, the wrapper looks in the same places at launch, and `status` reports it as outdated.
- **The menu installs it.** When you pick a Codex CLI or ChatGPT account, or auto-switch moves the CLI, and the CLI ends up on its own home, the menu bar app installs the wrapper and logs the result to `menubar.log`. A failure never blocks the switch.
- **Updates are repaired.** If a Codex update replaces the wrapper with the launcher link, the menu bar app's self-check (see Self-healing) writes the wrapper again. Without the app, `doctor` reports the replacement and names the fix: run `agent-switch codex-shim install` again.
- **Removing it sticks.** `codex-shim uninstall` records that you removed the wrapper, and the self-check then leaves the launcher alone. `codex-shim install`, or a click on the checked "Use for CLI" item of a Codex account, lifts that.

## Use

```sh
agent-switch status                 # each surface: binding, active account, live identity
agent-switch list                   # every saved account with 5-hour and weekly usage
agent-switch doctor                 # config, vault, Keychain backend, saved logins, app versions
```

### Add an account

`add` saves a login in the vault (Keychain service `agent-switch`). Every `--from-*` source is idempotent, accepts `--dry-run`, and never deletes its source.

```sh
# Claude Code: log in with the browser. Claude Code opens in a fresh profile: type /login and finish the
# sign-in. The account is saved as soon as you are signed in; then type /exit or close the window.
agent-switch add claude-cli --id work-claude --label Work

# Claude Code: save a login that already sits in a Keychain item
agent-switch add claude-cli --id team-claude --from-keychain-item "Claude Code-credentials-<hash>" --config-dir <the CLAUDE_CONFIG_DIR it was made with>

# Codex / ChatGPT: save one or more auth.json copies; the newest last_refresh wins and is named
agent-switch add openai --id team-openai --from-file ~/.codex/auth.json [--from-file <another copy>]

# Claude Desktop: sign in on a new profile (waits up to 10 minutes) or register an existing profile folder
agent-switch add claude-desktop team-claude
agent-switch add claude-desktop team-claude --from-profile <profile dir>

# Antigravity CLI: sign in with `agy` first, then save that login
agent-switch add antigravity-cli [--id work-agy] [--label Work]
```

The first Claude account binds Claude CLI. It also binds Claude Desktop if it already has a registered Desktop profile, or when you use "Set up for Desktop" or `add claude-desktop` while Desktop is unmanaged. The first OpenAI account binds Codex CLI and ChatGPT Desktop. The first Antigravity account binds Antigravity CLI. Later accounts do not change bindings.

The Antigravity id defaults to `agy-<email local part>`, or the id of a saved account with the same email.

Claude Desktop's own folder is registered in place and protected: agent-switch never deletes it and never rewrites its login or settings. Only the optional session mirroring writes session files into it. Any other `--from-profile` folder is cloned (APFS copy-on-write) into the managed folder. MCP `env` values in the Desktop config are copied as is; the command lists the key names.

Adding a login for a Codex / ChatGPT account that already exists puts that login on the surfaces that are active on it, as `switch` would: the Codex CLI in its own home, and `~/.codex` for the ChatGPT app (and a Codex CLI that shares it). A live copy that is newer than the new login is kept, and a login that agent-switch has not saved is never overwritten. The ChatGPT app is never quit by `add`: while the app or a Codex process uses `~/.codex`, `add` prints the `agent-switch switch chatgpt-desktop <account> --restart` command that finishes the update.

`add claude-cli` does the same for Claude Code when it is signed in as the account you add (in the interactive sign-in and with `--from-keychain-item`). A login counts as newer when its access token expires later. The new login replaces the one in Claude Code's Keychain item (and in `.credentials.json`, when that file exists) and keeps the machine's MCP logins. The old live login is not refreshed first, so `add` also fixes a Claude Code login that expired or was revoked; the profile endpoint, or when it cannot answer the account that `~/.claude.json` names, must confirm that the live login belongs to the same account, or nothing is written. A live login that expires later than the new one is kept and saved as the account's login, and a live login that agent-switch has not saved is never overwritten. When the new login does not fit `/usr/bin/security`'s stdin limit, nothing is written and `add` prints the `agent-switch switch claude-cli <account>` command. A later `switch` away from the account also keeps a newer saved login instead of saving the old live one over it. Claude Desktop and Antigravity do not do this step: Desktop keeps its login in the profile folder that `add claude-desktop` registers, not in a copy that `add` writes.

When a refresh finds that an account's refresh token was revoked or rejected, `list` shows the state as `signed out` with the `agent-switch add <surface> --id <account>` command that signs in again, `doctor` warns on the account's `vault` line with the same command, and the menu shows "sign in again". A new `add` for the account, or a later successful refresh, clears that state. agent-switch refreshes only a login that no surface is using, so for a login that a Codex surface holds it reads Codex's own log instead: `logs_<n>.sqlite` in the Codex home, opened read-only through `/usr/bin/sqlite3`, last 24 hours, no network and no token touched. An error entry that says the refresh token was revoked, expired or already used marks the account dead only when it is newer than the last write of that home's `auth.json`, its process can be tied to that home (or only one home is managed, or both hold the same account), and its `Reloading auth for account` lines do not name another ChatGPT account. When that is not clear, nothing is marked. A missing log, a locked log or an unknown schema gives no result. `list`, the watcher and `doctor` run this check. A Claude or Antigravity login that a CLI is using shows `expired` until that CLI refreshes it or you switch.

### Bind and switch

```sh
agent-switch bind claude-cli personal-claude      # set the binding and activate it
agent-switch bind codex-cli unmanaged             # stop managing a surface
agent-switch switch claude-cli team-claude        # one-off activation, binding unchanged
agent-switch switch claude-desktop team-claude --restart   # --restart consents to quitting the app
agent-switch remove <account>                     # refused while the account is bound or active
                                                  # (the account that owns Claude Desktop's own folder is removed, the folder is kept)
```

Desktop switches never quit an app without `--restart` (or a click on the menu bar notification).

### Claude Desktop sessions follow you

Desktop keeps the Code-tab session list per profile, so a new account used to open on an empty list. On every Claude Desktop switch agent-switch now copies the session records (`claude-code-sessions/<account>/<org>/local_*.json`) between your profiles, so each account lists every session with the newest content. Transcripts are already shared in `~/.claude/projects`. A switch prints a line such as `sessions: 2 mirrored, 0 backed up`.

- **Busy guard.** If a session is mid-reply or waiting for your input, the switch refuses before quitting anything and names the session. Add `--force` (CLI) or choose "Switch anyway" in the menu bar (offered for 10 minutes after the refusal) to quit now; that reply is lost. "Switch anyway" ends only the sessions it listed: if a different one is busy when you click, the switch refuses again. Quitting also waits for (and, with `--force`, signals) the Claude Code agents Claude started from its profile folders; a `claude` you started in a terminal is never touched. `--force` also ends the reply by signalling Claude to quit when its own dialog would ask.
- **Changes in several accounts.** The copy with more turns wins and the other copy is saved under `~/Library/Application Support/agent-switch/backups/sessions/`. Deleting a session in one account moves the other copies to that folder; nothing is unlinked.
- **Untested Desktop version.** Mirroring runs only for the Claude Desktop version listed in `docs/architecture.md`. On any other version the switch still happens, with a warning and mirroring off. `doctor` reports the same.
- **Turn it off or on.** `agent-switch desktop-sessions off [--dry-run]` gives each profile back its own sessions (newest content in the profile each came from), moves the other copies to the backup folder and keeps mirroring off. `agent-switch desktop-sessions on` resumes it at the next switch. Both need Claude closed.
- **Not covered.** Cowork sessions, claude.ai web chats and sessions that Desktop runs in its own managed worktrees (the worktree state is per profile and is not copied, so such a session lists everywhere but may not reopen its worktree).

### Auto mode

Auto-switching runs inside the menu bar app (one watcher at a time). Each provider section of the menu has a `CLI: <account>` and a `Desktop: <account>` submenu (Antigravity has only the CLI one). In each one you pick the account (or "Leave unmanaged"), turn auto-switch on or off for that surface, and set the order in which auto-switch uses the accounts ("Priority", with "Move up" and "Move down"). The account rows above them show which surfaces use each account and its usage. Each account row opens a submenu with "Use for CLI", "Use for Desktop", its usage and "Log out". "Log out" asks for confirmation, then does what `agent-switch remove` does: it deletes the saved login from agent-switch and drops the account from the config. Surfaces that are bound to the account or use it become unmanaged in the same step. Claude Desktop refuses the log out while it runs on the account's profile: switch it to another account first. The account that owns Claude Desktop's own data folder (`~/Library/Application Support/Claude`) can be logged out too: agent-switch drops the account and its registry entry and leaves the folder untouched, so Claude Desktop stays signed in as that account until you sign out inside Claude. While `default-link` is on, that account's log out is refused: run `agent-switch default-link disable` first. The same refusal applies to the account whose profile the link points at. While Claude Desktop is bound and `default-link` is off, the Claude submenu has "Make Dock open the bound account…". It asks for confirmation, quits Claude and runs what `agent-switch default-link enable` does. After a confirmed log out, a dialog shows the result (done or the reason it was refused), and the notice line at the top of the menu starts with the same verdict. Every result is also written to `~/Library/Logs/agent-switch/menubar.log`. The login that Claude Code, Codex or `agy` holds is not touched.

The "Add account" submenu has one item per provider. It opens Terminal and runs the matching `agent-switch add` command, which signs in a new account (for Claude Code, the account is saved right after sign-in, and then you can type `/exit` or close the window; if an earlier window was closed before that, the next "Claude" add saves its login after it finishes and removes the leftovers. For Antigravity, sign in with `agy` first; the window asks for an account id). Below them, "Import current Claude Code login" and "Import current ChatGPT and Codex login" save the login that the app already holds, with `--from-keychain-item "Claude Code-credentials"` and `--from-file ~/.codex/auth.json`. "Import current Antigravity login" saves the login that `agy` already holds. The menu lists only saved accounts, so use these after you sign in directly in Claude Code, Codex or `agy`. The Terminal window says whether an account was saved, and the menu shows it within a few seconds.

The same settings live in `~/.config/agent-switch/config.toml`:

```toml
[auto]
enabled = false          # auto-switch for every surface not listed in [auto.surfaces]
threshold = 90           # percent, applied to both the 5-hour and weekly windows
hysteresis = 5           # a candidate must be at least this far below the threshold
cooldown_minutes = 5     # minimum time between automatic switches of one surface
refresh_inactive = false # opt in: refresh saved logins in the background (see Caveats)
codex_cli_mode = "new-sessions"  # new-sessions | notify | force

[auto.surfaces]          # optional; written by the menu's per-surface "Auto-switch" toggle
claude-cli = true
claude-desktop = false
codex-cli = true
chatgpt-desktop = true
antigravity-cli = true

[priority]               # optional; per surface, account ids, highest first
claude-cli = ["team-claude", "personal-claude"]
```

- A surface without a `[priority]` list puts its bound account first, then the other accounts in file order, so an older config file never makes a surface move away from its binding. Accounts missing from a list come after the listed ones, in file order, and unknown ids are ignored. Removing an account removes it from every list.
- Choosing an account by hand makes it the surface's first priority. This covers picking it in the menu, `agent-switch bind` and `agent-switch switch`. A Desktop pick that is refused (the binding goes back) changes nothing; one that switched the app keeps the binding and the priority even if the app then fails to come up.
- Without `[auto.surfaces]`, `enabled` applies to every surface, so older config files keep working as before. The first per-surface toggle in the menu writes a value for each surface; a surface missing from the table follows `enabled`.
- When the current account reaches the threshold, the surface moves to the first account in its priority order that has room.
- When the current account is below the threshold, the cooldown has passed and no switch-needed event is waiting, the surface moves back to a higher-priority account. That account needs a usage reading from the last 30 minutes with both windows below `threshold - hysteresis`. It also must not be dead, live on another surface that holds its login, or the target of another surface's waiting switch-needed event. A Codex CLI that shares `~/.codex` with the ChatGPT app never splits off to return; the app's event moves both.
- A return needs that fresh reading of the higher-priority account. With `refresh_inactive = false`, an idle account whose saved login has expired may not get a new reading, so a return can be delayed until you switch to it or turn `refresh_inactive` on.
- CLI surfaces (`claude-cli`, `codex-cli`, `antigravity-cli`) switch automatically. Desktop surfaces raise a notification with a "Relaunch" button, both to move on and to move back; nothing quits until you click.
- `codex_cli_mode`: `new-sessions` switches the login now and running Codex sessions keep the old account until restarted; `notify` never switches automatically and offers a button; `force` switches now even if a running session then hits a sign-in error.
- Accounts that are exhausted or have a dead login are skipped. By default a saved login is refreshed only just before you switch to it.

### Self-healing

The menus show the state that agent-switch saved, and a switch can drift from it: Claude Desktop opens its signed-out default folder from the Dock, a Codex update replaces the wrapper, or a login changes under a running tool. The menu bar app checks the surfaces against the account each one should show and repairs what differs. It does this about every 2 minutes, right after start, and when you click a "Use for CLI" or "Use for Desktop" item that is already checked. The result of a click goes to the notice line and `menubar.log`: `verified: <surface> is on <account>`, what was repaired, or why it could not be.

- **What it checks.** The login that Claude Code, Codex, ChatGPT or `agy` holds against the saved account. For the Codex CLI with its own home, also the shallow home and the wrapper. For Claude Desktop, whether it runs on the bound profile, whether that profile is signed in, and whether a Dock launch opens the bound account's profile. A Dock launch that opens the folder of another account counts as drift too, and the repair turns the default-folder link on once.
- **What it repairs.** It applies the account again, repairs the shallow home, writes the wrapper, relinks the default folder, finishes a `default-link enable` that stopped half way, and reopens Claude Desktop when it runs on the wrong account.
- **What it never does.** It never ends a Claude Desktop session that is mid-reply: the repair waits and tries again, and a click offers "Switch anyway". It never quits ChatGPT: while the app runs the menu shows `⚠ repairing…` with "waiting for ChatGPT to close", the repair follows once you close it, and a click on the checked item quits and reopens the app. When only a Codex process keeps `~/.codex` busy, the line says "waiting for a running Codex CLI process to exit" instead. It leaves Claude alone while it is open on a new profile for a sign-in (`add claude-desktop`, "Set up for Desktop"). After a successful sign-in, that Claude window stays open until you bind an account to Claude Desktop or you close that window. It also leaves Claude alone on a folder that is no profile. After `default-link disable`, it accepts a Dock launch on the default folder and never quits it. It never touches an unmanaged surface. It skips a surface whose account has a rejected saved login, except Claude Desktop: that app keeps its own session in its profile folder, so only a signed-out profile asks for a sign-in.
- **What stays off.** `codex-shim uninstall` and `default-link disable` are remembered. The self-check and a menu pick leave the wrapper and the default folder alone until you ask again: `codex-shim install` or a click on the checked Codex CLI item for the wrapper, `default-link enable`, "Make Dock open the bound account…" or a click on the checked Claude Desktop item for the link. A pick for the ChatGPT app never installs the wrapper.
- **When it cannot fix it.** A signed-out profile needs you to sign in. Failed repairs back off (1 minute, then 5), then repeat every 6 hours, with one notification per problem. A quit that Claude vetoes counts as a failure, and after the notification the self-check sends no more quit requests for that problem until the account changes or you click. A drift that comes back after 3 repairs in 30 minutes is left alone and announced once. The stop lifts by itself when those repairs are older than 30 minutes, at the next slow check, and a click on the checked item lifts it at once. A repair that waits for 30 minutes raises one notification of its own. It does not replace the "could not repair" notification that a later failure raises. A problem that only you can fix is announced once, after it shows up in two checks in a row.
- **The menu shows it.** An item with an open problem shows `⚠ repairing…`, `⚠ needs sign-in` or `⚠ needs attention` in place of the check mark, its account row ends with `⚠`, and the provider submenu starts with a line that says what differs.

### Live quota readings

Usage is polled from the providers' endpoints, at most one request per account every 3 minutes or so. Two sources give the account that a CLI is using a fresher number without any request:

- **Codex** needs no setup. The menu bar app reads the newest quota line in `~/.codex/sessions` (written by the Codex CLI and the ChatGPT app) about every 15 seconds and credits it to the saved account with the same ChatGPT account id.
- **Claude Code** needs one command. Claude Code hands its quota to the status line command after each reply, so agent-switch wraps that command:

```sh
agent-switch statusline install         # report Claude Code's quota to agent-switch
agent-switch statusline uninstall       # put your original status line back
```

`install` copies `~/.claude/settings.json` to `~/Library/Application Support/agent-switch/backups/claude-settings-<time>`, saves your current `statusLine` in `~/Library/Application Support/agent-switch/claude-statusline.json`, and sets `statusLine.command` to `<path to agent-switch> statusline`. Every other setting stays as it was. On each refresh the wrapper records the quota for the account active on `claude-cli` (skipped for a minute after a switch, and when `claude-cli` is unmanaged), then runs your original command with the same input, so the status line looks the same. It prints nothing of its own, uses no network and no Keychain, and exits with your command's exit code. A second `install` changes nothing. Run it from the binary you want Claude Code to use: if you move or upgrade agent-switch to another path, run `install` again, and `doctor` warns when the path no longer exists.

Accounts that no CLI is using are still polled as before.

### Repair and Dock launches

```sh
agent-switch repair codex [--dry-run]   # re-link the Codex shallow home to ~/.codex; quit Codex and the ChatGPT app first
agent-switch default-link enable        # make the Claude Desktop default folder a link to the active profile, so Dock launches open the bound account
agent-switch default-link disable       # put the real folder back (or the parked original, see below)
```

`doctor` reports drifted shallow-home entries and tells you when `repair codex` is needed. It also reports the state of the Codex wrapper while the CLI has its own home.

A Dock or Spotlight launch always opens Claude Desktop's default folder (`~/Library/Application Support/Claude`), not the profile of the bound account. If that folder is signed out or belongs to an account that agent-switch does not manage, Claude opens signed out although the menu shows the bound account. `doctor` warns about this and points to `default-link enable`. `default-link enable` quits Claude, clones the folder to `backups/claude-default-<date>/` and checks file count and size, then makes the default path a link:

- If an account owns the folder (it is registered), the folder moves into the managed folder as that account's protected profile.
- If no account owns the folder, it moves whole to `~/Library/Application Support/agent-switch/claude-desktop/_original-default/` (recorded as `parked_default` in `profiles.json`).

In both cases the link points at the profile of the bound account, else the active one. That account needs a registered profile that is signed in, or the command refuses before it changes anything and names the account to sign in. If the bound account is not usable, the link follows the active one, and the command, the menu message and `doctor` name the account that the Dock now opens.

When the menu bar app's self-check runs `enable`, it keeps only the newest 2 of the backups it made itself. A backup that you made, and the parked folder, are never deleted. `default-link disable` also tells the self-check to leave the Dock launch alone until the next `enable`. `enable` clears that choice before it moves anything, so an `enable` that stops half way is finished by the self-check and not undone.

Any failure puts the real folder back. This includes a Claude that was opened again during the backup or just after the link was made. Nothing is deleted. The command holds the session-mirror lock from start to end. If it stopped between moving the folder and saving `profiles.json`, run `default-link enable` again to finish, or `default-link disable` to move the folder back. Each switch then repoints the link, and `status` and the menu name the linked profile. `default-link disable` removes the link and moves the folder back. While the link is on, removing the account whose profile the link points at is refused: switch Claude Desktop to another account or run `default-link disable` first. Session mirroring keeps the parked folder in its sync as `default`, so its sessions still reach the other profiles and no record is dropped.

## Caveats

- **Prompt cache.** The first message after a Claude switch misses the prompt cache and costs a full-context read. This is expected.
- **Server-side chats do not move.** Conversations that live on a provider's servers (claude.ai, ChatGPT web history) belong to the account that created them. Local Claude Code projects and Codex sessions stay shared.
- **Never run `/logout`** in Claude Code or `codex logout` on a managed surface. That revokes the login that the vault also holds, and the saved copy stops working. Use `agent-switch switch` or `bind` instead.
- **Terms of service.** Refreshing OAuth logins outside the official clients is an area that Anthropic's policy for third-party use of subscription OAuth addresses. `refresh_inactive` is off by default for that reason: by default agent-switch refreshes a saved login only just before switching to it, and never the active login (the official client owns it). Read the current terms of your plan and decide.
- **Undocumented endpoints.** Usage comes from `api/oauth/usage` (Claude), `backend-api/wham/usage` (ChatGPT) and `v1internal:fetchAvailableModels` (Antigravity, per-model quota mapped to the two windows). If they change, `list` shows the last-known values with their age and auto mode pauses.
- **Claude login size.** The vault splits large logins into parts. Claude Code's own `Claude Code-credentials` item is always written through `/usr/bin/security`, which accepts about 4 KB. The live Claude login with many MCP logins can exceed that; switches then refuse (fail closed) until you remove unused MCP logins.
- **Time Machine and APFS snapshots keep deleted plaintext.** Removing an old `auth.json` or backup does not remove it from earlier backups or local snapshots. Exclude `~/.agent-switch` from Time Machine (`tmutil addexclusion ~/.agent-switch`), and consider logging in to each account once after migration so the old copies are invalid.
- **Stored secrets.** Logins live in the Keychain. Live auth files (`~/.codex/auth.json`, the shallow home's `auth.json`) are mode `0600`. No token appears in command arguments or logs; emails are masked in output.

## Release

A maintainer pushes a stable tag `v<version>` that matches the version in `Cargo.toml`. The `Release` workflow tests, builds the ZIP and DMG, publishes the GitHub release and updates `Casks/agent-switch.rb` in `ZeeMRx0/homebrew-tap` from `packaging/homebrew/agent-switch.rb`. The repository needs a `HOMEBREW_TAP_TOKEN` secret: a fine-grained token with Contents read/write on `ZeeMRx0/homebrew-tap`.

## Migrating a hand-made setup

Use the general `add` sources above, `--dry-run` first. Before deleting any plaintext copy, confirm that each account passes a live check (`agent-switch list` shows usage read "just now" for it) and has been switched to and back once. A matching identity alone is not enough: a spent refresh token still carries a valid `id_token`. Then back up and replace any hard-coded `CODEX_HOME` line in `~/.zshrc` with the `shell-init` line.

## Development

```sh
cargo build --workspace
cargo test --workspace            # real-Keychain tests are ignored by default: cargo test -p agent-switch-core --test real_keychain -- --ignored --test-threads=1
cargo clippy --workspace --all-targets
agent-switch-menubar --print-menu # render the menu as text without a GUI
```

Workspace crates: `core` (vault, adapters, policy, watcher), `cli`, and `menubar`.

## Credits and license

agent-switch is MIT licensed (see `Cargo.toml`). Ported mechanics and ideas, each from an MIT-licensed project:

- [claude-swap](https://github.com/realiti4/claude-swap) by Onur Cetinkol: directory-lock port, Keychain access through `security`, OAuth profile/usage/refresh contracts, auto-switch policy and polling limits.
- [caam / coding_agent_account_manager](https://github.com/Dicklesworthstone/coding_agent_account_manager) by Jeffrey Emanuel: atomic auth-file writes with forced `0600`, and the ChatGPT workspace usage request. Its license is MIT with a rider that grants no rights to OpenAI, Anthropic, their affiliates, or anyone acting for them; the rider travels with any code derived from it, so read `references/Dicklesworthstone_coding_agent_account_manager/LICENSE` before redistributing.
- [codex-switcher (cxs)](https://github.com/mincia1110/codex-switcher) by Min Chul Kim: the shallow `CODEX_HOME` and per-home socket approach.
- [claude-code-account-switcher](https://github.com/Nemo-Illusionist/claude-code-account-switcher) by Nemo-Illusionist: the Claude Desktop per-profile model and the runtime-folder allowlist for cloned profiles.

Also read for design (no code ported): codex-auth-snap, codex-switch, teamclaude, CLIProxyAPI, hoangvu12/claude-switch and Symbioose/claude-account-switcher. Copies of the references sit in the git-ignored `references/` folder with their licenses.
