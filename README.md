# OpenSnitch: Confidential Informant Edition

### Gatekeeper — a long-overdue, modern frontend for OpenSnitch.

**OpenSnitch: Confidential Informant Edition** is a consumer-friendly Linux application firewall frontend (built by the app called **Gatekeeper**) that replaces the stock OpenSnitch UI while keeping `opensnitchd` as the root enforcement engine.

![Gatekeeper Activity view](docs/screenshots/activity.png)

> **604 automated tests passing** · Python 3 · PyQt5 · gRPC · OpenSnitch 1.6.9 protocol
> Built to run on KDE/X11 today, with an optional external TUI companion (`netwatch`, not bundled) and staged cutover/rollback tooling in the source repository.

---

## The story

Most Linux firewall prompts are built for network engineers, not people.

A tiny popup appears in the corner: an executable path, an IP address, a port, sometimes an ASN. There is a countdown. If you are making coffee, on a call, or simply not looking, the countdown reaches zero and the computer has already made the decision for you. Maybe it denied the connection and broke your app. Maybe it allowed it and quietly created a rule you never saw. Either way, *you* did not decide.

OpenSnitch's enforcement daemon is excellent. It sits deep in the system, watches connections, and applies rules reliably. The problem is the layer between that engine and a normal human being.

**Gatekeeper is a different front door.**

It keeps `opensnitchd` exactly where it belongs — as the unchanged root firewall engine — and replaces the stock UI with the modern, considered frontend this powerful engine has always deserved:

> **By default: Apps ask. You decide. Gatekeeper never decides for you.**

A pending connection is held while you decide, and Gatekeeper never picks an answer on a timer. **OpenSnitch itself does have a time limit:** `opensnitchd` 1.6.9 waits 120 seconds for an answer, then applies the `DefaultAction` from its own configuration to that one connection. It also asks about only one connection at a time; other unknown connections arriving meanwhile get the same default action without a prompt. Gatekeeper cannot change either limit, so it shows the real time left, says what will happen, and tells you when time ran out. No rule is saved, and the app is asked about again the next time it tries. An optional, off-by-default **Automatic decisions** setting can answer only the safe classes you explicitly enable (loopback, curated standard system processes, and/or pairs you previously allowed once) with a one-time Allow and a visible log — never a saved rule. A red `!` refuses to be missed — in the tray, in the window title, in the window taskbar urgency, and in a high-priority notification pointer. Activity shows one prompt at a time in normal colors; it turns red only for remote-access tools or in the last 30 seconds. Dismissing a notification makes no decision.

And the interface speaks human:

- **Sending** and **Receiving**, not inbound/outbound tables.
- **Allow once**, **Always allow**, **Block**, and **Skip ›** — not Deny/Reject/Dismiss.
- **While app is open** or **Always** — never an arbitrary timed rule.
- "Cloudflare, Inc. — United States" and "HTTPS — encrypted web traffic" — not just an IP and a port.
- Raw endpoints, WHOIS, ASN, PTR, process args and rule operators are still there, one click away under **Details** and **Advanced mode**.

Gatekeeper also does the unglamorous safety work that consumer firewall software usually skips:

- It does **not** reuse the stock OpenSnitch UI's countdown prompt, silent `DefaultAction` rewrite, or in-memory rule database.
- `Subscribe` returns the daemon's `ClientConfig` unchanged — byte-for-byte.
- The daemon owns `/etc/opensnitchd/rules`; Gatekeeper only asks for changes through the daemon's `Notifications` stream and waits for an explicit `OK` reply before updating what it shows.
- Root-owned/system connections without a visible executable are labelled **System process (hidden)** with **Info only** status — read-only, not silently approved or given a rule that cannot work.
- Incoming listeners are labelled as information-only, because app permissions do not govern system firewall rules.
- Protection status is honest: if `opensnitchd` is disconnected, Gatekeeper says **Protection is off**, explains what that means, and offers recovery/details.
- The privacy mask hides destinations, IPs/ports, owners, ASNs, service details, raw process paths/commands, process PIDs/identifiers and history/auto-decision labels behind "Hidden destination"/"Hidden details" across Activity, Network, prompts, details and Advanced mode (including the read-only daemon config view and rule operands). While it is on, new WHOIS/PTR lookup helpers are paused so enrichment does not generate fresh traffic or cache entries; existing permissions and decisions still work, and PTR/enrichment updates refresh rows normally when unmasked. The mask is a display/privacy convenience rather than encryption of on-disk OS state.

The result is a firewall that feels less like a packet inspector and more like a calm assistant: visible enough to be reassuring, quiet until it matters, and never making a choice on your behalf.

### Why not the stock UI?

| Stock OpenSnitch UI | Gatekeeper |
| --- | --- |
| Countdown decides for you when you're busy | Gatekeeper never decides on a timer; OpenSnitch's own 120-second limit is shown openly; optional safe-class auto-allow is off by default and fully logged |
| Spammy, missable prompts | Grouped retries, one prompt at a time, **Skip ›**, red `!` in the tray and title |
| Raw paths/IPs/ports first | Plain-English destinations and permission sentences |
| No live connection or speed view | Live Activity view with per-connection ↑/↓ speeds |
| Silent in-memory `DefaultAction` rewrite and rule DB | Byte-for-byte `Subscribe` passthrough; daemon owns config/rules |
| No privacy mode | Privacy mask hides destinations, commands, PIDs/identifiers, history, Advanced tables/config, and pauses new WHOIS/PTR lookups |
| Engineer-first dialog | Modern palette-aware UI with Details/Advanced one click away |

---

## What it does

- **Activity** — live sending/receiving connections with app identity, crisp app icons plus per-connection destination favicons/service badges, plain-English destinations (async WHOIS + PTR + port purpose), live per-connection **↑/↓ TX/RX speeds**, search/filter, one prompt at a time ("1 of 3 waiting"), and **Waiting for you** and **What got blocked** lists. Gatekeeper's own `whois`/`getent` lookup helpers are auto-enabled through ordinary visible **Always allow** permissions, so enrichment never interrupts you with prompts.
- **What got blocked** — an Activity filter listing blocked connections with the app, site, time and reason: your own permission (with a button that opens it), no answer in time, or never asked because another app was already waiting. OpenSnitch reports that last kind only as running counts, so Gatekeeper works it out from those: when it can't be sure which app or site it was, it says so instead of guessing. Kept in memory only, and hidden by the privacy mask.
- **Quiet mode** — no popups for 1 hour, 2 hours or until you turn it off. The tray still shows how many apps are waiting, and anything you don't answer still gets OpenSnitch's default action. Restarting Gatekeeper always turns popups back on.
- **Permissions that survive updates** — Claude Code installs each version as a separate file named after its version number. Gatekeeper shows its name, and **Always allow** or an always-on **Block** covers future versions in that same install folder. **Allow once** covers only the version that asked.
- **Network (Netwatch-style sockets page)** — a self-contained GUI version of the desktop Netwatch TUI (an optional external companion, not bundled in this repo): interface RX/TX rates and totals, OpenSnitch/view snapshot status, three socket sections (**Inbound**, **Outbound**, **UDP / other**) with process, local/remote endpoints, service, owner/WHOIS and protocol/state columns, filter chips, global search, **Pause/Resume**, **Refresh**, privacy mask support, service notes, and a read-only socket detail drawer. Rows update in place without rebuilding the page. **Right-click any connection row** (here or on Activity) to **Block** the whole app or only that destination (address + port + protocol) with an Undo toast; matching frozen prompts resolve with the same Block decision. Inbound/listening/system rows remain clearly read-only.
- **App & website icons** — Gatekeeper resolves real app icons straight from installed icon themes (Papirus, Breeze, hicolor, pixmaps) even when Qt has no icon theme configured, adds built-ins for common tools (GitHub CLI, OpenCode, Git, curl, …), and overlays real destination favicons read locally from Firefox `favicons.sqlite` / Chromium-family `Favicons` databases. Services without a cached favicon (Google, Cloudflare, GitHub, Fastly, Hetzner, OpenAI, …) get distinct brand/service badges, and unknown destinations get deterministic monogram/globe badges. No network requests are made for icons; the privacy mask swaps every destination badge for a neutral padlock.
- **Built-in themes** — **Follow desktop** (palette-aware light/dark), **Obsidian Neon**, **Midnight Blue**, **Ultraviolet**, **Phosphor Terminal** (monospace HUD), **Amber HUD** and **Arctic Glass**. Switch live from Settings → Appearance; the choice is persisted in Gatekeeper's settings. Themes only change colors/typography — urgent prompts are red in every theme, and permissions are untouched. **Spacing** (compact/comfortable) and **Text** (normal/larger) are separate choices next to the themes.
- **Header telemetry** — a compact live throughput HUD (upload/download rates) and sidebar counters for live links and waiting decisions, hidden gracefully on narrow windows so the 1024×640 layout stays usable.
- **15-minute bypass** — **Bypass for 15 minutes** in the **Protection on** menu (also in the tray menu) lets everything through, then turns protection back on. Quitting or logging out ends it early. If Gatekeeper is force-killed during a bypass, protection stays off until you restore it or OpenSnitch restarts.
- **Honest pending decisions** — `AskRule` waits for your explicit answer until the daemon's own RPC deadline, which is shown as a live countdown with the configured outcome. Repeated retries from the same app/destination are grouped ("Firefox has tried 4 times to connect to …") while every frozen RPC is accounted for. If the app gives up, the request moves to **No longer waiting** without creating or deleting anything.
- **Optional automatic decisions** — off by default under **Settings → Automatic decisions**. When you opt in, Gatekeeper can auto-answer only the classes you choose with a **one-time Allow** (never a saved rule, never a timer): loopback-only connections (127.0.0.0/8, ::1, IPv4-mapped loopback), curated standard system processes (DNS, time sync, network setup, package updates — root-owned, non-writable binaries in system directories only), and optionally exact app + destination pairs learned from your own **Allow once** clicks. Existing **Block** permissions always win; browsers and ordinary apps are never guessed safe. Every auto-allow appears in the Activity strip and Settings log, with **Clear auto log** and **Forget learned** controls; turning auto mode off restores frozen prompts immediately.
- **Prompt** — **Allow once**, **Always allow**, **Block**, **Skip ›** (shows the next request; this one keeps waiting and nothing is decided), expandable scope choices (whole app, exact site, site + subdomains, exact address/port/protocol), session-only blocking, time left, safety copy, and remote-access warnings. No default autofocus action.
- **Red `!` everywhere** — tray icon overlay, tooltip ("1 decision waiting"), window title, `QApplication.alert()` taskbar urgency, and a critical KDE notification pointer. Keep running in the tray when closing the window; quitting with pending requests warns clearly.
- **Apps** — one line per app with Allowed / Blocked / Ask me master controls, live requests, and readable permissions.
- **Blocklists in Settings** — one-click checkboxes for major websites/apps (Google, Meta, Amazon, Microsoft, Apple, TikTok, X, Reddit, Netflix, Discord, Spotify) and common Linux/LAN service ports (CUPS, Avahi/mDNS, NetBIOS, Samba/SMB, UPnP/SSDP, LLMNR, RPC/NFS, SSH, VNC, remote X11). Each tick is an ordinary visible Block permission you can review or remove in Permissions. Port blocks cover outgoing connections; incoming traffic is not controlled by Gatekeeper.
- **Permissions** — human sentences ("Firefox can use the internet — Always", "KRunner is blocked from reaching a hidden destination"), **Always** pinned group and muted **While app is open** group, enable/disable, remove with a 10-second **Undo** toast, scroll position preserved while you work.
- **Inspector** — click any outbound row for friendly destination, owner/location/ASN, PTR, process details, full local/remote endpoints, port purpose, live speed, transferred totals, and rule scope chooser. Search, owners, ASN, WHOIS and raw data are hidden behind Details/Advanced.
- **Live speeds** — per-socket TCP byte counters from `ss -i` sampled in the background and converted into live upload/download rates; listening sockets with no counters show `—` rather than fake zeros.
- **Privacy mask** — hides hostnames, IPs/ports, owners, ASNs, service details, raw process paths/commands, process PIDs/identifiers and history/auto-decision labels behind "Hidden destination"/"Hidden details" across Activity, Network, prompts, details and Advanced mode; the read-only daemon config view and rule operands are hidden too, and new WHOIS/PTR lookups/cache writes pause while masked. Decisions still work and permissions never change; enrichment updates refresh rows normally when unmasked. The optional external Netwatch TUI shares the same masking model (`m`).
- **AI/agent pending signal** — while the UI is running it publishes an atomic, user-only status file (`$XDG_RUNTIME_DIR/gatekeeper/agent-status.json`, falling back to `~/.cache/gatekeeper/agent-status.json`) that says when connections are paused waiting for your approval. `gatekeeper --agent-status --json` reports the state immediately and exits **75** while waiting (not a network failure); `gatekeeper --agent-wait` waits for your decision and exits **0** for allowed/cleared, **3** for denied/rejected, or **75** on timeout. The signal respects the privacy mask and never exposes raw destinations/paths while masked.
- **Honest status & recovery** — Protection on/off, daemon details, socket info, pause/resume with confirmation, and a graphical (`pkexec`, optional) or command-line restart explanation without ever editing daemon config or firewall state.
- **Advanced mode** — raw permissions/connections tables and read-only daemon config, all masked when the privacy mask is on.
- **Cutover & rollback** — backs up configs/rules (recursively, with an inventory)/settings/autostart, hashes them, swaps only the UI process/autostart, verifies `opensnitchd` reconnect and unchanged configs/rules (including added or removed rule files), and can roll back to `/usr/bin/opensnitch-ui` while preserving rules. Rollback restores config/settings before starting the stock UI when `--restore-configs` is passed; rules are never restored automatically. `XDG_CONFIG_HOME` is honored for settings/autostart, Gatekeeper's autostart entry is marked `X-Gatekeeper-Managed=true` so repeated cutovers never back it up as pre-existing, and a pre-existing `opensnitch_ui.desktop.disabled` is preserved instead of being activated on rollback.

### More screenshots

| Apps | Permissions |
| --- | --- |
| ![Apps view](docs/screenshots/apps.png) | ![Permissions view](docs/screenshots/permissions.png) |
| **Settings** | **Network** |
| ![Settings view with themes, Automatic decisions, and block presets](docs/screenshots/settings.png) | ![Network live sockets page](docs/screenshots/network.png) |

All five screenshots were refreshed together from the current offscreen UI on
2026-12-31; see [`docs/screenshots/README.md`](docs/screenshots/README.md) for details.

---

## Requirements

- Linux (developed and tested on Debian 13 / MX Linux with KDE / X11)
- Python 3.11+ with PyQt5 (`python3-pyqt5`); the launchers use `python3 -P` so modules in the current directory cannot shadow Gatekeeper
- `python3-grpcio`, `python3-protobuf`
- OpenSnitch 1.6.9 daemon + protobuf definitions (`opensnitch`, `python3-opensnitch-ui` for `opensnitch.proto`)
- `iproute2` (`ss`) for the live socket/connection view and per-connection speeds
- `whois` for owner lookups
- Optional: `pkexec` enables the protected "restart OpenSnitch" action. Settings always shows a **Restart protection** button; on systemd, clicking it runs `pkexec systemctl restart opensnitch` when `pkexec` is installed and otherwise shows a toast with the manual `sudo systemctl restart opensnitch` command. On non-systemd systems the dialog offers the manual command to copy.
- No system-wide installation is required to run; the app binds `unix:///tmp/osui.sock` or any `unix://` socket passed with `--socket`.
- The companion `netwatch` TUI is an external project and is not bundled in this repository; Gatekeeper's Network page works on its own.

---

## Running

```bash
git clone https://github.com/md3222/opensnitch-confidential-informant.git gatekeeper
cd gatekeeper
./scripts/gatekeeper                 # show the window
./scripts/gatekeeper --background    # start in the tray
```

Optional user-level launcher, application-menu entry, icon and desktop shortcut:

```bash
./scripts/install-local.sh
```

`install-local.sh` records the resolved install paths (including any writable
`XDG_DATA_DIRS` fallback) and hashes in
`~/.local/state/gatekeeper/install-state.json`, and copies any pre-existing
regular files at those destinations into `~/.local/state/gatekeeper/backups/`
before replacing them atomically. If `XDG_DATA_HOME` (or the desktop directory)
changes on a reinstall, previously installed path entries and their backups are
kept in `previous_artifacts` in the state file. `rollback.sh` uses that state to
remove every recorded Gatekeeper artifact and restore the earliest pre-existing
backups; symlink targets are never modified. When no install state exists,
legacy cleanup is limited to user data home artifacts and never removes
desktop entries or package-owned icons from system `XDG_DATA_DIRS`.

Useful flags:

```text
./scripts/gatekeeper --socket unix:///tmp/osui.sock --debug
                     --background --no-whois --interval 1.0 --version
```

The socket is locked down: verified stale sockets only, user ownership enforced, mode `0640`, umask `0027`, advisory single-instance lock, and refusal to touch active or foreign sockets.

---

## Signal to AI agents waiting for approval

When Gatekeeper pauses a connection, the requesting tool only sees a stalled
socket unless it checks Gatekeeper's local signal. While the GUI is running it
maintains an atomic `0600` JSON file at
`$XDG_RUNTIME_DIR/gatekeeper/agent-status.json` (or
`~/.cache/gatekeeper/agent-status.json` when no runtime directory exists) — and
exposes the same data through the headless CLI:

```bash
gatekeeper --agent-status --json     # immediate state; exit 75 while waiting
gatekeeper --agent-wait --json       # wait until approved/cleared; exit 0/3/75
gatekeeper --agent-wait --timeout 120 --poll 0.25
```

Exit codes: **0** no pending request (or allowed/cleared), **75** still waiting
for the user's approval (the standard "temporarily unable, retry later"
signal — the request is *not* a failure), **3** the user denied/rejected it,
and **2** invalid CLI usage. JSON includes `waiting_for_approval`,
`pending_count`, per-request `app`, `destination`, `port`, `protocol`,
`summary`, and `recent_decisions`/`last_decision`. When the privacy mask is
enabled, the signal reports `Hidden app` / `Hidden destination` and omits raw
paths, hostnames and IPs. If Gatekeeper is not running, status reports
`not_running` with exit 0. Agent instructions on this machine can tell tools to
run `gatekeeper --agent-status --json` (or `--agent-wait`) whenever a network
operation appears to hang instead of treating it as a failed request.

---

## Testing and mock daemon

```bash
cd gatekeeper
./scripts/test.sh -v
```

The wrapper sets `PYTHONPATH` to the repository root, `QT_QPA_PLATFORM=offscreen` and `PYTHONDONTWRITEBYTECODE=1` before running `/usr/bin/python3 -P -m unittest discover -s tests` (the pinned `-P` interpreter plus a Python 3.11+ version check matches the launchers).

Current suite: **604 tests**, covering:

- launcher/install/cutover/rollback shell scripts, hermetic temp HOME/XDG/fake-sudo/fake-daemon and fake-stock-UI tests (`test_scripts`)
- shared netwatch parsing/grouping/WHOIS/PTR/`/proc` helpers (`test_netcommon`); queued lookup mask cancellation, cache flush/worker isolation, parser hardening and trusted helper checks (`test_netwatch_fixes`); its optional external `netwatch.py` TUI smoke test skips when a sibling checkout is not present at `../netwatch.py` because the TUI is not bundled here
- automatic allow policy: loopback detection, standard-process trust/argv checks, explicit-block precedence, remote-access exclusions, exact learning keys (`test_autopolicy`); controller-side auto decisions, strict settings, peer-scoped learning and lookup helper trust (`test_auto_controller`); real-service fail-closed/stale-token/deferred-audit cases (`test_auto_security`)
- CLI interval validation, Qt argument handling, already-running/startup messages (`test_application_cli`); agent status file, masking and `--agent-status`/`--agent-wait` exit behaviour (`test_agent_signal`)
- MainWindow responsive/theme/bypass/palette-signal lifecycle regression fixes (`test_main_window_fixes`)
- UI audit regressions: masked tooltips/search/dialogs/config/PTR updates, Network/Activity selection and row refresh, Permissions/Apps/Settings edge cases, and keyboard accessibility (`test_gui_audit`); privacy-mask/drawer/search/enrichment/theme-favicon hook regressions (`test_gui_security`)
- rule construction, validation, plain-English descriptions and matching (`test_rules`); regex/PSL/IPv6/reservation/guard/resolved-token/mock-daemon regressions (`test_daemon_fixes`)
- real gRPC server over temporary Unix sockets: all five RPCs, byte-for-byte `Subscribe` passthrough, reply correlation, OK-only state updates, frozen `AskRule`, cancellation/missed requests, reconnect/resync, socket security (`test_protocol`)
- GUI support modules, built-in themes, palette-aware theme and previews (`test_gui_support`, `test_themes`)
- local favicon databases (Firefox/Chromium, modern/legacy/widthless schemas), provider/service badges, privacy-masked badges, app icon theme lookup and absolute desktop icons (`test_favicons`)
- offscreen GUI integration: pending groups, explicit decisions/undo, filters, scope selector, privacy mask, permission toggle/remove/undo, apps master controls, protection pause/restore, live speed rows, scroll preservation, in-place pending/Apps row updates without flicker, Network page sections/stats/filter/search/pause/mask/detail and right-click Block app/destination/pending resolution, theme picker persistence/live apply, header/sidebar telemetry, auto-allow/learning persistence and privacy-masked auto logs, hidden system processes read-only (`test_gui`)
- one-at-a-time prompt, Skip, double-click pause, block history, Claude Code versions, protection menu, quiet mode and size choices (`test_calm_ui`); answer deadline and 15-minute bypass (`test_time_limits`)
- review regressions: early cancellation races, destination-list rules, masked details/Advanced mode, canonical app target selection, speed parsing/rates (`test_regressions`)
- interpreter app identity, PTR/hostname separation and reciprocal loopback dedupe (`test_appident`)
- rule resolution aligned with OpenSnitch, matcher dispatch, domain suffix hardening, pending/live matching and duplicate presets (`test_core_fixes`)
- notification lifecycle, debounced/coalesced popups, replace-in-place updates, stale/summary clicks, tray fallback and bypass ordering/state (`test_notifications`)

Manual GUI testing without touching the real firewall:

```bash
./scripts/gatekeeper --socket unix:///tmp/gk-test.sock --debug &
python3 tools/mock_daemon.py --socket unix:///tmp/gk-test.sock --ping-every 5 --ask-every 10

# Interactive mock daemon commands (stdin):
#   ask firefox example.com
#   ask firefox 1.2.3.4 443 tcp
#   ping | alert test | rules | notifications | state
#   disconnect | reconnect | quit
```

`tools/mock_daemon.py` implements the daemon side of `Subscribe`/`Notifications`/`Ping`/`AskRule`/`PostAlert` with an in-memory rule store. Its default socket is `/tmp/gk-test.sock` and it never touches `/tmp/osui.sock`.

---

## Cutover and rollback

Gatekeeper ships with scripts in the source repository to replace the stock UI safely. (The Debian package installs the app/launcher, not these helper scripts; run them from the source checkout.)

```bash
# 1. Back up /etc/opensnitchd config + rules (recursive inventory + hashes)
#    + settings + autostart, stop only the stock UI, install Gatekeeper
#    autostart, start Gatekeeper in the tray, verify socket perms, daemon
#    reconnect, and that config/rules hashes and the file list are unchanged.
./scripts/backup-cutover.sh

# 2. Roll back to stock /usr/bin/opensnitch-ui (existing rules preserved):
./scripts/rollback.sh --backup-dir ~/gatekeeper-backup-YYYYmmdd-HHMMSS
# optional: --restore-configs restores default-config.json/system-fw.json and
# settings.conf BEFORE the stock UI starts; rules are never restored automatically.
```

Notes:

- `GATEKEEPER_SOCKET` defaults to `unix:///tmp/osui.sock`. `backup-cutover.sh` passes `--socket` explicitly to Gatekeeper and warns if you choose a custom socket; `rollback.sh` refuses a custom socket because the stock `/usr/bin/opensnitch-ui` always binds the default socket.
- Rules in the backup are kept for manual recovery and hash/inventory verification. `--restore-configs` intentionally does **not** overwrite `/etc/opensnitchd/rules`, so permissions created since the cutover are preserved; restore rules manually only if you intend to discard those changes.
- If a cutover fails after stopping the stock UI, the recovery line printed by the script points at `rollback.sh --backup-dir <backup>`; the backup manifest is `SHA256SUMS` inside the backup directory.
- Both scripts honor `XDG_CONFIG_HOME` (default `~/.config`) for `opensnitch/settings.conf` and the stock/Gatekeeper autostart entries. Empty `--backup-dir=` values are rejected.
- Gatekeeper's generated autostart entry is marked `X-Gatekeeper-Managed=true` (older generated templates are also recognized). Repeated cutovers never back up Gatekeeper's own entry as `gatekeeper.desktop.pre-existing`; the earliest genuine foreign backup is carried forward. Rollback removes Gatekeeper's autostart entry when there was no genuine pre-existing file.
- A pre-existing `opensnitch_ui.desktop.disabled` is backed up and left untouched during cutover, and rollback restores it as disabled instead of activating it (including rollback without `--backup-dir`). If both active and disabled stock entries existed, both are preserved, and repeated cutovers carry the active stock backup forward so rolling back with a later backup still restores both.

Safety boundaries:

- Never stops or restarts `opensnitchd`.
- Never edits nftables/UFW directly or changes daemon config/rules.
- Only matches the exact stock UI or Gatekeeper process command lines.
- Keeps backups of OpenSnitch config/rules/settings/autostart, including a recursive rules inventory and SHA-256 manifest.
- Reminds you to test live rule changes only on harmless destinations — not on active remote-access sessions or apps you rely on for connectivity.

---

## Architecture

```
gatekeeper/
  proto_bridge.py     OpenSnitch protobuf import + protocol constants
  autopolicy.py       opt-in safe-class auto-allow policy + learning keys
  rules.py            explicit rule builder, plain-English summaries, matching
  daemon_server.py    5-RPC UIServicer, socket/lock lifecycle, pending queue
  agent_signal.py     atomic AI/agent pending-approval status file + CLI exit codes
  blocklog.py         in-memory history of blocked connections
  netcommon.py        shared netwatch helpers (sockets, WHOIS, PTR, /proc, ss -i)
  gui/
    application.py    entry point / signal + socket lifecycle
    controller.py     Qt bridge between gRPC daemon events and netwatch snapshots
    netwatch_model.py background sampler, per-connection speed calc, destinations
    widgets.py        pending cards, network socket rows/detail, connection rows, inspector, permission rows
    pages.py          Activity / Network / Apps / Permissions / Settings
    main_window.py    header, sidebar, tray, red ! indicators, notifications
    appinfo.py        .desktop app names/icons with fallbacks
    iconfiles.py      freedesktop icon-theme/pixmap file lookup
    favicons.py       local browser favicons + service/provider badges
    icons.py          QPainter-drawn shield, red ! and nav icons
    theme.py          palette-aware QSS + 6 built-in themes + previews
scripts/
  gatekeeper, gatekeeper.desktop, install-local.sh, test.sh
  backup-cutover.sh, rollback.sh
tools/mock_daemon.py
packaging/
  gatekeeper          # system launcher for packaged installs
assets/
  gatekeeper.png      # 256px app icon
debian/               # opensnitch-ui-gatekeeper Debian packaging
tests/
docs/
  LAUNCH.md
  screenshots/        # refreshed 2026-12-31; see docs/screenshots/README.md
```

The core never imports the stock `UIService`, `PromptDialog`, `Nodes` or `Rules` classes — the countdown prompt, silent `DefaultAction` rewrite and in-memory rule DB are deliberately left behind. Only the `opensnitch.proto` message/enum definitions are reused.

---

## Roadmap

Phase 9 polish ideas from [`PLAN.md`](PLAN.md):

- Explicit onboarding with editable "System essentials" allow list
- Watch-only mode with an explicit, visible daemon policy design (never silent)
- History/bandwidth views, traffic charts, network profiles
- Import/export and a full advanced rule editor
- Inbound/listener management only with explicit admin confirmation and firewall design
- Flatpak/AUR packaging, Debian `.deb` polish, and Wayland tray validation

---

## Launch story

A longer narrative write-up for a public launch is in [`docs/LAUNCH.md`](docs/LAUNCH.md).

---

## License

GPL-3.0-or-later, matching the OpenSnitch ecosystem. See [LICENSE](LICENSE).
