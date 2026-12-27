# OpenSnitch: Confidential Informant Edition

### Gatekeeper — a long-overdue, modern frontend for OpenSnitch.

**OpenSnitch: Confidential Informant Edition** is a consumer-friendly Linux application firewall frontend (built by the app called **Gatekeeper**) that replaces the stock OpenSnitch UI while keeping `opensnitchd` as the root enforcement engine.

![Gatekeeper Activity view](docs/screenshots/activity.png)

> **251 automated tests passing** · Python 3 · PyQt5 · gRPC · OpenSnitch 1.6.9 protocol
> Built to run on KDE/X11 today, with a TUI companion (`netwatch`) and staged cutover/rollback tooling.

---

## The story

Most Linux firewall prompts are built for network engineers, not people.

A tiny popup appears in the corner: an executable path, an IP address, a port, sometimes an ASN. There is a countdown. If you are making coffee, on a call, or simply not looking, the countdown reaches zero and the computer has already made the decision for you. Maybe it denied the connection and broke your app. Maybe it allowed it and quietly created a rule you never saw. Either way, *you* did not decide.

OpenSnitch's enforcement daemon is excellent. It sits deep in the system, watches connections, and applies rules reliably. The problem is the layer between that engine and a normal human being.

**Gatekeeper is a different front door.**

It keeps `opensnitchd` exactly where it belongs — as the unchanged root firewall engine — and replaces the stock UI with the modern, considered frontend this powerful engine has always deserved:

> **By default: Apps ask. You decide. No countdown. No default.**

A pending connection is not "blocked". It is not "timed out". It is **paused until you answer**. There is no countdown, no progress bar, no default button on a timer, and no timer-driven automatic decision while you are away. An optional, off-by-default **Automatic decisions** setting can answer only the safe classes you explicitly enable (loopback, curated standard system processes, and/or pairs you previously allowed once) with a one-time Allow and a visible log — never a saved rule. A red `!` refuses to be missed — in the tray, in the window title, in a pinned banner at the top of Activity, in the window taskbar urgency, and in a high-priority notification pointer. Dismissing a notification makes no decision.

And the interface speaks human:

- **Sending** and **Receiving**, not inbound/outbound tables.
- **Allow once**, **Always allow**, **Block**, and **Decide later** — not Deny/Reject/Dismiss.
- **While app is open** or **Always** — never an arbitrary timed rule.
- "Cloudflare, Inc. — United States" and "HTTPS — encrypted web traffic" — not just an IP and a port.
- Raw endpoints, WHOIS, ASN, PTR, process args and rule operators are still there, one click away under **Details** and **Advanced mode**.

Gatekeeper also does the unglamorous safety work that consumer firewall software usually skips:

- It does **not** reuse the stock OpenSnitch UI's countdown prompt, silent `DefaultAction` rewrite, or in-memory rule database.
- `Subscribe` returns the daemon's `ClientConfig` unchanged — byte-for-byte.
- The daemon owns `/etc/opensnitchd/rules`; Gatekeeper only asks for changes through the daemon's `Notifications` stream and waits for an explicit `OK` reply before updating what it shows.
- Root-owned/system connections are shown honestly as read-only, not silently approved or given a rule that cannot work.
- Incoming listeners are labelled as information-only, because app permissions do not govern system firewall rules.
- Protection status is honest: if `opensnitchd` is disconnected, Gatekeeper says **Protection is off**, explains what that means, and offers recovery/details.
- The privacy mask hides destinations, owners, addresses, commands and history labels behind "Hidden destination" without changing permissions or disabling decisions.

The result is a firewall that feels less like a packet inspector and more like a calm assistant: visible enough to be reassuring, quiet until it matters, and never making a choice on your behalf.

### Why not the stock UI?

| Stock OpenSnitch UI | Gatekeeper |
| --- | --- |
| Countdown decides for you when you're busy | Frozen decisions, no timer/default, explicit choices only; optional safe-class auto-allow is off by default and fully logged |
| Spammy, missable prompts | Grouped retries, pinned queue, **Decide later**, red `!` everywhere |
| Raw paths/IPs/ports first | Plain-English destinations and permission sentences |
| No live connection or speed view | Live Activity view with per-connection ↑/↓ speeds |
| Silent in-memory `DefaultAction` rewrite and rule DB | Byte-for-byte `Subscribe` passthrough; daemon owns config/rules |
| No privacy mode | Privacy mask hides destinations and history labels |
| Engineer-first dialog | Modern palette-aware UI with Details/Advanced one click away |

---

## What it does

- **Activity** — live sending/receiving connections with app identity, crisp app icons plus per-connection destination favicons/service badges, plain-English destinations (async WHOIS + PTR + port purpose), live per-connection **↑/↓ TX/RX speeds**, search/filter, and a pinned **Waiting for you** queue. Gatekeeper's own `whois`/`getent` lookup helpers are auto-enabled through ordinary visible **Always allow** permissions, so enrichment never interrupts you with prompts.
- **Network (Netwatch-style sockets page)** — a clean GUI version of the desktop Netwatch TUI: interface RX/TX rates and totals, OpenSnitch/view snapshot status, three socket sections (**Inbound**, **Outbound**, **UDP / other**) with process, local/remote endpoints, service, owner/WHOIS and protocol/state columns, filter chips, global search, **Pause/Resume**, **Refresh**, privacy mask support, service notes, and a read-only socket detail drawer. Rows update in place without rebuilding the page. **Right-click any connection row** (here or on Activity) to **Block** the whole app or only that destination (address + port + protocol) with an Undo toast; matching frozen prompts resolve with the same Block decision. Inbound/listening/system rows remain clearly read-only.
- **App & website icons** — Gatekeeper resolves real app icons straight from installed icon themes (Papirus, Breeze, hicolor, pixmaps) even when Qt has no icon theme configured, adds built-ins for common tools (GitHub CLI, OpenCode, Git, curl, …), and overlays real destination favicons read locally from Firefox `favicons.sqlite` / Chromium-family `Favicons` databases. Services without a cached favicon (Google, Cloudflare, GitHub, Fastly, Hetzner, OpenAI, …) get distinct brand/service badges, and unknown destinations get deterministic monogram/globe badges. No network requests are made for icons; the privacy mask swaps every destination badge for a neutral padlock.
- **Built-in themes** — **Follow desktop** (palette-aware light/dark), **Obsidian Neon**, **Midnight Blue**, **Ultraviolet**, **Phosphor Terminal** (monospace HUD), **Amber HUD** and **Arctic Glass**. Switch live from Settings → Appearance; the choice is persisted in Gatekeeper's settings. Themes only change colors/typography — pending decisions always stay unmistakably red, and permissions are untouched.
- **Header telemetry** — a compact live throughput HUD (upload/download rates) and sidebar counters for live links and waiting decisions, hidden gracefully on narrow windows so the 1024×640 layout stays usable.
- **Frozen pending decisions** — `AskRule` waits on a `threading.Event` with **no timeout**. Repeated retries from the same app/destination are grouped ("Firefox has tried 4 times — still waiting") while every frozen RPC is accounted for. If the app gives up, the request moves to **No longer waiting** without creating or deleting anything.
- **Optional automatic decisions** — off by default under **Settings → Automatic decisions**. When you opt in, Gatekeeper can auto-answer only the classes you choose with a **one-time Allow** (never a saved rule, never a timer): loopback-only connections (127.0.0.0/8, ::1, IPv4-mapped loopback), curated standard system processes (DNS, time sync, network setup, package updates — root-owned, non-writable binaries in system directories only), and optionally exact app + destination pairs learned from your own **Allow once** clicks. Existing **Block** permissions always win; browsers and ordinary apps are never guessed safe. Every auto-allow appears in the Activity strip and Settings log, with **Clear auto log** and **Forget learned** controls; turning auto mode off restores frozen prompts immediately.
- **Prompt cards** — **Allow once**, **Always allow**, **Block**, **Decide later** (parks the request collapsed, never hides it), expandable scope choices (whole app, exact site, site + subdomains, exact address/port/protocol), session-only blocking, elapsed wait time, safety copy, and remote-access warnings. No default autofocus action.
- **Red `!` everywhere** — tray icon overlay, tooltip ("1 decision waiting"), window title, Activity banner/queue, `QApplication.alert()` taskbar urgency, and a critical KDE notification pointer. Keep running in the tray when closing the window; quitting with pending requests warns clearly.
- **Apps** — app cards with Allowed / Blocked / Ask me master controls, live requests, and readable permissions.
- **Blocklists in Settings** — one-click checkboxes for major websites/apps (Google, Meta, Amazon, Microsoft, Apple, TikTok, X, Reddit, Netflix, Discord, Spotify) and common Linux/LAN service ports (CUPS, Avahi/mDNS, NetBIOS, Samba/SMB, UPnP/SSDP, LLMNR, RPC/NFS, SSH, VNC, remote X11). Each tick is an ordinary visible Block permission you can review or remove in Permissions. Port blocks cover outgoing connections; incoming traffic is not controlled by Gatekeeper.
- **Permissions** — human sentences ("Firefox can use the internet — Always", "KRunner is blocked from reaching a hidden destination"), **Always** pinned group and muted **While app is open** group, enable/disable, remove with a 10-second **Undo** toast, scroll position preserved while you work.
- **Inspector** — click any outbound row for friendly destination, owner/location/ASN, PTR, process details, full local/remote endpoints, port purpose, live speed, transferred totals, and rule scope chooser. Search, owners, ASN, WHOIS and raw data are hidden behind Details/Advanced.
- **Live speeds** — per-socket TCP byte counters from `ss -i` sampled in the background and converted into live upload/download rates; listening sockets with no counters show `—` rather than fake zeros.
- **Privacy mask** — hides hostnames, IPs, owners, ASNs, service details, commands and history labels behind "Hidden destination"/"Hidden details"; decisions still work and permissions never change. The Netwatch TUI shares the same masking model (`m`).
- **Honest status & recovery** — Protection on/off, daemon details, socket info, pause/resume with confirmation, and a graphical or command-line restart explanation without ever editing daemon config or firewall state.
- **Advanced mode** — raw permissions/connections tables, daemon config read-only, masked when privacy mask is on.
- **Cutover & rollback** — backs up configs/rules/settings, hashes them, swaps only the UI process/autostart, verifies `opensnitchd` reconnect and unchanged configs, and can roll back to `/usr/bin/opensnitch-ui` while preserving rules.

### More screenshots

| Apps | Permissions |
| --- | --- |
| ![Apps view](docs/screenshots/apps.png) | ![Permissions view](docs/screenshots/permissions.png) |
| **Settings** | **Network** |
| ![Settings view with Linux service port blocks](docs/screenshots/settings.png) | ![Network live sockets page](docs/screenshots/network.png) |

---

## Requirements

- Linux (developed and tested on Debian 13 / MX Linux with KDE / X11)
- Python 3.11+ with PyQt5 (`python3-pyqt5`); the launchers use `python3 -P` so modules in the current directory cannot shadow Gatekeeper
- `python3-grpcio`, `python3-protobuf`
- OpenSnitch 1.6.9 daemon + protobuf definitions (`opensnitch`, `python3-opensnitch-ui` for `opensnitch.proto`)
- `whois` for owner lookups
- No system-wide installation is required to run; the app binds `unix:///tmp/osui.sock` or any `unix://` socket passed with `--socket`.

---

## Running

```bash
git clone https://github.com/md3222/opensnitch-confidential-informant.git
cd gatekeeper
./scripts/gatekeeper                 # show the window
./scripts/gatekeeper --background    # start in the tray
```

Optional user-level launcher, application-menu entry, icon and desktop shortcut:

```bash
./scripts/install-local.sh
```

Useful flags:

```text
./scripts/gatekeeper --socket unix:///tmp/osui.sock --debug
                     --background --no-whois --interval 1.0 --version
```

The socket is locked down: verified stale sockets only, user ownership enforced, mode `0640`, umask `0027`, advisory single-instance lock, and refusal to touch active or foreign sockets.

---

## Testing and mock daemon

```bash
cd gatekeeper
./scripts/test.sh -v
```

The wrapper sets `PYTHONPATH` to the repository root, `QT_QPA_PLATFORM=offscreen` and `PYTHONDONTWRITEBYTECODE=1` before running `python3 -m unittest discover -s tests`.

Current suite: **251 tests**, covering:

- shared netwatch parsing/grouping/WHOIS/PTR/`/proc` helpers (`test_netcommon`)
- automatic allow policy: loopback detection, standard-process trust checks, explicit-block precedence, exact learning keys (`test_autopolicy`)
- rule construction, validation, plain-English descriptions and matching (`test_rules`)
- real gRPC server over temporary Unix sockets: all five RPCs, byte-for-byte `Subscribe` passthrough, reply correlation, OK-only state updates, frozen `AskRule`, cancellation/missed requests, reconnect/resync, socket security (`test_protocol`)
- GUI support modules, built-in themes, palette-aware theme and previews (`test_gui_support`, `test_themes`)
- local favicon databases (Firefox/Chromium), provider/service badges, privacy-masked badges, app icon theme lookup and absolute desktop icons (`test_favicons`)
- offscreen GUI integration: pending groups, explicit decisions/undo, filters, scope selector, privacy mask, permission toggle/remove/undo, apps master controls, protection pause/restore, live speed rows, scroll preservation, in-place pending/Apps row updates without flicker, Network page sections/stats/filter/search/pause/mask/detail and right-click Block app/destination/pending resolution, theme picker persistence/live apply, header/sidebar telemetry, auto-allow/learning persistence and privacy-masked auto logs, hidden system processes read-only (`test_gui`)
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

Gatekeeper ships with scripts to replace the stock UI safely:

```bash
# 1. Back up /etc/opensnitchd config + rules + settings + autostart,
#    hash them, stop only the stock UI, install Gatekeeper autostart,
#    start Gatekeeper in the tray, verify socket perms, daemon reconnect,
#    and that config/rules hashes are unchanged.
./scripts/backup-cutover.sh

# 2. Roll back to stock /usr/bin/opensnitch-ui (existing rules preserved):
./scripts/rollback.sh --backup-dir ~/gatekeeper-backup-YYYYmmdd-HHMMSS
# optional: --restore-configs restores default-config.json/system-fw.json/settings.conf
```

Safety boundaries:

- Never stops or restarts `opensnitchd`.
- Never edits nftables/UFW directly or changes daemon config/rules.
- Only matches the exact stock UI or Gatekeeper process command lines.
- Keeps backups of OpenSnitch config/rules/settings/autostart.
- Reminds you to test live rule changes only on harmless destinations — not on active remote-access sessions or apps you rely on for connectivity.

---

## Architecture

```
gatekeeper/
  proto_bridge.py     OpenSnitch protobuf import + protocol constants
  autopolicy.py       opt-in safe-class auto-allow policy + learning keys
  rules.py            explicit rule builder, plain-English summaries, matching
  daemon_server.py    5-RPC UIServicer, socket/lock lifecycle, pending queue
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
  gatekeeper, gatekeeper.desktop, install-local.sh
  backup-cutover.sh, rollback.sh, test.sh
tools/mock_daemon.py
packaging/
  gatekeeper          # system launcher for packaged installs
assets/
  gatekeeper.png      # 256px app icon
debian/               # opensnitch-ui-gatekeeper Debian packaging
tests/
docs/
  LAUNCH.md
  screenshots/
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
