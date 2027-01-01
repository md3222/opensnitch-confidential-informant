# Gatekeeper — OpenSnitch replacement UI plan

> **Historical planning document.** This file records the original design and
> phase plan; see [`README.md`](README.md) for current behavior. It predates two
> shipped features that are reflected in notes below: the **off-by-default,
> opt-in Automatic decisions** setting for explicitly selected safe classes and
> the **Network** live-sockets page. Where older wording here conflicts with
> current behavior, README and the tests are authoritative.
>
> Update (2026-12-31): the pinned banner, pending queue and **Decide later** were
> replaced by one prompt at a time with **Skip**.
>
> Correction (2026-12-31): the "no timeout" goal below cannot be fully met. `opensnitchd` 1.6.9 puts a
> 120-second deadline on `AskRule` and then applies its `DefaultAction`. Gatekeeper shows that deadline.

Working title: **Gatekeeper** (placeholder). Goal: a consumer-friendly Linux application firewall frontend that replaces the stock OpenSnitch UI while keeping `opensnitchd` as the root firewall/enforcement engine.

## Non-negotiables

- Replace `/usr/bin/opensnitch-ui`; keep `opensnitchd` running and unchanged.
- Default view should make sense to an average, non-technical user.
- Live connection view with process, endpoints, port service + plain-English purpose, async WHOIS/PTR lookup, and privacy mask.
- Click a connection or pending request to create an **instant, explicit** allow/block permission.
- **No countdown, timeout, default decision, or timed automatic decision.** A pending `AskRule` connection stays frozen until the user explicitly clicks Allow/Accept or Deny/Block. Automatic decisions are **off by default and strictly opt-in**: only explicitly enabled safe classes (loopback, curated standard system processes, and/or exact app+destination pairs learned from the user's own Allow once clicks) may receive a one-time Allow with a visible log — never a saved rule and never on a timer.
- When the user returns, show an unmistakable **red exclamation point** indicator until pending decisions are answered: tray icon overlay, taskbar attention, window title/banner, and pending queue.
- Preserve existing rules and daemon config; provide rollback to the stock UI.
- Protect essential connectivity apps and active remote-access sessions during all testing/cutover.

## Architecture decisions (verified against installed OpenSnitch 1.6.9 source)

- The stock UI is a per-user gRPC **server** bound to `unix:///tmp/osui.sock`; `opensnitchd` connects to it as a client and reconnects if the UI restarts.
- The replacement app should implement the five RPCs from `opensnitch.proto.ui_pb2_grpc.UIServicer`:
  - `Ping(PingRequest) -> PingReply(id=request.id)`
  - `Subscribe(ClientConfig) -> ClientConfig`
  - `Notifications(NotificationReply stream) -> Notification stream` (bidi)
  - `AskRule(Connection) -> Rule`
  - `PostAlert(Alert) -> MsgResponse`
- Do **not** reuse stock `UIService`, `PromptDialog`, `Nodes`, or `Rules` classes directly:
  - `UIService._overwrite_nodes_config` silently rewrites daemon `DefaultAction` from UI settings (`default_action=0` currently means deny), overriding the daemon config for the session.
  - `PromptDialog.promptUser` has a timeout thread that applies a default rule automatically when it expires (`default_timeout=99` currently).
  - The stock QLocalServer single-instance lock and in-memory `file::memory:` rule DB are unsuitable.
- Reuse `opensnitch.proto.import_()` message/enum definitions and independent rule-building helpers where practical.
- `Subscribe` must be called before `Notifications`; register the node using `context.peer()` and retain its `ClientConfig` (daemon config JSON, rules, `systemFirewall`). Return a valid deep copy of the config; do not blank it out. If policy needs to be overridden for the user's explicit "Ask me" mode, make that an explicit, visible setting and verify behavior with tests rather than inheriting the stock silent override. Minimum-risk default is pass-through unchanged until verified.
- Daemon owns `/etc/opensnitchd/rules` and its loaded rules are authoritative. On `Subscribe`, existing rules arrive in `ClientConfig.rules`; display those. Existing persistent files include the allow-firefox rule and the deny-krunner rule.
- Rule commands go through the node's `Notifications` stream; wait for matching `NotificationReply` with `code == OK` before updating UI state:
  - Add/edit: `CHANGE_RULE` with a complete `Rule` (unique `name`, `enabled`, `precedence`, `nolog`, `action` allow/deny/reject, `duration`, `created`, and `operator` with `type="simple"`/`operand`/`data`, or populated `operator.list` for list rules).
  - Toggle: `ENABLE_RULE` / `DISABLE_RULE` with the full rule.
  - Delete: `DELETE_RULE` with the stub rule.
  - `AskRule` returns the chosen `Rule` directly; do not also send `CHANGE_RULE` for it.
- Durations to use in UI:
  - `once` for explicit "Allow once"
  - `until restart` for explicit "While app is running / Until restart"
  - `always` for explicit "Always"
  - Never expose timed durations (30s/5m/15m/30m/1h) and never auto-generate a rule on timeout.
- Socket: keep `unix:///tmp/osui.sock` compatible with the daemon; enforce user ownership and `0640` permissions, umask `0027`, verify stale socket before removing, prevent two UIs running.
- Scope honesty: OpenSnitch app rules govern outbound connections. Inbound/listener rules require nftables/system firewall changes; MVP should display inbound connections read-only and label that clearly. Add inbound management later only with admin confirmation and explicit design.

## Pending prompts / AskRule lifecycle

- For every `AskRule`:
  - Allocate a UI token, snapshot the request, create a per-request `threading.Event`, register it in a pending map, signal the GUI thread, and wait on the event with **no timeout**.
  - Use a generous gRPC worker pool so multiple pending prompts, `Notifications`, `Ping`, and `Subscribe` do not starve.
  - Only an explicit click writes the chosen `Rule` and sets the event.
  - If the RPC context is cancelled, remove the prompt and return `None`; do not manufacture a decision.
- No countdown, progress bar, snooze, expiry, default button on timer, or timed automatic allow/deny while the user is away. (The only exception is the explicit off-by-default opt-in safe-class Automatic decisions feature described above; it still never uses a timer and never creates a saved rule.)
- Group repeated requests from the same app/destination ("Firefox has tried 4 times — still waiting"), but keep each frozen RPC accounted for.
- If the app gives up, move it to "No longer waiting"/"Missed requests" without creating or deleting any permission.
- If the UI process dies or restarts, pending gRPC calls are gone; start with an empty queue and never answer stale prompts. Warn clearly if quitting with pending requests.
- Return-to-app indicators:
  - Tray icon with red `!` overlay and tooltip ("1 decision waiting").
  - `QApplication.alert()` for KDE taskbar urgency.
  - Window title/banner: "(!) Gatekeeper — 1 decision waiting".
  - Pinned pending queue at top of Activity with red `!` banner.
  - Persistent/high-priority KDE notification as a pointer; dismissing it makes no decision.
  - Keep app running in tray on minimize/close with a one-time explanation.
- Safety: clearly explain "This connection is paused until you answer. The app may not work until you choose." Highlight remote-access/tether/SSH processes in pending queue, but never auto-approve them.

## User experience (consumer-first)

### Mental model and language

- Three concepts: **Apps**, **Activity**, **Permissions**; firewall is simply **Protection**.
- User-facing mappings:
  - Rule → Permission
  - Outbound/inbound → Sending/Receiving
  - Port/IP/ASN/WHOIS → Connection purpose / Website / Owner / Location (raw details under Details/Advanced)
  - Pending → **Waiting for you** ("paused until you decide"), not "Blocked"
  - Session/permanent → "While app is open" / "Always"
- Never say "timed out", "auto-blocked", "denied by default", "Node", "Operator", "DST". Use "Allow", "Block", "Decide later"; avoid "Deny", "Reject", "Dismiss".

### First run

- Short onboarding: "Apps ask, you decide. If you're away, the connection waits. Nothing is allowed or blocked until you choose."
- Mode choices:
  - **Ask me about new apps** (recommended)
  - **Watch only — never blocks**
- Editable "System essentials" allow group to avoid prompt floods (loopback, DNS/DHCP, time sync, NetworkManager; plus existing imported permissions). Do not silently auto-approve anything; show it for review.
- Option to trust already-installed apps can be offered as an explicit choice, not hidden default.
- Carry-over notice for existing imported permissions.

### Layout (~1200x720, usable at 1024x640 and 1366x768)

- Header: Protection On/Off, search, privacy mask eye/button, overflow → **Advanced mode** / Settings.
- Sidebar: **Activity**, **Network**, **Apps**, **Permissions**, **Settings** (the Network page was added after the original plan as a self-contained Netwatch-style live sockets view).
- **Network** (added post-plan): interface/connection stats, Inbound/Outbound/UDP socket sections, process/endpoint/service/owner columns, filter/search, Pause/Resume/Refresh, privacy mask, read-only detail drawer, and right-click app/destination Block with undo.
- **Activity** (default home):
  - Pending requests pinned at top under red `!` banner ("1 app is waiting for your answer").
  - Live incoming/outgoing connection list (reuse netwatch data): app icon/name, plain destination ("Google — United States"), service/purpose, state, last seen.
  - Rows show allowed/blocked/waiting; expand row for details.
  - Filters: All, Waiting for you, Allowed, Blocked. Search apps, websites, owners, countries.
  - Empty state: "Quiet — no apps online. Last activity: ..."
- **Apps**:
  - App cards with master Internet access toggle Allowed/Blocked/Waiting.
  - Detail drawer: current requests and plain permission sentences ("Firefox can reach the internet — Always").
  - "While app is open" items in a muted group with clock icon; permanent rules marked with pin.
- **Permissions**:
  - Human-readable permission list; enable/disable/delete; undo toast (10s) for deletions.
  - No rule ordering/priorities in simple mode; advanced editor under Advanced mode.
- **Inspector / detail drawer** (click any row):
  - Full local/remote endpoints, port purpose, process path/args/user, WHOIS/ASN/country, PTR/host if available.
  - Scope selector for rule creation:
    - Default: whole app ("Allow Firefox to use the internet").
    - Secondary: "Only this site" (exact host vs domain + subdomains spelled out).
    - More choices: process + destination IP + port/protocol narrower scope.
  - Buttons: **Allow once**, **Always allow**, **Block**; "What is this?" explanation.
  - Blocking from a prompt defaults to permanent but is undoable and clearly labeled; session-only is in expanded options.
- Prompt card (pending AskRule):
  - App icon/name, plain reason if inferred, destination friendly name/owner/country, large **Allow once** / **Always allow** / **Block** buttons, **Decide later** to park.
  - No default autofocus action that could trigger accidentally; keyboard shortcuts A / Shift+A / B with care.
  - Show elapsed "Waiting since ...", never remaining time.
  - "What is this?" reveals technical details on demand.
- **Privacy mask**: hides hostnames, IPs/ports, owners, ASNs, service details, raw process paths/commands, process PIDs/identifiers, history/auto-decision labels, rule operands, and Advanced-mode raw tables plus the read-only daemon config view behind "Hidden destination"/"Hidden details"; suppresses new WHOIS/PTR lookups/cache writes while enabled; PTR/enrichment updates refresh rows normally when unmasked; decisions still usable; never changes permissions. This is display/privacy hygiene, not encryption of OS-level socket/process state. The optional external Netwatch TUI (not bundled) shares the masking model (`m`).
- **Protection off / engine down**: honest "Protection is off — [Restart protection] [Details]"; never claim protection if daemon disconnected.
- **Advanced mode**: raw IP/port/ASN/WHOIS tables, daemon config read-only, regex/rule editor, import/export, history/bandwidth charts, network profiles, inbound rules (later with admin confirmation); raw tables/config masked when privacy mask is on.

### Accessibility / KDE integration

- Follow KDE light/dark palette and fonts; full keyboard nav; focus rings; screen-reader labels.
- Tray left-click opens Activity; right-click Open/Status; desktop shortcut + application menu entry.
- X11 now; account for Wayland limitation: cannot force-on-top windows; rely on tray badge + queue + `QApplication.alert()`. Test both; `QT_QPA_PLATFORM=xcb` only fallback.
- Notifications are pointers, not required action surfaces (OpenSnitch has had KDE notification-button problems).
- One-time close-to-tray explanation.

## Reusable pieces from the companion netwatch TUI

- Live socket parsing (`ss -H -tunap -n` + fallback), process grouping, inbound/outbound classification.
- Port service/purpose tables + `/etc/services` lookup.
- WHOIS async cache (`~/.cache/netwatch/whois.json`, user-only), host classification (loopback/private/link-local/virtual interface), privacy masking.
- Refactor into a shared module (e.g. `netcommon.py`) and keep the TUI working; new GUI imports it.
- Add async reverse DNS/PTR lookup and integrate process path/cmdline/user from `/proc` for inspector.

## Implementation phases

1. **Shortcut quick win** — create a desktop shortcut for the netwatch TUI. (Later create an app shortcut for Gatekeeper.)
2. **Shared core** — extract netwatch helpers into importable module; verify the TUI still works.
3. **Protocol prototype (mock daemon)** — implement gRPC server on a test socket; mock Subscribe/Notifications/Ping/AskRule:
   - no UNIMPLEMENTED RPCs
   - payload passthrough unchanged
   - reply correlation and unique IDs
   - multiple simultaneous indefinite pending prompts; cancellation cleanup; reconnect
   - no timer/default decision logic anywhere
4. **PyQt5 shell + tray** — main window, Activity/Apps/Permissions/Settings, tray icon, red `!` overlays, `QApplication.alert()`, close-to-tray, single-instance lock, socket permissions.
5. **Live dashboard + inspector** — integrate shared netwatch data, async WHOIS/PTR, port purposes, masking, search/filter, detail drawer, no blocking UI calls.
6. **Permissions/rules** — read existing rules from `ClientConfig`; add/edit/toggle/delete through Notifications with OK wait + undo; verify persistence under `/etc/opensnitchd/rules`; build rule scope chooser (whole app / site / exact endpoint).
7. **AskRule + pending queue** — freeze RPC until click; pending queue grouping, "Decide later", no-timeout behavior, red indicators, restart/quit handling; test ignored prompt overnight/long wait.
8. **Cutover** — back up configs/rules/settings; disable stock UI autostart; stop stock UI; launch custom; verify daemon reconnects and config/rules unchanged; add autostart and desktop shortcut; rollback script.
9. **Polish/later** — onboarding system-essentials editor, advanced mode, history (7-30 days), inbound access section, import/export, profiles, traffic charts, packaging, docs.

## Cutover and rollback checklist

- Backup:
  - `/etc/opensnitchd/default-config.json`
  - `/etc/opensnitchd/system-fw.json`
  - `/etc/opensnitchd/rules/`
  - `${XDG_CONFIG_HOME:-~/.config}/opensnitch/settings.conf`
  - `${XDG_CONFIG_HOME:-~/.config}/autostart/opensnitch_ui.desktop` (and a pre-existing `.disabled` entry if present)
- Gatekeeper's generated autostart carries `X-Gatekeeper-Managed=true` so repeated cutovers never treat it as pre-existing; rollback restores only genuine foreign backups and keeps a pre-existing `.disabled` entry disabled.
- Reinstalling after an `XDG_DATA_HOME` change retains all installed path entries and pre-existing backups in the install state so rollback removes every artifact and restores original files. Legacy state cleanup is limited to user data home and never deletes system package icons.
- Do not stop/restart `opensnitchd` or edit nftables/UFW directly.
- Rehearse local start/stop with stock UI disabled, verify socket ownership/mode, daemon reconnect, existing rules visible, no config changes.
- Live rule tests only on harmless targets, never on essential connectivity apps, SSH, or remote-access sessions. Explicitly verify allow, block, delete, persistence, and rollback.
- Rollback: stop custom UI, restore old autostart entry (preserving any pre-existing disabled stock entry as disabled), restore configs/settings when explicitly requested **before** starting the stock UI, start `/usr/bin/opensnitch-ui`, confirm daemon reconnects and existing rules remain. Rules are backed up and hash/inventory-verified but never restored automatically; custom `GATEKEEPER_SOCKET` values are refused because the stock UI binds `unix:///tmp/osui.sock`.
- If daemon is down or UI cannot connect: show honest "Protection is off" and offer restart/details; never imply protection is on.

## Top pitfalls

1. Countdowns/timeouts/default decisions — violates core requirement.
2. Showing a frozen request as already "Blocked".
3. Relying on a transient notification or small tray dot alone — use red `!` + count + text across tray/taskbar/window/queue.
4. Jargon/raw tables in default view; hide behind Details/Advanced.
5. Ambiguous permanence ("Allow" silently forever) or prompt storms from retries.
6. Reusing stock `UIService`/`PromptDialog` and inheriting silent config override/timer.
7. Blocking Qt GUI thread on gRPC or starving worker pool with pending prompts.
8. Partial rule payloads on edit/list operators; not waiting for `NotificationReply OK`.
9. Assuming inbound is governed by OpenSnitch app rules.
10. Killing stock UI without a tested rollback or testing blocks on tether/remote session.

## Agent inputs incorporated

- **UX agent:** frozen "Waiting for your decision" model; red `!` across tray/taskbar/window/title; grouped retries; three-layer progressive disclosure; Apps/Activity/Permissions; "Allow once / Always allow / Block"; "Decide later"; no timed/default auto-actions (later extended with the opt-in safe-class Automatic decisions setting above); plain language.
- **Architecture agent:** fresh gRPC UIServicer; pass-through `ClientConfig`; avoid stock UI's silent `DefaultAction` overwrite; daemon owns rules; exact Notification actions and reply awaiting; no-timeout Event-based AskRule; worker pool sizing; worker/thread bridge; socket permissions; rollback/test strategy.
- **Research agent:** Little Snitch/LuLu/GlassWire/Simplewall/TinyWall patterns; System essentials onboarding to prevent prompt floods; default whole-app scope with optional site/exact scope; "Watch only" mode; avoid stock OpenSnitch UI complexity/timed-deny bug; Wayland/tray/notification caveats; incoming rules need nftables; privacy caching of WHOIS.
