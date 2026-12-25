# OpenSnitch: Confidential Informant Edition — v0.1.0

### Gatekeeper — a long-overdue, modern frontend for OpenSnitch.

![Gatekeeper Activity view](screenshots/activity.png)

## The prompt that decides for you

A small dialog appears in the corner. An app wants to reach the internet. It shows a path, an IP, a port, and a countdown bar. You're busy, so you don't answer. The bar runs out and the software decides for you — maybe breaking your app, maybe quietly creating a rule you never saw.

OpenSnitch's enforcement daemon is excellent. The stock desktop prompt is built for network engineers, not people.

**Gatekeeper replaces just the frontend** — `opensnitchd` stays exactly where it is, untouched, as the root enforcement engine. No firewall rules, daemon config, or existing permissions are edited behind your back.

The whole idea is simple: OpenSnitch's enforcement engine is excellent; its desktop frontend has been overdue for a modern implementation for years.

> **By default: Apps ask. You decide. No countdown. No default.**

## Where the old frontend falls short — and what Gatekeeper does instead

| The stock OpenSnitch UI | Gatekeeper |
| --- | --- |
| Countdown bar silently applies a default decision when time runs out. | A pending request is **frozen indefinitely** until you explicitly click **Allow once**, **Always allow**, **Block**, or **Decide later**. No timer, no default, no timed auto-decision. Optional off-by-default **Automatic decisions** can answer only explicitly selected safe classes (loopback / curated standard processes / learned Allow once pairs) with a one-time Allow and a visible log — never a saved rule. |
| Retrying apps spam prompts; a missed prompt is gone forever. | Retries are grouped, the queue stays pinned, and **Decide later** parks a request without hiding it. A red `!` appears in the tray, title, taskbar, banner, and queue. |
| Raw executable paths, IPs, ports, and ASNs are the primary interface. | Plain language first — *"Cloudflare, Inc. — United States"*, *"HTTPS — encrypted web traffic"* — with raw endpoints, WHOIS, PTR, and process args one click away under **Details** / **Advanced mode**. |
| No live picture of what is connecting or how much traffic is moving. | A live **Activity** view with per-connection **↑/↓ upload and download speeds**, transferred totals, search/filter, and an inspector. |
| Rule choices are opaque prompt buttons/operators. | Pick a human scope: whole app, exact site, site + subdomains, or exact address/port/protocol; **Always** vs **While app is open**; readable permission sentences, enable/disable, remove with **Undo**. |
| Stock UI silently rewrites daemon `DefaultAction` in memory and keeps its own in-memory rule DB. | `Subscribe` returns the daemon's `ClientConfig` byte-for-byte. The daemon owns config and rules; Gatekeeper only sends `Notifications` and waits for an explicit `OK` before showing a change. |
| Nothing protects destinations while screen-sharing. | **Privacy mask** hides destinations, IPs, owners, commands, and history labels without changing permissions or breaking decisions. |
| Protection state can be misleading when the daemon is disconnected. | Honest status: **Protection is off** with an explanation and recovery options — Gatekeeper never claims protection is on while disconnected. |
| Root-owned and system connections are confusing or look actionable. | Shown as **System process (hidden)** / **Info only** — visible and measurable, with no allow/block buttons that could not create a real app rule. |
| Engineer-first dialog and rule management. | A modern, palette-aware interface with **Apps**, **Permissions**, **Inspector**, and **Advanced mode**, following light/dark desktop themes. |
| Replacing the UI by hand is risky. | Staged **cutover and rollback** scripts, a mock daemon for safe testing, and an automated test suite; `opensnitchd` and existing rules are never edited directly. |

## What makes it different

**No countdown. Ever.** A pending request is frozen until you click **Allow once**, **Always allow**, **Block**, or **Decide later**. There is no timer, no default, and no timed automatic decision while you're away. **Decide later** only parks the request in a pinned queue — it never hides it. If an app retries, retries are grouped; if the app gives up, the request moves to *No longer waiting* without changing any rule.

**Optional automation you control.** Automatic decisions are **off by default**. If you turn them on in **Settings → Automatic decisions**, Gatekeeper can answer only the safe classes you pick — loopback-only connections, a curated list of root-owned standard system processes (DNS, time sync, network setup, package updates), and/or exact app + destination pairs it learned from your own **Allow once** clicks — with a one-time Allow. Existing Block permissions always win, no saved rules are created, and every auto-allow is listed in Activity and Settings with controls to clear the log or forget learned pairs.

**A red `!` you can't miss.** Tray icon, window title, taskbar urgency, pinned banner, and pending queue all show it. Dismissing a notification makes no decision.

**Plain language, with raw details one click away.** *Sending* and *Receiving* instead of inbound/outbound tables. *"Cloudflare, Inc. — United States"* and *"HTTPS — encrypted web traffic"* instead of just an IP and port. Rules read like sentences, with an **Always** group and a **While app is open** group. The technical view is still under **Details** and **Advanced mode**.

**Live per-connection speeds.** Every active connection shows real ↑/↓ upload and download rates, plus totals in the inspector. Idle connections show `0 b/s`; sockets with no counters show `—` instead of a fake number.

**Honest about limits.** Root-owned and system connections are shown as **System process (hidden)** with **Info only** — visible and measurable, but without allow/block buttons that couldn't work. Incoming listeners are informational. If `opensnitchd` disconnects, the app says **Protection is off** instead of showing a comforting green shield.

**Privacy mask.** Hides destinations, IPs, owners, commands, and history labels behind *"Hidden destination"* — without changing permissions or blocking decisions.

**Safe cutover and rollback.** Scripts back up configs and rules, swap only the UI process, verify the daemon reconnects with rules untouched, and can restore the stock UI. `opensnitchd` is never stopped or restarted.

| Apps | Permissions |
| --- | --- |
| ![Apps view](screenshots/apps.png) | ![Permissions view](screenshots/permissions.png) |

## Try it without touching your firewall

Gatekeeper includes a mock daemon on a separate socket, so you can explore it with no root and no effect on your real setup:

```bash
git clone https://github.com/md3222/opensnitch-confidential-informant.git
cd gatekeeper

./scripts/gatekeeper --socket unix:///tmp/gk-test.sock --debug &
python3 tools/mock_daemon.py --socket unix:///tmp/gk-test.sock --ping-every 5
```

Then try asking for a connection in the mock daemon:

```text
ask firefox example.com
```

## Where it's going

v0.1.0 is the first public release: the full replacement UI, frozen decisions, live speeds, privacy mask, plain-language rules, and safe cutover/rollback. Next up are onboarding with a user-editable essentials list, watch-only mode, history and bandwidth views, Flatpak/AUR packaging and Debian `.deb` polish, and Wayland tray validation.

A security decision only means something when a person actually makes it. Gatekeeper is the long-overdue modern implementation of that idea: plain language, live feedback, honest status, and no hidden automatic decisions behind your back.

If you try it and something feels wrong, tell me. v0.1.0 is a beginning, not a finished product.

*GPL-3.0-or-later, matching the OpenSnitch ecosystem. See the [README](../README.md) for full setup and details.*
