"""Shared stdlib-only network dashboard core used by Gatekeeper.

Contains the data model, ss//proc parsing, grouping, host classification,
cached WHOIS and reverse-DNS (PTR) lookups, port/service knowledge, interface
counters, formatting, view helpers and /proc process details.  No third-party
or PyQt imports so both the curses TUI and the Qt GUI can use it.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import math
import os
import pwd
import queue
import re
import shutil
import socket
import stat
import subprocess
import textwrap
import threading
import time
from dataclasses import dataclass

SAMPLE_DELAY = 0.3
# Entries in `ss -p` look like: users:(("comm",pid=123,fd=4),...).
# `comm` is attacker-controlled (a process can set its own name), and `ss`
# does not escape quotes/newlines in it, so parsing is structured and every
# parsed pid is validated against /proc before being trusted.
PROC_RE = re.compile(r'\("(.*?)",\s*pid=(\d+),\s*fd=-?\d+\)')
PROC_ENTRY_RE = re.compile(
    r'\("(?P<name>.*?)"\s*,\s*pid=(?P<pid>\d+)\s*,\s*fd=(?P<fd>-?\d+)\)'
)
UNKNOWN_PROC = "?"
_PROC_LABEL_PID_RE = re.compile(r"\((\d+)\)(?:x\d+)?(?=,|$)")
_DANGEROUS_AFTER_PAREN_RE = re.compile(r"\d+\)(?:x\d+)?,")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
TRUSTED_HELPER_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")
CACHE_MAX_FUTURE_SKEW = 300.0
LOOKUP_MAX_PENDING = 256
CACHE_SAVE_INTERVAL = 2.0
CACHE_SAVE_RETRY_INTERVAL = 2.0
MIN_METER_DT = 0.05


# --------------------------------------------------------------------------
# Data model / parsing
# --------------------------------------------------------------------------

@dataclass
class Endpoint:
    host: str
    port: str


@dataclass
class Conn:
    proto: str
    state: str
    local: Endpoint
    remote: Endpoint
    proc_label: str
    bytes_sent: int | None = None
    bytes_received: int | None = None
    # Per-socket identity from `ss -p`/`ss -e` (or /proc/net inode) so
    # SO_REUSEPORT duplicate 5-tuples do not collapse onto one key.
    fd: int | None = None
    inode: str | None = None


def split_endpoint(text: str) -> Endpoint:
    text = text.strip()
    if text.startswith("["):
        idx = text.rfind("]")
        if idx != -1:
            host = text[: idx + 1]
            rest = text[idx + 1 :]
            # `ss` renders IPv6 zone-scoped endpoints like
            # `[fe80::1]%tetrd0:39496`: the zone sits between `]` and `:`.
            # Keep it inside the brackets for display/masking, but parse the
            # numeric port after the colon.
            if rest.startswith("%"):
                zone_end = rest.find(":")
                if zone_end == -1:
                    zone = rest[1:]
                    rest = ""
                else:
                    zone = rest[1:zone_end]
                    rest = rest[zone_end:]
                if zone:
                    host = f"{host[:-1]}%{zone}]"
            port = rest[1:] if rest.startswith(":") else (rest or "*")
            return Endpoint(host, port or "*")
    host, sep, port = text.rpartition(":")
    if not sep:
        return Endpoint(text, "*")
    return Endpoint(host or "*", port or "*")


def _proc_entry_valid(pid: int, name: str) -> bool:
    """Validate a parsed ss process entry against the kernel process table.

    ``ss`` prints the task comm unescaped, so a process that names itself
    something like ``foo",pid=1,fd=2`` can inject a fake entry into the text.
    Requiring the claimed pid to exist and its /proc comm (or executable
    basename) to agree makes such injection fail closed.  If /proc is
    unavailable or the process has exited, the entry is rejected.
    """
    if pid <= 0:
        return False
    expected = _CONTROL_CHARS_RE.sub("", name).strip()
    if not expected:
        return False
    comm = ""
    try:
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as fh:
            comm = _CONTROL_CHARS_RE.sub("", fh.read()).strip()
    except OSError:
        comm = ""
    if comm and comm == expected:
        return True
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = ""
    if exe.endswith(" (deleted)"):
        exe = exe[: -len(" (deleted)")]
    base = os.path.basename(exe)
    return bool(base) and base == expected


def _parse_proc_entries(field: str) -> list[tuple[str, int, int | None]]:
    """Parse and validate ss process entries; returns (name, pid, fd) pairs."""
    if not isinstance(field, str) or not field:
        return []
    # Newlines/control characters can inject extra rows or break the
    # enclosing terminal/display.  Reject rather than trying to salvage.
    if _CONTROL_CHARS_RE.search(field):
        return []
    entries: list[tuple[str, int, int | None]] = []
    seen: set[tuple[str, int]] = set()
    for match in PROC_ENTRY_RE.finditer(field):
        name = match.group("name")
        try:
            pid = int(match.group("pid"))
            fd_val = int(match.group("fd"))
        except (TypeError, ValueError):
            continue
        fd = fd_val if fd_val >= 0 else None
        if not _proc_entry_valid(pid, name):
            continue
        key = (name, pid)
        if key in seen:
            continue
        seen.add(key)
        entries.append((name, pid, fd))
    return entries


def _encode_proc_name(name: str) -> str:
    """Escape label grammar metacharacters without changing normal names."""
    out: list[str] = []
    for index, ch in enumerate(name):
        if ch == "\\":
            out.append("\\\\")
        elif ch == "(" and _DANGEROUS_AFTER_PAREN_RE.match(name, index + 1):
            out.append("\\(")
        else:
            out.append(ch)
    return "".join(out)


def _decode_proc_label_name(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text) and text[i + 1] in ("\\", "("):
            out.append(text[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _format_proc_label(entries: list[tuple[str, int, int | None]]) -> str:
    if not entries:
        return UNKNOWN_PROC
    by_name: dict[str, list[str]] = {}
    for name, pid, _fd in entries:
        clean = _CONTROL_CHARS_RE.sub("", name) or "?"
        pids = by_name.setdefault(clean, [])
        pid_s = str(pid)
        if pid_s not in pids:
            pids.append(pid_s)
    labels: list[str] = []
    for name, pids in by_name.items():
        encoded = _encode_proc_name(name)
        if len(pids) == 1:
            labels.append(f"{encoded}({pids[0]})")
        else:
            # Keep a concrete pid for /proc lookup while preserving the
            # count of distinct processes sharing this socket.
            labels.append(f"{encoded}({pids[0]})x{len(pids)}")
    return ",".join(labels)


def parse_proc_label(field: str) -> str:
    entries = _parse_proc_entries(field)
    return _format_proc_label(entries)


def _iter_proc_label_suffixes(label: str):
    """Yield unescaped ``(pid)`` / ``(pid)xN`` suffix matches in a label."""
    i = 0
    n = len(label)
    while i < n:
        if label[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if label[i] == "(":
            match = _PROC_LABEL_PID_RE.match(label, i)
            if match:
                yield match
                i = match.end()
                continue
        i += 1


def parse_proc_label_pids(label: str) -> list[tuple[str, int]]:
    """Extract (name, pid) pairs from a netwatch proc label like 'foo(123)'.

    Labels are parsed from their right-anchored ``(pid)`` / ``(pid)xN``
    suffix (skipping backslash-escaped grammar characters) so names containing
    commas or parentheses are not split apart.
    """
    if not isinstance(label, str) or not label or label == UNKNOWN_PROC:
        return []
    label = _CONTROL_CHARS_RE.sub("", label)
    out: list[tuple[str, int]] = []
    prev_end = 0
    for match in _iter_proc_label_suffixes(label):
        start = prev_end + 1 if prev_end else 0
        raw_name = label[start : match.start()]
        name = _decode_proc_label_name(raw_name).strip()
        try:
            pid = int(match.group(1))
        except (TypeError, ValueError):
            continue
        if name and pid > 0:
            out.append((name, pid))
        prev_end = match.end()
    return out


def _run_ss() -> str | None:
    try:
        # -i adds per-socket TCP info (bytes_sent / bytes_received), which lets
        # the GUI calculate live per-connection upload/download speeds.
        res = subprocess.run(
            ["ss", "-H", "-tunap", "-n", "-e", "-i"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout if res.returncode == 0 else None


_SS_BYTES_SENT_RE = re.compile(r"\bbytes_sent:(\d+)")
_SS_BYTES_RECEIVED_RE = re.compile(r"\bbytes_received:(\d+)")


_SS_BYTES_SENT_RE = re.compile(r"\bbytes_sent:(\d+)")
_SS_BYTES_RECEIVED_RE = re.compile(r"\bbytes_received:(\d+)")
_SS_INODE_RE = re.compile(r"\bino:(\d+)\b")


def _parse_ss_inode(proc_field: str) -> str | None:
    """Extract the real socket inode from ss's trailing extended fields.

    ``proc_field`` starts with the ``users:(("comm",pid=...,fd=...))`` block,
    whose comm is attacker-controlled and may contain text like ``ino:999``.
    Only standalone ``key:value`` tokens at the end of the row (after the
    users block) are considered, scanning from the right until a token is not a
    plausible extended field.
    """
    if not isinstance(proc_field, str) or not proc_field:
        return None
    for token in reversed(proc_field.split()):
        if token in ("<->", "->"):
            continue
        # Structural tokens from users:(...) / timer:(...) contain quotes or
        # parentheses and are not extended key:value fields.  Stop before
        # crossing into the attacker-controlled comm text.
        if any(ch in token for ch in '"()'):
            return None
        key, sep, value = token.partition(":")
        if (
            not sep
            or not key
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", key)
            or not value
        ):
            return None
        if key == "ino":
            if value.isascii() and value.isdigit():
                return value if value != "0" else None
            return None
    return None


_SS_STATES = {
    "LISTEN", "ESTAB", "UNCONN", "SYN-SENT", "SYN-RECV", "FIN-WAIT-1",
    "FIN-WAIT-2", "TIME-WAIT", "CLOSE-WAIT", "LAST-ACK", "CLOSING", "CLOSED",
    "CLOSE", "NEW-SYN-RECV",
}


def _valid_ss_endpoint(token: str) -> Endpoint | None:
    if not token or ":" not in token:
        return None
    ep = split_endpoint(token)
    if ep.port != "*":
        if not ep.port.isascii() or not ep.port.isdigit() or len(ep.port) > 5:
            return None
    host = ep.host
    if host == "*":
        return ep
    if host.startswith("["):
        if not host.endswith("]"):
            return None
        inner = strip_ip_zone(host)
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            return None
        return ep
    if ":" in host:
        return None
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return None
    return ep


def parse_ss_output(text: str) -> list[Conn]:
    """Parse ``ss -H -tunap -n -e -i`` output into Conn objects.

    Socket lines are followed by indented TCP info lines containing cumulative
    ``bytes_sent``/``bytes_received`` counters (not present for listeners/UDP).
    Lines are validated structurally and process pids against /proc so a
    spoofed process comm cannot inject syntax/extra rows.
    """
    conns: list[Conn] = []
    last: Conn | None = None

    def finalize(conn: Conn | None) -> None:
        # `ss -i` omits both byte counters for an idle established TCP socket
        # (and only prints cwnd/rtt/etc). That is genuinely 0 bytes, not an
        # unsupported connection type. Listeners and UDP sockets have no TCP
        # info counters and stay None so the UI can show "—".
        if (
            conn is not None
            and conn.proto == "tcp"
            and conn.state != "LISTEN"
            and conn.bytes_sent is None
            and conn.bytes_received is None
        ):
            conn.bytes_sent = 0
            conn.bytes_received = 0

    for raw in text.splitlines():
        if not raw:
            continue
        if raw[0].isspace():
            if last is None:
                continue
            sent = _SS_BYTES_SENT_RE.search(raw)
            received = _SS_BYTES_RECEIVED_RE.search(raw)
            if sent or received:
                # The kernel/ss omits a counter when the value is zero (for
                # example bytes_sent on a receive-only socket), so presence of
                # either counter means the other direction is 0, not unknown.
                if last.bytes_sent is None:
                    last.bytes_sent = int(sent.group(1)) if sent else 0
                elif sent:
                    last.bytes_sent = int(sent.group(1))
                if last.bytes_received is None:
                    last.bytes_received = int(received.group(1)) if received else 0
                elif received:
                    last.bytes_received = int(received.group(1))
            continue
        # Every non-indented row starts a new socket record.  Finish the
        # previous one first, and clear `last` even if this row is rejected so
        # its indented info line cannot attach bytes to the previous socket.
        finalize(last)
        last = None
        # Reject control characters (including embedded newlines/escapes) in
        # a socket row; ss prints attacker-controlled comms unescaped.
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
            continue
        parts = raw.split(None, 6)
        if len(parts) < 6:
            continue
        proto, state_raw, rq, sq, local_s, remote_s = parts[:6]
        proto = proto.lower()
        if proto not in ("tcp", "udp"):
            continue
        if not rq.isascii() or not rq.isdigit() or not sq.isascii() or not sq.isdigit():
            continue
        state = state_raw.upper()
        if state not in _SS_STATES:
            continue
        local = _valid_ss_endpoint(local_s)
        remote = _valid_ss_endpoint(remote_s)
        if local is None or remote is None:
            continue
        proc_field = parts[6].strip() if len(parts) == 7 else ""
        entries = _parse_proc_entries(proc_field)
        proc_label = _format_proc_label(entries)
        fd = next((entry[2] for entry in entries if entry[2] is not None), None)
        inode = _parse_ss_inode(proc_field)
        conn = Conn(
            proto=proto,
            state=state,
            local=local,
            remote=remote,
            proc_label=proc_label,
            fd=fd,
            inode=inode,
        )
        conns.append(conn)
        last = conn
    finalize(last)
    return conns


def _proc_net_fallback() -> list[Conn]:
    """Very small /proc/net fallback, used only when `ss` is unavailable."""
    inode_proc: dict[str, list[tuple[str, int, int | None]]] = {}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        pids = []
    for pid in pids:
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as fh:
                comm = fh.read().strip()
        except OSError:
            continue
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        try:
            pid_int = int(pid)
        except ValueError:
            continue
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:[") and link.endswith("]"):
                inode_proc.setdefault(link[8:-1], []).append(
                    (comm, pid_int, None)
                )

    states = {
        "01": "ESTAB", "02": "SYN-SENT", "03": "SYN-RECV", "04": "FIN-WAIT-1",
        "05": "FIN-WAIT-2", "06": "TIME-WAIT", "07": "CLOSE", "08": "CLOSE-WAIT",
        "09": "LAST-ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW-SYN-RECV",
    }
    # UDP reuses the TCP state enum in /proc/net/udp*: 07 (TCP_CLOSE) means
    # an unconnected socket that should show as UNCONN instead of being
    # discarded by group_connections() as CLOSE.
    udp_states = {
        code: ("ESTAB" if code == "01" else "UNCONN") for code in states
    }

    def decode_addr(value: str, v6: bool) -> Endpoint:
        hex_host, _, hex_port = value.partition(":")
        try:
            port = str(int(hex_port or "0", 16))
        except ValueError:
            port = "0"
        try:
            raw = bytes.fromhex(hex_host)
            if not v6:
                addr = ipaddress.IPv4Address(raw[::-1])
                return Endpoint(str(addr), port)
            fixed = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
            addr6 = ipaddress.IPv6Address(fixed)
            if addr6.ipv4_mapped:
                return Endpoint(str(addr6.ipv4_mapped), port)
            return Endpoint(f"[{addr6}]", port)
        except (ValueError, ipaddress.AddressValueError):
            return Endpoint("?", port)

    conns: list[Conn] = []
    for proto, fname, v6 in (
        ("tcp", "/proc/net/tcp", False), ("tcp", "/proc/net/tcp6", True),
        ("udp", "/proc/net/udp", False), ("udp", "/proc/net/udp6", True),
    ):
        try:
            with open(fname, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue
        state_map = udp_states if proto == "udp" else states
        for line in lines:
            fields = line.split()
            if len(fields) < 10:
                continue
            code = fields[3].upper()
            state = state_map.get(code, code)
            local = decode_addr(fields[1], v6)
            remote = decode_addr(fields[2], v6)
            inode = fields[9]
            entries = inode_proc.get(inode)
            conns.append(
                Conn(
                    proto,
                    state,
                    local,
                    remote,
                    _format_proc_label(entries) if entries else UNKNOWN_PROC,
                    inode=inode if inode and inode != "0" else None,
                )
            )
    return conns


def load_conns() -> list[Conn]:
    try:
        text = _run_ss()
        if text is None:
            return _proc_net_fallback()
        return parse_ss_output(text)
    except UnicodeDecodeError:
        return _proc_net_fallback()


def _path_under_any_root(path: str, roots: tuple[str, ...]) -> bool:
    try:
        norm = os.path.normpath(path)
    except (OSError, ValueError, TypeError):
        return False
    if not norm.startswith("/"):
        return False
    for root in roots:
        if not root:
            continue
        prefix = root.rstrip("/") + "/"
        if norm.startswith(prefix):
            return True
    return False


def trusted_helper_path(name: str) -> str:
    """Return an absolute path to a trusted system helper, or ``""``.

    Only searches fixed root-owned system directories (/usr/bin, /usr/sbin,
    /bin, /sbin), never caller-controlled PATH entries.  Symlinks are resolved
    and the real target must stay under one of those trusted directories, be a
    root-owned regular executable that is not group/other writable.
    """
    if not isinstance(name, str) or not name or "/" in name or "\\" in name:
        return ""
    if name in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._+-]+", name):
        return ""
    roots: list[str] = []
    for directory in TRUSTED_HELPER_DIRS:
        try:
            if not isinstance(directory, str) or not directory:
                continue
            norm_dir = os.path.normpath(os.path.abspath(directory))
            if not norm_dir.startswith("/"):
                continue
            roots.append(norm_dir)
            real_dir = os.path.realpath(directory)
            if real_dir:
                roots.append(os.path.normpath(real_dir))
        except (OSError, ValueError, TypeError):
            continue
    root_tuple = tuple(dict.fromkeys(roots))
    if not root_tuple:
        return ""
    for directory in TRUSTED_HELPER_DIRS:
        try:
            path = os.path.join(directory, name)
            if not _path_under_any_root(os.path.abspath(path), root_tuple):
                continue
            real = os.path.realpath(path)
            if not real or not _path_under_any_root(real, root_tuple):
                continue
            st = os.stat(real)
        except (OSError, ValueError, TypeError):
            continue
        try:
            if not stat.S_ISREG(st.st_mode):
                continue
            if int(st.st_uid) != 0:
                continue
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                continue
            if not (st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)):
                continue
        except (AttributeError, TypeError, ValueError):
            continue
        return path
    return ""


def port_int(port: str) -> int:
    if not isinstance(port, str) or not port.isascii() or not port.isdigit():
        return 0
    if len(port) > 5:
        return 0
    try:
        return int(port)
    except ValueError:
        return 0


def _sort_proc(conn: Conn) -> tuple[str, int]:
    # Put hidden/unknown processes last, otherwise sort by name.
    return (conn.proc_label == UNKNOWN_PROC, conn.proc_label.lower())


def loopback_pair_key(
    local_host: str, local_port, remote_host: str, remote_port,
) -> tuple[tuple[str, int], tuple[str, int]]:
    """Canonical unordered endpoint pair key for loopback deduplication."""
    def norm_host(host: str) -> str:
        return canonical_ip(host) or normalize_host(host).lower()

    def norm_port(port) -> int:
        try:
            return int(port)
        except (TypeError, ValueError):
            return 0

    local = (norm_host(str(local_host or "")), norm_port(local_port))
    remote = (norm_host(str(remote_host or "")), norm_port(remote_port))
    return (local, remote) if local <= remote else (remote, local)


def merge_reciprocal_loopback_conns(conns: list[Conn]) -> list[Conn]:
    """Collapse duplicate loopback TCP ESTAB sockets with swapped endpoints."""
    if len(conns) < 2:
        return list(conns)
    tcp_listen_ports = {
        c.local.port for c in conns if c.proto == "tcp" and c.state == "LISTEN"
    }
    groups: dict[tuple, list[int]] = {}
    for index, conn in enumerate(conns):
        if conn.proto != "tcp" or conn.state != "ESTAB":
            continue
        if not (
            is_loopback_host(conn.local.host)
            and is_loopback_host(conn.remote.host)
        ):
            continue
        key = loopback_pair_key(
            conn.local.host, conn.local.port,
            conn.remote.host, conn.remote.port,
        )
        groups.setdefault(key, []).append(index)
    if not groups:
        return list(conns)
    drop: set[int] = set()
    for indices in groups.values():
        if len(indices) < 2:
            continue
        keep = min(
            indices,
            key=lambda idx: (
                1 if conns[idx].local.port in tcp_listen_ports else 0,
                idx,
            ),
        )
        for idx in indices:
            if idx != keep:
                drop.add(idx)
    if not drop:
        return list(conns)
    return [conn for idx, conn in enumerate(conns) if idx not in drop]


def group_connections(conns: list[Conn]) -> dict[str, list[Conn]]:
    conns = merge_reciprocal_loopback_conns(conns)
    tcp_listen_ports = {
        c.local.port for c in conns if c.proto == "tcp" and c.state == "LISTEN"
    }
    in_listen: list[Conn] = []
    in_est: list[Conn] = []
    outbound: list[Conn] = []
    other: list[Conn] = []
    ignored = {"TIME-WAIT", "CLOSED", "CLOSE"}

    for conn in conns:
        if conn.state in ignored:
            continue
        if conn.proto == "tcp":
            if conn.state == "LISTEN":
                in_listen.append(conn)
            elif conn.state == "ESTAB" and conn.local.port in tcp_listen_ports:
                in_est.append(conn)
            else:
                outbound.append(conn)
        else:
            other.append(conn)

    in_listen.sort(key=lambda c: (port_int(c.local.port), c.local.host, _sort_proc(c)))
    in_est.sort(key=lambda c: (_sort_proc(c), port_int(c.remote.port), c.remote.host))
    outbound.sort(key=lambda c: (_sort_proc(c), c.remote.host, port_int(c.remote.port), port_int(c.local.port)))
    other.sort(key=lambda c: (0 if c.state == "UNCONN" else 1, _sort_proc(c), port_int(c.local.port)))
    return {"in_listen": in_listen, "in_est": in_est, "outbound": outbound, "other": other}


# --------------------------------------------------------------------------
# Host classification, WHOIS cache, port/purpose knowledge
# --------------------------------------------------------------------------


WHOIS_TTL = 7 * 24 * 3600
WHOIS_FAIL_TTL = 300
WHOIS_WORKERS = 3


def normalize_host(host: str) -> str:
    h = (host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def strip_ip_zone(host: str) -> str:
    """Remove IPv6 brackets and any ``%zone`` suffix for matching/parsing."""
    h = normalize_host(host)
    if "%" in h:
        h = h.split("%", 1)[0]
    # A zone after the closing bracket (`[fe80::1]%eth0`) is not fully
    # bracketed, so normalize_host() above left the brackets in place.
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def canonical_ip(host: str) -> str:
    """Return canonical text for an IP (mapped v6 -> v4, compressed v6)."""
    raw = strip_ip_zone(host or "")
    if not raw:
        return ""
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return raw.lower()
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def classify_host(host: str) -> tuple[str | None, str]:
    """Return (category, label). category None means a public IP -> WHOIS."""
    h = (host or "").strip()
    if h == "?":
        return ("unknown", "unknown")
    if h in ("", "*"):
        return ("wildcard", "all interfaces")
    clean = strip_ip_zone(h)
    if clean in ("0.0.0.0", "::"):
        return ("wildcard", "all interfaces")
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return ("name", h)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return ("loopback", "loopback (this machine)")
    if ip.is_unspecified:
        return ("wildcard", "all interfaces")
    if ip.is_link_local:
        return ("link-local", "link-local (LAN/phone)")
    if ip.is_multicast:
        return ("multicast", "multicast")
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return ("shared", "Shared / CGNAT network (tether/VPN)")
    if ip.is_private:
        return ("private", "private LAN/tether")
    if ip.is_reserved:
        return ("reserved", "reserved IP")
    return (None, "")


def is_public_host(host: str) -> bool:
    return classify_host(host)[0] is None


def primary_host(conn: Conn) -> str:
    """The IP that best identifies where this connection goes."""
    if conn.state in ("LISTEN", "UNCONN"):
        return conn.local.host
    remote = conn.remote.host
    if remote not in ("*", "0.0.0.0", "::", "[::]", "?"):
        return remote
    return conn.local.host


def _clean_whois_value(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip(" ,;")


def parse_whois(text: str) -> str:
    """Extract a compact owner/country/ASN/netname summary from whois output."""
    fields: dict[str, str] = {}
    wanted = {
        "orgname", "organization", "org-name", "organisation", "owner",
        "descr", "netname", "country", "originas", "origin", "aut-num",
        "asnumber", "as-number",
    }
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("%", "#")) or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = _clean_whois_value(value)
        if key in wanted and value:
            fields.setdefault(key, value)

    org = (
        fields.get("orgname")
        or fields.get("org-name")
        or fields.get("organisation")
        or fields.get("organization")
        or fields.get("owner")
        or fields.get("descr")
        or fields.get("netname")
        or ""
    )
    country = fields.get("country", "").strip().upper()
    netname = fields.get("netname", "").strip()
    asn = ""
    for key in ("originas", "origin", "aut-num", "asnumber", "as-number"):
        match = re.search(r"\bAS\s*(\d+)\b", fields.get(key, ""), re.I)
        if match:
            asn = f"AS{match.group(1)}"
            break

    parts: list[str] = []
    if org:
        parts.append(org[:70])
    elif netname:
        parts.append(netname[:70])
    if country:
        parts.append(f"[{country}]")
    if asn:
        parts.append(asn)
    return " ".join(parts)


def query_whois(host: str, timeout: float) -> tuple[bool, str]:
    helper = trusted_helper_path("whois")
    if not helper:
        return False, "whois not installed"
    try:
        res = subprocess.run(
            [helper, "-H", host],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return False, "whois not installed"
    except subprocess.TimeoutExpired:
        return False, "whois timed out/blocked"
    except OSError:
        return False, "whois unavailable"
    text = res.stdout or ""
    summary = parse_whois(text) if text.strip() else ""
    if not summary:
        return False, "whois no reply (blocked?)"
    return True, summary


def _whois_cache_path() -> str:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "netwatch", "whois.json")


CACHE_MAX_BYTES = 8 * 1024 * 1024
CACHE_MAX_ENTRIES = 5000


def _quarantine_cache(path: str) -> None:
    """Move an invalid/oversized cache file aside without ever raising."""
    try:
        if os.path.isfile(path):
            os.replace(path, f"{path}.invalid")
    except OSError:
        pass


def _load_cache_json(path: str) -> object | None:
    """Read a size-capped cache JSON file; return None on any failure."""
    try:
        if not os.path.isfile(path):
            return None
        if os.path.getsize(path) > CACHE_MAX_BYTES:
            _quarantine_cache(path)
            return None
        with open(path, "rb") as fh:
            raw = fh.read(CACHE_MAX_BYTES + 1)
    except OSError:
        return None
    if len(raw) > CACHE_MAX_BYTES:
        _quarantine_cache(path)
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError, OSError):
        _quarantine_cache(path)
        return None
    except Exception:
        _quarantine_cache(path)
        return None


def _safe_timestamp(value: object, now: float | None = None) -> float | None:
    """Convert a cache timestamp safely; reject bools/overflow/non-finite/future."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        ts = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(ts) or ts < 0:
        return None
    current = time.time() if now is None else float(now)
    if ts > current + CACHE_MAX_FUTURE_SKEW:
        return None
    return ts


def _canonical_cache_key(host: str) -> str:
    if not isinstance(host, str):
        return ""
    return canonical_ip(host) or host


def _prune_cache_entries(
    entries: dict, ttl: float, fail_ttl: float, now: float | None = None,
) -> dict:
    """Drop malformed/expired entries and cap to the newest N entries."""
    if now is None:
        now = time.time()
    kept: dict = {}
    for key, entry in entries.items():
        if not isinstance(key, str) or not isinstance(entry, dict):
            continue
        ts = _safe_timestamp(entry.get("ts"), now)
        if ts is None:
            continue
        ok_raw = entry.get("ok")
        if not isinstance(ok_raw, bool):
            continue
        max_age = ttl if ok_raw is True else fail_ttl
        if now - ts < max_age:
            kept[key] = entry
    if len(kept) > CACHE_MAX_ENTRIES:
        newest = sorted(
            kept.items(),
            key=lambda item: _safe_timestamp(item[1].get("ts"), now) or 0.0,
            reverse=True,
        )
        kept = dict(newest[:CACHE_MAX_ENTRIES])
    return kept


class Enricher:
    """Background, cached WHOIS lookups; never blocks the live UI."""

    def __init__(self, enabled: bool = True, timeout: float = 6.0):
        self.timeout = max(1.0, float(timeout))
        self._helper_ok = bool(trusted_helper_path("whois"))
        self.enabled = bool(enabled) and self._helper_ok
        self._lookups_enabled = True
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.entries: dict[str, dict] = {}
        self.pending: set[str] = set()
        self.queue: "queue.Queue[str]" = queue.Queue(
            maxsize=max(1, int(LOOKUP_MAX_PENDING))
        )
        self.workers_started = False
        self.save_lock = threading.Lock()
        self.cache_path = _whois_cache_path()
        self._dirty = False
        self._last_save = time.monotonic()
        self._save_interval = CACHE_SAVE_INTERVAL
        self._save_timer: threading.Timer | None = None
        self._retry_at: float | None = None
        self._dirty_version = 0
        self._cache_loaded = False
        self._load()

    def _drain_queue_locked(self) -> None:
        """Discard queued (not yet started) lookups; caller holds cond lock."""
        while True:
            try:
                host = self.queue.get_nowait()
            except queue.Empty:
                break
            self.pending.discard(host)
        self.cond.notify_all()

    def set_lookups_enabled(self, enabled: bool) -> None:
        """Privacy/mask gate: when False, stop queueing new lookups/saves."""
        enabled = bool(enabled)
        if not enabled:
            # Hold save_lock while flipping the gate so an in-flight save
            # either completes before this returns or never starts writing.
            with self.save_lock:
                with self.cond:
                    self._lookups_enabled = False
                    timer = self._save_timer
                    self._save_timer = None
                    self._drain_queue_locked()
                if timer is not None:
                    timer.cancel()
            return
        with self.save_lock:
            with self.cond:
                self._lookups_enabled = True
                should_save = bool(self._dirty and self.enabled)
            if should_save:
                self._save_auto_locked(force=True)

    @property
    def lookups_enabled(self) -> bool:
        with self.lock:
            return bool(self._lookups_enabled and self.enabled)

    def _load(self) -> None:
        if not self.enabled:
            return
        data = _load_cache_json(self.cache_path)
        now = time.time()
        with self.cond:
            if not self.enabled:
                return
            self._cache_loaded = True
            if data is None:
                return
            raw = data.get("entries") if isinstance(data, dict) else None
            if not isinstance(raw, dict):
                return
            candidates: dict[str, dict] = {}
            for host, entry in raw.items():
                if not isinstance(host, str) or not isinstance(entry, dict):
                    continue
                summary = entry.get("summary")
                ts = entry.get("ts")
                ok_raw = entry.get("ok")
                if not isinstance(ok_raw, bool):
                    continue
                safe_ts = _safe_timestamp(ts, now)
                if not isinstance(summary, str) or safe_ts is None:
                    continue
                key = _canonical_cache_key(host)
                if not key:
                    continue
                candidate = {"ts": safe_ts, "ok": ok_raw is True, "summary": summary}
                prev = candidates.get(key)
                if prev is None or safe_ts > float(prev.get("ts", 0.0)):
                    candidates[key] = candidate
            pruned = _prune_cache_entries(candidates, WHOIS_TTL, WHOIS_FAIL_TTL, now)
            # Merge only entries that are newer than what is already in memory
            # so a reload (e.g. TUI unmask) never overwrites newer results.
            for key, candidate in pruned.items():
                existing = self.entries.get(key)
                if isinstance(existing, dict):
                    existing_ts = _safe_timestamp(existing.get("ts"), now)
                    if (
                        existing_ts is not None
                        and float(candidate.get("ts", 0.0)) <= existing_ts
                    ):
                        continue
                self.entries[key] = candidate

    def _write_cache(self, entries: dict) -> bool:
        tmp: str | None = None
        try:
            directory = os.path.dirname(self.cache_path)
            if directory:
                os.makedirs(directory, mode=0o700, exist_ok=True)
                try:
                    os.chmod(directory, 0o700)
                except OSError:
                    pass
            tmp = f"{self.cache_path}.{os.getpid()}.{threading.get_ident()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                fh = os.fdopen(fd, "w", encoding="utf-8")
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            with fh:
                json.dump(
                    {"version": 1, "entries": entries},
                    fh,
                    separators=(",", ":"),
                    sort_keys=True,
                )
            os.replace(tmp, self.cache_path)
            tmp = None
            return True
        except Exception:
            return False
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def _schedule_save_locked(self) -> None:
        """Schedule a deferred save for dirty cache; caller holds cond lock."""
        if self._save_timer is not None:
            return
        if not self._dirty or not self._lookups_enabled or not self.enabled:
            return
        now = time.monotonic()
        if self._retry_at is not None:
            delay = self._retry_at - now
        else:
            delay = self._save_interval - (now - self._last_save)
        if not math.isfinite(delay) or delay < 0:
            delay = 0.0
        timer = threading.Timer(delay, self._deferred_save)
        timer.daemon = True
        self._save_timer = timer
        timer.start()

    def _schedule_save_retry_locked(self) -> None:
        """Schedule a bounded retry after a failed cache write."""
        if not self._dirty or not self._lookups_enabled or not self.enabled:
            return
        delay = self._save_interval
        if not math.isfinite(delay) or delay <= 0:
            delay = CACHE_SAVE_RETRY_INTERVAL
        delay = min(max(delay, 0.01), CACHE_SAVE_RETRY_INTERVAL)
        self._retry_at = time.monotonic() + delay
        self._schedule_save_locked()

    def _deferred_save(self) -> None:
        current = threading.current_thread()
        with self.cond:
            if self._save_timer is not current:
                return
            self._save_timer = None
        try:
            self._save_auto()
        except Exception:
            pass

    def _save(self) -> bool:
        # Acquire save_lock before snapshotting: otherwise an older worker can
        # snapshot state, wait for the lock, then overwrite a newer save.
        with self.save_lock:
            with self.cond:
                timer = self._save_timer
                self._save_timer = None
                raw = dict(self.entries)
                version = self._dirty_version
            if timer is not None:
                timer.cancel()
            try:
                entries = _prune_cache_entries(raw, WHOIS_TTL, WHOIS_FAIL_TTL)
            except Exception:
                with self.cond:
                    self._dirty = True
                    self._schedule_save_retry_locked()
                raise
            try:
                ok = bool(self._write_cache(entries))
            except Exception:
                ok = False
            if not ok:
                with self.cond:
                    self._dirty = True
                    self._schedule_save_retry_locked()
                return False
            with self.cond:
                self._last_save = time.monotonic()
                self._retry_at = None
                if self._dirty_version == version and self.entries == raw:
                    self._dirty = False
                    self.entries = entries
                else:
                    self._schedule_save_locked()
            return True

    def _save_auto_locked(self, force: bool = False) -> bool:
        """Save dirty cache; caller must hold save_lock."""
        timer = None
        with self.cond:
            if not self._lookups_enabled or not self.enabled:
                return False
            if not self._dirty:
                return False
            now = time.monotonic()
            if not force:
                if self._retry_at is not None:
                    if now < self._retry_at:
                        self._schedule_save_locked()
                        return False
                elif (now - self._last_save) < self._save_interval:
                    self._schedule_save_locked()
                    return False
            timer = self._save_timer
            self._save_timer = None
            raw = dict(self.entries)
            version = self._dirty_version
        if timer is not None:
            timer.cancel()
        try:
            entries = _prune_cache_entries(raw, WHOIS_TTL, WHOIS_FAIL_TTL)
        except Exception:
            with self.cond:
                self._dirty = True
                self._schedule_save_retry_locked()
            raise
        with self.cond:
            # Re-check the privacy gate immediately before writing while still
            # holding save_lock: set_lookups_enabled(False) synchronizes on
            # save_lock, so no cache write can happen after disable returns.
            if not self._lookups_enabled or not self.enabled:
                self._dirty = True
                return False
        try:
            ok = bool(self._write_cache(entries))
        except Exception:
            ok = False
        if not ok:
            with self.cond:
                self._dirty = True
                self._schedule_save_retry_locked()
            return False
        with self.cond:
            self._last_save = time.monotonic()
            self._retry_at = None
            if self._dirty_version == version and self.entries == raw:
                self._dirty = False
                self.entries = entries
            else:
                self._schedule_save_locked()
        return True

    def _save_auto(self, force: bool = False) -> bool:
        with self.save_lock:
            return self._save_auto_locked(force=force)

    def flush(self) -> bool:
        """Persist dirty cache immediately unless lookups are disabled."""
        try:
            return self._save_auto(force=True)
        except Exception:
            return False

    def save_now(self) -> bool:
        return self.flush()

    def _start_workers(self) -> None:
        for i in range(WHOIS_WORKERS):
            threading.Thread(
                target=self._worker,
                name=f"netwatch-whois-{i}",
                daemon=True,
            ).start()
        self.workers_started = True

    def _worker(self) -> None:
        while True:
            host = self.queue.get()
            with self.cond:
                if not self.enabled or not self._lookups_enabled:
                    self.pending.discard(host)
                    self.cond.notify_all()
                    continue
            try:
                ok, summary = query_whois(host, self.timeout)
            except Exception:
                ok, summary = False, "whois error"
            with self.cond:
                if not self.enabled or not self._lookups_enabled:
                    self.pending.discard(host)
                    self.cond.notify_all()
                    continue
                self.entries[host] = {
                    "ts": time.time(),
                    "ok": ok is True,
                    "summary": str(summary),
                }
                self._dirty_version += 1
                self._dirty = True
                self.pending.discard(host)
                if len(self.entries) > CACHE_MAX_ENTRIES:
                    self.entries = _prune_cache_entries(
                        self.entries, WHOIS_TTL, WHOIS_FAIL_TTL
                    )
                self.cond.notify_all()
            try:
                self._save_auto()
            except Exception:
                pass

    def lookup(self, host: str) -> tuple[str, str]:
        cat, label = classify_host(host)
        if cat is not None:
            return ("local", label)
        if not self.enabled or not self._lookups_enabled:
            return ("disabled", "whois unavailable")
        key = canonical_ip(host) or normalize_host(host)
        if not key:
            return ("disabled", "whois unavailable")
        now = time.time()
        with self.cond:
            if not self._lookups_enabled:
                return ("disabled", "whois unavailable")
            entry = self.entries.get(key)
            if entry:
                ts = _safe_timestamp(entry.get("ts"), now)
                ok = entry.get("ok") is True
                if ts is not None:
                    max_age = WHOIS_TTL if ok else WHOIS_FAIL_TTL
                    if now - ts < max_age:
                        state = "ok" if ok else "error"
                        summary = str(entry.get("summary", ""))
                        # Older cache entries included a trailing "net:NAME"; keep
                        # the concise org/country/ASN part for readable columns.
                        summary = re.sub(r"\s+net:\S+", "", summary).strip()
                        return (state, summary)
                self.entries.pop(key, None)
            if key in self.pending:
                return ("pending", "whois lookup...")
            if len(self.pending) >= LOOKUP_MAX_PENDING:
                return ("error", "whois lookup queue full")
            self.pending.add(key)
            try:
                if not self.workers_started:
                    self._start_workers()
                self.queue.put_nowait(key)
            except queue.Full:
                self.pending.discard(key)
                return ("error", "whois lookup queue full")
            except Exception:
                self.pending.discard(key)
                return ("disabled", "whois unavailable")
        return ("pending", "whois lookup...")

    def prefetch(self, conns: list[Conn]) -> None:
        seen: set[str] = set()
        for conn in conns:
            for ep in (conn.local, conn.remote):
                if classify_host(ep.host)[0] is not None:
                    continue
                key = canonical_ip(ep.host) or normalize_host(ep.host)
                if key and key not in seen:
                    seen.add(key)
                    self.lookup(ep.host)

    def pending_count(self) -> int:
        with self.lock:
            return len(self.pending)

    def wait_all(self, timeout: float = 12.0) -> bool:
        end = time.monotonic() + max(0.0, timeout)
        with self.cond:
            while self.pending:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    break
                self.cond.wait(min(remaining, 0.5))
        return self.flush()


def whois_text(host: str, mask: bool, enricher: Enricher | None) -> str:
    if mask:
        return "***"
    if enricher is None:
        cat, label = classify_host(host)
        return label if cat is not None else "whois?"
    state, text = enricher.lookup(host)
    if state == "local":
        return text
    if state == "ok":
        return text
    if state == "pending":
        return "whois lookup..."
    if state == "disabled":
        return "whois unavailable"
    return text or "whois failed/blocked"


# --------------------------------------------------------------------------
# Reverse DNS (PTR) cache
# --------------------------------------------------------------------------

PTR_TTL = 7 * 24 * 3600
PTR_FAIL_TTL = 300
PTR_WORKERS = 3


def _ptr_cache_path() -> str:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "netwatch", "ptr.json")


_PTR_SOCKET_SEM = threading.BoundedSemaphore(PTR_WORKERS)


def _query_ptr_socket(ip: str, timeout: float) -> tuple[bool, str]:
    """Fallback reverse lookup when `getent` is not available.

    ``gethostbyaddr`` may block for a long time in the C resolver.  A bounded
    semaphore caps the number of helper threads that can be stuck in DNS so a
    stream of unique public IPs cannot leak threads without bound.
    """
    result: list[tuple[bool, str]] = []
    wait = max(0.0, float(timeout))
    if not _PTR_SOCKET_SEM.acquire(timeout=min(wait, 1.0)):
        return False, "PTR timed out/blocked"

    def run() -> None:
        try:
            try:
                name, _aliases, _addrs = socket.gethostbyaddr(ip)
            except OSError:
                result.append((False, "no PTR record"))
            except Exception:
                result.append((False, "PTR error"))
            else:
                result.append((True, name.rstrip(".")))
        finally:
            try:
                _PTR_SOCKET_SEM.release()
            except ValueError:
                pass

    try:
        thread = threading.Thread(
            target=run, name="netwatch-ptr-gethostbyaddr", daemon=True
        )
        thread.start()
    except Exception:
        try:
            _PTR_SOCKET_SEM.release()
        except ValueError:
            pass
        return False, "PTR unavailable"
    thread.join(max(0.1, timeout))
    if not result:
        return False, "PTR timed out/blocked"
    return result[0]


def query_ptr(host: str, timeout: float) -> tuple[bool, str]:
    """Run a cancellable reverse DNS lookup for a public IP using `getent`."""
    ip = canonical_ip(host) or normalize_host(host)
    helper = trusted_helper_path("getent")
    if not helper:
        return _query_ptr_socket(ip, timeout)
    try:
        res = subprocess.run(
            [helper, "hosts", ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return _query_ptr_socket(ip, timeout)
    except subprocess.TimeoutExpired:
        return False, "PTR timed out/blocked"
    except OSError:
        return False, "PTR unavailable"
    if res.returncode != 0:
        return False, "no PTR record"
    for line in (res.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[1].rstrip(".")
        if not name or name == ip:
            continue
        try:
            ipaddress.ip_address(name)
        except ValueError:
            return True, name
    return False, "no PTR record"


class PtrResolver:
    """Background, cached reverse-DNS lookups; never blocks the GUI thread."""

    def __init__(self, enabled: bool = True, timeout: float = 3.0):
        self.timeout = max(0.5, float(timeout))
        self.enabled = bool(enabled)
        self._lookups_enabled = True
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.entries: dict[str, dict] = {}
        self.pending: set[str] = set()
        self.queue: "queue.Queue[str]" = queue.Queue(
            maxsize=max(1, int(LOOKUP_MAX_PENDING))
        )
        self.workers_started = False
        self.save_lock = threading.Lock()
        self.cache_path = _ptr_cache_path()
        self._dirty = False
        self._last_save = time.monotonic()
        self._save_interval = CACHE_SAVE_INTERVAL
        self._save_timer: threading.Timer | None = None
        self._retry_at: float | None = None
        self._dirty_version = 0
        self._cache_loaded = False
        self._load()

    def _drain_queue_locked(self) -> None:
        """Discard queued (not yet started) lookups; caller holds cond lock."""
        while True:
            try:
                host = self.queue.get_nowait()
            except queue.Empty:
                break
            self.pending.discard(host)
        self.cond.notify_all()

    def set_lookups_enabled(self, enabled: bool) -> None:
        """Privacy/mask gate: when False, stop queueing new lookups/saves."""
        enabled = bool(enabled)
        if not enabled:
            with self.save_lock:
                with self.cond:
                    self._lookups_enabled = False
                    timer = self._save_timer
                    self._save_timer = None
                    self._drain_queue_locked()
                if timer is not None:
                    timer.cancel()
            return
        with self.save_lock:
            with self.cond:
                self._lookups_enabled = True
                should_save = bool(self._dirty and self.enabled)
            if should_save:
                self._save_auto_locked(force=True)

    @property
    def lookups_enabled(self) -> bool:
        with self.lock:
            return bool(self._lookups_enabled and self.enabled)

    def _load(self) -> None:
        if not self.enabled:
            return
        data = _load_cache_json(self.cache_path)
        now = time.time()
        with self.cond:
            if not self.enabled:
                return
            self._cache_loaded = True
            if data is None:
                return
            raw = data.get("entries") if isinstance(data, dict) else None
            if not isinstance(raw, dict):
                return
            candidates: dict[str, dict] = {}
            for host, entry in raw.items():
                if not isinstance(host, str) or not isinstance(entry, dict):
                    continue
                name = entry.get("name")
                ts = entry.get("ts")
                ok_raw = entry.get("ok")
                if not isinstance(ok_raw, bool):
                    continue
                safe_ts = _safe_timestamp(ts, now)
                if not isinstance(name, str) or safe_ts is None:
                    continue
                key = _canonical_cache_key(host)
                if not key:
                    continue
                candidate = {"ts": safe_ts, "ok": ok_raw is True, "name": name}
                prev = candidates.get(key)
                if prev is None or safe_ts > float(prev.get("ts", 0.0)):
                    candidates[key] = candidate
            pruned = _prune_cache_entries(candidates, PTR_TTL, PTR_FAIL_TTL, now)
            for key, candidate in pruned.items():
                existing = self.entries.get(key)
                if isinstance(existing, dict):
                    existing_ts = _safe_timestamp(existing.get("ts"), now)
                    if (
                        existing_ts is not None
                        and float(candidate.get("ts", 0.0)) <= existing_ts
                    ):
                        continue
                self.entries[key] = candidate

    def _write_cache(self, entries: dict) -> bool:
        tmp: str | None = None
        try:
            directory = os.path.dirname(self.cache_path)
            if directory:
                os.makedirs(directory, mode=0o700, exist_ok=True)
                try:
                    os.chmod(directory, 0o700)
                except OSError:
                    pass
            tmp = f"{self.cache_path}.{os.getpid()}.{threading.get_ident()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                fh = os.fdopen(fd, "w", encoding="utf-8")
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            with fh:
                json.dump(
                    {"version": 1, "entries": entries},
                    fh,
                    separators=(",", ":"),
                    sort_keys=True,
                )
            os.replace(tmp, self.cache_path)
            tmp = None
            return True
        except Exception:
            return False
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def _schedule_save_locked(self) -> None:
        """Schedule a deferred save for dirty cache; caller holds cond lock."""
        if self._save_timer is not None:
            return
        if not self._dirty or not self._lookups_enabled or not self.enabled:
            return
        now = time.monotonic()
        if self._retry_at is not None:
            delay = self._retry_at - now
        else:
            delay = self._save_interval - (now - self._last_save)
        if not math.isfinite(delay) or delay < 0:
            delay = 0.0
        timer = threading.Timer(delay, self._deferred_save)
        timer.daemon = True
        self._save_timer = timer
        timer.start()

    def _schedule_save_retry_locked(self) -> None:
        """Schedule a bounded retry after a failed cache write."""
        if not self._dirty or not self._lookups_enabled or not self.enabled:
            return
        delay = self._save_interval
        if not math.isfinite(delay) or delay <= 0:
            delay = CACHE_SAVE_RETRY_INTERVAL
        delay = min(max(delay, 0.01), CACHE_SAVE_RETRY_INTERVAL)
        self._retry_at = time.monotonic() + delay
        self._schedule_save_locked()

    def _deferred_save(self) -> None:
        current = threading.current_thread()
        with self.cond:
            if self._save_timer is not current:
                return
            self._save_timer = None
        try:
            self._save_auto()
        except Exception:
            pass

    def _save(self) -> bool:
        with self.save_lock:
            with self.cond:
                timer = self._save_timer
                self._save_timer = None
                raw = dict(self.entries)
                version = self._dirty_version
            if timer is not None:
                timer.cancel()
            try:
                entries = _prune_cache_entries(raw, PTR_TTL, PTR_FAIL_TTL)
            except Exception:
                with self.cond:
                    self._dirty = True
                    self._schedule_save_retry_locked()
                raise
            try:
                ok = bool(self._write_cache(entries))
            except Exception:
                ok = False
            if not ok:
                with self.cond:
                    self._dirty = True
                    self._schedule_save_retry_locked()
                return False
            with self.cond:
                self._last_save = time.monotonic()
                self._retry_at = None
                if self._dirty_version == version and self.entries == raw:
                    self._dirty = False
                    self.entries = entries
                else:
                    self._schedule_save_locked()
            return True

    def _save_auto_locked(self, force: bool = False) -> bool:
        """Save dirty cache; caller must hold save_lock."""
        timer = None
        with self.cond:
            if not self._lookups_enabled or not self.enabled:
                return False
            if not self._dirty:
                return False
            now = time.monotonic()
            if not force:
                if self._retry_at is not None:
                    if now < self._retry_at:
                        self._schedule_save_locked()
                        return False
                elif (now - self._last_save) < self._save_interval:
                    self._schedule_save_locked()
                    return False
            timer = self._save_timer
            self._save_timer = None
            raw = dict(self.entries)
            version = self._dirty_version
        if timer is not None:
            timer.cancel()
        try:
            entries = _prune_cache_entries(raw, PTR_TTL, PTR_FAIL_TTL)
        except Exception:
            with self.cond:
                self._dirty = True
                self._schedule_save_retry_locked()
            raise
        with self.cond:
            if not self._lookups_enabled or not self.enabled:
                self._dirty = True
                return False
        try:
            ok = bool(self._write_cache(entries))
        except Exception:
            ok = False
        if not ok:
            with self.cond:
                self._dirty = True
                self._schedule_save_retry_locked()
            return False
        with self.cond:
            self._last_save = time.monotonic()
            self._retry_at = None
            if self._dirty_version == version and self.entries == raw:
                self._dirty = False
                self.entries = entries
            else:
                self._schedule_save_locked()
        return True

    def _save_auto(self, force: bool = False) -> bool:
        with self.save_lock:
            return self._save_auto_locked(force=force)

    def flush(self) -> bool:
        """Persist dirty cache immediately unless lookups are disabled."""
        try:
            return self._save_auto(force=True)
        except Exception:
            return False

    def save_now(self) -> bool:
        return self.flush()

    def _start_workers(self) -> None:
        for i in range(PTR_WORKERS):
            threading.Thread(
                target=self._worker,
                name=f"netwatch-ptr-{i}",
                daemon=True,
            ).start()
        self.workers_started = True

    def _worker(self) -> None:
        while True:
            host = self.queue.get()
            with self.cond:
                if not self.enabled or not self._lookups_enabled:
                    self.pending.discard(host)
                    self.cond.notify_all()
                    continue
            try:
                ok, name = query_ptr(host, self.timeout)
            except Exception:
                ok, name = False, "PTR error"
            with self.cond:
                if not self.enabled or not self._lookups_enabled:
                    self.pending.discard(host)
                    self.cond.notify_all()
                    continue
                self.entries[host] = {
                    "ts": time.time(),
                    "ok": ok is True,
                    "name": str(name),
                }
                self._dirty_version += 1
                self._dirty = True
                self.pending.discard(host)
                if len(self.entries) > CACHE_MAX_ENTRIES:
                    self.entries = _prune_cache_entries(
                        self.entries, PTR_TTL, PTR_FAIL_TTL
                    )
                self.cond.notify_all()
            try:
                self._save_auto()
            except Exception:
                pass

    def lookup(self, host: str) -> tuple[str, str]:
        cat, label = classify_host(host)
        if cat is not None:
            return ("local", label)
        if not self.enabled or not self._lookups_enabled:
            return ("disabled", "PTR unavailable")
        key = canonical_ip(host) or normalize_host(host)
        if not key:
            return ("disabled", "PTR unavailable")
        now = time.time()
        with self.cond:
            if not self._lookups_enabled:
                return ("disabled", "PTR unavailable")
            entry = self.entries.get(key)
            if entry:
                ts = _safe_timestamp(entry.get("ts"), now)
                ok = entry.get("ok") is True
                if ts is not None:
                    max_age = PTR_TTL if ok else PTR_FAIL_TTL
                    if now - ts < max_age:
                        state = "ok" if ok else "error"
                        return (state, str(entry.get("name", "")))
                self.entries.pop(key, None)
            if key in self.pending:
                return ("pending", "PTR lookup...")
            if len(self.pending) >= LOOKUP_MAX_PENDING:
                return ("error", "PTR lookup queue full")
            self.pending.add(key)
            try:
                if not self.workers_started:
                    self._start_workers()
                self.queue.put_nowait(key)
            except queue.Full:
                self.pending.discard(key)
                return ("error", "PTR lookup queue full")
            except Exception:
                self.pending.discard(key)
                return ("disabled", "PTR unavailable")
        return ("pending", "PTR lookup...")

    def prefetch(self, conns: list[Conn]) -> None:
        seen: set[str] = set()
        for conn in conns:
            for ep in (conn.local, conn.remote):
                if classify_host(ep.host)[0] is not None:
                    continue
                key = canonical_ip(ep.host) or normalize_host(ep.host)
                if key and key not in seen:
                    seen.add(key)
                    self.lookup(ep.host)

    def pending_count(self) -> int:
        with self.lock:
            return len(self.pending)

    def wait_all(self, timeout: float = 6.0) -> bool:
        end = time.monotonic() + max(0.0, timeout)
        with self.cond:
            while self.pending:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    break
                self.cond.wait(min(remaining, 0.5))
        return self.flush()


def ptr_text(host: str, mask: bool, resolver: PtrResolver | None) -> str:
    if mask:
        return "***"
    if resolver is None:
        cat, label = classify_host(host)
        return label if cat is not None else "PTR?"
    state, text = resolver.lookup(host)
    if state == "local":
        return text
    if state == "ok":
        return text
    if state == "pending":
        return "PTR lookup..."
    if state == "disabled":
        return "PTR unavailable"
    return text or "no PTR record"


# Well-known ports and what they are usually connecting *for*.
PORT_INFO: dict[int, tuple[str, str]] = {
    20: ("FTP-DATA", "FTP file-transfer data channel (plaintext, legacy)"),
    21: ("FTP", "FTP file-transfer control channel (plaintext, legacy)"),
    22: ("SSH", "Secure Shell: encrypted remote login, SFTP, or git-over-SSH"),
    23: ("Telnet", "Telnet: insecure remote terminal (legacy/rare)"),
    25: ("SMTP", "Mail delivery between mail servers"),
    53: ("DNS", "Domain-name lookup (TCP for large replies/zone transfers)"),
    67: ("DHCP", "DHCP server: assigns local addresses/gateway/DNS"),
    68: ("DHCP", "DHCP client: requests local addresses/gateway/DNS"),
    80: ("HTTP", "Plain web/API traffic (usually redirects to HTTPS)"),
    88: ("Kerberos", "Kerberos domain authentication"),
    110: ("POP3", "POP3 mail retrieval (legacy/plaintext)"),
    123: ("NTP", "Clock synchronization with time servers"),
    135: ("RPC", "Windows RPC endpoint mapper"),
    137: ("NetBIOS", "Windows LAN name service"),
    138: ("NetBIOS", "Windows LAN datagram service"),
    139: ("NetBIOS", "Windows LAN file/printer sessions"),
    143: ("IMAP", "IMAP mail retrieval"),
    161: ("SNMP", "Network-device monitoring/management"),
    389: ("LDAP", "Directory service authentication/query"),
    443: ("HTTPS", "TLS-encrypted web/API traffic: most internet services"),
    445: ("SMB", "Windows/Samba file sharing"),
    465: ("SMTPS", "Encrypted mail submission"),
    514: ("Syslog", "Remote system logging"),
    587: ("SMTP", "Authenticated mail submission"),
    631: ("IPP", "Internet Printing Protocol (CUPS)"),
    853: ("DoT", "DNS-over-TLS encrypted resolver"),
    993: ("IMAPS", "Encrypted IMAP mail retrieval"),
    995: ("POP3S", "Encrypted POP3 mail retrieval"),
    1194: ("OpenVPN", "OpenVPN VPN tunnel (usually UDP)"),
    1433: ("MSSQL", "Microsoft SQL Server database"),
    1883: ("MQTT", "MQTT IoT message broker (plaintext)"),
    3306: ("MySQL", "MySQL/MariaDB database"),
    3389: ("RDP", "Microsoft Remote Desktop"),
    5000: ("UPnP/Web", "UPnP control or an alternate web/dev server"),
    5037: ("ADB", "Android Debug Bridge server: local Android debugging/wireless pairing"),
    5228: ("GCM/FCM", "Google Play/Firebase push messaging"),
    5353: ("mDNS", "Local multicast service/device discovery"),
    5432: ("PostgreSQL", "PostgreSQL database"),
    5672: ("AMQP", "RabbitMQ/AMQP message broker"),
    6379: ("Redis", "Redis in-memory cache/database"),
    8080: ("HTTP-alt", "Alternate plain HTTP web/dev/proxy port"),
    8443: ("HTTPS-alt", "Alternate TLS web/admin port"),
    8883: ("MQTT-TLS", "Encrypted MQTT IoT broker"),
    9090: ("Prometheus", "Metrics/monitoring web UI"),
    9200: ("Elasticsearch", "Elasticsearch HTTP API"),
    27017: ("MongoDB", "MongoDB database"),
}

UDP_PORT_INFO: dict[int, tuple[str, str]] = {
    53: ("DNS", "DNS name lookup query/response"),
    67: ("DHCP", "DHCP server: assigns local addresses/gateway/DNS"),
    68: ("DHCP", "DHCP client: requests local addresses/gateway/DNS"),
    123: ("NTP", "Clock synchronization with time servers"),
    137: ("NetBIOS", "Windows LAN name service"),
    138: ("NetBIOS", "Windows LAN datagram/browser service"),
    161: ("SNMP", "Network-device monitoring/management"),
    443: ("QUIC", "HTTP/3 or QUIC encrypted web/API traffic over UDP"),
    500: ("IKE", "IPsec VPN key exchange"),
    1194: ("OpenVPN", "OpenVPN VPN tunnel traffic"),
    4500: ("IPsec-NAT", "IPsec NAT-traversal VPN traffic"),
    5353: ("mDNS", "Local multicast DNS/device discovery (Avahi/phones)"),
    5355: ("LLMNR", "Local multicast name resolution (Windows)"),
    41641: ("Tailscale", "Tailscale WireGuard tunnel traffic"),
}


def _normalize_proto(proto: str) -> str:
    p = (proto or "").strip().lower()
    if p == "tcp6":
        return "tcp"
    if p == "udp6":
        return "udp"
    return p


@functools.lru_cache(maxsize=512)
def _port_service_cached(proto: str, port: str) -> tuple[str, str, str]:
    proto = _normalize_proto(proto)
    raw_port = (port or "").strip()
    if not raw_port or raw_port == "*":
        return ("none", "*", "any port / no peer")
    if (
        not raw_port.isascii()
        or not raw_port.isdigit()
        or len(raw_port) > 5
    ):
        return ("custom", "invalid port", "invalid or out-of-range port number")
    try:
        p = int(raw_port)
    except ValueError:
        return ("custom", "invalid port", "invalid or out-of-range port number")
    if p == 0:
        return ("none", "*", "any port / no peer")
    if p > 65535:
        return ("custom", "invalid port", "invalid or out-of-range port number")
    if proto == "udp":
        if p in UDP_PORT_INFO:
            label, purpose = UDP_PORT_INFO[p]
            return ("known", label, purpose)
    elif p in PORT_INFO:
        label, purpose = PORT_INFO[p]
        return ("known", label, purpose)
    name = ""
    if proto.isascii() and proto.isalnum():
        try:
            name = socket.getservbyport(p, proto)
        except (OSError, OverflowError, ValueError):
            name = ""
    if name:
        label = name.upper() if len(name) <= 12 else name
        return ("known", label, f"registered {proto.upper()} service from /etc/services")
    if p >= 49152 or 32768 <= p <= 60999:
        return ("ephemeral", "ephemeral", "temporary/high client port assigned by the OS")
    if p >= 1024:
        return ("custom", "custom port", "unregistered application-specific port (not a standard service)")
    return ("custom", f"port {p}", "unregistered low/system port")


def port_service(proto: str, port: str) -> tuple[str, str, str]:
    proto_s = _normalize_proto(str(proto or ""))
    raw_port = str(port).strip() if port is not None else ""
    if not raw_port:
        raw_port = "*"
    return _port_service_cached(proto_s, raw_port)


def proc_name(proc_label: str) -> str:
    if not isinstance(proc_label, str):
        return ""
    label = _CONTROL_CHARS_RE.sub("", proc_label).strip()
    pairs = parse_proc_label_pids(label)
    if pairs:
        return pairs[0][0].strip().lower()
    part = label.split(",", 1)[0]
    name = part.split("(", 1)[0]
    return name.strip().lower()


def is_loopback_host(host: str) -> bool:
    return classify_host(host)[0] == "loopback"


def conn_service(conn: Conn) -> tuple[str, str]:
    """Return (short service label, what this connection usually carries)."""
    proto = conn.proto
    proc = proc_name(conn.proc_label)
    if conn.state in ("LISTEN", "UNCONN"):
        kind, label, purpose = port_service(proto, conn.local.port)
        if kind in ("ephemeral", "custom") and proc == "adb":
            return ("ADB", PORT_INFO[5037][1])
        return (label, purpose)
    if is_loopback_host(conn.local.host) and is_loopback_host(conn.remote.host):
        rk, rl, rp = port_service(proto, conn.remote.port)
        lk, ll, lp = port_service(proto, conn.local.port)
        if rk == "known":
            return (f"{rl} (loopback)", rp + "; local-only loopback connection")
        if lk == "known":
            return (f"{ll} (loopback)", lp + "; local-only loopback connection")
        return ("loopback IPC", "local process-to-process connection on loopback; never leaves this machine")
    rk, rl, rp = port_service(proto, conn.remote.port)
    lk, ll, lp = port_service(proto, conn.local.port)
    if lk == "known" and (rk in ("ephemeral", "none") or (conn.state == "ESTAB" and rk != "known")):
        return (ll, lp)
    if rk == "known":
        return (rl, rp)
    if lk == "known":
        return (ll, lp)
    if rk == "ephemeral" and lk == "ephemeral":
        return ("ephemeral P2P", "connection between two temporary/custom ports (P2P or app-specific)")
    if rk == "ephemeral":
        return ("ephemeral", rp)
    return (rl, rp)


PROCESS_ROLES: dict[str, str] = {
    "adb": "Android Debug Bridge server: local Android debugging / wireless pairing",
    "sshd": "OpenSSH server: accepts remote shell/SFTP connections",
    "ssh": "OpenSSH client: encrypted remote shell/SFTP",
    "curl": "curl: command-line HTTP/HTTPS transfer client",
    "wget": "wget: command-line HTTP/HTTPS download client",
    "firefox": "Firefox web browser",
    "firefox-bin": "Firefox web browser",
    "chromium": "Chromium web browser",
    "python": "Python process using network sockets",
    "python3": "Python process using network sockets",
    "bash": "Shell command/script using network tools",
    "sh": "Shell command/script using network tools",
    "git-remote-http": "Git HTTPS remote helper (clone/fetch/push)",
    "kdeconnectd": "KDE Connect: phone/desktop integration on the LAN",
    "avahi-daemon": "Avahi: mDNS/DNS-SD local device discovery",
    "chronyd": "chrony: NTP clock synchronization",
    "dnsmasq": "dnsmasq: local DNS/DHCP service",
    "systemd-resolved": "systemd-resolved: local DNS resolver",
}


def process_purpose(proc_label: str) -> str:
    name = proc_name(proc_label)
    if name in PROCESS_ROLES:
        return PROCESS_ROLES[name]
    base = re.sub(r"[\d.]+$", "", name)
    if base in PROCESS_ROLES:
        return PROCESS_ROLES[base]
    if name in ("?", ""):
        return "Process hidden (owned by root/another user); check ps/lsof for its owner"
    return f"{name or 'unknown'}: application-specific process; purpose depends on the app/service"


# --------------------------------------------------------------------------
# /proc process details
# --------------------------------------------------------------------------

def _read_text_file(path: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def proc_details(pid: int) -> dict:
    """Read safe, non-throwing process details from /proc/<pid>.

    Unreadable fields (for example root-owned processes) fall back to empty
    strings, an empty cmdline list, or None for uid.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return {
            "pid": None,
            "comm": "",
            "exe": "",
            "cwd": "",
            "cmdline": [],
            "command": "",
            "user": "",
            "uid": None,
        }
    base = f"/proc/{pid}"
    comm = ""
    comm_text = _read_text_file(f"{base}/comm")
    if comm_text is not None:
        comm = comm_text.strip()

    exe = ""
    try:
        exe = os.readlink(f"{base}/exe")
    except OSError:
        exe = ""
    if exe.endswith(" (deleted)"):
        exe = exe[: -len(" (deleted)")]

    cwd = ""
    try:
        cwd = os.readlink(f"{base}/cwd")
    except OSError:
        cwd = ""

    cmdline: list[str] = []
    try:
        with open(f"{base}/cmdline", "rb") as fh:
            raw = fh.read()
    except OSError:
        raw = b""
    if raw:
        parts = raw.split(b"\0")
        while parts and parts[-1] == b"":
            parts.pop()
        cmdline = [part.decode("utf-8", errors="replace") for part in parts]

    command = " ".join(cmdline) if cmdline else comm

    uid: int | None = None
    user = ""
    status = _read_text_file(f"{base}/status")
    if status:
        for line in status.splitlines():
            if line.startswith("Uid:"):
                fields = line.split()
                if len(fields) >= 2:
                    try:
                        uid = int(fields[1])
                    except ValueError:
                        uid = None
                break
    if uid is not None:
        try:
            user = pwd.getpwuid(uid).pw_name
        except (KeyError, OSError):
            user = str(uid)

    return {
        "pid": pid,
        "comm": comm,
        "exe": exe,
        "cmdline": cmdline,
        "command": command,
        "cwd": cwd,
        "uid": uid,
        "user": user,
    }


def proc_details_for_label(proc_label: str) -> dict | None:
    """Return proc_details() for the first pid embedded in a netwatch proc label."""
    pairs = parse_proc_label_pids(proc_label)
    if not pairs:
        return None
    return proc_details(pairs[0][1])


# --------------------------------------------------------------------------
# Interface counters / speeds
# --------------------------------------------------------------------------

def read_dev_bytes() -> dict[str, tuple[int, int]]:
    stats: dict[str, tuple[int, int]] = {}
    try:
        with open("/proc/net/dev", "r", encoding="utf-8", errors="replace") as fh:
            lines = list(fh)
    except OSError:
        return stats
    for line in lines:
        if ":" not in line:
            continue
        name, data = line.split(":", 1)
        name = name.strip()
        if not name:
            continue
        fields = data.split()
        if len(fields) < 16:
            continue
        try:
            stats[name] = (int(fields[0]), int(fields[8]))
        except (ValueError, IndexError):
            # Ignore this malformed line but keep parsing remaining interfaces.
            continue
    return stats


def all_interfaces() -> list[str]:
    try:
        return sorted(os.listdir("/sys/class/net"))
    except OSError:
        return sorted(read_dev_bytes().keys())


def auto_interfaces() -> list[str]:
    names = [n for n in all_interfaces() if n != "lo"]
    active: list[str] = []
    up: list[str] = []
    for name in names:
        base = f"/sys/class/net/{name}"
        try:
            with open(base + "/flags", "r", encoding="utf-8") as fh:
                flags = int(fh.read().strip(), 0)
        except (OSError, ValueError):
            flags = 0
        try:
            with open(base + "/carrier", "r", encoding="utf-8") as fh:
                carrier = int(fh.read().strip())
        except (OSError, ValueError):
            carrier = 0
        try:
            with open(base + "/operstate", "r", encoding="utf-8") as fh:
                oper = fh.read().strip()
        except OSError:
            oper = ""
        if flags & 1:
            up.append(name)
            if carrier == 1 and oper != "down":
                active.append(name)
    if active:
        return active
    if up:
        return up
    return names or ["lo"]


def resolve_interfaces(options: list[str] | None) -> list[str] | None:
    """Return explicit interface list, or None for auto selection."""
    if not options:
        return None
    names: list[str] = []
    known = set(all_interfaces()) | set(read_dev_bytes().keys())
    for item in options:
        for part in item.split(","):
            part = part.strip()
            if not part or part == "auto":
                continue
            if part == "all":
                for name in all_interfaces():
                    if name not in names:
                        names.append(name)
                continue
            if part not in known:
                raise ValueError(f"unknown interface: {part}")
            if part not in names:
                names.append(part)
    if not names:
        return None
    return names


class Meter:
    def __init__(self, forced: list[str] | None):
        self.forced = forced
        self.ifaces: list[str] = []
        self.prev: tuple[int, int] | None = None
        self.prev_t: float | None = None
        self.rx_bps = 0.0
        self.tx_bps = 0.0
        self.rx_total = 0
        self.tx_total = 0

    def reset_baseline(self) -> None:
        self.prev = None
        self.prev_t = None

    def sample(self) -> list[str]:
        ifaces = list(self.forced) if self.forced else list(auto_interfaces())
        stats = read_dev_bytes()
        missing = any(name not in stats for name in ifaces)
        rx = sum(stats.get(name, (0, 0))[0] for name in ifaces)
        tx = sum(stats.get(name, (0, 0))[1] for name in ifaces)
        now = time.monotonic()
        changed = bool(self.ifaces) and set(ifaces) != set(self.ifaces)
        if self.prev is None or self.prev_t is None or changed or missing:
            # Baseline reset: new/removed interfaces or a missing counter can
            # otherwise produce huge bogus deltas when an interface appears.
            self.rx_bps = 0.0
            self.tx_bps = 0.0
            if missing:
                self.prev = None
                self.prev_t = None
            else:
                self.prev = (rx, tx)
                self.prev_t = now
            self.rx_total = rx
            self.tx_total = tx
            self.ifaces = ifaces
            return self.ifaces
        dt = now - self.prev_t
        if not math.isfinite(dt) or dt < MIN_METER_DT:
            # Too-short sampling interval: keep the previous baseline/rate
            # instead of amplifying counter noise into a spike.
            self.rx_total = rx
            self.tx_total = tx
            self.ifaces = ifaces
            return self.ifaces
        drx = max(0, rx - self.prev[0])
        dtx = max(0, tx - self.prev[1])
        self.rx_bps = drx * 8.0 / dt
        self.tx_bps = dtx * 8.0 / dt
        self.prev = (rx, tx)
        self.prev_t = now
        self.rx_total = rx
        self.tx_total = tx
        self.ifaces = ifaces
        return self.ifaces


# --------------------------------------------------------------------------
# OpenSnitch status
# --------------------------------------------------------------------------

def opensnitch_status() -> str:
    found: set[str] = set()
    try:
        entries = os.listdir("/proc")
    except OSError:
        entries = []
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/comm", "r", encoding="utf-8", errors="replace") as fh:
                comm = fh.read().strip()
        except OSError:
            continue
        if comm in ("opensnitchd", "opensnitch-ui"):
            found.add(comm)
        elif comm.startswith("python"):
            # Gatekeeper replaces /usr/bin/opensnitch-ui, so recognise its
            # process command line as a UI too.
            try:
                with open(f"/proc/{entry}/cmdline", "rb") as fh:
                    argv = [
                        part.decode("utf-8", "replace")
                        for part in fh.read().split(b"\0")
                        if part
                    ]
                is_gatekeeper = any(
                    (
                        argv[i] == "-m"
                        and i + 1 < len(argv)
                        and argv[i + 1] == "gatekeeper"
                    )
                    or (i == 0 and os.path.basename(argv[i]) == "gatekeeper")
                    for i in range(len(argv))
                )
                if is_gatekeeper:
                    found.add("gatekeeper-ui")
            except OSError:
                pass
    if "opensnitchd" in found and (
        "opensnitch-ui" in found or "gatekeeper-ui" in found
    ):
        return "ON (daemon+UI)"
    if "opensnitchd" in found:
        return "ON (daemon only)"
    if "opensnitch-ui" in found or "gatekeeper-ui" in found:
        return "UI only (daemon off)"
    return "OFF"


# --------------------------------------------------------------------------
# Formatting
# --------------------------------------------------------------------------

def fmt_rate(bps: float) -> str:
    value = max(0.0, float(bps))
    units = ("b/s", "kb/s", "Mb/s", "Gb/s", "Tb/s")
    for unit in units:
        if value < 1000.0 or unit == units[-1]:
            if unit == "b/s":
                return f"{value:.0f} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1000.0
    return f"{value:.2f} {units[-1]}"


def fmt_bytes(n: int) -> str:
    value = float(max(0, n))
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{value:.0f} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} {units[-1]}"


def mask_host(host: str) -> str:
    if host in ("*", "0.0.0.0", "[::]", "::"):
        return "*"
    if host.startswith("["):
        return "[x:x:x:x]"
    if "." in host:
        return "x.x.x.x"
    return "<masked>"


def fmt_endpoint(ep: Endpoint, mask: bool) -> str:
    if not mask:
        return f"{ep.host}:{ep.port}"
    port = "*" if ep.port in ("*", "") else "***"
    if ep.host in ("*", "0.0.0.0", "[::]", "::"):
        return f"*:{port}"
    return f"{mask_host(ep.host)}:{port}"


def fit(text: str, width: int) -> str:
    if width <= 0:
        return ""
    text = text.replace("\t", " ")
    if len(text) <= width:
        return text.ljust(width)
    if width == 1:
        return text[:1]
    return text[: width - 1] + "~"


COLUMN_TITLES = {
    "proc": "PROCESS",
    "local": "LOCAL",
    "remote": "REMOTE",
    "service": "SERVICE",
    "whois": "WHOIS",
    "state": "STATE",
}


def column_layout(width: int) -> list[tuple[str, int]]:
    """Responsive table columns; descriptions get generous room on wide screens."""
    if width >= 150:
        fixed = {"proc": 20, "service": 20, "whois": 32, "state": 11}
        order = ("proc", "local", "remote", "service", "whois", "state")
    elif width >= 125:
        fixed = {"proc": 18, "service": 17, "whois": 26, "state": 10}
        order = ("proc", "local", "remote", "service", "whois", "state")
    elif width >= 105:
        fixed = {"proc": 16, "service": 14, "whois": 21, "state": 10}
        order = ("proc", "local", "remote", "service", "whois", "state")
    elif width >= 85:
        fixed = {"proc": 13, "service": 12, "whois": 13, "state": 9}
        order = ("proc", "local", "remote", "service", "whois", "state")
    elif width >= 68:
        fixed = {"proc": 12, "service": 12, "state": 9}
        order = ("proc", "local", "remote", "service", "state")
    else:
        fixed = {"proc": 9, "state": 7}
        order = ("proc", "local", "remote", "state")
    gaps = 2 * (len(order) - 1)
    rem = max(12, width - sum(fixed.values()) - gaps)
    local_w = int(rem * 0.45)
    remote_w = rem - local_w
    layout: list[tuple[str, int]] = []
    for key in order:
        if key == "local":
            layout.append((key, local_w))
        elif key == "remote":
            layout.append((key, remote_w))
        else:
            layout.append((key, fixed[key]))
    return layout


def col_header(width: int) -> str:
    return "  ".join(
        fit(COLUMN_TITLES[key], col_w) for key, col_w in column_layout(width)
    ).rstrip()


def conn_key(conn: Conn) -> tuple[str, ...]:
    base = (
        conn.proto,
        conn.state,
        conn.local.host,
        conn.local.port,
        conn.remote.host,
        conn.remote.port,
        conn.proc_label,
    )
    inode = getattr(conn, "inode", None)
    if inode not in (None, "", "0"):
        return base + (f"inode:{inode}",)
    fd = getattr(conn, "fd", None)
    if isinstance(fd, int) and fd >= 0:
        return base + (f"fd:{fd}",)
    return base


def conn_fields(conn: Conn, mask: bool, enricher: Enricher | None) -> dict[str, str]:
    service, _purpose = conn_service(conn)
    if mask:
        service = "***"
        who = "***"
    else:
        who = whois_text(primary_host(conn), False, enricher)
    return {
        "proc": conn.proc_label,
        "local": fmt_endpoint(conn.local, mask),
        "remote": fmt_endpoint(conn.remote, mask),
        "service": service,
        "whois": who,
        "state": f"{conn.proto} {conn.state}",
    }


def conn_line(
    conn: Conn, mask: bool, width: int, enricher: Enricher | None = None,
) -> str:
    fields = conn_fields(conn, mask, enricher)
    return "  ".join(
        fit(fields[key], col_w) for key, col_w in column_layout(width)
    ).rstrip()


def _detail_port_desc(proto: str, port: str, mask: bool) -> str:
    if mask:
        return "***"
    if not port or port in ("*", "0"):
        return "any port / no peer"
    _kind, label, purpose = port_service(proto, port)
    return f"{label}: {purpose}"


def detail_lines(
    conn: Conn, mask: bool, enricher: Enricher | None,
    position: int | None = None, total: int | None = None,
) -> list[str]:
    service, purpose = conn_service(conn)
    local_s = fmt_endpoint(conn.local, mask)
    remote_s = fmt_endpoint(conn.remote, mask)
    local_desc = _detail_port_desc(conn.proto, conn.local.port, mask)
    remote_desc = _detail_port_desc(conn.proto, conn.remote.port, mask)
    who = whois_text(primary_host(conn), mask, enricher)
    if mask:
        service = "***"
        purpose = "***"
    label = "SELECTED"
    if position is not None and total:
        label = f"SELECTED {position}/{total}"
    return [
        f" {label}   {conn.proc_label}   {conn.proto.upper()} {conn.state}",
        f" LOCAL   {local_s}   [{local_desc}]",
        f" REMOTE  {remote_s}   [{remote_desc}]",
        f" WHOIS   {who}",
        f" PORTS   {service} - {purpose}",
        f" USE     {process_purpose(conn.proc_label)}",
    ]


def wrap_detail_lines(lines: list[str], width: int) -> list[str]:
    """Word-wrap detail lines, aligning continuation text under the value."""
    width = max(24, width)
    out: list[str] = []
    for line in lines:
        match = re.match(r"^( [A-Z]+)\s+(.*)$", line)
        if match:
            label_len = len(match.group(1))
            prefix = match.group(1) + " " * (max(1, 8 - label_len) if label_len <= 8 else 2)
            body = match.group(2)
        else:
            prefix = " "
            body = line.strip()
        body_width = max(12, width - len(prefix))
        parts = textwrap.wrap(
            body,
            width=body_width,
            break_long_words=True,
            break_on_hyphens=False,
            replace_whitespace=True,
            drop_whitespace=True,
        ) or [""]
        out.append(prefix + parts[0])
        indent = " " * len(prefix)
        for part in parts[1:]:
            out.append(indent + part)
    return out


def make_view(
    meter: Meter, groups: dict[str, list[Conn]], osn: str,
    mask: bool, paused: bool, interval: float,
    enricher: Enricher | None = None,
) -> dict:
    in_listen = groups["in_listen"]
    in_est = groups["in_est"]
    outbound = groups["outbound"]
    other = groups["other"]
    in_total = len(in_listen) + len(in_est)
    sections = [
        (f"INBOUND ({in_total})  listening {len(in_listen)} / established {len(in_est)}", in_listen + in_est),
        (f"OUTBOUND ({len(outbound)})", outbound),
        (f"UDP / OTHER ({len(other)})", other),
    ]
    return {
        "host": socket.gethostname(),
        "ifaces": list(meter.ifaces),
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "rx_bps": meter.rx_bps,
        "tx_bps": meter.tx_bps,
        "rx_total": meter.rx_total,
        "tx_total": meter.tx_total,
        "osn": osn,
        "mask": mask,
        "paused": paused,
        "interval": interval,
        "sections": sections,
        "enricher": enricher,
    }


def flatten_conns(view: dict) -> list[Conn]:
    rows: list[Conn] = []
    for _title, conns in view["sections"]:
        rows.extend(conns)
    return rows


def find_selection(
    view: dict, sel_key: tuple[str, ...] | None, sel_idx: int,
    prefer_public: bool = False,
) -> tuple[tuple[str, ...] | None, int]:
    flat = flatten_conns(view)
    if not flat:
        return None, 0
    keys = [conn_key(c) for c in flat]
    if sel_key in keys:
        idx = keys.index(sel_key)
        return sel_key, idx
    if prefer_public:
        for i, conn in enumerate(flat):
            if is_public_host(primary_host(conn)):
                return keys[i], i
    idx = min(max(sel_idx, 0), len(flat) - 1)
    return keys[idx], idx


def collect_view(
    meter: Meter, mask: bool, paused: bool, interval: float,
    enricher: Enricher | None = None,
) -> dict:
    groups = group_connections(load_conns())
    if enricher is not None and not mask:
        for rows in groups.values():
            enricher.prefetch(rows)
    return make_view(meter, groups, opensnitch_status(), mask, paused, interval, enricher)
