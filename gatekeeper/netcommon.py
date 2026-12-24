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
import subprocess
import textwrap
import threading
import time
from dataclasses import dataclass

SAMPLE_DELAY = 0.3
PROC_RE = re.compile(r'\("([^"]*)",pid=(\d+)')
UNKNOWN_PROC = "?"
_PROC_LABEL_PID_RE = re.compile(r"([^,()]+?)\((\d+)\)")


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


def parse_proc_label(field: str) -> str:
    matches = PROC_RE.findall(field)
    if not matches:
        return UNKNOWN_PROC
    by_name: dict[str, list[str]] = {}
    seen: set[tuple[str, str]] = set()
    for name, pid in matches:
        name = name or "?"
        # `ss` repeats the same process for every file descriptor on a
        # socket; deduplicate (name, pid) pairs so a normal app never turns
        # into an anonymous collapsed "appx2" label.
        if (name, pid) in seen:
            continue
        seen.add((name, pid))
        by_name.setdefault(name, []).append(pid)
    labels = []
    for name, pids in by_name.items():
        if len(pids) == 1:
            labels.append(f"{name}({pids[0]})")
        else:
            # Keep a concrete pid for /proc lookup while preserving the
            # count of distinct processes sharing this socket.
            labels.append(f"{name}({pids[0]})x{len(pids)}")
    return ",".join(labels)


def parse_proc_label_pids(label: str) -> list[tuple[str, int]]:
    """Extract (name, pid) pairs from a netwatch proc label like 'foo(123)'."""
    if not label:
        return []
    out: list[tuple[str, int]] = []
    for name, pid in _PROC_LABEL_PID_RE.findall(label):
        clean = name.strip()
        if clean:
            out.append((clean, int(pid)))
    return out


def _run_ss() -> str | None:
    try:
        # -i adds per-socket TCP info (bytes_sent / bytes_received), which lets
        # the GUI calculate live per-connection upload/download speeds.
        res = subprocess.run(
            ["ss", "-H", "-tunap", "-n", "-i"],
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


def parse_ss_output(text: str) -> list[Conn]:
    """Parse ``ss -H -tunap -n -i`` output into Conn objects.

    Socket lines are followed by indented TCP info lines containing cumulative
    ``bytes_sent``/``bytes_received`` counters (not present for listeners/UDP).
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
        parts = raw.split()
        if len(parts) < 6:
            continue
        proto, state, _rq, _sq, local_s, remote_s = parts[:6]
        proto = proto.lower()
        if proto not in ("tcp", "udp"):
            continue
        finalize(last)
        proc_field = " ".join(parts[6:])
        conn = Conn(
            proto=proto,
            state=state.upper(),
            local=split_endpoint(local_s),
            remote=split_endpoint(remote_s),
            proc_label=parse_proc_label(proc_field),
        )
        conns.append(conn)
        last = conn
    finalize(last)
    return conns


def _proc_net_fallback() -> list[Conn]:
    """Very small /proc/net fallback, used only when `ss` is unavailable."""
    inode_proc: dict[str, str] = {}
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
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:[") and link.endswith("]"):
                inode_proc.setdefault(link[8:-1], f"{comm}({pid})")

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
            conns.append(Conn(proto, state, local, remote, inode_proc.get(inode, UNKNOWN_PROC)))
    return conns


def load_conns() -> list[Conn]:
    try:
        text = _run_ss()
        if text is None:
            return _proc_net_fallback()
        return parse_ss_output(text)
    except UnicodeDecodeError:
        return _proc_net_fallback()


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


def group_connections(conns: list[Conn]) -> dict[str, list[Conn]]:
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
    try:
        res = subprocess.run(
            ["whois", "-H", host],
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


def _safe_timestamp(value: object) -> float | None:
    """Convert a cache timestamp safely; reject bools, overflow and non-finite."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        ts = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(ts):
        return None
    return ts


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
        ts = _safe_timestamp(entry.get("ts"))
        if ts is None:
            continue
        max_age = ttl if entry.get("ok") else fail_ttl
        if now - ts < max_age:
            kept[key] = entry
    if len(kept) > CACHE_MAX_ENTRIES:
        newest = sorted(
            kept.items(),
            key=lambda item: _safe_timestamp(item[1].get("ts")) or 0.0,
            reverse=True,
        )
        kept = dict(newest[:CACHE_MAX_ENTRIES])
    return kept


class Enricher:
    """Background, cached WHOIS lookups; never blocks the live UI."""

    def __init__(self, enabled: bool = True, timeout: float = 6.0):
        self.timeout = max(1.0, float(timeout))
        self.enabled = bool(enabled) and shutil.which("whois") is not None
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.entries: dict[str, dict] = {}
        self.pending: set[str] = set()
        self.queue: "queue.Queue[str]" = queue.Queue()
        self.workers_started = False
        self.save_lock = threading.Lock()
        self.cache_path = _whois_cache_path()
        self._load()

    def _load(self) -> None:
        if not self.enabled:
            return
        data = _load_cache_json(self.cache_path)
        if data is None:
            return
        raw = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(raw, dict):
            return
        now = time.time()
        candidates: dict[str, dict] = {}
        for host, entry in raw.items():
            if not isinstance(host, str) or not isinstance(entry, dict):
                continue
            summary = entry.get("summary")
            ts = entry.get("ts")
            ok = bool(entry.get("ok"))
            safe_ts = _safe_timestamp(ts)
            if not isinstance(summary, str) or safe_ts is None:
                continue
            candidates[host] = {"ts": safe_ts, "ok": ok, "summary": summary}
        pruned = _prune_cache_entries(candidates, WHOIS_TTL, WHOIS_FAIL_TTL, now)
        self.entries.update(pruned)

    def _save(self) -> None:
        with self.lock:
            entries = dict(self.entries)
        entries = _prune_cache_entries(entries, WHOIS_TTL, WHOIS_FAIL_TTL)
        with self.save_lock:
            try:
                directory = os.path.dirname(self.cache_path)
                os.makedirs(directory, mode=0o700, exist_ok=True)
                try:
                    os.chmod(directory, 0o700)
                except OSError:
                    pass
                tmp = f"{self.cache_path}.{os.getpid()}.{threading.get_ident()}.tmp"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(
                        {"version": 1, "entries": entries},
                        fh,
                        separators=(",", ":"),
                        sort_keys=True,
                    )
                os.replace(tmp, self.cache_path)
            except OSError:
                pass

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
            try:
                ok, summary = query_whois(host, self.timeout)
            except Exception:
                ok, summary = False, "whois error"
            with self.cond:
                self.entries[host] = {"ts": time.time(), "ok": ok, "summary": summary}
                self.pending.discard(host)
                self.cond.notify_all()
            self._save()

    def lookup(self, host: str) -> tuple[str, str]:
        cat, label = classify_host(host)
        if cat is not None:
            return ("local", label)
        if not self.enabled:
            return ("disabled", "whois unavailable")
        key = normalize_host(host)
        now = time.time()
        with self.cond:
            entry = self.entries.get(key)
            if entry:
                max_age = WHOIS_TTL if entry.get("ok") else WHOIS_FAIL_TTL
                if now - float(entry.get("ts", 0)) < max_age:
                    state = "ok" if entry.get("ok") else "error"
                    summary = str(entry.get("summary", ""))
                    # Older cache entries included a trailing "net:NAME"; keep
                    # the concise org/country/ASN part for readable columns.
                    summary = re.sub(r"\s+net:\S+", "", summary).strip()
                    return (state, summary)
            if key in self.pending:
                return ("pending", "whois lookup...")
            self.pending.add(key)
            if not self.workers_started:
                self._start_workers()
            self.queue.put(key)
        return ("pending", "whois lookup...")

    def prefetch(self, conns: list[Conn]) -> None:
        seen: set[str] = set()
        for conn in conns:
            for ep in (conn.local, conn.remote):
                if classify_host(ep.host)[0] is not None:
                    continue
                key = normalize_host(ep.host)
                if key and key not in seen:
                    seen.add(key)
                    self.lookup(ep.host)

    def pending_count(self) -> int:
        with self.lock:
            return len(self.pending)

    def wait_all(self, timeout: float = 12.0) -> None:
        end = time.monotonic() + max(0.0, timeout)
        with self.cond:
            while self.pending:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    break
                self.cond.wait(min(remaining, 0.5))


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


def _query_ptr_socket(ip: str, timeout: float) -> tuple[bool, str]:
    """Fallback reverse lookup when `getent` is not available."""
    result: list[tuple[bool, str]] = []

    def run() -> None:
        try:
            name, _aliases, _addrs = socket.gethostbyaddr(ip)
        except OSError:
            result.append((False, "no PTR record"))
        except Exception:
            result.append((False, "PTR error"))
        else:
            result.append((True, name.rstrip(".")))

    thread = threading.Thread(
        target=run, name="netwatch-ptr-gethostbyaddr", daemon=True
    )
    thread.start()
    thread.join(max(0.1, timeout))
    if not result:
        return False, "PTR timed out/blocked"
    return result[0]


def query_ptr(host: str, timeout: float) -> tuple[bool, str]:
    """Run a cancellable reverse DNS lookup for a public IP using `getent`."""
    ip = normalize_host(host)
    try:
        res = subprocess.run(
            ["getent", "hosts", ip],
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
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.entries: dict[str, dict] = {}
        self.pending: set[str] = set()
        self.queue: "queue.Queue[str]" = queue.Queue()
        self.workers_started = False
        self.save_lock = threading.Lock()
        self.cache_path = _ptr_cache_path()
        self._load()

    def _load(self) -> None:
        if not self.enabled:
            return
        data = _load_cache_json(self.cache_path)
        if data is None:
            return
        raw = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(raw, dict):
            return
        now = time.time()
        candidates: dict[str, dict] = {}
        for host, entry in raw.items():
            if not isinstance(host, str) or not isinstance(entry, dict):
                continue
            name = entry.get("name")
            ts = entry.get("ts")
            ok = bool(entry.get("ok"))
            safe_ts = _safe_timestamp(ts)
            if not isinstance(name, str) or safe_ts is None:
                continue
            candidates[host] = {"ts": safe_ts, "ok": ok, "name": name}
        pruned = _prune_cache_entries(candidates, PTR_TTL, PTR_FAIL_TTL, now)
        self.entries.update(pruned)

    def _save(self) -> None:
        with self.lock:
            entries = dict(self.entries)
        entries = _prune_cache_entries(entries, PTR_TTL, PTR_FAIL_TTL)
        with self.save_lock:
            try:
                directory = os.path.dirname(self.cache_path)
                os.makedirs(directory, mode=0o700, exist_ok=True)
                try:
                    os.chmod(directory, 0o700)
                except OSError:
                    pass
                tmp = f"{self.cache_path}.{os.getpid()}.{threading.get_ident()}.tmp"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(
                        {"version": 1, "entries": entries},
                        fh,
                        separators=(",", ":"),
                        sort_keys=True,
                    )
                os.replace(tmp, self.cache_path)
            except OSError:
                pass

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
            try:
                ok, name = query_ptr(host, self.timeout)
            except Exception:
                ok, name = False, "PTR error"
            with self.cond:
                self.entries[host] = {"ts": time.time(), "ok": ok, "name": name}
            try:
                self._save()
            finally:
                with self.cond:
                    self.pending.discard(host)
                    self.cond.notify_all()

    def lookup(self, host: str) -> tuple[str, str]:
        cat, label = classify_host(host)
        if cat is not None:
            return ("local", label)
        if not self.enabled:
            return ("disabled", "PTR unavailable")
        key = normalize_host(host)
        now = time.time()
        with self.cond:
            entry = self.entries.get(key)
            if entry:
                max_age = PTR_TTL if entry.get("ok") else PTR_FAIL_TTL
                if now - float(entry.get("ts", 0)) < max_age:
                    state = "ok" if entry.get("ok") else "error"
                    return (state, str(entry.get("name", "")))
            if key in self.pending:
                return ("pending", "PTR lookup...")
            self.pending.add(key)
            if not self.workers_started:
                self._start_workers()
            self.queue.put(key)
        return ("pending", "PTR lookup...")

    def prefetch(self, conns: list[Conn]) -> None:
        seen: set[str] = set()
        for conn in conns:
            for ep in (conn.local, conn.remote):
                if classify_host(ep.host)[0] is not None:
                    continue
                key = normalize_host(ep.host)
                if key and key not in seen:
                    seen.add(key)
                    self.lookup(ep.host)

    def pending_count(self) -> int:
        with self.lock:
            return len(self.pending)

    def wait_all(self, timeout: float = 6.0) -> None:
        end = time.monotonic() + max(0.0, timeout)
        with self.cond:
            while self.pending:
                remaining = end - time.monotonic()
                if remaining <= 0:
                    break
                self.cond.wait(min(remaining, 0.5))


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
    part = proc_label.split(",", 1)[0]
    name = part.split("(", 1)[0]
    name = re.sub(r"x\d+$", "", name)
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
            for line in fh:
                if ":" not in line:
                    continue
                name, data = line.split(":", 1)
                fields = data.split()
                if len(fields) >= 16:
                    stats[name.strip()] = (int(fields[0]), int(fields[8]))
    except (OSError, ValueError):
        pass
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
        ifaces = self.forced if self.forced else auto_interfaces()
        stats = read_dev_bytes()
        rx = sum(stats.get(name, (0, 0))[0] for name in ifaces)
        tx = sum(stats.get(name, (0, 0))[1] for name in ifaces)
        now = time.monotonic()
        if self.prev is None or self.prev_t is None:
            self.rx_bps = 0.0
            self.tx_bps = 0.0
        else:
            dt = now - self.prev_t
            if dt > 0:
                drx = max(0, rx - self.prev[0])
                dtx = max(0, tx - self.prev[1])
                self.rx_bps = drx * 8.0 / dt
                self.tx_bps = dtx * 8.0 / dt
        self.prev = (rx, tx)
        self.prev_t = now
        self.rx_total = rx
        self.tx_total = tx
        self.ifaces = list(ifaces)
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
    return (
        conn.proto,
        conn.state,
        conn.local.host,
        conn.local.port,
        conn.remote.host,
        conn.remote.port,
        conn.proc_label,
    )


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
    if enricher is not None:
        for rows in groups.values():
            enricher.prefetch(rows)
    return make_view(meter, groups, opensnitch_status(), mask, paused, interval, enricher)
