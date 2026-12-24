"""Background network sampler and friendly destination descriptions for the GUI.

All blocking work (socket parsing, WHOIS, reverse DNS, /proc reads) happens in
worker threads; the Qt GUI only ever receives immutable snapshots via a signal.
"""

from __future__ import annotations

import logging
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable

from .. import netcommon
from ..rules import (
    endpoint_protocol,
    friendly_app_name,
    is_remote_access_identifier,
    normalize_domain,
)
from .appinfo import AppInfo, app_info

LOG = logging.getLogger("gatekeeper.model")

# ISO 3166-1 alpha-2 codes we are likely to see in WHOIS data.  Anything else
# is shown as the two-letter code.
COUNTRY_NAMES = {
    "AD": "Andorra", "AE": "United Arab Emirates", "AR": "Argentina",
    "AT": "Austria", "AU": "Australia", "BE": "Belgium", "BG": "Bulgaria",
    "BR": "Brazil", "CA": "Canada", "CH": "Switzerland", "CL": "Chile",
    "CN": "China", "CO": "Colombia", "CZ": "Czechia", "DE": "Germany",
    "DK": "Denmark", "EE": "Estonia", "EG": "Egypt", "ES": "Spain",
    "FI": "Finland", "FR": "France", "GB": "United Kingdom", "GR": "Greece",
    "HK": "Hong Kong", "HR": "Croatia", "HU": "Hungary", "ID": "Indonesia",
    "IE": "Ireland", "IL": "Israel", "IN": "India", "IS": "Iceland",
    "IT": "Italy", "JP": "Japan", "KE": "Kenya", "KR": "South Korea",
    "LT": "Lithuania", "LU": "Luxembourg", "LV": "Latvia", "MX": "Mexico",
    "MY": "Malaysia", "NG": "Nigeria", "NL": "Netherlands", "NO": "Norway",
    "NZ": "New Zealand", "PH": "Philippines", "PK": "Pakistan",
    "PL": "Poland", "PT": "Portugal", "RO": "Romania", "RS": "Serbia",
    "RU": "Russia", "SA": "Saudi Arabia", "SE": "Sweden", "SG": "Singapore",
    "SI": "Slovenia", "SK": "Slovakia", "TH": "Thailand", "TR": "Türkiye",
    "TW": "Taiwan", "UA": "Ukraine", "US": "United States",
    "VN": "Vietnam", "ZA": "South Africa",
}

_WHOIS_PARTS = re.compile(
    r"^(?P<owner>.*?)(?:\s*\[(?P<cc>[A-Za-z]{2})\])?(?:\s+(?P<asn>AS\s*\d+))?\s*$"
)
_PROC_PID_RE = re.compile(r'\("([^"]*)",pid=(\d+)')


def country_name(code: str) -> str:
    code = (code or "").strip().upper()
    if not code:
        return ""
    return COUNTRY_NAMES.get(code, code)


def parse_whois_summary(summary: str) -> tuple[str, str, str]:
    """Split netcommon's WHOIS summary into (owner, country_code, asn)."""
    summary = re.sub(r"\s+net:\S+", "", summary or "").strip()
    if not summary:
        return "", "", ""
    match = _WHOIS_PARTS.match(summary)
    if not match:
        return summary, "", ""
    owner = (match.group("owner") or "").strip(" ,;-")
    code = (match.group("cc") or "").upper()
    asn = (match.group("asn") or "").replace(" ", "")
    return owner, code, asn


@dataclass(frozen=True)
class DestinationInfo:
    host: str
    category: str
    category_label: str
    ptr_state: str = ""
    ptr_text: str = ""
    whois_state: str = ""
    whois_raw: str = ""
    owner: str = ""
    country_code: str = ""
    country: str = ""
    asn: str = ""
    plain: str = "Unknown destination"

    @property
    def display_plain(self) -> str:
        return self.plain or "Unknown destination"

    @property
    def parenthetical(self) -> str:
        """Secondary owner/country/ASN summary for details views."""
        bits = []
        if self.owner:
            bits.append(self.owner)
        if self.country:
            bits.append(self.country)
        if self.asn:
            bits.append(self.asn)
        return " · ".join(bits)


class DestinationResolver:
    """Non-blocking WHOIS + PTR enrichment shared by live view and prompts."""

    def __init__(self, enabled: bool = True, whois_timeout: float = 6.0):
        self.enabled = bool(enabled)
        try:
            self.enricher = netcommon.Enricher(
                enabled=self.enabled, timeout=whois_timeout
            )
        except Exception:  # pragma: no cover - corrupt cache/startup safety
            LOG.exception("WHOIS cache unavailable; continuing with lookups disabled")
            self.enricher = netcommon.Enricher(enabled=False, timeout=whois_timeout)
        try:
            self.ptr = netcommon.PtrResolver(enabled=self.enabled)
        except Exception:  # pragma: no cover - old netcommon fallback
            LOG.exception("PTR cache unavailable; continuing without reverse DNS")
            self.ptr = None

    def prefetch(self, hosts: Iterable[str]) -> None:
        for host in hosts:
            if host:
                self.lookup(host)

    def pending_count(self) -> int:
        count = self.enricher.pending_count()
        if self.ptr is not None:
            try:
                count += self.ptr.pending_count()
            except Exception:
                pass
        return count

    def lookup(self, host: str) -> DestinationInfo:
        raw_host = (host or "").strip()
        cat, label = netcommon.classify_host(raw_host)
        friendly_local = {
            "loopback": "This computer",
            "wildcard": "This computer",
            "unknown": "Unknown destination",
            "name": raw_host,
            "private": "Local network / tether",
            "link-local": "Local network (phone/LAN)",
            "multicast": "Local network",
            "reserved": "Reserved address",
        }
        if cat is not None:
            plain = friendly_local.get(cat, label or raw_host)
            return DestinationInfo(
                host=raw_host,
                category=str(cat),
                category_label=label,
                plain=plain,
            )
        # Public IP: WHOIS and PTR lookups are queued in background workers.
        whois_state, whois_raw = self.enricher.lookup(raw_host)
        ptr_state, ptr_text = ("", "")
        if self.ptr is not None:
            try:
                ptr_state, ptr_text = self.ptr.lookup(raw_host)
            except Exception:
                ptr_state, ptr_text = ("", "")
        owner, code, asn = ("", "", "")
        if whois_state == "ok":
            owner, code, asn = parse_whois_summary(whois_raw)
        country = country_name(code)
        ptr_host = ""
        if ptr_state == "ok" and ptr_text and "\n" not in ptr_text:
            ptr_host = ptr_text
        if owner:
            plain = f"{owner} — {country}" if country else owner
        elif ptr_host:
            plain = ptr_host
        elif whois_state == "pending" or ptr_state == "pending":
            plain = "Looking up destination…"
        elif whois_state == "disabled":
            plain = "Unknown destination"
        else:
            plain = "Unknown destination"
        return DestinationInfo(
            host=raw_host,
            category="public",
            category_label="",
            ptr_state=ptr_state,
            ptr_text=ptr_text,
            whois_state=whois_state,
            whois_raw=whois_raw,
            owner=owner,
            country_code=code,
            country=country,
            asn=asn,
            plain=plain,
        )

    def describe_connection(self, connection, mask: bool = False) -> str:
        """Friendly destination for a pending AskRule Connection."""
        if mask:
            return "Hidden destination"
        hostname = normalize_domain(getattr(connection, "dst_host", "") or "")
        ip = str(getattr(connection, "dst_ip", "") or "")
        info = self.lookup(ip) if ip else None
        if hostname and hostname != ip:
            if info is not None and info.owner:
                if info.country:
                    return f"{hostname} — {info.owner}, {info.country}"
                return f"{hostname} — {info.owner}"
            if info is not None and info.ptr_state == "pending":
                return hostname
            return hostname
        if info is not None:
            return info.display_plain
        return "Unknown destination"


# ---------------------------------------------------------------------------
# Live connection snapshot model
# ---------------------------------------------------------------------------


@dataclass
class ConnectionView:
    key: tuple
    proto: str
    state: str
    local_host: str
    local_port: int
    remote_host: str
    remote_port: int
    proc_label: str
    category: str  # outbound | inbound | inbound_listen | other
    direction: str  # Sending | Receiving | Info only
    is_inbound: bool
    is_listening: bool
    is_loopback: bool
    app_path: str
    app_name: str
    app_description: str
    app_icon_name: str
    process_pid: int | None
    process_user: str
    process_command: str
    destination: DestinationInfo
    service_label: str
    service_purpose: str
    first_seen: float
    last_seen: float
    tx_bps: float = 0.0
    rx_bps: float = 0.0
    tx_total: int | None = None
    rx_total: int | None = None
    fields: dict = field(default_factory=dict)
    is_remote_access: bool = False

    @property
    def has_traffic_counters(self) -> bool:
        return self.tx_total is not None and self.rx_total is not None

    @property
    def dst_host(self) -> str:
        # PTR/WHOIS text is a display-only hint, not a verified DNS hostname.
        # Only a real known host name stored in fields counts as dst_host.
        try:
            fields = self.fields if isinstance(self.fields, dict) else {}
            return normalize_domain(str(fields.get("dst_host", "") or ""))
        except Exception:
            return ""

    @property
    def raw_destination_label(self) -> str:
        return self.destination.display_plain


@dataclass
class Snapshot:
    timestamp: float
    hostname: str
    ifaces: list
    rx_bps: float
    tx_bps: float
    rx_total: int
    tx_total: int
    osn_status: str
    connections: list
    last_activity: float
    pending_lookups: int = 0


def _category_direction(category: str, conn) -> tuple[str, bool, bool]:
    if category == "inbound_listen":
        return ("Info only", True, True)
    if category == "inbound":
        return ("Receiving", True, False)
    if category == "outbound":
        return ("Sending", False, False)
    # UDP / other: wildcard remote means a listener; otherwise it is an
    # application-initiated socket that can send/receive.
    remote = conn.remote
    if remote.host in ("*", "0.0.0.0", "[::]", "::", "?") or remote.port in ("*", "0"):
        return ("Info only", True, True)
    return ("Sending", False, False)


def _extract_proc(conn, proc_details_for_label=None, parse_proc_label_pids=None):
    label = getattr(conn, "proc_label", "") or "?"
    pid = None
    comm = ""
    if parse_proc_label_pids is not None:
        try:
            pairs = parse_proc_label_pids(label)
            if pairs:
                comm, pid = pairs[0]
        except Exception:
            pass
    if pid is None:
        match = _PROC_PID_RE.search(label)
        if match:
            comm, pid = match.group(1), int(match.group(2))
    details = None
    if pid is not None and proc_details_for_label is not None:
        try:
            details = proc_details_for_label(label)
        except Exception:
            details = None
    if details:
        exe = details.get("exe") or ""
        cmdline = details.get("cmdline") or []
        command = details.get("command") or " ".join(cmdline)
        user = details.get("user") or ""
        uid = details.get("uid")
        comm = details.get("comm") or comm
    else:
        exe = ""
        cmdline = []
        command = ""
        user = ""
        uid = None
    if not comm:
        comm = netcommon.proc_name(label)
    if comm in ("?", ""):
        comm = ""
    return pid, comm, exe, command, user, uid


def _merge_reciprocal_loopback_rows(rows: list[ConnectionView]) -> list[ConnectionView]:
    """Collapse the two kernel sockets of a loopback TCP connection into one row.

    Client and server sockets both appear as TCP ESTAB entries with swapped
    endpoints.  Keep the preferred row (category outbound/client side) and
    drop its mirror image so counters and grouping are not doubled.
    """
    if len(rows) < 2:
        return rows
    groups: dict[tuple, list[int]] = {}
    for index, row in enumerate(rows):
        try:
            if str(row.proto).lower() != "tcp" or str(row.state).upper() != "ESTAB":
                continue
            if not row.is_loopback:
                continue
            if not (
                netcommon.is_loopback_host(row.local_host)
                and netcommon.is_loopback_host(row.remote_host)
            ):
                continue
            local = (
                netcommon.normalize_host(str(row.local_host or "")).lower(),
                int(row.local_port),
            )
            remote = (
                netcommon.normalize_host(str(row.remote_host or "")).lower(),
                int(row.remote_port),
            )
            pair_key = (local, remote) if local <= remote else (remote, local)
        except Exception:
            continue
        groups.setdefault(pair_key, []).append(index)

    category_rank = {
        "outbound": 0,
        "inbound": 1,
        "other": 2,
        "inbound_listen": 3,
    }
    drop: set[int] = set()
    for indices in groups.values():
        if len(indices) < 2:
            continue
        keep = min(
            indices,
            key=lambda idx: (category_rank.get(str(rows[idx].category), 4), idx),
        )
        for idx in indices:
            if idx != keep:
                drop.add(idx)
    if not drop:
        return rows
    return [row for idx, row in enumerate(rows) if idx not in drop]


class NetwatchWorker:
    """Polls live sockets in a background thread and emits Snapshot objects."""

    def __init__(
        self,
        on_snapshot: Callable[[Snapshot], None],
        interval: float = 1.0,
        whois_enabled: bool = True,
        whois_timeout: float = 6.0,
    ):
        self.on_snapshot = on_snapshot
        self.interval = max(0.25, float(interval))
        self.resolver = DestinationResolver(enabled=whois_enabled, whois_timeout=whois_timeout)
        self.meter = netcommon.Meter(None)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._known: dict[tuple, float] = {}
        # key -> (bytes_sent, bytes_received, timestamp) from the last sample,
        # used to compute live per-connection TX/RX speeds.
        self._byte_samples: dict[tuple, tuple[int, int, float]] = {}
        self._last_activity = time.time()
        self._latest: Snapshot | None = None
        self._lock = threading.Lock()

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="gatekeeper-netwatch", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 1.5) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def request_refresh(self) -> None:
        self._wake.set()

    @property
    def latest(self) -> Snapshot | None:
        with self._lock:
            return self._latest

    # -- sampling ----------------------------------------------------------

    def _run(self) -> None:
        try:
            self.meter.sample()
        except Exception:
            pass
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                self.meter.sample()
                groups = netcommon.group_connections(netcommon.load_conns())
                snap = self._build_snapshot(groups)
                with self._lock:
                    self._latest = snap
                try:
                    self.on_snapshot(snap)
                except Exception:
                    LOG.exception("snapshot callback failed")
            except Exception:
                LOG.exception("netwatch sampling failed")
            remaining = self.interval - (time.monotonic() - started)
            if remaining < 0.2:
                remaining = 0.2
            self._wake.wait(remaining)
            self._wake.clear()

    def _build_snapshot(self, groups: dict, now: float | None = None) -> Snapshot:
        now = time.time() if now is None else float(now)
        rows: list[ConnectionView] = []
        proc_fn = getattr(netcommon, "proc_details_for_label", None)
        pids_fn = getattr(netcommon, "parse_proc_label_pids", None)

        sections = [
            ("outbound", groups.get("outbound", [])),
            ("inbound", groups.get("in_est", [])),
            ("other", groups.get("other", [])),
            ("inbound_listen", groups.get("in_listen", [])),
        ]
        for category, conns in sections:
            for conn in conns:
                key = netcommon.conn_key(conn)
                if key not in self._known:
                    self._known[key] = now
                first = self._known[key]
                pid, comm, exe, command, user, uid = _extract_proc(conn, proc_fn, pids_fn)
                ident = exe or comm or "?"
                if not exe:
                    # Without an executable path we cannot build an app rule.
                    # This includes root/system processes whose comm is
                    # readable but whose exe is not; label them honestly and
                    # keep them information-only instead of inventing an app.
                    info = AppInfo(
                        "System process (hidden)",
                        "application-x-executable",
                        "Owned by another user or the system; Gatekeeper cannot see its app path without administrator access.",
                        "",
                    )
                else:
                    try:
                        info = app_info(ident, command.split() if command else ())
                    except Exception:
                        info = AppInfo(
                            friendly_app_name(ident),
                            "application-x-executable",
                            "",
                            exe,
                        )
                direction, inbound, listening = _category_direction(category, conn)
                service_label, purpose = netcommon.conn_service(conn)
                host = netcommon.primary_host(conn)
                if not listening and conn.remote.host not in ("*", "0.0.0.0", "[::]", "::"):
                    host = conn.remote.host
                dest = self.resolver.lookup(host)
                if listening:
                    # For listeners the destination is local, while the
                    # service label is still interesting.
                    dest_plain = dest.display_plain
                    if dest.category == "loopback":
                        dest_plain = "This computer (local only)"
                    elif dest.category == "wildcard":
                        dest_plain = "This computer (all interfaces)"
                else:
                    dest_plain = dest.display_plain
                try:
                    local_port = int(conn.local.port)
                except (TypeError, ValueError):
                    local_port = 0
                try:
                    remote_port = int(conn.remote.port)
                except (TypeError, ValueError):
                    remote_port = 0
                src_ip = netcommon.strip_ip_zone(conn.local.host)
                dst_ip = netcommon.strip_ip_zone(conn.remote.host)
                fields = {
                    "protocol": endpoint_protocol(conn.proto, dst_ip, src_ip),
                    "src_ip": src_ip,
                    "src_port": local_port,
                    "dst_ip": dst_ip,
                    # PTR text is only a display hint (often an ISP/hosting
                    # reverse name); it is not a verified destination hostname
                    # for matching or host-scoped permissions.
                    "dst_host": "",
                    "dst_port": remote_port,
                    "user_id": uid,
                    "process_id": pid,
                    "process_path": exe,
                    "process_command": command,
                }
                bytes_sent = getattr(conn, "bytes_sent", None)
                bytes_received = getattr(conn, "bytes_received", None)
                tx_bps = 0.0
                rx_bps = 0.0
                if bytes_sent is not None and bytes_received is not None:
                    previous = self._byte_samples.get(key)
                    if previous is not None:
                        prev_sent, prev_received, prev_time = previous
                        dt = now - prev_time
                        if dt > 0:
                            tx_bps = max(0, bytes_sent - prev_sent) * 8.0 / dt
                            rx_bps = max(0, bytes_received - prev_received) * 8.0 / dt
                    self._byte_samples[key] = (bytes_sent, bytes_received, now)
                else:
                    self._byte_samples.pop(key, None)
                rows.append(
                    ConnectionView(
                        key=key,
                        proto=str(conn.proto),
                        state=str(conn.state),
                        local_host=netcommon.normalize_host(conn.local.host),
                        local_port=local_port,
                        remote_host=netcommon.normalize_host(conn.remote.host),
                        remote_port=remote_port,
                        proc_label=str(conn.proc_label),
                        category=category,
                        direction=direction,
                        is_inbound=inbound,
                        is_listening=listening,
                        is_loopback=netcommon.is_loopback_host(conn.local.host)
                        and netcommon.is_loopback_host(conn.remote.host),
                        app_path=exe,
                        app_name=info.name,
                        app_description=info.description,
                        app_icon_name=info.icon_name,
                        process_pid=pid,
                        process_user=user,
                        process_command=command,
                        destination=DestinationInfo(
                            host=dest.host,
                            category=dest.category,
                            category_label=dest.category_label,
                            ptr_state=dest.ptr_state,
                            ptr_text=dest.ptr_text,
                            whois_state=dest.whois_state,
                            whois_raw=dest.whois_raw,
                            owner=dest.owner,
                            country_code=dest.country_code,
                            country=dest.country,
                            asn=dest.asn,
                            plain=dest_plain,
                        ),
                        service_label=service_label,
                        service_purpose=purpose,
                        first_seen=first,
                        last_seen=now,
                        tx_bps=tx_bps,
                        rx_bps=rx_bps,
                        tx_total=bytes_sent,
                        rx_total=bytes_received,
                        fields=fields,
                        is_remote_access=is_remote_access_identifier(exe or comm),
                    )
                )

        # A loopback TCP connection appears twice in `ss`: once for the client
        # socket and once for the server's accepted socket, with endpoints
        # swapped.  Keep one logical row (prefer the outbound/client side).
        rows = _merge_reciprocal_loopback_rows(rows)

        final_keys = {row.key for row in rows}
        for key in list(self._known):
            if key not in final_keys:
                del self._known[key]
        for key in list(self._byte_samples):
            if key not in final_keys:
                self._byte_samples.pop(key, None)
        if rows:
            self._last_activity = now
        rows.sort(
            key=lambda r: (
                {"outbound": 0, "inbound": 1, "other": 2, "inbound_listen": 3}.get(r.category, 4),
                r.app_name.lower(),
                r.remote_host,
                r.remote_port,
            )
        )
        return Snapshot(
            timestamp=now,
            hostname=socket.gethostname(),
            ifaces=list(self.meter.ifaces),
            rx_bps=self.meter.rx_bps,
            tx_bps=self.meter.tx_bps,
            rx_total=self.meter.rx_total,
            tx_total=self.meter.tx_total,
            osn_status=netcommon.opensnitch_status(),
            connections=rows,
            last_activity=self._last_activity,
            pending_lookups=self.resolver.pending_count(),
        )


# ---------------------------------------------------------------------------
# Masking helpers used by every view
# ---------------------------------------------------------------------------


def display_destination(view: ConnectionView, mask: bool) -> str:
    if mask:
        return "Hidden destination"
    return view.destination.display_plain


def display_service(view: ConnectionView, mask: bool) -> str:
    if mask:
        return "Hidden details"
    label = view.service_label or "Connection"
    purpose = view.service_purpose or ""
    return f"{label} — {purpose}" if purpose else label


def display_endpoint(host: str, port: int | str, mask: bool) -> str:
    if mask:
        return "Hidden destination"
    h = host
    if ":" in h and not h.startswith("["):
        h = f"[{h}]"
    return f"{h}:{port}" if port else h


def display_ptr(destination: DestinationInfo, mask: bool) -> str:
    if mask:
        return "Hidden destination"
    if destination.ptr_state == "ok" and destination.ptr_text:
        return destination.ptr_text
    if destination.ptr_state == "pending":
        return "Looking up host name…"
    return "Not available"


def display_whois(destination: DestinationInfo, mask: bool) -> str:
    if mask:
        return "Hidden destination"
    if destination.parenthetical:
        return destination.parenthetical
    if destination.whois_state == "pending":
        return "Looking up owner…"
    if destination.whois_state == "error":
        return "Lookup unavailable"
    return destination.whois_raw or "Not available"
