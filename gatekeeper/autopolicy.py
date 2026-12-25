"""Opt-in automatic allow policy for low-risk connections.

OpenSnitch's ``AskRule`` requests normally stay frozen until the user decides.
This module is an explicit, user-controlled policy layer used by the GUI
controller when automatic decisions are enabled in Settings:

* loopback-only connections (destination 127.0.0.0/8, ::1, ...),
* a short curated allowlist of standard OS network processes (DNS, time sync,
  network setup, package updates) whose executable is root-owned and not
  group/other writable,
* optionally, exact app + destination pairs the user previously allowed once
  (learning mode).

Qualifying requests are answered with a one-time Allow rule only.  Existing
Block permissions always win, no persistent rule is written, nothing runs on a
timer, and every automatic decision is recorded by the controller.
"""

from __future__ import annotations

import ipaddress
import os
import stat
import time
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

from .appident import app_identity_key
from .proto_bridge import ACTION_DENY, ACTION_REJECT
from .rules import connection_fields, normalize_domain, permission_for_connection

LOOPBACK = "loopback"
STANDARD_PROCESS = "standard_process"
LEARNED = "learned"


@dataclass(frozen=True)
class AutoConfig:
    """User's automatic-decision settings."""

    enabled: bool = False
    allow_loopback: bool = True
    allow_standard_processes: bool = True
    learn: bool = False


@dataclass(frozen=True)
class AutoDecision:
    code: str
    reason: str


@dataclass(frozen=True)
class LearnedAllow:
    """One app + exact destination pair learned from an Allow once click."""

    app_key: str
    app_path: str
    app_label: str
    destination: str
    port: int
    protocol: str
    added_at: float = 0.0

    @property
    def key(self) -> tuple:
        return (self.app_key, self.destination, self.port, self.protocol)

    def to_dict(self) -> dict:
        return {
            "app_key": self.app_key,
            "app_path": self.app_path,
            "app_label": self.app_label,
            "destination": self.destination,
            "port": int(self.port),
            "protocol": self.protocol,
            "added_at": float(self.added_at),
        }

    @classmethod
    def from_dict(cls, raw) -> "LearnedAllow | None":
        if not isinstance(raw, Mapping):
            return None
        try:
            app_key = str(raw.get("app_key") or "").strip()
            destination = str(raw.get("destination") or "").strip()
            if not app_key or not destination:
                return None
            port = int(raw.get("port", 0) or 0)
            protocol = str(raw.get("protocol") or "").strip().lower()
            return cls(
                app_key=app_key,
                app_path=str(raw.get("app_path") or "").strip(),
                app_label=str(raw.get("app_label") or "").strip() or app_key,
                destination=destination,
                port=port,
                protocol=protocol,
                added_at=float(raw.get("added_at", 0.0) or 0.0),
            )
        except (TypeError, ValueError, OverflowError):
            return None


@dataclass
class AutoRecord:
    """Visible audit entry for one automatic one-time allow."""

    at: float
    token: int
    tokens: tuple
    connection: object
    code: str
    reason: str

    @property
    def count(self) -> int:
        return max(1, len(self.tokens))


_LOOPBACK_HOSTNAMES = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)

# Curated standard OS/network processes.  Matching is by executable basename
# *and* requires the executable to live in a trusted system directory, be a
# regular file, be owned by root and not be group/other writable.
_STANDARD_PROCESS_LABELS = {
    "systemd-resolved": "DNS resolver",
    "systemd-timesyncd": "time sync",
    "systemd-networkd": "network setup",
    "NetworkManager": "network setup",
    "dhcpcd": "DHCP client",
    "dhclient": "DHCP client",
    "udhcpc": "DHCP client",
    "wpa_supplicant": "Wi-Fi authentication",
    "chronyd": "time sync",
    "ntpd": "time sync",
    "avahi-daemon": "local service discovery",
    "cupsd": "printing",
    "cups-browsed": "printing",
    "packagekitd": "package updates",
    "snapd": "package updates",
    "fwupd": "firmware updates",
    "unattended-upgrade": "package updates",
    "apt": "package updates",
    "apt-get": "package updates",
    "aptitude": "package updates",
    "dnf": "package updates",
    "yum": "package updates",
    "zypper": "package updates",
    "pacman": "package updates",
    "flatpak": "package updates",
    "flatpak-system-helper": "package updates",
}

_STANDARD_PROCESS_PATHS = {
    "/usr/lib/apt/methods/http": "package updates (APT download method)",
    "/usr/lib/apt/methods/https": "package updates (APT download method)",
    "/usr/lib/apt/methods/ftp": "package updates (APT download method)",
}

_TRUSTED_SYSTEM_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
)


def _strip_ip_literal(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    if "%" in text:
        text = text.split("%", 1)[0]
    return text.strip()


def canonical_ip(value: object) -> str:
    text = _strip_ip_literal(value)
    if not text:
        return ""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text.casefold()
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def is_loopback_destination(connection) -> bool:
    """True when the connection's destination is authoritatively loopback."""
    raw_ip = str(getattr(connection, "dst_ip", "") or "").strip()
    if raw_ip:
        text = _strip_ip_literal(raw_ip)
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            # An unparseable IP is not proof of loopback, even if a hostname
            # claims to be localhost.
            return False
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        return bool(address.is_loopback)
    raw_host = normalize_domain(str(getattr(connection, "dst_host", "") or ""))
    return raw_host in _LOOPBACK_HOSTNAMES


def _app_identity(connection) -> str:
    path = str(getattr(connection, "process_path", "") or "").strip()
    raw_args = list(getattr(connection, "process_args", []) or [])
    args = [str(arg) for arg in raw_args if str(arg)]
    if path:
        return app_identity_key(path, args)
    if args:
        first = args[0].strip()
        if first.startswith("/"):
            return app_identity_key(first, args)
        return " ".join(args)
    return str(getattr(connection, "process_command", "") or "").strip()


def learned_key_for_connection(connection) -> tuple | None:
    """Return the exact (app, destination, port, protocol) learning key."""
    app_key = _app_identity(connection)
    if not app_key:
        return None
    host = normalize_domain(str(getattr(connection, "dst_host", "") or ""))
    if host:
        destination = host
    else:
        destination = canonical_ip(getattr(connection, "dst_ip", "") or "")
        if not destination:
            return None
    try:
        port = int(getattr(connection, "dst_port", 0) or 0)
    except (TypeError, ValueError, OverflowError):
        port = 0
    protocol = str(getattr(connection, "protocol", "") or "").strip().lower()
    return (app_key, destination, port, protocol)


def learned_entry_for_connection(
    connection,
    *,
    app_label: str = "",
    added_at: float | None = None,
) -> LearnedAllow | None:
    key = learned_key_for_connection(connection)
    if key is None:
        return None
    app_key, destination, port, protocol = key
    app_path = str(getattr(connection, "process_path", "") or "").strip()
    if not app_path:
        raw_args = list(getattr(connection, "process_args", []) or [])
        if raw_args and str(raw_args[0]).strip().startswith("/"):
            app_path = str(raw_args[0]).strip()
    return LearnedAllow(
        app_key=app_key,
        app_path=app_path or app_key,
        app_label=(str(app_label or "").strip() or app_key),
        destination=destination,
        port=port,
        protocol=protocol,
        added_at=float(time.time() if added_at is None else added_at),
    )


def is_trusted_system_executable(path: object) -> bool:
    """Return True for an existing root-owned, non-group/world-writable binary
    inside a standard system directory."""
    try:
        text = path if isinstance(path, str) else str(path or "")
        text = text.strip()
        if not text or not text.startswith("/") or "\x00" in text:
            return False
        norm = os.path.normpath(text)
        if not any(norm.startswith(prefix) for prefix in _TRUSTED_SYSTEM_PREFIXES):
            return False
        st = os.stat(norm)
        if not stat.S_ISREG(st.st_mode):
            return False
        if int(st.st_uid) != 0:
            return False
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False
        return True
    except (OSError, ValueError, TypeError):
        return False


def standard_process_label(path: object) -> str:
    text = str(path or "").strip()
    if not text:
        return ""
    exact = _STANDARD_PROCESS_PATHS.get(text)
    if exact:
        return exact
    basename = text.rsplit("/", 1)[-1]
    return _STANDARD_PROCESS_LABELS.get(basename, "")


def standard_process_reason(connection, path_checker=None) -> AutoDecision | None:
    path = str(getattr(connection, "process_path", "") or "").strip()
    label = standard_process_label(path)
    if not label:
        return None
    checker = path_checker or is_trusted_system_executable
    try:
        trusted = bool(checker(path))
    except Exception:
        trusted = False
    if not trusted:
        return None
    return AutoDecision(
        STANDARD_PROCESS, f"Standard system process — {label}"
    )


def evaluate_connection(
    connection,
    config: AutoConfig,
    *,
    rules: Sequence[object] = (),
    learned_keys: Iterable[tuple] = (),
    path_checker=None,
) -> AutoDecision | None:
    """Return an automatic allow decision, or None to leave the request waiting."""
    if config is None or not config.enabled:
        return None
    # Never override an explicit Block permission for this connection.
    if rules:
        try:
            fields = connection_fields(connection)
            rule, action = permission_for_connection(rules, fields)
        except Exception:
            return None
        if rule is not None and action in (ACTION_DENY, ACTION_REJECT):
            return None
    if config.allow_loopback and is_loopback_destination(connection):
        return AutoDecision(
            LOOPBACK, "Loopback connection — stays on this computer"
        )
    if config.learn and learned_keys:
        key = learned_key_for_connection(connection)
        if key is not None and key in learned_keys:
            return AutoDecision(
                LEARNED, "Learned from your earlier Allow once decision"
            )
    if config.allow_standard_processes:
        decision = standard_process_reason(connection, path_checker=path_checker)
        if decision is not None:
            return decision
    return None
