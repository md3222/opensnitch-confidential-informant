"""Built-in "block major servers" presets.

Each preset is a single OpenSnitch deny rule that matches a set of domains (and
all of their subdomains) for every app.  They are intentionally simple, visible
permissions: no hidden lists, no background policy changes, and unchecking a
box removes the permission again.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass

from .proto_bridge import (
    ACTION_DENY,
    DURATION_ALWAYS,
    OPERAND_DEST_HOST,
    OPERAND_DEST_PORT,
    RULE_TYPE_REGEXP,
    ui_pb2,
)
from .rules import (
    app_identifier_for_rule,
    flatten_operators,
    new_unique_name,
    normalize_domain,
)


@dataclass(frozen=True)
class MajorService:
    key: str
    name: str
    domains: tuple[str, ...]
    note: str


# A deliberately short, familiar list.  Each entry is one rule, so the
# Permissions page and the unified rules cache stay the single source of truth.
MAJOR_SERVICES: tuple[MajorService, ...] = (
    MajorService(
        "google",
        "Google & YouTube",
        (
            "google.com",
            "google.co.uk",
            "google.de",
            "googleapis.com",
            "gstatic.com",
            "googleusercontent.com",
            "googlevideo.com",
            "youtube.com",
            "ytimg.com",
            "ggpht.com",
            "gmail.com",
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
        ),
        "Search, Gmail, YouTube, ads and Google cloud endpoints.",
    ),
    MajorService(
        "meta",
        "Meta / Facebook / Instagram / WhatsApp",
        (
            "facebook.com",
            "facebook.net",
            "fbcdn.net",
            "instagram.com",
            "cdninstagram.com",
            "whatsapp.com",
            "whatsapp.net",
            "meta.com",
        ),
        "Facebook, Instagram, WhatsApp and Meta CDNs.",
    ),
    MajorService(
        "amazon",
        "Amazon",
        (
            "amazon.com",
            "amazon.co.uk",
            "amazon.de",
            "amazonaws.com",
            "media-amazon.com",
            "amazon-adsystem.com",
            "a2z.com",
        ),
        "Amazon stores, advertising and AWS endpoints.",
    ),
    MajorService(
        "microsoft",
        "Microsoft",
        (
            "microsoft.com",
            "microsoftonline.com",
            "live.com",
            "office.com",
            "office365.com",
            "outlook.com",
            "msn.com",
            "bing.com",
            "windowsupdate.com",
            "msedge.net",
        ),
        "Microsoft, Office 365, Outlook, Bing and Windows Update.",
    ),
    MajorService(
        "apple",
        "Apple",
        (
            "apple.com",
            "icloud.com",
            "mzstatic.com",
            "cdn-apple.com",
            "itunes.com",
            "apple-dns.net",
        ),
        "Apple, iCloud and App Store / iTunes endpoints.",
    ),
    MajorService(
        "tiktok",
        "TikTok",
        (
            "tiktok.com",
            "tiktokcdn.com",
            "tiktokv.com",
            "byteoversea.com",
            "ibytedtos.com",
            "muscdn.com",
        ),
        "TikTok and its content / analytics domains.",
    ),
    MajorService(
        "x",
        "X (Twitter)",
        (
            "x.com",
            "twitter.com",
            "twimg.com",
            "t.co",
        ),
        "X / Twitter posts, images and link shortener.",
    ),
    MajorService(
        "reddit",
        "Reddit",
        (
            "reddit.com",
            "redd.it",
            "redditmedia.com",
            "redditstatic.com",
        ),
        "Reddit pages, media and assets.",
    ),
    MajorService(
        "netflix",
        "Netflix",
        (
            "netflix.com",
            "nflxvideo.net",
            "nflximg.net",
            "nflxext.com",
            "nflxso.net",
        ),
        "Netflix streaming and image/API endpoints.",
    ),
    MajorService(
        "discord",
        "Discord",
        (
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discordcdn.com",
        ),
        "Discord chat, invites and CDN.",
    ),
    MajorService(
        "spotify",
        "Spotify",
        (
            "spotify.com",
            "scdn.co",
            "spotifycdn.com",
            "spotifycdn.net",
        ),
        "Spotify streaming, metadata and CDN.",
    ),
)

@dataclass(frozen=True)
class LinuxService:
    key: str
    name: str
    ports: tuple[int, ...]
    note: str


# Common Linux/LAN service ports.  Each entry is one ordinary deny rule on
# ``dest.port`` for all apps, so it is visible and removable in Permissions.
# These block outgoing connections to the ports; incoming connections are still
# outside OpenSnitch's app-permission model and are shown read-only in Activity.
LINUX_SERVICES: tuple[LinuxService, ...] = (
    LinuxService(
        "cups",
        "CUPS printing",
        (631, 515, 9100),
        "IPP / LPD / raw printing",
    ),
    LinuxService(
        "avahi",
        "Avahi / mDNS",
        (5353,),
        "Local device discovery (mDNS)",
    ),
    LinuxService(
        "netbios",
        "NetBIOS",
        (137, 138, 139),
        "LAN name and session service",
    ),
    LinuxService(
        "smb",
        "Samba / SMB",
        (445,),
        "Windows / Samba file sharing",
    ),
    LinuxService(
        "upnp",
        "UPnP / SSDP",
        (1900,),
        "Router and smart-device discovery",
    ),
    LinuxService(
        "llmnr",
        "LLMNR",
        (5355,),
        "Local multicast name lookup",
    ),
    LinuxService(
        "nfs",
        "RPC / NFS",
        (111, 2049),
        "Portmapper and network filesystem",
    ),
    LinuxService(
        "ssh",
        "SSH",
        (22,),
        "Remote shell and SFTP",
    ),
    LinuxService(
        "vnc",
        "VNC remote desktop",
        (5900, 5901, 5902, 5903),
        "Remote desktop servers",
    ),
    LinuxService(
        "x11",
        "Remote X11",
        tuple(range(6000, 6007)),
        "Remote X11 display connections",
    ),
)

MAJOR_SERVICE_BY_KEY = {service.key: service for service in MAJOR_SERVICES}
LINUX_SERVICE_BY_KEY = {service.key: service for service in LINUX_SERVICES}
SERVICE_BY_KEY = {**MAJOR_SERVICE_BY_KEY, **LINUX_SERVICE_BY_KEY}
ALL_SERVICES = MAJOR_SERVICES + LINUX_SERVICES


def _escape_domain(domain: str) -> str:
    # Preset domains are plain DNS names (letters, digits, dots, hyphens).
    return normalize_domain(domain).replace(".", r"\.")


def _clean_ports(ports) -> tuple[int, ...]:
    """Return sorted, valid unique ports; ignore malformed entries."""
    if ports is None or isinstance(ports, (str, bytes, bytearray)):
        # Strings are iterables of characters, not port containers; treating
        # "443" as three ports (4, 4, 3) silently produces a wrong rule.
        return ()
    try:
        iterator = iter(ports)
    except TypeError:
        return ()
    cleaned: set[int] = set()
    for port in iterator:
        if isinstance(port, bool):
            continue
        if isinstance(port, float):
            if not port.is_integer():
                continue
        try:
            value = int(port)
        except (TypeError, ValueError, OverflowError):
            continue
        if 0 < value <= 65535:
            cleaned.add(value)
    return tuple(sorted(cleaned))


def _service_ports(service) -> tuple[int, ...]:
    return _clean_ports(getattr(service, "ports", ()) or ())


def format_port_ranges(ports) -> str:
    """Compact human form of a port set: ``137–139, 445``."""
    values = list(_clean_ports(ports))
    parts: list[str] = []
    idx = 0
    while idx < len(values):
        end = idx
        while end + 1 < len(values) and values[end + 1] == values[end] + 1:
            end += 1
        if end - idx >= 2:
            parts.append(f"{values[idx]}–{values[end]}")
        else:
            parts.extend(str(v) for v in values[idx : end + 1])
        idx = end + 1
    return ", ".join(parts)


def ports_label(ports) -> str:
    values = list(_clean_ports(ports))
    if not values:
        return "port"
    return ("port " if len(values) == 1 else "ports ") + format_port_ranges(values)


def service_domain_pattern(service: MajorService) -> str:
    """RE2/Python regexp matching the service's domains and all subdomains."""
    domains = "|".join(_escape_domain(d) for d in service.domains if normalize_domain(d))
    return rf"^(|.*\.)({domains})$"


def service_port_pattern(service) -> str:
    """RE2/Python regexp matching the service's destination ports."""
    ports = _service_ports(service)
    return "^(" + "|".join(str(port) for port in ports) + ")$"


def service_rule_base_name(service) -> str:
    prefix = "block-linux" if _service_ports(service) else "block-major"
    return f"{prefix}-{service.key}"


def service_rule_description(service) -> str:
    ports = _service_ports(service)
    if ports:
        return (
            f"All apps are blocked from {service.name} "
            f"({ports_label(ports)}) — Always"
        )
    return f"All apps are blocked from {service.name} — Always"


def build_service_block_rule(
    service,
    existing_names=(),
    created: int | None = None,
) -> object:
    existing = {str(name) for name in existing_names}
    base = service_rule_base_name(service)
    name = base if base not in existing else new_unique_name(base, existing)
    rule = ui_pb2.Rule(
        name=name,
        enabled=True,
        precedence=False,
        nolog=False,
        action=ACTION_DENY,
        duration=DURATION_ALWAYS,
        created=int(created if created is not None else time.time()),
    )
    rule.operator.type = RULE_TYPE_REGEXP
    if _service_ports(service):
        rule.operator.operand = OPERAND_DEST_PORT
        rule.operator.data = service_port_pattern(service)
    else:
        rule.operator.operand = OPERAND_DEST_HOST
        rule.operator.data = service_domain_pattern(service)
    rule.operator.sensitive = False
    rule.description = service_rule_description(service)
    return rule


def rule_matches_service(rule, service) -> bool:
    """True when *rule* is this preset's global destination block rule.

    Requires the generated preset name shape (``block-major-<key>`` or
    ``block-linux-<key>``, optionally with a numeric duplicate suffix) in
    addition to the exact operator signature, so unrelated user/imported rules
    that happen to share the same operand data are never deleted or rewritten
    by a Settings checkbox.
    """
    try:
        if rule.action != ACTION_DENY or rule.duration != DURATION_ALWAYS:
            return False
        if app_identifier_for_rule(rule):
            return False
        base_name = service_rule_base_name(service)
        if not re.fullmatch(re.escape(base_name) + r"(?:-[0-9]+)?", str(rule.name or "")):
            return False
        ops = flatten_operators(rule.operator)
        if len(ops) != 1:
            return False
        op = ops[0]
        if _service_ports(service):
            expected_operand = OPERAND_DEST_PORT
            expected_data = service_port_pattern(service)
        else:
            expected_operand = OPERAND_DEST_HOST
            expected_data = service_domain_pattern(service)
        return (
            op.operand == expected_operand
            and op.type == RULE_TYPE_REGEXP
            and op.data == expected_data
        )
    except Exception:
        return False


def _service_rule_sort_key(rule) -> tuple[str, int]:
    created = getattr(rule, "created", 0) or 0
    try:
        created_int = int(created)
    except (TypeError, ValueError):
        created_int = 0
    return (str(getattr(rule, "name", "") or ""), created_int)


def matching_service_rules(rules, service: MajorService) -> list:
    """All rules matching *service*, in deterministic name order."""
    matches = [rule for rule in rules if rule_matches_service(rule, service)]
    matches.sort(key=_service_rule_sort_key)
    return matches
