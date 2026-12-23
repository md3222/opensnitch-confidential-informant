"""Built-in "block major servers" presets.

Each preset is a single OpenSnitch deny rule that matches a set of domains (and
all of their subdomains) for every app.  They are intentionally simple, visible
permissions: no hidden lists, no background policy changes, and unchecking a
box removes the permission again.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from .proto_bridge import (
    ACTION_DENY,
    DURATION_ALWAYS,
    OPERAND_DEST_HOST,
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

SERVICE_BY_KEY = {service.key: service for service in MAJOR_SERVICES}


def _escape_domain(domain: str) -> str:
    # Preset domains are plain DNS names (letters, digits, dots, hyphens).
    return normalize_domain(domain).replace(".", r"\.")


def service_domain_pattern(service: MajorService) -> str:
    """RE2/Python regexp matching the service's domains and all subdomains."""
    domains = "|".join(_escape_domain(d) for d in service.domains if normalize_domain(d))
    return rf"^(|.*\.)({domains})$"


def service_rule_base_name(service: MajorService) -> str:
    return f"block-major-{service.key}"


def service_rule_description(service: MajorService) -> str:
    return f"All apps are blocked from {service.name} — Always"


def build_service_block_rule(
    service: MajorService,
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
    rule.operator.operand = OPERAND_DEST_HOST
    rule.operator.data = service_domain_pattern(service)
    rule.operator.sensitive = False
    rule.description = service_rule_description(service)
    return rule


def rule_matches_service(rule, service: MajorService) -> bool:
    """True when *rule* is this preset's global destination block rule."""
    try:
        if rule.action != ACTION_DENY or rule.duration != DURATION_ALWAYS:
            return False
        if app_identifier_for_rule(rule):
            return False
        ops = flatten_operators(rule.operator)
        if len(ops) != 1:
            return False
        op = ops[0]
        return (
            op.operand == OPERAND_DEST_HOST
            and op.type == RULE_TYPE_REGEXP
            and op.data == service_domain_pattern(service)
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
