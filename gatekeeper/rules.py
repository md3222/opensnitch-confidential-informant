"""Rule helpers: build explicit permissions and describe them in plain English.

Only the three explicit durations from PLAN.md are accepted when creating a
rule: ``once``, ``until restart`` and ``always``.  Timed durations are never
generated and never offered in the UI.
"""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Iterable, Mapping, Sequence

from .proto_bridge import (
    ACTION_ALLOW,
    ACTION_DENY,
    ACTION_REJECT,
    ACTIONS,
    DURATION_ALWAYS,
    DURATION_ONCE,
    DURATION_TIMED,
    DURATION_UNTIL_RESTART,
    OPERAND_DEST_HOST,
    OPERAND_DEST_IP,
    OPERAND_DEST_NETWORK,
    OPERAND_DEST_PORT,
    OPERAND_LIST_DOMAINS,
    OPERAND_LIST_DOMAINS_REGEXP,
    OPERAND_LIST_IPS,
    OPERAND_LIST_NETS,
    OPERAND_PROCESS_COMMAND,
    OPERAND_PROCESS_ID,
    OPERAND_PROCESS_PATH,
    OPERAND_PROTOCOL,
    OPERAND_USER_ID,
    RULE_TYPE_LIST,
    RULE_TYPE_REGEXP,
    RULE_TYPE_SIMPLE,
    UI_DURATIONS,
    clone,
    ui_pb2,
)

# ---------------------------------------------------------------------------
# Friendly names / wording
# ---------------------------------------------------------------------------

_APP_NAMES = {
    "firefox": "Firefox",
    "firefox-bin": "Firefox",
    "firefox-esr": "Firefox",
    "chromium": "Chromium",
    "chromium-browser": "Chromium",
    "chrome": "Chrome",
    "google-chrome": "Chrome",
    "krunner": "KRunner",
    "sshd": "SSH Server",
    "ssh": "SSH",
    "adb": "ADB",
    "curl": "curl",
    "wget": "wget",
    "python": "Python",
    "python3": "Python",
    "kdeconnectd": "KDE Connect",
    "avahi-daemon": "Avahi",
    "dnsmasq": "DNS/DHCP",
    "chronyd": "Clock sync",
    "systemd-resolved": "System DNS",
    "git-remote-http": "Git",
    "konsole": "Konsole",
    "dolphin": "Dolphin",
    "okular": "Okular",
    "kotl": "Kotlin",
}

_REMOTE_ACCESS_NAMES = {
    "sshd",
    "ssh",
    "kdeconnectd",
    "adb",
    "anydesk",
    "teamviewer",
    "vncserver",
    "x11vnc",
    "xrdp",
}


def friendly_app_name(identifier: str) -> str:
    """Turn a process path / command into a short, friendly app name."""
    ident = (identifier or "").strip()
    if not ident:
        return "Unknown app"
    # process.command can be a full command line: look at first token.
    token = ident.split()[0]
    base = token.rstrip("/").rsplit("/", 1)[-1]
    low = base.lower()
    if low in _APP_NAMES:
        return _APP_NAMES[low]
    # Strip ELF-ish suffixes / version digits for matching a few known names.
    stripped = re.sub(r"[-_.]?(\d+(\.\d+)*)$", "", low)
    if stripped in _APP_NAMES:
        return _APP_NAMES[stripped]
    if stripped.startswith("python"):
        return "Python"
    return base.replace("-", " ").replace("_", " ").strip().title() or "Unknown app"


def is_remote_access_identifier(identifier: str) -> bool:
    ident = (identifier or "").strip().split()[0] if (identifier or "").strip() else ""
    base = ident.rstrip("/").rsplit("/", 1)[-1].lower()
    return base in _REMOTE_ACCESS_NAMES


def action_label(action: str) -> str:
    if action == ACTION_ALLOW:
        return "Allow"
    if action in (ACTION_DENY, ACTION_REJECT):
        return "Block"
    return action or "Unknown"


def duration_label(duration: str) -> str:
    if duration == DURATION_ALWAYS:
        return "Always"
    if duration == DURATION_UNTIL_RESTART:
        return "While app is open"
    if duration == DURATION_ONCE:
        return "Once"
    if duration in DURATION_TIMED:
        return "Temporary"
    return duration or "Unknown"


def duration_group(duration: str) -> str:
    if duration == DURATION_ALWAYS:
        return "permanent"
    if duration == DURATION_UNTIL_RESTART:
        return "session"
    if duration == DURATION_ONCE:
        return "once"
    return "temporary"


def slug(text: str) -> str:
    text = text.lower()
    text = re.sub(r"[^a-z0-9]+", "-", text)
    return text.strip("-") or "rule"


def new_unique_name(base: str, existing_names: Iterable[str]) -> str:
    existing = {str(n) for n in existing_names}
    base = slug(base)[:128]
    if base not in existing:
        return base
    for idx in range(1, 1000):
        suffix = f"-{idx}"
        candidate = (base[: 128 - len(suffix)] + suffix).rstrip("-")
        if candidate not in existing:
            return candidate
    return f"{base[:100]}-{int(time.time() * 1000)}"


# ---------------------------------------------------------------------------
# Operator tree helpers
# ---------------------------------------------------------------------------


def _make_simple(operand: str, data: str) -> object:
    return ui_pb2.Operator(type=RULE_TYPE_SIMPLE, operand=operand, data=data, sensitive=False)


def _make_regexp(operand: str, data: str) -> object:
    return ui_pb2.Operator(type=RULE_TYPE_REGEXP, operand=operand, data=data, sensitive=False)


def _make_list(children: Sequence[object]) -> object:
    op = ui_pb2.Operator(type=RULE_TYPE_LIST, operand=RULE_TYPE_LIST, data="", sensitive=False)
    for child in children:
        nested = op.list.add()
        nested.CopyFrom(child)
    return op


def flatten_operators(operator) -> list:
    """Return leaf operators; nested list nodes are flattened recursively."""
    if operator is None:
        return []
    if operator.type == RULE_TYPE_LIST or len(operator.list) > 0:
        out: list = []
        for child in operator.list:
            out.extend(flatten_operators(child))
        if not operator.list and operator.operand:
            # Malformed/legacy list with no children: keep as opaque leaf.
            out.append(operator)
        return out
    return [operator]


def app_identifier_for_rule(rule) -> str:
    for op in flatten_operators(rule.operator):
        if op.operand in (OPERAND_PROCESS_PATH, OPERAND_PROCESS_COMMAND) and op.data:
            return op.data
    return ""


DESTINATION_OPERANDS = {
    OPERAND_DEST_HOST,
    OPERAND_DEST_IP,
    OPERAND_DEST_PORT,
    OPERAND_DEST_NETWORK,
    OPERAND_LIST_DOMAINS,
    OPERAND_LIST_DOMAINS_REGEXP,
    OPERAND_LIST_IPS,
    OPERAND_LIST_NETS,
}


def rule_has_dest_constraint(rule) -> bool:
    return any(
        op.operand in DESTINATION_OPERANDS for op in flatten_operators(rule.operator)
    )


def regexp_domain_pattern(domain: str) -> str:
    """OpenSnitch/RE2 pattern matching a domain and all of its subdomains."""
    domain = normalize_domain(domain)
    escaped = re.escape(domain)
    return rf"^(|.*\.){escaped}$"


def normalize_domain(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


_COMMON_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "ne", "or", "go"}

# Domains where every subdomain belongs to a different customer (GitHub Pages,
# Heroku, App Engine, etc.). Treating the suffix as a registrable domain would
# make "this site + subdomains" allow every unrelated site on the platform, so
# scope conservatively to the exact host instead.
_SHARED_HOSTING_SUFFIXES = {
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "appspot.com",
    "blogspot.com",
    "wordpress.com",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "fly.dev",
    "onrender.com",
    "glitch.me",
    "repl.co",
    "ngrok.io",
    "trycloudflare.com",
    "web.app",
    "firebaseapp.com",
    "surge.sh",
    "now.sh",
}


def base_domain(host: str) -> str:
    host = normalize_domain(host)
    if not host:
        return host
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    for suffix in _SHARED_HOSTING_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return host
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _COMMON_SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _human_host_operator(op) -> str:
    if op.type == RULE_TYPE_REGEXP or op.type == RULE_TYPE_LIST:
        match = re.fullmatch(r"\^\(\|\.\*\\\.\)(.+)\$$", op.data)
        if match:
            raw = re.sub(r"\\(.)", r"\1", match.group(1))
            return f"{raw} and subdomains"
        return f"matching {op.data}"
    return op.data


def _target_phrase(rule) -> str:
    ops = flatten_operators(rule.operator)
    host = next((op for op in ops if op.operand == OPERAND_DEST_HOST), None)
    ip = next((op for op in ops if op.operand == OPERAND_DEST_IP), None)
    net = next((op for op in ops if op.operand == OPERAND_DEST_NETWORK), None)
    listed = next(
        (
            op
            for op in ops
            if op.operand
            in (
                OPERAND_LIST_DOMAINS,
                OPERAND_LIST_DOMAINS_REGEXP,
                OPERAND_LIST_IPS,
                OPERAND_LIST_NETS,
            )
        ),
        None,
    )
    port = next((op for op in ops if op.operand == OPERAND_DEST_PORT), None)
    proto = next((op for op in ops if op.operand == OPERAND_PROTOCOL), None)
    if host is not None:
        phrase = _human_host_operator(host)
    elif listed is not None:
        phrase = {
            OPERAND_LIST_DOMAINS: "sites in a domain list",
            OPERAND_LIST_DOMAINS_REGEXP: "sites matching a domain list",
            OPERAND_LIST_IPS: "addresses in an address list",
            OPERAND_LIST_NETS: "networks in a network list",
        }.get(listed.operand, "a listed destination")
    elif net is not None:
        phrase = f"the network {net.data}"
    elif ip is not None:
        phrase = ip.data
    else:
        return ""
    if port is not None:
        phrase += f" on port {port.data}"
    if proto is not None:
        phrase += f" ({proto.data.upper()})"
    return phrase


def rule_sentence(rule) -> str:
    """Human-readable sentence for a rule, e.g. 'Firefox can use the internet — Always'."""
    ident = app_identifier_for_rule(rule)
    if not ident and getattr(rule, "description", ""):
        # Global destination rules (for example the block-major-server
        # presets) carry a hand-written, plain-language description.
        return rule.description
    target = _target_phrase(rule)
    if not ident:
        app = "All apps"
        if rule.action == ACTION_ALLOW:
            text = f"{app} can reach {target}" if target else f"{app} can use the internet"
        else:
            text = (
                f"{app} are blocked from reaching {target}"
                if target
                else f"{app} are blocked from using the internet"
            )
        return f"{text} — {duration_label(rule.duration)}"
    app = friendly_app_name(ident)
    if rule.action == ACTION_ALLOW:
        if target:
            text = f"{app} can reach {target}"
        else:
            text = f"{app} can use the internet"
    else:
        if target:
            text = f"{app} is blocked from reaching {target}"
        else:
            text = f"{app} is blocked from using the internet"
    return f"{text} — {duration_label(rule.duration)}"


def rule_description(rule) -> str:
    return rule.description or rule_sentence(rule)


def rule_matches_fields(rule, fields: Mapping[str, object]) -> bool | None:
    """Tri-state match of an app rule against connection fields.

    Returns ``True`` / ``False`` / ``None`` (unknown because the live socket
    data lacks the value or the rule uses an unsupported operand).
    """
    if not rule.enabled:
        return False

    def match_op(op) -> bool | None:
        if op.type == RULE_TYPE_LIST or len(op.list) > 0:
            results = [match_op(child) for child in op.list]
            if not results:
                return None
            if any(r is False for r in results):
                return False
            if all(r is True for r in results):
                return True
            return None
        operand = op.operand
        data = op.data
        if operand == OPERAND_PROCESS_PATH:
            value = str(fields.get("process_path") or "")
            return value == data if value else None
        if operand == OPERAND_PROCESS_COMMAND:
            value = str(fields.get("process_command") or "")
            return value == data if value else None
        if operand == OPERAND_PROCESS_ID:
            value = fields.get("process_id")
            return str(value) == data if value not in (None, "") else None
        if operand == OPERAND_USER_ID:
            value = fields.get("user_id")
            return str(value) == data if value not in (None, "") else None
        if operand == OPERAND_DEST_IP:
            value = str(fields.get("dst_ip") or "")
            if not value:
                return None
            return value == data
        if operand == OPERAND_DEST_HOST:
            value = normalize_domain(str(fields.get("dst_host") or ""))
            if not value:
                return None
            if op.type == RULE_TYPE_REGEXP:
                try:
                    return re.search(data, value, re.IGNORECASE) is not None
                except (re.error, TypeError):
                    # Malformed or non-Python (RE2-only) patterns are treated
                    # as non-matching instead of crashing status rendering.
                    return False
            return value == normalize_domain(data)
        if operand == OPERAND_DEST_PORT:
            value = fields.get("dst_port")
            return str(value) == data if value not in (None, "", 0) else None
        if operand == OPERAND_PROTOCOL:
            value = str(fields.get("protocol") or "").lower()
            return value == data.lower() if value else None
        if operand == OPERAND_DEST_NETWORK:
            value = str(fields.get("dst_ip") or "")
            if not value:
                return None
            try:
                return ipaddress.ip_address(value) in ipaddress.ip_network(data, strict=False)
            except ValueError:
                return None
        return None

    return match_op(rule.operator)


def connection_fields(connection, dst_host: str = "", process_path: str = "") -> dict:
    """Convert a ui_pb2.Connection or netcommon.Conn-like object to fields.

    For netcommon.Conn (live socket view) pass ``dst_host`` when a hostname is
    known from DNS/PTR and ``process_path`` when resolved from /proc.
    """
    if hasattr(connection, "local") and hasattr(connection, "remote"):
        host = getattr(getattr(connection, "remote", None), "host", "")
        port = getattr(getattr(connection, "remote", None), "port", "")
        local_host = getattr(getattr(connection, "local", None), "host", "")
        local_port = getattr(getattr(connection, "local", None), "port", "")
        return {
            "protocol": str(connection.proto),
            "src_ip": _strip_brackets(str(local_host)),
            "src_port": _to_int(local_port),
            "dst_ip": _strip_brackets(str(host)),
            "dst_host": dst_host,
            "dst_port": _to_int(port),
            "user_id": None,
            "process_id": None,
            "process_path": process_path,
            "process_command": "",
        }
    if hasattr(connection, "dst_ip") and hasattr(connection, "process_path"):
        return {
            "protocol": str(connection.protocol),
            "src_ip": str(connection.src_ip),
            "src_port": connection.src_port,
            "dst_ip": str(connection.dst_ip),
            "dst_host": str(connection.dst_host),
            "dst_port": connection.dst_port,
            "user_id": connection.user_id,
            "process_id": connection.process_id,
            "process_path": str(connection.process_path),
            "process_command": " ".join(connection.process_args),
        }
    return dict(connection)


def _to_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _strip_brackets(host: str) -> str:
    host = str(host or "")
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def permission_for_connection(rules: Sequence[object], fields: Mapping[str, object]):
    """Return (rule, action) for the matching enabled permission, or (None, None)."""
    candidates = []
    for rule in rules:
        result = rule_matches_fields(rule, fields)
        if result is True:
            candidates.append(rule)
    if not candidates:
        return None, None
    # Prefer explicit precedence rules, then allow/deny specificity as listed.
    candidates.sort(key=lambda r: (bool(r.precedence), r.created), reverse=True)
    return candidates[0], candidates[0].action


# ---------------------------------------------------------------------------
# Rule building
# ---------------------------------------------------------------------------

SCOPE_APP = "app"
SCOPE_HOST = "host"  # exact host name
SCOPE_DOMAIN = "domain"  # domain + all subdomains
SCOPE_ENDPOINT = "endpoint"  # process + destination IP + port + protocol
SCOPES = (SCOPE_APP, SCOPE_HOST, SCOPE_DOMAIN, SCOPE_ENDPOINT)


def _app_operator(connection):
    path = (getattr(connection, "process_path", "") or "").strip()
    args = list(getattr(connection, "process_args", []) or [])
    if not path and args:
        first = args[0].strip()
        if first and first.startswith("/"):
            path = first
        else:
            command = " ".join(args).strip()
            if command:
                return _make_simple(OPERAND_PROCESS_COMMAND, command), command
    if not path:
        pid = getattr(connection, "process_id", 0) or 0
        if pid:
            return _make_simple(OPERAND_PROCESS_ID, str(pid)), f"pid-{pid}"
        raise ValueError("This connection has no process information to make a permission for")
    return _make_simple(OPERAND_PROCESS_PATH, path), path


def build_rule(
    connection,
    action: str,
    duration: str,
    scope: str = SCOPE_APP,
    existing_names: Iterable[str] = (),
    created: int | None = None,
    description: str | None = None,
):
    """Build a complete Rule for an explicit user decision.

    ``connection`` is a ``ui_pb2.Connection`` (AskRule) or an object with the
    same attributes.
    """
    if action not in (ACTION_ALLOW, ACTION_DENY, ACTION_REJECT):
        raise ValueError(f"Unsupported action: {action!r}")
    if duration not in UI_DURATIONS:
        raise ValueError(f"Unsupported duration: {duration!r}")
    if scope not in SCOPES:
        raise ValueError(f"Unsupported scope: {scope!r}")

    app_op, app_ident = _app_operator(connection)
    dst_host = normalize_domain(getattr(connection, "dst_host", "") or "")
    dst_ip = _strip_brackets(getattr(connection, "dst_ip", "") or "")
    dst_port = int(getattr(connection, "dst_port", 0) or 0)
    protocol = str(getattr(connection, "protocol", "") or "").lower()

    if scope == SCOPE_APP:
        operator = app_op
        primary = app_ident
        kind = "simple"
    elif scope == SCOPE_HOST:
        if not dst_host:
            raise ValueError("Only this site requires a host name for this connection")
        operator = _make_list([app_op, _make_simple(OPERAND_DEST_HOST, dst_host)])
        primary = dst_host
        kind = "list"
    elif scope == SCOPE_DOMAIN:
        if not dst_host:
            raise ValueError("Domain scope requires a host name for this connection")
        domain = base_domain(dst_host)
        operator = _make_list([app_op, _make_regexp(OPERAND_DEST_HOST, regexp_domain_pattern(domain))])
        primary = domain
        kind = "list"
    else:  # SCOPE_ENDPOINT
        if not dst_ip:
            raise ValueError("Endpoint scope requires a destination IP for this connection")
        children = [app_op, _make_simple(OPERAND_DEST_IP, dst_ip)]
        if dst_port > 0:
            children.append(_make_simple(OPERAND_DEST_PORT, str(dst_port)))
        if protocol in ("tcp", "udp"):
            children.append(_make_simple(OPERAND_PROTOCOL, protocol))
        operator = _make_list(children)
        primary = f"{dst_ip}-{dst_port}" if dst_port else dst_ip
        if protocol in ("tcp", "udp"):
            primary += f"-{protocol}"
        kind = "list"

    base_name = slug(f"{action} {duration} {kind} {primary}")[:128]
    name = new_unique_name(base_name, existing_names)

    rule = ui_pb2.Rule(
        name=name,
        enabled=True,
        precedence=False,
        nolog=False,
        action=action,
        duration=duration,
        created=int(created if created is not None else time.time()),
    )
    rule.operator.CopyFrom(operator)
    rule.description = description if description is not None else rule_sentence(rule)
    return rule


def delete_stub(rule_or_name) -> object:
    """Stub rule payload for DELETE_RULE (matches stock UI's stub shape)."""
    name = rule_or_name if isinstance(rule_or_name, str) else rule_or_name.name
    stub = ui_pb2.Rule(name=name)
    stub.enabled = False
    stub.action = ""
    stub.duration = ""
    stub.operator.type = ""
    stub.operator.operand = ""
    stub.operator.data = ""
    return stub


def with_enabled(rule, enabled: bool):
    updated = clone(rule)
    updated.enabled = bool(enabled)
    return updated


def describe_scope(scope: str) -> str:
    return {
        SCOPE_APP: "Whole app",
        SCOPE_HOST: "Only this exact site",
        SCOPE_DOMAIN: "This site and its subdomains",
        SCOPE_ENDPOINT: "Only this address and port",
    }.get(scope, scope)
