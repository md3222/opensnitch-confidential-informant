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
    OPERAND_SOURCE_IP,
    OPERAND_SOURCE_NETWORK,
    OPERAND_SOURCE_PORT,
    OPERAND_USER_ID,
    RULE_TYPE_LIST,
    RULE_TYPE_NETWORK,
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


_COMMON_SECOND_LEVEL = {
    "ac",
    "biz",
    "co",
    "com",
    "edu",
    "go",
    "gob",
    "gouv",
    "gov",
    "id",
    "in",
    "info",
    "ltd",
    "me",
    "mil",
    "ne",
    "net",
    "nhs",
    "nic",
    "nom",
    "or",
    "org",
    "plc",
    "sch",
    "web",
}

# Domains where every subdomain belongs to a different customer (GitHub Pages,
# Heroku, App Engine, etc.). Treating the suffix as a registrable domain would
# make "this site + subdomains" allow every unrelated site on the platform, so
# scope conservatively to the exact host instead.
_SHARED_HOSTING_SUFFIXES = {
    "github.io",
    "gitlab.io",
    "bitbucket.io",
    "herokuapp.com",
    "herokussl.com",
    "appspot.com",
    "blogspot.com",
    "blogspot.co.uk",
    "wordpress.com",
    "tumblr.com",
    "notion.site",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "azurewebsites.net",
    "azureedge.net",
    "azurestaticapps.net",
    "cloudapp.net",
    "trafficmanager.net",
    "windows.net",
    "cloudfront.net",
    "cloudfunctions.net",
    "amazonaws.com",
    "storage.googleapis.com",
    "fly.dev",
    "onrender.com",
    "glitch.me",
    "repl.co",
    "replit.app",
    "replit.dev",
    "ngrok.io",
    "ngrok.app",
    "ngrok.dev",
    "ngrok-free.app",
    "ngrok-free.dev",
    "trycloudflare.com",
    "loca.lt",
    "localtunnel.me",
    "web.app",
    "firebaseapp.com",
    "railway.app",
    "up.railway.app",
    "koyeb.app",
    "deno.dev",
    "val.run",
    "csb.app",
    "surge.sh",
    "now.sh",
    "r2.dev",
    "ondigitalocean.app",
    "webflow.io",
    "ghost.io",
    "readthedocs.io",
    "readthedocs.org",
    "gitbook.io",
    "wixsite.com",
    "weebly.com",
    "jimdofree.com",
    "tilda.ws",
    "substack.com",
    "hashnode.dev",
    "neocities.org",
    "itch.io",
    "carrd.co",
    "myshopify.com",
    "bigcartel.com",
    "pythonanywhere.com",
    "akamaized.net",
}

# Multi-label public suffixes that are not covered by the generic
# "<common-second-level>.<ccTLD>" heuristic below.  The system PSL (or
# libpsl, when present) supplies many more; this embedded set keeps behaviour
# conservative everywhere.
_KNOWN_PUBLIC_SECOND_LEVEL_SUFFIXES = {
    "kiev.ua",
    "kyiv.ua",
    "lviv.ua",
    "odessa.ua",
    "in.ua",
    "biz.ua",
    "pp.ua",
    "com.ua",
    "net.ua",
    "org.ua",
    "gov.ua",
    "edu.ua",
    "msk.ru",
    "spb.ru",
    "perm.ru",
    "nov.ru",
    "org.ru",
    "net.ru",
    "pp.ru",
    "com.ru",
    "spb.su",
    "msk.su",
    "co.uk",
    "org.uk",
    "me.uk",
    "ac.uk",
    "gov.uk",
    "ltd.uk",
    "plc.uk",
    "net.uk",
    "sch.uk",
    "nhs.uk",
}

_PSL_FILE_PATHS = (
    "/usr/share/publicsuffix/public_suffix_list.dat",
    "/usr/share/publicsuffix/effective_tld_names.dat",
    "/usr/share/libpsl/public_suffix_list.dat",
    "/var/lib/publicsuffix/public_suffix_list.dat",
)
_psl_loaded = False
_psl_exact: frozenset[str] = frozenset()
_psl_wildcard: frozenset[str] = frozenset()
_psl_exception: frozenset[str] = frozenset()

_libpsl_checked = False
_libpsl = None
_libpsl_ctx = None


def _load_system_psl() -> None:
    global _psl_loaded, _psl_exact, _psl_wildcard, _psl_exception
    if _psl_loaded:
        return
    exact: set[str] = set()
    wildcard: set[str] = set()
    exception: set[str] = set()
    for filename in _PSL_FILE_PATHS:
        try:
            with open(filename, "r", encoding="utf-8") as fh:
                for raw in fh:
                    line = raw.strip()
                    if not line or line.startswith("//"):
                        continue
                    line = line.split()[0].strip().lower().rstrip(".")
                    if not line:
                        continue
                    if line.startswith("!"):
                        exception.add(line[1:])
                    elif line.startswith("*."):
                        wildcard.add(line[2:])
                    else:
                        exact.add(line)
        except OSError:
            continue
        if exact or wildcard or exception:
            break
    _psl_exact = frozenset(exact)
    _psl_wildcard = frozenset(wildcard)
    _psl_exception = frozenset(exception)
    _psl_loaded = True


def _registrable_from_psl_file(host: str) -> str | None:
    _load_system_psl()
    if not (_psl_exact or _psl_wildcard or _psl_exception):
        return None
    labels = host.split(".")
    exp_len = 0
    for idx in range(len(labels)):
        candidate = ".".join(labels[idx:])
        if candidate in _psl_exception:
            exp_len = max(exp_len, len(labels) - idx)
    if exp_len:
        suffix_labels = exp_len - 1
        if suffix_labels <= 0 or len(labels) <= suffix_labels:
            return host
        return ".".join(labels[-(suffix_labels + 1) :])
    best = 0
    for idx in range(len(labels)):
        candidate = ".".join(labels[idx:])
        if candidate in _psl_exact:
            best = max(best, len(labels) - idx)
        if candidate in _psl_wildcard and idx > 0:
            best = max(best, len(labels) - idx + 1)
    if best <= 0:
        return None
    if len(labels) <= best:
        return host
    return ".".join(labels[-(best + 1) :])


def _registrable_from_libpsl(host: str) -> str | None:
    global _libpsl_checked, _libpsl, _libpsl_ctx
    if not _libpsl_checked:
        _libpsl_checked = True
        try:
            import ctypes
            import ctypes.util

            library = ctypes.util.find_library("psl")
            if library:
                lib = ctypes.CDLL(library)
                lib.psl_builtin.restype = ctypes.c_void_p
                lib.psl_registrable_domain.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                ]
                lib.psl_registrable_domain.restype = ctypes.c_char_p
                ctx = lib.psl_builtin()
                if ctx:
                    _libpsl = lib
                    _libpsl_ctx = ctx
        except Exception:
            _libpsl = None
            _libpsl_ctx = None
    if _libpsl is None or _libpsl_ctx is None:
        return None
    try:
        raw = _libpsl.psl_registrable_domain(_libpsl_ctx, host.encode("utf-8"))
        if not raw:
            return None
        result = raw.decode("utf-8", "replace").strip().lower().rstrip(".")
        if result and (result == host or host.endswith("." + result)):
            return result
    except Exception:
        pass
    return None


def _is_shared_hosting_suffix(host: str) -> bool:
    for suffix in _SHARED_HOSTING_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return True
    labels = host.split(".")
    # Blogger uses country-specific private suffixes such as blogspot.co.uk,
    # blogspot.de, blogspot.com.br, ...; every tenant gets its own subdomain.
    if len(labels) >= 3 and "blogspot" in labels[1:]:
        return True
    return False


def _base_domain_fallback(host: str, labels: list[str]) -> str:
    if len(labels) >= 3:
        suffix2 = ".".join(labels[-2:])
        if suffix2 in _KNOWN_PUBLIC_SECOND_LEVEL_SUFFIXES:
            return ".".join(labels[-3:])
    tld = labels[-1]
    is_cc_tld = len(tld) == 2 or tld.startswith("xn--")
    if len(labels) >= 3 and is_cc_tld and labels[-2] in _COMMON_SECOND_LEVEL:
        return ".".join(labels[-3:])
    # Unknown multi-label suffix below a ccTLD: refusing to guess avoids
    # granting a parent shared by unrelated registrants. Scope to this host.
    if len(labels) >= 4 and is_cc_tld:
        return host
    return ".".join(labels[-2:])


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
    if _is_shared_hosting_suffix(host):
        return host
    psl_base = _registrable_from_psl_file(host)
    if psl_base is None:
        psl_base = _registrable_from_libpsl(host)
    if psl_base:
        if _is_shared_hosting_suffix(psl_base):
            return host
        return psl_base
    return _base_domain_fallback(host, labels)


def _human_host_operator(op) -> str:
    if op.type == RULE_TYPE_REGEXP or op.type == RULE_TYPE_LIST:
        match = re.fullmatch(r"\^\(\|\.\*\\\.\)(.+)\$$", op.data)
        if match:
            raw = re.sub(r"\\(.)", r"\1", match.group(1))
            return f"{raw} and subdomains"
        return f"matching {op.data}"
    return op.data


def _human_port_operator(op) -> str:
    """Turn a port match operator into 'port 22' / 'ports 137–139'."""
    data = str(getattr(op, "data", "") or "")
    if op.type == RULE_TYPE_REGEXP:
        match = re.fullmatch(r"\^\(([0-9|]+)\)\$", data.strip())
        if match:
            try:
                ports = sorted({int(p) for p in match.group(1).split("|") if p})
            except ValueError:
                ports = []
            if ports:
                ranges: list[str] = []
                idx = 0
                while idx < len(ports):
                    end = idx
                    while end + 1 < len(ports) and ports[end + 1] == ports[end] + 1:
                        end += 1
                    if end - idx >= 2:
                        ranges.append(f"{ports[idx]}–{ports[end]}")
                    else:
                        ranges.extend(str(p) for p in ports[idx : end + 1])
                    idx = end + 1
                prefix = "port " if len(ports) == 1 else "ports "
                return prefix + ", ".join(ranges)
        return f"ports matching {data}"
    return f"port {data}"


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
    elif port is not None:
        phrase = ""
    else:
        return ""
    if port is not None:
        port_phrase = _human_port_operator(port)
        phrase = f"{phrase} on {port_phrase}" if phrase else port_phrase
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


def normalize_protocol(value: object) -> str:
    """Normalise IP-family protocol names the GUI and daemon exchange."""
    proto = str(value or "").strip().lower()
    if proto == "tcp6":
        return "tcp"
    if proto == "udp6":
        return "udp"
    return proto


def _regex_search(pattern: object, value: str) -> bool:
    try:
        return re.search(str(pattern), value, re.IGNORECASE) is not None
    except (re.error, TypeError):
        # Malformed or non-Python (RE2-only) patterns are treated as
        # non-matching instead of crashing status rendering.
        return False


def _casefold_equal(left: object, right: object) -> bool:
    return str(left).casefold() == str(right).casefold()


def _normalize_ip_text(value: object) -> str:
    raw = _strip_brackets(str(value).strip())
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return raw.casefold()
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def _network_matches(data: object, value: str) -> bool | None:
    try:
        network = ipaddress.ip_network(str(data).strip(), strict=False)
    except ValueError:
        return False
    try:
        address = ipaddress.ip_address(_strip_brackets(str(value).strip()))
    except ValueError:
        return None
    return address in network


def rule_matches_fields(rule, fields: Mapping[str, object]) -> bool | None:
    """Tri-state match of an app rule against connection fields.

    Returns ``True`` / ``False`` / ``None`` (unknown because the live socket
    data lacks the value or the rule uses an unsupported operand).
    """
    if not rule.enabled:
        return False

    def text_field(key: str) -> str | None:
        value = fields.get(key)
        if value is None:
            return None
        text = str(value)
        return text if text != "" else None

    def normalized_ip_field(key: str) -> str | None:
        text = text_field(key)
        return _normalize_ip_text(text) if text is not None else None

    def match_text(value: str | None, op) -> bool | None:
        if value is None:
            return None
        if op.type == RULE_TYPE_REGEXP:
            return _regex_search(op.data, value)
        if op.type == RULE_TYPE_NETWORK:
            return None
        return _casefold_equal(value, op.data)

    def match_ip(value: str | None, op) -> bool | None:
        if value is None:
            return None
        if op.type == RULE_TYPE_NETWORK or (
            op.type != RULE_TYPE_REGEXP and "/" in str(op.data)
        ):
            return _network_matches(op.data, value)
        if op.type == RULE_TYPE_REGEXP:
            return _regex_search(op.data, value)
        return _casefold_equal(value, _normalize_ip_text(op.data))

    def match_port(value: object, op) -> bool | None:
        if value is None or value == "" or value == 0:
            return None
        text = str(value)
        if op.type == RULE_TYPE_REGEXP:
            return _regex_search(op.data, text)
        if op.type == RULE_TYPE_NETWORK:
            return None
        return _casefold_equal(text, op.data)

    def match_network(value: str | None, op) -> bool | None:
        if value is None:
            return None
        if op.type == RULE_TYPE_REGEXP:
            return _regex_search(op.data, value)
        return _network_matches(op.data, value)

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
        if operand == OPERAND_PROCESS_PATH:
            return match_text(text_field("process_path"), op)
        if operand == OPERAND_PROCESS_COMMAND:
            return match_text(text_field("process_command"), op)
        if operand == OPERAND_PROCESS_ID:
            return match_text(text_field("process_id"), op)
        if operand == OPERAND_USER_ID:
            return match_text(text_field("user_id"), op)
        if operand == OPERAND_DEST_IP:
            return match_ip(normalized_ip_field("dst_ip"), op)
        if operand == OPERAND_DEST_HOST:
            value = normalize_domain(str(fields.get("dst_host") or ""))
            if not value:
                return None
            if op.type == RULE_TYPE_REGEXP:
                return _regex_search(op.data, value)
            if op.type == RULE_TYPE_NETWORK:
                return _network_matches(op.data, value)
            return _casefold_equal(value, normalize_domain(str(op.data)))
        if operand == OPERAND_DEST_PORT:
            return match_port(fields.get("dst_port"), op)
        if operand == OPERAND_PROTOCOL:
            value = text_field("protocol")
            if value is None:
                return None
            value = normalize_protocol(value)
            if op.type == RULE_TYPE_REGEXP:
                return _regex_search(op.data, value)
            if op.type == RULE_TYPE_NETWORK:
                return None
            return _casefold_equal(value, normalize_protocol(op.data))
        if operand == OPERAND_DEST_NETWORK:
            return match_network(normalized_ip_field("dst_ip"), op)
        if operand == OPERAND_SOURCE_IP:
            return match_ip(normalized_ip_field("src_ip"), op)
        if operand == OPERAND_SOURCE_PORT:
            return match_port(fields.get("src_port"), op)
        if operand == OPERAND_SOURCE_NETWORK:
            return match_network(normalized_ip_field("src_ip"), op)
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
    """Return (rule, action) matching OpenSnitch 1.6.9 FindFirstMatch.

    Enabled rules are evaluated in name order.  The last matching ordinary
    rule wins unless a matching deny/reject or precedence rule is encountered,
    which immediately short-circuits evaluation.
    """
    ordered = sorted(
        (r for r in rules if getattr(r, "enabled", False)),
        key=lambda r: str(getattr(r, "name", "") or ""),
    )
    match = None
    for rule in ordered:
        if rule_matches_fields(rule, fields) is not True:
            continue
        match = rule
        action = str(getattr(rule, "action", "") or "")
        if action in (ACTION_DENY, ACTION_REJECT) or bool(
            getattr(rule, "precedence", False)
        ):
            return rule, action
    if match is not None:
        return match, str(getattr(match, "action", "") or "")
    return None, None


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
