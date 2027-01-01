"""Rule helpers: build explicit permissions and describe them in plain English.

Only the three explicit durations from PLAN.md are accepted when creating a
rule: ``once``, ``until restart`` and ``always``.  Timed durations are never
generated and never offered in the UI.
"""

from __future__ import annotations

import functools
import ipaddress
import re
import time
from typing import Iterable, Mapping, Sequence

try:  # Python 3.11+ (Debian package requires python3 >= 3.11)
    from re import _parser as _regex_parser
except Exception:  # pragma: no cover - fallback for older interpreters
    try:
        import sre_parse as _regex_parser  # type: ignore[no-redef]
    except Exception:
        _regex_parser = None

from .appident import VERSIONED_APP_NAME, any_version_pattern, app_version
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
    "gh": "GitHub CLI",
    "opencode": "OpenCode",
    "konsole": "Konsole",
    "dolphin": "Dolphin",
    "okular": "Okular",
    "kotl": "Kotlin",
}

_REMOTE_ACCESS_NAMES = {
    # Shell / file transfer / remote filesystem tools
    "sshd",
    "ssh",
    "scp",
    "sftp",
    "sftp-server",
    "sshfs",
    "sshpass",
    "mosh",
    "mosh-client",
    "mosh-server",
    # Remote desktop / screen sharing / device control
    "kdeconnectd",
    "adb",
    "anydesk",
    "teamviewer",
    "rustdesk",
    "vncserver",
    "x11vnc",
    "x0vncserver",
    "vncviewer",
    "vncconnect",
    "vnc-connect",
    "vnc_connect",
    "xvncviewer",
    "xtightvncviewer",
    "tigervncviewer",
    "vinagre",
    "xrdp",
    "krdc",
    "remmina",
    "remmina-file-wrapper",
    "xfreerdp",
    "xfreerdp3",
    "wlfreerdp",
    "wlfreerdp3",
    "sdl-freerdp",
    "freerdp",
    "rdesktop",
    "putty",
    "x2goclient",
    "telnet",
    "telnetd",
    # SSH password prompt helpers belong to the SSH tool chain.
    "ssh-askpass",
    "ssh-askpass-fullscreen",
    "ssh-askpass-gnome",
    "ksshaskpass",
    "lxqt-openssh-askpass",
}


def friendly_app_name(identifier: str) -> str:
    """Turn a process path / command into a short, friendly app name."""
    ident = (identifier or "").strip()
    if not ident:
        return "Unknown app"
    if any_version_pattern(ident):
        return VERSIONED_APP_NAME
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
    if base in _REMOTE_ACCESS_NAMES:
        return True
    # Match version-suffixed wrappers such as xfreerdp3 or wlfreerdp3 without
    # matching unrelated names that merely contain a tool name as a substring
    # (for example ssh-keygen or a user script named ssh-notes).
    stripped = re.sub(r"[-_.]?(\d+(\.\d+)*)$", "", base)
    return stripped in _REMOTE_ACCESS_NAMES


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


def is_app_wide_rule(rule) -> bool:
    """True for rules that grant/block one app as a whole by path/command.

    Compound rules (for example process.path + user.id) and destination-scoped
    rules are deliberately excluded: the Apps master control must not edit,
    disable, or claim to represent permissions restricted to one user or site.
    """
    try:
        ops = list(flatten_operators(rule.operator))
    except Exception:
        return False
    if len(ops) != 1:
        return False
    op = ops[0]
    if op.operand not in (OPERAND_PROCESS_PATH, OPERAND_PROCESS_COMMAND):
        return False
    return op.type in (RULE_TYPE_SIMPLE, RULE_TYPE_REGEXP)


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

# Additional labels that are used as public second-level suffixes in ccTLDs
# (for example asso.fr).  We treat these conservatively in the fallback path.
_POSSIBLE_SECOND_LEVEL_LABELS = _COMMON_SECOND_LEVEL | {
    "asso",
    "assoc",
    "coop",
    "ed",
    "firm",
    "gen",
    "ind",
    "lg",
    "pe",
    "presse",
    "prd",
    "pvt",
    "re",
    "res",
    "sld",
    "tm",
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
_libpsl_is_public = None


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
        except (OSError, UnicodeDecodeError, ValueError):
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


def _init_libpsl() -> None:
    global _libpsl_checked, _libpsl, _libpsl_ctx, _libpsl_is_public
    if _libpsl_checked:
        return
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
            is_public = None
            if hasattr(lib, "psl_is_public_suffix"):
                lib.psl_is_public_suffix.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_char_p,
                ]
                lib.psl_is_public_suffix.restype = ctypes.c_int
                is_public = lib.psl_is_public_suffix
            ctx = lib.psl_builtin()
            if ctx:
                _libpsl = lib
                _libpsl_ctx = ctx
                _libpsl_is_public = is_public
    except Exception:
        _libpsl = None
        _libpsl_ctx = None
        _libpsl_is_public = None


def _registrable_from_libpsl(host: str) -> str | None:
    _init_libpsl()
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


def _libpsl_public_suffix(host: str) -> bool | None:
    """Ask libpsl whether *host* itself is a public suffix (None if absent)."""
    _init_libpsl()
    if _libpsl_is_public is None or _libpsl_ctx is None:
        return None
    try:
        result = int(
            _libpsl_is_public(_libpsl_ctx, host.encode("utf-8"))
        )
    except Exception:
        return None
    if result < 0:
        return None
    return bool(result)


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


def _is_public_suffix(host: str) -> bool:
    """True when *host* is itself a public suffix rather than a registrable domain."""
    host = normalize_domain(host)
    if not host:
        return False
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 1:
        return True
    if host in _KNOWN_PUBLIC_SECOND_LEVEL_SUFFIXES:
        return True
    if host in _SHARED_HOSTING_SUFFIXES:
        return True
    _load_system_psl()
    # PSL exception rules (e.g. !city.kawasaki.jp) are registrable domains,
    # never public suffixes.
    if host in _psl_exception:
        return False
    if host in _psl_exact or host in _psl_wildcard:
        return True
    # A wildcard rule *.base makes exactly one extra label below base (for
    # example foo.ck under *.ck) a public suffix too.
    host_dots = len(labels) - 1
    for base in _psl_wildcard:
        if host.endswith("." + base) and host_dots == base.count(".") + 1:
            return True
    # When the system PSL file is unavailable, libpsl still carries the
    # complete built-in list (including wildcard and exception rules).
    libpsl_result = _libpsl_public_suffix(host)
    if libpsl_result is not None:
        return libpsl_result
    tld = labels[-1]
    if (
        len(labels) == 2
        and (len(tld) == 2 or tld.startswith("xn--"))
        and labels[-2] in _POSSIBLE_SECOND_LEVEL_LABELS
    ):
        return True
    return False


# ccTLDs known to have no second-level public suffix registrations.  Without
# PSL/libpsl data only these can be confidently reduced to the last two labels;
# every other ccTLD may hide an unlisted second-level suffix (asso.fr,
# avocat.fr, re.kr, art.br, blog.br, go.th, ...), so the fallback scopes to the
# exact host instead of over-granting a parent shared by unrelated sites.
_FLAT_CC_TLDS = frozenset({"de", "io"})


def _base_domain_fallback_info(host: str, labels: list[str]) -> tuple[str, bool]:
    """Best-effort registrable domain plus whether wildcarding it is safe."""
    if not labels:
        return host, True
    if len(labels) >= 3:
        suffix2 = ".".join(labels[-2:])
        if suffix2 in _KNOWN_PUBLIC_SECOND_LEVEL_SUFFIXES:
            return ".".join(labels[-3:]), True
    tld = labels[-1]
    is_cc_tld = len(tld) == 2 or tld.startswith("xn--")
    if is_cc_tld and tld not in _FLAT_CC_TLDS:
        # Without PSL/libpsl data we cannot tell whether the last two labels
        # are a public suffix (asso.fr, re.kr, avocat.fr, art.br, ...) or a
        # real registrable domain shared by unrelated tenants.  Fail closed to
        # the exact host so a domain-scope rule can never widen.
        return host, False
    if len(labels) == 1:
        return host, True
    return ".".join(labels[-2:]), True


def _base_domain_fallback(host: str, labels: list[str]) -> str:
    return _base_domain_fallback_info(host, labels)[0]


def _base_domain_with_confidence(host: str) -> tuple[str, bool]:
    host = normalize_domain(host)
    if not host:
        return host, True
    try:
        ipaddress.ip_address(host)
        return host, True
    except ValueError:
        pass
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 1:
        return ".".join(labels), True
    if _is_shared_hosting_suffix(host):
        return host, True
    # Resolve PSL/libpsl data before the ccTLD fallback: bare two-label hosts
    # such as example.fr / example.jp are registrable domains when PSL data
    # proves the last label is a public suffix.  Only when no PSL data is
    # available (or the host itself is a public suffix) do we fail closed for
    # unknown ccTLD second-level suffixes.
    psl_base = _registrable_from_psl_file(host)
    if psl_base is None:
        psl_base = _registrable_from_libpsl(host)
    if psl_base:
        if psl_base == host and _is_public_suffix(host):
            return host, False
        if _is_shared_hosting_suffix(psl_base):
            return host, True
        return psl_base, True
    # libpsl returns no registrable domain when the host itself is a public
    # suffix (for example foo.kawasaki.jp under *.kawasaki.jp).  Never fall
    # back to wildcarding its parent in that case.
    if _libpsl_public_suffix(host):
        return host, False
    if len(labels) <= 2:
        if len(labels) == 2:
            tld = labels[-1]
            is_cc_tld = len(tld) == 2 or tld.startswith("xn--")
            if is_cc_tld and tld not in _FLAT_CC_TLDS:
                return ".".join(labels), False
        return ".".join(labels), True
    return _base_domain_fallback_info(host, labels)


def base_domain(host: str) -> str:
    return _base_domain_with_confidence(host)[0]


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
    version = app_version(ident)
    if version:
        app = f"{app} (only version {version})"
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
    """Normalise IP-family protocol names for display/pending matching.

    Rule evaluation must NOT use this: OpenSnitch compares the daemon's exact
    ``tcp`` / ``udp`` / ``tcp6`` / ``udp6`` protocol token.
    """
    proto = str(value or "").strip().lower()
    if proto == "tcp6":
        return "tcp"
    if proto == "udp6":
        return "udp"
    return proto


_REGEX_UNSUPPORTED_RE = re.compile(r"\\[1-9]|\(\?[=!<]")
_REGEX_MAX_PATTERN = 1024
_REGEX_MAX_VALUE = 4096


# ---------------------------------------------------------------------------
# Safe regexp validation (AST based)
# ---------------------------------------------------------------------------
#
# Scanning pattern text for brackets/comments is not sound: inline ``(?#...)``
# comments and ``(?x)`` verbose mode can hide quantifiers or character classes
# from a text scanner, while simple bounds reject perfectly safe concatenations
# such as ``^\w+\.\w+$`` or ``^/usr/.*/bin/.*$``.  Instead parse the pattern
# with Python's own regexp parser (so comments, escapes, classes and verbose
# mode are handled exactly as the engine sees them) and reject dangerous AST
# shapes: nested/repeated unbounded quantifiers, ambiguous alternations under a
# repetition, overlapping adjacent unbounded quantifiers, and too many
# variable quantifiers in one concatenation.
#
# FAIL_CLOSED: malformed patterns, unterminated classes/comments, backrefs,
# lookarounds and any unknown AST opcode are rejected.


def _regex_escape_descriptor(esc: str):
    if esc in "bBAZ":
        return None  # zero-width assertion
    if esc in "dws":
        return ("cat", {"d": "digit", "w": "word", "s": "space"}[esc])
    if esc in "DWS":
        return ("any",)
    if esc == "n":
        return ("chars", frozenset({"\n"}))
    if esc == "t":
        return ("chars", frozenset({"\t"}))
    if esc == "r":
        return ("chars", frozenset({"\r"}))
    return ("chars", frozenset({esc.casefold()}))


def _regex_descriptors_overlap(left, right) -> bool:
    if left is None or right is None:
        return False
    if left[0] == "any" or right[0] == "any":
        return True
    if left[0] == "chars" and right[0] == "chars":
        return bool(left[1] & right[1])
    if left[0] == "cat" and right[0] == "cat":
        if left[1] == right[1]:
            return True
        return {left[1], right[1]} == {"digit", "word"}
    cat = left[1] if left[0] == "cat" else right[1]
    chars = right[1] if left[0] == "cat" else left[1]
    for char in chars:
        if cat == "digit" and char.isdigit():
            return True
        if cat == "word" and (char.isalnum() or char == "_"):
            return True
        if cat == "space" and char.isspace():
            return True
    return False


def _regex_first_overlap(left, right) -> bool:
    return any(
        _regex_descriptors_overlap(a, b) for a in left for b in right
    )


def _regex_category_descriptors(category) -> list:
    name = str(category)
    if name == "CATEGORY_DIGIT":
        return [("cat", "digit")]
    if name == "CATEGORY_WORD":
        return [("cat", "word")]
    if name == "CATEGORY_SPACE":
        return [("cat", "space")]
    return [("any",)]


def _regex_in_descriptors(items) -> list:
    if any(str(op) == "NEGATE" for op, _arg in items):
        return [("any",)]
    descriptors: list = []
    chars: set[str] = set()
    for op, arg in items:
        name = str(op)
        if name == "LITERAL":
            try:
                chars.add(chr(int(arg)).casefold())
            except (TypeError, ValueError):
                return [("any",)]
        elif name == "RANGE":
            try:
                low, high = int(arg[0]), int(arg[1])
            except (TypeError, ValueError, IndexError):
                return [("any",)]
            if high < low or high - low > 256:
                return [("any",)]
            for code in range(low, high + 1):
                chars.add(chr(code).casefold())
        elif name == "CATEGORY":
            descriptors.extend(_regex_category_descriptors(arg))
        else:
            return [("any",)]
    if chars:
        descriptors.append(("chars", frozenset(chars)))
    return descriptors or [("any",)]


class _RegexNodeSummary:
    __slots__ = (
        "nullable",
        "first",
        "last",
        "unbounded",
        "variable",
        "ambiguous_branch",
        "starts_expanding",
        "ends_expanding",
        "work",
    )

    def __init__(self) -> None:
        self.nullable = False
        self.first: list = []
        self.last: list = []
        self.unbounded = 0
        self.variable = 0
        self.ambiguous_branch = False
        self.starts_expanding: list = []
        self.ends_expanding: list = []
        self.work = 0


_REGEX_MAX_UNBOUNDED_PER_BRANCH = 2
_REGEX_MAX_VARIABLE_PER_BRANCH = 4
_REGEX_MAX_FINITE_REPEAT = 1000
_REGEX_MAX_REPEAT_WORK = 4096


def _regex_merge_descriptors(target: list, source: list) -> None:
    for descriptor in source:
        if descriptor not in target:
            target.append(descriptor)


def _regex_analyze_sequence(items):
    if _regex_parser is None:
        return None
    summaries = []
    for node in items:
        summary = _regex_analyze_node(node)
        if summary is None:
            return None
        summaries.append(summary)
    out = _RegexNodeSummary()
    out.nullable = all(summary.nullable for summary in summaries)
    prefix_nullable = True
    for summary in summaries:
        if not prefix_nullable:
            break
        _regex_merge_descriptors(out.first, summary.first)
        if not summary.nullable:
            prefix_nullable = False
    suffix_nullable = True
    for summary in reversed(summaries):
        if not suffix_nullable:
            break
        _regex_merge_descriptors(out.last, summary.last)
        if not summary.nullable:
            suffix_nullable = False
    prefix_nullable = True
    for summary in summaries:
        if not prefix_nullable:
            break
        _regex_merge_descriptors(out.starts_expanding, summary.starts_expanding)
        if not summary.nullable:
            prefix_nullable = False
    suffix_nullable = True
    for summary in reversed(summaries):
        if not suffix_nullable:
            break
        _regex_merge_descriptors(out.ends_expanding, summary.ends_expanding)
        if not summary.nullable:
            suffix_nullable = False
    previous_ending: list = []
    for summary in summaries:
        if (
            previous_ending
            and summary.starts_expanding
            and _regex_first_overlap(previous_ending, summary.starts_expanding)
        ):
            return None
        if summary.nullable:
            _regex_merge_descriptors(previous_ending, summary.ends_expanding)
        else:
            previous_ending = list(summary.ends_expanding)
        out.unbounded += summary.unbounded
        out.variable += summary.variable
        out.work += summary.work
        if summary.ambiguous_branch:
            out.ambiguous_branch = True
        if (
            out.unbounded > _REGEX_MAX_UNBOUNDED_PER_BRANCH
            or out.variable > _REGEX_MAX_VARIABLE_PER_BRANCH
            or out.work > _REGEX_MAX_REPEAT_WORK
        ):
            return None
    return out


def _regex_analyze_node(node):
    if _regex_parser is None:
        return None
    try:
        op, arg = node
        name = str(op)
        if name in (
            "MAX_REPEAT",
            "MIN_REPEAT",
            "POSSESSIVE_REPEAT",
            "MAX_REPEAT_ONE",
            "MIN_REPEAT_ONE",
            "POSSESSIVE_REPEAT_ONE",
        ):
            min_count, max_count, body = arg
            body_summary = _regex_analyze_sequence(body)
            if body_summary is None:
                return None
            max_repeat = _regex_parser.MAXREPEAT
            unbounded = max_count == max_repeat
            try:
                min_count_int = int(min_count)
            except (TypeError, ValueError):
                return None
            if unbounded:
                max_count_int = None
            else:
                try:
                    max_count_int = int(max_count)
                except (TypeError, ValueError):
                    return None
                if max_count_int > _REGEX_MAX_FINITE_REPEAT:
                    return None
            if max_count_int == 0:
                out = _RegexNodeSummary()
                out.nullable = True
                return out
            repeated = unbounded or (
                max_count_int is not None and max_count_int > 1
            )
            if repeated:
                # A repeated body may not itself contain an ambiguous
                # alternation or (when unbounded) an unbounded/variable
                # quantifier.  Repeated nullable bodies such as ``(a?){30}``
                # have exponentially many empty-vs-consuming splits, and a
                # finite repeat of a variable body is only safe when its
                # iteration boundaries are anchored by non-overlapping
                # characters (for example repeated ``\.\d+`` segments).
                if body_summary.ambiguous_branch or body_summary.nullable:
                    return None
                if unbounded:
                    if body_summary.unbounded or body_summary.variable:
                        return None
                elif body_summary.unbounded or body_summary.variable:
                    if (
                        _regex_first_overlap(
                            body_summary.ends_expanding, body_summary.first
                        )
                        or _regex_first_overlap(
                            body_summary.last, body_summary.starts_expanding
                        )
                    ):
                        return None
                if body_summary.work > _REGEX_MAX_REPEAT_WORK:
                    return None
            out = _RegexNodeSummary()
            out.nullable = min_count_int == 0 or body_summary.nullable
            out.first = list(body_summary.first)
            out.last = list(body_summary.last)
            out.unbounded = body_summary.unbounded + (1 if unbounded else 0)
            variable_repeat = unbounded or (
                max_count_int is not None and min_count_int != max_count_int
            )
            adds_variable = 1 if variable_repeat else 0
            # A single optional wrapper around an already-variable body does
            # not add another independent variable quantifier to the budget.
            if (
                not unbounded
                and max_count_int == 1
                and min_count_int == 0
                and body_summary.variable > 0
            ):
                adds_variable = 0
            out.variable = body_summary.variable + adds_variable
            out.ambiguous_branch = body_summary.ambiguous_branch
            if variable_repeat:
                out.starts_expanding = list(body_summary.first)
                _regex_merge_descriptors(
                    out.starts_expanding, body_summary.starts_expanding
                )
                out.ends_expanding = list(body_summary.last)
                _regex_merge_descriptors(
                    out.ends_expanding, body_summary.ends_expanding
                )
            else:
                out.starts_expanding = list(body_summary.starts_expanding)
                out.ends_expanding = list(body_summary.ends_expanding)
            if unbounded:
                out.work = body_summary.work
            elif max_count_int is None or max_count_int <= 0:
                out.work = 0
            elif max_count_int == 1:
                out.work = body_summary.work
            else:
                out.work = max(body_summary.work, 1) * max_count_int
            if (
                out.unbounded > _REGEX_MAX_UNBOUNDED_PER_BRANCH
                or out.variable > _REGEX_MAX_VARIABLE_PER_BRANCH
                or out.work > _REGEX_MAX_REPEAT_WORK
            ):
                return None
            return out
        if name == "SUBPATTERN":
            _group, _add_flags, _del_flags, body = arg
            return _regex_analyze_sequence(body)
        if name == "ATOMIC_GROUP":
            return _regex_analyze_sequence(arg)
        if name == "BRANCH":
            _prefix, alternatives = arg
            alt_summaries = []
            for alternative in alternatives:
                alt_summary = _regex_analyze_sequence(alternative)
                if alt_summary is None:
                    return None
                alt_summaries.append(alt_summary)
            out = _RegexNodeSummary()
            out.nullable = any(s.nullable for s in alt_summaries)
            for summary in alt_summaries:
                _regex_merge_descriptors(out.first, summary.first)
                _regex_merge_descriptors(out.last, summary.last)
                _regex_merge_descriptors(
                    out.starts_expanding, summary.starts_expanding
                )
                _regex_merge_descriptors(
                    out.ends_expanding, summary.ends_expanding
                )
            out.unbounded = max(
                (s.unbounded for s in alt_summaries), default=0
            )
            out.variable = max(
                (s.variable for s in alt_summaries), default=0
            )
            out.work = max((s.work for s in alt_summaries), default=0)
            out.ambiguous_branch = any(
                s.ambiguous_branch for s in alt_summaries
            )
            if len(alt_summaries) > 1:
                if any(s.nullable for s in alt_summaries):
                    out.ambiguous_branch = True
                for idx, left in enumerate(alt_summaries):
                    for right in alt_summaries[idx + 1 :]:
                        if _regex_first_overlap(left.first, right.first):
                            out.ambiguous_branch = True
                            break
                    if out.ambiguous_branch:
                        break
            if (
                out.unbounded > _REGEX_MAX_UNBOUNDED_PER_BRANCH
                or out.variable > _REGEX_MAX_VARIABLE_PER_BRANCH
                or out.work > _REGEX_MAX_REPEAT_WORK
            ):
                return None
            return out
        if name == "LITERAL":
            out = _RegexNodeSummary()
            descriptor = ("chars", frozenset({chr(int(arg)).casefold()}))
            out.first = [descriptor]
            out.last = [descriptor]
            return out
        if name == "NOT_LITERAL":
            out = _RegexNodeSummary()
            out.first = [("any",)]
            out.last = [("any",)]
            return out
        if name == "IN":
            out = _RegexNodeSummary()
            descriptors = _regex_in_descriptors(arg)
            out.first = list(descriptors)
            out.last = list(descriptors)
            return out
        if name == "ANY":
            out = _RegexNodeSummary()
            out.first = [("any",)]
            out.last = [("any",)]
            return out
        if name == "CATEGORY":
            out = _RegexNodeSummary()
            descriptors = _regex_category_descriptors(arg)
            out.first = list(descriptors)
            out.last = list(descriptors)
            return out
        if name == "AT":
            out = _RegexNodeSummary()
            out.nullable = True
            return out
        # Lookarounds/backrefs/conditionals and any unknown opcode fail closed.
        return None
    except Exception:
        return None


def _regex_pattern_safe(pattern: str) -> bool:
    """Reject patterns that can crash Python's backtracking regex engine."""
    if not pattern or len(pattern) > _REGEX_MAX_PATTERN or "\x00" in pattern:
        return False
    if _regex_parser is None:
        return False
    if _REGEX_UNSUPPORTED_RE.search(pattern):
        return False
    try:
        parsed = _regex_parser.parse(pattern, 0)
    except Exception:
        # Malformed/unterminated classes, comments, bad escapes, excessive
        # repetition bounds and non-Python (RE2-only) syntax fail closed.
        return False
    try:
        return _regex_analyze_sequence(parsed) is not None
    except Exception:
        return False


@functools.lru_cache(maxsize=512)
def _compiled_regex(pattern: str, sensitive: bool):
    if not _regex_pattern_safe(pattern):
        return None
    flags = 0 if sensitive else re.IGNORECASE
    try:
        return re.compile(pattern, flags)
    except (re.error, RecursionError, OverflowError, ValueError, MemoryError, TypeError):
        return None


def _regex_search(pattern: object, value: str, sensitive: bool = False) -> bool:
    try:
        pat = str(pattern)
        text = str(value)
    except Exception:
        return False
    if len(text) > _REGEX_MAX_VALUE:
        return False
    compiled = _compiled_regex(pat, bool(sensitive))
    if compiled is None:
        return False
    try:
        return compiled.search(text) is not None
    except (re.error, RecursionError, OverflowError, ValueError, MemoryError, TypeError):
        # Malformed or non-Python (RE2-only) patterns are treated as
        # non-matching instead of crashing status rendering.
        return False


def _casefold_equal(left: object, right: object) -> bool:
    return str(left).casefold() == str(right).casefold()


def _text_equal(left: object, right: object, sensitive: bool = False) -> bool:
    if sensitive:
        return str(left) == str(right)
    return _casefold_equal(left, right)


def _canonical_ip_text(value: object) -> str:
    raw = _strip_brackets(str(value).strip())
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return raw
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def _normalize_ip_text(value: object) -> str:
    raw = _strip_brackets(str(value).strip())
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return raw.casefold()
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def _host_match_text(value: object, sensitive: bool = False) -> str:
    """Normalize a host for matching, preserving case when sensitive."""
    text = str(value or "").strip().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not sensitive:
        text = text.lower()
    return text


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

    def sensitive_of(op) -> bool:
        return bool(getattr(op, "sensitive", False))

    def match_text(value: str | None, op) -> bool | None:
        if value is None:
            return None
        if op.type == RULE_TYPE_REGEXP:
            return _regex_search(op.data, value, sensitive_of(op))
        if op.type == RULE_TYPE_NETWORK:
            return None
        return _text_equal(value, op.data, sensitive_of(op))

    def match_ip(value: str | None, op) -> bool | None:
        if value is None:
            return None
        if op.type == RULE_TYPE_NETWORK or (
            op.type != RULE_TYPE_REGEXP and "/" in str(op.data)
        ):
            return _network_matches(op.data, value)
        if op.type == RULE_TYPE_REGEXP:
            return _regex_search(op.data, value, sensitive_of(op))
        return _text_equal(value, _normalize_ip_text(op.data), sensitive_of(op))

    def match_port(value: object, op) -> bool | None:
        if value is None or value == "" or value == 0:
            return None
        text = str(value)
        if op.type == RULE_TYPE_REGEXP:
            return _regex_search(op.data, text, sensitive_of(op))
        if op.type == RULE_TYPE_NETWORK:
            return None
        return _text_equal(text, op.data, sensitive_of(op))

    def match_network(value: str | None, op) -> bool | None:
        if value is None:
            return None
        if op.type == RULE_TYPE_REGEXP:
            return _regex_search(op.data, value, sensitive_of(op))
        return _network_matches(op.data, value)

    def match_op(op) -> bool | None:
        operand = str(getattr(op, "operand", "") or "")
        if op.type == RULE_TYPE_LIST or len(op.list) > 0:
            results = [match_op(child) for child in op.list]
            # OpenSnitch's listMatch starts with true, so an empty list
            # matches (it does not act as an ignore/unknown rule).
            if not results:
                return True
            if any(r is False for r in results):
                return False
            if all(r is True for r in results):
                return True
            return None
        if operand == "true":
            return True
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
            sensitive = sensitive_of(op)
            if op.type == RULE_TYPE_NETWORK:
                value = normalize_domain(str(fields.get("dst_host") or ""))
                if not value:
                    return None
                return _network_matches(op.data, value)
            if op.type == RULE_TYPE_REGEXP:
                value = _host_match_text(fields.get("dst_host"), sensitive)
                if not value:
                    return None
                return _regex_search(op.data, value, sensitive)
            value = _host_match_text(fields.get("dst_host"), sensitive)
            if not value:
                return None
            return _text_equal(
                value, _host_match_text(op.data, sensitive), sensitive
            )
        if operand == OPERAND_DEST_PORT:
            return match_port(fields.get("dst_port"), op)
        if operand == OPERAND_PROTOCOL:
            value = text_field("protocol")
            if value is None:
                return None
            raw_value = value.strip().lower()
            if op.type == RULE_TYPE_REGEXP:
                return _regex_search(op.data, raw_value, sensitive_of(op))
            if op.type == RULE_TYPE_NETWORK:
                return None
            # The daemon compares the exact protocol token: tcp6 != tcp.
            return _text_equal(raw_value, str(op.data).strip().lower(), sensitive_of(op))
        if operand == OPERAND_DEST_NETWORK:
            return match_network(normalized_ip_field("dst_ip"), op)
        if operand == OPERAND_SOURCE_IP:
            return match_ip(normalized_ip_field("src_ip"), op)
        if operand == OPERAND_SOURCE_PORT:
            return match_port(fields.get("src_port"), op)
        if operand == OPERAND_SOURCE_NETWORK:
            return match_network(normalized_ip_field("src_ip"), op)
        return None

    try:
        return match_op(rule.operator)
    except (RecursionError, Exception):
        return None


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
        dst_ip = _strip_brackets(str(host))
        src_ip = _strip_brackets(str(local_host))
        proto = endpoint_protocol(connection.proto, dst_ip, src_ip)
        return {
            "protocol": proto,
            "src_ip": src_ip,
            "src_port": _to_int(local_port),
            "dst_ip": dst_ip,
            "dst_host": dst_host,
            "dst_port": _to_int(port),
            "user_id": None,
            "process_id": None,
            "process_path": process_path,
            "process_command": "",
        }
    if hasattr(connection, "dst_ip") and hasattr(connection, "process_path"):
        src_ip = _strip_brackets(str(getattr(connection, "src_ip", "") or ""))
        dst_ip = _strip_brackets(str(connection.dst_ip or ""))
        return {
            "protocol": endpoint_protocol(
                getattr(connection, "protocol", ""), dst_ip, src_ip
            ),
            "src_ip": src_ip,
            "src_port": getattr(connection, "src_port", 0),
            "dst_ip": dst_ip,
            "dst_host": str(getattr(connection, "dst_host", "") or ""),
            "dst_port": getattr(connection, "dst_port", 0),
            "user_id": getattr(connection, "user_id", 0),
            "process_id": getattr(connection, "process_id", 0),
            "process_path": str(connection.process_path),
            "process_command": " ".join(
                getattr(connection, "process_args", []) or []
            ),
        }
    return dict(connection)


def _to_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _strip_brackets(host: str) -> str:
    host = str(host or "").strip()
    # Handle both [fe80::1%eth0] and ss's [fe80::1]%eth0 spelling.
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    if "%" in host:
        host = host.split("%", 1)[0]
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


def _app_operator(connection, any_version: bool = False):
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
    pattern = any_version_pattern(path)
    if pattern and (any_version or pattern == path):
        operator = _make_regexp(OPERAND_PROCESS_PATH, pattern)
        operator.sensitive = True
        return operator, f"{VERSIONED_APP_NAME} any version"
    return _make_simple(OPERAND_PROCESS_PATH, path), path


def endpoint_protocol(
    raw_protocol: object, dst_ip: str = "", src_ip: str = ""
) -> str:
    """Return the daemon-compatible L4 token (tcp/udp/tcp6/udp6).

    OpenSnitch uses the v6-suffixed tokens for IPv6 endpoints. When no
    destination address is available (for example a listener), fall back to
    checking the source address so live field matching stays consistent.
    """
    proto = str(raw_protocol or "").strip().lower()
    # Canonicalize IPv4-mapped IPv6 addresses (::ffff:192.0.2.1) to their
    # IPv4 form before choosing the token, so rule building (which stores the
    # canonical IPv4 destination) and connection_fields() agree on tcp/udp.
    dst = _canonical_ip_text(str(dst_ip or ""))
    src = _canonical_ip_text(str(src_ip or ""))
    if proto in ("tcp", "udp") and (
        ":" in dst or (not dst and ":" in src)
    ):
        proto += "6"
    if proto and re.fullmatch(r"[a-z0-9]{1,16}", proto):
        return proto
    return ""


# Backwards-compatible private alias for older internal callers.
_endpoint_protocol = endpoint_protocol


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

    # A lasting answer about an app that is replaced on every update should
    # survive the update.
    app_op, app_ident = _app_operator(
        connection, any_version=duration == DURATION_ALWAYS
    )
    dst_host = normalize_domain(getattr(connection, "dst_host", "") or "")
    dst_ip = _canonical_ip_text(getattr(connection, "dst_ip", "") or "")
    protocol = endpoint_protocol(
        getattr(connection, "protocol", "") or "", dst_ip
    )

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
        domain, confident = _base_domain_with_confidence(dst_host)
        if (
            not confident
            or _is_shared_hosting_suffix(domain)
            or _is_public_suffix(domain)
        ):
            # Never wildcard a shared-hosting suffix (github.io,
            # s3.amazonaws.com), a public suffix (co.uk, com), or an
            # uncertain unrecognized ccTLD second-level suffix: that would
            # grant unrelated tenants/sites instead of one site.
            operator = _make_list([app_op, _make_simple(OPERAND_DEST_HOST, dst_host)])
            primary = dst_host
        else:
            operator = _make_list(
                [app_op, _make_regexp(OPERAND_DEST_HOST, regexp_domain_pattern(domain))]
            )
            primary = domain
        kind = "list"
    else:  # SCOPE_ENDPOINT
        if not dst_ip:
            raise ValueError("Endpoint scope requires a destination IP for this connection")
        raw_port = getattr(connection, "dst_port", 0)
        if raw_port in (None, "", 0, "0"):
            dst_port = 0
        else:
            if isinstance(raw_port, bool):
                raise ValueError("Invalid destination port for endpoint scope")
            try:
                dst_port = int(raw_port)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError(
                    "Invalid destination port for endpoint scope"
                ) from exc
            if isinstance(raw_port, float) and not raw_port.is_integer():
                raise ValueError("Invalid destination port for endpoint scope")
            if not (0 <= dst_port <= 65535):
                raise ValueError("Invalid destination port for endpoint scope")
        children = [app_op, _make_simple(OPERAND_DEST_IP, dst_ip)]
        if dst_port > 0:
            children.append(_make_simple(OPERAND_DEST_PORT, str(dst_port)))
        if protocol:
            children.append(_make_simple(OPERAND_PROTOCOL, protocol))
        operator = _make_list(children)
        primary = f"{dst_ip}-{dst_port}" if dst_port else dst_ip
        if protocol:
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
