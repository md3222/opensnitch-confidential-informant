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
import re
import shlex
import stat
import time
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

from . import rules as rules_mod
from .appident import learning_identity_key
from .proto_bridge import (
    ACTION_DENY,
    ACTION_REJECT,
    OPERAND_DEST_HOST,
    OPERAND_DEST_IP,
    OPERAND_DEST_NETWORK,
    OPERAND_DEST_PORT,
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
)
from .rules import (
    connection_fields,
    is_remote_access_identifier,
    normalize_domain,
    rule_matches_fields,
)

LOOPBACK = "loopback"
STANDARD_PROCESS = "standard_process"
LEARNED = "learned"


@dataclass(frozen=True)
class AutoConfig:
    """User's automatic-decision settings."""

    enabled: bool = False
    allow_loopback: bool = False
    allow_standard_processes: bool = False
    learn: bool = False


@dataclass(frozen=True)
class AutoDecision:
    code: str
    reason: str


@dataclass(frozen=True)
class LearnedAllow:
    """One peer + app + exact destination pair learned from an Allow once click.

    ``peer`` scopes an entry to the protection engine that the user actually
    allowed.  Legacy persisted entries written before peer scoping existed do
    not carry a peer; :meth:`from_dict` drops them conservatively instead of
    letting them match an arbitrary peer.
    """

    app_key: str
    app_path: str
    app_label: str
    destination: str
    port: int
    protocol: str
    added_at: float = 0.0
    peer: str = ""

    @property
    def key(self) -> tuple:
        return (
            self.app_key,
            self.destination,
            self.port,
            self.protocol,
            self.peer,
        )

    def to_dict(self) -> dict:
        return {
            "app_key": self.app_key,
            "app_path": self.app_path,
            "app_label": self.app_label,
            "destination": self.destination,
            "port": int(self.port),
            "protocol": self.protocol,
            "added_at": float(self.added_at),
            "peer": self.peer,
        }

    @staticmethod
    def _validate_peer(raw) -> str:
        peer = str(raw or "").strip()
        if not peer or len(peer) > 256:
            return ""
        if any(ord(ch) < 32 for ch in peer):
            return ""
        return peer

    @classmethod
    def from_dict(cls, raw) -> "LearnedAllow | None":
        if not isinstance(raw, Mapping):
            return None
        try:
            app_key = str(raw.get("app_key") or "").strip()
            destination = str(raw.get("destination") or "").strip()
            if not app_key or not destination:
                return None
            peer = cls._validate_peer(raw.get("peer"))
            if not peer:
                # Conservative migration: an unpeered legacy entry is ignored
                # so it can never auto-allow the same flow on another peer.
                return None
            raw_port = raw.get("port", 0)
            if isinstance(raw_port, bool):
                return None
            if isinstance(raw_port, float) and not raw_port.is_integer():
                return None
            port = int(raw_port if raw_port not in (None, "") else 0)
            if port < 0 or port > 65535:
                return None
            protocol = str(raw.get("protocol") or "").strip().lower()
            if protocol and not re.fullmatch(r"[a-z0-9]{1,16}", protocol):
                return None
            added_at = float(raw.get("added_at", 0.0) or 0.0)
            return cls(
                app_key=app_key,
                app_path=str(raw.get("app_path") or "").strip(),
                app_label=str(raw.get("app_label") or "").strip() or app_key,
                destination=destination,
                port=port,
                protocol=protocol,
                added_at=added_at,
                peer=peer,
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
}

# Service-specific argv allowlist (arguments *after* argv[0]).  An empty
# tuple (no arguments at all) is always safe for these daemons; anything not
# explicitly listed here is rejected because an unprivileged user can execute
# a trusted binary with a custom config, alternate user, or network override.
_STANDARD_PROCESS_SAFE_ARGS: dict[str, tuple[tuple[str, ...], ...]] = {
    "NetworkManager": (("--no-daemon",),),
    "wpa_supplicant": (
        ("-u", "-s"),
        ("-u", "-s", "-O", "/run/wpa_supplicant"),
    ),
    "unattended-upgrade": (
        ("--dry-run",),
        ("--download-only",),
        ("--dry-run", "--download-only"),
    ),
}

# User-invocable package managers and APT download helpers are deliberately
# excluded from automatic trust: any user can run them against arbitrary hosts.
_STANDARD_PROCESS_PATHS: dict[str, str] = {}

# Local fallback for remote-access tools.  It is combined with the central
# rules-module identifier list so this module fails closed both before and
# after that list is expanded.
_REMOTE_ACCESS_NAMES = frozenset(
    {
        "sshd",
        "ssh",
        "scp",
        "sftp",
        "sshfs",
        "mosh",
        "mosh-client",
        "mosh-server",
        "rustdesk",
        "vncviewer",
        "vncconnect",
        "vncserver",
        "x11vnc",
        "xrdp",
        "krdc",
        "remmina",
        "xfreerdp",
        "wlfreerdp",
        "telnet",
        "telnetd",
        "rdesktop",
        "vinagre",
        "putty",
        "anydesk",
        "teamviewer",
        "kdeconnectd",
        "adb",
    }
)

# Generic launchers can execute an arbitrary command and therefore have no
# specific app identity: never learn a per-destination allow keyed on them.
_GENERIC_LAUNCHER_NAMES = frozenset(
    {
        "env",
        "nohup",
        "setsid",
        "timeout",
        "sudo",
        "su",
        "xargs",
        "chroot",
        "runuser",
        "pkexec",
        "doas",
        "nice",
        "ionice",
        "stdbuf",
        "busybox",
        "strace",
        "ltrace",
        "flock",
        "taskset",
        "watch",
        "chrt",
        "numactl",
        "setpriv",
        "unshare",
        "nsenter",
        "script",
        "fakeroot",
        "capsh",
        "bwrap",
        "firejail",
        "proxychains",
        "proxychains4",
        "torsocks",
        "sshpass",
        "time",
    }
)

_SHELL_NAMES = frozenset(
    {"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "fish"}
)

_WRAPPER_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "nohup": frozenset(),
    "setsid": frozenset(),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "sudo": frozenset(
        {
            "-u",
            "--user",
            "-g",
            "--group",
            "-h",
            "--host",
            "-p",
            "--prompt",
            "-C",
            "--close-from",
            "-D",
            "--chdir",
            "-r",
            "--role",
            "-t",
            "--type",
            "-T",
            "--command-timeout",
            "-U",
            "--other-user",
            "-R",
            "--chroot",
            "-a",
            "--auth-type",
            "-c",
            "--login-class",
        }
    ),
    "su": frozenset(
        {
            "-c",
            "--command",
            "--session-command",
            "-s",
            "--shell",
            "-g",
            "--group",
            "-G",
            "--supp-group",
            "-w",
            "--whitelist-environment",
        }
    ),
    "strace": frozenset(
        {
            "-e",
            "--expr",
            "-o",
            "--output",
            "-p",
            "--attach",
            "-s",
            "--string-limit",
            "-u",
            "--user",
            "-E",
            "--env",
            "-a",
            "--columns",
            "-b",
            "--buffer-size",
            "-P",
            "--trace-path",
            "-S",
            "--sortby",
            "--trace",
            "--status",
            "--read",
            "--write",
            "--inject",
            "--fault",
            "--decode-fds",
            "--trace-fds",
            "--syscall-limit",
        }
    ),
    "ltrace": frozenset(
        {
            "-e",
            "--expr",
            "-o",
            "--output",
            "-p",
            "--attach",
            "-s",
            "--string-limit",
            "-u",
            "--user",
            "-a",
            "--align",
            "-F",
            "--config",
            "-l",
            "--library",
            "-n",
            "--indent",
        }
    ),
    "flock": frozenset(
        {
            "-w",
            "--timeout",
            "-E",
            "--conflict-exit-code",
            "-c",
            "--command",
        }
    ),
    "taskset": frozenset({"-c", "--cpu-list"}),
    "watch": frozenset({"-n", "--interval", "-q", "--equexit"}),
    "chrt": frozenset({"-p", "--pid", "-T", "--sched-runtime", "-P", "--sched-period", "-D", "--sched-deadline"}),
    "numactl": frozenset({"--cpunodebind", "--membind", "--preferred", "--interleave", "--physcpubind", "-C", "-m"}),
    "setpriv": frozenset({"--reuid", "--regid", "--ruid", "--rgid", "--groups", "--inh-caps", "--ambient-caps", "--bounding-set", "--selinux-label", "--apparmor-profile", "--securebits", "--ptracer"}),
    "unshare": frozenset({"--setuid", "--setgid", "--propagation", "--root", "--wd"}),
    "sshpass": frozenset({"-p", "-f", "-d", "-P"}),
    "time": frozenset({"-f", "--format", "-o", "--output"}),
    "xargs": frozenset(
        {
            "-a",
            "--arg-file",
            "-d",
            "--delimiter",
            "-E",
            "--eof",
            "-I",
            "--replace",
            "-L",
            "--max-lines",
            "-n",
            "--max-args",
            "-P",
            "--max-procs",
            "-s",
            "--max-chars",
            "--process-slot-var",
        }
    ),
    "chroot": frozenset({"--userspec", "--groups"}),
    "runuser": frozenset(
        {
            "-u",
            "--user",
            "-g",
            "--group",
            "-G",
            "--supp-group",
            "-s",
            "--shell",
            "-w",
            "--whitelist-environment",
        }
    ),
    "pkexec": frozenset({"--user"}),
    "doas": frozenset({"-u", "-C"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset(
        {
            "-c",
            "--class",
            "-n",
            "--classdata",
            "-p",
            "--pid",
            "-P",
            "--pgid",
            "-u",
            "--uid",
        }
    ),
    "stdbuf": frozenset(
        {"-i", "--input", "-o", "--output", "-e", "--error"}
    ),
    "busybox": frozenset(),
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


def _connection_arg_strings(connection) -> list[str]:
    raw = getattr(connection, "process_args", None)
    if raw is None:
        return []
    if isinstance(raw, (str, bytes, bytearray, memoryview)):
        return []
    try:
        items = list(raw)
    except TypeError:
        return []
    args: list[str] = []
    for item in items:
        if item is None:
            continue
        if isinstance(item, (bytes, bytearray, memoryview)):
            try:
                text = bytes(item).decode("utf-8", "replace")
            except Exception:
                continue
        else:
            try:
                text = str(item)
            except Exception:
                continue
        if text:
            args.append(text)
    return args


def _app_identity(connection) -> str:
    path = str(getattr(connection, "process_path", "") or "").strip()
    args = _connection_arg_strings(connection)
    if path:
        return learning_identity_key(path, args)
    if args:
        first = args[0].strip()
        if first.startswith("/"):
            return learning_identity_key(first, args)
        return " ".join(args)
    return str(getattr(connection, "process_command", "") or "").strip()


def _split_command_line(text: object) -> list[str]:
    raw = str(text or "").strip()
    if not raw:
        return []
    try:
        return [str(part) for part in shlex.split(raw) if str(part)]
    except Exception:
        return [part for part in raw.split() if part]


def _identifier_variants(identifier: object) -> list[str]:
    text = str(identifier or "").strip()
    if not text:
        return []
    variants = [text]
    if "/" in text:
        try:
            real = os.path.realpath(text)
        except (OSError, ValueError):
            real = ""
        if real:
            real = os.path.normpath(str(real))
            if real and real not in variants:
                variants.append(real)
    return variants


def _identifier_basename(identifier: object) -> str:
    text = str(identifier or "").strip().rstrip("/")
    if not text:
        return ""
    return text.rsplit("/", 1)[-1].lower()


def _remote_access_names() -> set[str]:
    names = set(_REMOTE_ACCESS_NAMES)
    try:
        central = getattr(rules_mod, "_REMOTE_ACCESS_NAMES", None)
        if central:
            for name in central:
                if isinstance(name, str) and name.strip():
                    names.add(name.strip().lower())
    except Exception:
        pass
    return names


def _is_remote_access_identifier(identifier: object) -> bool:
    names = _remote_access_names()
    for candidate in _identifier_variants(identifier):
        base = _identifier_basename(candidate)
        if base in names:
            return True
        try:
            if is_remote_access_identifier(candidate):
                return True
        except Exception:
            pass
    return False


def _is_generic_launcher_identifier(identifier: object) -> bool:
    return any(
        _identifier_basename(candidate) in _GENERIC_LAUNCHER_NAMES
        for candidate in _identifier_variants(identifier)
    )


def _wrapper_name(identifier: object) -> str:
    for candidate in _identifier_variants(identifier):
        base = _identifier_basename(candidate)
        if base in _WRAPPER_VALUE_OPTIONS:
            return base
    return ""


def _shell_name(identifier: object) -> str:
    for candidate in _identifier_variants(identifier):
        base = _identifier_basename(candidate)
        if base in _SHELL_NAMES:
            return base
    return ""


def _args_without_argv0(path: str, args: list[str]) -> list[str]:
    if not args:
        return []
    forms: set[str] = set()
    if path:
        forms.add(path)
        try:
            norm = os.path.normpath(path)
        except Exception:
            norm = path
        forms.add(norm)
        forms.add(os.path.basename(norm))
        if "/" in path:
            try:
                real = os.path.realpath(path)
            except (OSError, ValueError):
                real = ""
            if real:
                real = os.path.normpath(str(real))
                forms.add(real)
                forms.add(os.path.basename(real))
    if args[0] in forms:
        return args[1:]
    return args


def _short_option_step(token: str, value_opts: frozenset[str]) -> int:
    """Return tokens consumed by a short option token (1 for attached/flag)."""
    if token in value_opts:
        return 2
    if len(token) <= 2:
        return 1
    if token[:2] in value_opts:
        return 1
    for position, char in enumerate(token[1:]):
        if "-" + char in value_opts:
            return 2 if position == len(token) - 2 else 1
    return 1


def _consume_wrapper_options(
    name: str,
    tokens: list[str],
    *,
    allow_env_assignments: bool = False,
) -> int:
    value_opts = _WRAPPER_VALUE_OPTIONS.get(name, frozenset())
    i = 0
    n = len(tokens)
    while i < n:
        token = tokens[i]
        if token == "--":
            return i + 1
        if not token:
            i += 1
            continue
        if allow_env_assignments and re.match(
            r"^[A-Za-z_][A-Za-z0-9_]*=", token
        ):
            i += 1
            continue
        if token.startswith("--"):
            if "=" in token:
                i += 1
                continue
            if token in value_opts:
                i += 2
                continue
            i += 1
            continue
        if token.startswith("-") and token != "-":
            i += _short_option_step(token, value_opts)
            continue
        break
    return i


def _env_command_tokens(tokens: list[str], depth: int = 0) -> list[str] | None:
    """Parse env options/assignments, including -S split strings/interleaving."""
    if depth > 8:
        return None
    i = 0
    n = len(tokens)
    while i < n:
        token = tokens[i]
        if token == "--":
            i += 1
            break
        if token in ("-S", "--split-string"):
            if i + 1 >= n:
                return None
            parts = _split_command_line(tokens[i + 1])
            combined = parts + tokens[i + 2 :]
            return (
                _wrapper_command_tokens("env", combined, depth + 1)
                if combined
                else None
            )
        if token.startswith("--split-string="):
            parts = _split_command_line(token.split("=", 1)[1])
            combined = parts + tokens[i + 1 :]
            return (
                _wrapper_command_tokens("env", combined, depth + 1)
                if combined
                else None
            )
        if token in ("-u", "--unset", "-C", "--chdir"):
            i += 2
            continue
        if token.startswith("--unset=") or token.startswith("--chdir="):
            i += 1
            continue
        if token.startswith("--"):
            i += 1
            continue
        if token.startswith("-") and token != "-":
            j = 1
            extra = 0
            while j < len(token):
                char = token[j]
                if char == "S":
                    if j + 1 < len(token):
                        split_value = token[j + 1 :]
                        rest = tokens[i + 1 :]
                    else:
                        if i + 1 >= n:
                            return None
                        split_value = tokens[i + 1]
                        rest = tokens[i + 2 :]
                    parts = _split_command_line(split_value)
                    combined = parts + rest
                    return (
                        _wrapper_command_tokens("env", combined, depth + 1)
                        if combined
                        else None
                    )
                if char in ("u", "C"):
                    if j + 1 >= len(token):
                        extra = 1
                    break
                j += 1
            i += 1 + extra
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
            i += 1
            continue
        break
    return tokens[i:] if i < n else None


def _wrapper_command_tokens(
    name: str, tokens: list[str], depth: int = 0
) -> list[str] | None:
    if depth > 8:
        return None
    tokens = [str(token) for token in tokens]
    if name == "env":
        return _env_command_tokens(tokens, depth)
    if name == "su":
        value_opts = _WRAPPER_VALUE_OPTIONS["su"]
        i = 0
        n = len(tokens)
        while i < n:
            token = tokens[i]
            if token == "--":
                i += 1
                continue
            if token in ("-c", "--command", "--session-command"):
                if i + 1 >= n:
                    return None
                return _split_command_line(tokens[i + 1])
            if token.startswith("--command="):
                return _split_command_line(token.split("=", 1)[1])
            if token.startswith("--session-command="):
                return _split_command_line(token.split("=", 1)[1])
            if token.startswith("-c") and not token.startswith("--") and len(token) > 2:
                return _split_command_line(token[2:])
            if token.startswith("-") and token != "-":
                i += _short_option_step(token, value_opts)
                continue
            i += 1
        return None
    if name == "flock":
        value_opts = _WRAPPER_VALUE_OPTIONS["flock"]
        i = 0
        n = len(tokens)
        while i < n:
            token = tokens[i]
            if token == "--":
                i += 1
                break
            if token in ("-c", "--command"):
                if i + 1 >= n:
                    return None
                return _split_command_line(tokens[i + 1])
            if token.startswith("--command="):
                return _split_command_line(token.split("=", 1)[1])
            if token.startswith("-") and token != "-":
                i += _short_option_step(token, value_opts)
                continue
            break
        # flock [options] file|directory command [arguments]
        if i >= n:
            return None
        i += 1
        if i < n and tokens[i] in ("-c", "--command"):
            if i + 1 >= n:
                return None
            return _split_command_line(tokens[i + 1])
        if i < n and tokens[i].startswith("--command="):
            return _split_command_line(tokens[i].split("=", 1)[1])
        return tokens[i:] if i < n else None
    if name == "taskset":
        value_opts = _WRAPPER_VALUE_OPTIONS["taskset"]
        i = 0
        n = len(tokens)
        cpu_list_given = False
        pid_mode = False
        while i < n:
            token = tokens[i]
            if token == "--":
                i += 1
                break
            if token in ("-c", "--cpu-list"):
                cpu_list_given = True
                i += 2
                continue
            if token.startswith("--cpu-list="):
                cpu_list_given = True
                i += 1
                continue
            if token.startswith("-c") and not token.startswith("--") and len(token) > 2:
                cpu_list_given = True
                i += 1
                continue
            if token in ("-p", "--pid"):
                pid_mode = True
                i += 1
                continue
            if token.startswith("-") and token != "-":
                if token.startswith("--") and "=" in token:
                    i += 1
                elif token.startswith("--") and token in value_opts:
                    i += 2
                else:
                    i += _short_option_step(token, value_opts)
                continue
            break
        if pid_mode:
            return None
        if not cpu_list_given:
            # taskset MASK COMMAND...
            if i >= n:
                return None
            i += 1
        return tokens[i:] if i < n else None
    if name == "watch":
        i = _consume_wrapper_options(name, tokens)
        if i >= len(tokens):
            return None
        # watch joins its command arguments and executes them via a shell.
        command_text = " ".join(tokens[i:])
        return ["sh", "-c", command_text] if command_text.strip() else None
    i = _consume_wrapper_options(
        name, tokens, allow_env_assignments=(name == "sudo")
    )
    if name == "timeout":
        # timeout [options] DURATION COMMAND...
        i += 1
    elif name == "chroot":
        # chroot [options] NEWROOT COMMAND...
        i += 1
    if 0 <= i < len(tokens):
        return tokens[i:]
    return None


_SHELL_COMMAND_SEPARATORS = frozenset(
    {";", ";;", ";&", ";;&", "&&", "||", "|", "|&", "&", "(", ")", "`"}
)
_SHELL_PREFIX_KEYWORDS = frozenset(
    {
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "for",
        "while",
        "until",
        "do",
        "done",
        "case",
        "esac",
        "in",
        "select",
        "function",
        "coproc",
        "!",
        "{",
        "}",
    }
)
_SHELL_REDIRECT_TOKENS = frozenset(
    {">", ">>", "<", "<<", "<<<", ">&", "<&", "<>", ">|", "&>", "&>>"}
)


def _shell_inline_commands(tokens: list[str]) -> list[str]:
    commands: list[str] = []
    i = 0
    n = len(tokens)
    command_flag = False
    while i < n:
        token = tokens[i]
        if token == "--":
            i += 1
            break
        if not token:
            i += 1
            continue
        if token in ("-o", "+o", "-O", "+O"):
            i += 2
            continue
        if token.startswith("+"):
            # +Oextglob form carries its option argument in the same token;
            # "+O extglob" was handled above.
            i += 1
            continue
        if token.startswith("--"):
            name = token.split("=", 1)[0]
            if name in ("--rcfile", "--init-file"):
                i += 1 if "=" in token else 2
            else:
                i += 1
            continue
        if token.startswith("-") and token != "-":
            opts = token[1:]
            consumed_next = False
            for pos, char in enumerate(opts):
                if char == "c":
                    command_flag = True
                elif char in ("o", "O"):
                    # -o pipefail / -O extglob: with no attached text the
                    # option's argument is the next token.
                    if pos == len(opts) - 1:
                        consumed_next = True
                    break
            i += 2 if consumed_next else 1
            continue
        break
    if command_flag and i < n:
        commands.append(tokens[i])
    return commands


def _shell_text_is_remote(text: object, depth: int = 0) -> bool:
    """Inspect a shell command line, including compound/pipe/prefix commands."""
    if depth > 8:
        return True
    raw = str(text or "")
    if not raw.strip():
        return False
    # Preserve unquoted-ish newline command separation for shlex (which treats
    # newlines as whitespace by default).
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ; ")
    try:
        lexer = shlex.shlex(
            normalized, posix=True, punctuation_chars=True
        )
        lexer.whitespace_split = False
        tokens = [str(token) for token in lexer]
    except Exception:
        # Opaque/unparseable inline shell: fail closed.
        return True
    if not tokens:
        return False
    segments: list[list[str]] = []
    current: list[str] = []
    for token in tokens:
        if token in _SHELL_COMMAND_SEPARATORS or token in ("||&",):
            if current:
                segments.append(current)
                current = []
            continue
        current.append(token)
    if current:
        segments.append(current)

    for segment in segments:
        i = 0
        while i < len(segment):
            token = segment[i]
            if token in _SHELL_PREFIX_KEYWORDS:
                i += 1
                continue
            if token in _SHELL_REDIRECT_TOKENS:
                i += 2
                continue
            # Leading fd prefix plus redirection, e.g. 2>/dev/null or 2>&1.
            if (
                token.isdigit()
                and i + 1 < len(segment)
                and segment[i + 1] in _SHELL_REDIRECT_TOKENS
            ):
                i += 3
                continue
            if re.match(r"^\d*[<>]", token):
                i += 2 if token.endswith((">", "<")) else 1
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                i += 1
                continue
            break
        if i >= len(segment):
            continue
        if _command_is_remote(segment[i], segment[i + 1 :], depth + 1):
            return True
    return False


def _command_is_remote(executable: str, args: list[str], depth: int = 0) -> bool:
    if depth > 8:
        return True
    if _is_remote_access_identifier(executable):
        return True
    base = _identifier_basename(executable)
    if base == "exec":
        i = 0
        while i < len(args):
            token = args[i]
            if token == "--":
                i += 1
                break
            if token == "-a":
                i += 2
                continue
            if token.startswith("-") and token != "-":
                i += 1
                continue
            break
        if i < len(args):
            return _command_is_remote(args[i], args[i + 1 :], depth + 1)
        return False
    if base in ("command", "builtin", "!"):
        i = 0
        while i < len(args):
            token = args[i]
            if token == "--":
                i += 1
                break
            if token.startswith("-") and token != "-":
                i += 1
                continue
            break
        if i < len(args):
            return _command_is_remote(args[i], args[i + 1 :], depth + 1)
        return False
    if base == "eval":
        return _shell_text_is_remote(" ".join(args), depth + 1)
    wrapper = _wrapper_name(executable)
    if wrapper:
        wrapped = _wrapper_command_tokens(wrapper, args, depth)
        if wrapped:
            return _command_is_remote(wrapped[0], wrapped[1:], depth + 1)
        return False
    if _shell_name(executable):
        for command_text in _shell_inline_commands(args):
            if _shell_text_is_remote(command_text, depth + 1):
                return True
    return False


def _is_remote_access_connection(connection) -> bool:
    """True when the connection belongs to a remote-access tool.

    These tools are intentionally never auto-allowed or learned: their whole
    purpose is remote access, so the loopback/learned heuristics do not make
    them low risk.  Symlinked paths, path-less argv, command lines and wrapper
    launchers (env/nohup/setsid/timeout/sudo/...) are unwrapped and inspected.
    """
    path = str(getattr(connection, "process_path", "") or "").strip()
    args = _connection_arg_strings(connection)
    if path:
        if _command_is_remote(path, _args_without_argv0(path, args)):
            return True
    elif args:
        if _command_is_remote(args[0], args[1:]):
            return True
    command = str(getattr(connection, "process_command", "") or "").strip()
    if command and _shell_text_is_remote(command, 0):
        return True
    return False


def _is_generic_launcher_connection(connection) -> bool:
    path = str(getattr(connection, "process_path", "") or "").strip()
    if path:
        return _is_generic_launcher_identifier(path)
    args = _connection_arg_strings(connection)
    if args:
        return _is_generic_launcher_identifier(args[0])
    command = str(getattr(connection, "process_command", "") or "").strip()
    if command:
        parts = _split_command_line(command)
        if parts:
            return _is_generic_launcher_identifier(parts[0])
    return False


def learned_key_for_connection(connection, peer: str = "") -> tuple | None:
    """Return the exact (app, destination, port, protocol, peer) learning key."""
    if _is_remote_access_connection(connection):
        return None
    if _is_generic_launcher_connection(connection):
        return None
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
    peer_text = str(peer or "").strip()
    return (app_key, destination, port, protocol, peer_text)


def learned_entry_for_connection(
    connection,
    *,
    app_label: str = "",
    added_at: float | None = None,
    peer: str = "",
) -> LearnedAllow | None:
    peer_text = LearnedAllow._validate_peer(peer)
    if not peer_text:
        return None
    key = learned_key_for_connection(connection, peer=peer_text)
    if key is None:
        return None
    app_key, destination, port, protocol, peer_value = key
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
        peer=peer_value,
    )


def _under_trusted_prefix(path: str) -> bool:
    norm = os.path.normpath(path)
    return any(norm.startswith(prefix) for prefix in _TRUSTED_SYSTEM_PREFIXES)


def is_trusted_system_executable(path: object) -> bool:
    """Return True for an existing root-owned, non-group/world-writable,
    executable regular file whose real path also stays inside a standard
    system directory."""
    try:
        text = path if isinstance(path, str) else str(path or "")
        text = text.strip()
        if not text or not text.startswith("/") or "\x00" in text:
            return False
        norm = os.path.normpath(text)
        if not _under_trusted_prefix(norm):
            return False
        try:
            real = os.path.realpath(norm)
        except (OSError, ValueError):
            return False
        real = os.path.normpath(str(real or ""))
        if not real or not _under_trusted_prefix(real):
            return False
        st = os.stat(real)
        if not stat.S_ISREG(st.st_mode):
            return False
        if int(st.st_uid) != 0:
            return False
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False
        if not (st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)):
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


def _strict_process_args(connection) -> list[str] | None:
    raw = getattr(connection, "process_args", None)
    if raw is None:
        return []
    if isinstance(raw, (str, bytes, bytearray, memoryview)):
        return None
    try:
        items = list(raw)
    except TypeError:
        return None
    tokens: list[str] = []
    for item in items:
        if isinstance(item, (bytes, bytearray, memoryview)):
            try:
                text = bytes(item).decode("utf-8")
            except (UnicodeDecodeError, ValueError):
                return None
        elif isinstance(item, str):
            text = item
        else:
            return None
        if not text or "\x00" in text:
            return None
        tokens.append(text)
    return tokens


def standard_process_args_allowed(
    path: object, connection
) -> bool:
    """Validate invocation args for a curated standard system daemon.

    Only no arguments (optionally preceded by argv[0]) or an explicit tiny
    per-service safe argv allowlist is accepted.  Unknown flags, config file
    overrides, alternate users/roots/destinations and daemonizing overrides
    are rejected by default.
    """
    try:
        text = str(path or "").strip()
        if not text:
            return False
        basename = os.path.basename(os.path.normpath(text))
        tokens = _strict_process_args(connection)
        if tokens is None:
            return False
        allowed: list[tuple[str, ...]] = [()]
        for entry in _STANDARD_PROCESS_SAFE_ARGS.get(basename, ()):
            if entry and entry not in allowed:
                allowed.append(tuple(entry))
        command = str(
            getattr(connection, "process_command", "") or ""
        ).strip()
        if tokens:
            arg_tokens = _args_without_argv0(text, tokens)
            if tuple(arg_tokens) not in allowed:
                return False
        elif command:
            arg_tokens = _args_without_argv0(
                text, _split_command_line(command)
            )
            if tuple(arg_tokens) not in allowed:
                return False
        if command:
            command_tokens = _args_without_argv0(
                text, _split_command_line(command)
            )
            if tuple(command_tokens) not in allowed:
                return False
        return True
    except Exception:
        return False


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
    if not standard_process_args_allowed(path, connection):
        return None
    return AutoDecision(
        STANDARD_PROCESS, f"Standard system process — {label}"
    )


_SUPPORTED_RULE_OPERANDS = frozenset(
    {
        "true",
        OPERAND_PROCESS_PATH,
        OPERAND_PROCESS_COMMAND,
        OPERAND_PROCESS_ID,
        OPERAND_USER_ID,
        OPERAND_DEST_IP,
        OPERAND_DEST_HOST,
        OPERAND_DEST_PORT,
        OPERAND_DEST_NETWORK,
        OPERAND_PROTOCOL,
        OPERAND_SOURCE_IP,
        OPERAND_SOURCE_PORT,
        OPERAND_SOURCE_NETWORK,
    }
)

_NETWORK_OPERANDS = frozenset(
    {OPERAND_DEST_IP, OPERAND_SOURCE_IP, OPERAND_DEST_NETWORK, OPERAND_SOURCE_NETWORK}
)


def _operator_confident(op, fields: Mapping[str, object]) -> bool:
    """Return True when an operator can be evaluated confidently.

    Unsupported operands (environment, interfaces, lists, ...), malformed
    network data and regexp patterns rejected by the safe regexp engine are
    uncertain: a False result must not be trusted as "does not match".
    """
    try:
        op_type = str(getattr(op, "type", "") or "")
        operand = str(getattr(op, "operand", "") or "")
        children = list(getattr(op, "list", []) or [])
        if op_type == RULE_TYPE_LIST or children:
            if not children:
                return True
            return all(_operator_confident(child, fields) for child in children)
        if operand == "true":
            return True
        if operand not in _SUPPORTED_RULE_OPERANDS:
            return False
        if op_type not in (
            "",
            RULE_TYPE_SIMPLE,
            RULE_TYPE_REGEXP,
            RULE_TYPE_NETWORK,
        ):
            return False
        data = str(getattr(op, "data", "") or "")
        if op_type == RULE_TYPE_REGEXP:
            sensitive = bool(getattr(op, "sensitive", False))
            try:
                compiled = rules_mod._compiled_regex(data, sensitive)
            except Exception:
                return False
            if compiled is None:
                return False
            max_value = getattr(rules_mod, "_REGEX_MAX_VALUE", 4096)
            for value in fields.values():
                if value is None:
                    continue
                try:
                    if len(str(value)) > max_value:
                        return False
                except Exception:
                    return False
            return True
        if op_type == RULE_TYPE_NETWORK:
            if operand not in _NETWORK_OPERANDS:
                return False
            try:
                ipaddress.ip_network(str(data).strip(), strict=False)
            except ValueError:
                return False
            return True
        # Simple rules over IP operands may carry a CIDR network.
        if operand in _NETWORK_OPERANDS and "/" in data:
            try:
                ipaddress.ip_network(data.strip(), strict=False)
            except ValueError:
                return False
        return True
    except Exception:
        return False


def _rule_confident(rule, fields: Mapping[str, object]) -> bool:
    try:
        operator = getattr(rule, "operator", None)
        if operator is None:
            return False
        return _operator_confident(operator, fields)
    except Exception:
        return False


def _blocks_or_uncertain(connection, rules_obj) -> bool:
    """Fail closed if any enabled Block rule matches OR cannot be evaluated."""
    try:
        rule_list = list(rules_obj or ())
    except Exception:
        return True
    if not rule_list:
        return False
    try:
        fields = connection_fields(connection)
    except Exception:
        return True
    for rule in rule_list:
        try:
            if not bool(getattr(rule, "enabled", False)):
                continue
            action = str(getattr(rule, "action", "") or "")
            if action not in (ACTION_DENY, ACTION_REJECT):
                continue
        except Exception:
            return True
        try:
            confident = _rule_confident(rule, fields)
            match = rule_matches_fields(rule, fields)
        except Exception:
            return True
        if not confident or match is None:
            return True
        if match is True:
            return True
    return False


def evaluate_connection(
    connection,
    config: AutoConfig,
    *,
    rules: Sequence[object] = (),
    learned_keys: Iterable[tuple] = (),
    path_checker=None,
    peer: str = "",
) -> AutoDecision | None:
    """Return an automatic allow decision, or None to leave the request waiting."""
    if config is None or not config.enabled:
        return None
    # Remote-access tools are never eligible for automatic decisions.
    if _is_remote_access_connection(connection):
        return None
    # Never override an explicit Block permission for this connection, and
    # fail closed when a Block rule cannot be confidently evaluated.
    if _blocks_or_uncertain(connection, rules):
        return None
    if config.allow_loopback and is_loopback_destination(connection):
        return AutoDecision(
            LOOPBACK, "Loopback connection — stays on this computer"
        )
    if config.learn and learned_keys:
        key = learned_key_for_connection(connection, peer=peer)
        if key is not None and key in learned_keys:
            return AutoDecision(
                LEARNED, "Learned from your earlier Allow once decision"
            )
    if config.allow_standard_processes:
        decision = standard_process_reason(connection, path_checker=path_checker)
        if decision is not None:
            return decision
    return None
