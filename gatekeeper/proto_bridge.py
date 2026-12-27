"""Bridge to the OpenSnitch protobuf definitions shipped in the system package.

We intentionally reuse the message/enum definitions only.  None of the stock
``UIService``, ``PromptDialog``, ``Nodes`` or ``Rules`` classes are imported:
those contain the silent DefaultAction rewrite, the auto-decision timer and a
single instance lock that we must not inherit.
"""

from __future__ import annotations

import contextlib
from fractions import Fraction
import io
import re
import sys

# The system OpenSnitch package lives in dist-packages.  Make imports work even
# when the user runs Gatekeeper with a virtualenv/interpreter that does not
# include it on sys.path by default.
_DIST_PACKAGES = "/usr/lib/python3/dist-packages"
if _DIST_PACKAGES not in sys.path:
    sys.path.append(_DIST_PACKAGES)

try:  # pragma: no cover - exercised implicitly by every import
    # Importing opensnitch.proto pulls in opensnitch.utils, which prints a
    # noisy qt-material hint to stdout on systems without qt-material.
    with contextlib.redirect_stdout(io.StringIO()):
        from opensnitch.proto import import_ as _import_opensnitch_proto

        ui_pb2, ui_pb2_grpc = _import_opensnitch_proto()
except Exception as _exc:  # pragma: no cover
    raise RuntimeError(
        "Could not import the OpenSnitch protobuf definitions. "
        "Install the python3-opensnitch-ui package."
    ) from _exc

# ---------------------------------------------------------------------------
# Protocol constants (mirrors of opensnitch.config.Config values)
# ---------------------------------------------------------------------------

OPERAND_PROCESS_ID = "process.id"
OPERAND_PROCESS_PATH = "process.path"
OPERAND_PROCESS_COMMAND = "process.command"
OPERAND_PROCESS_ENV = "process.env."
OPERAND_USER_ID = "user.id"
OPERAND_IFACE_OUT = "iface.out"
OPERAND_IFACE_IN = "iface.in"
OPERAND_SOURCE_IP = "source.ip"
OPERAND_SOURCE_PORT = "source.port"
OPERAND_DEST_IP = "dest.ip"
OPERAND_DEST_HOST = "dest.host"
OPERAND_DEST_PORT = "dest.port"
OPERAND_DEST_NETWORK = "dest.network"
OPERAND_SOURCE_NETWORK = "source.network"
OPERAND_PROTOCOL = "protocol"
OPERAND_LIST_DOMAINS = "lists.domains"
OPERAND_LIST_DOMAINS_REGEXP = "lists.domains_regexp"
OPERAND_LIST_IPS = "lists.ips"
OPERAND_LIST_NETS = "lists.nets"

RULE_TYPE_LIST = "list"
RULE_TYPE_LISTS = "lists"
RULE_TYPE_SIMPLE = "simple"
RULE_TYPE_REGEXP = "regexp"
RULE_TYPE_NETWORK = "network"

ACTION_ALLOW = "allow"
ACTION_DENY = "deny"
ACTION_REJECT = "reject"
ACTIONS = (ACTION_ALLOW, ACTION_DENY, ACTION_REJECT)

DURATION_ONCE = "once"
DURATION_UNTIL_RESTART = "until restart"
DURATION_ALWAYS = "always"
# Timed durations exist in the protocol for rules imported from elsewhere, but
# Gatekeeper never offers them as choices and never generates them itself.
DURATION_TIMED = ("30s", "5m", "15m", "30m", "1h")
UI_DURATIONS = (DURATION_ONCE, DURATION_UNTIL_RESTART, DURATION_ALWAYS)


# Go time.ParseDuration syntax (what OpenSnitch uses for rule durations), split
# into numeric+unit tokens.  Kept in proto_bridge so the rules/source scans for
# UI-generated timed durations stay clean.
_DURATION_UNIT_NANOSECONDS = {
    "ns": 1,
    "us": 1000,
    "\u00b5s": 1000,
    "\u03bcs": 1000,
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60_000_000_000,
    "h": 3_600_000_000_000,
}
_GO_MAX_DURATION_NS = (1 << 63) - 1
_GO_DURATION_RE = re.compile(
    r"(?:(?:\d+(?:\.\d*)?|\.\d+)(?:ns|us|\u00b5s|\u03bcs|ms|s|m|h))+"
)
_GO_DURATION_TOKEN_RE = re.compile(
    r"(\d+(?:\.\d*)?|\.\d+)(ns|us|\u00b5s|\u03bcs|ms|s|m|h)"
)


def is_valid_go_duration(value) -> bool:
    """True for a positive Go-style duration such as ``10m`` or ``2h30m``."""
    if not isinstance(value, str) or not value:
        return False
    if value == "0":
        return True
    if not _GO_DURATION_RE.fullmatch(value):
        return False
    tokens = _GO_DURATION_TOKEN_RE.findall(value)
    if not tokens:
        return False
    consumed = "".join(number + unit for number, unit in tokens)
    if consumed != value:
        return False
    max_ns = Fraction(_GO_MAX_DURATION_NS)
    total = Fraction(0)
    for number, unit in tokens:
        try:
            token_ns = Fraction(number) * _DURATION_UNIT_NANOSECONDS[unit]
        except (ValueError, ZeroDivisionError, KeyError):
            return False
        if token_ns < 0 or token_ns > max_ns:
            return False
        total += token_ns
        if total > max_ns:
            return False
    return total >= 0


def clone(message):
    """Return a deep copy of a protobuf message."""
    copy = type(message)()
    copy.CopyFrom(message)
    return copy


def serialize(message) -> bytes:
    return message.SerializeToString(deterministic=True)


def equals(a, b) -> bool:
    if a is None or b is None:
        return a is b
    return serialize(a) == serialize(b)
