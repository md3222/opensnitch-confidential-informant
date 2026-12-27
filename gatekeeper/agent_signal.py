"""Machine-readable status file for AI agents/tools.

Gatekeeper can pause a network request indefinitely while it waits for the user
to approve or deny it.  This module writes a small stable JSON status file so
agents/tools can discover that state instead of treating the delay as a network
failure, and it implements the headless CLI helpers used by
``gatekeeper.gui.application``.

Stdlib only (no Qt): importing this module never starts or requires a GUI.
"""

from __future__ import annotations

import errno
import json
import math
import os
import pwd
import stat
import tempfile
import time
from typing import Any, Iterable

SCHEMA_VERSION = 1
STATUS_FILENAME = "agent-status.json"

# POSIX sysexits.h EX_TEMPFAIL: "temporary failure, user is invited to retry".
# Used to distinguish "waiting for the human" from a real network failure.
EXIT_WAITING = 75
EXIT_DENIED = 3
EXIT_INTERRUPTED = 130

MAX_RECENT_DECISIONS = 16
MAX_STATUS_BYTES = 256 * 1024

_DECISION_ACTIONS = frozenset({"allow", "deny", "reject", "cancelled", "missed"})
_ACTION_ALIASES = {
    "allowed": "allow",
    "block": "deny",
    "blocked": "deny",
    "denied": "deny",
    "rejected": "reject",
    "canceled": "cancelled",
}


# ---------------------------------------------------------------------------
# Status file path resolution
# ---------------------------------------------------------------------------


def _home_dir() -> str:
    """Return an absolute home directory even when HOME is unset/relative."""
    home = os.environ.get("HOME", "")
    if home and os.path.isabs(home):
        return home
    try:
        entry = pwd.getpwuid(os.getuid())
        passwd_home = str(getattr(entry, "pw_dir", "") or "")
        if passwd_home and os.path.isabs(passwd_home):
            return passwd_home
    except Exception:
        pass
    return "/"


def _usable_runtime_dir(runtime_dir: str) -> bool:
    """True when XDG_RUNTIME_DIR is a secure usable user-owned real dir."""
    if not runtime_dir or not os.path.isabs(runtime_dir):
        return False
    try:
        absolute = os.path.abspath(runtime_dir)
        if os.path.realpath(absolute) != absolute:
            return False
        st = os.lstat(absolute)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False
    uid = os.getuid()
    euid = os.geteuid()
    if st.st_uid not in {uid, euid}:
        return False
    if not (st.st_mode & stat.S_IWUSR) or not (st.st_mode & stat.S_IXUSR):
        return False
    if st.st_mode & stat.S_IWOTH:
        return False
    try:
        if not os.access(absolute, os.W_OK | os.X_OK):
            return False
    except OSError:
        return False
    return True


def status_path() -> str:
    """Return the stable machine-readable status file path.

    Prefer ``$XDG_RUNTIME_DIR/gatekeeper/agent-status.json`` when
    ``XDG_RUNTIME_DIR`` is a secure, usable absolute user-owned directory;
    otherwise fall back to ``$XDG_CACHE_HOME/gatekeeper/agent-status.json``
    (or ``~/.cache/gatekeeper/agent-status.json``).
    """
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "")
    if _usable_runtime_dir(runtime_dir):
        return os.path.join(
            os.path.abspath(runtime_dir), "gatekeeper", STATUS_FILENAME
        )
    cache_dir = os.environ.get("XDG_CACHE_HOME", "")
    if not (cache_dir and os.path.isabs(cache_dir)):
        cache_dir = os.path.join(_home_dir(), ".cache")
    return os.path.join(cache_dir, "gatekeeper", STATUS_FILENAME)


def _resolve_path(path: str | os.PathLike | None) -> str:
    if path is None:
        return status_path()
    return os.fspath(path)


# ---------------------------------------------------------------------------
# Safe file reading/writing
# ---------------------------------------------------------------------------


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_float(value: Any, default: float) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(result):
        return default
    return result


def _pid_is_alive(pid: Any) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ESRCH:
            return False
        if getattr(exc, "errno", None) == errno.EPERM:
            return True
        return False
    except Exception:
        return False
    return True


def _parent_dir_is_safe(target: str) -> bool:
    """Validate the real parent directory of *target* without symlinks."""
    parent = os.path.dirname(os.path.abspath(target))
    if not parent:
        return False
    try:
        if os.path.realpath(parent) != parent:
            return False
        st = os.lstat(parent)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False
    uid = os.getuid()
    euid = os.geteuid()
    if st.st_uid not in {uid, euid}:
        return False
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return False
    return True


def _ensure_secure_dir(directory: str) -> None:
    """Create/verify the status directory as a user-owned 0700 real dir."""
    if not directory:
        raise OSError(errno.EINVAL, "invalid status directory")
    directory = os.path.abspath(directory)
    try:
        if os.path.realpath(directory) != directory:
            raise OSError(
                errno.ELOOP, "refusing symlink in status directory path", directory
            )
    except OSError as exc:
        if isinstance(exc, OSError) and exc.errno == errno.ELOOP:
            raise
        raise OSError(
            errno.EINVAL, "invalid status directory", directory
        ) from exc
    try:
        st = os.lstat(directory)
    except FileNotFoundError:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        try:
            if os.path.realpath(directory) != directory:
                raise OSError(
                    errno.ELOOP,
                    "refusing symlink in status directory path",
                    directory,
                )
        except OSError as exc:
            if isinstance(exc, OSError) and exc.errno == errno.ELOOP:
                raise
            raise OSError(
                errno.EINVAL, "invalid status directory", directory
            ) from exc
        st = os.lstat(directory)
    if stat.S_ISLNK(st.st_mode):
        raise OSError(
            errno.ELOOP, "refusing symlink status directory", directory
        )
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(
            errno.ENOTDIR, "status directory is not a directory", directory
        )
    uid = os.getuid()
    euid = os.geteuid()
    if st.st_uid not in {uid, euid}:
        raise OSError(
            errno.EPERM, "status directory is not owned by the current user"
        )
    # Avoid changing the mode of an ancestor directory if someone passes a
    # bare relative filename such as "agent-status.json".
    if os.path.abspath(directory) != os.path.abspath(os.getcwd()):
        try:
            if stat.S_IMODE(st.st_mode) != 0o700:
                os.chmod(directory, 0o700)
        except OSError:
            # Re-stat and verify we actually ended up with a usable dir.
            st2 = os.lstat(directory)
            if not stat.S_ISDIR(st2.st_mode):
                raise


def write_status(
    status: dict, path: str | os.PathLike | None = None
) -> None:
    """Atomically write *status* as JSON (mode 0600) into a 0700 user dir.

    Raises OSError/ValueError on invalid/symlink targets or write failures;
    callers that are part of the UI must catch and log these.
    """
    if not isinstance(status, dict):
        raise TypeError("status must be a dict")
    target = os.path.abspath(_resolve_path(path))
    payload = json.dumps(
        status,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    encoded = payload.encode("utf-8")
    if len(encoded) > MAX_STATUS_BYTES:
        raise ValueError("status payload is too large")

    parent = os.path.dirname(target)
    _ensure_secure_dir(parent)

    try:
        target_st = os.lstat(target)
    except FileNotFoundError:
        target_st = None
    except OSError:
        target_st = None
    if target_st is not None:
        if stat.S_ISLNK(target_st.st_mode):
            raise OSError(
                errno.ELOOP, "refusing symlink status file", target
            )
        if stat.S_ISDIR(target_st.st_mode):
            raise OSError(
                errno.EISDIR, "status file path is a directory", target
            )

    fd = -1
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=".agent-status.", suffix=".tmp", dir=parent
        )
        os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "w", encoding="utf-8")
        fd = -1
        with fh:
            fh.write(payload)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
        try:
            dir_fd = os.open(
                parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            )
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def clear_status(path: str | os.PathLike | None = None) -> bool:
    """Remove the status file if present. Never raises; returns True if removed."""
    try:
        target = os.path.abspath(_resolve_path(path))
        if not _parent_dir_is_safe(target):
            return False
        st = os.lstat(target)
    except Exception:
        return False
    try:
        if stat.S_ISDIR(st.st_mode):
            return False
        os.unlink(target)
        return True
    except OSError:
        return False


def read_status(path: str | os.PathLike | None = None) -> dict | None:
    """Read and validate the status file; return None if missing/invalid/stale."""
    try:
        target = os.path.abspath(_resolve_path(path))
        if not _parent_dir_is_safe(target):
            return None
        flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(target, flags)
    except Exception:
        return None
    try:
        try:
            st = os.fstat(fd)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > MAX_STATUS_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(
                fd, min(65536, MAX_STATUS_BYTES + 1 - total)
            )
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_STATUS_BYTES:
                return None
        raw = b"".join(chunks)
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if not isinstance(data, dict):
        return None
    if data.get("version") != SCHEMA_VERSION:
        return None
    gatekeeper = data.get("gatekeeper")
    if not isinstance(gatekeeper, dict):
        return None
    if not gatekeeper.get("running"):
        return None
    if not _pid_is_alive(gatekeeper.get("pid")):
        return None
    if not isinstance(data.get("pending"), list):
        return None
    if not isinstance(data.get("recent_decisions"), list):
        return None
    return data


# ---------------------------------------------------------------------------
# Status payload builder
# ---------------------------------------------------------------------------


def _field(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def _app_from_process_path(path: Any) -> str:
    text = str(path or "").strip()
    if not text:
        return "Unknown app"
    stripped = text.rstrip("/")
    if not stripped:
        return "Unknown app"
    base = os.path.basename(stripped)
    return base or "Unknown app"


def _normalize_app(value: Any, process_path: Any = None) -> str:
    if process_path:
        app = _app_from_process_path(process_path)
        if app != "Unknown app":
            return app
    text = str(value or "").strip()
    if not text:
        return "Unknown app"
    if "/" in text:
        stripped = text.rstrip("/")
        base = os.path.basename(stripped) if stripped else ""
        if base:
            return base
    return text


def _pending_raw(item: Any) -> dict:
    token = _safe_int(_field(item, "token", 0), 0)
    conn = _field(item, "connection", None)
    destination_fallback = ""
    if conn is not None:
        path = _field(conn, "process_path", "")
        app = _app_from_process_path(path)
        host = str(_field(conn, "dst_host", "") or "").strip()
        ip = str(_field(conn, "dst_ip", "") or "").strip()
        port = _safe_int(_field(conn, "dst_port", 0), 0)
        protocol = str(_field(conn, "protocol", "") or "").strip().lower()
    else:
        path = _field(item, "process_path", None)
        app = _normalize_app(_field(item, "app", None), path)
        host = str(
            _field(item, "host", None)
            or _field(item, "dst_host", "")
            or ""
        ).strip()
        ip = str(
            _field(item, "ip", None)
            or _field(item, "dst_ip", "")
            or ""
        ).strip()
        port = _safe_int(
            _field(item, "port", _field(item, "dst_port", 0)), 0
        )
        protocol = str(_field(item, "protocol", "") or "").strip().lower()
        destination_fallback = str(
            _field(item, "destination", "") or ""
        ).strip()
    if port < 0:
        port = 0
    since_raw = _field(item, "since", None)
    if since_raw is None:
        since_raw = _field(item, "created", None)
    if since_raw is None:
        since_raw = _field(item, "at", None)
    return {
        "token": token,
        "app": app,
        "host": host,
        "ip": ip,
        "port": port,
        "protocol": protocol,
        "destination_fallback": destination_fallback,
        "since": since_raw,
    }


def _normalize_pending(item: Any, now: float, mask: bool) -> dict:
    raw = _pending_raw(item)
    since_raw = raw["since"]
    if since_raw is None:
        since = now
    else:
        since = _safe_float(since_raw, now)
    if since < 0:
        since = now
    waiting_seconds = max(0.0, now - since)
    if mask:
        app = "Hidden app"
        destination = "Hidden destination"
        host = ""
        ip = ""
        port = 0
        protocol = ""
        summary = (
            "Hidden app is waiting for user approval to reach "
            "Hidden destination."
        )
    else:
        app = raw["app"] or "Unknown app"
        host = raw["host"]
        ip = raw["ip"]
        destination = (
            host or ip or raw["destination_fallback"] or "Unknown destination"
        )
        port = raw["port"]
        protocol = raw["protocol"]
        summary = (
            f"{app} is waiting for user approval to reach {destination}."
        )
    return {
        "token": raw["token"],
        "app": app,
        "destination": destination,
        "host": host,
        "ip": ip,
        "port": port,
        "protocol": protocol,
        "summary": summary,
        "since": float(since),
        "waiting_seconds": waiting_seconds,
    }


def _decision_raw(item: Any) -> dict:
    token = _safe_int(_field(item, "token", 0), 0)
    action = str(_field(item, "action", "") or "").strip().lower()
    action = _ACTION_ALIASES.get(action, action)
    if action not in _DECISION_ACTIONS:
        action = "missed"
    duration = str(_field(item, "duration", "") or "").strip()
    conn = _field(item, "connection", None)
    if conn is not None:
        path = _field(conn, "process_path", "")
        app = _app_from_process_path(path)
        host = str(_field(conn, "dst_host", "") or "").strip()
        ip = str(_field(conn, "dst_ip", "") or "").strip()
        port = _safe_int(_field(conn, "dst_port", 0), 0)
        protocol = str(_field(conn, "protocol", "") or "").strip().lower()
    else:
        path = _field(item, "process_path", None)
        app = _normalize_app(_field(item, "app", None), path)
        host = str(
            _field(item, "host", None)
            or _field(item, "dst_host", "")
            or ""
        ).strip()
        ip = str(
            _field(item, "ip", None)
            or _field(item, "dst_ip", "")
            or ""
        ).strip()
        port = _safe_int(
            _field(item, "port", _field(item, "dst_port", 0)), 0
        )
        protocol = str(_field(item, "protocol", "") or "").strip().lower()
    if port < 0:
        port = 0
    destination_fallback = str(
        _field(item, "destination", "") or ""
    ).strip()
    summary_fallback = str(_field(item, "summary", "") or "").strip()
    return {
        "token": token,
        "at": _field(item, "at", None),
        "action": action,
        "duration": duration,
        "app": app,
        "host": host,
        "ip": ip,
        "port": port,
        "protocol": protocol,
        "destination_fallback": destination_fallback,
        "summary_fallback": summary_fallback,
    }


def _normalize_decision(item: Any, now: float, mask: bool) -> dict:
    raw = _decision_raw(item)
    at = _safe_float(raw["at"], now) if raw["at"] is not None else now
    if at < 0:
        at = now
    action = raw["action"]
    if mask:
        app = "Hidden app"
        destination = "Hidden destination"
        summary = f"Hidden app -> Hidden destination: {action}"
    else:
        app = raw["app"] or "Unknown app"
        destination = (
            raw["host"]
            or raw["ip"]
            or raw["destination_fallback"]
            or "Unknown destination"
        )
        summary = (
            raw["summary_fallback"]
            or f"{app} -> {destination}: {action}"
        )
    return {
        "token": raw["token"],
        "at": float(at),
        "action": action,
        "duration": raw["duration"],
        "app": app,
        "destination": destination,
        "summary": summary,
    }


def build_status(
    pending: Iterable[Any] | None = None,
    recent_decisions: Iterable[Any] | None = None,
    *,
    mask: bool = False,
    privacy_mask: bool | None = None,
    connected: bool = False,
    protected: bool = False,
    pid: int | None = None,
    now: float | None = None,
    last_decision: Any = None,
    max_recent: int = MAX_RECENT_DECISIONS,
    instance: str = "",
) -> dict:
    """Build the version-1 agent status payload."""
    timestamp = time.time() if now is None else _safe_float(now, time.time())
    if privacy_mask is not None:
        mask = privacy_mask
    mask = bool(mask)

    pending_entries = [
        _normalize_pending(item, timestamp, mask) for item in (pending or ())
    ]
    pending_entries.sort(
        key=lambda entry: (entry.get("since", 0.0), entry.get("token", 0))
    )

    decisions = [
        _normalize_decision(item, timestamp, mask)
        for item in (recent_decisions or ())
    ]
    limit = _safe_int(max_recent, MAX_RECENT_DECISIONS)
    if limit <= 0:
        limit = MAX_RECENT_DECISIONS
    if len(decisions) > limit:
        decisions = decisions[-limit:]

    if decisions:
        last = dict(decisions[-1])
    elif last_decision is not None:
        last = _normalize_decision(last_decision, timestamp, mask)
    else:
        last = None

    pid_value = _safe_int(pid, 0) if pid is not None else os.getpid()
    if pid_value <= 0:
        pid_value = os.getpid()
    gatekeeper = {
        "running": True,
        "pid": pid_value,
        "connected": bool(connected),
        "protected": bool(protected),
        "privacy_mask": mask,
    }
    instance_text = str(instance or "").strip()
    if instance_text:
        gatekeeper["instance"] = instance_text

    return {
        "version": SCHEMA_VERSION,
        "gatekeeper": gatekeeper,
        "updated_at": float(timestamp),
        "waiting_for_approval": bool(pending_entries),
        "pending_count": len(pending_entries),
        "pending": pending_entries,
        "recent_decisions": decisions,
        "last_decision": last,
    }


def idle_payload(now: float | None = None) -> dict:
    """Payload returned by the CLI when Gatekeeper is not running."""
    timestamp = time.time() if now is None else _safe_float(now, time.time())
    return {
        "version": SCHEMA_VERSION,
        "gatekeeper": {
            "running": False,
            "pid": None,
            "connected": False,
            "protected": False,
            "privacy_mask": False,
        },
        "updated_at": float(timestamp),
        "waiting_for_approval": False,
        "pending_count": 0,
        "pending": [],
        "recent_decisions": [],
        "last_decision": None,
    }


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------


def _pending_entries(status: Any) -> list[dict]:
    if not isinstance(status, dict):
        return []
    pending = status.get("pending")
    if not isinstance(pending, list):
        return []
    return [item for item in pending if isinstance(item, dict)]


def _status_waiting(status: Any) -> bool:
    if not isinstance(status, dict):
        return False
    if status.get("waiting_for_approval") is True:
        return True
    return bool(_pending_entries(status))


def _status_state(status: Any) -> str:
    if status is None:
        return "not_running"
    return "waiting_for_approval" if _status_waiting(status) else "idle"


def _pending_tokens(status: Any) -> set[int]:
    tokens: set[int] = set()
    for item in _pending_entries(status):
        token = _safe_int(item.get("token"), 0)
        if token > 0:
            tokens.add(token)
    return tokens


def _summary_lines(status: Any) -> list[str]:
    lines: list[str] = []
    for item in _pending_entries(status):
        summary = str(item.get("summary") or "").strip()
        if not summary:
            app = str(item.get("app") or "Unknown app")
            destination = str(
                item.get("destination") or "Unknown destination"
            )
            summary = (
                f"{app} is waiting for user approval to reach {destination}."
            )
        lines.append(summary)
    return lines


def _emit_json(payload: dict) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False), flush=True)


def _print_waiting_human(status: Any) -> None:
    print(
        "Gatekeeper: WAITING FOR USER APPROVAL (not a network failure)",
        flush=True,
    )
    for line in _summary_lines(status):
        print(f"  - {line}", flush=True)


def run_status_cli(
    json_output: bool, path: str | os.PathLike | None = None
) -> int:
    """Print immediate status; exit 75 when pending/waiting, else 0."""
    try:
        status = read_status(path)
    except Exception:
        status = None

    waiting = _status_waiting(status)
    if status is None:
        payload = idle_payload()
        state = "not_running"
        outcome = "none"
        code = 0
    elif waiting:
        payload = dict(status)
        state = "waiting_for_approval"
        outcome = "pending"
        code = EXIT_WAITING
    else:
        payload = dict(status)
        state = "idle"
        outcome = "none"
        code = 0
    payload["state"] = state
    payload["outcome"] = outcome

    if json_output:
        _emit_json(payload)
    elif status is None:
        print(
            "Gatekeeper: not running (no pending approval requests).",
            flush=True,
        )
    elif waiting:
        _print_waiting_human(status)
    else:
        print("Gatekeeper: no pending approval requests.", flush=True)
    return code


def _parse_decision_status(status: Any) -> list[dict]:
    if not isinstance(status, dict):
        return []
    decisions = status.get("recent_decisions")
    if not isinstance(decisions, list):
        return []
    return [item for item in decisions if isinstance(item, dict)]


def _finish_wait_resolved(
    status: dict | None,
    observed_tokens: set[int],
    json_output: bool,
    last_status: dict | None = None,
) -> int:
    decision_status = status if status is not None else last_status
    outcomes: list[str] = []
    if observed_tokens:
        for decision in _parse_decision_status(decision_status):
            token = _safe_int(decision.get("token"), 0)
            if token not in observed_tokens:
                continue
            action = str(decision.get("action", "") or "").strip().lower()
            outcomes.append(_ACTION_ALIASES.get(action, action))
    if any(action in ("deny", "reject") for action in outcomes):
        outcome = "denied"
        code = EXIT_DENIED
    elif any(action == "allow" for action in outcomes):
        outcome = "allowed"
        code = 0
    else:
        outcome = "cleared"
        code = 0

    payload = dict(status) if status is not None else idle_payload()
    payload["state"] = _status_state(status)
    payload["outcome"] = outcome
    if json_output:
        _emit_json(payload)
    elif outcome == "allowed":
        print("Gatekeeper: request approved.", flush=True)
    elif outcome == "denied":
        print("Gatekeeper: request denied.", flush=True)
    else:
        print("Gatekeeper: pending request cleared.", flush=True)
    return code


def _finish_wait_timeout(
    status: dict, json_output: bool, *, status_lost: bool = False
) -> int:
    payload = dict(status)
    payload["state"] = "status_lost" if status_lost else "waiting_for_approval"
    payload["outcome"] = "pending"
    payload["waiting_for_approval"] = True
    if json_output:
        _emit_json(payload)
    elif status_lost:
        print(
            "Gatekeeper: timed out waiting for user approval "
            "(status file temporarily unavailable; still pending; "
            "not a network failure).",
            flush=True,
        )
    else:
        print(
            "Gatekeeper: timed out waiting for user approval "
            "(still pending; not a network failure).",
            flush=True,
        )
    return EXIT_WAITING


def run_wait_cli(
    json_output: bool,
    timeout: float | None,
    poll: float,
    path: str | os.PathLike | None = None,
) -> int:
    """Wait until pending approval requests clear or *timeout* expires.

    Exit codes: 0 when allowed/cleared/no pending, 3 when denied/rejected,
    75 when still waiting (EX_TEMPFAIL), 130 on KeyboardInterrupt.
    """
    timeout_value: float | None
    if timeout is None:
        timeout_value = None
    else:
        timeout_value = _safe_float(timeout, -1.0)
        if timeout_value <= 0.0:
            raise ValueError("timeout must be a finite number of seconds > 0")
    poll_value = _safe_float(poll, -1.0)
    if poll_value <= 0.0:
        raise ValueError("poll must be a finite number of seconds > 0")

    try:
        status = read_status(path)
        if status is None or not _status_waiting(status):
            payload = dict(status) if status is not None else idle_payload()
            payload["state"] = _status_state(status)
            payload["outcome"] = "none"
            if json_output:
                _emit_json(payload)
            elif status is None:
                print(
                    "Gatekeeper: no pending approval requests "
                    "(Gatekeeper is not running).",
                    flush=True,
                )
            else:
                print(
                    "Gatekeeper: no pending approval requests.", flush=True
                )
            return 0

        observed = _pending_tokens(status)
        last_status = status
        status_lost = False
        if not json_output:
            _print_waiting_human(status)
        deadline = (
            None
            if timeout_value is None
            else time.monotonic() + timeout_value
        )

        while True:
            if deadline is not None and time.monotonic() >= deadline:
                return _finish_wait_timeout(
                    last_status, json_output, status_lost=status_lost
                )
            if deadline is None:
                sleep_for = poll_value
            else:
                sleep_for = min(
                    poll_value, max(0.0, deadline - time.monotonic())
                )
            if sleep_for > 0:
                time.sleep(sleep_for)
            new_status = read_status(path)
            if new_status is None:
                # Missing/stale status while we already observed pending
                # requests is not proof of resolution; keep polling and
                # report a timeout instead of returning success.
                status_lost = True
                continue
            if _status_waiting(new_status):
                status_lost = False
                last_status = new_status
                observed |= _pending_tokens(new_status)
                continue
            last_status = new_status
            return _finish_wait_resolved(
                new_status,
                observed,
                json_output,
                last_status=last_status,
            )
    except KeyboardInterrupt:
        if not json_output:
            print("Gatekeeper: waiting interrupted.", flush=True)
        return EXIT_INTERRUPTED
