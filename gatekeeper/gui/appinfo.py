"""Friendly application names, descriptions, and icons.

This module resolves a process path (optionally with its argv) into a
human-readable :class:`AppInfo`.  It parses ``.desktop`` files from the usual
XDG application directories and falls back to a built-in table for common
apps and daemons.  The desktop-file index is built lazily behind a lock so
lookups are safe from worker threads, and malformed desktop files never
raise.

``app_info`` is pure Python and does not require a Qt application instance.
``app_icon`` needs a QGuiApplication/QApplication to paint fallback icons.
"""

from __future__ import annotations

import os
import re
import shlex
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Dict, List, Optional, Sequence, Tuple

from ..appident import (
    VERSIONED_APP_DESCRIPTION,
    VERSIONED_APP_NAME,
    any_version_pattern,
    interpreter_identity,
)

if TYPE_CHECKING:  # pragma: no cover - typing only
    from PyQt5.QtGui import QIcon

__all__ = ["AppInfo", "app_info", "app_icon"]


@dataclass
class AppInfo:
    """Friendly metadata for an application/process."""

    name: str
    icon_name: str
    description: str
    path: str


# Built-in fallbacks for programs without usable desktop files.  Values are
# (friendly name, icon name, plain-English description).
_BUILTIN_APPS: Dict[str, Tuple[str, str, str]] = {
    "firefox": ("Firefox", "firefox", "Web browser"),
    "firefox-bin": ("Firefox", "firefox", "Web browser"),
    "firefox-esr": ("Firefox", "firefox", "Web browser"),
    "firefox-esr-bin": ("Firefox", "firefox", "Web browser"),
    "chromium": ("Chromium", "chromium", "Web browser"),
    "chromium-browser": ("Chromium", "chromium", "Web browser"),
    "chrome": ("Chrome", "google-chrome", "Web browser"),
    "google-chrome": ("Chrome", "google-chrome", "Web browser"),
    "google-chrome-stable": ("Chrome", "google-chrome", "Web browser"),
    "google-chrome-beta": ("Chrome", "google-chrome", "Web browser"),
    "krunner": ("KRunner", "system-run", "Application launcher"),
    "sshd": ("SSH Server", "utilities-terminal", "Remote shell server"),
    "ssh": ("SSH", "utilities-terminal", "Secure shell client"),
    "adb": ("ADB", "phone", "Android device bridge"),
    "curl": ("curl", "network-workgroup", "Command-line web transfer tool"),
    "wget": ("wget", "text-x-script", "Command-line web downloader"),
    "python": ("Python", "utilities-terminal", "Python interpreter"),
    "python3": ("Python", "utilities-terminal", "Python interpreter"),
    "java": ("Java", "application-x-executable", "Java runtime"),
    "javaw": ("Java", "application-x-executable", "Java runtime"),
    "node": ("Node.js", "application-x-executable", "Node.js runtime"),
    "nodejs": ("Node.js", "application-x-executable", "Node.js runtime"),
    "electron": ("Electron", "application-x-executable", "Electron application runtime"),
    "kdeconnectd": ("KDE Connect", "phone", "Phone and device integration"),
    "avahi-daemon": ("Avahi", "network-workgroup", "Local network service discovery"),
    "dnsmasq": ("DNS/DHCP", "network-workgroup", "Local DNS and DHCP service"),
    "chronyd": ("Clock sync", "preferences-system-time", "Network time synchronization"),
    "systemd-resolved": ("System DNS", "network-workgroup", "System DNS resolver"),
    "konsole": ("Konsole", "utilities-terminal", "Terminal emulator"),
    "dolphin": ("Dolphin", "system-file-manager", "File manager"),
    "okular": ("Okular", "okular", "Document viewer"),
    "git-remote-http": ("Git", "git", "Git remote helper (HTTP)"),
    "git-remote-https": ("Git", "git", "Git remote helper (HTTPS)"),
    "git": ("Git", "git", "Version control"),
    "gh": ("GitHub CLI", "github", "GitHub command-line tool"),
    "hub": ("GitHub CLI", "github", "GitHub command-line tool"),
    "opencode": ("OpenCode", "utilities-terminal", "AI coding assistant"),
    "code": ("Code", "code", "Code editor"),
    "code-oss": ("Code", "code-oss", "Code editor"),
    "codium": ("VSCodium", "vscodium", "Code editor"),
    "alacritty": ("Alacritty", "utilities-terminal", "Terminal emulator"),
    "kitty": ("kitty", "utilities-terminal", "Terminal emulator"),
    "wezterm": ("WezTerm", "utilities-terminal", "Terminal emulator"),
    "docker": ("Docker", "docker", "Container runtime"),
    "podman": ("Podman", "podman", "Container runtime"),
    "steam": ("Steam", "steam", "Game client"),
    "thunderbird": ("Thunderbird", "thunderbird", "Mail client"),
    "telegram-desktop": ("Telegram", "telegram", "Messaging client"),
    "discord": ("Discord", "discord", "Voice and chat client"),
    "spotify": ("Spotify", "spotify", "Music streaming"),
}

# Alternate icon names to try when a theme lacks the preferred icon.
_ICON_ALIASES: Dict[str, Tuple[str, ...]] = {
    "firefox": ("firefox", "firefox-esr", "org.mozilla.firefox", "web-browser"),
    "google-chrome": ("google-chrome", "google-chrome-stable", "chrome", "chromium-browser"),
    "chromium": ("chromium", "chromium-browser", "google-chrome"),
    "github": ("github", "git", "applications-development"),
    "git": ("git", "git-gui", "applications-development"),
    "code": ("code", "code-oss", "com.visualstudio.code", "vscode", "text-editor"),
    "applications-development": (
        "applications-development",
        "applications-development-web",
        "text-x-script",
        "utilities-terminal",
    ),
    "application-x-executable": (
        "application-x-executable",
        "text-x-script",
        "utilities-terminal",
        "system-run",
    ),
    "utilities-terminal": ("utilities-terminal", "terminal", "utilities-terminal"),
    "network-workgroup": ("network-workgroup", "applications-internet", "network-wired"),
    "text-x-script": ("text-x-script", "utilities-terminal", "applications-development"),
    "system-run": ("system-run", "utilities-terminal"),
    "phone": ("phone", "smartphone", "device_phone"),
    "steam": ("steam", "steam-icon"),
    "thunderbird": ("thunderbird", "thunderbird-esr"),
    "docker": ("docker", "docker-icon"),
    "podman": ("podman", "applications-development"),
    "telegram": ("telegram", "telegram-desktop"),
    "discord": ("discord", "discord-bin"),
    "spotify": ("spotify", "spotify-client"),
    "okular": ("okular", "application-pdf"),
}

_DEFAULT_ICON = "application-x-executable"
_FALLBACK_ICON_NAMES = (_DEFAULT_ICON, "system-run")

# Executable names that are wrappers rather than the real application.
_WRAPPER_BASENAMES = frozenset(
    {
        "env",
        "sh",
        "bash",
        "dash",
        "zsh",
        "fish",
        "flatpak",
        "snap",
        "gio",
        "gtk-launch",
        "nohup",
    }
)

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_FIELD_CODE_RE = re.compile(r"%[fFuUdDnNickvm%]")
_PYTHON_RE = re.compile(r"^python\d+(?:\.\d+)*$")


@dataclass(frozen=True)
class _DesktopEntry:
    name: str
    icon_name: str
    description: str


_Index = Tuple[Dict[str, _DesktopEntry], Dict[str, _DesktopEntry]]

_INDEX_LOCK = threading.Lock()
_INDEX: Optional[_Index] = None


def _application_dirs() -> List[str]:
    """Return application directories in user-first precedence order."""
    dirs: List[str] = []
    seen = set()

    def add(path: Optional[str]) -> None:
        if not path:
            return
        try:
            expanded = os.path.abspath(os.path.expanduser(path))
        except Exception:
            return
        if expanded not in seen:
            seen.add(expanded)
            dirs.append(expanded)

    xdg_home = os.environ.get("XDG_DATA_HOME")
    if xdg_home:
        add(os.path.join(xdg_home, "applications"))
    # Always honor the conventional per-user directory as requested.
    add("~/.local/share/applications")
    add("/usr/local/share/applications")

    xdg_dirs = os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share")
    for base in xdg_dirs.split(":"):
        base = base.strip()
        if base:
            add(os.path.join(base, "applications"))

    add("/usr/share/applications")
    return dirs


def _unescape_desktop(value: str) -> str:
    """Decode the small set of escapes allowed in desktop-file strings."""
    if not value:
        return ""
    mapping = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}
    out: List[str] = []
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n:
            nxt = value[i + 1]
            out.append(mapping.get(nxt, nxt))
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out).strip()


def _executable_from_exec(exec_line: str) -> List[str]:
    """Extract plausible executable tokens from a desktop ``Exec=`` line.

    Handles ``env VAR=value /path/to/exe %U`` and field codes crudely, which
    is sufficient for matching process paths/basenames.
    """
    if not exec_line:
        return []
    try:
        try:
            tokens = shlex.split(exec_line, posix=True)
        except Exception:
            tokens = exec_line.split()
        if not tokens:
            return []

        # Strip a leading `env` (with optional options/assignments) and any
        # leading VAR=value assignments.
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            base = os.path.basename(tok)
            if base == "env":
                i += 1
                while i < len(tokens) and (
                    tokens[i].startswith("-") or _ENV_ASSIGN_RE.match(tokens[i])
                ):
                    i += 1
                continue
            if _ENV_ASSIGN_RE.match(tok):
                i += 1
                continue
            break

        cleaned: List[str] = []
        for tok in tokens[i:]:
            tok = _FIELD_CODE_RE.sub("", tok).strip()
            if tok:
                cleaned.append(tok)
        if not cleaned:
            return []

        exe = cleaned[0]
        base = os.path.basename(exe).lower()
        # For wrappers (flatpak/snap/sh), do not index the wrapper itself.
        if not base or base in _WRAPPER_BASENAMES:
            return []
        return [exe]
    except Exception:
        return []


def _parse_desktop_file(path: str) -> Optional[Tuple[_DesktopEntry, List[str]]]:
    """Parse one .desktop file; return None if hidden/invalid."""
    fields: Dict[str, str] = {}
    in_section = False
    saw_section = False
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    if in_section:
                        break
                    in_section = line == "[Desktop Entry]"
                    if in_section:
                        saw_section = True
                    continue
                if not in_section or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                if key in (
                    "Name",
                    "Exec",
                    "Icon",
                    "Comment",
                    "NoDisplay",
                    "Hidden",
                    "Type",
                    "TryExec",
                ):
                    fields[key] = value.strip()
    except (OSError, UnicodeError, ValueError):
        return None
    except Exception:
        return None

    if not saw_section:
        return None
    if fields.get("NoDisplay", "").strip().lower() in ("true", "1", "yes"):
        return None
    if fields.get("Hidden", "").strip().lower() in ("true", "1", "yes"):
        return None
    entry_type = fields.get("Type", "Application").strip() or "Application"
    if entry_type != "Application":
        return None

    name = _unescape_desktop(fields.get("Name", ""))
    if not name:
        return None
    icon_name = _unescape_desktop(fields.get("Icon", ""))
    description = _unescape_desktop(fields.get("Comment", ""))

    execs: List[str] = []
    for key in ("Exec", "TryExec"):
        execs.extend(_executable_from_exec(fields.get(key, "")))

    entry = _DesktopEntry(name=name, icon_name=icon_name, description=description)
    return entry, execs


def _keys_for_executable(exe: str) -> Tuple[List[str], List[str]]:
    """Return (basenames, paths) index keys for an executable string."""
    try:
        base = os.path.basename(exe).strip().lower()
        if not base or base in _WRAPPER_BASENAMES:
            return [], []
        paths: List[str] = []
        if os.path.isabs(exe):
            norm = os.path.normpath(exe)
            paths.append(norm)
            try:
                real = os.path.realpath(norm)
            except OSError:
                real = norm
            if real != norm:
                paths.append(real)
        return [base], paths
    except Exception:
        return [], []


def _build_index() -> _Index:
    by_basename: Dict[str, _DesktopEntry] = {}
    by_path: Dict[str, _DesktopEntry] = {}

    for directory in _application_dirs():
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        except Exception:
            continue

        for dirent in entries:
            try:
                if not dirent.name.endswith(".desktop"):
                    continue
                try:
                    if not dirent.is_file():
                        continue
                except OSError:
                    continue
                parsed = _parse_desktop_file(dirent.path)
                if parsed is None:
                    continue
                entry, execs = parsed
                for exe in execs:
                    basenames, paths = _keys_for_executable(exe)
                    for base in basenames:
                        by_basename.setdefault(base, entry)
                    for p in paths:
                        by_path.setdefault(p, entry)
            except Exception:
                # A broken desktop file must never break the whole index.
                continue
    return by_basename, by_path


def _get_index() -> _Index:
    global _INDEX
    if _INDEX is not None:
        return _INDEX
    with _INDEX_LOCK:
        if _INDEX is None:
            try:
                _INDEX = _build_index()
            except Exception:
                _INDEX = ({}, {})
    return _INDEX


def _builtin_for(basename: str) -> Optional[Tuple[str, str, str]]:
    key = (basename or "").strip().lower()
    if not key:
        return None
    if key in _BUILTIN_APPS:
        return _BUILTIN_APPS[key]
    if _PYTHON_RE.match(key):
        return _BUILTIN_APPS["python3"]
    return None


def _decode_text(value: object) -> str:
    """Decode bytes-like paths/args safely without producing Python repr text."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        try:
            return bytes(value).decode("utf-8", "replace")
        except Exception:
            return ""
    if isinstance(value, str):
        return value
    try:
        return str(value)
    except Exception:
        return ""


def _normalize_args(process_args: Sequence[str]) -> List[str]:
    if not process_args:
        return []
    try:
        if isinstance(process_args, (bytes, bytearray, memoryview)):
            process_args = bytes(process_args).decode("utf-8", "replace")
        if isinstance(process_args, str):
            try:
                return shlex.split(process_args)
            except Exception:
                return process_args.split()
        out: List[str] = []
        for item in process_args:
            if isinstance(item, (bytes, bytearray, memoryview)):
                out.append(_decode_text(item))
            elif isinstance(item, (list, tuple)):
                out.extend(_normalize_args(item))
            else:
                out.append(_decode_text(item))
        return out
    except Exception:
        try:
            return [_decode_text(process_args[0])] if process_args[0] else []
        except Exception:
            return []


def _lookup_desktop(effective_path: str) -> Optional[_DesktopEntry]:
    if not effective_path:
        return None
    by_basename, by_path = _get_index()
    candidate_paths: List[str] = []
    candidate_bases: List[str] = []

    raw = effective_path.strip()
    if not raw:
        return None
    base = os.path.basename(raw).lower()
    if base:
        candidate_bases.append(base)
    if os.path.isabs(raw):
        try:
            norm = os.path.normpath(raw)
            candidate_paths.append(norm)
            try:
                real = os.path.realpath(norm)
            except OSError:
                real = norm
            if real != norm:
                candidate_paths.append(real)
        except Exception:
            pass

    for p in candidate_paths:
        entry = by_path.get(p)
        if entry is not None:
            return entry
    for b in candidate_bases:
        entry = by_basename.get(b)
        if entry is not None:
            return entry
    return None


def app_info(process_path: str, process_args: Sequence[str] = ()) -> AppInfo:
    """Resolve friendly metadata for a process.

    ``process_path`` may be empty, in which case ``process_args[0]`` is used
    when available.  The returned ``AppInfo.path`` is the effective path as
    given (never rewritten to a realpath).
    """
    try:
        given_path = _decode_text(process_path)
        args = _normalize_args(process_args)
        effective_path = given_path
        if not effective_path.strip() and args:
            effective_path = args[0]
    except Exception:
        given_path = ""
        effective_path = ""

    try:
        raw = effective_path.strip()
        basename = os.path.basename(raw).lower() if raw else ""

        if any_version_pattern(raw):
            return AppInfo(
                name=VERSIONED_APP_NAME,
                icon_name="utilities-terminal",
                description=VERSIONED_APP_DESCRIPTION,
                path=effective_path,
            )

        # Interpreters (java, python3, node, electron) host many unrelated
        # applications; prefer the concrete identity derived from their args.
        try:
            identity = interpreter_identity(effective_path, args)
        except Exception:
            identity = None
        if identity is not None:
            ident_name, ident_description = identity
            builtin = _builtin_for(basename)
            return AppInfo(
                name=ident_name,
                icon_name=(builtin[1] if builtin else _DEFAULT_ICON),
                description=ident_description or (builtin[2] if builtin else ""),
                path=effective_path,
            )

        desktop = _lookup_desktop(effective_path)
        builtin = _builtin_for(basename)

        if desktop is not None:
            name = desktop.name or (builtin[0] if builtin else "")
            icon_name = desktop.icon_name or (builtin[1] if builtin else "") or _DEFAULT_ICON
            description = desktop.description or (builtin[2] if builtin else "")
            if not name:
                name = basename.replace("-", " ").replace("_", " ").title() or "Unknown application"
            return AppInfo(
                name=name,
                icon_name=icon_name,
                description=description,
                path=effective_path,
            )

        if builtin is not None:
            return AppInfo(
                name=builtin[0],
                icon_name=builtin[1],
                description=builtin[2],
                path=effective_path,
            )

        display = os.path.basename(raw) if raw else ""
        fallback_name = display.replace("-", " ").replace("_", " ").title().strip()
        if not fallback_name:
            fallback_name = "Unknown application"
        return AppInfo(
            name=fallback_name,
            icon_name=_DEFAULT_ICON,
            description="",
            path=effective_path,
        )
    except Exception:
        # Last-resort safety net: this function must never raise.
        display = ""
        try:
            display = os.path.basename(effective_path) if effective_path else ""
        except Exception:
            display = ""
        name = display.replace("-", " ").replace("_", " ").title().strip() or "Unknown application"
        return AppInfo(
            name=name,
            icon_name=_DEFAULT_ICON,
            description="",
            path=effective_path,
        )


def app_icon(
    process_path: str,
    process_args: Sequence[str] = (),
    size: int = 48,
) -> "QIcon":
    """Return a themed icon for a process, with a painted letter fallback."""
    from PyQt5.QtGui import QGuiApplication, QIcon

    try:
        size = max(8, int(size or 48))
    except Exception:
        size = 48

    info = app_info(process_path, process_args)
    icon = QIcon()

    candidates: List[str] = []
    if info.icon_name:
        candidates.append(info.icon_name)
    for alias in _ICON_ALIASES.get(info.icon_name.lower(), ()):
        if alias not in candidates:
            candidates.append(alias)
    if info.icon_name.lower() in ("application-x-executable", ""):
        for alias in _ICON_ALIASES.get("application-x-executable", ()):
            if alias not in candidates:
                candidates.append(alias)
    for fallback in _FALLBACK_ICON_NAMES:
        if fallback not in candidates:
            candidates.append(fallback)

    try:
        from . import iconfiles
    except Exception:  # pragma: no cover - defensive
        iconfiles = None

    for name in candidates:
        try:
            if os.path.isabs(name) and os.path.exists(name):
                candidate = QIcon(name)
            else:
                candidate = QIcon.fromTheme(name)
        except Exception:
            candidate = QIcon()
        try:
            if not candidate.isNull():
                icon = candidate
                break
        except Exception:
            pass
        if iconfiles is not None:
            try:
                found = iconfiles.find_icon_file(name, size)
            except Exception:
                found = None
            if found:
                try:
                    candidate = QIcon(found)
                except Exception:
                    candidate = QIcon()
                try:
                    if not candidate.isNull():
                        icon = candidate
                        break
                except Exception:
                    pass

    if icon.isNull():
        # Drawing requires a live QGuiApplication; never construct a QPixmap
        # without one.  In a GUI context paint a deterministic letter icon.
        try:
            gui_app = QGuiApplication.instance()
        except Exception:
            gui_app = None
        if gui_app is not None:
            try:
                from gatekeeper.gui.icons import app_letter_icon

                label = info.name or os.path.basename(info.path) or "?"
                letter = "?"
                for ch in label:
                    if ch.isalnum():
                        letter = ch
                        break
                icon = app_letter_icon(letter, size=size)
            except Exception:
                icon = QIcon()
    return icon
