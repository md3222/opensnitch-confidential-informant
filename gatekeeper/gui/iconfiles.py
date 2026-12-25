"""Locate desktop icon files without relying on a configured Qt icon theme.

Qt's ``QIcon.fromTheme`` only works when a platform theme / ``QIcon.themeName``
is active.  Gatekeeper also runs in tray-only sessions, offscreen captures and
minimal KDE/Wayland environments where that lookup returns nothing even though
the freedesktop icon themes (Papirus, Breeze, hicolor, ...) are installed.

This module is a small, dependency-free fallback that finds the best available
PNG/SVG/XPM file for an icon name.  Results and directory layouts are cached so
repeated lookups during live UI refreshes are cheap.  It never raises.
"""

from __future__ import annotations

import os
import re
import threading
from typing import Dict, List, Optional, Tuple

__all__ = ["find_icon_file", "clear_cache"]

_EXTENSIONS = (".png", ".svg", ".xpm")
_SIZE_DIR_RE = re.compile(r"^(\d+)(?:x\d+)?$")
_CONTEXTS = (
    "apps",
    "devices",
    "places",
    "mimetypes",
    "categories",
    "status",
    "actions",
    "emblems",
)
_PREFERRED_THEMES = (
    "breeze",
    "breeze-dark",
    "Papirus",
    "Papirus-Dark",
    "hicolor",
    "Adwaita",
    "gnome",
    "breeze-light",
)

_LOCK = threading.RLock()
_FILE_CACHE: Dict[Tuple[str, int], Optional[str]] = {}
_ROOTS_CACHE: Optional[Tuple[List[str], List[str]]] = None
_THEME_DIRS_CACHE: Dict[str, List[Tuple[int, str]]] = {}
_PIXMAP_CACHE: Optional[List[str]] = None


def _is_dir(path: str) -> bool:
    try:
        return bool(path) and os.path.isdir(path)
    except Exception:
        return False


def _is_file(path: str) -> bool:
    try:
        return bool(path) and os.path.isfile(path)
    except Exception:
        return False


def _icon_roots() -> List[str]:
    """Return icon theme roots in user-first precedence order."""
    global _ROOTS_CACHE
    with _LOCK:
        if _ROOTS_CACHE is not None:
            return list(_ROOTS_CACHE[0])

    roots: List[str] = []
    seen = set()

    def add(path: Optional[str]) -> None:
        if not path or not isinstance(path, str):
            return
        if path.startswith(":") or path.startswith("~"):
            try:
                path = os.path.expanduser(path)
            except Exception:
                return
        if not os.path.isabs(path):
            return
        try:
            norm = os.path.abspath(path)
        except Exception:
            return
        if norm not in seen and _is_dir(norm):
            seen.add(norm)
            roots.append(norm)

    xdg_home = os.environ.get("XDG_DATA_HOME")
    if xdg_home:
        add(os.path.join(xdg_home, "icons"))
    add("~/.icons")
    add("~/.local/share/icons")
    add("~/.local/share/flatpak/exports/share/icons")
    add("/var/lib/flatpak/exports/share/icons")
    add("/usr/local/share/icons")
    add("/usr/share/icons")

    # Respect paths configured by the active platform theme, if any.
    try:
        from PyQt5.QtGui import QIcon

        for path in QIcon.themeSearchPaths():
            if not path or path.startswith(":"):
                continue
            add(path)
            # QIcon may list a parent such as ~/.local/share/icons.
    except Exception:
        pass

    pixmaps: List[str] = []
    seen_pix = set()
    for cand in (
        os.path.join(os.environ.get("XDG_DATA_HOME", "~/.local/share"), "pixmaps"),
        "~/.local/share/pixmaps",
        "~/.pixmaps",
        "/usr/local/share/pixmaps",
        "/usr/share/pixmaps",
    ):
        try:
            expanded = os.path.abspath(os.path.expanduser(cand))
        except Exception:
            continue
        if expanded not in seen_pix and _is_dir(expanded):
            seen_pix.add(expanded)
            pixmaps.append(expanded)

    with _LOCK:
        _ROOTS_CACHE = (roots, pixmaps)
        globals()["_PIXMAP_CACHE"] = pixmaps
    return list(roots)


def _pixmap_dirs() -> List[str]:
    _icon_roots()
    with _LOCK:
        return list(_PIXMAP_CACHE or [])


def _theme_dirs() -> List[Tuple[int, str]]:
    """Return ``(priority, theme_path)`` for every installed icon theme."""
    active = ""
    try:
        from PyQt5.QtGui import QIcon

        active = str(QIcon.themeName() or "").strip()
    except Exception:
        active = ""

    def theme_rank(name: str) -> Tuple[int, int, str]:
        lower = name.lower()
        if active and name == active:
            return (0, 0, lower)
        try:
            pref = _PREFERRED_THEMES.index(name)
        except ValueError:
            try:
                pref = _PREFERRED_THEMES.index(
                    next(t for t in _PREFERRED_THEMES if t.lower() == lower)
                )
            except StopIteration:
                pref = 999
        if pref < 999:
            return (1, pref, lower)
        # Slightly prefer themes with obvious icon-theme naming hints.
        hint = 0 if any(k in lower for k in ("breeze", "papirus", "hicolor", "adwaita", "gnome")) else 1
        return (2, hint, lower)

    with _LOCK:
        if _THEME_DIRS_CACHE.get("__list__"):
            return list(_THEME_DIRS_CACHE["__list__"])  # type: ignore[arg-type]

    found: List[Tuple[str, str]] = []
    for root in _icon_roots():
        try:
            with os.scandir(root) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False) and not entry.name.startswith("."):
                            found.append((entry.name, entry.path))
                    except OSError:
                        continue
        except OSError:
            continue
    found.sort(key=lambda item: theme_rank(item[0]))
    ordered = [(idx, path) for idx, (_name, path) in enumerate(found)]
    with _LOCK:
        _THEME_DIRS_CACHE["__list__"] = ordered  # type: ignore[assignment]
    return list(ordered)


def _size_dirs(base: str, wanted: int) -> List[str]:
    """Return size-directory names under ``base``, closest to ``wanted`` first."""
    cache_key = (base, int(wanted))
    with _LOCK:
        cached = _THEME_DIRS_CACHE.get(cache_key)  # type: ignore[arg-type]
        if cached is not None:
            return list(cached)

    sized: List[Tuple[int, str]] = []
    try:
        with os.scandir(base) as it:
            for entry in it:
                try:
                    if not entry.is_dir():
                        continue
                except OSError:
                    continue
                name = entry.name
                if name == "scalable":
                    sized.append((10_000, name))
                    continue
                m = _SIZE_DIR_RE.match(name)
                if m:
                    sized.append((int(m.group(1)), name))
    except OSError:
        sized = []

    sized.sort(key=lambda item: (abs(item[0] - wanted), item[0]))
    result = [name for _n, name in sized]
    with _LOCK:
        _THEME_DIRS_CACHE[cache_key] = result  # type: ignore[assignment]
    return list(result)


def _clean_name(name: str) -> str:
    if not isinstance(name, str):
        return ""
    name = name.strip()
    if not name or name.startswith("/") or ".." in name or "/" in name or "\\" in name:
        return ""
    return name


def _name_variants(name: str) -> List[str]:
    variants = [name]
    lower = name.lower()
    if lower != name:
        variants.append(lower)
    # Some themes ship "org.kde.foo" while desktop files use "foo" or vice versa.
    if "." in name and name.count(".") >= 2:
        variants.append(name.rsplit(".", 1)[-1])
    return list(dict.fromkeys(v for v in variants if v))


def _ext_variants(name: str) -> Tuple[List[str], List[str]]:
    lower = name.lower()
    for ext in _EXTENSIONS:
        if lower.endswith(ext):
            base = name[: -len(ext)]
            return [base], [name]
    return [name], [name + ext for ext in _EXTENSIONS]


def _find_in_theme(theme_dir: str, name: str, wanted: int) -> Optional[str]:
    bases, filenames = _ext_variants(name)
    if not bases:
        return None
    base = bases[0]
    exts = [fn[len(base):] for fn in filenames]

    # Context-first themes (Breeze): <theme>/<context>/<size>/<name>.<ext>
    for ctx in _CONTEXTS:
        ctx_dir = os.path.join(theme_dir, ctx)
        if not _is_dir(ctx_dir):
            continue
        for size_name in _size_dirs(ctx_dir, wanted):
            for ext in exts:
                cand = os.path.join(ctx_dir, size_name, base + ext)
                if _is_file(cand):
                    return cand
        for ext in exts:
            cand = os.path.join(ctx_dir, base + ext)
            if _is_file(cand):
                return cand

    # Size-first themes (Papirus, hicolor): <theme>/<size>/<context>/<name>.<ext>
    for size_name in _size_dirs(theme_dir, wanted):
        size_dir = os.path.join(theme_dir, size_name)
        for ctx in _CONTEXTS:
            for ext in exts:
                cand = os.path.join(size_dir, ctx, base + ext)
                if _is_file(cand):
                    return cand

    # Rare flat themes: <theme>/<name>.<ext>
    for ext in exts:
        cand = os.path.join(theme_dir, base + ext)
        if _is_file(cand):
            return cand
    return None


def _bucket(size: int) -> int:
    try:
        wanted = max(8, int(size or 48))
    except Exception:
        wanted = 48
    for bucket in (16, 22, 24, 32, 48, 64, 96, 128):
        if wanted <= bucket:
            return bucket
    return 256


def find_icon_file(name: str, size: int = 48) -> Optional[str]:
    """Return the best icon file path for ``name`` at roughly ``size`` px.

    ``name`` may be an absolute path, an icon theme name, or a name with an
    extension.  Returns ``None`` when nothing usable exists.  Thread-safe.
    """
    if not isinstance(name, str):
        return None
    raw = name.strip()
    if not raw:
        return None
    try:
        if os.path.isabs(raw):
            return raw if _is_file(raw) else None
    except Exception:
        return None

    cleaned = _clean_name(raw)
    if not cleaned:
        return None
    wanted = _bucket(size)
    key = (cleaned, wanted)
    with _LOCK:
        if key in _FILE_CACHE:
            return _FILE_CACHE[key]

    result: Optional[str] = None
    try:
        candidates: List[str] = []
        for variant in _name_variants(cleaned):
            bases, filenames = _ext_variants(variant)
            base = bases[0] if bases else variant
            candidates.append(base)
        # Deduplicate while preserving order.
        candidates = list(dict.fromkeys(candidates))

        # User pixmaps first, then icon themes, then system pixmaps.
        pixmaps = _pixmap_dirs()
        for base in candidates:
            for pdir in pixmaps:
                if pdir.startswith(os.path.expanduser("~")):
                    for ext in _EXTENSIONS:
                        cand = os.path.join(pdir, base + ext)
                        if _is_file(cand):
                            result = cand
                            break
                    if result:
                        break
            if result:
                break

        if result is None:
            for _prio, theme_dir in _theme_dirs():
                for base in candidates:
                    found = _find_in_theme(theme_dir, base, wanted)
                    if found:
                        result = found
                        break
                if result:
                    break

        if result is None:
            for base in candidates:
                for ext in _EXTENSIONS:
                    filename = base if base.lower().endswith(ext) else base + ext
                    for pdir in pixmaps:
                        cand = os.path.join(pdir, filename)
                        if _is_file(cand):
                            result = cand
                            break
                    if result:
                        break
                if result:
                    break
    except Exception:
        result = None

    with _LOCK:
        _FILE_CACHE[key] = result
    return result


def clear_cache() -> None:
    """Clear all lookup caches (used by tests and theme detection changes)."""
    global _ROOTS_CACHE, _PIXMAP_CACHE
    with _LOCK:
        _FILE_CACHE.clear()
        _THEME_DIRS_CACHE.clear()
        _ROOTS_CACHE = None
        _PIXMAP_CACHE = None
