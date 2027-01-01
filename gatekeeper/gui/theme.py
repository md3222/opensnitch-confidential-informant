"""Palette-aware Qt stylesheets and built-in visual themes for Gatekeeper.

``apply_theme(app)`` builds a polished stylesheet from the application's
current QPalette and QFont, so it follows KDE light/dark schemes automatically
instead of hardcoding a theme.  Pass a theme id (or call
``apply_theme(app, "obsidian")``) to use one of the built-in high-contrast
themes:

* ``auto``       — follow the desktop palette (default)
* ``obsidian``   — Obsidian Neon (deep navy + cyan/violet glow)
* ``midnight``   — Midnight Blue (command-center blue)
* ``ultraviolet``— Ultraviolet (indigo + lavender/cyan)
* ``phosphor``   — Phosphor Terminal (green HUD, monospace)
* ``amber``      — Amber HUD (carbon + amber, telemetry styling)
* ``arctic``     — Arctic Glass (bright cool light theme)

Safety colors (pending red, allowed green, warning amber) stay fixed and
high-contrast in every theme.  Themes only change colors/typography.
"""

from __future__ import annotations

import logging
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from string import Template
from typing import Any, Dict, List, Optional, Tuple

from PyQt5.QtGui import QColor, QFont, QFontDatabase, QPalette

LOG = logging.getLogger("gatekeeper.ui.theme")

__all__ = [
    "RED",
    "RED_DARK",
    "GREEN",
    "AMBER",
    "THEME_AUTO",
    "THEMES",
    "available_themes",
    "normalize_theme",
    "theme_name",
    "active_theme",
    "is_dark",
    "chrome",
    "preview_pixmap",
    "clear_preview_cache",
    "apply_theme",
]

RED = "#c62828"
RED_DARK = "#8e0000"
GREEN = "#2e7d32"
AMBER = "#8d6e00"

THEME_AUTO = "auto"


# ---------------------------------------------------------------------------
# Color utilities (all guarded so odd palettes can never raise)
# ---------------------------------------------------------------------------

def _clamp(value: float) -> int:
    return int(max(0.0, min(255.0, round(value))))


def _mix(a: QColor, b: QColor, t: float) -> QColor:
    t = max(0.0, min(1.0, float(t)))
    return QColor(
        _clamp(a.red() * (1.0 - t) + b.red() * t),
        _clamp(a.green() * (1.0 - t) + b.green() * t),
        _clamp(a.blue() * (1.0 - t) + b.blue() * t),
    )


def _srgb_channel(value: int) -> float:
    c = value / 255.0
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def _relative_luminance(color: QColor) -> float:
    return (
        0.2126 * _srgb_channel(color.red())
        + 0.7152 * _srgb_channel(color.green())
        + 0.0722 * _srgb_channel(color.blue())
    )


def _contrast(a: QColor, b: QColor) -> float:
    la = _relative_luminance(a)
    lb = _relative_luminance(b)
    hi, lo = (la, lb) if la >= lb else (lb, la)
    return (hi + 0.05) / (lo + 0.05)


def _ensure_contrast(fg: QColor, bg: QColor, ratio: float = 4.5) -> QColor:
    """Nudge foreground toward white/black only if contrast is too low."""
    return _ensure_contrast_multi(fg, [bg], ratio)


def _ensure_contrast_multi(
    fg: QColor, backgrounds: List[QColor], ratio: float = 4.5
) -> QColor:
    """Nudge foreground until it meets contrast against every background.

    Gradient surfaces (headers, cards, sidebars) expose several stops; text
    should remain readable at each of them, not just the mid stop.
    """
    fg = QColor(fg)
    bgs = [QColor(bg) for bg in backgrounds if bg is not None]
    if not bgs:
        return fg

    def worst(candidate: QColor) -> float:
        return min(_contrast(candidate, bg) for bg in bgs)

    if worst(fg) >= ratio:
        return fg
    white = QColor("#ffffff")
    black = QColor("#111111")

    # Try both directions: on mixed dark/light surfaces one direction can
    # improve one stop while making the other stop worse.  Keep the original
    # foreground as the initial fallback so we never return a candidate with a
    # lower worst-case contrast than the input unless a target is reached.
    best = QColor(fg)
    best_score = worst(best)
    for target in (white, black):
        for step in range(1, 41):
            candidate = _mix(fg, target, step / 40.0)
            score = worst(candidate)
            if score >= ratio:
                return candidate
            if score > best_score:
                best = candidate
                best_score = score
    return best


def _fit_background_for_text(bg: QColor, text: QColor, ratio: float = 4.5) -> QColor:
    """Keep the palette accent color when possible.

    If the palette's text-on-accent contrast is below ``ratio``, shift the
    accent background slightly toward black (for light text) or white (for
    dark text) until the pair is readable.
    """
    bg = QColor(bg)
    text = QColor(text)
    if _contrast(bg, text) >= ratio:
        return bg
    light_text = _relative_luminance(text) >= 0.5
    target = QColor("#000000") if light_text else QColor("#ffffff")
    best = QColor(bg)
    for step in range(1, 21):
        candidate = _mix(bg, target, step / 20.0)
        best = candidate
        if _contrast(candidate, text) >= ratio:
            return candidate
    return best


def _hover_shift(color: QColor, amount: float = 0.12) -> QColor:
    if _relative_luminance(color) < 0.45:
        return _mix(color, QColor("#ffffff"), amount)
    return _mix(color, QColor("#000000"), amount)


def _pressed_shift(color: QColor, amount: float = 0.16) -> QColor:
    return _mix(color, QColor("#000000"), amount)


def _palette_color(palette: Any, role_name: str, fallback: str) -> QColor:
    try:
        role = getattr(QPalette, role_name, None)
        if role is not None and palette is not None:
            color = QColor(palette.color(role))
            if color.isValid():
                return color
    except Exception:
        pass
    return QColor(fallback)


def _font_sizes(font: Any) -> Dict[str, int]:
    base_pt = 10.0
    try:
        if font is not None:
            pt = font.pointSizeF()
            if pt and pt > 0:
                base_pt = float(pt)
            else:
                px = font.pixelSizeF()
                if px and px > 0:
                    base_pt = float(px) * 0.75
    except Exception:
        base_pt = 10.0
    base_pt = max(6.0, min(36.0, base_pt))
    base_int = max(6, int(round(base_pt)))
    return {
        "page_pt": base_int + 4,
        "section_pt": base_int + 1,
        "banner_pt": base_int,
    }


def _hex(color: QColor) -> str:
    color = QColor(color)
    return color.name(QColor.HexRgb)


_CHECK_ICON_LOCK = threading.Lock()


def _check_icon_cache_dir() -> Path:
    """Return a writable cache directory for generated check-mark icons."""
    base = os.environ.get("XDG_CACHE_HOME")
    if base:
        root = Path(base)
    else:
        try:
            root = Path.home() / ".cache"
        except Exception:
            root = Path(tempfile.gettempdir())
    candidates = [root / "gatekeeper" / "theme"]
    try:
        uid = os.getuid()
    except Exception:
        uid = 0
    candidates.append(
        Path(tempfile.gettempdir()) / f"gatekeeper-{uid}-theme"
    )
    for directory in candidates:
        try:
            directory.mkdir(parents=True, exist_ok=True)
            return directory
        except Exception:
            continue
    return Path(tempfile.gettempdir())


def _check_ink_color(backgrounds: List[QColor]) -> QColor:
    """Choose white or dark check ink with the best worst-case contrast."""
    white = QColor("#ffffff")
    dark = QColor("#111111")
    bgs = [QColor(bg) for bg in backgrounds if bg is not None]
    if not bgs:
        return white

    def worst(color: QColor) -> float:
        return min(_contrast(color, bg) for bg in bgs)

    return white if worst(white) >= worst(dark) else dark


def _build_check_image(source: Any, ink: QColor) -> Any:
    """Recolour check.png (or paint a fallback check) with ``ink``."""
    from PyQt5.QtCore import QPointF, Qt
    from PyQt5.QtGui import QImage, QPainter, QPen

    ink = QColor(ink)
    if source is not None and not source.isNull():
        result = QImage(source.width(), source.height(), QImage.Format_ARGB32)
        result.fill(QColor(0, 0, 0, 0))
        for y in range(source.height()):
            for x in range(source.width()):
                alpha = source.pixelColor(x, y).alpha()
                if alpha <= 0:
                    continue
                color = QColor(ink)
                color.setAlpha(alpha)
                result.setPixelColor(x, y, color)
        return result
    result = QImage(36, 36, QImage.Format_ARGB32)
    result.fill(QColor(0, 0, 0, 0))
    painter = QPainter(result)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        pen = QPen(ink, 5.0, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        painter.setPen(pen)
        painter.drawLine(QPointF(8.0, 19.0), QPointF(15.0, 26.0))
        painter.drawLine(QPointF(15.0, 26.0), QPointF(29.0, 10.0))
    finally:
        painter.end()
    return result


def _generated_check_icon_path(ink: QColor, source_path: str) -> str:
    """Return a cached check-mark PNG recoloured with ``ink``."""
    from PyQt5.QtGui import QImage

    ink = QColor(ink)
    source = QImage(source_path) if source_path else QImage()
    if source.isNull():
        source = None
    target = _check_icon_cache_dir() / f"check-{_hex(ink).lstrip('#')}.png"
    with _CHECK_ICON_LOCK:
        try:
            if not target.is_file() or target.stat().st_size < 16:
                image = _build_check_image(source, ink)
                tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
                try:
                    if not image.save(str(tmp), "PNG"):
                        raise OSError("could not save generated check icon")
                    os.replace(str(tmp), str(target))
                finally:
                    try:
                        if tmp.exists():
                            tmp.unlink()
                    except Exception:
                        pass
        except Exception:
            LOG.debug("could not generate check icon %s", target, exc_info=True)
            return source_path
    return str(target)


def _mono_family() -> str:
    try:
        family = QFontDatabase.systemFont(QFontDatabase.FixedFont).family()
        if family:
            return family
    except Exception:
        pass
    return "DejaVu Sans Mono"


def _shift_hue(color: QColor, degrees: int) -> QColor:
    try:
        h, s, v, a = color.getHsv()
        if h < 0:
            return QColor(color)
        shifted = QColor.fromHsv((h + degrees) % 360, max(90, s), max(120, v), a)
        if shifted.isValid():
            return shifted
    except Exception:
        pass
    return QColor(color)


# ---------------------------------------------------------------------------
# Built-in theme definitions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ThemeSpec:
    id: str
    name: str
    description: str
    dark: bool
    palette: Dict[str, str] = field(default_factory=dict)
    extras: Dict[str, str] = field(default_factory=dict)
    mono_body: bool = False


THEMES: Tuple[ThemeSpec, ...] = (
    ThemeSpec(
        id=THEME_AUTO,
        name="Follow desktop",
        description="Matches your KDE light or dark color scheme automatically.",
        dark=False,
    ),
    ThemeSpec(
        id="obsidian",
        name="Obsidian Neon",
        description="Deep night surfaces with cyan and violet signal glow.",
        dark=True,
        palette={
            "Window": "#0a0f18",
            "WindowText": "#e8f1fb",
            "Base": "#0e1522",
            "Text": "#e8f1fb",
            "Button": "#151f30",
            "ButtonText": "#e8f1fb",
            "AlternateBase": "#111a29",
            "Mid": "#3a4a61",
            "Highlight": "#22d3ee",
            "HighlightedText": "#04121a",
            "ToolTipBase": "#101a2a",
            "ToolTipText": "#e8f1fb",
        },
        extras={
            "accent": "#22d3ee",
            "accent_2": "#7c5cff",
            "header_left": "#091321",
            "header_mid": "#0e1d31",
            "header_right": "#080e18",
            "header_rule_left": "#22d3ee",
            "header_rule_right": "#7c5cff",
            "sidebar_top": "#0c1523",
            "sidebar_bottom": "#070c14",
            "sidebar_bg": "#0a111d",
            "card_top": "#131e2f",
            "card_bottom": "#0d1624",
            "card_bg": "#0d1624",
            "card_border_hi": "#263a56",
            "border": "#1c2b40",
            "border_subtle": "#152033",
            "border_strong": "#2e4363",
            "tile_bg": "#111b2b",
            "tile_hover": "#17253a",
            "muted_text": "#8fa5c2",
            "scrollbar": "#24364f",
            "scrollbar_hover": "#22d3ee",
        },
    ),
    ThemeSpec(
        id="midnight",
        name="Midnight Blue",
        description="Command-center navy with electric blue instrumentation.",
        dark=True,
        palette={
            "Window": "#07111f",
            "WindowText": "#e6f0ff",
            "Base": "#0b1930",
            "Text": "#e6f0ff",
            "Button": "#122645",
            "ButtonText": "#e6f0ff",
            "AlternateBase": "#0f203b",
            "Mid": "#3d5b86",
            "Highlight": "#4da3ff",
            "HighlightedText": "#04101f",
            "ToolTipBase": "#0c1b33",
            "ToolTipText": "#e6f0ff",
        },
        extras={
            "accent": "#4da3ff",
            "accent_2": "#38e1d6",
            "header_left": "#08172d",
            "header_mid": "#0e2647",
            "header_right": "#071120",
            "header_rule_left": "#4da3ff",
            "header_rule_right": "#38e1d6",
            "sidebar_top": "#081529",
            "sidebar_bottom": "#050d18",
            "sidebar_bg": "#071224",
            "card_top": "#12294a",
            "card_bottom": "#0c1e38",
            "card_bg": "#0c1e38",
            "card_border_hi": "#274b7c",
            "border": "#1a355a",
            "border_subtle": "#132847",
            "border_strong": "#2c5389",
            "tile_bg": "#0f2342",
            "tile_hover": "#173257",
            "muted_text": "#91a9ca",
            "scrollbar": "#21416c",
            "scrollbar_hover": "#4da3ff",
        },
    ),
    ThemeSpec(
        id="ultraviolet",
        name="Ultraviolet",
        description="Indigo-black panels with lavender and cyan accents.",
        dark=True,
        palette={
            "Window": "#0d0a18",
            "WindowText": "#f1ebff",
            "Base": "#151024",
            "Text": "#f1ebff",
            "Button": "#1f1836",
            "ButtonText": "#f1ebff",
            "AlternateBase": "#19132c",
            "Mid": "#4c3d6e",
            "Highlight": "#a78bfa",
            "HighlightedText": "#10081f",
            "ToolTipBase": "#1a1330",
            "ToolTipText": "#f1ebff",
        },
        extras={
            "accent": "#a78bfa",
            "accent_2": "#22d3ee",
            "header_left": "#130d26",
            "header_mid": "#1c1238",
            "header_right": "#0b0816",
            "header_rule_left": "#a78bfa",
            "header_rule_right": "#22d3ee",
            "sidebar_top": "#120d24",
            "sidebar_bottom": "#080611",
            "sidebar_bg": "#0f0b1d",
            "card_top": "#21183a",
            "card_bottom": "#18122c",
            "card_bg": "#18122c",
            "card_border_hi": "#3d2d66",
            "border": "#2d224d",
            "border_subtle": "#211936",
            "border_strong": "#483873",
            "tile_bg": "#1c1533",
            "tile_hover": "#281e47",
            "muted_text": "#a99bc9",
            "scrollbar": "#3a2c61",
            "scrollbar_hover": "#a78bfa",
        },
    ),
    ThemeSpec(
        id="phosphor",
        name="Phosphor Terminal",
        description="Green-on-black HUD with monospace console typography.",
        dark=True,
        mono_body=True,
        palette={
            "Window": "#030806",
            "WindowText": "#d9ffe8",
            "Base": "#06110b",
            "Text": "#d9ffe8",
            "Button": "#0c2015",
            "ButtonText": "#d9ffe8",
            "AlternateBase": "#09190f",
            "Mid": "#2b5c3f",
            "Highlight": "#39ff88",
            "HighlightedText": "#02140a",
            "ToolTipBase": "#07160e",
            "ToolTipText": "#d9ffe8",
        },
        extras={
            "accent": "#39ff88",
            "accent_2": "#00d1b2",
            "header_left": "#041009",
            "header_mid": "#081f14",
            "header_right": "#030a07",
            "header_rule_left": "#39ff88",
            "header_rule_right": "#00d1b2",
            "sidebar_top": "#05110a",
            "sidebar_bottom": "#020604",
            "sidebar_bg": "#040d07",
            "card_top": "#0b1f13",
            "card_bottom": "#06140c",
            "card_bg": "#06140c",
            "card_border_hi": "#1c4f32",
            "border": "#153b25",
            "border_subtle": "#0e2919",
            "border_strong": "#276143",
            "tile_bg": "#081a0f",
            "tile_hover": "#0e2a1a",
            "muted_text": "#87b99c",
            "scrollbar": "#1b4a30",
            "scrollbar_hover": "#39ff88",
        },
    ),
    ThemeSpec(
        id="amber",
        name="Amber HUD",
        description="Carbon black with warm amber instrument-panel accents.",
        dark=True,
        palette={
            "Window": "#0d0b08",
            "WindowText": "#fff1d6",
            "Base": "#15110b",
            "Text": "#fff1d6",
            "Button": "#221b10",
            "ButtonText": "#fff1d6",
            "AlternateBase": "#1a150e",
            "Mid": "#5a4626",
            "Highlight": "#ffb020",
            "HighlightedText": "#1a1000",
            "ToolTipBase": "#1c160e",
            "ToolTipText": "#fff1d6",
        },
        extras={
            "accent": "#ffb020",
            "accent_2": "#ff7a18",
            "header_left": "#171006",
            "header_mid": "#241808",
            "header_right": "#0e0a05",
            "header_rule_left": "#ffb020",
            "header_rule_right": "#ff7a18",
            "sidebar_top": "#151007",
            "sidebar_bottom": "#080604",
            "sidebar_bg": "#100c06",
            "card_top": "#21190e",
            "card_bottom": "#16110a",
            "card_bg": "#16110a",
            "card_border_hi": "#4a3619",
            "border": "#382a15",
            "border_subtle": "#281e10",
            "border_strong": "#5b421f",
            "tile_bg": "#1c150c",
            "tile_hover": "#292013",
            "muted_text": "#bfa77f",
            "scrollbar": "#44331a",
            "scrollbar_hover": "#ffb020",
        },
    ),
    ThemeSpec(
        id="arctic",
        name="Arctic Glass",
        description="Bright frosted light theme with crisp cyan-blue detail.",
        dark=False,
        palette={
            "Window": "#eef4fb",
            "WindowText": "#0f1b2d",
            "Base": "#ffffff",
            "Text": "#0f1b2d",
            "Button": "#e2ecf7",
            "ButtonText": "#0f1b2d",
            "AlternateBase": "#f4f8fd",
            "Mid": "#a9bdd4",
            "Highlight": "#0284c7",
            "HighlightedText": "#ffffff",
            "ToolTipBase": "#ffffff",
            "ToolTipText": "#0f1b2d",
        },
        extras={
            "accent": "#0284c7",
            "accent_2": "#0d9488",
            "header_left": "#ffffff",
            "header_mid": "#eef6ff",
            "header_right": "#e3f0fd",
            "header_rule_left": "#0284c7",
            "header_rule_right": "#0d9488",
            "sidebar_top": "#f8fbff",
            "sidebar_bottom": "#e9f2fb",
            "sidebar_bg": "#f1f7fd",
            "card_top": "#ffffff",
            "card_bottom": "#f5faff",
            "card_bg": "#f5faff",
            "card_border_hi": "#ffffff",
            "border": "#cfdcea",
            "border_subtle": "#dde8f3",
            "border_strong": "#b4c7dd",
            "tile_bg": "#eef5fc",
            "tile_hover": "#e2eefb",
            "muted_text": "#5b6e86",
            "scrollbar": "#b9cde1",
            "scrollbar_hover": "#0284c7",
        },
    ),
)

THEME_BY_ID: Dict[str, ThemeSpec] = {spec.id: spec for spec in THEMES}

_ACTIVE_THEME = THEME_AUTO
_LAST_MAPPING: Optional[Dict[str, str]] = None
_LAST_CHROME: Optional[Dict[str, Any]] = None
_PREVIEW_CACHE: Dict[Tuple[Any, ...], Any] = {}


def clear_preview_cache() -> None:
    """Invalidate cached theme preview swatches (e.g. after palette changes)."""
    _PREVIEW_CACHE.clear()


def _palette_signature(app: Any = None) -> Tuple[str, ...]:
    """Return a compact signature of the palette used by auto theme previews."""
    try:
        if app is None:
            from PyQt5.QtWidgets import QApplication

            app = QApplication.instance()
        if app is None:
            return ()
        palette = app.palette()
        roles = (
            QPalette.Window,
            QPalette.WindowText,
            QPalette.Base,
            QPalette.Text,
            QPalette.Button,
            QPalette.ButtonText,
            QPalette.AlternateBase,
            QPalette.Mid,
            QPalette.Highlight,
            QPalette.HighlightedText,
            QPalette.ToolTipBase,
            QPalette.ToolTipText,
        )
        return tuple(QColor(palette.color(role)).name() for role in roles)
    except Exception:
        return ()


def available_themes() -> List[Dict[str, Any]]:
    """Return theme metadata for the Settings theme picker."""
    out: List[Dict[str, Any]] = []
    for spec in THEMES:
        accent = spec.extras.get("accent") or "#3daee9"
        accent2 = spec.extras.get("accent_2") or accent
        surface = (
            spec.palette.get("Window", "#eff0f1")
            if spec.id == THEME_AUTO
            else spec.extras.get("card_bottom")
            or spec.palette.get("Base", "#ffffff")
        )
        out.append(
            {
                "id": spec.id,
                "name": spec.name,
                "description": spec.description,
                "dark": bool(spec.dark),
                "swatches": [accent, accent2, surface],
            }
        )
    return out


def normalize_theme(value: Any) -> str:
    """Coerce a settings value to a known theme id (falls back to auto)."""
    try:
        key = str(value or "").strip().lower()
    except Exception:
        return THEME_AUTO
    if key in THEME_BY_ID:
        return key
    aliases = {
        "system": THEME_AUTO,
        "desktop": THEME_AUTO,
        "default": THEME_AUTO,
        "neon": "obsidian",
        "obsidian-neon": "obsidian",
        "dark": "obsidian",
        "blue": "midnight",
        "purple": "ultraviolet",
        "violet": "ultraviolet",
        "green": "phosphor",
        "matrix": "phosphor",
        "terminal": "phosphor",
        "orange": "amber",
        "light": "arctic",
        "glass": "arctic",
    }
    return aliases.get(key, THEME_AUTO)


def active_theme() -> str:
    return _ACTIVE_THEME


def theme_name(theme_id: Any = None) -> str:
    key = normalize_theme(_ACTIVE_THEME if theme_id is None else theme_id)
    return THEME_BY_ID[key].name


def _resolve_theme(theme_id: Any = None) -> str:
    if theme_id is None:
        return _ACTIVE_THEME
    return normalize_theme(theme_id)


# ---------------------------------------------------------------------------
# Mapping builder
# ---------------------------------------------------------------------------


def _palette_base_colors(app: Any, theme_id: str) -> Dict[str, QColor]:
    spec = THEME_BY_ID[theme_id]
    if theme_id != THEME_AUTO and spec.palette:
        return {
            "window": QColor(spec.palette.get("Window", "#eff0f1")),
            "window_text": QColor(spec.palette.get("WindowText", "#232627")),
            "base": QColor(spec.palette.get("Base", "#ffffff")),
            "text": QColor(spec.palette.get("Text", "#232627")),
            "button": QColor(spec.palette.get("Button", "#eff0f1")),
            "button_text_raw": QColor(spec.palette.get("ButtonText", "#232627")),
            "alternate": QColor(spec.palette.get("AlternateBase", "#f7f7f7")),
            "mid": QColor(spec.palette.get("Mid", "#bdc3c7")),
            "highlight": QColor(spec.palette.get("Highlight", "#3daee9")),
            "highlighted_text": QColor(spec.palette.get("HighlightedText", "#ffffff")),
            "tooltip_base": QColor(spec.palette.get("ToolTipBase", "#ffffdc")),
            "tooltip_text": QColor(spec.palette.get("ToolTipText", "#232627")),
        }

    try:
        palette = app.palette() if app is not None else None
    except Exception:
        palette = None

    # Palette-driven base colors (with the same fallbacks as before).
    window = _palette_color(palette, "Window", "#eff0f1")
    window_text = _palette_color(palette, "WindowText", "#232627")
    base = _palette_color(palette, "Base", "#ffffff")
    text = _palette_color(palette, "Text", "#232627")
    button = _palette_color(palette, "Button", "#eff0f1")
    button_text_raw = _palette_color(palette, "ButtonText", "#232627")
    alternate = _palette_color(palette, "AlternateBase", "#f7f7f7")
    mid = _palette_color(palette, "Mid", "#bdc3c7")
    highlight = _palette_color(palette, "Highlight", "#3daee9")
    highlighted_text = _palette_color(palette, "HighlightedText", "#ffffff")
    tooltip_base = _palette_color(palette, "ToolTipBase", "#ffffdc")
    tooltip_text = _palette_color(palette, "ToolTipText", "#232627")
    return {
        "window": window,
        "window_text": window_text,
        "base": base,
        "text": text,
        "button": button,
        "button_text_raw": button_text_raw,
        "alternate": alternate,
        "mid": mid,
        "highlight": highlight,
        "highlighted_text": highlighted_text,
        "tooltip_base": tooltip_base,
        "tooltip_text": tooltip_text,
    }


def _build_mapping(app: Any, theme_id: str) -> Dict[str, str]:
    theme_id = normalize_theme(theme_id)
    spec = THEME_BY_ID[theme_id]
    extras = spec.extras if theme_id != THEME_AUTO else {}

    colors = _palette_base_colors(app, theme_id)
    window = colors["window"]
    window_text = colors["window_text"]
    base = colors["base"]
    text = colors["text"]
    button = colors["button"]
    button_text_raw = colors["button_text_raw"]
    alternate = colors["alternate"]
    mid = colors["mid"]
    highlight = colors["highlight"]
    highlighted_text = colors["highlighted_text"]
    tooltip_base = colors["tooltip_base"]
    tooltip_text = colors["tooltip_text"]

    try:
        font = app.font() if app is not None else None
    except Exception:
        font = None

    white = QColor("#ffffff")
    black = QColor("#000000")
    red = QColor(RED)
    red_dark = QColor(RED_DARK)
    green = QColor(GREEN)
    amber = QColor(AMBER)

    # Readable text roles.
    button_text = _ensure_contrast(button_text_raw, button, 4.5)
    selected_text = _ensure_contrast(highlighted_text, highlight, 4.5)
    muted_text = _ensure_contrast(_mix(window_text, window, 0.40), window, 4.5)
    disabled_text = _ensure_contrast(_mix(window_text, window, 0.58), window, 4.5)
    disabled_bg = _mix(button, window, 0.5)
    danger_text = _ensure_contrast(red, _mix(window, base, 0.5), 4.5)
    link_color = _ensure_contrast(highlight, _mix(window, base, 0.5), 4.5)
    link_hover = _mix(link_color, window_text, 0.25)
    link_pressed = _mix(link_color, window_text, 0.42)

    # Structural colors derived from the palette.
    border = _mix(mid, window, 0.30)
    border_subtle = _mix(mid, window, 0.55)
    border_strong = _mix(mid, window_text, 0.12)
    card_bg = base
    card_hover_bg = _mix(base, highlight, 0.07)
    tile_bg = _mix(card_bg, window, 0.32)
    tile_hover = _mix(tile_bg, highlight, 0.08)
    sidebar_bg = _mix(window, base, 0.40)
    header_bg = _mix(window, base, 0.16)
    header_top = _mix(header_bg, highlight, 0.07)
    hover_bg = _mix(base, highlight, 0.14)
    pressed_bg = _mix(base, highlight, 0.26)
    checked_bg = _mix(base, highlight, 0.24)
    checked_hover_bg = _mix(base, highlight, 0.30)
    checked_border = _mix(base, highlight, 0.55)

    # Button interactions.
    button_hover_bg = _mix(button, highlight, 0.14)
    button_pressed_bg = _mix(button, highlight, 0.26)

    # Primary action: preserve palette Highlight hue, adjust only if needed
    # to keep HighlightedText readable.
    primary_bg = _fit_background_for_text(highlight, highlighted_text, 4.5)
    primary_text = _ensure_contrast(highlighted_text, primary_bg, 4.5)
    primary_border = _mix(primary_bg, black, 0.22)
    primary_hover = _fit_background_for_text(
        _hover_shift(primary_bg, 0.12), primary_text, 4.5
    )
    primary_hover_border = _mix(primary_hover, black, 0.22)
    primary_pressed = _fit_background_for_text(
        _pressed_shift(primary_bg, 0.16), primary_text, 4.5
    )
    primary_focus = primary_text
    danger_hover = _mix(red, white, 0.10)

    # Status / info surfaces.
    green_dark = _mix(green, black, 0.25)
    amber_dark = _mix(amber, black, 0.25)
    off_pill_bg = _mix(button, window_text, 0.10)
    neutral_badge_bg = _mix(base, window_text, 0.08)
    info_bg = _mix(base, highlight, 0.12)
    info_border = _mix(base, highlight, 0.45)
    warning_bg = _mix(base, amber, 0.15)
    warning_text = _ensure_contrast(window_text, warning_bg, 4.5)
    sidebar_green = _ensure_contrast(green, tile_bg, 4.5)
    sidebar_amber = _ensure_contrast(amber, tile_bg, 4.5)
    sidebar_danger = _ensure_contrast(red, tile_bg, 4.5)
    toast_bg = _mix(base, highlight, 0.16)
    scrollbar = _mix(mid, window, 0.18)
    scrollbar_hover = _mix(highlight, window, 0.35)
    toast_text = _ensure_contrast(window_text, toast_bg, 4.5)
    toast_border = _mix(base, highlight, 0.55)

    # Amber session/"while app is open" grouping.
    session_bg = _mix(base, amber, 0.14)
    session_border = _mix(base, amber, 0.62)
    session_text = _ensure_contrast(window_text, session_bg, 4.5)

    # Pending surfaces (fixed red, white text); button variants on red.
    pending_hover = _mix(red, white, 0.14)
    pending_pressed = _mix(red, red_dark, 0.35)
    pending_danger_hover = _mix(red_dark, white, 0.14)
    pending_danger_pressed = _mix(red_dark, black, 0.25)
    pending_disabled_bg = _mix(red, red_dark, 0.45)
    pending_disabled_text = _mix(white, red, 0.22)
    pending_disabled_border = _mix(red_dark, white, 0.20)

    # High-tech chrome surfaces and gradients.
    if theme_id == THEME_AUTO:
        accent = QColor(highlight)
        accent_2 = _shift_hue(accent, 150)
        header_left = _mix(header_bg, accent, 0.11)
        header_mid = header_bg
        header_right = _mix(header_bg, accent_2, 0.08)
        header_rule_left = accent
        header_rule_right = accent_2
        sidebar_top = _mix(sidebar_bg, white if _relative_luminance(sidebar_bg) < 0.5 else black, 0.05)
        sidebar_bottom = _mix(sidebar_bg, black if _relative_luminance(sidebar_bg) < 0.5 else white, 0.04)
        card_top = _mix(card_bg, accent, 0.025)
        card_bottom = card_bg
        card_border_hi = _mix(card_bg, accent, 0.22)
    else:
        accent = QColor(extras.get("accent") or _hex(highlight))
        accent_2 = QColor(extras.get("accent_2") or _hex(_shift_hue(accent, 140)))
        header_left = QColor(extras.get("header_left", _hex(header_bg)))
        header_mid = QColor(extras.get("header_mid", _hex(header_bg)))
        header_right = QColor(extras.get("header_right", _hex(header_bg)))
        header_rule_left = QColor(extras.get("header_rule_left", _hex(accent)))
        header_rule_right = QColor(extras.get("header_rule_right", _hex(accent_2)))
        sidebar_top = QColor(extras.get("sidebar_top", _hex(sidebar_bg)))
        sidebar_bottom = QColor(extras.get("sidebar_bottom", _hex(sidebar_bg)))
        if extras.get("sidebar_bg"):
            sidebar_bg = QColor(extras["sidebar_bg"])
        card_top = QColor(extras.get("card_top", _hex(card_bg)))
        card_bottom = QColor(extras.get("card_bottom", _hex(card_bg)))
        if extras.get("card_bg"):
            card_bg = QColor(extras["card_bg"])
        card_border_hi = QColor(extras.get("card_border_hi", _hex(_mix(card_bg, accent, 0.30))))
        if extras.get("border"):
            border = QColor(extras["border"])
        if extras.get("border_subtle"):
            border_subtle = QColor(extras["border_subtle"])
        if extras.get("border_strong"):
            border_strong = QColor(extras["border_strong"])
        if extras.get("tile_bg"):
            tile_bg = QColor(extras["tile_bg"])
        if extras.get("tile_hover"):
            tile_hover = QColor(extras["tile_hover"])
        if extras.get("muted_text"):
            muted_text = QColor(extras["muted_text"])
        if extras.get("scrollbar"):
            scrollbar = QColor(extras["scrollbar"])
        if extras.get("scrollbar_hover"):
            scrollbar_hover = QColor(extras["scrollbar_hover"])
        # Recompute derived roles touching overridden colors.
        hover_bg = _mix(base, accent, 0.14)
        pressed_bg = _mix(base, accent, 0.26)
        checked_bg = _mix(base, accent, 0.22)
        checked_hover_bg = _mix(base, accent, 0.30)
        checked_border = _mix(base, accent, 0.62)
        card_hover_bg = _mix(card_bg, accent, 0.12)
        sidebar_green = _ensure_contrast(green, tile_bg, 4.5)
        sidebar_amber = _ensure_contrast(amber, tile_bg, 4.5)
        sidebar_danger = _ensure_contrast(red, tile_bg, 4.5)
        info_bg = _mix(card_bg, accent, 0.14)
        info_border = _mix(card_bg, accent, 0.48)
        toast_bg = _mix(card_bg, accent, 0.18)
        toast_text = _ensure_contrast(window_text, toast_bg, 4.5)
        toast_border = _mix(card_bg, accent, 0.60)
        link_color = _ensure_contrast(accent, _mix(window, card_bg, 0.5), 4.5)
        link_hover = _mix(link_color, window_text, 0.25)
        link_pressed = _mix(link_color, window_text, 0.42)
        danger_text = _ensure_contrast(red, _mix(window, card_bg, 0.5), 4.5)

    header_bg = header_mid
    header_top = header_left

    # Extra visual tokens used by the fancier stylesheet.
    accent_soft_bg = _mix(base, accent, 0.12)
    accent_line = _mix(base, accent, 0.55)
    panel_bg = _mix(card_bg, window, 0.25)
    row_neutral = accent_2
    telemetry_bg = _mix(card_bg, window, 0.30)
    telemetry_border = _mix(telemetry_bg, accent, 0.45)
    theme_tile_bg = tile_bg
    theme_tile_checked_bg = _mix(tile_bg, accent, 0.24)
    empty_bg_top = panel_bg
    empty_bg_bottom = _mix(panel_bg, window, 0.35)
    input_bg = base
    decision_bg = _mix(card_bg, window, 0.15)
    pending_top = QColor(RED)
    pending_bottom = QColor(RED_DARK)
    pending_glow = _mix(red, white, 0.30)

    # Final contrast-checked text roles.  These run after preset extras so
    # overridden surfaces/accents cannot bypass the readability guarantees.
    card_surfaces = [window, base, card_bg, card_top, card_bottom]
    muted_surfaces = card_surfaces + [
        tile_bg,
        tile_hover,
        sidebar_top,
        sidebar_bottom,
        sidebar_bg,
        panel_bg,
        empty_bg_top,
        empty_bg_bottom,
        neutral_badge_bg,
        decision_bg,
        theme_tile_bg,
        theme_tile_checked_bg,
        accent_soft_bg,
    ]
    button_text = _ensure_contrast_multi(
        button_text_raw,
        [button, button_hover_bg, button_pressed_bg],
        4.5,
    )
    muted_text = _ensure_contrast_multi(muted_text, muted_surfaces, 4.5)
    disabled_text = _ensure_contrast_multi(
        disabled_text,
        [disabled_bg, window, base, card_bg, card_top, card_bottom],
        4.5,
    )
    danger_text = _ensure_contrast_multi(danger_text, card_surfaces, 4.5)
    link_surfaces = card_surfaces + [sidebar_top, sidebar_bottom]
    link_color = _ensure_contrast_multi(accent, link_surfaces, 4.5)
    link_hover = _ensure_contrast_multi(
        _mix(link_color, window_text, 0.25), link_surfaces, 4.5
    )
    link_pressed = _ensure_contrast_multi(
        _mix(link_color, window_text, 0.42), link_surfaces, 4.5
    )
    sidebar_green = _ensure_contrast_multi(
        green, [card_top, card_bottom, card_bg], 4.5
    )
    sidebar_amber = _ensure_contrast_multi(
        amber, [card_top, card_bottom, card_bg], 4.5
    )
    sidebar_danger = _ensure_contrast_multi(
        red, [card_top, card_bottom, card_bg], 4.5
    )
    brand_color = _ensure_contrast_multi(
        window_text, [header_left, header_mid, header_right], 4.5
    )
    brand_sub_color = _ensure_contrast_multi(
        accent, [header_left, header_mid, header_right], 4.5
    )
    accent_text = _ensure_contrast_multi(
        accent,
        card_surfaces
        + [
            tile_bg,
            tile_hover,
            sidebar_top,
            sidebar_bottom,
            telemetry_bg,
            theme_tile_bg,
            theme_tile_checked_bg,
            accent_soft_bg,
        ],
        4.5,
    )
    warning_text = _ensure_contrast(window_text, warning_bg, 4.5)
    toast_text = _ensure_contrast_multi(
        window_text, [toast_bg, card_bottom], 4.5
    )
    session_text = _ensure_contrast(window_text, session_bg, 4.5)

    mono = _mono_family()
    mono_font = mono.replace('"', "'")
    body_font_decl = f'font-family: "{mono_font}";' if spec.mono_body else ""
    sizes = _font_sizes(font)
    try:
        check_source = Path(__file__).with_name("check.png").as_posix()
    except Exception:
        check_source = ""
    check_ink = _check_ink_color([primary_bg, primary_hover])
    if _hex(check_ink) == "#ffffff":
        check_icon = check_source
    else:
        check_icon = _generated_check_icon_path(check_ink, check_source)
    check_icon = check_icon.replace("\\", "\\\\").replace('"', '\\"')

    mapping: Dict[str, str] = {
        "window": _hex(window),
        "window_text": _hex(window_text),
        "base": _hex(base),
        "text": _hex(text),
        "alternate": _hex(alternate),
        "button_bg": _hex(button),
        "button_text": _hex(button_text),
        "button_hover_bg": _hex(button_hover_bg),
        "button_pressed_bg": _hex(button_pressed_bg),
        "disabled_bg": _hex(disabled_bg),
        "disabled_text": _hex(disabled_text),
        "border": _hex(border),
        "border_subtle": _hex(border_subtle),
        "border_strong": _hex(border_strong),
        "highlight": _hex(highlight),
        "highlighted_text": _hex(highlighted_text),
        "selected_text": _hex(selected_text),
        "hover_bg": _hex(hover_bg),
        "pressed_bg": _hex(pressed_bg),
        "checked_bg": _hex(checked_bg),
        "checked_hover_bg": _hex(checked_hover_bg),
        "checked_border": _hex(checked_border),
        "page_pt": str(sizes["page_pt"]),
        "section_pt": str(sizes["section_pt"]),
        "banner_pt": str(sizes["banner_pt"]),
        "RED": RED,
        "RED_DARK": RED_DARK,
        "GREEN": GREEN,
        "AMBER": AMBER,
        "green_dark": _hex(green_dark),
        "amber_dark": _hex(amber_dark),
        "card_bg": _hex(card_bg),
        "card_hover_bg": _hex(card_hover_bg),
        "header_bg": _hex(header_bg),
        "sidebar_bg": _hex(sidebar_bg),
        "header_top": _hex(header_top),
        "tile_bg": _hex(tile_bg),
        "tile_hover": _hex(tile_hover),
        "sidebar_green": _hex(sidebar_green),
        "sidebar_amber": _hex(sidebar_amber),
        "sidebar_danger": _hex(sidebar_danger),
        "scrollbar": _hex(scrollbar),
        "scrollbar_hover": _hex(scrollbar_hover),
        "check_icon": check_icon,
        "check_ink": _hex(check_ink),
        "muted_text": _hex(muted_text),
        "danger_text": _hex(danger_text),
        "link_color": _hex(link_color),
        "link_hover": _hex(link_hover),
        "link_pressed": _hex(link_pressed),
        "primary_bg": _hex(primary_bg),
        "primary_text": _hex(primary_text),
        "primary_border": _hex(primary_border),
        "primary_hover": _hex(primary_hover),
        "primary_hover_border": _hex(primary_hover_border),
        "primary_pressed": _hex(primary_pressed),
        "primary_focus": _hex(primary_focus),
        "danger_hover": _hex(danger_hover),
        "off_pill_bg": _hex(off_pill_bg),
        "neutral_badge_bg": _hex(neutral_badge_bg),
        "info_bg": _hex(info_bg),
        "info_border": _hex(info_border),
        "warning_bg": _hex(warning_bg),
        "warning_text": _hex(warning_text),
        "toast_bg": _hex(toast_bg),
        "toast_text": _hex(toast_text),
        "toast_border": _hex(toast_border),
        "session_bg": _hex(session_bg),
        "session_border": _hex(session_border),
        "session_text": _hex(session_text),
        "tooltip_base": _hex(tooltip_base),
        "tooltip_text": _hex(tooltip_text),
        "pending_hover": _hex(pending_hover),
        "pending_pressed": _hex(pending_pressed),
        "pending_danger_hover": _hex(pending_danger_hover),
        "pending_danger_pressed": _hex(pending_danger_pressed),
        "pending_disabled_bg": _hex(pending_disabled_bg),
        "pending_disabled_text": _hex(pending_disabled_text),
        "pending_disabled_border": _hex(pending_disabled_border),
        # High-tech chrome tokens
        "accent": _hex(accent),
        "accent_text": _hex(accent_text),
        "accent_2": _hex(accent_2),
        "accent_soft_bg": _hex(accent_soft_bg),
        "accent_line": _hex(accent_line),
        "header_left": _hex(header_left),
        "header_mid": _hex(header_mid),
        "header_right": _hex(header_right),
        "header_rule_left": _hex(header_rule_left),
        "header_rule_right": _hex(header_rule_right),
        "sidebar_top": _hex(sidebar_top),
        "sidebar_bottom": _hex(sidebar_bottom),
        "card_top": _hex(card_top),
        "card_bottom": _hex(card_bottom),
        "card_border_hi": _hex(card_border_hi),
        "panel_bg": _hex(panel_bg),
        "telemetry_bg": _hex(telemetry_bg),
        "telemetry_border": _hex(telemetry_border),
        "brand_color": _hex(brand_color),
        "brand_sub_color": _hex(brand_sub_color),
        "theme_tile_bg": _hex(theme_tile_bg),
        "theme_tile_checked_bg": _hex(theme_tile_checked_bg),
        "empty_bg_top": _hex(empty_bg_top),
        "empty_bg_bottom": _hex(empty_bg_bottom),
        "input_bg": _hex(input_bg),
        "decision_bg": _hex(decision_bg),
        "pending_top": _hex(pending_top),
        "pending_bottom": _hex(pending_bottom),
        "pending_glow": _hex(pending_glow),
        "row_neutral": _hex(row_neutral),
        "mono_font": mono_font,
        "body_font_decl": body_font_decl,
    }
    return mapping


# ---------------------------------------------------------------------------
# Stylesheet template
# ---------------------------------------------------------------------------

_QSS_TEMPLATE = Template(
    r"""
/* Base surfaces */
QWidget {
    ${body_font_decl}
}
QMainWindow, QDialog {
    background-color: ${window};
    color: ${window_text};
}
#AppRoot {
    background: qradialgradient(cx:0.5, cy:0.0, radius:1.15, fx:0.5, fy:0.0,
        stop:0 ${card_top}, stop:0.40 ${window}, stop:1 ${window});
}
QLabel {
    background-color: transparent;
    color: ${window_text};
}
QToolTip {
    background-color: ${tooltip_base};
    color: ${tooltip_text};
    border: 1px solid ${border_strong};
    border-radius: 4px;
    padding: 4px 6px;
}

/* Header and sidebar */
#Header {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 ${header_left}, stop:0.55 ${header_mid}, stop:1 ${header_right});
    color: ${window_text};
    border-bottom: 1px solid ${border};
    padding: 0px;
}
#HeaderRule {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 ${header_rule_left}, stop:0.55 ${header_rule_right}, stop:1 ${header_right});
    border: none;
    min-height: 2px;
    max-height: 2px;
}
#Sidebar {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${sidebar_top}, stop:1 ${sidebar_bottom});
    color: ${window_text};
    border-right: 1px solid ${border};
    padding: 0px;
}
#NavButton {
    background-color: transparent;
    color: ${window_text};
    border: 1px solid transparent;
    border-radius: 7px;
    padding: 6px 10px;
    text-align: left;
    font-weight: normal;
}
#NavButton:hover {
    background-color: ${hover_bg};
    border-color: ${border_subtle};
}
#NavButton:pressed {
    background-color: ${pressed_bg};
}
#NavButton:checked {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 ${accent_soft_bg}, stop:1 ${checked_bg});
    border: 1px solid ${checked_border};
    border-left: 3px solid ${accent};
    color: ${window_text};
    font-weight: bold;
}
#NavButton:checked:hover {
    background-color: ${checked_hover_bg};
}
#NavButton:focus {
    border: 2px solid ${highlight};
}
#NavButton:disabled {
    background-color: ${disabled_bg};
    color: ${disabled_text};
    border-color: ${border};
}
#SidebarStatus {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${card_top}, stop:1 ${card_bottom});
    border: 1px solid ${border};
    border-top: 1px solid ${card_border_hi};
    border-radius: 9px;
}
#SidebarStatus QLabel {
    padding: 0px;
    border: none;
    background-color: transparent;
}
#SidebarStatus QLabel#MutedLabel {
    color: ${sidebar_green};
    font-size: 9pt;
    font-weight: bold;
}
#SidebarStatus QLabel#StatusPillWarn {
    background-color: transparent;
    border: none;
    border-radius: 0px;
    padding: 0px;
    color: ${sidebar_amber};
    font-size: 9pt;
    font-weight: bold;
}
#SidebarStatus QLabel#StatusPillOff, #SidebarStatus QLabel#DangerLabel {
    background-color: transparent;
    border: none;
    border-radius: 0px;
    padding: 0px;
    color: ${sidebar_danger};
    font-size: 9pt;
    font-weight: bold;
}
#SidebarDaemon {
    color: ${muted_text};
    font-size: 8pt;
}
#SidebarTelemetry {
    color: ${accent_text};
    font-size: 7.5pt;
    font-family: "${mono_font}";
    font-weight: bold;
}
#MenuButton {
    font-size: 14pt;
    font-weight: bold;
    padding: 2px 6px;
}
#MenuButton::menu-indicator {
    image: none;
    width: 0px;
}

/* Brand and telemetry */
#Brand {
    background-color: transparent;
    color: ${brand_color};
    font-size: ${section_pt}pt;
    font-weight: bold;
}
#BrandSub {
    background-color: transparent;
    color: ${brand_sub_color};
    font-size: 6.5pt;
    font-weight: bold;
    font-family: "${mono_font}";
}
#TelemetryLabel {
    background-color: ${telemetry_bg};
    color: ${accent_text};
    border: 1px solid ${telemetry_border};
    border-radius: 11px;
    padding: 3px 8px;
    font-family: "${mono_font}";
    font-size: 7.5pt;
    font-weight: bold;
}

/* Typography */
#PageTitle {
    background-color: transparent;
    color: ${window_text};
    font-size: ${page_pt}pt;
    font-weight: bold;
    padding: 0px 0 2px 0;
}
#SectionTitle {
    background-color: transparent;
    color: ${window_text};
    font-size: ${section_pt}pt;
    font-weight: bold;
    padding: 2px 0 2px 0;
}
#MutedLabel {
    background-color: transparent;
    color: ${muted_text};
}
#DangerLabel {
    background-color: transparent;
    color: ${danger_text};
    font-weight: bold;
}

/* Cards and panels */
#Card {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${card_top}, stop:1 ${card_bottom});
    color: ${text};
    border: 1px solid ${border};
    border-top: 1px solid ${card_border_hi};
    border-radius: 10px;
    padding: 10px;
}
#AppCard {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${card_top}, stop:1 ${card_bottom});
    color: ${text};
    border: 1px solid ${border};
    border-top: 1px solid ${card_border_hi};
    border-radius: 9px;
    padding: 2px 4px;
}
#AppCard:hover {
    background-color: ${card_hover_bg};
    border-color: ${accent};
}
#ServiceTile {
    background-color: ${tile_bg};
    border: 1px solid ${border};
    border-radius: 9px;
}
#ServiceTile:hover {
    background-color: ${tile_hover};
    border-color: ${accent_line};
}
#ServiceTile[checked="true"] {
    background-color: ${checked_bg};
    border: 1px solid ${checked_border};
}
#ServiceCheck {
    font-weight: bold;
    spacing: 8px;
}
#TileHint {
    color: ${muted_text};
    font-size: 8.5pt;
}
#EmptyStateCard {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${empty_bg_top}, stop:1 ${empty_bg_bottom});
    border: 1px dashed ${border_strong};
    border-radius: 12px;
}
#SegmentControl {
    background-color: ${base};
    border: 1px solid ${border_strong};
    border-radius: 13px;
}
#DecisionSummary {
    background-color: ${decision_bg};
    border: 1px solid ${border};
    border-left: 3px solid ${accent};
    border-radius: 10px;
}
#DecisionTitle {
    color: ${window_text};
    font-size: ${banner_pt}pt;
    font-weight: bold;
}
#DecisionDestination {
    color: ${window_text};
    font-size: ${section_pt}pt;
    font-weight: bold;
}
#InspectorDrawer {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${card_top}, stop:1 ${card_bottom});
    color: ${text};
    border-left: 1px solid ${border};
    border-top: 1px solid ${card_border_hi};
    padding: 14px;
}
#InfoBox {
    background-color: ${info_bg};
    color: ${window_text};
    border: 1px solid ${info_border};
    border-left: 3px solid ${accent};
    border-radius: 8px;
    padding: 7px 9px;
}
#WarningBox {
    background-color: ${warning_bg};
    color: ${warning_text};
    border: 1px solid ${AMBER};
    border-left: 4px solid ${AMBER};
    border-radius: 8px;
    padding: 7px 9px;
}
#Toast {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 ${toast_bg}, stop:1 ${card_bottom});
    color: ${toast_text};
    border: 1px solid ${toast_border};
    border-radius: 9px;
    padding: 7px 11px;
}
#Toast QLabel {
    color: ${toast_text};
}

/* Waiting prompt: normal colors. #PendingCard below is its red, urgent form. */
#PromptCard {
    background-color: ${decision_bg};
    color: ${window_text};
    border: 1px solid ${border_strong};
    border-left: 3px solid ${accent};
    border-radius: 10px;
}
#PromptCard QLabel {
    background-color: transparent;
}
#PromptCard #PendingTitle {
    color: ${window_text};
    font-size: ${section_pt}pt;
    font-weight: bold;
}
#PromptTimeBar {
    background-color: ${border};
    border: none;
    border-radius: 3px;
}
#PromptTimeBar::chunk {
    background-color: ${accent};
    border-radius: 3px;
}
#PendingCard #PromptTimeBar {
    background-color: ${RED_DARK};
}
#PendingCard #PromptTimeBar::chunk {
    background-color: #ffffff;
}
#EventRow {
    background-color: transparent;
    border: 1px solid transparent;
    border-bottom: 1px solid ${border_subtle};
    border-radius: 4px;
}

/* Urgent pending decisions: strong red with white text */
#PendingCard {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${pending_top}, stop:1 ${pending_bottom});
    color: #ffffff;
    border: 1px solid ${pending_glow};
    border-radius: 10px;
}
#PendingCard QLabel {
    color: #ffffff;
}
#PendingRow {
    background-color: ${RED};
    color: #ffffff;
    border: 1px solid ${RED_DARK};
    border-radius: 7px;
    padding: 8px 10px;
}
#PendingRow QLabel {
    color: #ffffff;
}
#PendingCard #MutedLabel, #PendingRow #MutedLabel,
#PendingCard #DangerLabel, #PendingRow #DangerLabel,
#PendingCard #SectionTitle, #PendingRow #SectionTitle {
    color: #ffffff;
}

/* Status pills and badges */
#StatusPillOn, #StatusPillOff, #StatusPillWarn {
    border-radius: 10px;
    padding: 2px 8px;
    font-weight: bold;
}
#StatusPillOn, QLabel#StatusPillOn {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${GREEN}, stop:1 ${green_dark});
    color: #ffffff;
    border: 1px solid ${green_dark};
}
#StatusPillOn QLabel {
    color: #ffffff;
}
#StatusPillOff, QLabel#StatusPillOff {
    background-color: ${off_pill_bg};
    color: ${window_text};
    border: 1px solid ${border_strong};
}
#StatusPillOff QLabel {
    color: ${window_text};
}
#StatusPillWarn, QLabel#StatusPillWarn {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${AMBER}, stop:1 ${amber_dark});
    color: #ffffff;
    border: 1px solid ${amber_dark};
}
#StatusPillWarn QLabel {
    color: #ffffff;
}
#BadgeAllowed, #BadgeBlocked, #BadgeWaiting, #BadgeNeutral {
    border-radius: 9px;
    padding: 1px 7px;
    font-weight: bold;
}
#BadgeAllowed, QLabel#BadgeAllowed {
    background-color: ${GREEN};
    color: #ffffff;
    border: 1px solid ${green_dark};
}
#BadgeBlocked, QLabel#BadgeBlocked {
    background-color: ${RED};
    color: #ffffff;
    border: 1px solid ${RED_DARK};
}
#BadgeWaiting, QLabel#BadgeWaiting {
    background-color: ${RED};
    color: #ffffff;
    border: 1px solid ${RED_DARK};
}
#BadgeNeutral, QLabel#BadgeNeutral {
    background-color: ${neutral_badge_bg};
    color: ${window_text};
    border: 1px solid ${border_strong};
}
#BadgeAllowed QLabel, #BadgeBlocked QLabel, #BadgeWaiting QLabel {
    color: #ffffff;
}
#BadgeNeutral QLabel {
    color: ${window_text};
}

/* Session / "While app is open" group (amber) */
#SessionGroup, #SessionCard, #WhileOpenGroup {
    background-color: ${session_bg};
    color: ${session_text};
    border: 1px solid ${session_border};
    border-left: 4px solid ${AMBER};
    border-radius: 8px;
    padding: 8px 10px;
}
#BadgeSession, #SessionBadge, #WhileOpenBadge, #SessionLabel,
QLabel[group="session"], QPushButton[group="session"], QToolButton[group="session"] {
    background-color: ${AMBER};
    color: #ffffff;
    border-radius: 9px;
    padding: 2px 8px;
    font-weight: bold;
}

/* Filter chips */
#FilterChip {
    background-color: ${base};
    color: ${text};
    border: 1px solid ${border_strong};
    border-radius: 12px;
    padding: 4px 10px;
}
#FilterChip:hover {
    background-color: ${hover_bg};
    border-color: ${accent};
}
#FilterChip:checked {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${checked_bg}, stop:1 ${accent_soft_bg});
    border: 1px solid ${checked_border};
    color: ${window_text};
    font-weight: normal;
}
#FilterChip:checked:hover {
    background-color: ${checked_hover_bg};
}
#FilterChip:focus {
    border: 2px solid ${highlight};
}
#FilterChip:disabled {
    background-color: ${disabled_bg};
    color: ${disabled_text};
    border-color: ${border};
}
#CompactChip {
    background-color: transparent;
    color: ${muted_text};
    border: 1px solid transparent;
    border-radius: 9px;
    padding: 2px 8px;
    font-weight: normal;
}
#CompactChip:hover {
    background-color: ${hover_bg};
    color: ${window_text};
}
#CompactChip:checked {
    background-color: ${checked_bg};
    border: 1px solid ${checked_border};
    color: ${window_text};
    font-weight: bold;
}
#CompactChip:checked:hover {
    background-color: ${checked_hover_bg};
}
#CompactChip:focus {
    border: 2px solid ${highlight};
}
#CompactChip:disabled {
    background-color: ${disabled_bg};
    color: ${disabled_text};
    border-color: ${border};
}

/* Buttons */
QPushButton {
    background-color: ${button_bg};
    color: ${button_text};
    border: 1px solid ${border_strong};
    border-radius: 6px;
    padding: 5px 10px;
}
QPushButton:hover {
    background-color: ${button_hover_bg};
    border-color: ${accent};
}
QPushButton:pressed {
    background-color: ${button_pressed_bg};
}
QPushButton:focus {
    border: 2px solid ${highlight};
}
QPushButton:disabled {
    background-color: ${disabled_bg};
    color: ${disabled_text};
    border: 1px solid ${border};
}
QPushButton#PrimaryButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${primary_bg}, stop:1 ${primary_hover});
    color: ${primary_text};
    border: 1px solid ${primary_border};
    border-radius: 6px;
    padding: 5px 11px;
    font-weight: bold;
}
QPushButton#PrimaryButton:hover {
    background-color: ${primary_hover};
    border-color: ${primary_hover_border};
}
QPushButton#PrimaryButton:pressed {
    background-color: ${primary_pressed};
}
QPushButton#PrimaryButton:focus {
    border: 2px solid ${primary_focus};
}
QPushButton#PrimaryButton:disabled {
    background-color: ${disabled_bg};
    color: ${disabled_text};
    border: 1px solid ${border};
}
QPushButton#SecondaryButton {
    background-color: ${button_bg};
    color: ${button_text};
    border: 1px solid ${border_strong};
    border-radius: 6px;
    padding: 5px 11px;
}
QPushButton#SecondaryButton:hover {
    background-color: ${button_hover_bg};
    border-color: ${accent};
}
QPushButton#DangerButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${RED}, stop:1 ${RED_DARK});
    color: #ffffff;
    border: 1px solid ${RED_DARK};
    border-radius: 6px;
    padding: 5px 11px;
    font-weight: bold;
}
QPushButton#DangerButton:hover {
    background-color: ${danger_hover};
    border-color: ${RED_DARK};
}
QPushButton#DangerButton:pressed {
    background-color: ${RED_DARK};
}
QPushButton#DangerButton:focus {
    border: 2px solid #ffffff;
}
QPushButton#DangerButton:disabled {
    background-color: ${disabled_bg};
    color: ${disabled_text};
    border: 1px solid ${border};
}
QPushButton#GhostButton {
    background-color: transparent;
    color: ${window_text};
    border: 1px solid ${border_strong};
    border-radius: 6px;
    padding: 5px 11px;
}
QPushButton#GhostButton:hover {
    background-color: ${hover_bg};
    border-color: ${accent};
}
QPushButton#GhostButton:pressed {
    background-color: ${pressed_bg};
}
QPushButton#GhostButton:focus {
    border: 2px solid ${highlight};
}
QPushButton#GhostButton:disabled {
    background-color: transparent;
    color: ${disabled_text};
    border: 1px solid ${border};
}
QPushButton#LinkButton {
    background-color: transparent;
    color: ${link_color};
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 3px 5px;
    text-align: left;
}
QPushButton#LinkButton:hover {
    background-color: ${hover_bg};
    color: ${link_hover};
}
QPushButton#LinkButton:pressed {
    color: ${link_pressed};
}
QPushButton#LinkButton:focus {
    border: 2px solid ${highlight};
}
QPushButton#LinkButton:disabled {
    background-color: transparent;
    color: ${disabled_text};
    border-color: transparent;
}

/* Theme picker tiles */
QPushButton#ThemeTile {
    background-color: ${theme_tile_bg};
    color: ${window_text};
    border: 1px solid ${border};
    border-radius: 10px;
    padding: 6px;
    text-align: left;
}
QPushButton#ThemeTile:hover {
    background-color: ${tile_hover};
    border-color: ${accent_line};
}
QPushButton#ThemeTile:checked {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 ${theme_tile_checked_bg}, stop:1 ${accent_soft_bg});
    border: 2px solid ${accent};
}
QPushButton#ThemeTile:focus {
    border: 2px solid ${highlight};
}
#ThemeName {
    background-color: transparent;
    color: ${window_text};
    font-weight: bold;
    font-size: ${banner_pt}pt;
}
#ThemeDesc {
    background-color: transparent;
    color: ${muted_text};
    font-size: 7.5pt;
}
#ThemeMeta {
    background-color: transparent;
    color: ${accent_text};
    font-size: 6.5pt;
    font-weight: bold;
    font-family: "${mono_font}";
}

/* Buttons placed on red pending surfaces stay legible */
#PendingCard QPushButton#PrimaryButton, #PendingRow QPushButton#PrimaryButton {
    background: #ffffff;
    color: ${RED_DARK};
    border: 1px solid #ffffff;
}
#PendingCard QPushButton#PrimaryButton:hover, #PendingRow QPushButton#PrimaryButton:hover {
    background-color: #ffe9e9;
    border-color: #ffffff;
}
#PendingCard QPushButton#PrimaryButton:pressed, #PendingRow QPushButton#PrimaryButton:pressed {
    background-color: #ffd3d3;
}
#PendingCard QPushButton#PrimaryButton:focus, #PendingRow QPushButton#PrimaryButton:focus {
    border: 2px solid ${highlight};
}
#PendingCard QPushButton#DangerButton, #PendingRow QPushButton#DangerButton {
    background: ${RED_DARK};
    color: #ffffff;
    border: 1px solid #ffffff;
}
#PendingCard QPushButton#DangerButton:hover, #PendingRow QPushButton#DangerButton:hover {
    background-color: ${pending_danger_hover};
    border-color: #ffffff;
}
#PendingCard QPushButton#DangerButton:pressed, #PendingRow QPushButton#DangerButton:pressed {
    background-color: ${pending_danger_pressed};
}
#PendingCard QPushButton#DangerButton:focus, #PendingRow QPushButton#DangerButton:focus {
    border: 2px solid ${highlight};
}
#PendingCard QPushButton#GhostButton, #PendingRow QPushButton#GhostButton {
    background-color: transparent;
    color: #ffffff;
    border: 1px solid #ffffff;
}
#PendingCard QPushButton#GhostButton:hover, #PendingRow QPushButton#GhostButton:hover {
    background-color: ${pending_hover};
    border-color: #ffffff;
}
#PendingCard QPushButton#GhostButton:pressed, #PendingRow QPushButton#GhostButton:pressed {
    background-color: ${pending_pressed};
}
#PendingCard QPushButton#GhostButton:focus, #PendingRow QPushButton#GhostButton:focus {
    border: 2px solid ${highlight};
}
#PendingCard QPushButton#LinkButton, #PendingRow QPushButton#LinkButton {
    color: #ffffff;
}
#PendingCard QPushButton#LinkButton:hover, #PendingRow QPushButton#LinkButton:hover {
    background-color: ${pending_hover};
    color: #ffffff;
}
#PendingCard QPushButton#PrimaryButton:disabled, #PendingRow QPushButton#PrimaryButton:disabled,
#PendingCard QPushButton#DangerButton:disabled, #PendingRow QPushButton#DangerButton:disabled,
#PendingCard QPushButton#GhostButton:disabled, #PendingRow QPushButton#GhostButton:disabled,
#PendingCard QPushButton#LinkButton:disabled, #PendingRow QPushButton#LinkButton:disabled {
    background-color: ${pending_disabled_bg};
    color: ${pending_disabled_text};
    border: 1px solid ${pending_disabled_border};
}

/* Inputs */
QLineEdit, QPlainTextEdit {
    background-color: ${input_bg};
    color: ${text};
    border: 1px solid ${border_strong};
    border-radius: 6px;
    padding: 4px 7px;
    selection-background-color: ${highlight};
    selection-color: ${selected_text};
}
QLineEdit:focus, QPlainTextEdit:focus {
    border: 2px solid ${highlight};
}
QLineEdit:disabled, QPlainTextEdit:disabled {
    background-color: ${disabled_bg};
    color: ${disabled_text};
    border: 1px solid ${border};
}
QLineEdit#SearchBox {
    background-color: ${base};
    color: ${text};
    border: 1px solid ${border_strong};
    border-radius: 13px;
    padding: 4px 10px;
    selection-background-color: ${highlight};
    selection-color: ${selected_text};
}
QLineEdit#SearchBox:hover {
    border-color: ${accent};
}
QLineEdit#SearchBox:focus {
    border: 2px solid ${highlight};
}
QLineEdit#SearchBox:disabled {
    background-color: ${disabled_bg};
    color: ${disabled_text};
    border: 1px solid ${border};
}

/* Check boxes and combo boxes */
QCheckBox {
    color: ${window_text};
    spacing: 8px;
}
QCheckBox:focus {
    color: ${accent_text};
}
QCheckBox:disabled {
    color: ${disabled_text};
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 5px;
    border: 1px solid ${border_strong};
    background-color: ${base};
}
QCheckBox::indicator:hover {
    border: 1px solid ${highlight};
}
QCheckBox::indicator:checked {
    background-color: ${primary_bg};
    border: 1px solid ${primary_bg};
    image: url("${check_icon}");
}
QCheckBox::indicator:checked:hover {
    background-color: ${primary_hover};
    border-color: ${primary_hover};
}
QCheckBox::indicator:disabled {
    background-color: ${disabled_bg};
    border: 1px solid ${border};
}
QComboBox {
    background-color: ${base};
    color: ${text};
    border: 1px solid ${border_strong};
    border-radius: 6px;
    padding: 4px 8px;
    selection-background-color: ${highlight};
    selection-color: ${selected_text};
}
QComboBox:hover {
    border-color: ${accent};
}
QComboBox:focus {
    border: 2px solid ${highlight};
}
QComboBox:disabled {
    background-color: ${disabled_bg};
    color: ${disabled_text};
    border: 1px solid ${border};
}
QComboBox QAbstractItemView {
    background-color: ${base};
    color: ${text};
    border: 1px solid ${border_strong};
    selection-background-color: ${highlight};
    selection-color: ${selected_text};
}

/* Tool buttons */
QToolButton {
    background-color: transparent;
    color: ${window_text};
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 4px 6px;
}
QToolButton:hover {
    background-color: ${hover_bg};
    border-color: ${border_subtle};
}
QToolButton:pressed {
    background-color: ${pressed_bg};
}
QToolButton:checked {
    background-color: ${checked_bg};
    border-color: ${checked_border};
    color: ${window_text};
}
QToolButton:focus {
    border: 2px solid ${highlight};
}
QToolButton:disabled {
    background-color: transparent;
    color: ${disabled_text};
}
#ExpandButton {
    background-color: transparent;
    color: ${window_text};
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 3px 6px;
}
#ExpandButton:hover {
    background-color: ${hover_bg};
}
#ExpandButton:pressed {
    background-color: ${pressed_bg};
}
#ExpandButton:focus {
    border: 2px solid ${highlight};
}
#ExpandButton:disabled {
    color: ${disabled_text};
}

/* Tables (Advanced mode) */
QTableWidget, QTableView {
    background-color: ${base};
    alternate-background-color: ${alternate};
    color: ${text};
    gridline-color: ${border};
    border: 1px solid ${border};
    selection-background-color: ${highlight};
    selection-color: ${selected_text};
}
QTableWidget::item, QTableView::item {
    color: ${text};
    padding: 4px 6px;
}
QTableWidget::item:selected, QTableView::item:selected {
    background-color: ${highlight};
    color: ${selected_text};
}
QHeaderView::section {
    background-color: ${card_bg};
    color: ${window_text};
    border: 1px solid ${border};
    padding: 4px 6px;
    font-weight: bold;
}
QTableCornerButton::section {
    background-color: ${card_bg};
    border: 1px solid ${border};
}
QAbstractScrollArea::corner {
    background-color: ${card_bg};
}

/* Lists */
QListWidget#ConnectionList, QListWidget#PermissionList {
    background-color: ${base};
    alternate-background-color: ${alternate};
    color: ${text};
    border: 1px solid ${border};
    border-radius: 8px;
    padding: 4px;
}
QListWidget#ConnectionList:focus, QListWidget#PermissionList:focus {
    border: 2px solid ${highlight};
}
QListWidget#ConnectionList::item, QListWidget#PermissionList::item {
    padding: 5px 8px;
    border-bottom: 1px solid ${border_subtle};
    border-radius: 5px;
}
QListWidget#ConnectionList::item:hover, QListWidget#PermissionList::item:hover {
    background-color: ${hover_bg};
}
QListWidget#ConnectionList::item:selected, QListWidget#PermissionList::item:selected {
    background-color: ${highlight};
    color: ${selected_text};
}
QListWidget#ConnectionList::item:disabled, QListWidget#PermissionList::item:disabled {
    color: ${disabled_text};
}

/* Menus */
QMenu {
    background-color: ${base};
    color: ${text};
    border: 1px solid ${border_strong};
    padding: 4px;
}
QMenu::item {
    padding: 5px 18px;
    border-radius: 4px;
}
QMenu::item:selected {
    background-color: ${highlight};
    color: ${selected_text};
}
QMenu::separator {
    height: 1px;
    background-color: ${border};
    margin: 4px 6px;
}

/* Scrolling containers stay on the palette window surface */
QScrollArea {
    background-color: transparent;
    border: none;
}
QScrollArea > QWidget > QWidget {
    background-color: transparent;
}
QStackedWidget {
    background-color: transparent;
}
QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 2px 2px 2px 0;
}
QScrollBar::handle:vertical {
    background: ${scrollbar};
    border-radius: 4px;
    min-height: 30px;
}
QScrollBar::handle:vertical:hover {
    background: ${scrollbar_hover};
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
    background: transparent;
}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: transparent;
}
QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    margin: 0 2px 2px 2px;
}
QScrollBar::handle:horizontal {
    background: ${scrollbar};
    border-radius: 4px;
    min-width: 30px;
}
QScrollBar::handle:horizontal:hover {
    background: ${scrollbar_hover};
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
    background: transparent;
}
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: transparent;
}

/* Additional object names used by Gatekeeper views */
#CardTitle, #RowTitle, #DrawerTitle {
    background-color: transparent;
    color: ${window_text};
    font-weight: bold;
}
#DrawerTitle {
    font-size: ${section_pt}pt;
}
#RowSubtitle {
    background-color: transparent;
    color: ${muted_text};
}
#EmptyState {
    background-color: transparent;
    color: ${window_text};
    font-weight: bold;
    padding: 2px;
}
#MissedBox {
    background-color: ${neutral_badge_bg};
    color: ${muted_text};
    border: 1px solid ${border};
    border-radius: 8px;
}
#ConnectionRow, #AppTreeHeader, #PermissionRow {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 ${card_top}, stop:1 ${card_bottom});
    border: 1px solid ${border};
    border-radius: 10px;
}
#ConnectionRow:hover, #AppTreeHeader:hover, #PermissionRow:hover {
    background-color: ${card_hover_bg};
    border-color: ${accent};
}
#AppTreeHeader #TreeChevron {
    color: ${muted_text};
    font-weight: bold;
}
#AppTreeChildren, #AppChildLabel {
    background-color: transparent;
    color: ${muted_text};
}
#TreeToggle {
    color: ${muted_text};
    border: none;
    background-color: transparent;
    font-weight: bold;
}
#TreeToggle:hover {
    color: ${text};
    background-color: ${hover_bg};
    border-radius: 4px;
}
#ConnectionRow[selected="true"] {
    background-color: ${checked_bg};
    border: 2px solid ${highlight};
}
/* Left status signal stripes on live rows */
#ConnectionRow[kind="allowed"] {
    border-left: 3px solid ${GREEN};
}
#ConnectionRow[kind="blocked"], #ConnectionRow[kind="waiting"] {
    border-left: 3px solid ${RED};
}
#ConnectionRow[kind="neutral"] {
    border-left: 3px solid ${row_neutral};
}
#PendingCard #PendingTitle {
    color: #ffffff;
    font-size: ${banner_pt}pt;
    font-weight: bold;
}
#PendingCard #PendingDestination {
    color: #ffffff;
}
#PendingCard #BadgeBlocked, #PendingCard #BadgeWaiting {
    background-color: ${RED_DARK};
    color: #ffffff;
    border: 1px solid #ffffff;
}
#PendingCard QPushButton#SecondaryButton, #PendingRow QPushButton#SecondaryButton {
    background: #ffffff;
    color: ${RED_DARK};
    border: 1px solid #ffffff;
}
#PendingCard QPushButton#SecondaryButton:hover, #PendingRow QPushButton#SecondaryButton:hover {
    background-color: #ffe9e9;
    border-color: #ffffff;
}
#PendingCard QPushButton#SecondaryButton:pressed, #PendingRow QPushButton#SecondaryButton:pressed {
    background-color: #ffd3d3;
}
#PendingCard QPushButton#SecondaryButton:focus, #PendingRow QPushButton#SecondaryButton:focus {
    border: 2px solid ${highlight};
}
#PendingCard QPushButton#SecondaryButton:disabled, #PendingRow QPushButton#SecondaryButton:disabled {
    background-color: ${pending_disabled_bg};
    color: ${pending_disabled_text};
    border: 1px solid ${pending_disabled_border};
}

/* Universal keyboard focus ring (accessibility) */
QPushButton:focus, QToolButton:focus, QCheckBox:focus, QComboBox:focus,
QLineEdit:focus, QListWidget:focus {
    border: 2px solid ${highlight};
}

/* Gatekeeper widget specifics */
#PermissionSentence {
    font-weight: bold;
}
#PermissionRow {
    background-color: transparent;
    border: 1px solid transparent;
    border-bottom: 1px solid ${border_subtle};
    border-radius: 4px;
}
#PermissionRow[revealed="true"] {
    border: 2px solid ${accent};
}
#PermissionRow:hover {
    background-color: ${hover_bg};
}
#InspectorDrawer QPushButton, #InspectorDrawer QPushButton#PrimaryButton,
#InspectorDrawer QPushButton#DangerButton, #InspectorDrawer QPushButton#GhostButton {
    padding: 7px 9px;
    min-width: 0;
}
#InspectorDrawer QComboBox {
    min-width: 0;
}
#RowSpeed {
    color: ${accent_text};
    font-weight: bold;
    font-family: "${mono_font}";
    font-size: 8.5pt;
}
#PendingCard #InfoBox, #PendingRow #InfoBox {
    background-color: transparent;
    color: #ffffff;
    border: 1px solid rgba(255, 255, 255, 0.75);
    border-left: 3px solid #ffffff;
}
#PendingCard QPushButton {
    padding: 6px 10px;
}
#PendingCard QToolButton {
    color: #ffffff;
    background-color: transparent;
    border: 1px solid transparent;
    padding: 3px 5px;
    font-weight: bold;
}
#PendingCard QToolButton:hover {
    background-color: ${pending_hover};
    border-radius: 4px;
}
#PendingCard QToolButton:focus {
    border: 2px solid ${highlight};
}
#PendingCard QComboBox {
    background-color: ${base};
    color: ${text};
    border: 1px solid ${border_strong};
    border-radius: 5px;
    padding: 4px 8px;
    min-width: 0;
}
#PendingCard QComboBox QAbstractItemView {
    background-color: ${base};
    color: ${text};
    selection-background-color: ${highlight};
    selection-color: ${selected_text};
}

/* Network / Netwatch-style live sockets page */
#NetworkStat {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${card_top}, stop:1 ${card_bottom});
    border: 1px solid ${border};
    border-top: 1px solid ${card_border_hi};
    border-radius: 8px;
}
#NetworkStatLabel {
    color: ${accent_text};
    font-family: "${mono_font}";
    font-size: 6.5pt;
    font-weight: bold;
}
#NetworkStatValue {
    color: ${window_text};
    font-family: "${mono_font}";
    font-size: 11pt;
    font-weight: bold;
}
#NetworkStatSub {
    color: ${muted_text};
    font-size: 7.5pt;
}
#NetworkSectionCard {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 ${card_top}, stop:1 ${card_bottom});
    border: 1px solid ${border};
    border-top: 1px solid ${card_border_hi};
    border-radius: 9px;
}
#NetworkSectionTitle {
    color: ${accent_text};
    font-family: "${mono_font}";
    font-size: ${section_pt}pt;
    font-weight: bold;
}
#NetworkSectionMeta {
    color: ${muted_text};
    font-family: "${mono_font}";
    font-size: 7.5pt;
}
#NetworkColHeader {
    color: ${muted_text};
    font-family: "${mono_font}";
    font-size: 6.5pt;
    font-weight: bold;
}
#NetworkRow {
    background-color: transparent;
    border: 1px solid transparent;
    border-bottom: 1px solid ${border_subtle};
    border-radius: 5px;
}
#NetworkRow:hover {
    background-color: ${card_hover_bg};
    border: 1px solid ${accent_line};
}
#NetworkRow[selected="true"] {
    background-color: ${checked_bg};
    border: 1px solid ${checked_border};
}
#NetworkProcess {
    color: ${window_text};
    font-weight: bold;
}
#NetworkPid {
    color: ${muted_text};
    font-family: "${mono_font}";
    font-size: 7pt;
}
#NetworkEndpoint {
    color: ${window_text};
    font-family: "${mono_font}";
    font-size: 8pt;
}
#NetworkService {
    color: ${accent_text};
    font-size: 8pt;
    font-weight: bold;
}
#NetworkOwner {
    color: ${muted_text};
    font-size: 8pt;
}
#NetworkState {
    color: ${window_text};
    font-family: "${mono_font}";
    font-size: 7.5pt;
}
"""
)


_FALLBACK_QSS = """
QMainWindow, QDialog { background-color: #eff0f1; color: #232627; }
#PendingCard, #PendingRow { background-color: #c62828; color: #ffffff; }
QPushButton:focus, QToolButton:focus, QCheckBox:focus, QComboBox:focus,
QLineEdit:focus, QListWidget:focus { border: 2px solid #3daee9; }
"""


def _chrome_from_mapping(theme_id: str, mapping: Dict[str, str]) -> Dict[str, Any]:
    spec = THEME_BY_ID[theme_id]
    dark = bool(spec.dark)
    if theme_id == THEME_AUTO:
        try:
            window = QColor(mapping["window"])
            dark = _relative_luminance(window) < 0.38
        except Exception:
            dark = False
    return {
        "id": theme_id,
        "name": spec.name,
        "dark": dark,
        "surface": mapping["card_bottom"],
        "window": mapping["window"],
        "base": mapping["base"],
        "text": mapping["window_text"],
        "muted": mapping["muted_text"],
        "accent": mapping["accent"],
        "accent_2": mapping["accent_2"],
        "icon": "#d7e3f4" if dark else "#2c3a4d",
        "icon_muted": mapping["muted_text"],
        "icon_active": mapping["accent"],
        "swatches": [mapping["accent"], mapping["accent_2"], mapping["card_bottom"]],
    }


def _build_stylesheet(app: Any, theme_id: str = THEME_AUTO) -> str:
    theme_id = normalize_theme(theme_id)
    mapping = _build_mapping(app, theme_id)
    global _LAST_MAPPING, _LAST_CHROME
    _LAST_MAPPING = dict(mapping)
    _LAST_CHROME = _chrome_from_mapping(theme_id, mapping)
    return _QSS_TEMPLATE.substitute(mapping)


def chrome(theme_id: Any = None) -> Dict[str, Any]:
    """Return chrome colors for custom-painted UI (icons, badges, previews)."""
    global _LAST_MAPPING, _LAST_CHROME
    if theme_id is None:
        target = _ACTIVE_THEME
    else:
        target = normalize_theme(theme_id)
    if target == _ACTIVE_THEME and _LAST_CHROME is not None and _LAST_MAPPING is not None:
        return dict(_LAST_CHROME)
    app = None
    try:
        from PyQt5.QtWidgets import QApplication

        app = QApplication.instance()
    except Exception:
        app = None
    try:
        mapping = _build_mapping(app, target)
        info = _chrome_from_mapping(target, mapping)
        if target == _ACTIVE_THEME:
            _LAST_MAPPING = mapping
            _LAST_CHROME = info
        return dict(info)
    except Exception:
        return {
            "id": target,
            "name": theme_name(target),
            "dark": bool(THEME_BY_ID[target].dark),
            "surface": "#1a2332",
            "window": "#0e1522",
            "base": "#131c2b",
            "text": "#e8f1fb",
            "muted": "#8fa5c2",
            "accent": "#22d3ee",
            "accent_2": "#7c5cff",
            "icon": "#d7e3f4",
            "icon_muted": "#8fa5c2",
            "icon_active": "#22d3ee",
            "swatches": ["#22d3ee", "#7c5cff", "#1a2332"],
        }


def is_dark(theme_id: Any = None) -> bool:
    return bool(chrome(theme_id).get("dark"))


def preview_pixmap(theme_id: Any, width: int = 104, height: int = 62) -> Any:
    """Render a small theme preview swatch (mini window mock-up)."""
    from PyQt5.QtCore import QRectF, Qt
    from PyQt5.QtGui import (
        QBrush,
        QGuiApplication,
        QLinearGradient,
        QPainter,
        QPainterPath,
        QPen,
        QPixmap,
    )

    if QGuiApplication.instance() is None:
        return None
    target = normalize_theme(theme_id)
    try:
        width = max(48, int(width))
        height = max(32, int(height))
    except Exception:
        width, height = 104, 62
    app = None
    try:
        from PyQt5.QtWidgets import QApplication

        app = QApplication.instance()
    except Exception:
        app = None
    key = (target, width, height, _palette_signature(app))
    cached = _PREVIEW_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        m = _build_mapping(app, target)
    except Exception:
        m = {}

    pm = QPixmap(width, height)
    pm.fill(Qt.transparent)
    painter = QPainter(pm)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        rect = QRectF(0.5, 0.5, width - 1.0, height - 1.0)
        radius = max(4.0, height * 0.12)
        clip = QPainterPath()
        clip.addRoundedRect(rect, radius, radius)
        painter.setClipPath(clip)
        painter.fillRect(rect, QColor(m.get("window", "#20242c")))

        # Header band
        header_h = height * 0.28
        header_rect = QRectF(0, 0, width, header_h)
        grad = QLinearGradient(0, 0, width, 0)
        grad.setColorAt(0.0, QColor(m.get("header_left", m.get("header_mid", "#20242c"))))
        grad.setColorAt(0.55, QColor(m.get("header_mid", "#20242c")))
        grad.setColorAt(1.0, QColor(m.get("header_right", "#20242c")))
        painter.fillRect(header_rect, QBrush(grad))
        # Header rule accent
        rule = QRectF(0, header_h - 1.5, width, 2.0)
        rgrad = QLinearGradient(0, 0, width, 0)
        rgrad.setColorAt(0.0, QColor(m.get("header_rule_left", m.get("accent", "#22d3ee"))))
        rgrad.setColorAt(0.55, QColor(m.get("header_rule_right", m.get("accent_2", "#7c5cff"))))
        rgrad.setColorAt(1.0, QColor(m.get("header_right", "#20242c")))
        painter.fillRect(rule, QBrush(rgrad))
        # Brand dot + title line
        accent = QColor(m.get("accent", "#22d3ee"))
        painter.setPen(Qt.NoPen)
        painter.setBrush(accent)
        painter.drawEllipse(QRectF(6, header_h * 0.30, 5, 5))
        painter.setBrush(QColor(m.get("brand_color", m.get("window_text", "#ffffff"))))
        painter.drawRoundedRect(QRectF(14, header_h * 0.33, width * 0.22, 3), 1.5, 1.5)
        # Little status pill in header
        pill = QRectF(width * 0.52, header_h * 0.22, width * 0.20, header_h * 0.44)
        painter.setBrush(QColor(m.get("GREEN", GREEN)))
        painter.drawRoundedRect(pill, pill.height() / 2, pill.height() / 2)

        # Sidebar
        side_w = width * 0.24
        side_rect = QRectF(0, header_h + 0.5, side_w, height - header_h)
        sgrad = QLinearGradient(0, side_rect.top(), 0, side_rect.bottom())
        sgrad.setColorAt(0.0, QColor(m.get("sidebar_top", m.get("sidebar_bg", "#181c24"))))
        sgrad.setColorAt(1.0, QColor(m.get("sidebar_bottom", m.get("sidebar_bg", "#181c24"))))
        painter.fillRect(side_rect, QBrush(sgrad))
        painter.setPen(QPen(QColor(m.get("border", "#333c4a")), 1.0))
        painter.drawLine(int(side_w), int(header_h), int(side_w), height)
        # Sidebar nav pills
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(m.get("accent_soft_bg", m.get("checked_bg", "#1d3445"))))
        painter.drawRoundedRect(QRectF(5, header_h + 5, side_w - 10, 5), 2, 2)
        painter.setBrush(QColor(m.get("border_strong", "#3a4658")))
        for i in range(2):
            painter.drawRoundedRect(QRectF(5, header_h + 14 + i * 7, side_w - 14, 3), 1.5, 1.5)

        # Content cards
        content_x = side_w + 6
        content_w = width - content_x - 6
        top_y = header_h + 6
        card_h = (height - top_y - 8) / 2.0 - 2
        for idx, (top_key, bottom_key) in enumerate(
            (("card_top", "card_bottom"), ("card_top", "card_bottom"))
        ):
            card = QRectF(content_x, top_y + idx * (card_h + 4), content_w, card_h)
            cg = QLinearGradient(0, card.top(), 0, card.bottom())
            cg.setColorAt(0.0, QColor(m.get(top_key, m.get("card_bg", "#1a2230"))))
            cg.setColorAt(1.0, QColor(m.get(bottom_key, m.get("card_bg", "#1a2230"))))
            painter.setPen(QPen(QColor(m.get("border", "#333c4a")), 0.8))
            painter.setBrush(QBrush(cg))
            painter.drawRoundedRect(card, 3, 3)
            # tiny content lines
            painter.setPen(Qt.NoPen)
            painter.setBrush(accent if idx == 0 else QColor(m.get("GREEN", GREEN)))
            dot = max(2.0, card_h * 0.25)
            painter.drawRoundedRect(
                QRectF(card.left() + 4, card.top() + card_h / 2 - dot / 2, dot, dot),
                dot * 0.3,
                dot * 0.3,
            )
            painter.setBrush(QColor(m.get("window_text", "#ffffff")))
            line_w = content_w * (0.42 if idx == 0 else 0.55)
            painter.drawRoundedRect(
                QRectF(card.left() + 4 + dot + 3, card.top() + card_h * 0.32, line_w, 2.2),
                1.1,
                1.1,
            )
            painter.setBrush(QColor(m.get("muted_text", "#8a96a8")))
            painter.drawRoundedRect(
                QRectF(card.left() + 4 + dot + 3, card.top() + card_h * 0.62, line_w * 0.68, 1.8),
                0.9,
                0.9,
            )
        # Pending red stripe at bottom
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(m.get("RED", RED)))
        painter.drawRoundedRect(
            QRectF(content_x, height - 7, content_w, 3.5), 1.5, 1.5
        )
        # Outer border
        painter.setClipping(False)
        painter.setPen(QPen(QColor(m.get("border_strong", "#44506a")), 1.0))
        painter.setBrush(Qt.NoBrush)
        painter.drawRoundedRect(rect, radius, radius)
    finally:
        painter.end()
    if len(_PREVIEW_CACHE) >= 64:
        _PREVIEW_CACHE.clear()
    _PREVIEW_CACHE[key] = pm
    return pm


_LARGE_TEXT_SCALE = 1.2
_COMFORTABLE_QSS = """
#AppCard, #ConnectionRow, #AppTreeHeader, #PermissionRow, #NetworkRow, #EventRow {
    padding-top: 5px;
    padding-bottom: 5px;
}
"""
_comfortable = False
_text_scale = 1.0


def set_sizes(density: Any = "compact", text_size: Any = "normal") -> None:
    """Choose spacing and text size; takes effect at the next apply_theme()."""
    global _comfortable, _text_scale
    _comfortable = density == "comfortable"
    _text_scale = _LARGE_TEXT_SCALE if text_size == "large" else 1.0


def _restore_base_font(app: Any) -> None:
    """Undo our own enlargement so it is never applied twice."""
    base, enlarged = getattr(app, "_gatekeeper_fonts", (None, None))
    if base is not None and app.font() == enlarged:
        app.setFont(base)
    app._gatekeeper_fonts = (None, None)


def _enlarge_font(app: Any) -> None:
    base = QFont(app.font())
    if _text_scale == 1.0 or base.pointSizeF() <= 0:
        return
    enlarged = QFont(base)
    enlarged.setPointSizeF(base.pointSizeF() * _text_scale)
    app.setFont(enlarged)
    app._gatekeeper_fonts = (base, QFont(app.font()))


def _apply_sizes(qss: str) -> str:
    if _comfortable:
        qss += _COMFORTABLE_QSS
    if _text_scale != 1.0:
        qss = re.sub(
            r"(font-size:\s*)([0-9.]+)pt",
            lambda m: f"{m.group(1)}{float(m.group(2)) * _text_scale:.1f}pt",
            qss,
        )
    return qss


def apply_theme(app: Any, theme_id: Any = None) -> None:
    """Apply the Gatekeeper stylesheet to ``app``.

    ``theme_id`` may be a built-in theme id (see :data:`THEMES`).  When omitted
    the current active theme is re-applied (``auto`` by default), preserving
    palette-following behaviour.  Also hooks ``QApplication.paletteChanged``
    once so switching the desktop between light and dark schemes at runtime
    restyles the open windows while in ``auto`` mode.
    """
    if app is None:
        return
    if getattr(app, "_gatekeeper_applying_theme", False):
        return
    global _ACTIVE_THEME, _LAST_MAPPING, _LAST_CHROME
    target = _resolve_theme(theme_id)
    _ACTIVE_THEME = target
    clear_preview_cache()
    try:
        app._gatekeeper_applying_theme = True
        try:
            _restore_base_font(app)
            qss = _apply_sizes(_build_stylesheet(app, target))
            _enlarge_font(app)
        except Exception:
            LOG.warning(
                "theme stylesheet build failed for %s; using fallback stylesheet",
                target,
                exc_info=True,
            )
            _LAST_MAPPING = None
            _LAST_CHROME = None
            qss = _FALLBACK_QSS
        try:
            app.setStyleSheet(qss)
        except Exception:
            LOG.warning(
                "theme stylesheet apply failed for %s; using fallback stylesheet",
                target,
                exc_info=True,
            )
            try:
                app.setStyleSheet(_FALLBACK_QSS)
            except Exception:
                pass
        if not getattr(app, "_gatekeeper_palette_hooked", False):
            try:
                app.paletteChanged.connect(lambda _palette: apply_theme(app))
                app._gatekeeper_palette_hooked = True
            except Exception:
                pass
    finally:
        try:
            app._gatekeeper_applying_theme = False
        except Exception:
            pass
