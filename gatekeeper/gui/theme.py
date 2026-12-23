"""Palette-aware Qt stylesheet for Gatekeeper.

``apply_theme(app)`` builds a polished stylesheet from the application's
current QPalette and QFont, so it follows KDE light/dark schemes automatically
instead of hardcoding a theme.  Only the safety-alert colors (pending red and
warning/session amber) are fixed for unmistakable contrast.

The stylesheet targets the object names and dynamic states used by the GUI:
#Header, #Sidebar, #NavButton, #PageTitle, #SectionTitle, #Card, #AppCard,
#PendingBanner, #PendingCard, #PendingRow, #InspectorDrawer, #Toast,
#StatusPillOn/Off/Warn, #BadgeAllowed/Blocked/Waiting/Neutral, #MutedLabel,
#DangerLabel, #FilterChip, #ExpandButton, #InfoBox, #WarningBox,
QPushButton#PrimaryButton/#DangerButton/#GhostButton/#LinkButton,
QLineEdit#SearchBox, QListWidget#ConnectionList/#PermissionList, plus
QPushButton/QToolButton/QCheckBox/QComboBox.
"""

from __future__ import annotations

from pathlib import Path
from string import Template
from typing import Any, Dict

from PyQt5.QtGui import QColor, QPalette

__all__ = ["RED", "RED_DARK", "GREEN", "AMBER", "apply_theme"]

RED = "#c62828"
RED_DARK = "#8e0000"
GREEN = "#2e7d32"
AMBER = "#8d6e00"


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
    fg = QColor(fg)
    bg = QColor(bg)
    if _contrast(fg, bg) >= ratio:
        return fg
    white = QColor("#ffffff")
    black = QColor("#111111")
    target = white if _contrast(white, bg) >= _contrast(black, bg) else black
    best = QColor(fg)
    for step in range(1, 21):
        candidate = _mix(fg, target, step / 20.0)
        best = candidate
        if _contrast(candidate, bg) >= ratio:
            return candidate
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
        "page_pt": base_int + 5,
        "section_pt": base_int + 2,
        "banner_pt": base_int + 1,
    }


def _hex(color: QColor) -> str:
    color = QColor(color)
    return color.name(QColor.HexRgb)


# ---------------------------------------------------------------------------
# Stylesheet template
# ---------------------------------------------------------------------------

_QSS_TEMPLATE = Template(
    """
/* Base surfaces */
QMainWindow, QDialog {
    background-color: ${window};
    color: ${window_text};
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
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 ${header_top}, stop:1 ${header_bg});
    color: ${window_text};
    border-bottom: 1px solid ${border};
    padding: 0px;
}
#Sidebar {
    background-color: ${sidebar_bg};
    color: ${window_text};
    border-right: 1px solid ${border};
    padding: 0px;
}
#NavButton {
    background-color: transparent;
    color: ${window_text};
    border: 1px solid transparent;
    border-radius: 8px;
    padding: 9px 12px;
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
    background-color: ${checked_bg};
    border: 1px solid ${checked_border};
    border-left: 3px solid ${highlight};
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
    background-color: ${tile_bg};
    border: 1px solid ${border};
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
#MenuButton {
    font-size: 14pt;
    font-weight: bold;
    padding: 2px 6px;
}
#MenuButton::menu-indicator {
    image: none;
    width: 0px;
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
    background-color: ${card_bg};
    color: ${text};
    border: 1px solid ${border};
    border-radius: 12px;
    padding: 12px;
}
#AppCard {
    background-color: ${card_bg};
    color: ${text};
    border: 1px solid ${border};
    border-radius: 10px;
    padding: 3px 5px;
}
#AppCard:hover {
    background-color: ${card_hover_bg};
    border-color: ${highlight};
}
#ServiceTile {
    background-color: ${tile_bg};
    border: 1px solid ${border};
    border-radius: 9px;
}
#ServiceTile:hover {
    background-color: ${tile_hover};
    border-color: ${border_strong};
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
    background-color: ${tile_bg};
    border: 1px dashed ${border_strong};
    border-radius: 12px;
}
#SegmentControl {
    background-color: ${base};
    border: 1px solid ${border_strong};
    border-radius: 13px;
}
#DecisionSummary {
    background-color: ${tile_bg};
    border: 1px solid ${border};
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
    background-color: ${card_bg};
    color: ${text};
    border-left: 1px solid ${border};
    padding: 14px;
}
#InfoBox {
    background-color: ${info_bg};
    color: ${window_text};
    border: 1px solid ${info_border};
    border-radius: 8px;
    padding: 10px 12px;
}
#WarningBox {
    background-color: ${warning_bg};
    color: ${warning_text};
    border: 1px solid ${AMBER};
    border-left: 4px solid ${AMBER};
    border-radius: 8px;
    padding: 10px 12px;
}
#Toast {
    background-color: ${toast_bg};
    color: ${toast_text};
    border: 1px solid ${toast_border};
    border-radius: 10px;
    padding: 10px 14px;
}
#Toast QLabel {
    color: ${toast_text};
}

/* Pending decisions: always strong red with white text */
#PendingBanner {
    background-color: ${RED};
    color: #ffffff;
    border: 1px solid ${RED_DARK};
    border-radius: 8px;
    padding: 10px 14px;
    font-size: ${banner_pt}pt;
    font-weight: bold;
}
#PendingBanner QLabel {
    color: #ffffff;
    font-weight: bold;
}
#PendingCard {
    background-color: ${RED};
    color: #ffffff;
    border: 2px solid ${RED_DARK};
    border-radius: 10px;
    padding: 14px;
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
#PendingBanner #MutedLabel, #PendingCard #MutedLabel, #PendingRow #MutedLabel,
#PendingBanner #DangerLabel, #PendingCard #DangerLabel, #PendingRow #DangerLabel,
#PendingBanner #SectionTitle, #PendingCard #SectionTitle, #PendingRow #SectionTitle {
    color: #ffffff;
}

/* Status pills and badges */
#StatusPillOn, #StatusPillOff, #StatusPillWarn {
    border-radius: 10px;
    padding: 3px 10px;
    font-weight: bold;
}
#StatusPillOn, QLabel#StatusPillOn {
    background-color: ${GREEN};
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
    background-color: ${AMBER};
    color: #ffffff;
    border: 1px solid ${amber_dark};
}
#StatusPillWarn QLabel {
    color: #ffffff;
}
#BadgeAllowed, #BadgeBlocked, #BadgeWaiting, #BadgeNeutral {
    border-radius: 9px;
    padding: 2px 8px;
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
    border-radius: 13px;
    padding: 5px 12px;
}
#FilterChip:hover {
    background-color: ${hover_bg};
    border-color: ${highlight};
}
#FilterChip:checked {
    background-color: ${checked_bg};
    border: 1px solid ${checked_border};
    color: ${window_text};
    font-weight: bold;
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
    border-radius: 10px;
    padding: 3px 9px;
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
    font-weight: normal;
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
    padding: 6px 12px;
}
QPushButton:hover {
    background-color: ${button_hover_bg};
    border-color: ${highlight};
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
    background-color: ${primary_bg};
    color: ${primary_text};
    border: 1px solid ${primary_border};
    border-radius: 6px;
    padding: 7px 14px;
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
QPushButton#DangerButton {
    background-color: ${RED};
    color: #ffffff;
    border: 1px solid ${RED_DARK};
    border-radius: 6px;
    padding: 7px 14px;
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
    padding: 7px 14px;
}
QPushButton#GhostButton:hover {
    background-color: ${hover_bg};
    border-color: ${highlight};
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
    padding: 4px 6px;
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

/* Buttons placed on red pending surfaces stay legible */
#PendingBanner QPushButton#PrimaryButton, #PendingCard QPushButton#PrimaryButton, #PendingRow QPushButton#PrimaryButton {
    background-color: #ffffff;
    color: ${RED_DARK};
    border: 1px solid #ffffff;
}
#PendingBanner QPushButton#PrimaryButton:hover, #PendingCard QPushButton#PrimaryButton:hover, #PendingRow QPushButton#PrimaryButton:hover {
    background-color: #ffe9e9;
    border-color: #ffffff;
}
#PendingBanner QPushButton#PrimaryButton:pressed, #PendingCard QPushButton#PrimaryButton:pressed, #PendingRow QPushButton#PrimaryButton:pressed {
    background-color: #ffd3d3;
}
#PendingBanner QPushButton#PrimaryButton:focus, #PendingCard QPushButton#PrimaryButton:focus, #PendingRow QPushButton#PrimaryButton:focus {
    border: 2px solid ${highlight};
}
#PendingBanner QPushButton#DangerButton, #PendingCard QPushButton#DangerButton, #PendingRow QPushButton#DangerButton {
    background-color: ${RED_DARK};
    color: #ffffff;
    border: 1px solid #ffffff;
}
#PendingBanner QPushButton#DangerButton:hover, #PendingCard QPushButton#DangerButton:hover, #PendingRow QPushButton#DangerButton:hover {
    background-color: ${pending_danger_hover};
    border-color: #ffffff;
}
#PendingBanner QPushButton#DangerButton:pressed, #PendingCard QPushButton#DangerButton:pressed, #PendingRow QPushButton#DangerButton:pressed {
    background-color: ${pending_danger_pressed};
}
#PendingBanner QPushButton#DangerButton:focus, #PendingCard QPushButton#DangerButton:focus, #PendingRow QPushButton#DangerButton:focus {
    border: 2px solid ${highlight};
}
#PendingBanner QPushButton#GhostButton, #PendingCard QPushButton#GhostButton, #PendingRow QPushButton#GhostButton {
    background-color: transparent;
    color: #ffffff;
    border: 1px solid #ffffff;
}
#PendingBanner QPushButton#GhostButton:hover, #PendingCard QPushButton#GhostButton:hover, #PendingRow QPushButton#GhostButton:hover {
    background-color: ${pending_hover};
    border-color: #ffffff;
}
#PendingBanner QPushButton#GhostButton:pressed, #PendingCard QPushButton#GhostButton:pressed, #PendingRow QPushButton#GhostButton:pressed {
    background-color: ${pending_pressed};
}
#PendingBanner QPushButton#GhostButton:focus, #PendingCard QPushButton#GhostButton:focus, #PendingRow QPushButton#GhostButton:focus {
    border: 2px solid ${highlight};
}
#PendingBanner QPushButton#LinkButton, #PendingCard QPushButton#LinkButton, #PendingRow QPushButton#LinkButton {
    color: #ffffff;
}
#PendingBanner QPushButton#LinkButton:hover, #PendingCard QPushButton#LinkButton:hover, #PendingRow QPushButton#LinkButton:hover {
    background-color: ${pending_hover};
    color: #ffffff;
}
#PendingBanner QPushButton#PrimaryButton:disabled, #PendingCard QPushButton#PrimaryButton:disabled, #PendingRow QPushButton#PrimaryButton:disabled,
#PendingBanner QPushButton#DangerButton:disabled, #PendingCard QPushButton#DangerButton:disabled, #PendingRow QPushButton#DangerButton:disabled,
#PendingBanner QPushButton#GhostButton:disabled, #PendingCard QPushButton#GhostButton:disabled, #PendingRow QPushButton#GhostButton:disabled,
#PendingBanner QPushButton#LinkButton:disabled, #PendingCard QPushButton#LinkButton:disabled, #PendingRow QPushButton#LinkButton:disabled {
    background-color: ${pending_disabled_bg};
    color: ${pending_disabled_text};
    border: 1px solid ${pending_disabled_border};
}

/* Inputs */
QLineEdit, QPlainTextEdit {
    background-color: ${base};
    color: ${text};
    border: 1px solid ${border_strong};
    border-radius: 6px;
    padding: 5px 8px;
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
    border-radius: 14px;
    padding: 6px 12px;
    selection-background-color: ${highlight};
    selection-color: ${selected_text};
}
QLineEdit#SearchBox:hover {
    border-color: ${highlight};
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
    color: ${highlight};
}
QCheckBox:disabled {
    color: ${disabled_text};
}
QCheckBox::indicator {
    width: 18px;
    height: 18px;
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
    image: url(${check_icon});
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
    padding: 5px 10px;
    selection-background-color: ${highlight};
    selection-color: ${selected_text};
}
QComboBox:hover {
    border-color: ${highlight};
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
    padding: 5px 8px;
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
    padding: 8px 10px;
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
#Brand {
    background-color: transparent;
    color: ${window_text};
    font-size: ${section_pt}pt;
    font-weight: bold;
}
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
    background-color: ${card_bg};
    border: 1px solid ${border};
    border-radius: 10px;
}
#ConnectionRow:hover, #AppTreeHeader:hover, #PermissionRow:hover {
    background-color: ${card_hover_bg};
    border-color: ${highlight};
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
#PendingBanner #PendingBannerTitle {
    color: #ffffff;
    font-size: ${banner_pt}pt;
    font-weight: bold;
}
#PendingBanner #PendingBannerSubtitle {
    color: #ffffff;
    font-weight: normal;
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
#PendingBanner QPushButton#SecondaryButton, #PendingCard QPushButton#SecondaryButton, #PendingRow QPushButton#SecondaryButton {
    background-color: #ffffff;
    color: ${RED_DARK};
    border: 1px solid #ffffff;
}
#PendingBanner QPushButton#SecondaryButton:hover, #PendingCard QPushButton#SecondaryButton:hover, #PendingRow QPushButton#SecondaryButton:hover {
    background-color: #ffe9e9;
    border-color: #ffffff;
}
#PendingBanner QPushButton#SecondaryButton:pressed, #PendingCard QPushButton#SecondaryButton:pressed, #PendingRow QPushButton#SecondaryButton:pressed {
    background-color: #ffd3d3;
}
#PendingBanner QPushButton#SecondaryButton:focus, #PendingCard QPushButton#SecondaryButton:focus, #PendingRow QPushButton#SecondaryButton:focus {
    border: 2px solid ${highlight};
}
#PendingBanner QPushButton#SecondaryButton:disabled, #PendingCard QPushButton#SecondaryButton:disabled, #PendingRow QPushButton#SecondaryButton:disabled {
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
    border-bottom: 1px solid ${border_subtle};
    border-radius: 4px;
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
    color: ${text};
    font-weight: bold;
}
#PendingBanner #InfoBox, #PendingCard #InfoBox, #PendingRow #InfoBox {
    background-color: transparent;
    color: #ffffff;
    border: 1px solid rgba(255, 255, 255, 0.75);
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
"""
)


def _build_stylesheet(app: Any) -> str:
    try:
        palette = app.palette()
    except Exception:
        palette = None
    try:
        font = app.font()
    except Exception:
        font = None

    # Palette-driven base colors.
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

    white = QColor("#ffffff")
    black = QColor("#000000")
    red = QColor(RED)
    red_dark = QColor(RED_DARK)
    green = QColor(GREEN)
    amber = QColor(AMBER)

    # Readable text roles.
    button_text = _ensure_contrast(button_text_raw, button, 4.5)
    selected_text = _ensure_contrast(highlighted_text, highlight, 3.0)
    muted_text = _ensure_contrast(_mix(window_text, window, 0.40), window, 3.5)
    disabled_text = _ensure_contrast(_mix(window_text, window, 0.58), window, 2.8)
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
    primary_hover = _hover_shift(primary_bg, 0.12)
    primary_hover_border = _mix(primary_hover, black, 0.22)
    primary_pressed = _pressed_shift(primary_bg, 0.16)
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

    sizes = _font_sizes(font)
    try:
        check_icon = Path(__file__).with_name("check.png").as_posix()
    except Exception:
        check_icon = ""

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
    }
    return _QSS_TEMPLATE.substitute(mapping)


_FALLBACK_QSS = """
QMainWindow, QDialog { background-color: #eff0f1; color: #232627; }
#PendingBanner, #PendingCard, #PendingRow { background-color: #c62828; color: #ffffff; }
QPushButton:focus, QToolButton:focus, QCheckBox:focus, QComboBox:focus,
QLineEdit:focus, QListWidget:focus { border: 2px solid #3daee9; }
"""


def apply_theme(app: Any) -> None:
    """Apply the palette-aware Gatekeeper stylesheet to ``app``.

    Also hooks ``QApplication.paletteChanged`` once so switching the desktop
    between light and dark schemes at runtime restyles the open windows.
    """
    if app is None:
        return
    if getattr(app, "_gatekeeper_applying_theme", False):
        return
    try:
        app._gatekeeper_applying_theme = True
        try:
            qss = _build_stylesheet(app)
        except Exception:
            qss = _FALLBACK_QSS
        try:
            app.setStyleSheet(qss)
        except Exception:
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
