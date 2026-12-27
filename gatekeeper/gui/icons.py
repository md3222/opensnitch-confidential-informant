"""Crisp, self-contained QPainter-drawn icons for Gatekeeper.

No external image assets or SVG support are required.  Every drawing helper
returns a valid (non-null) QPixmap/QIcon when a QGuiApplication exists, and
degrades to an empty/null object instead of crashing when called headlessly
without a GUI application.

The tray/shield icon uses a strong red circle with a bold white exclamation
mark whenever decisions are pending, so it stays unmistakable even at the
16-24 px tray sizes.
"""

from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path
from typing import Optional, Union

from PyQt5.QtCore import QPointF, QRectF, Qt
from PyQt5.QtGui import (
    QBrush,
    QColor,
    QFont,
    QFontMetricsF,
    QGuiApplication,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QTransform,
)

__all__ = [
    "RED",
    "RED_DARK",
    "GREEN",
    "AMBER",
    "tray_icon",
    "exclamation_pixmap",
    "status_dot_pixmap",
    "status_icon",
    "shield_pixmap",
    "app_letter_icon",
    "notification_icon_path",
    "nav_icon",
    "search_icon",
]

RED = "#c62828"
RED_DARK = "#8e0000"
GREEN = "#2e7d32"
AMBER = "#8d6e00"

_TRAY_SIZES = (16, 22, 24, 32, 48, 64)
_NOTIFY_LOCK = threading.Lock()

_COLOR_ALIASES = {
    "red": RED,
    "danger": RED,
    "blocked": RED,
    "block": RED,
    "pending": RED,
    "waiting": RED,
    "alert": RED,
    "green": GREEN,
    "allowed": GREEN,
    "allow": GREEN,
    "on": GREEN,
    "protected": GREEN,
    "success": GREEN,
    "amber": AMBER,
    "warning": AMBER,
    "warn": AMBER,
    "session": AMBER,
    "blue": "#1e88e5",
    "highlight": "#3daee9",
    "gray": "#757575",
    "grey": "#757575",
    "muted": "#9e9e9e",
    "neutral": "#757575",
    "off": "#757575",
    "disabled": "#9e9e9e",
}


def _has_gui_app() -> bool:
    """True only when a QGuiApplication (or QApplication) is alive."""
    try:
        app = QGuiApplication.instance()
        if app is None:
            return False
        try:
            return isinstance(app, QGuiApplication)
        except Exception:
            return True
    except Exception:
        return False


def _blank_pixmap(size: int) -> QPixmap:
    """Create a transparent square pixmap (caller guarantees GUI app)."""
    size = max(1, int(size))
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    return pm


def _clamp(value: float, low: float = 0.0, high: float = 255.0) -> int:
    return int(max(low, min(high, round(value))))


def _relative_luminance(color: QColor) -> float:
    def channel(v: int) -> float:
        c = v / 255.0
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return (
        0.2126 * channel(color.red())
        + 0.7152 * channel(color.green())
        + 0.0722 * channel(color.blue())
    )


def _contrast_ratio(a: QColor, b: QColor) -> float:
    la = _relative_luminance(a)
    lb = _relative_luminance(b)
    hi, lo = (la, lb) if la >= lb else (lb, la)
    return (hi + 0.05) / (lo + 0.05)


def _best_text_color(background: QColor) -> QColor:
    white = QColor("#ffffff")
    dark = QColor("#111111")
    if _contrast_ratio(white, background) >= _contrast_ratio(dark, background):
        return white
    return dark


def _bold_font(pixel_size: float) -> QFont:
    font = QFont("Sans Serif")
    font.setBold(True)
    font.setPixelSize(max(1, int(round(pixel_size))))
    try:
        font.setStyleStrategy(QFont.PreferAntialias)
    except Exception:
        pass
    return font


def _draw_centered_text(
    painter: QPainter,
    center_x: float,
    center_y: float,
    text: str,
    font: QFont,
    color: QColor,
) -> None:
    """Draw text with its ink bounding box optically centered on a point."""
    if not text:
        return
    painter.save()
    try:
        painter.setFont(font)
        painter.setPen(QPen(color))
        metrics = QFontMetricsF(font)
        bounds = metrics.boundingRect(text)
        baseline_x = center_x - (bounds.left() + bounds.width() / 2.0)
        baseline_y = center_y - (bounds.top() + bounds.height() / 2.0)
        painter.drawText(QPointF(baseline_x, baseline_y), text)
    finally:
        painter.restore()


def _resolve_color(color: Union[str, QColor, None], fallback: str) -> QColor:
    if isinstance(color, QColor):
        qc = QColor(color)
        if qc.isValid():
            return qc
        return QColor(fallback)
    key = str(color or "").strip().lower()
    mapped = _COLOR_ALIASES.get(key, key)
    qc = QColor(mapped)
    if not qc.isValid():
        qc = QColor(fallback)
    return qc


def _shield_path(size: float) -> QPainterPath:
    """Classic shield outline scaled to a square pixmap."""
    w = float(size)

    def pt(x: float, y: float) -> QPointF:
        return QPointF(x * w, y * w)

    path = QPainterPath()
    path.moveTo(pt(0.50, 0.06))
    path.lineTo(pt(0.88, 0.18))
    path.lineTo(pt(0.88, 0.50))
    path.cubicTo(pt(0.88, 0.72), pt(0.72, 0.88), pt(0.50, 0.95))
    path.cubicTo(pt(0.28, 0.88), pt(0.12, 0.72), pt(0.12, 0.50))
    path.lineTo(pt(0.12, 0.18))
    path.closeSubpath()
    return path


def shield_pixmap(state: str = "protected", size: int = 48) -> Optional[QPixmap]:
    """Draw a shield icon.

    ``state`` is one of ``"protected"`` (blue/green), ``"off"`` (gray), or
    ``"waiting"`` (amber/red).  Unknown values default to protected.
    Returns None when no QGuiApplication exists.
    """
    if not _has_gui_app():
        return None
    try:
        size = max(8, int(size or 48))
    except Exception:
        size = 48

    key = str(state or "protected").strip().lower()
    if key in ("off", "disabled", "inactive", "unprotected", "false", "0", "no"):
        mode = "off"
    elif key in ("waiting", "pending", "warn", "warning", "alert"):
        mode = "waiting"
    else:
        mode = "protected"

    pm = _blank_pixmap(size)
    painter = QPainter(pm)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setRenderHint(QPainter.TextAntialiasing, True)

        gradient = QLinearGradient(0.0, 0.0, float(size), float(size))
        if mode == "protected":
            gradient.setColorAt(0.0, QColor("#17365c"))
            gradient.setColorAt(0.52, QColor("#0f4c6e"))
            gradient.setColorAt(1.0, QColor("#0d6354"))
        elif mode == "waiting":
            gradient.setColorAt(0.0, QColor("#f9a825"))
            gradient.setColorAt(1.0, QColor("#c62828"))
        else:
            gradient.setColorAt(0.0, QColor("#9e9e9e"))
            gradient.setColorAt(1.0, QColor("#616161"))

        path = _shield_path(size)
        outline_width = max(1.0, size * 0.025)
        if mode == "protected":
            outline = QColor("#49e6ff")
            outline.setAlpha(225)
        elif mode == "waiting":
            outline = QColor("#ffd27a")
            outline.setAlpha(225)
        else:
            outline = QColor(255, 255, 255, 70)
        painter.setPen(QPen(outline, outline_width))
        painter.setBrush(QBrush(gradient))
        painter.drawPath(path)

        # Subtle inner bevel ring for a glassy, instrument-panel look.
        if size >= 16:
            inner = _shield_path(size)
            transform = QTransform()
            transform.translate(size * 0.50, size * 0.50)
            transform.scale(0.80, 0.80)
            transform.translate(-size * 0.50, -size * 0.50)
            inner = transform.map(inner)
            inner_pen = QPen(QColor(255, 255, 255, 36), max(0.7, size * 0.014))
            painter.setPen(inner_pen)
            painter.setBrush(Qt.NoBrush)
            painter.drawPath(inner)

        if mode == "protected":
            # Crisp white check mark with a soft shadow for clear "protection on".
            check = QPainterPath()
            check.moveTo(size * 0.29, size * 0.52)
            check.lineTo(size * 0.44, size * 0.67)
            check.lineTo(size * 0.72, size * 0.37)
            shadow_pen = QPen(
                QColor(0, 0, 0, 95),
                max(1.6, size * 0.105),
                Qt.SolidLine,
                Qt.RoundCap,
                Qt.RoundJoin,
            )
            painter.setPen(shadow_pen)
            painter.setBrush(Qt.NoBrush)
            painter.drawPath(check)
            check_pen = QPen(
                QColor("#f4fdff"),
                max(1.6, size * 0.095),
                Qt.SolidLine,
                Qt.RoundCap,
                Qt.RoundJoin,
            )
            painter.setPen(check_pen)
            painter.drawPath(check)
        elif mode == "off":
            # A simple white dash makes the gray "off" state recognizable.
            dash_pen = QPen(
                QColor(255, 255, 255, 205),
                max(1.4, size * 0.085),
                Qt.SolidLine,
                Qt.RoundCap,
            )
            painter.setPen(dash_pen)
            painter.drawLine(
                QPointF(size * 0.33, size * 0.53),
                QPointF(size * 0.67, size * 0.53),
            )
    finally:
        painter.end()
    return pm


def _draw_pending_overlay(painter: QPainter, size: float) -> None:
    """Paint the large red ! badge in the bottom-right corner."""
    if size <= 0:
        return
    diameter = size * 0.64
    margin = size * 0.02
    x = size - diameter - margin
    y = size - diameter - margin
    rect = QRectF(x, y, diameter, diameter)

    ring_width = max(0.9, size * 0.035)
    painter.save()
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setRenderHint(QPainter.TextAntialiasing, True)
        painter.setPen(QPen(QColor(255, 255, 255, 242), ring_width))
        painter.setBrush(QColor(RED))
        inset = ring_width / 2.0
        painter.drawEllipse(rect.adjusted(inset, inset, -inset, -inset))

        font = _bold_font(max(7.0, diameter * 0.86))
        _draw_centered_text(
            painter,
            x + diameter / 2.0,
            y + diameter / 2.0,
            "!",
            font,
            QColor("#ffffff"),
        )
    finally:
        painter.restore()


def tray_icon(pending_count: int = 0, protected: bool = True) -> QIcon:
    """Build a multi-size tray icon with an unmistakable pending overlay."""
    if not _has_gui_app():
        return QIcon()
    try:
        count = max(0, int(pending_count or 0))
    except Exception:
        count = 0

    icon = QIcon()
    state = "protected" if protected else "off"
    for size in _TRAY_SIZES:
        pixmap = shield_pixmap(state, size)
        if pixmap is None or pixmap.isNull():
            continue
        if count > 0:
            painter = QPainter(pixmap)
            try:
                _draw_pending_overlay(painter, float(size))
            finally:
                painter.end()
        icon.addPixmap(pixmap)
    return icon


def exclamation_pixmap(
    diameter: int = 28, count: Optional[int] = None
) -> Optional[QPixmap]:
    """Draw a red circle with a bold white ``!`` (or a count) for banners.

    Returns None when no QGuiApplication exists.
    """
    if not _has_gui_app():
        return None
    try:
        d = max(12, int(diameter or 28))
    except Exception:
        d = 28

    pm = _blank_pixmap(d)
    painter = QPainter(pm)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setRenderHint(QPainter.TextAntialiasing, True)

        margin = max(0.5, d * 0.03)
        rect = QRectF(margin, margin, d - 2.0 * margin, d - 2.0 * margin)
        painter.setPen(QPen(QColor(RED_DARK), max(1.0, d * 0.02)))
        painter.setBrush(QColor(RED))
        painter.drawEllipse(rect)

        text = "!" if count is None else str(count)
        if text == "!":
            pixel_size = d * 0.80
        else:
            digits = len(text)
            if digits <= 1:
                pixel_size = d * 0.60
            elif digits == 2:
                pixel_size = d * 0.48
            else:
                pixel_size = d * 0.36
        font = _bold_font(max(7.0, pixel_size))
        _draw_centered_text(
            painter,
            d / 2.0,
            d / 2.0,
            text,
            font,
            QColor("#ffffff"),
        )
    finally:
        painter.end()
    return pm


def status_dot_pixmap(color: str, size: int = 10) -> Optional[QPixmap]:
    """Draw a small antialiased status dot in the requested color.

    Returns None when no QGuiApplication exists.
    """
    if not _has_gui_app():
        return None
    try:
        s = max(4, int(size or 10))
    except Exception:
        s = 10

    qc = _resolve_color(color, "#757575")
    pm = _blank_pixmap(s)
    painter = QPainter(pm)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        inset = max(0.5, s * 0.06)
        painter.setPen(QPen(qc.darker(135), max(0.8, s * 0.06)))
        painter.setBrush(qc)
        painter.drawEllipse(
            QRectF(inset, inset, s - 2.0 * inset, s - 2.0 * inset)
        )
    finally:
        painter.end()
    return pm


def status_icon(color: str, size: int = 12) -> QIcon:
    """Return a QIcon wrapping :func:`status_dot_pixmap` at common sizes."""
    if not _has_gui_app():
        return QIcon()
    try:
        base = max(6, int(size or 12))
    except Exception:
        base = 12
    icon = QIcon()
    for s in sorted({base, 8, 10, 12, 16}):
        pm = status_dot_pixmap(color, s)
        if pm is not None and not pm.isNull():
            icon.addPixmap(pm)
    return icon


def _letter_base_color(letter: str) -> QColor:
    seed = sum(ord(ch) for ch in (letter or "?")) or 63
    hue = (seed * 47 + 197) % 360
    return QColor.fromHsv(hue, 168, 196)


def _render_letter_pixmap(letter: str, size: int, base: QColor) -> QPixmap:
    pm = _blank_pixmap(size)
    painter = QPainter(pm)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setRenderHint(QPainter.TextAntialiasing, True)

        margin = max(0.5, size * 0.025)
        rect = QRectF(margin, margin, size - 2.0 * margin, size - 2.0 * margin)
        radius = size * 0.22
        rounded = QPainterPath()
        rounded.addRoundedRect(rect, radius, radius)

        gradient = QLinearGradient(rect.topLeft(), rect.bottomRight())
        gradient.setColorAt(0.0, base.lighter(128))
        gradient.setColorAt(0.55, base)
        gradient.setColorAt(1.0, base.darker(120))
        painter.setPen(
            QPen(
                base.darker(145),
                max(1.0, size * 0.025),
                Qt.SolidLine,
                Qt.RoundCap,
                Qt.RoundJoin,
            )
        )
        painter.setBrush(QBrush(gradient))
        painter.drawPath(rounded)

        font = _bold_font(max(7.0, size * 0.56))
        _draw_centered_text(
            painter,
            size / 2.0,
            size / 2.0,
            letter,
            font,
            _best_text_color(base),
        )
    finally:
        painter.end()
    return pm


def app_letter_icon(
    letter: str,
    size: int = 48,
    color: Optional[QColor] = None,
) -> QIcon:
    """Return a rounded-square letter icon with a deterministic hue."""
    if not _has_gui_app():
        return QIcon()
    try:
        requested = max(8, int(size or 48))
    except Exception:
        requested = 48

    raw = str(letter or "").strip()
    display = "?"
    for ch in raw:
        if ch.isalnum():
            display = ch.upper()
            break

    try:
        if isinstance(color, QColor) and color.isValid():
            base = QColor(color)
        elif color is not None:
            parsed = QColor(str(color))
            base = parsed if parsed.isValid() else _letter_base_color(raw or display)
        else:
            base = _letter_base_color(raw or display)
    except Exception:
        base = _letter_base_color(raw or display)

    icon = QIcon()
    for s in sorted({requested, 16, 22, 24, 32, 48, 64}):
        pm = _render_letter_pixmap(display, s, base)
        if not pm.isNull():
            icon.addPixmap(pm)
    return icon


def _line_icon_pixmap(name: str, color: QColor, size: int) -> QPixmap:
    from PyQt5.QtCore import QRectF

    s = max(8, int(size or 20))
    pm = _blank_pixmap(s)
    painter = QPainter(pm)
    try:
        painter.setRenderHint(QPainter.Antialiasing, True)
        scale = s / 24.0
        pen = QPen(
            color,
            max(1.4, 1.85 * scale),
            Qt.SolidLine,
            Qt.RoundCap,
            Qt.RoundJoin,
        )
        painter.setPen(pen)
        painter.setBrush(Qt.NoBrush)
        if name == "activity":
            pts = [(2.5, 12.5), (6.0, 12.5), (8.8, 5.5), (12.2, 18.5), (15.0, 9.5), (17.6, 13.5), (21.5, 13.5)]
            for idx in range(len(pts) - 1):
                a, b = pts[idx], pts[idx + 1]
                painter.drawLine(QPointF(a[0] * scale, a[1] * scale), QPointF(b[0] * scale, b[1] * scale))
        elif name == "apps":
            for x, y in ((3.5, 3.5), (13.5, 3.5), (3.5, 13.5), (13.5, 13.5)):
                painter.drawRoundedRect(
                    QRectF(x * scale, y * scale, 7.0 * scale, 7.0 * scale),
                    1.8 * scale,
                    1.8 * scale,
                )
        elif name == "permissions":
            path = _shield_path(float(s))
            painter.drawPath(path)
            # small check mark inside the shield
            painter.drawLine(QPointF(8.5 * scale, 12.0 * scale), QPointF(11.0 * scale, 14.6 * scale))
            painter.drawLine(QPointF(11.0 * scale, 14.6 * scale), QPointF(15.8 * scale, 9.4 * scale))
        elif name == "network":
            # Globe with latitude/longitude lines for the live sockets page.
            painter.drawEllipse(QPointF(12.0 * scale, 12.0 * scale), 8.2 * scale, 8.2 * scale)
            painter.drawLine(QPointF(3.8 * scale, 12.0 * scale), QPointF(20.2 * scale, 12.0 * scale))
            painter.drawEllipse(QPointF(12.0 * scale, 12.0 * scale), 3.4 * scale, 8.2 * scale)
            painter.drawLine(QPointF(5.1 * scale, 8.4 * scale), QPointF(18.9 * scale, 8.4 * scale))
            painter.drawLine(QPointF(5.1 * scale, 15.6 * scale), QPointF(18.9 * scale, 15.6 * scale))
        elif name == "settings":
            for y, knob in ((7.0, 9.0), (12.0, 15.5), (17.0, 7.5)):
                painter.drawLine(QPointF(3.5 * scale, y * scale), QPointF(20.5 * scale, y * scale))
                painter.setBrush(color)
                painter.drawEllipse(QPointF(knob * scale, y * scale), 2.1 * scale, 2.1 * scale)
                painter.setBrush(Qt.NoBrush)
        elif name == "search":
            painter.drawEllipse(QPointF(10.5 * scale, 10.5 * scale), 5.6 * scale, 5.6 * scale)
            painter.drawLine(QPointF(14.7 * scale, 14.7 * scale), QPointF(20.2 * scale, 20.2 * scale))
        else:
            painter.drawEllipse(QPointF(12.0 * scale, 12.0 * scale), 7.0 * scale, 7.0 * scale)
    finally:
        painter.end()
    return pm


def nav_icon(name: str, color: Union[str, QColor] = "#9aa0a6", size: int = 20) -> QIcon:
    """Line icon for sidebar navigation buttons (palette-agnostic)."""
    if not _has_gui_app():
        return QIcon()
    try:
        base = max(8, int(size or 20))
    except Exception:
        base = 20
    qc = QColor(color) if isinstance(color, QColor) else _resolve_color(color, "#9aa0a6")
    if not qc.isValid():
        qc = QColor("#9aa0a6")
    icon = QIcon()
    for s in sorted({base, 16, 20, 24, 32}):
        pm = _line_icon_pixmap(str(name or ""), qc, s)
        if not pm.isNull():
            icon.addPixmap(pm)
    return icon


def search_icon(color: Union[str, QColor] = "#8a9099", size: int = 16) -> QIcon:
    return nav_icon("search", color, size)


def notification_icon_path() -> Optional[str]:
    """Create/cache a user-only PNG for notify-send/desktop notifications.

    Returns ``$XDG_CACHE_HOME/gatekeeper/gatekeeper-icon.png`` (default
    ``~/.cache/gatekeeper``; mode 0600, directory 0700), or ``None`` when no
    QGuiApplication exists or creation fails.
    """
    if not _has_gui_app():
        return None
    try:
        cache_base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
        cache_dir = Path(cache_base) / "gatekeeper"
        target = cache_dir / "gatekeeper-icon.png"
    except Exception:
        return None

    with _NOTIFY_LOCK:
        try:
            os.makedirs(str(cache_dir), mode=0o700, exist_ok=True)
            try:
                os.chmod(str(cache_dir), 0o700)
            except OSError:
                pass

            if target.is_file():
                try:
                    if target.stat().st_size > 0:
                        os.chmod(str(target), 0o600)
                        return str(target)
                except OSError:
                    pass

            size = 128
            pixmap = shield_pixmap("protected", size)
            if pixmap is None or pixmap.isNull():
                return None
            painter = QPainter(pixmap)
            try:
                painter.setRenderHint(QPainter.Antialiasing, True)
                painter.setRenderHint(QPainter.TextAntialiasing, True)
                _draw_pending_overlay(painter, float(size))
            finally:
                painter.end()

            tmp_path = None
            try:
                fd, tmp_path = tempfile.mkstemp(
                    prefix=".gatekeeper-icon-", suffix=".png", dir=str(cache_dir)
                )
                os.close(fd)
                os.chmod(tmp_path, 0o600)
                if not pixmap.save(tmp_path, "PNG"):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                    return None
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, str(target))
                os.chmod(str(target), 0o600)
                return str(target)
            except Exception:
                if tmp_path:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                return None
        except Exception:
            return None
