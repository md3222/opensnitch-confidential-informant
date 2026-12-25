"""Application entry point for Gatekeeper."""

from __future__ import annotations

import argparse
import logging
import math
import os
import signal
import sys

from PyQt5 import QtCore, QtWidgets
from PyQt5.QtCore import QSettings, QTimer
from PyQt5.QtWidgets import QApplication

from .. import __version__
from ..daemon_server import (
    AlreadyRunningError,
    DEFAULT_SOCKET_URI,
    GatekeeperServer,
    SocketSetupError,
)
from .controller import CoreBridge, GatekeeperController
from .main_window import MainWindow
from .theme import apply_theme


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gatekeeper",
        description=(
            "Gatekeeper — a consumer-friendly application firewall frontend for "
            "OpenSnitch. Keeps opensnitchd as the enforcement engine, waits for "
            "explicit decisions, and never times out pending prompts."
        ),
    )
    parser.add_argument(
        "--socket",
        default=os.environ.get("GATEKEEPER_SOCKET", DEFAULT_SOCKET_URI),
        metavar="URI",
        help=f"Unix socket to listen on (default: {DEFAULT_SOCKET_URI})",
    )
    parser.add_argument(
        "--background",
        action="store_true",
        help="Start in the tray without showing the main window",
    )
    parser.add_argument(
        "--no-whois",
        action="store_true",
        help="Disable background WHOIS/PTR lookups (local labels and port purposes still work)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        metavar="SEC",
        help="Live connection refresh interval (default: 1.0)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable verbose logging",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"Gatekeeper {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    # Restrictive umask for sockets/cache/config files created by Gatekeeper.
    os.umask(0o027)
    args = build_parser().parse_args(argv)
    if not math.isfinite(args.interval) or args.interval < 0.25:
        build_parser().error("--interval must be a finite number >= 0.25 seconds")
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if hasattr(QtCore.Qt, "AA_EnableHighDpiScaling"):
        try:
            QApplication.setAttribute(QtCore.Qt.AA_EnableHighDpiScaling, True)
        except Exception:
            pass
    if hasattr(QtCore.Qt, "AA_UseHighDpiPixmaps"):
        try:
            QApplication.setAttribute(QtCore.Qt.AA_UseHighDpiPixmaps, True)
        except Exception:
            pass

    app = QApplication(sys.argv[:1])
    app.setApplicationName("Gatekeeper")
    app.setOrganizationName("Gatekeeper")
    app.setApplicationVersion(__version__)
    if hasattr(app, "setDesktopFileName"):
        app.setDesktopFileName("gatekeeper.desktop")
    app.setQuitOnLastWindowClosed(False)
    settings = QSettings("Gatekeeper", "Gatekeeper")
    try:
        theme_setting = settings.value("ui/theme", "auto")
    except Exception:
        theme_setting = "auto"
    apply_theme(app, theme_setting)
    bridge = CoreBridge()

    def show_startup_error(title: str, message: str) -> None:
        if QApplication.platformName() == "offscreen":
            print(f"gatekeeper: {message}", file=sys.stderr)
        else:
            QtWidgets.QMessageBox.critical(None, title, message)

    def show_startup_info(title: str, message: str) -> None:
        if QApplication.platformName() == "offscreen":
            print(f"gatekeeper: {message}", file=sys.stderr)
        else:
            QtWidgets.QMessageBox.information(None, title, message)

    try:
        server = GatekeeperServer(socket_uri=args.socket, event_sink=bridge.emit_event)
    except (SocketSetupError, OSError, ValueError) as exc:
        show_startup_error(
            "Gatekeeper could not start",
            f"Could not use the socket setting \"{args.socket}\":\n\n{exc}",
        )
        return 1
    controller = GatekeeperController(
        server.service,
        bridge,
        socket_uri=args.socket,
        settings=settings,
        whois_enabled=not args.no_whois,
        sample_interval=args.interval,
    )
    cleaned = {"done": False}

    def cleanup() -> None:
        if cleaned["done"]:
            return
        cleaned["done"] = True
        try:
            controller.shutdown()
        except Exception:
            pass
        try:
            server.stop()
        except Exception:
            pass

    app.aboutToQuit.connect(cleanup)

    try:
        server.start()
    except AlreadyRunningError:
        controller.shutdown()
        show_startup_info(
            "Gatekeeper is already running",
            "Gatekeeper is already running. You can open it from its tray icon.",
        )
        return 0
    except (SocketSetupError, OSError) as exc:
        controller.shutdown()
        show_startup_error(
            "Gatekeeper could not start",
            f"Could not listen on the socket:\n\n{exc}",
        )
        return 1

    window = MainWindow(controller, app, socket_uri=args.socket)
    controller.start()

    # Graceful signal handling inside the Qt event loop.
    signal_state = {"received": 0}

    def handle_signal(signum, _frame):
        signal_state["received"] = signum

    def poll_signals():
        signum = signal_state["received"]
        if not signum:
            return
        signal_state["received"] = 0
        if signum == signal.SIGINT:
            window.request_quit()
        else:
            window.shutdown()
            app.quit()

    sig_timer = QTimer()
    sig_timer.setInterval(250)
    sig_timer.timeout.connect(poll_signals)
    sig_timer.start()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, handle_signal)
        except Exception:
            pass

    if not args.background:
        window.show()
        window.maybe_show_welcome()

    exit_code = app.exec_()
    cleanup()
    return int(exit_code)
