"""Application entry point for Gatekeeper."""

from __future__ import annotations

import argparse
import logging
import math
import os
import signal
import sys

from .. import __version__
from .. import agent_signal

LOG = logging.getLogger("gatekeeper.ui.application")

# The GUI dependencies are loaded lazily so agent CLI modes (--agent-status /
# --agent-wait) stay fast and work headless without importing Qt or the core
# protobuf/gRPC stack.  Module attributes remain available for tests/tools via
# PEP 562 __getattr__ once accessed.
_DEFAULT_SOCKET_URI = "unix:///tmp/osui.sock"
_GUI_LOADED = False
_LAZY_GUI_NAMES = frozenset(
    {
        "QtCore",
        "QtWidgets",
        "QSettings",
        "QTimer",
        "QApplication",
        "AlreadyRunningError",
        "DEFAULT_SOCKET_URI",
        "GatekeeperServer",
        "SocketSetupError",
        "CoreBridge",
        "GatekeeperController",
        "MainWindow",
        "apply_theme",
    }
)


def _load_gui_dependencies() -> None:
    global _GUI_LOADED
    global QtCore, QtWidgets, QSettings, QTimer, QApplication
    global AlreadyRunningError, DEFAULT_SOCKET_URI
    global GatekeeperServer, SocketSetupError
    global CoreBridge, GatekeeperController, MainWindow, apply_theme
    if _GUI_LOADED:
        return
    from PyQt5 import QtCore as _QtCore, QtWidgets as _QtWidgets
    from PyQt5.QtCore import QSettings as _QSettings, QTimer as _QTimer
    from PyQt5.QtWidgets import QApplication as _QApplication
    from ..daemon_server import (
        AlreadyRunningError as _AlreadyRunningError,
        DEFAULT_SOCKET_URI as _DEFAULT_SOCKET_URI_IMPORTED,
        GatekeeperServer as _GatekeeperServer,
        SocketSetupError as _SocketSetupError,
    )
    from .controller import (
        CoreBridge as _CoreBridge,
        GatekeeperController as _GatekeeperController,
    )
    from .main_window import MainWindow as _MainWindow
    from .theme import apply_theme as _apply_theme

    QtCore = _QtCore
    QtWidgets = _QtWidgets
    QSettings = _QSettings
    QTimer = _QTimer
    QApplication = _QApplication
    AlreadyRunningError = _AlreadyRunningError
    DEFAULT_SOCKET_URI = _DEFAULT_SOCKET_URI_IMPORTED
    GatekeeperServer = _GatekeeperServer
    SocketSetupError = _SocketSetupError
    CoreBridge = _CoreBridge
    GatekeeperController = _GatekeeperController
    MainWindow = _MainWindow
    apply_theme = _apply_theme
    _GUI_LOADED = True


def __getattr__(name: str):
    if name in _LAZY_GUI_NAMES:
        _load_gui_dependencies()
        if name in globals():
            return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

MIN_INTERVAL = 0.25
MAX_INTERVAL = 3600.0
MIN_POLL = 0.05
MAX_POLL = 60.0
DEFAULT_POLL = 0.25

# Standard Qt command-line options that QApplication should receive.  Gatekeeper
# parses its own arguments with argparse, so pull these out first instead of
# dropping them (QApplication(sys.argv[:1])) or failing argparse on them.
_QT_VALUE_OPTIONS = frozenset(
    {
        "-platform",
        "--platform",
        "-platformpluginpath",
        "-platformtheme",
        "-style",
        "-stylesheet",
        "-display",
        "-geometry",
        "-name",
        "-title",
        "-visual",
        "-qwindowgeometry",
        "-qwindowicon",
        "-qwindowtitle",
        "-session",
        "-inputstyle",
        "-qmljsdebugger",
        "-plugin",
    }
)
_QT_FLAG_OPTIONS = frozenset(
    {
        "-widgetcount",
        "-reverse",
        "-nograb",
        "-dograb",
        "-sync",
        "-debug",
        "-no-debug",
    }
)


_QT_GATEKEEPER_FLAG_CONFLICTS = frozenset({"--debug"})


def _is_qt_value_option(name: str) -> bool:
    """Match single-dash Qt value options and their double-dash aliases."""
    if name in _QT_VALUE_OPTIONS:
        return True
    if name.startswith("--"):
        return name[1:] in _QT_VALUE_OPTIONS
    return False


def _is_qt_flag_option(name: str) -> bool:
    """Match Qt flag options and double-dash aliases (except --debug)."""
    if name in _QT_FLAG_OPTIONS:
        return True
    if name.startswith("--"):
        if name in _QT_GATEKEEPER_FLAG_CONFLICTS:
            return False
        return name[1:] in _QT_FLAG_OPTIONS
    return False


def _split_qt_args(argv: list[str]) -> tuple[list[str], list[str]]:
    """Split standard Qt options from Gatekeeper/argparse arguments."""
    qt_args: list[str] = []
    app_args: list[str] = []
    index = 0
    values = [str(value) for value in argv]
    while index < len(values):
        arg = values[index]
        if _is_qt_value_option(arg):
            qt_args.append(arg)
            if index + 1 < len(values):
                qt_args.append(values[index + 1])
                index += 2
                continue
            index += 1
            continue
        name, sep, _value = arg.partition("=")
        if sep and _is_qt_value_option(name):
            qt_args.append(arg)
            index += 1
            continue
        if _is_qt_flag_option(arg) or (
            sep and _is_qt_flag_option(name)
        ):
            qt_args.append(arg)
            index += 1
            continue
        app_args.append(arg)
        index += 1
    return qt_args, app_args


def _interval_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("must be a number of seconds") from exc
    if not math.isfinite(seconds) or seconds < MIN_INTERVAL:
        raise argparse.ArgumentTypeError(
            f"must be a finite number >= {MIN_INTERVAL:g} seconds"
        )
    if seconds > MAX_INTERVAL:
        raise argparse.ArgumentTypeError(
            f"must be <= {MAX_INTERVAL:g} seconds"
        )
    return seconds


def _timeout_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError(
            "must be a number of seconds"
        ) from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError(
            "must be a finite number of seconds > 0"
        )
    return seconds


def _poll_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError(
            "must be a number of seconds"
        ) from exc
    if (
        not math.isfinite(seconds)
        or seconds < MIN_POLL
        or seconds > MAX_POLL
    ):
        raise argparse.ArgumentTypeError(
            f"must be a finite number between {MIN_POLL:g} "
            f"and {MAX_POLL:g} seconds"
        )
    return seconds


def _option_provided(argv: list[str], name: str) -> bool:
    prefix = name + "="
    for arg in argv:
        if arg == name or arg.startswith(prefix):
            return True
    return False


def _tray_is_available() -> bool:
    try:
        return bool(QtWidgets.QSystemTrayIcon.isSystemTrayAvailable())
    except Exception:
        return False


def _is_gatekeeper_already_running(exc: Exception) -> bool:
    """Whether AlreadyRunningError is our own lock rather than a foreign UI."""
    return "gatekeeper is already running" in str(exc or "").lower()


def _already_running_message(exc: Exception) -> tuple[str, str]:
    """Explain an AlreadyRunningError without misidentifying foreign sockets."""
    detail = str(exc or "").strip()
    lower = detail.lower()
    if "gatekeeper is already running" in lower:
        return (
            "Gatekeeper is already running",
            "Gatekeeper is already running for this socket. "
            "You can open it from its tray icon.",
        )
    title = "Another firewall UI is using this socket"
    message = (
        "Gatekeeper could not start because another firewall UI is already "
        "using this socket."
    )
    if detail:
        message += f"\n\nDetails: {detail}"
    message += "\n\nClose that firewall UI or choose a different socket with --socket."
    return title, message


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gatekeeper",
        description=(
            "Gatekeeper — a consumer-friendly application firewall frontend for "
            "OpenSnitch. Keeps opensnitchd as the enforcement engine, waits for "
            "explicit decisions, and never makes a decision on a timer itself."
        ),
    )
    parser.add_argument(
        "--socket",
        default=os.environ.get("GATEKEEPER_SOCKET", _DEFAULT_SOCKET_URI),
        metavar="URI",
        help=f"Unix socket to listen on (default: {_DEFAULT_SOCKET_URI})",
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
        type=_interval_seconds,
        default=1.0,
        metavar="SEC",
        help=(
            f"Live connection refresh interval in seconds "
            f"(default: 1.0; range: {MIN_INTERVAL:g}-{MAX_INTERVAL:g})"
        ),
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
    agent_group = parser.add_mutually_exclusive_group()
    agent_group.add_argument(
        "--agent-status",
        action="store_true",
        help=(
            "Print whether Gatekeeper is waiting for user approval and exit "
            "(exit 75 while waiting, 0 when idle/not running)"
        ),
    )
    agent_group.add_argument(
        "--agent-wait",
        action="store_true",
        help=(
            "Wait until Gatekeeper's pending approval requests clear "
            "(exit 0 allowed/cleared, 3 denied, 75 still waiting)"
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON for --agent-status/--agent-wait",
    )
    parser.add_argument(
        "--timeout",
        type=_timeout_seconds,
        default=None,
        metavar="SECONDS",
        help=(
            "Optional timeout for --agent-wait (finite seconds > 0; "
            "default: wait until decided)"
        ),
    )
    parser.add_argument(
        "--poll",
        type=_poll_seconds,
        default=DEFAULT_POLL,
        metavar="SECONDS",
        help=(
            f"Polling interval for --agent-wait in seconds "
            f"(default: {DEFAULT_POLL:g}; range: "
            f"{MIN_POLL:g}-{MAX_POLL:g})"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    qt_args, app_args = _split_qt_args(raw_argv)
    parser = build_parser()
    args = parser.parse_args(app_args)
    if (
        not math.isfinite(args.interval)
        or args.interval < MIN_INTERVAL
        or args.interval > MAX_INTERVAL
    ):
        parser.error(
            f"--interval must be a finite number between {MIN_INTERVAL:g} "
            f"and {MAX_INTERVAL:g} seconds"
        )
    agent_mode = bool(args.agent_status or args.agent_wait)
    if not agent_mode:
        if args.json:
            parser.error(
                "--json requires --agent-status or --agent-wait"
            )
        if args.timeout is not None:
            parser.error(
                "--timeout requires --agent-status or --agent-wait"
            )
        if _option_provided(app_args, "--poll"):
            parser.error(
                "--poll requires --agent-status or --agent-wait"
            )
    if args.agent_status:
        return agent_signal.run_status_cli(args.json)
    if args.agent_wait:
        return agent_signal.run_wait_cli(
            args.json, args.timeout, args.poll
        )

    _load_gui_dependencies()

    # Restrictive umask for sockets/cache/config files created by Gatekeeper.
    os.umask(0o027)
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

    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName("Gatekeeper")
    app.setOrganizationName("Gatekeeper")
    app.setApplicationVersion(__version__)
    if hasattr(app, "setDesktopFileName"):
        app.setDesktopFileName("gatekeeper.desktop")
    app.setQuitOnLastWindowClosed(False)
    settings = QSettings("Gatekeeper", "Gatekeeper")
    try:
        theme_setting = settings.value("ui/theme", "auto")
        theme.set_sizes(
            settings.value("ui/density", "compact"),
            settings.value("ui/text_size", "normal"),
        )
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
        agent_signal_enabled=True,
        agent_status_path=None,
    )
    cleaned = {"done": False}

    window = None

    def cleanup() -> None:
        if cleaned["done"]:
            return
        cleaned["done"] = True
        try:
            # Logging out quits Qt directly: do not leave a timed bypass on.
            if window is not None:
                window.end_timed_bypass_now()
        except Exception:
            pass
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
    except AlreadyRunningError as exc:
        controller.shutdown()
        title, message = _already_running_message(exc)
        if _is_gatekeeper_already_running(exc):
            show_startup_info(title, message)
            return 0
        show_startup_error(title, message)
        return 1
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

    show_window = not args.background
    if args.background and not _tray_is_available():
        LOG.warning(
            "System tray is not available; showing the Gatekeeper window "
            "instead of starting in the background"
        )
        show_window = True
    if show_window:
        window.show()
        window.maybe_show_welcome()

    exit_code = app.exec_()
    cleanup()
    return int(exit_code)


if __name__ == "__main__":
    raise SystemExit(main())
