"""Identify runtime interpreters and the application they are actually running.

Pure standard-library helpers used by GUI app metadata and grouping.  A single
``java`` or ``python3`` binary can host many unrelated applications, so the
process path alone is not enough to name or group them.  These helpers inspect
the command line safely and derive a stable identity for the real program.
"""

from __future__ import annotations

import json
import os
import stat
import re
import shlex
from typing import Sequence

__all__ = ["is_interpreter", "interpreter_identity", "app_identity_key"]

_JAVA_RE = re.compile(r"^(?:java|javaw)(?:\.exe)?$", re.IGNORECASE)
_PYTHON_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.IGNORECASE)
_NODE_RE = re.compile(r"^(?:node|nodejs)(?:\.exe)?$", re.IGNORECASE)
_ELECTRON_RE = re.compile(r"^electron(?:\.exe)?$", re.IGNORECASE)

_KOTLIN_DAEMON = "org.jetbrains.kotlin.daemon.KotlinCompileDaemon"
_GRADLE_DAEMON = "org.gradle.launcher.daemon.bootstrap.GradleDaemon"
_GRADLE_CLIENT_CLASSES = frozenset(
    {
        "org.gradle.launcher.GradleMain",
        "org.gradle.wrapper.GradleWrapperMain",
    }
)


def _basename(path: object) -> str:
    try:
        text = path if isinstance(path, str) else str(path or "")
        text = text.strip()
        if not text:
            return ""
        # Accept Windows-style paths too, even when running these pure helpers
        # on POSIX in unit tests.
        text = text.replace("\\", "/").rstrip("/")
        if not text:
            return ""
        return text.rsplit("/", 1)[-1]
    except Exception:
        return ""


def _clean_token(token: str) -> str:
    try:
        text = token.strip()
    except Exception:
        return ""
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1]
    return text


def _coerce_args(args: Sequence[str]) -> list[str]:
    if args is None:
        return []
    try:
        if isinstance(args, bytes):
            args = args.decode("utf-8", "replace")
        if isinstance(args, str):
            text = args.strip()
            if not text:
                return []
            try:
                tokens = shlex.split(text)
            except Exception:
                tokens = text.split()
            return [_clean_token(t) for t in tokens if isinstance(t, str)]
        out: list[str] = []
        for item in args:
            if item is None:
                out.append("")
            elif isinstance(item, bytes):
                out.append(_clean_token(item.decode("utf-8", "replace")))
            else:
                out.append(_clean_token(str(item)))
        return out
    except Exception:
        return []


def _family(path: str) -> str:
    base = _basename(path).lower()
    if not base:
        return ""
    if _JAVA_RE.match(base):
        return "java"
    if _PYTHON_RE.match(base):
        return "python"
    if _ELECTRON_RE.match(base):
        return "electron"
    if _NODE_RE.match(base):
        return "node"
    return ""


def is_interpreter(path: str) -> bool:
    """Return True when *path* is a known scripting/JVM/Node interpreter."""
    try:
        return bool(_family(path))
    except Exception:
        return False


def _strip_argv0(path: str, tokens: list[str]) -> list[str]:
    """Drop a leading argv[0] interpreter token when present."""
    if not tokens:
        return tokens
    first = tokens[0]
    if not first:
        return tokens
    if is_interpreter(first):
        return tokens[1:]
    try:
        candidate = _clean_token(path) if isinstance(path, str) else str(path or "")
        if candidate and first == candidate:
            return tokens[1:]
    except Exception:
        pass
    return tokens


# Java options that consume the following token as their value even when the
# value itself does not start with a dash.
_JAVA_VALUE_OPTIONS = frozenset(
    {
        "-cp",
        "-classpath",
        "--class-path",
        "--classpath",
        "-p",
        "--module-path",
        "--upgrade-module-path",
        "--add-modules",
        "--limit-modules",
        "--add-opens",
        "--add-exports",
        "--add-reads",
        "--patch-module",
        "--enable-native-access",
        "--include-locales",
        "--illegal-native-access",
        "--sun-misc-unsafe-memory-access",
        "--source",
        "--describe-module",
        "--dry-run",
        "-D",
    }
)


def _simple_class(name: str) -> str:
    cls = (name or "").strip()
    if "/" in cls:
        cls = cls.rsplit("/", 1)[-1]
    if "." in cls:
        cls = cls.rsplit(".", 1)[-1]
    return cls or (name or "").strip()


def _java_script_or_class(token: str) -> tuple[str, str]:
    base = _basename(token) or token
    low = token.lower()
    if low.endswith(".jar"):
        return (f"Java — {base}", f"Java archive application: {token}")
    if low.endswith(".java"):
        return (f"Java — {base}", f"Java source file: {token}")
    simple = _simple_class(token)
    return (f"Java — {simple}", f"Java main class: {token}")


def _java_gradle_client(tokens: list[str]) -> bool:
    for token in tokens:
        if not token:
            continue
        if token.startswith("-Dorg.gradle.appname"):
            return True
        low = token.lower()
        base = _basename(token).lower()
        if base in ("gradlew", "gradlew.bat"):
            return True
        if "gradle-wrapper.jar" in low:
            return True
        if base.startswith("gradle-wrapper") and base.endswith(".jar"):
            return True
        if token in _GRADLE_CLIENT_CLASSES:
            return True
    return False


def _parse_java(tokens: list[str]) -> tuple[str, str] | None:
    # Specialist daemons can appear after long classpaths/options; scan for
    # them before the generic Gradle client signal (daemons may also carry
    # -Dorg.gradle.appname in their command line).
    for token in tokens:
        if token == _KOTLIN_DAEMON:
            return (
                "Kotlin compile daemon (Java)",
                "Kotlin compiler daemon running on the Java Virtual Machine",
            )
    for token in tokens:
        if token == _GRADLE_DAEMON:
            return (
                "Gradle daemon (Java)",
                "Gradle build daemon running on the Java Virtual Machine",
            )
    if _java_gradle_client(tokens):
        return (
            "Gradle client (Java)",
            "Gradle build client running on the Java Virtual Machine",
        )

    # `-jar <archive>`: name by archive basename, describe with the full path.
    for index, token in enumerate(tokens):
        if token == "-jar":
            if index + 1 < len(tokens) and tokens[index + 1]:
                jar = tokens[index + 1]
                return (f"Java — {_basename(jar) or jar}", f"Java archive application: {jar}")
            return None

    i = 0
    while i < len(tokens):
        token = tokens[i]
        if not token:
            i += 1
            continue
        if token == "--":
            if i + 1 < len(tokens) and tokens[i + 1]:
                return _java_script_or_class(tokens[i + 1])
            return None
        if token in ("-m", "--module"):
            value = tokens[i + 1] if i + 1 < len(tokens) else ""
            if value:
                if "/" in value:
                    module, _, cls = value.partition("/")
                    if cls:
                        return (
                            f"Java — {_simple_class(cls)}",
                            f"Java module {module}, main class: {cls}",
                        )
                    return (f"Java — {_simple_class(module)}", f"Java module: {module}")
                return (f"Java — {_simple_class(value)}", f"Java module: {value}")
            return None
        if token in _JAVA_VALUE_OPTIONS:
            i += 2
            continue
        if token.startswith("@"):
            # JVM argument file (@file); its contents are not visible here.
            i += 1
            continue
        if token.startswith("-"):
            i += 1
            continue
        return _java_script_or_class(token)
    return None


_PYTHON_VALUE_OPTIONS = frozenset({"-W", "-X", "--check-hash-based-pycs"})


def _python_script(token: str) -> tuple[str, str] | None:
    base = _basename(token) or token.strip()
    if not base:
        return None
    return (f"Python — {base}", f"Python script: {token}")


def _parse_python(tokens: list[str]) -> tuple[str, str] | None:
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if not token:
            i += 1
            continue
        if token == "--":
            if i + 1 < len(tokens) and tokens[i + 1]:
                return _python_script(tokens[i + 1])
            return None
        if token == "-":
            return ("Python — stdin", "Python reading a script from standard input")
        if token == "-c":
            return ("Python — inline code", "Python inline code passed with -c")
        if not token.startswith("--") and token.startswith("-c") and len(token) > 2:
            return ("Python — inline code", "Python inline code passed with -c")
        if token == "-m":
            if i + 1 < len(tokens) and tokens[i + 1]:
                module = tokens[i + 1]
                return (f"Python — {module}", f"Python module: {module}")
            return None
        if not token.startswith("--") and token.startswith("-m") and len(token) > 2:
            module = token[2:]
            if module.startswith("="):
                module = module[1:]
            if module:
                return (f"Python — {module}", f"Python module: {module}")
        if token in _PYTHON_VALUE_OPTIONS:
            i += 2
            continue
        if token.startswith("-"):
            i += 1
            continue
        return _python_script(token)
    return None


_NODE_VALUE_OPTIONS = frozenset(
    {
        "-r",
        "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "--openssl-config",
        "--env-file",
        "--title",
        "--input-type",
        "--conditions",
        "-C",
        "--diagnostic-dir",
        "--icu-data-dir",
        "--max-http-header-size",
        "--v8-pool-size",
        "--redirect-warnings",
        "--trace-event-categories",
        "--trace-event-file-pattern",
        "--heapsnapshot-signal",
        "--secure-heap",
        "--secure-heap-min",
        "--experimental-policy",
        "--policy-integrity",
        "--dns-result-order",
        "--network-family-autoselection-attempt-timeout",
        "--inspect-port",
        "--debug-port",
        "--watch-path",
        "--test-reporter",
        "--test-reporter-destination",
        "--test-name-pattern",
        "--test-skip-pattern",
        "--test-shard",
        "--test-concurrency",
        "--disable-warning",
        "--experimental-default-type",
    }
)


def _node_script(token: str) -> tuple[str, str] | None:
    base = _basename(token) or token.strip()
    if not base:
        return None
    return (f"Node — {base}", f"Node.js script: {token}")


def _parse_node(tokens: list[str]) -> tuple[str, str] | None:
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if not token:
            i += 1
            continue
        if token == "--":
            if i + 1 < len(tokens) and tokens[i + 1]:
                return _node_script(tokens[i + 1])
            return None
        if token == "-":
            return ("Node — stdin", "Node.js script from standard input")
        if token in ("-e", "--eval", "-p", "--print"):
            return ("Node — inline code", f"Node.js inline code passed with {token}")
        if token.startswith("--eval=") or token.startswith("--print="):
            return ("Node — inline code", "Node.js inline code")
        if not token.startswith("--") and token.startswith("-e") and len(token) > 2:
            return ("Node — inline code", "Node.js inline code passed with -e")
        if not token.startswith("--") and token.startswith("-p") and len(token) > 2:
            return ("Node — inline code", "Node.js inline code passed with -p")
        if token in _NODE_VALUE_OPTIONS:
            i += 2
            continue
        if token.startswith("-"):
            i += 1
            continue
        return _node_script(token)
    return None


_ELECTRON_VALUE_OPTIONS = frozenset(
    {
        "--inspect",
        "--inspect-brk",
        "--user-data-dir",
        "--remote-debugging-port",
        "--remote-debugging-address",
        "--proxy-server",
        "--proxy-bypass-list",
        "--host-rules",
        "--host-resolver-rules",
        "--js-flags",
        "--lang",
        "--log-file",
        "--crash-dumps-dir",
        "--disk-cache-dir",
        "--disk-cache-size",
        "--renderer-process-limit",
        "--app-path",
    }
)


def _package_json_name(path: str) -> str:
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1_000_000:
            return ""
    except OSError:
        return ""
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            for key in ("productName", "name"):
                value = data.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
    except Exception:
        pass
    return ""


def _electron_app_name(app_path: str) -> str:
    raw = (app_path or "").strip()
    if not raw:
        return ""
    try:
        if os.path.isdir(raw):
            return _package_json_name(os.path.join(raw, "package.json")) or (
                _basename(os.path.abspath(raw)) or _basename(raw)
            )
        if os.path.isfile(raw):
            if _basename(raw).lower() == "package.json":
                return _package_json_name(raw) or _basename(os.path.dirname(os.path.abspath(raw)))
            if raw.lower().endswith((".js", ".mjs", ".cjs")):
                parent = os.path.dirname(os.path.abspath(raw))
                pkg = _package_json_name(os.path.join(parent, "package.json"))
                if pkg:
                    return pkg
                return _basename(parent) or _basename(raw)
    except Exception:
        pass

    base = _basename(raw)
    low = base.lower()
    if low == "package.json":
        return _package_json_name(raw) or _basename(os.path.dirname(raw.replace("\\", "/")))
    if low.endswith(".asar"):
        parts = [p for p in raw.replace("\\", "/").split("/") if p not in ("", ".")]
        if len(parts) >= 3 and parts[-1].lower() == "app.asar" and parts[-2].lower() == "resources":
            return parts[-3]
        if len(parts) >= 2:
            return parts[-2]
        return base[:-5] or base
    if low.endswith((".js", ".mjs", ".cjs")):
        parts = [p for p in raw.replace("\\", "/").rstrip("/").split("/") if p not in ("", ".")]
        if parts:
            parts = parts[:-1]
        if parts:
            return parts[-1]
    return base


def _parse_electron(tokens: list[str]) -> tuple[str, str] | None:
    app_path = ""
    preferred_path = ""
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if not token:
            i += 1
            continue
        if token == "--":
            if i + 1 < len(tokens) and tokens[i + 1]:
                app_path = tokens[i + 1]
            break
        if token == "--app-path":
            if i + 1 < len(tokens) and tokens[i + 1]:
                preferred_path = tokens[i + 1]
            i += 2
            continue
        if token.startswith("--app-path="):
            preferred_path = token.split("=", 1)[1]
            i += 1
            continue
        if token in _ELECTRON_VALUE_OPTIONS:
            i += 2
            continue
        if token.startswith("-"):
            i += 1
            continue
        app_path = token
        break
    chosen = app_path or preferred_path
    if not chosen:
        return None
    app_name = _electron_app_name(chosen)
    if not app_name:
        return None
    return (
        f"Electron — {app_name}",
        f"Electron application: {app_name} ({chosen})",
    )


def interpreter_identity(
    path: str, args: Sequence[str] | None = ()
) -> tuple[str, str] | None:
    """Return ``(display_name, description)`` for a runtime's real app.

    ``args`` may include or omit argv[0].  Returns ``None`` when the path is
    not a recognized interpreter or when no concrete app can be identified.
    This function is defensive and never raises.
    """
    try:
        family = _family(path)
        if not family:
            return None
        tokens = _strip_argv0(path, _coerce_args(args))
        if family == "java":
            result = _parse_java(tokens)
        elif family == "python":
            result = _parse_python(tokens)
        elif family == "node":
            result = _parse_node(tokens)
        else:
            result = _parse_electron(tokens)
        if result is None:
            return None
        name, description = result
        name = str(name or "").strip()
        description = str(description or "").strip() or name
        if not name:
            return None
        return (name, description)
    except Exception:
        return None


def app_identity_key(
    path: str, args: Sequence[str] = (), display_name: str = ""
) -> str:
    """Return a grouping key distinguishing interpreters' hosted apps.

    Normal applications keep their path as the key.  Interpreters append the
    resolved identity so unrelated JVM/Python/Node apps do not collapse into
    a single "Java" or "Python" bucket.
    """
    try:
        raw = path if isinstance(path, str) else str(path or "")
        if not is_interpreter(raw):
            return raw
        shown = ""
        if isinstance(display_name, str):
            shown = display_name.strip()
        elif display_name:
            shown = str(display_name).strip()
        if not shown:
            identity = interpreter_identity(raw, args)
            if identity is not None:
                shown = identity[0]
        if not shown:
            shown = "interpreter"
        return f"{raw}#{shown}"
    except Exception:
        try:
            return path if isinstance(path, str) else str(path or "")
        except Exception:
            return ""
