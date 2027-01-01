"""Identify runtime interpreters and the application they are actually running.

Pure standard-library helpers used by GUI app metadata and grouping.  A single
``java`` or ``python3`` binary can host many unrelated applications, so the
process path alone is not enough to name or group them.  These helpers inspect
the command line safely and derive a stable identity for the real program.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import re
import shlex
from typing import Sequence

__all__ = [
    "is_interpreter",
    "interpreter_identity",
    "app_identity_key",
    "learning_identity_key",
]

_JAVA_RE = re.compile(r"^(?:java|javaw)(?:\.exe)?$", re.IGNORECASE)
_PYTHON_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.IGNORECASE)
_NODE_RE = re.compile(r"^(?:node|nodejs)(?:\.exe)?$", re.IGNORECASE)
_ELECTRON_RE = re.compile(r"^electron(?:\.exe)?$", re.IGNORECASE)
_SHELL_RE = re.compile(
    r"^(?:bash|sh|dash|zsh|ksh|mksh|ash|fish|yash)(?:\.exe)?$", re.IGNORECASE
)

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
        if isinstance(args, (bytes, bytearray, memoryview)):
            args = bytes(args).decode("utf-8", "replace")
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
            elif isinstance(item, (bytes, bytearray, memoryview)):
                out.append(
                    _clean_token(bytes(item).decode("utf-8", "replace"))
                )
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


def _is_shell_path(path: str) -> bool:
    try:
        base = _basename(path).lower()
        return bool(base and _SHELL_RE.match(base))
    except Exception:
        return False


def _strip_argv0(path: str, tokens: list[str]) -> list[str]:
    """Drop a leading argv[0] interpreter/shell token when present.

    A bare interpreter/shell basename (no path separators) or the exact
    interpreter path from ``path`` is argv[0].  An arbitrary script path whose
    basename merely looks like an interpreter (for example ``/tmp/x/java``)
    is real script input and must not be stripped.
    """
    if not tokens:
        return tokens
    first = tokens[0]
    if not first:
        return tokens
    if "/" not in first and "\\" not in first:
        if is_interpreter(first) or _is_shell_path(first):
            return tokens[1:]
    try:
        candidate = (
            _clean_token(path).strip()
            if isinstance(path, str)
            else str(path or "").strip()
        )
        if candidate and os.path.normpath(first) == os.path.normpath(candidate):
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


def _canonical_file_path(token: str) -> str:
    """Resolve an absolute script/archive path via realpath.

    Relative paths are inherently ambiguous without the process working
    directory, so they are reported as uncanonical (empty string).
    """
    try:
        text = _clean_token(str(token or "")).strip()
        if not text or "\x00" in text or not os.path.isabs(text):
            return ""
        real = os.path.realpath(text)
        if not real:
            return ""
        return os.path.normpath(real)
    except Exception:
        return ""


def _code_digest(kind: str, code: str, rest: Sequence[str]) -> str:
    digest = hashlib.sha256()
    digest.update(str(kind).encode("utf-8", "replace"))
    digest.update(b"\0")
    digest.update(str(code).encode("utf-8", "replace"))
    digest.update(b"\0")
    for item in rest:
        digest.update(str(item).encode("utf-8", "replace"))
        digest.update(b"\0")
    return digest.hexdigest()


def _shell_canonical(tokens: Sequence[str]) -> str:
    i = 0
    n = len(tokens)
    stdin_requested = False
    while i < n:
        token = tokens[i]
        if not token:
            i += 1
            continue
        if token == "--":
            i += 1
            break
        if token == "-":
            return ""
        if token in ("-o", "+o"):
            i += 2
            continue
        if token.startswith("+"):
            # Shell option flags such as +e / +x (may include +o/+O NAME).
            if token.lower().endswith("o"):
                i += 2
            else:
                i += 1
            continue
        if token.startswith("-"):
            if token.startswith("--"):
                if token in ("--rcfile", "--init-file"):
                    i += 2
                else:
                    i += 1
                continue
            opts = token[1:]
            if "s" in opts:
                stdin_requested = True
            if "c" in opts:
                if i + 1 < n:
                    code = tokens[i + 1]
                    rest = list(tokens[i + 2 :])
                    return f"shell:inline:{_code_digest('shell', code, rest)}"
                return ""
            if token.lower().endswith("o"):
                i += 2
            else:
                i += 1
            continue
        if stdin_requested:
            return ""
        script = _canonical_file_path(token)
        if not script:
            return ""
        return f"shell:script:{script}"
    if i < n:
        token = tokens[i]
        if not token or token == "-" or stdin_requested:
            return ""
        script = _canonical_file_path(token)
        if not script:
            return ""
        return f"shell:script:{script}"
    return ""


def _python_script_canonical(token: str) -> str:
    path = _canonical_file_path(token)
    if not path:
        return ""
    return f"python:script:{path}"


def _python_canonical(tokens: Sequence[str]) -> str:
    i = 0
    n = len(tokens)
    while i < n:
        token = tokens[i]
        if not token:
            i += 1
            continue
        if token == "--":
            if i + 1 < n:
                return _python_script_canonical(tokens[i + 1])
            return ""
        if token == "-":
            return ""
        if token == "-c":
            if i + 1 < n:
                code = tokens[i + 1]
                rest = list(tokens[i + 2 :])
                return f"python:inline:{_code_digest('python-c', code, rest)}"
            return ""
        if token.startswith("-c") and not token.startswith("--") and len(token) > 2:
            code = token[2:]
            rest = list(tokens[i + 1 :])
            return f"python:inline:{_code_digest('python-c', code, rest)}"
        if token == "-m":
            if i + 1 < n and tokens[i + 1].strip():
                return f"python:module:{tokens[i + 1].strip()}"
            return ""
        if token.startswith("-m") and not token.startswith("--") and len(token) > 2:
            module = token[2:]
            if module.startswith("="):
                module = module[1:]
            if module:
                return f"python:module:{module}"
            return ""
        if token in _PYTHON_VALUE_OPTIONS:
            i += 2
            continue
        if token.startswith("-"):
            i += 1
            continue
        return _python_script_canonical(token)
    return ""


def _node_script_canonical(token: str) -> str:
    path = _canonical_file_path(token)
    if not path:
        return ""
    return f"node:script:{path}"


def _node_canonical(tokens: Sequence[str]) -> str:
    i = 0
    n = len(tokens)
    while i < n:
        token = tokens[i]
        if not token:
            i += 1
            continue
        if token == "--":
            if i + 1 < n:
                return _node_script_canonical(tokens[i + 1])
            return ""
        if token == "-":
            return ""
        if token in ("-e", "--eval", "-p", "--print"):
            if i + 1 < n:
                code = tokens[i + 1]
                rest = list(tokens[i + 2 :])
                return f"node:inline:{_code_digest(token, code, rest)}"
            return ""
        if token.startswith("--eval=") or token.startswith("--print="):
            mode, _, code = token.partition("=")
            rest = list(tokens[i + 1 :])
            return f"node:inline:{_code_digest(mode, code, rest)}"
        if (
            len(token) > 2
            and token.startswith("-")
            and not token.startswith("--")
            and token[1] in ("e", "p")
        ):
            mode = token[:2]
            code = token[2:]
            rest = list(tokens[i + 1 :])
            return f"node:inline:{_code_digest(mode, code, rest)}"
        if token in _NODE_VALUE_OPTIONS:
            i += 2
            continue
        if token.startswith("-"):
            i += 1
            continue
        return _node_script_canonical(token)
    return ""


def _electron_chosen_path(tokens: Sequence[str]) -> str:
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
    return app_path or preferred_path


def _electron_canonical(tokens: Sequence[str]) -> str:
    chosen = _electron_chosen_path(tokens)
    if not chosen:
        return ""
    path = _canonical_file_path(chosen)
    if not path:
        return ""
    return f"electron:app:{path}"


def _java_classpath_canonical(entries: Sequence[str]) -> str | None:
    parts: list[str] = []
    for raw in entries:
        try:
            chunks = str(raw).split(os.pathsep)
        except Exception:
            return None
        for chunk in chunks:
            if not chunk:
                return None
            if chunk == "*" or chunk.endswith("/*"):
                base_text = chunk[:-2] if chunk.endswith("/*") else chunk
                path = _canonical_file_path(base_text)
                if not path:
                    return None
                parts.append(path + "/*")
                continue
            path = _canonical_file_path(chunk)
            if not path:
                return None
            parts.append(path)
    return ",".join(parts)


def _java_target_canonical(token: str, classpath: Sequence[str]) -> str:
    if token.startswith("@"):
        return ""
    cp = ""
    if classpath:
        resolved_cp = _java_classpath_canonical(classpath)
        if resolved_cp is None:
            return ""
        cp = resolved_cp
    if token in (_KOTLIN_DAEMON, _GRADLE_DAEMON):
        suffix = f":cp:{cp}" if cp else ""
        return f"java:class:{token}{suffix}"
    low = token.lower()
    if low.endswith(".java"):
        path = _canonical_file_path(token)
        if not path:
            return ""
        return f"java:source:{path}"
    suffix = f":cp:{cp}" if cp else ""
    return f"java:class:{token}{suffix}"


def _java_canonical(tokens: Sequence[str]) -> str:
    classpath: list[str] = []
    module_path: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        token = tokens[i]
        if not token:
            i += 1
            continue
        if token.startswith("@"):
            # JVM argument files hide the real class/options from argv.
            return ""
        if token == "-jar":
            if i + 1 < n:
                jar = _canonical_file_path(tokens[i + 1])
                if not jar:
                    return ""
                return f"java:jar:{jar}"
            return ""
        if token in ("-m", "--module"):
            if i + 1 < n and tokens[i + 1].strip():
                module = tokens[i + 1].strip()
                suffix = ""
                if module_path:
                    resolved_mp = _java_classpath_canonical(module_path)
                    if resolved_mp is None:
                        return ""
                    suffix = f":mp:{resolved_mp}"
                return f"java:module:{module}{suffix}"
            return ""
        if token in ("-cp", "-classpath", "--class-path", "--classpath"):
            if i + 1 < n:
                classpath.append(tokens[i + 1])
                i += 2
                continue
            return ""
        if token in ("-p", "--module-path", "--upgrade-module-path"):
            if i + 1 < n:
                module_path.append(tokens[i + 1])
                i += 2
                continue
            return ""
        if token in _JAVA_VALUE_OPTIONS:
            i += 2
            continue
        if token == "--":
            if i + 1 < n:
                return _java_target_canonical(tokens[i + 1], classpath)
            return ""
        if token.startswith("-"):
            i += 1
            continue
        return _java_target_canonical(token, classpath)
    return ""


def _canonical_identity(path: str, args: Sequence[str] | None) -> tuple[str, str]:
    """Return ``(family, canonical_identity)``; identity may be empty when
    the hosted code cannot be identified unambiguously."""
    try:
        raw = path if isinstance(path, str) else str(path or "")
        family = _family(raw)
        if family:
            tokens = _strip_argv0(raw, _coerce_args(args))
            if family == "java":
                return family, _java_canonical(tokens)
            if family == "python":
                return family, _python_canonical(tokens)
            if family == "node":
                return family, _node_canonical(tokens)
            return family, _electron_canonical(tokens)
        if _is_shell_path(raw):
            tokens = _strip_argv0(raw, _coerce_args(args))
            return "shell", _shell_canonical(tokens)
    except Exception:
        return "", ""
    return "", ""


def learning_identity_key(path: str, args: Sequence[str] = ()) -> str:
    """Return a canonical, collision-resistant identity for learning rules.

    Unlike :func:`app_identity_key` (which is a grouping label for the UI),
    this returns ``""`` when the hosted code cannot be identified safely
    (stdin scripts, unknown/relative script paths, hidden Java argfiles), so
    callers can skip learning entirely.
    """
    try:
        raw = path if isinstance(path, str) else str(path or "")
        raw = raw.strip()
        if not raw:
            return ""
        family, identity = _canonical_identity(raw, args)
        if not family:
            return raw
        if not identity:
            return ""
        return f"{raw}#{identity}"
    except Exception:
        return ""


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

    Normal applications keep their path as the key.  Interpreters and shells
    append the resolved display plus a canonical identity (script realpath,
    inline-code digest, fully-qualified Java class/jar, ...) so unrelated
    hosted apps/scripts do not collapse into one bucket.
    """
    try:
        raw = path if isinstance(path, str) else str(path or "")
        versioned = any_version_pattern(raw)
        if versioned:
            return versioned
        family, canonical = _canonical_identity(raw, args)
        if not family:
            return raw
        shown = ""
        if isinstance(display_name, str):
            shown = display_name.strip()
        elif display_name:
            shown = str(display_name).strip()
        if not shown and family != "shell":
            identity = interpreter_identity(raw, args)
            if identity is not None:
                shown = identity[0]
        if not shown and family == "shell":
            if canonical.startswith("shell:script:"):
                shown = f"Shell — {_basename(canonical.split(':', 2)[2])}"
            elif canonical.startswith("shell:inline:"):
                shown = "Shell — inline command"
            else:
                shown = "Shell"
        if not shown:
            shown = "interpreter"
        if canonical:
            return f"{raw}#{shown}#{canonical}"
        return f"{raw}#{shown}"
    except Exception:
        try:
            return path if isinstance(path, str) else str(path or "")
        except Exception:
            return ""


# ---------------------------------------------------------------------------
# Apps installed as one file per version
# ---------------------------------------------------------------------------

# Claude Code runs from <home>/.local/share/claude/versions/2.1.358, so its
# program name is a version number and its path changes with every update.
_VERSION_DIR_RE = re.compile(
    r"((?:/home/[^/\x00]+|/root)/\.local/share/claude/versions)/[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}"
)
_VERSION_SUFFIX = r"/[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$"
VERSIONED_APP_NAME = "Claude Code"
VERSIONED_APP_DESCRIPTION = "AI coding assistant"


def any_version_pattern(path: object) -> str:
    """Return the regexp matching every version of this app, or ``""``.

    Accepts a program path or a pattern this function returned before.  The
    pattern is anchored and only matches version-numbered files directly in
    the same install folder.
    """
    text = str(path or "")
    match = _VERSION_DIR_RE.fullmatch(text)
    if match is not None:
        return "^" + re.escape(match.group(1)) + _VERSION_SUFFIX
    return text if _version_dir(text) else ""


def _version_dir(pattern: str) -> str:
    if not (pattern.startswith("^") and pattern.endswith(_VERSION_SUFFIX)):
        return ""
    escaped = pattern[1 : -len(_VERSION_SUFFIX)]
    folder = re.sub(r"\\(.)", r"\1", escaped)
    if re.escape(folder) != escaped:
        return ""
    return folder if _VERSION_DIR_RE.fullmatch(folder + "/0.0.0") else ""


def app_version(path: object) -> str:
    """The version number when *path* is one version of a versioned app."""
    text = str(path or "")
    return text.rsplit("/", 1)[1] if _VERSION_DIR_RE.fullmatch(text) else ""


def newest_version_path(pattern: str) -> str:
    """The newest installed file matching an any-version pattern."""
    folder = _version_dir(pattern)
    try:
        names = [n for n in os.listdir(folder) if app_version(f"{folder}/{n}")]
    except OSError:
        names = []
    newest = max(names, key=lambda n: tuple(map(int, n.split("."))), default="0.0.0")
    return f"{folder}/{newest}"
