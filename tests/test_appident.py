"""Tests for interpreter identity helpers and netwatch attribution fixes."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from gatekeeper import netcommon as nc
from gatekeeper.appident import app_identity_key, interpreter_identity, is_interpreter
from gatekeeper.gui import appinfo
from gatekeeper.gui import netwatch_model as nm


class InterpreterDetectionTests(unittest.TestCase):
    def test_is_interpreter(self):
        for path in (
            "/usr/bin/java",
            "/usr/lib/jvm/java-17/bin/javaw",
            "java.exe",
            "/usr/bin/python",
            "/usr/bin/python3",
            "/usr/bin/python3.11",
            "python3.12.exe",
            "/usr/local/bin/node",
            "/usr/bin/nodejs",
            "/usr/lib/electron/electron",
        ):
            with self.subTest(path=path):
                self.assertTrue(is_interpreter(path))
        for path in (
            "",
            "/usr/bin/javac",
            "/usr/bin/python3-config",
            "/usr/bin/node-gyp",
            "/usr/bin/electron-builder",
            "/opt/myjava/java-tool",
            "/usr/lib/firefox/firefox",
        ):
            with self.subTest(path=path):
                self.assertFalse(is_interpreter(path))
        self.assertFalse(is_interpreter(None))  # type: ignore[arg-type]

    def test_java_kotlin_and_gradle_daemons(self):
        kotlin = interpreter_identity(
            "/usr/lib/jvm/java-17/bin/java",
            [
                "java",
                "-cp",
                "/opt/kotlin/kotlin-compiler.jar",
                "org.jetbrains.kotlin.daemon.KotlinCompileDaemon",
                "--daemon-runFilesPath",
                "/tmp/kotlin",
            ],
        )
        self.assertIsNotNone(kotlin)
        assert kotlin is not None
        self.assertEqual(kotlin[0], "Kotlin compile daemon (Java)")
        self.assertTrue(kotlin[1])

        gradle_daemon = interpreter_identity(
            "/usr/bin/java",
            [
                "-Dorg.gradle.appname=gradle",
                "-classpath",
                "/opt/gradle/lib/gradle-launcher-8.5.jar",
                "org.gradle.launcher.daemon.bootstrap.GradleDaemon",
                "8.5",
            ],
        )
        self.assertIsNotNone(gradle_daemon)
        assert gradle_daemon is not None
        # The daemon class wins even if -Dorg.gradle.appname is present.
        self.assertEqual(gradle_daemon[0], "Gradle daemon (Java)")
        self.assertTrue(gradle_daemon[1])

    def test_java_gradle_client_signals(self):
        variants = [
            ["java", "-Dorg.gradle.appname=gradle", "-version"],
            [
                "java",
                "-classpath",
                "/opt/gradle/wrapper/gradle-wrapper.jar",
                "org.gradle.wrapper.GradleWrapperMain",
                "tasks",
            ],
            ["java", "/opt/gradle/bin/gradlew", "build"],
        ]
        for args in variants:
            with self.subTest(args=args):
                identity = interpreter_identity("/usr/bin/java", args)
                self.assertIsNotNone(identity)
                assert identity is not None
                self.assertEqual(identity[0], "Gradle client (Java)")
                self.assertTrue(identity[1])

    def test_java_jar_and_main_class_fallback(self):
        jar = interpreter_identity(
            "/usr/bin/java",
            [
                "java",
                "-Xmx2g",
                "-jar",
                "/opt/apps/compiler.jar",
                "--flag",
            ],
        )
        self.assertIsNotNone(jar)
        assert jar is not None
        self.assertEqual(jar[0], "Java — compiler.jar")
        self.assertIn("/opt/apps/compiler.jar", jar[1])

        main = interpreter_identity(
            "/usr/bin/java",
            [
                "-Dfoo=bar",
                "-cp",
                "/opt/lib/app.jar:/opt/lib/dep.jar",
                "--add-opens",
                "java.base/java.lang=ALL-UNNAMED",
                "org.example.tool.Main",
                "--arg",
            ],
        )
        self.assertIsNotNone(main)
        assert main is not None
        self.assertEqual(main[0], "Java — Main")
        self.assertIn("org.example.tool.Main", main[1])

        # Option values must not be mistaken for the main class.
        skipped_value = interpreter_identity(
            "/usr/bin/java",
            ["-cp", "org.example.ClasspathMain", "org.example.RealMain"],
        )
        self.assertIsNotNone(skipped_value)
        assert skipped_value is not None
        self.assertEqual(skipped_value[0], "Java — RealMain")

    def test_python_module_script_and_inline(self):
        module = interpreter_identity(
            "/usr/bin/python3.11",
            ["/usr/bin/python3.11", "-u", "-m", "pytest", "-q"],
        )
        self.assertIsNotNone(module)
        assert module is not None
        self.assertEqual(module[0], "Python — pytest")
        self.assertIn("pytest", module[1])

        script = interpreter_identity(
            "/usr/bin/python3",
            ["python3", "-W", "ignore", "-X", "dev", "/opt/scripts/worker.py", "--x"],
        )
        self.assertIsNotNone(script)
        assert script is not None
        self.assertEqual(script[0], "Python — worker.py")
        self.assertIn("/opt/scripts/worker.py", script[1])

        inline = interpreter_identity(
            "/usr/bin/python3", ["-c", "print('hi')"]
        )
        self.assertIsNotNone(inline)
        assert inline is not None
        self.assertEqual(inline[0], "Python — inline code")

        no_argv0 = interpreter_identity(
            "/usr/bin/python3", ["-m", "http.server", "8000"]
        )
        self.assertIsNotNone(no_argv0)
        assert no_argv0 is not None
        self.assertEqual(no_argv0[0], "Python — http.server")

    def test_node_script_and_inline(self):
        script = interpreter_identity(
            "/usr/bin/node",
            [
                "/usr/bin/node",
                "--inspect=127.0.0.1:9229",
                "/opt/apps/server.js",
                "--port",
                "8080",
            ],
        )
        self.assertIsNotNone(script)
        assert script is not None
        self.assertEqual(script[0], "Node — server.js")
        self.assertIn("/opt/apps/server.js", script[1])

        inline = interpreter_identity(
            "node", ["node", "-r", "dotenv/config", "-e", "console.log(1)"]
        )
        self.assertIsNotNone(inline)
        assert inline is not None
        self.assertEqual(inline[0], "Node — inline code")

        nodejs = interpreter_identity("/usr/bin/nodejs", ["app.js"])
        self.assertIsNotNone(nodejs)
        assert nodejs is not None
        self.assertEqual(nodejs[0], "Node — app.js")

    def test_electron_app_dir_and_package_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            packaged = os.path.join(tmp, "My App Dir")
            os.mkdir(packaged)
            with open(os.path.join(packaged, "package.json"), "w", encoding="utf-8") as fh:
                json.dump({"name": "my-app-pkg", "productName": "My App"}, fh)
            identity = interpreter_identity(
                "/usr/lib/electron/electron",
                ["electron", "--no-sandbox", packaged, "--flag"],
            )
            self.assertIsNotNone(identity)
            assert identity is not None
            self.assertEqual(identity[0], "Electron — My App")
            self.assertIn(packaged, identity[1])

            plain = os.path.join(tmp, "Plain Electron App")
            os.mkdir(plain)
            fallback = interpreter_identity(
                "/usr/lib/electron/electron", [plain]
            )
            self.assertIsNotNone(fallback)
            assert fallback is not None
            self.assertEqual(fallback[0], "Electron — Plain Electron App")

    def test_identity_never_raises_and_returns_none_without_identity(self):
        self.assertIsNone(interpreter_identity("/usr/bin/firefox", ["firefox"]))
        self.assertIsNone(interpreter_identity("/usr/bin/java", []))
        self.assertIsNone(interpreter_identity(None, None))  # type: ignore[arg-type]
        self.assertIsNone(interpreter_identity("/usr/bin/python3", None))  # type: ignore[arg-type]
        # Strings, empty values and odd objects must not raise.
        interpreter_identity("/usr/bin/python3", " -m pytest ")  # type: ignore[arg-type]
        interpreter_identity("/usr/bin/java", [None, 123, object()])  # type: ignore[list-item]
        self.assertIsNone(interpreter_identity("/usr/bin/java", ["-version"]))


class AppIdentityKeyTests(unittest.TestCase):
    def test_normal_apps_keep_path(self):
        path = "/usr/lib/firefox/firefox"
        self.assertEqual(
            app_identity_key(path, ["--new-window"], "Firefox"), path
        )

    def test_interpreters_separate_hosted_apps(self):
        k1 = app_identity_key(
            "/usr/bin/java",
            ["-cp", "/opt/tool.jar", "com.example.One"],
            "Java — One",
        )
        k2 = app_identity_key(
            "/usr/bin/java",
            ["-cp", "/opt/tool.jar", "com.example.Two"],
            "Java — Two",
        )
        self.assertNotEqual(k1, k2)
        self.assertEqual(k1, "/usr/bin/java#Java — One")

        without_display = app_identity_key(
            "/usr/bin/java", ["java", "-jar", "/opt/tools/app.jar"]
        )
        self.assertEqual(without_display, "/usr/bin/java#Java — app.jar")

        fallback = app_identity_key("/usr/bin/python3")
        self.assertEqual(fallback, "/usr/bin/python3#interpreter")

        explicit = app_identity_key("/usr/bin/node", ["server.js"], "Node — server.js")
        self.assertEqual(explicit, "/usr/bin/node#Node — server.js")


class AppInfoIdentityTests(unittest.TestCase):
    def test_app_info_distinct_java_names(self):
        names = [
            appinfo.app_info(
                "/usr/bin/java",
                [
                    "java",
                    "-cp",
                    "/opt/kotlin.jar",
                    "org.jetbrains.kotlin.daemon.KotlinCompileDaemon",
                ],
            ).name,
            appinfo.app_info(
                "/usr/bin/java",
                [
                    "java",
                    "-cp",
                    "/opt/gradle.jar",
                    "org.gradle.launcher.daemon.bootstrap.GradleDaemon",
                ],
            ).name,
            appinfo.app_info(
                "/usr/bin/java", ["java", "-Dorg.gradle.appname=gradle", "-version"]
            ).name,
            appinfo.app_info(
                "/usr/bin/java", ["java", "-jar", "/opt/apps/foo.jar"]
            ).name,
            appinfo.app_info(
                "/usr/bin/java", ["java", "-cp", "/opt/a.jar", "com.example.Main"]
            ).name,
        ]
        self.assertEqual(
            names,
            [
                "Kotlin compile daemon (Java)",
                "Gradle daemon (Java)",
                "Gradle client (Java)",
                "Java — foo.jar",
                "Java — Main",
            ],
        )
        self.assertEqual(len(set(names)), 5)

    def test_app_info_java_jar_description_and_path(self):
        path = "/usr/lib/jvm/java-17/bin/java"
        info = appinfo.app_info(
            path, [path, "-jar", "/opt/apps/foo.jar", "--run"]
        )
        self.assertEqual(info.name, "Java — foo.jar")
        self.assertEqual(info.path, path)
        self.assertIn("/opt/apps/foo.jar", info.description)
        self.assertTrue(info.icon_name)

    def test_app_info_python_node_electron(self):
        python = appinfo.app_info(
            "/usr/bin/python3.11", ["/usr/bin/python3.11", "-m", "pytest"]
        )
        self.assertEqual(python.name, "Python — pytest")
        node = appinfo.app_info("/usr/bin/node", ["node", "server.js"])
        self.assertEqual(node.name, "Node — server.js")
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = os.path.join(tmp, "SlackLike")
            os.mkdir(app_dir)
            electron = appinfo.app_info(
                "/usr/lib/electron/electron", ["electron", app_dir]
            )
            self.assertEqual(electron.name, "Electron — SlackLike")

    def test_existing_fallback_behavior_preserved(self):
        self.assertEqual(
            appinfo.app_info("/usr/lib/firefox/firefox").name, "Firefox"
        )
        self.assertEqual(
            appinfo.app_info("/usr/local/bin/mystery-widget_runner").name,
            "Mystery Widget Runner",
        )
        weird = appinfo.app_info(None, None)  # type: ignore[arg-type]
        self.assertTrue(weird.name)
        self.assertEqual(appinfo.app_info("/usr/bin/java").name, "Java")
        self.assertEqual(appinfo.app_info("/usr/bin/node").name, "Node.js")


class NetwatchAttributionTests(unittest.TestCase):
    def _java_details(self, label: str) -> dict:
        pairs = nc.parse_proc_label_pids(label)
        pid = pairs[0][1] if pairs else 0
        if pid == 200:
            cmdline = ["/usr/bin/python3", "/opt/server/server.py"]
            return {
                "pid": pid,
                "comm": "python3",
                "exe": "/usr/bin/python3",
                "cmdline": cmdline,
                "command": " ".join(cmdline),
                "user": "matt",
                "uid": 1000,
            }
        cmdline = ["/usr/bin/java", "-jar", "/opt/apps/tool.jar"]
        return {
            "pid": pid,
            "comm": "java",
            "exe": "/usr/bin/java",
            "cmdline": cmdline,
            "command": " ".join(cmdline),
            "user": "matt",
            "uid": 1000,
        }

    def test_fields_dst_host_is_not_ptr_and_property_reads_fields(self):
        worker = nm.NetwatchWorker(lambda _s: None, whois_enabled=False)
        ptr_dest = nm.DestinationInfo(
            host="93.184.216.34",
            category="public",
            category_label="",
            ptr_state="ok",
            ptr_text="ptr.example.net",
            whois_state="disabled",
            plain="ptr.example.net",
        )
        conn = nc.Conn(
            "tcp",
            "ESTAB",
            nc.Endpoint("10.0.3.1", "50000"),
            nc.Endpoint("93.184.216.34", "443"),
            "java(100)",
        )
        with mock.patch.object(
            nc, "proc_details_for_label", side_effect=self._java_details
        ), mock.patch.object(worker.resolver, "lookup", return_value=ptr_dest):
            snap = worker._build_snapshot(
                {"outbound": [conn], "in_est": [], "other": [], "in_listen": []},
                now=100.0,
            )
        self.assertEqual(len(snap.connections), 1)
        view = snap.connections[0]
        # PTR remains available for display, but is not passed off as DNS.
        self.assertEqual(view.destination.ptr_state, "ok")
        self.assertEqual(view.destination.ptr_text, "ptr.example.net")
        self.assertEqual(view.fields["dst_host"], "")
        self.assertEqual(view.dst_host, "")
        self.assertEqual(view.app_name, "Java — tool.jar")
        self.assertIn("/opt/apps/tool.jar", view.app_description)

        with_known_host = replace(
            view, fields={**view.fields, "dst_host": "Example.COM."}
        )
        self.assertEqual(with_known_host.dst_host, "example.com")

    def test_ipv6_live_connection_fields_use_tcp6_for_matching(self):
        from types import SimpleNamespace
        from gatekeeper.rules import (
            SCOPE_ENDPOINT,
            build_rule,
            rule_matches_fields,
        )

        worker = nm.NetwatchWorker(lambda _s: None, whois_enabled=False)
        dest = nm.DestinationInfo(
            host="2001:db8::1",
            category="public",
            category_label="",
            whois_state="disabled",
            plain="IPv6 test destination",
        )
        conn = nc.Conn(
            "tcp",
            "ESTAB",
            nc.Endpoint("2001:db8::2", "51000"),
            nc.Endpoint("2001:db8::1", "443"),
            "firefox(123)",
        )
        details = {
            "pid": 123,
            "comm": "firefox",
            "exe": "/usr/lib/firefox/firefox",
            "cmdline": ["/usr/lib/firefox/firefox"],
            "command": "/usr/lib/firefox/firefox",
            "user": "matt",
            "uid": 1000,
        }
        with mock.patch.object(
            worker.resolver, "lookup", return_value=dest
        ), mock.patch.object(
            nc, "proc_details_for_label", return_value=details
        ):
            snap = worker._build_snapshot(
                {"outbound": [conn], "in_est": [], "other": [], "in_listen": []},
                now=100.0,
            )
        view = snap.connections[0]
        self.assertEqual(view.fields["protocol"], "tcp6")
        self.assertEqual(view.fields["dst_ip"], "2001:db8::1")
        connection = SimpleNamespace(
            protocol="tcp",
            dst_ip="2001:db8::1",
            dst_host="",
            dst_port=443,
            process_path="/usr/lib/firefox/firefox",
            process_args=[],
            process_id=123,
        )
        rule = build_rule(
            connection,
            "allow",
            "always",
            scope=SCOPE_ENDPOINT,
        )
        self.assertIs(rule_matches_fields(rule, view.fields), True)

    def test_reciprocal_loopback_tcp_pair_is_deduplicated(self):
        worker = nm.NetwatchWorker(lambda _s: None, whois_enabled=False)
        client = nc.Conn(
            "tcp",
            "ESTAB",
            nc.Endpoint("127.0.0.1", "50123"),
            nc.Endpoint("127.0.0.1", "8080"),
            "java(100)",
            bytes_sent=1000,
            bytes_received=500,
        )
        server = nc.Conn(
            "tcp",
            "ESTAB",
            nc.Endpoint("127.0.0.1", "8080"),
            nc.Endpoint("127.0.0.1", "50123"),
            "python3(200)",
            bytes_sent=500,
            bytes_received=1000,
        )
        groups = {
            "outbound": [client],
            "in_est": [server],
            "other": [],
            "in_listen": [],
        }
        client_key = nc.conn_key(client)
        server_key = nc.conn_key(server)
        with mock.patch.object(
            nc, "proc_details_for_label", side_effect=self._java_details
        ):
            snap = worker._build_snapshot(groups, now=100.0)
            self.assertEqual(len(snap.connections), 1)
            view = snap.connections[0]
            self.assertEqual(view.category, "outbound")
            self.assertEqual(view.local_port, 50123)
            self.assertEqual(view.remote_port, 8080)
            self.assertEqual(view.app_name, "Java — tool.jar")
            self.assertEqual(set(worker._known), {client_key})
            self.assertEqual(set(worker._byte_samples), {client_key})
            self.assertNotIn(server_key, worker._known)
            self.assertNotIn(server_key, worker._byte_samples)

            client2 = nc.Conn(
                "tcp",
                "ESTAB",
                nc.Endpoint("127.0.0.1", "50123"),
                nc.Endpoint("127.0.0.1", "8080"),
                "java(100)",
                bytes_sent=126000,
                bytes_received=13500,
            )
            server2 = nc.Conn(
                "tcp",
                "ESTAB",
                nc.Endpoint("127.0.0.1", "8080"),
                nc.Endpoint("127.0.0.1", "50123"),
                "python3(200)",
                bytes_sent=13500,
                bytes_received=126000,
            )
            second = worker._build_snapshot(
                {
                    "outbound": [client2],
                    "in_est": [server2],
                    "other": [],
                    "in_listen": [],
                },
                now=101.0,
            )
        self.assertEqual(len(second.connections), 1)
        view2 = second.connections[0]
        self.assertAlmostEqual(view2.tx_bps, 1_000_000.0, places=3)
        self.assertAlmostEqual(view2.rx_bps, 104_000.0, places=3)
        self.assertEqual(set(worker._known), {client_key})
        self.assertEqual(set(worker._byte_samples), {client_key})

    def test_unrelated_loopback_connections_are_not_merged(self):
        worker = nm.NetwatchWorker(lambda _s: None, whois_enabled=False)
        one = nc.Conn(
            "tcp",
            "ESTAB",
            nc.Endpoint("127.0.0.1", "50123"),
            nc.Endpoint("127.0.0.1", "8080"),
            "java(100)",
        )
        two = nc.Conn(
            "tcp",
            "ESTAB",
            nc.Endpoint("127.0.0.1", "50124"),
            nc.Endpoint("127.0.0.1", "8080"),
            "java(100)",
        )
        with mock.patch.object(
            nc, "proc_details_for_label", side_effect=self._java_details
        ):
            snap = worker._build_snapshot(
                {"outbound": [one, two], "in_est": [], "other": [], "in_listen": []},
                now=100.0,
            )
        self.assertEqual(len(snap.connections), 2)


if __name__ == "__main__":
    unittest.main()
