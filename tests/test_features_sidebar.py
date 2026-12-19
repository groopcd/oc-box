"""Unit tests for the active oc-box features sidebar, preferences, and host wiring."""

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from oc_box import (
    installation,
    oc_box as box,
    ui_state,
    workspace_preferences as preferences,
    workspace_service as service,
)

PACKAGE_DIR = Path(box.__file__).resolve().parent


class FeaturesSidebarPackagingAndPreferencesTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(
            self.stack.enter_context(
                tempfile.TemporaryDirectory(prefix="oc-box-feat-sidebar-")
            )
        )
        self.root = root
        self.state = root / "state"
        self.stack.enter_context(
            patch.dict(
                os.environ,
                {"OC_BOX_STATE_HOME": str(self.state), "OC_BOX_CONTAINER": "0"},
            )
        )
        self.project = root / "project"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data.update(ready=True, opencode_version="2.5.1")
        box.atomic_json(self.path, self.data)
        self.ident = self.data["id"]

    def test_bundled_in_ui_state_and_installation_with_atomic_omission(self):
        self.assertIn("features_sidebar_tui.tsx", installation.RUNTIME_FILES)
        self.assertIn("features_sidebar_state.mjs", installation.RUNTIME_FILES)
        sources = ui_state.package_sources(PACKAGE_DIR)
        self.assertIn("features_sidebar_tui.tsx", sources)
        self.assertIn("features_sidebar_state.mjs", sources)

        # Missing one optional features-sidebar file omits the pair atomically without breaking base UI-state.
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp)
            for name in (
                *ui_state.RESOURCES,
                *ui_state.RESOURCE_PRESSURE_RESOURCES,
                *ui_state.HISTORY_SYNC_RESOURCES,
                "features_sidebar_tui.tsx",
            ):
                shutil.copy2(PACKAGE_DIR / name, pkg / name)
            partial = ui_state.package_sources(pkg)
            self.assertIn("ui_state_tui.js", partial)
            self.assertNotIn("features_sidebar_tui.tsx", partial)
            self.assertNotIn("features_sidebar_state.mjs", partial)

    def test_preferences_cli_default_on_save_off_table_and_json(self):
        self.assertTrue(preferences.DEFAULT_FEATURES_SIDEBAR)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(
                preferences.cli(box, ["--project", str(self.project), "--json"]),
                0,
            )
        # Unsaved default does not materialize features_sidebar in JSON.
        default_json = json.loads(buf.getvalue())
        self.assertNotIn("features_sidebar", default_json)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(
                preferences.cli(box, ["--project", str(self.project), "--table"]),
                0,
            )
        self.assertIn("Features sidebar", buf.getvalue())
        self.assertIn("enabled", buf.getvalue())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(
                preferences.cli(
                    box,
                    [
                        "--project",
                        str(self.project),
                        "--features-sidebar",
                        "off",
                        "--json",
                    ],
                ),
                0,
            )
        saved_json = json.loads(buf.getvalue())
        self.assertIs(saved_json["features_sidebar"], False)

        # Plain read reflects saved state.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(preferences.cli(box, ["--project", str(self.project)]), 0)
        self.assertIn("Features sidebar preference: disabled (saved).", buf.getvalue())

        # Corrupt non-bool features_sidebar refuses cleanly.
        pref_file = self.path.parent / preferences.FILE_NAME
        raw = json.loads(pref_file.read_text(encoding="utf-8"))
        raw["features_sidebar"] = "yes"
        pref_file.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(preferences.PreferenceError):
            preferences.read(self.path, self.ident)

    def test_parser_flags_and_v1_rejection(self):
        p = box.parser()
        default = p.parse_args([])
        self.assertIsNone(default.features_sidebar)
        self.assertIs(p.parse_args(["--features-sidebar"]).features_sidebar, True)
        self.assertIs(p.parse_args(["--no-features-sidebar"]).features_sidebar, False)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                p.parse_args(["--features-sidebar", "--no-features-sidebar"])

        args = p.parse_args(["--no-features-sidebar"])
        with self.assertRaisesRegex(box.BoxError, "OpenCode 2.x"):
            box.configure_features_sidebar(self.path, self.data, args, "1.19.5")

        # Valid 2.x persists and sets effective_features_sidebar.
        args_v2 = p.parse_args(["--no-features-sidebar"])
        with contextlib.redirect_stdout(io.StringIO()):
            box.configure_features_sidebar(self.path, self.data, args_v2, "2.5.1")
        self.assertFalse(box.effective_features_sidebar(args_v2))
        self.assertIs(
            preferences.read(self.path, self.ident)["features_sidebar"], False
        )

    def test_client_command_env_scoping_downgrade_and_cross_language_node_parse(self):
        connection = {
            "url": "http://127.0.0.1:41234",
            "password": "a" * 40,
            "workspace": self.ident,
            "image_preview": True,
            "live_history_sync": True,
            "ui_state": {"available": False},
        }
        service.validate_endpoint(connection)

        args = box.parser().parse_args([])
        args._host_drop_wanted = True
        args._host_drop_enabled = True
        args._host_clipboard_wanted = True
        args._host_clipboard_enabled = True
        args._host_clipboard_symlinks = False
        args._activity_timeline = True
        args._inline_timestamps = False

        payload = box._client_features_sidebar_payload(
            args,
            self.data,
            connection,
            ui_owner=True,
            live_sync_active=True,
        )
        self.assertIsNotNone(payload)
        self.assertEqual(payload["role"], "owner")
        self.assertEqual(payload["features"]["host_drop"], "active")
        self.assertEqual(payload["features"]["host_clipboard"], "active_strict")
        self.assertEqual(payload["features"]["image_preview"], "active")
        self.assertEqual(payload["features"]["live_history_sync"], "active")
        self.assertEqual(payload["features"]["activity_timeline"], "armed")
        self.assertEqual(payload["features"]["inline_timestamps"], "off")
        self.assertRegex(
            payload["version"], r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"
        )
        self.assertNotIn("dev", payload["version"])
        self.assertNotIn("+", payload["version"])

        tui_argv = [
            box.CONTAINER_OPENCODE,
            box.container_project(self.data),
            "--server",
            connection["url"],
        ]
        cmd = service.client_command(
            box,
            self.data,
            connection,
            tui_argv,
            interactive=True,
            ui_owner=True,
            file_preview=False,
            activity_timeline=True,
            features_sidebar=payload,
        )
        env_idx = cmd.index("-c") + 2
        names = json.loads(cmd[env_idx])
        self.assertIn("OC_BOX_FEATURES_SIDEBAR", names)

        # Non-interactive / non-TUI client_command never receives OC_BOX_FEATURES_SIDEBAR.
        non_tui = service.client_command(
            box,
            self.data,
            connection,
            [
                box.CONTAINER_OPENCODE,
                "api",
                "get",
                "/api/session/active",
                "--server",
                connection["url"],
            ],
            interactive=False,
            features_sidebar=payload,
        )
        non_tui_names = json.loads(non_tui[non_tui.index("-c") + 2])
        self.assertNotIn("OC_BOX_FEATURES_SIDEBAR", non_tui_names)

        # Downgrading host_drop on non-required Relay fallback flips active -> skipped in place.
        service.downgrade_features_sidebar_host_drop(cmd)
        downgraded_raw = json.loads(cmd[env_idx])["OC_BOX_FEATURES_SIDEBAR"]
        downgraded = json.loads(downgraded_raw)
        self.assertEqual(downgraded["features"]["host_drop"], "skipped")

        # Cross-language verification: Node features_sidebar_state.mjs parses host JSON cleanly
        # and orders Off items at the end.
        node = shutil.which("node")
        if node is not None:
            script = (
                "import { parseFeaturesEnv, buildFeatureRows, collapsedSummary } from "
                + json.dumps((PACKAGE_DIR / "features_sidebar_state.mjs").as_uri())
                + ";\n"
                "const snap = parseFeaturesEnv(process.env.RAW, { activityTimeline: true });\n"
                "const rows = buildFeatureRows(snap, { activity_timeline: 'active' });\n"
                "console.log(JSON.stringify({ rows, summary: collapsedSummary(rows) }));\n"
            )
            res = subprocess.run(
                [node, "--input-type=module", "-e", script],
                env={**os.environ, "RAW": downgraded_raw},
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            rendered = json.loads(res.stdout)
            ids = [r["id"] for r in rendered["rows"]]
            states = [r["state"] for r in rendered["rows"]]
            # Active items first, then skipped (host_drop), then off at the end.
            self.assertEqual(
                states[:4], ["active_strict", "active", "active", "active"]
            )
            self.assertEqual(states[4], "skipped")
            self.assertEqual(states[5:], ["off", "off"])
            self.assertEqual(ids[4], "host_drop")
            self.assertEqual(rendered["summary"], "4 active, 1 skipped")

    def test_attached_client_payload_distinguishes_owner_only_and_next_owner(self):
        connection = {
            "url": "http://127.0.0.1:41234",
            "password": "b" * 40,
            "workspace": self.ident,
            "image_preview": False,
            "live_history_sync": True,
            "ui_state": {"available": False},
        }
        args = box.parser().parse_args([])
        args._host_drop_wanted = True
        args._host_drop_enabled = False
        saved = {
            "host_drop": True,
            "image_preview": True,
            "addons": {"activity-timeline": True, "inline-timestamps": False},
        }
        payload = box._client_features_sidebar_payload(
            args, self.data, connection, saved=saved, ui_owner=False
        )
        self.assertEqual(payload["role"], "client")
        self.assertEqual(payload["features"]["host_drop"], "skipped")
        self.assertEqual(payload["features"]["image_preview"], "next_owner")
        self.assertEqual(payload["features"]["live_history_sync"], "active")
        self.assertEqual(payload["features"]["activity_timeline"], "owner_only")
        self.assertEqual(payload["features"]["inline_timestamps"], "off")

    @unittest.skipUnless(shutil.which("node"), "node required")
    def test_node_features_sidebar_suite(self):
        result = subprocess.run(
            ["node", "--test", "tests/opencode_features_sidebar.test.mjs"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_client_command_rejects_malformed_features_sidebar_and_finalizes_file_open(
        self,
    ):
        connection = {
            "url": "http://127.0.0.1:41234",
            "password": "c" * 40,
            "workspace": self.ident,
            "image_preview": False,
            "live_history_sync": False,
            "ui_state": {"available": False},
        }
        tui_argv = [
            box.CONTAINER_OPENCODE,
            box.container_project(self.data),
            "--server",
            connection["url"],
        ]
        valid = {
            "v": 1,
            "role": "owner",
            "features": {
                "host_drop": "active",
                "host_clipboard": "off",
                "host_file_open": "off",
                "image_preview": "off",
                "live_history_sync": "off",
                "activity_timeline": "off",
                "inline_timestamps": "off",
            },
        }
        # Malformed payloads must raise BoxError (never TypeError or silent schema bypass).
        for bad in (
            "not-a-dict",
            {"v": 1, "role": "owner", "features": None},
            {"v": 1, "role": "owner", "features": 123},
            {"role": "owner", "features": dict(valid["features"])},
            {**valid, "extra": True},
            {**valid, "version": "1.9.839.dev0"},
            {**valid, "version": "1.9.839+gabcdef0"},
            {**valid, "version": "v1.9.839"},
            {**valid, "version": 123},
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(box.BoxError, "features sidebar"):
                    service.client_command(
                        box,
                        self.data,
                        connection,
                        tui_argv,
                        interactive=True,
                        ui_owner=True,
                        features_sidebar=bad,
                    )

        # file_preview=True when preview readiness fails resolves host_file_open to "skipped".
        from oc_box import file_preview, file_preview_host

        with (
            patch.object(
                file_preview,
                "client_gesture",
                return_value=(None, "unsupported-version"),
            ),
            patch.object(file_preview, "report_unavailable"),
        ):
            skipped_cmd = service.client_command(
                box,
                self.data,
                connection,
                tui_argv,
                interactive=True,
                ui_owner=True,
                file_preview=True,
                features_sidebar=valid,
            )
        skipped_payload = json.loads(
            json.loads(skipped_cmd[skipped_cmd.index("-c") + 2])[
                "OC_BOX_FEATURES_SIDEBAR"
            ]
        )
        self.assertEqual(skipped_payload["features"]["host_file_open"], "skipped")

        # file_preview=True when preview readiness succeeds resolves host_file_open to "armed".
        with (
            patch.object(file_preview, "client_gesture", return_value=("alt", None)),
            patch.object(
                file_preview,
                "client_binding",
                return_value=(
                    "deadbeef" * 8,
                    {"project": box.container_project(self.data)},
                ),
            ),
            patch.object(
                file_preview,
                "host_export_mounts",
                return_value=(box.container_project(self.data),),
            ),
            patch.object(file_preview_host, "readiness_reason", return_value=None),
        ):
            armed_cmd = service.client_command(
                box,
                self.data,
                connection,
                tui_argv,
                interactive=True,
                ui_owner=True,
                file_preview=True,
                features_sidebar=valid,
            )
        armed_env = json.loads(armed_cmd[armed_cmd.index("-c") + 2])
        armed_payload = json.loads(armed_env["OC_BOX_FEATURES_SIDEBAR"])
        self.assertEqual(armed_payload["features"]["host_file_open"], "armed")
        self.assertTrue(armed_cmd.preview_alt_click)
        self.assertEqual(armed_env[file_preview.ALT_CLICK], "1")

    def test_validate_endpoint_and_owner_set_live_history_sync(self):
        base = {
            "url": "http://127.0.0.1:41234",
            "password": "d" * 40,
            "workspace": self.ident,
            "image_preview": False,
        }
        service.validate_endpoint({**base, "live_history_sync": True})
        service.validate_endpoint({**base, "live_history_sync": False})
        for bad in ("true", 1, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    service.validate_endpoint({**base, "live_history_sync": bad})

        owner = service.Owner(box, self.path, self.data)
        owner.connection = dict(base, live_history_sync=False)
        owner.set_live_history_sync(True)
        self.assertIs(owner.connection["live_history_sync"], True)
        with self.assertRaises(box.BoxError):
            owner.set_live_history_sync("yes")

    def test_cli_scoping_rejects_non_start_reset_commands_and_accepts_reset_plan(self):
        from oc_box import workspace_reset

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                box.main(["web", "--no-features-sidebar"])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("features-sidebar", err.getvalue().lower())

        for argv in (
            ["sync", "--no-features-sidebar"],
            ["stop", "--no-features-sidebar"],
            ["terminal", "--no-features-sidebar"],
            ["--status", "--no-features-sidebar"],
            ["--version", "--features-sidebar"],
        ):
            with self.subTest(argv=argv):
                with self.assertRaisesRegex(box.BoxError, "features-sidebar"):
                    box.main(argv)

        # workspace_reset classifies --no-features-sidebar as a client launch preference change.
        args = box.parser().parse_args(
            ["reset", "--project", str(self.project), "--no-features-sidebar", "--plan"]
        )
        req = workspace_reset.request(box, args, self.data)
        self.assertEqual(req.mode, "client")

    def test_run_native_tui_fallback_downgrades_host_drop_in_sidebar_env(self):
        from oc_box import host_drop

        connection = {
            "url": "http://127.0.0.1:41234",
            "password": "e" * 40,
            "workspace": self.ident,
            "image_preview": False,
            "live_history_sync": False,
            "ui_state": {"available": False},
        }
        payload = {
            "v": 1,
            "role": "owner",
            "features": {
                "host_drop": "active",
                "host_clipboard": "off",
                "host_file_open": "off",
                "image_preview": "off",
                "live_history_sync": "off",
                "activity_timeline": "off",
                "inline_timestamps": "off",
            },
        }
        cmd = service.client_command(
            box,
            self.data,
            connection,
            [
                box.CONTAINER_OPENCODE,
                box.container_project(self.data),
                "--server",
                connection["url"],
            ],
            interactive=True,
            ui_owner=True,
            features_sidebar=payload,
        )
        seen = []
        with (
            patch.object(
                host_drop,
                "Relay",
                side_effect=host_drop.DropError("unavailable"),
            ),
            patch.object(
                box,
                "run_tui",
                side_effect=lambda c: seen.append(list(c)) or 0,
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = box.run_native_tui(
                self.data,
                cmd,
                connection,
                host_drop_enabled=True,
                host_drop_required=False,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(seen), 1)
        env_map = json.loads(seen[0][seen[0].index("-c") + 2])
        parsed = json.loads(env_map["OC_BOX_FEATURES_SIDEBAR"])
        self.assertEqual(parsed["features"]["host_drop"], "skipped")


if __name__ == "__main__":
    unittest.main()
