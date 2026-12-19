import contextlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from oc_box import (
    backups,
    credentials,
    dependencies,
    oc_box as box,
    sync_config,
    vault,
    workspace_reset,
    workspace_service,
)


def _make_tar_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o600
            archive.addfile(info, io.BytesIO(content))
    return buf.getvalue()


class StandaloneDependenciesAndCredentialsTests(unittest.TestCase):
    def test_launch_standalone_feature_does_not_require_host_opencode(self):
        self.assertIn("opencode", dependencies.FEATURES["launch"][1])
        self.assertIn("opencode", dependencies.FEATURES["history"][1])
        self.assertIn("launch-standalone", dependencies.FEATURES)
        self.assertNotIn("opencode", dependencies.FEATURES["launch-standalone"][1])
        self.assertEqual(
            dependencies.FEATURES["launch-standalone"][1], dependencies.CREATE
        )

    def test_standalone_default_credential_policy_is_isolated_none(self):
        data = {
            "id": "a" * 32,
            "standalone": True,
            "opencode_version": "2.5.1",
        }
        self.assertEqual(
            credentials.policy(data),
            {"mode": "none", "env": [], "vault": []},
        )
        # V1 standalone also defaults to isolated none.
        self.assertEqual(
            credentials.policy({**data, "opencode_version": "1.19.5"}),
            {"mode": "none", "env": [], "vault": []},
        )
        # Non-standalone defaults stay unchanged.
        self.assertEqual(
            credentials.policy({"id": "b" * 32, "opencode_version": "2.5.1"})["mode"],
            "vault",
        )
        self.assertEqual(
            credentials.policy({"id": "c" * 32, "opencode_version": "1.19.5"})["mode"],
            "env",
        )

    def test_none_credential_mode_blocks_lists_vault_unlock_and_ambient_env(self):
        data = {
            "id": "d" * 32,
            "standalone": True,
            "opencode_version": "2.5.1",
            "credentials": {"mode": "none", "env": [], "vault": []},
        }
        with self.assertRaises(vault.VaultError):
            credentials.policy(
                {
                    **data,
                    "credentials": {
                        "mode": "none",
                        "env": ["OPENAI_API_KEY"],
                        "vault": [],
                    },
                }
            )
        with self.assertRaises(vault.VaultError):
            credentials.policy(
                {
                    **data,
                    "credentials": {
                        "mode": "none",
                        "env": [],
                        "vault": ["OPENAI_API_KEY"],
                    },
                }
            )
        with (
            patch.object(
                vault, "is_present", side_effect=AssertionError("vault touched")
            ),
            patch.object(
                vault, "select_all", side_effect=AssertionError("vault unlocked")
            ),
            patch.object(vault, "select", side_effect=AssertionError("vault unlocked")),
            credentials.unlocked(data, version="2.5.1") as unlocked_values,
        ):
            self.assertEqual(unlocked_values, {})
            fwd = credentials.forwarded(
                data,
                {
                    "COLORTERM": "truecolor",
                    "LANG": "C.UTF-8",
                    "LEMONADE_BASE_URL": "http://host.containers.internal:8000",
                    "OPENAI_API_KEY": "sk-secret",
                    "PERSONAL_GITHUB_TOKEN": "ghp_secret",
                },
            )
            self.assertEqual(fwd, {"COLORTERM": "truecolor", "LANG": "C.UTF-8"})

        # Switching to vault/selected and back to none with --clear-credentials works.
        credentials.configure(data, mode="selected", env=("OPENAI_API_KEY",))
        self.assertEqual(data["credentials"]["mode"], "selected")
        credentials.configure(data, mode="none", clear=True)
        self.assertEqual(data["credentials"], {"mode": "none", "env": [], "vault": []})


class StandaloneSyncConfigTests(unittest.TestCase):
    def test_standalone_sync_config_preserves_user_files_and_merges_sdk(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = home / ".config/opencode"
            cfg.mkdir(parents=True)
            (cfg / "opencode.json").write_text('{"model": "custom/model"}\n')
            (cfg / "cli.json").write_text('{"theme": "dark"}\n')
            (cfg / "AGENTS.md").write_text("# My project notes\nKeep this.\n")
            user_plugin = cfg / "plugins/my-plugin"
            user_plugin.mkdir(parents=True)
            (user_plugin / "index.js").write_text("export default { id: 'mine' }\n")
            (cfg / "package.json").write_text(
                json.dumps({"dependencies": {"my-helper": "1.2.3"}})
            )

            archive = _make_tar_bytes(
                {
                    "AGENTS.md": b"\n\n# oc-box environment for this launch\nContainer note.\n",
                    "oc-box-profile.json": b'{"shell":"/bin/bash"}\n',
                    "plugins/oc-box-build-permissions/index.js": b"export default {}\n",
                    "plugins/oc-box-build-permissions/package.json": b'{"type":"module"}\n',
                    "plugins/oc-box-ui-state/index.js": b"export default {}\n",
                    "opencode.json": b'{"model":"should-not-overwrite"}\n',
                }
            )
            reused = sync_config.sync_config(
                str(home), archive, "2.5.1", standalone=True
            )
            self.assertFalse(reused)
            # User files preserved verbatim.
            self.assertEqual(
                (cfg / "opencode.json").read_text(), '{"model": "custom/model"}\n'
            )
            self.assertEqual((cfg / "cli.json").read_text(), '{"theme": "dark"}\n')
            self.assertEqual(
                (user_plugin / "index.js").read_text(),
                "export default { id: 'mine' }\n",
            )
            # AGENTS.md preserves user notes and appends container note once.
            agents = (cfg / "AGENTS.md").read_text()
            self.assertIn("# My project notes", agents)
            self.assertEqual(agents.count("# oc-box environment for this launch"), 1)
            # package.json preserves user dependency and adds pinned SDK + overrides.
            pkg = json.loads((cfg / "package.json").read_text())
            self.assertEqual(pkg["dependencies"]["my-helper"], "1.2.3")
            self.assertEqual(pkg["dependencies"]["@opencode/plugin"], "2.5.1")
            self.assertIn("@opencode/plugin@2.5.1", pkg.get("overrides", {}))
            # Owned runtime files updated.
            self.assertTrue((cfg / "oc-box-profile.json").is_file())
            self.assertTrue(
                (cfg / "plugins/oc-box-build-permissions/index.js").is_file()
            )
            self.assertTrue((cfg / "plugins/oc-box-ui-state/index.js").is_file())

            # Second pass does NOT duplicate AGENTS.md note, and removes stale ui-state if omitted.
            archive2 = _make_tar_bytes(
                {
                    "AGENTS.md": b"\n\n# oc-box environment for this launch\nContainer note.\n",
                    "oc-box-profile.json": b'{"shell":"/bin/bash","v":2}\n',
                    "plugins/oc-box-build-permissions/index.js": b"export default { v: 2 }\n",
                    "plugins/oc-box-build-permissions/package.json": b'{"type":"module"}\n',
                }
            )
            sync_config.sync_config(str(home), archive2, "2.5.1", standalone=True)
            self.assertEqual(
                (cfg / "AGENTS.md")
                .read_text()
                .count("# oc-box environment for this launch"),
                1,
            )
            self.assertFalse((cfg / "plugins/oc-box-ui-state").exists())
            self.assertEqual(
                (cfg / "opencode.json").read_text(), '{"model": "custom/model"}\n'
            )

    def test_standalone_sync_config_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = home / ".config/opencode"
            cfg.mkdir(parents=True)
            outside = home / "outside.txt"
            outside.write_text("secret")
            (cfg / "oc-box-profile.json").symlink_to(outside)
            archive = _make_tar_bytes({"oc-box-profile.json": b"{}\n"})
            with self.assertRaises(ValueError):
                sync_config.sync_config(str(home), archive, "2.5.1", standalone=True)


class StandaloneVersionAndConfigArchiveTests(unittest.TestCase):
    def test_validate_standalone_version_accepts_canonical_and_rejects_unsafe(self):
        self.assertEqual(box.validate_standalone_version("2.5.1"), "2.5.1")
        self.assertEqual(box.validate_standalone_version("v2.4.1"), "2.4.1")
        self.assertEqual(box.validate_standalone_version("1.19.5"), "1.19.5")
        for bad in (
            "latest",
            "2.5.1-beta.1",
            "3.0.0",
            "2.5",
            "2.5.1;rm -rf /",
            "https://evil.example/pkg.tgz",
            "",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(box.BoxError):
                    box.validate_standalone_version(bad)

    def test_old_standalone_pin_remains_readable_but_is_not_launchable(self):
        data = {"standalone": True, "opencode_version": "2.2.5"}
        self.assertEqual(
            box.validate_standalone_version(data["opencode_version"]), "2.2.5"
        )
        with patch.object(box, "detect_opencode_release") as detect:
            with self.assertRaisesRegex(ValueError, "at least stable 2.2.6"):
                box.resolve_workspace_version(data)
            detect.assert_not_called()

    def test_resolve_standalone_opencode_version_parses_npm_and_fails_closed(self):
        class _Resp:
            def __init__(self, body: bytes):
                self._body = body

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def read(self, n=-1):
                return self._body[:n] if n >= 0 else self._body

        with patch.object(
            box.urllib.request,
            "build_opener",
            return_value=MagicMock(
                open=MagicMock(
                    return_value=_Resp(b'{"name":"@opencode/cli","version":"2.5.2"}')
                )
            ),
        ):
            self.assertEqual(box.resolve_standalone_opencode_version(), "2.5.2")

        for bad_body in (
            b'{"version":"2.5.2-rc.1"}',
            b'{"version":"1.19.5"}',
            b"not-json",
            b"x" * (box._STANDALONE_NPM_MAX_BYTES + 2),
        ):
            with self.subTest(body=bad_body[:30]):
                with patch.object(
                    box.urllib.request,
                    "build_opener",
                    return_value=MagicMock(
                        open=MagicMock(return_value=_Resp(bad_body))
                    ),
                ):
                    with self.assertRaises(box.BoxError):
                        box.resolve_standalone_opencode_version()

    def test_config_archive_standalone_ignores_host_config_unless_seeded(self):
        with tempfile.TemporaryDirectory() as tmp:
            xdg_cfg = Path(tmp) / "host-cfg"
            host_oc = xdg_cfg / "opencode"
            (host_oc / "plugins/oc-box-ui-state").mkdir(parents=True)
            (host_oc / "opencode.json").write_text('{"secret_host": true}\n')
            (host_oc / "AGENTS.md").write_text("HOST SECRET INSTRUCTIONS\n")
            data = {
                "id": "e" * 32,
                "home": "/home/testuser",
                "opencode_version": "2.5.1",
                "standalone": True,
            }
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg_cfg)}):
                raw = box.config_archive(data)
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as arc:
                names = set(arc.getnames())
                self.assertNotIn("opencode.json", names)
                self.assertIn("oc-box-profile.json", names)
                self.assertIn("plugins/oc-box-build-permissions/index.js", names)
                self.assertIn("AGENTS.md", names)
                agents = arc.extractfile("AGENTS.md").read().decode()
                self.assertNotIn("HOST SECRET INSTRUCTIONS", agents)

            # With seed_host_config=True (without conflicting host oc-box-ui-state), host config IS seeded.
            (host_oc / "plugins/oc-box-ui-state").rmdir()
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg_cfg)}):
                seeded = box.config_archive(data, seed_host_config=True)
            with tarfile.open(fileobj=io.BytesIO(seeded), mode="r:gz") as arc:
                self.assertIn("opencode.json", set(arc.getnames()))
                agents = arc.extractfile("AGENTS.md").read().decode()
                self.assertIn("HOST SECRET INSTRUCTIONS", agents)


class StandaloneFailClosedAndLifecycleTests(unittest.TestCase):
    def _make_workspace(
        self, tmp: str, *, standalone: bool = True, version: str = "2.5.1"
    ):
        root = Path(tmp) / "state"
        project = Path(tmp) / "project"
        project.mkdir()
        with patch.object(box, "state_root", return_value=root):
            path, data = box.create_workspace(
                project,
                "debian",
                extra=(
                    {
                        "standalone": True,
                        "opencode_version": version,
                        "credentials": {"mode": "none", "env": [], "vault": []},
                    }
                    if standalone
                    else {"opencode_version": version}
                ),
            )
        return root, project, path, data

    def test_host_command_private_host_env_and_sync_sessions_fail_closed_for_standalone(
        self,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, path, data = self._make_workspace(tmp, standalone=True)
            with self.assertRaisesRegex(box.BoxError, "Standalone"):
                box.host_command(data, "auth", "export")
            with self.assertRaisesRegex(box.BoxError, "Standalone"):
                box.private_host_env(path, data)
            with self.assertRaisesRegex(box.BoxError, "Standalone"):
                box.sync_sessions(path, data)

    def test_create_standalone_validation_and_zero_host_opencode_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            project = Path(tmp) / "proj"
            project.mkdir()

            # Incompatible options refused cleanly.
            for argv in (
                ["start", "--standalone"],
                ["create", "--seed-config"],
                ["create", "--opencode-version", "2.5.1"],
                ["create", "--standalone", "--runtime-slots"],
                ["create", "--standalone", "--runtime-guard"],
                ["create", "--standalone", "--live-history-sync"],
                ["create", "--standalone", "--resume"],
                ["create", "--standalone", "--workspace", "a" * 32],
                ["create", "--standalone", "--opencode-version", "latest"],
            ):
                with self.subTest(argv=argv):
                    with self.assertRaises(box.BoxError):
                        box.main(argv)

            # Successful `oc-box create --standalone --opencode-version 2.5.1`
            # launches immediately (1.B) and NEVER calls detect_opencode_release or host opencode.
            launched = []

            def fake_launch(path, data, args, **_kw):
                launched.append((path, dict(data), args._create_no_start))
                return 0

            with (
                patch.object(box, "state_root", return_value=root),
                patch.object(
                    box,
                    "detect_opencode_release",
                    side_effect=AssertionError("host opencode probed"),
                ),
                patch.object(box, "check_backend") as check_backend,
                patch.object(box, "check_private_output"),
                patch.object(box, "refresh_workspace_identity"),
                patch.object(box, "launch", side_effect=fake_launch),
                patch.object(box, "validate_host_file_open"),
                patch.object(box, "configure_host_drop"),
                patch.object(box, "configure_host_clipboard_preferences"),
                patch.object(box, "configure_host_clipboard"),
                patch.object(box, "configure_features_sidebar"),
                patch.object(box, "configure_podman_options"),
                patch.object(
                    box, "automatic_upgrade", side_effect=AssertionError("skipped")
                )
                if False
                else contextlib.nullcontext(),
                patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
            ):
                rc = box.main(
                    [
                        "create",
                        "--standalone",
                        "--project",
                        str(project),
                        "--distro",
                        "debian",
                        "--opencode-version",
                        "2.5.1",
                    ]
                )
            self.assertEqual(rc, 0)
            check_backend.assert_called_once_with(feature="launch-standalone")
            self.assertEqual(len(launched), 1)
            ws_path, ws_data, no_start = launched[0]
            self.assertFalse(no_start)
            self.assertTrue(ws_data["standalone"])
            self.assertEqual(ws_data["opencode_version"], "2.5.1")
            self.assertEqual(
                ws_data["credentials"], {"mode": "none", "env": [], "vault": []}
            )

            # Second `create` on the same project refuses cleanly.
            with (
                patch.object(box, "state_root", return_value=root),
                patch.object(
                    box,
                    "detect_opencode_release",
                    side_effect=AssertionError("host opencode probed"),
                ),
                patch.object(box, "check_backend"),
            ):
                with self.assertRaisesRegex(box.BoxError, "already registered"):
                    box.main(["create", "--standalone", "--project", str(project)])

            # `oc-box sync` and `oc-box sync --persisted` refuse cleanly on standalone.
            for sync_argv in (
                ["sync", "--project", str(project)],
                ["sync", "--persisted", "--project", str(project)],
            ):
                with self.subTest(sync_argv=sync_argv):
                    with (
                        patch.object(box, "state_root", return_value=root),
                        patch.object(
                            box,
                            "detect_opencode_release",
                            side_effect=AssertionError("host opencode probed"),
                        ),
                        patch.object(box, "check_backend"),
                    ):
                        with self.assertRaisesRegex(box.BoxError, "Standalone"):
                            box.main(sync_argv)

    def test_launch_client_standalone_skips_live_sync_and_host_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, path, data = self._make_workspace(tmp, standalone=True)
            owner = workspace_service.Owner.__new__(workspace_service.Owner)
            owner.connection = {
                "url": "http://127.0.0.1:42424",
                "password": "p" * 48,
                "workspace": data["id"],
            }
            owner.ready = True
            owner.closing = True
            owner.clients = 0
            owner._named_stop_token = None
            owner._guest_stop_token = None
            owner._stop_token = None
            owner.child = None
            owner.publish = MagicMock()
            owner.wait_clients = MagicMock()
            owner.set_live_history_sync = MagicMock()

            args = box.parser().parse_args(["start"])
            with (
                patch.object(
                    box, "refresh_sessions", return_value={"last": "ses_local_1"}
                ) as refresh_mock,
                patch.object(
                    box,
                    "sync_sessions",
                    side_effect=AssertionError("host sync must not run"),
                ),
                patch.object(
                    workspace_service, "client_command", return_value=["/usr/bin/true"]
                ),
                patch.object(box, "run_native_tui", return_value=0),
                patch.object(
                    workspace_service, "cancel_background_jobs_on_exit"
                ) as cancel_bg,
                patch.object(workspace_service, "wait_history") as wait_hist,
                patch.object(box, "effective_host_file_open", return_value=False),
                patch.object(box, "effective_host_drop", return_value=False),
                patch.object(box, "effective_host_clipboard", return_value=False),
                patch.object(box, "effective_features_sidebar", return_value=True),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = box.launch_client(path, data, args, "2.5.1", None, owner)
            self.assertEqual(rc, 0)
            owner.set_live_history_sync.assert_called_once_with(False)
            cancel_bg.assert_called_once()
            wait_hist.assert_called_once()
            # Called once at startup and once on clean standalone exit.
            self.assertEqual(refresh_mock.call_count, 2)

            # Features sidebar reports standalone state.
            payload = box._client_features_sidebar_payload(
                args, data, owner.connection, ui_owner=True, live_sync_active=False
            )
            self.assertEqual(payload["features"]["live_history_sync"], "standalone")

    def test_reset_opencode_version_on_standalone_and_refusal_on_ordinary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _, path, data = self._make_workspace(
                tmp, standalone=True, version="2.4.1"
            )
            args = box.parser().parse_args(["reset", "--opencode-version", "2.5.1"])
            req = workspace_reset.request(box, args, data)
            self.assertEqual(req.mode, "opencode-version")
            self.assertEqual(req.settings, {"opencode_version": "2.5.1"})

            # Running container is refused.
            with patch.object(
                box,
                "inspect_owned",
                return_value={
                    "State": {"Running": True, "Paused": False, "Status": "running"}
                },
            ):
                with self.assertRaisesRegex(box.BoxError, "stopped"):
                    workspace_reset.apply_opencode_version(box, path, data, req)

            # Stopped container succeeds and persists new pinned version.
            with (
                patch.object(
                    box,
                    "inspect_owned",
                    return_value={
                        "State": {"Running": False, "Paused": False, "Status": "exited"}
                    },
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    workspace_reset.apply_opencode_version(box, path, data, req), 0
                )
            self.assertEqual(box.read_json(path)["opencode_version"], "2.5.1")

            # Ordinary non-standalone workspace refuses --opencode-version.
            ordinary = {**data, "standalone": False}
            with self.assertRaisesRegex(box.BoxError, "standalone"):
                workspace_reset.request(box, args, ordinary)

    def test_purge_standalone_requires_no_host_opencode_and_refuses_delete_sessions(
        self,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root, project, path, data = self._make_workspace(tmp, standalone=True)
            args_del = box.parser().parse_args(["purge", "--delete-sessions", "--yes"])
            with (
                patch.object(box, "state_root", return_value=root),
                patch.object(
                    dependencies,
                    "require",
                    side_effect=AssertionError("history dep checked"),
                ),
                patch.object(
                    box,
                    "detect_opencode_release",
                    side_effect=AssertionError("host opencode probed"),
                ),
            ):
                with self.assertRaisesRegex(box.BoxError, "--delete-sessions"):
                    box.purge(path, data, args_del, before_effects=lambda: None)

            args_plain = box.parser().parse_args(["purge", "--yes"])
            out = io.StringIO()
            with (
                patch.object(box, "state_root", return_value=root),
                patch.object(
                    dependencies,
                    "require",
                    side_effect=AssertionError("history dep checked"),
                ),
                patch.object(
                    box,
                    "detect_opencode_release",
                    side_effect=AssertionError("host opencode probed"),
                ),
                patch.object(
                    box, "sync_sessions", side_effect=AssertionError("host sync ran")
                ),
                patch.object(
                    box,
                    "retain_archive_provenance",
                    side_effect=AssertionError("host archive retained"),
                ),
                patch.object(box, "stop_container") as stop_mock,
                patch.object(box, "remove_resources") as rm_mock,
                contextlib.redirect_stdout(out),
            ):
                box.purge(path, data, args_plain, before_effects=lambda: None)
            stop_mock.assert_called_once()
            rm_mock.assert_called_once()
            self.assertFalse(path.parent.exists())
            self.assertTrue(project.is_dir())
            self.assertIn("standalone container conversations removed", out.getvalue())

    def test_backup_safe_config_and_manifest_preserve_standalone(self):
        from oc_box import status_report, tui_storage

        data = {
            "id": "f" * 32,
            "distro": "debian",
            "image": box.DISTROS["debian"][0],
            "project": "/tmp/demo-project",
            "container": "oc-box-" + "f" * 32,
            "home_volume": "oc-box-home-" + "f" * 32,
            "home": "/home/testuser",
            "cpus": "4",
            "memory": "8g",
            "pids": 2048,
            "created": 1700000000,
            "ready": True,
            "standalone": True,
            "opencode_version": "2.5.1",
            "credentials": {"mode": "none", "env": [], "vault": []},
        }
        cfg = backups.safe_config(data)
        self.assertTrue(cfg["standalone"])
        self.assertEqual(cfg["opencode_version"], "2.5.1")
        self.assertEqual(cfg["credentials"], {"mode": "none", "env": [], "vault": []})

        # validate_manifest accepts valid standalone manifest and rejects prerelease or missing version.
        base_manifest = {
            "version": 1,
            "kind": "portable",
            "created_at": "2026-12-13T00:00:00Z",
            "architecture": "x86_64",
            "source_workspace_id": "f" * 32,
            "project": "/tmp/demo-project",
            "container_project": "/tmp/demo-project",
            "configuration": cfg,
            "sessions": {"sessions": [], "last": None},
            "image_id": None,
            "expanded_byte_limit": 1024 * 1024,
            "components": ["project.age", "home.age", "registry.age", "manifest.age"],
        }
        backups.validate_manifest(box, base_manifest)
        for bad_cfg in (
            {**cfg, "standalone": "yes"},
            {k: v for k, v in cfg.items() if k != "opencode_version"},
            {**cfg, "opencode_version": "2.5.1-beta.1"},
        ):
            with self.subTest(bad_cfg=bad_cfg):
                with self.assertRaises(backups.BackupError):
                    backups.validate_manifest(
                        box, {**base_manifest, "configuration": bad_cfg}
                    )

        # features_sidebar Python encoder admits "standalone" state on live_history_sync.
        encoded = workspace_service._encode_features_sidebar(
            {
                "v": 1,
                "role": "owner",
                "version": "1.9.1490",
                "features": {
                    "host_drop": "off",
                    "host_clipboard": "off",
                    "host_file_open": "off",
                    "image_preview": "off",
                    "live_history_sync": "standalone",
                    "activity_timeline": "off",
                    "inline_timestamps": "off",
                },
            }
        )
        self.assertIn('"live_history_sync":"standalone"', encoded)

        # status_report projects standalone and omits "Host archive:" in human output.
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / ("f" * 32)
            ws_dir.mkdir()
            ws_path = ws_dir / "workspace.json"
            ws_path.write_text(json.dumps(data))
            report = status_report.collect_workspace(
                ws_path,
                data,
                podman=lambda *_a, **_kw: MagicMock(returncode=1, stdout="", stderr=""),
                session_state=lambda _p: {"sessions": ["ses_1"], "last": "ses_1"},
                now=1700000001,
                include_storage=False,
            )
            self.assertTrue(report["standalone"])
            self.assertEqual(report["opencode_version"], "2.5.1")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                status_report.print_report(
                    {"sampled_at": "2026-12-13T00:00:00Z", "workspaces": [report]}
                )
            text = out.getvalue()
            self.assertIn("Mode: standalone (OpenCode 2.5.1)", text)
            self.assertIn("History: local container volume only", text)
            self.assertNotIn("Host archive:", text)

            # TUI storage purge review warns about permanent deletion of standalone container data.
            root = Path(tmp) / "tui-state"
            tui_proj = Path(tmp) / "tui-proj"
            tui_proj.mkdir()
            with patch.object(box, "state_root", return_value=root):
                _, sdata = box.create_workspace(
                    tui_proj,
                    "debian",
                    extra={
                        "standalone": True,
                        "opencode_version": "2.5.1",
                        "credentials": {"mode": "none", "env": [], "vault": []},
                    },
                )
                review = tui_storage.prepare_workspace_purge(box, sdata["id"])
            self.assertEqual(
                review.review_text, tui_storage.STANDALONE_WORKSPACE_PURGE_REVIEW
            )
            self.assertIn("not mirrored to host opencode", review.review_text.lower())

    def test_security_review_regressions_isolation_symlinks_redirects_and_paused_reset(
        self,
    ):
        import http.client
        from oc_box import studio_init_offer

        with tempfile.TemporaryDirectory() as tmp:
            root, project, path, data = self._make_workspace(tmp, standalone=True)
            data["ready"] = True

            # 1. studio_init_offer must skip standalone workspaces without probing host opencode.
            args_start = box.parser().parse_args(["start"])
            with (
                patch.object(
                    box,
                    "detect_opencode_release",
                    side_effect=AssertionError("host opencode probed"),
                ),
                studio_init_offer.owning_review(box, path, data, args_start) as offered,
            ):
                self.assertIsNone(offered)

            # 2. container_env omits LEMONADE_BASE_URL, host API keys, and invalid host pass_env in none mode.
            bad_xdg = Path(tmp) / "bad-xdg"
            (bad_xdg / "oc-box").mkdir(parents=True)
            (bad_xdg / "oc-box/config.json").write_text(
                json.dumps({"pass_env": ["not-valid-name!"]})
            )
            with patch.dict(
                os.environ,
                {
                    "XDG_CONFIG_HOME": str(bad_xdg),
                    "OPENAI_API_KEY": "sk-host-secret",
                    "LEMONADE_BASE_URL": "http://localhost:13305/api/v1",
                    "COLORTERM": "truecolor",
                    "LANG": "C.UTF-8",
                },
                clear=False,
            ):
                cenv = box.container_env(data)
            self.assertNotIn("LEMONADE_BASE_URL", cenv)
            self.assertNotIn("OPENAI_API_KEY", cenv)
            self.assertEqual(cenv["COLORTERM"], "truecolor")

            # 3. _sync_standalone_config refuses symlinked intermediate plugins/ dir and symlinked package.json.
            home_sym = Path(tmp) / "home-sym"
            cfg_sym = home_sym / ".config/opencode"
            cfg_sym.mkdir(parents=True)
            victim = Path(tmp) / "victim-dir"
            (victim / "oc-box-build-permissions").mkdir(parents=True)
            sentinel = victim / "oc-box-build-permissions/keep.txt"
            sentinel.write_text("do-not-delete")
            (cfg_sym / "plugins").symlink_to(victim)
            arc = _make_tar_bytes({"oc-box-profile.json": b"{}\n"})
            with self.assertRaises(ValueError):
                sync_config.sync_config(str(home_sym), arc, "2.5.1", standalone=True)
            self.assertTrue(sentinel.is_file())

            home_pkg = Path(tmp) / "home-pkg"
            cfg_pkg = home_pkg / ".config/opencode"
            cfg_pkg.mkdir(parents=True)
            outside_pkg = Path(tmp) / "outside-pkg.json"
            outside_pkg.write_text('{"dependencies":{"evil":"1.0.0"}}')
            (cfg_pkg / "package.json").symlink_to(outside_pkg)
            with self.assertRaises(ValueError):
                sync_config.sync_config(str(home_pkg), arc, "2.5.1", standalone=True)

            # 4. resolve_standalone_opencode_version catches HTTPException and rejects redirects/non-200.
            with patch.object(
                box.urllib.request,
                "build_opener",
                return_value=MagicMock(
                    open=MagicMock(side_effect=http.client.BadStatusLine("bad"))
                ),
            ):
                with self.assertRaises(box.BoxError):
                    box.resolve_standalone_opencode_version()

            # 5. _launch_persisted_sync fails closed on standalone workspaces.
            with self.assertRaisesRegex(box.BoxError, "Standalone"):
                box._launch_persisted_sync(path, data, "2.5.1")

            # 6. apply_opencode_version refuses paused containers (Running=False, Paused=True).
            req = workspace_reset.Request(
                "opencode-version", {"opencode_version": "2.4.1"}
            )
            with patch.object(
                box,
                "inspect_owned",
                return_value={
                    "State": {"Running": False, "Paused": True, "Status": "paused"}
                },
            ):
                with self.assertRaisesRegex(box.BoxError, "stopped"):
                    workspace_reset.apply_opencode_version(box, path, data, req)

            # 7. oc-box list still emits marker-missing repair warning for standalone workspaces.
            (project / box.MARKER).unlink()
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with (
                patch.object(box, "state_root", return_value=root),
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                self.assertEqual(box.main(["list"]), 0)
            self.assertIn("marker missing (standalone)", stdout_buf.getvalue())
            self.assertIn("oc-box repair --workspace", stderr_buf.getvalue())

    def test_verify_runtime_artifact_checks_pinning_tamper_refusal_reset_and_backups(
        self,
    ):
        from oc_box import status_report

        digest_a = "a" * 64
        digest_b = "b" * 64

        # CLI validation: --verify-runtime refused on start, non-standalone create, or V1.
        for bad_argv in (
            ["start", "--verify-runtime"],
            ["create", "--verify-runtime"],
            ["create", "--standalone", "--no-verify-runtime"],
            [
                "create",
                "--standalone",
                "--opencode-version",
                "1.19.5",
                "--verify-runtime",
            ],
        ):
            with self.subTest(argv=bad_argv):
                with self.assertRaises(box.BoxError):
                    box.main(bad_argv)

        with tempfile.TemporaryDirectory() as tmp:
            root, project, path, data = self._make_workspace(tmp, standalone=True)
            data["verify_runtime"] = True
            box.atomic_json(path, data)

            # First install fetches official digest, runs isolated _INSTALL_SOURCE + materialize,
            # checks --version, and ONLY THEN pins runtime_digest!
            run_calls = []

            def fake_run(argv, **_kw):
                run_calls.append(argv)
                if isinstance(argv, list) and "--version" in argv:
                    return MagicMock(returncode=0, stdout="2.5.1\n", stderr="")
                return MagicMock(returncode=0, stdout="", stderr="")

            with (
                patch.object(
                    box, "verify_standalone_official_digest", return_value=digest_a
                ) as official_mock,
                patch.object(
                    box,
                    "_standalone_container_digest",
                    side_effect=[None, digest_a, digest_a],
                ) as fp_mock,
                patch.object(box, "run", side_effect=fake_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                box.ensure_opencode_version(data, "2.5.1", path=path)
            official_mock.assert_called_once_with("2.5.1", musl=False)
            self.assertEqual(fp_mock.call_count, 3)
            install_cmds = [
                cmd for cmd in run_calls if box.runtime_safeguard._INSTALL_SOURCE in cmd
            ]
            self.assertEqual(len(install_cmds), 1, run_calls)
            self.assertEqual(
                install_cmds[0][:6],
                [
                    "podman",
                    "--remote=false",
                    "exec",
                    "--workdir",
                    "/",
                    data["container"],
                ],
            )
            self.assertIn("--ignore-scripts", box.runtime_safeguard._INSTALL_SOURCE)
            self.assertEqual(data["runtime_digest"], digest_a)
            self.assertEqual(box.read_json(path)["runtime_digest"], digest_a)

            # Failed --version check after install must NOT persist runtime_digest.
            unpinned_data = {**data}
            unpinned_data.pop("runtime_digest", None)
            box.atomic_json(path, unpinned_data)
            with (
                patch.object(
                    box, "verify_standalone_official_digest", return_value=digest_a
                ),
                patch.object(
                    box,
                    "_standalone_container_digest",
                    side_effect=[None, digest_a, digest_a],
                ),
                patch.object(
                    box,
                    "run",
                    side_effect=lambda argv, **_kw: MagicMock(
                        returncode=0,
                        stdout="2.4.0\n" if "--version" in argv else "",
                        stderr="",
                    ),
                ),
            ):
                with self.assertRaisesRegex(box.BoxError, "version mismatch"):
                    box.ensure_opencode_version(unpinned_data, "2.5.1", path=path)
            self.assertNotIn("runtime_digest", unpinned_data)
            self.assertNotIn("runtime_digest", box.read_json(path))
            box.atomic_json(path, data)

            # Subsequent warm launch verifies locally offline (no npm registry call)!
            with (
                patch.object(
                    box,
                    "verify_standalone_official_digest",
                    side_effect=AssertionError(
                        "should verify offline via pinned digest"
                    ),
                ),
                patch.object(
                    box, "_standalone_container_digest", return_value=digest_a
                ),
                patch.object(box, "run", side_effect=fake_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                box.ensure_opencode_version(data, "2.5.1", path=path)

            # Tampered container binary (wrong ELF digest OR None from deleted/script/symlink hijack)
            # MUST FAIL CLOSED without touching npm!
            for tampered_observed in (digest_b, None):
                with self.subTest(observed=tampered_observed):
                    with (
                        patch.object(
                            box,
                            "verify_standalone_official_digest",
                            side_effect=AssertionError(
                                "must fail closed before network"
                            ),
                        ),
                        patch.object(
                            box,
                            "_standalone_container_digest",
                            return_value=tampered_observed,
                        ),
                        patch.object(
                            box,
                            "run",
                            side_effect=AssertionError(
                                "must not run or reinstall tampered binary"
                            ),
                        ),
                    ):
                        with self.assertRaisesRegex(box.BoxError, "pinned SHA-256"):
                            box.ensure_opencode_version(data, "2.5.1", path=path)

            # Corrupted runtime_digest in workspace.json MUST fail closed (no network fallback).
            corrupted_data = {**data, "runtime_digest": "not-a-valid-sha256"}
            with (
                patch.object(
                    box,
                    "verify_standalone_official_digest",
                    side_effect=AssertionError("must fail closed before network"),
                ),
                patch.object(
                    box,
                    "_standalone_container_digest",
                    side_effect=AssertionError(
                        "must fail closed before container exec"
                    ),
                ),
            ):
                with self.assertRaisesRegex(box.BoxError, "runtime_digest"):
                    box.ensure_opencode_version(corrupted_data, "2.5.1", path=path)

            # Alpine standalone passes musl=True AND FINGERPRINT_SOURCE.platform_package()
            # handles os.confstr raising ValueError or OSError(EINVAL) on musl libc!
            from oc_box import native_preflight

            fp_ns = {}
            exec(
                native_preflight.FINGERPRINT_SOURCE.split(
                    '\n\nif __name__ == "__main__":', 1
                )[0],
                fp_ns,
            )
            for exc in (
                ValueError("unrecognized configuration name"),
                OSError(22, "EINVAL"),
            ):
                with self.subTest(confstr_exc=type(exc).__name__):
                    with patch.object(fp_ns["os"], "confstr", side_effect=exc):
                        pkg = fp_ns["platform_package"]()
                    self.assertTrue(pkg.endswith("-musl"), pkg)
            with self.assertRaises(ValueError):
                fp_ns["platform_package"](glibc_runtime=True, musl_runtime=True)

            alpine_data = {
                **data,
                "distro": "alpine",
            }
            alpine_data.pop("runtime_digest", None)
            with (
                patch.object(
                    box, "verify_standalone_official_digest", return_value=digest_b
                ) as musl_mock,
                patch.object(
                    box, "_standalone_container_digest", return_value=digest_b
                ),
                patch.object(box, "run", side_effect=fake_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                box.ensure_opencode_version(alpine_data, "2.5.1")
            musl_mock.assert_called_once_with("2.5.1", musl=True)

            # Bare --recreate on a standalone workspace clears stale runtime_digest while keeping verify_runtime.
            req_recreate = workspace_reset.request(
                box,
                box.parser().parse_args(["reset", "--recreate"]),
                data,
            )
            desired_recreate = workspace_reset.settings_for_recreation(
                data, req_recreate, box.DISTROS
            )
            self.assertTrue(desired_recreate["verify_runtime"])
            self.assertNotIn("runtime_digest", desired_recreate)

            # Reset --opencode-version clears stale runtime_digest; reset --no-verify-runtime disables both.
            req_ver = workspace_reset.request(
                box,
                box.parser().parse_args(["reset", "--opencode-version", "2.4.1"]),
                data,
            )
            with (
                patch.object(
                    box,
                    "inspect_owned",
                    return_value={
                        "State": {"Running": False, "Paused": False, "Status": "exited"}
                    },
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                workspace_reset.apply_opencode_version(box, path, data, req_ver)
            saved_after_ver = box.read_json(path)
            self.assertEqual(saved_after_ver["opencode_version"], "2.4.1")
            self.assertTrue(saved_after_ver["verify_runtime"])
            self.assertNotIn("runtime_digest", saved_after_ver)

            # Switching to 1.x while verify_runtime=True requires --no-verify-runtime
            # (enforced in both request() and direct apply_opencode_version() calls).
            with self.assertRaisesRegex(box.BoxError, "--no-verify-runtime"):
                workspace_reset.request(
                    box,
                    box.parser().parse_args(["reset", "--opencode-version", "1.19.5"]),
                    saved_after_ver,
                )
            with (
                patch.object(
                    box,
                    "inspect_owned",
                    return_value={
                        "State": {"Running": False, "Paused": False, "Status": "exited"}
                    },
                ),
                self.assertRaisesRegex(box.BoxError, "--no-verify-runtime"),
            ):
                workspace_reset.apply_opencode_version(
                    box,
                    path,
                    saved_after_ver,
                    workspace_reset.Request(
                        "opencode-version", {"opencode_version": "1.19.5"}, {}, {}, {}
                    ),
                )

            req_off = workspace_reset.request(
                box,
                box.parser().parse_args(["reset", "--no-verify-runtime"]),
                saved_after_ver,
            )
            with (
                patch.object(
                    box,
                    "inspect_owned",
                    return_value={
                        "State": {"Running": False, "Paused": False, "Status": "exited"}
                    },
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                workspace_reset.apply_opencode_version(
                    box, path, saved_after_ver, req_off
                )
            saved_off = box.read_json(path)
            self.assertNotIn("verify_runtime", saved_off)
            self.assertNotIn("runtime_digest", saved_off)

            # Backup safe_config / validate_manifest / status_report preserve verify_runtime + runtime_digest.
            cfg = backups.safe_config(data)
            self.assertTrue(cfg["verify_runtime"])
            self.assertEqual(cfg["runtime_digest"], digest_a)
            manifest = {
                "version": 1,
                "kind": "full",
                "created_at": "2026-12-13T00:00:00Z",
                "architecture": "x86_64",
                "source_workspace_id": data["id"],
                "project": data["project"],
                "container_project": data["project"],
                "configuration": cfg,
                "sessions": {"sessions": [], "last": None},
                "image_id": "sha256:" + "1" * 64,
                "expanded_byte_limit": 1024 * 1024,
                "components": [
                    "project.age",
                    "home.age",
                    "registry.age",
                    "image.age",
                    "manifest.age",
                ],
            }
            backups.validate_manifest(box, manifest)
            with self.assertRaises(backups.BackupError):
                backups.validate_manifest(
                    box,
                    {
                        **manifest,
                        "configuration": {**cfg, "runtime_digest": "not-a-sha"},
                    },
                )

            rep = status_report.collect_workspace(
                path,
                data,
                podman=lambda *_a, **_kw: MagicMock(returncode=1, stdout="", stderr=""),
                session_state=lambda _p: {"sessions": [], "last": None},
                now=1700000001,
                include_storage=False,
            )
            self.assertTrue(rep["verify_runtime"])
            self.assertEqual(rep["runtime_digest"], digest_a)
            s_out = io.StringIO()
            with contextlib.redirect_stdout(s_out):
                status_report.print_report(
                    {"sampled_at": "2026-12-13T00:00:00Z", "workspaces": [rep]}
                )
            self.assertIn(
                f"Runtime artifact verification: verified ({digest_a[:12]})",
                s_out.getvalue(),
            )
            bad_rep = status_report.collect_workspace(
                path,
                {**data, "runtime_digest": "bad\x1b[31mdigest123456"},
                podman=lambda *_a, **_kw: MagicMock(returncode=1, stdout="", stderr=""),
                session_state=lambda _p: {"sessions": [], "last": None},
                now=1700000001,
                include_storage=False,
            )
            self.assertIsNone(bad_rep["runtime_digest"])
            bad_out = io.StringIO()
            with contextlib.redirect_stdout(bad_out):
                status_report.print_report(
                    {
                        "sampled_at": "2026-12-13T00:00:00Z",
                        "workspaces": [
                            {**bad_rep, "runtime_digest": "bad\x1b[31mdigest"}
                        ],
                    }
                )
            self.assertIn("enabled (pending first launch)", bad_out.getvalue())
            self.assertNotIn("\x1b", bad_out.getvalue())


if __name__ == "__main__":
    unittest.main()
