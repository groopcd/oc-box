"""Owner-only global-vault lifecycle contracts; no actual Podman or host state."""

import contextlib
import errno
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
from unittest import TestCase
from unittest.mock import patch

from oc_box import (
    credentials,
    oc_box as box,
    opencode_v2_io,
    vault,
    workspace_service,
)

PREFERRED_TEMP = Path("/tmp/opencode")


class GlobalVaultLaunchTests(TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="oc-box-global-launch-",
            dir=PREFERRED_TEMP if PREFERRED_TEMP.is_dir() else None,
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = patch.dict(
            os.environ,
            {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(self.root / "home"),
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "XDG_DATA_HOME": str(self.root / "data"),
                "XDG_STATE_HOME": str(self.root / "state"),
                "XDG_RUNTIME_DIR": str(self.root / "runtime"),
                "OC_BOX_STATE_HOME": str(self.root / "registry"),
                "OC_BOX_CONTAINER": "0",
                "BRAVE_API_KEY": "synthetic-ambient-brave",
                "UNRELATED_TOKEN": "synthetic-ambient-unrelated",
            },
            clear=True,
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.project = self.root / "project with spaces"
        self.project.mkdir()
        (self.root / "runtime").mkdir(mode=0o700)
        self.value = "synthetic-global-value-not-a-real-key"
        # Presence is real; the decrypt/prompt operation is mocked below. This
        # placeholder never contains a plaintext secret or any real user data.
        target = vault.vault_path()
        target.parent.mkdir(parents=True, mode=0o700)
        target.write_text("{}")
        target.chmod(0o600)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(box, "check_backend"))
        self.stack.enter_context(
            patch.object(workspace_service, "controller_running", return_value=False)
        )
        self.release = self.stack.enter_context(
            patch.object(box, "detect_opencode_release", return_value="2.2.6")
        )
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def existing(self, release="2.2.6"):
        path, data = box.create_workspace(self.project, "tumbleweed")
        data.update(opencode_version=release, ready=True, devices=[], podman_args=[])
        box.atomic_json(path, data)
        return path, data

    def test_first_import_receives_global_values_before_export_or_container_work(self):
        observed = []

        def launch(path, data, args):
            self.assertEqual(args._opencode_release, "2.2.6")
            self.assertEqual(args.import_session, "ses_synthetic_connect")
            env = box.container_env(data)
            self.assertEqual(env["BRAVE_API_KEY"], self.value)
            self.assertNotIn("UNRELATED_TOKEN", env)
            self.assertNotIn(self.value, json.dumps(data))
            self.assertNotIn(self.value, json.dumps(vars(args), default=str))
            self.assertNotIn(self.value, path.read_text())
            self.assertNotIn("BRAVE_API_KEY", path.read_text())
            observed.append(data["id"])
            return 0

        with (
            patch.object(
                vault, "select_all", side_effect=lambda: {"BRAVE_API_KEY": self.value}
            ) as unlock,
            patch.object(box, "launch_environment", side_effect=launch),
        ):
            self.assertEqual(
                box.main(
                    [
                        "--project",
                        str(self.project),
                        "--import-session",
                        "ses_synthetic_connect",
                    ]
                ),
                0,
            )
        unlock.assert_called_once()
        self.release.assert_called_once()
        self.assertEqual(len(observed), 1)
        self.assertFalse(credentials.is_active({"id": observed[0]}))
        self.assertEqual(os.environ["BRAVE_API_KEY"], "synthetic-ambient-brave")

    def test_failed_first_unlock_keeps_original_files_without_starting_or_exporting(
        self,
    ):
        original = self.project / "important.txt"
        original.write_text("synthetic project content")
        with (
            patch.object(
                vault, "select_all", side_effect=vault.VaultError("unable to unlock")
            ),
            patch.object(box, "launch_environment") as launch,
            patch.object(box, "export_host_session") as export,
            self.assertRaisesRegex(box.BoxError, "unable to unlock"),
        ):
            box.main(
                [
                    "--project",
                    str(self.project),
                    "--import-session",
                    "ses_synthetic_connect",
                ]
            )
        launch.assert_not_called()
        export.assert_not_called()
        self.assertEqual(original.read_text(), "synthetic project content")
        path, data = box.find_workspace(self.project)
        self.assertTrue(path.is_file())
        self.assertNotIn("credentials", data)
        self.assertNotIn(self.value, path.read_text())

    def test_reset_uses_current_major_before_global_unlock_or_destruction(self):
        path, data = self.existing("1.19.5")
        before = path.read_bytes()
        with (
            patch.object(
                vault, "select_all", side_effect=vault.VaultError("unable to unlock")
            ) as unlock,
            patch.object(box, "remove_resources") as remove,
            patch.object(box, "launch_environment") as launch,
            self.assertRaisesRegex(box.BoxError, "unable to unlock"),
        ):
            box.main(["reset", "--workspace", data["id"]])
        unlock.assert_called_once()
        remove.assert_not_called()
        launch.assert_not_called()
        self.assertEqual(path.read_bytes(), before)

    def test_cli_switch_during_reset_is_rejected_before_resource_removal(self):
        path, data = self.existing()
        before = path.read_bytes()
        self.release.side_effect = ["2.2.6", "1.19.5"]
        with (
            patch.object(
                vault, "select_all", side_effect=lambda: {"BRAVE_API_KEY": self.value}
            ),
            patch.object(box, "remove_resources") as remove,
            self.assertRaisesRegex(box.BoxError, "release changed"),
        ):
            box.main(["reset", "--workspace", data["id"]])
        remove.assert_not_called()
        self.assertEqual(path.read_bytes(), before)
        self.assertFalse(credentials.is_active(data))

    def test_oversized_global_environment_aborts_reset_before_resource_removal(self):
        path, data = self.existing()
        before = path.read_bytes()
        values = {
            f"FIXTURE_{index}_TOKEN": "x" * vault.MAX_SECRET for index in range(16)
        }
        with (
            patch.object(vault, "select_all", return_value=values),
            patch.object(box, "remove_resources") as remove,
            self.assertRaisesRegex(box.BoxError, "environment size limit"),
        ):
            box.main(["reset", "--workspace", data["id"]])
        remove.assert_not_called()
        self.assertEqual(values, {})
        self.assertEqual(path.read_bytes(), before)
        self.assertFalse(credentials.is_active(data))

    def test_no_vault_is_one_launch_compatibility_not_a_saved_policy(self):
        path, data = self.existing()
        before = path.read_bytes()

        def launch(path, data, args):
            env = box.container_env(data)
            self.assertEqual(env["BRAVE_API_KEY"], "synthetic-ambient-brave")
            self.assertEqual(env["UNRELATED_TOKEN"], "synthetic-ambient-unrelated")
            self.assertNotIn("credentials", data)
            self.assertTrue(args.no_vault)
            return 0

        with (
            patch.object(vault, "select_all") as unlock,
            patch.object(box, "launch_environment", side_effect=launch),
        ):
            self.assertEqual(box.main(["--workspace", data["id"], "--no-vault"]), 0)
        unlock.assert_not_called()
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(credentials.policy(data)["mode"], "vault")

    def test_missing_private_capture_refuses_fresh_v2_before_registration_or_unlock(
        self,
    ):
        for command in ("start", "web"):
            for no_vault in (False, True):
                with (
                    self.subTest(command=command, no_vault=no_vault),
                    patch.object(
                        box.private_memory,
                        "create",
                        side_effect=OSError(errno.ENOSYS, "synthetic-private-error"),
                    ),
                    patch.object(vault, "select_all") as unlock,
                    patch.object(box, "create_workspace") as create,
                    patch.object(box, "start_container") as start,
                    patch.object(box, "remove_resources") as remove,
                    patch.object(workspace_service, "preflight_port"),
                    self.assertRaises(box.BoxError) as error,
                ):
                    box.main(
                        [command, "--project", str(self.project)]
                        + (["--no-vault"] if no_vault else [])
                    )
                for mocked in (unlock, create, start, remove):
                    mocked.assert_not_called()
                self.assertIn("memfd", str(error.exception))
                self.assertNotIn("synthetic-private-error", str(error.exception))
                self.assertFalse((self.project / box.MARKER).exists())

    def test_private_capture_refusal_preserves_existing_v2_for_all_owning_paths(self):
        path, data = self.existing()
        before = path.read_bytes()
        for command, no_vault in (
            ("start", False),
            ("start", True),
            ("reset", False),
            ("reset", True),
            ("web", False),
            ("web", True),
            ("sync", False),
        ):
            with (
                self.subTest(command=command, no_vault=no_vault),
                patch.object(
                    box.private_memory,
                    "create",
                    side_effect=PermissionError(errno.EPERM, "synthetic-private-error"),
                ),
                patch.object(vault, "select_all") as unlock,
                patch.object(box, "start_container") as start,
                patch.object(box, "remove_resources") as remove,
                patch.object(box, "prepare_runtime") as prepare,
                patch.object(workspace_service, "preflight_port"),
                self.assertRaises(box.BoxError),
            ):
                box.main(
                    [command, "--workspace", data["id"]]
                    + (["--no-vault"] if no_vault else [])
                )
            for mocked in (unlock, start, remove, prepare):
                mocked.assert_not_called()
            self.assertEqual(path.read_bytes(), before)
            self.assertFalse(credentials.is_active(data))

    def test_selected_env_reset_checks_actual_v2_before_deleting_v1_container(self):
        path, data = self.existing("1.19.5")
        credentials.configure(data, mode="env")
        box.atomic_json(path, data)
        before = path.read_bytes()
        with (
            patch.object(
                box.private_memory,
                "create",
                side_effect=OSError(errno.ENOSYS, "unavailable"),
            ),
            patch.object(box, "remove_resources") as remove,
            patch.object(box, "start_container") as start,
            self.assertRaises(box.BoxError),
        ):
            box.main(["reset", "--workspace", data["id"]])
        remove.assert_not_called()
        start.assert_not_called()
        self.assertEqual(path.read_bytes(), before)

    def test_ordinary_v1_and_v2_client_attach_do_not_require_private_output(self):
        path, data = self.existing()
        credentials.configure(data, mode="env")
        box.atomic_json(path, data)
        self.release.return_value = "1.19.5"
        with (
            patch.object(
                box,
                "check_private_output",
                side_effect=AssertionError("private capture not needed"),
            ),
            patch.object(box, "start_container"),
            patch.object(box, "prepare_runtime"),
            patch.object(box, "launch_client", return_value=0),
            patch.object(box, "stop_container"),
        ):
            self.assertEqual(box.main(["--workspace", data["id"]]), 0)
        self.assertEqual(box.read_json(path)["opencode_version"], "1.19.5")
        box.atomic_json(path, data)
        with (
            patch.object(workspace_service, "controller_running", return_value=True),
            patch.object(workspace_service, "attach") as attach,
            patch.object(workspace_service, "client_command", return_value=[]),
            patch.object(box, "run_tui", return_value=0),
            patch.object(
                box,
                "check_private_output",
                side_effect=AssertionError("attach must not probe"),
            ),
        ):
            self.assertEqual(box.main(["--workspace", data["id"]]), 0)
        attach.assert_called_once()

    def test_v1_still_forwards_environment_and_never_unlocks_global_vault(self):
        path, data = self.existing("1.19.5")
        self.release.return_value = "1.19.5"

        def launch(path, data, args):
            env = box.container_env(data)
            self.assertEqual(env["BRAVE_API_KEY"], "synthetic-ambient-brave")
            self.assertEqual(env["UNRELATED_TOKEN"], "synthetic-ambient-unrelated")
            return 0

        with (
            patch.object(vault, "select_all") as unlock,
            patch.object(box, "launch_environment", side_effect=launch),
        ):
            self.assertEqual(box.main(["--workspace", data["id"]]), 0)
        unlock.assert_not_called()
        self.assertNotIn("credentials", box.read_json(path))

    def test_no_vault_on_v1_fails_before_launch_or_reset(self):
        _, data = self.existing("1.19.5")
        self.release.return_value = "1.19.5"
        with (
            patch.object(box, "launch_environment") as launch,
            patch.object(box, "remove_resources") as remove,
            self.assertRaisesRegex(box.BoxError, "2.x|V2|2\\."),
        ):
            box.main(["reset", "--workspace", data["id"], "--no-vault"])
        launch.assert_not_called()
        remove.assert_not_called()

    def test_no_vault_on_fresh_v1_does_not_register_a_workspace(self):
        self.release.return_value = "1.19.5"
        with (
            patch.object(vault, "select_all") as unlock,
            patch.object(box, "create_workspace") as create,
            self.assertRaisesRegex(box.BoxError, "native OpenCode 2.x"),
        ):
            box.main(["--project", str(self.project), "--no-vault"])
        create.assert_not_called()
        unlock.assert_not_called()
        self.assertFalse((self.project / box.MARKER).exists())

    def test_unrelated_no_vault_options_fail_without_probing_or_unlocking(self):
        cases = (
            ["list"],
            ["distros"],
            ["status"],
            ["--version"],
            ["--about"],
            ["--status"],
            ["credentials"],
            ["sync"],
            ["stop"],
            ["repair"],
            ["terminal"],
            ["purge"],
            ["upgrade"],
        )
        with patch.object(vault, "select_all") as unlock:
            for args in cases:
                with self.subTest(args=args), self.assertRaises(box.BoxError):
                    box.main([*args, "--no-vault"])
        self.release.assert_not_called()
        unlock.assert_not_called()

    def test_attached_clients_cannot_change_vault_policy(self):
        _, data = self.existing()
        with (
            patch.object(workspace_service, "controller_running", return_value=True),
            patch.object(vault, "select_all") as unlock,
            patch.object(workspace_service, "attach") as attach,
        ):
            with self.assertRaisesRegex(box.BoxError, "active V2 workspace"):
                box.main(["--workspace", data["id"], "--no-vault"])
            self.release.assert_not_called()
            with self.assertRaisesRegex(box.BoxError, "attached web client"):
                box.main(["web", "--workspace", data["id"], "--no-vault"])
        unlock.assert_not_called()
        attach.assert_not_called()

    def test_explicit_old_selected_unlock_order_is_preserved(self):
        _, data = self.existing("1.19.5")
        credentials.configure(data, mode="selected", secrets=["EXAMPLE_TOKEN"])
        path, _ = box.find_workspace(self.project)
        box.atomic_json(path, data)
        with (
            patch.object(
                vault, "select", side_effect=vault.VaultError("unable to unlock")
            ) as select,
            patch.object(vault, "select_all") as global_unlock,
            patch.object(box, "remove_resources") as remove,
            self.assertRaisesRegex(box.BoxError, "unable to unlock"),
        ):
            box.main(["reset", "--workspace", data["id"]])
        select.assert_called_once_with(["EXAMPLE_TOKEN"])
        global_unlock.assert_not_called()
        self.release.assert_not_called()
        remove.assert_not_called()

    def test_global_launch_ignores_unselected_legacy_pass_env_configuration(self):
        path, data = self.existing()
        settings = self.root / "config/oc-box/config.json"
        settings.parent.mkdir(parents=True)
        settings.write_text('{"pass_env":[123]}')
        with patch.object(
            vault, "select_all", side_effect=lambda: {"BRAVE_API_KEY": self.value}
        ):
            with box.launch_credentials(data, box.parser().parse_args([])):
                self.assertEqual(box.container_env(data)["BRAVE_API_KEY"], self.value)
        self.assertFalse(credentials.is_active(data))

    def test_reusing_launch_arguments_does_not_cache_an_obsolete_major(self):
        _, data = self.existing()
        args = box.parser().parse_args([])
        with patch.object(
            vault, "select_all", side_effect=lambda: {"BRAVE_API_KEY": self.value}
        ) as unlock:
            with box.launch_credentials(data, args):
                self.assertEqual(args._opencode_release, "2.2.6")
            self.assertFalse(hasattr(args, "_opencode_release"))
            self.release.return_value = "1.19.5"
            with box.launch_credentials(data, args):
                self.assertEqual(args._opencode_release, "1.19.5")
                self.assertEqual(
                    box.container_env(data)["BRAVE_API_KEY"], "synthetic-ambient-brave"
                )
        unlock.assert_called_once()
        self.assertFalse(hasattr(args, "_opencode_release"))

    def test_invalid_reset_option_is_rejected_before_unlock_or_resource_removal(self):
        _, data = self.existing()
        with (
            patch.object(vault, "select_all") as unlock,
            patch.object(box, "remove_resources") as remove,
            self.assertRaisesRegex(box.BoxError, "--pids-limit"),
        ):
            box.main(["reset", "--workspace", data["id"], "--pids-limit", "1"])
        self.release.assert_not_called()
        unlock.assert_not_called()
        remove.assert_not_called()

    def test_direct_sync_cannot_silently_ignore_vault_opt_out(self):
        path, data = self.existing()
        args = box.parser().parse_args(["sync", "--no-vault"])
        with (
            patch.object(vault, "select_all") as unlock,
            patch.object(box, "launch_environment") as launch,
            self.assertRaisesRegex(box.BoxError, "history-sync"),
        ):
            box.launch(path, data, args)
        unlock.assert_not_called()
        launch.assert_not_called()

    def test_host_auth_variable_is_forwarded_only_in_env_mode(self):
        path, data = self.existing()
        saved = json.dumps({"saved": {"type": "api", "key": "synthetic-saved-login"}})
        blob = json.dumps({"ambient": {"type": "api", "key": "synthetic-ambient-blob"}})
        auth = self.root / "data/opencode/auth.json"
        auth.parent.mkdir(parents=True)
        auth.write_text(saved)

        def execute(command, **kwargs):
            if "auth" in command and "export" in command:
                return subprocess.CompletedProcess([], 0, "[]", "")
            return subprocess.CompletedProcess([], 0, "", "")

        cases = [
            (release, mode, False, True)
            for release in ("1.19.5", "2.2.6")
            for mode in ("env", "selected", "none", "vault")
        ]
        # A vault default falls back to env mode when opted out or absent.
        cases += [("2.2.6", "vault", True, True), ("2.2.6", "vault", False, False)]
        vault_file = vault.vault_path()
        for release, mode, no_vault, has_vault in cases:
            forwarded = mode == "env" or (
                mode == "vault"
                and (release.startswith("1.") or no_vault or not has_vault)
            )
            with self.subTest(
                release=release, mode=mode, no_vault=no_vault, has_vault=has_vault
            ):
                if not has_vault:
                    vault_file.unlink()
                data["opencode_version"] = release
                data["credentials"] = {"mode": mode, "env": [], "vault": []}
                box.atomic_json(path, data)
                with (
                    patch.dict(os.environ, {"OPENCODE_AUTH_CONTENT": blob}),
                    patch.object(
                        vault,
                        "select_all",
                        side_effect=lambda: {"BRAVE_API_KEY": self.value},
                    ),
                    patch.object(box, "ensure_opencode_version"),
                    patch.object(box, "config_archive", return_value=b"fixture"),
                    patch.object(box, "run", side_effect=execute) as run,
                    patch.object(
                        box.subprocess,
                        "run",
                        return_value=subprocess.CompletedProcess(
                            [], 0, b"Reusing container plugin dependencies.\n", b""
                        ),
                    ),
                    patch.object(
                        box.opencode_compat, "legacy_credentials", return_value=[]
                    ) as legacy,
                    credentials.unlocked(data, no_vault=no_vault),
                ):
                    box.prepare_runtime(path, data, release)
                inputs = [call.kwargs.get("input") for call in run.call_args_list]
                self.assertEqual(
                    any("auth-drop-override" in c.args[0] for c in run.call_args_list),
                    release.startswith("2.") and mode in ("none", "selected"),
                )
                if release.startswith("2."):
                    self.assertEqual(
                        [call.args for call in legacy.call_args_list],
                        [(blob,)] if forwarded else [],
                    )
                else:
                    self.assertEqual(blob in inputs, forwarded)
                    self.assertEqual(saved in inputs, not forwarded)

    def test_a_restored_workspace_gets_no_saved_login_until_one_is_chosen(self):
        path, data = self.existing()
        secrets = ("synthetic-saved-login", "synthetic-saved-mcp")
        home = self.root / "data/opencode"
        home.mkdir(parents=True)
        (home / "auth.json").write_text(json.dumps({"saved": {"key": secrets[0]}}))
        (home / "mcp-auth.json").write_text(json.dumps({"mcp": {"token": secrets[1]}}))
        entry = {"id": "a", "integrationID": "b", "value": {"key": secrets[0]}}

        def execute(command, **kwargs):
            if "auth" in command and "export" in command:
                return subprocess.CompletedProcess([], 0, json.dumps([entry]), "")
            return subprocess.CompletedProcess([], 0, "", "")

        new = {"kind": "portable", "strict_credentials": True}
        cases = [
            # restore record, saved mode, host logins copied
            (new, "none", False),
            (new, "selected", True),
            (new, "env", True),
            ({"kind": "portable"}, "none", True),  # restored by an earlier release
            (None, "none", True),
        ]
        for release in ("1.19.5", "2.2.6"):
            for record, mode, copied in cases:
                with self.subTest(release=release, record=record, mode=mode):
                    data.pop("restored_from", None)
                    if record:
                        data["restored_from"] = record
                    data["opencode_version"] = release
                    data["credentials"] = {"mode": mode, "env": [], "vault": []}
                    box.atomic_json(path, data)
                    with (
                        patch.object(box, "ensure_opencode_version"),
                        patch.object(box, "config_archive", return_value=b"fixture"),
                        patch.object(box, "run", side_effect=execute) as run,
                        patch.object(
                            box.subprocess,
                            "run",
                            return_value=subprocess.CompletedProcess(
                                [], 0, b"Reusing container plugin dependencies.\n", b""
                            ),
                        ),
                        credentials.unlocked(data),
                    ):
                        box.prepare_runtime(path, data, release)
                    sent = "".join(
                        str(call.kwargs.get("input") or "")
                        for call in run.call_args_list
                    )
                    exported = any(
                        "export" in call.args[0] and "auth" in call.args[0]
                        for call in run.call_args_list
                    )
                    self.assertEqual(secrets[0] in sent, copied)
                    if release.startswith("1."):
                        self.assertEqual(secrets[1] in sent, copied)
                    else:
                        # A withheld launch does not even read the host's logins.
                        self.assertEqual(exported, copied)

    def test_only_a_new_restore_keeps_its_vault_policy_from_env_fallback(self):
        _, data = self.existing()
        settings = Path(os.environ["XDG_CONFIG_HOME"]) / "oc-box/config.json"
        settings.parent.mkdir(parents=True, exist_ok=True)
        settings.write_text('{"pass_env":["MY_SETTING"]}')
        vault_file = vault.vault_path()
        cases = (
            # release, --no-vault, vault present, vault delivered
            ("2.2.6", False, True, True),
            ("2.2.6", True, True, False),
            ("1.19.5", False, True, False),
            ("2.2.6", False, False, False),
        )
        for release, no_vault, has_vault, delivered in cases:
            if not has_vault:
                vault_file.unlink()
            # A restore by an earlier release records no mark and keeps env.
            for marked in (True, False):
                with self.subTest(
                    release=release,
                    no_vault=no_vault,
                    has_vault=has_vault,
                    marked=marked,
                ):
                    data["restored_from"] = {"kind": "portable"}
                    if marked:
                        data["restored_from"]["strict_credentials"] = True
                    data["opencode_version"] = release
                    data["credentials"] = {"mode": "vault", "env": [], "vault": []}
                    with (
                        patch.dict(os.environ, {"MY_SETTING": "synthetic-setting"}),
                        patch.object(
                            vault,
                            "select_all",
                            side_effect=lambda: {"BRAVE_API_KEY": self.value},
                        ),
                        credentials.unlocked(data, no_vault=no_vault),
                    ):
                        env = box.container_env(data)
                        mode = credentials.effective_policy(data)["mode"]
                    fallback = "none" if marked else "env"
                    self.assertEqual(mode, "vault" if delivered else fallback)
                    self.assertEqual("MY_SETTING" in env, mode == "env")
                    if delivered:
                        self.assertEqual(env["BRAVE_API_KEY"], self.value)
                    elif marked:
                        self.assertNotIn("BRAVE_API_KEY", env)
        # The same holds outside a launch.
        data["opencode_version"] = "1.19.5"
        for marked, mode in ((True, "none"), (False, "env")):
            data["restored_from"] = {"strict_credentials": marked}
            self.assertEqual(credentials.effective_policy(data)["mode"], mode)

    def test_config_secrets_follow_the_saved_choice_not_the_vault_fallback(self):
        _, data = self.existing()
        source = Path(os.environ["XDG_CONFIG_HOME"]) / "opencode"
        source.mkdir(parents=True, exist_ok=True)
        options = {
            "apiKey": "synthetic-config-key",
            "headers": {"x-key": "synthetic-header"},
        }
        (source / "opencode.json").write_text(
            json.dumps({"provider": {"example": {"options": options}}})
        )
        (source / ".env").write_text("KEY=synthetic-env-file")
        secrets = ("synthetic-config-key", "synthetic-header", "synthetic-env-file")
        mark = {"kind": "portable", "strict_credentials": True}
        vault_file = vault.vault_path()
        cases = (
            # release, restore record, saved mode, --no-vault, vault present, copied
            ("1.19.5", mark, "vault", False, True, True),
            ("2.2.6", mark, "vault", True, True, True),
            ("1.19.5", mark, "none", False, True, False),
            ("2.2.6", None, "none", False, True, False),
            ("2.2.6", mark, "vault", False, False, True),
            ("2.2.6", mark, "none", False, False, False),
        )
        for release, record, mode, no_vault, has_vault, copied in cases:
            with self.subTest(
                release=release, restored=bool(record), mode=mode, has_vault=has_vault
            ):
                if not has_vault:
                    vault_file.unlink(missing_ok=True)
                data.pop("restored_from", None)
                if record:
                    data["restored_from"] = record
                data["opencode_version"] = release
                data["credentials"] = {"mode": mode, "env": [], "vault": []}
                with (
                    patch.object(vault, "select_all", side_effect=dict),
                    credentials.unlocked(data, no_vault=no_vault),
                ):
                    content = box.config_archive(data)
                    env = box.container_env(data)
                    effective = credentials.effective_policy(data)["mode"]
                with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
                    sent = "".join(
                        archive.extractfile(member).read().decode()
                        for member in archive
                        if member.isfile()
                    )
                for secret in secrets:
                    self.assertEqual(secret in sent, copied, secret)
                # Copying the config never widens what is forwarded.
                if effective == "none" or record:
                    self.assertNotIn("UNRELATED_TOKEN", env)
                    self.assertNotIn("BRAVE_API_KEY", env)

    def test_dropping_overrides_removes_only_what_the_launcher_created(self):
        def stored(ident, label="oc-box auth override"):
            return {"id": ident, "label": label, "integrationID": ident, "value": {}}

        current = [
            stored("cred_ocbox_old"),
            stored("cred_ocbox_renamed", "Mine"),
            stored("cred_user", "oc-box auth override"),
            stored("cred_login", "Login"),
        ]
        for drop, expected in ((True, ["cred_ocbox_old"]), (False, [])):
            with self.subTest(drop=drop):
                calls = []

                def request(method, route, body=None):
                    calls.append((method, route))
                    return {"data": current}

                @contextlib.contextmanager
                def server(binary):
                    yield request

                with patch.object(opencode_v2_io, "server", server):
                    opencode_v2_io.refresh_credentials(
                        "opencode", [], drop_overrides=drop
                    )
                self.assertEqual(
                    [r.rsplit("/", 1)[1] for m, r in calls if m == "DELETE"], expected
                )

    def test_global_mode_preserves_native_oauth_without_legacy_env_auth_override(self):
        path, data = self.existing()
        auth = self.root / "data/opencode/auth.json"
        auth.parent.mkdir(parents=True)
        auth.write_text("unused-legacy-v2-auth-file")
        entries = [
            {
                "id": "fixture",
                "integrationID": "fixture",
                "label": "Fixture",
                "value": {"type": "oauth", "access": "synthetic-native-oauth"},
            }
        ]

        def execute(command, **kwargs):
            if "auth" in command and "export" in command:
                return subprocess.CompletedProcess([], 0, json.dumps(entries), "")
            return subprocess.CompletedProcess([], 0, "", "")

        original_read = Path.read_text

        def read_text(target, *args, **kwargs):
            if target == auth:
                raise AssertionError("V2 must not read unused legacy auth.json")
            return original_read(target, *args, **kwargs)

        with (
            patch.dict(
                os.environ, {"OPENCODE_AUTH_CONTENT": "unused-invalid-legacy-env-blob"}
            ),
            patch.object(
                vault, "select_all", side_effect=lambda: {"BRAVE_API_KEY": self.value}
            ),
            patch.object(box, "ensure_opencode_version"),
            patch.object(box, "config_archive", return_value=b"fixture-config"),
            patch.object(Path, "read_text", read_text),
            patch.object(box, "run", side_effect=execute) as run,
            patch.object(
                box.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(
                    [], 0, b"Reusing container plugin dependencies.\n", b""
                ),
            ),
            patch.object(
                box.opencode_compat,
                "legacy_credentials",
                side_effect=AssertionError(
                    "No ambient legacy overrides in global mode"
                ),
            ),
            credentials.unlocked(data),
        ):
            box.prepare_runtime(path, data, "2.2.6")
        exports = [
            call
            for call in run.call_args_list
            if "auth" in call.args[0] and "export" in call.args[0]
        ]
        imports = [
            call
            for call in run.call_args_list
            if call.kwargs.get("input") == json.dumps(entries)
        ]
        self.assertEqual(len(exports), 1)
        self.assertEqual(len(imports), 1)
        self.assertTrue(exports[0].kwargs["private"])
        self.assertTrue(imports[0].kwargs["private"])
        self.assertNotIn(self.value, exports[0].kwargs["env"].values())
