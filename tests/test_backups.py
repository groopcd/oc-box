import argparse
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import backups, backup_crypto as crypto, oc_box as box, vault
from oc_box import credentials, tui_operation_io
from oc_box import workspace_preferences as preferences
from oc_box import tui_operations


@unittest.skipUnless(
    shutil.which("age") and shutil.which("age-keygen"),
    "optional age host tools unavailable",
)
class WorkspaceBackupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-backups-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environ = patch.dict(
            os.environ,
            {
                "OC_BOX_STATE_HOME": str(self.root / "registry"),
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "XDG_DATA_HOME": str(self.root / "data"),
                "OC_BOX_CONTAINER": "0",
                # Keeps image transfers independent of the host's /run/user.
                "XDG_RUNTIME_DIR": str(self.root),
                "PERSONAL_GITHUB_TOKEN": "synthetic-unrelated-host-token",
            },
        )
        environ.start()
        self.addCleanup(environ.stop)
        self.project = self.root / "source"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data["ready"] = True
        self.data["devices"] = ["/dev/accel/accel0"]
        self.data["podman_args"] = [
            "--env=SECRET=synthetic-saved-value",
            "--privileged",
        ]
        self.data["credentials"] = {
            "mode": "selected",
            "env": [],
            "vault": ["EXAMPLE_TOKEN"],
        }
        box.atomic_json(self.path, self.data)
        self.sessions = {
            "sessions": ["ses_original", "ses_subagent"],
            "last": "ses_original",
            "host_sessions": {"ses_original": "ses_archive"},
            "synced": {"ses_original": "digest"},
        }
        box.atomic_json(box.session_file(self.path), self.sessions)
        (self.project / "unfinished.txt").write_text("uncommitted source edits")
        (self.project / ".git").mkdir()
        (self.project / ".git/HEAD").write_text("ref: refs/heads/master\n")
        self.home = self.root / "source-volume"
        (self.home / ".local/share/opencode").mkdir(parents=True)
        (self.home / ".local/share/opencode/opencode.db").write_bytes(
            b"synthetic-private-database"
        )
        (self.home / ".config").mkdir()
        (self.home / ".config/auth.json").write_text("synthetic-existing-auth")
        self.volumes = {self.data["home_volume"]: self.home}
        self.labels = {self.data["home_volume"]: self.data["id"]}
        self.created = []
        self.operations = []
        self.image_tags = set()
        self.running = False
        self.base_image = "b" * 64
        self.synthetic_image_config = b'{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}'
        self.snapshot_image = hashlib.sha256(self.synthetic_image_config).hexdigest()
        self.identity = self.root / "backup-identity.txt"
        private, self.recipient = crypto.generate_identity()
        self.identity.write_bytes(private)
        self.identity.chmod(0o600)
        self.archive = self.root / "workspace.ocbox"
        self.real_encrypt_stream = crypto.encrypt_stream
        self.real_decrypt_stream = crypto.decrypt_stream
        self.real_archive_command = backups.archive_command
        self.real_create_container = box.create_container
        self.environment = contextlib.ExitStack()
        self.addCleanup(self.environment.close)
        self.environment.enter_context(patch.object(box, "check_backend"))
        # Never prompt on the terminal running the tests.
        self.approve = self.environment.enter_context(
            patch.object(backups, "_approve_credentials", return_value=False)
        )
        self.environment.enter_context(
            patch.object(backups, "command", side_effect=self.podman)
        )
        self.environment.enter_context(
            patch.object(backups, "archive_command", side_effect=self.archive_command)
        )
        self.environment.enter_context(
            patch.object(crypto, "encrypt_stream", side_effect=self.encrypt)
        )
        self.environment.enter_context(
            patch.object(crypto, "decrypt_stream", side_effect=self.decrypt)
        )
        self.environment.enter_context(
            patch.object(box, "create_container", side_effect=self.create_container)
        )

    def info(self):
        return {
            "Config": {"Labels": {box.LABEL: self.data["id"]}},
            "State": {"Running": self.running},
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": str(self.project),
                    "Destination": box.container_project(self.data),
                },
                {
                    "Type": "volume",
                    "Source": str(self.home),
                    "Destination": self.data["home"],
                },
            ],
        }

    def podman(self, box_arg, *args, **kwargs):
        self.operations.append(args)
        if args[:2] == ("volume", "exists"):
            return subprocess.CompletedProcess(
                args, 0 if args[2] in self.volumes else 1, "", ""
            )
        if args[:2] == ("container", "exists"):
            exists = args[2] == self.data["container"] or any(
                data["container"] == args[2] for data in self.created
            )
            return subprocess.CompletedProcess(args, 0 if exists else 1, "", "")
        if args[:2] == ("container", "inspect"):
            if args[2] != self.data["container"]:
                created = next(
                    data for data in self.created if data["container"] == args[2]
                )
                return subprocess.CompletedProcess(
                    args,
                    0,
                    json.dumps(
                        [
                            {
                                "Id": created["id"] * 2,
                                "Config": {"Labels": {box.LABEL: created["id"]}},
                                "State": {
                                    "Running": False,
                                    "Paused": False,
                                    "Restarting": False,
                                    "Pid": 0,
                                    "Status": "created",
                                    "StartedAt": "0001-01-01T00:00:00Z",
                                },
                                "Mounts": [
                                    {
                                        "Type": "bind",
                                        "Source": created["project"],
                                        "Destination": box.container_project(created),
                                    },
                                    {
                                        "Type": "volume",
                                        "Source": str(
                                            self.volumes[created["home_volume"]]
                                        ),
                                        "Destination": created["home"],
                                    },
                                ],
                            }
                        ]
                    ),
                    "",
                )
            return subprocess.CompletedProcess(args, 0, json.dumps([self.info()]), "")
        if args[:2] == ("volume", "inspect"):
            name = args[2]
            return subprocess.CompletedProcess(
                args,
                0,
                json.dumps(
                    [
                        {
                            "Labels": {box.LABEL: self.labels[name]},
                            "Mountpoint": str(self.volumes[name]),
                        }
                    ]
                ),
                "",
            )
        if args[0] == "stop":
            self.running = False
        elif args[0] == "commit":
            self.image_tags.add(args[-1])
            return subprocess.CompletedProcess(args, 0, self.snapshot_image, "")
        elif args[:2] == ("image", "exists"):
            return subprocess.CompletedProcess(
                args, int(args[-1] not in self.image_tags), "", ""
            )
        elif args[:2] == ("image", "rm"):
            self.image_tags.discard(args[-1])
        elif args[:2] == ("volume", "create"):
            name = args[-1]
            target = self.root / name
            target.mkdir()
            self.volumes[name] = target
            self.labels[name] = args[3].split("=", 1)[1]
        elif args[:2] == ("image", "inspect"):
            return subprocess.CompletedProcess(
                args, 0, json.dumps([{"Id": "sha256:" + self.snapshot_image}]), ""
            )
        elif args[:2] == ("volume", "rm"):
            shutil.rmtree(self.volumes.pop(args[2]))
            self.labels.pop(args[2])
        elif args[:2] == ("container", "rm"):
            self.created[:] = [
                data
                for data in self.created
                if args[-1] not in (data["container"], data["id"] * 2)
            ]
        return subprocess.CompletedProcess(args, 0, "", "")

    def archive_command(self, box_arg, action, root, **kwargs):
        # Substitute user-namespace transport only, not the actual archive or
        # encryption/extraction functions. Ownership mapping is a live-host test.
        kwargs["private"] = False
        return self.real_archive_command(box_arg, action, root, **kwargs)

    def encrypt(self, producer, recipient, path, **kwargs):
        if producer[:2] == ["podman", "save"]:
            emit = (
                "import hashlib, io, json, sys, tarfile\n"
                f"cfg = {self.synthetic_image_config!r}\n"
                "cfg_hex = hashlib.sha256(cfg).hexdigest()\n"
                "layer = io.BytesIO()\n"
                "with tarfile.open(fileobj=layer, mode='w') as lt:\n"
                "    ti = tarfile.TarInfo('synthetic-layer.txt')\n"
                "    ti.size = 5\n"
                "    lt.addfile(ti, io.BytesIO(b'layer'))\n"
                "layer_bytes = layer.getvalue()\n"
                "layer_hex = hashlib.sha256(layer_bytes).hexdigest()\n"
                "manifest = json.dumps({'schemaVersion': 2, 'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': 'sha256:' + cfg_hex, 'size': len(cfg)}, 'layers': [{'mediaType': 'application/vnd.oci.image.layer.v1.tar', 'digest': 'sha256:' + layer_hex, 'size': len(layer_bytes)}]}).encode()\n"
                "m_hex = hashlib.sha256(manifest).hexdigest()\n"
                "index = json.dumps({'schemaVersion': 2, 'manifests': [{'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': 'sha256:' + m_hex, 'size': len(manifest), 'annotations': {'org.opencontainers.image.ref.name': 'localhost/oc-box-backup-synthetic'}}]}).encode()\n"
                'layout = b\'{"imageLayoutVersion":"1.0.0"}\'\n'
                "with tarfile.open(fileobj=sys.stdout.buffer, mode='w|') as out:\n"
                "    for name, body in (('oci-layout', layout), ('blobs/sha256/' + cfg_hex, cfg), ('blobs/sha256/' + layer_hex, layer_bytes), ('blobs/sha256/' + m_hex, manifest), ('index.json', index)):\n"
                "        info = tarfile.TarInfo(name)\n"
                "        info.size = len(body)\n"
                "        out.addfile(info, io.BytesIO(body))\n"
            )
            producer = [sys.executable, "-c", emit]
        return self.real_encrypt_stream(producer, recipient, path, **kwargs)

    def decrypt(self, path, private, consumer, **kwargs):
        if consumer[:2] == ["podman", "load"]:
            verify = (
                "import io, json, sys, tarfile\n"
                "raw = sys.stdin.buffer.read()\n"
                "with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:\n"
                "    names = archive.getnames()\n"
                "    assert 'oci-layout' in names and 'index.json' in names\n"
                "    index = json.loads(archive.extractfile('index.json').read())\n"
                "    assert len(index['manifests']) == 1\n"
                "    assert 'annotations' not in index['manifests'][0]\n"
            )
            consumer = [sys.executable, "-c", verify]
        return self.real_decrypt_stream(path, private, consumer, **kwargs)

    def create_container(self, path, data, **kwargs):
        self.assertNotIn("PERSONAL_GITHUB_TOKEN", kwargs["environment"])
        self.assertEqual(data["devices"], [])
        self.assertEqual(data["podman_args"], [])
        self.assertTrue(data["restore_incomplete"])
        self.created.append(json.loads(json.dumps(data)))
        data["ready"] = False

    def backup(self, portable=False, *, interaction=None, host=False):
        args = argparse.Namespace(
            project=self.project,
            workspace=None,
            output=self.archive,
            portable=portable,
            recipient=[self.recipient],
            host=host,
        )
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            backups.make_backup(box, args, interaction=interaction)

    def restore(self, destination, *, host=False):
        args = argparse.Namespace(
            project=destination, file=self.archive, identity=[self.identity], host=host
        )
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            backups.restore_backup(box, args)
        path, data = box.find_workspace(destination)
        assert path is not None and data is not None
        return path, data

    def test_combined_full_backup_restores_host_settings_and_stopped_workspace(self):
        config = self.root / "config/oc-box/config.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        original = b'{ "pass_env": ["SYNTHETIC_ONLY"] }\n'
        config.write_bytes(original)
        self.backup(host=True)
        self.assertEqual(config.read_bytes(), original)
        with crypto.opened(self.archive, [self.identity]) as (manifest, _, _):
            self.assertEqual(manifest["format_version"], 2)
            self.assertEqual(manifest["kind"], "full")
            self.assertIn("host.age", manifest["components"])
        with patch.dict(
            os.environ, {"XDG_CONFIG_HOME": str(self.root / "fresh-config")}
        ):
            _, restored = self.restore(self.root / "combined-restored", host=True)
            self.assertEqual(
                (self.root / "fresh-config/oc-box/config.json").read_bytes(), original
            )
            self.assertNotEqual(restored["id"], self.data["id"])
            self.assertEqual(restored["container_project"], self.data["project"])
            self.assertEqual(self.created[-1]["id"], restored["id"])
        self.assertEqual(config.read_bytes(), original)

    def test_dashboard_combined_restore_reports_workspace_and_partial_host_results(
        self,
    ):
        config = self.root / "config/oc-box/config.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_bytes(b"{}\n")
        self.backup(host=True)
        destination = self.root / "dashboard-combined"
        interaction = Mock()
        interaction.review.return_value = True
        args = argparse.Namespace(
            project=destination, file=self.archive, identity=[self.identity], host=True
        )
        args._reviewed_paths = {
            "backup_parent": tui_operations.directory_identity(self.archive.parent),
            "backup_file": tui_operations.file_identity(self.archive),
            "destination_parent": tui_operations.directory_identity(destination.parent),
        }
        restore_module = backups.host_restore()
        failure = restore_module.HostRestoreError(
            "interrupted",
            restore_module.RestoreResult(
                files_installed=1,
                directories_created=2,
                lock_files_created=1,
                completion_uncertain=True,
            ),
        )
        with (
            patch.dict(
                os.environ, {"XDG_CONFIG_HOME": str(self.root / "fresh-config")}
            ),
            patch.object(restore_module, "apply", side_effect=failure),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(restore_module.HostRestoreError),
        ):
            backups.restore_backup(box, args, interaction=interaction)
        interaction.review.assert_called_once()
        self.assertTrue(interaction.review.call_args.args[0]["restore_host"])
        self.assertFalse(interaction.review.call_args.args[0]["restore_opencode"])
        workspace, host = [
            call.args[0] for call in interaction.inspection.call_args_list
        ]
        self.assertEqual(
            (workspace["format"], workspace["status"]), ("workspace", "stopped")
        )
        self.assertEqual((host["format"], host["status"]), ("host", "incomplete"))
        self.assertEqual(host["host_file_links"], 1)
        self.assertEqual(host["host_directories_created"], 2)
        self.assertEqual(host["host_lock_files_created"], 1)
        self.assertEqual(host["host_failure_category"], "interrupted")
        self.assertTrue(host["host_completion_uncertain"])
        _, restored = box.find_workspace(destination)
        self.assertEqual(restored["id"], workspace["workspace_id"])
        self.assertNotIn("restore_incomplete", restored)

    def test_dashboard_restore_parent_replaced_during_authenticated_review(self):
        config = self.root / "config/oc-box/config.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_bytes(b"{}\n")
        self.backup(host=True)
        parent = self.root / "reviewed-parent"
        parent.mkdir()
        destination = parent / "restored"
        args = argparse.Namespace(
            project=destination, file=self.archive, identity=[self.identity], host=True
        )
        args._reviewed_paths = {
            "destination_parent": tui_operations.directory_identity(parent)
        }
        operations_before = list(self.operations)

        def move_parent(_summary):
            parent.rename(self.root / "earlier-parent")
            parent.mkdir()
            return True

        interaction = Mock()
        interaction.review.side_effect = move_parent
        with (
            patch.dict(
                os.environ, {"XDG_CONFIG_HOME": str(self.root / "fresh-host-config")}
            ),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(
                crypto.BackupError, "Reviewed backup directory changed"
            ),
        ):
            backups.restore_backup(box, args, interaction=interaction)
        self.assertEqual(self.operations, operations_before)
        interaction.dispatched.assert_not_called()
        self.assertEqual(list(parent.iterdir()), [])
        self.assertEqual(list((self.root / "earlier-parent").iterdir()), [])
        self.assertFalse((self.root / "fresh-host-config").exists())

    def test_dashboard_backup_revalidates_exact_workspace_under_lock_before_engine(
        self,
    ):
        args = argparse.Namespace(
            project=None,
            workspace=self.data["id"],
            output=self.archive,
            portable=True,
            recipient=[self.recipient],
        )
        self.running = True
        interaction = Mock()
        locked = False
        real_lock = box.workspace_lock

        @contextlib.contextmanager
        def lock(path):
            nonlocal locked
            self.assertEqual(path, self.path)
            with real_lock(path):
                locked = True
                try:
                    yield
                finally:
                    locked = False

        for outcome in ("refusal", "different-record"):
            with self.subTest(outcome=outcome):
                checks = []

                def revalidate():
                    checks.append(locked)
                    if locked:
                        if outcome == "refusal":
                            raise tui_operations.OperationError("selection-changed")
                        return self.path.with_name("replacement.json"), self.data.copy()
                    return self.path, self.data.copy()

                with (
                    patch.object(box, "workspace_lock", side_effect=lock),
                    patch.object(box, "check_backend") as backend,
                    self.assertRaises(
                        tui_operations.OperationError
                        if outcome == "refusal"
                        else crypto.BackupError
                    ),
                ):
                    backups.make_backup(
                        box,
                        args,
                        interaction=interaction,
                        reviewed_workspace=revalidate,
                    )
                self.assertEqual(checks, [False, True])
                backend.assert_not_called()
        interaction.dispatched.assert_not_called()
        self.assertEqual(self.operations, [])
        self.assertTrue(self.running)
        self.assertFalse(self.archive.exists())

    def test_backup_refuses_unsupported_publication_before_stopping_or_capturing(self):
        self.running = True
        interaction = Mock()
        real_open = os.open
        attempted = []

        def refuse(path, flags, *args, **kwargs):
            if flags & os.O_TMPFILE == os.O_TMPFILE:
                attempted.append(path)
                raise OSError(errno.EOPNOTSUPP, "synthetic unsupported filesystem")
            return real_open(path, flags, *args, **kwargs)

        with (
            patch.object(os, "open", side_effect=refuse),
            patch.object(backups, "_capture_host") as capture_host,
            patch.object(crypto, "generate_key") as generate,
            self.assertRaisesRegex(
                crypto.BackupError, "supports unnamed temporary files"
            ),
        ):
            self.backup(interaction=interaction, host=True)
        self.assertEqual(attempted, ["."])
        self.assertTrue(self.running)
        self.assertFalse(
            any(operation[0] in ("stop", "commit") for operation in self.operations)
        )
        capture_host.assert_not_called()
        generate.assert_not_called()
        crypto.encrypt_stream.assert_not_called()
        interaction.dispatched.assert_not_called()
        self.assertFalse(self.archive.exists())
        self.assertFalse(list(self.root.glob("oc-box-backup-ciphertext-*")))

    def test_combined_backup_refuses_plaintext_export_inside_captured_project(self):
        export = self.project / "native-export.json"
        export.write_bytes(b"[]")
        export.chmod(0o600)
        args = argparse.Namespace(
            project=self.project,
            workspace=None,
            output=self.archive,
            portable=False,
            host=True,
            recipient=[self.recipient],
            opencode_auth_export=str(export),
        )
        self.running = True
        with self.assertRaisesRegex(crypto.BackupError, "outside all archived"):
            backups.make_backup(box, args)
        self.assertTrue(self.running)
        self.assertEqual(self.operations, [])
        self.assertFalse(self.archive.exists())
        self.assertEqual(export.read_bytes(), b"[]")

    def test_native_export_moved_into_project_during_prompt_is_not_archived(self):
        export = self.root / "private-export.json"
        export.write_bytes(b"[]")
        export.chmod(0o600)
        destination = self.project / export.name
        args = argparse.Namespace(
            project=self.project,
            workspace=None,
            output=self.archive,
            portable=True,
            host=True,
            recipient=[self.recipient],
            opencode_auth_export=str(export),
        )
        generate = crypto.generate_key

        def move_export(*args, **kwargs):
            result = generate(*args, **kwargs)
            export.rename(destination)
            return result

        with (
            patch.object(crypto, "generate_key", side_effect=move_export),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(crypto.BackupError),
        ):
            backups.make_backup(box, args)
        self.assertFalse(self.archive.exists())
        self.assertEqual(destination.read_bytes(), b"[]")

    def test_dashboard_restore_does_not_adopt_a_substituted_staging_inode(self):
        self.backup(portable=True)
        parent = self.root / "stage-swap"
        parent.mkdir()
        destination = parent / "restored"
        preserved = parent / "original-stage"
        args = argparse.Namespace(
            project=destination, file=self.archive, identity=[self.identity]
        )
        args._reviewed_paths = {
            "destination_parent": tui_operations.directory_identity(parent)
        }
        interaction = Mock()
        interaction.review.return_value = True
        activate = backups.activate_project

        def substitute(staging, target, **kwargs):
            staging.rename(preserved)
            staging.mkdir()
            (staging / "keep").write_text("unrelated directory")
            activate(staging, target, **kwargs)

        with (
            patch.object(backups, "activate_project", side_effect=substitute),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(
                crypto.BackupError, "Reviewed project staging changed"
            ),
        ):
            backups.restore_backup(box, args, interaction=interaction)
        self.assertEqual(self.created, [])
        self.assertEqual((destination / "keep").read_text(), "unrelated directory")
        self.assertTrue((preserved / "unfinished.txt").exists())
        pending = [record for record in box.workspace_paths() if record != self.path]
        self.assertEqual(len(pending), 1)
        self.assertTrue(box.read_json(pending[0])["restore_incomplete"])
        self.assertEqual(self.volumes, {self.data["home_volume"]: self.home})

    def test_namespace_replacement_during_complete_registration_rolls_back_pinned_tree(
        self,
    ):
        self.backup(portable=True)
        parent = self.root / "register-parent"
        parent.mkdir()
        destination = parent / "restored"
        preserved = self.root / "original-parent"
        atomic_json = box.atomic_json

        def replace_parent(path, data):
            atomic_json(path, data)
            if (
                path.name == "workspace.json"
                and data.get("project") == str(destination)
                and not data.get("restore_incomplete")
            ):
                parent.rename(preserved)
                destination.mkdir(parents=True)
                (destination / "keep").write_text("unrelated directory")

        with (
            patch.object(box, "atomic_json", side_effect=replace_parent),
            self.assertRaisesRegex(
                crypto.BackupError, "Reviewed backup directory changed"
            ),
        ):
            self.restore(destination)
        self.assertEqual(self.created, [])
        self.assertEqual(self.volumes, {self.data["home_volume"]: self.home})
        self.assertEqual(box.workspace_paths(), [self.path])
        self.assertEqual((destination / "keep").read_text(), "unrelated directory")
        self.assertFalse(list(preserved.iterdir()))

    def test_interruption_after_staging_mkdir_retains_fenced_unknown_stage(self):
        self.backup(portable=True)
        mkdir = os.mkdir

        def interrupt_after_create(path, *args, **kwargs):
            mkdir(path, *args, **kwargs)
            if isinstance(path, str) and path.startswith(".oc-box-restore-"):
                raise KeyboardInterrupt

        with (
            patch.object(os, "mkdir", side_effect=interrupt_after_create),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.restore(self.root / "mkdir-interrupted")
        pending = [record for record in box.workspace_paths() if record != self.path]
        self.assertEqual(len(pending), 1)
        data = box.read_json(pending[0])
        self.assertTrue(data["restore_incomplete"])
        stage = Path(data["restore_staging_project"])
        self.assertTrue(stage.is_dir())
        self.assertFalse(list(stage.iterdir()))
        self.assertEqual(self.volumes, {self.data["home_volume"]: self.home})

    def test_interruption_during_staging_open_removes_only_verified_stage(self):
        self.backup(portable=True)
        real_open = os.open
        destination = self.root / "open-interrupted"

        def interrupt(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith(".oc-box-restore-"):
                raise KeyboardInterrupt
            return real_open(path, *args, **kwargs)

        with (
            patch.object(os, "open", side_effect=interrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.restore(destination)
        self.assertEqual(box.workspace_paths(), [self.path])
        self.assertFalse(list(self.root.glob(".oc-box-restore-*")))
        self.assertFalse(destination.exists())

    def test_replacement_during_staging_open_is_not_populated_or_removed(self):
        self.backup(portable=True)
        real_open = os.open
        destination = self.root / "open-replaced"
        preserved = self.root / "original-stage"

        def substitute(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith(".oc-box-restore-"):
                named = self.root / path
                named.rename(preserved)
                named.mkdir(mode=0o700)
                (named / "keep").write_text("unrelated")
            return real_open(path, *args, **kwargs)

        with (
            patch.object(os, "open", side_effect=substitute),
            self.assertRaisesRegex(
                crypto.BackupError, "staging changed before opening"
            ),
        ):
            self.restore(destination)
        pending = [record for record in box.workspace_paths() if record != self.path]
        self.assertEqual(len(pending), 1)
        data = box.read_json(pending[0])
        self.assertTrue(data["restore_incomplete"])
        self.assertEqual(
            (Path(data["restore_staging_project"]) / "keep").read_text(), "unrelated"
        )
        self.assertFalse(list(preserved.iterdir()))
        self.assertFalse(destination.exists())

    def test_nonempty_private_staging_replaced_before_first_lstat_is_preserved(self):
        self.backup(portable=True)
        destination = self.root / "early-stage-replaced"
        original = self.root / "original-stage"
        replacement = self.root / "unrelated-private-directory"
        replacement.mkdir(mode=0o700)
        (replacement / "keep").write_text("unrelated directory")
        mkdir = os.mkdir

        def substitute(path, *args, **kwargs):
            mkdir(path, *args, **kwargs)
            if isinstance(path, str) and path.startswith(".oc-box-restore-"):
                name = self.root / path
                name.rename(original)
                (original / "keep").write_text("original directory")
                replacement.rename(name)

        operations_before = list(self.operations)
        with (
            patch.object(os, "mkdir", side_effect=substitute),
            patch.object(crypto, "decrypt_stream") as extract,
            self.assertRaisesRegex(crypto.BackupError, "staging was not empty"),
        ):
            self.restore(destination)
        extract.assert_not_called()
        self.assertEqual(self.operations, operations_before)
        [(_, data)] = box.registered_projects(destination)
        self.assertTrue(data["restore_incomplete"])
        stage = Path(data["restore_staging_project"])
        self.assertEqual((stage / "keep").read_text(), "unrelated directory")
        self.assertEqual((original / "keep").read_text(), "original directory")
        self.assertFalse(destination.exists())

    def test_unconfirmed_project_extraction_keeps_nonempty_stage_fenced(self):
        self.backup(portable=True)
        destination = self.root / "extract-interrupted"
        operations_before = list(self.operations)

        def interrupt(path, private, consumer):
            self.assertEqual(path.name, "project.age")
            self.decrypt(path, private, consumer)
            raise KeyboardInterrupt

        with (
            patch.object(crypto, "decrypt_stream", side_effect=interrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.restore(destination)
        self.assertEqual(self.operations, operations_before)
        [(_, data)] = box.registered_projects(destination)
        self.assertTrue(data["restore_incomplete"])
        stage = Path(data["restore_staging_project"])
        self.assertEqual(
            (stage / "unfinished.txt").read_text(), "uncommitted source edits"
        )
        self.assertEqual((stage / box.MARKER).read_text().strip(), self.data["id"])
        self.assertFalse(destination.exists())

    def image_temporary_parent(self):
        """Point the test double's Podman at a temporary folder with a neighbour."""
        runtime = patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(self.root)})
        runtime.start()
        self.addCleanup(runtime.stop)
        parent = self.root / "image-temporary"
        parent.mkdir()
        (parent / "podman123").write_text("belongs to something else")
        original = self.podman

        def commands(box_arg, *args, **kwargs):
            if args[:1] == ("info",):
                return subprocess.CompletedProcess(args, 0, f"{parent}\n", "")
            return original(box_arg, *args, **kwargs)

        fake = patch.object(backups, "command", side_effect=commands)
        fake.start()
        self.addCleanup(fake.stop)
        return parent

    def test_tmpdir_stays_when_podman_derives_its_runtime_folder_from_it(self):
        parent = self.image_temporary_parent()
        with (
            patch.dict(os.environ, {"XDG_RUNTIME_DIR": ""}),
            patch.object(backups.os, "lstat", side_effect=FileNotFoundError),
        ):
            self.assertTrue(backups._tmpdir_moves_podman_runtime())
            with backups._image_temporary_folder(box) as folder:
                self.assertIsNone(folder)
        self.assertEqual([item.name for item in parent.iterdir()], ["podman123"])
        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(self.root)}):
            self.assertFalse(backups._tmpdir_moves_podman_runtime())

    def test_image_transfers_leave_no_temporary_files(self):
        parent = self.image_temporary_parent()
        self.backup()
        self.assertEqual([item.name for item in parent.iterdir()], ["podman123"])
        _, restored = self.restore(self.root / "restored-image")
        self.assertEqual([item.name for item in parent.iterdir()], ["podman123"])

    def test_an_unfinished_image_load_leaves_no_temporary_files(self):
        parent = self.image_temporary_parent()
        self.backup()
        seen = self.root / "seen-temporary"
        # What Podman does with a piped image: copy it, then stop before the end.
        consumer = [
            sys.executable,
            "-c",
            "import os,pathlib,sys; folder=pathlib.Path(os.environ['TMPDIR']);"
            " (folder/'podman456').write_bytes(sys.stdin.buffer.read());"
            f" pathlib.Path({str(seen)!r}).write_text(str(folder)); sys.exit(1)",
        ]

        def failing(path, private, command, **kwargs):
            if command[:2] == ["podman", "load"]:
                return self.real_decrypt_stream(path, private, consumer, **kwargs)
            return self.decrypt(path, private, command, **kwargs)

        def interrupted(path, private, command, **kwargs):
            if command[:2] == ["podman", "load"]:
                (Path(kwargs["temporary"]) / "podman789").write_text("partial")
                raise KeyboardInterrupt
            return self.decrypt(path, private, command, **kwargs)

        for name, load, error in (
            ("failed", failing, backups.BackupError),
            ("interrupted", interrupted, KeyboardInterrupt),
        ):
            with (
                self.subTest(name),
                patch.object(crypto, "decrypt_stream", side_effect=load),
                self.assertRaises(error),
            ):
                self.restore(self.root / name)
            self.assertEqual([item.name for item in parent.iterdir()], ["podman123"])
        folder = Path(seen.read_text())
        self.assertEqual(folder.parent, parent)
        self.assertTrue(folder.name.startswith("oc-box-image-"))

    def test_dashboard_stage_only_inspect_projection_and_cancelled_review_before_creation(
        self,
    ):
        stages, inspections, reviews = [], [], []
        interaction = SimpleNamespace(
            stage=stages.append,
            dispatched=lambda: None,
            inspection=inspections.append,
            review=lambda value: reviews.append(value) or False,
        )
        self.backup(interaction=interaction)
        self.assertEqual(
            stages,
            [
                "backup-key",
                "project",
                "checksum",
                "home",
                "checksum",
                "registry",
                "checksum",
                "image-commit",
                "image",
                "checksum",
                "packing",
                "publishing",
            ],
        )
        args = argparse.Namespace(file=self.archive, identity=[self.identity])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            backups.inspect_backup(box, args, interaction=interaction)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(inspections[0]["format"], "workspace")
        for secret in (
            "synthetic-saved-value",
            "EXAMPLE_TOKEN",
            "configuration",
            "podman_args",
        ):
            self.assertNotIn(secret, json.dumps(inspections))
        destination = self.root / "dashboard-restored"
        args.project = destination
        before_operations = len(self.operations)
        with self.assertRaises(KeyboardInterrupt):
            backups.restore_backup(box, args, interaction=interaction)
        self.assertFalse(destination.exists())
        self.assertEqual(self.created, [])
        self.assertEqual(len(self.operations), before_operations)
        self.assertEqual(reviews[0]["destination"], str(destination))

    def test_dashboard_full_backup_measures_bytes_in_actual_engine_phases(self):
        self.running = True
        phases = []
        engine = []
        encryption = []
        key_stages = []
        sync_stages = []
        dispatch = []

        def stage(name):
            phases.append((name, []))

        def current():
            return phases[-1][0] if phases else None

        def podman(box_arg, *args, **kwargs):
            engine.append((current(), args[:2]))
            return self.podman(box_arg, *args, **kwargs)

        def encrypt(producer, recipient, path, **kwargs):
            encryption.append((current(), path.name))
            return self.encrypt(producer, recipient, path, **kwargs)

        generate_key, fsync = crypto.generate_key, os.fsync

        def key(*args, **kwargs):
            key_stages.append(current())
            return generate_key(*args, **kwargs)

        def sync(fd):
            sync_stages.append(current())
            return fsync(fd)

        interaction = SimpleNamespace(
            stage=stage,
            progress_bytes=lambda size: phases[-1][1].append(size),
            dispatched=lambda: dispatch.append(current()),
        )
        with (
            patch.object(backups, "command", side_effect=podman),
            patch.object(crypto, "encrypt_stream", side_effect=encrypt),
            patch.object(crypto, "generate_key", side_effect=key),
            patch.object(os, "fsync", side_effect=sync),
        ):
            self.backup(interaction=interaction)
        with crypto.opened(self.archive, [self.identity]) as (manifest, _, _):
            components = manifest["components"]
        expected = [("stopping", None), ("backup-key", None)]
        for name in ("project", "home", "registry", "image"):
            if name == "image":
                expected.append(("image-commit", None))
            size = components[name + ".age"]["bytes"]
            expected.extend([(name, size), ("checksum", size)])
        expected.extend(
            [("packing", self.archive.stat().st_size), ("publishing", None)]
        )
        self.assertEqual(
            [(name, sizes[-1] if sizes else None) for name, sizes in phases],
            expected,
        )
        for _, sizes in phases:
            self.assertEqual(sizes, sorted(set(sizes)))
        self.assertEqual(key_stages, ["backup-key"])
        self.assertEqual(
            engine,
            [
                (None, ("container", "inspect")),
                (None, ("volume", "inspect")),
                ("stopping", ("stop", "--time")),
                ("stopping", ("container", "inspect")),
                ("image-commit", ("commit", "--quiet")),
                ("image", ("info", "--format")),
                ("publishing", ("image", "rm")),
            ],
        )
        self.assertEqual(
            encryption,
            [
                (name, name + ".age")
                for name in ("project", "home", "registry", "image")
            ],
        )
        self.assertEqual(sync_stages[-2:], ["publishing", "publishing"])
        self.assertEqual(dispatch, ["stopping", "publishing"])
        self.assertFalse(self.running)

    def test_dashboard_host_only_backup_has_key_and_measured_publication_without_engine(
        self,
    ):
        args = argparse.Namespace(
            project=None,
            workspace=None,
            output=self.archive,
            portable=False,
            recipient=[self.recipient],
            host=True,
        )
        phases = []
        interaction = SimpleNamespace(
            stage=lambda name: phases.append((name, [])),
            progress_bytes=lambda size: phases[-1][1].append(size),
            dispatched=lambda: None,
        )
        with contextlib.redirect_stdout(io.StringIO()):
            backups.make_backup(box, args, interaction=interaction)
        with crypto.opened(self.archive, [self.identity]) as (manifest, _, _):
            self.assertEqual(manifest["kind"], "host")
            host_bytes = manifest["components"]["host.age"]["bytes"]
        self.assertEqual(
            [(name, sizes[-1] if sizes else None) for name, sizes in phases],
            [
                ("host-settings", None),
                ("backup-key", None),
                ("host-settings", None),
                ("checksum", host_bytes),
                ("packing", self.archive.stat().st_size),
                ("publishing", None),
            ],
        )
        self.assertEqual(self.operations, [])

    def test_v2_backup_restore_retains_major_selection_and_both_databases(self):
        self.data["opencode_version"] = "2.2.6"
        box.atomic_json(self.path, self.data)
        box.atomic_json(
            box.session_file(self.path),
            {"sessions": ["ses_native"], "last": "ses_native"},
        )
        (self.home / ".local/share/opencode/oc-box-v2.db").write_bytes(
            b"synthetic-v2-db-bytes"
        )
        self.backup()
        path, data = self.restore(self.root / "v2-restored")
        self.assertEqual(data["opencode_version"], "2.2.6")
        self.assertEqual(box.session_state(path)["last"], "ses_native")
        home = self.volumes[data["home_volume"]]
        self.assertEqual(
            (home / ".local/share/opencode/oc-box-v2.db").read_bytes(),
            b"synthetic-v2-db-bytes",
        )
        self.assertTrue((home / ".local/share/opencode/opencode.db").exists())

    def test_a_restored_workspace_forwards_nothing_without_approval(self):
        def policy(mode, env=(), vaulted=()):
            return {"mode": mode, "env": list(env), "vault": list(vaulted)}

        cases = (
            # release, standalone, archived, asks
            (
                "2.2.6",
                False,
                policy("selected", ["AWS_SECRET_ACCESS_KEY"], ["EXAMPLE_TOKEN"]),
                True,
            ),
            ("2.2.6", False, policy("env"), True),
            ("2.2.6", False, policy("vault"), True),
            ("1.19.5", False, policy("env"), True),
            ("1.19.5", False, policy("vault"), True),
            ("2.2.6", True, policy("env"), True),
            ("2.2.6", True, policy("vault"), True),
            ("2.2.6", False, policy("selected"), False),
            ("2.2.6", False, policy("none"), False),
        )
        for index, (release, standalone, archived, asks) in enumerate(cases):
            with self.subTest(release=release, standalone=standalone, saved=archived):
                self.approve.reset_mock()
                self.data.update(
                    opencode_version=release,
                    standalone=standalone,
                    credentials=archived,
                )
                box.atomic_json(self.path, self.data)
                self.archive = self.root / f"unapproved-{index}.ocbox"
                self.backup(portable=True)
                output = io.StringIO()
                destination = self.root / f"unapproved-{index}"
                args = argparse.Namespace(
                    project=destination, file=self.archive, identity=[self.identity]
                )
                with contextlib.redirect_stdout(output):
                    backups.restore_backup(box, args)
                _, restored = box.find_workspace(destination)
                self.assertEqual(restored["credentials"], policy("none"))
                self.assertIn(
                    f"oc-box credentials --workspace {restored['id']} "
                    "--credential-mode MODE",
                    output.getvalue(),
                )
                self.assertIn("saved OpenCode logins reach it", output.getvalue())
                self.assertIs(restored["restored_from"]["strict_credentials"], True)
                self.assertTrue(credentials.withholds_logins(restored))
                if asks:
                    self.approve.assert_called_once_with(archived, standalone)
                else:
                    self.approve.assert_not_called()

    def test_dashboard_restore_keeps_the_archived_policy_only_on_request(self):
        self.backup(portable=True)
        for keeps in (False, True):
            with self.subTest(keeps=keeps):
                reviews = []
                interaction = SimpleNamespace(
                    stage=lambda _: None,
                    dispatched=lambda: None,
                    inspection=lambda _: None,
                    review=lambda value: reviews.append(value) or True,
                )
                if keeps:
                    interaction.keeps_credentials = True
                destination = self.root / f"dashboard-{keeps}"
                args = argparse.Namespace(
                    project=destination,
                    file=self.archive,
                    identity=[self.identity],
                    host=False,
                )
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    backups.restore_backup(box, args, interaction=interaction)
                shown = tui_operation_io.metadata(reviews[0])
                self.assertEqual(shown["credential_mode"], "selected")
                self.assertEqual(shown["credential_env"], [])
                self.assertEqual(shown["credential_vault"], ["EXAMPLE_TOKEN"])
                _, restored = box.find_workspace(destination)
                self.assertEqual(
                    restored["credentials"],
                    self.data["credentials"]
                    if keeps
                    else {"mode": "none", "env": [], "vault": []},
                )
                self.assertEqual("oc-box credentials" in output.getvalue(), not keeps)
        self.approve.assert_not_called()

    def test_credential_modes_roundtrip_without_vault_probe_or_unlock(self):
        self.approve.return_value = True
        policies = (
            ("2.2.6", {"mode": "env", "env": [], "vault": []}),
            ("2.2.6", {"mode": "selected", "env": [], "vault": ["EXAMPLE_TOKEN"]}),
            ("2.2.6", {"mode": "vault", "env": [], "vault": []}),
            ("2.2.6", None),
            ("1.19.5", {"mode": "vault", "env": [], "vault": []}),
        )
        with (
            patch.object(
                vault,
                "is_present",
                side_effect=AssertionError("Backups must not probe the host vault"),
            ),
            patch.object(
                vault,
                "select_all",
                side_effect=AssertionError("Backups must not unlock the host vault"),
            ),
            patch.object(
                vault,
                "select",
                side_effect=AssertionError(
                    "Backups must not select host vault entries"
                ),
            ),
            patch.object(
                box,
                "detect_opencode_release",
                side_effect=AssertionError("Backup mode selection is read-only"),
            ),
        ):
            for index, (release, policy) in enumerate(policies):
                for portable in (False, True):
                    with self.subTest(
                        release=release, policy=policy, portable=portable
                    ):
                        self.data["opencode_version"] = release
                        if policy is None:
                            self.data.pop("credentials", None)
                            expected = {"mode": "vault", "env": [], "vault": []}
                        else:
                            self.data["credentials"] = policy
                            expected = policy
                        box.atomic_json(self.path, self.data)
                        self.archive = self.root / f"policy-{index}-{portable}.ocbox"
                        self.backup(portable=portable)
                        with (
                            contextlib.redirect_stdout(io.StringIO()),
                            patch.object(backups.os, "geteuid", return_value=1000),
                        ):
                            backups.cli(
                                box,
                                [
                                    "backup-info",
                                    str(self.archive),
                                    "--identity",
                                    str(self.identity),
                                ],
                            )
                        _, restored = self.restore(
                            self.root / f"policy-restored-{index}-{portable}"
                        )
                        self.assertEqual(credentials.policy(restored), expected)
                        self.assertEqual(restored["opencode_version"], release)

    def test_full_real_encrypted_roundtrip_preserves_project_home_and_session_ids(self):
        self.approve.return_value = True
        preferences.set_preferences(
            self.path,
            self.data["id"],
            host_clipboard=True,
            host_clipboard_symlinks=False,
        )
        before = {
            path: path.read_bytes()
            for path in (
                self.path,
                box.session_file(self.path),
                self.project / box.MARKER,
            )
        }
        self.running = True
        self.backup()
        self.assertFalse(self.running)
        self.assertTrue(any(command[0] == "stop" for command in self.operations))
        self.assertTrue(any(command[0] == "commit" for command in self.operations))
        self.assertNotIn(b"uncommitted source edits", self.archive.read_bytes())
        self.assertNotIn(b"synthetic-private-database", self.archive.read_bytes())
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)
        destination = self.root / "restored"
        path, data = self.restore(destination)
        self.assertNotEqual(data["id"], self.data["id"])
        self.assertEqual(data["container_project"], str(self.project))
        self.assertEqual(box.container_project(data), str(self.project))
        self.assertEqual(data["home"], self.data["home"])
        self.assertTrue(data["ready"])
        self.assertNotIn("restore_incomplete", data)
        self.assertEqual(data["image"], self.snapshot_image)
        self.assertEqual(
            (destination / "unfinished.txt").read_text(), "uncommitted source edits"
        )
        self.assertEqual(
            (destination / ".git/HEAD").read_text(), "ref: refs/heads/master\n"
        )
        restored_home = self.volumes[data["home_volume"]]
        self.assertEqual(
            (restored_home / ".local/share/opencode/opencode.db").read_bytes(),
            b"synthetic-private-database",
        )
        self.assertEqual(
            (restored_home / ".config/auth.json").read_text(), "synthetic-existing-auth"
        )
        self.assertEqual(
            box.session_state(path),
            {"sessions": self.sessions["sessions"], "last": self.sessions["last"]},
        )
        self.assertTrue((path.parent / "recovered-registry/sessions.json").exists())
        recovered_policy = path.parent / "recovered-registry" / preferences.FILE_NAME
        self.assertTrue(json.loads(recovered_policy.read_bytes())["host_clipboard"])
        self.assertFalse((path.parent / preferences.FILE_NAME).exists())
        self.assertNotIn("host_clipboard", preferences.read(path, data["id"]))
        self.assertEqual(data["credentials"], self.data["credentials"])
        self.assertEqual(data["devices"], [])
        self.assertEqual(data["podman_args"], [])
        for path, content in before.items():
            self.assertEqual(path.read_bytes(), content)
        self.assertFalse(
            any(command[0] in ("start", "exec") for command in self.operations)
        )

    def test_scoped_backup_captures_only_the_original_home_and_reviewed_registry(self):
        scope = backups._StudioWorkspaceScope(
            self.data["id"], "a" * 64, "2026-01-01T00:00:00Z"
        )
        info = self.info()
        info["Id"] = scope.container
        info["State"].update(
            Paused=False,
            Restarting=False,
            Pid=0,
            Status="exited",
            StartedAt=scope.started_at,
        )
        info["Mounts"][1]["Name"] = self.data["home_volume"]
        # A registry walk would refuse on this FIFO even without reading the
        # seeded host associations. Studio must never present the tree to tar.
        os.mkfifo(self.path.parent / "controller/host-archive-uncapturable")
        (self.path.parent / "archive-checkpoint.json").write_text("HOST-ONLY-SENTINEL")
        args = argparse.Namespace(
            project=None,
            workspace=scope.workspace,
            output=self.archive,
            portable=False,
            recipient=[self.recipient],
            host=False,
        )
        review = dict(
            reviewed_workspace=lambda: (self.path, self.data),
            reviewed_stopped=scope.stopped,
            studio_scope=scope,
            interaction=Mock(),
        )
        self.data["opencode_version"] = "2.4.1"
        box.atomic_json(self.path, self.data)
        native_db = ".local/share/opencode/oc-box-v2.db"
        (self.home / native_db).write_bytes(b"synthetic-original-native-history")
        with (
            patch.object(box, "session_state", side_effect=AssertionError),
            patch.object(self, "info", return_value=info),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            info["Mounts"][1]["Name"] = "another-volume"
            with self.assertRaisesRegex(crypto.BackupError, "home mount"):
                backups.make_backup(box, args, **review)
            self.assertFalse(self.archive.exists())
            info["Mounts"][1]["Name"] = self.data["home_volume"]
            backups.make_backup(box, args, **review)
        (commit,) = (command for command in self.operations if command[0] == "commit")
        self.assertEqual(commit[:3], ("commit", "--quiet", scope.container))
        self.assertFalse(self.image_tags)
        self.assertFalse(
            any(command[0] in ("stop", "start", "exec") for command in self.operations)
        )
        with crypto.opened(self.archive, [self.identity]) as (
            manifest,
            encrypted,
            private,
        ):
            backups.validate_manifest(box, manifest)
            self.assertEqual(manifest["format_version"], 1)
            self.assertEqual(manifest["kind"], "full")
            self.assertEqual(manifest["sessions"], {"host_hints": "not-captured"})
            self.assertNotIn("session_count", backups.dashboard_summary(manifest))
            self.assertEqual(
                backups._workspace_info_table(manifest, [])["sessions"],
                manifest["sessions"],
            )
            component = crypto.decrypt_bytes(encrypted / "registry.age", private)
            with tarfile.open(fileobj=io.BytesIO(component)) as archive:
                self.assertEqual(archive.getnames(), ["workspace.json"])
                self.assertEqual(
                    json.load(archive.extractfile("workspace.json")),
                    {"id": self.data["id"], "project": str(self.project)},
                )

        # The scoped form is readable by the unchanged legacy restore path.
        _, legacy = self.restore(self.root / "legacy-reader")
        self.assertEqual(
            (self.volumes[legacy["home_volume"]] / native_db).read_bytes(),
            (self.home / native_db).read_bytes(),
        )
        _, studio = self._restore_scoped(self.root / "studio-reader", scope)
        self.assertEqual(
            (self.volumes[studio["home_volume"]] / native_db).read_bytes(),
            (self.home / native_db).read_bytes(),
        )

    def _restore_scoped(self, destination, scope):
        args = argparse.Namespace(
            project=destination, file=self.archive, identity=[self.identity]
        )
        interaction = Mock()
        interaction.review.return_value = True
        with (
            patch.object(box, "session_file", side_effect=AssertionError),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            backups.restore_backup(
                box,
                args,
                studio_scope=scope,
                interaction=interaction,
                reviewed_restore=True,
            )
        path, data = box.find_workspace(destination)
        self.assertFalse((path.parent / "sessions.json").exists())
        self.assertFalse((path.parent / "recovered-registry").exists())
        self.assertNotIn("session_count", interaction.review.call_args.args[0])
        self.assertEqual(interaction.inspection.call_args.args[0]["status"], "stopped")
        return path, data

    def test_studio_restore_reads_legacy_registry_without_installing_host_evidence(
        self,
    ):
        scope = backups._StudioWorkspaceScope(
            self.data["id"], "a" * 64, "2026-01-01T00:00:00Z"
        )
        (self.path.parent / "controller/checkpoint").write_text("OLD-HOST-CHECKPOINT")
        self.backup(portable=True)
        with crypto.opened(self.archive, [self.identity]) as (manifest, _, _):
            self.assertEqual(manifest["sessions"], self.sessions)
        original = self.archive.read_bytes()
        _, studio = self._restore_scoped(self.root / "scoped-legacy", scope)
        self.assertEqual(self.archive.read_bytes(), original)
        db = ".local/share/opencode/opencode.db"
        self.assertEqual(
            (self.volumes[studio["home_volume"]] / db).read_bytes(),
            (self.home / db).read_bytes(),
        )
        path, _ = self.restore(self.root / "ordinary-legacy")
        self.assertEqual(box.session_state(path)["last"], self.sessions["last"])
        self.assertEqual(
            (path.parent / "recovered-registry/controller/checkpoint").read_text(),
            "OLD-HOST-CHECKPOINT",
        )

    def test_portable_restore_uses_distro_image_and_requires_baseline_setup(self):
        preferences.set_preferences(self.path, self.data["id"], host_clipboard=True)
        self.backup(portable=True)
        self.assertFalse(any(command[0] == "commit" for command in self.operations))
        with crypto.opened(self.archive, [self.identity]) as (manifest, _, _):
            self.assertEqual(manifest["kind"], "portable")
            self.assertNotIn("image.age", manifest["components"])
        path, data = self.restore(self.root / "portable")
        self.assertEqual(data["image"], box.DISTROS["tumbleweed"][0])
        self.assertFalse(data["ready"])
        self.assertFalse((path.parent / preferences.FILE_NAME).exists())
        self.assertNotIn("host_clipboard", preferences.read(path, data["id"]))
        self.assertTrue(
            json.loads(
                (
                    path.parent / "recovered-registry" / preferences.FILE_NAME
                ).read_bytes()
            )["host_clipboard"]
        )

    def test_backup_info_omits_raw_extra_option_values_and_never_uses_podman(self):
        self.backup(portable=True)
        self.operations.clear()
        for options in ({}, {"table": True}):
            with self.subTest(options=options):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    backups.inspect_backup(
                        box,
                        argparse.Namespace(
                            file=self.archive, identity=[self.identity], **options
                        ),
                    )
                text = output.getvalue()
                if options:
                    self.assertIn("portable", text)
                    self.assertIn("--env=[value omitted]", text)
                else:
                    self.assertEqual(json.loads(text)["kind"], "portable")
                self.assertNotIn("synthetic-saved-value", text)
        self.assertEqual(self.operations, [])

    def test_existing_destination_or_backup_file_is_never_overwritten(self):
        self.backup(portable=True)
        existing = self.archive.read_bytes()
        with self.assertRaisesRegex(crypto.BackupError, "already exists"):
            self.backup(portable=True)
        self.assertEqual(self.archive.read_bytes(), existing)
        destination = self.root / "existing"
        destination.mkdir()
        (destination / "keep").write_text("keep")
        with self.assertRaisesRegex(crypto.BackupError, "never overwrites"):
            self.restore(destination)
        self.assertEqual((destination / "keep").read_text(), "keep")

    def test_archive_destination_inside_project_or_registry_is_refused(self):
        for parent in (self.project, self.path.parent):
            self.archive = parent / "bad.ocbox"
            with (
                self.subTest(parent=parent),
                self.assertRaisesRegex(crypto.BackupError, "outside"),
            ):
                self.backup()
        self.assertFalse(any(command[0] == "stop" for command in self.operations))

    def test_active_workspace_lock_and_external_mount_are_refused(self):
        with (
            box.workspace_lock(self.path),
            self.assertRaisesRegex(box.BoxError, "active oc-box"),
        ):
            self.backup()
        original = self.info()
        original["Mounts"].append(
            {"Type": "bind", "Source": "/host/extra", "Destination": "/extra"}
        )
        with (
            patch.object(self, "info", return_value=original),
            self.assertRaisesRegex(crypto.BackupError, "additional bind mounts"),
        ):
            self.backup()
        self.assertFalse(self.archive.exists())

    def test_wrong_identity_or_corrupt_archive_never_creates_workspace_resources(self):
        self.backup(portable=True)
        wrong = self.root / "wrong.txt"
        wrong_private, _ = crypto.generate_identity()
        wrong.write_bytes(wrong_private)
        wrong.chmod(0o600)
        self.operations.clear()
        args = argparse.Namespace(
            project=self.root / "wrong-destination", file=self.archive, identity=[wrong]
        )
        with self.assertRaises(crypto.BackupError):
            backups.restore_backup(box, args)
        self.assertFalse(args.project.exists())
        self.assertEqual(self.operations, [])
        self.assertEqual(box.workspace_paths(), [self.path])

    def test_create_failure_rolls_back_only_new_resources_and_preserves_original(self):
        self.backup(portable=True)
        destination = self.root / "failed-restore"

        def partial_create(*args, **kwargs):
            self.create_container(*args, **kwargs)
            raise box.BoxError("create failed")

        with patch.object(box, "create_container", side_effect=partial_create):
            with self.assertRaisesRegex(box.BoxError, "create failed"):
                self.restore(destination)
        self.assertFalse(destination.exists())
        self.assertEqual(box.workspace_paths(), [self.path])
        self.assertTrue(self.project.exists())
        self.assertEqual(
            (self.project / "unfinished.txt").read_text(), "uncommitted source edits"
        )
        self.assertFalse(list(self.root.glob(".oc-box-restore-*")))

    def test_interrupted_container_create_does_not_assume_home_will_stay_absent(self):
        self.backup(portable=True)
        destination = self.root / "interrupted-container"

        def interrupt(_path, data, **kwargs):
            # The existing home disappears just as the real create path
            # could try to recreate it; observe neither side effect yet.
            self.podman(box, "volume", "rm", data["home_volume"])
            raise KeyboardInterrupt

        with (
            patch.object(box, "create_container", side_effect=interrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.restore(destination)
        _, data = box.find_workspace(destination)
        self.assertTrue(data["restore_incomplete"])
        self.assertTrue(data["restore_volume_create_attempted"])
        self.assertTrue(data["restore_container_create_attempted"])
        self.assertTrue(destination.is_dir())

    def test_incomplete_authenticated_component_never_activates_destination(self):
        self.backup(portable=True)
        original = self.decrypt

        def broken(path, private, consumer):
            if path.name == "home.age":
                raise crypto.BackupError("authentication failed")
            return original(path, private, consumer)

        with (
            patch.object(crypto, "decrypt_stream", side_effect=broken),
            self.assertRaisesRegex(crypto.BackupError, "authentication failed"),
        ):
            self.restore(self.root / "incomplete")
        self.assertEqual(box.workspace_paths(), [self.path])
        self.assertFalse((self.root / "incomplete").exists())

    def test_atomic_no_replace_activation_cannot_overwrite_empty_racing_directory(self):
        first = self.root / "staged"
        first.mkdir()
        (first / "new").write_text("new")
        target = self.root / "race"
        target.mkdir()
        with self.assertRaisesRegex(crypto.BackupError, "without overwrite"):
            backups.activate_project(first, target)
        self.assertTrue(first.exists())
        self.assertEqual(list(target.iterdir()), [])

    def test_restore_cannot_write_into_host_opencode_or_vault_directories(self):
        locations = (
            box.state_root(),
            box.APP,
            Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
            / "opencode",
            Path(os.environ["XDG_DATA_HOME"]) / "opencode",
            box.vault.vault_path().parent,
        )
        for parent in locations:
            parent.mkdir(parents=True, exist_ok=True)
            with (
                self.subTest(parent=parent),
                self.assertRaisesRegex(crypto.BackupError, "outside trusted"),
            ):
                self.restore(parent / "new-restore")
        oc_box_config = self.root / "config/oc-box"
        self.assertFalse(oc_box_config.exists())
        with self.assertRaisesRegex(crypto.BackupError, "outside trusted"):
            self.restore(oc_box_config)
        self.assertFalse(oc_box_config.exists())
        fallback = self.root / "other-home/.config"
        fallback.mkdir(parents=True)
        with patch.dict(
            os.environ, {"HOME": str(fallback.parent), "XDG_CONFIG_HOME": ""}
        ):
            for name in ("opencode", "oc-box"):
                with (
                    self.subTest(fallback=name),
                    self.assertRaisesRegex(crypto.BackupError, "outside trusted"),
                ):
                    self.restore(fallback / name)
                self.assertFalse((fallback / name).exists())
        self.assertEqual(box.workspace_paths(), [self.path])

    def test_rollback_removes_restrictive_staging_without_following_symlinks(self):
        outside = self.root / "unrelated"
        outside.mkdir(mode=0o755)
        outside.chmod(0o755)
        (outside / "keep").write_text("keep")
        stage = self.root / "restrictive-staging"
        (stage / "locked/nested").mkdir(parents=True)
        (stage / "locked/nested/file").write_text("staged")
        (stage / "locked/external").symlink_to(outside, target_is_directory=True)
        (stage / "locked/nested").chmod(0)
        (stage / "locked").chmod(0)
        backups.remove_staged_tree(stage)
        self.assertFalse(stage.exists())
        self.assertEqual((outside / "keep").read_text(), "keep")
        self.assertEqual(outside.stat().st_mode & 0o777, 0o755)

    def test_restore_writes_blocked_journal_before_staging_sensitive_payload(self):
        self.backup(portable=True)
        original = self.decrypt

        def verify(path, private, consumer):
            if path.name == "project.age":
                pending = [
                    record for record in box.workspace_paths() if record != self.path
                ]
                self.assertEqual(len(pending), 1)
                journal = box.read_json(pending[0])
                self.assertTrue(journal["restore_incomplete"])
                self.assertIn("restore_staging_project", journal)
                self.assertEqual(journal["devices"], [])
                self.assertEqual(journal["podman_args"], [])
            return original(path, private, consumer)

        with patch.object(crypto, "decrypt_stream", side_effect=verify):
            restored_path, restored = self.restore(self.root / "journal-restore")
        self.assertNotIn("restore_incomplete", restored)
        self.assertNotIn("restore_staging_project", restored)
        self.assertTrue(restored_path.exists())

    def test_invalid_mount_paths_limits_and_architecture_fail_before_restore(self):
        self.backup(portable=True)
        with crypto.opened(self.archive, [self.identity]) as (manifest, _, _):
            for change in (
                lambda value: value.update(container_project="/etc/private"),
                lambda value: value["configuration"].update(home="/"),
                lambda value: value["configuration"].update(pids=1),
                lambda value: value.update(container_project="/home/../etc"),
            ):
                changed = json.loads(json.dumps(manifest))
                change(changed)
                with self.assertRaises(crypto.BackupError):
                    backups.validate_manifest(box, changed)

    def test_restored_internal_paths_are_used_by_tools_session_selection_and_archives(
        self,
    ):
        self.backup(portable=True)
        path, data = self.restore(self.root / "moved")
        self.assertIn("PWD=" + str(self.project), box.maintenance_command(data))
        command = box.exec_command(data, ["opencode"])
        self.assertEqual(command[command.index("--workdir") + 1], str(self.project))
        # Do not rewrite the saved live DB or its paths to relocate host data.
        listing = subprocess.CompletedProcess(
            [],
            0,
            json.dumps(
                [{"id": "ses_original", "directory": str(self.project), "updated": 1}]
            ),
            "",
        )
        with patch.object(box, "run", return_value=listing):
            self.assertEqual(box.refresh_sessions(path, data)["last"], "ses_original")
        exported = {
            "info": {
                "id": "ses_original",
                "directory": str(self.project),
                "title": "Work",
            },
            "messages": [],
        }
        host = box.archive_session(exported, data)
        self.assertEqual(host["info"]["directory"], data["project"])

    def test_failed_image_capture_removes_only_the_unique_temporary_image_tag(self):
        real = self.encrypt

        def fail_image(producer, recipient, path, **kwargs):
            if path.name == "image.age":
                raise crypto.BackupError("image save failed")
            return real(producer, recipient, path, **kwargs)

        with patch.object(crypto, "encrypt_stream", side_effect=fail_image):
            with self.assertRaisesRegex(crypto.BackupError, "image save failed"):
                self.backup()
        captures = [command for command in self.operations if command[0] == "commit"]
        removed = [
            command for command in self.operations if command[:2] == ("image", "rm")
        ]
        self.assertEqual(len(captures), 1)
        self.assertEqual(removed, [("image", "rm", captures[0][-1])])
        self.assertTrue(captures[0][-1].startswith("localhost/oc-box-backup-"))
        self.assertFalse(self.archive.exists())
        self.assertFalse(list(self.root.glob("oc-box-backup-ciphertext-*")))
        self.assertTrue(self.path.exists())

    def test_dashboard_image_progress_interrupt_cleans_up_without_publishing(self):
        stages = []

        def cancel_image(_size):
            if stages[-1] == "image":
                raise KeyboardInterrupt

        interaction = SimpleNamespace(
            stage=stages.append, dispatched=lambda: None, progress_bytes=cancel_image
        )
        with self.assertRaises(KeyboardInterrupt):
            self.backup(interaction=interaction)
        captures = [args for args in self.operations if args[0] == "commit"]
        self.assertEqual(len(captures), 1)
        self.assertEqual(self.operations[-1], ("image", "rm", captures[0][-1]))
        self.assertEqual(stages[-2:], ["image-commit", "image"])
        self.assertNotIn("publishing", stages)
        self.assertFalse(self.archive.exists())
        self.assertFalse(list(self.root.glob("oc-box-backup-ciphertext-*")))

    def test_reset_restored_workspace_rebuilds_catalog_os_and_keeps_paths_home_and_sessions(
        self,
    ):
        self.backup()
        path, data = self.restore(self.root / "reset-restored")
        sessions = box.session_file(path).read_bytes()
        with (
            patch.object(box, "detect_opencode_release", return_value="1.19.5"),
            patch.object(box, "check_backend"),
            patch.object(
                box.credentials, "unlocked", return_value=contextlib.nullcontext({})
            ),
            patch.object(box, "check_resource_controllers"),
            patch.object(box, "remove_resources") as remove,
            patch.object(box, "launch", return_value=0) as launch,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(box.main(["reset", "--workspace", data["id"]]), 0)
        remove.assert_called_once()
        self.assertTrue(remove.call_args.kwargs["keep_home"])
        restored = box.read_json(path)
        self.assertEqual(restored["image"], box.DISTROS[data["distro"]][0])
        self.assertEqual(restored["container_project"], str(self.project))
        self.assertEqual(restored["home_volume"], data["home_volume"])
        self.assertEqual(box.session_file(path).read_bytes(), sessions)
        launch.assert_called_once()

    def test_restored_container_create_clears_image_env_and_ignores_archived_devices(
        self,
    ):
        self.backup(portable=True)
        _, data = self.restore(self.root / "create-check")
        calls = []

        def fake(*args, **kwargs):
            calls.append(args)
            self.assertNotIn("PERSONAL_GITHUB_TOKEN", kwargs.get("env", {}))
            if args[:2] == ("volume", "inspect"):
                return subprocess.CompletedProcess(
                    [], 0, json.dumps([{"Labels": {box.LABEL: data["id"]}}]), ""
                )
            return subprocess.CompletedProcess([], 0, "", "")

        with (
            patch.object(box, "podman", side_effect=fake),
            patch.object(box, "warn_device_access"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.real_create_container(
                self.path, data, environment=crypto.environment()
            )
        created = next(call for call in calls if call[0] == "create")
        self.assertIn("--unsetenv-all", created)
        self.assertIn("--no-healthcheck", created)
        self.assertIn("--image-volume=ignore", created)
        self.assertNotIn("--privileged", created)
        self.assertFalse(any(arg.startswith("--device=") for arg in created))
        self.assertIn(
            f"{data['project']}:{self.project}:rw,z,rprivate,nosuid,nodev", created
        )

    def test_failed_cleanup_retains_incomplete_registration_for_explicit_purge(self):
        self.backup(portable=True)
        destination = self.root / "cleanup-problem"
        original_command = self.podman

        def commands(box_arg, *args, **kwargs):
            if args[:2] in (("container", "rm"), ("volume", "rm")):
                return subprocess.CompletedProcess(args, 125, "", "")
            return original_command(box_arg, *args, **kwargs)

        with (
            patch.object(
                box, "create_container", side_effect=box.BoxError("create failed")
            ),
            patch.object(backups, "command", side_effect=commands),
        ):
            with self.assertRaisesRegex(box.BoxError, "create failed"):
                self.restore(destination)
        path, data = box.find_workspace(destination)
        assert path is not None and data is not None
        self.assertTrue(data["restore_incomplete"])
        self.assertTrue(destination.exists())
        with (
            patch.object(box, "check_backend"),
            patch.object(box, "start_container") as start,
        ):
            with self.assertRaisesRegex(box.BoxError, "restore did not finish"):
                box.main(["--workspace", data["id"]])
        start.assert_not_called()

    def test_interrupted_volume_create_rolls_back_only_verified_ownership(self):
        self.backup(portable=True)
        for outcome in ("owned", "foreign", "unobserved"):
            with self.subTest(outcome=outcome):
                destination = self.root / outcome
                volume = None

                def commands(box_arg, *args, **kwargs):
                    nonlocal volume
                    if args[:2] == ("volume", "create"):
                        volume = args[-1]
                        ident = args[3].split("=", 1)[1]
                        journal = box.read_json(
                            self.path.parent.parent / ident / "workspace.json"
                        )
                        self.assertTrue(journal["restore_incomplete"])
                        self.assertTrue(journal["restore_volume_create_attempted"])
                        self.assertEqual(journal["home_volume"], volume)
                        if outcome != "unobserved":
                            self.podman(box_arg, *args, **kwargs)
                            if outcome == "foreign":
                                self.labels[volume] = "f" * 32
                        raise KeyboardInterrupt
                    return self.podman(box_arg, *args, **kwargs)

                with (
                    patch.object(backups, "command", side_effect=commands),
                    self.assertRaises(KeyboardInterrupt),
                ):
                    self.restore(destination)
                self.assertIsNotNone(volume)
                self.assertFalse(destination.exists())
                self.assertFalse(list(self.root.glob(".oc-box-restore-*")))
                pending = box.registered_projects(destination)
                if outcome == "owned":
                    self.assertEqual(pending, [])
                    self.assertNotIn(volume, self.volumes)
                    self.assertIn(("volume", "inspect", volume), self.operations)
                    self.assertIn(("volume", "rm", volume), self.operations)
                else:
                    self.assertEqual(len(pending), 1)
                    _, data = pending[0]
                    self.assertTrue(data["restore_incomplete"])
                    self.assertTrue(data["restore_volume_create_attempted"])
                    self.assertNotIn(("volume", "rm", volume), self.operations)
                    self.assertEqual(volume in self.volumes, outcome == "foreign")
                self.assertTrue(self.home.is_dir())

    def test_incomplete_restore_purge_never_starts_or_syncs_it(self):
        self.data["restore_incomplete"] = True
        box.atomic_json(self.path, self.data)
        args = argparse.Namespace(yes=True, delete_sessions=False, all=False)
        with (
            patch.object(box, "inspect_owned", return_value=None),
            patch.object(box, "podman") as podman,
            patch.object(box, "sync_sessions") as sync,
            patch.object(box, "stop_container"),
            patch.object(box, "remove_resources"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            box.purge(self.path, self.data, args)
        podman.assert_not_called()
        sync.assert_not_called()
        self.assertTrue(self.project.exists())

    def test_rollback_refuses_deleting_same_named_unowned_resources(self):
        data = {**self.data, "id": "f" * 32}
        with patch.object(backups, "command", side_effect=self.podman):
            with self.assertRaisesRegex(crypto.BackupError, "ownership mismatch"):
                backups.remove_restore_resource(box, "container", data)
            with self.assertRaisesRegex(
                crypto.BackupError, "ownership/inspection mismatch"
            ):
                backups.remove_restore_resource(box, "volume", data)
        self.assertFalse(
            any(
                command[:2] in (("container", "rm"), ("volume", "rm"))
                for command in self.operations
            )
        )

    def test_make_backup_approves_owned_ro_slot_mount_excludes_bytes_and_refuses_rw_slot(
        self,
    ):
        slot_name = "oc-box-slots-" + self.data["id"]
        slot_dir = self.root / "slot-volume"
        slot_dir.mkdir(mode=0o700)
        (slot_dir / "secret-slot-bytes").write_bytes(b"do-not-archive-slot")
        self.volumes[slot_name] = slot_dir
        self.labels[slot_name] = self.data["id"]

        original_podman = self.podman
        slot_mount = {
            "Type": "volume",
            "Name": slot_name,
            "Source": str(slot_dir),
            "Destination": "/opt/oc-box/runtime/.oc-box-native-slots",
            "RW": False,
        }

        def podman_with_slot(box_arg, *args, **kwargs):
            if args[:2] == ("volume", "inspect") and args[2] == slot_name:
                return subprocess.CompletedProcess(
                    args,
                    0,
                    json.dumps(
                        [
                            {
                                "Name": slot_name,
                                "Driver": "local",
                                "Scope": "local",
                                "Anonymous": False,
                                "Options": {},
                                "Mountpoint": str(slot_dir),
                                "Labels": {
                                    box.LABEL: self.data["id"],
                                    "io.oc-box.role": "runtime-slots",
                                },
                            }
                        ]
                    ),
                    "",
                )
            if args[:2] == ("container", "inspect"):
                info = self.info()
                info["Mounts"].append(dict(slot_mount))
                return subprocess.CompletedProcess(args, 0, json.dumps([info]), "")
            return original_podman(box_arg, *args, **kwargs)

        with patch.object(backups, "command", side_effect=podman_with_slot):
            self.backup(portable=True)
        with crypto.opened(self.archive, [self.identity]) as (manifest, _, _):
            self.assertTrue(
                any(
                    "protected runtime-slot volume bytes are excluded" in item
                    for item in manifest["limitations"]
                )
            )
            self.assertEqual(
                set(manifest["components"]),
                {"project.age", "home.age", "registry.age"},
            )

        # RW slot mount must be refused as an unapproved external mount!
        self.archive.unlink()
        slot_mount["RW"] = True
        with (
            patch.object(backups, "command", side_effect=podman_with_slot),
            self.assertRaisesRegex(
                crypto.BackupError, "additional bind mounts/volumes"
            ),
        ):
            self.backup(portable=True)

    def test_make_backup_rejects_slot_overlap_and_unsafe_slot_before_tmpfile_or_host_capture(
        self,
    ):
        slot_name = "oc-box-slots-" + self.data["id"]
        slot_dir = self.root / "slot-volume-order"
        slot_dir.mkdir(mode=0o700)
        export_in_slot = slot_dir / "native-export.json"
        export_in_slot.write_bytes(b"[]")
        export_in_slot.chmod(0o600)
        self.volumes[slot_name] = slot_dir
        self.labels[slot_name] = self.data["id"]

        original_podman = self.podman
        slot_mount = {
            "Type": "volume",
            "Name": slot_name,
            "Source": str(slot_dir),
            "Destination": "/opt/oc-box/runtime/.oc-box-native-slots",
            "RW": False,
        }

        def podman_with_slot(box_arg, *args, **kwargs):
            if args[:2] == ("volume", "inspect") and args[2] == slot_name:
                return subprocess.CompletedProcess(
                    args,
                    0,
                    json.dumps(
                        [
                            {
                                "Name": slot_name,
                                "Driver": "local",
                                "Scope": "local",
                                "Anonymous": False,
                                "Options": {},
                                "Mountpoint": str(slot_dir),
                                "Labels": {
                                    box.LABEL: self.data["id"],
                                    "io.oc-box.role": "runtime-slots",
                                },
                            }
                        ]
                    ),
                    "",
                )
            if args[:2] == ("container", "inspect"):
                info = self.info()
                info["Mounts"].append(dict(slot_mount))
                return subprocess.CompletedProcess(args, 0, json.dumps([info]), "")
            return original_podman(box_arg, *args, **kwargs)

        # 1. Output inside slot volume refuses BEFORE _archive_publication & _capture_host.
        args_out = argparse.Namespace(
            project=self.project,
            workspace=None,
            output=slot_dir / "nested.ocbox",
            portable=True,
            recipient=[self.recipient],
            host=True,
        )
        with (
            patch.object(backups, "command", side_effect=podman_with_slot),
            patch.object(backups, "_archive_publication") as pub_mock,
            patch.object(backups, "_capture_host") as cap_mock,
            self.assertRaisesRegex(crypto.BackupError, "protected runtime-slot volume"),
        ):
            backups.make_backup(box, args_out)
        pub_mock.assert_not_called()
        cap_mock.assert_not_called()

        # 2. Native auth export inside slot volume refuses BEFORE _archive_publication & _capture_host.
        args_exp = argparse.Namespace(
            project=self.project,
            workspace=None,
            output=self.archive,
            portable=True,
            recipient=[self.recipient],
            host=True,
            opencode_auth_export=str(export_in_slot),
        )
        with (
            patch.object(backups, "command", side_effect=podman_with_slot),
            patch.object(backups, "_archive_publication") as pub_mock,
            patch.object(backups, "_capture_host") as cap_mock,
            self.assertRaisesRegex(crypto.BackupError, "outside all archived"),
        ):
            backups.make_backup(box, args_exp)
        pub_mock.assert_not_called()
        cap_mock.assert_not_called()

        # 3. Unsafe RW slot mount refuses BEFORE _archive_publication & _capture_host.
        slot_mount["RW"] = True
        args_rw = argparse.Namespace(
            project=self.project,
            workspace=None,
            output=self.archive,
            portable=True,
            recipient=[self.recipient],
            host=True,
        )
        with (
            patch.object(backups, "command", side_effect=podman_with_slot),
            patch.object(backups, "_archive_publication") as pub_mock,
            patch.object(backups, "_capture_host") as cap_mock,
            self.assertRaisesRegex(
                crypto.BackupError, "additional bind mounts/volumes"
            ),
        ):
            backups.make_backup(box, args_rw)
        pub_mock.assert_not_called()
        cap_mock.assert_not_called()


class ArchivePublicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-publication-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "archive.ocbox"
        self.pack = patch.object(
            crypto,
            "pack",
            side_effect=lambda _, stream, **kwargs: stream.write(b"packed archive"),
        )
        self.pack.start()
        self.addCleanup(self.pack.stop)

    def test_archive_publishes_the_packed_descriptor_and_never_uses_a_staging_name(
        self,
    ):
        def substitute():
            # A named-source implementation would publish the substitute and
            # unlink it during cleanup. Neither can occur with an unnamed fd.
            found = list(self.root.glob(".oc-box-backup-*"))
            if not found:
                found = [self.root / ".oc-box-backup-unrelated"]
            for name in found:
                name.unlink(missing_ok=True)
                name.write_bytes(b"unrelated")

        interaction = SimpleNamespace(stage=lambda _: None, dispatched=substitute)
        backups._publish_archive(self.root, self.output, interaction=interaction)
        self.assertEqual(self.output.read_bytes(), b"packed archive")
        self.assertEqual(
            [
                candidate.read_bytes()
                for candidate in self.root.glob(".oc-box-backup-*")
            ],
            [b"unrelated"],
        )

    def test_archive_publication_does_not_replace_a_racing_output_symlink(self):
        unrelated = self.root / "unrelated"
        unrelated.write_bytes(b"keep")
        interaction = SimpleNamespace(
            stage=lambda _: None, dispatched=lambda: self.output.symlink_to(unrelated)
        )
        with self.assertRaisesRegex(crypto.BackupError, "never overwrite"):
            backups._publish_archive(self.root, self.output, interaction=interaction)
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(unrelated.read_bytes(), b"keep")
        self.assertCountEqual(self.root.iterdir(), [self.output, unrelated])

    def test_archive_publication_never_unlinks_a_replacement_after_link(self):
        preserved = self.root / "published-original"
        link = os.link

        def replace_output(source, destination, **kwargs):
            link(source, destination, **kwargs)
            self.output.rename(preserved)
            self.output.write_bytes(b"keep")

        with (
            patch.object(os, "link", side_effect=replace_output),
            self.assertRaisesRegex(crypto.BackupError, "could not be confirmed"),
        ):
            backups._publish_archive(self.root, self.output)
        self.assertEqual(preserved.read_bytes(), b"packed archive")
        self.assertEqual(self.output.read_bytes(), b"keep")


class BackupCliTests(unittest.TestCase):
    def test_no_container_side_backup_or_silent_create(self):
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
            patch.object(crypto, "tools"),
        ):
            for arguments in (
                ["backup", "--output", "/tmp/synthetic.ocbox"],
                ["restore", "/tmp/synthetic.ocbox", "--project", "/tmp/new"],
                ["backup-info", "/tmp/synthetic.ocbox"],
            ):
                with (
                    self.subTest(arguments=arguments),
                    self.assertRaisesRegex(box.BoxError, "on the host"),
                ):
                    box.main(arguments)
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(backups.os, "geteuid", return_value=0),
        ):
            with self.assertRaisesRegex(box.BoxError, "without sudo"):
                box.main(["backup-info", "/tmp/synthetic.ocbox"])

    def test_backups_do_not_unlock_vault_or_refresh_configuration(self):
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(backups.os, "geteuid", return_value=1000),
            patch.object(crypto, "tools"),
            patch.object(backups, "make_backup") as backup,
            patch.object(
                box.credentials,
                "unlocked",
                side_effect=AssertionError("no vault unlock"),
            ),
            patch.object(
                box, "prepare_runtime", side_effect=AssertionError("no config refresh")
            ),
        ):
            self.assertEqual(
                box.main(["backup", "--output", "/tmp/synthetic.ocbox"]), 0
            )
        backup.assert_called_once()

    def test_termination_uses_cleanup_path_and_restores_original_signal_handlers(self):
        old = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGHUP)}

        def terminate(*_):
            current = signal.getsignal(signal.SIGTERM)
            assert callable(current)
            current(signal.SIGTERM, None)

        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0"}),
            patch.object(backups.os, "geteuid", return_value=1000),
            patch.object(crypto, "tools"),
            patch.object(backups, "make_backup", side_effect=terminate),
        ):
            with self.assertRaises(KeyboardInterrupt):
                box.main(["backup", "--output", "/tmp/synthetic.ocbox"])
        for sig, previous in old.items():
            self.assertEqual(signal.getsignal(sig), previous)


class ApproveCredentialsTests(unittest.TestCase):
    def test_only_the_typed_phrase_on_the_terminal_approves(self):
        asked = {
            "mode": "selected",
            "env": ["AWS_SECRET_ACCESS_KEY"],
            "vault": ["EXAMPLE_TOKEN"],
        }
        for reply, expected in (
            (b"keep-credentials\n", True),
            (b"\n", False),
            (b"yes\n", False),
            (b"keep-credentials not\n", False),
        ):
            with self.subTest(reply=reply):
                ours, terminal = socket.socketpair()
                self.addCleanup(terminal.close)
                terminal.sendall(reply)
                standalone = not expected
                with patch.object(
                    backups.os, "open", return_value=ours.detach()
                ) as opened:
                    self.assertIs(
                        backups._approve_credentials(asked, standalone), expected
                    )
                self.assertEqual(opened.call_args.args[0], "/dev/tty")
                shown = terminal.recv(4096).decode()
                for text in ("selected", "AWS_SECRET_ACCESS_KEY", "EXAMPLE_TOKEN"):
                    self.assertIn(text, shown)
                # Approving also copies saved logins, except to standalone.
                self.assertEqual("saved OpenCode logins" in shown, not standalone)
                self.assertEqual("secrets in its config" in shown, not standalone)
        ours, terminal = socket.socketpair()
        self.addCleanup(terminal.close)
        terminal.sendall(b"\n")
        with patch.object(backups.os, "open", return_value=ours.detach()):
            backups._approve_credentials(
                {"mode": "vault", "env": [], "vault": []}, False
            )
        shown = terminal.recv(4096).decode()
        self.assertIn("host environment variables: none", shown)
        self.assertIn("nothing on OpenCode 1.x or without a vault", shown)
        with patch.object(backups.os, "open", side_effect=OSError(errno.ENXIO, "")):
            self.assertFalse(backups._approve_credentials(asked, False))


if __name__ == "__main__":
    unittest.main()
