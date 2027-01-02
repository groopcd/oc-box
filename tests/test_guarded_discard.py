import contextlib
from copy import deepcopy
from dataclasses import make_dataclass, replace
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from oc_box import factory_service
from oc_box.factory_client import FactoryError
from oc_box import (
    entrypoint_migration as migration,
    guarded_discard as discard,
    guarded_purge,
    history_reader,
    history_recovery,
    native_runtime_guard,
    oc_box as box,
    opencode_v2_io,
    web_studio_guest_durable_fence as guest_fence,
    workspace_control,
)


OLD = "a" * 64
OTHER = "b" * 64
LAYER = "c" * 64
CREATED = "2026-01-01T00:00:00Z"
STARTED = "2026-02-01T00:00:00Z"
FINISHED = "2026-03-01T00:00:00Z"
RESTARTED = "2026-04-01T00:00:00Z"
ENGINE_CLASS = discard.Engine
SYNC_SESSIONS = box.sync_sessions


def whole_inventory(values, *, messages=None):
    messages = {} if messages is None else messages
    rows = [
        {
            **{
                key: info[key]
                for key in ("id", "location", "time", "parentID")
                if key in info
            },
            "metadataDigest": opencode_v2_io._purge_native_metadata(info)[0],
            "transcriptDigest": opencode_v2_io._purge_transcript_signature(
                info["id"], messages.get(info["id"], [])
            ),
        }
        for info in values
    ]
    return subprocess.CompletedProcess(
        (),
        0,
        json.dumps({"scope": opencode_v2_io.PURGE_INVENTORY_SCOPE, "sessions": rows}),
        "",
    )

try:
    from saved_runs_support import READY, save_runs
except ImportError:
    from tests.saved_runs_support import READY, save_runs


class FixtureEngine:
    def __init__(self, scope, container, volume):
        self.binding = scope
        self.containers = {OLD: container}
        self.volumes = {volume["Name"]: volume}
        self.removals = []
        self.lost_ack = None
        self.unverified_absence = None
        self.mount_report = {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def scope(self):
        return self.binding

    def items(self, kind):
        return self.containers if kind == "container" else self.volumes

    def catalog(self, kind):
        return tuple(sorted(self.items(kind)))

    def inspect(self, kind, selectors):
        return tuple(deepcopy(self.items(kind)[key]) for key in selectors)

    def exists(self, kind, selector, *, present):
        items = self.items(kind)
        actual = (
            selector in items
            or kind == "container"
            and any(row["Name"] == selector for row in items.values())
        )
        if actual != present:
            raise discard.Refused("Exact existence changed.")

    def mounted(self, rows):
        return self.mount_report

    def check_namespace(self, targets):
        pass

    def labeled_networks(self, ident):
        return ()

    def remove(self, kind, selector, *, spawn_gate=None):
        with spawn_gate() if spawn_gate is not None else contextlib.nullcontext():
            self.removals.append((kind, selector))
        if self.unverified_absence != kind:
            row = self.items(kind).pop(selector)
            path = Path(
                row["GraphDriver"]["Data"]["UpperDir"]
                if kind == "container"
                else row["Mountpoint"]
            )
            path.rmdir()
            path.parent.rmdir()
        if self.lost_ack == kind:
            raise discard.Refused("Podman removal was not confirmed.")


class GuardedDiscardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ocbox-guarded-discard-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = patch.dict(
            os.environ, {"OC_BOX_STATE_HOME": str(self.root / "state")}
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.project = self.root / "project"
        self.project.mkdir()
        self.source = self.project / "keep-this"
        self.source.write_text("synthetic original user data")
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.ident = self.data["id"]
        self.name = self.data["home_volume"]
        self.archived = self.path.parent / "history"
        self.archived.mkdir(mode=0o700)
        (self.archived / "fixture.json").write_text("synthetic saved host archive")
        self.guard = native_runtime_guard.Record(
            OLD, self.name, "2.4.1", "d" * 64, False
        )
        native_runtime_guard.publish(self.path, None, self.guard)
        workspace_control.capture(self.path)
        with workspace_control.admission(self.path):
            workspace_control.mark_uncertain(self.path)
        self.control = workspace_control.disposal_observation(self.path)
        graph, run = self.root / "graph", self.root / "run"
        volumes = graph / "volumes"
        home = volumes / self.name / "_data"
        upper = graph / "overlay" / LAYER / "diff"
        for directory in (run, home, upper):
            directory.mkdir(parents=True, mode=0o700)
        self.home = home
        scope = tuple(
            (str(item), discard._identity(item)) for item in (graph, run, volumes)
        )
        self.old = {
            "Id": OLD,
            "Name": self.data["container"],
            "IsInfra": False,
            "IsService": False,
            "State": {
                "Status": "created",
                "Running": False,
                "Paused": False,
                "Restarting": False,
                "Dead": False,
                "Pid": 0,
                "ConmonPid": 0,
                "StartedAt": "0001-01-01T00:00:00Z",
            },
            "HostConfig": {"RestartPolicy": {"Name": "no"}},
            "Config": {"Labels": {box.LABEL: self.ident, "io.oc-box.managed": "true"}},
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": str(self.project),
                    "Destination": str(self.project),
                },
                {
                    "Type": "volume",
                    "Source": str(home),
                    "Destination": self.data["home"],
                    "Name": self.name,
                },
            ],
            "GraphDriver": {"Name": "overlay", "Data": {"UpperDir": str(upper)}},
        }
        self.volume = {
            "Name": self.name,
            "Driver": "local",
            "Scope": "local",
            "Options": {},
            "CreatedAt": CREATED,
            "Labels": {box.LABEL: self.ident},
            "Mountpoint": str(home),
            "MountCount": 0,
        }
        self.engine = FixtureEngine(scope, self.old, self.volume)
        self.retired = box.state_root() / "retired" / self.ident
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(discard, "_require_host"))
        self.stack.enter_context(
            patch.object(discard, "Engine", return_value=self.engine)
        )
        self.stack.enter_context(
            patch.object(
                discard.workspace_service, "controller_running", return_value=False
            )
        )
        self.confirm = self.stack.enter_context(
            patch.object(discard.uninstall_tty, "confirm_review", return_value=True)
        )
        for method in (
            "run",
            "launch_credentials",
            "sync_sessions",
            "start_container",
            "stop_container",
        ):
            self.stack.enter_context(
                patch.object(box, method, side_effect=AssertionError(method))
            )
        self.output = self.stack.enter_context(
            contextlib.redirect_stdout(io.StringIO())
        )

    def run_discard(self):
        return discard.discard(box, self.ident)

    def assert_original_evidence(self):
        self.assertEqual(self.source.read_text(), "synthetic original user data")
        self.assertEqual((self.project / box.MARKER).read_text(), self.ident + "\n")

    def running_fixture_row(self, *, started=STARTED, pid=42, conmon=43):
        self.old["State"].update(
            Status="running", Running=True, Pid=pid, ConmonPid=conmon, StartedAt=started
        )

    def stopped_fixture_row(self, *, finished=FINISHED):
        self.old["State"].update(
            Status="exited", Running=False, Pid=0, ConmonPid=0, FinishedAt=finished
        )

    def test_exact_confirmed_cleanup_keeps_full_evidence_and_does_not_reuse_fence(self):
        manifest = self.path.read_bytes()
        self.assertEqual(self.run_discard(), 0)
        review, phrase = self.confirm.call_args.args
        self.assertIn(OLD, review)
        self.assertIn(self.name, review)
        self.assertIn("No final sync", review)
        self.assertEqual(phrase, f"DISCARD {self.ident}")
        self.assertEqual(
            self.engine.removals, [("container", OLD), ("volume", self.name)]
        )
        self.assertEqual(self.path.read_bytes(), manifest)
        self.assertFalse(self.retired.exists())
        self.assertEqual(
            workspace_control.disposal_observation(self.path), self.control
        )
        self.assertEqual(native_runtime_guard.load(self.path), self.guard)
        self.assertEqual(
            (self.archived / "fixture.json").read_text(),
            "synthetic saved host archive",
        )
        self.assert_original_evidence()

    def test_confirmation_is_mandatory(self):
        self.confirm.return_value = False
        with self.assertRaisesRegex(box.BoxError, "not confirmed"):
            self.run_discard()
        self.assertEqual(self.engine.removals, [])
        self.assertTrue(self.path.is_file())
        self.assertFalse(self.retired.exists())
        self.assert_original_evidence()

    def test_torn_studio_release_refuses_before_engine_or_confirmation(self):
        pending = self.path.with_name("managed-guest-release-pending.json")
        pending.touch(mode=0o600)
        original = self.path.read_bytes()
        with patch.object(discard, "Engine") as engine:
            with self.assertRaisesRegex(box.BoxError, "Managed Studio custody"):
                self.run_discard()
        engine.assert_not_called()
        self.confirm.assert_not_called()
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(pending.read_bytes(), b"")
        self.assert_original_evidence()

    def test_empty_store_cannot_authorize_disposal_or_change_registration(self):
        self.engine.containers.clear()
        self.engine.volumes.clear()
        with self.assertRaisesRegex(box.BoxError, "empty store"):
            self.run_discard()
        self.assertEqual(self.engine.removals, [])
        self.assertTrue(self.path.is_file())
        self.confirm.assert_not_called()
        self.assert_original_evidence()

    def test_volume_without_container_needs_the_original_receipt_identity(self):
        del self.engine.containers[OLD]
        with self.assertRaisesRegex(box.BoxError, "filesystem identity"):
            self.run_discard()
        self.assertEqual(self.engine.removals, [])
        self.data[migration.RECEIPT] = {
            "id": OLD,
            "bootstrap": False,
            "volume": list(discard._identity(self.home)[:2]),
        }
        box.atomic_json(self.path, self.data)
        self.assertEqual(self.run_discard(), 0)
        self.assertEqual(self.engine.removals, [("volume", self.name)])

    def test_strong_receipt_never_falls_back_to_matching_device_and_inode(self):
        del self.engine.containers[OLD]
        identity = list(discard._identity(self.home)[:2])
        self.data[migration.RECEIPT] = {
            "id": OLD,
            "bootstrap": False,
            "volume": identity,
        }
        stable = {
            "method": "linux-file-handle-v1",
            "fsid": "1234",
            "handle": {"type": 1, "bytes": "00010203"},
        }
        self.data[migration.HOME_IDENTITY] = stable
        box.atomic_json(self.path, self.data)
        snapshot = discard.workspace_identity.snapshot_fd

        def observe(proof):
            def at(fd):
                current, observed = snapshot(fd)
                return (current, proof) if current == identity else (current, observed)

            return patch.object(
                discard.workspace_identity, "snapshot_fd", side_effect=at
            )

        with observe({**stable, "fsid": "4321"}):
            with self.assertRaisesRegex(box.BoxError, "filesystem identity"):
                self.run_discard()
        self.assertEqual(self.engine.removals, [])
        self.confirm.assert_not_called()
        # A device-only renumber is accepted only with the recorded proof.
        self.data[migration.RECEIPT]["volume"] = [identity[0] + 1, identity[1]]
        box.atomic_json(self.path, self.data)
        with observe(stable):
            self.assertEqual(self.run_discard(), 0)
        self.assertEqual(self.engine.removals, [("volume", self.name)])

    def test_active_or_reused_container_refuses_without_confirmation(self):
        for changed in (
            {**self.old, "State": {**self.old["State"], "Running": True, "Pid": 42}},
            {**self.old, "Id": OTHER},
        ):
            with self.subTest(changed=changed["Id"], state=changed["State"]["Running"]):
                self.engine.containers = {changed["Id"]: changed}
                with self.assertRaisesRegex(
                    box.BoxError, "not verified stopped|ownership or full ID"
                ):
                    self.run_discard()
        self.assertEqual(self.engine.removals, [])
        self.confirm.assert_not_called()

    def test_other_container_bind_alias_to_home_refuses(self):
        alias = self.root / "alias"
        alias.symlink_to(self.home, target_is_directory=True)
        upper = self.home.parents[2] / "overlay" / OTHER / "diff"
        upper.mkdir(parents=True)
        self.engine.containers[OTHER] = {
            **self.old,
            "Id": OTHER,
            "Name": "synthetic-other",
            "Config": {"Labels": {}},
            "GraphDriver": {"Name": "overlay", "Data": {"UpperDir": str(upper)}},
            "Mounts": [
                {"Type": "bind", "Source": str(alias), "Destination": "/synthetic"}
            ],
        }
        with self.assertRaisesRegex(box.BoxError, "Another container mounts"):
            self.run_discard()
        self.assertEqual(self.engine.removals, [])
        self.confirm.assert_not_called()

    def test_stopped_but_mounted_or_in_use_refuses_before_prompt(self):
        self.engine.mount_report = {OLD: "/synthetic/mount"}
        with self.assertRaisesRegex(box.BoxError, "still mounted"):
            self.run_discard()
        self.engine.mount_report = {}
        self.volume["MountCount"] = 1
        with self.assertRaisesRegex(box.BoxError, "unused private home"):
            self.run_discard()
        self.confirm.assert_not_called()
        self.assertEqual(self.engine.removals, [])

    def test_mountinfo_refuses_bind_alias_to_a_home_subtree(self):
        device, _, toplevel_mount = discard._identity(self.home)
        roots = {
            toplevel_mount: (device, Path("/"), Path("/")),
            toplevel_mount + 100: (
                device,
                self.home / "nested",
                self.root / "elsewhere",
            ),
        }
        with patch.object(discard, "_mounts", return_value=roots):
            with self.assertRaisesRegex(box.BoxError, "bind alias"):
                self.run_discard()
        self.confirm.assert_not_called()
        self.assertEqual(self.engine.removals, [])

    def test_namespace_covering_mount_projects_the_same_location_not_an_alias(self):
        mounts = {
            1: (1, Path("/"), Path("/")),
            2: (1, Path("/graph"), Path("/graph")),
        }
        discard._check_mount_backing(mounts, "/graph/volumes/selected", 2)
        mounts[3] = (1, Path("/graph"), Path("/other"))
        with self.assertRaisesRegex(discard.Refused, "bind alias"):
            discard._check_mount_backing(mounts, "/graph/volumes/selected", 2)

    def test_lifecycle_and_admission_lock_substitution_refuses_before_removal(self):
        lock = self.path.with_name("lock")
        with box.workspace_lock(self.path):
            with self.assertRaisesRegex(box.BoxError, "active oc-box process"):
                self.run_discard()
        self.confirm.assert_not_called()

        def substitute(*_):
            admission = self.path.parent / "control" / "admission.lock"
            admission.rename(admission.with_name("synthetic-original"))
            admission.touch(mode=0o600)
            return True

        self.confirm.side_effect = substitute
        with self.assertRaisesRegex(
            box.BoxError, "scope or result could not be verified"
        ):
            self.run_discard()
        self.assertEqual(self.engine.removals, [])

    def test_lost_ack_or_unverified_absence_does_not_remove_volume(self):
        for problem in ("lost_ack", "unverified_absence"):
            with self.subTest(problem=problem):
                Path(self.old["GraphDriver"]["Data"]["UpperDir"]).mkdir(
                    parents=True, exist_ok=True
                )
                self.engine.containers[OLD] = self.old
                self.engine.removals.clear()
                setattr(self.engine, problem, "container")
                with self.assertRaisesRegex(
                    box.BoxError, "not confirmed|absence was not verified"
                ):
                    self.run_discard()
                self.assertEqual(self.engine.removals, [("container", OLD)])
                self.assertTrue(self.path.is_file())
                self.assertFalse(self.retired.exists())
                self.assertEqual(
                    workspace_control.disposal_observation(self.path), self.control
                )
                setattr(self.engine, problem, None)

    def test_stop_intent_change_at_confirmation_prevents_any_removal(self):
        def changed(*_):
            workspace_control.request_stop(self.path)
            return True

        self.confirm.side_effect = changed
        with self.assertRaisesRegex(box.BoxError, "confirmed disposal plan changed"):
            self.run_discard()
        self.assertEqual(self.engine.removals, [])
        self.assertTrue(workspace_control.disposal_observation(self.path)[1])

    def test_engine_uses_nonforced_fixed_exact_removal(self):
        engine = object.__new__(ENGINE_CLASS)
        with patch.object(
            engine, "call", return_value=subprocess.CompletedProcess([], 0, OLD + "\n")
        ) as run:
            engine.remove("container", OLD)
            run.assert_called_once_with("container", "rm", "--", OLD)
            run.return_value = subprocess.CompletedProcess([], 0, "another-volume\n")
            with self.assertRaisesRegex(discard.Refused, "not confirmed"):
                engine.remove("volume", self.name)
            run.reset_mock()
            run.return_value = subprocess.CompletedProcess([], 0, self.name + "\n")
            engine.remove("volume", self.name, spawn_gate=contextlib.nullcontext)
            run.assert_called_once_with(
                "volume", "rm", "--", self.name, spawn_gate=contextlib.nullcontext
            )

    def test_existing_volume_prefix_neighbor_blocks_even_when_exact_home_exists(self):
        neighbor = self.name + "-backup"
        self.engine.volumes[neighbor] = {**self.volume, "Name": neighbor}
        with self.assertRaisesRegex(box.BoxError, "as a prefix"):
            self.run_discard()
        self.confirm.assert_not_called()
        self.assertEqual(self.engine.removals, [])

    @unittest.skipUnless(sys.version_info >= (3, 11), "TOML requires Python 3.11")
    def test_store_config_snapshot_cannot_be_redirected_by_original_file_edit(self):
        containers, storage = (
            self.root / name for name in ("containers.conf", "storage.conf")
        )
        original = b'[engine]\nstatic_dir = "/synthetic/original"\n'
        containers.write_bytes(original)
        storage.write_bytes(b'[storage]\ndriver = "overlay"\n')
        env, static, fd, settings = discard._engine_config(
            self.stack,
            {
                "CONTAINERS_CONF": str(containers),
                "CONTAINERS_STORAGE_CONF": str(storage),
            },
        )
        containers.write_text('[engine]\nstatic_dir = "/synthetic/other"\n')
        self.assertEqual(static, "/synthetic/original")
        self.assertEqual(settings[0]["static_dir"], "/synthetic/original")
        self.assertEqual(env["CONTAINERS_CONF"], "/proc/self/fd/0")
        self.assertEqual(env["CONTAINERS_STORAGE_CONF"], "/proc/self/fd/0")
        snapshot = Path(f"/proc/self/fd/{fd}")
        self.assertEqual(snapshot.read_bytes(), original + b"\n" + storage.read_bytes())
        with self.assertRaises(OSError):
            snapshot.write_bytes(b"other")

    @unittest.skipUnless(sys.version_info >= (3, 11), "TOML requires Python 3.11")
    def test_native_config_aliases_and_sqlite_dsn_delimiters_are_rejected(self):
        containers, storage = (
            self.root / name for name in ("containers.conf", "storage.conf")
        )
        for native_config, storage_config in (
            ('[engine]\nSTATIC_DIR = "/synthetic/other"\n', "[storage]\n"),
            ('[engine]\nstatic_dir = "/synthetic/?other"\n', "[storage]\n"),
            ("[engine]\n", '[storage]\nGRAPHROOT = "/synthetic/other"\n'),
            ("[engine]\n", '[storage]\ngraphroot = "/synthetic/?other"\n'),
        ):
            with self.subTest(
                native_config=native_config, storage_config=storage_config
            ):
                containers.write_text(native_config)
                storage.write_text(storage_config)
                with self.assertRaisesRegex(
                    discard.Refused, "field spelling|database location"
                ):
                    discard._engine_config(
                        self.stack,
                        {
                            "CONTAINERS_CONF": str(containers),
                            "CONTAINERS_STORAGE_CONF": str(storage),
                        },
                    )

    def test_pinned_database_rejects_replaced_inode(self):
        engine = object.__new__(ENGINE_CLASS)
        database = self.root / "db.sql"
        database.touch(mode=0o600)
        with database.open("rb") as stream:
            engine.database_path = str(database)
            engine.database = (
                stream.fileno(),
                discard._database_stamp(stream.fileno(), os.fstat(stream.fileno())),
            )
            engine.check_database()
            database.rename(self.root / "old-db.sql")
            database.touch(mode=0o600)
            with self.assertRaisesRegex(discard.Refused, "database identity changed"):
                engine.check_database()

    def test_namespace_refuses_shadowed_database_even_with_unchanged_storage(self):
        engine = object.__new__(ENGINE_CLASS)
        database = self.root / "db.sql"
        database.touch(mode=0o600)
        home = discard._identity(self.home)
        with database.open("rb") as stream:
            stamp = discard._database_stamp(stream.fileno(), os.fstat(stream.fileno()))
        engine.database_path = str(database)
        engine.database = (None, stamp)
        boot = (stamp[0], stamp[1] + 10, stamp[2])
        engine.alive = discard.SimpleNamespace(
            path=str(self.root / "alive"), stamp=boot
        )
        mountinfo = Path("/proc/self/mountinfo").read_text()
        with patch.object(engine, "read") as read:
            read.return_value = json.dumps([stamp, boot, home]) + "\n" + mountinfo
            engine.check_namespace(((str(self.home), home),))
            read.return_value = (
                json.dumps([(stamp[0], stamp[1] + 1, stamp[2]), boot, home])
                + "\n"
                + mountinfo
            )
            with self.assertRaisesRegex(discard.Refused, "reviewed database"):
                engine.check_namespace(((str(self.home), home),))

    def test_dispatch_is_separate_from_guarded_start_and_rejects_bypass_options(self):
        base = ["purge", "--workspace", self.ident, "--discard-guarded"]
        with (
            patch.object(discard, "discard", return_value=0) as execute,
            patch.object(box, "check_backend") as backend,
        ):
            self.assertEqual(box.main(base), 0)
            execute.assert_called_once_with(
                box, self.ident, discard_results=False
            )
            execute.reset_mock()
            for arguments in (
                [*base, "--yes"],
                [*base, "--all"],
                [*base, "--delete-sessions"],
                ["purge", "--discard-guarded"],
                [*base, "--status"],
                ["start", "--workspace", self.ident, "--discard-guarded"],
            ):
                with self.subTest(arguments=arguments):
                    with self.assertRaisesRegex(box.BoxError, "typed confirmation"):
                        box.main(arguments)
            execute.assert_not_called()
            backend.assert_not_called()

    def history_binding(self):
        registration, _ = discard.workspace_uninstall.read_discard_registration(
            box.state_root(), self.ident
        )
        reviewed = discard._review_resources(
            box, registration, self.data, self.engine, OLD
        )
        engine = object.__new__(ENGINE_CLASS)
        engine.bound = reviewed.scope
        engine.config_fd = discard._sealed_config(self.stack, b"")
        info = os.fstat(engine.config_fd)
        engine.config_stamp = info.st_dev, info.st_ino
        engine.flags = ("--remote=false", "--root=/synthetic/graph")
        engine.environment = {
            "PATH": "/usr/bin",
            "CONTAINERS_CONF": "/proc/self/fd/0",
            "CONTAINERS_STORAGE_CONF": "/proc/self/fd/0",
        }
        engine.executable = discard.SimpleNamespace(fd=99, path="/usr/bin/podman")
        engine.inspect = self.engine.inspect
        engine.scope = self.engine.scope
        self.stack.enter_context(patch.object(engine, "_check_binding"))
        row = self.engine.containers[OLD]
        self.running_fixture_row()
        row["HostConfig"]["PidMode"] = "private"
        row["Config"].update(
            Entrypoint=[history_recovery.PASSIVE_ENTRYPOINT],
            Cmd=["-c", history_recovery.PASSIVE_COMMAND],
            Env=["PATH=" + history_reader.PATH],
        )
        self.data["opencode_version"] = self.guard.version
        return (
            engine,
            replace(self.guard, ready=True),
            reviewed,
            discard._running_generation(row),
        )

    def test_exact_history_exec_inherits_config_separately_and_never_forwards_values(
        self,
    ):
        engine, guard, reviewed, generation = self.history_binding()
        events = []

        @contextlib.contextmanager
        def admission():
            events.append("admitted")
            yield
            events.append("released")

        def invoke(argv, gate, **opts):
            with gate():
                events.append("spawn")
                self.assertEqual(
                    argv[:10],
                    (
                        "/usr/bin/podman",
                        *engine.flags,
                        "exec",
                        "-i",
                        "--workdir",
                        str(self.project),
                        "--",
                        OLD,
                        "/usr/bin/env",
                    ),
                )
                self.assertEqual(argv[10], "-i")
                self.assertNotIn("--preserve-fd", argv)
                self.assertNotIn("CONTAINERS_CONF=", " ".join(argv))
                self.assertNotIn("synthetic-secret", " ".join(argv))
                self.assertNotIn("sessynthetic", argv)
                self.assertEqual(opts["executable"], "/proc/self/fd/99")
                self.assertEqual(opts["pass_fds"], (99, engine.config_fd))
                self.assertEqual(
                    opts["env"],
                    {
                        "PATH": "/usr/bin",
                        "CONTAINERS_CONF": f"/proc/self/fd/{engine.config_fd}",
                        "CONTAINERS_STORAGE_CONF": f"/proc/self/fd/{engine.config_fd}",
                    },
                )
                payload = json.loads(opts["input"])
                self.assertEqual(
                    payload.pop("guards"),
                    (box.PACKAGE / "history_reader.py").read_text(),
                )
                self.assertEqual(
                    payload,
                    {
                        "directory": str(self.project),
                        "home": self.data["home"],
                        "digest": guard.digest,
                        "version": guard.version,
                        "action": "export",
                        "session": "sessynthetic",
                    },
                )
                self.assertTrue(opts["input"].endswith(b"\n"))
                self.assertEqual(
                    opts["output_limits"],
                    (discard._HISTORY_OUTPUT_BYTES, discard._HISTORY_ERROR_BYTES),
                )
            return subprocess.CompletedProcess(argv, 0, b"[]\n", b"")

        with (
            patch.dict(os.environ, {"PROVIDER_API_KEY": "synthetic-secret"}),
            patch.object(history_recovery, "run_admitted", side_effect=invoke),
        ):
            result = engine.history_read(
                box,
                self.data,
                guard,
                reviewed,
                "export",
                admission=admission,
                generation=generation,
                session="sessynthetic",
            )
        self.assertEqual(
            events, ["admitted", "spawn", "released", "admitted", "released"]
        )
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr), (0, "[]\n", "")
        )
        self.assertFalse(os.get_inheritable(engine.config_fd))
        self.assertEqual(engine.environment["CONTAINERS_CONF"], "/proc/self/fd/0")
        self.assertEqual(self.engine.removals, [])

    def test_guarded_history_refuses_wrong_action_and_detects_changed_source_on_return(
        self,
    ):
        engine, guard, reviewed, generation = self.history_binding()

        def invoke(argv, gate, **opts):
            with gate():
                pass
            self.volume["CreatedAt"] = "2026-02-01T00:00:00Z"
            return subprocess.CompletedProcess(argv, 0, b"[]\n", b"")

        with patch.object(
            history_recovery, "run_admitted", side_effect=invoke
        ) as child:
            with self.assertRaisesRegex(discard.Refused, "not admitted"):
                engine.history_read(
                    box,
                    self.data,
                    guard,
                    reviewed,
                    "auth",
                    admission=contextlib.nullcontext,
                    generation=generation,
                )
            child.assert_not_called()
            with self.assertRaisesRegex(discard.Refused, "private home changed"):
                engine.history_read(
                    box,
                    self.data,
                    guard,
                    reviewed,
                    "sessions",
                    admission=contextlib.nullcontext,
                    generation=generation,
                )
            child.assert_called_once()

    def test_guarded_history_no_native_fallback_on_stop_intent_or_native_refusal(self):
        engine, guard, reviewed, generation = self.history_binding()

        @contextlib.contextmanager
        def stopped():
            raise discard.Refused("Stop intent changed.")
            yield

        def invoke(argv, gate, **opts):
            with gate():
                return subprocess.CompletedProcess(
                    argv,
                    125,
                    b"synthetic stdout not for reporting",
                    (
                        "synthetic config path\n"
                        + opencode_v2_io.MARKER
                        + opencode_v2_io.UNSETTLED
                        + "\n"
                    ).encode(),
                )

        with patch.object(
            history_recovery, "run_admitted", side_effect=invoke
        ) as child:
            with self.assertRaisesRegex(discard.Refused, "Stop intent changed"):
                engine.history_read(
                    box,
                    self.data,
                    guard,
                    reviewed,
                    "sessions",
                    admission=stopped,
                    generation=generation,
                )
            child.assert_called_once()
            result = engine.history_read(
                box,
                self.data,
                guard,
                reviewed,
                "sessions",
                admission=contextlib.nullcontext,
                generation=generation,
            )
            self.assertEqual(child.call_count, 2)
        self.assertEqual(result.returncode, 125)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            result.stderr, opencode_v2_io.MARKER + opencode_v2_io.UNSETTLED
        )
        self.assertEqual(self.engine.removals, [])

    def test_guarded_history_rechecks_stop_intent_and_running_generation_after_spawn(
        self,
    ):
        engine, guard, reviewed, generation = self.history_binding()
        for change in ("stop", "restart", "already-restarted"):
            with self.subTest(change=change):
                admitted = True

                @contextlib.contextmanager
                def admission():
                    if not admitted:
                        raise discard.Refused("Stop intent changed.")
                    yield

                def invoke(argv, gate, **opts):
                    nonlocal admitted
                    with gate():
                        pass
                    if change == "stop":
                        admitted = False
                    elif change == "restart":
                        self.old["State"]["Pid"] += 1
                    return subprocess.CompletedProcess(argv, 0, b"[]\n", b"")

                if change == "already-restarted":
                    self.running_fixture_row(started=RESTARTED)
                with patch.object(history_recovery, "run_admitted", side_effect=invoke):
                    with self.assertRaisesRegex(
                        discard.Refused, "Stop intent changed|source restarted"
                    ):
                        engine.history_read(
                            box,
                            self.data,
                            guard,
                            reviewed,
                            "sessions",
                            admission=admission,
                            generation=generation,
                        )

    def test_plain_guarded_purge_routes_to_the_exact_locked_path(self):
        before = self.path.read_bytes()
        with (
            patch.object(box, "check_backend") as backend,
            patch.object(box.runtime_safeguard, "admit") as admit,
            patch.object(box, "remove_resources") as legacy_remove,
            patch.object(discard, "discard") as explicit,
            patch.object(guarded_purge, "purge", return_value=0) as guarded,
        ):
            self.assertEqual(box.main(["purge", "--workspace", self.ident, "--yes"]), 0)
            self.assertEqual(guarded.call_args.args[:3], (box, self.path, self.data))
            with self.assertRaisesRegex(
                box.BoxError, "requires the exact guarded purge"
            ):
                box.purge(
                    self.path, self.data, box.parser().parse_args(["purge", "--yes"])
                )
            admit.assert_not_called()
            backend.assert_not_called()
            legacy_remove.assert_not_called()
            explicit.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(native_runtime_guard.load(self.path), self.guard)
        self.assertEqual(
            workspace_control.disposal_observation(self.path), self.control
        )
        self.assert_original_evidence()

    def passive_history_fixture(self):
        guard = replace(self.guard, ready=True)
        native_runtime_guard.publish(self.path, self.guard, guard)
        self.data.update(ready=True, opencode_version=guard.version)
        box.atomic_json(self.path, self.data)
        with workspace_control.admission(self.path):
            workspace_control.finish_transition(self.path)
        row = self.old
        row["State"].update(Status="exited", FinishedAt=CREATED)
        row["HostConfig"]["PidMode"] = "private"
        row["Config"].update(
            Entrypoint=[history_recovery.PASSIVE_ENTRYPOINT],
            Cmd=["-c", history_recovery.PASSIVE_COMMAND],
            Env=["PATH=" + history_reader.PATH],
        )
        self.engine.bound = self.engine.binding
        self.engine.read = lambda *argv: "[]"
        host = discard.SimpleNamespace(digest=guard.digest)
        self.stack.enter_context(
            patch.object(
                box.runtime_safeguard,
                "pinned_host",
                return_value=contextlib.nullcontext(host),
            )
        )
        self.stack.enter_context(
            patch.object(
                box.runtime_safeguard, "_host_release", return_value=guard.version
            )
        )
        self.stack.enter_context(patch.object(box, "check_resource_controllers"))
        return guard

    def test_guarded_one_engine_pass_does_not_remove_on_sync_or_stop_failure(self):
        guard = self.passive_history_fixture()
        (self.archived / "fixture.json").unlink()
        for fail in (None, "sync", "stop-ack", "stop-readback", "intent"):
            with self.subTest(fail=fail):
                events = []
                self.old["State"]["StartedAt"] = CREATED
                self.stopped_fixture_row(finished=CREATED)

                def call(*argv, spawn_gate=None):
                    if argv == ("volume", "inspect", "--", self.name):
                        out = json.dumps([self.volume])
                    elif argv == ("start", "--", OLD):
                        with spawn_gate():
                            events.append("start")
                        self.running_fixture_row()
                        out = OLD + "\n"
                    elif argv == ("stop", "--time", "10", "--", OLD):
                        with spawn_gate():
                            events.append("stop")
                        if fail == "stop-ack":
                            return subprocess.CompletedProcess(argv, 1, "")
                        if fail != "stop-readback":
                            self.stopped_fixture_row()
                        out = OLD + "\n"
                    elif argv[0] == "exec":
                        events.append("mount" if "--user" in argv else "digest")
                        out = "" if "--user" in argv else guard.digest + "\n"
                    else:
                        self.fail(f"unexpected synthetic engine args: {argv[:2]}")
                    return subprocess.CompletedProcess(argv, 0, out)

                self.engine.call = call

                def history(
                    box_arg, data, record, reviewed, action, *, admission, generation
                ):
                    self.assertIs(box_arg, box)
                    self.assertEqual(record, guard)
                    self.assertEqual(reviewed.container[0], OLD)
                    self.assertEqual(action, "sessions")
                    self.assertEqual(generation, discard._running_generation(self.old))
                    with admission():
                        events.append("history")
                    if fail == "intent":
                        workspace_control.request_stop(self.path)
                    if fail == "sync":
                        return subprocess.CompletedProcess(
                            (), 1, "", opencode_v2_io.MARKER + opencode_v2_io.UNSETTLED
                        )
                    return whole_inventory([])

                self.engine.history_read = history

                def sync(path, data, *, announce):
                    # The whole history pass does not occupy admission.
                    with workspace_control.disposal_admission(path, timeout=0):
                        pass
                    SYNC_SESSIONS(path, data, announce=announce)

                with patch.object(box, "sync_sessions", side_effect=sync):
                    action = lambda: guarded_purge.sync_and_stop(
                        box, self.path, self.ident, self.engine, lambda: None
                    )
                    if fail == "sync":
                        with self.assertRaises(box.HistoryPending):
                            action()
                    elif fail:
                        with self.assertRaisesRegex(
                            discard.Refused,
                            "stop was not confirmed|not verified stopped|same stopped generation",
                        ):
                            action()
                    else:
                        stopped = action()
                        self.assertIs(stopped.engine, self.engine)
                        self.assertEqual(stopped.plan.container[:2], (OLD, "exited"))
                        self.assertEqual(stopped.generation.started_at, STARTED)
                        self.assertEqual(stopped.plan.volume[0], self.name)
                        self.assertEqual(stopped.history.inventory, ())
                        self.assertEqual(stopped.history.links, ())
                self.assertEqual(
                    events,
                    ["start", "mount", "digest", "history"]
                    + ([] if fail in ("sync", "intent") else ["history"])
                    + ["stop"],
                )
                self.assertEqual(self.engine.removals, [])
                self.assertEqual(native_runtime_guard.load(self.path), guard)
                self.assertTrue(self.archived.is_dir())
                self.assert_original_evidence()
                self.assertIsNone(box._GUARDED_PURGE_HISTORY.get())
                self.assertIsNone(box.runtime_safeguard.current())

    def test_history_refuses_unverified_profile_or_layout_before_native_read(self):
        engine, guard, reviewed, generation = self.history_binding()
        for supported in ("2.4.0", "2.4.1", "2.4.2", "2.4.3", "2.4.5", "2.5.0"):
            with self.subTest(supported=supported):
                discard._require_plain_history_runtime(
                    replace(guard, version=supported)
                )
        foreign = discard.SimpleNamespace(
            container=guard.container,
            volume=guard.volume,
            version=guard.version,
            digest=guard.digest,
            ready=True,
            layout="synthetic-slot",
        )
        with patch.object(history_recovery, "run_admitted") as child:
            for record, reason in (
                (replace(guard, version="1.19.5"), "quiet-source"),
                (replace(guard, version="2.0.0"), "quiet-source"),
                (replace(guard, version="2.3.2"), "quiet-source"),
                (replace(guard, version="2.4.2-rc1"), "quiet-source"),
                (replace(guard, version="2.5.0+local"), "quiet-source"),
                (replace(guard, version="2.4.01"), "quiet-source"),
                (replace(guard, version="3.0.0"), "quiet-source"),
                (foreign, "runtime layout"),
            ):
                with self.subTest(version=record.version, reason=reason):
                    with self.assertRaisesRegex(discard.Refused, reason):
                        engine.history_read(
                            box,
                            {**self.data, "opencode_version": record.version},
                            record,
                            reviewed,
                            "sessions",
                            admission=contextlib.nullcontext,
                            generation=generation,
                        )
            child.assert_not_called()

    def test_guarded_history_pipe_caps_output_while_draining(self):
        echo = [
            sys.executable,
            "-IB",
            "-c",
            "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())",
        ]
        response = history_recovery.run_admitted(
            echo,
            contextlib.nullcontext,
            input=b"x" * 100000,
            timeout=5,
            output_limits=(100000, 32),
        )
        self.assertEqual(response.stdout, b"x" * 100000)
        self.assertEqual(response.stderr, b"")
        for code in (
            "import sys; sys.stdout.buffer.write(b'x'*100000)",
            "import sys; sys.stderr.buffer.write(b'x'*100000)",
        ):
            with self.subTest(stream=code):
                with self.assertRaisesRegex(
                    history_recovery.RecoveryError, "output-limit"
                ):
                    history_recovery.run_admitted(
                        [sys.executable, "-IB", "-c", code],
                        contextlib.nullcontext,
                        input=b"x",
                        timeout=5,
                        output_limits=(32, 32),
                    )

    def plain_purge_fixture(self, *, exports=()):
        guard = self.passive_history_fixture()
        (self.archived / "fixture.json").unlink()
        namespace = hashlib.sha256(self.ident.encode()).hexdigest()[:12]
        archive_id = f"ses_{namespace}_synthetic"
        archive = self.archived / f"{archive_id}.json"
        box.atomic_json(
            archive,
            {
                "info": {"id": archive_id, "directory": str(self.project)},
                "messages": [],
            },
        )
        events = []
        transitions = 0

        def transition_time():
            nonlocal transitions
            transitions += 1
            return f"2026-06-01T00:{transitions // 60:02d}:{transitions % 60:02d}Z"

        def call(*argv, spawn_gate=None):
            if argv == ("volume", "inspect", "--", self.name):
                result = json.dumps([self.volume])
            elif argv == ("start", "--", OLD):
                with spawn_gate():
                    events.append("start")
                self.running_fixture_row(started=transition_time())
                result = OLD + "\n"
            elif argv == ("stop", "--time", "10", "--", OLD):
                with spawn_gate():
                    events.append("stop")
                self.stopped_fixture_row(finished=transition_time())
                result = OLD + "\n"
            elif argv[0] == "exec":
                events.append("mount" if "--user" in argv else "digest")
                result = "" if "--user" in argv else guard.digest + "\n"
            else:
                self.fail(f"unexpected engine request: {argv[:2]}")
            return subprocess.CompletedProcess(argv, 0, result)

        sessions = {entry["info"]["id"]: entry for entry in exports}

        def history(
            box_arg,
            data,
            record,
            reviewed,
            action,
            *,
            admission,
            generation,
            session=None,
        ):
            self.assertIs(box_arg, box)
            self.assertEqual(record, guard)
            self.assertEqual(generation, discard._running_generation(self.old))
            with admission():
                events.append("history" if action == "sessions" else "export")
            if action == "sessions":
                self.assertIsNone(session)
                return whole_inventory(
                    [item["info"] for item in exports],
                    messages={item["info"]["id"]: item["messages"] for item in exports},
                )
            self.assertEqual(action, "export")
            return subprocess.CompletedProcess((), 0, json.dumps(sessions[session]), "")

        self.engine.call, self.engine.history_read = call, history
        self.stack.enter_context(
            patch.object(box, "sync_sessions", wraps=SYNC_SESSIONS)
        )
        self.stack.enter_context(patch.object(box.dependencies, "require"))
        self.stack.enter_context(
            patch.object(
                box, "check_backend", side_effect=AssertionError("ambient backend")
            )
        )
        self.stack.enter_context(
            patch.object(
                box, "remove_resources", side_effect=AssertionError("legacy removal")
            )
        )
        self.stack.enter_context(
            patch.object(
                discard, "discard", side_effect=AssertionError("discard fallback")
            )
        )
        return guard, events, archive

    def run_plain_purge(self, *args):
        return box.main(["purge", "--workspace", self.ident, "--yes", *args])

    def test_guarded_purge_keeps_results_factory_has_not_applied(self):
        guard, events, _ = self.plain_purge_fixture()
        state = save_runs(self.path.parent)
        original, saved = self.path.read_bytes(), state.read_bytes()
        with self.assertRaisesRegex(box.BoxError, f"Nothing was deleted(.|\n)*{READY}"):
            self.run_plain_purge()
        self.assertEqual(events, [])
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(state.read_bytes(), saved)
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assert_original_evidence()
        self.assertEqual(self.run_plain_purge("--discard-factory-results"), 0)
        self.assertEqual(len(self.engine.removals), 2)

    def test_guarded_purge_does_nothing_while_a_coordinator_serves(self):
        _, events, _ = self.plain_purge_fixture()
        save_runs(self.path.parent)

        def state():  # purge's own locks aside
            return sorted(
                p for p in box.state_root().rglob("*") if not p.name.endswith("lock")
            )

        with factory_service._state_directory(self.path, self.ident):
            before = state()
            with self.assertRaisesRegex(box.BoxError, "Nothing was deleted.*coordinator"):
                self.run_plain_purge("--discard-factory-results")
        self.assertEqual(events, [])
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(state(), before)

    def test_guarded_disposal_keeps_results_factory_has_not_applied(self):
        state = save_runs(self.path.parent)
        saved = state.read_bytes()
        with self.assertRaisesRegex(box.BoxError, f"Nothing was deleted(.|\n)*{READY}"):
            self.run_discard()
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(state.read_bytes(), saved)
        self.confirm.assert_not_called()
        arguments = ["purge", "--workspace", self.ident, "--discard-guarded"]
        with patch.object(box, "check_backend"):
            self.assertEqual(box.main([*arguments, "--discard-factory-results"]), 0)
        self.assertTrue(self.engine.removals)

    def test_guarded_disposal_keeps_a_coordinator_off_while_it_removes(self):
        held = []

        def confirm(*_args):
            try:
                with factory_service._state_directory(self.path, self.path.parent.name):
                    held.append(False)
            except FactoryError as error:
                held.append(error.code == "already-serving")
            return True

        self.confirm.side_effect = confirm
        self.run_discard()
        self.assertEqual(held, [True])

    def test_guarded_purge_rechecks_studio_custody_after_confirmation(self):
        guard, events, _ = self.plain_purge_fixture()
        original = self.path.read_bytes()

        def confirm(_message):
            self.path.with_name(guest_fence._SLOT).mkdir(mode=0o700)
            return self.ident[:8]

        with (
            patch("builtins.input", side_effect=confirm),
            patch.object(guarded_purge, "sync_and_stop") as sync,
            self.assertRaisesRegex(
                box.BoxError, "Guarded purge verification did not complete"
            ),
        ):
            box.main(["purge", "--workspace", self.ident])
        sync.assert_not_called()
        self.assertEqual(events, [])
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assert_original_evidence()

    def test_direct_guarded_purge_and_stop_refuse_studio_custody(self):
        guard, events, _ = self.plain_purge_fixture()
        original = self.path.read_bytes()
        stop = workspace_control.disposal_observation(self.path)
        self.path.with_name(guest_fence._SLOT).mkdir(mode=0o700)
        args = box.parser().parse_args(["purge", "--yes"])
        with (
            patch.object(box, "check_backend") as backend,
            patch.object(guarded_purge, "sync_and_stop") as sync,
        ):
            for operation in (
                lambda: guarded_purge.purge(box, self.path, self.data, args),
                lambda: box._stop_v2(self.path, self.data),
            ):
                with self.assertRaisesRegex(box.BoxError, "managed Studio guest fence"):
                    operation()
        backend.assert_not_called()
        sync.assert_not_called()
        self.assertEqual(workspace_control.disposal_observation(self.path), stop)
        self.assertEqual(events, [])
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assert_original_evidence()

    def test_guarded_start_dispatch_orders_stop_publication_without_waiting(self):
        guard, events, _ = self.plain_purge_fixture()
        call = self.engine.call
        token, _ = workspace_control.disposal_observation(self.path)

        def race(*argv, spawn_gate=None):
            if argv != ("start", "--", OLD):
                return call(*argv, spawn_gate=spawn_gate)
            with spawn_gate():
                # The production transport creates the process in this window.
                with (
                    self.assertRaises(workspace_control.ControlError),
                    workspace_control.retirement_gate(self.path, timeout=0),
                ):
                    self.fail("Stop publication gate was not held during dispatch")
                events.append("start")
            # The acknowledgement has not arrived, but stop can publish now.
            workspace_control.request_stop(self.path)
            self.running_fixture_row()
            return subprocess.CompletedProcess(argv, 0, OLD + "\n")

        with (
            patch.object(self.engine, "call", side_effect=race),
            patch.object(guarded_purge, "_dispose_verified") as dispose,
            self.assertRaisesRegex(box.BoxError, "same stopped generation"),
        ):
            self.run_plain_purge()
        dispose.assert_not_called()
        self.assertEqual(events, ["start", "stop"])
        self.assertEqual(self.engine.removals, [])
        self.assertNotEqual(workspace_control.disposal_observation(self.path)[0], token)
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assert_original_evidence()

    def test_stop_published_immediately_before_start_gate_prevents_dispatch(self):
        guard, events, _ = self.plain_purge_fixture()
        call = self.engine.call
        token, _ = workspace_control.disposal_observation(self.path)

        def publish(*argv, spawn_gate=None):
            if argv == ("start", "--", OLD):
                workspace_control.request_stop(self.path)
            return call(*argv, spawn_gate=spawn_gate)

        with (
            patch.object(self.engine, "call", side_effect=publish),
            patch.object(guarded_purge, "_dispose_verified") as dispose,
            self.assertRaisesRegex(
                box.BoxError, "Stop intent changed before.*dispatch"
            ) as refused,
        ):
            self.run_plain_purge()
        self.assertTrue(refused.exception.nothing_removed)
        dispose.assert_not_called()
        self.assertEqual(events, [])
        self.assertEqual(self.engine.removals, [])
        after, uncertain = workspace_control.disposal_observation(self.path)
        self.assertNotEqual(after, token)
        self.assertTrue(uncertain)
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assert_original_evidence()

    def test_ctrl_c_during_guarded_purge_start_leaves_no_fence(self):
        guard, events, _ = self.plain_purge_fixture()
        call, shielded = self.engine.call, []

        def interrupted(*argv, spawn_gate=None):
            result = call(*argv, spawn_gate=spawn_gate)
            if argv == ("start", "--", OLD):
                shielded.append(box._UNINTERRUPTIBLE.get())
                signal.raise_signal(signal.SIGINT)
            return result

        with (
            patch.object(self.engine, "call", side_effect=interrupted),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.checked_history()
        self.assertEqual(shielded, [True])
        # The interrupted pass stops what it started and keeps everything.
        self.assertEqual((events[0], events[-1]), ("start", "stop"))
        self.assertNotIn("history", events)
        self.assertEqual(self.engine.removals, [])
        workspace_control.require_certain(self.path)
        self.assertEqual(native_runtime_guard.load(self.path), guard)

    def test_failed_or_unverified_start_never_stops_a_running_same_id(self):
        guard, events, _ = self.plain_purge_fixture()
        call = self.engine.call
        baseline = deepcopy(self.old["State"])

        for case in ("before-dispatch", "no-ack", "no-generation"):
            with self.subTest(case=case):
                self.old["State"] = deepcopy(baseline)
                events.clear()
                with workspace_control.admission(self.path):
                    workspace_control.finish_transition(self.path)

                def fail(*argv, spawn_gate=None):
                    if argv != ("start", "--", OLD):
                        return call(*argv, spawn_gate=spawn_gate)
                    if case == "before-dispatch":
                        with spawn_gate():
                            self.running_fixture_row(started=RESTARTED)
                            raise OSError("synthetic process creation failure")
                    with spawn_gate():
                        events.append("start")
                    if case == "no-ack":
                        self.running_fixture_row()
                        return subprocess.CompletedProcess(argv, 1, "")
                    # The exact ID ack alone does not establish a generation.
                    self.running_fixture_row(started=baseline["StartedAt"])
                    return subprocess.CompletedProcess(argv, 0, OLD + "\n")

                with (
                    patch.object(self.engine, "call", side_effect=fail),
                    patch.object(guarded_purge, "_dispose_verified") as dispose,
                    self.assertRaises(box.BoxError),
                ):
                    self.run_plain_purge()
                dispose.assert_not_called()
                self.assertEqual(events, [] if case == "before-dispatch" else ["start"])
                self.assertEqual(self.engine.removals, [])
                self.assertTrue(self.old["State"]["Running"])
                self.assertTrue(workspace_control.disposal_observation(self.path)[1])
                self.assertEqual(native_runtime_guard.load(self.path), guard)
                self.assert_original_evidence()

    def test_same_id_restart_after_last_archive_read_cannot_supply_removal_proof(self):
        guard, events, archive = self.plain_purge_fixture()
        finish = guarded_purge._History.finish
        call = self.engine.call
        baseline = deepcopy(self.old["State"])

        for case in ("before-stop", "at-stop-spawn", "at-stop-readback"):
            with self.subTest(case=case):
                self.old["State"] = deepcopy(baseline)
                events.clear()

                def replace_after_read(history):
                    proof = finish(history)
                    if case == "before-stop":
                        self.running_fixture_row(started=RESTARTED)
                    return proof

                def replace_during_stop(*argv, spawn_gate=None):
                    if argv != ("stop", "--time", "10", "--", OLD):
                        return call(*argv, spawn_gate=spawn_gate)
                    if case == "at-stop-spawn":
                        self.running_fixture_row(started=RESTARTED, pid=44)
                    result = call(*argv, spawn_gate=spawn_gate)
                    if case == "at-stop-readback":
                        self.running_fixture_row(started=RESTARTED)
                        self.stopped_fixture_row(finished=RESTARTED)
                    return result

                with (
                    patch.object(guarded_purge._History, "finish", replace_after_read),
                    patch.object(self.engine, "call", side_effect=replace_during_stop),
                    patch.object(guarded_purge, "_dispose_verified") as dispose,
                    self.assertRaisesRegex(
                        box.BoxError, "shutdown generation|stopped generation"
                    ),
                ):
                    self.run_plain_purge()
                dispose.assert_not_called()
                self.assertEqual(
                    events,
                    ["start", "mount", "digest", "history", "history"]
                    + (["stop"] if case == "at-stop-readback" else []),
                )
                self.assertEqual(self.engine.removals, [])
                self.assertEqual(self.old["State"]["StartedAt"], RESTARTED)
                self.assertEqual(native_runtime_guard.load(self.path), guard)
                self.assertTrue(archive.is_file())
                self.assert_original_evidence()

    def test_running_generation_change_during_start_verification_keeps_uncertainty(
        self,
    ):
        guard, events, _ = self.plain_purge_fixture()
        call = self.engine.call

        def restart(*argv, spawn_gate=None):
            if argv == ("volume", "inspect", "--", self.name) and events == ["start"]:
                # The start acknowledgement and initial running inspection
                # succeeded, but the complete runtime review is not yet done.
                self.running_fixture_row(started=RESTARTED)
            return call(*argv, spawn_gate=spawn_gate)

        with (
            patch.object(self.engine, "call", side_effect=restart),
            patch.object(guarded_purge, "_dispose_verified") as dispose,
            self.assertRaisesRegex(box.BoxError, "shutdown generation"),
        ):
            self.run_plain_purge()
        dispose.assert_not_called()
        self.assertEqual(events, ["start"])
        self.assertEqual(self.engine.removals, [])
        self.assertTrue(self.old["State"]["Running"])
        self.assertTrue(workspace_control.disposal_observation(self.path)[1])
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assert_original_evidence()

    def test_restart_after_stop_readback_refuses_at_container_removal_spawn(self):
        guard, events, archive = self.plain_purge_fixture()
        remove = self.engine.remove

        def restart(kind, target, **kwargs):
            self.assertEqual((kind, target), ("container", OLD))
            self.running_fixture_row(started=RESTARTED)
            self.stopped_fixture_row(finished=RESTARTED)
            return remove(kind, target, **kwargs)

        with (
            patch.object(self.engine, "remove", side_effect=restart),
            self.assertRaisesRegex(
                box.BoxError, "exact stopped guarded purge container changed"
            ),
        ):
            self.run_plain_purge()
        self.assertEqual(
            events, ["start", "mount", "digest", "history", "history", "stop"]
        )
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assertTrue(archive.is_file())
        self.assert_original_evidence()

    @staticmethod
    def native_purge_messages():
        return [
            {
                "id": "msg_parent",
                "type": "user",
                "text": "synthetic",
                "time": {"created": 1},
            },
            {
                "id": "msg_tool",
                "type": "assistant",
                "time": {"created": 1, "completed": 2},
                "content": [
                    {
                        "id": "synthetic-call",
                        "type": "tool",
                        "name": "synthetic",
                        "state": {
                            "status": "completed",
                            "input": {"options": [{"enabled": True}]},
                            "content": [{"type": "text", "text": "synthetic result"}],
                        },
                    }
                ],
            },
        ]

    def native_purge_fixture(self, *, deletions=None):
        project = str(self.project)
        controller = self.path.parent / "controller"
        controller.mkdir(mode=0o700, exist_ok=True)
        exports = (
            {
                "info": {
                    "id": "ses_parent",
                    "location": {"directory": project},
                    "time": {
                        "created": 1,
                        "updated": 2,
                        "archived": 3,
                        "idle": 2,
                        "busy": 3,
                        "viewed": 4,
                    },
                    "outcome": "succeeded",
                    "tokens": {"input": 1, "output": 0},
                    "metadata": {
                        "fixture": [True, 1, {"nested": "synthetic metadata"}]
                    },
                },
                "messages": self.native_purge_messages(),
            },
            {
                "info": {
                    "id": "ses_child",
                    "parentID": "ses_parent",
                    "location": {"directory": project},
                    "time": {"created": 1, "updated": 4},
                },
                "messages": [],
            },
        )
        self.plain_purge_fixture(exports=exports)
        imports, readbacks, native = [], [], {}

        def host_run(args, **options):
            operation, target = args[-2:]
            self.assertEqual(options["cwd"], controller)
            if operation == "import":
                value = json.loads(Path(target).read_bytes())
                archive = value["info"]["id"]
                value["info"]["location"] = {"directory": str(controller)}
                times = value["info"]["time"]
                times["updated"] = 99
                if "idle" in times:
                    times.update(busy=times["idle"], viewed=times["idle"])
                native[archive] = value
                imports.append(archive)
                return subprocess.CompletedProcess(args, 0, "")
            if deletions is not None and operation == "delete":
                del native[target]
                deletions.append(target)
                return subprocess.CompletedProcess(args, 0, "")
            if deletions is not None and operation == "get":
                return subprocess.CompletedProcess(
                    args, 0, json.dumps({"data": [], "cursor": {"next": None}})
                )
            self.assertEqual(operation, "export")
            readbacks.append(target)
            return subprocess.CompletedProcess(args, 0, json.dumps(native.get(target)))

        self.stack.enter_context(patch.object(box, "run", side_effect=host_run))
        self.stack.enter_context(
            patch.object(box, "host_command", side_effect=lambda _, *args: args)
        )
        self.stack.enter_context(
            patch.object(history_reader, "assert_host_safe", return_value={})
        )
        return (imports, readbacks, native)

    def checked_history(self):
        return guarded_purge.sync_and_stop(
            box, self.path, self.ident, self.engine, lambda: None
        ).history

    def changed_source_projection(self):
        original = self.engine.history_read
        prior = self.native_purge_messages()
        added = {
            "id": "msg_later",
            "type": "user",
            "text": "later synthetic source",
            "time": {"created": 2},
        }

        def changed(box_arg, data, record, reviewed, action, **opts):
            result = original(box_arg, data, record, reviewed, action, **opts)
            if action == "export" and opts.get("session") == "ses_parent":
                value = json.loads(result.stdout)
                value["messages"].append(added)
                return subprocess.CompletedProcess((), 0, json.dumps(value), "")
            if action == "sessions":
                value = json.loads(result.stdout)
                for item in value["sessions"]:
                    if item["id"] == "ses_parent":
                        item["transcriptDigest"] = (
                            opencode_v2_io._purge_transcript_signature(
                                "ses_parent", prior + [added]
                            )
                        )
                return subprocess.CompletedProcess((), 0, json.dumps(value), "")
            return result

        return patch.object(self.engine, "history_read", side_effect=changed)

    @staticmethod
    def change_native_host_type(value, field):
        if field == "tool-input":
            tool = value["messages"][1]["content"][0]
            tool["state"]["input"]["options"][0]["enabled"] = 1
        elif field == "metadata":
            value["info"]["metadata"]["fixture"][0] = 1
        elif field == "tokens":
            value["info"]["tokens"]["input"] = True
        elif field == "time":
            value["info"]["time"]["created"] = True
        else:
            raise AssertionError(field)

    def test_exact_purge_preserves_both_prior_copies_when_native_host_types_diverge(
        self,
    ):
        deletions = []
        imports, readbacks, native = self.native_purge_fixture(deletions=deletions)
        history = self.checked_history()
        original = list(imports)
        root = original[0]
        original_host = deepcopy(native[root])
        paths = [self.archived / (link.archive + ".json") for link in history.links]
        files = {path: (path.stat().st_ino, path.read_bytes()) for path in paths}
        state = box.session_file(self.path).read_bytes()
        for replacing in (False, True):
            for field in ("tool-input", "metadata", "tokens", "time"):
                with self.subTest(replacing=replacing, field=field):
                    current = deepcopy(original_host)
                    self.change_native_host_type(current, field)
                    retained = json.dumps(current)
                    self.assertNotEqual(retained, json.dumps(original_host))
                    native[root] = current
                    readbacks.clear()
                    refusal = (
                        "No archive replacement was authorized"
                        if replacing
                        else "verification did not complete"
                    )
                    with (
                        self.changed_source_projection()
                        if replacing
                        else contextlib.nullcontext(),
                        patch.object(guarded_purge, "_dispose_verified") as dispose,
                        self.assertRaisesRegex(box.BoxError, refusal),
                    ):
                        self.run_plain_purge()
                    dispose.assert_not_called()
                    self.assertEqual(readbacks, [root])
                    self.assertEqual(json.dumps(native[root]), retained)
                    self.assertEqual(imports, original)
                    self.assertEqual(deletions, [])
                    self.assertEqual(self.engine.removals, [])
                    self.assertFalse(self.retired.exists())
                    self.assertEqual(box.session_file(self.path).read_bytes(), state)
                    for path, prior in files.items():
                        self.assertEqual((path.stat().st_ino, path.read_bytes()), prior)
                    self.assert_original_evidence()

    def test_exact_purge_rechecks_typed_prior_projection_before_native_delete(self):
        deletions = []
        imports, readbacks, native = self.native_purge_fixture(deletions=deletions)
        self.checked_history()
        original = list(imports)
        root = original[0]
        run = box.run
        readbacks.clear()

        def change_on_second_check(args, **options):
            if args[-2:] == ("export", root) and readbacks == [root]:
                self.change_native_host_type(native[root], "tool-input")
            return run(args, **options)

        prior_state = box.session_file(self.path).read_bytes()
        with (
            self.changed_source_projection(),
            patch.object(box, "run", side_effect=change_on_second_check),
            self.assertRaisesRegex(
                box.BoxError, "No archive replacement was authorized"
            ),
        ):
            self.run_plain_purge()
        self.assertEqual(readbacks, [root, root])
        self.assertEqual(imports, original)
        self.assertEqual(deletions, [])
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(box.session_file(self.path).read_bytes(), prior_state)
        self.assert_original_evidence()

    def test_exact_purge_refuses_typed_mismatch_in_final_native_readback(self):
        imports, readbacks, native = self.native_purge_fixture()
        root = box.archive_id(self.ident + "-v2", "ses_parent", "ses")
        run = box.run

        def change_after_import(args, **options):
            if args[-2:] == ("export", root):
                self.assertEqual(imports, [root])
                self.change_native_host_type(native[root], "tool-input")
            return run(args, **options)

        with (
            patch.object(box, "run", side_effect=change_after_import),
            self.assertRaisesRegex(box.BoxError, "verification did not complete"),
        ):
            self.run_plain_purge()
        self.assertEqual(readbacks, [root])
        self.assertEqual(self.engine.removals, [])
        self.assertNotIn("ses_parent", box.session_state(self.path).get("synced", {}))
        self.assertTrue((self.archived / (root + ".json")).is_file())
        self.assert_original_evidence()

    def test_exact_purge_never_replaces_a_diverged_or_moved_host_archive(self):
        deletions = []
        imports, _, native = self.native_purge_fixture(deletions=deletions)
        self.checked_history()
        original = deepcopy(native[imports[0]])
        previous = self.archived / (imports[0] + ".json")
        proof = (previous.stat().st_ino, previous.read_bytes())
        for change in ("host-only-turn", "moved"):
            with self.subTest(change=change):
                current = deepcopy(original)
                if change == "host-only-turn":
                    current["messages"].append(
                        {
                            "id": "msg_host_only",
                            "type": "user",
                            "text": "private fixture",
                        }
                    )
                else:
                    current["info"]["location"]["directory"] = "/synthetic/moved"
                native[imports[0]] = current
                with (
                    self.changed_source_projection(),
                    self.assertRaisesRegex(
                        box.BoxError, "No archive replacement was authorized"
                    ),
                ):
                    self.run_plain_purge()
                self.assertEqual(native[imports[0]], current)
                self.assertEqual((previous.stat().st_ino, previous.read_bytes()), proof)
                self.assertEqual(deletions, [])
                self.assertEqual(len(imports), 2)
                self.assertEqual(self.engine.removals, [])
                self.assert_original_evidence()

    def test_exact_purge_can_replace_an_unchanged_verified_host_projection(self):
        deletions = []
        imports, readbacks, native = self.native_purge_fixture(deletions=deletions)
        self.checked_history()
        original = list(imports)
        with self.changed_source_projection():
            self.assertEqual(self.run_plain_purge(), 0)
        self.assertEqual(deletions, original[:1])
        self.assertEqual(imports, original + original[:1])
        self.assertEqual(readbacks, original + original[:1] * 3 + original[1:])
        self.assertEqual(
            native[original[0]]["messages"][-1]["text"], "later synthetic source"
        )
        self.assertEqual(
            self.engine.removals, [("container", OLD), ("volume", self.name)]
        )

    def test_exact_plain_purge_proves_new_and_unchanged_root_and_child_archives(self):
        imports, readbacks, native = self.native_purge_fixture()
        history = self.checked_history()
        routes = {
            sid: box.archive_id(self.ident + "-v2", sid, "ses")
            for sid in ("ses_parent", "ses_child")
        }
        self.assertEqual(history.inventory, tuple(routes))
        self.assertEqual({link.source: link.archive for link in history.links}, routes)
        self.assertEqual(imports, list(routes.values()))
        self.assertEqual(readbacks, imports)
        checkpoints = {}
        for link in history.links:
            path = self.archived / (link.archive + ".json")
            checkpoints[path.name] = (path.stat().st_ino, path.read_bytes())
            self.assertEqual(link.digest, hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(self.run_plain_purge(), 0)
        self.assertEqual(imports, list(routes.values()))
        self.assertEqual(readbacks, list(routes.values()) * 2)
        for name, old in checkpoints.items():
            path = self.retired / "history" / name
            self.assertEqual((path.stat().st_ino, path.read_bytes()), old)
        root_archive = self.retired / "history" / (routes["ses_parent"] + ".json")
        archived = json.loads(root_archive.read_bytes())
        host = native[routes["ses_parent"]]
        self.assertEqual(archived["info"]["location"], {"directory": str(self.project)})
        self.assertEqual(
            host["info"]["location"],
            {"directory": str(self.path.parent / "controller")},
        )
        self.assertEqual(
            host["info"]["time"],
            {
                "created": 1,
                "updated": 99,
                "archived": 3,
                "idle": 2,
                "busy": 2,
                "viewed": 2,
            },
        )
        for value in (archived, host):
            fixture = value["info"]["metadata"]["fixture"]
            self.assertIs(fixture[0], True)
            self.assertIs(type(fixture[1]), int)
            self.assertEqual(fixture[1:], [1, {"nested": "synthetic metadata"}])
            tool = value["messages"][1]["content"][0]
            self.assertIs(tool["state"]["input"]["options"][0]["enabled"], True)

    def test_exact_purge_binds_metadata_and_transcript_across_reads_at_fixed_times(
        self,
    ):
        imports, _, _ = self.native_purge_fixture()
        original = self.engine.history_read
        for field, phase in (
            ("metadata", "export"),
            ("transcript", "export"),
            ("metadata", "final-list"),
            ("transcript", "final-list"),
        ):
            with self.subTest(field=field, phase=phase):
                reads = 0
                before = len(imports)

                def change(*args, **kwargs):
                    nonlocal reads
                    result = original(*args, **kwargs)
                    action = args[4]
                    if action == "sessions":
                        reads += 1
                    if (
                        phase == "export"
                        and action == "export"
                        and kwargs["session"] == "ses_parent"
                    ):
                        exported = json.loads(result.stdout)
                        # Same session identity and updated time.
                        if field == "metadata":
                            exported["info"]["metadata"]["fixture"][0] = 1
                        else:
                            exported["messages"][0]["text"] = "changed synthetic input"
                        return subprocess.CompletedProcess(
                            (), 0, json.dumps(exported), ""
                        )
                    if phase == "final-list" and action == "sessions" and reads == 2:
                        value = json.loads(result.stdout)
                        row = value["sessions"][0]
                        if field == "metadata":
                            row["metadataDigest"] = (
                                opencode_v2_io._purge_metadata_signature({})[0]
                            )
                        else:
                            row["transcriptDigest"] = (
                                opencode_v2_io._purge_transcript_signature(
                                    row["id"], []
                                )
                            )
                        return subprocess.CompletedProcess((), 0, json.dumps(value), "")
                    return result

                with patch.object(self.engine, "history_read", side_effect=change):
                    with self.assertRaisesRegex(
                        box.BoxError, field + " changed during verification"
                    ):
                        self.run_plain_purge()
                self.assertEqual(self.engine.removals, [])
                if phase == "export":
                    self.assertEqual(len(imports), before)
                self.assert_original_evidence()

    def test_exact_plain_purge_refuses_unchanged_archive_without_current_host_proof(
        self,
    ):
        imports, readbacks, native = self.native_purge_fixture()
        self.checked_history()
        del native[imports[0]]
        with self.assertRaises(box.BoxError):
            self.run_plain_purge()
        self.assertEqual(len(imports), 2)
        self.assertEqual(readbacks, imports + imports[:1])
        self.assertEqual(self.engine.removals, [])
        self.assert_original_evidence()

    def test_exact_plain_purge_refuses_unbound_or_substituted_recovery_archive(self):
        self.native_purge_fixture()
        sync_and_stop = guarded_purge.sync_and_stop
        for change in (
            "missing",
            "new-bytes",
            "same-bytes-new-inode",
            "unmatched",
            "no-proof",
        ):
            with self.subTest(change=change):

                def changed(*args):
                    proof = sync_and_stop(*args)
                    link = proof.history.links[0]
                    archive = self.archived / (link.archive + ".json")
                    if change == "missing":
                        archive.unlink()
                    elif change == "new-bytes":
                        value = json.loads(archive.read_bytes())
                        value["info"]["title"] = "substitute"
                        box.atomic_json(archive, value)
                    elif change == "same-bytes-new-inode":
                        box.atomic_json(archive, json.loads(archive.read_bytes()))
                    elif change == "unmatched":
                        return replace(proof, history=replace(proof.history, links=()))
                    else:
                        return replace(proof, history=None)
                    return proof

                with patch.object(guarded_purge, "sync_and_stop", side_effect=changed):
                    with self.assertRaisesRegex(
                        box.BoxError, "archive|verified native history"
                    ):
                        self.run_plain_purge()
                self.assertEqual(self.engine.removals, [])
                self.assertFalse(self.retired.exists())
                self.assert_original_evidence()

    def test_exact_plain_purge_refuses_directory_only_or_changed_inventory(self):
        _, _, archive = self.plain_purge_fixture()
        for change in ("directory-only", "changed"):
            with self.subTest(change=change):
                tail = {
                    "id": "ses_later",
                    "location": {"directory": str(self.project)},
                    "time": {"updated": 9},
                }
                replies = (
                    [subprocess.CompletedProcess((), 0, "[]\n", "")]
                    if change == "directory-only"
                    else [whole_inventory([]), whole_inventory([tail])]
                )
                with patch.object(self.engine, "history_read", side_effect=replies):
                    with self.assertRaisesRegex(box.BoxError, "inventory"):
                        self.run_plain_purge()
                self.assertEqual(self.engine.removals, [])
                self.assertTrue(archive.is_file())
                self.assert_original_evidence()

    def test_exact_plain_purge_refuses_namespaced_archive_collisions_before_export(
        self,
    ):
        project = str(self.project)
        exports = tuple(
            {
                "info": {
                    "id": source,
                    "location": {"directory": project},
                    "time": {"updated": 1},
                },
                "messages": [],
            }
            for source in ("ses_collision", "sesOther_collision")
        )
        _, events, _ = self.plain_purge_fixture(exports=exports)
        with self.assertRaisesRegex(box.BoxError, "unique recovery archive"):
            self.run_plain_purge()
        self.assertNotIn("export", events)
        self.assertEqual(self.engine.removals, [])

    def test_exact_plain_purge_requires_durable_archive_file_before_removal(self):
        self.native_purge_fixture()
        archive = self.archived / (
            box.archive_id(self.ident + "-v2", "ses_parent", "ses") + ".json"
        )
        fsync = os.fsync

        def fail_archive_sync(fd):
            if os.readlink(f"/proc/self/fd/{fd}") == str(archive):
                raise OSError("synthetic archive sync failure")
            return fsync(fd)

        with patch.object(
            guarded_purge.os, "fsync", side_effect=fail_archive_sync
        ) as sync:
            with self.assertRaises(box.BoxError):
                self.run_plain_purge()
        self.assertTrue(sync.called)
        self.assertTrue(archive.is_file())
        self.assertEqual(self.engine.removals, [])
        self.assert_original_evidence()

    def test_exact_plain_purge_rechecks_archives_at_remove_process_admission(self):
        self.native_purge_fixture()
        archive = self.archived / (
            box.archive_id(self.ident + "-v2", "ses_parent", "ses") + ".json"
        )
        remove = self.engine.remove

        def substitute(kind, target, **kwargs):
            box.atomic_json(archive, json.loads(archive.read_bytes()))
            return remove(kind, target, **kwargs)

        with patch.object(self.engine, "remove", side_effect=substitute):
            with self.assertRaisesRegex(box.BoxError, "recovery archives changed"):
                self.run_plain_purge()
        self.assertEqual(self.engine.removals, [])
        self.assert_original_evidence()

    def test_exact_plain_purge_syncs_stops_verifies_both_absences_and_retires(self):
        guard, events, archive = self.plain_purge_fixture()
        raw, manifest = archive.read_bytes(), self.path.read_bytes()
        intent = workspace_control.disposal_observation(self.path)
        remove = self.engine.remove

        def ordered(kind, target, **kwargs):
            events.append(kind)
            self.assertTrue(self.path.is_file())
            self.assertTrue((self.project / box.MARKER).is_file())
            if kind == "volume":
                self.assertNotIn(OLD, self.engine.containers)
                self.assertFalse(
                    Path(self.old["GraphDriver"]["Data"]["UpperDir"]).exists()
                )
            return remove(kind, target, **kwargs)

        with patch.object(self.engine, "remove", side_effect=ordered):
            self.assertEqual(self.run_plain_purge(), 0)
        self.assertEqual(
            events,
            [
                "start",
                "mount",
                "digest",
                "history",
                "history",
                "stop",
                "container",
                "volume",
            ],
        )
        self.assertEqual(
            self.engine.removals, [("container", OLD), ("volume", self.name)]
        )
        self.assertEqual(self.engine.containers, {})
        self.assertEqual(self.engine.volumes, {})
        self.assertFalse(self.path.parent.exists())
        self.assertFalse((self.project / box.MARKER).exists())
        self.assertEqual(self.source.read_text(), "synthetic original user data")
        retired_path = self.retired / "workspace.json"
        self.assertEqual(retired_path.read_bytes(), manifest)
        self.assertEqual(native_runtime_guard.load(retired_path), guard)
        self.assertEqual(workspace_control.disposal_observation(retired_path), intent)
        self.assertEqual((self.retired / "history" / archive.name).read_bytes(), raw)
        host_copy = json.loads(raw)
        host_copy["info"]["directory"] = str(self.path.parent / "controller")
        self.assertTrue(box.restore_archive_directory(host_copy, self.project))

    def test_exact_plain_purge_refuses_changed_binding_before_removal(self):
        guard, events, archive = self.plain_purge_fixture()
        plan = guarded_purge.sync_and_stop

        def changed(*args):
            result = plan(*args)
            self.old["Mounts"][0]["RW"] = False
            return result

        with patch.object(guarded_purge, "sync_and_stop", side_effect=changed):
            with self.assertRaisesRegex(
                box.BoxError, "exact stopped guarded purge container changed"
            ):
                self.run_plain_purge()
        self.assertEqual(
            events, ["start", "mount", "digest", "history", "history", "stop"]
        )
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assertTrue(archive.is_file())
        self.assertFalse(self.retired.exists())
        self.assert_original_evidence()

    def test_exact_plain_purge_keeps_active_evidence_on_partial_or_unverified_removal(
        self,
    ):
        guard, _, archive = self.plain_purge_fixture()
        manifest, raw = self.path.read_bytes(), archive.read_bytes()
        remove = self.engine.remove
        baseline = deepcopy(self.old["State"])
        for case, expected_commands in (
            ("no-container-readback", [("container", OLD)]),
            ("new-consumer", [("container", OLD)]),
            ("stop-intent", [("container", OLD)]),
            ("volume-lost-ack", [("container", OLD), ("volume", self.name)]),
        ):
            with self.subTest(case=case):
                self.old["State"] = deepcopy(baseline)
                Path(self.old["GraphDriver"]["Data"]["UpperDir"]).mkdir(
                    parents=True, exist_ok=True
                )
                self.home.mkdir(parents=True, exist_ok=True)
                self.engine.containers = {OLD: self.old}
                self.engine.volumes = {self.name: self.volume}
                self.engine.removals.clear()
                self.engine.unverified_absence = (
                    "container" if case == "no-container-readback" else None
                )
                self.engine.lost_ack = "volume" if case == "volume-lost-ack" else None

                def changed(kind, target, **kwargs):
                    remove(kind, target, **kwargs)
                    if kind == "container" and case == "stop-intent":
                        workspace_control.request_stop(self.path)
                    elif kind == "container" and case == "new-consumer":
                        upper = self.home.parents[2] / "overlay" / OTHER / "diff"
                        upper.mkdir(parents=True)
                        self.engine.containers[OTHER] = {
                            **self.old,
                            "Id": OTHER,
                            "Name": "synthetic-consumer",
                            "Config": {"Labels": {}},
                            "GraphDriver": {
                                "Name": "overlay",
                                "Data": {"UpperDir": str(upper)},
                            },
                            "Mounts": [
                                {
                                    "Type": "volume",
                                    "Name": self.name,
                                    "Source": str(self.home),
                                    "Destination": "/synthetic/home",
                                }
                            ],
                        }

                with patch.object(self.engine, "remove", side_effect=changed):
                    with self.assertRaisesRegex(
                        box.BoxError, "No further removal was attempted"
                    ) as uncertain:
                        self.run_plain_purge()
                self.assertFalse(uncertain.exception.nothing_removed)
                self.assertEqual(self.engine.removals, expected_commands)
                self.assertEqual(self.path.read_bytes(), manifest)
                self.assertEqual(native_runtime_guard.load(self.path), guard)
                self.assertEqual(archive.read_bytes(), raw)
                self.assertFalse(self.retired.exists())
                self.assert_original_evidence()

    def test_exact_plain_purge_does_not_replace_existing_retired_evidence(self):
        guard, events, archive = self.plain_purge_fixture()
        self.retired.mkdir(parents=True, mode=0o700)
        old = self.retired / "fixture"
        old.write_bytes(b"previous recovery evidence")
        with self.assertRaisesRegex(box.BoxError, "Retired evidence .* already exists"):
            self.run_plain_purge()
        self.assertEqual(events, [])
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(old.read_bytes(), b"previous recovery evidence")
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assertTrue(archive.is_file())
        self.assert_original_evidence()

    def test_exact_plain_purge_keeps_active_registry_if_retirement_ack_is_lost(self):
        guard, _, archive = self.plain_purge_fixture()
        manifest, raw = self.path.read_bytes(), archive.read_bytes()
        retirement = guarded_purge.stale_cleanup.backups
        activate = retirement.activate_project
        renames = []

        def lose_first_ack(source, target, **kwargs):
            activate(source, target, **kwargs)
            renames.append((source, target))
            if len(renames) == 1:
                raise OSError("synthetic retirement acknowledgement failure")

        with patch.object(retirement, "activate_project", side_effect=lose_first_ack):
            with self.assertRaisesRegex(
                box.BoxError, "metadata retirement was not confirmed"
            ) as uncertain:
                self.run_plain_purge()
        self.assertFalse(uncertain.exception.nothing_removed)
        self.assertEqual(
            self.engine.removals, [("container", OLD), ("volume", self.name)]
        )
        self.assertEqual(
            renames,
            [(self.path.parent, self.retired), (self.retired, self.path.parent)],
        )
        self.assertFalse(self.retired.exists())
        self.assertEqual(self.path.read_bytes(), manifest)
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assertEqual(archive.read_bytes(), raw)
        self.assert_original_evidence()

    def test_marker_failure_after_verified_retirement_keeps_retired_evidence(self):
        guard, _, archive = self.plain_purge_fixture()
        raw = archive.read_bytes()
        real_marker = guarded_purge._project_marker

        @contextlib.contextmanager
        def marker(*args):
            with real_marker(*args) as (verify, _):

                def refused():
                    self.assertFalse(self.path.exists())
                    self.assertTrue(self.retired.is_dir())
                    raise OSError("synthetic marker refusal")

                yield verify, refused

        with (
            patch.object(guarded_purge, "_project_marker", side_effect=marker),
            self.assertRaisesRegex(
                box.BoxError, "removal of the old project marker was not confirmed"
            ) as uncertain,
        ):
            self.run_plain_purge()
        self.assertFalse(uncertain.exception.nothing_removed)
        self.assertEqual(
            self.engine.removals, [("container", OLD), ("volume", self.name)]
        )
        self.assertEqual(
            native_runtime_guard.load(self.retired / "workspace.json"), guard
        )
        self.assertEqual((self.retired / "history" / archive.name).read_bytes(), raw)
        self.assert_original_evidence()

    def test_plain_purge_recognizes_explicit_legacy_layout_but_not_slots(self):
        slotted_record = make_dataclass(
            "FixtureRecord",
            ("container", "volume", "version", "digest", "ready", "layout"),
        )
        with (
            patch.object(native_runtime_guard, "Record", slotted_record),
            patch.object(
                native_runtime_guard, "LEGACY_LAYOUT", "npm-global", create=True
            ),
        ):
            legacy = slotted_record(
                OLD, self.name, "2.4.1", "d" * 64, True, "npm-global"
            )
            discard._require_plain_history_runtime(legacy)
            with self.assertRaisesRegex(
                discard.Refused, "does not support this runtime layout"
            ):
                discard._require_plain_history_runtime(
                    replace(legacy, layout="digest-slot")
                )

    def test_exact_plain_purge_never_removes_on_unverified_archive_provenance(self):
        guard, events, archive = self.plain_purge_fixture()
        invalid = json.loads(archive.read_bytes())
        invalid["info"]["directory"] = "/synthetic/unrelated-project"
        box.atomic_json(archive, invalid)
        with self.assertRaisesRegex(box.BoxError, "unexpected provenance"):
            self.run_plain_purge()
        self.assertEqual(
            events, ["start", "mount", "digest", "history", "history", "stop"]
        )
        self.assertEqual(self.engine.removals, [])
        self.assertEqual(native_runtime_guard.load(self.path), guard)
        self.assertEqual(json.loads(archive.read_bytes()), invalid)
        self.assertFalse(self.retired.exists())
        self.assert_original_evidence()

    def test_guarded_discard_disposes_slot_workspace_in_strict_order(self):
        ident = self.data["id"]
        slot_name = "oc-box-slots-" + ident
        slot_dir = self.home.parent.parent / slot_name
        slot_data = slot_dir / "_data"
        slot_data.mkdir(parents=True, mode=0o700)
        slot_vol = {
            "Name": slot_name,
            "Driver": "local",
            "Scope": "local",
            "Anonymous": False,
            "Options": {},
            "CreatedAt": CREATED,
            "Mountpoint": str(slot_data),
            "MountCount": 0,
            "Labels": {
                "io.oc-box.workspace": ident,
                "io.oc-box.role": "runtime-slots",
            },
        }
        self.data["slot_volume"] = slot_name
        box.atomic_json(self.path, self.data)
        self.old["Mounts"].append(
            {
                "Type": "volume",
                "Name": slot_name,
                "Source": str(slot_data),
                "Destination": "/opt/oc-box/runtime/.oc-box-native-slots",
                "RW": False,
            }
        )
        self.engine.volumes[slot_name] = slot_vol
        self.path.with_name("native-runtime-guard.json").unlink()
        slot_pending = native_runtime_guard.Record(
            OLD,
            self.name,
            "2.4.1",
            "d" * 64,
            False,
            native_runtime_guard.SLOT_LAYOUT,
            slot_name,
        )
        slot_ready = replace(slot_pending, ready=True)
        native_runtime_guard.publish(self.path, None, slot_pending)
        native_runtime_guard.publish(self.path, slot_pending, slot_ready)

        # Plain purge still refuses digest-slot!
        with self.assertRaisesRegex(
            discard.Refused, "does not support this runtime layout"
        ):
            discard._require_plain_history_runtime(slot_ready)

        # Guarded discard disposes strictly container -> home_volume -> slot_volume.
        with (
            patch.object(discard, "Engine", return_value=self.engine),
            patch.object(
                discard.uninstall_tty, "confirm_review", return_value=True
            ) as confirm,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(discard.discard(box, ident), 0)
        self.assertIn(f"Remove runtime slots: {slot_name}", confirm.call_args.args[0])
        self.assertEqual(
            self.engine.removals,
            [("container", OLD), ("volume", self.name), ("volume", slot_name)],
        )
        self.assertFalse(slot_dir.exists())
        self.assertEqual(native_runtime_guard.load(self.path), slot_ready)

    def test_old_container_and_slot_volume_enforce_mounts_type_and_schema1_two_mount_invariant(
        self,
    ):
        ident = self.data["id"]
        slot_name = "oc-box-slots-" + ident
        slot_dir = self.home.parent.parent / slot_name
        slot_data = slot_dir / "_data"
        slot_data.mkdir(parents=True, mode=0o700)
        slot_mount = {
            "Type": "volume",
            "Name": slot_name,
            "Source": str(slot_data),
            "Destination": "/opt/oc-box/runtime/.oc-box-native-slots",
            "RW": False,
        }
        slot_vol = {
            "Name": slot_name,
            "Driver": "local",
            "Scope": "local",
            "Anonymous": False,
            "Options": {},
            "CreatedAt": CREATED,
            "Mountpoint": str(slot_data),
            "MountCount": 0,
            "Labels": {
                "io.oc-box.workspace": ident,
                "io.oc-box.role": "runtime-slots",
            },
        }

        # 1. Malformed or null Mounts raises Refused, never TypeError/AttributeError.
        for bad_mounts in (None, "not-a-list", 42, [None, None]):
            row = deepcopy(self.old)
            row["Mounts"] = bad_mounts
            with self.assertRaises(discard.Refused, msg=repr(bad_mounts)):
                discard._old_container(self.data, OLD, [row])

        # 2. Schema-1 workspace (no slot_volume, expected_slot_name=None) must strictly
        # require 2 mounts in _old_container and refuse any slot volume in _slot_volume!
        row_with_slot = deepcopy(self.old)
        row_with_slot["Mounts"].append(dict(slot_mount))
        with self.assertRaises(discard.Refused):
            discard._old_container(self.data, OLD, [row_with_slot])

        scope = self.engine.scope()
        for stale_flag in (False, True):
            for sel in (None, self.old, row_with_slot):
                with self.assertRaises(discard.Refused):
                    discard._slot_volume(
                        self.data,
                        scope,
                        slot_vol,
                        sel,
                        None,
                        stale=stale_flag,
                        expected_slot_name=None,
                    )

        # Full discard on schema-1 guard refuses unexpected slot volume without removals.
        self.engine.volumes[slot_name] = slot_vol
        with self.assertRaises(box.BoxError):
            self.run_discard()
        self.assertEqual(self.engine.removals, [])

        # 3. With explicit expected_slot_name == slot_name, 3rd mount and slot volume pass.
        matched = discard._old_container(
            self.data, OLD, [row_with_slot], expected_slot_name=slot_name
        )
        self.assertEqual(matched["Id"], OLD)
        binding = discard._slot_volume(
            self.data,
            scope,
            slot_vol,
            row_with_slot,
            None,
            expected_slot_name=slot_name,
        )
        self.assertEqual(binding[0], slot_name)


class PodmanReleaseFenceTests(unittest.TestCase):
    def setUp(self):
        self.engine = object.__new__(discard.Engine)
        self.engine.environment = {}
        self.engine.executable = discard.SimpleNamespace(recheck=lambda: None)
        self.engine._check_preexec = lambda: None

    def verify(self, raw, code=0):
        with (
            patch.object(
                discard.workspace_podman, "_capture_pinned", return_value=(code, raw)
            ),
            patch.object(discard, "_sealed_config", return_value=0),
        ):
            self.engine._verify_version(None)

    @contextlib.contextmanager
    def entering(self, runtime_mode=0o41700, missing=False):
        self.engine.path = "/usr/bin/env"
        self.engine.environment = {"XDG_RUNTIME_DIR": "/run/user/synthetic"}
        executable = discard.SimpleNamespace(
            stamp=(0, 0, 0, 0, 0o100755), recheck=lambda: None
        )

        @contextlib.contextmanager
        def runtime_directory(*_, **__):
            if missing:
                raise FileNotFoundError
            yield 0, discard.SimpleNamespace(st_uid=os.geteuid(), st_mode=runtime_mode)

        with (
            patch.object(discard.workspace_podman, "_path_fd", runtime_directory),
            patch.object(discard.workspace_podman, "_pin", return_value=executable),
            patch.object(
                discard.workspace_podman, "_read_pin", return_value=b"\x7fELF"
            ),
            patch.object(
                discard.workspace_podman,
                "_capture_pinned",
                return_value=(0, b"podman version 5.7.0\n"),
            ),
            patch.object(discard, "_sealed_config", return_value=0),
            patch.object(discard, "_engine_config", side_effect=AssertionError),
        ):
            yield

    def test_the_refusal_names_only_a_plain_installed_release(self):
        for raw, code, named in (
            (b"podman version 5.7.0\n", 0, True),
            (b"podman version 5.7.0-private\n", 0, False),
            (b"podman version 5.7.0\n", 1, False),
        ):
            with (
                self.subTest(raw=raw, code=code),
                patch.object(
                    discard.workspace_podman,
                    "_capture_pinned",
                    return_value=(code, raw),
                ),
                patch.object(discard, "_sealed_config", return_value=0),
                self.assertRaises(discard.Refused) as caught,
            ):
                self.engine._verify_version(None)
            message = str(caught.exception)
            self.assertEqual("This computer has Podman 5.7.0." in message, named)
            self.assertNotIn("private", message)

    def test_another_release_is_named_before_its_store_is_read(self):
        with self.entering(), self.assertRaisesRegex(discard.Refused, "Podman 6.2"):
            self.engine.__enter__()

    def test_the_runtime_directory_is_checked_before_podman_runs(self):
        for changes, refusal in (
            ({"runtime_mode": 0o40755}, "not initialized privately"),
            ({"missing": True}, "Run 'podman info'"),
        ):
            with (
                self.subTest(changes=changes),
                self.entering(**changes),
                patch.object(
                    discard.workspace_podman,
                    "_capture_pinned",
                    side_effect=AssertionError,
                ),
                self.assertRaisesRegex(discard.Refused, refusal),
            ):
                self.engine.__enter__()

    def scope(self, reported):
        info = {
            "host": {
                "serviceIsRemote": False,
                "security": {"rootless": True},
                "databaseBackend": "sqlite",
            },
            "store": {
                "graphDriverName": "overlay",
                "transientStore": False,
                "graphOptions": {},
                "graphRoot": "/synthetic/storage",
                "runRoot": "/synthetic/run",
                "volumePath": "/synthetic/storage/volumes",
            },
            "version": {"Version": reported},
        }
        with (
            patch.object(self.engine, "read", return_value=json.dumps(info)),
            patch.object(discard, "_identity", return_value=(1, 2, 3)),
        ):
            return self.engine.scope()

    def test_each_audited_release_is_admitted(self):
        for release in ("6.2.0", "6.2.1"):
            with self.subTest(release=release):
                self.verify(f"podman version {release}\n".encode("ascii"))
                self.assertEqual(self.scope(release)[0][0], "/synthetic/storage")

    def test_unaudited_executable_output_refuses(self):
        for raw, code in (
            (b"podman version 6.1.4\n", 0),
            (b"podman version 6.2.2\n", 0),
            (b"podman version 6.3.0\n", 0),
            (b"podman version 6.2.1-dev\n", 0),
            (b"podman version 6.2.1", 0),
            (b"podman version 6.2.1\nextra\n", 0),
            (b"podman version 6.2.1\n", 1),
        ):
            with self.subTest(raw=raw, code=code):
                with self.assertRaisesRegex(discard.Refused, "executable"):
                    self.verify(raw, code)

    def test_store_report_must_match_the_verified_release(self):
        self.verify(b"podman version 6.2.1\n")
        for reported in ("6.2.0", "6.2.2", "6.2.1-dev", None):
            with self.subTest(reported=reported):
                with self.assertRaisesRegex(discard.Refused, "profile"):
                    self.scope(reported)
