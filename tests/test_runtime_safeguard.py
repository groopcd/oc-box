import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import shutil
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import guarded_discard
from oc_box import native_preflight, native_runtime_guard, native_tabs
from oc_box import oc_box as box
from oc_box import runtime_safeguard as guard
from oc_box import uninstall_tty, workspace_control, workspace_service
from slow_engine import slow_engine


OLD = "2.3.2"
NEW = "2.4.0"
CONTAINER = "1" * 64
DIGEST = "2" * 64
VOLUME = "oc-box-home-" + "3" * 32


class RuntimeSafeguardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        environment = patch.dict(
            os.environ,
            {
                "OC_BOX_STATE_HOME": str(self.root / "state"),
                "XDG_CONFIG_HOME": str(self.root / "config"),
                "OC_BOX_CONTAINER": "0",
            },
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.path = self.root / "workspaces" / ("3" * 32) / "workspace.json"
        self.path.parent.mkdir(mode=0o700, parents=True)
        self.project = self.root / "synthetic-project"
        self.project.mkdir()
        self.data = {
            "id": "3" * 32,
            "version": 2,
            "ready": True,
            "project": str(self.project),
            "container": "oc-box-existing",
            "home_volume": VOLUME,
            "home": "/home/synthetic",
            "opencode_version": OLD,
            "distro": "fedora",
        }
        box.atomic_json(self.path, self.data)
        self.record = native_runtime_guard.Record(CONTAINER, VOLUME, OLD, DIGEST, True)
        self.binary = guard.HostBinary(10, (), DIGEST)

    def args(self, command="start", **values):
        return argparse.Namespace(
            **{"command": command, "runtime_guard": False, **values}
        )

    @contextlib.contextmanager
    def synthetic_admission(self, version=NEW, *, mock_inspect=True):
        with (
            patch.object(guard, "_inspect", return_value=(CONTAINER, ("fixed-mounts",)))
            if mock_inspect
            else contextlib.nullcontext(),
            patch.object(
                guard, "pinned_host", return_value=contextlib.nullcontext(self.binary)
            ),
            patch.object(guard, "_host_release", return_value=version),
            patch.object(
                guard.HostBinary, "command", return_value="/pinned/native/opencode"
            ),
            patch.object(guard, "_probe_digest", return_value="4" * 64),
            patch.object(guard, "purge_blocker", return_value=""),
        ):
            yield

    def seed(self, *, ready=True):
        pending = replace(self.record, ready=False)
        native_runtime_guard.publish(self.path, None, pending)
        if ready:
            native_runtime_guard.publish(self.path, pending, self.record)
            return self.record
        return pending

    def test_studio_review_keeps_the_exact_engine_after_retirement(self):
        data = {**self.data, "opencode_version": "2.4.1"}
        migration = guard.entrypoint_migration
        token = workspace_control.capture(self.path)
        env = {"PATH": "/usr/bin"}
        roots = []
        for name in ("graph", "run", "volumes"):
            path = self.root / name
            path.mkdir()
            info = path.stat()
            roots.append((path, info.st_dev, info.st_ino))
        prefix = ("/proc/123/fd/7", "--remote=false")
        engine = guard.ReviewedEngine(tuple(env.items()), lambda: prefix, tuple(roots))
        expected = [
            *prefix,
            f"--root={roots[0][0]}",
            f"--runroot={roots[1][0]}",
            f"--volumepath={roots[2][0]}",
        ]
        attempt = migration.Conversion(
            box,
            self.path,
            data,
            token,
            deadline=123,
            graceful=migration.GracefulInit("/pinned/init", None, None, None, engine),
        )
        review = migration.GracefulReview(
            data["id"], data["project"], CONTAINER, attempt, "", (), token
        )
        order = []
        calls = []
        running = False

        def unlock():
            order.append("validated credentials")

        def convert(*args, **kwargs):
            # The graceful path completes retirement before yielding to the
            # ordinary guard; the marker can no longer select local Podman.
            self.assertEqual(order, ["validated credentials"])
            self.assertEqual(args, (box, self.path, data, token, CONTAINER))
            self.assertIs(kwargs["review"], review)
            self.assertIs(kwargs["graceful"], attempt.graceful)
            self.assertEqual(kwargs["deadline"], attempt.deadline)
            order.append("shared converter")

        def invoke(command, **options):
            nonlocal running
            self.assertEqual(command[: len(expected)], expected)
            self.assertEqual(options["cwd"], "/")
            args = command[len(expected) :]
            calls.append(tuple(args[:2]))
            payload = None
            if args[:2] == ["container", "inspect"]:
                payload = [
                    {
                        "Id": CONTAINER,
                        "State": {
                            "Running": running,
                            "Status": "running" if running else "exited",
                            "Pid": 42 if running else 0,
                        },
                        "Mounts": [{}, {}],
                        "Config": {"Labels": {box.LABEL: data["id"]}},
                    }
                ]
            elif args[:2] == ["volume", "inspect"]:
                payload = [
                    {
                        "Name": VOLUME,
                        "Mountpoint": "/fixture/home",
                        "Driver": "local",
                        "Labels": {box.LABEL: data["id"]},
                    }
                ]
            elif args[0] == "start":
                running = True
            elif args[0] == "stop":
                running = False
            elif args[:2] == ["exec", "-i"]:
                self.assertEqual(options["env"], {**env, "OPENCODE_PASSWORD": "fake"})
            if args[:2] != ["exec", "-i"]:
                self.assertEqual(options["env"], env)
            if payload is not None:
                options["stdout"].write(json.dumps(payload).encode())
            return subprocess.CompletedProcess(command, 0)

        def admitted(command, gate, **options):
            with gate():
                return invoke(command, **options)

        def tab_probe(box, data, *, connection, engine_env):
            self.assertIsNone(guard.current())
            self.assertIs(guard.reviewed_engine(), engine)
            command = workspace_service.client_command(
                box, data, connection, ["python3", "-c", "pass"], engine_env=engine_env
            )
            box.run(command, capture=True, private=True)
            return native_tabs.Snapshot("missing")

        with (
            self.synthetic_admission(version="2.4.1", mock_inspect=False),
            patch.object(guard, "_candidate_digest", return_value=DIGEST),
            patch.object(migration, "engine_environment") as rediscover,
            patch.object(migration, "accept_graceful", return_value=token) as accept,
            patch.object(migration, "consent") as old_prompt,
            patch.object(migration, "convert", side_effect=convert),
            patch.object(box, "find_workspace", return_value=(self.path, data)),
            patch.object(box.workspace_identity, "same_project", return_value=True),
            patch.object(
                guard.history_recovery,
                "passive_workspace_mounts",
                return_value=("project", "workdir", "/fixture/home", "home"),
            ),
            patch.object(box, "check_resource_controllers"),
            patch.object(subprocess, "run", side_effect=invoke),
            patch.object(guard.history_recovery, "run_admitted", side_effect=admitted),
            patch.object(native_tabs, "AUTO_RESUME_RELEASES", {"2.4.1"}),
            patch.object(native_tabs, "inspect", side_effect=tab_probe),
            patch.object(workspace_service, "tab_inventory", return_value=[]),
            patch.object(
                workspace_service,
                "socket_path",
                return_value=self.root / "control.sock",
            ),
        ):
            with guard.admit(
                box,
                self.path,
                data,
                self.args(),
                None,
                prepare_replacement=unlock,
                engine_env=env,
                studio_review=review,
            ) as admission:
                self.assertEqual(admission.record.container, CONTAINER)
                self.assertEqual(admission.engine_env, env)
                self.assertNotIn(migration.RETIRE, data)
                admission.begin(box, data)
                admission.start(box, data)
                admission.ready(box, data)
                admission.launching = False
                owner = workspace_service.Owner(box, self.path, data)
                owner._engine_env = env
                owner._reviewed_engine = admission.owning_engine
                owner.connection = {
                    "_runtime_container": CONTAINER,
                    "_runtime_digest": DIGEST,
                    "password": "fake",
                }
                with ThreadPoolExecutor(max_workers=1) as worker:
                    worker.submit(owner.default_session).result(timeout=2)
                box.stop_container(data)
                old_graph = roots[0][0]
                old_graph.rename(old_graph.with_name("former-graph"))
                old_graph.mkdir()
                with self.assertRaisesRegex(
                    box.BoxError, "executable or store changed"
                ):
                    box.podman("container", "inspect", CONTAINER)
            accept.assert_called_once_with(review)
            old_prompt.assert_not_called()
            rediscover.assert_not_called()
        self.assertEqual(order, ["validated credentials", "shared converter"])
        self.assertIn(("volume", "inspect"), calls)
        self.assertIn(("start", CONTAINER), calls)
        self.assertIn(("exec", "--workdir"), calls)
        self.assertIn(("exec", "-i"), calls)
        self.assertEqual(calls[-1], ("stop", "--time"))
        self.assertIsNone(guard.reviewed_engine())

    def test_supervised_approval_failure_never_uses_the_ordinary_check_or_unlocks(self):
        migration = guard.entrypoint_migration
        data = {**self.data, "opencode_version": "2.4.1"}
        token = workspace_control.capture(self.path)
        engine = guard.ReviewedEngine((), lambda: (), ())
        deadline = time.monotonic() + 10
        graceful = migration.GracefulInit(
            "/pinned/init", None, lambda current, **_: current, None, engine
        )
        attempt = migration.Conversion(
            box, self.path, data, token, graceful=graceful, deadline=deadline
        )
        review = migration.GracefulReview(
            data["id"], data["project"], CONTAINER, attempt, "", (), token
        )

        def accept(review):
            self.assertIs(review._attempt, attempt)
            attempt._accepted_stop = token
            return token

        with (
            self.synthetic_admission(version="2.4.1"),
            patch.object(guard, "studio_supervised", return_value=True),
            patch.object(migration, "accept_graceful", side_effect=accept),
            patch.object(
                native_preflight,
                "_check_studio_approval",
                side_effect=native_preflight.Refusal("studio-stage-admission"),
            ) as supervised,
            patch.object(guard, "_candidate_digest") as ordinary,
            patch.object(migration, "convert") as convert,
            patch.object(box, "launch_credentials") as credentials,
            self.assertRaisesRegex(box.BoxError, "studio-stage-admission"),
            guard.admit(
                box,
                self.path,
                data,
                self.args(),
                None,
                prepare_replacement=credentials,
                studio_review=review,
                engine_env={},
            ),
        ):
            self.fail("admitted a refused supervised preflight")
        self.assertIs(supervised.call_args.kwargs["review"], review)
        self.assertIs(supervised.call_args.kwargs["engine"], engine)
        self.assertEqual(
            supervised.call_args.kwargs["deadline_ns"],
            int(deadline * native_preflight.studio_approval.SECOND),
        )
        ordinary.assert_not_called()
        credentials.assert_not_called()
        convert.assert_not_called()

    def test_resource_refusals_identify_the_specific_fix_before_engine_access(self):
        cases = (
            (
                {"restore_incomplete": True, "ready": False},
                {},
                "restore.*fresh destination",
            ),
            ({"ready": False}, {}, "completed setup.*status --table"),
            ({"distro": "alpine"}, {}, "do not support Alpine"),
            (
                {"podman_args": ["--group-add=keep-groups"]},
                {},
                "saved custom Podman options",
            ),
            ({}, {"clear_devices": True}, "Retry without --device or --clear-devices"),
            (
                {},
                {"podman_arg": ["--group-add=keep-groups"]},
                "Retry without --podman-arg",
            ),
            ({}, {"import_session": "ses_test"}, "Retry without --import-session"),
            ({"devices": ["some.cdi/device=node"]}, {}, "saved plain accelerator"),
        )
        for data, flags, expected in cases:
            with (
                self.subTest(data=data, flags=flags),
                patch.object(guard, "_inspect") as inspect,
            ):
                with self.assertRaisesRegex(box.BoxError, expected):
                    with guard.admit(
                        box, self.path, {**self.data, **data}, self.args(**flags), None
                    ):
                        self.fail("unsupported setup entered admission")
                inspect.assert_not_called()

    def test_guard_is_not_switched_on_where_the_workspace_could_not_be_purged(self):
        reason = "Guarded disposal requires a verified Podman 6.2.0 executable."
        with (
            self.synthetic_admission(version=OLD),
            patch.object(guard, "purge_blocker", return_value=reason),
        ):
            with self.assertRaisesRegex(box.BoxError, "not switched on.*" + reason):
                with guard.admit(box, self.path, self.data, self.args(), None):
                    self.fail("a workspace was enrolled with no way to remove it")
            self.assertIsNone(guard.load(box, self.path))

    def test_an_enrolled_workspace_keeps_starting_where_it_could_not_be_purged(self):
        record = self.seed()
        with (
            self.synthetic_admission(version=OLD),
            patch.object(guard, "purge_blocker", side_effect=AssertionError),
        ):
            with guard.admit(box, self.path, self.data, self.args(), record):
                pass

    def test_only_an_optional_enrollment_is_refused_for_want_of_a_way_out(self):
        migration = guard.entrypoint_migration
        with patch.object(guard, "purge_blocker", return_value="Synthetic reason."):
            for data, converting in (
                ({}, True),
                ({migration.RETIRE: {}}, False),
                ({migration.RECEIPT: {}}, False),
            ):
                output = io.StringIO()
                with (
                    self.subTest(data=data, converting=converting),
                    contextlib.redirect_stderr(output),
                ):
                    guard._require_removable(box, data, converting)
                    self.assertRegex(output.getvalue(), "cannot purge.*Synthetic")
            with self.assertRaisesRegex(box.BoxError, "not switched on.*Synthetic"):
                guard._require_removable(box, {}, False)

    def test_purge_blocker_names_why_the_store_cannot_be_opened(self):
        refused = guarded_discard.Refused("Guarded disposal requires another Podman.")
        for failure, expected in (
            (refused, str(refused)),
            (OSError("private path"), guard._REMOVAL_ENGINE_ERROR),
        ):
            with (
                self.subTest(failure=type(failure).__name__),
                patch.object(guarded_discard, "Engine", side_effect=failure),
            ):
                self.assertEqual(guard.purge_blocker(box), expected)
        with patch.object(
            guarded_discard, "Engine", return_value=contextlib.nullcontext()
        ):
            self.assertEqual(guard.purge_blocker(box), "")

    def test_saved_device_nodes_use_pinned_admission_without_option_changes(self):
        data = {**self.data, "devices": ["/dev/accel/accel0", "/dev/dri/renderD128"]}
        box.atomic_json(self.path, data)
        engine = {
            "PATH": "/usr/bin",
            "CONTAINERS_STORAGE_CONF": "/synthetic/storage.conf",
        }
        with (
            self.synthetic_admission(version=OLD),
            patch.object(
                guard.entrypoint_migration, "engine_environment", return_value=engine
            ),
        ):
            with guard.admit(
                box, self.path, data, self.args(), self.record
            ) as admission:
                self.assertIs(admission.engine_env, engine)
                guard._inspect.assert_called_once_with(
                    box, self.path, data, running=False, engine_env=engine
                )
        self.assertEqual(box.read_json(self.path)["devices"], data["devices"])

    def test_guarded_stopped_inspection_checks_current_resources_not_boot_metadata(
        self,
    ):
        project = str(self.project)
        home_source = str(self.root / "volume")
        migration = guard.entrypoint_migration
        data = {
            **self.data,
            migration.RECEIPT: {
                "id": CONTAINER,
                "bootstrap": False,
                "volume": [1, 2],
            },
        }
        recovery = guard.history_recovery
        info = {
            "Id": CONTAINER,
            "State": {"Status": "exited", "Running": False, "Paused": False, "Pid": 0},
            "Mounts": [
                {"Type": "bind", "Source": project, "Destination": project},
                {
                    "Type": "volume",
                    "Name": VOLUME,
                    "Source": home_source,
                    "Destination": data["home"],
                },
            ],
            "Config": {
                "Labels": {box.LABEL: data["id"]},
                "Entrypoint": [recovery.PASSIVE_ENTRYPOINT],
                "Cmd": ["-c", recovery.PASSIVE_COMMAND],
                "Env": ["PATH=" + recovery.history_reader.PATH],
                "CreateCommand": ["--volume", f"{VOLUME}:{data['home']}:rw,nocopy"],
            },
            "HostConfig": {"PidMode": "private"},
        }
        volume = {
            "Name": VOLUME,
            "Mountpoint": home_source,
            "Driver": "local",
            "Labels": {box.LABEL: data["id"]},
        }
        with (
            patch.object(box, "validate_project", return_value=self.project),
            patch.object(box, "find_workspace", return_value=(self.path, data)),
            patch.object(guard.workspace_identity, "same_project", return_value=True),
            patch.object(box, "inspect_owned", return_value=info),
            patch.object(box, "podman") as podman,
            patch.object(migration, "volume_stamp", return_value=[1, 2]) as stamp,
        ):
            podman.return_value.stdout = json.dumps([volume])
            self.assertEqual(
                guard._inspect(box, self.path, data, running=False),
                (CONTAINER, (project, project, home_source, data["home"])),
            )
            # An old receipt has no persistent filesystem baseline. Do not
            # silently rebind it on the strength of the inode alone.
            stamp.return_value = [17, 2]
            with self.assertRaisesRegex(box.BoxError, "conversion-home-identity"):
                guard._inspect(box, self.path, data, running=False)
            stable = {
                "method": "linux-file-handle-v1",
                "fsid": "1234",
                "handle": {"type": 1, "bytes": "00010203"},
            }
            data[migration.HOME_IDENTITY] = stable
            with patch.object(
                guard.workspace_identity, "snapshot", return_value=([17, 2], stable)
            ) as snapshot:
                self.assertEqual(
                    guard._inspect(box, self.path, data, running=False)[0], CONTAINER
                )
                snapshot.return_value = ([17, 2], {**stable, "fsid": "4321"})
                with self.assertRaisesRegex(box.BoxError, "conversion-home-identity"):
                    guard._inspect(box, self.path, data, running=False)
            info["State"]["Status"] = "initialized"
            podman.reset_mock()
            with self.assertRaisesRegex(box.BoxError, "container-state"):
                guard._inspect(box, self.path, data, running=False)
            podman.assert_not_called()

    def test_explicit_private_home_repair_preserves_floor_and_rechecks_after_review(
        self,
    ):
        baseline = self.seed()
        migration = guard.entrypoint_migration
        data = {
            **self.data,
            "container": "oc-box-" + self.data["id"],
            migration.RECEIPT: {
                "id": CONTAINER,
                "bootstrap": False,
                "volume": [1, 2],
            },
        }
        box.atomic_json(self.path, data)
        workspace_control.capture(self.path)
        stable = {
            "method": "linux-file-handle-v1",
            "fsid": "a1b2",
            "handle": {"type": 1, "bytes": "00010203"},
        }
        identity = ([17, 2], stable)
        current = identity

        def inspect(_box, path, selected, *, running, engine_env, home_review):
            self.assertEqual((path, selected, running), (self.path, data, False))
            home_review.append(current)
            return CONTAINER, (
                data["project"],
                data["project"],
                str(self.root / "volume"),
                data["home"],
            )

        def changed(*_):
            nonlocal current
            current = ([19, 2], stable)
            return True

        with (
            patch.object(migration, "require_local_engine"),
            patch.object(guard, "_inspect", side_effect=inspect),
            patch.object(
                box,
                "podman",
                return_value=subprocess.CompletedProcess([], 0, CONTAINER + "\n"),
            ) as podman,
            patch.object(uninstall_tty, "confirm_review") as confirm,
        ):
            confirm.return_value = False
            with self.assertRaisesRegex(box.BoxError, "not confirmed"):
                guard.repair_private_home(box, self.path, data)
            self.assertEqual(box.read_json(self.path), data)
            confirm.side_effect = changed
            with self.assertRaisesRegex(box.BoxError, "changed"):
                guard.repair_private_home(box, self.path, data)
            self.assertEqual(box.read_json(self.path), data)

            current = identity
            confirm.side_effect = None
            confirm.return_value = True
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(guard.repair_private_home(box, self.path, data), 0)
            self.assertEqual(confirm.call_args.args[1], "REPAIR HOME " + data["id"])
            self.assertTrue(
                all(
                    call.args[:2] == ("--remote=false", "ps")
                    for call in podman.call_args_list
                )
            )
        repaired = box.read_json(self.path)
        self.assertEqual(repaired.pop(migration.HOME_IDENTITY), stable)
        self.assertEqual(repaired[migration.RECEIPT]["volume"], [17, 2])
        repaired[migration.RECEIPT]["volume"] = [1, 2]
        self.assertEqual(repaired, data)
        self.assertEqual(guard.load(box, self.path), baseline)

    def test_retirement_requires_successful_start_and_mount_access(self):
        marker = guard.entrypoint_migration.RETIRE
        for failure in (
            "start",
            "inconsistent",
            "mount",
            "device-access",
            "optional-device-access",
            "missing-device-target",
            None,
        ):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as name:
                path = Path(name) / "workspace.json"
                data = {**self.data, marker: {"synthetic": True}}
                if failure in (
                    "device-access",
                    "optional-device-access",
                    "missing-device-target",
                ):
                    data["devices"] = ["/dev/accel/accel0"]
                if failure in ("optional-device-access", "missing-device-target"):
                    del data[marker]
                box.atomic_json(path, data)
                token = workspace_control.capture(path)
                env = {
                    "PATH": "/usr/bin",
                    "CONTAINERS_STORAGE_CONF": "/synthetic/storage.conf",
                }
                state = {
                    "Status": "running",
                    "Running": True,
                    "Paused": False,
                    "Restarting": False,
                    "Pid": 0 if failure == "inconsistent" else 123,
                }
                scope = guard.Admission(
                    path,
                    self.binary,
                    None,
                    self.record,
                    (CONTAINER, ()),
                    token,
                    transition=True,
                    engine_env=env,
                )
                calls = []

                def start(*args, **kwargs):
                    self.assertEqual(args, ("--remote=false", "start", CONTAINER))
                    self.assertIs(kwargs["env"], env)
                    calls.append("start")
                    if failure == "start":
                        raise box.BoxError("synthetic start failure")

                def mount(command, **kwargs):
                    self.assertTrue(command.guarded_spawn)
                    self.assertIs(command.environment, env)
                    self.assertIn("--remote=false", command)
                    self.assertIn(CONTAINER, command)
                    self.assertIn("/bin/sh", command)
                    self.assertNotIn("/usr/bin/python3", command)
                    if command[-1] in data.get("devices", []):
                        self.assertFalse(kwargs["check"])
                        calls.append("device-access")
                        return subprocess.CompletedProcess(
                            command,
                            1 if failure == "missing-device-target" else 52,
                            ""
                            if failure == "missing-device-target"
                            else "oc-box-device-permission\n",
                        )
                    self.assertEqual(
                        list(command[-2:]), [data["project"], data["home"]]
                    )
                    calls.append("mount")
                    if failure == "mount":
                        raise box.BoxError("synthetic mount failure")

                def retire(
                    module,
                    reg,
                    current,
                    decision,
                    candidate,
                    *,
                    after_start=False,
                    env=None,
                ):
                    self.assertIs(module, box)
                    self.assertEqual(
                        (reg, decision, candidate), (path, token, CONTAINER)
                    )
                    self.assertIs(current, data)
                    self.assertIs(env, scope.engine_env)
                    self.assertTrue(workspace_control.unchanged(path, token))
                    calls.append("retire" if after_start else "verify-parked")

                with (
                    patch.object(scope, "require_live"),
                    patch.object(box, "check_resource_controllers"),
                    patch.object(box, "podman", side_effect=start),
                    patch.object(
                        box,
                        "inspect_owned",
                        return_value={"Id": CONTAINER, "State": state},
                    ),
                    patch.object(box, "run", side_effect=mount),
                    patch.object(
                        guard.entrypoint_migration,
                        "verify_retirement",
                        side_effect=retire,
                    ),
                    contextlib.redirect_stderr(io.StringIO()) as warning,
                ):
                    if failure and failure != "optional-device-access":
                        message = (
                            "staged replacement running"
                            if failure == "inconsistent"
                            else "saved device nodes"
                            if failure in ("device-access", "missing-device-target")
                            else failure
                        )
                        with self.assertRaisesRegex(box.BoxError, message):
                            scope.start(box, data)
                    else:
                        scope.start(box, data)
                self.assertEqual(
                    "Continuing with the existing container" in warning.getvalue(),
                    failure == "optional-device-access",
                )
                self.assertEqual(
                    calls,
                    ["start", "mount", "device-access"]
                    if failure in ("optional-device-access", "missing-device-target")
                    else ["verify-parked", "start"]
                    if failure in ("start", "inconsistent")
                    else ["verify-parked", "start", "mount"]
                    if failure == "mount"
                    else ["verify-parked", "start", "mount", "device-access"]
                    if failure == "device-access"
                    else ["verify-parked", "start", "mount", "retire"],
                )
                if failure == "device-access":
                    self.assertIn(marker, box.read_json(path))
                if failure in ("start", "inconsistent"):
                    with self.assertRaisesRegex(
                        workspace_control.ControlError, "uncertain-control"
                    ):
                        workspace_control.require_certain(path)

    def test_device_stop_pins_store_without_requiring_device_access(self):
        data = {**self.data, "devices": ["/dev/accel/accel0"]}
        engine = {
            "PATH": "/usr/bin",
            "CONTAINERS_STORAGE_CONF": "/synthetic/local.conf",
        }
        running = {"Id": CONTAINER, "State": {"Running": True}}
        stopped = {
            "Id": CONTAINER,
            "State": {
                "Running": False,
                "Paused": False,
                "Restarting": False,
                "Status": "exited",
                "Pid": 0,
                "ConmonPid": 0,
            },
        }
        with (
            patch.object(box, "find_workspace", return_value=(self.path, data)),
            patch.object(guard, "load", return_value=self.record),
            patch.object(
                guard.entrypoint_migration, "engine_environment", return_value=engine
            ),
            patch.object(guard.entrypoint_migration, "require_local_engine") as local,
            patch.object(
                box, "inspect_owned", side_effect=[running, stopped]
            ) as inspect,
            patch.object(box, "podman") as podman,
            patch.object(guard.guarded_devices, "verify") as devices,
        ):
            box._stop_selected(self.path, data, admitted=True)
        local.assert_called_once_with(box, engine)
        devices.assert_not_called()
        self.assertEqual(inspect.call_count, 2)
        for call, selector in zip(
            inspect.call_args_list, (data["container"], CONTAINER)
        ):
            self.assertEqual(call.args, ({**data, "container": selector},))
            self.assertEqual(
                call.kwargs,
                {
                    "local_only": True,
                    "env": engine,
                    "private": True,
                    "timeout": 15,
                },
            )
        podman.assert_called_once_with(
            "--remote=false",
            "stop",
            "--time",
            "10",
            CONTAINER,
            capture=True,
            private=True,
            timeout=15,
            env=engine,
        )

    def test_explicit_stop_during_retirement_targets_only_verified_replacement(self):
        migration = guard.entrypoint_migration
        data = {
            **self.data,
            migration.RETIRE: {"synthetic": True},
            migration.RECEIPT: {"id": CONTAINER, "bootstrap": False, "volume": [1, 2]},
        }
        idle = {
            "Id": CONTAINER,
            "Name": data["container"],
            "State": {
                "Status": "created",
                "Running": False,
                "Pid": 0,
                "Paused": False,
                "Restarting": False,
            },
        }
        running = {
            **idle,
            "State": {
                **idle["State"],
                "Status": "running",
                "Running": True,
                "Pid": 123,
            },
        }
        with (
            patch.object(box, "find_workspace", return_value=(self.path, data)),
            patch.object(guard, "load", return_value=None),
            patch.object(migration, "retirement_target", return_value=CONTAINER),
            patch.object(
                migration, "engine_environment", return_value={"PATH": "/usr/bin"}
            ),
            patch.object(migration, "require_local_engine"),
            patch.object(box, "inspect_owned", return_value=idle) as inspect,
            patch.object(box, "podman") as stop,
        ):
            box._stop_selected(self.path, self.data, admitted=True)
            inspect.assert_called_once_with(
                {**data, "container": CONTAINER},
                local_only=True,
                env={"PATH": "/usr/bin"},
            )
            stop.assert_not_called()
            inspect.side_effect = [running, idle]
            box._stop_selected(self.path, self.data, admitted=True)
            stop.assert_called_once_with(
                "--remote=false",
                "stop",
                "--time",
                "10",
                CONTAINER,
                capture=True,
                private=True,
                timeout=15,
                env={"PATH": "/usr/bin"},
            )
            inspect.side_effect = [running, running]
            with self.assertRaisesRegex(box.BoxError, "Could not verify"):
                box._stop_selected(self.path, self.data, admitted=True)
            inspect.side_effect = None
            inspect.return_value = {**idle, "Id": "4" * 64}
            with self.assertRaisesRegex(box.BoxError, "no substitute"):
                box._stop_selected(self.path, self.data, admitted=True)
            self.assertEqual(stop.call_count, 2)
            cut_off = {**idle, "State": {**idle["State"], "Status": "initialized"}}
            inspect.side_effect = [cut_off, idle]
            box._stop_selected(self.path, self.data, admitted=True)
            self.assertEqual(stop.call_count, 3)

    def test_selected_engine_must_be_local_even_without_remote_environment_flags(self):
        migration = guard.entrypoint_migration
        environment = {"CONTAINERS_CONF": "/synthetic/containers.conf"}
        output = '{"host":{"serviceIsRemote":true,"security":{"rootless":true}}}'
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(
                box, "podman", return_value=subprocess.CompletedProcess([], 0, output)
            ) as podman,
            self.assertRaisesRegex(box.BoxError, "local rootless"),
        ):
            migration.require_local_engine(box, environment)
        podman.assert_called_once_with(
            "--remote=false",
            "info",
            "--format=json",
            capture=True,
            private=True,
            timeout=15,
            env=environment,
        )

    def test_final_bound_observation_must_have_a_live_process_before_clearing_uncertainty(
        self,
    ):
        migration = guard.entrypoint_migration
        data = {**self.data, migration.RETIRE: {}}
        box.atomic_json(self.path, data)
        token = workspace_control.capture(self.path)
        signature = ("project", "work", "/synthetic/mountpoint", "home")
        idle = {
            "Id": CONTAINER,
            "Mounts": [{}, {}],
            "State": {
                "Status": "exited",
                "Running": False,
                "Pid": 0,
                "Paused": False,
                "Restarting": False,
            },
        }
        running = {
            **idle,
            "State": {
                **idle["State"],
                "Status": "running",
                "Running": True,
                "Pid": 123,
            },
        }
        inconsistent = {**running, "State": {**running["State"], "Pid": 0}}
        volume = {
            "Name": VOLUME,
            "Driver": "local",
            "Labels": {box.LABEL: data["id"]},
            "Mountpoint": signature[2],
        }
        scope = guard.Admission(
            self.path,
            self.binary,
            None,
            self.record,
            (CONTAINER, signature),
            token,
            transition=True,
            engine_env={"PATH": "/usr/bin"},
        )
        with (
            patch.object(
                box, "inspect_owned", side_effect=[idle, running, inconsistent]
            ),
            patch.object(box, "validate_project", return_value=self.project),
            patch.object(box, "find_workspace", return_value=(self.path, data)),
            patch.object(guard.workspace_identity, "same_project", return_value=True),
            patch.object(
                guard.history_recovery,
                "passive_workspace_mounts",
                return_value=signature,
            ),
            patch.object(box, "check_resource_controllers"),
            patch.object(
                box,
                "podman",
                return_value=subprocess.CompletedProcess([], 0, json.dumps([volume])),
            ),
            patch.object(migration, "verify_retirement") as retire,
            patch.object(box, "run") as mount,
            self.assertRaisesRegex(box.BoxError, "same running workspace"),
        ):
            scope.start(box, data)
        self.assertEqual(retire.call_count, 1)
        self.assertFalse(retire.call_args.kwargs.get("after_start", False))
        mount.assert_not_called()
        with self.assertRaisesRegex(
            workspace_control.ControlError, "uncertain-control"
        ):
            workspace_control.require_certain(self.path)

    def start_on_slow_engine(self, costs, during=lambda _name: None):
        """Guarded start against calls taking ``costs`` seconds."""
        token = workspace_control.capture(self.path)
        signature = ("project", "work", "/synthetic/mountpoint", "home")
        dispatched = []
        volume = {
            "Name": VOLUME,
            "Driver": "local",
            "Labels": {box.LABEL: self.data["id"]},
            "Mountpoint": signature[2],
        }

        def respond(args):
            if args[:2] == ["volume", "inspect"]:
                return json.dumps([volume])
            if args[:2] != ["container", "inspect"]:
                return ""
            running = "start" in dispatched
            state = {
                "Status": "running" if running else "exited",
                "Running": running,
                "Pid": 123 if running else 0,
                "ConmonPid": 123 if running else 0,
                "Paused": False,
                "Restarting": False,
            }
            info = {
                "Id": CONTAINER,
                "Config": {"Labels": {box.LABEL: self.data["id"]}},
                "Mounts": [{}, {}],
                "State": state,
            }
            return json.dumps([info])

        def seconds(args):
            name = args[0] if args[0] in ("start", "volume", "exec") else "inspect"
            if name in ("inspect", "volume") and "start" in dispatched:
                name = "verify"
            dispatched.append(name)
            during(name)
            return costs.get(name, costs.get("default", 0))

        scope = guard.Admission(
            self.path,
            self.binary,
            None,
            self.record,
            (CONTAINER, signature),
            token,
            transition=True,
            engine_env={"PATH": "/usr/bin"},
        )
        with (
            slow_engine(respond, seconds),
            patch.object(box, "validate_project", return_value=self.project),
            patch.object(box, "find_workspace", return_value=(self.path, self.data)),
            patch.object(guard.workspace_identity, "same_project", return_value=True),
            patch.object(
                guard.history_recovery,
                "passive_workspace_mounts",
                return_value=signature,
            ),
            patch.object(box, "check_resource_controllers"),
        ):
            try:
                scope.start(box, self.data)
            except box.BoxError as error:
                return error, dispatched
        return None, dispatched

    def test_slow_checks_do_not_leave_guarded_start_uncertain(self):
        # Two reads before the start use 18 of their 20 seconds; three after it.
        error, dispatched = self.start_on_slow_engine({"default": 9})
        self.assertIsNone(error)
        self.assertEqual(dispatched.count("start"), 1)
        workspace_control.require_certain(self.path)

    def test_guarded_start_or_its_check_over_its_own_limit_stays_uncertain(self):
        for slow in ("start", "verify"):
            with self.subTest(slow):
                self.setUp()
                error, dispatched = self.start_on_slow_engine({slow: 16})
                self.assertIsNotNone(error)
                self.assertEqual(dispatched.count("start"), 1)
                with self.assertRaisesRegex(
                    workspace_control.ControlError, "uncertain-control"
                ):
                    workspace_control.require_certain(self.path)

    def test_ctrl_c_and_hangup_wait_until_the_guarded_start_is_verified(self):
        for number in (signal.SIGINT, signal.SIGHUP):
            for moment in ("start", "verify"):
                with self.subTest(number=number, moment=moment):
                    self.setUp()
                    shielded, uncertain = [], []

                    def interrupt(name):
                        if name == moment and not shielded:
                            shielded.append(box._UNINTERRUPTIBLE.get())
                            signal.raise_signal(number)

                    def delivered(*_):
                        uncertain.append(
                            workspace_control.disposal_observation(self.path)[1]
                        )

                    previous = signal.signal(number, delivered)
                    try:
                        error, _ = self.start_on_slow_engine({}, interrupt)
                    finally:
                        signal.signal(number, previous)
                    self.assertIsNone(error)
                    self.assertEqual(shielded, [True])
                    # Delivered once, and only after the fence was cleared.
                    self.assertEqual(uncertain, [False])

    def test_ctrl_c_during_guarded_start_does_not_leave_the_workspace_fenced(self):
        def interrupt(name):
            if name == "start":
                signal.raise_signal(signal.SIGINT)

        with self.assertRaises(KeyboardInterrupt):
            self.start_on_slow_engine({}, interrupt)
        workspace_control.require_certain(self.path)

    def test_ctrl_c_does_not_clear_the_fence_of_an_unverified_guarded_start(self):
        def interrupt(name):
            if name == "start":
                signal.raise_signal(signal.SIGINT)

        with self.assertRaises(KeyboardInterrupt):
            self.start_on_slow_engine({"verify": 16}, interrupt)
        with self.assertRaisesRegex(
            workspace_control.ControlError, "uncertain-control"
        ):
            workspace_control.require_certain(self.path)

    def test_guarded_stop_also_stops_a_container_whose_start_was_cut_off(self):
        state = {
            "Status": "initialized",
            "Running": False,
            "Paused": False,
            "Restarting": False,
            "Pid": 123,
            "ConmonPid": 124,
        }
        engine = {"PATH": "/usr/bin"}

        def stop(*args, **_):
            self.assertEqual(
                args, ("--remote=false", "stop", "--time", "10", CONTAINER)
            )
            state.update(Status="exited", Pid=0, ConmonPid=0)

        with (
            patch.object(box, "find_workspace", return_value=(self.path, self.data)),
            patch.object(guard, "load", return_value=self.record),
            patch.object(
                guard.entrypoint_migration, "engine_environment", return_value=engine
            ),
            patch.object(guard.entrypoint_migration, "require_local_engine"),
            patch.object(
                box,
                "inspect_owned",
                side_effect=lambda *_, **__: {"Id": CONTAINER, "State": dict(state)},
            ),
            patch.object(box, "podman", side_effect=stop) as podman,
        ):
            box._stop_selected(self.path, self.data, admitted=True)
        podman.assert_called_once()

    def test_v2_staged_stop_does_not_dispatch_without_admission(self):
        data = {**self.data, guard.entrypoint_migration.RETIRE: {}}
        box.atomic_json(self.path, data)
        with (
            patch.object(box, "find_workspace", return_value=(self.path, data)),
            patch.object(guard, "load", return_value=None),
            patch.object(
                workspace_control,
                "admission",
                side_effect=workspace_control.ControlError("control-timeout"),
            ),
            patch.object(guard.entrypoint_migration, "stop_staged") as stop,
            self.assertRaisesRegex(box.BoxError, "control-timeout"),
        ):
            box._stop_v2(self.path, data)
        stop.assert_not_called()

    def test_v2_staged_stop_does_not_repeat_when_uncertainty_remains(self):
        data = {**self.data, guard.entrypoint_migration.RETIRE: {}}
        box.atomic_json(self.path, data)
        workspace_control.capture(self.path)
        workspace_control.mark_uncertain(self.path)
        with (
            patch.object(box, "check_backend") as backend,
            patch.object(box, "_stop_selected") as stop,
            self.assertRaisesRegex(box.BoxError, "uncertain-control"),
        ):
            box._stop_v2(self.path, data)
        backend.assert_not_called()
        stop.assert_called_once_with(
            self.path,
            data,
            admitted=True,
            guard_binding=box._stop_guard_binding(self.path, data),
        )

    def test_v2_bound_guard_cannot_stop_after_control_failure(self):
        self.seed()
        for operation, category in (
            ("request_stop", "control-unavailable"),
            ("admission", "control-timeout"),
        ):
            with (
                self.subTest(operation=operation),
                patch.object(
                    workspace_control,
                    operation,
                    side_effect=workspace_control.ControlError(category),
                ),
                patch.object(box, "check_backend") as backend,
                patch.object(guard, "load") as load,
                patch.object(box, "podman") as engine,
                self.assertRaisesRegex(box.BoxError, category),
            ):
                box._stop_v2(self.path, self.data)
            for operation in (backend, load, engine):
                operation.assert_not_called()

    def test_explicit_stop_survives_equal_registration_replacement(self):
        baseline = workspace_control.capture(self.path)
        with (
            patch.object(box, "find_workspace", return_value=(self.path, self.data)),
            patch.object(
                box,
                "check_backend",
                side_effect=lambda: box.atomic_json(self.path, self.data),
            ),
            patch.object(box, "stop_container") as stop,
        ):
            self.assertEqual(box.main(["stop", "--workspace", self.data["id"]]), 0)
        self.assertFalse(workspace_control.unchanged(self.path, baseline))
        stop.assert_called_once_with(self.data, timeout=30)

    def test_v2_guard_binding_changes_do_not_use_the_ordinary_stop_path(self):
        sidecar = self.path.with_name("native-runtime-guard.json")
        for change in ("appeared", "removed", "replaced"):
            with self.subTest(change=change):
                if change != "appeared":
                    self.seed()

                def change_guard(path):
                    if change != "appeared":
                        sidecar.unlink()
                    if change != "removed":
                        sidecar.symlink_to(self.root / "missing-target")
                    token = request_stop(path)
                    if change == "appeared":
                        # The ordinary best-effort path must recheck the binding.
                        raise workspace_control.ControlError("control-unavailable")
                    return token

                request_stop = workspace_control.request_stop
                with (
                    patch.object(
                        box, "find_workspace", return_value=(self.path, self.data)
                    ),
                    patch.object(
                        workspace_control, "request_stop", side_effect=change_guard
                    ),
                    patch.object(box, "check_backend") as backend,
                    patch.object(guard, "load") as load,
                    patch.object(box, "stop_container") as stop,
                    patch.object(box, "podman") as engine,
                    self.assertRaisesRegex(box.BoxError, "stop binding changed"),
                ):
                    box._stop_v2(self.path, self.data)
                self.assertEqual(backend.call_count, int(change == "appeared"))
                for operation in (load, stop, engine):
                    operation.assert_not_called()
                sidecar.unlink(missing_ok=True)

    def test_dangling_guard_entry_is_not_an_ordinary_stop(self):
        self.path.with_name("native-runtime-guard.json").symlink_to(
            self.root / "missing-target"
        )
        token = workspace_control.capture(self.path)
        with (
            patch.object(box, "find_workspace", return_value=(self.path, self.data)),
            patch.object(box, "check_backend") as backend,
            patch.object(box, "stop_container") as stop,
            patch.object(box, "podman") as engine,
            self.assertRaisesRegex(
                box.BoxError, "Native runtime guard storage is unsafe"
            ),
        ):
            box._stop_v2(self.path, self.data)
        self.assertFalse(workspace_control.unchanged(self.path, token))
        for operation in (backend, stop, engine):
            operation.assert_not_called()

    def test_completed_conversion_without_guard_record_cannot_stop_as_ordinary(self):
        data = {
            **self.data,
            guard.entrypoint_migration.RECEIPT: {
                "id": CONTAINER,
                "bootstrap": False,
                "volume": [1, 2],
            },
        }
        box.atomic_json(self.path, data)
        token = workspace_control.capture(self.path)
        with (
            patch.object(box, "find_workspace", return_value=(self.path, data)),
            patch.object(box, "check_backend") as backend,
            patch.object(box, "stop_container") as stop,
            patch.object(box, "podman") as engine,
            self.assertRaisesRegex(box.BoxError, "guarded stop record is missing"),
        ):
            box._stop_v2(self.path, data)
        self.assertFalse(workspace_control.unchanged(self.path, token))
        for operation in (backend, stop, engine):
            operation.assert_not_called()

    def test_partial_marker_blocks_start_and_sync_without_preparing_environment(self):
        data = {**self.data, guard.entrypoint_migration.RETIRE: {"synthetic": True}}
        for command in ("start", "sync"):
            with (
                self.subTest(command=command),
                contextlib.ExitStack() as context,
                patch.object(box, "detect_opencode_release") as probe,
                patch.object(box, "launch_credentials") as credentials,
                self.assertRaisesRegex(box.BoxError, "waiting for verified startup"),
            ):
                box._locked_workspace_command(
                    self.path,
                    data,
                    self.args(command=command),
                    context,
                    None,
                )
            probe.assert_not_called()
            credentials.assert_not_called()

    def test_preparation_failure_after_retirement_cleans_up_on_same_local_engine(self):
        data = {
            **self.data,
            guard.entrypoint_migration.RECEIPT: {
                "id": CONTAINER,
                "bootstrap": True,
                "volume": [1, 2],
            },
        }
        box.atomic_json(self.path, data)
        token = workspace_control.capture(self.path)
        engine = {"PATH": "/usr/bin", "CONTAINERS_CONF": "/synthetic/approved.conf"}
        scope = guard.Admission(
            self.path,
            self.binary,
            None,
            self.record,
            (CONTAINER, ()),
            token,
            transition=True,
            engine_env=engine,
        )
        calls = []

        def admitted(command, admission, **options):
            with admission():
                self.assertEqual(command[:3], ["podman", "--remote=false", "exec"])
                self.assertIn(CONTAINER, command)
                self.assertEqual(options["env"], engine)
                calls.append("baseline-failure")
            return subprocess.CompletedProcess(command, 125)

        def ordinary(command, **options):
            self.assertEqual(options["env"], engine)
            self.assertEqual(command[:2], ["podman", "--remote=false"])
            if command[2:4] == ["container", "inspect"]:
                self.assertEqual(command[4:], [CONTAINER])
                info = {
                    "Id": CONTAINER,
                    "State": {"Running": True},
                    "Config": {"Labels": {box.LABEL: data["id"]}},
                }
                options["stdout"].write(json.dumps([info]).encode())
                calls.append("inspect")
            else:
                self.assertEqual(command[2:], ["stop", "--time", "10", CONTAINER])
                calls.append("stop")
            return subprocess.CompletedProcess(command, 0)

        marker = guard._ACTIVE.set(scope)
        try:
            with (
                patch.dict(
                    os.environ,
                    {
                        "CONTAINERS_CONF": "/synthetic/wrong.conf",
                        "SYNTHETIC_UNRELATED": "not-forwarded",
                    },
                ),
                patch.object(
                    guard.HostBinary, "command", return_value="/pinned/native/opencode"
                ),
                patch.object(
                    guard.history_recovery, "run_admitted", side_effect=admitted
                ),
                patch.object(subprocess, "run", side_effect=ordinary),
            ):
                with self.assertRaisesRegex(box.BoxError, "exit 125"):
                    box.install_baseline(data, guarded=scope)
                self.assertNotIn(guard.entrypoint_migration.RETIRE, data)
                box.stop_container(data)
        finally:
            guard._ACTIVE.reset(marker)
        self.assertEqual(calls, ["baseline-failure", "inspect", "stop"])

    def test_native_install_and_owner_client_stay_pinned_after_retirement(self):
        data = {
            **self.data,
            guard.entrypoint_migration.RECEIPT: {
                "id": CONTAINER,
                "bootstrap": False,
                "volume": [1, 2],
            },
        }
        box.atomic_json(self.path, data)
        token = workspace_control.capture(self.path)
        engine = {"PATH": "/usr/bin", "CONTAINERS_CONF": "/synthetic/approved.conf"}
        scope = guard.Admission(
            self.path,
            self.binary,
            None,
            self.record,
            (CONTAINER, ()),
            token,
            transition=True,
            engine_env=engine,
        )
        password = "synthetic-private-owner-password"
        marker = guard._ACTIVE.set(scope)
        try:
            with (
                patch.dict(os.environ, {"CONTAINERS_CONF": "/synthetic/wrong.conf"}),
                patch.object(box, "run") as run,
                patch.object(guard, "container_digest", return_value=DIGEST),
            ):
                guard.install_container(box, data)
                install = run.call_args.args[0]
                client = workspace_service.client_command(
                    box, data, {"password": password}, ["/bin/true"]
                )
        finally:
            guard._ACTIVE.reset(marker)
        for command in (install, client):
            self.assertEqual(command[:3], ["podman", "--remote=false", "exec"])
            self.assertIn(CONTAINER, command)
            self.assertNotIn(password, command)
            self.assertEqual(
                command.environment["CONTAINERS_CONF"], engine["CONTAINERS_CONF"]
            )
        self.assertEqual(install.environment, engine)
        self.assertEqual(client.environment, {**engine, "OPENCODE_PASSWORD": password})
        self.assertNotIn(guard.entrypoint_migration.RETIRE, data)

    def test_ordinary_rewrites_keep_migration_markers_durable(self):
        migration = guard.entrypoint_migration
        previous = box.read_json(self.path)
        fsync = os.fsync
        for field in (migration.FIELD, migration.RECEIPT, migration.RETIRE):
            with (
                self.subTest(field=field),
                patch.object(os, "fsync", wraps=fsync) as sync,
            ):
                data = {**previous, field: {"synthetic": True}}
                box.atomic_json(self.path, data)
                self.assertEqual(sync.call_count, 2)
                self.assertEqual(box.read_json(self.path), data)
        data = {**previous, migration.RETIRE: {"authorized": True}}
        existing = box.read_json(self.path)
        for failure, expected in ((1, existing), (2, data)):
            with self.subTest(fsync_failure=failure):
                calls = []

                def fault(fd):
                    calls.append(fd)
                    if len(calls) == failure:
                        raise OSError("synthetic fsync failure")
                    fsync(fd)

                with (
                    patch.object(os, "fsync", side_effect=fault),
                    self.assertRaises(OSError),
                ):
                    box.atomic_json(self.path, data)
                self.assertEqual(box.read_json(self.path), expected)

    def test_explicit_check_does_not_find_or_register_workspace(self):
        def fake_probe(_box, _version):
            for phase in ("stage", "probe", "cleanup"):
                with native_preflight._logged_phase(phase):
                    pass
            return DIGEST

        with (
            patch.object(box, "find_workspace") as lookup,
            patch.object(
                native_preflight, "check_release", side_effect=fake_probe
            ) as check,
            contextlib.redirect_stdout(io.StringIO()) as output,
            contextlib.redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertEqual(box.main(["runtime-check", NEW]), 0)
        check.assert_called_once_with(box, NEW)
        lookup.assert_not_called()
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(len(output.getvalue().splitlines()), 1)
        self.assertIn("passed isolated Build-plugin preflight", output.getvalue())
        with contextlib.redirect_stdout(io.StringIO()) as logs:
            self.assertEqual(box.main(["logs", "--tail"]), 0)
        for task in (
            "Checking an isolated OpenCode runtime",
            "Staging the exact native CLI and SDK",
            "Verifying the required Build plugin offline",
            "Verifying native preflight cleanup",
        ):
            self.assertIn(f"runtime-check: {task}", logs.getvalue())

    def test_ordinary_start_with_new_runtime_does_not_enroll_or_require_probe(self):
        for devices in ([], ["/dev/kvm:rw"], ["/dev/accel/accel0"]):
            data = {**self.data, "devices": devices}
            box.atomic_json(self.path, data)
            with (
                self.subTest(devices=devices),
                patch.object(box, "check_backend"),
                patch.object(box, "state_root", return_value=self.root),
                patch.object(box, "find_workspace", return_value=(self.path, data)),
                patch.object(box, "detect_opencode_release", return_value="2.4.2"),
                patch.object(
                    workspace_service, "controller_running", return_value=False
                ),
                patch.object(
                    box, "launch_credentials", return_value=contextlib.nullcontext()
                ) as unlock,
                patch.object(box, "refresh_workspace_identity") as identity,
                patch.object(
                    box, "workspace_ui_preferences", return_value={"host_drop": False}
                ),
                patch.object(box, "launch", return_value=0) as launch,
                patch.object(guard, "admit") as admit,
                patch.object(native_preflight, "check") as check,
            ):
                self.assertEqual(box.main(["start", "--project", str(self.project)]), 0)
                self.assertEqual(launch.call_args.args[1]["devices"], devices)
                unlock.assert_called_once()
                identity.assert_called_once()
                admit.assert_not_called()
                check.assert_not_called()
                self.assertIsNone(native_runtime_guard.load(self.path))

    def test_explicit_enrollment_refusal_precedes_credential_and_live_paths(self):
        category = next(iter(native_preflight.CONFIRMED_REFUSALS))
        before = self.path.read_bytes()
        with (
            self.synthetic_admission(),
            patch.object(box, "check_backend"),
            patch.object(box, "state_root", return_value=self.root),
            patch.object(box, "find_workspace", return_value=(self.path, self.data)),
            patch.object(box, "detect_opencode_release", return_value=NEW),
            patch.object(workspace_service, "controller_running", return_value=False),
            patch.object(box, "launch_credentials") as credentials,
            patch.object(box, "start_container") as start,
            patch.object(box, "launch") as launch,
            patch.object(
                native_preflight,
                "check",
                side_effect=native_preflight.Refusal(category, proof=DIGEST),
            ) as check,
        ):
            with self.assertRaisesRegex(
                box.BoxError, "not supported.*github.com/groopcd/oc-box/issues/new"
            ):
                box.main(["start", "--project", str(self.project), "--runtime-guard"])
            with self.assertRaisesRegex(box.BoxError, "previously refused"):
                guard._candidate_digest(box, self.path, self.binary, NEW, recheck=False)
        check.assert_called_once()
        for call in (credentials, start, launch):
            call.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertIsNone(native_runtime_guard.load(self.path))
        self.assertEqual(native_runtime_guard.rejected(self.path).version, NEW)

    def test_legacy_replacement_cannot_run_without_consent_or_with_an_enrolled_floor(
        self,
    ):
        error = box.BoxError("PATH-dependent startup")
        error.legacy_entrypoint = CONTAINER
        with (
            patch.object(guard, "_inspect", side_effect=error),
            patch.object(guard, "purge_blocker", return_value="Synthetic reason."),
            patch.object(sys.stdin, "isatty", return_value=False),
            patch.object(guard, "pinned_host") as preflight,
            patch.object(guard.entrypoint_migration, "convert") as convert,
        ):
            for record, pattern in (
                (None, "--convert-legacy-container"),
                (self.record, "already bound"),
            ):
                with self.subTest(enrolled=record is not None):
                    with self.assertRaisesRegex(box.BoxError, pattern):
                        with guard.admit(
                            box, self.path, self.data, self.args(), record
                        ):
                            self.fail("unapproved replacement was admitted")
        preflight.assert_not_called()
        convert.assert_not_called()

    def test_legacy_replacement_still_requires_preflight_and_binds_the_new_id(self):
        error = box.BoxError("PATH-dependent startup")
        error.legacy_entrypoint = CONTAINER
        replacement = "5" * 64
        order = []

        def preflight(*_):
            order.append("preflight")
            return DIGEST

        def convert(module, path, data, token, source, *, rebuild, env):
            order.append("convert")
            self.assertIs(module, box)
            self.assertIs(data, self.data)
            self.assertEqual((path, source, rebuild), (self.path, CONTAINER, False))
            self.assertEqual(env, guard.entrypoint_migration.engine_environment(box))
            self.assertTrue(workspace_control.unchanged(path, token))
            self.assertIsNone(native_runtime_guard.load(self.path))

        with (
            self.synthetic_admission(),
            patch.object(
                guard,
                "_inspect",
                side_effect=[error, (replacement, ("fixed-mounts",))],
            ),
            patch.object(native_preflight, "check", side_effect=preflight),
            patch.object(guard.entrypoint_migration, "convert", side_effect=convert),
        ):
            args = self.args(convert_legacy_container=True)
            with guard.admit(
                box,
                self.path,
                self.data,
                args,
                None,
                prepare_replacement=lambda: order.append("credentials"),
            ) as scope:
                self.assertEqual(scope.record.container, replacement)
                self.assertFalse(scope.record.ready)
        self.assertEqual(order, ["preflight", "credentials", "convert"])

    def test_bad_vault_does_not_retire_original_os_on_rebuild(self):
        data = {**self.data, guard.entrypoint_migration.FIELD: {}}
        box.atomic_json(self.path, data)
        with (
            self.synthetic_admission(),
            patch.object(native_preflight, "check", return_value=DIGEST) as preflight,
            patch.object(
                box, "launch_credentials", side_effect=box.vault.VaultError("bad vault")
            ),
            patch.object(guard.entrypoint_migration, "convert") as convert,
            contextlib.ExitStack() as stack,
            self.assertRaisesRegex(box.BoxError, "bad vault"),
        ):
            box._locked_workspace_command(
                self.path, data, self.args(rebuild_legacy_container=True), stack, None
            )
        preflight.assert_called_once_with(box, NEW)
        convert.assert_not_called()
        self.assertEqual(box.read_json(self.path), data)

    def test_completed_swap_cannot_fall_back_to_ordinary_start_before_enrollment(self):
        data = {
            **self.data,
            guard.entrypoint_migration.RECEIPT: {
                "id": CONTAINER,
                "bootstrap": False,
                "volume": [1, 2],
            },
        }
        with (
            patch.object(guard, "load", return_value=None),
            patch.object(
                guard, "admit", side_effect=box.BoxError("required guard")
            ) as admit,
            patch.object(box, "detect_opencode_release") as probe,
            patch.object(box, "launch_credentials") as credentials,
            contextlib.ExitStack() as stack,
            self.assertRaisesRegex(box.BoxError, "required guard"),
        ):
            box._locked_workspace_command(self.path, data, self.args(), stack, None)
        self.assertEqual(admit.call_args.args[2], data)
        probe.assert_not_called()
        credentials.assert_not_called()

    def test_unavailable_scratch_probe_is_not_cached(self):
        with (
            self.synthetic_admission(),
            patch.object(
                native_preflight,
                "check",
                side_effect=native_preflight.Refusal("backend"),
            ) as check,
        ):
            for _ in range(2):
                with self.assertRaisesRegex(
                    box.BoxError, "not a recorded compatibility failure"
                ):
                    with guard.admit(box, self.path, self.data, self.args(), None):
                        self.fail("unavailable scratch probe was admitted")
        self.assertEqual(check.call_count, 2)
        self.assertIsNone(native_runtime_guard.rejected(self.path))

    def test_bad_negative_cache_cannot_block_a_fresh_verification(self):
        with (
            self.synthetic_admission(),
            patch.object(
                native_runtime_guard,
                "rejected",
                side_effect=native_runtime_guard.GuardError("invalid-record"),
            ),
            patch.object(native_runtime_guard, "publish_rejection") as publish,
            patch.object(native_preflight, "check", return_value=DIGEST) as check,
            contextlib.redirect_stderr(io.StringIO()) as warning,
        ):
            self.assertEqual(
                guard._candidate_digest(
                    box,
                    self.path,
                    self.binary,
                    NEW,
                    recheck=True,
                ),
                DIGEST,
            )
            self.assertIn("without changing that record", warning.getvalue())
        check.assert_called_once_with(box, NEW)
        publish.assert_not_called()

    def test_device_free_admission_retains_selected_runtime_engine(self):
        previous = self.seed()
        env = {"CONTAINERS_STORAGE_CONF_OVERRIDE": "/synthetic/local-storage.conf"}
        with (
            self.synthetic_admission(OLD),
            guard.admit(
                box, self.path, self.data, self.args(), previous, engine_env=env
            ) as scope,
        ):
            scope.require_live(box, self.data, running=True)
            self.assertIs(scope.engine_env, env)
            for call in guard._inspect.call_args_list:
                self.assertIs(call.kwargs["engine_env"], env)

    def test_build_failure_of_different_artifact_does_not_flag_host_release(self):
        baseline = self.seed()
        with (
            self.synthetic_admission(),
            patch.object(
                native_preflight,
                "check",
                side_effect=native_preflight.Refusal(
                    "build-plugin", proof="0" * 64, exit_code=44
                ),
            ),
            self.assertRaisesRegex(
                box.BoxError, "artifact.*not a recorded compatibility failure"
            ),
        ):
            with guard.admit(
                box, self.path, self.data, self.args(runtime_guard=True), baseline
            ):
                self.fail("mismatched proof was admitted")
        self.assertIsNone(native_runtime_guard.rejected(self.path))
        self.assertEqual(native_runtime_guard.load(self.path), baseline)

    def test_refused_candidate_does_not_disqualify_the_next_patch(self):
        baseline = self.seed()
        category = next(iter(native_preflight.CONFIRMED_REFUSALS))
        with (
            self.synthetic_admission(NEW),
            patch.object(
                native_preflight,
                "check",
                side_effect=native_preflight.Refusal(category, proof=DIGEST),
            ),
            self.assertRaisesRegex(box.BoxError, "not supported"),
        ):
            with guard.admit(
                box, self.path, self.data, self.args(runtime_guard=True), baseline
            ):
                self.fail("unsupported release was admitted")
        self.assertEqual(native_runtime_guard.load(self.path), baseline)
        with (
            self.synthetic_admission("2.4.1"),
            patch.object(native_preflight, "check", return_value=DIGEST) as check,
        ):
            with guard.admit(
                box, self.path, self.data, self.args(runtime_guard=True), baseline
            ) as scope:
                scope.begin(box, self.data)
                scope.ready(box, self.data)
            check.assert_called_once_with(box, "2.4.1")
        self.assertEqual(native_runtime_guard.load(self.path).version, "2.4.1")

    def test_guarded_exec_can_forward_an_unchanged_engine_environment_value(self):
        baseline = self.seed()
        engine = {"PATH": "/usr/bin", "USER": "synthetic-guarded-user"}
        with (
            self.synthetic_admission(OLD),
            guard.admit(
                box, self.path, self.data, self.args(), baseline, engine_env=engine
            ),
            patch.object(box, "container_env", return_value={"USER": engine["USER"]}),
        ):
            command = box.exec_command(self.data, [box.CONTAINER_OPENCODE, "--version"])
        self.assertEqual(command.environment, engine)
        self.assertIn("USER", command)
        self.assertNotIn(engine["USER"], command)
        with self.assertRaisesRegex(box.BoxError, "overlaps the bound Podman engine"):
            box._check_bound_exec_environment(
                {"CONTAINERS_CONF": "/synthetic/config"},
                {"CONTAINERS_CONF": "/synthetic/config"},
            )

    def test_guarded_forwarded_conflict_precedes_runtime_floor_and_container_start(
        self,
    ):
        baseline = self.seed()
        engine = {"PATH": "/usr/bin", "USER": "synthetic-engine"}
        args = box.parser().parse_args(["start"])
        with (
            self.synthetic_admission(),
            patch.object(guard, "_official_digest", return_value=DIGEST),
            guard.admit(
                box, self.path, self.data, args, baseline, engine_env=engine
            ) as scope,
            patch.object(
                box, "container_env", return_value={"USER": "synthetic-workspace"}
            ),
            patch.object(box, "check_private_output"),
            patch.object(scope, "begin") as begin,
            patch.object(scope, "start") as start,
            self.assertRaisesRegex(box.BoxError, "overlaps the bound Podman engine"),
        ):
            box.launch_environment(self.path, self.data, args)
        begin.assert_not_called()
        start.assert_not_called()
        self.assertEqual(guard.load(box, self.path), baseline)
        self.assertEqual(box.read_json(self.path)["opencode_version"], OLD)

    def test_guarded_upgrade_warns_without_probe_and_publishes_floor_before_open(self):
        previous = self.seed()
        with (
            self.synthetic_admission("2.4.2"),
            patch.object(
                native_preflight, "check", side_effect=native_preflight.Refusal("sdk")
            ) as check,
            patch.object(guard, "_official_digest", return_value=DIGEST) as official,
            contextlib.redirect_stderr(io.StringIO()) as warning,
        ):
            with guard.admit(box, self.path, self.data, self.args(), previous) as scope:
                self.assertEqual(native_runtime_guard.load(self.path), previous)
                scope.begin(box, self.data)
                self.assertEqual(native_runtime_guard.load(self.path), scope.record)
                self.assertFalse(scope.record.ready)
                self.assertEqual(scope.record.version, "2.4.2")
                self.assertEqual(scope.record.digest, self.binary.digest)
            check.assert_not_called()
            official.assert_called_once_with(box, "2.4.2", self.binary.digest)
            self.assertIn(
                "Continuing with runtime and workspace verification", warning.getvalue()
            )
        with (
            self.synthetic_admission(OLD),
            self.assertRaisesRegex(box.BoxError, "will not launch below"),
        ):
            with guard.admit(
                box,
                self.path,
                self.data,
                self.args(),
                native_runtime_guard.load(self.path),
            ):
                self.fail("an older binary passed the durable version floor")

    def test_artifact_mismatch_cannot_strand_a_protected_workspace(self):
        previous = self.seed()
        with (
            self.synthetic_admission("2.4.2"),
            patch.object(
                box,
                "run",
                return_value=subprocess.CompletedProcess([], 0, "0" * 64 + "\n"),
            ) as download,
            patch.object(native_preflight, "check") as probe,
            self.assertRaisesRegex(
                box.BoxError, "existing protected runtime was not changed"
            ),
        ):
            with guard.admit(box, self.path, self.data, self.args(), previous):
                self.fail("unverified artifact reached the workspace")
        self.assertEqual(native_runtime_guard.load(self.path), previous)
        self.assertEqual(
            download.call_args.kwargs["env"],
            {
                "PATH": guard._HOST_PROBE_PATH,
                "LANG": "C.UTF-8",
            },
        )
        probe.assert_not_called()

    def test_explicit_recheck_of_a_pending_floor_is_not_skipped(self):
        previous = self.seed(ready=False)
        with (
            self.synthetic_admission(OLD),
            patch.object(
                native_preflight, "check", side_effect=native_preflight.Refusal("sdk")
            ) as check,
            self.assertRaisesRegex(box.BoxError, "isolated preflight did not pass"),
        ):
            with guard.admit(
                box, self.path, self.data, self.args(runtime_guard=True), previous
            ):
                self.fail("explicit isolated check was skipped")
        check.assert_called_once_with(box, OLD)
        self.assertEqual(native_runtime_guard.load(self.path), previous)

    def test_stop_after_probe_cannot_publish_new_floor(self):
        previous = self.seed()
        with (
            self.synthetic_admission(),
            patch.object(native_preflight, "check", return_value=DIGEST),
        ):
            with guard.admit(
                box, self.path, self.data, self.args(runtime_guard=True), previous
            ) as scope:
                workspace_control.request_stop(self.path)
                with self.assertRaisesRegex(box.BoxError, "Stop was requested"):
                    scope.begin(box, self.data)
        self.assertEqual(native_runtime_guard.load(self.path), previous)

    def test_stop_during_final_host_check_preserves_existing_floor(self):
        self.record = replace(self.record, digest="a" * 64)
        previous = self.seed()
        stamp = guard.guard_stamp(box, self.path)

        def verify_host(_box):
            workspace_control.request_stop(self.path)
            return "/pinned/native/opencode"

        with (
            self.synthetic_admission(),
            patch.object(native_preflight, "check", return_value=DIGEST),
            guard.admit(
                box, self.path, self.data, self.args(runtime_guard=True), previous
            ) as scope,
            patch.object(guard.HostBinary, "command", side_effect=verify_host),
            self.assertRaisesRegex(box.BoxError, "Stop was requested"),
        ):
            scope.begin(box, self.data)

        self.assertFalse(workspace_control.unchanged(self.path, scope.stop_token))
        workspace_control.require_certain(self.path)
        self.assertEqual(native_runtime_guard.load(self.path), previous)
        self.assertEqual(guard.guard_stamp(box, self.path), stamp)

    def test_stop_cannot_publish_while_pending_floor_is_written(self):
        self.record = replace(self.record, digest="a" * 64)
        previous = self.seed()
        publish = native_runtime_guard.publish
        retirement_gate = workspace_control.retirement_gate

        def publish_with_competing_stop(path, old, pending):
            # Use a second lock descriptor and a zero deadline so this
            # competing stop cannot wait for the publication callback.
            with (
                patch.object(
                    workspace_control,
                    "retirement_gate",
                    side_effect=lambda path: retirement_gate(path, timeout=0),
                ),
                self.assertRaises(workspace_control.ControlError) as refused,
            ):
                workspace_control.request_stop(path)
            self.assertEqual(refused.exception.category, "control-timeout")
            publish(path, old, pending)

        with (
            self.synthetic_admission(),
            patch.object(native_preflight, "check", return_value=DIGEST),
            guard.admit(
                box, self.path, self.data, self.args(runtime_guard=True), previous
            ) as scope,
            patch.object(
                native_runtime_guard, "publish", side_effect=publish_with_competing_stop
            ) as publication,
        ):
            scope.begin(box, self.data)
            publication.assert_called_once_with(self.path, previous, scope.record)
            self.assertFalse(scope.record.ready)
            self.assertTrue(workspace_control.unchanged(self.path, scope.stop_token))
            self.assertNotEqual(
                workspace_control.request_stop(self.path), scope.stop_token
            )
        self.assertEqual(native_runtime_guard.load(self.path), scope.record)

    def test_explicit_stop_publishes_intent_before_reading_guard_state(self):
        baseline = self.seed()
        token = workspace_control.capture(self.path)
        load_guard = native_runtime_guard.load

        def guarded_record(path):
            self.assertEqual(path, self.path)
            self.assertFalse(workspace_control.unchanged(self.path, token))
            with self.assertRaises(workspace_control.ControlError):
                with workspace_control.admission(path, timeout=0):
                    self.fail("Guard read was outside lifecycle admission.")
            self.assertEqual(record := load_guard(path), baseline)
            return record

        with (
            patch.object(box, "check_backend") as backend,
            patch.object(box, "state_root", return_value=self.root),
            patch.object(box, "find_workspace", return_value=(self.path, self.data)),
            patch.object(
                native_runtime_guard, "load", side_effect=guarded_record
            ) as load,
            patch.object(guard.entrypoint_migration, "require_local_engine"),
            patch.object(
                box,
                "inspect_owned",
                return_value={
                    "Id": CONTAINER,
                    "State": {
                        "Status": "exited",
                        "Running": False,
                        "Paused": False,
                        "Restarting": False,
                        "Pid": 0,
                    },
                },
            ),
            patch.object(box, "stop_container") as stop,
        ):
            self.assertEqual(box.main(["stop", "--project", str(self.project)]), 0)
        load.assert_called_once_with(self.path)
        backend.assert_not_called()
        stop.assert_not_called()

    def test_live_config_copy_cannot_spawn_after_stop_is_published(self):
        baseline = self.seed()

        def config(*_args, **_kwargs):
            workspace_control.request_stop(self.path)
            return b"synthetic config copy payload"

        with (
            self.synthetic_admission(OLD),
            guard.admit(box, self.path, self.data, self.args(), baseline),
            patch.object(box, "ensure_opencode_version"),
            patch.object(box, "config_archive", side_effect=config),
            patch.object(
                box, "run"
            ),  # The earlier seed command must not run in this fixture.
            patch.object(subprocess, "Popen") as spawn,
            self.assertRaisesRegex(box.BoxError, "Stop was requested"),
        ):
            box.prepare_runtime(self.path, self.data, OLD)
        spawn.assert_not_called()

    def test_guarded_sync_does_not_open_the_unbound_history_source_lease(self):
        baseline = self.seed()
        args = box.parser().parse_args(["sync"])
        with (
            self.synthetic_admission(OLD),
            guard.admit(box, self.path, self.data, args, baseline) as scope,
            patch.object(guard.Admission, "start", return_value=None),
            patch.object(box, "check_private_output"),
            patch.object(box, "prepare_runtime"),
            patch.object(workspace_service, "history_source") as lease,
            patch.object(box, "sync_sessions") as sync,
            patch.object(box, "stop_container"),
        ):
            self.assertEqual(box.launch_environment(self.path, self.data, args), 0)
            self.assertTrue(scope.launching)
        lease.assert_not_called()
        sync.assert_called_once_with(self.path, self.data, announce=False)

    def test_guarded_owner_matches_authenticated_native_info_not_the_lease_frame(self):
        connection = {"url": "http://127.0.0.1:49152", "password": "synthetic-only"}
        with patch.object(
            workspace_service, "api", return_value={"version": NEW}
        ) as api:
            workspace_service.confirm_guarded_owner(
                box, self.data, connection, NEW, time.monotonic() + 30
            )
        api.assert_called_once_with(
            box, self.data, connection, "GET", "/api/info", timeout=10
        )
        with (
            patch.object(workspace_service, "api", return_value={"version": OLD}),
            self.assertRaisesRegex(box.BoxError, "readiness did not match"),
        ):
            workspace_service.confirm_guarded_owner(
                box, self.data, connection, NEW, time.monotonic() + 30
            )
        with (
            patch.object(workspace_service, "api", return_value={"version": NEW}),
            patch.object(workspace_service.time, "monotonic", side_effect=[40, 50]),
            self.assertRaisesRegex(box.BoxError, "readiness expired"),
        ):
            workspace_service.confirm_guarded_owner(box, self.data, connection, NEW, 50)

    def test_stop_during_final_owner_host_check_does_not_mark_floor_ready(self):
        with (
            self.synthetic_admission(),
            patch.object(native_preflight, "check", return_value=DIGEST),
            guard.admit(box, self.path, self.data, self.args(), None) as scope,
        ):
            scope.begin(box, self.data)
            pending = scope.record

            def verify_host(_box):
                workspace_control.request_stop(self.path)
                return "/pinned/native/opencode"

            with (
                patch.object(guard.HostBinary, "command", side_effect=verify_host),
                self.assertRaisesRegex(box.BoxError, "Stop was requested"),
            ):
                scope.ready(box, self.data)

        self.assertFalse(pending.ready)
        self.assertEqual(scope.record, pending)
        self.assertEqual(native_runtime_guard.load(self.path), pending)

    def test_stop_cannot_publish_while_ready_floor_is_written(self):
        publish = native_runtime_guard.publish
        retirement_gate = workspace_control.retirement_gate

        def publish_with_competing_stop(path, pending, ready):
            with (
                patch.object(
                    workspace_control,
                    "retirement_gate",
                    side_effect=lambda path: retirement_gate(path, timeout=0),
                ),
                self.assertRaises(workspace_control.ControlError) as refused,
            ):
                workspace_control.request_stop(path)
            self.assertEqual(refused.exception.category, "control-timeout")
            publish(path, pending, ready)

        with (
            self.synthetic_admission(),
            patch.object(native_preflight, "check", return_value=DIGEST),
            guard.admit(box, self.path, self.data, self.args(), None) as scope,
        ):
            scope.begin(box, self.data)
            pending = scope.record
            with patch.object(
                native_runtime_guard, "publish", side_effect=publish_with_competing_stop
            ) as publication:
                scope.ready(box, self.data)
                publication.assert_called_once_with(self.path, pending, scope.record)
            self.assertTrue(scope.record.ready)
            self.assertTrue(workspace_control.unchanged(self.path, scope.stop_token))
            self.assertNotEqual(
                workspace_control.request_stop(self.path), scope.stop_token
            )
        self.assertEqual(native_runtime_guard.load(self.path), scope.record)

    def test_real_owner_signal_completes_receipt_and_warm_launch_skips_probe(self):
        with (
            self.synthetic_admission(),
            patch.object(native_preflight, "check", return_value=DIGEST) as check,
        ):
            with guard.admit(box, self.path, self.data, self.args(), None) as scope:
                scope.begin(box, self.data)
                scope.ready(box, self.data)
            confirmed = native_runtime_guard.load(self.path)
            self.assertTrue(confirmed.ready)
            with guard.admit(box, self.path, self.data, self.args(), confirmed) as warm:
                warm.begin(box, self.data)
                command = box.host_command(
                    {**self.data, "opencode_version": NEW}, "auth", "export"
                )
                self.assertEqual(command[0], "/pinned/native/opencode")
                with self.assertRaisesRegex(box.BoxError, "does not match"):
                    box.host_command(self.data, "auth", "export")
                stamp = guard.guard_stamp(box, self.path)

                def verify_host(_box):
                    workspace_control.request_stop(self.path)
                    return "/pinned/native/opencode"

                with (
                    patch.object(guard.HostBinary, "command", side_effect=verify_host),
                    self.assertRaisesRegex(box.BoxError, "Stop was requested"),
                ):
                    warm.ready(box, self.data)
                self.assertEqual(guard.guard_stamp(box, self.path), stamp)
            check.assert_called_once_with(box, NEW)

    def test_no_mutating_alternate_route_on_version_upgrade(self):
        for command, options in (
            ("reset", {}),
            ("sync", {}),
            ("web", {}),
            ("purge", {"all": False, "delete_sessions": False}),
            ("terminal", {"maintenance": True}),
            ("start", {"import_session": "ses_synthetic"}),
        ):
            with (
                self.subTest(command=command, options=options),
                self.synthetic_admission(),
                patch.object(native_preflight, "check") as check,
                self.assertRaises(box.BoxError),
            ):
                with guard.admit(
                    box, self.path, self.data, self.args(command, **options), None
                ):
                    self.fail("unsupported transition route reached live preparation")
            check.assert_not_called()

    def test_pinned_descriptor_executes_and_does_not_resolve_path_again(self):
        # Use a system ELF and a shell builtin, independent of how a distro
        # dispatches external coreutils applets. Keep the executable's basename
        # and argv[0] aligned for a shell provided by a multicall binary.
        source = Path("/bin/sh")
        self.assertTrue(source.is_file())
        actual = self.root / "sh"
        with source.open("rb") as stream, actual.open("xb") as target:
            size = os.fstat(stream.fileno()).st_size
            self.assertLessEqual(size, min(8 * 1024 * 1024, guard._MAX_BINARY))
            self.assertEqual(stream.read(4), b"\x7fELF", "system sh must be an ELF")
            stream.seek(0)
            while size:
                block = stream.read(min(size, 1024 * 1024))
                self.assertTrue(block, "system sh changed during the fixture copy")
                target.write(block)
                size -= len(block)
            self.assertEqual(stream.read(1), b"")
        actual.chmod(0o700)
        alias = self.root / "opencode"
        alias.symlink_to(actual.name)
        with patch.object(guard.shutil, "which", return_value=str(alias)) as which:
            with guard.pinned_host(box) as selected:
                # Remove the lookup alias without changing the pinned inode.
                alias.unlink()
                command = selected.command(box)
                self.assertEqual(command, f"/proc/{os.getpid()}/fd/{selected.fd}")
                result = subprocess.run(
                    ["sh", "-c", "echo pinned"],
                    executable=command,
                    env={"PATH": str(self.root / "missing-bin")},
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(result.returncode, 0, result.stderr[:512])
                self.assertEqual(result.stdout, "pinned\n")
            which.assert_called_once_with("opencode")

    def test_isolated_release_read_does_not_inherit_config_or_credentials(self):
        with (
            patch.dict(
                os.environ,
                {
                    "OPENAI_API_KEY": "synthetic-only",
                    "OPENCODE_CONFIG": "/synthetic/config",
                },
            ),
            patch.object(
                box, "run", return_value=subprocess.CompletedProcess([], 0, NEW + "\n")
            ) as run,
        ):
            self.assertEqual(box.detect_opencode_release(isolated=True), NEW)
        options = run.call_args.kwargs
        self.assertNotIn("OPENAI_API_KEY", options["env"])
        self.assertNotIn("OPENCODE_CONFIG", options["env"])
        self.assertEqual(options["cwd"], options["env"]["HOME"])
        self.assertNotEqual(options["cwd"], self.project)

    def test_in_container_bridge_exec_binds_verified_native_through_parent_fd(self):
        actual = Path(sys.executable).resolve(strict=True)
        prefix = self.root / "runtime"
        target = prefix / "lib/node_modules/@opencode/cli/bin/opencode.exe"
        target.parent.mkdir(parents=True)
        shutil.copyfile(actual, target)
        target.chmod(0o700)
        alias = prefix / "bin/opencode"
        alias.parent.mkdir()
        alias.symlink_to("../lib/node_modules/@opencode/cli/bin/opencode.exe")
        proof = hashlib.sha256(target.read_bytes()).hexdigest()
        bridge = "import subprocess,sys; print(subprocess.check_output([sys.argv[1], '--version'], text=True).strip())"
        marker = self.root / "shadow-executed"
        shadow = alias.with_name("python3")
        shadow.write_text(f"#!/bin/sh\n: > '{marker}'\nexit 41\n")
        shadow.chmod(0o700)
        environment = {"PATH": str(alias.parent) + ":/usr/bin:/bin"}
        arguments = ["python3", "-c", bridge, str(alias)]
        with patch.object(guard, "PREFIX", str(prefix)):
            command = guard.bound_command(arguments, proof)
            wrong = guard.bound_command(arguments, "0" * 64)
        self.assertNotIn("python3", command)
        result = subprocess.run(
            command, env=environment, capture_output=True, text=True, timeout=15
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Python ", result.stdout)
        blocked = subprocess.run(
            wrong, env=environment, capture_output=True, text=True, timeout=15
        )
        self.assertEqual(blocked.returncode, 126)
        self.assertEqual(blocked.stdout, "")
        self.assertFalse(marker.exists())

    def test_existing_guarded_owner_binds_noninteractive_native_helpers(self):
        digest = "d" * 64
        connection = {
            "url": "http://127.0.0.1:48231",
            "password": "fixture",
            "_runtime_container": "a" * 64,
            "_runtime_digest": digest,
        }
        source = (box.PACKAGE / "opencode_v2_io.py").read_text()
        command = box.workspace_service.client_command(
            box,
            self.data,
            connection,
            ["python3", "-c", source, "sessions", box.CONTAINER_OPENCODE],
        )
        self.assertNotIn("python3", command)
        self.assertEqual(command.count("/usr/bin/python3"), 3)
        self.assertIn(digest, command)
        self.assertTrue(
            any(
                "PATH" in item and "/opt/oc-box/runtime/bin" in item for item in command
            )
        )

    def test_live_install_is_scriptless_and_does_not_read_workspace_npm_config(self):
        prefix = str(self.root / "install-prefix")
        with (
            patch.object(sys, "argv", ["<guarded installer>", prefix, NEW]),
            patch.object(
                subprocess, "run", return_value=subprocess.CompletedProcess([], 0)
            ) as run,
            self.assertRaises(SystemExit) as completed,
        ):
            exec(guard._INSTALL_SOURCE, {})
        self.assertEqual(completed.exception.code, 0)
        command = run.call_args.args[0]
        self.assertIn("--ignore-scripts", command)
        self.assertIn(f"@opencode/cli@{NEW}", command)
        options = run.call_args.kwargs
        self.assertEqual(options["cwd"], "/")
        self.assertEqual(set(options["env"]), {"HOME", "PATH", "LANG"})
        self.assertEqual(options["env"]["PATH"], "/usr/local/bin:/usr/bin:/bin")
        self.assertIn("--userconfig=" + options["env"]["HOME"] + "/user.npmrc", command)
        self.assertIn("--globalconfig=/dev/null", command)

    def test_slot_layout_inspect_mount_probe_binding_and_no_npm_install(self):
        ident = self.data["id"]
        slot_name = "oc-box-slots-" + ident
        slot_source = str(self.root / "slot-volume")
        home_source = str(self.root / "home-volume")
        project = str(self.project)
        slot_data = {**self.data, "slot_volume": slot_name}
        box.atomic_json(self.path, slot_data)
        recovery = guard.history_recovery
        info = {
            "Id": CONTAINER,
            "State": {"Status": "exited", "Running": False, "Paused": False, "Pid": 0},
            "Mounts": [
                {"Type": "bind", "Source": project, "Destination": project},
                {
                    "Type": "volume",
                    "Name": VOLUME,
                    "Source": home_source,
                    "Destination": slot_data["home"],
                },
                {
                    "Type": "volume",
                    "Name": slot_name,
                    "Source": slot_source,
                    "Destination": "/opt/oc-box/runtime/.oc-box-native-slots",
                    "RW": False,
                },
            ],
            "Config": {
                "Labels": {box.LABEL: ident},
                "Entrypoint": [recovery.PASSIVE_ENTRYPOINT],
                "Cmd": ["-c", recovery.PASSIVE_COMMAND],
                "Env": ["PATH=" + recovery.history_reader.PATH],
            },
            "HostConfig": {"PidMode": "private"},
        }
        home_vol = {
            "Name": VOLUME,
            "Mountpoint": home_source,
            "Driver": "local",
            "Labels": {box.LABEL: ident},
        }
        slot_vol = {
            "Name": slot_name,
            "Mountpoint": slot_source,
            "Driver": "local",
            "Labels": {box.LABEL: ident, "io.oc-box.role": "runtime-slots"},
        }

        def fake_podman(*args, **kwargs):
            if args[-2:] == ("inspect", VOLUME):
                return subprocess.CompletedProcess(args, 0, json.dumps([home_vol]), "")
            if args[-2:] == ("inspect", slot_name):
                return subprocess.CompletedProcess(args, 0, json.dumps([slot_vol]), "")
            return subprocess.CompletedProcess(args, 0, DIGEST + "\n", "")

        with (
            patch.object(box, "validate_project", return_value=self.project),
            patch.object(box, "find_workspace", return_value=(self.path, slot_data)),
            patch.object(guard.workspace_identity, "same_project", return_value=True),
            patch.object(box, "inspect_owned", return_value=info),
            patch.object(box, "podman", side_effect=fake_podman),
        ):
            cid, sig = guard._inspect(
                box,
                self.path,
                slot_data,
                running=False,
                layout=native_runtime_guard.SLOT_LAYOUT,
            )
            self.assertEqual(cid, CONTAINER)
            self.assertEqual(
                sig[4:], (slot_source, "/opt/oc-box/runtime/.oc-box-native-slots")
            )

            # RW slot mount must refuse.
            bad_info = json.loads(json.dumps(info))
            bad_info["Mounts"][2]["RW"] = True
            with (
                patch.object(box, "inspect_owned", return_value=bad_info),
                self.assertRaisesRegex(box.BoxError, "container-mounts"),
            ):
                guard._inspect(
                    box,
                    self.path,
                    slot_data,
                    running=False,
                    layout=native_runtime_guard.SLOT_LAYOUT,
                )

            # SubPath or IdMappings on slot mount must refuse.
            for extra in ({"SubPath": "nested"}, {"IdMappings": {"Uids": []}}):
                bad_info = json.loads(json.dumps(info))
                bad_info["Mounts"][2].update(extra)
                with (
                    patch.object(box, "inspect_owned", return_value=bad_info),
                    self.assertRaisesRegex(box.BoxError, "container-mounts"),
                ):
                    guard._inspect(
                        box,
                        self.path,
                        slot_data,
                        running=False,
                        layout=native_runtime_guard.SLOT_LAYOUT,
                    )

            # Schema-1 must stay strictly 2-mount (3rd mount refused).
            with (
                patch.object(
                    box, "find_workspace", return_value=(self.path, self.data)
                ),
                self.assertRaisesRegex(box.BoxError, "container-mounts"),
            ):
                guard._inspect(box, self.path, self.data, running=False)

        # bound_command with SLOT_LAYOUT passes --slot; LEGACY_LAYOUT omits it.
        cmd_slot = guard.bound_command(
            [guard.PREFIX + "/bin/opencode", "--version"],
            DIGEST,
            layout=native_runtime_guard.SLOT_LAYOUT,
        )
        self.assertIn("--slot", cmd_slot)
        cmd_legacy = guard.bound_command(
            [guard.PREFIX + "/bin/opencode", "--version"], DIGEST
        )
        self.assertNotIn("--slot", cmd_legacy)

        # Active SLOT_LAYOUT Admission: Admission.start probes ST_RDONLY, container_digest
        # passes --slot, and install_container + ensure_opencode_version NEVER run npm install!
        slot_rec = native_runtime_guard.Record(
            CONTAINER,
            VOLUME,
            OLD,
            DIGEST,
            True,
            native_runtime_guard.SLOT_LAYOUT,
            slot_name,
        )
        token = workspace_control.capture(self.path)
        scope = guard.Admission(
            self.path,
            self.binary,
            slot_rec,
            slot_rec,
            (
                CONTAINER,
                (
                    project,
                    project,
                    home_source,
                    slot_data["home"],
                    slot_source,
                    "/opt/oc-box/runtime/.oc-box-native-slots",
                ),
            ),
            token,
            False,
        )
        marker = guard._ACTIVE.set(scope)
        try:
            with patch.object(box, "podman", side_effect=fake_podman) as pod:
                self.assertEqual(guard.container_digest(box, slot_data), DIGEST)
                self.assertIn("--slot", pod.call_args.args)
                guard.verify_container(box, slot_data)

            with self.assertRaisesRegex(box.BoxError, "forbidden for digest-slot"):
                guard.install_container(box, slot_data)
            with self.assertRaisesRegex(box.BoxError, "forbidden for digest-slot"):
                guard.container_digest(box, slot_data, materialize=True)
            with (
                patch.object(guard, "container_digest", return_value="0" * 64),
                patch.object(guard, "install_container") as installer,
                self.assertRaisesRegex(box.BoxError, "forbidden for digest-slot"),
            ):
                box.ensure_opencode_version(slot_data, OLD)
            installer.assert_not_called()

            # Admission.start runs ST_RDONLY probe on SLOT_ROOT for SLOT_LAYOUT.
            ran = []
            with (
                patch.object(scope, "require_live"),
                patch.object(box, "check_resource_controllers"),
                patch.object(box, "podman"),
                patch.object(box, "inspect_owned", return_value=info),
                patch.object(
                    box, "run", side_effect=lambda cmd, **kw: ran.append(list(cmd))
                ),
            ):
                scope.start(box, slot_data)
            self.assertEqual(len(ran), 2)
            self.assertIn("/opt/oc-box/runtime/.oc-box-native-slots", ran[1])
            self.assertTrue(any("ST_RDONLY" in part for part in ran[1]))

            # Initial bootstrap (data["ready"] is False) runs /bin/sh slot-dir check in
            # start() (no /usr/bin/python3 yet) and verify_slot_mount() runs ST_RDONLY probe.
            fresh_slot = {**slot_data, "ready": False}
            ran.clear()
            with (
                patch.object(scope, "require_live"),
                patch.object(box, "check_resource_controllers"),
                patch.object(box, "podman"),
                patch.object(box, "inspect_owned", return_value=info),
                patch.object(
                    box, "run", side_effect=lambda cmd, **kw: ran.append(list(cmd))
                ),
            ):
                scope.start(box, fresh_slot)
                scope.verify_slot_mount(box, fresh_slot)
            self.assertEqual(len(ran), 3)
            self.assertIn("/bin/sh", ran[1])
            self.assertIn("/opt/oc-box/runtime/.oc-box-native-slots", ran[1])
            self.assertIn("/usr/bin/python3", ran[2])
            self.assertTrue(any("ST_RDONLY" in part for part in ran[2]))
        finally:
            guard._ACTIVE.reset(marker)

        # bind_client propagates _runtime_layout into client_command.
        pending = replace(slot_rec, ready=False)
        native_runtime_guard.publish(self.path, None, pending)
        native_runtime_guard.publish(self.path, pending, slot_rec)
        connection = {
            "url": "http://127.0.0.1:4096",
            "password": "p" * 40,
            "version": OLD,
            "workspace": ident,
        }
        with patch.object(guard, "_inspect", return_value=(CONTAINER, ())):
            guard.bind_client(box, self.path, slot_data, connection)
        self.assertEqual(
            connection["_runtime_layout"], native_runtime_guard.SLOT_LAYOUT
        )
        client_cmd = workspace_service.client_command(
            box, slot_data, connection, [box.CONTAINER_OPENCODE, "--version"]
        )
        self.assertIn("--slot", client_cmd)

    def test_runtime_slots_cli_refusals_and_existing_schema1_protection(self):
        # Non-start commands and incompatible flags must fail closed before backend/workspace work.
        bad_invocations = [
            ["sync", "--runtime-slots"],
            ["reset", "--runtime-slots"],
            ["terminal", "--runtime-slots"],
            ["purge", "--runtime-slots"],
            ["stop", "--runtime-slots"],
            ["--runtime-slots", "web"],
            ["start", "--runtime-slots", "--status"],
            ["start", "--runtime-slots", "--version"],
            ["start", "--runtime-slots", "--distro", "alpine"],
            ["start", "--runtime-slots", "--import-session", "ses_abc123"],
            ["start", "--runtime-slots", "--device", "/dev/kvm:rw"],
            ["start", "--runtime-slots", "--clear-devices"],
            ["start", "--runtime-slots", "--podman-arg=--cpus=2"],
            ["start", "--runtime-slots", "--clear-podman-args"],
            ["start", "--runtime-slots", "--convert-legacy-container"],
            ["start", "--runtime-slots", "--rebuild-legacy-container"],
        ]
        for argv in bad_invocations:
            with (
                self.subTest(argv=argv),
                patch.object(box, "check_backend") as backend,
                patch.object(box, "find_workspace") as lookup,
                self.assertRaises(box.BoxError),
            ):
                box.main(argv)
            backend.assert_not_called()
            lookup.assert_not_called()

        # Refused on attach to an active V2 workspace (both standard and slotted).
        before_attach = self.path.read_bytes()
        try:
            for slot_vol in (
                None,
                guard.runtime_slot.slot_volume_name(self.data["id"]),
            ):
                data = {
                    **self.data,
                    **({"slot_volume": slot_vol} if slot_vol else {}),
                }
                self.path.write_text(json.dumps(data))
                with (
                    self.subTest(attach_slot=slot_vol is not None),
                    patch.object(box, "check_backend"),
                    patch.object(box, "state_root", return_value=self.root),
                    patch.object(box, "find_workspace", return_value=(self.path, data)),
                    patch.object(
                        workspace_service, "controller_running", return_value=True
                    ),
                    patch.object(workspace_service, "attach") as attach,
                    self.assertRaisesRegex(box.BoxError, "active V2 workspace"),
                ):
                    box.main(
                        ["start", "--project", str(self.project), "--runtime-slots"]
                    )
                attach.assert_not_called()
        finally:
            self.path.write_bytes(before_attach)

        # Refused on an already-created existing schema-1 workspace without slot_volume.
        before = self.path.read_bytes()
        with (
            patch.object(box, "check_backend"),
            patch.object(box, "state_root", return_value=self.root),
            patch.object(box, "find_workspace", return_value=(self.path, self.data)),
            patch.object(workspace_service, "controller_running", return_value=False),
            patch.object(guard, "admit") as admit,
            patch.object(box, "create_container") as create,
            patch.object(box, "launch") as launch,
            self.assertRaisesRegex(box.BoxError, "existing standard workspace"),
        ):
            box.main(["start", "--project", str(self.project), "--runtime-slots"])
        admit.assert_not_called()
        create.assert_not_called()
        launch.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)

        # Refused on a brand-new workspace when host OpenCode is V1 (before create_workspace!).
        with (
            patch.object(box, "check_backend"),
            patch.object(box, "state_root", return_value=self.root / "state"),
            patch.object(box, "find_workspace", return_value=(None, None)),
            patch.object(box, "detect_opencode_release", return_value="1.19.5"),
            patch.object(box, "create_workspace") as create_ws,
            self.assertRaisesRegex(box.BoxError, "OpenCode 2.x"),
        ):
            box.main(["start", "--project", str(self.project), "--runtime-slots"])
        create_ws.assert_not_called()

        # Refused on a brand-new workspace when host_default() resolves to Alpine.
        with (
            patch.object(box, "check_backend"),
            patch.object(box, "state_root", return_value=self.root / "state"),
            patch.object(box, "find_workspace", return_value=(None, None)),
            patch.object(box, "detect_opencode_release", return_value=OLD),
            patch.object(box, "host_default", return_value="alpine"),
            patch.object(box, "create_workspace") as create_ws,
            self.assertRaisesRegex(box.BoxError, "Alpine"),
        ):
            box.main(["start", "--project", str(self.project), "--runtime-slots"])
        create_ws.assert_not_called()

    def test_fresh_slot_workspace_bootstrap_admits_start_and_refuses_web_sync_and_legacy_unready(
        self,
    ):
        ident = self.data["id"]
        slot_name = guard.runtime_slot.slot_volume_name(ident)
        project = str(self.project)
        home_source = str(self.root / "vol-home")
        slot_source = str(self.root / "vol-slot")
        fresh_slot_data = {
            **self.data,
            "ready": False,
            "slot_volume": slot_name,
        }
        box.atomic_json(self.path, fresh_slot_data)

        created_info = {
            "Id": CONTAINER,
            "Name": fresh_slot_data["container"],
            "State": {
                "Running": False,
                "Paused": False,
                "Restarting": False,
                "Dead": False,
                "Pid": 0,
                "ConmonPid": 0,
                "Status": "created",
            },
            "Config": {
                "Labels": {box.LABEL: ident, "io.oc-box.managed": "true"},
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "exec /bin/sleep infinity"],
                "User": "0:0",
                "WorkingDir": project,
                "Env": [f"HOME={fresh_slot_data['home']}"],
            },
            "HostConfig": {"Devices": []},
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": project,
                    "Destination": project,
                    "RW": True,
                },
                {
                    "Type": "volume",
                    "Name": VOLUME,
                    "Source": home_source,
                    "Destination": fresh_slot_data["home"],
                    "RW": True,
                },
                {
                    "Type": "volume",
                    "Name": slot_name,
                    "Source": slot_source,
                    "Destination": guard.runtime_slot.SLOT_ROOT,
                    "RW": False,
                    "Mode": "ro,Z,nocopy,nosuid,nodev",
                    "Options": ["ro", "Z", "nocopy", "nosuid", "nodev"],
                },
            ],
        }

        def fake_podman(*args, **kwargs):
            if "volume" in args and "inspect" in args:
                vol = args[-1]
                if vol == VOLUME:
                    return SimpleNamespace(
                        returncode=0,
                        stdout=json.dumps(
                            [
                                {
                                    "Name": VOLUME,
                                    "Driver": "local",
                                    "Labels": {box.LABEL: ident},
                                    "Mountpoint": home_source,
                                }
                            ]
                        ),
                    )
                if vol == slot_name:
                    return SimpleNamespace(
                        returncode=0,
                        stdout=json.dumps(
                            [
                                {
                                    "Name": slot_name,
                                    "Driver": "local",
                                    "Scope": "local",
                                    "Anonymous": False,
                                    "Options": {},
                                    "Labels": {
                                        box.LABEL: ident,
                                        guard.runtime_slot.ROLE_LABEL: guard.runtime_slot.SLOT_ROLE,
                                    },
                                    "Mountpoint": slot_source,
                                }
                            ]
                        ),
                    )
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        # 1. Fresh digest-slot workspace (ready=False, previous=None, command="start") IS admitted cleanly!
        with (
            self.synthetic_admission(OLD),
            patch.object(guard, "purge_blocker", side_effect=AssertionError),
            patch.object(
                box, "find_workspace", return_value=(self.path, fresh_slot_data)
            ),
            patch.object(box, "inspect_owned", return_value=created_info),
            patch.object(box, "podman", side_effect=fake_podman),
            patch.object(native_preflight, "check", return_value=DIGEST),
        ):
            with guard.admit(
                box, self.path, fresh_slot_data, self.args(command="start"), None
            ) as scope:
                self.assertEqual(scope.record.layout, native_runtime_guard.SLOT_LAYOUT)
                self.assertEqual(scope.record.slot_volume, slot_name)
                self.assertFalse(scope.record.ready)
                self.assertTrue(scope.transition)

        # 2. web and sync MUST still refuse ready=False on a slot workspace!
        for cmd in ("web", "sync"):
            with (
                self.subTest(command=cmd),
                self.assertRaisesRegex(box.BoxError, "completed setup"),
            ):
                with guard.admit(
                    box, self.path, fresh_slot_data, self.args(command=cmd), None
                ):
                    self.fail(f"{cmd} unexpectedly admitted unready slot workspace")

        # 3. Schema-1 workspace (no slot_volume) MUST still refuse ready=False on start!
        unready_legacy = {**self.data, "ready": False}
        box.atomic_json(self.path, unready_legacy)
        with self.assertRaisesRegex(box.BoxError, "completed setup"):
            with guard.admit(
                box, self.path, unready_legacy, self.args(command="start"), None
            ):
                self.fail("unready schema-1 workspace was unexpectedly admitted")

        # 4. Brand-new `oc-box start --runtime-slots` creates workspace + slot container,
        #    admits SLOT_LAYOUT, and invokes launch on stock Podman without --runtime!
        box.atomic_json(self.path, self.data)
        new_project = self.root / "fresh-slot-project"
        new_project.mkdir()
        ws_dir = self.root / "workspaces" / ident
        ws_path = ws_dir / "workspace.json"
        created_state = {}

        def fake_create_workspace(project_path, distro, *, extra=None):
            ws_dir.mkdir(parents=True, exist_ok=True)
            data = {
                "version": 2,
                "id": ident,
                "project": str(project_path),
                "distro": distro,
                "image": box.DISTROS[distro][0],
                "container": "oc-box-" + ident,
                "home_volume": VOLUME,
                "home": str(self.root / "home"),
                "created": 1700000000,
                "cpus": "4",
                "memory": "8g",
                "pids": 2048,
            }
            if extra:
                data.update(extra(ident) if callable(extra) else extra)
            box.atomic_json(ws_path, data)
            created_state["path"] = ws_path
            created_state["data"] = data
            return ws_path, data

        def fake_find_workspace(project_arg=None, workspace_arg=None, **_):
            if workspace_arg == ident and ws_path.is_file():
                return ws_path, box.read_json(ws_path)
            return None, None

        create_calls = []

        def fake_create_container(
            path_arg, data_arg, *, environment=None, slot_volume=None
        ):
            create_calls.append((path_arg, slot_volume, dict(data_arg)))
            data_arg["slot_volume"] = slot_volume
            data_arg["ready"] = False
            box.atomic_json(path_arg, data_arg)

        admit_calls = []

        @contextlib.contextmanager
        def fake_admit(module, path_arg, data_arg, args_arg, prev_arg, **_):
            admit_calls.append(
                (path_arg, data_arg.get("slot_volume"), data_arg.get("ready"), prev_arg)
            )
            yield

        with (
            patch.object(box, "check_backend"),
            patch.object(box, "state_root", return_value=self.root / "state"),
            patch.object(box, "find_workspace", side_effect=fake_find_workspace),
            patch.object(box, "detect_opencode_release", return_value=OLD),
            patch.object(box, "check_private_output"),
            patch.object(box, "host_default", return_value="tumbleweed"),
            patch.object(guard, "check_slot_engine") as engine_gate,
            patch.object(box, "create_workspace", side_effect=fake_create_workspace),
            patch.object(box, "inspect_owned", return_value=None),
            patch.object(box, "create_container", side_effect=fake_create_container),
            patch.object(guard, "admit", side_effect=fake_admit),
            patch.object(
                box, "launch_credentials", return_value=contextlib.nullcontext()
            ),
            patch.object(box, "refresh_workspace_identity"),
            patch.object(
                box, "workspace_ui_preferences", return_value={"host_drop": False}
            ),
            patch.object(box, "launch", return_value=0) as launched,
        ):
            code = box.main(
                [
                    "start",
                    "--project",
                    str(new_project),
                    "--runtime-slots",
                    "--cpus",
                    "2",
                    "--memory",
                    "4g",
                    "--pids-limit",
                    "512",
                ]
            )
        self.assertEqual(code, 0)
        self.assertGreaterEqual(engine_gate.call_count, 1)
        self.assertEqual(len(create_calls), 1)
        self.assertEqual(create_calls[0][1], slot_name)
        self.assertEqual(create_calls[0][2]["cpus"], "2")
        self.assertEqual(create_calls[0][2]["memory"], "4g")
        self.assertEqual(create_calls[0][2]["pids"], 512)
        self.assertEqual(admit_calls, [(ws_path, slot_name, False, None)])
        launched.assert_called_once()

    def test_launch_environment_bootstraps_fresh_slot_workspace_without_npm_install(
        self,
    ):
        ident = self.data["id"]
        slot_name = guard.runtime_slot.slot_volume_name(ident)
        slot_data = {**self.data, "ready": False, "slot_volume": slot_name}
        box.atomic_json(self.path, slot_data)
        pending_rec = native_runtime_guard.Record(
            CONTAINER,
            VOLUME,
            OLD,
            DIGEST,
            False,
            native_runtime_guard.SLOT_LAYOUT,
            slot_name,
        )
        token = workspace_control.capture(self.path)
        scope = guard.Admission(
            self.path,
            self.binary,
            None,
            pending_rec,
            (CONTAINER, ("mounts",)),
            token,
            True,
            engine_env={"PATH": "/usr/bin"},
        )
        order = []

        class _FakeOwner:
            def __init__(self, *_, **__):
                self.clients = 0
                self.child = SimpleNamespace(returncode=0)

            def __enter__(self):
                order.append("owner-enter")
                return self

            def __exit__(self, *_):
                order.append("owner-exit")

        def fake_begin(module, data_arg):
            order.append("begin")
            native_runtime_guard.publish(self.path, None, pending_rec)

        def fake_start(module, data_arg):
            order.append("start")
            return {"Id": CONTAINER, "State": {"Running": True, "Pid": 42}}

        def fake_baseline(data_arg, *, guarded=None):
            self.assertIs(guarded, scope)
            order.append("install_baseline")

        def fake_verify_slot_mount(module, data_arg):
            order.append("verify_slot_mount")

        def fake_prepare(path_arg, data_arg, version, **_):
            # data["ready"] must already be True before prepare_runtime runs!
            self.assertTrue(data_arg["ready"])
            order.append("prepare_runtime")

        def fake_ready(module, data_arg):
            order.append("guarded_ready")
            ready_rec = replace(pending_rec, ready=True)
            native_runtime_guard.publish(self.path, pending_rec, ready_rec)
            scope.record = ready_rec

        marker = guard._ACTIVE.set(scope)
        try:
            with (
                patch.object(box, "check_private_output"),
                patch.object(box, "check_guarded_exec_environment"),
                patch.object(scope, "begin", side_effect=fake_begin),
                patch.object(scope, "start", side_effect=fake_start),
                patch.object(scope, "require_live"),
                patch.object(
                    scope, "verify_slot_mount", side_effect=fake_verify_slot_mount
                ),
                patch.object(scope, "ready", side_effect=fake_ready),
                patch.object(box, "install_baseline", side_effect=fake_baseline),
                patch.object(box, "prepare_runtime", side_effect=fake_prepare),
                patch.object(box, "launch_client", return_value=0),
                patch.object(
                    box,
                    "stop_container",
                    side_effect=lambda *_, **__: order.append("stop"),
                ),
                patch.object(workspace_service, "Owner", _FakeOwner),
                patch("oc_box.resource_monitor.start", return_value=None),
                patch("oc_box.resource_monitor.read_policy", return_value=None),
            ):
                args = self.args(command="start")
                args._opencode_release = OLD
                args.import_session = None
                args.host_drop = None
                args.host_clipboard = None
                args.host_clipboard_symlinks = None
                args.host_file_open = None
                args.image_preview = None
                code = box.launch_environment(self.path, slot_data, args)
        finally:
            guard._ACTIVE.reset(marker)

        self.assertEqual(code, 0)
        self.assertTrue(box.read_json(self.path)["ready"])
        self.assertTrue(native_runtime_guard.load(self.path).ready)
        self.assertEqual(
            order,
            [
                "begin",
                "start",
                "install_baseline",
                "verify_slot_mount",
                "prepare_runtime",
                "owner-enter",
                "guarded_ready",
                "owner-exit",
                "stop",
            ],
        )

    def test_runtime_slots_early_engine_gate_and_atomic_registration(self):
        from oc_box import guarded_discard

        # 1. Unsupported Podman store fails closed BEFORE create_workspace / .oc-box-id!
        fresh_proj = self.root / "gate-project"
        fresh_proj.mkdir()
        with (
            patch.object(box, "check_backend"),
            patch.object(box, "state_root", return_value=self.root / "state"),
            patch.object(box, "find_workspace", return_value=(None, None)),
            patch.object(box, "detect_opencode_release", return_value=OLD),
            patch.object(box, "check_private_output"),
            patch.object(box, "host_default", return_value="tumbleweed"),
            patch.object(
                guarded_discard, "Engine", side_effect=OSError("raw:/usr/bin/podman")
            ),
            patch.object(box, "create_workspace") as create_ws,
            self.assertRaises(box.BoxError) as err,
        ):
            box.main(["start", "--project", str(fresh_proj), "--runtime-slots"])
        self.assertEqual(str(err.exception), guard._SLOT_ENGINE_ERROR)
        create_ws.assert_not_called()
        self.assertFalse((fresh_proj / box.MARKER).exists())

        # 2. Real create_workspace with extra writes slot metadata in ONE atomic_json
        #    call BEFORE creating .oc-box-id!
        writes = []
        real_atomic_json = box.atomic_json

        def record_atomic(path_arg, payload, **kw):
            writes.append((path_arg, dict(payload), (fresh_proj / box.MARKER).exists()))
            return real_atomic_json(path_arg, payload, **kw)

        with (
            patch.object(box, "state_root", return_value=self.root),
            patch.object(box, "atomic_json", side_effect=record_atomic),
        ):
            ws_path, ws_data = box.create_workspace(
                fresh_proj,
                "tumbleweed",
                extra=lambda ident: {
                    "slot_volume": guard.runtime_slot.slot_volume_name(ident),
                    "opencode_version": OLD,
                    "ready": False,
                    "cpus": "2",
                },
            )
        self.assertEqual(len(writes), 1)
        written_path, written_payload, marker_existed_before_write = writes[0]
        self.assertEqual(written_path, ws_path)
        self.assertFalse(marker_existed_before_write)
        self.assertEqual(
            written_payload["slot_volume"],
            guard.runtime_slot.slot_volume_name(ws_data["id"]),
        )
        self.assertEqual(written_payload["opencode_version"], OLD)
        self.assertIs(written_payload["ready"], False)
        self.assertEqual(written_payload["cpus"], "2")
        self.assertEqual((fresh_proj / box.MARKER).read_text().strip(), ws_data["id"])

    def test_plain_purge_cleans_up_unenrolled_failed_slot_workspace(self):
        proj = self.root / "failed-slot-purge"
        proj.mkdir()
        with patch.object(box, "state_root", return_value=self.root):
            ws_path, ws_data = box.create_workspace(
                proj,
                "tumbleweed",
                extra=lambda ident: {
                    "slot_volume": guard.runtime_slot.slot_volume_name(ident),
                    "opencode_version": OLD,
                    "ready": False,
                },
            )
        ident = ws_data["id"]
        slot_name = ws_data["slot_volume"]
        self.assertTrue((proj / box.MARKER).is_file())
        self.assertIsNone(native_runtime_guard.load(ws_path))

        podman_calls = []

        def fake_podman(*args, **kwargs):
            podman_calls.append(args)
            if args[:2] == ("ps", "-aq"):
                return SimpleNamespace(returncode=0, stdout=ws_data["container"] + "\n")
            if args[:2] == ("volume", "ls"):
                # Deliberately return ONLY home_volume here to verify explicit slot_volume cleanup!
                return SimpleNamespace(
                    returncode=0, stdout=ws_data["home_volume"] + "\n"
                )
            if args[:2] == ("network", "ls"):
                return SimpleNamespace(returncode=0, stdout="")
            if args[:2] == ("container", "inspect"):
                return SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps(
                        [
                            {
                                "Id": CONTAINER,
                                "State": {"Running": False},
                                "Config": {"Labels": {box.LABEL: ident}},
                            }
                        ]
                    ),
                )
            if args[:2] == ("volume", "exists") and args[2] == slot_name:
                return SimpleNamespace(returncode=0, stdout="")
            if args[:2] == ("volume", "inspect"):
                vol = args[2]
                labels = {box.LABEL: ident}
                if vol == slot_name:
                    labels[guard.runtime_slot.ROLE_LABEL] = guard.runtime_slot.SLOT_ROLE
                return SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps(
                        [
                            {
                                "Name": vol,
                                "Driver": "local",
                                "Scope": "local",
                                "Anonymous": False,
                                "Options": {},
                                "Labels": labels,
                                "Mountpoint": str(self.root / vol),
                            }
                        ]
                    ),
                )
            return SimpleNamespace(returncode=0, stdout="")

        with (
            patch.object(box, "check_backend"),
            patch.object(box, "state_root", return_value=self.root),
            patch.object(box, "podman", side_effect=fake_podman),
            patch.object(box, "sync_sessions") as sync_mock,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = box.main(["purge", "--project", str(proj), "-y"])

        self.assertEqual(code, 0)
        sync_mock.assert_not_called()
        # Uninitialized slot container was NEVER started!
        self.assertFalse(any(args[:1] == ("start",) for args in podman_calls))
        # Container, home volume, AND slot volume were all removed!
        self.assertIn(
            ("container", "rm", "--force", ws_data["container"]), podman_calls
        )
        self.assertIn(("volume", "rm", ws_data["home_volume"]), podman_calls)
        self.assertIn(("volume", "rm", slot_name), podman_calls)
        self.assertFalse((proj / box.MARKER).exists())
        self.assertFalse(ws_path.parent.exists())

        # By contrast, a ready=True slot workspace missing its guard sidecar MUST still refuse plain purge!
        ready_slot_data = {
            **self.data,
            "ready": True,
            "slot_volume": guard.runtime_slot.slot_volume_name(self.data["id"]),
        }
        box.atomic_json(self.path, ready_slot_data)
        with (
            patch.object(box, "check_backend"),
            patch.object(box, "state_root", return_value=self.root),
            patch.object(
                box, "find_workspace", return_value=(self.path, ready_slot_data)
            ),
            patch.object(box, "remove_resources") as rm_mock,
            self.assertRaisesRegex(box.BoxError, "exact guarded purge path"),
        ):
            box.main(["purge", "--project", str(self.project), "-y"])
        rm_mock.assert_not_called()

    def test_retry_without_runtime_slots_validates_options_release_and_engine_before_create_container(
        self,
    ):
        ident = self.data["id"]
        slot_name = guard.runtime_slot.slot_volume_name(ident)
        uncreated_slot_data = {
            **self.data,
            "distro": "tumbleweed",
            "opencode_version": OLD,
            "ready": False,
            "slot_volume": slot_name,
        }
        box.atomic_json(self.path, uncreated_slot_data)

        cases = [
            (
                "import-session",
                [
                    "start",
                    "--project",
                    str(self.project),
                    "--import-session",
                    "ses_abc123",
                ],
                OLD,
                None,
                "--import-session",
            ),
            (
                "convert-legacy",
                ["start", "--project", str(self.project), "--convert-legacy-container"],
                OLD,
                None,
                "legacy container conversion",
            ),
            (
                "rebuild-legacy",
                ["start", "--project", str(self.project), "--rebuild-legacy-container"],
                OLD,
                None,
                "legacy container conversion",
            ),
            (
                "distro-mismatch-no-reset-advice",
                ["start", "--project", str(self.project), "--distro", "fedora"],
                OLD,
                None,
                "changing the distribution is unavailable",
            ),
            (
                "host-v1-release",
                ["start", "--project", str(self.project)],
                "1.19.5",
                None,
                "OpenCode 2.x",
            ),
            (
                "engine-gate-failure",
                ["start", "--project", str(self.project)],
                OLD,
                box.BoxError(guard._SLOT_ENGINE_ERROR),
                "Podman 6.2.0",
            ),
        ]
        for label, argv, host_ver, engine_exc, pattern in cases:
            with (
                self.subTest(case=label),
                patch.object(box, "check_backend"),
                patch.object(box, "state_root", return_value=self.root),
                patch.object(
                    box,
                    "find_workspace",
                    return_value=(self.path, dict(uncreated_slot_data)),
                ),
                patch.object(
                    workspace_service, "controller_running", return_value=False
                ),
                patch.object(box, "inspect_owned", return_value=None),
                patch.object(box, "detect_opencode_release", return_value=host_ver),
                patch.object(guard, "check_slot_engine", side_effect=engine_exc),
                patch.object(box, "create_container") as create_mock,
                self.assertRaisesRegex(box.BoxError, pattern) as err,
            ):
                box.main(argv)
            create_mock.assert_not_called()
            if label == "distro-mismatch-no-reset-advice":
                self.assertNotIn("reset --recreate", str(err.exception))
