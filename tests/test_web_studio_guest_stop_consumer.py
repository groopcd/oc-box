"""Ordinary launcher route tests on a real synthetic registry, no engine."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import (
    ExitStack,
    contextmanager,
    nullcontext,
    redirect_stdout,
)
import fcntl
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from oc_box import oc_box as box
from oc_box import backups, tui_operations, workspace_identity
from oc_box import updater
from oc_box import web_studio_guest_durable_fence as fence
from oc_box import workspace_control as control


_BLOCK = "Ordinary start/stop refused"
_BULK_BLOCK = "Ordinary purge refused: --all requires a verified registry"
_BACKUP_BLOCK = "Workspace backup refused"
_SYNTHETIC_RECIPIENT = "age1" + "q" * 58


class _BackupCLIHost:
    def __getattr__(self, name):
        # Permit exercising backup's host CLI in a rootful synthetic fixture
        # without modifying ownership checks in other modules.
        return (
            (lambda: os.geteuid() or 1000) if name == "geteuid" else getattr(os, name)
        )


def _arm_peer_process(path, workspace_id, baseline):
    """Run a bounded, real competing flock acquisition in a synthetic registry."""
    path = Path(path)
    run = fence.RunningGuest(workspace_id, "c" * 64, "2026-03-04T05:06:07Z", "d" * 32)

    def running(_):
        print("verification entered", flush=True)
        return run

    with box.workspace_lock(path):
        try:
            fence.arm(
                path,
                run,
                baseline=baseline,
                verify_running=running,
                current=lambda deadline: None,
                deadline=monotonic() + 0.2,
            )
        except fence.GuestFenceError:
            raise SystemExit(29) from None


class GuestStopConsumerTests(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory(prefix="studio-start-stop-consumer-")
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(
            patch.dict(
                os.environ,
                {
                    "HOME": str(self.root / "host-home"),
                    "PATH": os.defpath,
                    "XDG_STATE_HOME": str(self.root / "host-state"),
                    "XDG_CONFIG_HOME": str(self.root / "host-config"),
                    "XDG_RUNTIME_DIR": str(self.root / "runtime"),
                    "OC_BOX_STATE_HOME": str(self.root / "registry"),
                    "OC_BOX_CONTAINER": "0",
                },
                clear=True,
            )
        )
        self.stdout = self.stack.enter_context(redirect_stdout(StringIO()))
        self.project = self.root / "project"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data.update(ready=True, opencode_version="2.4.1")
        box.atomic_json(self.path, self.data)
        self.slot = self.path.parent / "managed-guest"
        self.update = self.stack.enter_context(
            patch.object(updater, "automatic_upgrade")
        )
        self.backend = self.stack.enter_context(patch.object(box, "check_backend"))
        self.stop = self.stack.enter_context(patch.object(box, "_stop_selected"))
        self.locked_dispatch = box._locked_workspace_command
        self.owner = self.stack.enter_context(
            patch.object(box, "_locked_workspace_command", return_value=19)
        )
        self.controller = self.stack.enter_context(
            patch.object(
                box.workspace_service, "controller_running", return_value=False
            )
        )
        self.attach = self.stack.enter_context(
            patch.object(box.workspace_service, "attach")
        )
        self.stack.enter_context(
            patch.object(box, "podman", side_effect=AssertionError("no engine"))
        )

    def invoke(self, command, *, by_id=False, flags=()):
        selector = (
            ["--workspace", self.data["id"]]
            if by_id
            else ["--project", str(self.project)]
        )
        argv = ([] if command is None else [command]) + selector + list(flags)
        if command == "web":
            return box.main(argv)
        with ExitStack() as cli:
            if command == "terminal":
                for stream in (box.sys.stdin, box.sys.stdout):
                    cli.enter_context(patch.object(stream, "isatty", return_value=True))
            return box._main_command(box.parser().parse_args(argv), argv)

    def arm(self, baseline, *, witness=None, seconds=3, selected=None):
        path, data = (self.path, self.data) if selected is None else selected
        run = fence.RunningGuest(
            data["id"], "e" * 64, "2026-03-04T05:06:07.000000008Z", "f" * 32
        )
        with box.workspace_lock(path):
            return fence.arm(
                path,
                run,
                baseline=baseline,
                verify_running=(lambda _: run)
                if witness is None
                else lambda _: witness(run),
                current=lambda _: None,
                deadline=monotonic() + seconds,
            )

    def assert_no_effect(self):
        for action in (
            self.update,
            self.backend,
            self.stop,
            self.owner,
            self.controller,
            self.attach,
        ):
            action.assert_not_called()

    def assert_route_gate_is_independent(self, route_fd, journal_fd):
        with self.assertRaises(BlockingIOError):
            fcntl.flock(route_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(journal_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(journal_fd, fcntl.LOCK_UN)

    def test_present_or_unsafe_fence_blocks_selected_start_stop_before_effects(self):
        baseline = control.capture(self.path)
        self.arm(baseline)
        latest = control.request_stop(self.path)
        marker = self.path.parent / "control" / "history-stop.json"
        before = self.path.read_bytes(), marker.read_bytes()
        for phase in ("intact", "torn"):
            if phase == "torn":
                (self.slot / "retiring.json").write_bytes(b"partial")
                (self.slot / "retiring.json").chmod(0o600)
            for command, by_id in (
                ("start", True),
                (None, False),
                ("stop", True),
                ("stop", False),
            ):
                with self.subTest(phase=phase, command=command, by_id=by_id):
                    with patch.object(control, "request_stop") as request:
                        with self.assertRaisesRegex(box.BoxError, _BLOCK):
                            self.invoke(command, by_id=by_id)
                        request.assert_not_called()
                    self.assert_no_effect()
                    self.assertEqual(
                        before, (self.path.read_bytes(), marker.read_bytes())
                    )
                    self.assertTrue(control.unchanged(self.path, latest))

    def test_dangling_entry_and_mismatched_registered_id_are_not_absence(self):
        self.slot.symlink_to(self.root / "not-present", target_is_directory=True)
        with self.assertRaisesRegex(box.BoxError, _BLOCK):
            self.invoke("stop")
        self.slot.unlink()  # Synthetic out-of-band setup for the next refusal.
        box.atomic_json(self.path, self.data | {"id": "a" * 32})
        with self.assertRaisesRegex(box.BoxError, _BLOCK):
            self.invoke("start", by_id=True)
        self.assert_no_effect()

    def test_invalid_registration_only_reaches_backend_with_pinned_absence(self):
        self.path.write_text("[]")
        for obstruction in (False, True):
            if obstruction:
                # Even an incomplete managed record blocks ordinary routing.
                self.slot.mkdir(mode=0o700)
            for command, by_id in ((None, False), ("start", True), ("stop", True)):
                with self.subTest(
                    obstruction=obstruction, command=command, by_id=by_id
                ):
                    self.backend.reset_mock()
                    with patch.object(control, "request_stop") as request:
                        with self.assertRaisesRegex(
                            box.BoxError,
                            _BLOCK
                            if obstruction
                            else "selected workspace registration is invalid",
                        ):
                            self.invoke(command, by_id=by_id)
                        request.assert_not_called()
                    self.assertEqual(self.backend.call_count, int(not obstruction))
                    self.update.assert_not_called()
                    self.stop.assert_not_called()
                    self.owner.assert_not_called()
                    self.assertEqual(self.path.read_text(), "[]")

    def test_replaced_invalid_registration_is_refused_after_backend_diagnostic(self):
        self.path.write_text("[]")
        self.backend.side_effect = lambda **_: box.atomic_json(self.path, self.data)
        with self.assertRaisesRegex(box.BoxError, _BLOCK):
            self.invoke("start")
        self.backend.assert_called_once()
        self.update.assert_not_called()
        self.owner.assert_not_called()

    def test_absent_v1_v2_start_and_explicit_stop_keep_ordinary_routes(self):
        for version in ("1.19.5", "2.4.1"):
            with self.subTest(version=version):
                self.data["opencode_version"] = version
                box.atomic_json(self.path, self.data)
                self.assertEqual(self.invoke("start"), 19)
                with (
                    box.workspace_lock(self.path),
                    fence.ordinary_route(self.path, self.data["id"]),
                ):
                    self.assertEqual(self.invoke("stop", by_id=True), 0)
                if version.startswith("1."):
                    self.assertFalse((self.path.parent / "control").exists())
                else:
                    control.require_certain(self.path)
                self.assertFalse(self.slot.exists())
        self.assertEqual(self.owner.call_count, 2)
        self.assertEqual(self.stop.call_count, 2)
        self.attach.assert_not_called()

    def test_ordinary_attach_only_never_takes_owner_lock_or_falls_back(self):
        self.controller.return_value = True
        attachment = {"url": "http://127.0.0.1:12345", "session": None}
        self.attach.return_value = nullcontext(attachment)
        with (
            patch.object(box, "workspace_ui_preferences", return_value={}),
            patch.object(box, "configure_host_drop"),
            patch.object(box, "configure_host_clipboard_preferences"),
            patch.object(
                box.workspace_service, "client_command", return_value=["synthetic"]
            ),
            patch.object(
                box, "workspace_lock", side_effect=AssertionError("not owning")
            ),
            patch.object(box, "run_native_tui", return_value=23),
        ):
            self.assertEqual(self.invoke("start"), 23)
            self.attach.side_effect = box.BoxError("original socket lost")
            with self.assertRaisesRegex(box.BoxError, "original socket lost"):
                self.invoke("start")
        self.owner.assert_not_called()
        self.stop.assert_not_called()
        self.assertEqual(self.attach.call_count, 2)
        self.assertFalse((self.path.parent / "control").exists())

    def test_ordinary_control_error_fallback_rechecks_before_calling_stop(self):
        error = control.ControlError("control-unavailable")
        with patch.object(control, "request_stop", side_effect=error):
            with self.assertRaisesRegex(box.BoxError, "control-unavailable"):
                self.invoke("stop")
        self.stop.assert_called_once()
        self.stop.reset_mock()

        @contextmanager
        def damaged_admission(*args, **kwargs):
            # Simulate an out-of-protocol writer: a cooperating arm cannot
            # create this entry while the ordinary shared route is held.
            self.slot.mkdir(mode=0o700)
            raise error
            yield

        with patch.object(control, "admission", side_effect=damaged_admission):
            with self.assertRaisesRegex(box.BoxError, _BLOCK):
                self.invoke("stop")
        self.stop.assert_not_called()
        self.assertTrue(self.slot.is_dir())

    def test_registry_replacement_after_preflight_refuses_before_launch_or_stop_intent(
        self,
    ):
        for command, changed_type in (
            ("start", False),
            ("start", True),
            ("stop", True),
        ):
            with (
                self.subTest(command=command, changed_type=changed_type),
                patch.object(control, "request_stop") as request,
            ):
                box.atomic_json(self.path, self.data)
                original = self.path.stat()
                # True and 1 compare equal in Python, but are different JSON types.
                replacement = self.data | {"ready": 1} if changed_type else self.data
                self.backend.side_effect = lambda **_: box.atomic_json(
                    self.path, replacement
                )
                with self.assertRaisesRegex(box.BoxError, _BLOCK):
                    self.invoke(command)
                self.assertFalse(os.path.samestat(original, self.path.stat()))
                request.assert_not_called()
        self.owner.assert_not_called()
        self.stop.assert_not_called()
        self.controller.assert_not_called()
        self.assertFalse((self.path.parent / "control").exists())

    def test_explicit_stop_accepts_exact_atomic_registry_replacement(self):
        original, before = self.path.stat(), self.path.read_bytes()
        baseline = control.capture(self.path)
        self.backend.side_effect = lambda: box.atomic_json(self.path, self.data)

        def verify_admission(*_, **__):
            self.assertFalse(control.unchanged(self.path, baseline))
            with (
                self.assertRaisesRegex(control.ControlError, "control-timeout"),
                control.admission(self.path, timeout=0),
            ):
                pass

        self.stop.side_effect = verify_admission
        self.assertEqual(self.invoke("stop"), 0)
        self.assertFalse(os.path.samestat(original, self.path.stat()))
        self.assertEqual(self.path.read_bytes(), before)
        self.stop.assert_called_once_with(
            self.path, self.data, admitted=True, guard_binding=((), None)
        )
        self.owner.assert_not_called()
        self.controller.assert_not_called()

    def test_consumer_and_producer_serialize_before_admission_or_witness(self):
        baseline = control.capture(self.path)
        proof = Mock(side_effect=lambda run: run)
        journal = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, journal)
        with (
            fence.ordinary_route(self.path, self.data["id"]) as recheck,
            self.path.with_name(fence._ROUTE_LOCK).open("rb") as route,
        ):
            self.assert_route_gate_is_independent(route.fileno(), journal)
            with patch.object(control, "_acquire_admission") as admission:
                with self.assertRaises(fence.GuestFenceError):
                    self.arm(baseline, witness=proof, seconds=0.08)
                admission.assert_not_called()
            recheck()
        proof.assert_not_called()
        with self.assertRaises(fence.GuestFenceError):
            recheck()  # A cached check cannot outlive its shared descriptor.
        self.assertFalse(self.slot.exists())

        entered, release = Event(), Event()

        def waiting(run):
            entered.set()
            if not release.wait(2):
                raise AssertionError("synthetic armer was not released")
            return run

        with ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(self.arm, baseline, witness=waiting)
            try:
                self.assertTrue(entered.wait(2))
                with patch.object(fence, "_ROUTE_SECONDS", 0.08):
                    for command, refused in (
                        ("stop", _BLOCK),
                        ("sync", "Ordinary sync refused"),
                        ("purge", "Ordinary purge refused"),
                    ):
                        with self.assertRaisesRegex(box.BoxError, refused):
                            self.invoke(command)
                self.assert_no_effect()
            finally:
                release.set()
            pending.result(timeout=3)
        with self.assertRaisesRegex(box.BoxError, _BLOCK):
            self.invoke("start")
        self.assert_no_effect()
        self.assertTrue(control.unchanged(self.path, baseline))

    def test_existing_web_reset_and_terminal_refuse_before_native_or_legacy_effects(
        self,
    ):
        baseline = control.capture(self.path)
        self.arm(baseline)
        marker = self.path.parent / "control" / "history-stop.json"
        before = marker.read_bytes()
        for case in (
            ("web", True, (), "2.4.1"),
            ("web", False, (), "2.4.1"),
            ("reset", True, (), "2.4.1"),
            ("terminal", False, ("--maintenance",), "2.4.1"),
            ("terminal", True, (), "2.4.1"),
            ("terminal", True, (), "1.19.5"),
        ):
            command, by_id, flags, version = case
            with self.subTest(case=case):
                # Even an out-of-protocol change to the version field cannot
                # turn an extant slot into absence or enable V1 maintenance.
                self.data["opencode_version"] = version
                box.atomic_json(self.path, self.data)
                self.controller.return_value = command == "web" and by_id
                with (
                    patch.object(box, "detect_opencode_release") as probe,
                    patch.object(box, "launch_credentials") as credentials,
                    patch.object(box, "remove_resources") as remove,
                    patch.object(box, "maintenance_terminal") as maintenance,
                    patch.object(box.workspace_service, "web_session") as browser,
                ):
                    with self.assertRaisesRegex(
                        box.BoxError, f"Ordinary {command} refused"
                    ):
                        self.invoke(command, by_id=by_id, flags=flags)
                    for effect in (probe, credentials, remove, maintenance, browser):
                        effect.assert_not_called()
                self.assert_no_effect()
                self.assertEqual(marker.read_bytes(), before)
                self.assertTrue(self.slot.is_dir())

    def test_web_pin_selects_once_and_observed_attach_never_falls_through(self):
        self.controller.return_value = True
        self.attach.return_value = nullcontext({"version": "2.4.1"})
        with (
            patch.object(box, "find_workspace", wraps=box.find_workspace) as selection,
            patch.object(box, "detect_opencode_release") as version,
            patch.object(
                box, "workspace_lock", side_effect=AssertionError("not owning")
            ),
            patch.object(box.workspace_service, "web_session", return_value=29),
        ):
            self.assertEqual(self.invoke("web", by_id=True), 29)
            self.controller.assert_called_once()
            selection.assert_called_once()
            self.attach.side_effect = box.BoxError("original browser owner lost")
            with self.assertRaisesRegex(box.BoxError, "original browser owner lost"):
                self.invoke("web")
            version.assert_not_called()
        self.owner.assert_not_called()
        self.assertEqual(self.attach.call_count, 2)
        self.assertFalse((self.path.parent / "control").exists())
        self.assertFalse(self.slot.exists())

    def test_web_owner_respects_original_route_even_if_another_owner_appears(self):
        self.controller.side_effect = (False, True)
        with (
            patch.object(box, "find_workspace", wraps=box.find_workspace) as selection,
            patch.object(box, "detect_opencode_release", return_value="2.4.1"),
            box.workspace_lock(self.path),
        ):
            with self.assertRaisesRegex(box.BoxError, "active oc-box process"):
                self.invoke("web", by_id=True)
            selection.assert_called_once()
        self.controller.assert_called_once()
        self.attach.assert_not_called()
        self.owner.assert_not_called()
        self.controller.reset_mock(side_effect=True)
        self.controller.return_value = False
        with (
            patch.object(box, "find_workspace", wraps=box.find_workspace) as selection,
            patch.object(box, "detect_opencode_release", return_value="2.4.1"),
        ):
            self.assertEqual(self.invoke("web"), 19)
            selection.assert_called_once()
        self.owner.assert_called_once()
        self.attach.assert_not_called()

    def test_web_refuses_same_bytes_at_replaced_registry_before_attaching(self):
        self.controller.return_value = True

        def replace(**kwargs):
            newer = self.path.with_name("synthetic-same-record")
            newer.write_bytes(self.path.read_bytes())
            os.replace(newer, self.path)

        self.backend.side_effect = replace
        with self.assertRaisesRegex(box.BoxError, "Ordinary web refused"):
            self.invoke("web")
        self.controller.assert_called_once()
        self.attach.assert_not_called()
        self.owner.assert_not_called()

    def test_selected_registry_must_match_pinned_bytes_before_backend(self):
        select = box.find_workspace

        def changed_before_pin(*args, **kwargs):
            original = select(*args, **kwargs)
            # True and 1 compare equal in Python, but are different JSON
            # registration values. Do not select or use the second record.
            box.atomic_json(self.path, self.data | {"ready": 1})
            return original

        with patch.object(
            box, "find_workspace", side_effect=changed_before_pin
        ) as lookup:
            with self.assertRaisesRegex(box.BoxError, "Ordinary reset refused"):
                self.invoke("reset")
            lookup.assert_called_once()
        self.assert_no_effect()
        self.assertFalse((self.path.parent / "control").exists())

    def test_reset_preview_refuses_managed_guest_without_creating_a_route_lock(self):
        self.slot.mkdir(mode=0o700)
        before = tuple(self.path.parent.iterdir())
        with self.assertRaisesRegex(box.BoxError, "Ordinary reset refused"):
            self.invoke("reset", flags=("--plan",))
        self.assert_no_effect()
        self.assertEqual(tuple(self.path.parent.iterdir()), before)

    def test_absent_reset_and_maintenance_preserve_original_owner_lock_and_effects(
        self,
    ):
        self.owner.side_effect = self.locked_dispatch

        def locked(*args, **kwargs):
            self.assertEqual(box.workspace_service.LIFECYCLE_LOCK.get()[0], self.path)
            return 17

        with (
            patch.object(box, "runtime_safeguard") as runtime,
            patch.object(box, "maintenance_terminal", side_effect=locked) as terminal,
            patch.object(box, "refresh_workspace_identity"),
            patch.object(
                box, "launch_credentials", return_value=nullcontext()
            ) as credentials,
            patch.object(box, "remove_resources", side_effect=locked) as remove,
            patch.object(box, "check_resource_controllers"),
            patch.object(box, "detect_opencode_release", return_value="2.4.1"),
            patch.object(box, "check_private_output"),
            patch.object(box, "launch", side_effect=locked) as launch,
        ):
            runtime.load.return_value = None
            runtime.release_key.return_value = None
            self.assertEqual(self.invoke("terminal", flags=("--maintenance",)), 17)
            terminal.assert_called_once()
            credentials.assert_not_called()
            remove.assert_not_called()
            self.assertEqual(self.invoke("reset", by_id=True), 17)
            self.assertEqual(remove.call_args.kwargs, {"keep_home": True})
            credentials.assert_called_once()
            launch.assert_called_once()
        self.attach.assert_not_called()
        self.assertFalse((self.path.parent / "control").exists())
        self.assertFalse(self.slot.exists())

    def test_read_only_dispatch_does_not_consume_mutation_gate(self):
        self.arm(control.capture(self.path))
        with (
            patch.object(
                fence, "ordinary_route", side_effect=AssertionError("read only")
            ),
            patch.object(box, "report_status", return_value=27),
        ):
            self.assertEqual(self.invoke("status", by_id=True), 27)
            self.assertEqual(self.invoke("list"), 0)
        self.assert_no_effect()

    def test_sync_and_all_purge_variants_refuse_selected_fence_before_effects(self):
        baseline = control.capture(self.path)
        self.arm(baseline)
        latest = control.request_stop(self.path)
        marker = self.path.parent / "control" / "history-stop.json"
        before = self.path.read_bytes(), marker.read_bytes()
        for state in ("armed", "torn", "invalid-registry"):
            if state == "torn":
                pending = self.slot / "retiring.json"
                pending.write_bytes(b"partial")
                pending.chmod(0o600)
            if state == "invalid-registry":
                self.path.write_bytes(b"[]\n")
                before = self.path.read_bytes(), marker.read_bytes()
            for command, by_id, flags in (
                ("sync", False, ()),
                ("sync", True, ()),
                ("purge", True, ("--yes",)),
                ("purge", True, ("--delete-sessions", "--yes")),
                ("purge", False, ("--all", "--yes")),
            ):
                with self.subTest(
                    state=state, command=command, by_id=by_id, flags=flags
                ):
                    with (
                        patch.object(box, "detect_opencode_release") as probe,
                        patch.object(box, "launch") as launch,
                        patch.object(box, "purge") as purge,
                        patch.object(control, "request_stop") as request,
                        self.assertRaisesRegex(
                            box.BoxError, f"Ordinary {command} refused"
                        ),
                    ):
                        self.invoke(command, by_id=by_id, flags=flags)
                    for effect in (probe, launch, purge, request):
                        effect.assert_not_called()
                    self.assert_no_effect()
                    self.assertEqual(
                        before, (self.path.read_bytes(), marker.read_bytes())
                    )
                    self.assertTrue(control.unchanged(self.path, latest))

    def test_absent_sync_stays_ordinary_under_original_lock_without_creating_control(
        self,
    ):
        self.owner.side_effect = self.locked_dispatch
        before = self.path.read_bytes()

        def launch(path, data, args):
            self.assertEqual((path, args.command), (self.path, "sync"))
            self.assertEqual(data, self.data | {"devices": [], "podman_args": []})
            self.assertEqual(box.workspace_service.LIFECYCLE_LOCK.get()[0], path)
            self.assertFalse((path.parent / "control").exists())
            self.assertFalse(self.slot.exists())
            return 41

        with (
            patch.object(box, "runtime_safeguard") as runtime,
            patch.object(box, "refresh_workspace_identity"),
            patch.object(box, "atomic_json"),
            patch.object(box, "launch", side_effect=launch) as dispatched,
            patch.object(box, "launch_credentials") as credentials,
            patch.object(box, "find_workspace", wraps=box.find_workspace) as lookup,
        ):
            runtime.load.return_value = None
            runtime.release_key.return_value = None
            self.assertEqual(self.invoke("sync"), 41)
            lookup.assert_called_once()
            dispatched.assert_called_once()
            credentials.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse((self.path.parent / "control").exists())

    def test_published_persisted_sync_cannot_bypass_a_managed_guest_fence(self):
        baseline = control.capture(self.path)
        self.arm(baseline)
        with self.assertRaisesRegex(box.BoxError, "Ordinary sync refused"):
            self.invoke("sync", flags=("--persisted",))
        self.assert_no_effect()
        self.assertTrue(control.unchanged(self.path, baseline))

    def test_absent_plain_purge_of_stale_id_holds_gate_through_registry_removal(self):
        self.owner.side_effect = self.locked_dispatch
        self.project.rename(self.root / "moved-synthetic-project")
        # Pin independent descriptions so the test can check the same locks
        # after purge removes their names.
        original_dir = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, original_dir)
        original_route = None

        def check_locked(*args, **kwargs):
            nonlocal original_route
            self.assertEqual(box.workspace_service.LIFECYCLE_LOCK.get()[0], self.path)
            if original_route is None:
                original_route = os.open(
                    self.path.with_name(fence._ROUTE_LOCK), os.O_RDONLY
                )
                self.addCleanup(os.close, original_route)
            self.assert_route_gate_is_independent(original_route, original_dir)
            self.assertFalse((self.path.parent / "control").exists())
            self.assertFalse(self.slot.exists())

        rmtree = box.shutil.rmtree

        def remove_registry(path):
            self.assertEqual(path, self.path.parent)
            check_locked()
            rmtree(path)
            check_locked()

        with (
            patch.object(box, "runtime_safeguard") as runtime,
            patch.object(box.dependencies, "require"),
            patch.object(box, "detect_opencode_release", return_value="2.4.1"),
            patch.object(box, "inspect_owned", return_value=None),
            patch.object(box, "stop_container", side_effect=check_locked) as stop,
            patch.object(box, "remove_resources", side_effect=check_locked) as remove,
            patch.object(box, "retain_archive_provenance") as retain,
            patch.object(box.shutil, "rmtree", side_effect=remove_registry) as unlink,
        ):
            runtime.load.return_value = None
            runtime.release_key.return_value = None
            runtime.current.return_value = None
            runtime.entrypoint_migration.durable_registry.return_value = False
            # The project is gone, so nothing can be synced: it must be asked for.
            flags = ("--yes", "--discard-unsynced")
            self.assertEqual(self.invoke("purge", by_id=True, flags=flags), 0)
            stop.assert_called_once_with(self.data)
            remove.assert_called_once_with(self.data)
            retain.assert_called_once_with(self.path, self.data)
            unlink.assert_called_once_with(self.path.parent)
        self.assertFalse(self.path.parent.exists())
        self.assertTrue((self.root / "moved-synthetic-project" / box.MARKER).exists())
        fcntl.flock(original_route, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(original_dir, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_purge_all_refuses_nested_armed_registration_before_dispatch(self):
        nested_project = self.project / "nested-synthetic-project"
        nested_project.mkdir()
        nested_path, nested_data = box.create_workspace(nested_project, "tumbleweed")
        baseline = control.capture(nested_path)
        self.arm(baseline, selected=(nested_path, nested_data))
        before = nested_path.read_bytes()
        with (
            patch.object(box, "purge") as purge,
            self.assertRaisesRegex(box.BoxError, _BULK_BLOCK),
        ):
            self.invoke("purge", flags=("--all", "--yes"))
        purge.assert_not_called()
        self.assert_no_effect()
        self.assertEqual(nested_path.read_bytes(), before)
        self.assertTrue(control.unchanged(nested_path, baseline))
        self.assertIs(
            fence.lookup(nested_path, nested_data["id"]).phase, fence.Phase.ARMED
        )

    def peer_registration(self):
        project = self.root / "unrelated-synthetic-project"
        project.mkdir()
        return box.create_workspace(project, "tumbleweed")

    def test_purge_all_treats_any_entry_in_exact_registry_as_obstruction(self):
        path, data = self.peer_registration()
        # A dangling sidecar is unverifiable even with a valid record, and
        # overlap or canonical-project alias discovery is not required.
        slot = path.parent / "managed-guest"
        slot.symlink_to(self.root / "absent-synthetic-target", target_is_directory=True)
        with self.assertRaisesRegex(box.BoxError, _BULK_BLOCK):
            self.invoke("purge", by_id=True, flags=("--all", "--yes"))
        self.assertTrue(slot.is_symlink())
        self.assert_no_effect()

    def test_purge_all_refuses_unverified_or_over_capacity_catalog(self):
        path, data = self.peer_registration()
        with (
            patch.object(fence, "_MAX_CATALOG_ENTRIES", 1),
            self.assertRaisesRegex(box.BoxError, _BULK_BLOCK),
        ):
            self.invoke("purge", flags=("--all", "--yes"))
        path.write_text("[]")
        with self.assertRaisesRegex(box.BoxError, _BULK_BLOCK):
            self.invoke("purge", flags=("--all", "--yes"))
        self.assert_no_effect()
        self.assertEqual(path.read_text(), "[]")
        self.assertFalse((path.parent / "control").exists())
        box.atomic_json(path, data | {"project": "not-absolute"})
        with self.assertRaisesRegex(box.BoxError, _BULK_BLOCK):
            self.invoke("purge", flags=("--all", "--yes"))
        self.assert_no_effect()

    def test_purge_all_does_not_trust_a_lock_return_without_kernel_evidence(self):
        with (
            patch.object(fence.fcntl, "flock", return_value=None),
            self.assertRaisesRegex(box.BoxError, _BULK_BLOCK),
        ):
            self.invoke("purge", flags=("--all", "--yes"))
        self.assert_no_effect()
        self.assertFalse((self.path.parent / "control").exists())

    def test_purge_all_refuses_catalog_replacement_even_with_same_selected_directory(
        self,
    ):
        catalog = self.path.parent.parent
        moved = catalog.with_name("moved-synthetic-catalog")

        def substitute(**kwargs):
            catalog.rename(moved)
            catalog.mkdir(mode=0o700)
            (moved / self.data["id"]).rename(self.path.parent)

        self.backend.side_effect = substitute
        with (
            patch.object(box, "purge") as purge,
            self.assertRaisesRegex(box.BoxError, _BULK_BLOCK),
        ):
            self.invoke("purge", flags=("--all", "--yes"))
        self.backend.assert_called_once()
        self.owner.assert_not_called()
        purge.assert_not_called()
        self.assertFalse(self.slot.exists())

    def test_purge_all_rechecks_scope_after_confirmation_before_cleanup(self):
        self.owner.side_effect = self.locked_dispatch

        def confirm(_):
            self.peer_registration()
            return self.data["id"][:8]

        with (
            patch.object(box, "runtime_safeguard") as runtime,
            patch.object(box.dependencies, "require"),
            patch.object(box, "detect_opencode_release", return_value="2.4.1"),
            patch("builtins.input", side_effect=confirm) as prompt,
            patch.object(box, "stop_container") as stop,
            patch.object(box, "remove_resources") as remove,
        ):
            runtime.load.return_value = None
            runtime.release_key.return_value = None
            runtime.current.return_value = None
            runtime.entrypoint_migration.durable_registry.return_value = False
            with self.assertRaisesRegex(box.BoxError, _BULK_BLOCK):
                self.invoke("purge", flags=("--all",))
        prompt.assert_called_once()
        stop.assert_not_called()
        remove.assert_not_called()
        self.assertTrue(self.project.is_dir())
        self.assertTrue(self.path.is_file())

    def test_ordinary_purge_all_excludes_cross_process_arm_through_deletion(self):
        path, data = self.peer_registration()
        baseline = control.capture(path)
        self.owner.side_effect = self.locked_dispatch
        source = Path(__file__).resolve().parents[1]
        catalog = self.path.parent.parent
        dir_fd = os.open(catalog, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, dir_fd)
        rmtree = box.shutil.rmtree

        def remove_original(target):
            self.assertIn(target, (self.project, self.path.parent))
            self.assertEqual(box.workspace_service.LIFECYCLE_LOCK.get()[0], self.path)
            with self.assertRaises(BlockingIOError):
                fcntl.flock(dir_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return rmtree(target)

        def compete(_):
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    "import sys; from test_web_studio_guest_stop_consumer import "
                    "_arm_peer_process; _arm_peer_process(*sys.argv[1:])",
                    str(path),
                    data["id"],
                    baseline,
                ],
                env={"PYTHONPATH": f"{source / 'src'}:{source / 'tests'}"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 29, result.stderr.decode())
            self.assertEqual(result.stdout, b"")
            self.assertEqual(fence.lookup(path, data["id"]).status, fence.Status.ABSENT)

        with (
            patch.object(box, "runtime_safeguard") as runtime,
            patch.object(box.dependencies, "require"),
            patch.object(box, "detect_opencode_release", return_value="2.4.1"),
            patch.object(box, "stop_container"),
            patch.object(box, "remove_resources", side_effect=compete) as remove,
            patch.object(box.shutil, "rmtree", side_effect=remove_original) as unlink,
        ):
            runtime.load.return_value = None
            runtime.release_key.return_value = None
            runtime.current.return_value = None
            runtime.entrypoint_migration.durable_registry.return_value = False
            self.assertEqual(self.invoke("purge", flags=("--all", "--yes")), 0)
        remove.assert_called_once_with(self.data)
        self.assertEqual(
            [call.args[0] for call in unlink.call_args_list],
            [self.project, self.path.parent],
        )
        self.assertFalse(self.project.exists())
        self.assertFalse(self.path.parent.exists())
        self.assertTrue(control.unchanged(path, baseline))
        self.arm(baseline, selected=(path, data))
        self.assertIs(fence.lookup(path, data["id"]).phase, fence.Phase.ARMED)

    def test_purge_all_cannot_pass_inflight_arm_of_another_workspace(self):
        path, data = self.peer_registration()
        baseline = control.capture(path)
        entered, release = Event(), Event()

        def waiting(run):
            entered.set()
            if not release.wait(2):
                raise AssertionError("synthetic arm was not released")
            return run

        with ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(
                self.arm, baseline, selected=(path, data), witness=waiting
            )
            try:
                self.assertTrue(entered.wait(2))
                with (
                    patch.object(fence, "_ROUTE_SECONDS", 0.08),
                    patch.object(
                        fence, "ordinary_route", wraps=fence.ordinary_route
                    ) as route,
                ):
                    with self.assertRaisesRegex(box.BoxError, _BULK_BLOCK):
                        self.invoke("purge", flags=("--all", "--yes"))
                    route.assert_not_called()
            finally:
                release.set()
            pending.result(timeout=3)
        self.assert_no_effect()
        self.assertIs(fence.lookup(path, data["id"]).phase, fence.Phase.ARMED)

    def test_restore_refuses_original_path(self):
        self.arm(control.capture(self.path))
        before = self.path.read_bytes()
        # Actual full/portable restore destination validation, without
        # opening an archive or starting either restoration/rollback.
        with self.assertRaises(backups.BackupError):
            backups._workspace_destination(box, self.project)
        self.project.rename(self.root / "moved-synthetic-project")
        # A missing destination is still unavailable when registered to
        # the original workspace. Do not treat it as a new restore target.
        with self.assertRaises(backups.BackupError):
            backups._workspace_destination(box, self.project)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertTrue(self.slot.is_dir())

    @contextmanager
    def mock_backup_host(self):
        with (
            patch.object(backups, "os", _BackupCLIHost()),
            patch.object(backups.resource, "setrlimit"),
            patch.object(backups.crypto, "tools"),
            patch.object(
                box, "launch_credentials", side_effect=AssertionError("not a launch")
            ),
        ):
            yield

    def backup_argv(self, *flags):
        return [
            "backup",
            "--workspace",
            self.data["id"],
            "--output",
            str(self.root / "synthetic.ocbox"),
            "--recipient",
            _SYNTHETIC_RECIPIENT,
            *flags,
        ]

    def backup_review(self):
        controller = tui_operations.OperationController(box)
        plan = controller.prepare(
            "workspace-backup",
            workspace=self.data["id"],
            portable=True,
            backup=self.root / "synthetic.ocbox",
            recipients=[_SYNTHETIC_RECIPIENT],
        )
        return controller.confirm(plan, "")

    def test_backup_fence_refuses_cli_and_reviewed_child_before_effects(self):
        baseline = control.capture(self.path)
        self.arm(baseline)
        latest = control.request_stop(self.path)
        interaction = Mock()
        with self.mock_backup_host(), ExitStack() as stack:
            effects = [
                stack.enter_context(patch.object(backups, name))
                for name in (
                    "owned_container",
                    "command",
                    "_archive_publication",
                    "_capture_host",
                )
            ]
            key = stack.enter_context(patch.object(backups.crypto, "generate_key"))
            for flags in ((), ("--host", "--portable")):
                with (
                    self.subTest(flags=flags),
                    self.assertRaisesRegex(box.BoxError, _BACKUP_BLOCK),
                ):
                    box.main(self.backup_argv(*flags))
            request = self.backup_review()
            with self.assertRaisesRegex(backups.BackupError, _BACKUP_BLOCK):
                tui_operations.execute(box, request, interaction=interaction)
        self.assert_no_effect()
        for effect in (*effects, key):
            effect.assert_not_called()
        interaction.stage.assert_called_once_with("validating")
        interaction.dispatched.assert_not_called()
        self.assertTrue(control.unchanged(self.path, latest))

    def test_absent_backup_preserves_cli_refresh_stop_and_reviewed_cold_capture(self):
        stable_key = workspace_identity.STABLE_IDENTITY_KEY
        self.data.pop(stable_key, None)
        box.atomic_json(self.path, self.data)
        stable = {"method": "linux-file-handle-v1", "fsid": "1", "handle": "synthetic"}
        probe = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, probe)
        parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)

        class BeforeEffect(Exception):
            pass

        def held(*, owning):
            with self.path.with_name(fence._ROUTE_LOCK).open("rb") as route:
                self.assert_route_gate_is_independent(route.fileno(), probe)
            scope = box.workspace_service.LIFECYCLE_LOCK.get()
            self.assertEqual(scope[0] if scope else None, self.path if owning else None)

        def stop(runtime, *argv, **options):
            held(owning=True)
            self.assertEqual(argv, ("stop", "--time", "10", self.data["container"]))
            raise BeforeEffect

        def generate(recipients, _path, *, minimum):
            held(owning=True)
            self.assertEqual(recipients, [_SYNTHETIC_RECIPIENT])
            self.assertIsNone(minimum)
            raise BeforeEffect

        with (
            self.mock_backup_host(),
            patch.object(
                workspace_identity,
                "snapshot",
                return_value=(self.data["project_identity"], stable),
            ),
        ):
            for reviewed in (False, True):
                with self.subTest(reviewed=reviewed), ExitStack() as stack:
                    self.backend.side_effect = lambda **_: held(owning=reviewed)
                    container = {
                        "State": {"Running": not reviewed},
                        "Mounts": [
                            {
                                "Type": "bind",
                                "Source": str(self.project),
                                "Destination": str(self.project),
                            }
                        ],
                    }
                    for target, value in (
                        ("owned_container", container),
                        (
                            "owned_volume",
                            {"Mountpoint": str(self.root / "synthetic-volume")},
                        ),
                        ("_archive_publication", nullcontext((parent,))),
                        (
                            "_ciphertext_staging",
                            nullcontext(self.root / "synthetic-staging"),
                        ),
                    ):
                        stack.enter_context(
                            patch.object(backups, target, return_value=value)
                        )
                    engine = stack.enter_context(
                        patch.object(backups, "command", side_effect=stop)
                    )
                    key = stack.enter_context(
                        patch.object(
                            backups.crypto, "generate_key", side_effect=generate
                        )
                    )
                    with self.assertRaises(BeforeEffect):
                        if reviewed:
                            tui_operations.execute(
                                box, self.backup_review(), interaction=Mock()
                            )
                        else:
                            box.main(self.backup_argv())
                    self.assertEqual(engine.call_count, int(not reviewed))
                    self.assertEqual(key.call_count, int(reviewed))
        self.assertEqual(box.read_json(self.path), self.data | {stable_key: stable})
        self.assertIn(
            "Stopping the existing container for a consistent backup.",
            self.stdout.getvalue(),
        )
        self.assertFalse((self.path.parent / "control").exists())
        self.assertFalse(self.slot.exists())
        with self.path.with_name(fence._ROUTE_LOCK).open("rb") as route:
            fcntl.flock(route, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_host_backup_and_read_only_archive_info_do_not_select_a_source(self):
        self.arm(control.capture(self.path))
        archive = str(self.root / "synthetic.ocbox")
        with (
            self.mock_backup_host(),
            patch.object(
                fence,
                "ordinary_route",
                side_effect=AssertionError("no workspace route"),
            ),
            patch.object(
                box, "find_workspace", side_effect=AssertionError("no selection")
            ),
            patch.object(backups, "_make_host_only") as host,
            patch.object(
                backups,
                "_opened_archive",
                return_value=nullcontext(({"kind": "host"}, None, None)),
            ),
        ):
            self.assertEqual(box.main(["backup", "--host", "--output", archive]), 0)
            host.assert_called_once()
            self.assertEqual(box.main(["backup-info", archive]), 0)
        self.assertIn('"format": "host"', self.stdout.getvalue())
        self.backend.assert_not_called()
