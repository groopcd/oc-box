"""Verify that installed orchestration cannot skip a retained-owner barrier."""

from contextlib import contextmanager, ExitStack, nullcontext
from dataclasses import replace
import os
from pathlib import Path
import signal
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_studio_installed as studio


class InstalledStudioTests(unittest.TestCase):
    def test_passive_boot_preserves_the_first_init_pin_for_prepared_adoption(self):
        workspace = "a" * 32
        container = "b" * 64
        stop = "c" * 64
        revision = "2026-12-09T00:00:10Z"
        path = Path("/synthetic/workspace.json")
        store = (Path("/graph"), Path("/runtime"), (Path("/volumes"),))
        volume = "/volumes/oc-box-home-" + workspace + "/_data"
        data = {
            "id": workspace,
            "container": "oc-box-" + workspace,
            "ready": True,
            "opencode_version": "2.4.1",
            "project": "/project",
            "home_volume": "oc-box-home-" + workspace,
        }
        box = SimpleNamespace(
            find_workspace=Mock(return_value=(path, data)),
            run=Mock(return_value=SimpleNamespace(returncode=0)),
        )
        owner = SimpleNamespace(box=box, path=path, data=data, _guest_stop_token=stop)
        scope = owner._retained_studio = object.__new__(studio.retained._RetainedStudio)
        environment = {"PATH": "/usr/bin"}
        prefix = studio._EnginePin(
            tuple(environment.items()),
            lambda: (f"/proc/{os.getpid()}/fd/99", "--remote=false"),
        )
        helper = studio.passive.CatatonitInit((), "d" * 64)
        reservation = object.__new__(studio.fence._StartupReservation)
        reservation.check = Mock()
        mounts = (data["project"], "/workspace", volume, "/home")
        before = {
            "Id": container,
            "Name": data["container"],
            "State": {"StartedAt": "before", "FinishedAt": "stopped"},
            "HostConfig": {"Init": True, "Privileged": False, "NetworkMode": "none"},
            "Mounts": [{}, {}],
        }
        init = object.__new__(studio.passive._Init)
        init._approved_init = helper
        closed = Mock()

        def pin(resources, *_args, **_kwargs):
            resources.callback(closed)
            return init

        with ExitStack() as patches:
            for module, methods in (
                (studio.workspace_service, {"_original_lifecycle_context": True}),
                (
                    studio.migration,
                    {
                        "in_progress": False,
                        "_stopped": True,
                        "engine_environment": environment,
                    },
                ),
                (studio.guest, {"guarded_resident_record": None}),
                (
                    studio.engine,
                    {
                        "_inspect_one": before,
                        "_prepared_home": object(),
                        "_running_instance": (container, revision, mounts),
                    },
                ),
                (studio.workspace_podman, {"_pin": object()}),
                (studio.fence, {"reserve_start": reservation}),
                (
                    studio.workspace_control,
                    {
                        "admission": nullcontext(),
                        "mark_uncertain_if_current": True,
                        "finish_transition": None,
                    },
                ),
                (studio, {"_engine_store": store, "passive_workspace_mounts": mounts}),
            ):
                for name, value in methods.items():
                    patches.enter_context(
                        patch.object(module, name, return_value=value)
                    )
            patches.enter_context(
                patch.object(studio.workspace_service, "LIFECYCLE_LOCK", Mock())
            )
            studio.workspace_service.LIFECYCLE_LOCK.get.return_value = (path, object())
            patches.enter_context(patch.object(studio._PreparedHomeBinding, "check"))
            current = patches.enter_context(patch.object(init, "current"))
            held = patches.enter_context(
                patch.object(studio.passive, "hold_running_init", side_effect=pin)
            )
            with ExitStack() as resources:
                generation = scope._passive_generation = studio.start_passive(
                    box,
                    path,
                    data,
                    stop_token=stop,
                    prefix=prefix,
                    environment=environment,
                    approved_init=helper,
                    resources=resources,
                    deadline=monotonic() + 5,
                )
                self.assertIs(generation.held_init, init)
                self.assertIs(held.call_args.args[0], resources)
                closed.assert_not_called()
                current.reset_mock()
                studio.verify_passive_generation(
                    owner, generation, helper, deadline=monotonic() + 5
                )
                current.assert_called_once_with()
                self.assertEqual(held.call_count, 1)
                current.reset_mock()
                with self.assertRaises(studio.retained.ScopeError):
                    studio.verify_passive_generation(
                        owner, replace(generation), helper, deadline=monotonic() + 5
                    )
                current.assert_not_called()
                self.assertEqual(held.call_count, 1)

                from oc_box import web_studio_guest_resident_producer as producer

                scope.owner = owner
                scope._passive_requested = True
                scope._resident_requested = False
                scope._published = None
                patches.enter_context(
                    patch.object(
                        scope, "in_foreground", side_effect=lambda action: action(owner)
                    )
                )
                patches.enter_context(
                    patch.object(studio.retained, "_fresh", return_value=True)
                )
                patches.enter_context(
                    patch.object(studio.retained.guest, "GuestOwnerProof")
                )
                make_producer = patches.enter_context(
                    patch.object(producer, "ResidentOwnerProducer")
                )
                launch = scope.start_prepared_native(
                    deadline=monotonic() + 5,
                    approved_init=helper,
                    generation=generation,
                )
                prepare = make_producer.return_value.start_prepared
                self.assertIs(prepare.call_args.kwargs["boot_init"], init)
                self.assertIs(prepare.call_args.kwargs["startup"], reservation)
                self.assertIs(launch, prepare.return_value)
                with self.assertRaises(studio.retained.ScopeError):
                    scope.start_prepared_native(
                        deadline=monotonic() + 5,
                        approved_init=helper,
                        generation=generation,
                    )
                self.assertEqual(prepare.call_count, 1)
            closed.assert_called_once()

    def test_measured_passive_boot_binds_crun_trace_to_the_held_init(self):
        workspace = "a" * 32
        container = "b" * 64
        stop = "c" * 64
        revision = "2026-12-09T00:00:10Z"
        path = Path("/synthetic/workspace.json")
        store = (
            (Path("/graph"), 1, 1),
            (Path("/run/user/1000/containers"), 1, 2),
            (Path("/volumes"), 1, 3),
        )
        volume = "/volumes/oc-box-home-" + workspace + "/_data"
        data = {
            "id": workspace,
            "container": "oc-box-" + workspace,
            "ready": True,
            "opencode_version": "2.4.1",
            "project": "/project",
            "home_volume": "oc-box-home-" + workspace,
        }
        box = SimpleNamespace(
            find_workspace=Mock(return_value=(path, data)),
            run=Mock(side_effect=AssertionError("ordinary start must not run")),
        )
        owner = SimpleNamespace(box=box, path=path, data=data, _guest_stop_token=stop)
        scope = owner._retained_studio = object.__new__(studio.retained._RetainedStudio)
        environment = {"PATH": "/usr/bin"}
        command = (f"/proc/{os.getpid()}/fd/99", "--remote=false")
        prefix = studio._EnginePin(tuple(sorted(environment.items())), lambda: command)
        helper = studio.passive.CatatonitInit((), "d" * 64)
        reservation = object.__new__(studio.fence._StartupReservation)
        reservation.check = Mock()
        mounts = ("/project", "/project", volume, "/home")
        before = {
            "Id": container,
            "Name": data["container"],
            "Mounts": [object(), object()],
            "State": {
                "StartedAt": "2026-12-09T00:00:00Z",
                "FinishedAt": "2026-12-09T00:00:05Z",
            },
            "HostConfig": {"Init": True, "Privileged": False, "NetworkMode": "none"},
        }
        init = object.__new__(studio.passive._Init)
        init._approved_init = helper
        init._pid = 4321
        observed = studio.oci_load.ObservedCrunSeccompInstall(
            container_id=container,
            boot_id=b"e" * 16,
            task_pid=4321,
            task_start_ticks=98765,
            crun_sha256=studio.oci_load._NATIVE_DIGESTS[1],
            kernel_image_sha256=studio.oci_load._KERNEL_IMAGE_SHA256,
            filter_sha256="f" * 64,
            successful=studio.oci_load.CrunSeccompCall(1, 4, 0),
        )
        measured = studio.oci_load.MeasuredCrunRuntime(
            container_id=container,
            boot_id=b"e" * 16,
            init_pid=4321,
            init_start_ticks=98765,
            bundle="/run/bundle",
            cgroup="/libpod.scope",
            profile_sha256="1" * 64,
            installed_filter=observed,
            native_digests=studio.oci_load._NATIVE_DIGESTS,
            active_lsms=("capability",),
            privileged=False,
            runtime_overrides=(),
        )
        with ExitStack() as patches:
            for module, methods in (
                (studio.workspace_service, {"_original_lifecycle_context": True}),
                (
                    studio.migration,
                    {
                        "in_progress": False,
                        "_stopped": True,
                        "engine_environment": environment,
                    },
                ),
                (studio.guest, {"guarded_resident_record": None}),
                (
                    studio.engine,
                    {
                        "_inspect_one": before,
                        "_prepared_home": object(),
                        "_running_instance": (container, revision, mounts),
                    },
                ),
                (studio.workspace_podman, {"_pin": object()}),
                (studio.fence, {"reserve_start": reservation}),
                (
                    studio.workspace_control,
                    {
                        "admission": nullcontext(),
                        "mark_uncertain_if_current": True,
                        "finish_transition": None,
                    },
                ),
                (studio, {"_engine_store": store, "passive_workspace_mounts": mounts}),
                (
                    studio.crun_trace,
                    {"trace_passive_start": measured, "_start_ticks": 98765},
                ),
            ):
                for name, value in methods.items():
                    patches.enter_context(
                        patch.object(module, name, return_value=value)
                    )
            patches.enter_context(
                patch.object(studio.workspace_service, "LIFECYCLE_LOCK", Mock())
            )
            studio.workspace_service.LIFECYCLE_LOCK.get.return_value = (path, object())
            patches.enter_context(patch.object(studio._PreparedHomeBinding, "check"))
            patches.enter_context(patch.object(init, "current"))
            patches.enter_context(
                patch.object(studio.passive, "hold_running_init", return_value=init)
            )
            with ExitStack() as resources:
                generation = scope._passive_generation = studio.start_passive(
                    box,
                    path,
                    data,
                    stop_token=stop,
                    prefix=prefix,
                    environment=environment,
                    approved_init=helper,
                    resources=resources,
                    deadline=monotonic() + 5,
                    measure_oci=True,
                )
                self.assertIs(generation.measured_oci, measured)
                studio.verify_passive_generation(
                    owner, generation, helper, deadline=monotonic() + 5
                )
                with patch.object(
                    studio.crun_trace, "_start_ticks", return_value=11111
                ):
                    with self.assertRaises(studio.retained.ScopeError):
                        studio.verify_passive_generation(
                            owner, generation, helper, deadline=monotonic() + 5
                        )

    def test_observation_scope_requires_the_installed_script_root_and_same_pty(self):
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            launcher = root / "installation/bin/oc-box"
            source = (
                root / "installation/lib/site-packages/oc_box/web_studio_installed.py"
            )
            registry = root / "workspaces" / ("a" * 32) / "workspace.json"
            for path in (launcher, registry):
                path.parent.mkdir(parents=True)
                path.touch()
            main = SimpleNamespace(__file__="/private/bootstrap.py")
            argv = [
                str(launcher),
                "web",
                "--studio",
                "--workspace",
                registry.parent.name,
                "--session",
                "ses_fixture",
            ]
            fake_sys = SimpleNamespace(
                modules={"__main__": main},
                argv=argv,
                flags=SimpleNamespace(isolated=True, no_site=True),
                dont_write_bytecode=True,
                executable=str(launcher.with_name("python")),
            )
            for object_, name, value in (
                (studio, "sys", fake_sys),
                (studio, "__file__", str(source)),
                (studio, "_observation", None),
                (studio.guest, "_regular_host", lambda: True),
                (studio.os, "getsid", lambda _: os.getpid()),
                (studio.os, "getpgrp", os.getpid),
            ):
                stack.enter_context(patch.object(object_, name, value))
            tty = stack.enter_context(
                patch.object(studio, "_observation_tty", return_value=(1, 2, 3))
            )
            options = {"deadline": monotonic() + 2, "service": Mock()}
            with studio._observe_installed_workspace(
                launcher, registry, "ses_fixture", **options
            ) as observation:
                self.assertFalse(observation._current())  # Still in the bootstrap.
                main.__file__ = str(launcher)
                self.assertTrue(observation._current())
                argv[-1] = "ses_other"
                self.assertFalse(observation._current())
                argv[-1] = "ses_fixture"
                tty.return_value = (1, 2, 4)
                self.assertFalse(observation._current())
            self.assertIsNone(observation.result)
            with self.assertRaises(studio.retained.ScopeError):
                with studio._observe_installed_workspace(
                    launcher, registry, "ses_fixture", **options
                ):
                    self.fail("consumed observation scope was replaced")

    def test_terminal_only_handoff_spends_the_exact_source_and_needs_native_reap_and_release(
        self,
    ):
        reviewed = studio.browser.Mode.REVIEWED_WORKSPACE_2_4_1
        workspace = studio.HistoryPolicy.WORKSPACE_ONLY
        verified = studio.retained.Release(studio.DrainReview.VERIFIED, "released")
        unverified = studio.retained.Release(
            studio.DrainReview.UNCONFIRMED, "unconfirmed"
        )
        pending = studio._PendingTerminal(object(), object())
        checked = studio.CheckedHistory(object(), b"[[],[]]", pending)
        receipt = studio.WorkspaceHistoryReceipt(checked, "a" * 64)
        reaped = studio.native.Result.RECEIPT_RECORDED

        for case, step in (
            ("legacy", studio.Step.BROWSER_DRAIN_UNVERIFIED),
            ("host-archive", studio.Step.BROWSER_DRAIN_UNVERIFIED),
            ("other-drain-failure", studio.Step.BROWSER_DRAIN_UNVERIFIED),
            ("copied-pending", studio.Step.SOURCE_HISTORY_UNVERIFIED),
            ("copied-source", studio.Step.WORKSPACE_HISTORY_UNVERIFIED),
            ("unreaped", studio.Step.NATIVE_REAP_UNVERIFIED),
            ("unverified-stop", studio.Step.STOP_UNVERIFIED),
            ("exact", studio.Step.WORKSPACE_COMPLETE),
        ):
            with self.subTest(case=case):
                scope = Mock()
                scope.launch_prepared_native.return_value = SimpleNamespace(
                    outcome=studio.browser.Outcome.CLOSED, cleanup_verified=False
                )
                scope.pending_prepared_terminal_shutdown.return_value = (
                    None if case == "other-drain-failure" else pending
                )
                scope.checked_prepared_history.return_value = (
                    replace(checked, _terminal_pending=replace(pending))
                    if case == "copied-pending"
                    else checked
                )
                scope.keep_prepared_workspace_history.return_value = (
                    replace(receipt, source=replace(checked))
                    if case == "copied-source"
                    else receipt
                )
                scope.retire_prepared_native.return_value = (
                    studio.native.Result.RETAIN_ORIGINAL
                    if case == "unreaped"
                    else reaped
                )
                scope.finish_prepared_native.return_value = (
                    unverified if case == "unverified-stop" else verified
                )
                result = studio._run_prepared(
                    scope,
                    "ses_fixture",
                    None,
                    None,
                    mode=studio.browser.Mode.REVIEWED_SEND_2_4_1
                    if case == "legacy"
                    else reviewed,
                    history_policy=studio.HistoryPolicy.HOST_ARCHIVE
                    if case == "host-archive"
                    else workspace,
                )
                self.assertIs(result.step, step)
                self.assertEqual(result.exit_code, 0 if case == "exact" else 1)
                self.assertFalse(result.launch.cleanup_verified)
                scope.archive_prepared_history.assert_not_called()
                if step is studio.Step.BROWSER_DRAIN_UNVERIFIED:
                    scope.checked_prepared_history.assert_not_called()
                else:
                    self.assertIs(
                        scope.checked_prepared_history.call_args.kwargs[
                            "terminal_pending"
                        ],
                        pending,
                    )
                if case in ("exact", "unverified-stop"):
                    self.assertIs(
                        scope.finish_prepared_native.call_args.args[0], receipt
                    )
                else:
                    scope.finish_prepared_native.assert_not_called()

    def test_archive_receiver_uncertainty_keeps_the_verified_writer_and_release(self):
        scope = object.__new__(studio.retained._RetainedStudio)
        generation = studio.PassiveGeneration(
            None, "fixture", "c" * 64, "synthetic", (), (), None, "a" * 64
        )
        scope._passive_generation = generation
        receiver = Mock()
        scope._resident_launch = SimpleNamespace(
            _workspace_handoff=object(), _archive_receiver=receiver
        )
        release = studio.retained.Release(studio.DrainReview.VERIFIED, "released")
        base = studio.Result(
            studio.Step.COMPLETE, studio.browser.Outcome.CLOSED, release=release
        )
        writer = studio.operations.Status(studio.operations.State.COMPLETED, None)
        delivery = object()

        with (
            patch.object(studio, "_run_prepared", return_value=base),
            patch.object(
                studio.actions,
                "finish_resident_archive",
                return_value=studio.actions._FinishedArchive(writer, delivery),
            ) as finish_writer,
        ):
            for value, interrupted, expected in (
                (studio.ArchiveReceiverRetirement.VERIFIED, False, 0),
                (studio.ArchiveReceiverRetirement.UNCONFIRMED, False, 1),
                (studio.ArchiveReceiverRetirement.UNCONFIRMED, True, 130),
            ):
                with self.subTest(value=value, interrupted=interrupted):
                    receiver.finish.reset_mock()
                    finish_writer.reset_mock()
                    receiver.finish.return_value = value
                    receiver.finish.side_effect = (
                        KeyboardInterrupt if interrupted else None
                    )
                    result = studio.run_prepared(
                        scope, "ses_fixture", approved_init=None, generation=generation
                    )
                    self.assertIs(result.step, studio.Step.COMPLETE)
                    self.assertIs(result.release, release)
                    self.assertIs(result.workspace_action, writer)
                    self.assertIs(result.archive_receiver_retirement, value)
                    self.assertFalse(result.retained)
                    self.assertEqual(result.exit_code, expected)
                    self.assertEqual(
                        "could not verify retirement of its archive result connection"
                        in result.diagnostic,
                        value is studio.ArchiveReceiverRetirement.UNCONFIRMED,
                    )
                    receiver.finish.assert_called_once_with(delivery)
                    finish_writer.assert_called_once_with(
                        scope, archive_receipt=None, release=release
                    )

    def test_early_browser_preflight_failure_closes_only_the_unpublished_loan(self):
        for error in (studio.browser.LaunchError(), KeyboardInterrupt()):
            with self.subTest(error=type(error)):
                scope = object.__new__(studio.retained._RetainedStudio)
                generation = studio.PassiveGeneration(
                    None,
                    "fixture",
                    "c" * 64,
                    "synthetic",
                    (),
                    (),
                    None,
                    "a" * 64,
                    native_send_review=studio.NativeSendReview(
                        "ses_fixture", "test", "reviewed"
                    ),
                )
                scope._passive_generation = generation
                resident = object.__new__(studio.browser.HeldResidentOwner)
                custody = object.__new__(studio.browser.Custody)
                object.__setattr__(resident, "custody", custody)
                scope._resident_owner = resident
                custody._terminal_uncertain = False
                custody._terminal_socket_client = None
                channel = custody._pending_terminal_socket_client = Mock()
                with (
                    patch.object(studio, "_run_prepared", side_effect=error),
                    patch.object(custody, "_on_owner_thread", return_value=True),
                    self.assertRaises(type(error)),
                ):
                    studio.run_prepared(
                        scope,
                        "ses_fixture",
                        approved_init=None,
                        generation=generation,
                        mode=studio.browser.Mode.REVIEWED_WORKSPACE_2_4_1,
                        history_policy=studio.HistoryPolicy.WORKSPACE_ONLY,
                    )
                channel.close.assert_called_once()
                self.assertIsNone(custody._pending_terminal_socket_client)
                self.assertIs(scope._resident_owner, resident)
                self.assertTrue(custody._terminal_uncertain)

    def test_prepared_home_binding_rejects_reuse_of_the_volume_name_or_path(self):
        uid = os.geteuid()
        workspace = "a" * 32
        volume = "oc-box-home-" + workspace
        data = {"id": workspace, "home_volume": volume}
        box = SimpleNamespace(LABEL="io.oc-box.workspace")
        with tempfile.TemporaryDirectory() as root, ExitStack() as stack:
            path = Path(root) / volume / "_data"
            path.mkdir(parents=True, mode=0o700)
            source = str(path)
            row = {
                "Name": volume,
                "Driver": "local",
                "Scope": "local",
                "Mountpoint": source,
                "MountCount": 0,
                "Labels": {box.LABEL: workspace},
                "CreatedAt": "2026-03-04T05:06:07Z",
            }
            stack.enter_context(
                patch.object(studio.engine, "_inspect_one", return_value=row)
            )

            def observe(*, stopped=False):
                return studio.engine._prepared_home(
                    box, data, source, env={}, deadline=1.0, stopped=stopped
                )

            home = studio._PreparedHomeBinding(
                observe(stopped=True),
                studio.workspace_podman._pin(
                    stack, source, uid, owner=uid, directory=True
                ),
            )
            home.check(observe())
            for count in (False, None, -1, 2, "0"):
                with self.subTest(count=count):
                    row["MountCount"] = count
                    with self.assertRaises(studio.engine.OwnerLeaseError):
                        observe()
            row["MountCount"] = 1
            home.check(observe())
            with self.assertRaises(studio.engine.OwnerLeaseError):
                observe(stopped=True)
            row["CreatedAt"] = "2026-03-04T05:06:08Z"
            with self.assertRaises(studio.guest.GuestOwnerError):
                home.check(observe())
            row["CreatedAt"] = "2026-03-04T05:06:07Z"
            path.rename(path.with_name("parked"))
            path.mkdir(mode=0o700)
            with self.assertRaises(studio.workspace_podman.InventoryError):
                home.check(observe())

    def test_substituted_passive_record_cannot_start_the_prepared_resident(self):
        scope = object.__new__(studio.retained._RetainedStudio)
        original = studio.PassiveGeneration(
            None, "fixture", "c" * 64, "synthetic", (), (), None, "a" * 64
        )
        scope._passive_generation = original
        with patch.object(scope, "start_prepared_native") as start:
            with self.assertRaises(studio.retained.ScopeError):
                studio.run_prepared(
                    scope,
                    "ses_fixture",
                    approved_init=None,
                    generation=replace(original),
                    mode=studio.browser.Mode.READ_ONLY_2_4_1,
                )
            start.assert_not_called()

    def test_workspace_mode_refuses_host_history_or_missing_send_review(self):
        scope = object.__new__(studio.retained._RetainedStudio)
        root = "ses_fixture"
        reviewed = studio.NativeSendReview(root, "openai", "gpt-4.1")
        for policy, review in (
            (studio.HistoryPolicy.HOST_ARCHIVE, reviewed),
            (studio.HistoryPolicy.WORKSPACE_ONLY, None),
        ):
            generation = studio.PassiveGeneration(
                None,
                "fixture",
                "c" * 64,
                "synthetic",
                (),
                (),
                None,
                "a" * 64,
                native_send_review=review,
            )
            scope._passive_generation = generation
            with (
                self.subTest(policy=policy),
                patch.object(scope, "start_prepared_native") as start,
                self.assertRaises(studio.retained.ScopeError),
            ):
                studio.run_prepared(
                    scope,
                    root,
                    approved_init=None,
                    generation=generation,
                    mode=studio.browser.Mode.REVIEWED_WORKSPACE_2_4_1,
                    history_policy=policy,
                )
            start.assert_not_called()

    def test_only_full_workspace_mode_requests_the_pre_spawn_terminal_review(self):
        selected = "ses_fixture"
        for mode in studio.browser.Mode:
            with self.subTest(mode=mode):
                scope = SimpleNamespace(
                    start_prepared_native=Mock(return_value=None),
                    launch_prepared_native=Mock(),
                )
                generation = object()
                result = studio._run_prepared(
                    scope, selected, None, generation, mode=mode
                )
                self.assertIs(result.step, studio.Step.NATIVE_START_UNVERIFIED)
                arguments = scope.start_prepared_native.call_args.kwargs
                self.assertIs(arguments["generation"], generation)
                if mode is studio.browser.Mode.REVIEWED_WORKSPACE_2_4_1:
                    self.assertEqual(arguments["terminal_root"], selected)
                else:
                    self.assertNotIn("terminal_root", arguments)
                scope.launch_prepared_native.assert_not_called()

    def test_partial_or_uncertain_handoff_never_reaches_a_later_effect(self):
        release = studio.retained.Release(studio.DrainReview.VERIFIED, "released")
        for interrupted, failure, step in (
            (False, "start_prepared_native", studio.Step.NATIVE_START_UNVERIFIED),
            (False, "launch_prepared_native", studio.Step.BROWSER_DRAIN_UNVERIFIED),
            (False, "checked_prepared_history", studio.Step.SOURCE_HISTORY_UNVERIFIED),
            (False, "archive_prepared_history", studio.Step.HOST_ARCHIVE_UNVERIFIED),
            (False, "retire_prepared_native", studio.Step.NATIVE_REAP_UNVERIFIED),
            (False, "finish_prepared_native", studio.Step.STOP_UNVERIFIED),
            (False, None, studio.Step.COMPLETE),
            (True, None, studio.Step.COMPLETE),
        ):
            with (
                self.subTest(failure=failure, interrupted=interrupted),
                ExitStack() as stack,
            ):
                scope = object.__new__(studio.retained._RetainedStudio)
                generation = studio.PassiveGeneration(
                    None, "fixture", "c" * 64, "synthetic", (), (), None, "a" * 64
                )
                scope._passive_generation = generation
                seen = []
                source_receipt, host_receipt, approved = object(), object(), object()
                browser = (
                    studio.browser.Outcome.INTERRUPTED
                    if interrupted
                    else studio.browser.Outcome.CLOSED
                )
                launch = SimpleNamespace(
                    outcome=browser,
                    cleanup_verified=failure != "launch_prepared_native",
                )
                good = (
                    ("start_prepared_native", object(), None),
                    ("launch_prepared_native", launch, launch),
                    ("checked_prepared_history", source_receipt, None),
                    (
                        "archive_prepared_history",
                        SimpleNamespace(
                            status=studio.archive.Status.VERIFIED, receipt=host_receipt
                        ),
                        SimpleNamespace(
                            status=studio.archive.Status.RETAIN_UNCONFIRMED
                        ),
                    ),
                    (
                        "retire_prepared_native",
                        studio.native.Result.RECEIPT_RECORDED,
                        studio.native.Result.RETAIN_ORIGINAL,
                    ),
                    (
                        "finish_prepared_native",
                        release,
                        studio.retained.Release(
                            studio.DrainReview.UNCONFIRMED, "unconfirmed"
                        ),
                    ),
                )

                def effect(name, success, refused):
                    def invoke(*args, **kwargs):
                        seen.append(name)
                        if name == "start_prepared_native":
                            self.assertIs(kwargs["approved_init"], approved)
                            self.assertIs(kwargs["generation"], generation)
                        elif name == "launch_prepared_native":
                            self.assertIs(
                                kwargs["mode"], studio.browser.Mode.READ_ONLY_2_4_1
                            )
                            self.assertEqual(kwargs["selected_root"], "ses_fixture")
                        elif name == "archive_prepared_history":
                            self.assertIs(args[0], source_receipt)
                        elif name in (
                            "retire_prepared_native",
                            "finish_prepared_native",
                        ):
                            self.assertIs(args[0], host_receipt)
                        return refused if name == failure else success

                    return invoke

                for name, success, refused in good:
                    stack.enter_context(
                        patch.object(
                            scope, name, side_effect=effect(name, success, refused)
                        )
                    )
                result = studio.run_prepared(
                    scope,
                    "ses_fixture",
                    approved_init=approved,
                    generation=generation,
                    mode=studio.browser.Mode.READ_ONLY_2_4_1,
                )
                order = [name for name, _, _ in good]
                self.assertEqual(
                    seen,
                    order if failure is None else order[: order.index(failure) + 1],
                )
                self.assertIs(result.step, step)
                if step is studio.Step.COMPLETE:
                    self.assertIs(result.release, release)
                    self.assertEqual(result.exit_code, 130 if interrupted else 0)
                else:
                    self.assertEqual(result.exit_code, 1)

    def test_repeat_archive_verdict_is_only_a_fixed_failure_diagnostic(self):
        private = "PRIVATE_SYNTHETIC"
        launch = SimpleNamespace(
            outcome=studio.browser.Outcome.CLOSED, cleanup_verified=True, body=private
        )
        scope = SimpleNamespace(
            start_prepared_native=Mock(return_value=object()),
            launch_prepared_native=Mock(return_value=launch),
            checked_prepared_history=Mock(return_value=object()),
            archive_prepared_history=Mock(),
            retire_prepared_native=Mock(),
            finish_prepared_native=Mock(),
        )
        for repeat in studio.archive._Repeat:
            with self.subTest(repeat=repeat):
                scope.archive_prepared_history.return_value = studio.archive.Review(
                    studio.archive.Status.REFUSED, repeat=repeat
                )
                result = studio._run_prepared(scope, "ses_fixture", None, None)
                self.assertIs(result.step, studio.Step.HOST_ARCHIVE_UNVERIFIED)
                self.assertIs(result.archive_repeat, repeat)
                self.assertIsNone(result.history)
                self.assertIsNone(result.release)
                self.assertEqual(result.exit_code, 1)
                self.assertIn(f"repeat-check={repeat.value}", result.diagnostic)
                self.assertNotIn(private, result.diagnostic)
                self.assertIn(
                    "no fallback was attempted",
                    replace(result, retained=True).diagnostic,
                )
        scope.launch_prepared_native.assert_called_with(
            mode=studio.browser.Mode.REVIEWED_SETTINGS_2_4_1,
            capabilities=studio.browser._CAPABILITIES,
            selected_root="ses_fixture",
        )
        scope.retire_prepared_native.assert_not_called()
        scope.finish_prepared_native.assert_not_called()

    def test_workspace_only_close_never_opens_the_host_archive(self):
        release = studio.retained.Release(studio.DrainReview.VERIFIED, "released")
        for keep in (False, True):
            with self.subTest(keep=keep):
                checked = object()
                receipt = studio.WorkspaceHistoryReceipt(checked, "a" * 64)
                scope = SimpleNamespace(
                    start_prepared_native=Mock(return_value=object()),
                    launch_prepared_native=Mock(
                        return_value=SimpleNamespace(
                            outcome=studio.browser.Outcome.CLOSED, cleanup_verified=True
                        )
                    ),
                    checked_prepared_history=Mock(return_value=checked),
                    keep_prepared_workspace_history=Mock(
                        return_value=receipt if keep else None
                    ),
                    archive_prepared_history=Mock(
                        side_effect=AssertionError("opened a host archive")
                    ),
                    retire_prepared_native=Mock(
                        return_value=studio.native.Result.RECEIPT_RECORDED
                    ),
                    finish_prepared_native=Mock(return_value=release),
                )
                result = studio._run_prepared(
                    scope,
                    "ses_fixture",
                    None,
                    None,
                    history_policy=studio.HistoryPolicy.WORKSPACE_ONLY,
                )
                scope.archive_prepared_history.assert_not_called()
                self.assertIs(
                    scope.keep_prepared_workspace_history.call_args.args[0], checked
                )
                if keep:
                    self.assertIs(result.step, studio.Step.WORKSPACE_COMPLETE)
                    self.assertIn("Host history was left unchanged.", result.diagnostic)
                    self.assertEqual(result.exit_code, 0)
                    self.assertIs(result.history, receipt)
                    self.assertIs(
                        scope.retire_prepared_native.call_args.args[0], receipt
                    )
                    self.assertIs(
                        scope.finish_prepared_native.call_args.args[0], receipt
                    )
                else:
                    self.assertIs(result.step, studio.Step.WORKSPACE_HISTORY_UNVERIFIED)
                    self.assertEqual(result.exit_code, 1)
                    scope.retire_prepared_native.assert_not_called()
                    scope.finish_prepared_native.assert_not_called()


class WorkspaceLaunchTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)

        def patching(*args, **kwargs):
            return stack.enter_context(patch.object(*args, **kwargs))

        temporary = stack.enter_context(tempfile.TemporaryDirectory())
        self.address = Path(temporary) / "controller"
        self.path = Path(temporary) / "workspaces" / ("a" * 32) / "workspace.json"
        self.data = {"id": self.path.parent.name, "project": "/synthetic/project"}
        self.root, self.stop = "ses_fixture", "b" * 64
        self.box = SimpleNamespace(
            runtime_safeguard=SimpleNamespace(current=Mock(return_value=None))
        )
        self.tty, self.init_current = Mock(), Mock(return_value=True)
        self.env = {"PATH": "/usr/bin", "HOME": "/synthetic/home"}
        self.command = (f"/proc/{os.getpid()}/fd/99", "--remote=false")
        self.approved = studio.passive.CatatonitInit((), "c" * 64)
        self.history = studio.WorkspaceHistoryReceipt(object(), "e" * 64)
        self.pins = set()
        self.handoff = None
        self.scope = None
        patching(studio.retained, "_active", None)
        patching(studio.guest, "_regular_host", return_value=True)
        self.foreground = patching(
            studio.studio_init_offer, "terminal", return_value=nullcontext(self.tty)
        )
        self.engine_env = patching(
            studio.migration, "engine_environment", return_value=self.env
        )
        self.pin_engine = patching(
            studio.local, "pin_local_witness_engine", side_effect=self._engine
        )
        self.pin_init = patching(
            studio.passive, "qualified_catatonit", side_effect=self._init
        )
        patching(studio.workspace_service, "socket_path", return_value=self.address)
        self.prepare = patching(studio.retained, "prepare", side_effect=self._prepare)
        self.boot = patching(
            studio.retained._RetainedStudio,
            "boot_passive",
            autospec=True,
            side_effect=self._boot,
        )
        self.prepared = patching(studio, "run_prepared")
        self.ordinary = patching(studio.workspace_service.Owner, "__enter__")
        self.generic_release = patching(studio.retained._RetainedStudio, "release")
        self.addCleanup(self._close_fixture_pins)

    def _launch(self, *, root="ses_fixture", **options):
        result = studio.run_workspace(
            self.box, self.path, self.data, root, reviewed_stop=self.stop, **options
        )
        self.ordinary.assert_not_called()
        self.generic_release.assert_not_called()
        return result

    @contextmanager
    def _engine(self, environment):
        self.assertIs(environment, self.env)
        self.pins.add("engine")
        try:
            yield SimpleNamespace(
                environment=environment, command_path=lambda: self.command[0]
            )
        finally:
            self.pins.remove("engine")

    @contextmanager
    def _init(self, *, deadline):
        self.pins.add("init")
        try:
            yield (None, None, self.approved, self.init_current)
        finally:
            self.pins.remove("init")

    def _prepare(self, owner, *, capture_stop, reviewed_stop):
        self.assertIs(type(owner), studio.workspace_service.Owner)
        self.assertIs(owner.path, self.path)
        self.assertIs(owner.data, self.data)
        self.assertIs(capture_stop, True)
        self.assertEqual(reviewed_stop, self.stop)
        self.assertEqual(self.pins, {"engine", "init"})
        self.scope = studio.retained._RetainedStudio(owner)
        owner._retained_studio = studio.retained._active = self.scope
        return self.scope

    def _boot(
        self,
        scope,
        *,
        prefix,
        environment,
        approved_init,
        deadline,
        native_send_review=None,
        measure_oci=False,
    ):
        self.assertIs(scope, self.scope)
        self.assertIs(environment, self.env)
        self.assertIs(approved_init, self.approved)
        self.assertEqual(self.pins, {"engine", "init"})
        self.assertEqual(prefix(), self.command)
        self.assertIs(type(measure_oci), bool)
        self.measured_oci_requested = measure_oci
        self.handoff = studio.PassiveGeneration(
            self.path,
            self.data["id"],
            "d" * 64,
            "synthetic",
            (),
            tuple(environment.items()),
            prefix,
            self.stop,
            init=approved_init,
            native_send_review=native_send_review,
        )
        scope._passive_requested = True
        scope._passive_generation = self.handoff
        return self.handoff

    def _close_fixture_pins(self):
        if self.scope is not None and hasattr(self.scope, "_installed_resources"):
            self.scope._installed_resources.close()

    def test_terminal_and_production_input_refuse_before_engine_or_ownership(self):
        self.foreground.return_value = nullcontext(None)
        result = self._launch(read_only=True)
        self.assertIs(result.step, studio.Step.FOREGROUND_REQUIRED)
        self.foreground.return_value = nullcontext(self.tty)
        self.assertIs(
            studio._production_input_verified(
                self.box, self.path, self.data, self.root
            ),
            True,
        )
        with patch.object(studio, "_production_input_verified", return_value=False):
            result = self._launch()
            self.assertIs(result.step, studio.Step.INPUT_UNVERIFIED)
            self.assertIs(
                self._launch(read_only=False).step, studio.Step.INPUT_UNVERIFIED
            )
        self.assertFalse(result.retained)
        self.assertEqual(result.exit_code, 1)
        self.engine_env.assert_not_called()
        self.pin_engine.assert_not_called()
        self.pin_init.assert_not_called()
        self.prepare.assert_not_called()

    def test_installed_observation_cannot_override_production_or_retry_a_launch(self):
        with patch.object(studio, "_observation_tty", return_value=(1, 2, 3)):
            observation = studio._InstalledObservation(
                Path("/installed/bin/oc-box"),
                self.path,
                self.root,
                monotonic() + 5,
                Mock(),
            )
        self.box.__file__ = str(Path(studio.__file__).with_name("oc_box.py"))
        with (
            patch.dict(studio.sys.modules, {"oc_box.oc_box": self.box}),
            patch.object(studio, "_observation", observation),
            patch.object(observation, "_current", return_value=True),
            patch.object(studio, "_production_input_verified", return_value=False),
        ):
            result = self._launch()
            self.assertIs(result.step, studio.Step.INPUT_UNVERIFIED)
            self.assertIs(studio._observation, studio._OBSERVATION_SPENT)
            self.engine_env.assert_not_called()
            observation._service.assert_not_called()
            with self._approve_production():
                self._launch()
            self.assertFalse(hasattr(self.scope, "_installed_observation"))
            self.assertIsNone(observation.result)

    def test_installed_observation_yields_only_the_exact_result_after_cleanup(self):
        self.box.__file__ = str(Path(studio.__file__).with_name("oc_box.py"))
        for fail in (True, False):
            with self.subTest(fail=fail):
                step = Mock(
                    side_effect=RuntimeError() if fail else None, return_value=True
                )
                with patch.object(studio, "_observation_tty", return_value=(1, 2, 3)):
                    observation = studio._InstalledObservation(
                        Path("/installed/bin/oc-box"),
                        self.path,
                        self.root,
                        monotonic() + 5,
                        step,
                    )
                original = []

                def finish(scope, *_args, **_kwargs):
                    self.assertIs(scope._installed_observation, observation)
                    self.assertEqual(self.pins, {"engine", "init"})
                    self.assertIsNone(observation.result)
                    selected = SimpleNamespace(session=self.root)
                    launch = studio.browser._ForegroundLaunch(None, None, frozenset())
                    launch.transport = SimpleNamespace(_selected=selected)
                    launch.state = SimpleNamespace(
                        _chat_ready=lambda: True,
                        _selected_session=selected,
                        _reads=SimpleNamespace(_grant_is_current=lambda _: True),
                    )
                    grant = SimpleNamespace(expires_at=monotonic() + 2)
                    with patch.object(
                        scope, "_original_resident_launch", return_value=launch
                    ):
                        for _ in range(2):
                            observation._service_wait(
                                launch, scope, self.tty, grant, self.root
                            )
                    step.assert_called_once_with(launch, deadline=grant.expires_at)
                    if fail:
                        result = studio.Result(
                            studio.Step.BROWSER_DRAIN_UNVERIFIED, launch=launch
                        )
                    else:
                        scope._release = studio.retained.Release(
                            studio.DrainReview.VERIFIED, "released"
                        )
                        scope.owner._retained_studio = studio.retained._active = None
                        result = studio.Result(
                            studio.Step.WORKSPACE_COMPLETE,
                            studio.browser.Outcome.CLOSED,
                            launch=launch,
                            history=self.history,
                            release=scope._release,
                        )
                    original.append(result)
                    return result

                self.prepared.side_effect = finish
                with (
                    self._approve_production(),
                    patch.dict(studio.sys.modules, {"oc_box.oc_box": self.box}),
                    patch.object(studio, "_observation", observation),
                    patch.object(observation, "_current", return_value=True),
                ):
                    result = self._launch()
                self.assertFalse(hasattr(self.scope, "_installed_observation"))
                if fail:
                    self.assertIs(result.step, studio.Step.BROWSER_DRAIN_UNVERIFIED)
                    self.assertTrue(result.retained)
                    self.assertEqual(self.pins, {"engine", "init"})
                    self.assertIsNone(observation.result)
                    self._close_fixture_pins()
                    studio.retained._active = None
                else:
                    self.assertEqual(self.pins, set())
                    self.assertIs(result, original[0])
                    self.assertIs(observation.result, result)

    def test_read_only_requires_an_exact_boolean(self):
        for value in (None, 0, 1, "true"):
            with self.subTest(value=value):
                result = self._launch(read_only=value)
                self.assertIs(result.step, studio.Step.SCOPE_UNVERIFIED)
                self.assertFalse(result.retained)
        self.foreground.assert_not_called()
        self.engine_env.assert_not_called()
        self.prepare.assert_not_called()

    def _send_modes(self):
        return SimpleNamespace(
            READ_ONLY_2_4_1=studio.browser.Mode.READ_ONLY_2_4_1,
            REVIEWED_SETTINGS_2_4_1=studio.browser.Mode.REVIEWED_SETTINGS_2_4_1,
            REVIEWED_WORKSPACE_2_4_1=studio.browser.Mode.REVIEWED_WORKSPACE_2_4_1,
            REVIEWED_SEND_2_4_1=object(),
        )

    @contextmanager
    def _approve_production(self):
        review = studio.NativeSendReview(self.root, "openai", "gpt-4.1")
        with (
            patch.object(studio, "_production_input_verified", return_value=True),
            patch.object(studio, "_review_native_send", return_value=review) as asked,
        ):
            yield asked

    def test_send_only_requires_an_exact_boolean_and_cannot_combine_modes(self):
        for value in (None, 0, 1, "true"):
            with self.subTest(value=value):
                result = self._launch(send_only=value)
                self.assertIs(result.step, studio.Step.SCOPE_UNVERIFIED)
        self.assertIs(
            self._launch(read_only=True, send_only=True).step,
            studio.Step.SCOPE_UNVERIFIED,
        )
        self.foreground.assert_not_called()
        self.engine_env.assert_not_called()

    def test_exact_foreground_send_review_is_retained_with_the_original_boot(self):
        modes = self._send_modes()
        self.tty.fd = 42
        self.prepared.return_value = studio.Result(studio.Step.NATIVE_START_UNVERIFIED)
        with (
            patch.object(studio.browser, "Mode", modes),
            patch.object(studio.select, "select", return_value=([42], [], [])),
            patch.object(
                studio.os, "read", return_value=b"SEND ses_fixture openai gpt-4.1\n"
            ),
            patch.object(studio, "_production_input_verified") as default_gate,
        ):
            result = self._launch(send_only=True)
        default_gate.assert_not_called()
        self.assertIs(result.step, studio.Step.NATIVE_START_UNVERIFIED)
        review = self.boot.call_args.kwargs["native_send_review"]
        self.assertEqual(
            review, studio.NativeSendReview(self.root, "openai", "gpt-4.1")
        )
        self.assertIs(self.handoff.native_send_review, review)
        self.prepared.assert_called_once_with(
            self.scope,
            self.root,
            approved_init=self.approved,
            generation=self.handoff,
            mode=modes.REVIEWED_SEND_2_4_1,
            history_policy=studio.HistoryPolicy.WORKSPACE_ONLY,
        )

    def test_missing_or_unbound_send_review_refuses_before_boot(self):
        modes = self._send_modes()
        self.tty.fd = 42
        with (
            patch.object(studio.browser, "Mode", modes),
            patch.object(studio.select, "select", return_value=([42], [], [])),
            patch.object(studio.os, "read") as read,
        ):
            for answer in (
                b"\n",
                b"SEND ses_another openai gpt-4.1\n",
                b"SEND ses_fixture open* gpt-4.1\n",
                b"SEND ses_fixture openai+alias gpt-4.1\n",
                b"SEND ses_fixture openai gpt-4.1@variant\n",
                b"SEND ses_fixture openai gpt-4.1",
                b"SEND ses_fixture openai gpt-4.1 extra\n",
            ):
                with self.subTest(answer=answer):
                    read.return_value = answer
                    result = self._launch(send_only=True)
                    self.assertIs(result.step, studio.Step.SEND_REVIEW_UNVERIFIED)
                    self.assertFalse(result.retained)
        self.engine_env.assert_not_called()
        self.prepare.assert_not_called()

    def test_workspace_mode_requires_an_exact_review_after_production_admission(self):
        step = studio.Step
        self.prepared.return_value = studio.Result(step.NATIVE_START_UNVERIFIED)
        with self._approve_production() as asked:
            review = asked.return_value
            asked.return_value = studio.NativeSendReview(
                "ses_other", "openai", "gpt-4.1"
            )
            self.assertIs(self._launch().step, step.SEND_REVIEW_UNVERIFIED)
            self.boot.assert_not_called()
            asked.return_value = review
            self.assertIs(self._launch().step, step.NATIVE_START_UNVERIFIED)
        self.assertIs(self.handoff.native_send_review, review)
        self.assertIs(
            self.prepared.call_args.kwargs["mode"],
            studio.browser.Mode.REVIEWED_WORKSPACE_2_4_1,
        )
        self.assertIs(
            self.prepared.call_args.kwargs["history_policy"],
            studio.HistoryPolicy.WORKSPACE_ONLY,
        )

    def test_existing_lifecycle_lock_connection_admission_and_implicit_root_refuse(
        self,
    ):
        held = studio.workspace_service.LIFECYCLE_LOCK.set((self.path, object()))
        try:
            self.assertIs(
                self._launch(read_only=True).step, studio.Step.SCOPE_UNVERIFIED
            )
        finally:
            studio.workspace_service.LIFECYCLE_LOCK.reset(held)
        with patch.object(studio.workspace_service, "live_connection", return_value={}):
            self.assertIs(
                self._launch(read_only=True).step, studio.Step.SCOPE_UNVERIFIED
            )
        self.box.runtime_safeguard.current.return_value = object()
        self.assertIs(self._launch(read_only=True).step, studio.Step.SCOPE_UNVERIFIED)
        self.box.runtime_safeguard.current.return_value = None
        self.assertIs(
            self._launch(read_only=True, root=None).step, studio.Step.SCOPE_UNVERIFIED
        )
        self.engine_env.assert_not_called()
        self.prepare.assert_not_called()

    def test_original_engine_helper_scope_and_generation_stay_pinned_until_release(
        self,
    ):
        def finish(
            scope, selected_root, *, approved_init, generation, mode, history_policy
        ):
            self.assertIs(scope, self.scope)
            self.assertEqual(selected_root, self.root)
            self.assertIs(approved_init, self.approved)
            self.assertIs(generation, self.handoff)
            self.assertIs(mode, studio.browser.Mode.READ_ONLY_2_4_1)
            self.assertIs(history_policy, studio.HistoryPolicy.WORKSPACE_ONLY)
            self.assertEqual(self.pins, {"engine", "init"})
            # Losing the terminal after boot cannot stop original cleanup.
            self.tty.check.side_effect = OSError()
            self.init_current.return_value = False
            self.assertEqual(generation.prefix(), self.command)
            release = studio.retained.Release(studio.DrainReview.VERIFIED, "released")
            scope._release = release
            scope.owner._retained_studio = studio.retained._active = None
            return studio.Result(
                studio.Step.WORKSPACE_COMPLETE,
                studio.browser.Outcome.CLOSED,
                history=self.history,
                release=release,
            )

        self.prepared.side_effect = finish
        with patch.object(studio, "_production_input_verified") as production_input:
            result = self._launch(read_only=True)
        production_input.assert_not_called()
        self.assertIs(result.step, studio.Step.WORKSPACE_COMPLETE)
        self.assertEqual(result.exit_code, 0)
        self.assertFalse(result.retained)
        self.assertEqual(self.pins, set())
        self.assertEqual(self.tty.check.call_count, 2)

    def test_lost_terminal_cannot_hand_off_passive_boot(self):
        self.tty.check.side_effect = [None, OSError("private terminal detail")]
        with self._approve_production():
            result = self._launch()
        self.assertIs(result.step, studio.Step.PASSIVE_START_UNVERIFIED)
        self.assertTrue(result.retained)
        self.assertEqual(self.pins, {"engine", "init"})
        self.assertNotIn("private terminal detail", result.diagnostic)
        self.prepared.assert_not_called()

    def test_unconfirmed_stop_capture_keeps_scope_without_boot(self):
        def capture(owner, **kwargs):
            scope = self._prepare(owner, **kwargs)
            scope._release = studio.retained.Release(
                studio.DrainReview.UNCONFIRMED, "unconfirmed"
            )
            return scope

        self.prepare.side_effect = capture
        result = self._launch(read_only=True)
        self.assertIs(result.step, studio.Step.SCOPE_UNVERIFIED)
        self.assertTrue(result.retained)
        self.assertEqual(self.pins, {"engine", "init"})
        self.boot.assert_not_called()
        self.prepared.assert_not_called()

    def test_apparent_complete_without_original_scope_release_retains_both_pins(self):
        self.prepared.return_value = studio.Result(
            studio.Step.WORKSPACE_COMPLETE,
            studio.browser.Outcome.CLOSED,
            history=self.history,
            release=studio.retained.Release(studio.DrainReview.VERIFIED, "released"),
        )
        with self._approve_production():
            result = self._launch()
        self.assertIs(result.step, studio.Step.STOP_UNVERIFIED)
        self.assertTrue(result.retained)
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(self.pins, {"engine", "init"})

    def test_workspace_success_requires_launcher_pins_to_close(self):
        def fail_close():
            raise OSError("private pin details")

        def finish(scope, *_args, **_kwargs):
            scope._installed_resources.callback(fail_close)
            release = studio.retained.Release(studio.DrainReview.VERIFIED, "released")
            scope._release = release
            scope.owner._retained_studio = studio.retained._active = None
            return studio.Result(
                studio.Step.WORKSPACE_COMPLETE,
                studio.browser.Outcome.CLOSED,
                history=self.history,
                release=release,
            )

        self.prepared.side_effect = finish
        result = self._launch(read_only=True)
        self.assertIs(result.step, studio.Step.PINS_RELEASE_UNVERIFIED)
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(self.pins, set())
        self.assertNotIn("private pin details", result.diagnostic)

    def test_helper_refusal_releases_preownership_engine_and_reports_fixed_failure(
        self,
    ):
        self.pin_init.side_effect = ValueError("private engine or helper details")
        with self._approve_production():
            result = self._launch()
        self.assertIs(result.step, studio.Step.INIT_UNVERIFIED)
        self.assertFalse(result.retained)
        self.assertEqual(self.pins, set())
        self.assertEqual(result.diagnostic, studio.Step.INIT_UNVERIFIED.value)
        self.prepare.assert_not_called()

    def test_sigint_absorbed_by_original_barrier_still_exits_130(self):
        def unconfirmed(*args, **kwargs):
            try:
                signal.raise_signal(signal.SIGINT)
            except KeyboardInterrupt:
                return studio.Result(studio.Step.BROWSER_DRAIN_UNVERIFIED)
            self.fail("SIGINT did not reach the original barrier")

        self.prepared.side_effect = unconfirmed
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        try:
            with self._approve_production():
                result = self._launch()
            self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)
        finally:
            signal.signal(signal.SIGINT, previous)
        self.assertIs(result.step, studio.Step.BROWSER_DRAIN_UNVERIFIED)
        self.assertTrue(result.retained)
        self.assertEqual(result.exit_code, 130)
        self.assertEqual(self.pins, {"engine", "init"})
