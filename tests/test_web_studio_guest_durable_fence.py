"""Synthetic registry, flock, crash and fsync tests; no engine or real state."""

from contextlib import contextmanager, nullcontext
from contextvars import copy_context
from copy import copy
from dataclasses import replace
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from oc_box import history_write_intent, web_studio_guest_durable_fence as fence
from oc_box import workspace_control as control, workspace_service
from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from oc_box.workspace_service import LIFECYCLE_LOCK


_ID = "a" * 32
_TARGET = fence.RunningGuest(_ID, "b" * 64, "2026-01-02T03:04:05.000000006Z", "c" * 32)
_IDENTITY = GuestOwnerIdentity(
    _ID,
    _TARGET.generation,
    _TARGET.container_id,
    _TARGET.started_at,
    "http://127.0.0.1:28461",
    7412,
    "2.4.1",
)
_RESTORE = fence.StoppedRestore(
    _ID, _TARGET.container_id, ("ses_" + "f" * 32, "ses_" + "e" * 32), "d" * 64
)
_WORKSPACE_HISTORY = "9" * 64


def _deadline():
    return monotonic() + 3


@contextmanager
def _lock(path, *, acquire=True, original=False):
    with path.with_name("lock").open("a+") as stream:
        if acquire:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if original:
            with workspace_service._hold_lifecycle_scope(path, stream):
                yield
            return
        held = LIFECYCLE_LOCK.set((path, stream))
        try:
            yield
        finally:
            LIFECYCLE_LOCK.reset(held)


def _arm(path, baseline, *, running=None, current=None, target=_TARGET, startup=None):
    return fence.arm(
        path,
        target,
        baseline=baseline,
        deadline=_deadline(),
        verify_running=(lambda now: _TARGET) if running is None else running,
        current=(lambda now: _IDENTITY) if current is None else current,
        startup=startup,
    )


def _reserve(path, baseline, *, stopped=lambda _: _TARGET.container_id):
    return fence.reserve_start(
        path,
        _ID,
        _TARGET.container_id,
        baseline=baseline,
        verify_stopped=stopped,
        deadline=_deadline(),
    )


def _reserve_restore(path, baseline, *, stopped=lambda _: _RESTORE):
    return fence.reserve_stopped_restore(
        path, _RESTORE, baseline=baseline, verify_stopped=stopped, deadline=_deadline()
    )


def _publish_restore(reservation, ticket, *, writer=None, delta=None):
    def verified(correlation, _):
        return correlation

    return reservation.publish(
        ticket,
        verify_writer=verified if writer is None else writer,
        verify_delta=verified if delta is None else delta,
        deadline=_deadline(),
    )


def _retire(handle):
    ticket = handle.begin_retirement(deadline=_deadline())
    handle.record_retirement(ticket, verify=lambda _: ticket, deadline=_deadline())
    return ticket


def _finalize(handle, ticket):
    return handle._finalize_stop(
        ticket,
        checkpoint="8" * 64,
        verify=lambda _: _TARGET,
        guard=lambda _: None,
        deadline=_deadline(),
    )


def _couple(handle, ticket, **overrides):
    proofs = {
        "workspace_history": _WORKSPACE_HISTORY,
        "verify": lambda _: _TARGET,
        "verify_history": lambda digest, _: (
            _RESTORE if digest == _WORKSPACE_HISTORY else None
        ),
        "verify_stopped": lambda _: _RESTORE,
        **overrides,
    }
    return handle._finalize_stop_for_restore(
        ticket, _RESTORE, deadline=_deadline(), **proofs
    )


def _crash(path, mode):
    path = Path(path)
    with _lock(path, original=mode.startswith(("restore-", "coupled-"))):
        baseline = control.capture(path)
        if mode.startswith("restore-"):
            _crash_restore(path, baseline, mode)
        if mode == "passive-start":
            _reserve(path, baseline)
            os._exit(31)
        if mode == "arm-torn":

            def partial(fd, data):
                os.write(fd, data[:7])
                os._exit(31)

            with patch.object(control, "_write_all", side_effect=partial):
                _arm(path, baseline)
        handle = _arm(path, baseline)
        handle.review_active(_IDENTITY, deadline=_deadline())
        if mode.startswith("coupled-"):
            _crash_coupled(handle, _retire(handle), mode)
        if mode == "armed":
            os._exit(31)
        if mode == "retiring":
            handle.begin_retirement(deadline=_deadline())
            os._exit(31)
        if mode in ("release-moved", "release-verified"):
            ticket = _retire(handle)
            if mode == "release-moved":
                move = fence._move_finished

                def stop_after_move(*args):
                    move(*args)
                    os._exit(31)

                with patch.object(fence, "_move_finished", side_effect=stop_after_move):
                    _finalize(handle, ticket)
            else:
                # All checks passed but the exact release effect never ran.
                with patch.object(
                    fence.os, "unlink", side_effect=lambda *a, **k: os._exit(31)
                ):
                    _finalize(handle, ticket)
        raise AssertionError("incorrect synthetic crash mode")


def _crash_coupled(handle, ticket, mode):
    if mode == "coupled-before-intent":
        with patch.object(
            fence._StoppedRestoreReservation,
            "_plant",
            side_effect=lambda *_: os._exit(31),
        ):
            _couple(handle, ticket)
    if mode == "coupled-torn-intent":
        write = control._write_all

        def partial(fd, data):
            if b'"phase":"stopped-restore-intent"' in data:
                os.write(fd, data[:7])
                os._exit(31)
            write(fd, data)

        with patch.object(control, "_write_all", partial):
            _couple(handle, ticket)
    if mode in ("coupled-before-unlink", "coupled-after-unlink"):
        unlink = os.unlink

        def at_release(name, *, dir_fd=None):
            if mode == "coupled-after-unlink":
                unlink(name, dir_fd=dir_fd)
            os._exit(31)

        with patch.object(fence.os, "unlink", at_release):
            _couple(handle, ticket)
    raise AssertionError("incorrect synthetic coupled crash mode")


def _crash_restore(path, baseline, mode):
    write = control._write_all

    def tear(row):
        def partial(fd, data):
            if row in data:
                os.write(fd, data[:7])
                os._exit(31)
            write(fd, data)

        return partial

    if mode == "restore-intent-torn":
        with patch.object(
            control, "_write_all", tear(b'"phase":"stopped-restore-intent"')
        ):
            _reserve_restore(path, baseline)
    restore = _reserve_restore(path, baseline)
    with restore.dispatch(deadline=_deadline()) as ticket:
        if mode == "restore-dispatch":
            os._exit(31)
    if mode == "restore-result-torn":
        with patch.object(
            control, "_write_all", tear(b'"phase":"stopped-restore-result"')
        ):
            _publish_restore(restore, ticket)
    if mode == "restore-release-moved":
        move = fence._move_finished

        def crash_after_move(*args):
            move(*args)
            os._exit(31)

        with patch.object(fence, "_move_finished", crash_after_move):
            _publish_restore(restore, ticket)
    raise AssertionError("incorrect synthetic restore crash mode")


class DurableGuestFenceTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="studio-managed-fence-unit-")
        self.addCleanup(temporary.cleanup)
        self.fixture(temporary.name)

    def fixture(self, root):
        self.root = Path(root)
        self.path = self.registry(_ID)
        self.slot = self.path.parent / "managed-guest"
        self.pending = self.path.with_name("managed-guest-release-pending.json")
        self.route_lock = self.path.with_name(fence._ROUTE_LOCK)
        self.finished = self.path.with_name(
            "managed-guest-finished-" + _TARGET.generation
        )

    def registry(self, ident):
        path = self.root / "workspaces" / ident / "workspace.json"
        path.parent.mkdir(parents=True, mode=0o700)
        path.write_text(
            json.dumps(
                {"id": ident, "version": 2, "project": str(self.root / "project")}
            )
        )
        return path

    def look(self):
        return fence.lookup(self.path, _ID)

    def assert_routes_refuse(self):
        for route in (
            fence.ordinary_route(self.path, _ID),
            fence.bulk_purge_route(self.path),
        ):
            with self.assertRaises(fence.GuestFenceError), route:
                self.fail("An ordinary route entered with a release obstruction")
        with _lock(self.path):
            baseline = control.capture(self.path)
            with self.assertRaises(fence.GuestFenceError):
                _reserve(self.path, baseline)
            with self.assertRaises(fence.GuestFenceError):
                _arm(self.path, baseline)

    def test_absence_does_not_initialize_managed_or_old_control(self):
        self.assertEqual(self.look(), fence.Observation(fence.Status.ABSENT))
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        with _lock(self.path), self.assertRaises(fence.GuestFenceError):
            _arm(self.path, "d" * 64)
        self.assertFalse(self.slot.exists())
        self.assertFalse(self.path.with_name("control").exists())

    def test_route_lock_coexists_with_history_journal_through_release(self):
        registration = json.loads(self.path.read_text()) | {"opencode_version": "2.4.1"}
        self.path.write_text(json.dumps(registration))
        baseline = control.capture(self.path)
        witnesses = []
        with history_write_intent.Journal(
            self.path, _ID, profile="ordinary-create-2.4.1"
        ) as journal:
            with fence.ordinary_route(
                self.path, _ID, registration=registration
            ) as recheck:
                lock = self.route_lock.stat()
                self.assertEqual(stat.S_IMODE(lock.st_mode), 0o600)
                self.assertEqual(lock.st_size, 0)
                with self.route_lock.open("rb") as probe:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertIsNone(journal.load())
                recheck()

            def witness(target):
                def verify(_):
                    with self.route_lock.open("rb") as probe:
                        self.assertTrue(
                            os.path.samestat(lock, os.fstat(probe.fileno()))
                        )
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(probe, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    self.assertIsNone(journal.load())
                    witnesses.append(target)
                    return target

                return verify

            with _lock(self.path):
                startup = _reserve(
                    self.path, baseline, stopped=witness(_TARGET.container_id)
                )
                handle = _arm(
                    self.path, baseline, running=witness(_TARGET), startup=startup
                )
                handle.review_active(_IDENTITY, deadline=_deadline())
                ticket = _retire(handle)
                self.assertIs(
                    handle._finalize_stop(
                        ticket,
                        checkpoint="8" * 64,
                        verify=witness(_TARGET),
                        guard=lambda _: None,
                        deadline=_deadline(),
                    ),
                    _TARGET,
                )
        self.assertEqual(witnesses, [_TARGET.container_id, _TARGET, _TARGET])
        self.assertTrue(os.path.samestat(lock, self.route_lock.stat()))
        self.assertIs(self.look().status, fence.Status.ABSENT)

    def test_workspace_history_release_does_not_claim_a_host_checkpoint(self):
        digest = "f" * 64
        baseline = control.capture(self.path)
        with _lock(self.path):
            handle = _arm(self.path, baseline)
            handle.review_active(_IDENTITY, deadline=_deadline())
            ticket = _retire(handle)
            with self.assertRaises(fence.GuestFenceError):
                handle._finalize_stop(
                    ticket,
                    checkpoint="8" * 64,
                    workspace_history=digest,
                    verify=lambda _: self.fail("ambiguous history authorized stop"),
                    guard=lambda _: None,
                    deadline=_deadline(),
                )
            self.assertIs(
                handle._finalize_stop(
                    ticket,
                    workspace_history=digest,
                    check_workspace_store=lambda _: None,
                    verify=lambda _: _TARGET,
                    guard=lambda _: None,
                    deadline=_deadline(),
                ),
                _TARGET,
            )
        finished = self.path.parent / (fence._FINISHED + _TARGET.generation)
        row = json.loads((finished / "stopped.json").read_text())
        self.assertEqual(row["workspace_history"], digest)
        self.assertNotIn("checkpoint", row)
        self.assertIs(self.look().status, fence.Status.ABSENT)

    def test_workspace_store_refusal_at_release_keeps_the_fence(self):
        baseline = control.capture(self.path)
        finished = self.path.parent / (fence._FINISHED + _TARGET.generation)

        def verify_store(_):
            self.assertTrue((finished / "stopped.json").is_file())
            self.assertTrue(self.pending.is_file())
            raise fence.GuestFenceError()

        with _lock(self.path):
            handle = _arm(self.path, baseline)
            handle.review_active(_IDENTITY, deadline=_deadline())
            ticket = _retire(handle)
            with self.assertRaises(fence.GuestFenceError):
                handle._finalize_stop(
                    ticket,
                    workspace_history="f" * 64,
                    check_workspace_store=verify_store,
                    verify=lambda _: _TARGET,
                    guard=lambda _: None,
                    deadline=_deadline(),
                )
        self.assertTrue(self.pending.is_file())
        self.assertIsNot(self.look().status, fence.Status.ABSENT)

    def test_only_opt_in_accepts_atomic_replacement_with_exact_typed_registration(self):
        registration = json.loads(self.path.read_text()) | {"ready": True}
        equal = json.dumps(registration, sort_keys=True, indent=2)
        for scenario, opt_in, body, same_inode, accepts in (
            ("default", False, equal, False, False),
            ("equal", True, equal, False, True),
            ("same-inode", True, equal, True, False),
            (
                "different-value",
                True,
                json.dumps(registration | {"ready": False}),
                False,
                False,
            ),
            (
                "different-type",
                True,
                json.dumps(registration | {"ready": 1}),
                False,
                False,
            ),
            (
                "duplicate-key",
                True,
                equal.replace('"ready": true', '"ready": false, "ready": true'),
                False,
                False,
            ),
        ):
            with self.subTest(scenario=scenario):
                self.path.write_text(json.dumps(registration))
                with fence.ordinary_route(
                    self.path,
                    _ID,
                    registration=registration.copy(),
                    allow_equal_registration_replacement=opt_in,
                ) as recheck:
                    if same_inode:
                        self.path.write_text(body)
                    else:
                        replacement = self.path.with_name("replacement.json")
                        replacement.write_text(body)
                        replacement.replace(self.path)
                    with (
                        nullcontext()
                        if accepts
                        else self.assertRaises(fence.GuestFenceError)
                    ):
                        recheck()
                        recheck()

    def test_ordinary_recheck_still_refuses_unsafe_or_replaced_route_lock(self):
        registration = json.loads(self.path.read_text())
        for change in ("mode", "symlink", "replacement", "directory"):
            with self.subTest(change=change):
                with fence.ordinary_route(
                    self.path,
                    _ID,
                    registration=registration,
                    allow_equal_registration_replacement=True,
                ) as recheck:
                    if change == "mode":
                        self.route_lock.chmod(0o644)
                    elif change == "symlink":
                        self.route_lock.unlink()
                        self.route_lock.symlink_to(self.path)
                    elif change == "replacement":
                        replacement = self.path.with_name("replacement.lock")
                        replacement.touch(mode=0o600)
                        replacement.replace(self.route_lock)
                    else:
                        parked = self.path.parent.with_name("parked")
                        self.path.parent.rename(parked)
                        self.path.parent.mkdir(mode=0o700)
                        self.path.write_text(json.dumps(registration))
                        os.link(parked / self.route_lock.name, self.route_lock)
                    with self.assertRaises(fence.GuestFenceError):
                        recheck()
                self.route_lock.unlink()

    def test_replacing_route_lock_during_start_review_or_release_preserves_fence(self):
        parent = self.root
        for boundary in ("reserve", "arm", "release"):
            with (
                self.subTest(boundary=boundary),
                TemporaryDirectory(dir=parent) as root,
            ):
                self.fixture(root)
                baseline = control.capture(self.path)

                def replace_lock(target):
                    def verify(_):
                        path = self.path.with_name("replacement.lock")
                        path.touch(mode=0o600)
                        path.replace(self.route_lock)
                        return target

                    return verify

                with _lock(self.path):
                    if boundary == "reserve":
                        with self.assertRaises(fence.GuestFenceError):
                            _reserve(
                                self.path,
                                baseline,
                                stopped=replace_lock(_TARGET.container_id),
                            )
                        self.assertFalse(self.slot.exists())
                    elif boundary == "arm":
                        startup = _reserve(self.path, baseline)
                        with self.assertRaises(fence.GuestFenceError):
                            _arm(
                                self.path,
                                baseline,
                                running=replace_lock(_TARGET),
                                startup=startup,
                            )
                        self.assertEqual(list(self.slot.iterdir()), [])
                    else:
                        handle = _arm(self.path, baseline)
                        handle.review_active(_IDENTITY, deadline=_deadline())
                        ticket = _retire(handle)
                        with self.assertRaises(fence.GuestFenceError):
                            handle._finalize_stop(
                                ticket,
                                checkpoint="8" * 64,
                                verify=lambda _: _TARGET,
                                guard=replace_lock(None),
                                deadline=_deadline(),
                            )
                        self.assertIs(self.look().phase, fence.Phase.RECEIPT)
                        self.assertFalse(self.pending.exists())
                        self.assertFalse(self.finished.exists())

    def test_original_live_review_and_exact_retirement_do_not_release_fence(self):
        baseline = control.capture(self.path)
        marker = self.path.with_name("control") / "history-stop.json"
        original_marker = marker.read_bytes(), marker.stat().st_ino
        with _lock(self.path):
            handle = _arm(self.path, baseline)
            self.assertEqual(
                self.look(),
                fence.Observation(fence.Status.UNRESOLVED, fence.Phase.ARMED, False),
            )
            self.assertEqual(
                handle.review_active(_IDENTITY, deadline=_deadline()),
                fence.Observation(fence.Status.ACTIVE, fence.Phase.ARMED, False),
            )
            ticket = handle.begin_retirement(deadline=_deadline())
            self.assertEqual(self.look().phase, fence.Phase.RETIRING)
            with self.assertRaises(fence.GuestFenceError):
                handle.record_retirement(
                    object(), verify=lambda _: ticket, deadline=_deadline()
                )
            verify = Mock(return_value=ticket)
            handle.record_retirement(ticket, verify=verify, deadline=_deadline())
            verify.assert_called_once()
            self.assertEqual(
                self.look(),
                fence.Observation(fence.Status.UNRESOLVED, fence.Phase.RECEIPT, False),
            )
            with self.assertRaises(fence.GuestFenceError):
                handle.record_retirement(ticket, verify=verify, deadline=_deadline())
            verify.assert_called_once()
        self.assertEqual(original_marker, (marker.read_bytes(), marker.stat().st_ino))
        self.assertEqual(stat.S_IMODE(self.slot.stat().st_mode), 0o700)
        for item in self.slot.iterdir():
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)
            row = json.loads(item.read_bytes())
            self.assertEqual(row["started_at"], _TARGET.started_at)
            self.assertEqual(row["container"], _TARGET.container_id)
            self.assertNotIn(_IDENTITY.endpoint, item.read_text())
        with _lock(self.path), self.assertRaises(fence.GuestFenceError):
            _arm(self.path, baseline)

    def test_passive_reservation_promotes_in_place_only_under_original_scope(self):
        baseline = control.capture(self.path)
        with _lock(self.path):
            startup = _reserve(self.path, baseline)
            stamp = self.slot.stat().st_ino
            self.assertEqual(list(self.slot.iterdir()), [])
            self.assertEqual(self.look(), fence.Observation(fence.Status.UNRESOLVED))
            with self.assertRaises(fence.GuestFenceError):
                with fence.ordinary_route(self.path, _ID):
                    self.fail("An ordinary route entered during passive startup")
            with self.assertRaises(fence.GuestFenceError):
                _arm(self.path, baseline)
            startup.check(deadline=_deadline())
            handle = _arm(self.path, baseline, startup=startup)
            self.assertEqual(self.slot.stat().st_ino, stamp)
            self.assertIs(self.look().phase, fence.Phase.ARMED)
            self.assertIs(
                handle.review_active(_IDENTITY, deadline=_deadline()).status,
                fence.Status.ACTIVE,
            )
            with self.assertRaises(fence.GuestFenceError):
                _arm(self.path, baseline, startup=startup)

    def test_stopped_restore_publishes_only_exact_intent_and_read_back_result(self):
        baseline = control.capture(self.path)
        finished = self.path.with_name(fence._RESTORE_FINISHED + _RESTORE.correlation)
        intent = {
            "version": 1,
            "phase": "stopped-restore-intent",
            "workspace": _RESTORE.workspace_id,
            "container": _RESTORE.container_id,
            "fresh_ids": list(_RESTORE.fresh_ids),
            "correlation": _RESTORE.correlation,
        }
        sync = os.fsync
        synced = []

        def record_sync(fd):
            sync(fd)
            synced.append(Path(os.readlink(f"/proc/self/fd/{fd}")).name)

        def check_gates_free(until):
            self.assertGreater(until, monotonic())
            with control.admission(self.path, timeout=0):
                self.assertTrue(control.unchanged(self.path, baseline))
            with self.route_lock.open("rb") as route:
                fcntl.flock(route, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def stopped(until):
            check_gates_free(until)
            return _RESTORE

        events = []

        def writer(ticket, until):
            check_gates_free(until)
            events.append("exact writer reaped")
            return ticket

        def delta(ticket, until):
            check_gates_free(until)
            events.append("exact store delta")
            return ticket

        with _lock(self.path, original=True):
            with patch.object(fence.os, "fsync", record_sync):
                restore = _reserve_restore(self.path, baseline, stopped=stopped)
            self.assertEqual(synced, [_ID, fence._RESTORE_INTENT, fence._SLOT])
            self.assertEqual(self.look(), fence.Observation(fence.Status.UNRESOLVED))
            record = self.slot / fence._RESTORE_INTENT
            self.assertEqual(json.loads(record.read_bytes()), intent)
            self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o600)
            inode = self.slot.stat().st_ino
            with restore.dispatch(deadline=_deadline()) as ticket:
                self.assertIs(ticket.target, _RESTORE)
                self.assertEqual(json.loads(record.read_bytes()), intent)
            with self.assertRaises(fence.GuestFenceError):
                with restore.dispatch(deadline=_deadline()):
                    pass
            with self.assertRaises(fence.GuestFenceError):
                _publish_restore(restore, replace(ticket))
            synced.clear()
            with patch.object(fence.os, "fsync", record_sync):
                self.assertIs(
                    _publish_restore(restore, ticket, writer=writer, delta=delta),
                    ticket,
                )
            self.assertEqual(
                synced,
                [fence._RELEASE_PENDING, _ID, fence._RESTORE_RESULT, fence._SLOT, _ID],
            )
            self.assertEqual(events, ["exact writer reaped", "exact store delta"])
            with self.assertRaises(fence.GuestFenceError):
                _publish_restore(restore, ticket, writer=writer, delta=delta)
            no_retry = Mock(return_value=_RESTORE)
            with self.assertRaises(fence.GuestFenceError):
                _reserve_restore(self.path, baseline, stopped=no_retry)
            no_retry.assert_not_called()
        self.assertEqual(finished.stat().st_ino, inode)
        self.assertEqual(json.loads((finished / record.name).read_bytes()), intent)
        result = json.loads((finished / fence._RESTORE_RESULT).read_bytes())
        self.assertEqual(result, intent | {"phase": "stopped-restore-result"})
        self.assertIs(self.look().status, fence.Status.ABSENT)
        with fence.ordinary_route(self.path, _ID) as recheck:
            recheck()

    def test_stopped_restore_invalid_outcomes_keep_intent_and_refuse_retry(self):
        parent = self.root
        for scenario in (
            "raw-ack",
            "copied-writer-proof",
            "wrong-delta",
            "changed-runtime",
            "racing-stop",
            "replaced-registry",
            "replaced-marker",
        ):
            with (
                self.subTest(scenario=scenario),
                TemporaryDirectory(dir=parent) as root,
            ):
                self.fixture(root)
                baseline = control.capture(self.path)
                stopped = Mock(return_value=_RESTORE)
                writer = Mock(side_effect=lambda token, _: token)
                delta = Mock(side_effect=lambda token, _: token)
                stops = []
                with _lock(self.path, original=True):
                    restore = _reserve_restore(self.path, baseline, stopped=stopped)
                    with restore.dispatch(deadline=_deadline()) as ticket:
                        pass
                    if scenario == "raw-ack":
                        writer.side_effect = lambda *_: _RESTORE.fresh_ids
                    elif scenario == "copied-writer-proof":
                        writer.side_effect = lambda token, _: replace(token)
                    elif scenario == "wrong-delta":
                        delta.side_effect = lambda *_: True
                    elif scenario == "changed-runtime":
                        stopped.return_value = replace(_RESTORE, container_id="c" * 64)
                    else:

                        def change(token, _):
                            if scenario == "racing-stop":
                                # No route, admission, or marker lock is held by
                                # the restore during long native verification.
                                with control.admission(self.path, timeout=0):
                                    stops.append(control.request_stop(self.path))
                            else:
                                source = (
                                    self.path
                                    if scenario == "replaced-registry"
                                    else self.path.with_name(control._DIRECTORY)
                                    / control._MARKER
                                )
                                fresh = source.with_name("replacement.json")
                                fresh.write_bytes(source.read_bytes())
                                fresh.chmod(0o600)
                                fresh.replace(source)
                            return token

                        writer.side_effect = change
                    with self.assertRaises(fence.GuestFenceError):
                        _publish_restore(restore, ticket, writer=writer, delta=delta)
                    writer.assert_called_once()
                    if scenario in ("raw-ack", "copied-writer-proof"):
                        delta.assert_not_called()
                    if scenario == "racing-stop":
                        self.assertEqual(len(stops), 1)
                        self.assertNotEqual(stops[0], baseline)
                        self.assertTrue(control.unchanged(self.path, stops[0]))
                    with self.assertRaises(fence.GuestFenceError):
                        _publish_restore(restore, ticket)
                self.assertEqual(
                    self.look(), fence.Observation(fence.Status.UNRESOLVED)
                )
                self.assertEqual(
                    list(self.slot.iterdir()), [self.slot / fence._RESTORE_INTENT]
                )
                self.assert_routes_refuse()

    def test_stopped_restore_dispatch_requires_the_original_context_and_intent_inode(
        self,
    ):
        parent = self.root
        for scenario in ("copied-context", "replaced-intent"):
            with (
                self.subTest(scenario=scenario),
                TemporaryDirectory(dir=parent) as root,
            ):
                self.fixture(root)
                baseline = control.capture(self.path)
                with _lock(self.path, original=True):
                    restore = _reserve_restore(self.path, baseline)

                    def dispatch():
                        with restore.dispatch(deadline=_deadline()):
                            return

                    with self.assertRaises(fence.GuestFenceError):
                        with copy(restore).dispatch(deadline=_deadline()):
                            pass

                    if scenario == "replaced-intent":
                        intent = self.slot / fence._RESTORE_INTENT
                        fresh = self.slot / "replacement.json"
                        fresh.write_bytes(intent.read_bytes())
                        fresh.chmod(0o600)
                        fresh.replace(intent)
                        enter = dispatch
                    else:
                        enter = lambda: copy_context().run(dispatch)
                    with self.assertRaises(fence.GuestFenceError):
                        enter()
                    with self.assertRaises(fence.GuestFenceError):
                        dispatch()
                self.assert_routes_refuse()

    def test_stopped_restore_changed_final_readback_preserves_release_obstruction(self):
        baseline = control.capture(self.path)
        finished = self.path.with_name(fence._RESTORE_FINISHED + _RESTORE.correlation)
        sync = os.fsync
        root = self.path.parent.stat()

        def change_after_move(fd):
            sync(fd)
            if os.path.samestat(root, os.fstat(fd)) and finished.is_dir():
                result = finished / fence._RESTORE_RESULT
                changed = json.loads(result.read_bytes())
                changed["fresh_ids"].reverse()
                result.write_bytes(fence._encoded(changed))

        with _lock(self.path, original=True):
            restore = _reserve_restore(self.path, baseline)
            with restore.dispatch(deadline=_deadline()) as ticket:
                pass
            with (
                patch.object(fence.os, "fsync", change_after_move),
                self.assertRaises(fence.GuestFenceError),
            ):
                _publish_restore(restore, ticket)
            with self.assertRaises(fence.GuestFenceError):
                _publish_restore(restore, ticket)
        self.assertFalse(self.slot.exists())
        self.assertTrue(self.pending.is_file())
        self.assertTrue(finished.is_dir())
        self.assert_routes_refuse()

    def test_coupled_stop_keeps_exact_release_obstruction_until_durable_intent(self):
        baseline = control.capture(self.path)
        fsync, unlink = os.fsync, os.unlink
        checkpoint = []
        synced = []

        def record_sync(fd):
            fsync(fd)
            synced.append(Path(os.readlink(f"/proc/self/fd/{fd}")).name)
            if self.finished.is_dir() and not self.slot.exists():
                checkpoint.append(self.look().status)

        def release(name, *, dir_fd):
            checkpoint.append(self.look().status)
            self.assertEqual(name, self.pending.name)
            self.assertEqual(json.loads(self.pending.read_bytes()), pending)
            self.assertEqual((self.slot / fence._RESTORE_INTENT).read_bytes(), intent)
            self.assertEqual(
                synced,
                [
                    self.pending.name,
                    _ID,
                    "stopped.json",
                    self.slot.name,
                    _ID,
                    _ID,
                    fence._RESTORE_INTENT,
                    self.slot.name,
                ],
            )
            unlink(name, dir_fd=dir_fd)

        def free_gates(until):
            self.assertGreater(until, monotonic())
            with control.admission(self.path, timeout=0):
                with control._control(self.path, create=False) as (marker, _):
                    with control._writer(marker):
                        self.assertTrue(control.unchanged(self.path, baseline))
            with self.route_lock.open("rb") as route:
                fcntl.flock(route, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def verify(until):
            free_gates(until)
            return _TARGET

        def verify_history(digest, until):
            self.assertEqual(digest, _WORKSPACE_HISTORY)
            free_gates(until)
            return _RESTORE

        def verify_stopped(until):
            free_gates(until)
            return _RESTORE

        intent = fence._encoded(
            {
                "version": 1,
                "phase": "stopped-restore-intent",
                "workspace": _ID,
                "container": _TARGET.container_id,
                "correlation": _RESTORE.correlation,
                "fresh_ids": _RESTORE.fresh_ids,
            }
        )
        with _lock(self.path, original=True):
            run = _arm(self.path, baseline)
            run.review_active(_IDENTITY, deadline=_deadline())
            retirement = _retire(run)
            previous = self.slot.stat()
            stopped = {
                **json.loads((self.slot / "armed.json").read_bytes()),
                "phase": "stopped",
                "workspace_history": _WORKSPACE_HISTORY,
            }
            pending = {
                **stopped,
                "phase": "release-pending",
                "slot": [previous.st_dev, previous.st_ino],
            }
            with (
                patch.object(fence.os, "fsync", record_sync),
                patch.object(fence.os, "unlink", release),
            ):
                restore = _couple(
                    run,
                    retirement,
                    verify=verify,
                    verify_history=verify_history,
                    verify_stopped=verify_stopped,
                )
            self.assertEqual(checkpoint, [fence.Status.UNRESOLVED] * 2)
            self.assertFalse(self.pending.exists())
            self.assertTrue(os.path.samestat(previous, self.finished.stat()))
            self.assertFalse(os.path.samestat(previous, self.slot.stat()))
            self.assertEqual(
                (self.finished / "stopped.json").read_bytes(), fence._encoded(stopped)
            )
            self.assertEqual(self.look(), fence.Observation(fence.Status.UNRESOLVED))
            with control.disposal_admission(self.path, timeout=0):
                self.assertIs(
                    restore.check_pending(_RESTORE, deadline=_deadline()), _RESTORE
                )
            with self.assertRaises(fence.GuestFenceError):
                restore.check_pending(replace(_RESTORE), deadline=_deadline())
            with self.assertRaises(fence.GuestFenceError):
                _couple(run, retirement)
            with self.assertRaises(fence.GuestFenceError):
                _finalize(run, retirement)
            with restore.dispatch(deadline=_deadline()) as ticket:
                self.assertIs(ticket.target, _RESTORE)
            self.assertIs(_publish_restore(restore, ticket), ticket)
        self.assertEqual(
            (self.finished / "stopped.json").read_bytes(), fence._encoded(stopped)
        )
        self.assertIs(self.look().status, fence.Status.ABSENT)

    def test_coupled_stop_refuses_wrong_evidence_or_new_stop_without_fallback(self):
        parent = self.root
        for scenario in (
            "copied-stop",
            "copied-history",
            "invalid-digest",
            "new-stop",
            "replaced-marker",
        ):
            with (
                self.subTest(scenario=scenario),
                TemporaryDirectory(dir=parent) as root,
            ):
                self.fixture(root)
                baseline = control.capture(self.path)
                stops = []
                witness = Mock(return_value=_TARGET)

                def stop_during_history(_, until):
                    self.assertGreater(until, monotonic())
                    stops.append(control.request_stop(self.path))
                    return _RESTORE

                proofs = {
                    "copied-stop": {"verify": lambda _: replace(_TARGET)},
                    "copied-history": {"verify_history": lambda *_: replace(_RESTORE)},
                    "invalid-digest": {"workspace_history": None},
                    "new-stop": {"verify_history": stop_during_history},
                    "replaced-marker": {"verify": witness},
                }[scenario]
                with _lock(self.path, original=True):
                    run = _arm(self.path, baseline)
                    run.review_active(_IDENTITY, deadline=_deadline())
                    retirement = _retire(run)
                    if scenario == "replaced-marker":
                        marker = (
                            self.path.with_name(control._DIRECTORY) / control._MARKER
                        )
                        replacement = marker.with_name("replacement.json")
                        replacement.write_bytes(marker.read_bytes())
                        replacement.chmod(0o600)
                        replacement.replace(marker)
                        self.assertTrue(control.unchanged(self.path, baseline))
                    with self.assertRaises(fence.GuestFenceError):
                        _couple(run, retirement, **proofs)
                    if scenario == "replaced-marker":
                        witness.assert_not_called()
                    if scenario == "new-stop":
                        self.assertEqual(len(stops), 1)
                        self.assertTrue(control.unchanged(self.path, stops[0]))
                        self.assertNotEqual(stops[0], baseline)
                    with self.assertRaises(fence.GuestFenceError):
                        _couple(run, retirement)
                    with self.assertRaises(fence.GuestFenceError):
                        _finalize(run, retirement)
                self.assertIs(self.look().phase, fence.Phase.RECEIPT)
                self.assertFalse(self.pending.exists())
                self.assertFalse(self.finished.exists())
                self.assert_routes_refuse()

    def test_coupled_stop_retains_release_obstruction_when_new_intent_readback_changes(
        self,
    ):
        baseline = control.capture(self.path)
        plant = fence._StoppedRestoreReservation._plant

        def replace_intent(restore, directory):
            plant(restore, directory)
            intent = self.slot / fence._RESTORE_INTENT
            row = json.loads(intent.read_bytes())
            row["fresh_ids"].reverse()
            intent.write_bytes(fence._encoded(row))

        with _lock(self.path, original=True):
            run = _arm(self.path, baseline)
            run.review_active(_IDENTITY, deadline=_deadline())
            retirement = _retire(run)
            with (
                patch.object(
                    fence._StoppedRestoreReservation, "_plant", replace_intent
                ),
                self.assertRaises(fence.GuestFenceError),
            ):
                _couple(run, retirement)
            with self.assertRaises(fence.GuestFenceError):
                _couple(run, retirement)
        self.assertTrue(self.pending.is_file())
        self.assertTrue(self.finished.is_dir())
        self.assertTrue((self.slot / fence._RESTORE_INTENT).is_file())
        self.assert_routes_refuse()

    def test_only_exact_verified_stop_moves_the_whole_durable_fence(self):
        for scenario in ("success", "copied-proof", "racing-stop", "occupied"):
            with (
                self.subTest(scenario=scenario),
                TemporaryDirectory(dir=self.root) as root,
            ):
                path = Path(root) / "workspaces" / _ID / "workspace.json"
                path.parent.mkdir(parents=True, mode=0o700)
                path.write_text(json.dumps({"id": _ID, "version": 2}))
                slot = path.with_name("managed-guest")
                finished = path.with_name(
                    "managed-guest-finished-" + _TARGET.generation
                )
                proof = _TARGET if scenario != "copied-proof" else replace(_TARGET)
                calls = []

                def verify(_):
                    calls.append("engine")
                    if scenario == "racing-stop":
                        control.request_stop(path)
                    return proof

                def guard(_):
                    calls.append("archives")

                with _lock(path):
                    run = _arm(path, control.capture(path))
                    run.review_active(_IDENTITY, deadline=_deadline())
                    ticket = run.begin_retirement(deadline=_deadline())
                    run.record_retirement(
                        ticket, verify=lambda _: ticket, deadline=_deadline()
                    )
                    inode = slot.stat().st_ino
                    if scenario == "occupied":
                        finished.mkdir()
                        foreign = finished / "unrelated"
                        foreign.write_text("retain")

                    def complete():
                        return run._finalize_stop(
                            ticket,
                            checkpoint="8" * 64,
                            verify=verify,
                            guard=guard,
                            deadline=_deadline(),
                        )

                    if scenario == "success":
                        self.assertIs(complete(), _TARGET)
                        self.assertFalse(slot.exists())
                        self.assertFalse(path.with_name(self.pending.name).exists())
                        self.assertEqual(finished.stat().st_ino, inode)
                        self.assertEqual(
                            json.loads((finished / "stopped.json").read_bytes())[
                                "checkpoint"
                            ],
                            "8" * 64,
                        )
                        self.assertEqual(
                            fence.lookup(path, _ID).status, fence.Status.ABSENT
                        )
                        with fence.ordinary_route(path, _ID) as recheck:
                            recheck()
                    else:
                        with self.assertRaises(fence.GuestFenceError):
                            complete()
                        self.assertEqual(slot.stat().st_ino, inode)
                        self.assertEqual(
                            fence.lookup(path, _ID).phase, fence.Phase.RECEIPT
                        )
                        if scenario == "occupied":
                            self.assertEqual(foreign.read_text(), "retain")
                    prior = list(calls)
                    with self.assertRaises(fence.GuestFenceError):
                        complete()
                    self.assertEqual(calls, prior)
                    self.assertEqual(
                        calls,
                        ["engine", "archives"]
                        if scenario in ("success", "occupied")
                        else ["engine"],
                    )

    def test_release_sync_orders_obstruction_before_move_and_move_before_unblock(self):
        events = []
        sync = os.fsync
        directory = self.path.parent.stat()

        def watch(fd):
            sync(fd)
            if os.path.samestat(directory, os.fstat(fd)):
                events.append(
                    (self.slot.exists(), self.pending.is_file(), self.finished.exists())
                )

        with _lock(self.path):
            handle = _arm(self.path, control.capture(self.path))
            handle.review_active(_IDENTITY, deadline=_deadline())
            ticket = _retire(handle)
            with patch.object(fence.os, "fsync", side_effect=watch):
                self.assertIs(_finalize(handle, ticket), _TARGET)
        self.assertEqual(events, [(True, True, False), (False, True, True)])
        self.assertEqual(self.look(), fence.Observation(fence.Status.ABSENT))
        with fence.bulk_purge_route(self.path) as recheck:
            recheck()
        with _lock(self.path):
            _reserve(self.path, control.capture(self.path))
        self.assertEqual(self.look(), fence.Observation(fence.Status.UNRESOLVED))

    def test_fsync_failure_before_move_keeps_active_and_never_renames(self):
        directory = self.path.parent.stat()
        sync = os.fsync

        def fail(fd):
            if os.path.samestat(directory, os.fstat(fd)):
                raise OSError("synthetic obstruction fsync failure")
            sync(fd)

        with _lock(self.path):
            handle = _arm(self.path, control.capture(self.path))
            handle.review_active(_IDENTITY, deadline=_deadline())
            ticket = _retire(handle)
            with (
                patch.object(fence.os, "fsync", side_effect=fail),
                patch.object(fence, "_move_finished") as move,
                self.assertRaises(fence.GuestFenceError),
            ):
                _finalize(handle, ticket)
            move.assert_not_called()
        self.assertTrue(self.pending.is_file())
        self.assertFalse(self.finished.exists())
        self.assertEqual(self.look().phase, fence.Phase.RECEIPT)
        self.assert_routes_refuse()

    def test_fault_after_exact_move_preserves_refusal_without_retry_or_rollback(self):
        parent = self.root
        for scenario in ("move-fsync", "stopped-readback", "registry-recheck"):
            with (
                self.subTest(scenario=scenario),
                TemporaryDirectory(dir=parent) as root,
            ):
                self.fixture(root)
                directory = self.path.parent.stat()
                sync = os.fsync
                observed = []

                def fail_after_move(fd):
                    if not (
                        os.path.samestat(directory, os.fstat(fd))
                        and self.finished.is_dir()
                    ):
                        sync(fd)
                        return
                    observed.append(self.pending.read_bytes())
                    if scenario == "move-fsync":
                        raise OSError("synthetic moved directory fsync failure")
                    sync(fd)
                    if scenario == "stopped-readback":
                        stopped = self.finished / "stopped.json"
                        row = json.loads(stopped.read_bytes())
                        row["checkpoint"] = "9" * 64  # Valid shape, wrong receipt.
                        stopped.write_bytes(fence._encoded(row))
                    else:
                        replacement = self.path.with_name("replacement.json")
                        replacement.write_bytes(self.path.read_bytes())
                        replacement.replace(self.path)

                with _lock(self.path):
                    handle = _arm(self.path, control.capture(self.path))
                    handle.review_active(_IDENTITY, deadline=_deadline())
                    ticket = _retire(handle)
                    inode = self.slot.stat().st_ino
                    with (
                        patch.object(fence.os, "fsync", side_effect=fail_after_move),
                        self.assertRaises(fence.GuestFenceError),
                    ):
                        _finalize(handle, ticket)
                    with self.assertRaises(fence.GuestFenceError):
                        _finalize(handle, ticket)
                self.assertFalse(self.slot.exists())
                self.assertEqual(self.finished.stat().st_ino, inode)
                self.assertEqual(observed, [self.pending.read_bytes()])
                self.assertEqual(stat.S_IMODE(self.pending.stat().st_mode), 0o600)
                row = json.loads(observed[0])
                self.assertEqual(row["checkpoint"], "8" * 64)
                self.assertEqual(row["owner"], _TARGET.generation)
                self.assertEqual(row["slot"], [directory.st_dev, inode])
                self.assertEqual(
                    self.look(), fence.Observation(fence.Status.UNRESOLVED)
                )
                self.assert_routes_refuse()

    def test_dangling_release_obstruction_is_not_absence(self):
        target = self.root / "nonexistent"
        self.pending.symlink_to(target)
        self.assertEqual(self.look(), fence.Observation(fence.Status.UNRESOLVED))
        self.assert_routes_refuse()
        self.assertTrue(self.pending.is_symlink())
        self.assertFalse(target.exists())

    def test_false_or_copied_witness_cannot_arm_or_advance(self):
        baseline = control.capture(self.path)
        current = Mock(return_value=replace(_IDENTITY))
        with _lock(self.path):
            with self.assertRaises(fence.GuestFenceError):
                _arm(self.path, baseline, running=lambda _: replace(_TARGET))
            self.assertEqual(self.look().status, fence.Status.ABSENT)
            handle = _arm(self.path, baseline, current=current)
            with self.assertRaises(fence.GuestFenceError):
                handle.review_active(_IDENTITY, deadline=_deadline())
            current.return_value = _IDENTITY
            with self.assertRaises(fence.GuestFenceError):
                handle.review_active(_IDENTITY, deadline=_deadline())
            current.assert_called_once()  # Observed proof loss isn't reversible.
        self.assertEqual(self.look().phase, fence.Phase.ARMED)

    def test_new_stop_during_witness_prevents_advance_and_is_not_consumed(self):
        baseline = control.capture(self.path)
        current = Mock(return_value=_IDENTITY)
        with _lock(self.path):
            handle = _arm(self.path, baseline, current=current)
            handle.review_active(_IDENTITY, deadline=_deadline())
            latest = None

            def publish_stop(deadline):
                nonlocal latest
                # This uses the independent marker writer while admission
                # is held by the managed-fence transaction.
                latest = control.request_stop(self.path)
                return _IDENTITY

            current.side_effect = publish_stop
            with self.assertRaises(fence.GuestFenceError):
                handle.begin_retirement(deadline=_deadline())
        self.assertNotEqual(latest, baseline)
        self.assertTrue(control.unchanged(self.path, latest))
        self.assertEqual(
            self.look(),
            fence.Observation(fence.Status.UNRESOLVED, fence.Phase.ARMED, True),
        )
        self.assertFalse((self.slot / "retiring.json").exists())

    def test_legacy_explicit_stop_admission_cannot_be_claimed_fenced(self):
        baseline = control.capture(self.path)
        with _lock(self.path):
            _arm(self.path, baseline)
            # The existing stop branch can get this far while the original
            # lifecycle lock is still held. Do not call _stop_selected().
            latest = control.request_stop(self.path)
            with control.admission(self.path, timeout=0):
                control.require_certain(self.path)
            self.assertTrue(control.unchanged(self.path, latest))
            self.assertTrue(self.look().stop_requested)

    def test_history_start_uncertainty_is_neither_cleared_nor_written_by_fence(self):
        baseline = control.capture(self.path)
        with control.admission(self.path):
            control.mark_uncertain(self.path)
        with _lock(self.path), self.assertRaises(fence.GuestFenceError):
            _arm(self.path, baseline)
        self.assertFalse(self.slot.exists())
        with self.assertRaisesRegex(control.ControlError, "uncertain-control"):
            control.require_certain(self.path)

    def test_original_kernel_lock_and_registry_cannot_be_substituted(self):
        baseline = control.capture(self.path)
        with _lock(self.path, acquire=False), self.assertRaises(fence.GuestFenceError):
            _arm(self.path, baseline)
        self.assertFalse(self.slot.exists())
        current = Mock(return_value=_IDENTITY)
        with _lock(self.path):
            handle = _arm(self.path, baseline, current=current)
            replacement = self.path.with_name("new-record")
            replacement.write_bytes(self.path.read_bytes())
            os.replace(replacement, self.path)
            with self.assertRaises(fence.GuestFenceError):
                handle.review_active(_IDENTITY, deadline=_deadline())
            current.assert_not_called()
        self.assertEqual(self.look().phase, fence.Phase.ARMED)

    def test_unsafe_slot_is_not_absence_and_never_touches_target(self):
        baseline = control.capture(self.path)
        target = self.root / "synthetic-other"
        target.mkdir()
        self.slot.symlink_to(target, target_is_directory=True)
        self.assertEqual(self.look(), fence.Observation(fence.Status.UNRESOLVED))
        proof = Mock(return_value=_TARGET)
        with _lock(self.path), self.assertRaises(fence.GuestFenceError):
            _arm(self.path, baseline, running=proof)
        proof.assert_not_called()
        self.assertTrue(self.slot.is_symlink())
        self.assertEqual(list(target.iterdir()), [])

    def test_torn_phase_does_not_hide_independently_visible_newer_stop(self):
        baseline = control.capture(self.path)
        with _lock(self.path):
            _arm(self.path, baseline)
        bad = self.slot / "retiring.json"
        bad.write_bytes(b'{"phase":')
        bad.chmod(0o600)
        latest = control.request_stop(self.path)
        self.assertEqual(
            self.look(),
            fence.Observation(fence.Status.UNRESOLVED, stop_requested=True),
        )
        self.assertEqual(bad.read_bytes(), b'{"phase":')
        self.assertTrue(control.unchanged(self.path, latest))

    def test_directory_fsync_failure_during_arm_never_returns_a_lifetime(self):
        baseline = control.capture(self.path)
        with (
            _lock(self.path),
            patch.object(
                fence.os, "fsync", side_effect=OSError("synthetic fsync failure")
            ),
            self.assertRaises(fence.GuestFenceError),
        ):
            _arm(self.path, baseline)
        self.assertEqual(self.look(), fence.Observation(fence.Status.UNRESOLVED))
        self.assertEqual(list(self.slot.iterdir()), [])
        with _lock(self.path), self.assertRaises(fence.GuestFenceError):
            _arm(self.path, baseline)

    def test_fsync_failure_at_receipt_preserves_obstruction_even_if_row_is_visible(
        self,
    ):
        baseline = control.capture(self.path)
        sync = os.fsync
        seen = []

        def watch(fd):
            seen.append(Path(os.readlink(f"/proc/self/fd/{fd}")).name)
            sync(fd)

        with _lock(self.path):
            with patch.object(fence.os, "fsync", side_effect=watch):
                handle = _arm(self.path, baseline)
            self.assertEqual(seen, [_ID, "armed.json", "managed-guest"])
            handle.review_active(_IDENTITY, deadline=_deadline())
            ticket = handle.begin_retirement(deadline=_deadline())

            def fail_directory(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("synthetic private detail")
                sync(fd)

            with patch.object(fence.os, "fsync", side_effect=fail_directory):
                with self.assertRaisesRegex(
                    fence.GuestFenceError, "could not be verified"
                ):
                    handle.record_retirement(
                        ticket, verify=lambda _: ticket, deadline=_deadline()
                    )
            before = {item.name: item.read_bytes() for item in self.slot.iterdir()}
            self.assertIn("receipt.json", before)
            self.assertIs(self.look().status, fence.Status.UNRESOLVED)
            with self.assertRaises(fence.GuestFenceError):
                handle.record_retirement(
                    ticket, verify=lambda _: ticket, deadline=_deadline()
                )
            self.assertEqual(
                before,
                {item.name: item.read_bytes() for item in self.slot.iterdir()},
            )

    def test_process_death_cannot_turn_unresolved_state_into_absence(self):
        root = Path(__file__).resolve().parents[1]
        for mode, phase in (
            ("passive-start", None),
            ("armed", fence.Phase.ARMED),
            ("arm-torn", None),
            ("retiring", fence.Phase.RETIRING),
            ("release-moved", None),
            ("release-verified", None),
            ("restore-intent-torn", None),
            ("restore-dispatch", None),
            ("restore-result-torn", None),
            ("restore-release-moved", None),
            ("coupled-before-intent", None),
            ("coupled-torn-intent", None),
            ("coupled-before-unlink", None),
            ("coupled-after-unlink", None),
        ):
            with (
                self.subTest(mode=mode),
                TemporaryDirectory(prefix="studio-crash-") as run,
            ):
                self.fixture(run)
                result = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        "import sys; from test_web_studio_guest_durable_fence import _crash; _crash(*sys.argv[1:])",
                        str(self.path),
                        mode,
                    ],
                    env={"PYTHONPATH": f"{root / 'src'}:{root / 'tests'}"},
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5,
                )
                self.assertEqual(result.returncode, 31, result.stderr.decode())
                if mode.startswith("release-") or mode == "restore-release-moved":
                    self.assertFalse(self.slot.exists())
                    self.assertTrue(self.pending.is_file())
                    finished = (
                        self.finished
                        if mode.startswith("release-")
                        else self.path.with_name(
                            fence._RESTORE_FINISHED + _RESTORE.correlation
                        )
                    )
                    self.assertTrue(finished.is_dir())
                if mode.startswith("coupled-"):
                    stopped = json.loads((self.finished / "stopped.json").read_bytes())
                    self.assertEqual(stopped["workspace_history"], _WORKSPACE_HISTORY)
                    self.assertNotIn("checkpoint", stopped)
                    self.assertEqual(
                        self.pending.is_file(), mode != "coupled-after-unlink"
                    )
                    self.assertEqual(
                        self.slot.is_dir(), mode != "coupled-before-intent"
                    )
                    if self.slot.is_dir():
                        raw = (self.slot / fence._RESTORE_INTENT).read_bytes()
                        if mode == "coupled-torn-intent":
                            self.assertEqual(len(raw), 7)
                        else:
                            self.assertEqual(
                                json.loads(raw)["fresh_ids"], list(_RESTORE.fresh_ids)
                            )
                self.assertEqual(self.look().status, fence.Status.UNRESOLVED)
                self.assertIs(self.look().phase, phase)
                self.assert_routes_refuse()
                if mode.startswith(("restore-", "coupled-")):
                    with (
                        _lock(self.path, original=True),
                        self.assertRaises(fence.GuestFenceError),
                    ):
                        _reserve_restore(self.path, control.capture(self.path))
