"""Shutdown process evidence never substitutes for native idle admission."""

from contextlib import ExitStack, nullcontext
import os
from queue import Queue
import select
import subprocess
import sys
from threading import Event, Thread, get_native_id
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_studio_guest_prepared_supervisor as supervisor
from oc_box import web_studio_guest_terminal_exit as terminal


class FirstTerminalProcessesTests(unittest.TestCase):
    def setUp(self):
        self.deadline = monotonic() + 2
        self.native = terminal.NativeIdentity(
            "http://127.0.0.1:12345", 2_000_000, "2.4.1"
        )
        self.baseline = {1, os.getpid(), self.native.pid}
        self.pids = self.baseline.copy()
        self.tasks = {}
        self.dead = set()
        self.add_task(self.native.pid, os.getpid())
        self.daemon = self.add_task(2_000_001, self.native.pid, session=2_000_001)
        self.shell = self.add_task(
            2_000_002, self.daemon.pid, session=2_000_002, tty=34821
        )
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.native_fd = stack.enter_context(open(__file__, "rb")).fileno()
        self.observed_exclusive = stack.enter_context(
            patch.object(terminal.prepared, "_exclusive_resident")
        )
        stack.enter_context(
            patch.object(terminal, "_processes", side_effect=lambda _: self.pids.copy())
        )
        self.capture_parentage = stack.enter_context(
            patch.object(terminal, "_capture_parentage", side_effect=self.parentage)
        )
        stack.enter_context(
            patch.object(
                terminal, "_Process", side_effect=lambda resources, pid: self.tasks[pid]
            )
        )
        stack.enter_context(
            patch.object(terminal.os.path, "samestat", return_value=True)
        )

    def add_task(self, pid, parent, *, session=0, tty=0):
        def reaped():
            terminal._require(pid in self.dead)

        def live():
            terminal._require(pid not in self.dead)

        task = self.tasks[pid] = SimpleNamespace(
            pid=pid,
            _stamp=(parent, session, tty, pid * 10),
            _exe=object(),
            reaped=Mock(side_effect=reaped),
            gone=Mock(side_effect=lambda: pid in self.dead),
            current=Mock(side_effect=live),
            check_daemon_binary=Mock(),
        )
        return task

    def parentage(self, _):
        graph = {1: (0, 1), os.getpid(): (1, 2)}
        graph.update(
            (pid, (task._stamp[0], task._stamp[3]))
            for pid, task in self.tasks.items()
            if pid in self.pids
        )
        return graph

    def gone(self, task):
        self.dead.add(task.pid)
        self.pids.remove(task.pid)

    def test_only_exact_reaped_shell_and_original_daemon_allow_final_process_check(
        self,
    ):
        error = terminal.prepared.PreparedProfileError
        with terminal.pin_before_create(
            self.native, self.native_fd, "ses_fixture", deadline=self.deadline
        ) as proof:
            with self.assertRaises(error):
                proof.check_only_daemon(deadline=self.deadline)
            self.pids.update((self.daemon.pid, self.shell.pid))
            proof.capture(self.shell.pid, deadline=self.deadline)
            self.daemon.check_daemon_binary.assert_called_once_with(self.deadline)
            with self.assertRaises(error):
                proof.capture(self.shell.pid, deadline=self.deadline)
            with self.assertRaises(error):
                proof.check_only_daemon(deadline=self.deadline)  # Live shell.
            self.gone(self.shell)
            self.pids.add(
                2_000_003
            )  # Exact shell exit does not excuse a leftover exec.
            with self.assertRaises(error):
                proof.check_only_daemon(deadline=self.deadline)
            self.pids.remove(2_000_003)
            proof.check_only_daemon(deadline=self.deadline)
            with self.assertRaises(error):
                proof.check_retired(deadline=self.deadline)  # Daemon is still live.
            self.gone(self.daemon)
            with self.assertRaises(error):
                proof.check_only_daemon(
                    deadline=self.deadline
                )  # Invalidates prior observation.
            with self.assertRaises(error):
                proof.check_retired(deadline=self.deadline)

    def test_verified_daemon_retirement_returns_to_the_original_strict_census(self):
        with terminal.pin_before_create(
            self.native, self.native_fd, "ses_fixture", deadline=self.deadline
        ) as proof:
            self.pids.update((self.daemon.pid, self.shell.pid))
            proof.capture(self.shell.pid, deadline=self.deadline)
            self.gone(self.shell)
            proof.check_only_daemon(deadline=self.deadline)
            self.gone(self.daemon)
            proof.check_retired(deadline=self.deadline)
            self.assertEqual(self.observed_exclusive.call_count, 3)
            self.observed_exclusive.assert_called_with(self.native.pid)

    def test_lost_or_foreign_create_is_not_recaptured(self):
        error = terminal.prepared.PreparedProfileError
        with terminal.pin_before_create(
            self.native, self.native_fd, "ses_fixture", deadline=self.deadline
        ) as proof:
            self.pids.update((self.daemon.pid, self.shell.pid))
            self.daemon._stamp = (99, *self.daemon._stamp[1:])
            with self.assertRaises(error):
                proof.capture(self.shell.pid, deadline=self.deadline)
            self.daemon._stamp = (self.native.pid, *self.daemon._stamp[1:])
            with self.assertRaises(error):
                proof.capture(self.shell.pid, deadline=self.deadline)
            self.daemon.check_daemon_binary.assert_not_called()

    def test_relay_sibling_can_coexist_only_during_capture(self):
        error = terminal.prepared.PreparedProfileError
        with terminal.pin_before_create(
            self.native, self.native_fd, "ses_fixture", deadline=self.deadline
        ) as proof:
            relay = self.add_task(2_000_003, 0)
            self.pids.update((self.daemon.pid, self.shell.pid, relay.pid))
            proof.capture(self.shell.pid, deadline=self.deadline)
            self.assertEqual(self.capture_parentage.call_count, 2)
            self.gone(self.shell)
            with self.assertRaises(error):
                proof.check_only_daemon(deadline=self.deadline)
            self.gone(relay)
            proof.observe_normal_exit(self.shell.pid, deadline=self.deadline)
            proof.check_history(self.native, deadline=self.deadline)

    def test_extra_subtree_member_refuses_at_either_end_of_capture(self):
        error = terminal.prepared.PreparedProfileError
        pid = 2_000_003
        for parent in (self.native.pid, self.daemon.pid, self.shell.pid):
            for timing in ("before-digest", "after-digest"):
                with self.subTest(parent=parent, timing=timing):
                    self.pids = self.baseline.copy()
                    self.daemon.check_daemon_binary.side_effect = None
                    with terminal.pin_before_create(
                        self.native,
                        self.native_fd,
                        "ses_fixture",
                        deadline=self.deadline,
                    ) as proof:
                        self.add_task(pid, parent)
                        self.pids.update((self.daemon.pid, self.shell.pid))
                        if timing == "before-digest":
                            self.pids.add(pid)
                        else:
                            self.daemon.check_daemon_binary.side_effect = lambda _: (
                                self.pids.add(pid)
                            )
                        with self.assertRaises(error):
                            proof.capture(self.shell.pid, deadline=self.deadline)
                        self.pids.remove(pid)
                        with self.assertRaises(error):
                            proof.capture(self.shell.pid, deadline=self.deadline)

    def test_capture_requires_current_pinned_baseline_at_both_ends(self):
        error = terminal.prepared.PreparedProfileError
        passive = self.add_task(2_000_004, 1)
        self.baseline.add(passive.pid)
        self.pids.add(passive.pid)
        for drift in ("missing", "replaced"):
            with self.subTest(drift=drift):
                self.pids = self.baseline.copy()
                with terminal.pin_before_create(
                    self.native, self.native_fd, "ses_fixture", deadline=self.deadline
                ) as proof:
                    self.pids.update((self.daemon.pid, self.shell.pid))
                    before = self.parentage(None)
                    after = before.copy()
                    if drift == "missing":
                        del after[passive.pid]
                    else:
                        after[passive.pid] = 1, passive._stamp[3] + 1
                    with patch.object(
                        terminal, "_capture_parentage", side_effect=[before, after]
                    ):
                        with self.assertRaises(error):
                            proof.capture(self.shell.pid, deadline=self.deadline)

    def test_normal_exit_holds_only_this_daemon_until_native_eof_and_exact_reap(self):
        error = terminal.prepared.PreparedProfileError
        deadline = self.deadline
        current = lambda _: self.native
        with terminal.pin_before_create(
            self.native, self.native_fd, "ses_fixture", deadline=deadline
        ) as proof:
            self.pids.update((self.daemon.pid, self.shell.pid))
            proof.capture(self.shell.pid, deadline=deadline)
            self.gone(self.shell)
            with self.assertRaises(error):
                proof.check_history(self.native, deadline=deadline)
            proof.observe_normal_exit(self.shell.pid, deadline=deadline)
            proof.check_history(self.native, deadline=deadline)
            monitor = object.__new__(terminal.GuestNativeRetirement)
            monitor._pid = self.native.pid
            monitor._input_closed, monitor._exit_code = True, None
            with self.assertRaises(error):
                proof.check_after_owner_eof(monitor, deadline=deadline, current=current)
            monitor._exit_code = 0
            with self.assertRaises(error):
                proof.check_after_owner_eof(monitor, deadline=deadline, current=current)
            self.gone(self.tasks[self.native.pid])
            with self.assertRaises(error):
                proof.check_after_owner_eof(
                    monitor, deadline=deadline, current=lambda _: None
                )
            self.pids.add(2_000_003)
            with self.assertRaises(error):
                proof.check_after_owner_eof(monitor, deadline=deadline, current=current)
            self.pids.remove(2_000_003)
            # A lagging original daemon may be observed until it actually
            # disappears. Nothing signals or waits on it as a direct child.
            with patch.object(
                terminal, "sleep", side_effect=lambda _: self.gone(self.daemon)
            ):
                proof.check_after_owner_eof(monitor, deadline=deadline, current=current)

    def test_foreign_exit_identity_never_arms_history_or_accepts_a_retry(self):
        error = terminal.prepared.PreparedProfileError
        deadline = self.deadline
        with terminal.pin_before_create(
            self.native, self.native_fd, "ses_fixture", deadline=deadline
        ) as proof:
            self.pids.update((self.daemon.pid, self.shell.pid))
            proof.capture(self.shell.pid, deadline=deadline)
            self.gone(self.shell)
            with self.assertRaises(error):
                proof.observe_normal_exit(self.daemon.pid, deadline=deadline)
            with self.assertRaises(error):
                proof.observe_normal_exit(self.shell.pid, deadline=deadline)
            with self.assertRaises(error):
                proof.check_history(self.native, deadline=deadline)


class RetirementBoundaryTests(unittest.TestCase):
    def test_terminal_check_precedes_retirement_authorization_after_native_reap(self):
        identity, grant = object(), object()
        owner = SimpleNamespace(
            _final_ready=True,
            _terminal_history=Mock(),
            _source_current=Mock(),
            _history_pins=Mock(),
            authority=SimpleNamespace(
                _identity=identity,
                _retirement_current=Mock(return_value=grant),
                _events=Mock(return_value=False),
            ),
        )
        monitor = SimpleNamespace(input_closed=False, exit_code=None)
        entry = SimpleNamespace(
            _supervisor=owner, _controller=SimpleNamespace(_monitor=monitor)
        )
        deadline = monotonic() + 2
        normal_retirement = supervisor._PreparedEntry._retirement_current
        self.assertIs(normal_retirement(entry, identity, deadline), grant)
        owner._source_current.assert_called_once_with(deadline)
        monitor.input_closed = True
        self.assertIs(normal_retirement(entry, identity, deadline), grant)
        owner._terminal_history.check_after_owner_eof.assert_not_called()
        monitor.exit_code = 0
        owner._terminal_history.check_after_owner_eof.side_effect = (
            terminal.prepared.PreparedProfileError()
        )
        with self.assertRaises(terminal.prepared.PreparedProfileError):
            normal_retirement(entry, identity, deadline)
        context = owner._terminal_history.check_after_owner_eof.call_args.kwargs
        self.assertIs(context["current"](deadline), identity)
        owner.authority._events.return_value = True
        self.assertIsNone(context["current"](deadline))


class KernelProcessTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "pidfd_open"), "Linux pidfds are required.")
    def test_exit_ready_pidfd_alone_is_not_reap(self):
        error = terminal.prepared.PreparedProfileError
        child = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                "import sys; sys.stdin.buffer.read()",
            ],
            stdin=subprocess.PIPE,
        )
        try:
            with ExitStack() as stack:
                task = terminal._Process(stack, child.pid)
                with self.assertRaises(error):
                    task.reaped()
                child.stdin.close()
                self.assertEqual(
                    select.select([task._pidfd], [], [], 3)[0], [task._pidfd]
                )
                with self.assertRaises(error):
                    task.reaped()
                self.assertEqual(child.wait(timeout=3), 0)
                task.reaped()
        finally:
            child.stdin.close()
            child.wait(timeout=3)

    def test_proc_parent_readback_includes_a_child_spawned_by_a_worker_thread(self):
        child_ready, release = Queue(), Event()

        def spawn():
            child = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    "import sys; sys.stdin.buffer.read()",
                ],
                stdin=subprocess.PIPE,
            )
            try:
                child_ready.put((child.pid, get_native_id()))
                release.wait(timeout=5)
            finally:
                child.stdin.close()
                child_ready.put(child.wait(timeout=3))

        worker = Thread(target=spawn, daemon=True)
        worker.start()
        try:
            child_pid, thread_id = child_ready.get(timeout=3)
            self.assertNotEqual(thread_id, os.getpid())
            self.assertEqual(int(terminal._stat_fields(child_pid)[1]), os.getpid())
        finally:
            release.set()
            worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
        self.assertEqual(child_ready.get_nowait(), 0)


class CaptureParentageTests(unittest.TestCase):
    def test_refuses_an_over_capacity_proc_view_before_reading_parentage(self):
        names = (
            SimpleNamespace(name=str(pid))
            for pid in range(1, terminal._CAPTURE_PROCESS_LIMIT + 2)
        )
        with (
            patch.object(terminal.os, "scandir", return_value=nullcontext(names)),
            patch.object(terminal, "_stat_fields") as read,
        ):
            with self.assertRaises(terminal.prepared.PreparedProfileError):
                terminal._capture_parentage(monotonic() + 2)
            read.assert_not_called()

    def test_proc_ambiguity_fails_closed_during_capture(self):
        error = terminal.prepared.PreparedProfileError
        for pids, observed, parent in (
            ({1, 2}, {1, 2}, b"9"),
            ({1, 2}, {1, 2}, b"2"),
            ({1, 2}, {1, 2}, b"invalid"),
            ({1, 2}, {1, 2, 3}, b"1"),
        ):
            with self.subTest(pids=pids, observed=observed, parent=parent):

                def fields(pid):
                    result = [b"0"] * 20
                    result[1] = parent if pid == 2 else b"0"
                    result[19] = b"19"
                    return result

                with (
                    patch.object(
                        terminal, "_capture_pids", side_effect=(pids, observed)
                    ),
                    patch.object(terminal, "_stat_fields", side_effect=fields),
                ):
                    with self.assertRaises(error):
                        terminal._capture_parentage(monotonic() + 2)


if __name__ == "__main__":
    unittest.main()
