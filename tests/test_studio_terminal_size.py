"""Kernel PTY sizing checks using only a new synthetic session and slave."""

import fcntl
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import os
import select
import struct
import subprocess
import sys
import termios
from threading import Thread, current_thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import studio_terminal_size as sizing
from oc_box import web_studio_guest_terminal_exit as terminal
from test_studio_manager_terminal_movement import _PLAN
from tools.studio_installed_fixture import manager_terminal_movement as movement
from tools.studio_installed_fixture import manager_terminal_resize as fixture


_ROOT = "sesFixture"
_PTY = "ptyFixture"
_CHILD = """\
import fcntl, os, sys, termios
os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
with os.fdopen(int(sys.argv[1]), "wb", buffering=0) as ready:
    ready.write(b"R")
with os.fdopen(int(sys.argv[2]), "rb") as end:
    end.read(1)
"""


def _set_geometry(fd, columns, rows):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("=4H", rows, columns, 0, 0))


@contextmanager
def _shell():
    """Hold a real controlling PTY with no shell command or browser traffic."""
    master, slave = os.openpty()
    ready_in, ready_out = os.pipe()
    end_in, end_out = os.pipe()
    child = None
    try:
        _set_geometry(master, 80, 24)
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", _CHILD, str(ready_out), str(end_in)],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            pass_fds=(ready_out, end_in),
        )
        assert select.select([ready_in], [], [], 3)[0] and os.read(ready_in, 1) == b"R"
        yield child.pid, master
    finally:
        os.close(end_out)
        try:
            if child is not None:
                child.wait(timeout=3)
        finally:
            for fd in (master, slave, ready_in, ready_out, end_in):
                os.close(fd)


@contextmanager
def _prepared_scope(pid):
    """Model capture's daemon/native pins; use real shell _Process custody."""
    with ExitStack() as files:
        shell = terminal._Process(files, pid)
        daemon = object.__new__(terminal._Process)
        native = object.__new__(terminal._Process)
        native.pid, daemon.pid = 2, shell._stamp[0]
        if native.pid == daemon.pid:
            native.pid = 3
        daemon._stamp = (native.pid, daemon.pid, 0)
        native.current, daemon.current = lambda: None, lambda: None

        class PlacedWitness(terminal._FirstTerminal):
            pass

        class PlacedOwner:
            pass

        owner = PlacedOwner()
        witness = owner._terminal = object.__new__(PlacedWitness)
        witness._identity = SimpleNamespace(pid=native.pid)
        witness._shell, witness._daemon, witness._native = shell, daemon, native
        witness._attempted = True
        witness._normal_exit = witness._exit_attempted = False
        witness._placed, witness._selected_root = owner, _ROOT
        owner.root = _ROOT
        owner.owner = SimpleNamespace(
            _placed=owner, authority=SimpleNamespace(_identity=witness._identity)
        )
        owner._bind_attempted = True
        owner._exited = None
        owner._retirement_attempted = False
        bound = sizing.wire.TerminalBind(_PTY, pid)
        owner._bound = bound
        owner._created = replace(bound)
        local = owner._sibling = object.__new__(sizing.sibling._LocalSibling)
        local._owner, local._live = current_thread(), True
        local.current = Mock(return_value=local)
        local._root = sizing.prepared._open(files, "/", sizing.prepared._DIR)
        local._proc = sizing.prepared._open(
            files, "proc", sizing.prepared._DIR, local._root
        )
        pins = sizing._MountPins(files, local._root, local._proc, shell)
        owner._terminal_size_pins = sizing._OriginalSizePins(
            owner, bound, witness, local, pins
        )
        # Model only the protected supervisor type and guest PID-1 boundary.
        # BIND identity, supervisor thread, fd anchoring and ioctls are real.
        with patch.object(
            sizing, "_protected_types", return_value=(PlacedOwner, PlacedWitness)
        ):
            yield owner, bound


class KernelTerminalSizeTests(unittest.TestCase):
    def test_ordinary_admission_is_closed_without_a_protected_supervisor(self):
        with _shell() as (pid, _), patch.object(sizing, "_DevptsLeaf") as io:
            ordinary = object.__new__(terminal._FirstTerminal)
            bound = sizing.wire.TerminalBind(_PTY, pid)
            with self.assertRaises(sizing.TerminalSizeUnverified):
                with sizing.observe_shell_size(
                    ordinary, bound, deadline=monotonic() + 3
                ):
                    self.fail("ordinary capture admitted a size read")
            io.assert_not_called()

    def test_ordinary_capture_or_protected_owner_without_issuer_pins_refuses_before_io(
        self,
    ):
        with _shell() as (pid, _), _prepared_scope(pid) as (owner, bound):
            ordinary = object.__new__(terminal._FirstTerminal)
            ordinary._shell = owner._terminal._shell
            with patch.object(sizing, "_DevptsLeaf") as io:
                for caller in (ordinary, owner):
                    owner._terminal_size_pins = None
                    with self.assertRaises(sizing.TerminalSizeUnverified):
                        with sizing.observe_shell_size(
                            caller, bound, deadline=monotonic() + 3
                        ):
                            self.fail(
                                "a numeric PID was substituted for protected custody"
                            )
                io.assert_not_called()

    def test_copied_bind_and_wrong_supervisor_thread_refuse_before_io(self):
        with _shell() as (pid, _), _prepared_scope(pid) as (owner, bound):
            self.assertEqual(replace(bound), bound)
            with patch.object(sizing, "_DevptsLeaf") as io:
                for other in (
                    replace(bound),
                    owner._created,
                    replace(bound, pty="ptyDifferent"),
                ):
                    with self.assertRaises(sizing.TerminalSizeUnverified):
                        with sizing.observe_shell_size(
                            owner, other, deadline=monotonic() + 3
                        ):
                            self.fail("a different BIND object became current")
                outcomes = []

                def on_other_thread():
                    try:
                        with sizing.observe_shell_size(
                            owner, bound, deadline=monotonic() + 3
                        ):
                            outcomes.append("admitted")
                    except sizing.TerminalSizeUnverified:
                        outcomes.append("refused")

                thread = Thread(target=on_other_thread)
                thread.start()
                thread.join(1)
                self.assertFalse(thread.is_alive())
                self.assertEqual(outcomes, ["refused"])
                io.assert_not_called()

    def test_winsize_uses_only_a_readonly_reopen_of_the_validated_leaf(self):
        with _shell() as (pid, _), _prepared_scope(pid) as (owner, bound):
            mounts = owner._terminal_size_pins.mounts
            real_open = sizing.prepared._open
            opened = []

            def track(files, name, flags, parent=None):
                fd = real_open(files, name, flags, parent)
                opened.append((name, flags, parent, fd))
                return fd

            with (
                patch.object(sizing.prepared, "_open", side_effect=track),
                patch.object(sizing, "_winsize", wraps=sizing._winsize) as ioctl,
                sizing.observe_shell_size(
                    owner, bound, deadline=monotonic() + 3
                ) as read,
            ):
                self.assertEqual(read.sample().dimensions, (80, 24))
                (named,) = [entry for entry in opened if entry[2] == mounts._devpts]
                (reader,) = [entry for entry in opened if entry[2] == mounts._self_fds]
                self.assertEqual(named[1], sizing.prepared._PATH)
                self.assertEqual(
                    reader[:3], (str(named[3]), sizing._READ, mounts._self_fds)
                )
                self.assertTrue(reader[1] & os.O_NOCTTY)
                self.assertEqual(
                    [call.args for call in ioctl.call_args_list], [(reader[3],)] * 2
                )

    def test_borrowed_task_root_and_mounts_are_not_reconstructed_on_refusal(self):
        for part in ("_root", "_task", "_task_fds", "_devpts"):
            with (
                self.subTest(part=part),
                _shell() as (pid, _),
                _prepared_scope(pid) as (owner, bound),
                sizing.observe_shell_size(
                    owner, bound, deadline=monotonic() + 3
                ) as read,
            ):
                mounts = owner._terminal_size_pins.mounts
                real = getattr(mounts, part)
                setattr(mounts, part, mounts._proc)
                with (
                    patch.object(sizing, "_winsize", wraps=sizing._winsize) as ioctl,
                    self.assertRaises(sizing.TerminalSizeUnverified),
                ):
                    read.sample()
                ioctl.assert_not_called()
                setattr(mounts, part, real)
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    read.sample()

    def test_same_procfs_magic_with_another_mount_id_refuses_before_ioctl(self):
        for part in ("_task", "_task_fds", "_self_fds"):
            with (
                self.subTest(part=part),
                _shell() as (pid, _),
                _prepared_scope(pid) as (owner, bound),
                sizing.observe_shell_size(
                    owner, bound, deadline=monotonic() + 3
                ) as read,
            ):
                mounts = owner._terminal_size_pins.mounts
                real = sizing.prepared._mount
                other = getattr(mounts, part)
                sizing._fs(other, sizing._PROC)
                with (
                    patch.object(
                        sizing.prepared,
                        "_mount",
                        side_effect=lambda fd: real(fd) + (fd == other),
                    ),
                    patch.object(sizing, "_winsize") as ioctl,
                    self.assertRaises(sizing.TerminalSizeUnverified),
                ):
                    read.sample()
                ioctl.assert_not_called()

    def test_fresh_issuer_private_proc_check_required_before_each_read(self):
        with _shell() as (pid, _), _prepared_scope(pid) as (owner, bound):
            deadline = monotonic() + 3
            with sizing.observe_shell_size(owner, bound, deadline=deadline) as read:
                local = owner._sibling
                local.current.reset_mock()
                local.current.return_value = None
                with (
                    patch.object(sizing, "_winsize") as ioctl,
                    self.assertRaises(sizing.TerminalSizeUnverified),
                ):
                    read.sample()
                local.current.assert_called_once_with(deadline=deadline)
                ioctl.assert_not_called()

    def test_sample_reads_exact_kernel_geometry_not_the_expected_resize(self):
        with _shell() as (pid, master), _prepared_scope(pid) as (owner, bound):
            with sizing.observe_shell_size(
                owner, bound, deadline=monotonic() + 3
            ) as read:
                self.assertEqual(read.sample().dimensions, (80, 24))
                _set_geometry(master, 82, 25)
                self.assertEqual(read.sample().dimensions, (82, 25))
            with self.assertRaises(sizing.TerminalSizeUnverified):
                read.sample()

    def test_foreign_pid_and_lost_sizing_custody_fail_closed(self):
        with _shell() as (pid, _), _prepared_scope(pid) as (owner, bound):
            with self.assertRaises(sizing.TerminalSizeUnverified):
                with sizing.observe_shell_size(
                    owner,
                    replace(bound, pid=pid + 1),
                    deadline=monotonic() + 3,
                ):
                    self.fail("a different BIND selected the original shell")
            with sizing.observe_shell_size(
                owner, bound, deadline=monotonic() + 3
            ) as read:
                self.assertEqual(read.sample().dimensions, (80, 24))
                owner._terminal._exit_attempted = True
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    read.sample()
                owner._terminal._exit_attempted = False
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    read.sample()

    def test_unstable_ioctl_and_foreign_stdio_inode_refuse(self):
        for problem in ("changed-size", "foreign-slave"):
            with (
                self.subTest(problem=problem),
                _shell() as (pid, _),
                _prepared_scope(pid) as (owner, bound),
            ):
                with sizing.observe_shell_size(
                    owner, bound, deadline=monotonic() + 3
                ) as read:
                    if problem == "changed-size":
                        broken = patch.object(
                            sizing, "_winsize", side_effect=[(80, 24), (82, 25)]
                        )
                    else:
                        # A same-looking path is insufficient when its proc
                        # stdio inode differs from the verified devpts leaf.
                        from os import stat as real_stat

                        def foreign(path, **kwargs):
                            info = real_stat(path, **kwargs)
                            if path in ("0", "1", "2"):
                                return SimpleNamespace(
                                    st_mode=info.st_mode,
                                    st_dev=info.st_dev,
                                    st_ino=info.st_ino + 1,
                                    st_rdev=info.st_rdev,
                                )
                            return info

                        broken = patch.object(os, "stat", side_effect=foreign)
                    with broken, self.assertRaises(sizing.TerminalSizeUnverified):
                        read.sample()
                    with self.assertRaises(sizing.TerminalSizeUnverified):
                        read.sample()

    def test_admitted_dock_resize_and_popup_fit_verify_exact_kernel_transitions(self):
        with _shell() as (pid, master), _prepared_scope(pid) as (owner, bound):
            with sizing.observe_shell_size(
                owner, bound, deadline=monotonic() + 3
            ) as read:
                before = read.sample()
                pending_dock = fixture.begin_resize(_PLAN, before)
                _set_geometry(master, *_PLAN.dock_size)
                dock_obs = pending_dock.confirm(read.sample())
                self.assertTrue(fixture.is_verified_resize(dock_obs))
                self.assertEqual(
                    (
                        dock_obs.step,
                        dock_obs.mode,
                        dock_obs.before,
                        dock_obs.after,
                        dock_obs.action.role,
                        dock_obs.action.point,
                    ),
                    (
                        movement.TerminalStep.DOCK_RESIZE,
                        "exact-size",
                        (80, 24),
                        (82, 25),
                        "terminal-dock-resize",
                        _PLAN.dock_resize,
                    ),
                )
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    pending_dock.confirm(read.sample())

                pending_fit = fixture.begin_resize(
                    _PLAN, read.sample(), step=movement.TerminalStep.POPUP_FIT
                )
                _set_geometry(master, *_PLAN.fit_size)
                fit_obs = pending_fit.confirm(read.sample())
                self.assertTrue(fixture.is_verified_resize(fit_obs))
                self.assertEqual(
                    (
                        fit_obs.step,
                        fit_obs.mode,
                        fit_obs.before,
                        fit_obs.after,
                        fit_obs.action,
                    ),
                    (
                        movement.TerminalStep.POPUP_FIT,
                        "popup-fit",
                        (82, 25),
                        (95, 28),
                        None,
                    ),
                )

                # Drag and keyboard dock modes accept distinct valid sizes on the same shell.
                for mode, target in (("drag", (90, 26)), ("keyboard", (91, 26))):
                    with self.subTest(mode=mode):
                        pending = fixture.begin_resize(
                            _PLAN,
                            read.sample(),
                            step=movement.TerminalStep.DOCK_RESIZE,
                            mode=mode,
                            requested=target,
                        )
                        _set_geometry(master, *target)
                        obs = pending.confirm(read.sample())
                        self.assertTrue(fixture.is_verified_resize(obs))
                        self.assertEqual((obs.mode, obs.after), (mode, target))

                # Hand-constructed ResizeObservation is never verified.
                forged = fixture.ResizeObservation(
                    movement.TerminalStep.DOCK_RESIZE,
                    "exact-size",
                    (82, 25),
                    (80, 24),
                    (82, 25),
                    _PLAN.broker_action(movement.TerminalStep.DOCK_RESIZE),
                )
                self.assertFalse(fixture.is_verified_resize(forged))

    def test_begin_resize_fails_closed_on_unchanged_or_wrong_geometry(self):
        with _shell() as (pid, master), _prepared_scope(pid) as (owner, bound):
            with sizing.observe_shell_size(
                owner, bound, deadline=monotonic() + 3
            ) as read:
                pending = fixture.begin_resize(_PLAN, read.sample())
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    pending.confirm(read.sample())  # Unchanged (80, 24).
                pending = fixture.begin_resize(_PLAN, read.sample())
                _set_geometry(master, 83, 25)
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    pending.confirm(read.sample())  # Wrong target dimensions.
                _set_geometry(master, 80, 24)
                # POPUP_FIT refuses when before size does not match dock_size.
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    fixture.begin_resize(
                        _PLAN, read.sample(), step=movement.TerminalStep.POPUP_FIT
                    )

    def test_refused_resize_requires_unavailable_broker_action_and_unchanged_kernel(
        self,
    ):
        with _shell() as (pid, master), _prepared_scope(pid) as (owner, bound):
            with sizing.observe_shell_size(
                owner, bound, deadline=monotonic() + 3
            ) as read:
                # Ordinary admitted plan is NOT a no-effect refusal.
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    fixture.refuse_resize(_PLAN, read.sample())
                with patch.object(
                    movement.TerminalMovementPlan,
                    "broker_action",
                    side_effect=movement.TerminalMovementUnavailable(
                        "stock-terminal-dimension-bound-trace-unavailable"
                    ),
                ):
                    before = read.sample()
                    pending = fixture.refuse_resize(_PLAN, before)
                    refusal = pending.confirm(read.sample())
                    self.assertEqual(refusal.requested, (82, 25))
                    self.assertEqual(refusal.before, (80, 24))
                    self.assertEqual(refusal.after, refusal.before)
                    self.assertEqual(
                        refusal.reason,
                        "stock-terminal-dimension-bound-trace-unavailable",
                    )
                    with self.assertRaises(sizing.TerminalSizeUnverified):
                        pending.confirm(read.sample())
                    with self.assertRaises(sizing.TerminalSizeUnverified):
                        fixture.refuse_resize(
                            replace(_PLAN, dock_size=(81, 25)), before
                        )
                    pending = fixture.refuse_resize(_PLAN, read.sample())
                    _set_geometry(master, 82, 25)
                    with self.assertRaises(sizing.TerminalSizeUnverified):
                        pending.confirm(read.sample())

    def test_precollected_foreign_and_constructed_size_samples_refuse(self):
        with (
            _shell() as (pid, master),
            _prepared_scope(pid) as (owner, bound),
            sizing.observe_shell_size(owner, bound, deadline=monotonic() + 3) as read,
            sizing.observe_shell_size(owner, bound, deadline=monotonic() + 3) as other,
        ):
            before = read.sample()
            _set_geometry(master, *_PLAN.dock_size)
            already = read.sample()
            for after in (already, other.sample(), sizing.ShellSize(_PLAN.dock_size)):
                with self.subTest(after=type(after)):
                    pending = fixture.begin_resize(_PLAN, before)
                    with self.assertRaises(sizing.TerminalSizeUnverified):
                        pending.confirm(after)

    def test_samples_cannot_join_from_another_thread(self):
        with (
            _shell() as (pid, master),
            _prepared_scope(pid) as (owner, bound),
            sizing.observe_shell_size(owner, bound, deadline=monotonic() + 3) as read,
        ):
            pending = fixture.begin_resize(_PLAN, read.sample())
            _set_geometry(master, *_PLAN.dock_size)
            after = read.sample()
            results = []

            def join():
                try:
                    results.append(pending.confirm(after))
                except sizing.TerminalSizeUnverified:
                    results.append("refused")

            thread = Thread(target=join)
            thread.start()
            thread.join(1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(results, ["refused"])

    def test_samples_cannot_join_after_the_kernel_observation_scope_closed(self):
        with _shell() as (pid, master), _prepared_scope(pid) as (owner, bound):
            with sizing.observe_shell_size(
                owner, bound, deadline=monotonic() + 3
            ) as read:
                pending = fixture.begin_resize(_PLAN, read.sample())
                _set_geometry(master, *_PLAN.dock_size)
                after = read.sample()
            with self.assertRaises(sizing.TerminalSizeUnverified):
                pending.confirm(after)


if __name__ == "__main__":
    unittest.main()
