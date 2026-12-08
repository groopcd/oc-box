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
from threading import Thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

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
        owner = object.__new__(terminal._FirstTerminal)
        owner._identity = SimpleNamespace(pid=native.pid)
        owner._shell, owner._daemon, owner._native = shell, daemon, native
        owner._attempted = True
        owner._exit_attempted = owner._normal_exit = False
        bound = sizing.wire.TerminalBind(_PTY, pid)
        yield owner, bound


class KernelTerminalSizeTests(unittest.TestCase):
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
                owner._exit_attempted = True
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    read.sample()
                owner._exit_attempted = False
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

    def test_refused_resize_is_bracketed_by_unchanged_kernel_dimensions(self):
        with _shell() as (pid, _), _prepared_scope(pid) as (owner, bound):
            with sizing.observe_shell_size(
                owner, bound, deadline=monotonic() + 3
            ) as read:
                before = read.sample()
                pending = fixture.refuse_resize(_PLAN, before)
                refusal = pending.confirm(read.sample())
                self.assertEqual(refusal.requested, (82, 25))
                self.assertEqual(refusal.before, (80, 24))
                self.assertEqual(refusal.after, refusal.before)
                self.assertEqual(
                    refusal.reason, "stock-terminal-dimension-bound-trace-unavailable"
                )
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    pending.confirm(read.sample())
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    fixture.refuse_resize(replace(_PLAN, dock_size=(81, 25)), before)

    def test_dimension_change_or_admitted_action_is_not_the_no_effect_refusal(self):
        with (
            _shell() as (pid, master),
            _prepared_scope(pid) as (owner, bound),
            sizing.observe_shell_size(owner, bound, deadline=monotonic() + 3) as read,
        ):
            pending = fixture.refuse_resize(_PLAN, read.sample())
            _set_geometry(master, 82, 25)
            with self.assertRaises(sizing.TerminalSizeUnverified):
                pending.confirm(read.sample())
            _set_geometry(master, 80, 24)
            with patch.object(
                movement.TerminalMovementPlan, "broker_action", return_value=object()
            ):
                with self.assertRaises(sizing.TerminalSizeUnverified):
                    fixture.refuse_resize(_PLAN, read.sample())
            self.assertEqual(sizing._winsize(master), (80, 24))

    def test_precollected_foreign_and_constructed_size_samples_refuse(self):
        with (
            _shell() as (pid, _),
            _prepared_scope(pid) as (owner, bound),
            sizing.observe_shell_size(owner, bound, deadline=monotonic() + 3) as read,
            sizing.observe_shell_size(owner, bound, deadline=monotonic() + 3) as other,
        ):
            before = read.sample()
            already = read.sample()
            for after in (already, other.sample(), sizing.ShellSize((80, 24))):
                with self.subTest(after=type(after)):
                    pending = fixture.refuse_resize(_PLAN, before)
                    with self.assertRaises(sizing.TerminalSizeUnverified):
                        pending.confirm(after)

    def test_samples_cannot_join_from_another_thread(self):
        with (
            _shell() as (pid, _),
            _prepared_scope(pid) as (owner, bound),
            sizing.observe_shell_size(owner, bound, deadline=monotonic() + 3) as read,
        ):
            pending = fixture.refuse_resize(_PLAN, read.sample())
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
        with _shell() as (pid, _), _prepared_scope(pid) as (owner, bound):
            with sizing.observe_shell_size(
                owner, bound, deadline=monotonic() + 3
            ) as read:
                pending = fixture.refuse_resize(_PLAN, read.sample())
                after = read.sample()
            with self.assertRaises(sizing.TerminalSizeUnverified):
                pending.confirm(after)


if __name__ == "__main__":
    unittest.main()
