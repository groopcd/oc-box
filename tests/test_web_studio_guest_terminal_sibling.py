"""Test the local sibling census and exact daemon wait separately from placement."""

from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import web_studio_guest_terminal_sibling as sibling


class TerminalSiblingTests(unittest.TestCase):
    def test_census_accepts_only_the_original_supervisor_and_explicit_children(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("1", "12", "19", "self", "thread-self"):
                (root / name).mkdir()
            fd = os.open(root, sibling._DIR)
            scope = object.__new__(sibling._LocalSibling)
            scope._proc = fd
            try:
                with patch.object(
                    sibling._LocalSibling, "current", return_value=scope
                ) as current:
                    self.assertIs(scope.census(12, 19, deadline=monotonic() + 4), scope)
                    self.assertEqual(current.call_count, 2)
                    for children in ((), (12,), (12, 19, 20), (12, 12), (1, 12, 19)):
                        with (
                            self.subTest(children=children),
                            self.assertRaises(sibling.authority.TerminalAuthorityError),
                        ):
                            scope.census(*children, deadline=monotonic() + 4)
            finally:
                os.close(fd)

    def test_adopted_daemon_wait_consumes_only_the_original_pidfd(self):
        module = sibling.terminal
        scope = object.__new__(sibling._LocalSibling)
        scope._daemon_reap = None
        original = object.__new__(module._Process)
        retirement = object.__new__(module.GuestNativeRetirement)
        original.pid = 2
        retirement._pid, retirement._code = original.pid, 0
        with (
            subprocess.Popen(("/bin/cat",), stdin=subprocess.PIPE) as daemon,
            subprocess.Popen(("/bin/cat",), stdin=subprocess.PIPE) as unrelated,
            ExitStack() as resources,
        ):
            pinned = module._Process(resources, daemon.pid)
            pinned._stamp = (original.pid, *pinned._stamp[1:])
            retirement._input_closed = True
            try:
                daemon.stdin.close()
                with (
                    patch.object(module.GuestNativeRetirement, "input_closed", True),
                    patch.object(module.GuestNativeRetirement, "exit_code", 0),
                    patch.object(sibling._LocalSibling, "current", return_value=scope),
                    patch.object(sibling._LocalSibling, "census", return_value=scope),
                    patch.object(module._Process, "reaped") as reaped,
                ):
                    scope.reap_adopted_daemon(
                        pinned, original, retirement, deadline=monotonic() + 4
                    )
                    daemon.returncode = 0
                    with patch.object(
                        os, "waitid", side_effect=AssertionError("duplicate wait")
                    ):
                        scope.reap_adopted_daemon(
                            pinned, original, retirement, deadline=monotonic() + 4
                        )
                        different = object.__new__(module.GuestNativeRetirement)
                        different._pid = original.pid
                        with self.assertRaises(
                            sibling.authority.TerminalAuthorityError
                        ):
                            scope.reap_adopted_daemon(
                                pinned, original, different, deadline=monotonic() + 4
                            )
                self.assertEqual(reaped.call_count, 5)
                self.assertFalse(Path(f"/proc/{daemon.pid}").exists())
                self.assertIsNone(unrelated.poll())
            finally:
                unrelated.stdin.close()

    def test_already_reaped_daemon_completes_without_duplicate_wait(self):
        module = sibling.terminal
        scope = object.__new__(sibling._LocalSibling)
        scope._daemon_reap = None
        original = object.__new__(module._Process)
        retirement = object.__new__(module.GuestNativeRetirement)
        original.pid = 2
        retirement._pid, retirement._code = original.pid, 0
        with (
            subprocess.Popen(("/bin/sh",), stdin=subprocess.PIPE) as daemon,
            ExitStack() as resources,
        ):
            try:
                pinned = module._Process(resources, daemon.pid)
                pinned._stamp = (original.pid, *pinned._stamp[1:])
            finally:
                daemon.stdin.close()
            daemon.wait(timeout=5)
            retirement._input_closed = True
            with (
                patch.object(module.GuestNativeRetirement, "input_closed", True),
                patch.object(module.GuestNativeRetirement, "exit_code", 0),
                patch.object(sibling._LocalSibling, "current", return_value=scope),
                patch.object(
                    sibling._LocalSibling, "census", return_value=scope
                ) as census,
                patch.object(module._Process, "reaped") as reaped,
                patch.object(
                    os, "waitid", side_effect=AssertionError("waitid after reap")
                ),
            ):
                scope.reap_adopted_daemon(
                    pinned, original, retirement, deadline=monotonic() + 4
                )
                scope.reap_adopted_daemon(
                    pinned, original, retirement, deadline=monotonic() + 4
                )
            self.assertEqual(census.call_count, 2)
            self.assertEqual(reaped.call_count, 4)
