import os
import unittest
from unittest.mock import patch

from oc_box import process_identity as identity


def _stat_row(pid, comm, state="S", start=42):
    # Fields after ") " start at state (field 3); starttime is field 22 (index 19).
    tail = [state] + ["0"] * 18 + [str(start), "0"]
    return f"{pid} ({comm}) {' '.join(tail)}\n".encode()


class ProcessIdentityTests(unittest.TestCase):
    def test_observe_current_process_start_is_positive_and_stable(self):
        pid = os.getpid()
        first = identity.observe_process_start(pid)
        second = identity.observe_process_start(pid)
        self.assertIs(type(first), int)
        self.assertGreater(first, 0)
        self.assertEqual(first, second)

    def test_observe_process_start_rejects_invalid_pids_and_unverified_procfs(self):
        for bad in (None, False, True, 0, -1, "1", 1.5, 2**31):
            with (
                self.subTest(pid=bad),
                self.assertRaises(identity.ProcessIdentityError),
            ):
                identity.observe_process_start(bad)

        with (
            patch.object(identity.linux, "_procfs", return_value=False),
            self.assertRaises(identity.ProcessIdentityError),
        ):
            identity.observe_process_start(os.getpid())

        with (
            patch.object(identity.os, "readlink", return_value=b"999999"),
            self.assertRaises(identity.ProcessIdentityError),
        ):
            identity.observe_process_start(os.getpid())

        with (
            patch.object(identity.linux, "_openat2", side_effect=FileNotFoundError),
            self.assertRaises(identity.ProcessIdentityError),
        ):
            identity.observe_process_start(os.getpid())

    def test_process_start_parses_comm_with_spaces_and_parentheses(self):
        row = _stat_row(123, "worker (nested) ) name", state="R", start=987654321)
        with patch.object(identity.linux, "_proc_read", return_value=row):
            self.assertEqual(identity._process_start(10, 123), 987654321)

    def test_process_start_rejects_dead_mismatched_or_malformed_stat(self):
        cases = (
            b"123 (ok) S 0",
            b"123 ok S " + b"0 " * 20,
            _stat_row(124, "wrong-pid", state="S", start=42),
            _stat_row(123, "zombie", state="Z", start=42),
            _stat_row(123, "dead", state="X", start=42),
            _stat_row(123, "dead-lower", state="x", start=42),
            _stat_row(123, "zero", state="S", start=0),
            _stat_row(123, "negative", state="S", start=-5),
            _stat_row(123, "nonnumeric", state="S", start="abc"),
            _stat_row(123, "oversize", state="S", start="1" * 21),
        )
        for row in cases:
            with (
                self.subTest(row=row[:32]),
                patch.object(identity.linux, "_proc_read", return_value=row),
                self.assertRaises(identity.ProcessIdentityError),
            ):
                identity._process_start(10, 123)


if __name__ == "__main__":
    unittest.main()
