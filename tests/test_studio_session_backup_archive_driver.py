"""Exercise session tree backup PTY input and native age publication offline."""

from contextlib import nullcontext
import json
import shutil
import sys
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools import exercise_studio_installed_podman as exercise
from tools.studio_installed_fixture import (
    workspace_setup,
)


_WORKSPACE = "a" * 32
_PROJECT = "b" * 40
_DIRECTORY = "/synthetic/project"
_PHRASE = b"0123456789abcdef" * 2


@unittest.skipUnless(
    shutil.which("age") and shutil.which("age-keygen"), "native age unavailable"
)
class SessionArchiveOrderingTests(unittest.TestCase):
    def test_inventory_allows_only_the_exact_verified_restore_addition(self):
        store = object.__new__(workspace_setup._CaseStore)
        expected = (("c" * 64, "d" * 64), ("home-old", "home-new"), "e" * 64)
        containers = (("d" * 64) + "\n" + ("c" * 64) + "\n").encode("ascii")
        for tail in (b"", b"unreviewed\n"):
            with self.subTest(extra=bool(tail)):
                store._command = Mock(
                    side_effect=[
                        containers + tail,
                        b"home-new\nhome-old\n",
                        b"sha256:" + b"e" * 64 + b"\n",
                    ]
                )
                if tail:
                    with self.assertRaises(workspace_setup.WorkspaceSetupRefused):
                        store.inventory(expected, monotonic() + 5)
                else:
                    store.inventory(expected, monotonic() + 5)

    def test_traced_selection_must_precede_the_exact_archive_request(self):
        case = object.__new__(exercise.InstalledSessionBackup)
        case._owned = Mock()
        case._route_control = Mock()
        case._phase, case._deadline = "ready", monotonic() + 5
        options = dict(
            session=object(),
            window=12,
            point=(20, 30),
            xi2_devices=(2, 4),
            deadline=monotonic() + 2,
        )
        with self.assertRaises(ValueError):
            case.request_backup(**options)
        case._route_control.assert_not_called()
        case.select_tree(**options)
        case._route_control.assert_called_once_with(
            "route_session_backup_select", **options
        )
        case.request_backup(**options)
        self.assertEqual(case._phase, "proposed")
        case._route_control.assert_called_with(
            "route_session_backup_request", **options
        )
        with self.assertRaises(ValueError):
            case.select_tree(**options)

    def test_session_writer_cannot_inherit_workspace_result_shape(self):
        case = object.__new__(exercise.InstalledSessionBackup)
        case._owned = Mock()
        case._phase, case._deadline = "armed", monotonic() + 5
        collect = Mock(return_value=True)
        case.foreground = SimpleNamespace(
            _archive_result=SimpleNamespace(collect=collect)
        )
        case._verify_resources = Mock()
        with self.assertRaises(ValueError):
            case.collect_writer()
        case._verify_resources.assert_not_called()

    def test_verified_send_reap_is_required_before_borrowing_original(self):
        case = object.__new__(exercise.InstalledSendCase)
        case._owned = Mock()
        case._phase, case._browser = "spent", "brave"
        case._deadline, case._archive_handoff = monotonic() + 10, False
        case._workspace, case._fixture = (
            _WORKSPACE,
            SimpleNamespace(ROOT="sesSynthetic"),
        )
        case._staged = object()
        original = Mock(
            staged=case._staged, workspace_id=_WORKSPACE, root="sesSynthetic"
        )
        result = json.dumps({"synthetic": {"native": {"root_sha256": "b" * 64}}})
        case._native_results = {"primary": result}
        case._plans = {}
        with self.assertRaises(ValueError):
            case.archive_cases(original)
        original.require_stopped.assert_not_called()
        case._native_results["repeat"] = result
        for role in ("primary", "repeat"):
            process = SimpleNamespace(returncode=0)
            setattr(case, role, SimpleNamespace(process=process))
            case._plans[role] = SimpleNamespace(
                held=SimpleNamespace(_process=process, exit_code=0, custody_lost=False)
            )
        wrong_original = Mock(
            staged=object(), workspace_id=_WORKSPACE, root="sesSynthetic"
        )
        with self.assertRaises(ValueError):
            case.archive_cases(wrong_original)
        case._plans["repeat"].held.custody_lost = True
        with self.assertRaises(ValueError):
            case.archive_cases(original)
        case._plans["repeat"].held.custody_lost = False
        sequence = case.archive_cases(original)
        self.assertIs(sequence._original, original)
        original.require_stopped.assert_called_once_with(deadline=case._deadline)
        with self.assertRaises(ValueError):
            case.archive_cases(original)

    def test_one_setup_restores_and_backs_up_sessions_in_either_order(self):
        for restore_first in (True, False):
            with self.subTest(restore_first=restore_first):
                original = Mock()
                seed = Mock()
                seed.history.return_value = b"h" * 32
                source = SimpleNamespace(
                    _original=original,
                    release_backup_setup=Mock(),
                    close=Mock(),
                )
                witness = SimpleNamespace(source=source)
                restore = SimpleNamespace(
                    _RestoreSource=type(source),
                    bind=Mock(return_value=nullcontext(witness)),
                )
                loader = Mock()
                loader.load.side_effect = {
                    exercise._ARCHIVE_SESSION_SEED: seed,
                    exercise._ARCHIVE_RESTORE: restore,
                }.__getitem__
                send = Mock(
                    _loader=loader,
                    _deadline=monotonic() + 10,
                    _archive_handoff=True,
                    _native_results={
                        "primary": json.dumps(
                            {"primary": {"native": {"root_sha256": "a" * 64}}}
                        )
                    },
                )
                sequence = exercise._InstalledArchiveSequence(send, original)
                backup = Mock(_restore_source=source, _delivered=True)
                restored = Mock(_delivered=True)
                session = Mock(_delivered=True)
                with (
                    patch.object(
                        exercise, "InstalledWorkspaceBackup", return_value=backup
                    ),
                    patch.object(
                        exercise, "InstalledWorkspaceRestore", return_value=restored
                    ),
                    patch.object(
                        exercise, "InstalledSessionBackup", return_value=session
                    ),
                    patch.object(sys, "meta_path", [loader]),
                ):

                    def restore_once():
                        with sequence.workspace_restore(source):
                            pass

                    def sessions_once():
                        with sequence.session_backup():
                            pass

                    with sequence.workspace_backup():
                        with self.assertRaises(ValueError):
                            sessions_once()
                    for step in (
                        (restore_once, sessions_once)
                        if restore_first
                        else (sessions_once, restore_once)
                    ):
                        step()
                    self.assertIs(session._seed, seed.prepare.return_value)
                    with self.assertRaises(ValueError):
                        sessions_once()
                seed.prepare.assert_called_once()
                source.release_backup_setup.assert_called_once_with(
                    send._handoff, shared=True
                )
                original.adopt_archive_restore.assert_called_once_with(
                    witness, deadline=send._deadline
                )
