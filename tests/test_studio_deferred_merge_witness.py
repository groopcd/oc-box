"""Offline negative admission on the real coordinator and archive adapter."""

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Event, Lock
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from oc_box.web_manager_access import Capability
from oc_box.web_manager_document_reads import ReadScope
from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import deferred_merge_witness as merge


def digest(value):
    return sha256(value.encode("ascii")).hexdigest()


class DeferredMergeAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.deadline = monotonic() + 10
        identity = merge.GuestOwnerIdentity(
            "1" * 32, "2" * 32, "3" * 64, "start", "http://127.0.0.1:42", 41, "2.4.1"
        )
        workspace = Path("/synthetic") / identity.workspace_id
        outer = SimpleNamespace(
            path=workspace / "workspace.json", address=workspace / "owner.sock"
        )
        self.owner = merge.HeldResidentOwner(
            SimpleNamespace(identity=identity),
            None,
            SimpleNamespace(_workspace_receipt=None),
            SimpleNamespace(_owner=outer),
        )
        self.run = merge._ForegroundLaunch(
            self.owner, identity, (), workspace_only=True, settings=True
        )
        self.holder = outer._retained_studio = merge.retained._RetainedStudio(outer)
        self.holder._resident_owner, self.holder._resident_launch = self.owner, self.run
        root = "ses_fixture"
        self.mock(merge.retained._RetainedStudio, "_require_held")
        self.mock(merge.HeldResidentOwner, "_control_withheld", return_value=True)
        self.mock(merge.installed._InstalledObservation, "_current", return_value=True)
        self.mock(merge.installed, "_observation_tty")
        self.observation = self.holder._installed_observation = (
            merge.installed._InstalledObservation(
                Path("/synthetic/bin/oc-box"), outer.path, root, self.deadline, None
            )
        )
        self.observation._launch = self.run

        self.grant = merge.ReadGrant(
            ReadScope(identity, "", ""), frozenset({Capability.SESSIONS}), self.deadline
        )
        self.reads = object.__new__(merge._DocumentReads)
        self.reads._owner = self.owner
        self.reads._lock, self.reads._closed = Lock(), Event()
        self.reads._grant, self.reads._pending = self.grant, None
        self.reads._approval_reported = True
        self.reads._coordinator = SimpleNamespace(_live=lambda: True)
        selected = SimpleNamespace(session=root)
        self.run.transport = SimpleNamespace(_selected=selected)
        self.run.state = SimpleNamespace(_reads=self.reads, _selected_session=selected)

        self.action = object.__new__(merge.actions.WorkspaceActions)
        self.action._launch, self.action._resident = self.run, self.owner
        self.action._retained, self.action._reads = self.holder, self.reads
        self.action._grant = self.grant
        self.action._approved = frozenset({merge.operations.Operation.SESSION_BACKUP})
        self.action._scope = merge.operations.Scope(
            identity.workspace_id, "current-manager", identity.generation
        )
        self.prepare, self.execute = Mock(), Mock()
        self.coordinator = self.action._coordinator = (
            merge.operations.OperationCoordinator(
                self.action._scope,
                operations=self.action._approved,
                prepare=self.prepare,
                execute=self.execute,
            )
        )
        self.reads._session_backup_proposals = merge.proposals.WorkspaceProposals(
            self.reads, self.grant, b"fixture-key", self.action, sessions=object()
        )
        self.stale = merge.operations.Scope(
            identity.workspace_id, "retired-manager", "retired-generation"
        )
        self.request = self.mock(
            self.coordinator, "request", wraps=self.coordinator.request
        )
        self.attempt = merge.AdmissionWitness(self.run, deadline=self.deadline)
        self.scope = contract.workspace_only_scope_digest(
            {
                "workspace_id": identity.workspace_id,
                "container_id": identity.container_id,
                "project_sha256": digest("original-project-identity"),
                "home_sha256": digest("original-home-identity"),
            }
        )
        self.turns = contract.workspace_only_turns_digest(
            [
                {
                    field: digest(f"{index}:{field}")
                    for field in contract._NATIVE_TURN_FIELDS
                }
                for index in range(2)
            ]
        )
        self.mirror = digest("external-host-mirror")
        self.sample = merge.WorkspaceReadback(
            identity.workspace_id,
            identity.container_id,
            root,
            self.scope,
            digest("project-content"),
            digest("live-home-content"),
            digest("all-native-history"),
            self.turns,
            self.mirror,
        )

    def mock(self, *args, **kwargs):
        patcher = patch.object(*args, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def tearDown(self):
        self.prepare.assert_not_called()
        self.execute.assert_not_called()

    def observe(self, readback, *, stale=None):
        return self.attempt.observe(
            self.stale if stale is None else stale,
            expected_scope=self.scope,
            expected_turns=self.turns,
            baseline_mirror=self.mirror,
            readback=readback,
        )

    def stopped(self):
        self.observation._complete = True
        self.run.outcome = merge.installed.browser.Outcome.CLOSED
        self.run._history = merge.installed.CheckedHistory(self.owner.identity, b"")
        receipt = merge.installed.WorkspaceHistoryReceipt(
            self.run._history, digest("original-history-receipt")
        )
        self.owner.custody._workspace_receipt = receipt
        self.holder._release = merge.retained.Release(
            merge.installed.DrainReview.VERIFIED, "released"
        )
        self.owner.owner._retained_studio = None
        self.observation._result = merge.installed.Result(
            merge.installed.Step.WORKSPACE_COMPLETE,
            browser=self.run.outcome,
            launch=self.run,
            release=self.holder._release,
            history=receipt,
        )

    def readback(self, *, deadline):
        self.assertEqual(deadline, self.deadline)
        return replace(self.sample)

    def test_refusals_are_bracketed_before_joining_exact_stopped_result(self):
        def readback(*, deadline):
            calls.append(self.request.call_count)
            return self.readback(deadline=deadline)

        calls = []
        self.assertIsNone(self.observe(readback))
        self.assertEqual(calls, [0, 1, 2])
        operation = merge.operations.Operation.SESSION_RESTORE
        self.assertEqual(
            self.request.call_args_list,
            [call(self.stale, operation), call(self.action._scope, operation)],
        )
        self.assertEqual(self.coordinator._entries, {})
        self.assertIsNone(self.coordinator._active)
        stopped_readback = Mock(wraps=self.readback)
        self.stopped()
        snapshots = self.attempt.join_stopped(readback=stopped_readback)
        stopped_readback.assert_called_once_with(deadline=self.deadline)
        # The measured fields fit the contract; the seam supplies no case
        # verdict or browser refusal flags.
        empty_refusals = dict.fromkeys(contract._MERGE_REFUSALS)
        summary = contract._deferred_merge_summary(
            {**empty_refusals, **snapshots}, self.scope, self.mirror
        )
        self.assertTrue(summary["original_scope_unchanged"])
        self.assertTrue(summary["original_workspace_state_unchanged"])
        self.assertTrue(summary["host_mirror_unchanged"])
        self.assertTrue(all(summary[key] is None for key in empty_refusals))
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.attempt.join_stopped(readback=stopped_readback)
        stopped_readback.assert_called_once()

    def test_changed_stale_readback_prevents_forged_trial_and_retry(self):
        def readback(*, deadline):
            baseline = self.readback(deadline=deadline)
            return (
                replace(baseline, native_sha256=digest("unexpected-native-session"))
                if self.request.called
                else baseline
            )

        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(readback)
        self.request.assert_called_once_with(
            self.stale, merge.operations.Operation.SESSION_RESTORE
        )
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(self.readback)
        self.attempt = merge.AdmissionWitness(self.run, deadline=self.deadline)
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(self.readback)
        self.request.assert_called_once()

    def test_unavailable_readback_does_not_disclose_errors_or_retry(self):
        def readback(*, deadline):
            if self.request.called:
                raise OSError("synthetic-private-detail")
            return self.readback(deadline=deadline)

        with self.assertRaises(merge.DeferredMergeUnverified) as exc:
            self.observe(readback)
        self.assertEqual(str(exc.exception), "deferred-session-merge-unverified")
        self.request.assert_called_once()
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.attempt.join_stopped(readback=self.readback)

    def test_live_document_change_during_readback_prevents_any_request(self):
        def readback(*, deadline):
            self.reads._grant = replace(self.grant)
            return self.readback(deadline=deadline)

        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(readback)
        self.request.assert_not_called()

    def test_live_scope_cannot_be_passed_off_as_stale(self):
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(self.readback, stale=replace(self.action._scope))
        self.request.assert_not_called()

    def test_matching_digests_from_different_container_are_refused(self):
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(lambda **_: replace(self.sample, container_id="4" * 64))
        self.request.assert_not_called()

    def test_initial_mirror_is_independent_of_the_trial(self):
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(
                lambda **_: replace(
                    self.sample, host_mirror_sha256=digest("later-mirror")
                )
            )
        self.request.assert_not_called()

    def test_unexpected_receipt_prevents_second_trial_and_cannot_be_retried(self):
        self.request.side_effect = lambda *_: "synthetic-unexpected-receipt"
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(self.readback)
        self.request.assert_called_once_with(
            self.stale, merge.operations.Operation.SESSION_RESTORE
        )
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(self.readback)

    def test_reused_snapshot_cannot_stand_in_for_readback(self):
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(lambda **_: self.sample)
        self.request.assert_called_once()

    def test_forged_refusal_with_mirror_change_is_unverified(self):
        def readback(*, deadline):
            row = self.readback(deadline=deadline)
            if self.request.call_count == 2:
                return replace(
                    row, host_mirror_sha256=digest("unexpected-mirror-change")
                )
            return row

        with self.assertRaises(merge.DeferredMergeUnverified):
            self.observe(readback)
        self.assertEqual(self.request.call_count, 2)
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.attempt.join_stopped(readback=self.readback)

    def test_stopped_join_rejects_changed_turns(self):
        self.observe(self.readback)
        self.stopped()
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.attempt.join_stopped(
                readback=lambda **_: replace(
                    self.sample, turns_sha256=digest("unexpected-turns")
                )
            )

    def test_stopped_join_rejects_changed_home(self):
        self.observe(self.readback)
        self.stopped()
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.attempt.join_stopped(
                readback=lambda **_: replace(
                    self.sample, home_sha256=digest("unexpected-home")
                )
            )

    def test_stopped_join_rejects_copied_release(self):
        self.observe(self.readback)
        self.stopped()
        result = self.observation.result
        self.observation._result = replace(result, release=replace(result.release))
        readback = Mock()
        with self.assertRaises(merge.DeferredMergeUnverified):
            self.attempt.join_stopped(readback=readback)
        readback.assert_not_called()

    def test_replaced_result_during_stopped_readback_is_unverified(self):
        self.observe(self.readback)
        self.stopped()

        def readback(*, deadline):
            self.observation._result = replace(self.observation.result)
            return self.readback(deadline=deadline)

        with self.assertRaises(merge.DeferredMergeUnverified):
            self.attempt.join_stopped(readback=readback)
