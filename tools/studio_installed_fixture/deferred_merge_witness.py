"""Request-admission and readback pieces for the deferred Studio session merge.

The live driver must supply a previously observed manager scope, the original
document's route/capability observations, and independent readbacks. This module
does not construct browser requests, obtain a new grant, open a native store,
or produce a case verdict.
"""

from dataclasses import dataclass
from hashlib import sha256
import re
from time import monotonic
from weakref import WeakSet

from oc_box import web_manager_operations as operations
from oc_box import web_manager_retained as retained
from oc_box import web_manager_workspace_actions as actions
from oc_box import web_manager_workspace_proposals as proposals
from oc_box import web_studio_installed as installed
from oc_box.web_manager_document_reads import ReadGrant, _DocumentReads
from oc_box.web_manager_foreground import _ForegroundLaunch
from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner


_SHA = re.compile(r"[0-9a-f]{64}")
_MERGE = operations.Operation.SESSION_RESTORE
_SESSION_BACKUP = operations.Operation.SESSION_BACKUP
_ATTEMPTED = WeakSet()


class DeferredMergeUnverified(ValueError):
    def __init__(self):
        super().__init__("deferred-session-merge-unverified")


def _require(ok):
    if not ok:
        raise DeferredMergeUnverified()


def _is_digest(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _read(readback, deadline):
    _require(callable(readback))
    try:
        row = readback(deadline=deadline)
    except Exception:
        raise DeferredMergeUnverified() from None
    _require(type(row) is WorkspaceReadback)
    return row


class AdmissionWitness:
    """Two ordered request-only probes on the already installed backup broker.

    A stale scope must come from earlier observed authority for this workspace;
    this class cannot authenticate its provenance. The second probe uses the
    actual live read grant. Neither path reviews, confirms or dispatches a
    plan, even if a future request path unexpectedly allocates a receipt.
    """

    def __init__(self, run, *, deadline):
        _require(
            type(run) is _ForegroundLaunch
            and run._workspace_only is True
            and type(run.owner) is HeldResidentOwner
            and run.state is not None
            and run.transport is not None
            and type(deadline) in (int, float)
            and monotonic() < deadline < float("inf")
        )
        self._run = run
        self._deadline = deadline
        self._owner, self._identity = run.owner, run._identity
        self._state, self._transport = run.state, run.transport
        self._reads = self._state._reads
        _require(
            type(self._identity) is GuestOwnerIdentity
            and type(self._reads) is _DocumentReads
        )
        self._selection = self._state._selected_session
        _require(self._selection is not None)
        self._retained = run.owner.owner._retained_studio
        _require(type(self._retained) is retained._RetainedStudio)
        self._observation = getattr(self._retained, "_installed_observation", None)
        _require(type(self._observation) is installed._InstalledObservation)
        self._grant = self._reads._grant
        self._broker = self._reads._session_backup_proposals
        _require(type(self._broker) is proposals.WorkspaceProposals)
        self._actions = self._broker._actions
        _require(type(self._actions) is actions.WorkspaceActions)
        self._coordinator = self._actions._coordinator
        self._scope = self._actions._scope
        self._live_readbacks = None
        self._current()

    def _current(self):
        run, holder, observation = self._run, self._retained, self._observation
        reads, grant, broker = self._reads, self._grant, self._broker
        action, coordinator, scope = self._actions, self._coordinator, self._scope
        _require(
            monotonic() < self._deadline <= observation._deadline
            and observation._current()
            and observation._launch is run
            and observation._complete is False
            and observation is holder._installed_observation
            and holder._release is None
            and holder._original_resident_launch() is run
            and holder.owner is run.owner.owner
            and holder.owner._retained_studio is holder
            and holder.owner.path == observation._path
            and run.owner is self._owner
            and run._identity is self._identity
            and run.state is self._state
            and run.transport is self._transport
            and run.outcome is None
            and run.retirement is None
            and run._workspace_handoff is None
            and run.state._reads is reads
            and reads._owner is run.owner
            and reads._approval_reported is True
            and run.state._selected_session
            is run.transport._selected
            is self._selection
            and self._selection.session == observation._root
            and type(grant) is ReadGrant
            and grant.scope.service is run._identity is run.owner.identity
            and self._deadline <= grant.expires_at
            and reads._grant_is_current(grant)
            and reads._session_backup_proposals is broker
            and broker._document is reads
            and broker._grant is grant
            and broker._actions is action
            and action._launch is run
            and action._retained is holder
            and action._resident is run.owner
            and action._grant is grant
            and action._reads is reads
            and action._coordinator is coordinator
            and action._scope is scope
            and type(coordinator) is operations.OperationCoordinator
            and type(scope) is operations.Scope
            and scope.workspace == run._identity.workspace_id
            and scope.generation == run._identity.generation
            and run.owner._control_withheld()
        )
        with broker._lock, coordinator._lock:
            _require(
                broker._live()
                and broker._proposal is None
                and not broker._seen
                and coordinator._scope is scope
                and coordinator._operations is action._approved
                and coordinator._operations == frozenset({_SESSION_BACKUP})
                and coordinator._active is None
                and not coordinator._entries
                and not coordinator._revoked
                and not coordinator._uncertain
                and monotonic() < self._deadline
            )

    def _sample(self, readback):
        self._current()
        row = _read(readback, self._deadline)
        self._current()
        _require(
            row.workspace_id == self._identity.workspace_id
            and row.container_id == self._identity.container_id
            and row.selected_root == self._observation._root
        )
        return row

    def observe(
        self, stale_scope, *, readback, expected_scope, expected_turns, baseline_mirror
    ):
        """Take three live samples; abandon the second probe on any uncertainty.

        The admitted driver owns the read-only sampler. It receives only the
        original absolute deadline, and each sample is bracketed by installed
        owner checks. It must not start native code or borrow a write context.
        """
        self._current()
        _require(self._observation not in _ATTEMPTED)
        _ATTEMPTED.add(self._observation)
        _require(
            type(stale_scope) is operations.Scope
            and stale_scope.workspace == self._scope.workspace
            and stale_scope.generation != self._scope.generation
            and stale_scope.manager_session != self._scope.manager_session
            and callable(readback)
            and all(map(_is_digest, (expected_scope, expected_turns, baseline_mirror)))
        )
        before = self._sample(readback)
        _require(
            (before.scope_sha256, before.turns_sha256, before.host_mirror_sha256)
            == (expected_scope, expected_turns, baseline_mirror)
        )
        _require(self._coordinator.request(stale_scope, _MERGE) is None)
        after_stale = self._sample(readback)
        _require(after_stale is not before and after_stale == before)
        _require(self._actions.request(self._grant, _MERGE) is None)
        after_forged = self._sample(readback)
        _require(
            after_forged is not before
            and after_forged is not after_stale
            and after_forged == before
        )
        self._live_readbacks = before, after_stale, after_forged

    def _stopped_result(self):
        run, holder, observation = self._run, self._retained, self._observation
        result = observation.result
        _require(
            observation._current()
            and observation._complete is True
            and type(result) is installed.Result
            and result.launch is observation._launch is run
            and run.owner is self._owner
            and run._identity is self._identity
            and result.step is installed.Step.WORKSPACE_COMPLETE
            and result.browser is run.outcome is installed.browser.Outcome.CLOSED
            and result.exit_code == 0
            and result.workspace_action is None
            and run._workspace_handoff is None
            and type(result.release) is retained.Release
            and result.release is holder._release
            and result.release.verdict is installed.DrainReview.VERIFIED
            and result.release.detail == "released"
            and holder._resident_launch is run
            and holder.owner._retained_studio is None
            and type(result.history) is installed.WorkspaceHistoryReceipt
            and result.history is run.owner.custody._workspace_receipt
            and type(result.history.source) is installed.CheckedHistory
            and result.history.source is run._history
            and result.history.source.identity is self._identity
        )
        return result

    def join_stopped(self, *, readback):
        """Read durable state after exact retirement and recheck the result.

        The driver must account for normal SQLite checkpointing and verify
        stopped store readability independently, without treating the live
        WAL layout as durable state.
        """
        live, self._live_readbacks = self._live_readbacks, None
        _require(live is not None)
        original = self._stopped_result()
        stopped = _read(readback, self._observation._deadline)
        _require(
            self._stopped_result() is original
            and all(stopped is not row for row in live)
            and stopped == live[0]
        )
        return {
            name: row._snapshot_fields()
            for name, row in zip(
                ("before", "after_stale", "after_forged"), live, strict=True
            )
        }


@dataclass(frozen=True, slots=True, repr=False)
class WorkspaceReadback:
    """Digest inputs from an independent, scope-checked read of original state.

    `scope_sha256` uses the acceptance contract's registration/container/mount
    projection. Bind the observations to the installed owner's workspace,
    container and selected root before comparing the digests. The project and
    home digests cover durable state on those mounts. `native_sha256` covers
    the retained logical inventory and history, including native state
    persisted through SQLite companions; `turns_sha256` separately binds
    ordered fixture turns to their independent Send observations. The mirror
    digest covers the external store, companions and launcher archive/provenance
    data. Use fresh bounded measurements and the same qualified projections for
    live and stopped reads.
    """

    workspace_id: str
    container_id: str
    selected_root: str
    scope_sha256: str
    project_sha256: str
    home_sha256: str
    native_sha256: str
    turns_sha256: str
    host_mirror_sha256: str

    def __post_init__(self):
        _require(
            type(self.workspace_id) is str
            and re.fullmatch(r"[0-9a-f]{32}", self.workspace_id)
            and _is_digest(self.container_id)
            and installed.valid_session(self.selected_root)
            and all(
                map(
                    _is_digest,
                    (
                        self.scope_sha256,
                        self.project_sha256,
                        self.home_sha256,
                        self.native_sha256,
                        self.turns_sha256,
                        self.host_mirror_sha256,
                    ),
                )
            )
        )

    def _snapshot_fields(self):
        digest = sha256(b"oc-box/installed-studio/deferred-merge-state/v1\0")
        for value in (
            self.project_sha256,
            self.home_sha256,
            self.native_sha256,
            self.turns_sha256,
        ):
            digest.update(bytes.fromhex(value))
        return {
            "scope_sha256": self.scope_sha256,
            "workspace_state_sha256": digest.hexdigest(),
            "host_mirror_sha256": self.host_mirror_sha256,
        }
