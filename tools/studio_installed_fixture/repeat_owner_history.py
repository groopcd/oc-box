"""Repeat-only readback of the actual new owner's retained and stopped history."""

from . import archive_stopped_history, deferred_merge_inputs as history
from . import deferred_merge_store as store
from . import native_send_witness as native
from . import provider_role_wire as wire
from . import workspace_release_coordination as release


class RepeatOwnerHistory:
    def __init__(self, files, witness, *, deadline):
        native._require(
            type(witness) is native.PreparedSendWitness
            and type(witness._repeat_release) is release._RepeatRelease
            and witness._repeat_release.current()
        )
        self.witness = witness
        self.store = store.WorkspaceStore(files, witness._run, deadline)
        self._live_digest = None

    def _logical_history(self, deadline, *, running):
        self.store.check(deadline, running=running)
        until = store._until(deadline)
        prior = self.store._pins
        with store.prepared.pin(*prior._paths, deadline=until) as pins:
            native._require(
                pins._paths == prior._paths
                and pins._mounts == prior._mounts
                and pins.evidence.roots[:7] == prior.evidence.roots[:7]
                and pins.evidence.database[:3] == prior.evidence.database[:3]
            )
            snapshot = store.prepared._snapshot_sqlite(pins, until).digests
            digest = archive_stopped_history.observe(pins, until)
            native._require(
                store.prepared._snapshot_sqlite(pins, until).digests == snapshot
            )
        self.store.check(deadline, running=running)
        return digest

    def capture_live(self, *, deadline):
        native._require(self._live_digest is None and self.witness._live())
        self._live_digest = self._logical_history(deadline, running=True)
        native._require(self.witness._live())

    def finalized(self, result, retained_scope, *, deadline):
        witness = self.witness
        claim = witness._repeat_release
        witness._require_workspace_release(result, retained_scope=retained_scope)
        owner = witness._run.owner
        identity = result.history.source.identity
        native._require(
            identity is witness._lease.identity is self.store.identity
            and type(before := witness._repeat_before) is tuple
            and len(before) == 2
            and all(type(turn) is native._Turn for turn in before)
            and release._sha(claim.primary_packet_sha256)
        )
        owner_epoch = (
            release._digest(identity.generation),
            release._digest(identity.started_at),
        )
        native._require(owner_epoch == claim.epoch)
        checked = history._checked_payload(
            owner.custody, identity, result.history.source._payload, witness._root
        )
        with self.store.stopped_lock():
            _, _, sql = self.store.sample(deadline, running=False)
            history._matching_catalog(checked, sql)
            turns = self._stopped_turns(checked, before)
            native._require(
                self._live_digest is not None
                and self._logical_history(deadline, running=False) == self._live_digest
            )
        return {
            "repeat_before_send_turns_sha256": store._workspace_digest(
                b"native-turns", [native.turn_fields(turn) for turn in before]
            ),
            "repeat_stopped_turns_sha256": store._workspace_digest(
                b"native-turns", [native.turn_fields(turn) for turn in turns]
            ),
            "repeat_scope_sha256": self.store.scope,
            "repeat_verified_prior_stop_receipt_sha256": claim.primary_packet_sha256,
            "repeat_reaped_owner_sha256": release.owner_digest(owner_epoch),
        }

    def _stopped_turns(self, checked, before):
        witness = self.witness
        inventory, exports = checked
        (rows,) = (
            exported["messages"]
            for item, exported in zip(inventory, exports, strict=True)
            if item["id"] == witness._root
        )
        native._require(
            len(rows) >= 10
            and type(witness._retained) is native._Retained
            and tuple(native.sessions._revision(row) for row in rows)
            == witness._retained.revisions
        )
        repeat, cancelled, _ = witness._receipts["repeat"]
        native._require(
            type(repeat) is native.NativeReceipt
            and repeat.role == "repeat"
            and not cancelled.is_set()
        )
        original = wire.profile("primary_original_open_code")
        plans = (
            native._attempt(
                "primary", native._CHAT, (wire.legacy.SEND_TEXT, wire.legacy.REPLY_TEXT)
            ),
            native._attempt(
                original.role,
                native._ORIGINAL,
                (original.transcript[-1][1], original.reply),
            ),
            *witness._plan,
        )
        turns = tuple(
            native._completed(history, (), witness._root, plan, reviewed=True)
            for history, plan in zip(
                (rows[-9:-6], rows[-6:-3], rows[-3:]), plans, strict=True
            )
        )
        native._require(
            turns == (*before, repeat._turn)
            and all(type(turn) is native._Turn for turn in turns)
        )
        return turns
