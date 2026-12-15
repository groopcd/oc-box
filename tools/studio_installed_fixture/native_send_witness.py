"""Fixture-only native events and readback, not a Send driver or browser attestation.

Load pinned bytes in the original prepared owner's foreground, only after the
external exercise verifies the installation, synthetic fixture and provider.
There is deliberately no command-line or independently connectable endpoint.
"""

from dataclasses import dataclass
from hashlib import sha256
import math
import re
from threading import Event
from time import monotonic
from weakref import WeakSet

from oc_box import web_manager_native_events as events
from oc_box import web_manager_resident_sessions as sessions
from oc_box import web_studio_conversation as conversation
from oc_box import web_studio_installed as installed
from oc_box import web_studio_send as studio_send
from oc_box.web_manager_foreground import Outcome, _ForegroundLaunch
from oc_box.web_manager_native_pair import OriginalPairTransport
from oc_box.web_studio_guest_binding import _ResidentLease
from oc_box.web_studio_guest_prepared_carrier import Custody
from oc_box.web_studio_guest_resident_producer import HeldResidentOwner


_ATTEMPTED = WeakSet()
_LIMIT = 40  # One complete, small fixture transcript; never page other history.
_RESERVE = 0.5
_ACTIVE = b"/api/session/active"
_MODEL = "gpt-studio-browser-fixture"
_STOCK_AGENT = "build"
_STOCK_MODEL = {"providerID": "fixture", "id": _MODEL}
_STOCK_DEFAULT_MODEL = {**_STOCK_MODEL, "variant": "default"}
_ENQUEUE_ID = re.compile(r"msg_[0-9a-f]{12}[0-9A-Za-z]{14}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_CHAT = "chat"
_ORIGINAL = "original_open_code"
_PRIMARY_ROLES = ("primary", "primary_original_open_code")
_ENQUEUED = "session.inbox.enqueued"
_SUCCEEDED = "session.execution.succeeded"
_STREAM_LIMIT = 16 * 1024


def _require(ok):
    if not ok:
        raise ValueError("Native Studio Send observation was not verified.")


def _digest(text):
    return sha256(text.encode("utf-8")).hexdigest()


def _fixture_text(text):
    return (
        type(text) is str
        and text.startswith("Synthetic ")
        and text == text.strip()
        and text.isprintable()
        and len(text.encode("utf-8")) <= 256
    )


def _rows(page, root, *, reviewed=False):
    rows, following = conversation._page(page, _LIMIT)
    previous = page["cursor"]["previous"]
    if reviewed:
        # A stock ascending page has both anchors even when it is complete.
        # The short initial page proves completion; the fixture never follows
        # a cursor or accepts a full page as proof of the complete history.
        _require(0 < len(rows) < _LIMIT)
    else:
        _require(following is None and previous is None)
    seen = set()
    for row in rows:
        _require(
            type(row) is dict
            and conversation._message_id(ident := row.get("id"))
            and ident not in seen
            and row.get("sessionID", root) == root
            and row.get("type") in ("user", "assistant", "idle")
        )
        seen.add(ident)
    if reviewed:
        _require(
            previous == studio_send._asc_turn_cursor(rows[0]["id"], "previous")
            and following == studio_send._asc_turn_cursor(rows[-1]["id"], "next")
        )
    return rows, seen


@dataclass(frozen=True, slots=True, repr=False)
class _Attempt:
    role: str
    origin: str
    prompt: str
    reply: str

    def metadata(self):
        if self.origin == _CHAT:
            return None
        return {
            "displayText": self.prompt,
            "comments": [],
            "attachments": [],
            "agent": _STOCK_AGENT,
            "model": {"providerID": "fixture", "modelID": _MODEL},
        }

    def check_enqueue(self, ident, item):
        _require(type(ident) is str and _ENQUEUE_ID.fullmatch(ident) is not None)
        if self.origin == _CHAT:
            payload = {"text": self.prompt}
            delivery = "queue"
        else:
            # The pinned stock composer uses steer for the ordinary send
            # in an existing idle session. SessionPrompt.prepare preserves
            # empty files/agents and omits empty prepared skills.
            payload = {
                "text": self.prompt,
                "files": [],
                "agents": [],
                "metadata": self.metadata(),
            }
            delivery = "steer"
        _require(item == {"type": "user", "delivery": delivery, "payload": payload})


def _attempt(role, origin, text):
    _require(
        type(text) is tuple
        and len(text) == 2
        and all(_fixture_text(value) for value in text)
        and text[0] != text[1]
    )
    return _Attempt(role, origin, *text)


class _SendEvents(events._Chunks):
    """Keep only the fresh inbox ID from one filtered stock 2.4.1 stream."""

    def __init__(self, root, directory, attempt, old_ids, armed, replay=None):
        super().__init__()
        self._root, self._location = root, {"directory": directory}
        self._attempt, self._old_ids, self._armed = attempt, old_ids, armed
        self._head, self._record = bytearray(), bytearray()
        self._received = 0
        self._ids = set() if replay is None else set(replay.event_id_sha256s)
        self._last_seq = -1 if replay is None else replay.event_sequence
        self.queue = None
        self.succeeded = False

    @property
    def boundary(self):
        return not (self._record or self._remaining or self._suffix or self._size)

    def feed(self, frame):
        self._received += len(frame)
        _require(self._received <= _STREAM_LIMIT)
        if self._head is not None:
            self._head.extend(frame)
            head, separator, frame = self._head.partition(b"\r\n\r\n")
            _require(len(head) <= events.native._MAX_HEAD + (0 if separator else 3))
            if not separator:
                return
            # The fixed Basic-auth request sends neither an Origin nor a cookie.
            events._check_head(bytes(head), None)
            self._head = None
        super().feed(frame)
        _require(not self.ended)

    def _payload(self, data):
        # Chunk boundaries need not match SSE boundaries. Stock emits only
        # single-line JSON records and the exact heartbeat comment.
        self._record.extend(data)
        while (end := self._record.find(b"\n\n")) >= 0:
            _require(end < events._EVENT_LIMIT)
            line = bytes(self._record[:end])
            del self._record[: end + 2]
            if line == b": heartbeat":
                continue
            _require(
                line.startswith(b"data: ") and b"\n" not in line and b"\r" not in line
            )
            self._event(conversation._json(line[6:]))
        _require(len(self._record) <= events._EVENT_LIMIT)

    def _event(self, value):
        _require(
            type(value) is dict
            and type(event_id := value.get("id")) is str
            and event_id.startswith("evt_")
            and len(event_id) > 4
            and events._EVENT_ID.fullmatch(event_id) is not None
        )
        event_digest = _digest(event_id)
        _require(event_digest not in self._ids)
        self._ids.add(event_digest)
        if not self.connected:
            _require(
                value.keys() == {"id", "type", "data"}
                and value["type"] == "server.connected"
                and value["data"] == {}
            )
            self.connected = True
            return
        _require(
            self._armed()
            and not self.succeeded
            and value.keys() - {"location"}
            == {"id", "type", "created", "durable", "data"}
            and value.get("location", self._location) == self._location
            and conversation._timestamp(value["created"])
            and type(durable := value["durable"]) is dict
            and durable.keys() == {"aggregateID", "seq", "version"}
            and durable["aggregateID"] == self._root
            and type(durable["version"]) is int
            and durable["version"] == 1
            and type(seq := durable["seq"]) is int
            and self._last_seq < seq <= 2**53 - 1
            and type(data := value["data"]) is dict
            and data.get("sessionID") == self._root
        )
        self._last_seq = seq
        if value["type"] == _ENQUEUED:
            _require(
                self.queue is None
                and "location" in value
                and data.keys() == {"sessionID", "inboxID", "item"}
                and type(item := data["item"]) is dict
                and item.keys() == {"type", "delivery", "payload"}
            )
            ident = data["inboxID"]
            self._attempt.check_enqueue(ident, item)
            _require(ident not in self._old_ids)
            self.queue = ident
        else:
            _require(
                value["type"] == _SUCCEEDED
                and data.keys() == {"sessionID"}
                and self.queue is not None
            )
            self.succeeded = True


def _completed(rows, old, root, attempt, *, reviewed=False):
    # Compare the complete prior prefix, not merely the last message or count.
    prefix = tuple(sessions._revision(row) for row in rows[: len(old)])
    _require(prefix == old)
    delta = rows[len(old) :]
    _require(
        [row["type"] for row in delta]
        in ([], ["user"], ["user", "assistant"], ["user", "assistant", "idle"])
    )
    if not delta:
        return None
    user = delta[0]
    _require(
        user.get("text") == attempt.prompt
        and user.get("metadata") == attempt.metadata()
        and all(user.get(key, []) == [] for key in ("files", "agents", "skills"))
    )
    if len(delta) != 3:
        return None  # The user or streaming assistant is not a settled turn.
    assistant, idle = delta[1:]
    model, parts = assistant.get("model"), assistant.get("content")
    _require(
        type(model) is dict
        and model.get("providerID") == "fixture"
        and model.get("id") == _MODEL
        and assistant.get("error") is None
        and (
            not reviewed
            or (
                model == _STOCK_DEFAULT_MODEL
                and assistant.get("finish") == "stop"
                and "error" not in assistant
            )
        )
        and type(parts) is list
        and bool(parts)
        and all(
            type(part) is dict
            and part.get("type") == "text"
            and type(part.get("text")) is str
            for part in parts
        )
        and (answer := "".join(part["text"] for part in parts)) == attempt.reply
        and idle.get("outcome") == "succeeded"
        and idle.get("error") is None
    )
    try:
        times = (
            user["time"]["created"],
            assistant["time"]["created"],
            assistant["time"]["completed"],
            idle["time"]["created"],
        )
    except (KeyError, TypeError):
        _require(False)
    _require(all(map(conversation._timestamp, times)) and list(times) == sorted(times))
    return _Turn(
        _digest(root),
        _digest(user["id"]),
        _digest(assistant["id"]),
        _digest(user["text"]),
        _digest(answer),
    )


@dataclass(frozen=True, slots=True, repr=False)
class _Turn:
    root_sha256: str
    user_id_sha256: str
    assistant_id_sha256: str
    prompt_sha256: str
    reply_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _Retained:
    scope: tuple
    revisions: tuple
    event_id_sha256s: frozenset[str]
    event_sequence: int


def _check_released_history(projection, root, selected, rows, revisions):
    from . import provider_role_wire as wire

    _require(
        studio_send._proof_digest(selected).hex() == projection.native_scope_sha256
        and len(rows) == projection.history_count
        and sha256(b"".join(revisions)).hexdigest() == projection.history_sha256
        and len(rows) >= 7  # The seed and two settled user/assistant/idle turns.
        and projection.event_sequence <= 2**53 - 3  # Room for enqueue and success.
    )
    repeat, original = wire.profile("repeat"), wire.profile(_PRIMARY_ROLES[1])
    seed = [
        (row["type"], row.get("text")) for row in rows[:-6] if row["type"] != "idle"
    ]
    _require(seed == [repeat.transcript[0]])
    attempts = (
        _attempt(
            _PRIMARY_ROLES[0], _CHAT, (wire.legacy.SEND_TEXT, wire.legacy.REPLY_TEXT)
        ),
        _attempt(
            _PRIMARY_ROLES[1], _ORIGINAL, (original.transcript[-1][1], original.reply)
        ),
    )
    turns = []
    for history, attempt, expected in zip(
        (rows[-6:-3], rows[-3:]), attempts, projection.native_ids, strict=True
    ):
        turn = _completed(history, (), root, attempt, reviewed=True)
        _require(
            turn is not None
            and (turn.user_id_sha256, turn.assistant_id_sha256) == expected
        )
        turns.append(turn)
    return tuple(turns)


def turn_fields(turn):
    """Exact normalized history fields, independent of a Send queue receipt."""
    _require(type(turn) is _Turn)
    return {
        "root_sha256": turn.root_sha256,
        "user_id_sha256": turn.user_id_sha256,
        "assistant_id_sha256": turn.assistant_id_sha256,
        "prompt_sha256": turn.prompt_sha256,
        "reply_sha256": turn.reply_sha256,
    }


@dataclass(frozen=True, slots=True, repr=False)
class NativeReceipt:
    """Only native-side fields of one fixed acceptance Send slot."""

    role: str
    queue_id_sha256: str
    _turn: _Turn

    def report_fields(self):
        return {
            "queue_id_sha256": self.queue_id_sha256,
            "native": turn_fields(self._turn),
            "checks": dict.fromkeys(
                ("native_assistant_completed", "native_inbox_empty"),
                True,
            ),
        }


class PreparedSendWitness:
    """Fixed serial Chat/Original observation, or one Chat on a new Brave owner.

    ``ready`` signals a native baseline and live subscription only. The driver
    sets ``gesture_started`` just before dispatch and ``gesture_finished`` once
    done. Neither flag is browser proof. No callback dispatches the gesture.
    The separate-owner fixture uses ``repeat_release`` from the inherited
    channel in place of its local primary witness and text plan.
    """

    def __init__(
        self,
        run,
        root,
        *,
        chat=None,
        original=None,
        retained_primary=None,
        primary_result=None,
        repeat_release=None,
    ):
        _require(
            type(run) is _ForegroundLaunch
            and type(run.owner) is HeldResidentOwner
            and type(run.owner.custody) is Custody
            and type(run.transport) is OriginalPairTransport
            and conversation._session_id(root)
        )
        if repeat_release is None:
            _require(
                ((original is None) != (retained_primary is None))
                and (primary_result is None or retained_primary is not None)
            )
        else:
            _require(
                run._workspace_only is True
                and chat is original is retained_primary is primary_result is None
            )
        self._run, self._source, self._state = run, run.transport, run.state
        self._lease = sessions._source_binding(self._source)
        self._profile = self._source._selected
        _require(
            type(self._lease) is _ResidentLease
            and self._lease.owner is run.owner
            and self._lease.identity is run._identity
            and self._profile is not None
            and self._profile.session == root
            and self._state is not None
            and self._state._selected_session is self._profile
            and self._state._chat_ready()
        )
        self._chat = self._state._chat
        self._root = root
        self._receipts = {}
        self._flags = set()
        self._retained = self._primary_scope = None
        self._repeat_release = None
        self._repeat_before = None
        self._failed = self._busy = self._repeat_claimed = False
        _require(self._live() and self._source not in _ATTEMPTED)
        if repeat_release is not None:
            from . import provider_role_wire as wire
            from .workspace_release_coordination import _consume_repeat

            fixed = wire.profile("repeat")
            _require(root == fixed.root)
            self._plan = (
                _attempt(fixed.role, _CHAT, (fixed.transcript[-1][1], fixed.reply)),
            )
            self._repeat_release = _consume_repeat(repeat_release, run, root)
            _require(self._live())
        elif retained_primary is None:
            self._plan = (
                _attempt("primary", _CHAT, chat),
                _attempt("primary_original_open_code", _ORIGINAL, original),
            )
            _require(self._plan[0].prompt != self._plan[1].prompt)
            if run._workspace_only is True:
                scope = run.owner.owner._retained_studio
                _require(
                    type(scope) is installed.retained._RetainedStudio
                    and scope._release is None
                    and scope._original_resident_launch() is run
                )
                self._primary_scope = scope
        else:
            self._plan = (_attempt("repeat", _CHAT, chat),)
            self._retained = self._repeat_baseline(
                retained_primary, primary_result=primary_result
            )
        # Spend the exact original transport once, even if an observation
        # refuses or the caller drops this object before the second slot.
        _ATTEMPTED.add(self._source)

    def _repeat_baseline(self, primary, *, primary_result=None):
        _require(
            type(primary) is PreparedSendWitness
            and primary._primary_complete()
            and primary._root == self._root
            and primary._run._workspace_only is self._run._workspace_only
        )
        old, new = primary._lease.identity, self._lease.identity
        _require(
            self._run.owner is not primary._run.owner
            and self._source is not primary._source
            and new.workspace_id == old.workspace_id
            and new.container_id == old.container_id
            and new.generation != old.generation
            and new.started_at != old.started_at
            and all(stage.prompt != self._plan[0].prompt for stage in primary._plan)
        )
        if self._run._workspace_only is True:
            primary._require_workspace_release(primary_result)
        else:
            _require(primary_result is None and primary._run.cleanup_verified)
        primary._repeat_claimed = True
        return primary._retained

    def _primary_complete(self):
        return (
            not (self._failed or self._busy or self._repeat_claimed)
            and self._receipts.keys() == set(_PRIMARY_ROLES)
            and self._retained is not None
            and self._run.outcome is Outcome.CLOSED
            and not any(
                cancelled.is_set() for _, cancelled, _ in self._receipts.values()
            )
        )

    def _require_workspace_release(self, result, *, retained_scope=None):
        # The installed wrapper returns after the original unlock and launcher
        # pin cleanup. Match its receipts to the scope captured while held.
        launch = self._run
        scope = self._primary_scope if retained_scope is None else retained_scope
        owner = launch.owner
        custody = owner.custody
        _require(
            type(result) is installed.Result
            and result.launch is launch
            and launch.transport is self._source
            and result.step is installed.Step.WORKSPACE_COMPLETE
            and result.browser is Outcome.CLOSED
            and result.exit_code == 0
            and type(scope) is installed.retained._RetainedStudio
            and scope._resident_launch is launch
            and scope.owner is owner.owner
            and scope._resident_owner is self._lease.owner is owner
            and scope._resident_producer is owner._producer
            and owner._same_custody()
            and type(release := result.release) is installed.retained.Release
            and release is scope._release
            and release.verdict is installed.DrainReview.VERIFIED
            and release.detail == "released"
            and scope.owner._retained_studio is None
            and installed.retained._active is not scope
            and scope._held[1].closed
            and type(history := result.history) is installed.WorkspaceHistoryReceipt
            and history is custody._workspace_receipt
            and type(checked := history.source) is installed.CheckedHistory
            and checked is launch._history is custody._checked
            and checked.identity
            is self._lease.identity
            is owner.identity
            is launch._identity
            and custody._result is installed.native.Result.RECEIPT_RECORDED
            and type(custody.exit_code) is int
            and custody.exit_code == 0
        )
        stop = getattr(custody, installed.passive._CLAIM, None)
        _require(
            type(stop) is installed.passive._Pass
            and stop.foreground is launch
            and stop.owner is owner
            and stop.custody is custody
            and stop.run is owner.run
            and stop.producer is scope._resident_producer
            and stop.ticket is owner.run._ticket is not None
            and stop.receipt is history
            and stop.restore_target is None
            and stop.attempted is True
            and stop.child is None
            and stop.terminal_stopped
            is stop.terminal_pending
            is checked._terminal_pending
        )
        if launch.cleanup_verified:
            _require(checked._terminal_pending is None)
        else:
            # The aggregate browser verdict remains unconfirmed. Admit only
            # its original terminal correlation resolved by the exact stop.
            closure = launch._terminal_closure
            _require(
                launch.retirement is installed.DrainReview.UNCONFIRMED
                and type(closure) is tuple
                and len(closure) == 3
                and closure[0] is launch.browser
                and closure[1] is launch.terminal_prepared is stop.terminal is not None
                and type(pending := closure[2]) is installed._PendingTerminal
                and pending is checked._terminal_pending
            )

    def workspace_release_projection(self, result):
        """Return bounded primary data for a separately verified child supervisor.

        A projection by itself is not repeat input. Transport provenance,
        exact primary EOF/reap and admission of the independent later child
        belong to the supervisor.
        """
        _require(self._run._workspace_only is True and self._primary_complete())
        self._require_workspace_release(result)
        identity, retained = self._lease.identity, self._retained
        _require(
            0 < len(retained.revisions) < _LIMIT
            and all(type(row) is bytes and len(row) == 32 for row in retained.revisions)
            and len(retained.event_id_sha256s)
            == 6  # Greeting, enqueue and success per Send.
            and all(
                type(ident) is str and _SHA256.fullmatch(ident)
                for ident in retained.event_id_sha256s
            )
            and type(retained.event_sequence) is int
            and 0 <= retained.event_sequence <= 2**53 - 1
        )
        root = _digest(self._root)
        receipts = {}
        for role in _PRIMARY_ROLES:
            receipt = self._receipts[role][0]
            _require(
                type(receipt) is NativeReceipt
                and receipt.role == role
                and type(turn := receipt._turn) is _Turn
                and turn.root_sha256 == root
                and receipt.queue_id_sha256 == turn.user_id_sha256
                and all(
                    type(value) is str and _SHA256.fullmatch(value) is not None
                    for value in (turn.user_id_sha256, turn.assistant_id_sha256)
                )
            )
            receipts[role] = {
                "user_id_sha256": turn.user_id_sha256,
                "assistant_id_sha256": turn.assistant_id_sha256,
            }
        _require(
            len({value for row in receipts.values() for value in row.values()}) == 4
        )
        return {
            "workspace_sha256": _digest(identity.workspace_id),
            "container_sha256": _digest(identity.container_id),
            "root_sha256": root,
            "generation_sha256": _digest(identity.generation),
            "started_at_sha256": _digest(identity.started_at),
            "scope_sha256": studio_send._proof_digest(retained.scope).hex(),
            "history_sha256": sha256(b"".join(retained.revisions)).hexdigest(),
            "history_count": len(retained.revisions),
            "event_id_sha256s": sorted(retained.event_id_sha256s),
            "event_sequence": retained.event_sequence,
            "receipts": receipts,
        }

    def _live(self):
        run, source = self._run, self._source
        return (
            not self._failed
            and run.outcome is None
            and run.retirement is None
            and run.transport is source
            and run.state is self._state is source._state
            and run.owner is self._lease.owner
            and run._identity is self._lease.identity
            and source._selected is self._profile is self._state._selected_session
            and sessions._foreground(source)
            and run.owner._control_withheld()
            and sessions._source_binding(source) is self._lease
            and self._state._chat_ready()
            and self._state._chat is self._chat
            and (self._repeat_release is None or self._repeat_release.current())
        )

    def _stock_binding(self, expected=None, *, quiet=False, before_gesture=False):
        # Check existing ingress state only. This neither mounts the iframe
        # nor reads/spends its browser credentials or certifies its visibility.
        state, source = self._state, self._source
        reviewed = self._run._workspace_only is True
        with state._lock:
            entry, stream, gate, composer = (
                state._stock_entry,
                state._stock_event,
                state._send_gate,
                state._composer_gate,
            )
            if (
                not state._original_spent
                or not state._session_ready
                or entry is None
                or stream is None
                or gate is None
                or gate.unconfirmed
                or state._chat_send_blocked
                or (
                    expected is not None
                    and not (
                        entry is expected[0]
                        and stream is expected[1]
                        and gate is expected[2]
                    )
                )
            ):
                return None
            if quiet and (
                gate.active is not None
                or state._chat_write_active()
                or (composer is None and not reviewed)
                or (composer is not None and composer.choosing is not None)
            ):
                return None
            if reviewed and (
                not source.reviewed_send_ready()
                or state._read_only_chat is not False
                or state._chat_requires_read_grant is not True
                or not state._chat_reads_current()
                or state._session_project != source._selected_project
                or stream.entry is not entry
                or stream.response is not state._response
                or stream.pairing is not state._pairing
                or (composer is not None and composer.uncertain)
                or (quiet and gate.dispatched is not None)
                # The stock model prelude and prompt both need the prior
                # Chat turn cleared by Studio's verified transcript read.
                or (
                    before_gesture
                    and (
                        source._native_turn is not None
                        or source._native_turn_verified is not True
                    )
                )
            ):
                return None
            return entry, stream, gate

    def observe(
        self, role, *, deadline, ready, gesture_started, gesture_finished, cancelled
    ):
        """One counted subscription for the next exact slot, with no replay."""
        completed = False
        try:
            now = monotonic()
            flags = (ready, gesture_started, gesture_finished, cancelled)
            index = len(self._receipts)
            _require(
                not self._busy
                and index < len(self._plan)
                and self._plan[index].role == role
                and type(deadline) in (float, int)
                and math.isfinite(deadline)
                and now < deadline
                and all(type(flag) is Event for flag in flags)
                and len(set(flags)) == len(flags)
                and not self._flags.intersection(flags)
                and not any(flag.is_set() for flag in flags)
                and self._live()
                and not any(
                    cancelled.is_set() for _, cancelled, _ in self._receipts.values()
                )
            )
            self._busy = True
            self._flags.update(flags)
            attempt = self._plan[index]
            stock = (
                self._stock_binding(quiet=True, before_gesture=True)
                if attempt.origin == _ORIGINAL
                else None
            )
            _require(attempt.origin != _ORIGINAL or stock is not None)
            bound = min(
                deadline,
                now
                + (
                    sessions._SEND_OBSERVER_SECONDS
                    if self._run._workspace_only
                    else 2 * sessions._PROBE_SECONDS
                ),
            )

            def live():
                return (
                    not cancelled.is_set()
                    and not any(flag.is_set() for _, flag, _ in self._receipts.values())
                    and self._live()
                    and (stock is None or self._stock_binding(stock) is not None)
                )

            observer = (
                {"observe_reviewed_send": True} if self._run._workspace_only else {}
            )
            with sessions._borrow_paired(
                self._source,
                self._lease,
                self._root,
                deadline=bound,
                use=None,
                live=live,
                **observer,
            ) as (peer, current):
                scope, get, inbox, history = self._reader(peer, attempt)
                selected = scope()
                before, previous_ids = self._baseline(
                    scope, get, inbox, history, selected, index
                )
                try:
                    stream = self._subscribe(
                        peer, current, attempt, previous_ids, stock, *flags
                    )
                finally:
                    ready.clear()  # Readiness is valid only on the active subscription.
            # The first context has proven exact relay retirement. Never
            # reuse the subscription socket for history or for another Send.
            with sessions._borrow_paired(
                self._source,
                self._lease,
                self._root,
                deadline=bound,
                use=None,
                live=live,
                **observer,
            ) as (peer, _):
                scope, get, inbox, history = self._reader(peer, attempt)
                turn, retained = self._settled(
                    scope, get, inbox, history, selected, before, attempt, stream
                )
            _require(live() and monotonic() < bound)
            _require(
                stock is None or self._stock_binding(stock, quiet=True) is not None
            )
            result = NativeReceipt(role, _digest(stream.queue), turn)
            self._retained = retained
            self._receipts[role] = (result, cancelled, bound)
            completed = True
            return result
        except Exception:
            return None  # Never emit transport errors or native content.
        finally:
            if not completed:
                self._failed = True
                self._retained = None
                self._receipts.clear()
            self._busy = False

    def _reader(self, peer, attempt):
        root, identity = self._root, self._lease.identity
        reviewed = self._run._workspace_only is True
        detail = self._profile.detail
        inbox = detail + b"/inbox"
        history = detail + f"/message?limit={_LIMIT}&order=asc".encode("ascii")
        _require(peer.directory == self._profile.directory)
        limits = {
            detail: 8192,
            b"/api/location": 4096,
            b"/api/info": 8192,
            inbox: 32768,
            history: 131072,
            _ACTIVE: 4096,
        }

        def get(path):
            path = path.encode("ascii") if type(path) is str else path
            return peer._get(path, limits[path])

        def scope():
            pid, project_dir, canonical, project, row = conversation._snapshot(
                get, identity.endpoint, peer.directory, detail.decode("ascii"), root
            )
            _require(
                pid == identity.native_pid
                and project == self._source._selected_project
                and "parentID" not in row
                and "archived" not in row["time"]
                and (
                    (not reviewed and attempt.origin != _ORIGINAL)
                    or (
                        row.get("agent") == _STOCK_AGENT
                        and row.get("model")
                        == (_STOCK_DEFAULT_MODEL if reviewed else _STOCK_MODEL)
                        and (not reviewed or "subpath" not in row)
                    )
                )
            )
            return project_dir, canonical, project, row["time"]["created"]

        return scope, get, inbox, history

    def _baseline(self, scope, get, inbox, history, selected, index):
        root = self._root
        reviewed = self._run._workspace_only is True
        initial, previous_ids = _rows(get(history), root, reviewed=reviewed)
        revisions = tuple(sessions._revision(row) for row in initial)
        user_text = [row.get("text") for row in initial if row["type"] == "user"]
        _require(
            user_text.count("SYNTHETIC_" + root) == 1
            and all(attempt.prompt not in user_text for attempt in self._plan[index:])
            and (not reviewed or len(initial) + 3 < _LIMIT)
            and (
                self._retained is None
                or (selected, revisions)
                == (self._retained.scope, self._retained.revisions)
            )
        )
        _require(
            conversation._data(get(_ACTIVE)) == {}
            and conversation._data(get(inbox)) == []
            and scope() == selected
        )
        if self._repeat_release is not None:
            _require(self._repeat_before is None)
            self._repeat_before = _check_released_history(
                self._repeat_release.primary, root, selected, initial, revisions
            )
        return revisions, previous_ids

    def _subscribe(
        self,
        peer,
        current,
        attempt,
        old_ids,
        stock,
        ready,
        gesture_started,
        gesture_finished,
        cancelled,
    ):
        armed = False
        stream = _SendEvents(
            self._root,
            peer.directory,
            attempt,
            old_ids,
            lambda: armed and ready.is_set() and gesture_started.is_set(),
            self._retained
            if self._repeat_release is None
            else self._repeat_release.primary,
        )
        tunnel, deadline = peer._tunnel, peer.deadline
        peer._start_send_events()
        # A long-lived response is the last request on this TCP connection.
        while deadline - monotonic() > _RESERVE:
            peer._require()
            _require(
                ready.is_set() == armed
                and (armed or not gesture_started.is_set())
                and (not gesture_finished.is_set() or gesture_started.is_set())
            )
            frame = tunnel.receive()
            if frame is not None:
                _require(tunnel._queued_data is None)
                stream.feed(frame)
                tunnel.consumed()
            if stream.connected and stream.boundary:
                if not armed:
                    _require(
                        current(deadline)
                        and not gesture_started.is_set()
                        and not gesture_finished.is_set()
                        and not cancelled.is_set()
                        and deadline - monotonic() > _RESERVE
                    )
                    _require(
                        stock is None
                        or self._stock_binding(stock, quiet=True, before_gesture=True)
                        is not None
                    )
                    armed = True
                    ready.set()
                elif stream.succeeded and gesture_finished.is_set():
                    _require(current(deadline))
                    return stream
            peer._step()
        _require(False)

    def _settled(self, scope, get, inbox, history, selected, before, attempt, stream):
        reviewed = self._run._workspace_only is True
        _require(scope() == selected)
        messages, _ = _rows(get(history), self._root, reviewed=reviewed)
        turn = _completed(messages, before, self._root, attempt, reviewed=reviewed)
        _require(
            turn is not None
            and _digest(stream.queue) == turn.user_id_sha256
            and conversation._data(get(_ACTIVE)) == {}
            and conversation._data(get(inbox)) == []
            and scope() == selected
        )
        retained = _Retained(
            selected,
            tuple(sessions._revision(row) for row in messages),
            frozenset(stream._ids),
            stream._last_seq,
        )
        return turn, retained

    def verify_send(self, role, identity, deadline):
        """An explicitly slot-bound provider verifier, not a provider receipt."""
        try:
            receipt, cancelled, bound = self._receipts[role]
            deadline = min(deadline, bound)
            return (
                receipt.queue_id_sha256 == receipt._turn.user_id_sha256
                and not cancelled.is_set()
                and identity is self._lease.identity
                and monotonic() < deadline
                and self._live()
                and self._source._coordinator._scope_current(deadline=deadline) is True
                and self._live()
                and not cancelled.is_set()
                and monotonic() < deadline
            )
        except Exception:
            return False
