"""Fixture-only wire and ordering cases; no native, display or process calls."""

from base64 import urlsafe_b64encode
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
import json
from threading import Event, Lock
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import web_studio_installed as installed
from tools.studio_installed_fixture import native_send_witness as witness


_ROOT = "ses_synthetic"
_DIR = "/synthetic/project"
_CHAT = witness._attempt(
    "primary", "chat", ("Synthetic Chat prompt", "Synthetic Chat reply")
)
_STOCK = witness._attempt(
    "primary_original_open_code",
    "original_open_code",
    ("Synthetic Original prompt", "Synthetic Original reply"),
)
_CHAT_ID = "msg_019abc000000Abcdef12345678"
_STOCK_ID = "msg_019abc000001Abcdef12345678"
_MODEL = {"id": "gpt-studio-browser-fixture", "providerID": "fixture"}
_DEFAULT_MODEL = {**_MODEL, "variant": "default"}


def _cursor(row, direction, *, order="asc"):
    value = f'{{"id":"{row["id"]}","order":"{order}","direction":"{direction}"}}'
    return urlsafe_b64encode(value.encode("ascii")).rstrip(b"=").decode("ascii")


def _stock_page(rows):
    return {
        "data": rows,
        "cursor": {
            "previous": _cursor(rows[0], "previous"),
            "next": _cursor(rows[-1], "next"),
        },
    }


def _event(number, kind, data):
    return {
        "id": f"evt_synthetic_{number}",
        "type": kind,
        "created": 100 + number,
        "location": {"directory": _DIR},
        "durable": {"aggregateID": _ROOT, "seq": number, "version": 1},
        "data": {"sessionID": _ROOT, **data},
    }


def _item(attempt):
    if attempt is _CHAT:
        return {
            "type": "user",
            "delivery": "queue",
            "payload": {"text": attempt.prompt},
        }
    return {
        "type": "user",
        "delivery": "steer",
        "payload": {
            "text": attempt.prompt,
            "files": [],
            "agents": [],
            "metadata": {
                "displayText": attempt.prompt,
                "comments": [],
                "attachments": [],
                "agent": "build",
                "model": {
                    "providerID": "fixture",
                    "modelID": "gpt-studio-browser-fixture",
                },
            },
        },
    }


def _greet(stream, ident="evt_synthetic_connected"):
    stream._event({"id": ident, "type": "server.connected", "data": {}})


def _enqueue(stream, number, ident, item):
    stream._event(
        _event(number, "session.inbox.enqueued", {"inboxID": ident, "item": item})
    )


class EventCases(unittest.TestCase):
    def test_exact_profiles_are_disjoint(self):
        for attempt, ident, other in (
            (_CHAT, _CHAT_ID, _STOCK),
            (_STOCK, _STOCK_ID, _CHAT),
        ):
            with self.subTest(role=attempt.role):
                stream = witness._SendEvents(_ROOT, _DIR, attempt, set(), lambda: True)
                _greet(stream)
                _enqueue(stream, 1, ident, _item(attempt))
                stream._event(_event(2, "session.execution.succeeded", {}))
                self.assertEqual(stream.queue, ident)
                self.assertTrue(stream.succeeded)

                stream = witness._SendEvents(_ROOT, _DIR, attempt, set(), lambda: True)
                _greet(stream)
                wrong = _item(other)
                wrong["payload"]["text"] = attempt.prompt
                with self.assertRaises(ValueError):
                    _enqueue(stream, 1, ident, wrong)

    def test_original_requires_plain_steer_and_exact_fixture_metadata(self):
        for change in (
            lambda item: item.update(delivery="queue"),
            lambda item: item["payload"].pop("agents"),
            lambda item: item["payload"].update(skills=[]),
            lambda item: item["payload"]["metadata"].update(agent="plan"),
            lambda item: item["payload"]["metadata"]["model"].update(variant="high"),
            lambda item: item["payload"]["metadata"].update(comments=[{}]),
        ):
            item = _item(_STOCK)
            change(item)
            with self.subTest(item=item), self.assertRaises(ValueError):
                _STOCK.check_enqueue(_STOCK_ID, item)
        with self.assertRaises(ValueError):
            _STOCK.check_enqueue("msg_not_native_generated", _item(_STOCK))

    def test_event_requires_armed_fresh_root_directory_sequence_and_id(self):
        prior = witness._Retained(
            (), (), frozenset({witness._digest("evt_synthetic_8")}), 10
        )
        for change in (
            "before-arm",
            "native-id-reuse",
            "wrong-root",
            "wrong-location",
            "old-event",
            "old-seq",
        ):
            with self.subTest(change=change):
                stream = witness._SendEvents(
                    _ROOT,
                    _DIR,
                    _STOCK,
                    {_CHAT_ID},
                    lambda: change != "before-arm",
                    prior,
                )
                _greet(stream)
                event = _event(
                    11,
                    "session.inbox.enqueued",
                    {"inboxID": _STOCK_ID, "item": _item(_STOCK)},
                )
                if change == "native-id-reuse":
                    stream._old_ids.add(_STOCK_ID)
                elif change == "wrong-root":
                    event["data"]["sessionID"] = "ses_other"
                elif change == "wrong-location":
                    event["location"] = {"directory": "/synthetic/other"}
                elif change == "old-event":
                    event["id"] = "evt_synthetic_8"
                elif change == "old-seq":
                    event["durable"]["seq"] = 10
                with self.assertRaises(ValueError):
                    stream._event(event)

    def test_retained_original_turn_requires_the_stock_user_metadata(self):
        rows = [
            {
                "id": _STOCK_ID,
                "type": "user",
                "text": _STOCK.prompt,
                "metadata": _item(_STOCK)["payload"]["metadata"],
                "time": {"created": 1},
            },
            {
                "id": "msg_answer",
                "type": "assistant",
                "time": {"created": 2, "completed": 3},
                "model": _MODEL,
                "content": [{"type": "text", "text": _STOCK.reply}],
            },
            {
                "id": "msg_idle",
                "type": "idle",
                "time": {"created": 4},
                "outcome": "succeeded",
            },
        ]
        turn = witness._completed(rows, (), _ROOT, _STOCK)
        self.assertEqual(turn.user_id_sha256, witness._digest(_STOCK_ID))
        rows[0].pop("metadata")
        with self.assertRaises(ValueError):
            witness._completed(rows, (), _ROOT, _STOCK)

        rows[0]["metadata"] = _item(_STOCK)["payload"]["metadata"]
        rows[1].update(model=_DEFAULT_MODEL, finish="stop")
        self.assertEqual(
            witness._completed(rows, (), _ROOT, _STOCK, reviewed=True), turn
        )
        for changed in (
            {"model": _MODEL},
            {"model": {**_MODEL, "variant": "high"}},
            {"finish": "length"},
            {"error": None},
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                result = [rows[0], rows[1] | changed, rows[2]]
                witness._completed(result, (), _ROOT, _STOCK, reviewed=True)


def _serial():
    # Deliberately test the sequence below the exact installed-owner constructor.
    # No substitute owner can pass that constructor in the live fixture.
    serial = object.__new__(witness.PreparedSendWitness)
    serial._root, serial._plan = _ROOT, (_CHAT, _STOCK)
    serial._source, serial._lease = object(), object()
    serial._run = SimpleNamespace(_workspace_only=False)
    serial._receipts, serial._flags = {}, set()
    serial._retained = serial._repeat_release = None
    serial._failed = serial._busy = serial._repeat_claimed = False
    return serial


def _flags():
    return {
        name: Event()
        for name in ("ready", "gesture_started", "gesture_finished", "cancelled")
    }


class ReviewedWitnessCases(unittest.TestCase):
    def setUp(self):
        self.serial = _serial()
        self.serial._run = SimpleNamespace(_workspace_only=True)

    def test_requires_the_pinned_short_page_anchors_for_reviewed_history(self):
        rows = [{"id": f"msg_seed_{i}", "type": "user"} for i in range(witness._LIMIT)]
        short = rows[:2]
        page = _stock_page(short)
        self.assertEqual(
            witness._rows(page, _ROOT, reviewed=True),
            (short, {row["id"] for row in short}),
        )
        legacy = {"data": short, "cursor": {"next": None, "previous": None}}
        self.assertEqual(witness._rows(legacy, _ROOT)[0], short)
        with self.assertRaises(ValueError):
            witness._rows(page, _ROOT)
        for invalid in (
            legacy,
            _stock_page(rows),
            _stock_page([short[0], short[0]]),
            _stock_page([short[0], short[1] | {"sessionID": "ses_other"}]),
            _stock_page([short[0], short[1] | {"type": "location-switched"}]),
            {**page, "cursor": {"previous": None, "next": page["cursor"]["next"]}},
            {**page, "cursor": page["cursor"] | {"next": _cursor(short[0], "next")}},
            {
                **page,
                "cursor": page["cursor"]
                | {"previous": _cursor(short[0], "previous", order="desc")},
            },
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                witness._rows(invalid, _ROOT, reviewed=True)

    def test_reviewed_baseline_refuses_to_arm_if_new_turn_would_saturate_page(self):
        rows = [
            {"id": "msg_seed", "type": "user", "text": "SYNTHETIC_" + _ROOT},
            *(
                {"id": f"msg_idle_{i}", "type": "idle"}
                for i in range(witness._LIMIT - 4)
            ),
        ]

        def get(path):
            if path == b"/history":
                return _stock_page(rows)
            return {"data": [] if path == b"/inbox" else {}}

        selected = (_DIR,)
        args = (lambda: selected, get, b"/inbox", b"/history", selected, 0)
        with self.assertRaises(ValueError):
            self.serial._baseline(*args)
        rows.pop()  # The expected three-row turn leaves a short page.
        self.assertEqual(len(self.serial._baseline(*args)[0]), witness._LIMIT - 4)

    def test_reviewed_root_model_is_exact_and_legacy_original_has_no_variant(self):
        detail = b"/api/session/" + _ROOT.encode("ascii")
        origin = "http://127.0.0.1:49152"
        project = "synthetic-project"
        self.serial._lease = SimpleNamespace(
            identity=SimpleNamespace(endpoint=origin, native_pid=33)
        )
        self.serial._source = SimpleNamespace(_selected_project=project)
        self.serial._profile = SimpleNamespace(directory=_DIR, detail=detail)
        row = {
            "id": _ROOT,
            "location": {"directory": _DIR},
            "projectID": project,
            "time": {"created": 1, "updated": 2},
            "agent": "build",
            "model": _DEFAULT_MODEL,
        }
        replies = {
            b"/api/info": {"version": "2.4.1", "urls": [origin], "pid": 33},
            b"/api/location": {
                "directory": _DIR,
                "project": {"id": project, "directory": _DIR, "canonical": _DIR},
            },
            detail: {"data": row},
        }
        peer = SimpleNamespace(directory=_DIR, _get=lambda path, _: replies[path])
        for attempt in (_CHAT, _STOCK):
            scope, _, _, _ = self.serial._reader(peer, attempt)
            self.assertEqual(scope(), (_DIR, _DIR, project, 1))
            for changed in (
                {"model": _MODEL},
                {"model": _DEFAULT_MODEL | {"variant": "high"}},
                {"model": _DEFAULT_MODEL | {"name": "unexpected"}},
                {"agent": "plan"},
                {"subpath": None},
            ):
                replies[detail] = {"data": row | changed}
                with self.subTest(changed=changed), self.assertRaises(ValueError):
                    scope()
            replies[detail] = {"data": row}
        self.serial._run._workspace_only = False
        scope, _, _, _ = self.serial._reader(peer, _STOCK)
        with self.assertRaises(ValueError):
            scope()
        row["model"] = _MODEL
        self.assertEqual(scope(), (_DIR, _DIR, project, 1))

    def test_existing_stock_binding_is_writable_and_exact_without_composer_gate(self):
        entry, response, pairing = object(), object(), object()
        stream = SimpleNamespace(entry=entry, response=response, pairing=pairing)
        gate = SimpleNamespace(active=None, dispatched=None, unconfirmed=False)
        source = self.serial._source = SimpleNamespace(
            reviewed_send_ready=lambda: True,
            _selected_project="synthetic-project",
            _native_turn=None,
            _native_turn_verified=True,
        )
        state = self.serial._state = SimpleNamespace(
            _lock=Lock(),
            _stock_entry=entry,
            _stock_event=stream,
            _send_gate=gate,
            _composer_gate=None,
            _original_spent=True,
            _session_ready=True,
            _response=response,
            _pairing=pairing,
            _chat_send_blocked=False,
            _chat_write_active=lambda: False,
            _read_only_chat=False,
            _chat_requires_read_grant=True,
            _chat_reads_current=lambda: True,
            _session_project=source._selected_project,
        )
        bind = self.serial._stock_binding
        pinned = (entry, stream, gate)
        self.assertEqual(bind(quiet=True, before_gesture=True), pinned)
        for target, name, changed in (
            (source, "reviewed_send_ready", lambda: False),
            (state, "_session_ready", False),
            (state, "_read_only_chat", True),
            (state, "_chat_requires_read_grant", False),
            (state, "_chat_reads_current", lambda: False),
            (state, "_chat_send_blocked", True),
            (state, "_chat_write_active", lambda: True),
            (state, "_session_project", "other"),
            (state, "_stock_event", SimpleNamespace(**vars(stream))),
            (stream, "entry", object()),
            (stream, "response", object()),
            (stream, "pairing", object()),
            (gate, "active", object()),
            (gate, "dispatched", object()),
            (gate, "unconfirmed", True),
        ):
            with self.subTest(name=name), patch.object(target, name, changed):
                self.assertIsNone(bind(pinned, quiet=True, before_gesture=True))
        for turn, verified in ((object(), True), (None, False)):
            source._native_turn, source._native_turn_verified = turn, verified
            self.assertIsNone(bind(pinned, quiet=True, before_gesture=True))
            self.assertEqual(bind(pinned, quiet=True), pinned)  # After this Send.
        self.serial._run._workspace_only = False
        self.assertIsNone(bind(pinned, quiet=True))  # Keep the legacy gate rule.

        self.serial._run._workspace_only = True
        state._composer_gate = SimpleNamespace(choosing=object(), uncertain=False)
        self.assertIsNone(bind(pinned, quiet=True))
        self.assertEqual(bind(pinned), pinned)  # The native prelude can run in flight.
        state._composer_gate.uncertain = True
        self.assertIsNone(bind(pinned))


class SerialCases(unittest.TestCase):
    def setUp(self):
        self.serial = _serial()
        self.log = []
        self.fail_retirement = None
        self.stock = object()
        self.kept = witness._Retained((_DIR,), (b"retained",), frozenset(), 2)

    @contextmanager
    def borrow(
        self, source, lease, root, *, deadline, use, live, observe_reviewed_send=False
    ):
        self.assertIs(source, self.serial._source)
        self.assertIs(lease, self.serial._lease)
        self.assertEqual(root, _ROOT)
        self.assertIsNone(use)
        self.assertIs(observe_reviewed_send, self.serial._run._workspace_only)
        self.assertTrue(live())
        index = 1 + self.log.count("borrow")
        self.log.append("borrow")
        try:
            yield object(), lambda _deadline: True
        finally:
            self.log.append("reap")
            if self.fail_retirement == index:
                raise ValueError("synthetic retirement refusal")

    def observe(self, attempt, flags=None):
        if flags is None:
            flags = _flags()

        def baseline(*_args):
            self.log.append("baseline")
            if attempt is _STOCK:
                self.assertIs(self.serial._retained, self.kept)
                self.assertEqual(
                    self.log[:5], ["borrow", "baseline", "enqueue", "reap", "borrow"]
                )
            return (b"seed",), set()

        def subscribe(_peer, _current, selected, _ids, _stock, ready, *_events):
            self.assertIs(selected, attempt)
            self.log.append("enqueue")
            ready.set()  # Synthetic coordination only.
            return SimpleNamespace(queue=_CHAT_ID if attempt is _CHAT else _STOCK_ID)

        def settled(*_args):
            self.assertEqual(self.log[-3:], ["enqueue", "reap", "borrow"])
            self.assertFalse(flags["ready"].is_set())
            self.log.append("settled")
            return object(), self.kept

        with (
            patch.object(witness.sessions, "_borrow_paired", self.borrow),
            patch.object(
                self.serial, "_live", side_effect=lambda: not self.serial._failed
            ),
            patch.object(self.serial, "_stock_binding", return_value=self.stock),
            patch.object(
                self.serial, "_reader", return_value=(lambda: (_DIR,), None, None, None)
            ),
            patch.object(self.serial, "_baseline", baseline),
            patch.object(self.serial, "_subscribe", subscribe),
            patch.object(self.serial, "_settled", settled),
        ):
            return self.serial.observe(attempt.role, deadline=monotonic() + 10, **flags)

    def test_two_independent_reaped_relays_per_attempt(self):
        self.assertEqual(self.observe(_CHAT).role, _CHAT.role)
        self.assertEqual(self.observe(_STOCK).role, _STOCK.role)
        self.assertEqual(
            self.log,
            ["borrow", "baseline", "enqueue", "reap", "borrow", "settled", "reap"] * 2,
        )

    def test_workspace_only_uses_the_reviewed_observer_for_both_relays(self):
        self.serial._run._workspace_only = True
        self.assertEqual(self.observe(_CHAT).role, _CHAT.role)
        self.assertEqual(self.log.count("borrow"), 2)

    def test_retirement_uncertainty_ends_both_without_retry(self):
        for end in (1, 2):
            with self.subTest(relay=end):
                self.serial, self.log, self.fail_retirement = _serial(), [], end
                self.assertIsNone(self.observe(_CHAT))
                after_failure = self.log[:]
                self.assertIsNone(self.observe(_STOCK))
                self.assertIsNone(self.observe(_CHAT))
                self.assertEqual(self.log, after_failure)
                self.assertEqual(self.serial._receipts, {})

    def test_out_of_order_or_reused_flags_cannot_be_repaired(self):
        self.assertIsNone(self.observe(_STOCK))
        self.assertIsNone(self.observe(_CHAT))
        self.assertEqual(self.log, [])
        self.serial = _serial()
        flags = _flags()
        self.assertIsNotNone(self.observe(_CHAT, flags))
        self.assertIsNone(self.observe(_STOCK, flags))
        self.assertIsNone(self.observe(_STOCK))
        self.assertEqual(self.log.count("borrow"), 2)

    def test_fresh_baseline_rejects_modified_prior_history(self):
        self.serial._run = SimpleNamespace(_workspace_only=False)
        seed = {"id": "msg_seed", "type": "user", "text": "SYNTHETIC_" + _ROOT}
        prior = {"id": _CHAT_ID, "type": "user", "text": _CHAT.prompt}
        selected = (_DIR,)
        self.serial._retained = witness._Retained(
            selected,
            tuple(witness.sessions._revision(row) for row in (seed, prior)),
            frozenset(),
            2,
        )
        for changed in (prior, {**prior, "text": "Synthetic changed"}):
            rows = [deepcopy(seed), deepcopy(changed)]

            def get(path):
                if path == b"/history":
                    return {"data": rows, "cursor": {"next": None, "previous": None}}
                return {"data": [] if path == b"/inbox" else {}}

            args = (lambda: selected, get, b"/inbox", b"/history", selected, 1)
            if changed == prior:
                self.assertEqual(
                    self.serial._baseline(*args)[0], self.serial._retained.revisions
                )
            else:
                with self.assertRaises(ValueError):
                    self.serial._baseline(*args)

    def test_brave_repeat_consumes_only_a_verified_closed_primary_on_new_owner(self):
        primary = self.serial
        self.assertIsNotNone(self.observe(_CHAT))
        self.assertIsNotNone(self.observe(_STOCK))
        prior = dict(
            workspace_id="synthetic",
            container_id="container",
            generation="old",
            started_at="old",
        )
        primary._lease = SimpleNamespace(identity=SimpleNamespace(**prior))
        primary._run = SimpleNamespace(
            owner=object(),
            outcome=witness.Outcome.CLOSED,
            cleanup_verified=False,
            _workspace_only=False,
        )
        repeat = _serial()
        repeat._plan = (
            witness._attempt(
                "repeat", "chat", ("Synthetic Repeat prompt", "Synthetic Repeat reply")
            ),
        )
        repeat._run = SimpleNamespace(owner=object(), _workspace_only=False)
        repeat._lease = SimpleNamespace(identity=SimpleNamespace(**prior))
        with self.assertRaises(ValueError):
            repeat._repeat_baseline(primary)
        primary._run.cleanup_verified = True
        with self.assertRaises(ValueError):  # Same original start identity.
            repeat._repeat_baseline(primary)
        repeat._lease.identity.generation = "new"
        repeat._lease.identity.started_at = "new"
        with self.assertRaises(ValueError):
            repeat._repeat_baseline(primary, primary_result=True)
        self.assertIs(repeat._repeat_baseline(primary), self.kept)
        with self.assertRaises(ValueError):
            repeat._repeat_baseline(primary)


class WorkspaceRepeatCases(unittest.TestCase):
    def setUp(self):
        registered = SimpleNamespace(path="/fixture", address="/unused")
        self.scope = installed.retained._RetainedStudio(registered)
        registered._retained_studio = self.scope
        self.scope._held = (registered.path, SimpleNamespace(closed=False))
        old_fields = dict(
            workspace_id="synthetic",
            container_id="container",
            generation="old",
            started_at="old",
        )
        self.identity = SimpleNamespace(**old_fields)
        ready = SimpleNamespace(identity=self.identity)
        lifetime = SimpleNamespace(_identity=self.identity, _ticket=None)
        self.custody = custody = object.__new__(witness.Custody)
        custody._ready = ready
        custody._run = lifetime
        custody._child, custody._scope = object(), object()
        producer = SimpleNamespace(
            _owner=registered,
            _run=lifetime,
            _ready=ready,
            _custody=custody,
            _child=custody._child,
            _plan=custody._scope,
        )
        owner = witness.HeldResidentOwner(ready, lifetime, custody, producer)
        producer._prepared_owner = owner
        self.launch = launch = witness._ForegroundLaunch(
            owner,
            self.identity,
            frozenset(),
            settings=True,
            send_only_chat=True,
            workspace_only=True,
        )
        self.scope._resident_owner = owner
        self.scope._resident_producer = producer
        self.scope._resident_launch = launch
        launch.transport = object.__new__(witness.OriginalPairTransport)
        launch.transport._selected = profile = SimpleNamespace(session=_ROOT)
        launch.state = SimpleNamespace(
            _selected_session=profile, _chat_ready=lambda: True, _chat=object()
        )
        lease = witness._ResidentLease(launch.transport, owner, self.identity)
        with (
            patch.object(witness.sessions, "_source_binding", return_value=lease),
            patch.object(witness.PreparedSendWitness, "_live", return_value=True),
            patch.object(self.scope, "_require_held") as held,
        ):
            self.primary = witness.PreparedSendWitness(
                launch,
                _ROOT,
                chat=(_CHAT.prompt, _CHAT.reply),
                original=(_STOCK.prompt, _STOCK.reply),
            )
            held.assert_called_once_with()  # Capture through the real original launch check.
        self.assertIs(self.primary._primary_scope, self.scope)
        self.primary._receipts = {
            attempt.role: (object(), Event(), 1) for attempt in (_CHAT, _STOCK)
        }
        self.kept = self.primary._retained = witness._Retained(
            (_DIR,), (b"retained",), frozenset(), 3
        )
        self.repeat = _serial()
        self.repeat._plan = (
            witness._attempt(
                "repeat", "chat", ("Synthetic Repeat prompt", "Synthetic Repeat reply")
            ),
        )
        self.repeat._run = SimpleNamespace(owner=object(), _workspace_only=True)
        self.repeat._lease = SimpleNamespace(
            identity=SimpleNamespace(
                **(old_fields | {"generation": "new", "started_at": "new"})
            )
        )
        self.pending = installed._PendingTerminal(object(), object())
        self.launch._terminal_broker = SimpleNamespace(prepared=object())
        self.launch.browser = object()
        self._closed(self.pending)

    def _closed(self, pending):
        launch, scope, custody = self.launch, self.scope, self.custody
        launch.outcome = witness.Outcome.CLOSED
        launch._retirement = (
            installed.DrainReview.VERIFIED
            if pending is None
            else installed.DrainReview.UNCONFIRMED
        )
        launch._terminal_closure = (
            None
            if pending is None
            else (launch.browser, launch.terminal_prepared, pending)
        )
        checked = launch._history = custody._checked = installed.CheckedHistory(
            self.identity, b"[[],[]]", pending
        )
        self.history = custody._workspace_receipt = installed.WorkspaceHistoryReceipt(
            checked, "a" * 64
        )
        custody._result = installed.native.Result.RECEIPT_RECORDED
        custody._exit_code = 0
        launch.owner.run._ticket = object()
        self.stop = installed.passive._Pass(
            launch, launch.owner.run._ticket, self.history
        )
        self.stop.attempted = True
        self.stop.terminal_stopped = pending
        setattr(custody, installed.passive._CLAIM, self.stop)
        release = scope._release = installed.retained.Release(
            installed.DrainReview.VERIFIED, "released"
        )
        scope.owner._retained_studio = None
        scope._held[1].closed = True
        self.result = installed.Result(
            installed.Step.WORKSPACE_COMPLETE,
            launch.outcome,
            launch,
            self.history,
            release,
        )

    def test_exact_terminal_only_release_admits_one_repeat_on_later_generation(self):
        self.assertFalse(self.launch.cleanup_verified)
        for field in ("generation", "started_at"):
            with (
                self.subTest(field=field),
                patch.object(
                    self.repeat._lease.identity, field, getattr(self.identity, field)
                ),
                self.assertRaises(ValueError),
            ):
                self.repeat._repeat_baseline(self.primary, primary_result=self.result)
        self.assertIs(
            self.repeat._repeat_baseline(self.primary, primary_result=self.result),
            self.kept,
        )
        with self.assertRaises(ValueError):
            self.repeat._repeat_baseline(self.primary, primary_result=self.result)

    def test_workspace_repeat_refuses_unbound_or_failed_installed_results(self):
        for result in (
            None,
            True,
            self.result.release,
            SimpleNamespace(step=self.result.step, release=self.result.release),
            replace(self.result, launch=object()),
            replace(self.result, step=installed.Step.PINS_RELEASE_UNVERIFIED),
            replace(self.result, browser=witness.Outcome.EXPIRED),
            replace(self.result, interrupted=True),
            replace(self.result, retained=True),
            replace(
                self.result,
                archive_receiver_retirement=installed.ArchiveReceiverRetirement.UNCONFIRMED,
            ),
            replace(self.result, history=replace(self.history)),
            replace(self.result, release=replace(self.result.release)),
        ):
            with self.subTest(result=type(result)), self.assertRaises(ValueError):
                self.repeat._repeat_baseline(self.primary, primary_result=result)
        self.assertFalse(self.primary._repeat_claimed)

    def test_release_requires_retained_scope_exact_custody_and_resolved_stop(self):
        different = installed.retained._RetainedStudio(self.scope.owner)
        for target, name, invalid in (
            (self.primary, "_primary_scope", different),
            (self.scope, "_resident_launch", object()),
            (self.scope.owner, "_retained_studio", self.scope),
            (installed.retained, "_active", self.scope),
            (self.scope._held[1], "closed", False),
            (self.scope, "_release", replace(self.result.release)),
            (self.custody, "_workspace_receipt", replace(self.history)),
            (self.custody, "_checked", replace(self.history.source)),
            (self.custody, "_result", installed.native.Result.RETAIN_ORIGINAL),
            (self.custody, "_exit_code", 1),
            (self.custody, installed.passive._CLAIM, None),
            (self.stop, "terminal_stopped", None),
            (self.stop, "terminal_stopped", replace(self.pending)),
            (self.stop, "ticket", object()),
            (self.stop, "child", object()),
            (self.launch, "_terminal_closure", None),
            (self.repeat._run, "_workspace_only", False),
        ):
            with (
                self.subTest(name=name),
                patch.object(target, name, invalid),
                self.assertRaises(ValueError),
            ):
                self.repeat._repeat_baseline(self.primary, primary_result=self.result)
        self.assertFalse(self.primary._repeat_claimed)

    def test_full_browser_cleanup_still_requires_the_workspace_release(self):
        self._closed(None)
        self.assertTrue(self.launch.cleanup_verified)
        with self.assertRaises(ValueError):
            self.repeat._repeat_baseline(self.primary)
        self.assertIs(
            self.repeat._repeat_baseline(self.primary, primary_result=self.result),
            self.kept,
        )

    def test_digest_projection_is_bounded_and_cannot_authorize_repeat(self):
        project = "/synthetic/private-project-path"
        row_text = "Synthetic private history content"
        original_event_ids = frozenset(f"evt_synthetic_private_{n}" for n in range(6))
        retained = self.primary._retained = witness._Retained(
            (project, project, "synthetic-project-id", 1),
            (witness.sessions._revision({"text": row_text}),),
            frozenset(map(witness._digest, original_event_ids)),
            4,
        )
        for attempt in (_CHAT, _STOCK):
            user = witness._digest(attempt.role + " user")
            turn = witness._Turn(
                witness._digest(_ROOT),
                user,
                witness._digest(attempt.role + " assistant"),
                witness._digest(attempt.prompt),
                witness._digest(attempt.reply),
            )
            self.primary._receipts[attempt.role] = (
                witness.NativeReceipt(attempt.role, user, turn),
                Event(),
                1,
            )
        export = self.primary.workspace_release_projection
        projection = export(self.result)
        wire = json.dumps(projection, separators=(",", ":"), ensure_ascii=True)
        self.assertLess(len(wire), 2048)
        for raw in (project, row_text, _ROOT, *original_event_ids):
            self.assertNotIn(raw, wire)
        self.assertEqual(projection["workspace_sha256"], witness._digest("synthetic"))
        self.assertEqual(projection["container_sha256"], witness._digest("container"))
        self.assertEqual(projection["root_sha256"], witness._digest(_ROOT))
        self.assertEqual(projection["generation_sha256"], witness._digest("old"))
        self.assertEqual(projection["started_at_sha256"], witness._digest("old"))
        self.assertEqual(projection["history_count"], 1)
        self.assertEqual(projection["event_sequence"], 4)
        self.assertEqual(len(projection["event_id_sha256s"]), 6)
        self.assertEqual(
            projection["event_id_sha256s"],
            sorted(map(witness._digest, original_event_ids)),
        )
        self.assertEqual(set(projection["receipts"]), {_CHAT.role, _STOCK.role})
        for revision in (
            replace(retained, scope=("other evidence",)),
            replace(retained, revisions=(b"a" * 32,)),
        ):
            with patch.object(self.primary, "_retained", revision):
                self.assertNotEqual(projection, export(self.result))

        with self.assertRaises(ValueError):
            self.repeat._repeat_baseline(self.primary, primary_result=projection)
        with (
            patch.object(self.custody, "_workspace_receipt", None),
            self.assertRaises(ValueError),
        ):
            export(self.result)
        self.primary._receipts[_STOCK.role][1].set()
        with self.assertRaises(ValueError):
            export(self.result)
