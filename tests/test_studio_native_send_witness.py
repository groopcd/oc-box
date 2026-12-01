"""Fixture-only wire and ordering cases; no native, display or process calls."""

from contextlib import contextmanager
from copy import deepcopy
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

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
        prior = witness._Retained((), (), frozenset({"evt_synthetic_8"}), 10)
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
                "model": {"providerID": "fixture", "id": "gpt-studio-browser-fixture"},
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


def _serial():
    # Deliberately test the sequence below the exact installed-owner constructor.
    # No substitute owner can pass that constructor in the live fixture.
    serial = object.__new__(witness.PreparedSendWitness)
    serial._root, serial._plan = _ROOT, (_CHAT, _STOCK)
    serial._source, serial._lease = object(), object()
    serial._run = SimpleNamespace(_workspace_only=False)
    serial._receipts, serial._flags = {}, set()
    serial._retained = None
    serial._failed = serial._busy = serial._repeat_claimed = False
    return serial


def _flags():
    return {
        name: Event()
        for name in ("ready", "gesture_started", "gesture_finished", "cancelled")
    }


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
            owner=object(), outcome=witness.Outcome.CLOSED, cleanup_verified=False
        )
        repeat = _serial()
        repeat._plan = (
            witness._attempt(
                "repeat", "chat", ("Synthetic Repeat prompt", "Synthetic Repeat reply")
            ),
        )
        repeat._run = SimpleNamespace(owner=object())
        repeat._lease = SimpleNamespace(identity=SimpleNamespace(**prior))
        with self.assertRaises(ValueError):
            repeat._repeat_baseline(primary)
        primary._run.cleanup_verified = True
        with self.assertRaises(ValueError):  # Same original start identity.
            repeat._repeat_baseline(primary)
        repeat._lease.identity.generation = "new"
        repeat._lease.identity.started_at = "new"
        self.assertIs(repeat._repeat_baseline(primary), self.kept)
        with self.assertRaises(ValueError):
            repeat._repeat_baseline(primary)
