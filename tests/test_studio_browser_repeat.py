"""Brave repeat composition tests; no live browser, owner or input."""

from contextlib import contextmanager
from hashlib import sha256
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import browser_case, browser_repeat as repeat
from tools.studio_installed_fixture import operator_coordination as operator
from tools.studio_installed_fixture import (
    repeat_owner_history,
    workspace_release_coordination as release,
)


def _sha(value):
    return sha256(value.encode("ascii")).hexdigest()


class RepeatComposition(unittest.TestCase):
    def test_one_chat_send_after_release_and_four_draft_samples_then_two_view_reads(
        self,
    ):
        plan = operator.RepeatPlan(
            "a" * 64, "b" * 64, tuple((i, i + 5) for i in range(12))
        )
        events = []
        case, tab, desktop, channel, drafts = Mock(), Mock(), Mock(), Mock(), Mock()
        owner, browser, broker = object(), object(), object()
        invitation = SimpleNamespace(native_origin="synthetic-origin")
        channel.repeat_plan = plan
        channel.prepare.side_effect = lambda step, **_: events.append(("prepare", step))
        clicks = Mock()
        clicks.click.side_effect = lambda role, point, **_: (
            events.append(("click", role, point))
            or SimpleNamespace(target=SimpleNamespace(window=33))
        )
        clicks.send.side_effect = lambda *args, **_: (
            events.append(("send", *args))
            or SimpleNamespace(owner_tab_sha256=_sha("fresh tab"))
        )
        case._primary_chat_tab = _sha("primary tab")
        case.deliver_repeat.side_effect = lambda: events.append(("release",))
        case._turn_plan.return_value = (
            5,
            "Synthetic repeat prompt.",
            "Synthetic repeat reply.",
        )
        drafts.observe.side_effect = lambda view, **_: events.append(("draft", view))
        drafts.complete.return_value = True
        drafts.require_chat_prompt.side_effect = lambda prompt: events.append(
            ("prompt", prompt)
        )
        case.observe_chat_turn.side_effect = lambda *_, **opts: (
            events.append(("render", "chat", opts["slot"])) or True
        )
        case.observe_original_pair.side_effect = lambda *_, **opts: (
            events.append(("render", "original", opts["slot"], opts["operator_step"]))
            or True
        )

        @contextmanager
        def bound(bound_browser, bound_tab, **options):
            self.assertIs(bound_browser, browser)
            self.assertIs(bound_tab, tab)
            self.assertEqual(options["window"], 33)
            self.assertEqual(options["owner_tab_sha256"], _sha("fresh tab"))
            yield "fixture projection"

        desktop.bind.side_effect = bound
        with (
            patch.object(
                repeat.foreground_clicks, "ForegroundClicks", return_value=clicks
            ),
            patch.object(
                repeat.draft_witness, "DraftContinuity", return_value=drafts
            ) as witness,
        ):
            repeat._drive_repeat_tab(
                case,
                owner,
                browser,
                tab,
                desktop,
                broker,
                channel,
                invitation,
                monotonic() + 5,
            )
        self.assertEqual(witness.call_args.kwargs["chat"], operator.REPEAT_CHAT_DRAFT)
        self.assertEqual(
            witness.call_args.kwargs["original"], operator.REPEAT_ORIGINAL_DRAFT
        )
        case.deliver_repeat.assert_called_once()
        self.assertEqual(
            events[:3],
            [
                ("prepare", "show-panels"),
                ("click", "show-panels", plan.point("show-panels")),
                ("release",),
            ],
        )
        samples = [event[1] for event in events if event[0] == "draft"]
        self.assertEqual(samples, ["chat", "original", "chat", "original"])
        clicks.send.assert_called_once()
        self.assertEqual(
            clicks.send.call_args.args, (case, "repeat", plan.point("repeat-send"))
        )
        send_index = next(
            index for index, event in enumerate(events) if event[0] == "send"
        )
        self.assertEqual(events[send_index - 1], ("prompt", "Synthetic repeat prompt."))
        self.assertEqual(
            [event for event in events if event[0] == "render"],
            [
                ("render", "chat", "repeat"),
                ("render", "original", "repeat", "crop-repeat"),
            ],
        )

    def test_rejects_any_unjoined_repeat_owner_prior_stop_or_history(self):
        roles = tuple(contract._SEND_ROLES["brave"])
        rows = {
            role: {
                "native": {
                    key: _sha(role + key) for key in contract._NATIVE_TURN_FIELDS
                }
            }
            for role in roles
        }
        observed = [row["native"] for row in rows.values()]
        old = browser_case.PrimaryObservation(object(), 0, dict(list(rows.items())[:2]))
        admitted = release.RepeatAdmission(_sha("old"), _sha("new"), _sha("stop"))
        record = {
            "repeat_before_send_turns_sha256": contract.workspace_only_turns_digest(
                observed[:2]
            ),
            "repeat_stopped_turns_sha256": contract.workspace_only_turns_digest(
                observed
            ),
            "repeat_scope_sha256": _sha("scope"),
            "repeat_reaped_owner_sha256": admitted.repeat_owner_sha256,
            "repeat_verified_prior_stop_receipt_sha256": admitted.primary_stop_receipt_sha256,
        }
        case = SimpleNamespace(
            repeat_admission=admitted,
            send_attempts=lambda: rows,
            _plans={"repeat": SimpleNamespace(repeat_proof=record)},
        )
        held = SimpleNamespace(exit_code=0)
        joined = repeat._join_repeat(contract, case, old, held)
        self.assertEqual(joined.send, rows["repeat"])
        self.assertEqual(joined.owner.keys(), contract._REPEAT_OWNER_FIELDS)
        self.assertEqual(joined.history.keys(), contract._REPEAT_HISTORY)
        for key in set(record) - {"repeat_scope_sha256"}:
            with self.subTest(key=key):
                case._plans["repeat"].repeat_proof = record | {key: _sha("unjoined")}
                with self.assertRaises(browser_case.BrowserCaseRefused):
                    repeat._join_repeat(contract, case, old, held)

    def test_stopped_proof_refuses_changed_logical_history_on_same_catalog(self):
        native, history = repeat_owner_history.native, repeat_owner_history.history
        witness = Mock()
        witness._root = "ses_fixture"
        turns = tuple(
            native._Turn(*(_sha(f"{index}-{item}") for item in range(5)))
            for index in range(3)
        )
        witness._repeat_before = turns[:2]
        epoch = _sha("generation"), _sha("started")
        identity = SimpleNamespace(generation="generation", started_at="started")
        witness._lease.identity = identity
        witness._repeat_release = SimpleNamespace(
            primary_packet_sha256=_sha("actual release"), epoch=epoch
        )
        proof = object.__new__(repeat_owner_history.RepeatOwnerHistory)
        proof.witness, proof.store, proof._live_digest = (
            witness,
            Mock(),
            b"live history",
        )
        proof.store.identity, proof.store.scope = identity, _sha("held scope")
        proof.store.sample.return_value = (None, None, "catalog")

        @contextmanager
        def lock():
            yield

        proof.store.stopped_lock.side_effect = lock
        result = SimpleNamespace(
            history=SimpleNamespace(
                source=SimpleNamespace(identity=identity, _payload=b"fixture")
            )
        )
        with (
            patch.object(
                history, "_checked_payload", return_value="checked native export"
            ),
            patch.object(history, "_matching_catalog") as match,
            patch.object(proof, "_stopped_turns", return_value=turns),
            patch.object(proof, "_logical_history", return_value=b"changed history"),
            self.assertRaises(ValueError),
        ):
            proof.finalized(result, object(), deadline=monotonic() + 5)
        match.assert_called_once_with("checked native export", "catalog")
