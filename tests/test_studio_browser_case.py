"""Offline composition and failure checks for the ordered stock-browser primary."""

from contextlib import contextmanager
import json
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools import exercise_studio_installed_podman as exercise
from tools import check_studio_manager_browser_acceptance as oracle
from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import (
    browser_case,
    operator_coordination as operator,
)


class BrowserPrimaryTests(unittest.TestCase):
    def test_unhanded_foreground_custody_is_not_an_absent_child(self):
        owner = Mock(process=None, master=7, _spawn_uncertain=True)
        with self.assertRaises(browser_case.BrowserCustodyUnverified) as refusal:
            browser_case._reap_refused(Mock(), owner, None, monotonic() + 5)
        owner.refuse.assert_called_once()
        self.assertIn(owner, refusal.exception.pending)

    def test_refusal_cleanup_attempts_each_operation_and_retains_on_interrupt(self):
        for stage in ("invitation", "operator", "broker", "reap", "original"):
            with self.subTest(stage=stage):
                events = Mock()
                original, control, broker = (
                    events.original,
                    events.control,
                    events.broker,
                )
                invitation = browser_case.foreground_invitation._Invitation(
                    "http://manager.example/studio", "http://native.example", b"secret"
                )
                target = {
                    "operator": control.close,
                    "broker": broker.close,
                    "reap": events.reap,
                }.get(stage)
                if target is not None:
                    target.side_effect = KeyboardInterrupt
                discard = Mock(
                    side_effect=KeyboardInterrupt if stage == "invitation" else None
                )
                with (
                    patch.object(type(invitation), "discard", discard),
                    patch.object(browser_case, "_reap_refused", events.reap),
                    self.assertRaises(browser_case.BrowserCustodyUnverified),
                ):
                    browser_case._retire_refused(
                        original,
                        object(),
                        object(),
                        object(),
                        invitation,
                        control,
                        broker,
                        monotonic() + 10,
                        interrupted=stage == "original",
                    )
                discard.assert_called_once()
                control.close.assert_called_once()
                broker.close.assert_called_once()
                events.reap.assert_called_once()
                if stage == "reap":
                    original.require_stopped.assert_not_called()
                else:
                    original.require_stopped.assert_called_once()

    def drive(self, *, original_visible=True, different_owner=False, with_panels=False):
        events = []
        owner, browser, tab, broker = object(), object(), Mock(), object()
        case, desktop, channel = Mock(), Mock(), Mock()
        case._plans = {"primary": SimpleNamespace(held=object())}
        plan_type = operator.StoragePrimaryPlan if with_panels else operator.PrimaryPlan
        plan = channel.primary_plan = plan_type(
            "a" * 64,
            "b" * 64,
            tuple((20 + i, 30 + i) for i in range(len(plan_type._POINTS))),
        )
        manager = None
        if with_panels:
            manager = Mock()
            manager.observe_primary_tab.side_effect = lambda *_, **__: events.append(
                ("manager-bind",)
            )
            manager.visit_initial_panels.side_effect = lambda *_, **__: events.append(
                ("manager-visit",)
            )
        clicks = Mock()
        clicks.click.side_effect = lambda role, point, **_: (
            events.append(("click", role, point))
            or SimpleNamespace(target=SimpleNamespace(window=73))
        )

        def send(held, role, point, **_):
            self.assertIs(case, held)
            events.append(("send", role, point))
            return SimpleNamespace(
                owner_tab_sha256="b" * 64
                if different_owner and role != "primary"
                else "a" * 64
            )

        clicks.send.side_effect = send
        channel.prepare.side_effect = lambda step, **_: events.append(("prepare", step))
        projection = object()

        @contextmanager
        def bind(bound_browser, bound_tab, *, window, owner_tab_sha256, deadline):
            self.assertIs(bound_browser, browser)
            self.assertIs(bound_tab, tab)
            self.assertEqual((window, owner_tab_sha256), (73, "a" * 64))
            self.assertGreater(deadline, monotonic())
            yield projection

        desktop.bind.side_effect = bind

        def chat(bound_owner, bound_browser, bound_tab, *, slot, deadline):
            self.assertEqual(
                (bound_owner, bound_browser, bound_tab), (owner, browser, tab)
            )
            events.append(("observed-chat", slot))
            return True

        def original(bound_owner, bound_browser, bound_tab, **options):
            self.assertEqual(
                (bound_owner, bound_browser, bound_tab), (owner, browser, tab)
            )
            self.assertIs(options["desktop"], projection)
            self.assertIs(options["operator"], channel)
            step = options["operator_step"].removeprefix("crop-")
            self.assertEqual(options["seed_point"], plan.point(step + "-seed"))
            self.assertEqual(options["copy_point"], plan.point(step + "-copy"))
            events.append(("observed-original", options["slot"]))
            return original_visible

        case.observe_chat_turn.side_effect = chat
        case.observe_original_pair.side_effect = original
        with patch.object(
            browser_case.foreground_clicks, "ForegroundClicks", return_value=clicks
        ):
            call = lambda: browser_case._drive_tab(
                case,
                owner,
                browser,
                tab,
                desktop,
                broker,
                channel,
                SimpleNamespace(native_origin="synthetic-native-origin"),
                monotonic() + 10,
                manager=manager,
            )
            if original_visible and not different_owner:
                call()
            else:
                with self.assertRaises(browser_case.BrowserCaseRefused):
                    call()
        case.review_panels.assert_called_once()
        self.assertIs(case.review_panels.call_args.kwargs["enable_workspace"], False)
        return events, plan

    def test_optional_manager_visits_follow_both_turns_and_reopen_original(self):
        events, plan = self.drive(with_panels=True)
        reopen = ("click", "open-original", plan.point("manager-show-original"))
        self.assertEqual(
            events[-6:],
            [
                ("prepare", "chat-visible-original"),
                ("observed-chat", "primary_original_open_code"),
                ("manager-bind",),
                ("prepare", "manager-show-original"),
                reopen,
                ("manager-visit",),
            ],
        )

    def test_both_origins_and_rendered_reads_use_one_held_tab_in_order(self):
        events, plan = self.drive()
        self.assertEqual(
            [(event[1], event[2]) for event in events if event[0] in ("click", "send")],
            list(plan.actions()),
        )
        self.assertEqual(
            [event for event in events if event[0].startswith("observed")],
            [
                ("observed-chat", "primary"),
                ("observed-original", "primary"),
                ("observed-original", "primary_original_open_code"),
                ("observed-chat", "primary_original_open_code"),
            ],
        )

    def test_first_render_refusal_and_changed_owner_tab_do_not_continue(self):
        events, _ = self.drive(original_visible=False)
        self.assertEqual(
            [event[1] for event in events if event[0] == "send"], ["primary"]
        )
        events, _ = self.drive(different_owner=True)
        self.assertNotIn(("prepare", "check-original-turn"), events)
        self.assertFalse(
            any(
                event[:2] == ("observed-original", "primary_original_open_code")
                for event in events
            )
        )

    def test_primary_packet_does_not_claim_unobserved_case_requirements(self):
        profile = contract.WORKSPACE_ONLY_V2_PROFILE
        handoff = SimpleNamespace(profile=profile, receipt_sha="c" * 64)
        store = SimpleNamespace(store_sha256="d" * 64, podman_version="5.4.2")

        def send(index, origin):
            prompt, reply, user, assistant, target, receipt = (
                f"{number:064x}" for number in range(index, index + 6)
            )
            text = {"prompt_sha256": prompt, "reply_sha256": reply}
            root, tab = "1" * 64, "2" * 64
            view = dict(text, root_sha256=root, owner_tab_sha256=tab)
            return {
                "origin_view": origin,
                "gesture": {
                    "source": "unattended-stock",
                    "owner_tab_sha256": tab,
                    "target_sha256": target,
                },
                "expected": text,
                "checks": dict.fromkeys(contract._SEND_CHECKS, True),
                "native": dict(
                    text,
                    root_sha256=root,
                    user_id_sha256=user,
                    assistant_id_sha256=assistant,
                ),
                "queue_id_sha256": user,
                "views": dict.fromkeys(contract._SEND_VIEWS, view),
                "provider_requests": 1,
                "provider_receipt_sha256": receipt,
            }

        sends = {
            "primary": send(1, "chat"),
            "primary_original_open_code": send(7, "original_open_code"),
        }
        for name in ("brave", "firefox"):
            result = browser_case.PrimaryObservation(store, 0, sends)
            data, _, _, proof, fallback = exercise._primary_browser_observation(
                handoff, contract, name, result
            )
            report = json.loads(data)
            contract._require_observation_envelope(report, handoff.receipt_sha, profile)
            row = report["cases"][0]
            self.assertEqual(row.keys(), contract._case_fields(name, profile))
            self.assertEqual(row["owner_exits"], {"primary": 0})
            self.assertEqual(row["provider_requests"], 2)
            self.assertIsNone(row["manager"])
            self.assertIsNone(row["deferred_session_merge"])
            self.assertIsNone(row["checks"]["private_store_custody_confirmed"])
            self.assertIsNone(row["checks"]["terminal_original_shell_exit_and_reap"])
            if name == "brave":
                self.assertIsNone(row["repeat_owner"])
                self.assertIsNone(row["send_attempts"]["repeat"])
                _, complete = contract._case_observations(
                    ((row, {}, handoff.receipt_sha, ()),),
                    oracle,
                    {},
                    profile,
                    expected_count=1,
                )
                self.assertFalse(complete)
            self.assertIs(proof, store)
            self.assertIsNone(fallback)

    def test_missing_authenticated_operator_loan_refuses_before_preparation(self):
        handoff = object()
        context = SimpleNamespace(_case_name="brave")
        desktop = SimpleNamespace(role="brave")
        loader = object.__new__(exercise._FixtureImports)
        loader.handoff = handoff
        loader.load = Mock()
        with (
            patch.object(exercise, "_admitted_handoff", handoff),
            patch.object(exercise.sys, "meta_path", [loader]),
            patch.object(exercise, "prepare_installed_send_case") as prepare,
            self.assertRaisesRegex(
                exercise.LiveDriversUnavailable, "operator-loan-unavailable"
            ),
        ):
            exercise._run_browser_case(
                handoff, context, desktop, object(), monotonic() + 15, contract=contract
            )
        prepare.assert_not_called()

    def test_ordinary_browser_close_precedes_owner_disconnect_and_stopped_readback(
        self,
    ):
        for ordinary, stopped in (
            (True, True),
            (False, True),
            (False, False),
            (True, False),
        ):
            with self.subTest(ordinary=ordinary, stopped=stopped):
                events = Mock()
                browser, owner, desktop, original, case = (
                    events.browser,
                    events.owner,
                    events.desktop,
                    events.original,
                    events.case,
                )
                desktop.role = case._browser = "brave"
                original.workspace_id, original.container_id = "a" * 32, "b" * 64
                case._relay._scope.root_sha256 = "c" * 64
                desktop.browser_environment.return_value = (
                    Path("/fixture/home"),
                    {"DISPLAY": ":0"},
                )
                channel = object.__new__(operator.ExerciseOperator)
                channel._scope = SimpleNamespace(browser="brave", slot="primary-pair")
                channel.bind_repeat_workspace = events.bind_repeat_workspace
                channel.prepare, channel.finish_primary, channel.close = (
                    events.prepare,
                    events.finish_operator,
                    events.close_operator,
                )
                broker = object.__new__(
                    browser_case.xorg_click_broker.ActorActionBroker
                )
                broker._case = SimpleNamespace(name="brave")
                broker.close = events.close_broker
                held = SimpleNamespace(exit_code=0, custody_lost=False)
                case._plans = {"primary": SimpleNamespace(held=held)}
                case.spawn_primary.return_value = owner
                owner.master, owner.process.returncode = 7, 0
                browser.observe_exit.return_value = (
                    browser_case.stock_browser.BrowserExit(0, ordinary)
                )
                if not stopped:
                    original.require_stopped.side_effect = ValueError(
                        "unverified exact stop"
                    )
                handoff = SimpleNamespace(
                    args=SimpleNamespace(brave=Path("/fixture/brave")),
                    receipt={"browsers": {"brave": {"executable_sha256": "a" * 64}}},
                )

                @contextmanager
                def enrolled(*args, **options):
                    events.enroll(*args, **options)
                    yield object()
                    events.unbind()

                with (
                    patch.object(
                        browser_case.stock_browser, "StockBrowser", return_value=browser
                    ),
                    patch.object(browser_case.browser_enrollment, "enroll", enrolled),
                    patch.object(browser_case, "_drive_tab", events.drive_tab),
                    patch.object(browser_case, "_reap_refused", events.reap_refused),
                    patch.object(browser_case.os, "close", events.close_pty),
                    patch.object(
                        browser_case.foreground_invitation,
                        "disconnect_reviewed_owner",
                        events.disconnect_owner,
                    ),
                ):
                    until = monotonic() + 10

                    def run():
                        return browser_case.run_primary(
                            handoff,
                            original,
                            case,
                            desktop,
                            broker,
                            channel,
                            deadline=until,
                            cleanup_deadline=until + 5,
                        )

                    if ordinary and stopped:
                        self.assertIs(run().store, original.store)
                    else:
                        failure = (
                            browser_case.BrowserCaseRefused
                            if stopped
                            else browser_case.BrowserCustodyUnverified
                        )
                        with self.assertRaises(failure):
                            run()

                names = [entry[0] for entry in events.mock_calls]
                self.assertLess(names.index("unbind"), names.index("browser.arm_close"))
                original.require_stopped.assert_called_once()
                if ordinary:
                    joined = [
                        "browser.arm_close",
                        "browser.observe_exit",
                        "finish_operator",
                        "disconnect_owner",
                        "case.collect_primary",
                        "original.require_stopped",
                    ]
                    self.assertEqual([name for name in names if name in joined], joined)
                    events.reap_refused.assert_not_called()
                else:
                    events.reap_refused.assert_called_once()
                    self.assertLess(
                        names.index("reap_refused"),
                        names.index("original.require_stopped"),
                    )
                    events.disconnect_owner.assert_not_called()
                    case.collect_primary.assert_not_called()
