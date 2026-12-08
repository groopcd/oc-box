"""Closed primary-manager joins; no display, VM, or live owner."""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
from hashlib import sha256
import json
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools import check_studio_manager_browser_acceptance as oracle
from tools import exercise_studio_installed_podman as exercise
from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import browser_case, browser_manager as manager


def _hash(text):
    return sha256(text.encode("ascii")).hexdigest()


class ManagerEvidenceTests(unittest.TestCase):
    def fixture(self):
        files = self.enterContext(ExitStack())
        profile = contract.WORKSPACE_ONLY_V2_PROFILE
        handoff = SimpleNamespace(
            profile=profile,
            receipt_sha="d" * 64,
            identity={"commit": "a" * 40},
            receipt={
                "launcher_sha256": "b" * 64,
                "native_sha256": "c" * 64,
                "browsers": {"brave": {"version": "Brave Browser 1.2.3"}},
                "exercise_fixtures_sha256": {},
            },
        )
        original = SimpleNamespace(
            workspace_id="b" * 32,
            container_id="a" * 64,
            root="sesFixture",
            staged=SimpleNamespace(_paths=("/fixture/project", "/fixture/home")),
            mounts=(
                "/fixture/project",
                "/guest/project",
                "/fixture/home",
                "/guest/home",
            ),
            store=SimpleNamespace(
                browser="brave", store_sha256="c" * 64, podman_version="5.4.2"
            ),
        )
        self.enterContext(
            patch.object(
                manager.workspace_podman,
                "_pin",
                side_effect=[Mock(stamp=(1, 2, 3)), Mock(stamp=(1, 4, 3))],
            )
        )
        witness = manager.PrimaryManager(
            files,
            handoff,
            original,
            contract,
            oracle,
            case=SimpleNamespace(),
            deadline=monotonic() + 10,
        )
        return witness, handoff, original

    def live(self, witness, original, *, wrong=False):
        owner = SimpleNamespace(process=SimpleNamespace(returncode=0))
        held = object.__new__(manager.send_coordination.HeldSendChild)
        held._process = owner.process
        held._exit_code, held._custody_lost = 0, False
        held._live = Mock()
        clicks = object.__new__(manager.foreground_clicks.ForegroundClicks)
        clicks._foreground, clicks._root = owner, original.root
        clicks._origin = "opaque-native"
        binding = object.__new__(manager.stock_window._WindowBinding)
        binding._observation = Mock(return_value=nullcontext(object()))
        binding._anchors = SimpleNamespace(document=object())
        tab = object.__new__(manager.stock_window._ExistingTab)
        tab._url, tab._manager = "opaque-manager", binding
        clicks._tab = tab
        clicks._browser = object.__new__(manager.stock_browser.StockBrowser)
        clicks._browser._binding = tab
        clicks._browser.check_current = lambda: 17
        tab_digest = _hash("original tab")
        plans = {
            "primary": (1, "Prompt A", "Reply A"),
            "primary_original_open_code": (3, "Prompt B", "Reply B"),
        }
        views, sends = {}, {}
        for role, (_, prompt, reply) in plans.items():
            text = {"prompt_sha256": _hash(prompt), "reply_sha256": _hash(reply)}
            native = dict(
                text,
                root_sha256=_hash(original.root),
                user_id_sha256=_hash(role + "user"),
                assistant_id_sha256=_hash(role + "assistant"),
            )
            views[role] = dict.fromkeys(
                contract._SEND_VIEWS,
                dict(
                    text, owner_tab_sha256=tab_digest, root_sha256=_hash(original.root)
                ),
            )
            sends[role] = {
                "origin_view": contract._SEND_ROLES["firefox"][role],
                "gesture": {
                    "source": "unattended-stock",
                    "owner_tab_sha256": tab_digest,
                    "target_sha256": _hash(role + "target"),
                },
                "expected": text,
                "checks": dict.fromkeys(contract._SEND_CHECKS, True),
                "native": native,
                "queue_id_sha256": native["user_id_sha256"],
                "views": views[role].copy(),
                "provider_requests": 1,
                "provider_receipt_sha256": _hash(role + "receipt"),
            }
        case = witness._case
        case.__dict__.update(
            primary=owner,
            _plans={"primary": SimpleNamespace(held=held)},
            _staged=original.staged,
            _workspace=original.workspace_id,
            _manager_urls={"primary": tab._url},
            _native_origins={"primary": clicks._origin},
            _tab_digest=lambda *_: tab_digest,
            _turn_plan=plans.__getitem__,
            _routing=dict.fromkeys(plans, SimpleNamespace(owner_tab_sha256=tab_digest)),
            _views=views,
            primary_send_attempts=lambda: sends,
        )
        if wrong:
            views["primary"]["original_open_code"] = False
        with (
            patch.object(manager.stock_window, "_TurnTree"),
            patch.object(manager.stock_window, "_studio_view_path") as path,
        ):
            if wrong:
                with self.assertRaises(ValueError):
                    witness.observe_primary_tab(
                        clicks, held, case, window=73, deadline=monotonic() + 5
                    )
                path.assert_not_called()
            else:
                witness.observe_primary_tab(
                    clicks, held, case, window=73, deadline=monotonic() + 5
                )
                path.assert_called_once()
            with self.assertRaises(ValueError):
                witness.observe_primary_tab(
                    clicks, held, case, window=73, deadline=monotonic() + 5
                )
        return sends

    def test_incomplete_manager_binding_corroborates_sends_without_inventing_rows(self):
        witness, handoff, original = self.fixture()
        sends = self.live(witness, original)
        result = witness.publish()
        checks = result.manager["observation"]["checks"]
        self.assertEqual(
            checks, dict.fromkeys(oracle.WORKSPACE_ONLY_V2_CHECKS, "NOT_RUN")
        )
        baseline = browser_case.PrimaryObservation(original.store, 0, sends)
        packet, *_ = exercise._primary_browser_observation(
            handoff,
            contract,
            "brave",
            baseline,
            manager_result=result,
        )
        payload = json.loads(packet)
        admission = {
            "source": {"commit": handoff.identity["commit"]},
            **handoff.receipt,
        }
        sanitized, complete = contract._case_observations(
            ((payload["cases"][0], admission, handoff.receipt_sha, ()),),
            oracle,
            {},
            handoff.profile,
            expected_count=1,
        )
        self.assertFalse(complete)
        row = sanitized[0]
        self.assertTrue(row["send_attempts"]["primary"]["native_turn_matches"])
        self.assertIsNone(row["deferred_session_merge"])
        self.assertEqual(row["manager"]["terminal-same-controller"], "NOT_RUN")

    def test_wrong_live_view_cannot_publish(self):
        witness, _, original = self.fixture()
        self.live(witness, original, wrong=True)
        with self.assertRaises(ValueError):
            witness.publish()

    def test_062776a_initial_panel_schedule_is_single_use_and_not_a_sampler(self):
        # The donor is optional here; exercise its public contract with the
        # reviewed commit's four-role shape and the same operator method.
        class ManagerPanelPlan:
            def actions(self):
                return tuple((role, (1, 2)) for role in manager._PANEL_ROLES)

        witness, _, original = self.fixture()
        self.live(witness, original)
        witness._fixture_hashes["manager_panel_exercise.py"] = (
            manager._REVIEWED_PANEL_DONOR
        )
        clicks = object.__new__(manager.foreground_clicks.ForegroundClicks)
        clicks._browser, clicks._tab = witness._live_browser, witness._live_tab
        clicks._foreground = witness._case.primary
        held = witness._live_held
        operator = object.__new__(manager.operator_coordination.ExerciseOperator)
        visits = Mock()
        visits.open_next.side_effect = lambda role, **_: SimpleNamespace(value=(role,))
        module = SimpleNamespace(
            ManagerPanelPlan=ManagerPanelPlan,
            bind_manager_panels=Mock(return_value=nullcontext(visits)),
        )
        leaf = "_installed_studio_fixture.manager_panel_exercise"
        loader = SimpleNamespace(fixtures={leaf}, load=Mock(return_value=module))
        prepare = Mock()

        def record(self, role, *, deadline):
            prepare(self, role, deadline=deadline)

        self.enterContext(
            patch.object(
                manager.operator_coordination.ExerciseOperator, "prepare", record
            )
        )
        deadline = monotonic() + 5
        witness.visit_initial_panels(
            loader,
            clicks,
            held,
            ManagerPanelPlan(),
            prepare=operator.prepare,
            window=73,
            deadline=deadline,
        )
        self.assertEqual(
            [entry.args[1] for entry in prepare.call_args_list],
            list(manager._PANEL_ROLES),
        )
        self.assertEqual(
            [entry.args[0] for entry in visits.open_next.call_args_list],
            list(manager._PANEL_ROLES),
        )
        with self.assertRaises(ValueError):
            witness.visit_initial_panels(
                loader,
                clicks,
                held,
                ManagerPanelPlan(),
                prepare=operator.prepare,
                window=73,
                deadline=deadline,
            )
        checks = witness.publish().manager["observation"]["checks"]
        self.assertTrue(all(state == "NOT_RUN" for state in checks.values()))

    def test_deferred_join_checks_workspace_mirror_and_independent_stopped_turns(self):
        witness, _, original = self.fixture()
        sends = self.live(witness, original)
        mirror = _hash("mirror")
        reading = {
            "scope_sha256": witness._scope,
            "workspace_state_sha256": _hash("workspace state"),
            "host_mirror_sha256": mirror,
        }
        observed = manager.deferred.DeferredObservations(
            manager.grant.DocumentObservation(
                ("sessions",), (), manager.grant._NO_ROUTE
            ),
            {key: witness._fixture[key] for key in contract._WORKSPACE_SCOPE_FIELDS},
            mirror,
            mirror,
            dict.fromkeys(contract._MERGE_SNAPSHOTS, reading),
            contract.workspace_only_turns_digest(
                [send["native"] for send in sends.values()]
            ),
        )
        for invalid in (
            replace(observed, mirror_after_sha256=_hash("different mirror")),
            replace(observed, primary_stopped_turns_sha256=_hash("different history")),
            replace(
                observed,
                scope={**observed.scope, "home_sha256": _hash("different home")},
            ),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                witness.join_deferred(invalid)
        witness.join_deferred(observed)
        result = witness.publish()
        self.assertTrue(result.deferred["forged_proposal_refused_before_dispatch"])
        self.assertEqual(
            result.history["primary_stopped_turns_sha256"],
            observed.primary_stopped_turns_sha256,
        )
        self.assertEqual(
            result.manager["observation"]["checks"]["session-merge-route-not-offered"],
            "VERIFIED",
        )

    def test_unpinned_panel_contract_refuses_before_operator_preparation(self):
        witness, _, original = self.fixture()
        self.live(witness, original)
        witness._fixture_hashes["manager_panel_exercise.py"] = "0" * 64
        loader = SimpleNamespace(
            fixtures={"_installed_studio_fixture.manager_panel_exercise"},
            load=Mock(),
        )
        prepare = Mock()
        with self.assertRaises(ValueError):
            witness.visit_initial_panels(
                loader,
                None,
                None,
                None,
                prepare=prepare,
                window=73,
                deadline=monotonic() + 5,
            )
        loader.load.assert_not_called()
        prepare.assert_not_called()
