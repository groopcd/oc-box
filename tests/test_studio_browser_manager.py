"""Closed primary-manager joins; no display, VM, or live owner."""

from contextlib import ExitStack, nullcontext
from hashlib import sha256
import json
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools import check_studio_manager_browser_acceptance as oracle
from tools import exercise_studio_installed_podman as exercise
from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import browser_case, browser_manager as manager
from tools.studio_installed_fixture import manager_panel_exercise as panel_donor
from tools.studio_installed_fixture import (
    x11_input,
    xorg_click_scope,
    xorg_click_supervisor,
)


def _hash(text):
    return sha256(text.encode("ascii")).hexdigest()


class ManagerEvidenceTests(unittest.TestCase):
    def test_v2_slots_use_distinct_exact_hit_validators_and_trace_tags(self):
        storage, sessions = (
            panel_donor.manager_storage_refresh,
            panel_donor.manager_sessions_actions,
        )
        routes = (
            (
                manager._STORAGE_REFRESH,
                x11_input._ViewButton.STORAGE_REFRESH,
                storage,
                "hit",
            ),
            (
                manager._STORAGE_MEASURE,
                x11_input._ViewButton.STORAGE_MEASURE,
                storage,
                "hit_measure",
            ),
            (
                manager._SESSIONS_REFRESH,
                x11_input._ViewButton.SESSIONS_REFRESH,
                sessions,
                "hit_refresh",
            ),
            (
                manager._SESSIONS_FAVORITE,
                x11_input._ViewButton.SESSIONS_FAVORITE,
                sessions,
                "hit_favorite",
            ),
            (
                manager._SESSIONS_INSPECT,
                x11_input._ViewButton.SESSIONS_TREE,
                sessions,
                "hit_inspect",
            ),
        )
        tags = set()
        for role, button, module, validator in routes:
            self.assertEqual(x11_input._VIEW_ROLES[button], role)
            self.assertIs(
                x11_input._PAIRED_PANEL_HITS[button], getattr(module, validator)
            )
            tags.add(xorg_click_supervisor._ROLES[role])
        self.assertEqual(len(tags), len(routes))
        tab, target = SimpleNamespace(_url="manager", _manager=object()), object()
        for role, _, module, validator in routes:
            with (
                self.subTest(role=role),
                patch.object(
                    xorg_click_scope.stock_window,
                    "_original_session_url",
                    return_value="exact-original",
                ),
                patch.object(module, validator) as hit,
            ):
                self.assertIs(
                    xorg_click_scope._role_hit(tab, target, role, 7, "origin", "root"),
                    hit.return_value,
                )
                hit.assert_called_once_with(
                    tab._manager, target, 7, original_url="exact-original", enabled=True
                )

    def fixture(self):
        files = ExitStack()
        self.addCleanup(files.close)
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
                "podman_executable_sha256": "e" * 64,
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
        files.enter_context(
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
        held._pid = 41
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

    def test_exact_donor_separates_each_panel_action_and_leaves_rows_unset(
        self,
    ):
        operator_module = manager.operator_coordination
        for plan_type in (
            operator_module.ManagerPrimaryPlan,
            operator_module.StoragePrimaryPlan,
            operator_module.ManagerPrimaryPlanV2,
        ):
            with self.subTest(plan=plan_type.__name__):
                witness, _, original = self.fixture()
                self.live(witness, original)
                fixture_dir = Path(panel_donor.__file__).parent
                witness._fixture_hashes.update(
                    {
                        leaf: sha256((fixture_dir / leaf).read_bytes()).hexdigest()
                        for leaf in manager._PANEL_DONORS
                    }
                )
                clicks = object.__new__(manager.foreground_clicks.ForegroundClicks)
                clicks._browser, clicks._tab = witness._live_browser, witness._live_tab
                clicks._foreground = witness._case.primary
                operator = object.__new__(operator_module.ExerciseOperator)
                events = []
                visits = Mock()
                panels = {panel.value[0]: panel for panel in panel_donor.Panel}

                def open_panel(role, **_):
                    events.append(("navigation", role))
                    return panels[role]

                visits.open_next.side_effect = open_panel
                visits.refresh_storage.side_effect = lambda **_: events.append(
                    ("action", manager._STORAGE_REFRESH)
                )
                visits.measure_storage.side_effect = lambda **_: events.append(
                    ("action", manager._STORAGE_MEASURE)
                )
                visits.favorite_session.side_effect = lambda **_: events.append(
                    ("action", manager._SESSIONS_FAVORITE)
                )
                visits.inspect_session_tree.side_effect = lambda **_: events.append(
                    ("action", manager._SESSIONS_INSPECT)
                )

                def refresh(source, *, podman_sha256, deadline):
                    self.assertIs(source, original)
                    self.assertEqual(podman_sha256, "e" * 64)
                    events.append(("action", manager._SESSIONS_REFRESH))

                visits.refresh_sessions.side_effect = refresh
                loader = SimpleNamespace(
                    fixtures={
                        "_installed_studio_fixture." + leaf[:-3]
                        for leaf in manager._PANEL_DONORS
                    },
                    load=Mock(return_value=panel_donor),
                )

                def prepare(self, role, *, deadline):
                    events.append(("prepare", role))

                points = operator_module.ManagerPrimaryPlan._POINTS
                options = {}
                if plan_type is operator_module.ManagerPrimaryPlanV2:
                    options["optional"] = operator_module._MANAGER_OPTIONAL
                    points += operator_module._MANAGER_OPTIONAL
                else:
                    points = plan_type._POINTS
                reviewed = plan_type(
                    "a" * 64,
                    "b" * 64,
                    tuple((i, i + 1) for i in range(len(points))),
                    **options,
                )
                panel_plan = witness.panel_plan(loader, reviewed)
                self.assertIs(type(panel_plan), panel_donor.ManagerPanelPlan)
                self.assertEqual(
                    panel_plan.actions(),
                    tuple(
                        (role, reviewed.point(role)) for role in reviewed.manager_roles
                    ),
                )
                with (
                    patch.object(operator_module.ExerciseOperator, "prepare", prepare),
                    patch.object(
                        operator_module.ExerciseOperator,
                        "primary_plan",
                        property(lambda _: reviewed),
                    ),
                    patch.object(
                        panel_donor,
                        "bind_manager_panels",
                        return_value=nullcontext(visits),
                    ),
                ):

                    def visit():
                        witness.visit_initial_panels(
                            loader,
                            clicks,
                            witness._live_held,
                            panel_plan,
                            prepare=operator.prepare,
                            window=73,
                            deadline=monotonic() + 5,
                        )

                    visit()
                    with self.assertRaises(ValueError):
                        visit()
                expected = []
                for role in reviewed.manager_roles:
                    expected.extend(
                        (
                            ("prepare", role),
                            (
                                "action"
                                if role in operator_module._MANAGER_OPTIONAL
                                else "navigation",
                                role,
                            ),
                        )
                    )
                self.assertEqual(events, expected)
                checks = witness.publish().manager["observation"]["checks"]
                self.assertTrue(all(state == "NOT_RUN" for state in checks.values()))

    def test_deferred_join_refuses_constructed_observations_and_unissued_receipts(self):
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
        for invalid in (observed, manager.deferred.DeferredReceipt()):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                witness.join_deferred(invalid)
        result = witness.publish()
        self.assertIsNone(result.deferred)
        self.assertIsNone(result.history)
        self.assertEqual(
            result.manager["observation"]["checks"]["session-merge-route-not-offered"],
            "NOT_RUN",
        )

    def test_unpinned_panel_contract_refuses_before_operator_preparation(self):
        witness, _, original = self.fixture()
        self.live(witness, original)
        witness._fixture_hashes.update(manager._PANEL_DONORS)
        witness._fixture_hashes["manager_storage_refresh.py"] = "0" * 64
        loader = SimpleNamespace(
            fixtures={
                "_installed_studio_fixture." + leaf[:-3]
                for leaf in manager._PANEL_DONORS
            },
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

    def test_panel_donor_hashes_match_files_on_disk(self):
        fixture_dir = Path(panel_donor.__file__).parent
        for leaf, expected in manager._PANEL_DONORS.items():
            with self.subTest(leaf=leaf):
                actual = sha256((fixture_dir / leaf).read_bytes()).hexdigest()
                self.assertEqual(actual, expected)

    def _live_for_all_checks(self, witness, original):
        """Set up a valid manager/native URL pair for live() so DraftContinuity/NoDetach bind."""
        sends = self.live(witness, original)
        generation = "1" * 32
        manager_url = f"http://manager.{generation}.localhost:3001/studio"
        native_origin = f"http://native.{generation}.localhost:3002"
        witness._live_tab._url = manager_url
        witness._live_tab._manager._url = manager_url
        witness._live_tab._child = object()
        witness._live_tab._manager._child = witness._live_tab._child
        witness._live_tab._armed = witness._live_tab._spent = True
        witness._live_tab._manager.recheck = Mock()
        witness._case._manager_urls["primary"] = manager_url
        witness._case._native_origins["primary"] = native_origin
        return sends, manager_url, native_origin

    def _mint_verified_sessions(self, original):
        sessions = manager.manager_sessions_exercise
        obs = sessions.SessionsObservation(3, 2, 1)
        sessions._record(
            sessions._VERIFIED_OBSERVATIONS, obs, (original.workspace_id, 3, 2, 1)
        )
        flt = sessions.ArchivedFilterObservation(3, 2, 1, 3, True, True, True)
        sessions._record(
            sessions._VERIFIED_FILTERS, flt, (original.workspace_id, 3, 2, 1)
        )
        fav = sessions.FavoritesLifetimeObservation(
            sessions.ui._FIXTURE_ROOT, True, 1, True, True
        )
        sessions._record(
            sessions._VERIFIED_FAVORITES,
            fav,
            (original.workspace_id, 3, sessions.ui._FIXTURE_ROOT),
        )
        rt = sessions.ArchiveRoundtripObservation(
            "ses_tree_root", True, False, True, True, True
        )
        sessions._record(
            sessions._VERIFIED_ARCHIVE_OPS,
            rt,
            (original.workspace_id, 3, "ses_tree_root"),
        )
        tree = sessions.SessionTreeReadback(2)
        sessions._record(sessions._VERIFIED_TREES, tree, (original.workspace_id, 2))
        no_del = sessions.TreeDeleteNoEffectObservation(2, True, True)
        sessions._record(
            sessions._VERIFIED_DELETE_NO_EFFECT, no_del, (original.workspace_id, 2)
        )
        return obs, flt, fav, rt, tree, no_del

    def _mint_verified_storage(self, original):
        storage = manager.manager_storage_refresh
        browser = storage.BrowserStorageMeasurement(True, False, True, True)
        storage._record(
            storage._BROWSER_MEASUREMENTS,
            browser,
            ((0, None, 2000, 512), (True, False, True, True)),
        )
        host = storage.HostStorageEvidence(
            original.workspace_id,
            original.container_id,
            ("fixture-start", 42),
            True,
            True,
            0,
            None,
            2000,
            512,
        )
        storage._record(
            storage._HOST_EVIDENCE,
            host,
            (original.workspace_id, original.container_id, ("fixture-start", 42)),
        )
        no_rem = storage.StorageRemovalNoEffectObservation(
            original.workspace_id,
            original.container_id,
            ("fixture-start", 42),
            True,
            True,
        )
        storage._record(
            storage._VERIFIED_REMOVAL,
            no_rem,
            (original.workspace_id, original.container_id, ("fixture-start", 42)),
        )
        return browser, host, no_rem

    def _mint_verified_terminal(self, original, original_url):
        mv = manager.manager_terminal_movement
        rs = manager.manager_terminal_resize
        controller = mv.ControllerIdentity(
            original.workspace_id,
            original.staged._paths[0],
            original.root,
            "ptyFixture",
            15,
            10,
        )
        reviewed = mv.ReviewedDock()
        mv._record_verified(reviewed, (controller, "reviewed"))
        action = mv.xorg_click_broker.Action("terminal-dock-resize", (60, 50))
        drag = rs.ResizeObservation(
            mv.TerminalStep.DOCK_RESIZE, "drag", (86, 26), (80, 24), (86, 26), action
        )
        rs._record_resize(
            drag, (mv.TerminalStep.DOCK_RESIZE, "drag", (80, 24), (86, 26))
        )
        kbd = rs.ResizeObservation(
            mv.TerminalStep.DOCK_RESIZE,
            "keyboard",
            (82, 25),
            (86, 26),
            (82, 25),
            action,
        )
        rs._record_resize(
            kbd, (mv.TerminalStep.DOCK_RESIZE, "keyboard", (86, 26), (82, 25))
        )
        fit = rs.ResizeObservation(
            mv.TerminalStep.POPUP_FIT, "popup-fit", (95, 28), (82, 25), (95, 28), None
        )
        rs._record_resize(
            fit, (mv.TerminalStep.POPUP_FIT, "popup-fit", (82, 25), (95, 28))
        )
        ctrl_redock = mv.RedockObservation(False, "ptyFixture", 15, 10)
        mv._record_verified(ctrl_redock, (controller, "redock-controlled"))
        blocked = mv.PopoutOutcome("blocked", None)
        mv._record_verified(blocked, (controller, "blocked"))
        passive_redock = mv.RedockObservation(True, "ptyFixture", 15, 10)
        mv._record_verified(passive_redock, (controller, "redock-passive"))
        no_detach = mv.NoDetachObservation(ctrl_bracket_refused=True)
        mv._record_verified(no_detach, (original_url, "no-detach"))
        return manager.TerminalExerciseEvidence(
            reviewed=reviewed,
            attach_input_verified=True,
            dock_drag=drag,
            dock_keyboard=kbd,
            popup_fit=fit,
            controlled_redock=ctrl_redock,
            blocked_popout=blocked,
            passive_redock=passive_redock,
            no_detach=no_detach,
        )

    def test_visit_initial_panels_records_only_provenance_verified_outcomes(self):
        operator_module = manager.operator_coordination
        witness, _, original = self.fixture()
        self.live(witness, original)
        witness._fixture_hashes.update(manager._PANEL_DONORS)
        obs, _, _, _, tree, _ = self._mint_verified_sessions(original)
        browser_storage, host_storage, no_rem = self._mint_verified_storage(original)
        clicks = object.__new__(manager.foreground_clicks.ForegroundClicks)
        clicks._browser, clicks._tab = witness._live_browser, witness._live_tab
        clicks._foreground = witness._case.primary
        operator = object.__new__(operator_module.ExerciseOperator)
        panels = {panel.value[0]: panel for panel in panel_donor.Panel}
        visits = Mock()
        visits.open_next.side_effect = lambda role, **_: panels[role]
        visits.favorite_session.return_value = obs
        visits.inspect_session_tree.return_value = tree
        visits.measure_storage.return_value = browser_storage
        loader = SimpleNamespace(
            fixtures={
                "_installed_studio_fixture." + leaf[:-3]
                for leaf in manager._PANEL_DONORS
            },
            load=Mock(return_value=panel_donor),
        )
        points = (
            operator_module.ManagerPrimaryPlan._POINTS
            + operator_module._MANAGER_OPTIONAL
        )
        reviewed = operator_module.ManagerPrimaryPlanV2(
            "a" * 64,
            "b" * 64,
            tuple((i, i + 1) for i in range(len(points))),
            optional=operator_module._MANAGER_OPTIONAL,
        )
        panel_plan = witness.panel_plan(loader, reviewed)
        with (
            patch.object(
                operator_module.ExerciseOperator, "prepare", lambda *_, **__: None
            ),
            patch.object(
                operator_module.ExerciseOperator,
                "primary_plan",
                property(lambda _: reviewed),
            ),
            patch.object(
                panel_donor,
                "bind_manager_panels",
                return_value=nullcontext(visits),
            ),
        ):
            witness.visit_initial_panels(
                loader,
                clicks,
                witness._live_held,
                panel_plan,
                prepare=operator.prepare,
                window=73,
                deadline=monotonic() + 5,
                host_storage=host_storage,
                storage_removal=no_rem,
            )
        checks = witness.publish().manager["observation"]["checks"]
        verified = {key for key, value in checks.items() if value == "VERIFIED"}
        self.assertEqual(
            verified,
            {
                "sessions-recent",
                "sessions-reviewed-tree-inspection",
                "storage-inventory-measure",
                "storage-removal-no-effect",
            },
        )

    def test_primary_manager_refuses_forged_foreign_and_incomplete_evidence_atomically(
        self,
    ):
        witness, _, original = self.fixture()
        _, manager_url, _ = self._live_for_all_checks(witness, original)
        before = witness._checks.copy()

        # Forged SessionsObservation and foreign-workspace observations refuse.
        with self.assertRaises(ValueError):
            witness.record_sessions(
                manager.manager_sessions_exercise.SessionsObservation(3, 2, 1)
            )
        # Forged Storage measurement / host evidence refuse.
        with self.assertRaises(ValueError):
            witness.record_storage(
                manager.manager_storage_refresh.HostStorageEvidence(
                    original.workspace_id,
                    original.container_id,
                    ("start", 42),
                    True,
                    True,
                    0,
                    None,
                    2000,
                    512,
                ),
                measurement=manager.manager_storage_refresh.BrowserStorageMeasurement(
                    True, False, True, True
                ),
            )
        # Forged Terminal ReviewedDock refuses.
        with self.assertRaises(ValueError):
            witness.record_terminal(
                manager.TerminalExerciseEvidence(
                    reviewed=manager.manager_terminal_movement.ReviewedDock(),
                    attach_input_verified=True,
                )
            )
        # Foreign workspace in Status/Logs/Archive refuses.
        with self.assertRaises(ValueError):
            witness.record_status_and_settings(
                status=manager.StatusRefreshEvidence(
                    "f" * 32,
                    original.container_id,
                    "running",
                    "present",
                    "2026-01-02 14:20:03.000001 UTC",
                    True,
                )
            )
        with self.assertRaises(ValueError):
            witness.record_logs(
                sources_filter=manager.LogsFilterEvidence(
                    original.workspace_id,
                    ("activity",),  # Missing "preparation".
                    ("debug",),
                    True,
                    True,
                )
            )
        # Archive verified_writer_result without prerequisites fails atomically!
        with self.assertRaises(ValueError):
            witness.record_archive_workflow(
                manager.ArchiveWorkflowEvidence(
                    operation="backup",
                    workspace_id=original.workspace_id,
                    container_id=original.container_id,
                    archive_inspection_verified=True,
                    host_only_input=False,  # Missing prerequisite!
                    reviewed_handoff=True,
                    drain_and_finalization=True,
                    verified_writer_result=True,
                )
            )
        # Archive original_tab_result without enrollment prerequisites fails atomically!
        with self.assertRaises(ValueError):
            witness.record_archive_workflow(
                manager.ArchiveWorkflowEvidence(
                    operation="backup",
                    workspace_id=original.workspace_id,
                    container_id=original.container_id,
                    archive_inspection_verified=True,
                    host_only_input=True,
                    reviewed_handoff=True,
                    drain_and_finalization=True,
                    verified_writer_result=True,
                    original_tab_result=True,  # Enrollment not verified yet!
                )
            )
        # None of the failed calls mutated any check row!
        self.assertEqual(witness._checks, before)

        # Incomplete DraftContinuity refuses atomically without marking enrollment!
        incomplete_drafts = manager.draft_witness.DraftContinuity(
            witness._live_tab,
            native_origin=witness._case._native_origins["primary"],
            root=original.root,
            seed_title="Synthetic seed title",
            chat="Synthetic chat draft",
            original="Synthetic original draft",
            deadline=monotonic() + 5,
        )
        with self.assertRaises(ValueError):
            witness.record_enrollment_and_sends(
                manager.DocumentEnrollmentEvidence(
                    owner_tab_sha256=witness._tab_digest,
                    manager_url=manager_url,
                    workspace_id=original.workspace_id,
                    same_tab=True,
                    replay_refused=True,
                    origin_bound=True,
                    signature_verified=True,
                    approved_on_host=True,
                    early_access_refused=True,
                ),
                separate_drafts=incomplete_drafts,
            )
        self.assertEqual(witness._checks, before)

    def test_primary_manager_exercises_and_verifies_all_52_workspace_only_v2_checks(
        self,
    ):
        witness, _, original = self.fixture()
        sends, manager_url, native_origin = self._live_for_all_checks(witness, original)
        original_url = manager.stock_window._original_session_url(
            manager_url, native_origin, original.root
        )

        # 1) Enrollment, Sends, and completed DraftContinuity (6 checks).
        drafts = manager.draft_witness.DraftContinuity(
            witness._live_tab,
            native_origin=native_origin,
            root=original.root,
            seed_title="Synthetic seed title",
            chat="Synthetic chat draft",
            original="Synthetic original draft",
            deadline=monotonic() + 5,
        )
        drafts._index = len(manager.draft_witness._ORDER)
        witness.record_enrollment_and_sends(
            manager.DocumentEnrollmentEvidence(
                owner_tab_sha256=witness._tab_digest,
                manager_url=manager_url,
                workspace_id=original.workspace_id,
                same_tab=True,
                replay_refused=True,
                origin_bound=True,
                signature_verified=True,
                approved_on_host=True,
                early_access_refused=True,
            ),
            separate_drafts=drafts,
        )

        # 2) Status & Settings (2 checks).
        witness.record_status_and_settings(
            status=manager.StatusRefreshEvidence(
                original.workspace_id,
                original.container_id,
                "running",
                "present",
                "2026-01-02 14:20:03.000001 UTC",
                True,
            ),
            settings=manager.SettingsSaveEvidence(
                original.workspace_id,
                original.container_id,
                True,
                True,
                True,
            ),
        )

        # 3) Sessions (5 checks).
        obs, flt, fav, rt, tree, no_del = self._mint_verified_sessions(original)
        witness.record_sessions(
            obs,
            archived_filter=flt,
            favorites_lifetime=fav,
            archive_roundtrip=rt,
            tree_readback=tree,
            tree_delete_no_effect=no_del,
        )

        # 4) Logs (2 checks).
        witness.record_logs(
            sources_filter=manager.LogsFilterEvidence(
                original.workspace_id,
                ("activity", "preparation"),
                ("debug", "info"),
                True,
                True,
            ),
            follow_pause=manager.LogsFollowEvidence(
                original.workspace_id, True, True, True, True
            ),
        )

        # 5) Storage (2 checks).
        browser_storage, host_storage, no_rem = self._mint_verified_storage(original)
        witness.record_storage(
            host_storage,
            measurement=browser_storage,
            removal_no_effect=no_rem,
        )

        # 6) Terminal (9 checks).
        witness.record_terminal(self._mint_verified_terminal(original, original_url))

        # 7) Archives: backup, restore, session-backup (24 checks).
        witness.record_archive_workflow(
            manager.ArchiveWorkflowEvidence(
                operation="backup",
                workspace_id=original.workspace_id,
                container_id=original.container_id,
                archive_inspection_verified=True,
                host_only_input=True,
                reviewed_handoff=True,
                drain_and_finalization=True,
                verified_writer_result=True,
                original_tab_result=True,
                result_receiver_retirement=True,
                writer_cleanup=True,
            )
        )
        witness.record_archive_workflow(
            manager.ArchiveWorkflowEvidence(
                operation="restore",
                workspace_id=original.workspace_id,
                container_id=original.container_id,
                reviewed_handoff=True,
                drain_and_finalization=True,
                fresh_destination=True,
                recovered_workspace_history=True,
                verified_writer_result=True,
                original_tab_result=True,
                result_receiver_retirement=True,
                writer_cleanup=True,
            )
        )
        witness.record_archive_workflow(
            manager.ArchiveWorkflowEvidence(
                operation="session-backup",
                workspace_id=original.workspace_id,
                container_id=original.container_id,
                reviewed_handoff=True,
                checked_tree=True,
                drain_and_finalization=True,
                session_host_only_input=True,
                verified_writer_result=True,
                original_tab_result=True,
                result_receiver_retirement=True,
                writer_cleanup=True,
            )
        )

        # 8) Deferred merge (2 checks).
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
        receipt = manager.deferred.DeferredReceipt()
        with patch.object(manager.deferred, "consume", return_value=observed):
            witness.join_deferred(receipt)

        result = witness.publish()
        checks = result.manager["observation"]["checks"]
        self.assertEqual(len(checks), 52)
        self.assertEqual(
            oracle.workspace_only_v2_gaps(
                result.manager["fixture"], result.manager["observation"]
            ),
            [],
        )
        self.assertTrue(all(state == "VERIFIED" for state in checks.values()))
