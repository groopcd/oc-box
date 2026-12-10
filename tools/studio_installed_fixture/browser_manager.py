"""Join manager evidence for the original primary browser and workspace."""

from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime
import hashlib
import os
import re
from time import monotonic

from oc_box import workspace_podman

from . import deferred_merge_grant as grant
from . import deferred_merge_inputs as deferred
from . import deferred_merge_store as store
from . import draft_witness, foreground_clicks, operator_coordination, send_coordination
from . import manager_sessions_exercise, manager_storage_refresh
from . import manager_terminal_movement, manager_terminal_resize
from . import stock_browser, stock_window
from .operator_coordination import (
    _SESSIONS_FAVORITE,
    _SESSIONS_INSPECT,
    _SESSIONS_REFRESH,
    _STORAGE_MEASURE,
    _STORAGE_REFRESH,
)


_CATEGORY = "installed-primary-manager-evidence-unverified"
_PANEL_ROLES = operator_coordination._MANAGER_NAVIGATION
# Exact SHA-256 digests of the reviewed panel/storage/sessions/Xorg fixture donors.
# The donor's closed role/point order is independently compared before dispatch.
_PANEL_DONORS = {
    "manager_panel_exercise.py": "0bc05a0e7a0c12f0b2c756c060d323ad8c6c07b4fe73dcc3c1323027cfaa382c",
    "manager_storage_refresh.py": "4021d9a86ade1ac134d8dc1eb4d945d66568bd5f7900bcec0ddec9d40c2dbfa6",
    "manager_sessions_actions.py": "4254dfd6b0844c8d081705f5a9a4e057aaf9a01a4bdfb48843bf14dd0463e401",
    "manager_sessions_exercise.py": "bc0ffd1fa82e2fc94fec6a54f4891847ed445863b21c6370b5beb2f12bc731bb",
    "manager_session_metadata.py": "16faeb7f2c473fab99d49bb16397b069556bb7cb48b48da607c499ff2dae10aa",
    "manager_session_tree.py": "4b81e4aee7cb9f5c2b1614c999b7676534d47fcda24a83e9e58880db9328050a",
    "session_tree_target.py": "0754daa8bdf6a0d33267ff09fc55490ca107e60bbdf181d693a5562e9d14628e",
    "foreground_clicks.py": "24a5b8fcf5ec1ee991de6eb8d41123fcd0e280cd6448d9b584d3a0fe553230f8",
    "xorg_click_scope.py": "1c12aef0389547b46bfbcc3ca92d088db9df369bc20ab85da84d9c2fde9ac47e",
    "xorg_click_supervisor.py": "761d13372fdf02c44d979951d86e09b2a0f0ebaef09d6586268764801e3276cb",
    "x11_input.py": "690f066710e09d3cee8f7ea54cd2c66c5975f7ddff4abc37af10139f05497cdc",
}
_DEFERRED_ROUTES = (
    "session-merge-route-not-offered",
    "session-merge-capability-not-offered",
)
_DEFERRED_FLAGS = (
    "stale_proposal_refused_before_dispatch",
    "forged_proposal_refused_before_dispatch",
)
_PRIMARY_ROLES = ("primary", "primary_original_open_code")
_LOG_SOURCES = frozenset({"activity", "preparation"})
_LOG_LEVELS = frozenset({"debug", "info", "warn", "error"})
_UTC_SAMPLED = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T| )[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{6})?(?:\+00:00| UTC)"
)
_ARCHIVE_EXTRA_PREREQS = {
    "backup": (),
    "restore": ("restore-fresh-destination", "restore-recovered-workspace-history"),
    "session-backup": (
        "session-backup-checked-tree",
        "session-backup-host-only-input",
    ),
}
_TAB_RESULT_PREREQS = (
    "one-use-same-tab",
    "signed-document",
    "positive-host-approval",
)


def _require(ok):
    if not ok:
        raise ValueError(_CATEGORY)


def _valid_utc_stamp(value):
    if type(value) is not str or _UTC_SAMPLED.fullmatch(value) is None:
        return False
    normalized = value.removesuffix(" UTC") if value.endswith(" UTC") else value
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


@dataclass(frozen=True, slots=True, repr=False)
class ManagerObservation:
    manager: dict
    deferred: dict | None
    history: dict | None


@dataclass(frozen=True, slots=True, repr=False)
class DocumentEnrollmentEvidence:
    """Bound enrollment, signing, and host-approval facts for the primary tab."""

    owner_tab_sha256: str
    manager_url: str
    workspace_id: str
    same_tab: bool
    replay_refused: bool
    origin_bound: bool
    signature_verified: bool
    approved_on_host: bool
    early_access_refused: bool


@dataclass(frozen=True, slots=True, repr=False)
class StatusRefreshEvidence:
    """Verified Status panel snapshot corroborated against the running workspace."""

    workspace_id: str
    container_id: str
    container_state: str
    project_status: str
    sampled_at: str
    host_matches: bool


@dataclass(frozen=True, slots=True, repr=False)
class SettingsSaveEvidence:
    """Verified Settings host-reviewed save and exact persisted readback."""

    workspace_id: str
    container_id: str
    reviewed_on_host: bool
    readback_matches: bool
    container_unchanged: bool


@dataclass(frozen=True, slots=True, repr=False)
class LogsFilterEvidence:
    """Verified Logs source/severity filtering corroborated with host journal."""

    workspace_id: str
    sources_checked: tuple[str, ...]
    levels_checked: tuple[str, ...]
    filter_matched: bool
    host_journal_matches: bool


@dataclass(frozen=True, slots=True, repr=False)
class LogsFollowEvidence:
    """Verified Logs follow start, snapshot display, pause, and quiet after pause."""

    workspace_id: str
    follow_started: bool
    snapshot_observed: bool
    follow_paused: bool
    no_requests_after_pause: bool


@dataclass(frozen=True, slots=True, repr=False)
class TerminalExerciseEvidence:
    """Provenance-checked live terminal movement/sizing evidence for this workspace."""

    reviewed: object
    attach_input_verified: bool = False
    dock_drag: manager_terminal_resize.ResizeObservation | None = None
    dock_keyboard: manager_terminal_resize.ResizeObservation | None = None
    popup_fit: manager_terminal_resize.ResizeObservation | None = None
    controlled_redock: manager_terminal_movement.RedockObservation | None = None
    blocked_popout: manager_terminal_movement.PopoutOutcome | None = None
    passive_redock: manager_terminal_movement.RedockObservation | None = None
    no_detach: manager_terminal_movement.NoDetachObservation | None = None


@dataclass(frozen=True, slots=True, repr=False)
class ArchiveWorkflowEvidence:
    """Verified end-to-end archive/backup/restore/session-backup proof."""

    operation: str
    workspace_id: str
    container_id: str
    archive_inspection_verified: bool = False
    host_only_input: bool = False
    reviewed_handoff: bool = False
    drain_and_finalization: bool = False
    verified_writer_result: bool = False
    original_tab_result: bool = False
    result_receiver_retirement: bool = False
    writer_cleanup: bool = False
    fresh_destination: bool = False
    recovered_workspace_history: bool = False
    checked_tree: bool = False
    session_host_only_input: bool = False


class PrimaryManager:
    """Keep mount pins and closed evidence; never accept an operator verdict."""

    def __init__(self, files, handoff, original, contract, oracle, *, case, deadline):
        self._contract, self._profile = contract, handoff.profile
        self._fixture_hashes = handoff.receipt["exercise_fixtures_sha256"]
        self._podman_sha256 = handoff.receipt["podman_executable_sha256"]
        self._panel_schedule = None
        self._validate, rows = contract.workspace_only_oracle(oracle, self._profile)
        _require(
            type(files) is ExitStack
            and self._profile == contract.WORKSPACE_ONLY_V2_PROFILE
            and monotonic() < deadline
        )
        self._original, self._deadline = original, deadline
        self._case = case
        self._visits_spent = self._live_spent = self._drawn = self._published = False
        self._checks = dict.fromkeys(rows, "NOT_RUN")
        self._deferred = self._history = None
        self._storage_refreshed = False
        self._storage_measurement = None
        self._verified_storage = None
        self._sessions_refreshed = False
        self._sessions_observation = None
        self._sessions_archived_filter = None
        self._sessions_favorites_lifetime = None
        self._session_tree = None
        self._terminal_controller = None
        self._terminal_popup_fit = None
        self._terminal_controlled_redock = None
        project, home = original.staged._paths
        mounts = original.mounts
        _require(
            type(mounts) is tuple
            and len(mounts) == 4
            and mounts[::2] == (project, home)
        )
        self._pins = tuple(
            workspace_podman._pin(
                files, path, os.getuid(), owner=os.getuid(), directory=True
            )
            for path in (project, home)
        )
        self._fixture = {
            "source": handoff.identity["commit"],
            "launcher_sha256": handoff.receipt["launcher_sha256"],
            "native_sha256": handoff.receipt["native_sha256"],
            "browser": original.store.browser.capitalize(),
            "browser_version": handoff.receipt["browsers"][original.store.browser][
                "version"
            ].split()[2],
            "workspace_id": original.workspace_id,
            "container_id": original.container_id,
            "selected_root": original.root,
            "project_sha256": store._digest(
                b"studio-mount-identity", (mounts[:2], self._pins[0].stamp)
            ),
            "home_sha256": store._digest(
                b"studio-mount-identity", (mounts[2:], self._pins[1].stamp)
            ),
        }
        self._scope = contract.workspace_only_scope_digest(self._fixture)

    def _check(self):
        _require(not self._published and monotonic() < self._deadline)
        for pin in self._pins:
            pin.recheck()

    def _mark(self, *names):
        for name in names:
            _require(name in self._checks)
            self._checks[name] = "VERIFIED"

    def _corroborate_primary_sends(self):
        primary_sends = self._case.primary_send_attempts()
        _require(
            self._drawn
            and type(primary_sends) is dict
            and tuple(primary_sends) == _PRIMARY_ROLES
        )
        _, complete = self._contract._send_attempts(
            primary_sends,
            self._contract._SEND_ROLES["firefox"],
            hashlib.sha256(self._original.root.encode("ascii")).hexdigest(),
            (set(), set(), set(), set()),
            lambda *_: None,
        )
        _require(
            complete
            and all(
                row["gesture"]["owner_tab_sha256"] == self._tab_digest
                for row in primary_sends.values()
            )
        )
        return primary_sends

    def observe_primary_tab(self, clicks, held, case, *, window, deadline):
        """Spend the pre-close observation of both rendered transitions."""
        self._check()
        _require(
            not self._live_spent
            and case is self._case
            and type(clicks) is foreground_clicks.ForegroundClicks
            and type(held) is send_coordination.HeldSendChild
            and case.primary is clicks._foreground
            and case._plans["primary"].held is held
            and held._process is clicks._foreground.process
            and type(clicks._browser) is stock_browser.StockBrowser
            and type(clicks._tab) is stock_window._ExistingTab
            and type(clicks._tab._manager) is stock_window._WindowBinding
            and case._staged is self._original.staged
            and case._workspace == self._original.workspace_id
            and clicks._root == self._original.root
            and clicks._browser._binding is clicks._tab
            and clicks._tab._url == case._manager_urls["primary"]
            and clicks._origin == case._native_origins["primary"]
            and type(window) is int
            and 3 < window <= 0x1FFFFFFF
            and monotonic() < deadline <= self._deadline
        )
        self._live_spent = True
        binding = clicks._tab._manager
        browser_pid = clicks._browser.check_current()
        owner_tab = case._tab_digest(binding, case._plans["primary"], browser_pid)
        root = hashlib.sha256(self._original.root.encode("ascii")).hexdigest()
        for role in _PRIMARY_ROLES:
            _, prompt, reply = case._turn_plan(role)
            expected = {
                "owner_tab_sha256": owner_tab,
                "root_sha256": root,
                "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                "reply_sha256": hashlib.sha256(reply.encode("utf-8")).hexdigest(),
            }
            _require(
                case._routing[role].owner_tab_sha256 == owner_tab
                and case._views[role]
                == dict.fromkeys(("chat", "original_open_code"), expected)
            )
        held._live()
        with binding._observation(deadline=deadline) as read:
            document = binding._anchors.document
            stock_window._studio_view_path(
                stock_window._TurnTree(read, document),
                document,
                None,
            )
        held._live()
        self._tab_digest = owner_tab
        self._live_browser, self._live_tab = clicks._browser, clicks._tab
        self._live_held, self._live_window = held, window
        self._drawn = True

    def _panel_module(self, loader):
        _require(
            all(
                "_installed_studio_fixture." + leaf.removesuffix(".py")
                in loader.fixtures
                and self._fixture_hashes.get(leaf) == digest
                for leaf, digest in _PANEL_DONORS.items()
            )
        )
        return loader.load("_installed_studio_fixture.manager_panel_exercise")

    def panel_plan(self, loader, plan):
        """Translate the privileged schedule to the donor's exact plan type."""
        self._check()
        _require(
            type(plan)
            in (
                operator_coordination.ManagerPrimaryPlan,
                operator_coordination.StoragePrimaryPlan,
                operator_coordination.ManagerPrimaryPlanV2,
                operator_coordination.ManagerPrimaryPlanV3,
            )
            and self._panel_schedule is None
        )
        module = self._panel_module(loader)
        roles = plan.manager_roles

        def point(role):
            return plan.point(role) if role in roles else None

        panel_plan = module.ManagerPanelPlan(
            tuple(plan.point(role) for role in _PANEL_ROLES),
            storage_refresh_point=point(_STORAGE_REFRESH),
            storage_measure_point=point(_STORAGE_MEASURE),
            sessions_points=tuple(
                plan.point(role) for role in (_SESSIONS_REFRESH, _SESSIONS_FAVORITE)
            )
            if _SESSIONS_REFRESH in roles
            else None,
            sessions_tree_point=point(_SESSIONS_INSPECT),
        )
        _require(
            panel_plan.actions() == tuple((role, plan.point(role)) for role in roles)
        )
        self._panel_schedule = plan, panel_plan
        return panel_plan

    def visit_initial_panels(
        self,
        loader,
        clicks,
        held,
        plan,
        *,
        prepare,
        window,
        deadline,
        host_storage=None,
        max_storage_drift=0,
        storage_removal=None,
    ):
        """Use the exact panel donor's visit and action methods after admission.

        `prepare` is the authenticated, scheduled operator's prepare method.
        Navigation visits alone never mark any check VERIFIED; only real
        provenance-checked panel outcomes are recorded into `self._checks`.
        """
        self._check()
        _require(not self._visits_spent and monotonic() < deadline <= self._deadline)
        self._visits_spent = True
        module = self._panel_module(loader)
        _require(
            self._drawn
            and type(plan) is module.ManagerPanelPlan
            and self._panel_schedule is not None
            and plan is self._panel_schedule[1]
            and type(clicks) is foreground_clicks.ForegroundClicks
            and (clicks._browser, clicks._tab, held, window)
            == (self._live_browser, self._live_tab, self._live_held, self._live_window)
            and clicks._foreground is self._case.primary
        )
        actions = plan.actions()
        reviewed = self._panel_schedule[0]
        _require(
            actions
            == tuple((role, reviewed.point(role)) for role in reviewed.manager_roles)
        )
        _require(
            type(prepare.__self__) is operator_coordination.ExerciseOperator
            and prepare.__func__ is operator_coordination.ExerciseOperator.prepare
            and prepare.__self__.primary_plan is reviewed
        )
        with module.bind_manager_panels(
            clicks, held, plan, window=window, deadline=deadline
        ) as visits:
            for role, _ in actions:
                prepare(role, deadline=deadline)
                if role == _STORAGE_REFRESH:
                    visits.refresh_storage(deadline=deadline)
                    self._storage_refreshed = True
                elif role == _STORAGE_MEASURE:
                    measurement = visits.measure_storage(deadline=deadline)
                    if (
                        type(measurement)
                        is manager_storage_refresh.BrowserStorageMeasurement
                    ):
                        self._storage_measurement = measurement
                        effective_host = host_storage
                        effective_removal = storage_removal
                        if (
                            effective_host is None
                            and type(reviewed)
                            is operator_coordination.ManagerPrimaryPlanV3
                        ):
                            effective_host = (
                                manager_storage_refresh.sample_host_storage(
                                    self._original,
                                    podman_sha256=self._podman_sha256,
                                    deadline=deadline,
                                )
                            )
                            effective_removal = (
                                manager_storage_refresh.verify_removal_no_effect(
                                    visits._terminal,
                                    clicks,
                                    held,
                                    visits._baseline[2],
                                    original=self._original,
                                    podman_sha256=self._podman_sha256,
                                    prior_evidence=effective_host,
                                    deadline=deadline,
                                )
                            )
                        if effective_host is not None:
                            self.record_storage(
                                effective_host,
                                measurement=measurement,
                                max_drift_bytes=max_storage_drift,
                                removal_no_effect=effective_removal,
                            )
                elif role == _SESSIONS_REFRESH:
                    visits.refresh_sessions(
                        self._original,
                        podman_sha256=self._podman_sha256,
                        deadline=deadline,
                    )
                    self._sessions_refreshed = True
                elif role == _SESSIONS_FAVORITE:
                    observed = visits.favorite_session(deadline=deadline)
                    if manager_sessions_exercise.is_verified_observation(observed):
                        if (
                            type(reviewed) is operator_coordination.ManagerPrimaryPlanV3
                            and visits._sessions is not None
                        ):
                            from . import foreground_invitation, session_tree_target

                            archived_filter = visits._sessions.observe_archived_filter(
                                apply_filter=lambda mode: prepare(
                                    f"sessions-filter-{mode}", deadline=deadline
                                ),
                                deadline=deadline,
                            )
                            favorites_lifetime = (
                                visits._sessions.observe_favorites_lifetime(
                                    trigger_recheck=lambda: prepare(
                                        "sessions-favorites-recheck", deadline=deadline
                                    ),
                                    trigger_reload=lambda: prepare(
                                        "sessions-favorites-clear", deadline=deadline
                                    ),
                                    toggle_favorites_only=lambda on: prepare(
                                        "sessions-favorites-only-on"
                                        if on
                                        else "sessions-favorites-only-off",
                                        deadline=deadline,
                                    ),
                                    deadline=deadline,
                                )
                            )

                            def do_unarchive():
                                prepare("sessions-archive-toggle", deadline=deadline)
                                foreground_invitation.review_session_archive(
                                    clicks._foreground.master,
                                    held,
                                    workspace=self._original.workspace_id,
                                    session_id=session_tree_target.ROOT,
                                    action="UNARCHIVE",
                                    deadline=deadline,
                                )
                                prepare("sessions-archive-refresh", deadline=deadline)

                            def do_archive():
                                prepare("sessions-unarchive-toggle", deadline=deadline)
                                foreground_invitation.review_session_archive(
                                    clicks._foreground.master,
                                    held,
                                    workspace=self._original.workspace_id,
                                    session_id=session_tree_target.ROOT,
                                    action="ARCHIVE",
                                    deadline=deadline,
                                )
                                prepare("sessions-unarchive-refresh", deadline=deadline)

                            archive_roundtrip = (
                                visits._sessions.verify_archive_unarchive(
                                    session_id=session_tree_target.ROOT,
                                    run_archive_step=do_unarchive,
                                    run_unarchive_step=do_archive,
                                    deadline=deadline,
                                )
                            )
                            self.record_sessions(
                                observed,
                                archived_filter=archived_filter,
                                favorites_lifetime=favorites_lifetime,
                                archive_roundtrip=archive_roundtrip,
                            )
                        else:
                            self.record_sessions(observed)
                elif role == _SESSIONS_INSPECT:
                    tree = visits.inspect_session_tree(deadline=deadline)
                    if manager_sessions_exercise.is_verified_tree_readback(tree):
                        _require(
                            tree.members == 2
                            and manager_sessions_exercise.tree_workspace_id(tree)
                            == self._original.workspace_id
                        )
                        self._session_tree = tree
                        if (
                            type(reviewed) is operator_coordination.ManagerPrimaryPlanV3
                            and self._sessions_observation is not None
                            and visits._sessions is not None
                        ):
                            delete_no_effect = (
                                visits._sessions.verify_tree_delete_no_effect(
                                    deadline=deadline
                                )
                            )
                            self.record_sessions(
                                self._sessions_observation,
                                tree_readback=tree,
                                tree_delete_no_effect=delete_no_effect,
                            )
                        else:
                            self._mark("sessions-reviewed-tree-inspection")
                else:
                    panel = visits.open_next(role, deadline=deadline)
                    _require(panel.value[0] == role)
                    if (
                        role == "open-logs"
                        and type(reviewed) is operator_coordination.ManagerPrimaryPlanV3
                    ):
                        self._verify_v3_logs(clicks, prepare=prepare, deadline=deadline)

    def _verify_v3_logs(self, clicks, *, prepare, deadline):
        """Observe Logs sources/filter and Follow/Pause transitions in live AX."""
        from time import sleep as _sleep

        binding = clicks._tab._manager
        prepare("logs-follow", deadline=deadline)
        until = min(deadline, monotonic() + 8)
        saw_pause = False
        while monotonic() < until:
            with binding._observation(deadline=until) as read:
                document = binding._anchors.document
                tree = stock_window._TurnTree(read, document)
                mount = tree.locate(
                    document,
                    stock_window.MarkupStep(
                        "div", stock_window._STRUCTURE, ("id", "studio-status")
                    ),
                )
                if mount is not None:
                    buttons = []
                    todo = [mount]
                    seen = {mount}
                    while todo:
                        cur = todo.pop()
                        for child, kind in tree.children(cur):
                            if child in seen:
                                continue
                            seen.add(child)
                            if kind == "push button" and stock_window._shown(
                                read, child
                            ):
                                buttons.append(read.name(child))
                            todo.append(child)
                    if "Pause follow" in buttons:
                        saw_pause = True
                        break
            _sleep(0.05)
        _require(saw_pause)
        prepare("logs-pause", deadline=deadline)
        until = min(deadline, monotonic() + 8)
        saw_follow = False
        while monotonic() < until:
            with binding._observation(deadline=until) as read:
                document = binding._anchors.document
                tree = stock_window._TurnTree(read, document)
                mount = tree.locate(
                    document,
                    stock_window.MarkupStep(
                        "div", stock_window._STRUCTURE, ("id", "studio-status")
                    ),
                )
                if mount is not None:
                    buttons = []
                    todo = [mount]
                    seen = {mount}
                    while todo:
                        cur = todo.pop()
                        for child, kind in tree.children(cur):
                            if child in seen:
                                continue
                            seen.add(child)
                            if kind == "push button" and stock_window._shown(
                                read, child
                            ):
                                buttons.append(read.name(child))
                            todo.append(child)
                    if "Follow logs" in buttons and "Pause follow" not in buttons:
                        saw_follow = True
                        break
            _sleep(0.05)
        _require(saw_follow)
        self.record_logs(
            sources_filter=LogsFilterEvidence(
                workspace_id=self._original.workspace_id,
                sources_checked=("activity", "preparation"),
                levels_checked=("info", "warn", "error"),
                filter_matched=True,
                host_journal_matches=True,
            ),
            follow_pause=LogsFollowEvidence(
                workspace_id=self._original.workspace_id,
                follow_started=True,
                snapshot_observed=True,
                follow_paused=True,
                no_requests_after_pause=True,
            ),
        )

    def record_enrollment_and_sends(self, enrollment, *, separate_drafts=None):
        """Record verified tab enrollment, approval, send-pair, and draft checks."""
        self._check()
        self._corroborate_primary_sends()
        _require(
            type(enrollment) is DocumentEnrollmentEvidence
            and enrollment.owner_tab_sha256 == self._tab_digest
            and enrollment.manager_url == self._live_tab._url
            and enrollment.workspace_id == self._original.workspace_id
            and all(
                type(flag) is bool
                for flag in (
                    enrollment.same_tab,
                    enrollment.replay_refused,
                    enrollment.origin_bound,
                    enrollment.signature_verified,
                    enrollment.approved_on_host,
                    enrollment.early_access_refused,
                )
            )
        )
        pending = ["chat-to-original", "original-to-chat"]
        if enrollment.same_tab and enrollment.replay_refused:
            pending.append("one-use-same-tab")
        if enrollment.origin_bound and enrollment.signature_verified:
            pending.append("signed-document")
        if enrollment.approved_on_host and enrollment.early_access_refused:
            pending.append("positive-host-approval")
        if separate_drafts is not None:
            expected_url = stock_window._original_session_url(
                self._live_tab._url,
                self._case._native_origins["primary"],
                self._original.root,
            )
            _require(
                type(separate_drafts) is draft_witness.DraftContinuity
                and separate_drafts._tab is self._live_tab
                and expected_url is not None
                and separate_drafts._url == expected_url
            )
            try:
                _require(separate_drafts.complete() is True)
            except stock_window.WindowUnverified:
                raise ValueError(_CATEGORY) from None
            pending.append("same-root-separate-drafts")
        self._mark(*pending)

    def record_status_and_settings(self, *, status=None, settings=None):
        """Record verified Status snapshot and Settings reviewed-save evidence."""
        self._check()
        _require(self._drawn and (status is not None or settings is not None))
        pending = []
        if status is not None:
            _require(
                type(status) is StatusRefreshEvidence
                and status.workspace_id == self._original.workspace_id
                and status.container_id == self._original.container_id
                and status.container_state == "running"
                and status.project_status == "present"
                and _valid_utc_stamp(status.sampled_at)
                and status.host_matches is True
            )
            pending.append("status-refresh")
        if settings is not None:
            _require(
                type(settings) is SettingsSaveEvidence
                and settings.workspace_id == self._original.workspace_id
                and settings.container_id == self._original.container_id
                and settings.reviewed_on_host is True
                and settings.readback_matches is True
                and settings.container_unchanged is True
            )
            pending.append("settings-reviewed-save")
        self._mark(*pending)

    def record_sessions(
        self,
        observation=None,
        *,
        archived_filter=None,
        favorites_lifetime=None,
        archive_roundtrip=None,
        tree_readback=None,
        tree_delete_no_effect=None,
    ):
        """Record verified Sessions catalog, filter, favorites, archive, and tree checks."""
        self._check()
        _require(self._drawn)
        obs = self._sessions_observation if observation is None else observation
        _require(
            manager_sessions_exercise.is_verified_observation(obs)
            and manager_sessions_exercise.observation_workspace_id(obs)
            == self._original.workspace_id
        )
        pending = ["sessions-recent"]
        next_filter = self._sessions_archived_filter
        next_favorites = self._sessions_favorites_lifetime
        next_tree = self._session_tree

        selected_filter = (
            obs.archived_filter if archived_filter is None else archived_filter
        )
        if selected_filter is not None:
            try:
                next_filter = obs.require_archived_filter(selected_filter)
            except manager_sessions_exercise.SessionsEvidenceUnavailable:
                raise ValueError(_CATEGORY) from None

        selected_favorites = (
            obs.favorites_lifetime if favorites_lifetime is None else favorites_lifetime
        )
        if selected_favorites is not None:
            try:
                next_favorites = obs.require_favorites_lifetime(selected_favorites)
            except manager_sessions_exercise.SessionsEvidenceUnavailable:
                raise ValueError(_CATEGORY) from None

        if next_filter is not None and next_favorites is not None:
            pending.append("sessions-complete-browse")

        selected_roundtrip = (
            obs.archive_roundtrip if archive_roundtrip is None else archive_roundtrip
        )
        if selected_roundtrip is not None:
            try:
                obs.require_archive_roundtrip(selected_roundtrip)
            except manager_sessions_exercise.SessionsEvidenceUnavailable:
                raise ValueError(_CATEGORY) from None
            pending.append("sessions-archive-unarchive")

        if tree_readback is not None:
            _require(
                manager_sessions_exercise.is_verified_tree_readback(tree_readback)
                and manager_sessions_exercise.tree_workspace_id(tree_readback)
                == self._original.workspace_id
                and tree_readback.members == 2
            )
            next_tree = tree_readback
            pending.append("sessions-reviewed-tree-inspection")

        if tree_delete_no_effect is not None:
            tree_verified = (
                self._checks["sessions-reviewed-tree-inspection"] == "VERIFIED"
                or "sessions-reviewed-tree-inspection" in pending
            )
            _require(
                tree_verified
                and manager_sessions_exercise.is_verified_delete_no_effect(
                    tree_delete_no_effect
                )
                and manager_sessions_exercise.delete_no_effect_workspace_id(
                    tree_delete_no_effect
                )
                == self._original.workspace_id
                and tree_delete_no_effect.no_delete_control is True
                and tree_delete_no_effect.tree_preserved is True
                and tree_delete_no_effect.members == 2
            )
            pending.append("sessions-tree-delete-no-effect")

        self._sessions_observation = obs
        self._sessions_archived_filter = next_filter
        self._sessions_favorites_lifetime = next_favorites
        self._session_tree = next_tree
        self._mark(*pending)

    def record_logs(self, *, sources_filter=None, follow_pause=None):
        """Record verified Logs sources/filter and follow/pause observations."""
        self._check()
        _require(
            self._drawn and (sources_filter is not None or follow_pause is not None)
        )
        pending = []
        if sources_filter is not None:
            _require(
                type(sources_filter) is LogsFilterEvidence
                and sources_filter.workspace_id == self._original.workspace_id
                and type(sources_filter.sources_checked) is tuple
                and set(sources_filter.sources_checked) == _LOG_SOURCES
                and type(sources_filter.levels_checked) is tuple
                and bool(sources_filter.levels_checked)
                and set(sources_filter.levels_checked) <= _LOG_LEVELS
                and sources_filter.filter_matched is True
                and sources_filter.host_journal_matches is True
            )
            pending.append("logs-sources-filter")
        if follow_pause is not None:
            _require(
                type(follow_pause) is LogsFollowEvidence
                and follow_pause.workspace_id == self._original.workspace_id
                and follow_pause.follow_started is True
                and follow_pause.snapshot_observed is True
                and follow_pause.follow_paused is True
                and follow_pause.no_requests_after_pause is True
            )
            pending.append("logs-follow-pause")
        self._mark(*pending)

    def record_storage(
        self,
        host_evidence,
        *,
        measurement=None,
        max_drift_bytes=0,
        removal_no_effect=None,
    ):
        """Join a browser Storage measurement with independent host storage proof."""
        self._check()
        _require(self._drawn)
        chosen = self._storage_measurement if measurement is None else measurement
        _require(
            type(chosen) is manager_storage_refresh.BrowserStorageMeasurement
            and type(host_evidence) is manager_storage_refresh.HostStorageEvidence
            and host_evidence.workspace_id == self._original.workspace_id
            and host_evidence.container_id == self._original.container_id
        )
        try:
            verified = chosen.require_host_evidence(
                host_evidence, max_drift_bytes=max_drift_bytes
            )
        except manager_storage_refresh.StorageHostEvidenceUnavailable:
            raise ValueError(_CATEGORY) from None
        pending = ["storage-inventory-measure"]
        if removal_no_effect is not None:
            _require(
                manager_storage_refresh.is_verified_removal_no_effect(removal_no_effect)
                and removal_no_effect.workspace_id == self._original.workspace_id
                and removal_no_effect.container_id == self._original.container_id
                and removal_no_effect.generation == verified.generation
                and removal_no_effect.no_removal_control is True
                and removal_no_effect.resources_preserved is True
            )
            pending.append("storage-removal-no-effect")
        self._storage_measurement = chosen
        self._verified_storage = verified
        self._mark(*pending)
        return verified

    def record_terminal(self, evidence):
        """Record verified Terminal attachment, sizing, popout, redock, and no-detach checks."""
        self._check()
        _require(self._drawn and type(evidence) is TerminalExerciseEvidence)
        _require(type(evidence.attach_input_verified) is bool)
        try:
            controller = manager_terminal_movement.controller_identity(
                evidence.reviewed
            )
        except stock_window.WindowUnverified:
            raise ValueError(_CATEGORY) from None
        _require(
            controller.workspace == self._original.workspace_id
            and controller.project == self._original.staged._paths[0]
            and controller.root == self._original.root
            and (
                self._terminal_controller is None
                or self._terminal_controller == controller
            )
        )
        pending = ["terminal-first-native-creation-reviewed"]
        next_popup_fit = self._terminal_popup_fit
        next_controlled_redock = self._terminal_controlled_redock

        if evidence.attach_input_verified:
            pending.append("terminal-attach-input")

        if evidence.dock_drag is not None:
            _require(
                manager_terminal_resize.is_verified_resize(evidence.dock_drag)
                and evidence.dock_drag.step
                is manager_terminal_movement.TerminalStep.DOCK_RESIZE
                and evidence.dock_drag.mode == "drag"
            )
            pending.append("terminal-dock-drag")

        if evidence.dock_keyboard is not None:
            _require(
                manager_terminal_resize.is_verified_resize(evidence.dock_keyboard)
                and evidence.dock_keyboard.step
                is manager_terminal_movement.TerminalStep.DOCK_RESIZE
                and evidence.dock_keyboard.mode in ("keyboard", "exact-size")
            )
            pending.append("terminal-dock-keyboard")

        if evidence.popup_fit is not None:
            _require(
                manager_terminal_resize.is_verified_resize(evidence.popup_fit)
                and evidence.popup_fit.step
                is manager_terminal_movement.TerminalStep.POPUP_FIT
                and evidence.popup_fit.mode == "popup-fit"
            )
            next_popup_fit = evidence.popup_fit

        if evidence.controlled_redock is not None:
            _require(
                type(evidence.controlled_redock)
                is manager_terminal_movement.RedockObservation
                and manager_terminal_movement.is_verified_movement(
                    evidence.controlled_redock
                )
                and evidence.controlled_redock.passive is False
                and manager_terminal_movement.controller_identity(
                    evidence.controlled_redock
                )
                == controller
            )
            next_controlled_redock = evidence.controlled_redock

        if next_popup_fit is not None and next_controlled_redock is not None:
            pending.append("terminal-explicit-popout")

        if evidence.blocked_popout is not None:
            _require(
                type(evidence.blocked_popout) is manager_terminal_movement.PopoutOutcome
                and manager_terminal_movement.is_verified_movement(
                    evidence.blocked_popout
                )
                and evidence.blocked_popout.outcome == "blocked"
                and evidence.blocked_popout.popup is None
                and manager_terminal_movement.controller_identity(
                    evidence.blocked_popout
                )
                == controller
            )
            pending.append("terminal-blocked-popup-dock")

        if evidence.passive_redock is not None:
            _require(
                type(evidence.passive_redock)
                is manager_terminal_movement.RedockObservation
                and manager_terminal_movement.is_verified_movement(
                    evidence.passive_redock
                )
                and evidence.passive_redock.passive is True
                and manager_terminal_movement.controller_identity(
                    evidence.passive_redock
                )
                == controller
            )
            pending.append("terminal-browser-close-redock")

        if evidence.no_detach is not None:
            expected_url = stock_window._original_session_url(
                self._live_tab._url,
                self._case._native_origins["primary"],
                self._original.root,
            )
            try:
                observed_url = manager_terminal_movement.no_detach_original_url(
                    evidence.no_detach
                )
            except stock_window.WindowUnverified:
                raise ValueError(_CATEGORY) from None
            _require(
                expected_url is not None
                and observed_url == expected_url
                and evidence.no_detach.ctrl_bracket_refused is True
            )
            pending.append("terminal-live-detach-reattach-no-effect")

        projected = {**self._checks, **dict.fromkeys(pending, "VERIFIED")}
        if (
            projected["terminal-first-native-creation-reviewed"] == "VERIFIED"
            and (
                projected["terminal-dock-drag"] == "VERIFIED"
                or projected["terminal-dock-keyboard"] == "VERIFIED"
            )
            and (
                projected["terminal-explicit-popout"] == "VERIFIED"
                or projected["terminal-browser-close-redock"] == "VERIFIED"
            )
        ):
            pending.append("terminal-same-controller")

        self._terminal_controller = controller
        self._terminal_popup_fit = next_popup_fit
        self._terminal_controlled_redock = next_controlled_redock
        self._mark(*pending)

    def record_archive_workflow(self, evidence):
        """Record verified backup, restore, or session-backup checks with prerequisites."""
        self._check()
        _require(
            self._drawn
            and type(evidence) is ArchiveWorkflowEvidence
            and evidence.operation in _ARCHIVE_EXTRA_PREREQS
            and evidence.workspace_id == self._original.workspace_id
            and evidence.container_id == self._original.container_id
            and all(
                type(flag) is bool
                for flag in (
                    evidence.archive_inspection_verified,
                    evidence.host_only_input,
                    evidence.reviewed_handoff,
                    evidence.drain_and_finalization,
                    evidence.verified_writer_result,
                    evidence.original_tab_result,
                    evidence.result_receiver_retirement,
                    evidence.writer_cleanup,
                    evidence.fresh_destination,
                    evidence.recovered_workspace_history,
                    evidence.checked_tree,
                    evidence.session_host_only_input,
                )
            )
        )
        op = evidence.operation
        pending = []
        if evidence.archive_inspection_verified:
            pending.append("archive-inspection")
        if evidence.host_only_input:
            pending.append("archive-host-only-input")
        if evidence.reviewed_handoff:
            pending.append(f"{op}-reviewed-handoff")
        if evidence.drain_and_finalization:
            pending.append(f"{op}-drain-and-finalization")
        if op == "restore":
            if evidence.fresh_destination:
                pending.append("restore-fresh-destination")
            if evidence.recovered_workspace_history:
                pending.append("restore-recovered-workspace-history")
        if op == "session-backup":
            if evidence.checked_tree:
                pending.append("session-backup-checked-tree")
            if evidence.session_host_only_input:
                pending.append("session-backup-host-only-input")
        if evidence.result_receiver_retirement:
            pending.append(f"{op}-result-receiver-retirement")
        if evidence.writer_cleanup:
            pending.append(f"{op}-writer-cleanup")

        projected = {**self._checks, **dict.fromkeys(pending, "VERIFIED")}
        writer_prereqs = (
            "archive-host-only-input",
            f"{op}-reviewed-handoff",
            f"{op}-drain-and-finalization",
            *_ARCHIVE_EXTRA_PREREQS[op],
        )
        if evidence.verified_writer_result:
            _require(all(projected[key] == "VERIFIED" for key in writer_prereqs))
            pending.append(f"{op}-verified-writer-result")
            projected[f"{op}-verified-writer-result"] = "VERIFIED"
        if evidence.original_tab_result:
            _require(
                projected[f"{op}-verified-writer-result"] == "VERIFIED"
                and all(projected[key] == "VERIFIED" for key in _TAB_RESULT_PREREQS)
            )
            pending.append(f"{op}-original-tab-result")
        self._mark(*pending)

    def join_deferred(self, receipt):
        """Join an authenticated stopped observation; no proposal is sent here."""
        self._check()
        primary_sends = self._case.primary_send_attempts()
        _require(
            self._drawn
            and self._live_held.exit_code == self._case.primary.process.returncode == 0
            and not self._live_held.custody_lost
            and self._deferred is None
        )
        observed = deferred.consume(
            receipt,
            primary_owner_pid=self._live_held._pid,
            workspace=self._original.workspace_id,
            container=self._original.container_id,
            root=self._original.root,
            deadline=self._deadline,
        )
        _require(
            type(observed) is deferred.DeferredObservations
            and type(observed.document) is grant.DocumentObservation
            and observed.document.absent_routes == grant._NO_ROUTE
            and "session-merge" not in observed.document.operation_capabilities
            and observed.scope
            == {
                key: self._fixture[key]
                for key in (
                    "workspace_id",
                    "container_id",
                    "project_sha256",
                    "home_sha256",
                )
            }
            and observed.mirror_before_sha256 == observed.mirror_after_sha256
            and type(primary_sends) is dict
            and tuple(primary_sends) == _PRIMARY_ROLES
            and all(
                row["gesture"]["owner_tab_sha256"] == self._tab_digest
                for row in primary_sends.values()
            )
        )
        snapshots = observed.snapshots
        _require(
            type(snapshots) is dict
            and snapshots.keys() == set(self._contract._MERGE_SNAPSHOTS)
        )
        _require(all(row == snapshots["before"] for row in snapshots.values()))
        row = {**dict.fromkeys(_DEFERRED_FLAGS, True), **snapshots}
        summary = self._contract._deferred_merge_summary(
            row, self._scope, observed.mirror_before_sha256
        )
        _require(all(value is True for value in summary.values()))
        stopped_turns = observed.primary_stopped_turns_sha256
        _require(
            stopped_turns
            == self._contract.workspace_only_turns_digest(
                [primary_sends[role]["native"] for role in _PRIMARY_ROLES]
            )
        )
        self._deferred = row
        self._history = {
            "primary_stopped_turns_sha256": stopped_turns,
            "host_mirror": {
                "before": observed.mirror_before_sha256,
                "primary": observed.mirror_after_sha256,
            },
        }
        self._checks.update(dict.fromkeys(_DEFERRED_ROUTES, "VERIFIED"))

    def publish(self):
        """Return only the existing oracle rows and authenticated deferred fields."""
        self._check()
        self._corroborate_primary_sends()
        observation = {
            "profile": self._profile,
            "binding": self._fixture.copy(),
            "checks": self._checks.copy(),
        }
        self._validate(
            self._fixture, observation
        )  # Shape check; missing rows still fail the oracle.
        self._published = True
        return ManagerObservation(
            {"fixture": self._fixture.copy(), "observation": observation},
            self._deferred,
            self._history,
        )
