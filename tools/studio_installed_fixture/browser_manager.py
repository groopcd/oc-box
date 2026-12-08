"""Join manager evidence for the original primary browser and workspace."""

from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import os
from time import monotonic

from oc_box import workspace_podman

from . import deferred_merge_grant as grant
from . import deferred_merge_inputs as deferred
from . import deferred_merge_store as store
from . import foreground_clicks, operator_coordination, send_coordination
from . import stock_browser, stock_window


_CATEGORY = "installed-primary-manager-evidence-unverified"
_PANEL_ROLES = ("open-sessions", "open-logs", "open-storage", "open-terminals")
_REVIEWED_PANEL_DONOR = (
    "897756f14425905ef64c818284a539e1bdc2189445e4ac87c4af76ce0def26d5"
)
_DEFERRED_ROUTES = (
    "session-merge-route-not-offered",
    "session-merge-capability-not-offered",
)
_DEFERRED_FLAGS = (
    "stale_proposal_refused_before_dispatch",
    "forged_proposal_refused_before_dispatch",
)
_PRIMARY_ROLES = ("primary", "primary_original_open_code")


def _require(ok):
    if not ok:
        raise ValueError(_CATEGORY)


@dataclass(frozen=True, slots=True, repr=False)
class ManagerObservation:
    manager: dict
    deferred: dict | None
    history: dict | None


class PrimaryManager:
    """Keep mount pins and closed evidence; never accept an operator verdict."""

    def __init__(self, files, handoff, original, contract, oracle, *, case, deadline):
        self._contract, self._profile = contract, handoff.profile
        self._fixture_hashes = handoff.receipt["exercise_fixtures_sha256"]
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
        # Native/provider corroboration happens at publication. This is not
        # the separate draft, invitation replay, or early-approval trial.

    def visit_initial_panels(
        self, loader, clicks, held, plan, *, prepare, window, deadline
    ):
        """Use 062776a's four fixed initial visits after supervisor admission.

        `prepare` is the authenticated, scheduled operator's prepare method.
        Initial cards prove visits only; none of the current v2 rows is a visit.
        """
        self._check()
        _require(not self._visits_spent and monotonic() < deadline <= self._deadline)
        self._visits_spent = True
        member = "_installed_studio_fixture.manager_panel_exercise"
        _require(
            member in loader.fixtures
            and self._fixture_hashes.get("manager_panel_exercise.py")
            == _REVIEWED_PANEL_DONOR
        )
        module = loader.load(member)
        _require(
            self._drawn
            and type(plan) is module.ManagerPanelPlan
            and type(clicks) is foreground_clicks.ForegroundClicks
            and (clicks._browser, clicks._tab, held, window)
            == (self._live_browser, self._live_tab, self._live_held, self._live_window)
            and clicks._foreground is self._case.primary
        )
        actions = plan.actions()
        _require(tuple(role for role, _ in actions) == _PANEL_ROLES)
        _require(
            type(prepare.__self__) is operator_coordination.ExerciseOperator
            and prepare.__func__ is operator_coordination.ExerciseOperator.prepare
        )
        with module.bind_manager_panels(
            clicks, held, plan, window=window, deadline=deadline
        ) as visits:
            for role, _ in actions:
                prepare(role, deadline=deadline)
                panel = visits.open_next(role, deadline=deadline)
                _require(panel.value[0] == role)

    def join_deferred(self, observed):
        """Join an authenticated stopped observation; no proposal is sent here."""
        self._check()
        primary_sends = self._case.primary_send_attempts()
        _require(
            self._drawn
            and self._live_held.exit_code == self._case.primary.process.returncode == 0
            and not self._live_held.custody_lost
            and self._deferred is None
            and type(observed) is deferred.DeferredObservations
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
        primary_sends = self._case.primary_send_attempts()
        _require(self._drawn and tuple(primary_sends) == _PRIMARY_ROLES)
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
