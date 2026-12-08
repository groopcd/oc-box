"""Bounded stock Sessions refresh and document-favorite observation."""

from dataclasses import dataclass
from time import monotonic, sleep

from . import manager_session_metadata as metadata, manager_sessions_actions as ui
from . import provider_profile, stock_window as ax, xorg_click_broker
from .x11_delivery import Target
from .xorg_click_trace import RoutedClick


_FAVORITE_SECONDS = 4


class SessionsEvidenceUnavailable(ValueError):
    """A missing live observation or action must not count as acceptance."""


@dataclass(frozen=True, slots=True)
class SessionsObservation:
    """Verified metadata and one favorite toggle on this document only."""

    rows: int
    archived_rows: int
    child_rows: int

    def require_archived_filter(self):
        raise SessionsEvidenceUnavailable(
            "stock-sessions-archived-option-trace-unavailable"
        )

    def require_favorites_lifetime(self):
        raise SessionsEvidenceUnavailable(
            "stock-sessions-favorites-lifetime-unverified"
        )


@dataclass(frozen=True, slots=True)
class SessionTreeReadback:
    """Count of exact host-rendered archived members matched to SQLite."""

    members: int


class SessionsSequence:
    """One admitted Storage-independent sequence under the same panel visits."""

    def __init__(self, visits, original, *, podman_sha256):
        ui.require(
            type(original) is metadata.PreparedSendWorkspace
            and original.root
            == visits._clicks._root
            == provider_profile._ROOT
            == ui._FIXTURE_ROOT
            and provider_profile.SEED_TITLE == ui._FIXTURE_TITLE
            and original.store is not None
            and getattr(visits._held, "_studio_panels_ready", False) is True
        )
        from . import foreground_controls, workspace_release_coordination as release

        controls = visits._clicks._foreground._controls
        broker = visits._clicks._channel
        ui.require(
            type(controls) is foreground_controls.ParentForegroundControls
            and type(broker) is xorg_click_broker.ActorActionBroker
            and broker._case.name == controls._browser
            and controls._role == "primary"
            and controls.held is visits._held
            and controls._scope.workspace_sha256
            == release._digest(original.workspace_id)
            and controls._scope.container_sha256
            == release._digest(original.container_id)
            and controls._scope.root_sha256 == release._digest(original.root)
            and release._sha(podman_sha256)
        )
        self.visits, self.original = visits, original
        self._controls, self._scope = controls, controls._scope
        self._broker = broker
        self._podman_sha256 = podman_sha256
        self._initial = visits._baseline[2]
        self._rendered = self._metadata = None
        self._refresh_spent = self._favorite_spent = False
        self._tree_spent = False
        self._tree_view = None

    def _guard(self):
        visits = self.visits
        visits._live()
        visits._terminal._current()
        ui.require(
            visits._clicks._channel is self._broker
            and not self._broker._closed
            and not self._broker._busy
            and visits._clicks._foreground._controls is self._controls
            and self._controls.held is visits._held
            and self._controls._scope is self._scope
        )
        self._broker._owned()
        self._controls._owned()

    def _snapshot(self, deadline):
        self._guard()
        with metadata.pinned_engine(
            self.original, podman_sha256=self._podman_sha256
        ) as engine:
            rows = metadata.sample(self.original, engine, deadline=deadline)
        self._guard()
        return rows

    def _read(self, deadline, *, inspect=False):
        visits = self.visits
        witness = visits._terminal
        self._guard()
        with witness._binding._observation(deadline=deadline) as read:
            document = witness._anchors.document
            tree = ax._TurnTree(read, document)
            path, state = ui.panel(tree, document, witness._original)
            view, mount, card, heading, button, notice = path
            ui.require(
                view == witness._root_path
                and (mount, card, heading, (button,)) == self._initial[:4]
                and notice == self._initial[4][0]
            )
            result = (
                ui.catalog(
                    tree,
                    card,
                    self.original.root,
                    seed_title=provider_profile.SEED_TITLE,
                    inspect=inspect,
                )
                if state == ui.DONE
                else None
            )
        self._guard()
        return path, state, result

    def _click(self, route, point, deadline):
        visits = self.visits
        routed = route(point, window=visits._window, deadline=deadline)
        ui.require(
            type(routed) is RoutedClick
            and type(routed.target) is Target
            and (routed.target.pid, routed.target.window)
            == (visits._terminal._tab._child.pid, visits._window)
            and (routed.target.root_x, routed.target.root_y) == point
        )

    def refresh(self, point, *, deadline):
        ui.require(not self._refresh_spent)
        self._refresh_spent = True
        self._metadata = self._snapshot(deadline)
        initial = self._read(deadline)
        ui.require(initial[1] == ui.IDLE and self._read(deadline) == initial)
        self._click(self.visits._clicks.sessions_refresh, point, deadline)
        until = min(deadline, monotonic() + 9)
        expected = tuple(row.cells() for row in self._metadata.rows)
        while monotonic() < until:
            rendered = self._read(until)
            ui.require(rendered[0] == initial[0])
            if rendered[1] == ui.DONE:
                _, rows, favorite = rendered[2]
                ui.require(
                    rows == expected
                    and not favorite[-1]
                    and self._read(until) == rendered
                    and self._snapshot(deadline) == self._metadata
                )
                self._rendered = rendered
                return
            sleep(min(0.025, max(0, until - monotonic())))
        raise ax.WindowUnverified("stock-sessions-view-unverified")

    def inspect_tree(self, point, *, deadline):
        ui.require(
            not self._tree_spent and self._favorite_spent and self._rendered is not None
        )
        self._tree_spent = True
        from . import manager_session_tree

        expected = manager_session_tree.members(self._metadata, self.original.root)
        ui.require(self._snapshot(deadline) == self._metadata)
        path, state, inspected = self._read(deadline, inspect=True)
        catalog, button, notice = inspected
        ui.require((path, state, catalog) == self._rendered and notice is None)
        self._click(self.visits._clicks.sessions_inspect, point, deadline)

        def current():
            latest, status, received = self._read(deadline, inspect=True)
            if received is None:
                return None
            rows, selected, notice = received
            if (latest, status, rows, selected) == (path, state, catalog, button):
                return notice
            return None

        self._guard()
        manager_session_tree.review(
            self.visits._clicks._foreground.master,
            self.visits._held,
            self._metadata,
            workspace=self.original.workspace_id,
            directory=self.original.staged._paths[0],
            chat=self.original.root,
            current=current,
            deadline=min(deadline, monotonic() + 34),
        )
        until = min(deadline, monotonic() + 3)
        while monotonic() < until:
            after = self._read(until, inspect=True)
            received, selected, notice = after[2]
            ui.require(
                (*after[:2], received, selected) == (path, state, catalog, button)
                and notice in (ui.TREE_PENDING, ui.TREE_COMPLETE)
            )
            if notice == ui.TREE_COMPLETE:
                ui.require(
                    self._read(until, inspect=True) == after
                    and self._snapshot(deadline) == self._metadata
                )
                self._tree_view = after
                return SessionTreeReadback(len(expected))
            sleep(min(0.025, max(0, until - monotonic())))
        raise ax.WindowUnverified("stock-sessions-view-unverified")

    def favorite(self, point, *, deadline):
        ui.require(not self._favorite_spent)
        self._favorite_spent = True
        before = self._rendered
        ui.require(
            before is not None
            and not before[2][-1][-1]
            and self._read(deadline) == before
            and self._snapshot(deadline) == self._metadata
        )
        self._click(self.visits._clicks.sessions_favorite, point, deadline)
        until = min(deadline, monotonic() + _FAVORITE_SECONDS)
        expected = (*before[:2], (*before[2][:2], (*before[2][-1][:-1], True)))
        while monotonic() < until:
            rendered = self._read(until)
            ui.require(rendered in (before, expected))
            if rendered == expected:
                ui.require(
                    self._read(until) == rendered
                    and self._snapshot(deadline) == self._metadata
                )
                self._rendered = rendered
                rows = self._metadata.rows
                return SessionsObservation(
                    len(rows),
                    sum(row.archived for row in rows),
                    sum(row.parent is not None for row in rows),
                )
            sleep(min(0.025, max(0, until - monotonic())))
        raise ax.WindowUnverified("stock-sessions-view-unverified")

    def still_showing(self, tree, document, original):
        """Use the exact retained result while the next panel is settling."""
        view = ax._studio_view_path(tree, document, original)
        mount = tree.locate(view[1], ui._ROOTS[0])
        if mount is None or not ax._shown(tree.read, mount):
            return False
        root = tree.locate(mount, ui._ROOTS[1])
        if root is None or tree.locate(root, ui._CARD) != self._initial[1]:
            return False
        path, state = ui.panel(tree, document, original)
        result = ui.catalog(
            tree,
            path[2],
            self.original.root,
            seed_title=provider_profile.SEED_TITLE,
            inspect=self._tree_view is not None,
        )
        ui.require((path, state, result) == (self._tree_view or self._rendered))
        return True
