"""Bounded stock Sessions refresh, filter, archive/unarchive and favorite checks."""

from dataclasses import dataclass
import re
from time import monotonic, sleep
from weakref import finalize, ref

from . import manager_session_metadata as metadata, manager_sessions_actions as ui
from . import provider_profile, stock_window as ax, xorg_click_broker
from .x11_delivery import Target
from .xorg_click_trace import RoutedClick


_FAVORITE_SECONDS = 4
_FILTER_SECONDS = 4
_MATCHES = re.compile(r"([0-9]+) of ([0-9]+) sessions match on this page\.")
_FAVORITES_UNAVAILABLE = "Favorites are unavailable for this Studio document."
_ARCHIVE_SELECT_LABEL = "Archive status on this page"
_FORBIDDEN_DELETE_WORDS = ("delete", "remove")

_VERIFIED_OBSERVATIONS: dict[int, tuple[ref, tuple]] = {}
_VERIFIED_TREES: dict[int, tuple[ref, tuple]] = {}
_VERIFIED_FILTERS: dict[int, tuple[ref, tuple]] = {}
_VERIFIED_FAVORITES: dict[int, tuple[ref, tuple]] = {}
_VERIFIED_ARCHIVE_OPS: dict[int, tuple[ref, tuple]] = {}
_VERIFIED_DELETE_NO_EFFECT: dict[int, tuple[ref, tuple]] = {}


def _record(store, obj, provenance):
    key = id(obj)
    store[key] = (ref(obj), provenance)
    finalize(obj, store.pop, key, None)


def _lookup(store, obj):
    entry = store.get(id(obj))
    if entry is None:
        return None
    owner, provenance = entry
    return provenance if owner() is obj else None


def is_verified_observation(obj):
    return (
        type(obj) is SessionsObservation
        and _lookup(_VERIFIED_OBSERVATIONS, obj) is not None
    )


def observation_workspace_id(obj):
    provenance = (
        _lookup(_VERIFIED_OBSERVATIONS, obj)
        if type(obj) is SessionsObservation
        else None
    )
    if provenance is None:
        raise SessionsEvidenceUnavailable("stock-sessions-view-unverified")
    return provenance[0]


def is_verified_tree_readback(obj):
    return (
        type(obj) is SessionTreeReadback and _lookup(_VERIFIED_TREES, obj) is not None
    )


def tree_workspace_id(obj):
    provenance = (
        _lookup(_VERIFIED_TREES, obj) if type(obj) is SessionTreeReadback else None
    )
    if provenance is None:
        raise SessionsEvidenceUnavailable("stock-sessions-view-unverified")
    return provenance[0]


def is_verified_archived_filter(obj):
    return (
        type(obj) is ArchivedFilterObservation
        and _lookup(_VERIFIED_FILTERS, obj) is not None
    )


def is_verified_favorites_lifetime(obj):
    return (
        type(obj) is FavoritesLifetimeObservation
        and _lookup(_VERIFIED_FAVORITES, obj) is not None
    )


def is_verified_archive_roundtrip(obj):
    return (
        type(obj) is ArchiveRoundtripObservation
        and _lookup(_VERIFIED_ARCHIVE_OPS, obj) is not None
    )


def is_verified_delete_no_effect(obj):
    return (
        type(obj) is TreeDeleteNoEffectObservation
        and _lookup(_VERIFIED_DELETE_NO_EFFECT, obj) is not None
    )


def delete_no_effect_workspace_id(obj):
    provenance = (
        _lookup(_VERIFIED_DELETE_NO_EFFECT, obj)
        if type(obj) is TreeDeleteNoEffectObservation
        else None
    )
    if provenance is None:
        raise SessionsEvidenceUnavailable(
            "stock-sessions-tree-delete-no-effect-unverified"
        )
    return provenance[0]


class SessionsEvidenceUnavailable(ValueError):
    """A missing or inconsistent live observation must not count as acceptance."""


@dataclass(frozen=True)
class ArchivedFilterObservation:
    """Verified live Sessions archive-status filter transitions against SQLite."""

    total: int
    archived_shown: int
    current_shown: int
    all_shown: int
    archived_rows_only: bool
    current_rows_only: bool
    native_unchanged: bool


@dataclass(frozen=True)
class FavoritesLifetimeObservation:
    """Verified same-document persistence and reload/close clearance of favorites."""

    favorite_session: str
    persisted_in_document: bool
    favorites_only_matched: int | None
    cleared_after_reload: bool
    native_unchanged: bool


@dataclass(frozen=True)
class ArchiveRoundtripObservation:
    """Verified archive/unarchive cycle corroborated in browser and SQLite."""

    session_id: str
    initial_archived: bool
    toggled_archived: bool
    restored_archived: bool
    same_generation: bool
    other_rows_unchanged: bool


@dataclass(frozen=True)
class TreeDeleteNoEffectObservation:
    """Verified absence of delete controls and intact archived tree in SQLite."""

    members: int
    no_delete_control: bool
    tree_preserved: bool


@dataclass(frozen=True)
class SessionsObservation:
    """Verified metadata, document favorite, and optional filter/lifetime proof."""

    rows: int
    archived_rows: int
    child_rows: int
    archived_filter: ArchivedFilterObservation | None = None
    favorites_lifetime: FavoritesLifetimeObservation | None = None
    archive_roundtrip: ArchiveRoundtripObservation | None = None

    def _provenance(self):
        return _lookup(_VERIFIED_OBSERVATIONS, self)

    def require_archived_filter(self, evidence=None, *, archive_roundtrip=None):
        """Require verified live archive-status filtering matching native metadata."""
        provenance = self._provenance()
        target = self.archived_filter if evidence is None else evidence
        filter_provenance = (
            _lookup(_VERIFIED_FILTERS, target)
            if type(target) is ArchivedFilterObservation
            else None
        )
        expected_current = self.rows - self.archived_rows
        if (
            provenance is None
            or provenance[1:] != (self.rows, self.archived_rows, self.child_rows)
            or filter_provenance
            != (provenance[0], self.rows, self.archived_rows, expected_current)
            or target.total != self.rows
            or target.archived_shown != self.archived_rows
            or target.current_shown != expected_current
            or target.all_shown != self.rows
            or target.archived_rows_only is not True
            or target.current_rows_only is not True
            or target.native_unchanged is not True
        ):
            raise SessionsEvidenceUnavailable(
                "stock-sessions-archived-option-trace-unavailable"
            )
        if archive_roundtrip is not None:
            self.require_archive_roundtrip(archive_roundtrip)
        return target

    def require_favorites_lifetime(self, evidence=None):
        """Require verified same-document favorite persistence and reload clearance."""
        provenance = self._provenance()
        target = self.favorites_lifetime if evidence is None else evidence
        fav_provenance = (
            _lookup(_VERIFIED_FAVORITES, target)
            if type(target) is FavoritesLifetimeObservation
            else None
        )
        if (
            provenance is None
            or provenance[1:] != (self.rows, self.archived_rows, self.child_rows)
            or fav_provenance != (provenance[0], self.rows, ui._FIXTURE_ROOT)
            or target.favorite_session != ui._FIXTURE_ROOT
            or target.persisted_in_document is not True
            or target.cleared_after_reload is not True
            or target.native_unchanged is not True
            or (
                target.favorites_only_matched is not None
                and target.favorites_only_matched != 1
            )
        ):
            raise SessionsEvidenceUnavailable(
                "stock-sessions-favorites-lifetime-unverified"
            )
        return target

    def require_archive_roundtrip(self, evidence=None):
        """Require verified archive/unarchive roundtrip corroborated by SQLite."""
        provenance = self._provenance()
        target = self.archive_roundtrip if evidence is None else evidence
        op_provenance = (
            _lookup(_VERIFIED_ARCHIVE_OPS, target)
            if type(target) is ArchiveRoundtripObservation
            else None
        )
        if (
            provenance is None
            or provenance[1:] != (self.rows, self.archived_rows, self.child_rows)
            or op_provenance != (provenance[0], self.rows, target.session_id)
            or type(target.initial_archived) is not bool
            or type(target.toggled_archived) is not bool
            or type(target.restored_archived) is not bool
            or target.toggled_archived == target.initial_archived
            or target.restored_archived != target.initial_archived
            or target.same_generation is not True
            or target.other_rows_unchanged is not True
        ):
            raise SessionsEvidenceUnavailable(
                "stock-sessions-archive-roundtrip-unverified"
            )
        return target


@dataclass(frozen=True)
class SessionTreeReadback:
    """Count of exact host-rendered archived members matched to SQLite."""

    members: int


def _section_and_table(tree, card):
    read = tree.read
    wrappers = [
        node
        for node, role in tree.children(card)
        if role in ui._STRUCT and read.markup(node) == {"tag": "div"}
    ]
    ui.require(len(wrappers) <= 1)
    parent = wrappers[0] if wrappers else card
    ui.require(ax._shown(read, parent))
    section = tree.path(parent, (ui._SECTION,))[-1]
    table = tree.path(section, (ui._SCROLL, ui._TABLE))[-1]
    ui.require(read.name(table) == "Workspace sessions")
    return section, table


def _find_archive_select(tree, section):
    """Locate the shown, enabled Archive status <select> control in the section."""
    read = tree.read
    matches = []
    for node, role in tree.children(section):
        markup = read.markup(node)
        if markup == {"tag": "select"} and read.name(node) == _ARCHIVE_SELECT_LABEL:
            if ax._shown(read, node):
                matches.append(node)
        elif markup == {"tag": "label"} and (
            read.name(node) == "" or read.name(node).startswith(_ARCHIVE_SELECT_LABEL)
        ):
            if not ax._shown(read, node):
                continue
            label_named = read.name(node).startswith(_ARCHIVE_SELECT_LABEL)
            for child, _ in tree.children(node):
                if (
                    read.markup(child) == {"tag": "select"}
                    and ax._shown(read, child)
                    and (label_named or read.name(child) == _ARCHIVE_SELECT_LABEL)
                ):
                    matches.append(child)
    ui.require(len(matches) == 1)
    select = matches[0]
    ui.require(ax._has(read.state(select), ax._ENABLED, ax._SENSITIVE))
    return select


def _read_visible_table(tree, section, table, *, total):
    """Read only shown data rows, favorite pressed states, and matches status."""
    read = tree.read
    rows = []
    for node, role in tree.children(table):
        if role == "table row":
            rows.append(node)
        else:
            ui.require(
                role in ui._STRUCT | {"table row group"}
                and read.markup(node).get("tag") in ("thead", "tbody")
            )
            children = tree.children(node)
            ui.require(all(kind == "table row" for _, kind in children))
            rows.extend(ref for ref, _ in children)
    ui.require(1 <= len(rows) <= total + 1)
    heads = tree.children(rows[0])
    ui.require(all(role == "column header" for _, role in heads))
    labels = tuple(ui.cell(tree, ref) for ref, _ in heads)
    ui.require(
        labels[:5]
        == ("Title", "Session ID", "Type", "Archive status", "Parent in workspace")
        and labels[5:] in (("Favorites",), ("Review", "Favorites"))
    )
    visible = {}
    favorites = {}
    for node in rows[1:]:
        if not ax._shown(read, node):
            continue
        columns = tree.children(node)
        ui.require(len(columns) == len(labels))
        ui.require(all(role in ("table cell", "cell") for _, role in columns))
        record = tuple(ui.cell(tree, ref) for ref, _ in columns[:5])
        ident = record[1]
        ui.require(ident not in visible)
        visible[ident] = record
        buttons = [
            ref
            for ref, role in tree.children(columns[5][0])
            if role in ("push button", "toggle button", "button")
        ]
        ui.require(len(buttons) == 1)
        (button,) = buttons
        ui.require(ax._shown(read, button) and read.markup(button) == {"tag": "button"})
        favorites[ident] = ax._has(read.state(button), ui._PRESSED)
    match_counts = []
    favorite_notices = []
    for node, role in tree.children(section):
        if (
            role in ("paragraph", "status bar")
            and read.markup(node) == {"tag": "p"}
            and ui._visible_or_shown(read, node, allow_offscreen=True)
            and tree.children(node)
        ):
            text = ui.cell(tree, node, allow_offscreen=True)
            matched = _MATCHES.fullmatch(text)
            if matched is not None:
                match_counts.append((int(matched[1]), int(matched[2])))
            elif text in (ui._FAVORITES, _FAVORITES_UNAVAILABLE):
                favorite_notices.append(text)
    ui.require(len(match_counts) == 1)
    shown_count, reported_total = match_counts[0]
    ui.require(shown_count == len(visible) and reported_total == total)
    notice = favorite_notices[0] if len(favorite_notices) == 1 else None
    ordered = tuple(visible[key] for key in sorted(visible))
    return ordered, favorites, notice


def _collect_shown_button_labels(tree, root):
    read = tree.read
    labels = []
    todo = [(root, 0)]
    seen = {root}
    while todo:
        node, depth = todo.pop()
        ui.require(depth <= 12 and len(seen) <= 256)
        for child, role in tree.children(node):
            if child in seen:
                continue
            seen.add(child)
            if (
                role in ("entry", "text")
                or read.markup(child).get("tag") in ("input", "textarea")
                or not ax._shown(read, child)
            ):
                continue
            if role in ("push button", "toggle button", "button"):
                labels.append(read.name(child))
            else:
                todo.append((child, depth + 1))
    return tuple(labels)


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
        self._filter_spent = self._favorites_lifetime_spent = False
        self._archive_roundtrip_spent = self._delete_no_effect_spent = False
        self._tree_view = None
        self._archived_filter = None
        self._favorites_lifetime = None
        self._archive_roundtrip = None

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

    def _read_filtered(self, deadline, *, require_select=False, same_card=True):
        visits = self.visits
        witness = visits._terminal
        self._guard()
        total = len(self._metadata.rows)
        with witness._binding._observation(deadline=deadline) as read:
            document = witness._anchors.document
            tree = ax._TurnTree(read, document)
            path, state = ui.panel(tree, document, witness._original)
            view, mount, card, heading, button, notice = path
            ui.require(view == witness._root_path and state == ui.DONE)
            if same_card:
                ui.require(
                    (mount, card, heading, (button,)) == self._initial[:4]
                    and notice == self._initial[4][0]
                )
            section, table = _section_and_table(tree, card)
            select = _find_archive_select(tree, section) if require_select else None
            rows, favorites, fav_notice = _read_visible_table(
                tree, section, table, total=total
            )
        self._guard()
        return path, select, rows, favorites, fav_notice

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

    def _make_observation(self, *, include_extra=False):
        rows = self._metadata.rows
        counts = (
            len(rows),
            sum(row.archived for row in rows),
            sum(row.parent is not None for row in rows),
        )
        obs = (
            SessionsObservation(
                *counts,
                archived_filter=self._archived_filter,
                favorites_lifetime=self._favorites_lifetime,
                archive_roundtrip=self._archive_roundtrip,
            )
            if include_extra
            else SessionsObservation(*counts)
        )
        _record(_VERIFIED_OBSERVATIONS, obs, (self.original.workspace_id, *counts))
        return obs

    def observation(self):
        """Return a provenance-bound observation with all verified sub-checks."""
        ui.require(self._favorite_spent and self._metadata is not None)
        return self._make_observation(include_extra=True)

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
        ui.require(
            path == self._rendered[0]
            and state == ui.DONE
            and catalog[1] == self._rendered[2][1]
            and notice is None
        )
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
                readback = SessionTreeReadback(len(expected))
                _record(
                    _VERIFIED_TREES,
                    readback,
                    (self.original.workspace_id, len(expected)),
                )
                return readback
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
                return self._make_observation(include_extra=False)
            sleep(min(0.025, max(0, until - monotonic())))
        raise ax.WindowUnverified("stock-sessions-view-unverified")

    def observe_archived_filter(self, *, apply_filter, deadline):
        """Verify live Archive status filtering (all -> archived -> current -> all)."""
        try:
            ui.require(
                not self._filter_spent
                and self._rendered is not None
                and self._metadata is not None
                and callable(apply_filter)
                and type(deadline) in (int, float)
                and monotonic() < deadline
            )
            self._filter_spent = True
            ui.require(self._snapshot(deadline) == self._metadata)
            expected_all = tuple(row.cells() for row in self._metadata.rows)
            expected_archived = tuple(
                row.cells() for row in self._metadata.rows if row.archived
            )
            expected_current = tuple(
                row.cells() for row in self._metadata.rows if not row.archived
            )
            ui.require(bool(expected_archived) and bool(expected_current))
            path, select, rows, _, _ = self._read_filtered(
                deadline, require_select=True
            )
            ui.require(select is not None and rows == expected_all)

            def await_rows(expected, mode):
                apply_filter(mode)
                until = min(deadline, monotonic() + _FILTER_SECONDS)
                while monotonic() < until:
                    now = self._read_filtered(until, require_select=True)
                    ui.require(now[0] == path and now[1] == select)
                    if now[2] == expected:
                        ui.require(
                            self._read_filtered(until, require_select=True) == now
                        )
                        return now[2]
                    sleep(min(0.025, max(0, until - monotonic())))
                raise SessionsEvidenceUnavailable(
                    "stock-sessions-archived-option-trace-unavailable"
                )

            shown_archived = await_rows(expected_archived, "archived")
            ui.require(all(row[3] == "Archived" for row in shown_archived))
            shown_current = await_rows(expected_current, "current")
            ui.require(all(row[3] == "Not archived" for row in shown_current))
            shown_all = await_rows(expected_all, "all")
            ui.require(self._snapshot(deadline) == self._metadata)
            result = ArchivedFilterObservation(
                total=len(expected_all),
                archived_shown=len(shown_archived),
                current_shown=len(shown_current),
                all_shown=len(shown_all),
                archived_rows_only=True,
                current_rows_only=True,
                native_unchanged=True,
            )
            _record(
                _VERIFIED_FILTERS,
                result,
                (
                    self.original.workspace_id,
                    len(expected_all),
                    len(expected_archived),
                    len(expected_current),
                ),
            )
            self._archived_filter = result
            return result
        except SessionsEvidenceUnavailable:
            raise
        except Exception:
            raise SessionsEvidenceUnavailable(
                "stock-sessions-archived-option-trace-unavailable"
            ) from None

    def observe_favorites_lifetime(
        self, *, trigger_recheck, trigger_reload, toggle_favorites_only=None, deadline
    ):
        """Verify same-document favorite persistence and reload/close clearance."""
        try:
            ui.require(
                not self._favorites_lifetime_spent
                and self._favorite_spent
                and self._rendered is not None
                and self._metadata is not None
                and self._rendered[2][-1][-1] is True
                and callable(trigger_recheck)
                and callable(trigger_reload)
                and (toggle_favorites_only is None or callable(toggle_favorites_only))
                and type(deadline) in (int, float)
                and monotonic() < deadline
            )
            self._favorites_lifetime_spent = True
            ui.require(self._snapshot(deadline) == self._metadata)
            expected_all = tuple(row.cells() for row in self._metadata.rows)
            expected_chat = tuple(
                row.cells()
                for row in self._metadata.rows
                if row.session == self.original.root
            )
            expected_pressed = {
                row.session: (row.session == self.original.root)
                for row in self._metadata.rows
            }
            expected_cleared = {row.session: False for row in self._metadata.rows}

            favorites_only_matched = None
            if toggle_favorites_only is not None:
                toggle_favorites_only(True)
                until = min(deadline, monotonic() + _FAVORITE_SECONDS)
                while monotonic() < until:
                    now = self._read_filtered(until)
                    if now[2] == expected_chat and now[3] == {self.original.root: True}:
                        ui.require(self._read_filtered(until) == now)
                        favorites_only_matched = 1
                        break
                    sleep(min(0.025, max(0, until - monotonic())))
                else:
                    raise SessionsEvidenceUnavailable(
                        "stock-sessions-favorites-lifetime-unverified"
                    )
                toggle_favorites_only(False)
                until = min(deadline, monotonic() + _FAVORITE_SECONDS)
                while monotonic() < until:
                    now = self._read_filtered(until)
                    if now[2] == expected_all and now[3] == expected_pressed:
                        ui.require(self._read_filtered(until) == now)
                        break
                    sleep(min(0.025, max(0, until - monotonic())))
                else:
                    raise SessionsEvidenceUnavailable(
                        "stock-sessions-favorites-lifetime-unverified"
                    )

            # Phase 1: favorites persist across recheck/refresh within the same document.
            trigger_recheck()
            until = min(deadline, monotonic() + _FAVORITE_SECONDS)
            while monotonic() < until:
                try:
                    now = self._read_filtered(until)
                except ax.WindowUnverified:
                    sleep(min(0.05, max(0, until - monotonic())))
                    continue
                if (
                    now[2] == expected_all
                    and now[3] == expected_pressed
                    and now[4] == ui._FAVORITES
                ):
                    ui.require(
                        self._read_filtered(until) == now
                        and self._snapshot(deadline) == self._metadata
                    )
                    break
                sleep(min(0.025, max(0, until - monotonic())))
            else:
                raise SessionsEvidenceUnavailable(
                    "stock-sessions-favorites-lifetime-unverified"
                )

            # Phase 2: favorites clear after reload/close/clear without touching SQLite.
            trigger_reload()
            until = min(deadline, monotonic() + _FAVORITE_SECONDS)
            while monotonic() < until:
                try:
                    now = self._read_filtered(until, same_card=False)
                except ax.WindowUnverified:
                    sleep(min(0.05, max(0, until - monotonic())))
                    continue
                if (
                    now[2] == expected_all
                    and now[3] == expected_cleared
                    and now[4] in (ui._FAVORITES, _FAVORITES_UNAVAILABLE)
                ):
                    ui.require(
                        self._read_filtered(until, same_card=False) == now
                        and self._snapshot(deadline) == self._metadata
                    )
                    break
                sleep(min(0.025, max(0, until - monotonic())))
            else:
                raise SessionsEvidenceUnavailable(
                    "stock-sessions-favorites-lifetime-unverified"
                )

            result = FavoritesLifetimeObservation(
                favorite_session=self.original.root,
                persisted_in_document=True,
                favorites_only_matched=favorites_only_matched,
                cleared_after_reload=True,
                native_unchanged=True,
            )
            _record(
                _VERIFIED_FAVORITES,
                result,
                (
                    self.original.workspace_id,
                    len(self._metadata.rows),
                    self.original.root,
                ),
            )
            self._favorites_lifetime = result
            return result
        except SessionsEvidenceUnavailable:
            raise
        except Exception:
            raise SessionsEvidenceUnavailable(
                "stock-sessions-favorites-lifetime-unverified"
            ) from None

    def verify_archive_unarchive(
        self, *, session_id, run_archive_step, run_unarchive_step, deadline
    ):
        """Verify live archive/unarchive cycle in both browser table and SQLite."""
        try:
            ui.require(
                not self._archive_roundtrip_spent
                and self._rendered is not None
                and self._metadata is not None
                and type(session_id) is str
                and callable(run_archive_step)
                and callable(run_unarchive_step)
                and type(deadline) in (int, float)
                and monotonic() < deadline
            )
            self._archive_roundtrip_spent = True
            before = self._snapshot(deadline)
            ui.require(before == self._metadata)
            by_id = {row.session: row for row in before.rows}
            ui.require(session_id in by_id)
            initial_row = by_id[session_id]

            def expect_snapshot(target_archived):
                snap = self._snapshot(deadline)
                ui.require(
                    snap.generation == before.generation
                    and len(snap.rows) == len(before.rows)
                )
                current_by_id = {row.session: row for row in snap.rows}
                ui.require(current_by_id.keys() == by_id.keys())
                changed = current_by_id[session_id]
                ui.require(
                    changed.session == initial_row.session
                    and changed.title == initial_row.title
                    and changed.parent == initial_row.parent
                    and changed.archived is target_archived
                )
                for other_id, orig in by_id.items():
                    if other_id != session_id:
                        ui.require(current_by_id[other_id] == orig)
                expected_cells = tuple(row.cells() for row in snap.rows)
                until = min(deadline, monotonic() + _FILTER_SECONDS)
                while monotonic() < until:
                    try:
                        now = self._read_filtered(until)
                    except ax.WindowUnverified:
                        sleep(min(0.05, max(0, until - monotonic())))
                        continue
                    if now[2] == expected_cells:
                        ui.require(self._read_filtered(until) == now)
                        return snap
                    sleep(min(0.025, max(0, until - monotonic())))
                raise SessionsEvidenceUnavailable(
                    "stock-sessions-archive-roundtrip-unverified"
                )

            run_archive_step()
            expect_snapshot(not initial_row.archived)
            run_unarchive_step()
            after = expect_snapshot(initial_row.archived)
            ui.require(after == before)
            result = ArchiveRoundtripObservation(
                session_id=session_id,
                initial_archived=initial_row.archived,
                toggled_archived=not initial_row.archived,
                restored_archived=initial_row.archived,
                same_generation=True,
                other_rows_unchanged=True,
            )
            _record(
                _VERIFIED_ARCHIVE_OPS,
                result,
                (self.original.workspace_id, len(before.rows), session_id),
            )
            self._archive_roundtrip = result
            return result
        except SessionsEvidenceUnavailable:
            raise
        except Exception:
            raise SessionsEvidenceUnavailable(
                "stock-sessions-archive-roundtrip-unverified"
            ) from None

    def verify_tree_delete_no_effect(self, *, deadline):
        """Confirm no delete control is offered and the archived tree survived intact."""
        from . import manager_session_tree

        try:
            ui.require(
                not self._delete_no_effect_spent
                and self._tree_spent
                and self._tree_view is not None
                and self._metadata is not None
                and type(deadline) in (int, float)
                and monotonic() < deadline
            )
            self._delete_no_effect_spent = True
            self._guard()
            witness = self.visits._terminal
            with witness._binding._observation(deadline=deadline) as read:
                document = witness._anchors.document
                tree = ax._TurnTree(read, document)
                path, state = ui.panel(tree, document, witness._original)
                ui.require(path == self._tree_view[0] and state == ui.DONE)
                labels = _collect_shown_button_labels(tree, path[2])
                ui.require(
                    bool(labels)
                    and not any(
                        word in label.lower()
                        for label in labels
                        for word in _FORBIDDEN_DELETE_WORDS
                    )
                )
            after = self._snapshot(deadline)
            ui.require(after == self._metadata)
            members = manager_session_tree.members(after, self.original.root)
            result = TreeDeleteNoEffectObservation(
                members=len(members),
                no_delete_control=True,
                tree_preserved=True,
            )
            _record(
                _VERIFIED_DELETE_NO_EFFECT,
                result,
                (self.original.workspace_id, len(members)),
            )
            return result
        except SessionsEvidenceUnavailable:
            raise
        except Exception:
            raise SessionsEvidenceUnavailable(
                "stock-sessions-tree-delete-no-effect-unverified"
            ) from None

    def still_showing(self, tree, document, original):
        """Use the exact retained result while the next panel is settling."""
        view = ax._studio_view_path(tree, document, original)
        mount = tree.locate(view[1], ui._ROOTS[0])
        if mount is None or not ax._shown(tree.read, mount):
            return False
        root = tree.locate(mount, ui._ROOTS[1])
        if root is None:
            return False
        card = tree.locate(root, ui._CARD)
        if (root if card is None else card) != self._initial[1]:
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
