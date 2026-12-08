"""Closed retained metadata, paired Sessions and one document favorite."""

from contextlib import nullcontext
from hashlib import sha1
import sqlite3
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_studio_manager_panel_exercise import (
    _case,
    _node,
    _panel,
    _receipt,
    _POINTS,
    _RESULT,
    _WINDOW,
)
from test_studio_stock_window import _NATIVE_ORIGIN, _ORIGINAL, _ORIGINAL_URL, _ref
from tools.studio_installed_fixture import (
    foreground_clicks,
    foreground_controls,
    manager_panel_exercise as manager,
    manager_session_metadata as metadata,
    manager_sessions_actions as ui,
    manager_sessions_exercise as sessions,
    stock_window as ax,
    xorg_click_broker,
    xorg_click_scope,
)


_ROOT = ui._FIXTURE_ROOT
_TITLE = ui._FIXTURE_TITLE
_ARCHIVED = "ses_archived_example"
_CHILD = "ses_example_child"
_WORKSPACE = "b" * 32
_CONTAINER = "c" * 64
_POINTS_SESSIONS = ((90, 40), (100, 70))
_DIRECTORY = "/fixture/project"
_PROJECT = sha1(("directory:" + _DIRECTORY).encode(), usedforsecurity=False).hexdigest()
_URL = _ORIGINAL_URL.replace("sesSeed", _ROOT)
_ROWS = (
    metadata.SessionRow(_ARCHIVED, "Synthetic archived root", None, True),
    metadata.SessionRow(_CHILD, "Synthetic archived child", _ARCHIVED, True),
    metadata.SessionRow(_ROOT, _TITLE, None, False),
)


def _database(*, overlay=None):
    db = sqlite3.connect(":memory:")
    for name, layout in (
        ("project", metadata.preflight._PROJECT_LAYOUT),
        ("session_v2", metadata.history._SESSION_LAYOUT),
    ):
        columns = []
        for field, (kind, required, primary) in layout.items():
            columns.append(
                f"{field} {kind}{' NOT NULL' if required else ''}{' PRIMARY KEY' if primary else ''}"
            )
        db.execute(f"CREATE TABLE {name} ({', '.join(columns)})")
    db.execute(
        "INSERT INTO project(id, worktree, sandboxes, time_created, time_updated, time_active) "
        "VALUES (?, ?, '[]', 1, 1, 1)",
        (_PROJECT, _DIRECTORY),
    )
    layout = metadata.history._SESSION_LAYOUT
    fields = ", ".join(layout)
    bound = ", ".join("?" for _ in layout)
    for item in _ROWS:
        row = {
            field: "" if kind == "TEXT" else 0
            for field, (kind, required, _) in layout.items()
            if required
        }
        row.update(
            id=item.session,
            project_id=_PROJECT,
            directory=_DIRECTORY,
            title=item.title,
            parent_id=item.parent,
            time_archived=120 if item.archived else None,
        )
        if overlay and item.session == _CHILD:
            row.update(overlay)
        db.execute(
            f"INSERT INTO session_v2 ({fields}) VALUES ({bound})",
            tuple(row.get(key) for key in layout),
        )
    image = db.serialize()
    db.close()
    return image


def _reading(db):
    return metadata._rows(db, _PROJECT, _DIRECTORY, _ROOT, monotonic() + 3)


def _catalog(tree, rows):
    table_section = _node(tree, "session_results", "section", "section", parent=_RESULT)
    table = _node(
        tree,
        "session_table",
        "table",
        "table",
        parent=table_section,
        label="Workspace sessions",
        css_class="workspace-manager-table",
    )
    header = _node(tree, "sessions_header", "tr", "table row", parent=table)
    for index, text in enumerate(
        (
            "Title",
            "Session ID",
            "Type",
            "Archive status",
            "Parent in workspace",
            "Review",
            "Favorites",
        )
    ):
        _node(tree, f"header_{index}", "th", "column header", label=text, parent=header)
    for index, values in enumerate(rows):
        row = _node(tree, f"sessions_row_{index}", "tr", "table row", parent=table)
        for column, value in enumerate(values.cells()):
            _node(
                tree,
                f"session_cell_{index}_{column}",
                "td",
                "table cell",
                label=value,
                parent=row,
            )
        favorite = _node(tree, f"favorite_cell_{index}", "td", "table cell", parent=row)
        button = _node(
            tree,
            f"favorite_button_{index}",
            "button",
            "toggle button",
            parent=favorite,
            label=f"Favorite: {values.title} ({values.session})",
        )
        tree.states[button] = tree.shown | (1 << ax._ENABLED) | (1 << ax._SENSITIVE)
        _node(tree, f"review_cell_{index}", "td", "table cell", parent=row)
    for index, text in enumerate(
        (
            "Showing 1–3 of 3 sessions in this snapshot. Refresh to see changes.",
            "3 of 3 sessions match on this page.",
            ui._FAVORITES,
        )
    ):
        label = _node(
            tree, f"session_notice_{index}", "p", "paragraph", parent=table_section
        )
        _node(
            tree,
            f"session_notice_text_{index}",
            "span",
            "static",
            label=text,
            parent=label,
        )
    tree.names[_ref("sessions_notice_text")] = ui.DONE


class SessionsMetadataTests(unittest.TestCase):
    def test_real_committed_fixture_projection_includes_parent_and_archive_state(self):
        self.assertEqual(_reading(_database()), _ROWS)

    def test_foreign_or_unknown_metadata_refuses(self):
        for changed in (
            {"project_id": "foreign"},
            {"parent_id": "ses_missing"},
            {"time_archived": -1},
        ):
            with (
                self.subTest(changed=changed),
                self.assertRaises(metadata.SessionsMetadataUnverified),
            ):
                _reading(_database(overlay=changed))

    def test_retained_metadata_is_joined_only_under_the_same_running_registration(self):
        home = "/fixture/volumes/synthetic-home/_data"
        data = {
            "id": _WORKSPACE,
            "container": "fixture-container",
            "image": "f" * 64,
            "project": _DIRECTORY,
            "ready": True,
            "opencode_version": "2.4.1",
            "home_volume": "synthetic-home",
            "home": "/home/synthetic",
        }
        original = metadata.PreparedSendWorkspace(
            object(),
            "/fixture/registry/workspace.json",
            _WORKSPACE,
            _CONTAINER,
            _ROOT,
            SimpleNamespace(
                _paths=(_DIRECTORY, home),
                _image=data["image"],
                _roots=(1, 2),
                binding=lambda: "held",
            ),
            None,
            None,
        )
        row = {
            "Id": _CONTAINER,
            "Name": data["container"],
            "Image": data["image"],
            "State": {"StartedAt": "fixture-start", "Pid": 42},
            "HostConfig": {"NetworkMode": "none"},
            "Mounts": [{"RW": True}, {"RW": True}],
        }
        pins = SimpleNamespace(evidence=SimpleNamespace(roots=(1, 2, 3)), check=Mock())
        for changed in (False, True):
            next_row = {**row, "State": {**row["State"], "Pid": 43 if changed else 42}}
            engine = SimpleNamespace(
                inspect=Mock(side_effect=[row, next_row]), recheck=Mock()
            )
            with (
                self.subTest(changed=changed),
                patch.object(
                    metadata.box, "find_workspace", return_value=(original.path, data)
                ),
                patch.object(
                    metadata.history_recovery,
                    "verified_container_state",
                    return_value=True,
                ),
                patch.object(
                    metadata.history_recovery,
                    "passive_workspace_mounts",
                    return_value=(_DIRECTORY, _DIRECTORY, home, data["home"]),
                ),
                patch.object(
                    metadata.profile, "pin_staged_profile", return_value=nullcontext()
                ),
                patch.object(metadata.prepared, "pin", return_value=nullcontext(pins)),
                patch.object(
                    metadata.preflight, "_visible_ancestors", return_value=("held",)
                ),
                patch.object(metadata.preflight, "_image", return_value=_database()),
            ):
                if changed:
                    with self.assertRaises(metadata.SessionsMetadataUnverified):
                        metadata.sample(original, engine, deadline=monotonic() + 3)
                else:
                    self.assertEqual(
                        metadata.sample(original, engine, deadline=monotonic() + 3),
                        metadata.Snapshot(("fixture-start", 42), _ROWS),
                    )
                self.assertEqual(engine.inspect.call_count, 2)


class StockSessionsSequenceTests(unittest.TestCase):
    def test_refresh_and_exact_favorite_join_independent_workspace_metadata(self):
        for problem in (
            None,
            "foreign-owner",
            "wrong-archive",
            "no-toggle",
            "workspace-changed",
            "generation-changed",
            "changed-broker",
        ):
            with (
                self.subTest(problem=problem),
                _case() as (tree, tab, replies, clicks, held, _, _),
            ):
                clicks._root = _ROOT
                replies[_ORIGINAL, "URI"] = _URL
                held._studio_panels_ready = True
                controls = object.__new__(foreground_controls.ParentForegroundControls)
                controls._role, controls.held = "primary", held
                controls._browser = "brave"
                controls._owned = Mock()
                controls._scope = foreground_controls.release_scope(
                    "a" * 40,
                    "a" * 64,
                    _WORKSPACE,
                    _ROOT,
                    foreground_controls.release._digest(_CONTAINER),
                )
                clicks._foreground._controls = controls
                broker = clicks._channel = object.__new__(
                    xorg_click_broker.ActorActionBroker
                )
                broker._case = SimpleNamespace(name="brave")
                broker._closed = broker._busy = False
                broker._owned = Mock()
                original = metadata.PreparedSendWorkspace(
                    object(),
                    None,
                    _WORKSPACE,
                    "d" * 64 if problem == "foreign-owner" else _CONTAINER,
                    _ROOT,
                    None,
                    None,
                    None,
                )
                plan = manager.ManagerPanelPlan(
                    _POINTS, sessions_points=_POINTS_SESSIONS
                )
                self.assertEqual(
                    plan.actions()[1:3],
                    tuple(
                        zip(
                            (ui.REFRESH, ui.FAVORITE),
                            _POINTS_SESSIONS,
                            strict=True,
                        )
                    ),
                )
                labels = {
                    "open-sessions": "Sessions",
                    "open-logs": "Logs",
                    "open-storage": "Storage",
                    "open-terminals": "Terminals",
                }
                deadline = monotonic() + 4
                before = _reading(_database())
                current = metadata.Snapshot(("start", 42), before)

                def navigate(role, point, *, deadline):
                    _panel(tree, labels[role])
                    return _receipt(point)

                def refresh(point, *, window, deadline):
                    self.assertEqual((point, window), (_POINTS_SESSIONS[0], _WINDOW))
                    shown = (
                        (
                            metadata.SessionRow(_ARCHIVED, _ROWS[0].title, None, False),
                            *_ROWS[1:],
                        )
                        if problem == "wrong-archive"
                        else before
                    )
                    _catalog(tree, shown)
                    return _receipt(point)

                def favorite(point, *, window, deadline):
                    nonlocal current
                    self.assertEqual((point, window), (_POINTS_SESSIONS[1], _WINDOW))
                    if problem != "no-toggle":
                        tree.states[_ref("favorite_button_2")] |= 1 << ui._PRESSED
                    if problem == "workspace-changed":
                        current = metadata.Snapshot(current.generation, before[:-1])
                    if problem == "generation-changed":
                        current = metadata.Snapshot(("new-start", 43), before)
                    return _receipt(point)

                with (
                    patch.object(
                        metadata, "pinned_engine", return_value=nullcontext(object())
                    ),
                    patch.object(
                        metadata,
                        "sample",
                        side_effect=lambda original, engine, deadline: current,
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "click",
                        side_effect=navigate,
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "sessions_refresh",
                        side_effect=refresh,
                    ) as refreshing,
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "sessions_favorite",
                        side_effect=favorite,
                    ) as toggling,
                    patch.object(sessions, "_FAVORITE_SECONDS", 0.15),
                ):

                    def visit():
                        with manager.bind_manager_panels(
                            clicks, held, plan, window=_WINDOW, deadline=deadline
                        ) as views:
                            views.open_next("open-sessions", deadline=deadline)
                            views.refresh_sessions(
                                original, podman_sha256="f" * 64, deadline=deadline
                            )
                            if problem == "changed-broker":
                                clicks._channel = object()
                            observed = views.favorite_session(deadline=deadline)
                            self.assertEqual(
                                observed, sessions.SessionsObservation(3, 2, 1)
                            )
                            for require in (
                                observed.require_archived_filter,
                                observed.require_tree_inspection,
                                observed.require_favorites_lifetime,
                            ):
                                with self.assertRaises(
                                    sessions.SessionsEvidenceUnavailable
                                ):
                                    require()
                            for route in tuple(labels)[1:]:
                                views.open_next(route, deadline=deadline)

                    if problem is None:
                        visit()
                    else:
                        with self.assertRaises(ax.WindowUnverified):
                            visit()
                    self.assertEqual(
                        refreshing.call_count, int(problem != "foreign-owner")
                    )
                    self.assertEqual(
                        toggling.call_count,
                        int(
                            problem
                            not in ("foreign-owner", "wrong-archive", "changed-broker")
                        ),
                    )

    def test_favorite_role_hits_only_the_unpressed_root_control(self):
        with _case() as (tree, tab, replies, _, _, _, _):
            replies[_ORIGINAL, "URI"] = _URL
            _panel(tree, "Sessions")
            _catalog(tree, _ROWS)
            button = _ref("favorite_button_2")
            target = _receipt(_POINTS_SESSIONS[1]).target
            deadline = monotonic() + 3
            with patch.object(ax._Read, "at_point", return_value=button) as hit:
                path = xorg_click_scope._role_hit(
                    tab, target, ui.FAVORITE, deadline, _NATIVE_ORIGIN, _ROOT
                )
                self.assertEqual(path[-1], button)
                hit.return_value = _ref("favorite_button_0")
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab, target, ui.FAVORITE, deadline, _NATIVE_ORIGIN, _ROOT
                    )
                hit.return_value = button
                tree.states[button] |= 1 << ui._PRESSED
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab, target, ui.FAVORITE, deadline, _NATIVE_ORIGIN, _ROOT
                    )


if __name__ == "__main__":
    unittest.main()
