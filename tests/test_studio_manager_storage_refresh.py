"""Closed AX and action-order regressions for stock Storage inventory."""

from time import monotonic
import unittest
from unittest.mock import patch

from test_studio_manager_panel_exercise import (
    _case,
    _node,
    _panel,
    _receipt,
    _WINDOW,
    _POINTS,
    _RESULT,
)
from test_studio_stock_window import _NATIVE_ORIGIN, _ORIGINAL, _ORIGINAL_URL, _ref
from tools.studio_installed_fixture import (
    foreground_clicks,
    manager_panel_exercise as manager,
    manager_storage_refresh as storage,
    stock_window as ax,
    xorg_click_scope,
)


_POINT = (100, 125)
_MEASURE_POINT = (220, 125)
_REFRESH = _ref("storage_control_0")
_MEASURE = _ref("storage_control_1")
_NOTICE = _ref("storage_notice_text")
_ROWS = (
    ("Reading", "Value"),
    *zip(
        storage._READINGS,
        (
            "2026-01-02 14:20:03.000001 UTC",
            "Present",
            "Present",
            "Unknown",
            "Unknown",
            "Unknown",
            "Unknown",
        ),
        strict=True,
    ),
)


def _render(tree, *, numeric_inventory=False, wrapped=True, measurement=None):
    card = _ref("storage_card")
    parent = _RESULT
    prefix = "measure" if measurement is not None else "storage"
    tree.children[parent].clear()
    if not wrapped:
        tree.children[card].remove(_RESULT)
        parent = card
    else:
        parent = _node(
            tree,
            prefix + "_scroll",
            "div",
            "section",
            parent=parent,
            css_class="workspace-manager-table-scroll",
        )
    table = _node(
        tree,
        prefix + "_table",
        "table",
        "table",
        parent=parent,
        css_class="workspace-manager-table",
        label="Workspace storage snapshot",
    )
    if wrapped:
        parents = (
            _node(tree, prefix + "_thead", "thead", "section", parent=table),
            _node(tree, prefix + "_tbody", "tbody", "section", parent=table),
        )
    else:
        parents = table, table
    for index, (title, value) in enumerate(_ROWS):
        if numeric_inventory and index == len(_ROWS) - 1:
            value = "32 B"
        if measurement is not None and index >= len(_ROWS) - 4:
            value = measurement[index - (len(_ROWS) - 4)]
        row = _node(
            tree,
            f"{prefix}_row_{index}",
            "tr",
            "table row",
            parent=parents[bool(index)],
        )
        _node(
            tree,
            f"{prefix}_heading_{index}",
            "th",
            "row header" if index else "column header",
            label=title,
            parent=row,
        )
        _node(
            tree,
            f"{prefix}_reading_{index}",
            "td" if index else "th",
            "table cell" if index else "column header",
            label=value,
            parent=row,
        )
    tree.names[_NOTICE] = (
        storage._MEASURED if measurement is not None else storage._DONE
    )


class StockStorageRefreshTests(unittest.TestCase):
    def test_broker_role_requires_exact_inventory_hit_before_dispatch(self):
        with _case() as (tree, tab, replies, _, _, _, _):
            _panel(tree, "Storage")
            target = _receipt(_POINT).target
            deadline = monotonic() + 3
            with patch.object(ax._Read, "at_point", return_value=_REFRESH) as point:
                path = xorg_click_scope._role_hit(
                    tab,
                    target,
                    storage.ROLE,
                    deadline,
                    _NATIVE_ORIGIN,
                    "sesSeed",
                )
                self.assertIn(_REFRESH, path)
                point.return_value = _MEASURE
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab,
                        target,
                        storage.ROLE,
                        deadline,
                        _NATIVE_ORIGIN,
                        "sesSeed",
                    )
                point.return_value = _REFRESH
                replies[_ORIGINAL, "URI"] = _ORIGINAL_URL.replace("sesSeed", "sesOther")
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab,
                        target,
                        storage.ROLE,
                        deadline,
                        _NATIVE_ORIGIN,
                        "sesSeed",
                    )

    def test_original_tab_scope_reads_inventory_once_before_next_panel(self):
        for problem in (
            None,
            "flattened",
            "measured",
            "unacknowledged",
            "replaced",
            "skipped",
        ):
            with (
                self.subTest(problem=problem),
                _case() as (tree, _, _, clicks, held, _, _),
            ):
                plan = manager.ManagerPanelPlan(_POINTS, storage_refresh_point=_POINT)
                self.assertEqual(plan.actions()[-2], (storage.ROLE, _POINT))
                labels = {
                    "open-sessions": "Sessions",
                    "open-logs": "Logs",
                    "open-storage": "Storage",
                    "open-terminals": "Terminals",
                }
                deadline = monotonic() + 4

                def navigate(role, point, *, deadline):
                    _panel(tree, labels[role])
                    return _receipt(point)

                def refresh(point, *, window, deadline):
                    self.assertEqual((point, window), (_POINT, _WINDOW))
                    if problem != "unacknowledged":
                        _render(
                            tree,
                            numeric_inventory=problem == "measured",
                            wrapped=problem != "flattened",
                        )
                    if problem == "replaced":
                        _panel(tree, "Logs")
                    return _receipt(point)

                with (
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "click",
                        side_effect=navigate,
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "storage_refresh",
                        side_effect=refresh,
                    ) as dispatch,
                    patch.object(storage, "_WAIT", 0.15),
                ):
                    if problem in (None, "flattened"):
                        with manager.bind_manager_panels(
                            clicks, held, plan, window=_WINDOW, deadline=deadline
                        ) as views:
                            for role in tuple(labels)[:3]:
                                views.open_next(role, deadline=deadline)
                            views.refresh_storage(deadline=deadline)
                            views.open_next("open-terminals", deadline=deadline)
                        dispatch.assert_called_once()
                    else:
                        with self.assertRaises(ax.WindowUnverified):
                            with manager.bind_manager_panels(
                                clicks, held, plan, window=_WINDOW, deadline=deadline
                            ) as views:
                                for role in tuple(labels)[:3]:
                                    views.open_next(role, deadline=deadline)
                                if problem == "skipped":
                                    views.open_next("open-terminals", deadline=deadline)
                                else:
                                    views.refresh_storage(deadline=deadline)
                        if problem == "skipped":
                            dispatch.assert_not_called()
                        else:
                            with self.assertRaises(ax.WindowUnverified):
                                views.refresh_storage(deadline=deadline)
                            dispatch.assert_called_once()


class StockStorageMeasureTests(unittest.TestCase):
    def test_direct_measure_without_inventory_does_not_dispatch_refresh(self):
        with (
            patch.object(storage, "_act") as action,
            self.assertRaises(ax.WindowUnverified),
        ):
            storage.measure(
                None,
                None,
                None,
                None,
                _MEASURE_POINT,
                _WINDOW,
                inventory=None,
                deadline=monotonic() + 3,
            )
        action.assert_not_called()

    def test_measure_role_has_distinct_pre_post_hits(self):
        with _case() as (tree, tab, _, _, _, _, _):
            _panel(tree, "Storage")
            target = _receipt(_MEASURE_POINT).target
            deadline = monotonic() + 3
            with patch.object(ax._Read, "at_point", return_value=_MEASURE) as hit:
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab,
                        target,
                        storage.MEASURE_ROLE,
                        deadline,
                        _NATIVE_ORIGIN,
                        "sesSeed",
                    )
                _render(tree)
                path = xorg_click_scope._role_hit(
                    tab,
                    target,
                    storage.MEASURE_ROLE,
                    deadline,
                    _NATIVE_ORIGIN,
                    "sesSeed",
                )
                hit.return_value = _REFRESH
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab,
                        target,
                        storage.MEASURE_ROLE,
                        deadline,
                        _NATIVE_ORIGIN,
                        "sesSeed",
                    )
                hit.return_value = _MEASURE
                tree.names[_ref("storage_reading_7")] = "32 B"
                with self.assertRaises(ax.WindowUnverified):
                    xorg_click_scope._role_hit(
                        tab,
                        target,
                        storage.MEASURE_ROLE,
                        deadline,
                        _NATIVE_ORIGIN,
                        "sesSeed",
                    )
                tree.names[_ref("storage_reading_7")] = "Unknown"
                for ref in (_REFRESH, _MEASURE):
                    tree.states[ref] = tree.shown
                tree.names[_NOTICE] = storage._MEASURING
                self.assertEqual(
                    storage.hit_measure(
                        tab._manager,
                        target,
                        deadline,
                        original_url=_ORIGINAL_URL,
                        enabled=False,
                        previous=path,
                    ),
                    path,
                )

    def test_measure_requires_a_separate_reviewed_point(self):
        for refresh, measure in ((None, _MEASURE_POINT), (_POINT, _POINT)):
            with self.assertRaises(ax.WindowUnverified):
                manager.ManagerPanelPlan(
                    _POINTS,
                    storage_refresh_point=refresh,
                    storage_measure_point=measure,
                )
        with self.assertRaisesRegex(
            ValueError, "^stock-storage-browser-projection-unverified$"
        ):
            storage.BrowserStorageMeasurement(512, False, False, False)

    def test_measurement_only_returns_browser_flags_and_refuses_the_host_join(self):
        for problem in (
            None,
            "all-unknown",
            "malformed",
            "stale-table",
            "unsettled",
            "wrong-root",
            "no-inventory",
            "no-plan",
            "skipped",
        ):
            with (
                self.subTest(problem=problem),
                _case() as (tree, _, replies, clicks, held, _, _),
            ):
                plan = manager.ManagerPanelPlan(
                    _POINTS,
                    storage_refresh_point=_POINT,
                    storage_measure_point=None
                    if problem == "no-plan"
                    else _MEASURE_POINT,
                )
                if problem != "no-plan":
                    self.assertEqual(
                        plan.actions()[-3:-1],
                        (
                            (storage.ROLE, _POINT),
                            (storage.MEASURE_ROLE, _MEASURE_POINT),
                        ),
                    )
                labels = {
                    "open-sessions": "Sessions",
                    "open-logs": "Logs",
                    "open-storage": "Storage",
                    "open-terminals": "Terminals",
                }
                deadline = monotonic() + 4

                def navigate(role, point, *, deadline):
                    _panel(tree, labels[role])
                    return _receipt(point)

                def refresh(point, *, window, deadline):
                    _render(tree)
                    return _receipt(point)

                def measure(point, *, window, deadline):
                    self.assertEqual((point, window), (_MEASURE_POINT, _WINDOW))
                    if problem == "stale-table":
                        tree.names[_NOTICE] = storage._MEASURED
                    elif problem != "unsettled":
                        readings = {
                            "all-unknown": ("Unknown",) * 4,
                            "malformed": ("00 B", "Unknown", "Unknown", "10 B"),
                        }.get(problem, ("0 B", "Unknown", "2000 B", "512 B"))
                        _render(tree, measurement=readings)
                    if problem == "wrong-root":
                        replies[_ORIGINAL, "URI"] = _ORIGINAL_URL.replace(
                            "sesSeed", "sesOther"
                        )
                    return _receipt(point)

                with (
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "click",
                        side_effect=navigate,
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "storage_refresh",
                        side_effect=refresh,
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "storage_measure",
                        side_effect=measure,
                    ) as dispatch,
                    patch.object(storage, "_WAIT", 0.15),
                ):

                    def visit():
                        with manager.bind_manager_panels(
                            clicks, held, plan, window=_WINDOW, deadline=deadline
                        ) as views:
                            for role in tuple(labels)[:3]:
                                views.open_next(role, deadline=deadline)
                            if problem != "no-inventory":
                                views.refresh_storage(deadline=deadline)
                            if problem == "skipped":
                                views.open_next("open-terminals", deadline=deadline)
                            result = views.measure_storage(deadline=deadline)
                            self.assertEqual(
                                result,
                                storage.BrowserStorageMeasurement(
                                    *(
                                        (False,) * 4
                                        if problem == "all-unknown"
                                        else (True, False, True, True)
                                    )
                                ),
                            )
                            self.assertNotIn("512", repr(result))
                            with self.assertRaisesRegex(
                                storage.StorageHostEvidenceUnavailable,
                                "^stock-storage-host-scan-evidence-unavailable$",
                            ):
                                result.require_host_evidence()
                            views.open_next("open-terminals", deadline=deadline)

                    if problem in (None, "all-unknown"):
                        visit()
                    else:
                        with self.assertRaises(ax.WindowUnverified):
                            visit()
                    if problem in ("no-inventory", "no-plan", "skipped"):
                        dispatch.assert_not_called()
                    else:
                        dispatch.assert_called_once()

    def _host_fixture(
        self,
        *,
        size_rw=0,
        size_rootfs=None,
        home_bytes=2000,
        project_bytes=512,
        generation_drift=False,
    ):
        from contextlib import nullcontext
        from types import SimpleNamespace
        from unittest.mock import Mock
        from oc_box import history_recovery, oc_box as box, status_report
        from tools.studio_installed_fixture import (
            provider_profile,
            workspace_setup,
        )

        workspace_id = "b" * 32
        container_id = "c" * 64
        image = "f" * 64
        directory = "/fixture/project"
        home = "/fixture/volumes/synthetic-home/_data"
        data = {
            "id": workspace_id,
            "container": "fixture-container",
            "image": image,
            "project": directory,
            "ready": True,
            "opencode_version": "2.4.1",
            "home_volume": "synthetic-home",
            "home": "/home/synthetic",
        }
        original = workspace_setup.PreparedSendWorkspace(
            object(),
            "/fixture/registry/workspace.json",
            workspace_id,
            container_id,
            "sesSeed",
            SimpleNamespace(
                _paths=(directory, home),
                _image=image,
                _roots=(1, 2),
                binding=lambda: "held",
            ),
            None,
            None,
        )
        base_row = {
            "Id": container_id,
            "Name": data["container"],
            "Image": image,
            "State": {"StartedAt": "fixture-start", "Pid": 42},
            "HostConfig": {"NetworkMode": "none"},
            "Mounts": [{"RW": True}, {"RW": True}],
        }
        sized_row = {**base_row}
        if size_rw is not None:
            sized_row["SizeRw"] = size_rw
        if size_rootfs is not None:
            sized_row["SizeRootFs"] = size_rootfs
        after_row = {
            **base_row,
            "State": {
                "StartedAt": "restarted" if generation_drift else "fixture-start",
                "Pid": 43 if generation_drift else 42,
            },
        }
        volume = {
            "Name": data["home_volume"],
            "Driver": "local",
            "Mountpoint": home,
            "Labels": {box.LABEL: workspace_id},
            "Options": {},
        }
        inspect_calls = iter([sized_row, after_row, after_row])
        engine = SimpleNamespace(
            recheck=Mock(),
            _json=Mock(side_effect=lambda *_: [next(inspect_calls)]),
            inspect=Mock(side_effect=lambda *_: next(inspect_calls)),
            inspect_volume=Mock(return_value=volume),
        )

        def measure_dir(path, *, private=False):
            return home_bytes if private else project_bytes

        patches = (
            patch.object(box, "find_workspace", return_value=(original.path, data)),
            patch.object(
                status_report,
                "project_condition",
                return_value=("present", workspace_id),
            ),
            patch.object(
                history_recovery, "verified_container_state", return_value=True
            ),
            patch.object(
                history_recovery,
                "passive_workspace_mounts",
                return_value=(directory, directory, home, data["home"]),
            ),
            patch.object(
                provider_profile, "pin_staged_profile", return_value=nullcontext()
            ),
        )
        return original, engine, measure_dir, patches

    def test_host_evidence_verifies_exact_readings_and_distinguishes_unknown_from_zero(
        self,
    ):
        from contextlib import ExitStack

        cases = (
            # (label, browser_readings, host_kwargs, max_drift, should_pass)
            (
                "exact-match-with-zero-and-unknown",
                ("0 B", "Unknown", "2000 B", "512 B"),
                dict(size_rw=0, size_rootfs=None, home_bytes=2000, project_bytes=512),
                0,
                True,
            ),
            (
                "unknown-vs-zero-refused",
                ("Unknown", "Unknown", "2000 B", "512 B"),
                dict(size_rw=0, size_rootfs=None, home_bytes=2000, project_bytes=512),
                0,
                False,
            ),
            (
                "zero-vs-unknown-refused",
                ("0 B", "0 B", "2000 B", "512 B"),
                dict(size_rw=0, size_rootfs=None, home_bytes=2000, project_bytes=512),
                0,
                False,
            ),
            (
                "all-unknown-refused",
                ("Unknown", "Unknown", "Unknown", "Unknown"),
                dict(
                    size_rw=None, size_rootfs=None, home_bytes=None, project_bytes=None
                ),
                0,
                False,
            ),
            (
                "exact-mismatch-refused",
                ("0 B", "Unknown", "2000 B", "513 B"),
                dict(size_rw=0, size_rootfs=None, home_bytes=2000, project_bytes=512),
                0,
                False,
            ),
            (
                "nonzero-within-drift-accepted",
                ("0 B", "Unknown", "2048 B", "512 B"),
                dict(size_rw=0, size_rootfs=None, home_bytes=2000, project_bytes=512),
                64,
                True,
            ),
            (
                "zero-to-nonzero-drift-refused",
                ("4 B", "Unknown", "2000 B", "512 B"),
                dict(size_rw=0, size_rootfs=None, home_bytes=2000, project_bytes=512),
                64,
                False,
            ),
        )
        for label, readings, host_kwargs, max_drift, should_pass in cases:
            with (
                self.subTest(case=label),
                _case() as (tree, _, _, clicks, held, _, _),
                ExitStack() as stack,
            ):
                original, engine, measure_dir, patches = self._host_fixture(
                    **host_kwargs
                )
                for p in patches:
                    stack.enter_context(p)
                deadline = monotonic() + 4
                plan = manager.ManagerPanelPlan(
                    _POINTS,
                    storage_refresh_point=_POINT,
                    storage_measure_point=_MEASURE_POINT,
                )
                labels = {
                    "open-sessions": "Sessions",
                    "open-logs": "Logs",
                    "open-storage": "Storage",
                    "open-terminals": "Terminals",
                }
                with (
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "click",
                        side_effect=lambda role, pt, **_: (
                            _panel(tree, labels[role]),
                            _receipt(pt),
                        )[1],
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "storage_refresh",
                        side_effect=lambda pt, **_: (_render(tree), _receipt(pt))[1],
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "storage_measure",
                        side_effect=lambda pt, **_: (
                            _render(tree, measurement=readings),
                            _receipt(pt),
                        )[1],
                    ),
                    manager.bind_manager_panels(
                        clicks, held, plan, window=_WINDOW, deadline=deadline
                    ) as views,
                ):
                    for role in ("open-sessions", "open-logs", "open-storage"):
                        views.open_next(role, deadline=deadline)
                    views.refresh_storage(deadline=deadline)
                    browser_measurement = views.measure_storage(deadline=deadline)
                    host_evidence = storage.sample_host_storage(
                        original,
                        podman_sha256="a" * 64,
                        deadline=deadline,
                        engine=engine,
                        measure_directory=measure_dir,
                    )
                    self.assertTrue(storage.is_verified_host_evidence(host_evidence))
                    if should_pass:
                        verified = browser_measurement.require_host_evidence(
                            host_evidence, max_drift_bytes=max_drift
                        )
                        self.assertTrue(
                            storage.is_verified_storage_measurement(verified)
                        )
                        self.assertEqual(verified.workspace_id, original.workspace_id)
                        self.assertNotIn("2000", repr(verified))
                        # Hand-constructed browser or host objects always refuse.
                        forged_browser = storage.BrowserStorageMeasurement(
                            True, False, True, True
                        )
                        with self.assertRaises(storage.StorageHostEvidenceUnavailable):
                            forged_browser.require_host_evidence(host_evidence)
                        forged_host = storage.HostStorageEvidence(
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
                        with self.assertRaises(storage.StorageHostEvidenceUnavailable):
                            browser_measurement.require_host_evidence(forged_host)
                    else:
                        with self.assertRaises(storage.StorageHostEvidenceUnavailable):
                            browser_measurement.require_host_evidence(
                                host_evidence, max_drift_bytes=max_drift
                            )
                    views.open_next("open-terminals", deadline=deadline)

    def test_host_sample_refuses_generation_drift_and_removal_no_effect_checks_controls(
        self,
    ):
        from contextlib import ExitStack

        # 1) Generation drift during host sampling fails closed.
        with ExitStack() as stack:
            original, engine, measure_dir, patches = self._host_fixture(
                generation_drift=True
            )
            for p in patches:
                stack.enter_context(p)
            with self.assertRaises(storage.StorageHostEvidenceUnavailable):
                storage.sample_host_storage(
                    original,
                    podman_sha256="a" * 64,
                    deadline=monotonic() + 4,
                    engine=engine,
                    measure_directory=measure_dir,
                )

        # 2) Removal no-effect passes on stock Storage panel and refuses rogue button.
        for rogue in (False, True):
            with (
                self.subTest(rogue=rogue),
                _case() as (tree, _, _, clicks, held, _, _),
                ExitStack() as stack,
            ):
                original, engine, measure_dir, patches = self._host_fixture()
                for p in patches:
                    stack.enter_context(p)
                deadline = monotonic() + 4
                plan = manager.ManagerPanelPlan(
                    _POINTS,
                    storage_refresh_point=_POINT,
                    storage_measure_point=_MEASURE_POINT,
                )
                labels = {
                    "open-sessions": "Sessions",
                    "open-logs": "Logs",
                    "open-storage": "Storage",
                    "open-terminals": "Terminals",
                }
                with (
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "click",
                        side_effect=lambda role, pt, **_: (
                            _panel(tree, labels[role]),
                            _receipt(pt),
                        )[1],
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "storage_refresh",
                        side_effect=lambda pt, **_: (_render(tree), _receipt(pt))[1],
                    ),
                    patch.object(
                        foreground_clicks.ForegroundClicks,
                        "storage_measure",
                        side_effect=lambda pt, **_: (
                            _render(
                                tree, measurement=("0 B", "Unknown", "2000 B", "512 B")
                            ),
                            _receipt(pt),
                        )[1],
                    ),
                    manager.bind_manager_panels(
                        clicks, held, plan, window=_WINDOW, deadline=deadline
                    ) as views,
                ):
                    for role in ("open-sessions", "open-logs", "open-storage"):
                        views.open_next(role, deadline=deadline)
                    views.refresh_storage(deadline=deadline)
                    views.measure_storage(deadline=deadline)
                    prior = storage.sample_host_storage(
                        original,
                        podman_sha256="a" * 64,
                        deadline=deadline,
                        engine=engine,
                        measure_directory=measure_dir,
                    )
                    # Reset inspect iterator for the second host scan inside verify_removal_no_effect.
                    _, engine2, _, _ = self._host_fixture()
                    if rogue:
                        _node(
                            tree,
                            "rogue_remove",
                            "button",
                            "push button",
                            parent=_ref("storage_toolbar"),
                            label="Remove workspace",
                        )
                        with self.assertRaises(ax.WindowUnverified):
                            storage.verify_removal_no_effect(
                                views._terminal,
                                clicks,
                                held,
                                views._baseline[2],
                                original=original,
                                podman_sha256="a" * 64,
                                prior_evidence=prior,
                                deadline=deadline,
                                engine=engine2,
                                measure_directory=measure_dir,
                            )
                    else:
                        no_rem = storage.verify_removal_no_effect(
                            views._terminal,
                            clicks,
                            held,
                            views._baseline[2],
                            original=original,
                            podman_sha256="a" * 64,
                            prior_evidence=prior,
                            deadline=deadline,
                            engine=engine2,
                            measure_directory=measure_dir,
                        )
                        self.assertTrue(storage.is_verified_removal_no_effect(no_rem))
                        self.assertTrue(no_rem.no_removal_control)
                        self.assertTrue(no_rem.resources_preserved)
                    views.open_next("open-terminals", deadline=deadline)


if __name__ == "__main__":
    unittest.main()
