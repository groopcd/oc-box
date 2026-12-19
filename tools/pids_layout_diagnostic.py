"""Temporary hosted reproduction: print only the synthetic Status geometry."""

from collections import deque
import inspect
import json
import unittest

from oc_box.tui_app import DashboardApp
from test_tui_card_layout import CardLayoutTests


HISTORY = deque(maxlen=32)
original_layout = DashboardApp._sync_status_layout
original_equal = CardLayoutTests.assertEqual


def trace_layout(app):
    result = original_layout(app)
    if app.is_running and app.is_mounted and app.query("#status-dashboard"):
        dashboard = app.query_one("#status-dashboard")
        system = app.query_one("#system-report")
        panels = (
            "workspace-inspector",
            "workspace-pressure",
            "workspace-details",
            "activity-card",
        )
        if dashboard.size.width >= 150:
            HISTORY.append(
                {
                    "dashboard": list(dashboard.region),
                    "host": list(system.region),
                    "host_rows": len(system.render().plain.splitlines()),
                    "layout_key": app._status_layout_key,
                    "panels": {
                        panel: list(app.query_one("#" + panel).region)
                        for panel in panels
                    },
                }
            )
    return result


def trace_assert(self, left, right, *args, **kwargs):
    frame = inspect.currentframe().f_back
    if (
        frame.f_code.co_name
        == "test_status_panels_adapt_on_the_fly_without_empty_spaces"
        and frame.f_lineno >= 630
    ):
        app = frame.f_locals["app"]
        print("ASSERT", frame.f_lineno, left, right, flush=True)
        if (
            "activity_card.region.bottom, dashboard.region.bottom"
            in inspect.getframeinfo(frame).code_context[0]
        ):
            dashboard = app.query_one("#status-dashboard")
            summary = app.query_one("#status-summary")
            print(
                "RESIZE",
                json.dumps(
                    {
                        "dashboard": list(dashboard.region),
                        "host": list(app.query_one("#system-report").region),
                        "inspector": list(app.query_one("#workspace-inspector").region),
                        "details": list(app.query_one("#workspace-details").region),
                        "pressure": list(app.query_one("#workspace-pressure").region),
                        "activity": list(app.query_one("#activity-card").region),
                        "summary": list(summary.region),
                        "summary_rendered_rows": len(
                            summary.render().plain.splitlines()
                        ),
                        "summary_natural_rows": app._wrapped_lines(
                            app._text_snapshots["#status-summary"],
                            dashboard.size.width - 4,
                        ),
                        "layout_key": app._status_layout_key,
                        "recent": list(HISTORY),
                    }
                ),
                flush=True,
            )
    return original_equal(self, left, right, *args, **kwargs)


DashboardApp._sync_status_layout = trace_layout
CardLayoutTests.assertEqual = trace_assert
suite = unittest.TestSuite(
    [CardLayoutTests("test_status_panels_adapt_on_the_fly_without_empty_spaces")]
)
raise SystemExit(
    0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
)
