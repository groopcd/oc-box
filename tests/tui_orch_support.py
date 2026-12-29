"""Shared fixture for the Textual Factory orchestrator tests, against the fake."""

from contextlib import asynccontextmanager
from pathlib import Path
import tempfile
from unittest.mock import patch

from oc_box import factory_orch_daemon

try:
    from tui_test_support import FastAsyncioTestCase
    import tui_factory_support as fixtures
    from fake_orchestrator import FakeOrchestrator
except ImportError:
    from tests.tui_test_support import FastAsyncioTestCase
    from tests import tui_factory_support as fixtures
    from tests.fake_orchestrator import FakeOrchestrator

AVAILABLE = fixtures.AVAILABLE
if AVAILABLE:
    from textual.widgets import Button, Static

    from oc_box import tui_orch
    from oc_box.tui_app import DashboardApp

WORKSPACE = fixtures.WORKSPACE
SIZES = ((120, 40), (80, 24), (60, 20))


def text(app, selector):
    return str(app.screen.query_one(selector, Static).content)


class OrchestratorViewCase(FastAsyncioTestCase):
    async def settle(self, app, pilot):
        for _ in range(3):
            await app.workers.wait_for_complete()
            await pilot.pause()

    @asynccontextmanager
    async def dashboard(self, scenario="mockup", size=(120, 40), read_only=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake = FakeOrchestrator(root, WORKSPACE, scenario)
            fake.start()
            try:
                with patch.object(factory_orch_daemon, "ensure") as ensure:
                    app = DashboardApp(fixtures._Backend(root), read_only=read_only)
                    async with app.run_test(size=size) as pilot:
                        app._poll_timer.pause()
                        await self.settle(app, pilot)
                        await pilot.press("8")
                        await self.settle(app, pilot)
                        panel = app.query_one(tui_orch.OrchPanel)
                        panel.arm_seconds = panel._armed_at = 0
                        fake.ensure = ensure
                        # The client gives a reply 3 s. A starved test server can
                        # miss that, and the app's timer to ask again is paused.
                        for _ in range(10):
                            failed = panel._run_error
                            if not (failed and failed[1] == "unverified"):
                                break
                            await self.refresh(app, pilot, panel)
                        yield app, pilot, fake, panel
            finally:
                fake.close()

    async def refresh(self, app, pilot, panel):
        panel._last_read = 0
        panel.refresh_snapshot()
        await self.settle(app, pilot)

    async def press(self, app, pilot, *keys):
        for key in keys:
            await pilot.press(key)
            await self.settle(app, pilot)

    async def click(self, app, pilot, selector):
        app.screen.query_one(selector, Button).press()
        await self.settle(app, pilot)

    async def page_through(self, app, pilot):
        """Read a window to the end with the keyboard, as a user would."""
        screen = app.screen
        await self.settle(app, pilot)
        for _ in range(100):
            if screen.read_all:
                return screen
            await pilot.press("pagedown")
            await pilot.pause()
        self.fail("the window could not be read to the end")

    def writes(self, fake):
        return [(action, payload) for action, payload in fake.calls]
