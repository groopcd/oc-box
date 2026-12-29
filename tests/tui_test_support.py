"""Shared asyncio test base for Textual Pilot suites."""

import asyncio
import os
import unittest

try:
    from textual import constants
    from textual.pilot import Pilot
except ImportError:  # The TUI suites skip themselves without Textual.
    Pilot = None

if Pilot is not None:
    # A smooth scroll is still moving a button while a slow machine clicks it.
    constants.TEXTUAL_ANIMATIONS = "none"
    _pause = Pilot.pause

    def _unfinished(app):
        screen = app.screen
        # Scrolls and other calls wait for a redraw, not in a message queue. Plain
        # repaints are left out: a spinner keeps one pending all the time.
        return bool(
            screen._callbacks
            or screen._layout_required
            or screen._scroll_required
            or screen._recompose_required
        ) or any(
            node.message_queue_size or not node.is_mounted
            for node in (app, *screen.walk_children(with_self=True))
        )

    async def _pause_until_processed(pilot, delay=None):
        """Pause, then handle whatever is still queued or being built.

        Textual calls the app idle when the process used little CPU time, which is
        also true of a starved process: on a loaded machine its pause() returns
        before a key or click has taken effect.
        """
        await _pause(pilot, delay)
        for _ in range(100):
            # An app asked to exit stops handling messages and never settles.
            if delay is not None or pilot.app._exit or not _unfinished(pilot.app):
                return
            if not await pilot._wait_for_screen():
                return
            await asyncio.sleep(0.02)  # Let due timers, such as redraws, run.
            pilot.app.screen._on_timer_update()

    Pilot.pause = _pause_until_processed


class FastAsyncioTestCase(unittest.IsolatedAsyncioTestCase):
    """IsolatedAsyncioTestCase without per-Task/Future traceback capture overhead.

    Python's IsolatedAsyncioTestCase forces asyncio debug mode on, which captures
    a Python stack trace on every Task and Future allocation (~70k calls per
    Textual Pilot mount) and enables BaseEventLoop._check_thread() checks.
    Suites that specifically verify threaded worker-to-loop marshaling (such as
    tests/test_tui_loading.py) stay on unittest.IsolatedAsyncioTestCase so CI
    retains continuous _check_thread() enforcement. Set OC_BOX_ASYNCIO_DEBUG=1
    or PYTHONASYNCIODEBUG=1 to re-enable debug mode for all async suites.
    """

    async def asyncSetUp(self):
        await super().asyncSetUp()
        py_debug = os.environ.get("PYTHONASYNCIODEBUG", "").strip().lower()
        oc_debug = os.environ.get("OC_BOX_ASYNCIO_DEBUG", "").strip().lower()
        if py_debug in ("", "0", "false", "no") and oc_debug not in (
            "1",
            "true",
            "yes",
        ):
            asyncio.get_running_loop().set_debug(False)
