"""Shared asyncio test base for Textual Pilot suites."""

import asyncio
import os
import unittest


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
