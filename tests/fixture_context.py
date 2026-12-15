"""Test context registration with Python 3.10 support."""

from contextlib import ExitStack
import unittest


class ContextTestCase(unittest.TestCase):
    def enter_context(self, context):
        # A stack per context preserves order with other addCleanup calls.
        stack = ExitStack()
        value = stack.enter_context(context)
        self.addCleanup(stack.close)
        return value
