"""Check the terminal Studio borrows, and that ordinary start offers nothing."""

from contextlib import ExitStack, nullcontext
import os
from pathlib import Path
import termios
import unittest
from unittest.mock import patch

from oc_box import oc_box as box
from oc_box import studio_init_offer as offer
from oc_box import web_manager_foreground


class ForegroundTerminalTests(unittest.TestCase):
    def interactive(self, **environment):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "0", **environment})
        )
        stack.enter_context(patch.object(offer.sys.stdin, "isatty", return_value=True))
        stack.enter_context(patch.object(offer.sys.stdout, "isatty", return_value=True))
        return stack.enter_context(
            patch.object(
                web_manager_foreground, "_terminal", return_value=nullcontext("tty")
            )
        )

    def test_interactive_host_run_borrows_the_controlling_terminal(self):
        self.interactive()
        with offer.terminal() as selected:
            self.assertEqual(selected, "tty")

    def test_piped_or_contained_run_borrows_no_terminal(self):
        borrow = self.interactive()
        with patch.object(offer.sys.stdin, "isatty", return_value=False):
            with offer.terminal() as selected:
                self.assertIsNone(selected)
        with patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}):
            with offer.terminal() as selected:
                self.assertIsNone(selected)
        borrow.assert_not_called()

    def test_terminal_control_failure_yields_no_terminal(self):
        borrow = self.interactive()
        for error in (termios.error(5, "synthetic terminal loss"), OSError()):
            borrow.side_effect = error
            with self.subTest(error=type(error)), offer.terminal() as selected:
                self.assertIsNone(selected)


class OrdinaryStartTests(unittest.TestCase):
    def test_eligible_start_neither_prompts_nor_engages_the_safeguard(self):
        class ContinueNormalStart(Exception):
            pass

        data = {"opencode_version": "2.4.1", "ready": True}
        args = box.parser().parse_args(["start"])
        with (
            ExitStack() as context,
            patch.object(box.runtime_safeguard, "load", return_value=None),
            patch.object(box, "studio_installed", return_value=True),
            patch.object(
                offer, "terminal", side_effect=AssertionError("asked on start")
            ) as terminal,
            patch("builtins.input", side_effect=AssertionError("asked on start")),
            patch.object(box.runtime_safeguard, "admit") as admit,
            patch.object(
                box, "workspace_ui_preferences", side_effect=ContinueNormalStart
            ),
            self.assertRaises(ContinueNormalStart),
        ):
            box._locked_workspace_command(
                Path("/synthetic/workspace.json"), data, args, context, None
            )
        terminal.assert_not_called()
        admit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
