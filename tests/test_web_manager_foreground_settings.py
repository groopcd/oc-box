"""Settings save reviews that Studio serves on the host terminal between waits."""

from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from oc_box import web_manager_foreground_settings as settings_driver
from oc_box import web_manager_operations as operations
from oc_box.web_manager_access import Capability
from oc_box.web_manager_document_reads import ReadScope


_SAVED = (
    ("host_drop", True),
    ("host_clipboard", None),
    ("host_clipboard_symlinks", False),
    ("host_file_open", None),
    ("image_preview", True),
)


class ForegroundSettingsTests(unittest.TestCase):
    def test_exact_save_review_is_served_between_short_waits(self):
        identity = SimpleNamespace(workspace_id="a" * 32)
        grant = settings_driver.ReadGrant(
            ReadScope(identity, "http://native.localhost", "http://manager.localhost"),
            frozenset({Capability.STATUS}),
            monotonic() + 30,
        )
        terminal, broker = Mock(), Mock()
        review = settings_driver.LocalSettingsReview(
            identity.workspace_id,
            (("host_drop", True, False), ("host_clipboard", None, True)),
            _SAVED,
        )
        lines = iter(
            [
                ("idle", None),
                ("save", b"APPROVE\n"),
                ("idle", None),
                ("save", b"SAVE SETTINGS\r\n"),
                ("idle", b"\n"),
            ]
        )

        def line(*, deadline, cancelled):
            self.assertFalse(cancelled())
            kind, answer = next(lines)
            if kind == "idle":
                self.assertLessEqual(deadline - monotonic(), settings_driver._SLICE)
            else:
                message = terminal.write.call_args.args[0]
                self.assertIn(f"workspace {identity.workspace_id}", message)
                self.assertIn("Type SAVE SETTINGS", message)
                for row in (
                    "host_drop: on -> off",
                    "host_clipboard: not explicitly saved (inherit) -> on",
                    "host_clipboard_symlinks: off -> unchanged",
                    "host_file_open: not explicitly saved (inherit) -> unchanged",
                    "image_preview: on -> unchanged",
                ):
                    self.assertIn(row, message)
            return answer

        decisions = []

        def service(*, confirm_local):
            if broker.review_local.call_count == 1:
                return None  # The first short wait must not block proposal handling.
            approved = (
                confirm_local(review, deadline=monotonic() + 2, cancelled=lambda: False)
                is review
            )
            decisions.append(approved)
            return operations.Status(
                operations.State.COMPLETED if approved else operations.State.REFUSED,
                operations.Stage.VERIFYING if approved else None,
            )

        terminal.line.side_effect = line
        broker.review_local.side_effect = service

        answer = settings_driver.wait(
            terminal, broker, grant, identity=identity, held=lambda: True
        )

        self.assertEqual(answer, b"\n")
        self.assertEqual(decisions, [False, True])
        self.assertEqual(terminal.discard_typeahead.call_count, 2)
        self.assertIn("saved and verified", terminal.write.call_args.args[0])
