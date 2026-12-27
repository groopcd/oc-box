import os
from pathlib import Path
import tempfile
import unittest

from oc_box import status_report


class StatusHistoryArchiveTests(unittest.TestCase):
    def test_history_archives_inspection_formatting_and_symlink_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            hist = ws / "history"
            hist.mkdir(parents=True)
            # Empty history directory -> None
            self.assertIsNone(status_report.inspect_history_archives(ws))

            # Regular archives + symlinked/hardlinked files (must be ignored!)
            a1 = hist / "ses_small_1.json"
            a1.write_bytes(b"{" + b" " * 100 + b"}")
            outside = Path(tmp) / "outside.json"
            outside.write_bytes(b"x" * 2048)
            os.symlink(outside, hist / "ses_sym.json")
            hard = hist / "ses_hard.json"
            os.link(outside, hard)

            rep = status_report.inspect_history_archives(ws)
            self.assertEqual(
                rep,
                {
                    "archive_count": 1,
                    "total_bytes": 102,
                    "largest_bytes": 102,
                    "large_count": 0,
                },
            )
            # Below threshold -> no hygiene warning lines
            self.assertEqual(status_report.format_history_archive_lines(rep), [])

            # Large single session >= 64 MiB triggers concise privacy-safe hygiene advice
            large_rep = {
                "archive_count": 1050,
                "total_bytes": 2 * 1024**3,
                "largest_bytes": 424 * 1024**2,
                "large_count": 2,
            }
            lines = status_report.format_history_archive_lines(large_rep)
            self.assertEqual(len(lines), 1)
            self.assertIn("1050 files", lines[0])
            self.assertIn("2 large sessions >= 64 MiB", lines[0])
            self.assertIn("424.0 MiB", lines[0])
            self.assertNotIn("ses_", lines[0])

            # Malformed reports rejected fail-closed
            self.assertEqual(status_report.format_history_archive_lines(None), [])
            self.assertEqual(
                status_report.format_history_archive_lines(
                    {
                        "archive_count": 1,
                        "total_bytes": 10,
                        "largest_bytes": 999,
                        "large_count": 0,
                    }
                ),
                [],
            )

            # Symlinked history/ directory and ancestor symlink both fail closed!
            ws_sym = Path(tmp) / "ws_sym"
            ws_sym.mkdir()
            os.symlink(hist, ws_sym / "history")
            self.assertIsNone(status_report.inspect_history_archives(ws_sym))
            anc_sym = Path(tmp) / "anc_sym"
            os.symlink(ws, anc_sym)
            self.assertIsNone(status_report.inspect_history_archives(anc_sym))
            # NUL byte path returns None without raising ValueError!
            self.assertIsNone(
                status_report.inspect_history_archives(str(ws) + "\x00bad")
            )
            # Logically inconsistent archive reports fail closed!
            for bad_rep in (
                {
                    "archive_count": 0,
                    "total_bytes": 2 * 1024**3,
                    "largest_bytes": 0,
                    "large_count": 0,
                },
                {
                    "archive_count": 5,
                    "total_bytes": 5000,
                    "largest_bytes": 1000,
                    "large_count": 2,
                },
                {
                    "archive_count": 5,
                    "total_bytes": 100 * 1024**2,
                    "largest_bytes": 80 * 1024**2,
                    "large_count": 0,
                },
            ):
                self.assertEqual(
                    status_report.format_history_archive_lines(bad_rep), []
                )


if __name__ == "__main__":
    unittest.main()
