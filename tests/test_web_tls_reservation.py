"""The private host web TLS directory stays reserved."""

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from oc_box import dependencies, oc_box


class WebTLSReservationTests(unittest.TestCase):
    def test_doctor_does_not_expose_deferred_tls_helpers(self):
        for env in ({}, {"OC_BOX_CONTAINER": "1"}):
            with (
                self.subTest(env=env),
                patch.dict(os.environ, env, clear=True),
                patch.object(
                    dependencies, "probe", return_value=(True, "available")
                ) as probe,
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(dependencies.cli([]), 0)
                self.assertNotIn("web-tls-local", dependencies.parser().format_help())
                with self.assertRaises(SystemExit) as result:
                    dependencies.cli(["--feature", "web-tls-local"])
                self.assertEqual(result.exception.code, 2)
            self.assertTrue(
                {"mkcert", "certutil"}.isdisjoint(
                    call.args[0] for call in probe.call_args_list
                )
            )

    def test_live_workspace_mount_and_export_policy_reserves_tls_files(self):
        from oc_box import sharing

        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            root = home / ".local/share/oc-box/web-tls"
            nested = root / "example"
            nested.mkdir(parents=True)
            with patch.object(Path, "home", return_value=home):
                for project in (root.parent, root, nested):
                    with (
                        self.subTest(project=project),
                        self.assertRaisesRegex(oc_box.BoxError, "private host web TLS"),
                    ):
                        oc_box.validate_project(project)
                self.assertIn(root, sharing.protected_paths(oc_box))


if __name__ == "__main__":
    unittest.main()
