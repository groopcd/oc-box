"""`oc-box web` says why it ended, unless the user ended it."""

import contextlib
import io
from pathlib import Path
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import web_studio_attach as attach


_EXPIRED = (
    "\noc-box: Studio closed because no browser finished connecting before the "
    "one-use link expired.\n"
    "Run the command again for a new link, and open it right away.\n"
)
_SLOW = (
    "If you did open it, one possible cause is Podman or the workspace answering "
    "too slowly.\n"
)


class StudioLinkExpiryTests(unittest.TestCase):
    def run_studio(
        self,
        *,
        lifetime=0.2,
        tty=True,
        key=None,
        connects=False,
        owner_checks=None,
        server_checks=None,
        grant=None,
        lost_while_serving=None,
        error_while_serving=None,
        interactive=False,
        **options,
    ):
        written = []
        checks = []
        server = []
        lost = set()

        def server_live():
            server.append(True)
            if "server" in lost:
                return False
            return server_checks is None or len(server) <= server_checks

        def serve(*_args, **_kwargs):
            lost.update({lost_while_serving} - {None})
            if error_while_serving is not None:
                raise error_while_serving

        def line(*, deadline, cancelled):
            if isinstance(key, BaseException):
                raise key
            if key is None:
                sleep(max(0, deadline - monotonic()))
            return key

        terminal = SimpleNamespace(
            write=lambda text, *, deadline=None: written.append(text),
            line=line,
            interactive=interactive,
        )

        def bind(**_kwargs):
            return SimpleNamespace(
                coordinator=SimpleNamespace(start=lambda: True, _live=server_live),
                take_invitation=lambda: b"1234567890abcdef",
                _expires=monotonic() + lifetime,
                _reads=SimpleNamespace(expect_attached_review=lambda: None),
                _review_ready=lambda: connects,
                _chat_ready=lambda: False,
                approve_manager_reads=lambda *_args, **_kwargs: grant,
                close=lambda: None,
            )

        def foreground(_owner):
            checks.append(True)
            if "workspace" in lost:
                return False
            return owner_checks is None or len(checks) <= owner_checks

        attached = SimpleNamespace(
            data={"id": "a" * 32},
            resolve_session=lambda _requested: "ses_link",
            close=lambda: None,
        )
        out = io.StringIO()
        with (
            patch.object(attach, "AttachedStudioOwner", return_value=attached),
            patch.object(
                attach.pairing,
                "OriginalPairTransport",
                return_value=SimpleNamespace(bind=bind),
            ),
            patch.object(attach.owners, "_foreground", foreground),
            patch.object(
                attach.studio_init_offer,
                "terminal",
                return_value=contextlib.nullcontext(terminal if tty else None),
            ),
            patch.object(attach, "_wait_interactive", serve),
            contextlib.redirect_stdout(out),
        ):
            code = attach.run_live_studio(
                SimpleNamespace(), Path("/work/w1"), {}, {}, no_open=True, **options
            )
        self.assertEqual(code, 0)
        return "".join(written) if tty else out.getvalue()

    def test_unused_link_says_why_studio_closed_without_repeating_the_link(self):
        for label, options in (
            ("attached", {}),
            ("owning", {"owning": True}),
            ("read-only", {"read_only": True}),
            ("no terminal", {"tty": False}),
            ("manual ssh", {"ssh_mode": True}),
            ("ssh-host remote", {"ssh_mode": True, "ssh_nonce": "b" * 32}),
        ):
            with self.subTest(label):
                text = self.run_studio(**options)
                # A 5-minute link does not suggest slowness.
                expected = _EXPIRED if "ssh_mode" in options else _EXPIRED + _SLOW
                self.assertTrue(text.endswith(expected), text)
                self.assertEqual(text.count("/studio#"), 1)

    def test_closing_it_yourself_says_nothing(self):
        serving = {"connects": True, "read_only": True}
        for label, options in (
            ("Enter", {"key": b"\n"}),
            ("Ctrl-C", {"key": KeyboardInterrupt()}),
            ("Ctrl-D", {"key": EOFError()}),
            ("served then closed", {**serving, "grant": self.grant(3600)}),
            (
                "input ended while serving",
                {**serving, "grant": self.grant(3600)}
                | {"error_while_serving": EOFError()},
            ),
        ):
            with self.subTest(label):
                text = self.run_studio(lifetime=30, **options)
                self.assertIn("/studio#", text)
                self.assertNotIn("closed because", text)

    def grant(self, seconds):
        return SimpleNamespace(expires_at=monotonic() + seconds)

    def test_every_other_ending_says_why(self):
        serving = {"connects": True, "read_only": True}
        workspace = "the workspace it was serving stopped"
        server = "its local web server stopped"
        for label, options, reason in (
            ("workspace lost before connecting", {"owner_checks": 1}, workspace),
            ("server lost before connecting", {"server_checks": 0}, server),
            (
                "workspace lost while serving",
                {**serving, "grant": self.grant(3600)}
                | {"lost_while_serving": "workspace"},
                workspace,
            ),
            (
                "server lost while serving",
                {**serving, "grant": self.grant(3600)}
                | {"lost_while_serving": "server"},
                server,
            ),
            (
                "time limit",
                {**serving, "grant": self.grant(-1)},
                "it reached its 12-hour limit",
            ),
            (
                "error while serving",
                {**serving, "grant": self.grant(3600)}
                | {"error_while_serving": OSError()},
                "of an error",
            ),
            (
                "error because the workspace went away",
                {**serving, "grant": self.grant(3600)}
                | {"lost_while_serving": "workspace"}
                | {"error_while_serving": TimeoutError()},
                workspace,
            ),
            (
                "review declined",
                {**serving, "interactive": True},
                "the read review was not approved",
            ),
        ):
            with self.subTest(label):
                text = self.run_studio(lifetime=30, **options)
                self.assertIn(f"\noc-box: Studio closed because {reason}.\n", text)
                self.assertEqual(text.count("closed because"), 1)


if __name__ == "__main__":
    unittest.main()
