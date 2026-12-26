"""`oc-box web` says why it ended when its one-use link times out."""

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


class StudioLinkExpiryTests(unittest.TestCase):
    def run_studio(
        self,
        *,
        lifetime=0.2,
        tty=True,
        key=None,
        connects=False,
        owner_checks=None,
        **options,
    ):
        written = []
        checks = []

        def line(*, deadline, cancelled):
            if isinstance(key, BaseException):
                raise key
            if key is None:
                sleep(max(0, deadline - monotonic()))
            return key

        terminal = SimpleNamespace(
            write=lambda text, *, deadline=None: written.append(text), line=line
        )

        def bind(**_kwargs):
            return SimpleNamespace(
                coordinator=SimpleNamespace(start=lambda: True, _live=lambda: True),
                take_invitation=lambda: b"1234567890abcdef",
                _expires=monotonic() + lifetime,
                _reads=SimpleNamespace(expect_attached_review=lambda: None),
                _review_ready=lambda: connects,
                _chat_ready=lambda: False,
                approve_manager_reads=lambda *_args, **_kwargs: None,
                close=lambda: None,
            )

        def foreground(_owner):
            checks.append(True)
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
                self.assertTrue(text.endswith(_EXPIRED), text)
                self.assertEqual(text.count("/studio#"), 1)

    def test_other_endings_add_no_expiry_message(self):
        for label, options in (
            ("Enter", {"key": b"\n"}),
            ("Ctrl-C", {"key": KeyboardInterrupt()}),
            ("browser connected", {"connects": True}),
            ("owner lost", {"owner_checks": 1}),
        ):
            with self.subTest(label):
                text = self.run_studio(lifetime=30, **options)
                self.assertIn("/studio#", text)
                self.assertNotIn("expired", text)


if __name__ == "__main__":
    unittest.main()
