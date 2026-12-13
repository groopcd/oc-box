"""Unit tests for direct live Studio attachment, full mode, and honest stopped-only boundaries."""

import base64
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import (
    oc_box as box,
    web_manager_access as access,
    web_manager_native_pair as pairing,
    web_manager_operations as operations,
    web_manager_owner as owners,
    web_manager_page as page,
    web_manager_reservations as ports,
    web_manager_workspace_proposals as workspace_proposals,
    web_named_protocol,
    web_studio_attach as attach,
    web_studio_guest_owner as guest,
    workspace_service as service,
)
from oc_box.web_manager_operations import Operation, State
from oc_box.web_manager_stock_session import selected_session


def _fake_terminal(answers=()):
    queue = list(answers)
    written = []

    class FakeTTY:
        interactive = True

        def check(self):
            return None

        def discard_typeahead(self):
            return None

        def write(self, text, *, deadline=None):
            written.append(text)

        def line(self, *, deadline, cancelled=lambda: False):
            if queue:
                return queue.pop(0)
            return None

    return FakeTTY(), written


class AttachedStudioOwnerTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(
            patch.dict(os.environ, {"OC_BOX_STATE_HOME": str(root / "state")})
        )
        self.project = root / "project"
        self.project.mkdir()
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.data.update(ready=True, opencode_version="2.5.1")
        box.atomic_json(self.path, self.data)
        self.connection = {
            "url": "http://127.0.0.1:41234",
            "password": "P" * 32,
            "workspace": self.data["id"],
            "version": "2.5.1",
            "session": "ses_active_root",
        }
        self.cid = "c" * 64
        self.started_at = "2026-12-13T00:00:00Z"

    def _make_owner(self, *, owning=False, control_socket=None, api_side_effect=None):
        default_api = lambda _b, _d, _c, method, path, payload=None: (
            {"pid": 4242, "version": "2.5.1"}
            if path == "/api/info"
            else {"id": "ses_active_root"}
        )
        with (
            patch.object(
                web_named_protocol,
                "_running_instance",
                return_value=(self.cid, self.started_at),
            ),
            patch.object(service, "api", side_effect=api_side_effect or default_api),
        ):
            return attach.AttachedStudioOwner(
                box,
                self.path,
                self.data,
                self.connection,
                owning=owning,
                control_socket=control_socket,
            )

    def test_owner_pins_identity_and_tracks_control_socket_liveness(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(left.close)
        self.addCleanup(right.close)

        owner = self._make_owner(owning=False, control_socket=left)
        self.assertTrue(owners._is_attached(owner))
        self.assertEqual(owner.identity.workspace_id, self.data["id"])
        self.assertEqual(owner.identity.container_id, self.cid)
        self.assertEqual(owner.identity.native_pid, 4242)
        self.assertEqual(owner.identity.version, "2.5.1")
        self.assertIs(owner.current(deadline=monotonic() + 5), owner.identity)
        self.assertTrue(owner.claim_gateway(owner.identity))
        self.assertFalse(owner.claim_gateway(owner.identity))

        # Closing the peer side of the owner control socket drops liveness immediately.
        right.close()
        self.assertFalse(owner._in_original_scope())
        self.assertIsNone(owner.current(deadline=monotonic() + 5))

    def test_resolve_session_prefers_explicit_then_owner_then_latest_active_root(self):
        owner = self._make_owner()

        def api_explicit(_b, _d, _c, method, path, payload=None):
            if path == "/api/session/ses_explicit":
                return {"data": {"id": "ses_explicit"}}
            if path == "/api/session/ses_child":
                return {"data": {"id": "ses_child", "parentID": "ses_explicit"}}
            if path.startswith("/api/session?"):
                return {
                    "data": [
                        {"id": "ses_archived", "time": {"archived": 1}},
                        {"id": "ses_fresh_root", "time": {}},
                    ]
                }
            raise box.BoxError("not found")

        with patch.object(service, "api", side_effect=api_explicit):
            self.assertEqual(owner.resolve_session("ses_explicit"), "ses_explicit")
            with self.assertRaises(attach.AttachedStudioError):
                owner.resolve_session("ses_child")
            # Active connection session missing -> falls back to latest non-archived root.
            self.assertEqual(owner.resolve_session(None), "ses_fresh_root")

    def test_stopped_only_mutations_refused_honestly_while_attached(self):
        attached_owner = self._make_owner(owning=False)
        grant = SimpleNamespace(expires_at=monotonic() + 60)
        actions = attach.AttachedWorkspaceActions(attached_owner, grant)
        tty, output = _fake_terminal()

        for op in (Operation.WORKSPACE_BACKUP, Operation.WORKSPACE_PURGE):
            with self.subTest(operation=op):
                receipt = actions.request(grant, op)
                self.assertIsNotNone(receipt)
                status = actions.review_local(tty, receipt, until=monotonic() + 30)
                self.assertIs(status.state, State.REFUSED)
        joined = "".join(output)
        self.assertIn("stopped workspace", joined)
        self.assertIn("oc-box purge", joined)

    def test_owned_workspace_backup_approves_deferred_post_stop_handoff(self):
        owned = self._make_owner(owning=True)
        grant = SimpleNamespace(expires_at=monotonic() + 60)
        recorded = []
        actions = attach.AttachedWorkspaceActions(
            owned, grant, on_owned_backup=recorded.append
        )
        tty, _ = _fake_terminal(
            [
                b"/tmp/test-backup.ocbox\n",
                b"PORTABLE\n",
                b"APPROVE ARCHIVE HANDOFF\n",
            ]
        )
        receipt = actions.request(grant, Operation.WORKSPACE_BACKUP)
        handoff = actions.review_local(tty, receipt, until=monotonic() + 30)
        self.assertIsInstance(handoff, attach.PendingOwnedBackup)
        self.assertEqual(handoff.output, "/tmp/test-backup.ocbox")
        self.assertTrue(handoff.portable)
        self.assertEqual(handoff.workspace_id, self.data["id"])
        self.assertEqual(recorded, [handoff])

    def test_dual_reservations_supports_explicit_manager_port(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        allocation = ports.DualReservations(manager_port=port)
        try:
            pair = allocation.take()
            self.assertIsNotNone(pair)
            self.assertEqual(pair.manager.address[1], port)
            self.assertNotEqual(pair.native.address[1], port)
        finally:
            allocation.close()

    def test_page_load_emits_auto_panels_reattach_and_live_operations_markers(self):
        allocation = ports.DualReservations()
        try:
            pair = allocation.take()
            selected = selected_session(pair.native.origin, "ses_live_root", "/project")
            loaded = page.load(
                pair,
                settings=True,
                selected=selected,
                chat=True,
                terminal=True,
                auto_panels=True,
                single_lifetime_terminal=False,
                live_operations=True,
            )
            self.assertTrue(loaded.live_terminal)
            self.assertIn(b'data-auto-panels="true"', loaded.html)
            self.assertIn(b'data-reattach="true"', loaded.html)
            self.assertIn(b'data-live-operations="true"', loaded.html)
            self.assertIn(b"style-src 'self';", loaded.html)
            self.assertIn(b"/oc-box/studio/web_manager_studio.css", loaded.html)
            self.assertIn(b"/oc-box/studio/web_studio_transcript.css", loaded.html)
            self.assertIn(b"/oc-box/studio/web_studio_composer.css", loaded.html)
            self.assertIsNotNone(loaded.studio_style)
            self.assertIsNotNone(loaded.chat_transcript_style)
            self.assertIsNotNone(loaded.chat_composer_style)
            self.assertIsNotNone(loaded.terminal_assets)
            self.assertIsNotNone(loaded.settings_panel)
            self.assertIsNotNone(loaded.chat_composer)
        finally:
            allocation.close()

    def test_prompt_host_line_reads_paths_longer_than_32_bytes(self):
        long_path = "/home/example/backups/workspace-2026-12-13-archive-final.ocbox"
        raw = (long_path + "\n").encode("utf-8")
        chunks = [raw[i : i + 32] for i in range(0, len(raw), 32)]
        self.assertGreater(len(chunks), 1)
        tty, _ = _fake_terminal(chunks)
        result = attach._prompt_host_line(
            tty, "Path: ", deadline=monotonic() + 5, held=lambda: True
        )
        self.assertEqual(result, long_path)

    def test_run_live_studio_real_controlling_pty_enter_and_eof(self):
        import fcntl
        import os
        import pty
        import select
        import subprocess
        import sys
        import termios
        from pathlib import Path

        repo_src = str(Path(__file__).resolve().parents[1] / "src")
        child_script = f"""
import sys
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from time import monotonic

sys.path.insert(0, {repo_src!r})
import oc_box.web_studio_attach as attach
import oc_box.web_manager_owner as owners

class FakeCoordinator:
    def start(self):
        return True
    def _live(self):
        return True

class FakeState:
    def __init__(self):
        self.coordinator = FakeCoordinator()
        self._expires = monotonic() + 30
        self._reads = SimpleNamespace(
            expect_attached_review=lambda: True,
            finish_attached_review=lambda _g: True,
        )
    def take_invitation(self):
        return b"1234567890abcdef"
    def _review_ready(self):
        return False
    def _chat_ready(self):
        return False
    def close(self):
        pass

class FakeTransport:
    def __init__(self, owner, alloc, pair):
        pass
    def bind(self, **kwargs):
        return FakeState()

class FakeAttached:
    def __init__(self, *args, **kwargs):
        self.data = {{"id": "w1", "project": "/tmp/demo"}}
        self.owning = False
    def resolve_session(self, requested):
        return "ses_pty_test"
    def close(self):
        pass

with patch.object(attach, "AttachedStudioOwner", FakeAttached), \\
     patch.object(attach.pairing, "OriginalPairTransport", FakeTransport), \\
     patch.object(owners, "_foreground", return_value=True):
    code, handoff = attach.run_live_studio(
        SimpleNamespace(), Path("/tmp/w1"), {{"id": "w1"}}, {{"url": "http://127.0.0.1:1"}},
        owning=False, no_open=True,
    )
    assert code == 0 and handoff is None, (code, handoff)
"""
        for label, send_bytes in (("enter", b"\n"), ("eof", b"\x04")):
            with self.subTest(disconnect=label):
                master, slave = pty.openpty()

                def preexec():
                    os.setsid()
                    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

                env = {k: v for k, v in os.environ.items() if k != "OC_BOX_CONTAINER"}
                proc = subprocess.Popen(
                    [sys.executable, "-B", "-c", child_script],
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    env=env,
                    preexec_fn=preexec,
                    close_fds=True,
                )
                os.close(slave)
                output = bytearray()
                sent = False
                try:
                    deadline = monotonic() + 15
                    while monotonic() < deadline:
                        r, _, _ = select.select([master], [], [], 0.1)
                        if r:
                            try:
                                chunk = os.read(master, 4096)
                            except OSError:
                                break
                            if not chunk:
                                break
                            output.extend(chunk)
                            if (
                                not sent
                                and b"Press Enter or Ctrl-C to disconnect." in output
                            ):
                                os.write(master, send_bytes)
                                sent = True
                        if proc.poll() is not None:
                            break
                    rc = proc.wait(timeout=5)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
                    os.close(master)
                text = output.decode("utf-8", errors="replace")
                self.assertEqual(rc, 0, text)
                self.assertTrue(sent, text)
                self.assertIn(
                    "oc-box Studio (attached, workspace w1, session ses_pty_test):",
                    text,
                )
                self.assertIn("/studio#", text)
                self.assertNotIn("Traceback", text)


if __name__ == "__main__":
    unittest.main()
