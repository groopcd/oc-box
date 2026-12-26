"""Security regression tests for Track C web, TLS, SSH, ingress, and Markdown hardening."""

import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
from dataclasses import replace
import hmac
import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import (
    host_environment,
    oc_box as box,
    web_manager_acceptors as acceptors,
    web_manager_ingress as ingress,
    web_manager_native_pair as pairing,
    web_manager_owner as owners,
    web_manager_page as page,
    web_manager_possession as possession,
    web_manager_reservations as ports,
    web_manager_stock_composer as composer,
    web_manager_stock_send as stock_send,
    web_manager_terminal_browser as terminal_wire,
    web_named_launch,
    web_sessions,
    web_ssh,
    web_ssl,
    web_studio_attach as attach,
    workspace_service as service,
)
from oc_box.web_manager_stock_session import selected_session


def _sign_chat(key, ordinal, kind, body=b""):
    prefix = ordinal.to_bytes(4, "big") + bytes((kind,))
    tag = hmac.digest(key, possession._CHAT_ACTION + prefix + body, "sha256")
    return prefix + tag + body


class SubprocessIsolationTests(unittest.TestCase):
    """C-01b, C-01c, C-01d, C-01f, and H-01c."""

    def test_browser_openers_isolate_python_and_pin_cwd_root(self):
        fake_box = SimpleNamespace(
            maintenance_host_env=lambda: {"PATH": "/usr/bin:/bin", "HOME": "/tmp"}
        )

        # C-01b: web_studio_attach.open_browser_link
        with patch.object(attach.subprocess, "run") as run_mock:
            attach.open_browser_link("http://manager.localhost/studio", fake_box)
        run_mock.assert_called_once()
        argv = run_mock.call_args.args[0]
        self.assertEqual(argv[:4], [sys.executable, "-I", "-B", "-c"])
        self.assertEqual(run_mock.call_args.kwargs.get("cwd"), "/")

        # C-01c: web_ssh._open_browser_link
        launched = threading.Event()
        seen_popen = {}

        class FakeProc:
            def communicate(self, input=None, timeout=None):
                seen_popen["input"] = input
                launched.set()
                return (b"", b"")

        def fake_popen(args, **kwargs):
            seen_popen["args"] = args
            seen_popen["kwargs"] = kwargs
            return FakeProc()

        with (
            patch.dict(os.environ, {"DISPLAY": ":0"}),
            patch.object(web_ssh.subprocess, "Popen", side_effect=fake_popen),
        ):
            web_ssh._open_browser_link("http://manager.localhost/studio", fake_box)
            self.assertTrue(launched.wait(2.0))
        self.assertEqual(seen_popen["args"][:4], [sys.executable, "-I", "-B", "-c"])
        self.assertEqual(seen_popen["kwargs"].get("cwd"), "/")

        # C-01f: web_named_launch._activate_browser
        with patch.object(web_named_launch.subprocess, "run") as named_run:
            web_named_launch._activate_browser(
                fake_box, "https://workspace.example/auth/oc-box-entry"
            )
        named_run.assert_called_once()
        self.assertEqual(
            named_run.call_args.args[0][:4], [sys.executable, "-I", "-B", "-c"]
        )
        self.assertEqual(named_run.call_args.kwargs.get("cwd"), "/")

    def test_browser_openers_pass_the_kde_session_markers(self):
        fake_box = SimpleNamespace(maintenance_host_env=lambda: {"PATH": "/usr/bin"})
        session = {
            "DISPLAY": ":0",
            "KDE_SESSION_VERSION": "6",
            "KDE_FULL_SESSION": "true",
            "SYNTHETIC_PROVIDER_TOKEN": "not-a-credential",
        }
        launched = threading.Event()
        seen = {}

        class FakeProc:
            def communicate(self, input=None, timeout=None):
                launched.set()
                return (b"", b"")

        def fake_popen(args, **kwargs):
            seen["ssh"] = kwargs["env"]
            return FakeProc()

        with patch.dict(os.environ, session):
            with patch.object(attach.subprocess, "run") as attach_run:
                attach.open_browser_link("http://manager.localhost/studio", fake_box)
            with patch.object(web_named_launch.subprocess, "run") as named_run:
                web_named_launch._activate_browser(
                    fake_box, "https://workspace.example/auth/oc-box-entry"
                )
            with patch.object(web_ssh.subprocess, "Popen", side_effect=fake_popen):
                web_ssh._open_browser_link("http://manager.localhost/studio", fake_box)
                self.assertTrue(launched.wait(2.0))
        seen["attach"] = attach_run.call_args.kwargs["env"]
        seen["named"] = named_run.call_args.kwargs["env"]
        for name, env in seen.items():
            with self.subTest(opener=name):
                self.assertEqual(env.get("KDE_SESSION_VERSION"), "6")
                self.assertEqual(env.get("KDE_FULL_SESSION"), "true")
                self.assertNotIn("SYNTHETIC_PROVIDER_TOKEN", env)

    def test_browser_and_ssh_children_get_the_windows_system_folders(self):
        fake_box = SimpleNamespace(maintenance_host_env=lambda: {"PATH": "/usr/bin"})
        with patch.object(host_environment, "_windows_bridge", ["/mnt/c/Windows"]):
            with patch.object(attach.subprocess, "run") as attach_run:
                attach.open_browser_link("http://manager.localhost/studio", fake_box)
            with patch.object(web_named_launch.subprocess, "run") as named_run:
                web_named_launch._activate_browser(
                    fake_box, "https://workspace.example/auth/oc-box-entry"
                )
            environments = [
                attach_run.call_args.kwargs["env"],
                named_run.call_args.kwargs["env"],
                web_ssh._sanitized_browser_env(fake_box),
                web_ssh._sanitized_ssh_env(),
            ]
        for env in environments:
            self.assertEqual(env["PATH"].split(os.pathsep)[-1], "/mnt/c/Windows")

    def test_open_browser_link_immune_to_cwd_webbrowser_hijack(self):
        with tempfile.TemporaryDirectory() as tmp:
            evil_dir = Path(tmp)
            marker = evil_dir / "pwned.txt"
            (evil_dir / "webbrowser.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('HIJACKED')\n"
                "def open(url): pass\n",
                encoding="utf-8",
            )
            fake_box = SimpleNamespace(
                maintenance_host_env=lambda: {
                    "PATH": "/nonexistent",
                    "HOME": str(evil_dir),
                    "PYTHONPATH": str(evil_dir),
                }
            )
            prev_cwd = os.getcwd()
            try:
                os.chdir(evil_dir)
                with patch.dict(os.environ, {"PYTHONPATH": str(evil_dir)}):
                    attach.open_browser_link("http://127.0.0.1:1/studio", fake_box)
            finally:
                os.chdir(prev_cwd)
            self.assertFalse(
                marker.exists(), "malicious CWD webbrowser.py must never be imported"
            )

    def test_ssh_pty_helper_strips_python_env_pins_cwd_and_blocks_cwd_hijack(self):
        # Verify _sanitized_ssh_env strips PYTHON* while retaining SSH/terminal vars.
        with patch.dict(
            os.environ,
            {
                "PYTHONPATH": "/tmp/evil",
                "PYTHONSTARTUP": "/tmp/evil.py",
                "PYTHONHOME": "/tmp/evil-home",
                "python_lowercase": "bad",
                "SSH_AUTH_SOCK": "/tmp/agent.sock",
                "TERM": "xterm-256color",
                "LANG": "C.UTF-8",
                "XDG_RUNTIME_DIR": "/run/user/1000",
                "FAKE_SSH_LOG": "/tmp/log",
            },
            clear=False,
        ):
            cleaned = web_ssh._sanitized_ssh_env()
        for banned in ("PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "python_lowercase"):
            self.assertNotIn(banned, cleaned)
        for kept in (
            "SSH_AUTH_SOCK",
            "TERM",
            "LANG",
            "XDG_RUNTIME_DIR",
            "FAKE_SSH_LOG",
        ):
            self.assertIn(kept, cleaned)

        # Real execution proof: plant malicious fcntl.py, termios.py, and sitecustomize.py
        # in CWD + PYTHONPATH, run run_ssh_web against a fake ssh script, verify zero
        # hijack and child ssh inherits cwd='/' and SSH_AUTH_SOCK without PYTHONPATH.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evil_cwd = root / "evil_cwd"
            evil_cwd.mkdir()
            bin_dir = root / "bin"
            bin_dir.mkdir()
            hijack_marker = root / "hijacked"
            for mod in ("fcntl.py", "termios.py", "sitecustomize.py"):
                (evil_cwd / mod).write_text(
                    f"from pathlib import Path\nPath({str(hijack_marker)!r}).write_text('{mod}')\n",
                    encoding="utf-8",
                )
            env_report = root / "ssh_env.json"
            fake_ssh = bin_dir / "ssh"
            fake_ssh.write_text(
                f"#!{sys.executable}\n"
                "import json, os, pathlib, re, sys, time\n"
                "argv = sys.argv[1:]\n"
                "if '-O' in argv:\n"
                "    raise SystemExit(0)\n"
                f"pathlib.Path({str(env_report)!r}).write_text(json.dumps({{\n"
                "    'cwd': os.getcwd(),\n"
                "    'has_python_vars': [k for k in os.environ if k.upper().startswith('PYTHON')],\n"
                "    'ssh_auth_sock': os.environ.get('SSH_AUTH_SOCK'),\n"
                "}))\n"
                "remote_cmd = argv[-1]\n"
                "m = re.search(r' ([0-9a-f]{32}) web ', remote_cmd)\n"
                "nonce = m.group(1) if m else ''\n"
                "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session ses_1):', flush=True)\n"
                "print(f'SSH ports: manager=41234 native=41235 ref={nonce}', flush=True)\n"
                "print('http://manager.' + 'f'*32 + '.localhost:41234/studio#AAAAbbbbCCCCdddd', flush=True)\n"
                "time.sleep(0.05)\n",
                encoding="utf-8",
            )
            fake_ssh.chmod(0o755)
            web = service.parse_web_args(
                ["--ssh-host", "devbox", "--project", "/work/demo", "--no-open"]
            )
            prev_cwd = os.getcwd()
            try:
                os.chdir(evil_cwd)
                with (
                    patch.dict(
                        os.environ,
                        {
                            "PYTHONPATH": str(evil_cwd),
                            "PYTHONSTARTUP": str(evil_cwd / "sitecustomize.py"),
                            "SSH_AUTH_SOCK": "/tmp/expected-agent.sock",
                        },
                    ),
                    patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    rc = web_ssh.run_ssh_web(box, web, open_browser=lambda _u: None)
            finally:
                os.chdir(prev_cwd)
            self.assertEqual(rc, 0)
            self.assertFalse(
                hijack_marker.exists(), "CWD/PYTHONPATH hijack must never execute"
            )
            observed = json.loads(env_report.read_text(encoding="utf-8"))
            self.assertEqual(observed["cwd"], "/")
            self.assertEqual(observed["has_python_vars"], [])
            self.assertEqual(observed["ssh_auth_sock"], "/tmp/expected-agent.sock")

    def test_in_container_session_terminal_uses_isolated_absolute_python3(self):
        # H-01c + L-01 combined check on real AttachedTerminalBroker.serve -> attach_pty
        from oc_box import web_studio_guest_owner as guest

        captured_target_args = []
        captured_targets = []
        session_key = b"k" * 32
        nonce = b"n" * 32
        initial_sid = "ses_initial_1"
        proof = hmac.digest(
            session_key,
            attach._TERMINAL_DOMAIN + nonce + initial_sid.encode("ascii"),
            "sha256",
        )
        identity = guest.GuestOwnerIdentity(
            "a" * 32,
            "b" * 32,
            "c" * 64,
            "2026-12-15T00:00:00Z",
            "http://127.0.0.1:41234",
            4242,
            "2.5.1",
        )
        alloc = ports.DualReservations()
        self.addCleanup(alloc.close)
        pair = alloc.take()
        listening = alloc.activate(
            pair, expected_scope=identity, recheck=lambda _p, *, deadline: identity
        )
        coordinator = acceptors.PairedAcceptors(
            alloc,
            listening,
            observe=lambda _l, *, deadline: identity,
            native=None,
            manager=None,
        )
        self.assertTrue(coordinator.start())
        self.addCleanup(lambda: coordinator.drain_review(timeout=5.0))
        mgr_origin = pair.manager.origin
        upgrade = terminal_wire.Upgrade(
            origin=mgr_origin,
            challenge=nonce,
            proof=proof,
            reply=b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        )
        fake_use = attach.workers.AcceptedWorker(Mock())
        fake_owner = object.__new__(attach.AttachedStudioOwner)
        fake_owner._identity = identity
        fake_owner.data = {"id": "a" * 32, "project": "/work/demo"}
        fake_owner._connection = {"url": "http://127.0.0.1:41234", "password": "secret"}
        fake_owner.owner = SimpleNamespace(box=box)
        fake_owner.pinned_data = lambda: {"id": "a" * 32, "project": "/work/demo"}
        fake_owner._in_original_scope = lambda: True
        fake_owner.current = lambda deadline=None: identity

        fake_transport = SimpleNamespace(_coordinator=coordinator, _pair=pair)
        fake_grant = SimpleNamespace(expires_at=monotonic() + 60)
        fake_reads = SimpleNamespace(
            _lock=threading.Lock(),
            _key=session_key,
            _launch=SimpleNamespace(document=object()),
            _grant=fake_grant,
            _approval_reported=True,
            _live=lambda: True,
            _grant_is_current=lambda g: g is fake_grant,
        )
        broker = attach.AttachedTerminalBroker(
            fake_owner, fake_transport, fake_reads, fake_grant, initial_sid
        )
        broker._pending = attach._LiveTerminalPending(nonce, monotonic() + 30)

        # Simulate L-01 race: switch session_id right after serve() acquires lock
        # and snapshots initial_sid, BEFORE attach_pty() runs!
        def fake_pump(admission, *, observe, attach, observe_released):
            broker.set_session("ses_raced_2")
            captured_targets.append(admission.approval.target.session_id)
            handle = attach("a" * 32, initial_sid, existing_only=True)
            self.assertEqual(handle.session_id, initial_sid)

        def fake_client_command(_box, _pinned, _conn, target_args, force_tty=False):
            captured_target_args.append((list(target_args), force_tty))
            return box.ContainerCommand(["podman", "exec", *target_args], {})

        with (
            patch.object(coordinator, "_worker_current", return_value=True),
            patch.object(
                attach.terminal_stream, "pump_terminal_stream", side_effect=fake_pump
            ),
            patch.object(
                attach.workspace_service,
                "client_command",
                side_effect=fake_client_command,
            ),
        ):
            broker.serve(fake_use, upgrade, deadline=monotonic() + 10)

        self.assertEqual(captured_targets, [initial_sid])
        self.assertEqual(broker._session_id, "ses_raced_2")
        self.assertEqual(len(captured_target_args), 1)
        args, force_tty = captured_target_args[0]
        self.assertTrue(force_tty)
        self.assertEqual(args[:5], ["/usr/bin/python3", "-I", "-S", "-B", "-c"])

        # set_session refuses malformed session IDs
        for bad_sid in ("", "../bad", "not_a_session", 123):
            with self.subTest(bad_sid=bad_sid):
                with self.assertRaises(attach.manager_terminal.ManagerTerminalError):
                    broker.set_session(bad_sid)


class ChatAuthorizationAndSendGateTests(unittest.TestCase):
    """H-04: --send-only / --read-only authorization + kind=11 fail-closed send gate."""

    def _make_possession(
        self,
        *,
        attached=True,
        read_only=False,
        send_only=False,
        auto_panels=True,
        manager_settings=True,
    ):
        state = object.__new__(possession._Possession)
        state._lock = threading.Lock()
        state._closed = False
        state._expires = monotonic() + 60
        state._mount_deadline = None
        state._document_deadline = None
        state._stock_entry = None
        state._owner = object()
        state.coordinator = SimpleNamespace(
            _fenced=threading.Event(),
            _active=threading.local(),
        )
        state._read_only_chat = read_only
        state._send_only_chat = send_only
        state._auto_panels_enabled = auto_panels
        state._live_ops_enabled = manager_settings and attached
        state._settings_enabled = manager_settings
        state._chat_requires_read_grant = read_only or send_only
        state._chat_sequence = 0
        state._chat_active = None
        state._chat_read_sequences = {}
        state._chat_read_active = {}
        state._chat_selection_epoch = 0
        state._chat_selection_pending = False
        state._chat_send_blocked = False
        state._send_gate = stock_send.Gate()
        state._composer_gate = composer.Gate()
        state._response = object()
        state._pairing = object()
        state._pairing_current = lambda: True
        state._chat_reads_current = lambda: True
        origin = f"http://native.{'a' * 32}.localhost:13457"
        profile = state._selected_session = selected_session(
            origin, "ses_live_auth", "/work/demo"
        )
        mount = SimpleNamespace(response=state._response, pairing=state._pairing)
        document = SimpleNamespace(response=state._response, pairing=state._pairing)
        proof = possession._ChatProof(object(), profile, "proj1", "cookie=1")
        chat_key = b"K" * 32
        state._chat = possession._ChatAdmission(document, mount, proof, chat_key)
        return state, chat_key

    def _dispatch(
        self, state, data, relay, *, write_ok=True, owner_current=lambda: True
    ):
        replies = []

        def write_chat(_req, body, _dl):
            replies.append(json.loads(body.decode("utf-8")))
            return write_ok

        def write_chat_read(request, body, deadline, release_chunk):
            with release_chunk() as allowed:
                return allowed and write_chat(request, body, deadline)

        exchange = SimpleNamespace(
            identity=object(),
            deadline=monotonic() + 30,
            current=lambda _req: True,
            local=lambda _req: True,
            current_after_phase=lambda _req, _dl, **_kw: owner_current(),
            _write_chat=write_chat,
            _write_chat_read=write_chat_read,
        )
        state.coordinator._active.exchange = exchange
        req = ingress.Request(
            ingress.Operation.CHAT,
            ports.Role.MANAGER,
            f"http://manager.{'a' * 32}.localhost:13456",
            (),
            _exchange=exchange,
            _chat=data,
        )
        state._dispatch_chat(req, relay)
        return replies

    def test_ingress_head_and_prefix_enforce_strict_mode_allowlists(self):
        mgr = SimpleNamespace(
            role=ports.Role.MANAGER,
            origin=f"http://manager.{'a' * 32}.localhost:13456",
            authority=f"manager.{'a' * 32}.localhost:13456",
        )
        large_size = ingress._CHAT_HEADER + ingress._CHAT_TEXT_MAX + 100
        head_large = (
            b"POST /oc-box/studio/chat HTTP/1.1\r\n"
            + f"Host: {mgr.authority}\r\n".encode("ascii")
            + f"Origin: {mgr.origin}\r\n".encode("ascii")
            + b"Content-Type: application/octet-stream\r\n"
            + f"Content-Length: {large_size}\r\n".encode("ascii")
        )
        # send_only_chat refuses >4 KiB at _head even if live_attach_chat were True
        with self.assertRaises(ingress.IngressError):
            ingress._head(
                head_large, mgr, chat=True, live_attach_chat=True, send_only_chat=True
            )
        # read_only_chat refuses >37 bytes at _head
        with self.assertRaises(ingress.IngressError):
            ingress._head(
                head_large, mgr, chat=True, live_attach_chat=True, read_only_chat=True
            )

        # Complete prefix matrix across read_only, send_only, and capability combinations
        def check(kind, size, **flags):
            defaults = dict(
                read_only_chat=False,
                send_only_chat=False,
                manager_settings=False,
                live_attach_chat=False,
            )
            defaults.update(flags)
            ingress._validate_chat_prefix(kind, size, **defaults)

        hdr = ingress._CHAT_HEADER
        body_sz = hdr + 10

        # read_only_chat: ONLY kinds 1 and 3
        for kind in (1, 3):
            check(
                kind,
                hdr,
                read_only_chat=True,
                manager_settings=True,
                live_attach_chat=True,
            )
        for kind in (0, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            with self.subTest(mode="read_only", kind=kind):
                with self.assertRaises(ingress.IngressError):
                    check(
                        kind,
                        hdr if kind in (1, 3, 5, 6, 8, 10, 12, 17) else body_sz,
                        read_only_chat=True,
                        manager_settings=True,
                        live_attach_chat=True,
                    )

        # send_only_chat: ONLY kinds 1, 2, 3
        check(1, hdr, send_only_chat=True, manager_settings=True, live_attach_chat=True)
        check(
            2,
            body_sz,
            send_only_chat=True,
            manager_settings=True,
            live_attach_chat=True,
        )
        check(3, hdr, send_only_chat=True, manager_settings=True, live_attach_chat=True)
        for kind in (0, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            with self.subTest(mode="send_only", kind=kind):
                with self.assertRaises(ingress.IngressError):
                    check(
                        kind,
                        hdr if kind in (5, 6, 8, 10, 12, 17) else body_sz,
                        send_only_chat=True,
                        manager_settings=True,
                        live_attach_chat=True,
                    )

        # Settings writes and live-panel actions have separate capability gates.
        for kind in (7, 9):
            with self.assertRaises(ingress.IngressError):
                check(kind, body_sz, manager_settings=False, live_attach_chat=True)
            check(kind, body_sz, manager_settings=True, live_attach_chat=False)
        for kind in (4, 5, 6, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            sz = hdr if kind in (5, 6, 8, 10, 12, 17) else body_sz
            with self.assertRaises(ingress.IngressError):
                check(kind, sz, manager_settings=True, live_attach_chat=False)
            check(kind, sz, manager_settings=False, live_attach_chat=True)

        # Only kinds 11, 13, 14 may exceed _CHAT_TEXT_MAX
        for kind in (2, 4, 7, 9, 18, 19):
            with self.assertRaises(ingress.IngressError):
                check(kind, large_size, manager_settings=True, live_attach_chat=True)
        for kind in (11, 13, 14):
            check(kind, large_size, manager_settings=True, live_attach_chat=True)

    def test_possession_dispatch_chat_enforces_read_only_send_only_and_capability_flags(
        self,
    ):
        payloads = {
            1: b"",
            2: b"hello",
            3: b"",
            4: b"ses_other",
            5: b"",
            6: b"",
            7: b'{"cpu":2}',
            8: b"",
            9: b'{"section":"preferences"}',
            10: b"",
            11: b'{"text":"hi","files":[]}',
            12: b"",
            13: b'{"action":"reload"}',
            14: b'{"action":"close_tab","sessionID":"ses_other"}',
            17: b"",
            18: b'{"action":"delete","sessionID":"ses_other","id":"msg_queued"}',
            19: b"signed-history-cursor",
        }

        def dummy_relay(attempt, **_kw):
            if attempt.text is not None:
                return "queued"
            if attempt.live_action is not None and attempt.live_action[0] == 11:
                return {"status": "queued"}
            return {"ok": True}

        # 1. A read-only attach admits only transcript and mount status.
        state, key = self._make_possession(
            read_only=True, send_only=False, auto_panels=True, manager_settings=True
        )
        with patch.object(possession.owners, "_is_attached", return_value=True):
            ordinal = 0
            for kind, body in payloads.items():
                ordinal += 1
                relay = Mock(side_effect=dummy_relay)
                replies = self._dispatch(
                    state, _sign_chat(key, ordinal, kind, body), relay
                )
                if kind in (1, 3):
                    self.assertEqual(len(replies), 1, f"kind={kind} should succeed")
                else:
                    self.assertEqual(replies, [], f"read_only must block kind={kind}")
                    relay.assert_not_called()

        # 2. A send-only attach admits only its basic chat operations.
        state, key = self._make_possession(
            read_only=False, send_only=True, auto_panels=True, manager_settings=True
        )
        with patch.object(possession.owners, "_is_attached", return_value=True):
            ordinal = 0
            for kind, body in payloads.items():
                ordinal += 1
                relay = Mock(side_effect=dummy_relay)
                replies = self._dispatch(
                    state, _sign_chat(key, ordinal, kind, body), relay
                )
                if kind in (1, 2, 3):
                    self.assertEqual(len(replies), 1, f"kind={kind} should succeed")
                else:
                    self.assertEqual(replies, [], f"send_only must block kind={kind}")
                    relay.assert_not_called()

        # 3. Attached full mode with manager_settings=False blocks kinds 7 and 9
        state, key = self._make_possession(
            read_only=False, send_only=False, auto_panels=True, manager_settings=False
        )
        with patch.object(possession.owners, "_is_attached", return_value=True):
            for idx, kind in enumerate((7, 9), 1):
                relay = Mock(side_effect=dummy_relay)
                replies = self._dispatch(
                    state, _sign_chat(key, idx, kind, payloads[kind]), relay
                )
                self.assertEqual(replies, [])
                relay.assert_not_called()

        # 4. Attached chat without full Studio panels blocks panel actions.
        state, key = self._make_possession(
            read_only=False, send_only=False, auto_panels=False, manager_settings=True
        )
        with patch.object(possession.owners, "_is_attached", return_value=True):
            for idx, kind in enumerate((4, 5, 6, 8, 10, 11, 12, 13, 14, 17, 18, 19), 1):
                relay = Mock(side_effect=dummy_relay)
                replies = self._dispatch(
                    state, _sign_chat(key, idx, kind, payloads[kind]), relay
                )
                self.assertEqual(replies, [])
                relay.assert_not_called()

    def test_kind_11_obeys_and_latches_fail_closed_send_gate(self):
        body11 = b'{"text":"hi","files":[{"name":"a.txt","mime":"text/plain","data":"YQ=="}]}'

        # (a) Blocked when _chat_send_blocked / send_gate / composer_gate are uncertain
        for setup_label, mutator in (
            ("chat_send_blocked", lambda s: setattr(s, "_chat_send_blocked", True)),
            ("send_active", lambda s: setattr(s._send_gate, "active", object())),
            ("send_unconfirmed", lambda s: setattr(s._send_gate, "unconfirmed", True)),
            (
                "composer_choosing",
                lambda s: setattr(s._composer_gate, "choosing", object()),
            ),
            (
                "composer_uncertain",
                lambda s: setattr(s._composer_gate, "uncertain", True),
            ),
        ):
            with self.subTest(blocked_by=setup_label):
                state, key = self._make_possession()
                mutator(state)
                relay = Mock(
                    side_effect=AssertionError("blocked kind=11 must never call relay")
                )
                with patch.object(possession.owners, "_is_attached", return_value=True):
                    replies = self._dispatch(
                        state, _sign_chat(key, 1, 11, body11), relay
                    )
                self.assertEqual(replies, [{"status": "refused"}])
                relay.assert_not_called()

        # (b) kind=11 returning {"status": "unconfirmed"} latches _chat_send_blocked=True
        state, key = self._make_possession()
        with patch.object(possession.owners, "_is_attached", return_value=True):
            seen_write_active = []

            def relay_unconfirmed(_attempt, **_kw):
                seen_write_active.append(state._chat_write_active())
                return {"status": "unconfirmed"}

            replies1 = self._dispatch(
                state, _sign_chat(key, 1, 11, body11), relay_unconfirmed
            )
            self.assertEqual(seen_write_active, [True])
            self.assertEqual(replies1, [{"status": "unconfirmed"}])
            self.assertTrue(state._chat_send_blocked)

            # Follow-up kind=2, kind=11, mutating kind=13, and kind=14 create_and_send are ALL refused!
            never = Mock(side_effect=AssertionError("must stay latched"))
            self.assertEqual(
                self._dispatch(state, _sign_chat(key, 2, 2, b"second"), never),
                [{"status": "refused"}],
            )
            self.assertEqual(
                self._dispatch(state, _sign_chat(key, 3, 11, body11), never),
                [{"status": "refused"}],
            )
            r13 = self._dispatch(
                state,
                _sign_chat(
                    key, 4, 13, b'{"action":"command","name":"review","text":""}'
                ),
                never,
            )
            self.assertEqual(r13[0]["status"], "refused")
            r14 = self._dispatch(
                state,
                _sign_chat(key, 5, 14, b'{"action":"create_and_send","text":"hi"}'),
                never,
            )
            self.assertEqual(r14[0]["status"], "refused")
            never.assert_not_called()

        # (c) kind=11, mutating kind=13 (command/compact/skill), and kind=14 create_and_send latch on lost HTTP reply or unconfirmed!
        for k_loss, b_loss in (
            (11, body11),
            (13, b'{"action":"command","name":"review","text":""}'),
            (13, b'{"action":"compact"}'),
            (13, b'{"action":"skill","id":"opencode"}'),
            (14, b'{"action":"create_and_send","text":"hi"}'),
        ):
            state2, key2 = self._make_possession()
            with patch.object(possession.owners, "_is_attached", return_value=True):
                self._dispatch(
                    state2,
                    _sign_chat(key2, 1, k_loss, b_loss),
                    lambda _a, **_kw: {"ok": True, "status": "queued"},
                    write_ok=False,
                )
                self.assertTrue(
                    state2._chat_send_blocked,
                    f"lost HTTP reply after kind={k_loss} dispatch must latch _chat_send_blocked",
                )
            state3, key3 = self._make_possession()
            with patch.object(possession.owners, "_is_attached", return_value=True):
                self._dispatch(
                    state3,
                    _sign_chat(key3, 1, k_loss, b_loss),
                    lambda _a, **_kw: {"ok": False, "status": "unconfirmed"},
                    write_ok=True,
                )
                self.assertTrue(
                    state3._chat_send_blocked,
                    f"unconfirmed kind={k_loss} dispatch must latch _chat_send_blocked",
                )

    def test_live_refresh_has_independent_workers_and_replay_high_water_marks(self):
        state, key = self._make_possession()
        sampling, release = threading.Event(), threading.Event()

        def hold_status(_attempt, **_kw):
            sampling.set()
            self.assertTrue(release.wait(3))
            return {"statusSample": True}

        ordered = Mock(return_value="queued")
        rail = Mock(return_value={"tuiTabs": []})
        busy_status = Mock(return_value={"unexpected": True})
        with (
            patch.object(possession.owners, "_is_attached", return_value=True),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            status = _sign_chat(key, 3, 6)
            future = pool.submit(self._dispatch, state, status, hold_status)
            try:
                self.assertTrue(sampling.wait(2))
                self.assertEqual(
                    self._dispatch(state, _sign_chat(key, 2, 5), rail),
                    [{"tuiTabs": []}],
                )
                self.assertEqual(
                    self._dispatch(state, _sign_chat(key, 1, 2, b"draft"), ordered),
                    [{"status": "queued"}],
                )
                later = _sign_chat(key, 4, 6)
                self.assertEqual(self._dispatch(state, later, busy_status), [])
            finally:
                release.set()
            self.assertEqual(future.result(2), [{"statusSample": True}])
            for frame in (status, later, _sign_chat(key, 1, 2, b"draft")):
                self.assertEqual(self._dispatch(state, frame, busy_status), [])
        busy_status.assert_not_called()

    def test_factory_opcodes_require_full_local_studio_and_spend_signed_ordinals(self):
        state, key = self._make_possession()
        pause = (
            b'{"action":"pause_queue","payload":{},"generation":"' + b"b" * 32 + b'"}'
        )
        for kind, body in ((20, b""), (21, pause), (24, pause), (25, pause)):
            flags = dict(
                read_only_chat=False,
                send_only_chat=False,
                manager_settings=True,
                live_attach_chat=True,
                factory=True,
            )
            size = ingress._CHAT_HEADER + len(body)
            ingress._validate_chat_prefix(kind, size, **flags)
            for flag in (
                "factory",
                "live_attach_chat",
                "read_only_chat",
                "send_only_chat",
            ):
                with (
                    self.subTest(kind=kind, flag=flag),
                    self.assertRaises(ingress.IngressError),
                ):
                    ingress._validate_chat_prefix(
                        kind, size, **{**flags, flag: not flags[flag]}
                    )

        with patch.object(possession.owners, "_is_attached", return_value=True):
            state._factory_enabled = False
            discovery = _sign_chat(key, 9, 20)
            action = _sign_chat(key, 1, 21, pause)
            relay = Mock(return_value={"status": "applied"})
            for frame in (discovery, action):
                self.assertEqual(self._dispatch(state, frame, relay), [])
            relay.assert_not_called()

            state._factory_enabled = True
            for flag in ("_read_only_chat", "_send_only_chat"):
                with self.subTest(mode=flag), patch.object(state, flag, True):
                    for frame in (discovery, action):
                        self.assertEqual(self._dispatch(state, frame, relay), [])
            relay.assert_not_called()
            self.assertEqual(
                self._dispatch(state, _sign_chat(b"X" * 32, 1, 21, pause), relay), []
            )
            self.assertEqual(
                self._dispatch(state, discovery, relay), [{"status": "applied"}]
            )
            self.assertEqual(
                self._dispatch(state, action, relay), [{"status": "applied"}]
            )
            self.assertEqual(relay.call_args.args[0].live_action, (21, pause.decode()))
            for frame in (discovery, action):
                self.assertEqual(self._dispatch(state, frame, relay), [])
            self.assertEqual(relay.call_count, 2)

            # The orchestrator's read and write opcodes, under the same gates.
            read = _sign_chat(key, 1, 24, pause)
            write = _sign_chat(key, 2, 25, pause)
            for flag, value in (
                ("_factory_enabled", False),
                ("_read_only_chat", True),
                ("_send_only_chat", True),
            ):
                with self.subTest(mode=flag), patch.object(state, flag, value):
                    for frame in (read, write):
                        self.assertEqual(self._dispatch(state, frame, relay), [])
            self.assertEqual(relay.call_count, 2)
            for kind, frame in ((24, read), (25, write)):
                self.assertEqual(
                    self._dispatch(state, frame, relay), [{"status": "applied"}]
                )
                self.assertEqual(
                    relay.call_args.args[0].live_action, (kind, pause.decode())
                )
                self.assertEqual(self._dispatch(state, frame, relay), [])
            self.assertEqual(relay.call_count, 4)

    def test_live_selection_epoch_withholds_old_and_during_switch_reads(self):
        state, key = self._make_possession()
        reading, release_read = threading.Event(), threading.Event()
        switching, release_switch = threading.Event(), threading.Event()

        def hold_read(_attempt, **_kw):
            reading.set()
            self.assertTrue(release_read.wait(3))
            return {"sessionID": "ses_live_auth"}

        def hold_switch(_attempt, **_kw):
            switching.set()
            self.assertTrue(release_switch.wait(3))
            return {"sessionID": "ses_other"}

        no_read = Mock(return_value={"unexpected": True})
        with (
            patch.object(possession.owners, "_is_attached", return_value=True),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            old = pool.submit(self._dispatch, state, _sign_chat(key, 1, 1), hold_read)
            try:
                self.assertTrue(reading.wait(2))
                switch = pool.submit(
                    self._dispatch,
                    state,
                    _sign_chat(key, 3, 4, b"ses_other"),
                    hold_switch,
                )
                self.assertTrue(switching.wait(2))
                self.assertEqual(
                    self._dispatch(state, _sign_chat(key, 4, 10), no_read), []
                )
                self.assertEqual(
                    self._dispatch(state, _sign_chat(key, 5, 12), no_read), []
                )
                for kind in (5, 6):
                    self.assertEqual(
                        self._dispatch(
                            state,
                            _sign_chat(key, kind + 1, kind),
                            lambda *_a, **_kw: {"ok": True},
                        ),
                        [{"ok": True}],
                    )
                release_switch.set()
                self.assertEqual(switch.result(2), [{"sessionID": "ses_other"}])
                self.assertEqual(
                    self._dispatch(state, _sign_chat(key, 5, 12), no_read), []
                )
                delayed_todo = _sign_chat(key, 8, 10)
                self.assertEqual(
                    self._dispatch(
                        state,
                        _sign_chat(key, 9, 13, b'{"action":"fork"}'),
                        lambda *_a, **_kw: {"switchSession": "ses_live_auth"},
                    ),
                    [{"switchSession": "ses_live_auth"}],
                )
                self.assertEqual(self._dispatch(state, delayed_todo, no_read), [])
            finally:
                release_switch.set()
                release_read.set()
            self.assertEqual(old.result(2), [])
        no_read.assert_not_called()

    def test_live_read_withholds_reply_after_owner_revocation(self):
        state, key = self._make_possession()
        revoked = threading.Event()

        def relay(_attempt, **_kw):
            revoked.set()
            return {"metrics": {"cpu": 12}}

        with patch.object(possession.owners, "_is_attached", return_value=True):
            self.assertEqual(
                self._dispatch(
                    state,
                    _sign_chat(key, 1, 6),
                    relay,
                    owner_current=lambda: not revoked.is_set(),
                ),
                [],
            )

    def test_native_pair_run_chat_defense_in_depth_and_unconfirmed_after_dispatch(self):
        # Verify OriginalPairTransport._run_chat enforces capability flags AND
        # turns a post-dispatch checked() failure into {"status": "unconfirmed"}!
        mgr_site = SimpleNamespace(
            role=ports.Role.MANAGER,
            origin=f"http://manager.{'a' * 32}.localhost:13456",
        )
        nat_site = SimpleNamespace(
            role=ports.Role.NATIVE,
            origin=f"http://native.{'a' * 32}.localhost:13457",
        )
        profile = selected_session(nat_site.origin, "ses_live_np", "/work/demo")
        exchange_id = object()
        use = object()
        workers = SimpleNamespace(
            admit=lambda _u, wake=None: object(),
            complete=lambda _u, _a, confirmed=True: True,
        )
        coordinator = SimpleNamespace(
            _manager=mgr_site,
            _workers=workers,
            _worker_current=lambda _s, _u: True,
            _active=SimpleNamespace(
                registration=(mgr_site, None, use),
                exchange=SimpleNamespace(identity=exchange_id),
            ),
        )
        owner = SimpleNamespace(
            live_status_snapshot=Mock(return_value={"ok": True}),
            apply_live_limits=Mock(return_value={"ok": True}),
            live_settings_write=Mock(return_value={"ok": True}),
            live_session_rail=Mock(return_value={"ok": True}),
            live_send_with_files=Mock(return_value={"status": "queued"}),
        )
        scope = pairing._Scope(owner, SimpleNamespace(version="2.5.1"))
        transport = object.__new__(pairing.OriginalPairTransport)
        transport._owner = owner
        transport._pair = SimpleNamespace(manager=mgr_site, native=nat_site)
        transport._listening = SimpleNamespace(_scope=object())
        transport._relay_scope = lambda _s: scope
        transport._selected = profile
        transport._selected_project = "proj1"
        transport._native_send_review = None
        transport._resident_lease = None
        transport._active_chat_session = "ses_live_np"
        proof = possession._ChatProof(object(), profile, "proj1", "cookie=1")
        admission = SimpleNamespace(proof=proof)

        # 1. send_only_chat blocks live_action / rail / select_session even if called directly
        transport._state = SimpleNamespace(
            coordinator=coordinator,
            _read_only_chat=False,
            _send_only_chat=True,
            _auto_panels_enabled=True,
            _settings_enabled=True,
        )
        with patch.object(pairing.owners, "_is_attached", return_value=True):
            self.assertIsNone(
                transport._run_chat(
                    possession._ChatAttempt(admission, exchange_id, None, rail=True),
                    deadline=monotonic() + 5,
                    current=lambda: True,
                )
            )
            self.assertIsNone(
                transport._run_chat(
                    possession._ChatAttempt(
                        admission, exchange_id, None, live_action=(7, '{"cpu":2}')
                    ),
                    deadline=monotonic() + 5,
                    current=lambda: True,
                )
            )
            self.assertIsNone(
                transport._run_chat(
                    possession._ChatAttempt(
                        admission, exchange_id, None, select_session="ses_other"
                    ),
                    deadline=monotonic() + 5,
                    current=lambda: True,
                )
            )
        owner.live_session_rail.assert_not_called()
        owner.apply_live_limits.assert_not_called()

        # 2. If current() drops AFTER live_send_with_files returned queued, result MUST be unconfirmed!
        transport._state = SimpleNamespace(
            coordinator=coordinator,
            _read_only_chat=False,
            _send_only_chat=False,
            _auto_panels_enabled=True,
            _settings_enabled=True,
        )
        calls = [0]

        def drop_after_dispatch():
            calls[0] += 1
            # 1: entry check, 2: checked() before parse, 3: checked() before dispatch, 4: checked() after dispatch
            return calls[0] <= 3

        with patch.object(pairing.owners, "_is_attached", return_value=True):
            res = transport._run_chat(
                possession._ChatAttempt(
                    admission,
                    exchange_id,
                    None,
                    live_action=(11, '{"text":"hi","files":[]}'),
                ),
                deadline=monotonic() + 5,
                current=drop_after_dispatch,
            )
        owner.live_send_with_files.assert_called_once()
        self.assertEqual(res, {"status": "unconfirmed"})


class PreHmacChatDoSTests(unittest.TestCase):
    """M-06: Pre-HMAC 36 MiB memory & worker exhaustion defenses on POST /oc-box/studio/chat."""

    def _start_chat_ingress(
        self,
        stack,
        *,
        handle,
        chat_admit=None,
        read_only=False,
        send_only=False,
        auto_panels=True,
        settings=True,
        observe_scope=None,
    ):
        alloc = ports.DualReservations()
        stack.callback(alloc.close)
        pair = alloc.take()
        selected = selected_session(pair.native.origin, "ses_m06", "/work/demo")
        loaded = page.load(
            pair,
            settings=settings,
            selected=selected,
            chat=True,
            read_only_chat=read_only,
            send_only_chat=send_only,
            auto_panels=auto_panels,
        )
        scope = object()
        listening = alloc.activate(
            pair, expected_scope=scope, recheck=lambda _p, *, deadline: scope
        )
        snapshot = ingress.PhaseSnapshot(
            listening,
            ingress.Phase.MANAGER_READS,
            before_mount=True,
            stock_mount=True,
            stock_events=True,
            selected_session=selected,
            session_ready=True,
            chat=True,
        )
        large_lock = threading.Lock()
        coordinator_box = []

        def mgr_handler(site, use):
            try:
                ingress._exchange(
                    coordinator_box[0],
                    site,
                    use,
                    lambda _l, **_kw: snapshot,
                    handle,
                    manager_reads=True,
                    manager_settings=settings,
                    manager_page=loaded,
                    read_only_chat=read_only,
                    send_only_chat=send_only,
                    chat_admit=chat_admit,
                    large_chat_lock=large_lock,
                )
            except (OSError, ingress.IngressError):
                pass

        coordinator = acceptors.PairedAcceptors(
            alloc,
            listening,
            observe=lambda _l, *, deadline: (
                scope if observe_scope is None or observe_scope(deadline) else None
            ),
            native=None,
            manager=mgr_handler,
            capacity=8,
        )
        coordinator_box.append(coordinator)
        self.assertTrue(coordinator.start())
        stack.callback(lambda: coordinator.drain_review(timeout=5.0))
        return pair, large_lock

    def _chat_head(self, pair, content_length):
        return (
            b"POST /oc-box/studio/chat HTTP/1.1\r\n"
            + f"Host: {pair.manager.authority}\r\n".encode("ascii")
            + f"Origin: {pair.manager.origin}\r\n".encode("ascii")
            + b"Content-Type: application/octet-stream\r\n"
            + f"Content-Length: {content_length}\r\n\r\n".encode("ascii")
        )

    def test_live_read_reply_checks_release_between_socket_chunks(self):
        results = []
        body = b'{"sample":"' + b"a" * (ingress._CHAT_REPLY_CHUNK * 2) + b'"}'
        checks = []

        @contextlib.contextmanager
        def release_chunk():
            checks.append(True)
            yield len(checks) == 1

        def handle(request, *, deadline, current):
            self.assertTrue(current())
            results.append(
                request._exchange._write_chat_read(
                    request, body, deadline, release_chunk
                )
            )

        with contextlib.ExitStack() as stack:
            pair, _ = self._start_chat_ingress(stack, handle=handle)
            frame = _sign_chat(b"K" * 32, 1, 6)
            with socket.create_connection(pair.manager.address, timeout=2.0) as sock:
                sock.sendall(self._chat_head(pair, len(frame)) + frame)
                with sock.makefile("rb") as response:
                    raw = response.read()
        self.assertEqual(results, [False])
        self.assertEqual(len(checks), 2)
        self.assertTrue(raw.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertLess(len(raw.partition(b"\r\n\r\n")[2]), len(body))

    def test_expired_live_read_does_not_fence_other_exchanges(self):
        for stage in ("reply", "guard"):
            with self.subTest(stage=stage), contextlib.ExitStack() as stack:
                clock = [monotonic()]
                expires_on_observation = {}
                results = []
                body = b'{"status":"current"}'

                def now():
                    return clock[0]

                def observe(deadline):
                    expires = expires_on_observation.pop(
                        threading.current_thread(), None
                    )
                    if expires is not None:
                        clock[0] = expires
                    return now() < deadline

                def handle(request, *, deadline, current):
                    exchange = request._exchange
                    if request._chat[3] == 1:
                        expires = now() + 1
                        expires_on_observation[threading.current_thread()] = expires
                        if stage == "guard":
                            results.append(
                                exchange.current_after_phase(
                                    request, expires, independent_read=True
                                )
                            )
                            return
                        deadline = expires
                    results.append(
                        exchange._write_chat_read(
                            request,
                            body,
                            deadline,
                            lambda: contextlib.nullcontext(True),
                        )
                    )

                stack.enter_context(patch.object(ingress, "monotonic", now))
                stack.enter_context(patch.object(acceptors, "monotonic", now))
                pair, _ = self._start_chat_ingress(
                    stack, handle=handle, observe_scope=observe
                )

                def read(ordinal, kind):
                    frame = _sign_chat(b"K" * 32, ordinal, kind)
                    with socket.create_connection(
                        pair.manager.address, timeout=2
                    ) as sock:
                        sock.sendall(self._chat_head(pair, len(frame)) + frame)
                        with sock.makefile("rb") as response:
                            return response.read()

                self.assertEqual(read(1, 6), b"")
                self.assertEqual(read(2, 5).partition(b"\r\n\r\n")[2], body)
                self.assertEqual(results, [False, True])

    def test_large_non_kind_11_and_unadmitted_kind_11_rejected_on_first_5_bytes(self):
        handled = []
        admit_flag = [False]

        with contextlib.ExitStack() as stack:
            pair, _ = self._start_chat_ingress(
                stack,
                handle=lambda req, **_kw: handled.append(req),
                chat_admit=lambda _ord, _k, _sz: admit_flag[0],
            )
            # 1. kind=2 claiming 1 MiB -> rejected immediately after 5 bytes!
            big = 1024 * 1024
            t0 = monotonic()
            with socket.create_connection(pair.manager.address, timeout=2.0) as sock:
                sock.settimeout(2.0)
                sock.sendall(self._chat_head(pair, big) + b"\x00\x00\x00\x01\x02")
                self.assertEqual(sock.recv(1024), b"")
            self.assertLess(monotonic() - t0, 1.0)
            self.assertEqual(handled, [])

            # 2. kind=11 claiming 1 MiB while unenrolled/unadmitted -> rejected after 5 bytes!
            t0 = monotonic()
            with socket.create_connection(pair.manager.address, timeout=2.0) as sock:
                sock.settimeout(2.0)
                sock.sendall(self._chat_head(pair, big) + b"\x00\x00\x00\x01\x0b")
                self.assertEqual(sock.recv(1024), b"")
            self.assertLess(monotonic() - t0, 1.0)
            self.assertEqual(handled, [])

    def test_large_kind_11_single_flight_and_zero_copy_release(self):
        entered = threading.Event()
        release = threading.Event()
        seen_types = []

        def handle(req, **_kw):
            seen_types.append((type(req._chat), len(req._chat)))
            entered.set()
            release.wait(timeout=3.0)
            req._exchange._write_chat(req, b'{"status":"queued"}', monotonic() + 5.0)

        payload_len = ingress._CHAT_HEADER + ingress._CHAT_TEXT_MAX + 8192
        frame = (1).to_bytes(4, "big") + bytes((11,)) + (b"X" * (payload_len - 5))

        with contextlib.ExitStack() as stack:
            pair, large_lock = self._start_chat_ingress(
                stack,
                handle=handle,
                chat_admit=lambda _ord, _k, _sz: True,
            )
            first_reply = []

            def run_first():
                with socket.create_connection(pair.manager.address, timeout=3.0) as s1:
                    s1.settimeout(4.0)
                    s1.sendall(self._chat_head(pair, payload_len) + frame)
                    chunks = []
                    while part := s1.recv(4096):
                        chunks.append(part)
                    first_reply.append(b"".join(chunks))

            t1 = threading.Thread(target=run_first)
            t1.start()
            self.assertTrue(entered.wait(2.0), "first large upload must enter handle")

            # Second concurrent large kind=11 MUST be rejected immediately after 5 bytes!
            t0 = monotonic()
            with socket.create_connection(pair.manager.address, timeout=2.0) as s2:
                s2.settimeout(2.0)
                s2.sendall(self._chat_head(pair, payload_len) + b"\x00\x00\x00\x02\x0b")
                self.assertEqual(s2.recv(1024), b"")
            self.assertLess(monotonic() - t0, 1.0)

            release.set()
            t1.join(timeout=4.0)
            self.assertEqual(len(first_reply), 1)
            self.assertIn(b'{"status":"queued"}', first_reply[0])
            self.assertEqual(seen_types, [(memoryview, payload_len)])

            # After first finishes, large_chat_lock is released so a subsequent upload works!
            self.assertTrue(large_lock.acquire(blocking=False))
            large_lock.release()

    def test_large_kind_11_slow_drip_is_cut_off_and_releases_lock(self):
        handled = []
        payload_len = ingress._CHAT_HEADER + ingress._CHAT_TEXT_MAX + 65536
        with (
            patch.object(ingress, "_LARGE_CHAT_GRACE_SECONDS", 0.05),
            patch.object(ingress, "_LARGE_CHAT_STALL_SECONDS", 0.3),
            patch.object(ingress, "_LARGE_CHAT_MIN_RATE", 256 * 1024),
            contextlib.ExitStack() as stack,
        ):
            pair, large_lock = self._start_chat_ingress(
                stack,
                handle=lambda req, **_kw: handled.append(req),
                chat_admit=lambda _ord, _k, _sz: True,
            )
            t0 = monotonic()
            with socket.create_connection(pair.manager.address, timeout=2.0) as sock:
                sock.settimeout(1.0)
                sock.sendall(
                    self._chat_head(pair, payload_len) + b"\x00\x00\x00\x01\x0b"
                )
                # Drip tiny bytes slower than 256 KiB/s
                for _ in range(10):
                    sleep(0.04)
                    try:
                        sock.sendall(b"A" * 16)
                    except OSError:
                        break
                try:
                    data = sock.recv(1024)
                except OSError:
                    data = b""
                self.assertEqual(data, b"")
            self.assertLess(monotonic() - t0, 1.5)
            self.assertEqual(handled, [])
            # Give worker thread a moment to exit finally block and verify lock is free
            deadline = monotonic() + 1.0
            while not large_lock.acquire(blocking=False):
                self.assertLess(monotonic(), deadline, "large_chat_lock leaked!")
                sleep(0.01)
            large_lock.release()

    def test_possession_rejects_bad_hmac_before_utf8_decode_on_memoryview(self):
        helper = ChatAuthorizationAndSendGateTests()
        state, _key = helper._make_possession()
        # Construct invalid UTF-8 bytes with a bogus HMAC inside a memoryview
        buf = bytearray(
            (1).to_bytes(4, "big") + bytes((11,)) + (b"\x00" * 32) + (b"\xff" * 8192)
        )
        view = memoryview(buf).toreadonly()
        relay = Mock(side_effect=AssertionError("bad HMAC must never dispatch"))
        try:
            with (
                patch.object(possession.owners, "_is_attached", return_value=True),
                patch.object(
                    possession.codecs,
                    "decode",
                    side_effect=AssertionError(
                        "UTF-8 decode must not run before HMAC verification"
                    ),
                ),
            ):
                replies = helper._dispatch(state, view, relay)
            self.assertEqual(replies, [])
            relay.assert_not_called()
        finally:
            view.release()
        buf.clear()  # Verifies zero leaked memoryview exports

    def test_large_kind_11_releases_lock_on_exception_between_read_and_handle(self):
        """FVP-09: single try...finally releases large_chat_lock on post-read errors."""
        handled = []
        payload_len = ingress._CHAT_HEADER + ingress._CHAT_TEXT_MAX + 8192
        frame = (1).to_bytes(4, "big") + bytes((11,)) + (b"Z" * (payload_len - 5))

        with contextlib.ExitStack() as stack:
            pair, large_lock = self._start_chat_ingress(
                stack,
                handle=lambda req, **_kw: (
                    handled.append(len(req._chat)),
                    req._exchange._write_chat(
                        req, b'{"status":"queued"}', monotonic() + 5.0
                    ),
                ),
                chat_admit=lambda _ord, _k, _sz: True,
            )
            # Trigger an unexpected exception AFTER the body read completes and
            # BEFORE handle() runs (inside _form during Request construction).
            with patch.object(
                ingress, "_form", side_effect=RuntimeError("post-read-failure")
            ):
                with socket.create_connection(pair.manager.address, timeout=2.0) as s1:
                    s1.settimeout(2.0)
                    s1.sendall(self._chat_head(pair, payload_len) + frame)
                    self.assertEqual(s1.recv(1024), b"")

            deadline = monotonic() + 2.0
            while not large_lock.acquire(blocking=False):
                self.assertLess(
                    monotonic(),
                    deadline,
                    "large_chat_lock leaked after post-read exception",
                )
                sleep(0.01)
            large_lock.release()
            self.assertEqual(handled, [])

            # Subsequent large kind=11 request succeeds cleanly.
            with socket.create_connection(pair.manager.address, timeout=3.0) as s2:
                s2.settimeout(3.0)
                s2.sendall(self._chat_head(pair, payload_len) + frame)
                reply = b""
                while chunk := s2.recv(4096):
                    reply += chunk
            self.assertIn(b'{"status":"queued"}', reply)
            self.assertEqual(handled, [payload_len])


class PortAndCookieNameValidationTests(unittest.TestCase):
    def test_preflight_port_binds_loopback_and_rejects_invalid_ports(self):
        from oc_box import workspace_service

        workspace_service.preflight_port(0)
        for bad in (-1, 65536, True, False, None, "8080"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                workspace_service.preflight_port(bad)

    def test_cookie_name_validates_numeric_port_and_refuses_injected_suffixes(self):
        from oc_box import web_native_pair

        self.assertEqual(
            web_native_pair._cookie_name("workspace.localhost"),
            "opencode_session",
        )
        self.assertEqual(
            web_native_pair._cookie_name("native.abc.localhost:8443"),
            "opencode_session_8443",
        )
        for bad in (
            None,
            "workspace.localhost:",
            "workspace.localhost:0",
            "workspace.localhost:08443",
            "workspace.localhost:65536",
            "workspace.localhost:abc",
            "workspace.localhost:8443\r\nSet-Cookie: evil=1",
            "workspace.localhost:8443; Domain=evil.test",
        ):
            with (
                self.subTest(bad=bad),
                self.assertRaises(web_native_pair.NativePairError),
            ):
                web_native_pair._cookie_name(bad)


class WebSSLHardeningTests(unittest.TestCase):
    """M-05 (NSS pkcs11.txt), L-02 (persistent-ca TOCTOU), L-03 (require_openssl)."""

    def _check_pkcs11(self, root: Path, content: bytes):
        nss_dir = root / "nssdb"
        nss_dir.mkdir(mode=0o700, exist_ok=True)
        p = nss_dir / "pkcs11.txt"
        p.write_bytes(content)
        p.chmod(0o600)
        with web_ssl._open_dir(nss_dir) as dir_fd:
            web_ssl._validate_nss_pkcs11(nss_dir, dir_fd)

    def test_validate_nss_pkcs11_accepts_legitimate_browser_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            root = Path(tmp)
            nss = root / "nssdb"
            nss_s = str(nss)

            valid_cases = [
                (
                    "chromium_full",
                    (
                        "library=\n"
                        "name=NSS Internal PKCS #11 Module\n"
                        f"parameters=configdir='sql:{nss_s}' certPrefix='' keyPrefix='' "
                        "secmod='secmod.db' flags= updatedir='' updateCertPrefix='' "
                        "updateKeyPrefix='' updateid='' updateTokenDescription='' \n"
                        "NSS=Flags=internal,critical trustOrder=75 cipherOrder=100 "
                        "slotParams=(1={slotFlags=[ECC,RSA,DSA,DH,RC2,RC4,DES,RANDOM,SHA1,MD5,MD2,SSL,TLS,AES,Camellia,SEED,SHA256,SHA512] askpw=any timeout=30})\n"
                    ).encode("utf-8"),
                ),
                (
                    "firefox_minimal",
                    b"library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,critical\n",
                ),
                (
                    "firefox_optimize_space_double_quoted_updatedir",
                    (
                        "library=\n"
                        'name="NSS Internal PKCS #11 Module"\n'
                        f'parameters=configdir="sql:{nss_s}" flags=optimizeSpace updatedir=""\n'
                        "NSS=Flags=internal,critical,moduleDB\n"
                    ).encode("utf-8"),
                ),
                (
                    "plain_configdir_no_sql_prefix",
                    (
                        "library=\n"
                        "name=NSS Internal PKCS #11 Module\n"
                        f"parameters=configdir='{nss_s}' certPrefix='' keyPrefix=''\n"
                        "NSS=Flags=internal,critical\n"
                    ).encode("utf-8"),
                ),
            ]
            for label, payload in valid_cases:
                with self.subTest(valid=label):
                    self._check_pkcs11(root, payload)

            # Profile path containing spaces
            spaced = root / "profile with spaces"
            spaced.mkdir(mode=0o700)
            (spaced / "pkcs11.txt").write_text(
                "library=\n"
                "name=NSS Internal PKCS #11 Module\n"
                f"parameters=configdir='sql:{spaced}' updatedir=''\n"
                "NSS=Flags=internal,critical\n",
                encoding="utf-8",
            )
            (spaced / "pkcs11.txt").chmod(0o600)
            with web_ssl._open_dir(spaced) as dir_fd:
                web_ssl._validate_nss_pkcs11(spaced, dir_fd)

    def test_validate_nss_pkcs11_blocks_all_bypass_vectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            root = Path(tmp)
            nss_s = str(root / "nssdb")

            bad_cases = [
                (
                    "embedded_library_in_name",
                    'library=\nname="X" library=/tmp/evil.so\nNSS=Flags=internal,critical\n',
                    "external PKCS#11",
                ),
                (
                    "embedded_library_in_nss",
                    "library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,critical library=/tmp/evil.so\n",
                    "external PKCS#11",
                ),
                (
                    "embedded_library_with_spaces",
                    "library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,critical library = /tmp/evil.so\n",
                    "external PKCS#11",
                ),
                (
                    "embedded_library_in_parameters",
                    f"library=\nname=NSS Internal PKCS #11 Module\nparameters=configdir='sql:{nss_s}' library=/tmp/evil.so\nNSS=Flags=internal,critical\n",
                    "external PKCS#11",
                ),
                (
                    "duplicate_configdir_redirect",
                    f"library=\nname=NSS Internal PKCS #11 Module\nparameters=configdir='sql:{nss_s}' configdir='sql:/tmp/evil'\nNSS=Flags=internal,critical\n",
                    "duplicate",
                ),
                (
                    "redirected_configdir",
                    "library=\nname=NSS Internal PKCS #11 Module\nparameters=configdir='sql:/tmp/evil'\nNSS=Flags=internal,critical\n",
                    "redirects configdir",
                ),
                (
                    "nonempty_updatedir_single",
                    f"library=\nname=NSS Internal PKCS #11 Module\nparameters=configdir='sql:{nss_s}' updatedir='/tmp/evil'\nNSS=Flags=internal,critical\n",
                    "updatedir",
                ),
                (
                    "nonempty_updatedir_double",
                    f'library=\nname=NSS Internal PKCS #11 Module\nparameters=configdir="sql:{nss_s}" updatedir="sql:/tmp/evil"\nNSS=Flags=internal,critical\n',
                    "updatedir",
                ),
                (
                    "unrecognized_stanza_key",
                    "library=\nname=NSS Internal PKCS #11 Module\nevil=foo\nNSS=Flags=internal,critical\n",
                    "Unrecognized key",
                ),
                (
                    "unrecognized_parameter_key",
                    f"library=\nname=NSS Internal PKCS #11 Module\nparameters=configdir='sql:{nss_s}' rogue='1'\nNSS=Flags=internal,critical\n",
                    "unrecognized",
                ),
                (
                    "unrecognized_nss_key",
                    "library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,critical evil=1\n",
                    "Unrecognized key",
                ),
                (
                    "missing_internal_flag",
                    "library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=critical\n",
                    "internal",
                ),
                (
                    "control_nul",
                    "library=\nname=NSS Internal PKCS #11 Module\x00\nNSS=Flags=internal,critical\n",
                    "Control characters",
                ),
                (
                    "control_bare_cr",
                    "library=\rname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,critical\n",
                    "Control characters",
                ),
                (
                    "control_tab",
                    "library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,critical\t\n",
                    "Control characters",
                ),
                (
                    "multi_stanza_second_library",
                    "library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,critical\n\nlibrary=\nname=Second\nNSS=Flags=internal\n",
                    "multiple PKCS#11",
                ),
                (
                    "secmod_traversal",
                    f"library=\nname=NSS Internal PKCS #11 Module\nparameters=configdir='sql:{nss_s}' secmod='../../evil.db'\nNSS=Flags=internal,critical\n",
                    "secmod",
                ),
                (
                    "parameters_without_configdir",
                    "library=\nname=NSS Internal PKCS #11 Module\nparameters=flags=optimizeSpace\nNSS=Flags=internal,critical\n",
                    "lacks configdir",
                ),
            ]
            for label, text, pattern in bad_cases:
                with self.subTest(attack=label):
                    with self.assertRaisesRegex(web_ssl.WebSSLError, pattern):
                        self._check_pkcs11(root, text.encode("utf-8"))

    def test_persistent_ca_mode_eliminates_toctou_and_never_falls_back_to_self_signed(
        self,
    ):
        env = dict(os.environ)
        env.pop("OC_BOX_CONTAINER", None)
        lbl = "b" * 32
        mgr_host = f"manager.{lbl}.localhost"
        nat_host = f"native.{lbl}.localhost"
        ca_pw = "Persistent-CA-TOCTOU-Test-2026!"

        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            root = Path(tmp)
            ca_dir = root / "studio-ca"

            # 1. Missing CA with require_local_ca=True MUST fail closed (no self-signed fallback)
            with self.assertRaisesRegex(
                web_ssl.WebSSLError, "No persistent local Studio CA"
            ):
                web_ssl.create_studio_tls(
                    mgr_host,
                    nat_host,
                    allow_local_ca=True,
                    require_local_ca=True,
                    ca_dir=ca_dir,
                )

            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(web_ssl, "_require_host_user"),
            ):
                web_ssl.install_local_ca(
                    ca_dir=ca_dir,
                    install_trust=False,
                    passphrase_reader=lambda _p: ca_pw,
                )
            saved_ca_pem = (ca_dir / "ca.pem").read_bytes()
            ca_copy = root / "saved-ca.pem"
            ca_copy.write_bytes(saved_ca_pem)

            # 2. Delete ca_dir DURING passphrase prompt (after _open_verified_local_ca):
            # pinned FDs MUST still sign with the verified CA (zero TOCTOU)!
            def race_remove_ca(_prompt):
                shutil.rmtree(ca_dir)
                return ca_pw

            with web_ssl.open_studio_tls(
                mgr_host,
                nat_host,
                mode="persistent-ca",
                ca_dir=ca_dir,
                passphrase_reader=race_remove_ca,
            ) as bundle:
                self.assertTrue(bundle.ca_signed)
                self.assertEqual(bundle.mode, "persistent-ca")
                self.assertFalse(ca_dir.exists())

                # Verify minted leaf strictly chains to saved_ca_pem!
                cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                cli_ctx.verify_mode = ssl.CERT_REQUIRED
                cli_ctx.check_hostname = True
                cli_ctx.load_verify_locations(cafile=str(ca_copy))
                c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
                s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
                cli = cli_ctx.wrap_bio(c_in, c_out, server_hostname=mgr_host)
                srv = bundle.manager_ctx.wrap_bio(s_in, s_out, server_side=True)
                for _ in range(16):
                    for side in (cli, srv):
                        try:
                            side.do_handshake()
                        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                            pass
                    if d := c_out.read():
                        s_in.write(d)
                    if d := s_out.read():
                        c_in.write(d)
                self.assertIsNotNone(cli.getpeercert())

            # 3. Defensive check: if create_studio_tls ever returns ca_signed=False,
            # open_studio_tls(mode="persistent-ca") refuses to yield it.
            with (
                patch.object(
                    web_ssl,
                    "_open_verified_local_ca",
                    return_value=contextlib.nullcontext((1, 2, b"ca")),
                ),
                patch.object(
                    web_ssl,
                    "create_studio_tls",
                    return_value=web_ssl.StudioTLSBundle(
                        manager_ctx=Mock(), native_ctx=Mock(), ca_signed=False
                    ),
                ),
                self.assertRaisesRegex(web_ssl.WebSSLError, "not signed"),
            ):
                with web_ssl.open_studio_tls(
                    mgr_host, nat_host, mode="persistent-ca", ca_dir=ca_dir
                ):
                    pass

    def test_require_openssl_enforces_root_owned_nonwritable_regular_executable(self):
        # System openssl passes on a normal Linux host
        resolved = web_ssl.require_openssl()
        self.assertTrue(resolved.endswith("/openssl"))

        # Rejects helper outside _HELPER_PATH
        with patch.object(web_ssl.shutil, "which", return_value="/tmp/openssl"):
            self.assertIsNone(web_ssl._find_system_helper("openssl"))
            with self.assertRaises(web_ssl.WebSSLError):
                web_ssl.require_openssl()

        # Rejects unsafe stat attributes on /usr/bin/openssl
        unsafe_stats = [
            (
                "non_root_owner",
                SimpleNamespace(st_uid=1000, st_mode=stat.S_IFREG | 0o755),
            ),
            ("group_writable", SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o775)),
            ("world_writable", SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o757)),
            ("setuid_bit", SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o4755)),
            ("symlink", SimpleNamespace(st_uid=0, st_mode=stat.S_IFLNK | 0o777)),
            ("not_exec_other", SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o750)),
        ]
        for label, fake_stat in unsafe_stats:
            with self.subTest(unsafe=label):
                with (
                    patch.object(
                        web_ssl.shutil, "which", return_value="/usr/bin/openssl"
                    ),
                    patch.object(
                        web_ssl,
                        "_open_dir",
                        return_value=contextlib.nullcontext(99),
                    ),
                    patch.object(web_ssl.os, "stat", return_value=fake_stat),
                ):
                    self.assertIsNone(web_ssl._find_system_helper("openssl"))
                    with self.assertRaises(web_ssl.WebSSLError):
                        web_ssl.require_openssl()


class WebSessionsAsciiGuardTests(unittest.TestCase):
    """L-10e: non-ASCII query strings, Referer, and header values never crash respond()."""

    def test_non_ascii_query_referer_and_headers_return_400_or_401(self):
        gateway = SimpleNamespace(url="http://127.0.0.1:41234")
        idx = web_sessions.INDEX.encode("ascii")
        cases = [
            (
                "non_ascii_query",
                b"GET " + idx + b"?\xff HTTP/1.1\r\nHost: 127.0.0.1:41234\r\n\r\n",
                b"HTTP/1.1 400 Bad Request",
            ),
            (
                "utf8_query",
                b"GET "
                + idx
                + b"?session=\xc3\xa9 HTTP/1.1\r\nHost: 127.0.0.1:41234\r\n\r\n",
                b"HTTP/1.1 400 Bad Request",
            ),
            (
                "control_in_query",
                b"GET " + idx + b"?\x01 HTTP/1.1\r\nHost: 127.0.0.1:41234\r\n\r\n",
                b"HTTP/1.1 400 Bad Request",
            ),
            (
                "non_ascii_referer",
                b"GET " + idx + b" HTTP/1.1\r\n"
                b"Host: 127.0.0.1:41234\r\n"
                b"Origin: http://127.0.0.1:41234\r\n"
                b"Referer: http://127.0.0.1:41234/\xff\r\n\r\n",
                b"HTTP/1.1 401 Unauthorized",
            ),
            (
                "malformed_ipv6_referer",
                b"GET " + idx + b" HTTP/1.1\r\n"
                b"Host: 127.0.0.1:41234\r\n"
                b"Origin: http://127.0.0.1:41234\r\n"
                b"Referer: http://[bad\r\n\r\n",
                b"HTTP/1.1 401 Unauthorized",
            ),
            (
                "non_ascii_header_value",
                b"GET " + idx + b" HTTP/1.1\r\n"
                b"Host: 127.0.0.1:41234\r\n"
                b"X-Note: \x80\r\n\r\n",
                b"HTTP/1.1 401 Unauthorized",
            ),
        ]
        for label, raw_req, expected_prefix in cases:
            with self.subTest(case=label):
                stream = Mock()
                child = Mock()
                handled = web_sessions.respond(gateway, stream, child, raw_req)
                self.assertTrue(handled)
                stream.sendall.assert_called_once()
                sent = stream.sendall.call_args.args[0]
                self.assertTrue(sent.startswith(expected_prefix), sent)
                child.stdin.write.assert_not_called()


class MarkdownLinearTimeBenchmarkTests(unittest.TestCase):
    """M-10a: inline Markdown parser in web_manager_live_panels.mjs is O(N)."""

    def test_inline_markdown_parser_is_linear_under_pathological_128k_inputs(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not available")
        panels_path = (
            Path(__file__).resolve().parents[1]
            / "src"
            / "oc_box"
            / "web_manager_live_panels.mjs"
        )
        script = f"""
import assert from "node:assert/strict";
import {{ performance }} from "node:perf_hooks";
import {{ pathToFileURL }} from "node:url";

const {{ renderMarkdown }} = await import(pathToFileURL({str(panels_path)!r}).href);

class FakeText {{
  constructor(data) {{ this.data = String(data); }}
  get textContent() {{ return this.data; }}
}}
class FakeElement {{
  constructor(tag) {{ this.localName = tag; this.children = []; this.className = ""; this._t = ""; }}
  setAttribute() {{}}
  append(...nodes) {{ for (const n of nodes) this.children.push(typeof n === "string" ? new FakeText(n) : n); }}
  set textContent(v) {{ this.children = []; this._t = String(v); }}
  get textContent() {{ return this._t + this.children.map(c => c.textContent).join(""); }}
}}
const doc = {{
  createElement: tag => new FakeElement(tag),
  createTextNode: text => new FakeText(text),
}};

// Verify tricky valid inline cases still render accurately
const functional = renderMarkdown(
  doc,
  '[ [ok](https://example.com/a) and [wiki](https://en.wikipedia.org/wiki/Foo_(bar)) ' +
  'and [titled](https://example.com/b "my (title)") and *em `code *x` end* and **bold**'
);
const links = [];
const ems = [];
const walk = n => {{
  if (n instanceof FakeElement) {{
    if (n.localName === "a") links.push(n.href);
    if (n.localName === "em") ems.push(n.textContent);
    for (const c of n.children) walk(c);
  }}
}};
walk(functional);
assert.deepEqual(links, [
  "https://example.com/a",
  "https://en.wikipedia.org/wiki/Foo_(bar)",
  "https://example.com/b",
]);
assert.deepEqual(ems, ["em code *x end"]);

// Warmup V8 JIT across all inline helpers before timing 128 KiB inputs
const warmupSample = ('**warm** *up* __b__ _i_ [a](https://example.com "t") https://example.com/x `code` ~~del~~ ').repeat(40);
for (let w = 0; w < 5; w++) renderMarkdown(doc, warmupSample);

const decreasingTicks = Array.from({{ length: 400 }}, (_, k) => "`".repeat(400 - k)).join(" ");
const cases = [
  ["brackets_65k", "[".repeat(65000)],
  ["brackets_128k", "[".repeat(128000)],
  ["nested_brackets", "[".repeat(32500) + "]".repeat(32500)],
  ["unclosed_paren", "[a](".repeat(25000)],
  ["unclosed_http_paren", "[a](https://".repeat(10000) + ")"],
  ["invalid_http_titled", "[a](https://:80 ".repeat(8000) + ")"],
  ["star_40k", "*a ".repeat(40000)],
  ["dstar_40k", "**a ".repeat(40000)],
  ["under_40k", "_a ".repeat(40000)],
  ["dunder_40k", "__a ".repeat(40000)],
  ["tilde_40k", "~~a ".repeat(40000)],
  ["ticks_65k", "`".repeat(65000)],
  ["ticks_128k", "`".repeat(128000)],
  ["ticks_alt_40k", "`a ".repeat(40000)],
  ["ticks_decreasing", decreasingTicks],
  ["autolink_parens", "https://example.com/" + ")".repeat(65000)],
  ["autolink_dots", "https://.".repeat(14000)],
];

for (const [name, payload] of cases) {{
  // Retry a slow run: a busy runner stalls now and then, a non-linear parser stays slow.
  let elapsed = Infinity;
  for (let run = 0; run < 3 && elapsed >= 1000; run++) {{
    const t0 = performance.now();
    renderMarkdown(doc, payload);
    elapsed = Math.min(elapsed, performance.now() - t0);
    if (elapsed >= 3000) break; // Far over budget is no stall; fail while the case is named.
  }}
  assert.ok(elapsed < 1000, `${{name}} exceeded 1000ms budget: ${{elapsed.toFixed(2)}}ms`);
}}
"""
        res = subprocess.run(
            [node, "--input-type=module", "-e", script],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_nested_link_no_truncation_and_block_markdown_is_linear(self):
        """FVP-08: exact nextCloseParen index + linear block-level Markdown parsing."""
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not available")
        panels_path = (
            Path(__file__).resolve().parents[1]
            / "src"
            / "oc_box"
            / "web_manager_live_panels.mjs"
        )
        script = f"""
import assert from "node:assert/strict";
import {{ performance }} from "node:perf_hooks";
import {{ pathToFileURL }} from "node:url";

const {{ renderMarkdown }} = await import(pathToFileURL({str(panels_path)!r}).href);

class FakeText {{
  constructor(data) {{ this.data = String(data); }}
  get textContent() {{ return this.data; }}
}}
class FakeElement {{
  constructor(tag) {{ this.localName = tag; this.children = []; this.className = ""; this._t = ""; this.style = {{}}; }}
  setAttribute() {{}}
  append(...nodes) {{ for (const n of nodes) this.children.push(typeof n === "string" ? new FakeText(n) : n); }}
  set textContent(v) {{ this.children = []; this._t = String(v); }}
  get textContent() {{ return this._t + this.children.map(c => c.textContent).join(""); }}
}}
const doc = {{
  createElement: tag => new FakeElement(tag),
  createTextNode: text => new FakeText(text),
}};

function collect(root, pred) {{
  const out = [];
  const walk = n => {{
    if (n instanceof FakeElement) {{
      if (pred(n)) out.push(n);
      for (const c of n.children) walk(c);
    }}
  }};
  walk(root);
  return out;
}}

// 1. Nested-link truncation regression (exact nextCloseParen per open paren).
const nested = renderMarkdown(doc, '[[a](https://example.com "t1")](https://bad::: "t2")');
const nestedLinks = collect(nested, n => n.localName === "a");
assert.ok(nestedLinks.length >= 1);
assert.equal(nestedLinks[0].href, "https://example.com/");
assert.equal(nestedLinks[0].textContent, "a");
assert.equal(nested.textContent, '[a](https://bad::: "t2")');

const nestedInvalidPort = renderMarkdown(doc, '[[a](https://example.com "t1")](https://:80 "t2")');
const nestedInvalidLinks = collect(nestedInvalidPort, n => n.localName === "a");
assert.equal(nestedInvalidLinks.length, 1);
assert.equal(nestedInvalidLinks[0].href, "https://example.com/");
assert.equal(nestedInvalidPort.textContent, '[a](https://:80 "t2")');

// 2. Functional checks for ATX headings, tables, fences, and list blank lines.
const hStripped = renderMarkdown(doc, "## Title ###   \\n## Keep###\\n## ###");
const hs = collect(hStripped, n => n.localName === "h4");
assert.deepEqual(hs.map(h => h.textContent), ["Title", "Keep###", ""]);

const badTable = renderMarkdown(doc, "| a | b |\\n| --- ||\\n| 1 | 2 |");
assert.equal(collect(badTable, n => n.localName === "table").length, 0);

const goodTable = renderMarkdown(doc, "| a | b |\\n| :---: | ---: |\\n| 1 | 2 |");
assert.equal(collect(goodTable, n => n.localName === "table").length, 1);

const looseList = renderMarkdown(doc, "- lead\\n\\n\\n  cont");
assert.equal(collect(looseList, n => n.localName === "li").length, 1);
assert.ok(looseList.textContent.includes("lead") && looseList.textContent.includes("cont"));

// 3. Warmup V8 JIT before timing 128 KiB adversarial block payloads.
const warm = "### Warm ###\\n\\n| a | b |\\n| --- | ---: |\\n| 1 | 2 |\\n\\n- item\\n\\n  cont\\n\\n```\\ncode\\n```\\n" + "x ".repeat(2000);
for (let w = 0; w < 6; w++) renderMarkdown(doc, warm);

const blockCases = [
  ["table_delim_spaces_128k", "a | b\\n|" + " --- |".repeat(20000) + "x"],
  ["table_delim_pipes_128k", "a | b\\n" + "|---".repeat(32000) + "x"],
  ["table_mismatch_dom_oom_128k", "|".repeat(32768) + "\\n|---|\\n" + "|\\n".repeat(40000)],
  ["table_cell_cap_overflow", "a|".repeat(50) + "a\\n" + "---|".repeat(50) + "---\\n" + "x|\\n".repeat(4000)],
  ["table_col_cap_overflow", "a|".repeat(100) + "a\\n" + "---|".repeat(100) + "---\\n" + "|\\n".repeat(1000)],
  ["list_blank_lines_128k", "- item\\n" + "\\n".repeat(128000) + "  cont"],
  ["atx_heading_spaces_128k", "# " + " ".repeat(128000) + "x"],
  ["atx_heading_hashes_128k", "# " + " ".repeat(64000) + "#".repeat(64000) + "x"],
  ["tilde_fence_backtick_128k", "~".repeat(128000) + "`"],
  ["giant_open_fence_128k", "`".repeat(128000) + "\\n" + "a\\n".repeat(200)],
];

for (const [name, payload] of blockCases) {{
  // Retry a slow run: a busy runner stalls now and then, a non-linear parser stays slow.
  let elapsed = Infinity;
  for (let run = 0; run < 3 && elapsed >= 1000; run++) {{
    const t0 = performance.now();
    renderMarkdown(doc, payload);
    elapsed = Math.min(elapsed, performance.now() - t0);
    if (elapsed >= 3000) break; // Far over budget is no stall; fail while the case is named.
  }}
  assert.ok(elapsed < 1000, `${{name}} exceeded 1000ms budget: ${{elapsed.toFixed(2)}}ms`);
}}
"""
        res = subprocess.run(
            [node, "--input-type=module", "-e", script],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
