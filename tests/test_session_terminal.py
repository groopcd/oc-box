import base64
import fcntl
import hashlib
from io import BytesIO
import json
import os
import select
import socket
import struct
from threading import Event, Thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
from urllib.parse import parse_qs, urlsplit

from oc_box import session_terminal as terminal
from oc_box import web_manager_terminal
from oc_box import web_studio_guest_terminal_attachment as borrowed_terminal


def frame(payload, opcode=2, final=True):
    start = bytes([(0x80 if final else 0) | opcode])
    length = len(payload)
    return (
        start
        + (
            bytes([length])
            if length < 126
            else b"\x7e" + struct.pack("!H", length)
            if length < 65536
            else b"\x7f" + struct.pack("!Q", length)
        )
        + payload
    )


class SessionTerminalTests(unittest.TestCase):
    def websocket(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        result = terminal.WebSocket.__new__(terminal.WebSocket)
        result.socket, result.buffer = left, bytearray()
        result.fragment, result.fragment_type = bytearray(), None
        return result, right

    def test_websocket_partial_frames_unicode_binary_and_fragmentation(self):
        websocket, _ = self.websocket()
        payload = "Unicode terminal 中🙂\n".encode()
        encoded = frame(payload)
        for byte in encoded[:-1]:
            websocket.buffer.append(byte)
            self.assertEqual(websocket.frames(), [])
        websocket.buffer.append(encoded[-1])
        self.assertEqual(websocket.frames(), [(2, payload)])
        websocket.buffer.extend(frame(b"one", final=False) + frame(b"two", 0))
        self.assertEqual(websocket.frames(), [(2, b"onetwo")])
        for length in (126, 65536):
            websocket.buffer.extend(frame(b"x" * length))
            self.assertEqual(websocket.frames(), [(2, b"x" * length)])

    def test_client_frames_are_masked_and_ping_gets_a_pong(self):
        websocket, peer = self.websocket()
        payload = struct.pack("!BHH", 1, 80, 24) + b"pwd\r"
        websocket.send(payload)
        sent = peer.recv(8192)
        self.assertEqual(sent[:2], bytes([0x82, 0x80 | len(payload)]))
        mask = sent[2:6]
        self.assertEqual(
            bytes(value ^ mask[index % 4] for index, value in enumerate(sent[6:])),
            payload,
        )
        websocket.buffer.extend(frame(b"ping", 9))
        self.assertEqual(websocket.frames(), [])
        self.assertEqual(peer.recv(8192)[0], 0x8A)

    def test_invalid_frames_are_rejected_before_large_or_compressed_output(self):
        for encoded in (
            b"\xc2\x00",
            b"\x82\x80",
            b"\x00\x00",
            b"\x82\x7f" + struct.pack("!Q", terminal.MAX_FRAME + 1),
            b"\x09\x00",
        ):
            with self.subTest(frame=encoded):
                websocket, _ = self.websocket()
                websocket.buffer.extend(encoded)
                with self.assertRaises(ValueError):
                    websocket.frames()

    def test_selects_session_current_terminal_and_does_not_create_a_new_shell(self):
        terminals = [
            {"id": "pty_first", "status": "running"},
            {"id": "pty_current", "status": "running"},
            {"id": "pty_exited", "status": "exited"},
        ]
        request = Mock(
            side_effect=[{"data": terminals}, {"data": {"ptyID": "pty_first"}}]
        )
        self.assertEqual(
            terminal.choose_terminal(request, "ses_fixture", "/project")["id"],
            "pty_first",
        )
        self.assertEqual(
            [call.args[0] for call in request.call_args_list], ["GET", "GET"]
        )

    def test_default_selects_last_running_terminal_if_no_current_terminal(self):
        terminals = [
            {"id": "pty_other", "status": "running"},
            {"id": "pty_latest", "status": "running"},
            {"id": "pty_exited", "status": "exited"},
        ]
        request = Mock(side_effect=[{"data": terminals}, {"data": None}])
        self.assertIs(
            terminal.choose_terminal(request, "ses_fixture", "/project"), terminals[1]
        )
        self.assertEqual(
            [entry.args[0] for entry in request.call_args_list], ["GET"] * 2
        )

    def test_existing_only_selects_exact_running_current_pty_or_refuses(self):
        base = "/api/experimental/session/ses_fixture/terminal"
        current = {"id": "pty_current", "status": "running"}
        other = {"id": "pty_other", "status": "running"}
        for inventory, reported, expected in (
            ({"data": [current, other]}, {"data": {"ptyID": "pty_current"}}, current),
            ({"data": [other]}, {"data": {"ptyID": "pty_current"}}, None),
            ({"data": [other]}, {"data": None}, None),
            ({"data": []}, {"data": {"ptyID": "pty_current"}}, None),
            ({"data": [current, current]}, {"data": {"ptyID": "pty_current"}}, None),
            (
                {"data": [{**current, "status": "exited"}, other]},
                {"data": {"ptyID": "pty_current"}},
                None,
            ),
            (
                {"data": [{"id": "/pty", "status": "running"}]},
                {"data": {"ptyID": "/pty"}},
                None,
            ),
            ([], {"data": {"ptyID": "pty_current"}}, None),
            ({"data": [current]}, {}, None),
        ):
            with self.subTest(inventory=inventory, reported=reported):
                request = Mock(side_effect=[inventory, reported])
                if expected is None:
                    with self.assertRaisesRegex(
                        ValueError, "Current session terminal is unavailable"
                    ):
                        terminal.choose_terminal(
                            request, "ses_fixture", "/project", existing_only=True
                        )
                else:
                    self.assertIs(
                        terminal.choose_terminal(
                            request, "ses_fixture", "/project", existing_only=True
                        ),
                        expected,
                    )
                self.assertEqual(
                    request.call_args_list,
                    [call("GET", base), call("GET", base + "/read")],
                )

    def test_private_entrypoint_preserves_default_and_only_accepts_exact_mode(self):
        args = ["http://127.0.0.1:12345", "ses_fixture", "/project"]
        with patch.object(terminal, "run", return_value=7) as run:
            self.assertEqual(terminal._main(args), 7)
            run.assert_called_once_with(*args)
            run.reset_mock()
            self.assertEqual(
                terminal._main([*args, terminal.EXISTING_ONLY_ARGUMENT]), 7
            )
            run.assert_called_once_with(*args, existing_only=True)
            run.reset_mock()
            for suffix in (["true"], [terminal.EXISTING_ONLY_ARGUMENT, "extra"]):
                with self.assertRaisesRegex(
                    ValueError, "Invalid native session terminal arguments"
                ):
                    terminal._main([*args, *suffix])
            run.assert_not_called()

    def test_existing_only_stale_snapshot_does_not_create_or_reattach_elsewhere(self):
        base = "/api/experimental/session/ses_fixture/terminal"
        responses = {
            "/api/info": {"capabilities": {"persistentPty": True}},
            base: {
                "data": [
                    {"id": "pty_current", "status": "running"},
                    {"id": "pty_other", "status": "running"},
                ]
            },
            base + "/read": {"data": {"ptyID": "pty_current"}},
        }
        marks = []

        def fake_open(req, *, timeout):
            marks.append((req.get_method(), req.selector))
            if req.selector == "/api/experimental/persistent-pty/pty_current/snapshot":
                raise OSError("Synthetic PTY disappeared")
            return BytesIO(json.dumps(responses[req.selector]).encode())

        with (
            patch.object(terminal.os, "environ", {"OPENCODE_PASSWORD": "synthetic"}),
            patch.object(terminal, "build_opener", return_value=Mock(open=fake_open)),
            patch.object(terminal, "WebSocket") as websocket,
        ):
            with self.assertRaisesRegex(OSError, "Synthetic PTY disappeared"):
                terminal.run(
                    "http://127.0.0.1:12345",
                    "ses_fixture",
                    "/project",
                    existing_only=True,
                )
        websocket.assert_not_called()
        self.assertEqual(
            marks,
            [
                ("GET", "/api/info"),
                ("GET", base),
                ("GET", base + "/read"),
                ("GET", "/api/experimental/persistent-pty/pty_current/snapshot"),
            ],
        )

    def test_resident_checks_one_non_takeover_attachment_before_projecting_output(self):
        address = "http://127.0.0.1:12345"
        session, cwd, pty_id, attachment = "ses_fixture", "/project", "pty_a", "T" * 24
        info = {
            "id": pty_id,
            "sessionID": session,
            "cwd": cwd,
            "pid": 42,
            "status": "running",
        }
        attached = {
            "type": "attached",
            "attachmentID": attachment,
            "inputProtocol": 1,
            "role": "controller",
            "info": info,
        }
        for case, selected_pid, snapshot, events, emitted in (
            (
                "exact",
                42,
                info,
                [attached, b"shell output"],
                [b"checkpoint", b"shell output"],
            ),
            ("changed service version", 42, info, [attached], []),
            ("missing persistent PTY", 42, info, [attached], []),
            ("new inventory pid", 43, info, [attached], []),
            ("new snapshot pid", 42, {**info, "pid": 43}, [attached], []),
            ("observer", 42, info, [{**attached, "role": "observer"}], []),
            (
                "wrong attachment",
                42,
                info,
                [{**attached, "attachmentID": "U" * 24}],
                [],
            ),
            (
                "wrong process",
                42,
                info,
                [{**attached, "info": {**info, "pid": 43}}],
                [],
            ),
            ("unbound output", 42, info, [b"unbound"], []),
            (
                "lost controller",
                42,
                info,
                [attached, {"type": "controller_changed", "attachmentID": "U" * 24}],
                [b"checkpoint"],
            ),
            (
                "noninteger exit status",
                42,
                info,
                [attached, {"type": "exited", "exitCode": "synthetic raw diagnostic"}],
                [b"checkpoint"],
            ),
        ):
            with self.subTest(case=case):
                responses = [
                    {
                        "version": (
                            "2.4.1" if case == "changed service version" else "2.4.3"
                        ),
                        "pid": 135,
                        "urls": [address],
                        "capabilities": {
                            "otherCapability": True,
                            **(
                                {}
                                if case == "missing persistent PTY"
                                else {"persistentPty": True}
                            ),
                        },
                    },
                    {"data": {"id": session, "location": {"directory": cwd}}},
                    {"data": [{**info, "pid": selected_pid}]},
                    {"data": {"ptyID": pty_id}},
                    {
                        "data": {
                            "info": {**snapshot, "output": {"tail": 12}},
                            "checkpoint": "Y2hlY2twb2ludA==",
                        },
                    },
                ]
                peer = Mock()
                peer.frames.return_value = [
                    (2, event)
                    if type(event) is bytes
                    else (1, json.dumps(event).encode())
                    for event in events
                ] + [(8, b"")]
                opener = Mock(
                    open=Mock(
                        side_effect=[
                            BytesIO(json.dumps(item).encode()) for item in responses
                        ]
                    )
                )
                with (
                    patch.object(
                        terminal.os, "environ", {"OPENCODE_PASSWORD": "synthetic"}
                    ),
                    patch.object(terminal.os, "isatty", return_value=False),
                    patch.object(terminal.sys, "stdin", Mock()),
                    patch.object(terminal.signal, "signal"),
                    patch.object(terminal, "build_opener", return_value=opener),
                    patch.object(terminal, "WebSocket", return_value=peer) as websocket,
                    patch.object(terminal, "output") as output,
                ):
                    args = (address, session, cwd)
                    kwargs = {
                        "existing_only": True,
                        "resident": (pty_id, 135, attachment, 42),
                        "resident_version": "2.4.3",
                    }
                    if case == "exact":
                        self.assertEqual(terminal.run(*args, **kwargs), 0)
                    else:
                        with self.assertRaises(ValueError):
                            terminal.run(*args, **kwargs)
                get_count = {
                    "changed service version": 1,
                    "missing persistent PTY": 1,
                    "new inventory pid": 4,
                }.get(case, 5)
                self.assertEqual(
                    output.call_args_list, [call(data) for data in emitted]
                )
                self.assertEqual(
                    [
                        entry.args[0].get_method()
                        for entry in opener.open.call_args_list
                    ],
                    ["GET"] * get_count,
                )
                if case in (
                    "changed service version",
                    "missing persistent PTY",
                    "new inventory pid",
                    "new snapshot pid",
                ):
                    websocket.assert_not_called()
                    peer.close.assert_not_called()
                else:
                    websocket.assert_called_once()
                    path = urlsplit(websocket.call_args.args[1])
                    self.assertEqual(
                        path.path, f"/api/experimental/persistent-pty/{pty_id}/connect"
                    )
                    self.assertEqual(
                        parse_qs(path.query),
                        {
                            "cursor": ["12"],
                            "role": ["controller"],
                            "attachment_id": [attachment],
                            "takeover": ["false"],
                            "input_protocol": ["1"],
                        },
                    )
                    peer.close.assert_called_once()

    def test_minted_helper_checks_exact_get_and_inventory_without_selecting_current(
        self,
    ):
        address = "http://127.0.0.1:12345"
        session, cwd, pty_id, attachment = "ses_fixture", "/project", "pty_a", "T" * 24
        root = "/api/session/" + session
        base = f"/api/experimental/session/{session}/terminal"
        pty = "/api/experimental/persistent-pty/" + pty_id
        info = {
            "id": pty_id,
            "sessionID": session,
            "cwd": cwd,
            "pid": 42,
            "status": "running",
        }
        details = {
            "id": session,
            "projectID": "project_exact",
            "location": {"directory": cwd},
            "time": {"created": 1, "updated": 2},
        }
        attached = {
            "type": "attached",
            "attachmentID": attachment,
            "inputProtocol": 1,
            "role": "controller",
            "info": info,
            "replay": {"endOffset": 12},
        }
        replay = {"type": "replay_complete", "endOffset": 12}
        exited = {"type": "exited", "exitCode": 0, "finalOffset": 13}
        clean_close = (8, b"\x03\xe8")

        def text(value):
            return (1, json.dumps(value).encode("ascii"))

        started = [text(attached), text(replay)]
        receipt = terminal.RESIDENT_MINTED_EXITED_ZERO
        readback_refusals = (
            ("not a root", {root: {"data": {**details, "parentID": "ses_parent"}}}),
            ("wrong project", {root: {"data": {**details, "projectID": "other"}}}),
            ("missing exact ID", {pty: {"data": None}}),
            ("competing PTY", {base: {"data": [info, {"id": "pty_other"}]}}),
            ("PID changed", {base: {"data": [{**info, "pid": 43}]}}),
            ("controller selected", {base + "/read": {"data": {"ptyID": pty_id}}}),
            (
                "non-integer replay cursor",
                {
                    pty + "/snapshot": {
                        "data": {
                            "info": {**info, "output": {"tail": "12"}},
                            "checkpoint": "",
                        }
                    }
                },
            ),
            (
                "invalid replay checkpoint",
                {
                    pty + "/snapshot": {
                        "data": {
                            "info": {**info, "output": {"tail": 12}},
                            "checkpoint": "!",
                        }
                    }
                },
            ),
        )
        events = (
            ("exact exit", started + [text(exited), clean_close], receipt),
            ("connection EOF", started, 0),
            ("no exit event", started + [clean_close], 0),
            ("exit without clean close", started + [text(exited)], 1),
            (
                "shell output resembling exit",
                started + [(2, text(exited)[1]), clean_close],
                0,
            ),
            (
                "reserved shell status",
                started + [text({**exited, "exitCode": receipt}), clean_close],
                1,
            ),
            (
                "status wraparound",
                started + [text({**exited, "exitCode": 256 + receipt}), clean_close],
                1,
            ),
            (
                "foreign attachment",
                [
                    text({**attached, "attachmentID": "Z" * 24}),
                    text(replay),
                    text(exited),
                    clean_close,
                ],
                None,
            ),
            (
                "foreign terminal or modified event",
                started + [text({**exited, "ptyID": "pty_other"}), clean_close],
                None,
            ),
            ("before replay", [text(attached), text(exited), clean_close], None),
            (
                "after controller loss",
                started
                + [
                    text({"type": "controller_changed", "attachmentID": "Z" * 24}),
                    text(exited),
                    clean_close,
                ],
                None,
            ),
            (
                "forged replay",
                [
                    text(attached),
                    text({**replay, "endOffset": 11}),
                    text(exited),
                    clean_close,
                ],
                None,
            ),
            (
                "missing exit status",
                started + [text({"type": "exited", "finalOffset": 13}), clean_close],
                None,
            ),
            (
                "boolean exit status",
                started + [text({**exited, "exitCode": False}), clean_close],
                None,
            ),
            (
                "non-UTF-8 text frame",
                started + [(1, json.dumps(exited).encode("utf-16")), clean_close],
                None,
            ),
            (
                "backwards offset",
                started + [text({**exited, "finalOffset": 11}), clean_close],
                None,
            ),
            (
                "duplicate zero exit",
                started + [text(exited), text(exited), clean_close],
                None,
            ),
            ("other close", started + [text(exited), (8, b"\x03\xf4")], None),
            (
                "post-close payload",
                started + [text(exited), clean_close, text(exited)],
                None,
            ),
        )
        cases = [(name, {}, batch, expected) for name, batch, expected in events]
        cases += [(name, override, [], None) for name, override in readback_refusals]
        for case, override, batch, expected in cases:
            with self.subTest(case=case):
                responses = {
                    "/api/info": {
                        "version": "2.4.1",
                        "pid": 135,
                        "urls": [address],
                        "capabilities": {"persistentPty": True},
                    },
                    root: {"data": details},
                    pty: {"data": info},
                    base: {"data": [info]},
                    base + "/read": {"data": None},
                    pty + "/snapshot": {
                        "data": {
                            "info": {**info, "output": {"tail": 12}},
                            "checkpoint": "Y2hlY2twb2ludA==",
                        }
                    },
                    **override,
                }
                seen = []

                def open_reply(request, *, timeout):
                    self.assertEqual(request.get_method(), "GET")
                    seen.append(request.selector)
                    return BytesIO(json.dumps(responses[request.selector]).encode())

                peer = Mock()
                peer.frames.return_value = batch
                peer.socket.recv.return_value = b""
                peer.buffer = bytearray()
                peer.fragment_type = None
                with (
                    patch.object(
                        terminal.os, "environ", {"OPENCODE_PASSWORD": "synthetic"}
                    ),
                    patch.object(terminal.os, "isatty", return_value=False),
                    patch.object(terminal.sys, "stdin", Mock()),
                    patch.object(terminal.signal, "signal"),
                    patch.object(
                        terminal.select, "select", return_value=([peer.socket], [], [])
                    ),
                    patch.object(
                        terminal, "build_opener", return_value=Mock(open=open_reply)
                    ),
                    patch.object(terminal, "WebSocket", return_value=peer) as websocket,
                    patch.object(terminal, "output") as output,
                ):
                    args = [
                        address,
                        session,
                        cwd,
                        terminal.RESIDENT_MINTED_ARGUMENT,
                        pty_id,
                        "135",
                        attachment,
                        "42",
                        "project_exact",
                    ]
                    if expected is None:
                        with self.assertRaises(ValueError):
                            terminal._main(args)
                    else:
                        self.assertEqual(terminal._main(args), expected)
                if override:
                    if pty + "/snapshot" not in override:
                        self.assertNotIn(pty + "/snapshot", seen)
                    websocket.assert_not_called()
                    output.assert_not_called()
                else:
                    self.assertEqual(seen, list(responses))
                    websocket.assert_called_once()
                    request = urlsplit(websocket.call_args.args[1])
                    self.assertEqual(request.path, pty + "/connect")
                    self.assertEqual(parse_qs(request.query)["takeover"], ["false"])
                    peer.close.assert_called_once()
                    if case == "exact exit":
                        output.assert_called_once_with(b"checkpoint")
                        peer.send.assert_not_called()
                    if case == "shell output resembling exit":
                        self.assertEqual(
                            output.call_args_list,
                            [call(b"checkpoint"), call(text(exited)[1])],
                        )

    def test_counted_minted_client_uses_one_loan_for_metadata_upgrade_and_exit(self):
        self._check_borrowed_terminal(cancel=False)

    def test_closing_real_pty_at_delayed_snapshot_reaps_without_upgrade(self):
        self._check_borrowed_terminal(cancel=True)

    def _check_borrowed_terminal(self, *, cancel):
        session, cwd, pty_id, attachment = "ses_fixture", "/project", "pty_a", "T" * 24
        root = "/api/session/" + session
        listing = f"/api/experimental/session/{session}/terminal"
        detail = "/api/experimental/persistent-pty/" + pty_id
        info = {
            "id": pty_id,
            "sessionID": session,
            "cwd": cwd,
            "pid": 42,
            "status": "running",
        }
        secret = b"A" * 43
        auth = b"Basic " + base64.b64encode(b"opencode:" + secret)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            address = f"http://127.0.0.1:{listener.getsockname()[1]}"
            responses = {
                "/api/info": {
                    "version": "2.4.1",
                    "pid": 135,
                    "urls": [address],
                    "capabilities": {"persistentPty": True},
                },
                root: {
                    "data": {
                        "id": session,
                        "projectID": "project_exact",
                        "location": {"directory": cwd},
                        "time": {"created": 1, "updated": 2},
                    }
                },
                detail: {"data": info},
                listing: {"data": [info]},
                listing + "/read": {"data": None},
                detail + "/snapshot": {
                    "data": {
                        "info": {**info, "output": {"tail": 12}},
                        "checkpoint": "Y2hlY2twb2ludA==",
                    }
                },
            }
            stream = socket.create_connection(listener.getsockname(), timeout=3)
            if not cancel:
                try:
                    high = fcntl.fcntl(stream, fcntl.F_DUPFD_CLOEXEC, 1024)
                except OSError:
                    pass  # Low-RLIMIT environments still exercise the same socket path.
                else:
                    stream.close()
                    stream = socket.socket(fileno=high)
            peer, _ = listener.accept()
            marks, errors = [], []
            waiting_for_snapshot, release_snapshot, saw_checkpoint = (
                Event(),
                Event(),
                Event(),
            )

            def service():
                try:
                    with peer, peer.makefile("rb") as reader:
                        peer.settimeout(4)

                        def request():
                            method, target, protocol = (
                                reader.readline(4096).decode("ascii").split()
                            )
                            fields = {}
                            for _ in range(20):
                                line = reader.readline(4096)
                                if line == b"\r\n":
                                    break
                                key, value = line.split(b":", 1)
                                fields[key.lower()] = value.strip()
                            self.assertEqual((method, protocol), ("GET", "HTTP/1.1"))
                            self.assertEqual(fields[b"authorization"], auth)
                            marks.append(target)
                            return target, fields

                        for path, reply in responses.items():
                            target, _ = request()
                            self.assertEqual(target, path)
                            if cancel and path == detail + "/snapshot":
                                waiting_for_snapshot.set()
                                self.assertTrue(release_snapshot.wait(4))
                            body = json.dumps(reply).encode()
                            packet = (
                                b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Type: application/json\r\n"
                                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                                + body
                            )
                            if cancel and path == detail + "/snapshot":
                                try:
                                    peer.sendall(packet)
                                    self.assertEqual(peer.recv(1), b"")
                                except (BrokenPipeError, ConnectionResetError):
                                    pass
                                return
                            peer.sendall(packet)
                        target, fields = request()
                        route = urlsplit(target)
                        self.assertEqual(route.path, detail + "/connect")
                        self.assertEqual(
                            parse_qs(route.query),
                            {
                                "cursor": ["12"],
                                "role": ["controller"],
                                "attachment_id": [attachment],
                                "takeover": ["false"],
                                "input_protocol": ["1"],
                            },
                        )
                        key = fields[b"sec-websocket-key"]
                        accept = base64.b64encode(
                            hashlib.sha1(
                                key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
                                usedforsecurity=False,
                            ).digest()
                        )
                        attached = {
                            "type": "attached",
                            "attachmentID": attachment,
                            "inputProtocol": 1,
                            "role": "controller",
                            "info": info,
                            "replay": {"endOffset": 12},
                        }
                        replay = {"type": "replay_complete", "endOffset": 12}
                        exited = {"type": "exited", "exitCode": 0, "finalOffset": 13}
                        peer.sendall(
                            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                            + b"Sec-WebSocket-Accept: "
                            + accept
                            + b"\r\n\r\n"
                            + frame(json.dumps(attached).encode(), opcode=1)
                            + frame(json.dumps(replay).encode(), opcode=1)
                        )
                        self.assertTrue(saw_checkpoint.wait(4))
                        peer.sendall(
                            frame(json.dumps(exited).encode(), opcode=1)
                            + frame(b'{"type":"keepalive"}', opcode=1)
                            + frame(b"\x03\xe8", opcode=8)
                        )
                except Exception as error:
                    errors.append(error)

            provider = Thread(target=service)
            client = web_manager_terminal._BoundedPTY(minted=True)
            attempt = SimpleNamespace(
                terminal=SimpleNamespace(
                    identity=SimpleNamespace(
                        endpoint=address, native_pid=135, version="2.4.1"
                    ),
                    session_id=session,
                    directory=cwd,
                    pty_id=pty_id,
                    pty_pid=42,
                ),
                minted_project="project_exact",
                attachment_id=attachment,
            )
            provider.start()
            try:
                channel = Mock()
                channel.take.side_effect = lambda *, deadline, into: into.enter_context(
                    stream
                )
                with borrowed_terminal.prepare_child(
                    channel, attempt, secret.decode(), deadline=monotonic() + 3
                ) as (argv, fds):
                    self.assertNotIn(secret.decode(), argv)
                    self.assertTrue(all(not os.get_inheritable(fd) for fd in fds))
                    client.connect(argv, {}, _pass_fds=fds)
                self.assertEqual(stream.fileno(), -1)
                channel.take.assert_called_once()
                if cancel:
                    self.assertTrue(waiting_for_snapshot.wait(2))
                    client.disconnect()
                    release_snapshot.set()
                    self.assertEqual(client.returncode, 1)
                    self.assertFalse(client.native_exit_verified)
                    self.assertEqual(marks, list(responses))
                else:
                    output = bytearray()
                    end = monotonic() + 4
                    poller = select.poll()
                    poller.register(client.fd, select.POLLIN)
                    while client.fd is not None:
                        self.assertLess(monotonic(), end)
                        poller.poll(20)
                        output.extend(client.read())
                        if output == b"checkpoint":
                            saw_checkpoint.set()
                    self.assertEqual(output, b"checkpoint")
                    self.assertEqual(
                        client.returncode, terminal.RESIDENT_MINTED_EXITED_ZERO
                    )
                    self.assertTrue(client.native_exit_verified)
                    self.assertEqual(marks[:-1], list(responses))
                self.assertTrue(client.cleanup_confirmed)
                self.assertIsNone(client.process)
                listener.setblocking(False)
                with self.assertRaises(BlockingIOError):
                    listener.accept()
            finally:
                release_snapshot.set()
                saw_checkpoint.set()
                stream.close()
                if client.fd is not None:
                    client.disconnect()
                provider.join(timeout=5)
            self.assertFalse(provider.is_alive())
            self.assertEqual(errors, [])

    def test_interrupted_terminal_attachment_owns_the_loan_before_launch(self):
        stream, peer = socket.socketpair()
        channel = Mock()
        attempt = SimpleNamespace(terminal=object())

        def interrupted(*, into, deadline):
            into.enter_context(stream)
            raise KeyboardInterrupt

        channel.take.side_effect = interrupted
        with stream, peer:
            peer.settimeout(2)
            with self.assertRaises(KeyboardInterrupt):
                with borrowed_terminal.prepare_child(
                    channel, attempt, "A" * 43, deadline=monotonic() + 2
                ):
                    self.fail("an interrupted borrow presented launch descriptors")
            self.assertEqual(stream.fileno(), -1)
            self.assertEqual(peer.recv(1), b"")

    def test_new_session_shell_uses_server_environment_not_connecting_client_values(
        self,
    ):
        request = Mock(side_effect=[{"data": []}, {"data": {"id": "pty_created"}}])
        with patch.object(terminal, "terminal_size", return_value=(100, 30)):
            self.assertEqual(
                terminal.choose_terminal(request, "ses_fixture", "/project")["id"],
                "pty_created",
            )
        self.assertEqual(
            request.call_args.args,
            (
                "POST",
                "/api/experimental/session/ses_fixture/terminal",
                {
                    "args": [],
                    "cwd": "/project",
                    "title": "Terminal",
                    "env": {},
                    "size": {"cols": 100, "rows": 30},
                },
            ),
        )

    def test_zero_sized_pty_uses_usable_default_dimensions(self):
        with patch.object(
            os, "get_terminal_size", return_value=os.terminal_size((0, 0))
        ):
            self.assertEqual(terminal.terminal_size(), (80, 24))
