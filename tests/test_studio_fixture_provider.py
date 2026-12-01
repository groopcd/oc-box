"""Synthetic provider contracts; real HTTP only in a loopback-only namespace."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
from time import monotonic
import unittest
from unittest.mock import Mock, patch

import studio_fixture_provider as provider


_SCRIPT = Path(provider.__file__).resolve()
_AUTHORITY = f"127.0.0.1:{provider.GUEST_PORT}"
_REDACTION_PROBE = "SYNTHETIC_DO_NOT_EMIT"


def prompt():
    return {
        "model": provider.MODEL,
        "stream": True,
        "tools": [{"type": "function"}],
        "messages": [
            {"role": "system", "content": _REDACTION_PROBE},
            {"role": "user", "content": "SYNTHETIC_" + provider.GUEST_SESSION},
            {"role": "user", "content": [{"type": "text", "text": provider.SEND_TEXT}]},
        ],
    }


def wire(value=None, *, extra=b""):
    value = prompt() if value is None else value
    body = (
        value
        if type(value) is bytes
        else json.dumps(value, ensure_ascii=False).encode()
    )
    return (
        (
            f"POST /v1/chat/completions HTTP/1.1\r\nHost: {_AUTHORITY}\r\n"
            "Authorization: Bearer synthetic-not-a-credential\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
        ).encode()
        + extra
        + b"\r\n"
        + body
    )


class FixtureWireTests(unittest.TestCase):
    def test_guest_native_config_is_fixed_and_no_tool(self):
        config = provider.guest_config({"policies": []})
        fixture = config["providers"]["fixture"]
        self.assertEqual(list(config["providers"]), ["fixture"])
        self.assertEqual(fixture["settings"]["baseURL"], "http://" + _AUTHORITY + "/v1")
        self.assertIs(fixture["models"][provider.MODEL]["capabilities"]["tools"], False)
        self.assertIn(
            {"action": "tool.use", "resource": "*", "effect": "deny"},
            config["policies"],
        )
        self.assertIn(
            {"action": "provider.use", "resource": "*", "effect": "deny"},
            config["policies"],
        )

    def test_rejects_nonfixture_messages_tools_and_media(self):
        for field in (
            {"role": "tool", "content": "tool result"},
            {"role": "assistant", "content": "unexpected"},
            {
                "role": "user",
                "content": provider.SEND_TEXT,
                "tool_call_id": "unexpected",
            },
            {"role": "user", "content": [{"type": "image_url"}]},
            {"role": "user", "content": "a different Send"},
        ):
            request = prompt()
            request["messages"][-1] = field
            with self.subTest(field=field), self.assertRaises(provider.FixtureRefusal):
                provider._validate_prompt(
                    request, "SYNTHETIC_" + provider.GUEST_SESSION
                )
        request = prompt()
        request["tool_choice"] = {
            "type": "function",
            "function": {"name": "unexpected"},
        }
        with self.assertRaises(provider.FixtureRefusal):
            provider._validate_prompt(request, "SYNTHETIC_" + provider.GUEST_SESSION)

    def test_other_protocols_and_unbounded_or_ambiguous_frames_refuse(self):
        for data in (
            wire().replace(b"POST ", b"GET ", 1),
            wire().replace(b"/v1/chat/completions", b"/elsewhere", 1),
            wire().replace(b"127.0.0.1", b"127.0.0.2", 1),
            wire(extra=b"Transfer-Encoding: chunked\r\n"),
            wire(extra=b"Host: alternate\r\n"),
            wire(b'{"model":"a","model":"b"}'),
            wire(b'{"x":1e9999}'),
            wire() + b"unexpected",
            wire()[:-1],
            b"x" * provider._HEAD_LIMIT,
            wire(b"x" * (provider._BODY_LIMIT + 1)),
        ):
            with self.subTest(prefix=data[:40]):
                peer = Mock()
                peer.recv.side_effect = _reader(data)
                with self.assertRaises(provider.FixtureRefusal):
                    provider.answer(
                        peer,
                        _AUTHORITY,
                        "SYNTHETIC_" + provider.GUEST_SESSION,
                        monotonic() + 1,
                    )
                peer.sendall.assert_not_called()

    def test_partial_write_is_not_a_completed_reply_or_second_response(self):
        peer = Mock()
        peer.recv.side_effect = _reader(wire())
        peer.sendall.side_effect = TimeoutError()
        with self.assertRaises(provider.ReplyUnconfirmed):
            provider.answer(
                peer, _AUTHORITY, "SYNTHETIC_" + provider.GUEST_SESSION, monotonic() + 1
            )
        peer.sendall.assert_called_once()

    def test_guest_refuses_arguments_and_nonpipe_input_without_output(self):
        args = [sys.executable, "-I", "-S", "-B", str(_SCRIPT)]
        for suffix, stdin in (
            (["not-a-mode"], subprocess.PIPE),
            ([], subprocess.DEVNULL),
        ):
            result = subprocess.run(
                args + suffix,
                stdin=stdin,
                capture_output=True,
                timeout=5,
                env={"PATH": os.defpath},
            )
            self.assertEqual(
                (result.returncode, result.stdout, result.stderr), (1, b"", b"")
            )


def _reader(data):
    def receive(size):
        nonlocal data
        prefix, data = data[:size], data[size:]
        return prefix

    return receive


class GuestProviderProcessTests(unittest.TestCase):
    def setUp(self):
        if [name for _, name in socket.if_nameindex()] != ["lo"]:
            self.skipTest("requires isolated loopback-only network namespace")

    @contextmanager
    def running(self):
        with tempfile.TemporaryDirectory(prefix="studio-guest-provider-") as cwd:
            child = subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", str(_SCRIPT)],
                env={"PATH": os.defpath},
                cwd=cwd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
            try:
                ready, _, _ = select.select([child.stdout], [], [], 5)
                self.assertTrue(ready, "provider readiness timed out")
                line = os.read(child.stdout.fileno(), 256)
                self.assertTrue(line.endswith(b"\n") and line.count(b"\n") == 1)
                self.assertEqual(
                    json.loads(line),
                    {
                        "protocol": "studio-guest-provider-v1",
                        "event": "ready",
                        "port": provider.GUEST_PORT,
                    },
                )
                yield child
            finally:
                if child.poll() is None:
                    child.stdin.close()
                    try:
                        child.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=4)
                for stream in (child.stdin, child.stdout, child.stderr):
                    stream.close()
            self.assertEqual(list(Path(cwd).iterdir()), [])

    def post(self, data=None, *, reject=False):
        with socket.create_connection(
            ("127.0.0.1", provider.GUEST_PORT), timeout=2
        ) as peer:
            try:
                peer.sendall(wire() if data is None else data)
            except (BrokenPipeError, ConnectionResetError):
                if reject:
                    return b""
                raise
            if not reject:
                peer.shutdown(socket.SHUT_WR)
            chunks = bytearray()
            end = monotonic() + 3
            while True:
                peer.settimeout(max(0.001, end - monotonic()))
                try:
                    block = peer.recv(4096)
                except ConnectionResetError:
                    if not reject:
                        raise
                    # The duplicate is not read. Linux may reset instead of
                    # delivering its fixed refusal when closing that socket.
                    return bytes(chunks)
                if not block:
                    return bytes(chunks)
                chunks.extend(block)
                self.assertLess(len(chunks), 4096)

    def finish(self, child, status, requests, completed, command=b"FINISH\n"):
        stdout, stderr = child.communicate(input=command, timeout=5)
        self.assertEqual(stderr, b"")
        self.assertTrue(stdout.endswith(b"\n") and stdout.count(b"\n") == 1)
        self.assertNotIn(_REDACTION_PROBE.encode(), stdout)
        self.assertNotIn(provider.SEND_TEXT.encode(), stdout)
        self.assertEqual(
            json.loads(stdout),
            {
                "protocol": "studio-guest-provider-v1",
                "event": "result",
                "status": status,
                "requests": requests,
                "completed": completed,
            },
        )
        self.assertEqual(child.returncode, 0 if status == "complete" else 1)

    def test_text_sse_and_exact_finish_receipt(self):
        with self.running() as child:
            head, body = self.post().split(b"\r\n\r\n", 1)
            self.assertTrue(head.startswith(b"HTTP/1.1 200 OK\r\n"))
            self.assertIn(b"Content-Length: " + str(len(body)).encode(), head)
            first, final, done = body.strip().split(b"\n\n")
            choices = json.loads(first.removeprefix(b"data: "))["choices"]
            self.assertEqual(
                choices,
                [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": provider.REPLY_TEXT},
                        "finish_reason": None,
                    }
                ],
            )
            self.assertEqual(
                json.loads(final.removeprefix(b"data: "))["choices"],
                [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            )
            self.assertEqual(done, b"data: [DONE]")
            self.assertNotIn(_REDACTION_PROBE.encode(), body)
            self.finish(child, "complete", 1, 1)
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", provider.GUEST_PORT), timeout=2)

    def test_duplicate_and_invalid_send_fail_closed(self):
        with self.running() as child:
            self.assertTrue(self.post().startswith(b"HTTP/1.1 200 "))
            self.assertFalse(self.post(reject=True).startswith(b"HTTP/1.1 200 "))
            self.finish(child, "refused", 2, 1, command=b"")
        with self.running() as child:
            self.assertTrue(self.post(wire()[:-1]).startswith(b"HTTP/1.1 400 "))
            self.finish(child, "refused", 1, 0, command=b"")

    def test_parent_loss_early_finish_and_trailing_control_never_confirm(self):
        for command, status, send in (
            (b"", "incomplete", True),
            (b"FINISH\n", "incomplete", False),
            (b"FINISH\nextra", "refused", True),
        ):
            with self.subTest(command=command), self.running() as child:
                if send:
                    self.post()
                self.finish(child, status, int(send), int(send), command=command)
