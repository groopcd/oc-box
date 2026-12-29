"""Screenshot checks: their arguments, the untrusted report and what is kept of it.

The driver with a real browser inside the sandbox is covered in
``test_factory_orch_stages``.
"""

import base64
import contextlib
import io
import json
import os
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace

from oc_box import factory_orch_protocol as protocol
from oc_box import factory_orch_stages as stages
from oc_box import factory_screenshot as screenshot

SERVER = ["--", "python3", "-m", "http.server", "8000"]
URL = "http://127.0.0.1:8000/"


def png(width=200, height=200):
    def chunk(kind, body):
        return (
            struct.pack(">I", len(body))
            + kind
            + body
            + struct.pack(">I", zlib.crc32(kind + body))
        )

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    rows = (b"\0" + b"\x20" * 3 * width) * height
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"tEXt", b"Comment\0private")
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def report(**changes):
    value = {
        "oc_box_screenshot": 1,
        "passed": True,
        "lines": ["HTTP 200"],
        "shots": [{"size": "200x200", "png": base64.b64encode(png()).decode()}],
    }
    return b"noise\n" + json.dumps({**value, **changes}).encode() + b"\n"


class ArgumentTests(unittest.TestCase):
    def test_the_page_sizes_wait_and_limit_are_read(self):
        url, host, port, sizes, selector, timeout, command = screenshot.parse(
            [URL, *SERVER]
        )
        self.assertEqual((url, host, port), (URL, "127.0.0.1", 8000))
        self.assertEqual(sizes, ((1280, 800), (390, 844)))
        self.assertEqual((selector, timeout), (None, screenshot.TIMEOUT))
        self.assertEqual(command, SERVER[1:])
        parsed = screenshot.parse(
            ["http://localhost:81/a?b=1", "--size=640x480", "--size=640x480"]
            + ["--wait=#app > p[x='1=2']", "--timeout=30", "--", "serve"]
        )
        self.assertEqual(parsed[3:6], (((640, 480),), "#app > p[x='1=2']", 30))

    def test_only_this_checks_own_loopback_pages_and_bounded_values(self):
        for args in (
            [URL],  # no server command
            [URL, "--"],
            [URL, "--", "A=1", "serve"],
            ["--", "serve"],
            ["https://127.0.0.1:8000/", *SERVER],
            ["http://example.com:80/", *SERVER],
            ["http://127.0.0.1.example.com:80/", *SERVER],
            ["http://127.0.0.1:8000@example.com/", *SERVER],
            ["http://127.0.0.1/", *SERVER],
            ["http://127.0.0.1:65536/", *SERVER],
            ["file:///etc/passwd", *SERVER],
            [URL, "--size=100x500", *SERVER],
            [URL, "--size=4096x4096", *SERVER],
            [URL, "--size=640x480", "--size=641x480", "--size=642x480"]
            + ["--size=643x480", *SERVER],
            [URL, "--timeout=601", *SERVER],
            [URL, "--timeout=x", *SERVER],
            [URL, "--wait=", *SERVER],
            [URL, "--proxy-server=example.com", *SERVER],
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                screenshot.parse(args)

    def test_a_refused_argument_is_reported_without_starting_anything(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = screenshot.main(
                ["/nonexistent", "http://example.com/", "--", "no"]
            )
        passed, lines, shots = screenshot.read_report(output.getvalue().encode())
        self.assertEqual((status, passed, shots), (1, False, []))
        self.assertIn("loopback", lines[0])


class ReportTests(unittest.TestCase):
    def test_the_last_line_is_the_report(self):
        passed, lines, shots = screenshot.read_report(report())
        self.assertEqual((passed, lines), (True, ["HTTP 200"]))
        self.assertEqual(shots, [("200x200", png())])

    def test_anything_else_is_no_report(self):
        shot = {"size": "200x200", "png": ""}
        for output in (
            b"",
            b"passed",
            report() + b"more",
            report(extra=1),
            report(passed=1),
            report(lines="x"),
            report(lines=["x" * 301]),
            report(lines=["x"] * 61),
            report(shots=[shot] * 4),
            report(shots=[{**shot, "size": "../x"}]),
            report(shots=[{**shot, "png": "not base64!"}]),
            report(shots=[{"size": "200x200"}]),
            report(shots=["x"]),
            b"[" * 100000,
        ):
            with self.subTest(output=output[-80:]):
                self.assertIsNone(screenshot.read_report(output))


class BrowserTests(unittest.TestCase):
    def test_a_headless_shell_comes_first_and_a_stub_does_not_count(self):
        with tempfile.TemporaryDirectory() as folder:

            def program(name, status):
                path = Path(folder, name)
                path.write_text(f"#!/bin/sh\nexit {status}\n")
                path.chmod(0o755)
                return str(path)

            self.assertIsNone(screenshot.find_browser(folder))
            program("chromium-browser", 1)  # as Ubuntu's snap stub
            self.assertIsNone(screenshot.find_browser(folder))
            full = program("chromium", 0)
            self.assertEqual(screenshot.find_browser(folder), full)
            shell = program("chromium-headless-shell", 0)
            self.assertEqual(screenshot.find_browser(folder), shell)
        # Full Chromium needs a Unix socket, which older kernels' sandboxes deny.
        for browser, sockets, usable in (
            (shell, False, True),
            (full, False, False),
            (full, True, True),
            (None, True, False),
        ):
            self.assertIs(screenshot.usable(browser, sockets), usable)


class FetchTests(unittest.TestCase):
    """The coordinator takes the engine's pictures on no trust."""

    argv = [screenshot.NAME, URL, *SERVER]

    def fetch(self, page, count=1, argv=None):
        asked = []

        def engine(operation, args, timeout):
            asked.append(args)
            return page(args)

        ctx = SimpleNamespace(engine=engine)
        shots = stages._screenshots(ctx, argv or self.argv, {"shots": count})
        return shots, asked

    def pages(self, data, size="200x200", step=None):
        text = base64.b64encode(data).decode()
        step = step or len(text) // 3 + 1

        def page(args):
            after = args["offset"] + step
            return {
                "size": size,
                "data": text[args["offset"] : after],
                "next": after if after < len(text) else None,
            }

        return page

    def test_pages_are_joined_and_the_picture_normalized(self):
        shots, asked = self.fetch(self.pages(png()), count=99)
        self.assertEqual(len(shots), protocol.SHOTS)
        self.assertEqual(shots[0][0], "200x200")
        self.assertNotIn(b"private", shots[0][1])
        self.assertEqual({args["number"] for args in asked}, {0, 1, 2})

    def test_bad_replies_are_dropped(self):
        endless = {"size": "200x200", "data": "AAAA", "next": 1}
        for page in (
            self.pages(b"<svg/>"),
            self.pages(png(), size="200x200; rm"),
            self.pages(png(5000, 1), step=10**6),
            lambda args: {"error": "artifact"},
            lambda args: endless,
            lambda args: {"size": "200x200", "data": 1, "next": None},
            lambda args: [],
        ):
            self.assertEqual(self.fetch(page)[0], [])

    def test_only_a_screenshot_check_has_pictures(self):
        shots, asked = self.fetch(self.pages(png()), argv=["make", "test"])
        self.assertEqual((shots, asked), ([], []))


if __name__ == "__main__":
    unittest.main()
