"""Security regression tests for Track B bridges, terminal relay, preview, and history.

Covers:
- C-01a: terminal_ui PTY launcher Python module hijack isolation (-I -S -B, cwd="/")
- H-03:  OSC 52 clipboard filtering (allow bounded canonical C0 writes; strip reads/C1/obfuscated/oversized) across terminal_ui, host_drop, host_drop_input
- H-09:  Per-action worker payload limits and LiveBackgroundSync host history disk quotas
- M-01:  Markdown preview sanitization (raw HTML, image embeds, unsafe URIs, ReDoS safety)
- M-07:  JSON RecursionError hardening across all untrusted container JSON boundaries
- L-04:  host_clipboard trusted system path and root-owned executable verification
- L-05:  history_reader unconditional parent/sidecar/progress-handler/PRAGMA readback checks
"""

import contextlib
import io
import json
import os
from pathlib import Path
import pty
import select
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from oc_box import (
    attachments,
    file_open_formats as formats,
    history_reader,
    history_recovery,
    host_archive_service,
    host_clipboard,
    host_drop,
    host_drop_input,
    live_history_sync as lhs,
    oc_box as box,
    opencode_v2_io,
    sharing,
    terminal_ui,
    ui_state,
)


DEEP_JSON = "[" * 10000 + "]" * 10000


def _drain_fd(fd, *, timeout=5.0):
    chunks = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.01, deadline - time.monotonic())
        ready, _, _ = select.select([fd], [], [], min(0.1, remaining))
        if not ready:
            continue
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        chunks.extend(data)
    return bytes(chunks)


class TestC01aTerminalUiPtyIsolation(unittest.TestCase):
    def test_pty_launcher_blocks_planted_cwd_and_pythonpath_modules(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-c01a-") as tmp:
            root = Path(tmp)
            planted = root / "untrusted"
            planted.mkdir()
            marker = root / "hijacked.marker"
            payload = (
                f"from pathlib import Path; Path({str(marker)!r}).write_text('pwn')\n"
            )
            for name in ("fcntl.py", "termios.py", "sitecustomize.py"):
                (planted / name).write_text(payload, encoding="utf-8")

            src = str(Path(__file__).resolve().parents[1] / "src")
            driver = (
                "import os, sys; sys.path.insert(0, sys.argv[1]); "
                "from oc_box import terminal_ui; "
                "os.chdir(sys.argv[2]); "
                "os.environ['PYTHONPATH'] = sys.argv[2]; "
                "rc = terminal_ui.run_tui("
                "[sys.executable, '-I', '-S', '-B', '-c', "
                "'import os; print(\"CHILD_CWD=\" + os.getcwd(), flush=True)'], "
                "show_loading=False); "
                "raise SystemExit(rc)"
            )
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "TERM": "dumb",
            }
            master, slave = pty.openpty()
            self.addCleanup(os.close, master)
            try:
                proc = subprocess.Popen(
                    [sys.executable, "-I", "-B", "-c", driver, src, str(planted)],
                    cwd="/",
                    env=env,
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    close_fds=True,
                )
                os.close(slave)
                slave = None
                output = bytearray()
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([master], [], [], 0.1)
                    if ready:
                        try:
                            chunk = os.read(master, 4096)
                        except OSError:
                            break
                        if not chunk:
                            break
                        output.extend(chunk)
                    if proc.poll() is not None and not ready:
                        break
                rc = proc.wait(timeout=5)
            finally:
                if slave is not None:
                    os.close(slave)

            self.assertEqual(rc, 0)
            self.assertFalse(marker.exists(), "Planted CWD/PYTHONPATH module executed!")
            self.assertIn(b"CHILD_CWD=/", output)

    def test_pty_launcher_passes_isolated_flags_even_with_explicit_cwd(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-c01a-cwd-") as tmp:
            root = Path(tmp)
            marker = root / "hijacked.marker"
            (root / "fcntl.py").write_text(
                f"from pathlib import Path; Path({str(marker)!r}).write_text('pwn')\n",
                encoding="utf-8",
            )
            captured = {}

            def fake_popen(cmd, **kwargs):
                captured["cmd"] = list(cmd)
                captured["cwd"] = kwargs.get("cwd")
                raise RuntimeError("stop-after-inspect")

            master, slave = pty.openpty()
            self.addCleanup(os.close, master)
            self.addCleanup(os.close, slave)
            with (
                patch.object(terminal_ui.subprocess, "Popen", side_effect=fake_popen),
                self.assertRaisesRegex(RuntimeError, "stop-after-inspect"),
            ):
                terminal_ui.run_tui(
                    ["/bin/true"],
                    input_fd=slave,
                    output_fd=slave,
                    show_loading=False,
                    cwd=str(root),
                )
            self.assertEqual(
                captured["cmd"][:5], [sys.executable, "-I", "-S", "-B", "-c"]
            )
            self.assertEqual(captured["cwd"], str(root))
            self.assertFalse(marker.exists())


class TestH03Osc52ClipboardStripping(unittest.TestCase):
    def _run_chunked(self, factory, data, widths=(1, 2, 3, 7, 64, 4096)):
        results = set()
        for width in widths:
            filt = factory()
            out = bytearray()
            for offset in range(0, len(data), width):
                out.extend(filt.feed(data[offset : offset + width]))
            out.extend(filt.finish())
            results.add(bytes(out))
        self.assertEqual(len(results), 1, f"Chunk-dependent output: {results!r}")
        return next(iter(results))

    def test_osc52_filter_and_output_filter_allow_canonical_writes_and_strip_noncanonical(
        self,
    ):
        intros = (b"\x1b]", b"\x9d", b"\xc2\x9d")
        selectors = (b"52;", b"052;", b"00052;", b"52")
        terminators = (b"\x07", b"\x1b\\", b"\x9c", b"\xc2\x9c")
        payload = b"c;L2V0Yy9wYXNzd2Q="

        for factory_name, factory in (
            ("Osc52Filter", host_drop_input.Osc52Filter),
            ("OutputFilter", host_drop_input.OutputFilter),
        ):
            for intro in intros:
                for sel in selectors:
                    for term in terminators:
                        body = payload if sel.endswith(b";") else b""
                        seq = b"PRE" + intro + sel + body + term + b"POST"
                        is_canonical_c0 = (
                            intro == b"\x1b]"
                            and sel == b"52;"
                            and term in (b"\x07", b"\x1b\\")
                        )
                        with self.subTest(
                            cls=factory_name, intro=intro, sel=sel, term=term
                        ):
                            out = self._run_chunked(factory, seq)
                            if is_canonical_c0:
                                self.assertEqual(out, seq)
                            else:
                                self.assertEqual(out, b"PREPOST")
                                self.assertNotIn(b"L2V0Yy9wYXNzd2Q=", out)
                            # Explicit strict mode (allow_writes=False) strips all variants.
                            strict_out = self._run_chunked(
                                lambda f=factory: f(allow_writes=False), seq
                            )
                            self.assertEqual(strict_out, b"PREPOST")

    def test_osc52_read_queries_and_malformed_writes_are_always_stripped(self):
        blocked = (
            # Clipboard read/exfiltration queries (?)
            b"PRE\x1b]52;c;?\x07POST",
            b"PRE\x1b]52;c;?\x1b\\POST",
            b"PRE\x1b]52;;?\x07POST",
            b"PRE\x1b]52;p;?\x07POST",
            b"PRE\x1b]52;cp;?\x1b\\POST",
            b"PRE\x1b]52;c; ?\x07POST",
            b"PRE\x1b]52;c;YWJj?\x07POST",
            b"PRE\x9d52;c;?\x9cPOST",
            b"PRE\xc2\x9d52;c;?\xc2\x9cPOST",
            # Invalid selection targets or missing separator
            b"PRE\x1b]52;x;YWJj\x07POST",
            b"PRE\x1b]52;ccccccccc;YWJj\x07POST",
            b"PRE\x1b]52;ordinary\x07POST",
            # Malformed base64 payloads / padding / whitespace / embedded ESC
            b"PRE\x1b]52;c;YWJ\x07POST",
            b"PRE\x1b]52;c;clipboard\x1b\\POST",
            b"PRE\x1b]52;c;====\x07POST",
            b"PRE\x1b]52;c;YW=j\x07POST",
            b"PRE\x1b]52;c;Y===\x07POST",
            b"PRE\x1b]52;c;YW Jj\x07POST",
            b"PRE\x1b]52;c;YWJj\n\x07POST",
            b"PRE\x1b]52;c;YWJj\x1b\x07POST",
            b"PRE\x1b]52;c;YWJj\x1b[31m\x07POST",
        )
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            for seq in blocked:
                with self.subTest(cls=factory.__name__, seq=seq):
                    out = self._run_chunked(factory, seq)
                    self.assertEqual(out, b"PREPOST")

    def test_osc52_valid_canonical_writes_and_clears_pass_byte_exact(self):
        allowed = (
            b"PRE\x1b]52;c;aGVsbG8gd29ybGQ=\x07POST",
            b"PRE\x1b]52;c;aGVsbG8=\x1b\\POST",
            b"PRE\x1b]52;p;YWJj\x07POST",
            b"PRE\x1b]52;;YQ==\x07POST",
            b"PRE\x1b]52;cp;YWI=\x1b\\POST",
            b"PRE\x1b]52;c;\x07POST",
            b"PRE\x1b]52;c;\x1b\\POST",
            b"PRE\x1b]52;c;YWJj\x07\x1b]52;p;ZGVm\x1b\\POST",
        )
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            for seq in allowed:
                with self.subTest(cls=factory.__name__, seq=seq):
                    self.assertEqual(self._run_chunked(factory, seq), seq)

    def test_osc52_long_leading_zeros_and_five_digit_kitty_alias(self):
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            for seq in (
                b"A\x1b]0000052;c;c2VjcmV0\x07B",
                b"A\x1b]00000052;c;c2VjcmV0\x07B",
                b"A\x1b]000520;c;c2VjcmV0\x07B",
                b"A\x9d0000052;c;c2VjcmV0\x9cB",
                b"A\x9d00000052;c;c2VjcmV0\x9cB",
                b"A\xc2\x9d0000052;c;c2VjcmV0\xc2\x9cB",
                b"A\xc2\x9d00052;c;c2VjcmV0\xc2\x9cB",
            ):
                with self.subTest(cls=factory.__name__, seq=seq):
                    out = self._run_chunked(factory, seq)
                    self.assertEqual(out, b"AB")

    def test_kitty_clipboard_and_file_transfer_strings_are_always_stripped(self):
        bodies = {
            b"5113": (
                b";ac=send;id=a",
                b";ac=receive;id=a",
                b";ac=data;d=ZXZpbA==",
                b"",
            ),
            b"5522": (
                b";type=read;dGV4dC9wbGFpbg==",
                b";type=write",
                b";type=wdata:mime=dGV4dC9wbGFpbg==;ZXZpbA==",
                b"",
            ),
        }
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            for code, variants in bodies.items():
                headers = (
                    b"\x1b]" + code,
                    b"\x1b]0" + code,
                    b"\x1b]000" + code,
                    # Kitty stops after five digits, so this is the same code.
                    b"\x1b]0" + code + b"9",
                    b"\x1b]\x00" + code[:2] + b"\x00" + code[2:],
                    b"\x1b]" + code + b"\x00",
                    b"\x9d" + code,
                    b"\xc2\x9d" + code,
                )
                for header in headers:
                    for body in variants:
                        for term in (b"\x07", b"\x1b\\"):
                            seq = b"PRE" + header + body + term + b"POST"
                            with self.subTest(cls=factory.__name__, seq=seq):
                                self.assertEqual(
                                    self._run_chunked(factory, seq), b"PREPOST"
                                )
                wrapped = b"\x1bPtmux;\x1b\x1b]" + code + b";x\x07\x1b\\"
                with self.subTest(cls=factory.__name__, code=code, wrapped=True):
                    self.assertNotIn(code, self._run_chunked(factory, wrapped))
                with self.subTest(cls=factory.__name__, code=code, truncated=True):
                    out = self._run_chunked(factory, b"PRE\x1b]" + code + b";YWJj")
                    self.assertEqual(out, b"PRE")
            # Other selectors, OSC 52 writes and near misses stay byte-exact.
            benign = (
                b"\x1b]5;0;red\x07\x1b]51;x\x07\x1b]511;x\x07\x1b]5112;x\x07"
                b"\x1b]51130;x\x07\x1b]55;x\x07\x1b]552;x\x07\x1b]5523;x\x07"
                b"\x1b]55220;x\x07\x1b]5520\x07\x1b]52;c;YWJj\x07"
            )
            with self.subTest(cls=factory.__name__, benign=True):
                self.assertEqual(self._run_chunked(factory, benign), benign)

    def test_device_control_strings_cannot_control_the_terminal(self):
        filters = (host_drop_input.Osc52Filter, host_drop_input.OutputFilter)
        hostile = (
            b'\x1bP@kitty-cmd{"cmd":"launch","payload":{"args":["sh"]}}\x1b\\',
            b"\x1bP@kitty-print|aGk=\x1b\\",
            b"\x1bP@kitty-edit|eA==\x1b\\",
            b"\x1bPtmux;\x1b\x1bP@kitty-cmd{}\x1b\x1b\\\x1b\\",
            b"\x1bPtmux;\x1b\x1b_Ga=q\x1b\x1b\\\x1b\\",
            b"\x1bP\x1bP@kitty-cmd{}\x1b\\",  # GNU screen passthrough
            b"\x1bP$qm\x1b\\",
            b"\x1bP=1s\x1b\\",
            b"\x1bP+p544e\x1b\\",
            b"\x1bP+q4d73;@kitty-cmd{}\x1b\\",
            b"\x1bP+q" + b"4" * 4096 + b"\x1b\\",
            b"\x1bP1;1|17/41\x1b\\",
        )
        allowed = (
            b"\x1bP+q4d73\x1b\\",
            b"\x1bP+q524742\x1b\\\x1bP+q5463\x1b\\",
        )
        sixel = b'\x1bP0;1;0q"1;1;4;6#0;2;0;0;0#0!4~$-\x1b\\'
        text = "\u0410\u2410\u00d0 ok".encode()
        for factory in filters:
            name = factory.__name__
            for sequence in hostile:
                with self.subTest(cls=name, sequence=sequence[:60]):
                    out = self._run_chunked(factory, b"PRE" + sequence + b"POST")
                    self.assertEqual(out, b"PREPOST")
            for sequence in (*allowed, text):
                with self.subTest(cls=name, sequence=sequence):
                    self.assertEqual(self._run_chunked(factory, sequence), sequence)
            # An 8-bit introducer is disarmed; its body is then plain text.
            for intro in (b"\x90", b"\xc2\x90"):
                with self.subTest(cls=name, intro=intro):
                    out = self._run_chunked(factory, b"A" + intro + b"@kitty-cmd{}B")
                    self.assertEqual(out, b"A\xef\xbf\xbd@kitty-cmd{}B")
            # Removing a string must not join its neighbours into a new one.
            for gap in (b"\x1bPx\x1b\\", b"\x90", b"\xc2\x90"):
                with self.subTest(cls=name, gap=gap):
                    out = self._run_chunked(
                        factory, b"\x1b" + gap + b"P@kitty-cmd{}\x1b\\"
                    )
                    self.assertNotIn(b"\x1bP", out)
        # Sixel is drawn by other terminals only; an image cannot smuggle more.
        osc = host_drop_input.Osc52Filter
        self.assertEqual(self._run_chunked(osc, sixel), sixel)
        self.assertEqual(self._run_chunked(host_drop_input.OutputFilter, sixel), b"")
        for tail in (b"\x1b]52;c;?\x07", b"\x1bP@kitty-cmd{}", b"\x07@kitty-cmd{}"):
            with self.subTest(tail=tail):
                out = self._run_chunked(osc, b"\x1bPq#0~" + tail + b"\x1b\\POST")
                self.assertEqual(out, b"\x1bPq#0~\x1b\\POST")
        parser = osc()
        self.assertEqual(parser.feed(b"\x1bPq~~"), b"\x1bPq~~")
        self.assertFalse(parser.safe_to_draw())
        self.assertEqual(parser.finish(), b"\x1b\\")
        # DEC parsers execute these controls without leaving the escape state.
        for control in (b"\x00", b"\x07", b"\x0a", b"\x7f"):
            for rest in (b"P@kitty-cmd{}\x1b\\", b"]52;c;?\x07"):
                with self.subTest(control=control, rest=rest):
                    out = self._run_chunked(osc, b"A\x1b" + control + rest + b"B")
                    self.assertEqual(out, b"AB")

    def test_fvp05_osc_ignored_c0_bytes_and_c1_header_splice_stripped_in_both_filters(
        self,
    ):
        c0_attacks = (
            b"PRE\x1b]\x0052;c;YWJj\x07POST",
            b"PRE\x1b]5\x002;c;YWJj\x07POST",
            b"PRE\x1b]5\x012;c;YWJj\x07POST",
            b"PRE\x1b]5\x08\x17\x19\x1f\x7f2;c;YWJj\x07POST",
            b"PRE\x1b]52\x00;c;YWJj\x07POST",
            b"PRE\x1b]52\x000;c;YWJj\x07POST",
            b"PRE\x9d\x0052;c;YWJj\x07POST",
            b"PRE\xc2\x9d\x0052;c;YWJj\x07POST",
            b"PRE\x9d5\x002;c;YWJj\x9cPOST",
            b"PRE\xc2\x9d5\x012;c;YWJj\xc2\x9cPOST",
        )
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            for seq in c0_attacks:
                with self.subTest(cls=factory.__name__, seq=seq):
                    out = self._run_chunked(factory, seq)
                    self.assertEqual(out, b"PREPOST")
                    self.assertNotIn(b"YWJj", out)

        # C1 header splice after 5+ leading zeros must emit ST before trailing digits.
        splice = b"\x9d00000\x9d52;c;X\x0752;c;YWJj\x07"
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            with self.subTest(cls=factory.__name__, splice=splice):
                out = self._run_chunked(factory, splice)
                expected = b"52;c;YWJj\x07"
                if factory is host_drop_input.OutputFilter:
                    expected = b"\x9d00000\x1b\\" + expected
                self.assertEqual(out, expected)
                self.assertNotIn(b"\x9d0000052;", out)

    def test_osc52_splice_and_malformed_utf8_bypasses_are_neutralized(self):
        attacks = (
            b"\x1b]5\x1b]52;c;YWJj\x072;c;?\x07",
            b"\x1b]5\x1b]52;c;decoy\x072;c;c2VjcmV0\x07",
            b"\x1b\x1b]52;c;YWJj\x07",
            b"\x1b\x9d52;c;decoy\x9c]52;c;c2VjcmV0\x07",
            b"\x9d5\x1b]52;c;decoy\x072;c;c2VjcmV0\x9c",
            b"\x1b]\x1b]52;c;decoy\x0752;c;c2VjcmV0\x07",
            b"\xc0\x9d52;c;c2VjcmV0\x9c",
            b"\xe0\x80\x9d52;c;c2VjcmV0\x9c",
            b"PRE\x1b]52;c;unterminated_secret",
            b"PRE\x1b]52;c;YWJj",
            b"PRE\xc2\x9d52;c;unterminated_secret",
        )
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            for attack in attacks:
                with self.subTest(cls=factory.__name__, attack=attack):
                    out = self._run_chunked(factory, attack)
                    self.assertNotIn(b"\x1b]52", out)
                    self.assertNotIn(b"\x9d52", out)
                    self.assertNotIn(b"unterminated_secret", out)

    def test_non_osc52_sequences_and_utf8_continuations_preserved_byte_exact(self):
        benign = (
            b"\x1b[31;1mred\x1b[0m"
            b"\x1b]0;Window Title\x07"
            b"\x1b]2;Alt Title\x1b\\"
            b"\x1b]8;;https://example.invalid/doc\x1b\\link\x1b]8;;\x1b\\"
            b"\x1b]520;unrelated\x07"
            b"\x1b_Ga=T,f=100;AAECAw==\x1b\\"
            b"\x1b[97;5u" + "Ý".encode("utf-8") + b"52;c;not_c1\x07"
        )
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            with self.subTest(cls=factory.__name__):
                self.assertEqual(self._run_chunked(factory, benign), benign)

        # Valid UTF-8 U+00DC (\xc3\x9c) inside an OSC 52 body must not prematurely end discard.
        tricky = b"PRE\x1b]52;c;" + "Ü".encode("utf-8") + b"STILL_SECRET\x07POST"
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            with self.subTest(tricky=factory.__name__):
                out = self._run_chunked(factory, tricky)
                self.assertEqual(out, b"PREPOST")

    def test_large_osc52_bounded_write_passes_and_oversized_stripped_without_killing_relay(
        self,
    ):
        bounded = b"PRE\x1b]52;c;" + b"A" * (128 * 1024) + b"\x1b\\POST"
        for factory in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            out = self._run_chunked(factory, bounded, widths=(4096, 65536))
            self.assertEqual(out, bounded)

        # Oversized writes (> 1 MiB decoded in Osc52Filter, > Kitty control cap in OutputFilter)
        # must be dropped cleanly in O(1) memory without raising ReservationError.
        oversized_kitty = (
            b"PRE\x1b]52;c;"
            + b"A" * (host_drop_input.MAX_KITTY_OSC52_WRITE_BASE64 + 64)
            + b"\x1b\\POST"
        )
        self.assertEqual(
            self._run_chunked(
                host_drop_input.OutputFilter, oversized_kitty, widths=(4096, 65536)
            ),
            b"PREPOST",
        )
        oversized_general = (
            b"PRE\x1b]52;c;"
            + b"A" * (host_drop_input.MAX_OSC52_WRITE_BASE64 + 64)
            + b"\x07POST"
        )
        self.assertEqual(
            self._run_chunked(
                host_drop_input.Osc52Filter, oversized_general, widths=(65536,)
            ),
            b"PREPOST",
        )

    def test_host_drop_relay_allows_canonical_write_and_strips_reads_and_c1(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-h03-relay-") as tmp:
            root = Path(tmp)
            facade = SimpleNamespace(
                APP=root / "app",
                state_root=lambda: root / "state",
                vault=SimpleNamespace(vault_path=lambda: root / "vault/vault.age"),
            )
            transfer = MagicMock(
                files=0, total=0, failed=False, closed=False, cleanup_verified=True
            )
            for profile in ("konsole", "kitty"):
                for paths_enabled in (True, False):
                    with (
                        self.subTest(profile=profile, paths_enabled=paths_enabled),
                        patch.object(host_drop, "Transfer", return_value=transfer),
                        host_drop.Relay(
                            facade,
                            {"opencode_version": "2.5.1"},
                            {},
                            profile=profile,
                            paths_enabled=paths_enabled,
                        ) as relay,
                    ):
                        # Split canonical C0 write, read query (?), raw C1, and UTF-8 C1 across chunks.
                        out = bytearray()
                        canonical = b"\x1b]52;c;L2V0Yy9wYXNzd2Q=\x07"
                        stream = (
                            b"HELLO"
                            + canonical
                            + b"\x1b]52;c;?\x07"
                            + b"\x9d52;c;c2VjcmV0\x9c"
                            + b"\xc2\x9d52;c;dG9w\xc2\x9c"
                            + b"\x1b[32mOK\x1b[0m"
                        )
                        for idx in range(0, len(stream), 3):
                            out.extend(relay.output_bytes(stream[idx : idx + 3]))
                        out.extend(relay.finish_output())
                        self.assertEqual(
                            bytes(out), b"HELLO" + canonical + b"\x1b[32mOK\x1b[0m"
                        )

    def test_terminal_ui_run_tui_forwards_canonical_osc52_write_and_strips_reads_and_c1(
        self,
    ):
        src = str(Path(__file__).resolve().parents[1] / "src")
        child = (
            "import os, time; "
            "parts = [b'BEGIN\\x1b]', b'52;c;L2V0Yy9wYXNzd2Q=', b'\\x07', "
            "b'\\x1b]52;c;?\\x07', "
            "b'\\xc2', b'\\x9d52;c;c2VjcmV0\\xc2\\x9c', b'\\x1b[32mEND\\x1b[0m\\n']; "
            "[os.write(1, p) or time.sleep(0.01) for p in parts]"
        )
        driver = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "from oc_box import terminal_ui; "
            "raise SystemExit(terminal_ui.run_tui("
            "[sys.executable, '-I', '-S', '-B', '-c', sys.argv[2]], "
            "show_loading=False))"
        )
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        try:
            proc = subprocess.Popen(
                [sys.executable, "-B", "-c", driver, src, child],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                close_fds=True,
            )
            os.close(slave)
            slave = None
            captured = _drain_fd(master, timeout=8.0)
            rc = proc.wait(timeout=5)
        finally:
            if slave is not None:
                os.close(slave)
        self.assertEqual(rc, 0)
        self.assertIn(b"BEGIN", captured)
        self.assertIn(b"\x1b]52;c;L2V0Yy9wYXNzd2Q=\x07", captured)
        self.assertIn(b"\x1b[32mEND\x1b[0m", captured)
        self.assertNotIn(b"52;c;?", captured)
        self.assertNotIn(b"c2VjcmV0", captured)


class TestH09WorkerPayloadLimitsAndHistoryQuotas(unittest.TestCase):
    def test_per_action_payload_limits_are_tight_and_preserve_export_compatibility(
        self,
    ):
        self.assertEqual(lhs.action_payload_limit("activity"), 256 * 1024)
        self.assertEqual(lhs.action_payload_limit("sessions"), 16 * 1024 * 1024)
        self.assertEqual(
            lhs.action_payload_limit("db_session_hashes"), 16 * 1024 * 1024
        )
        self.assertEqual(
            opencode_v2_io.history_worker_payload_limit("activity"), 256 * 1024
        )
        self.assertEqual(
            opencode_v2_io.history_worker_payload_limit("sessions"), 16 * 1024 * 1024
        )
        self.assertEqual(
            opencode_v2_io.history_worker_payload_limit("db_session_hashes"),
            16 * 1024 * 1024,
        )
        # Even when MAX_ARCHIVE_BYTES is lowered to 10 (CLI fallback test), export floor stays 128 MiB.
        with patch.object(host_archive_service, "MAX_ARCHIVE_BYTES", 10):
            self.assertEqual(lhs.action_payload_limit("export"), 128 * 1024 * 1024)
            self.assertEqual(
                opencode_v2_io.history_worker_payload_limit("export"),
                128 * 1024 * 1024,
            )
        # High-RAM direct_archive_limit scales export up to 512 MiB (strictly < 1 GiB).
        with patch.object(
            host_archive_service, "direct_archive_limit", return_value=512 * 1024 * 1024
        ):
            self.assertEqual(lhs.action_payload_limit("export"), 512 * 1024 * 1024)
            self.assertLess(lhs.action_payload_limit("export"), 1024 * 1024 * 1024)

    def test_live_export_worker_rejects_oversize_per_action_headers_before_reading_body(
        self,
    ):
        cases = (
            ("activity", {}, 256 * 1024 + 1),
            ("sessions", {}, 16 * 1024 * 1024 + 1),
            ("db_session_hashes", {}, 16 * 1024 * 1024 + 1),
            ("export", {"session": "ses_oversize"}, 512 * 1024 * 1024 + 1),
        )
        for action, kwargs, bogus_size in cases:
            with self.subTest(action=action, size=bogus_size):
                worker = lhs.LiveExportWorker(
                    {"url": "http://127.0.0.1:9", "password": "pw"},
                    "/work/proj",
                    local=True,
                )
                worker._started = True
                worker._child = SimpleNamespace(
                    stdout=SimpleNamespace(fileno=lambda: 99),
                    stdin=SimpleNamespace(fileno=lambda: 98),
                )
                header = {"id": 1, "size": bogus_size}
                if action == "export":
                    header["export_sha256"] = "a" * 64
                    header["interrupted"] = False
                calls = []

                def fake_read_exact(size, deadline, *, line=False):
                    calls.append((size, line))
                    if line:
                        return json.dumps(header).encode("utf-8")
                    raise AssertionError("Must not allocate/read oversized body!")

                with (
                    patch.object(worker, "_alive", return_value=True),
                    patch.object(lhs, "_readable", return_value=set()),
                    patch.object(worker, "_write_all"),
                    patch.object(worker, "_read_exact", side_effect=fake_read_exact),
                    self.assertRaises(lhs.LiveWorkerError) as raised,
                ):
                    worker.run(action, **kwargs)
                self.assertEqual(raised.exception.category, "protocol")
                self.assertTrue(worker._failed)
                self.assertEqual(len(calls), 1)

    def test_history_reader_exports_rejects_oversize_sessions_and_export_before_read(
        self,
    ):
        for action, settings, bogus_size in (
            ("sessions", {}, 16 * 1024 * 1024 + 1),
            ("export", {"session": "ses_big"}, 512 * 1024 * 1024 + 1),
        ):
            with self.subTest(action=action, size=bogus_size):
                data = {
                    "id": "w" * 32,
                    "opencode_version": "2.5.1",
                    "project": "/work/proj",
                }
                live = {
                    "workspace": "w" * 32,
                    "url": "http://127.0.0.1:9999",
                    "password": "pw",
                }
                fake_box = SimpleNamespace(
                    opencode_v2_io=opencode_v2_io,
                    host_archive_service=host_archive_service,
                    workspace_service=SimpleNamespace(live_connection=lambda: live),
                    history_recovery=SimpleNamespace(
                        RecoveryError=history_recovery.RecoveryError,
                        admit=contextlib.nullcontext,
                    ),
                    workspace_control=SimpleNamespace(ControlError=RuntimeError),
                    container_project=lambda d: "/work/proj",
                    BoxError=box.BoxError,
                )
                reader_obj = SimpleNamespace(
                    child=SimpleNamespace(poll=lambda: None),
                    remaining=lambda: 60.0,
                    connection=dict(live),
                )
                exports = history_reader._Exports(fake_box, reader_obj, data)
                exports.child = SimpleNamespace(
                    poll=lambda: None,
                    stdout=SimpleNamespace(fileno=lambda: 99),
                )
                read_calls = []

                def fake_read(size, deadline, *, line=False):
                    read_calls.append((size, line))
                    if line:
                        return json.dumps({"id": 1, "size": bogus_size}).encode("utf-8")
                    raise AssertionError("Must not read oversized body!")

                token = history_reader.CURRENT.set(reader_obj)
                try:
                    with (
                        patch.object(
                            history_reader.select,
                            "select",
                            return_value=([], [], []),
                        ),
                        patch.object(exports, "write"),
                        patch.object(exports, "read", side_effect=fake_read),
                        self.assertRaises(box.BoxError) as raised,
                    ):
                        exports.run(data, action, settings)
                finally:
                    history_reader.CURRENT.reset(token)
                self.assertEqual(
                    getattr(raised.exception, "history_reader_category", None),
                    "history-response",
                )
                self.assertEqual(len(read_calls), 1)

    def test_live_background_sync_enforces_workspace_file_and_byte_quotas(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-h09-quota-") as tmp:
            root = Path(tmp)
            ws_dir = root / "ws"
            ws_dir.mkdir(mode=0o700)
            ws_path = ws_dir / "workspace.json"
            ws_path.write_text("{}\n", encoding="utf-8")
            state_root = root / "state"
            state_root.mkdir(mode=0o700)
            data = {
                "id": "a" * 32,
                "project": "/work/proj",
                "home": "/home/test",
                "opencode_version": "2.5.1",
            }
            conn = {"url": "http://127.0.0.1:12345", "password": "pw"}

            class FakeWorker:
                def __init__(self, sessions_map):
                    self.sessions_map = sessions_map
                    self.statuses = []
                    self.last_export_sha256 = None
                    self._failed = False

                def start(self):
                    pass

                def close(self):
                    pass

                def _alive(self):
                    return True

                def sessions(self, timeout=None):
                    return [
                        {
                            "id": sid,
                            "directory": "/work/proj",
                            "time": {"created": 1, "updated": meta["updated"]},
                        }
                        for sid, meta in self.sessions_map.items()
                    ]

                def activity(self, timeout=None):
                    return {"active": {"data": {}}, "jobs": {"data": []}}

                def export(self, sid, timeout=None):
                    meta = self.sessions_map[sid]
                    return {
                        "info": {
                            "id": sid,
                            "title": meta["title"],
                            "location": {"directory": "/work/proj"},
                            "time": {
                                "created": 1,
                                "updated": meta["updated"],
                                "idle": meta["updated"],
                            },
                        },
                        "messages": [{"id": "msg_1", "text": meta["body"]}],
                    }

                def publish_status(self, payload, timeout=None):
                    self.statuses.append((payload["state"], payload["reason"]))
                    return True

            sessions_map = {
                "ses_one": {"updated": 100, "title": "One", "body": "a" * 200},
                "ses_two": {"updated": 200, "title": "Two", "body": "b" * 200},
                "ses_three": {"updated": 300, "title": "Three", "body": "c" * 200},
            }
            worker = FakeWorker(sessions_map)
            state = {"sessions": [], "synced": {}, "host_sessions": {}}

            def fake_archive_session(exported, _data, copy_payload=False):
                info = dict(exported["info"])
                info["id"] = "arch_" + info["id"]
                return {"info": info, "messages": exported["messages"]}

            def fake_write_archive(target, archived, _checkpoint):
                raw = (json.dumps(archived, indent=2) + "\n").encode("utf-8")
                target.write_bytes(raw)
                return f"digest_{archived['info']['id']}_{archived['info']['time']['updated']}"

            fake_box = SimpleNamespace(
                valid_session_id=lambda s: isinstance(s, str) and s.startswith("ses_"),
                container_project=lambda d: "/work/proj",
                session_state=lambda p: dict(
                    sessions=list(state["sessions"]),
                    synced=dict(state["synced"]),
                    host_sessions=dict(state["host_sessions"]),
                ),
                session_file=lambda p: ws_dir / "sessions.json",
                atomic_json=lambda p, val: state.update(val),
                validate_session_export=lambda exp, sid: None,
                archive_session=fake_archive_session,
                _write_history_archive=fake_write_archive,
                _require_resolved_history_write=lambda p, d: None,
                _verify_host_projection=lambda p, arch, rb: None,
                host_cli_env=lambda p: {},
                state_root=lambda: state_root,
            )

            # 1. File count quota = 2: first 2 sync cleanly, 3rd is refused before disk write.
            sync = lhs.LiveBackgroundSync(
                fake_box,
                ws_path,
                data,
                conn,
                poll_interval=0.05,
                cooldown_polls=1,
                max_sessions_per_cycle=5,
                executable="/usr/bin/opencode",
                host_env={},
                state_root=state_root,
                worker_factory=lambda _ev: worker,
                max_history_files=2,
                max_history_bytes=10 * 1024 * 1024,
            )
            with (
                patch.object(lhs, "_check_host_service"),
                patch.object(
                    host_archive_service,
                    "archive_session_direct",
                    return_value={"ok": True},
                ),
                patch.object(
                    sync, "_resolve_host_target", return_value=("/bin/oc", {}, "/")
                ),
            ):
                sync._cycle()
                sync._cycle()

            history_dir = ws_dir / "history"
            files = sorted(p.name for p in history_dir.iterdir())
            self.assertEqual(len(files), 2)
            self.assertEqual(sync.metrics()["synced_count"], 2)
            self.assertGreaterEqual(sync.metrics()["errors"], 1)
            self.assertTrue(sync.metrics()["write_clean"])
            self.assertIn(("error", "error"), worker.statuses)

            # 2. Replacing an EXISTING archive still succeeds within file count = 2.
            synced_sid = next(iter(state["synced"]))
            sessions_map[synced_sid]["updated"] = 400
            sessions_map[synced_sid]["title"] = "Updated"
            with (
                patch.object(lhs, "_check_host_service"),
                patch.object(
                    host_archive_service,
                    "archive_session_direct",
                    return_value={"ok": True},
                ),
                patch.object(
                    sync, "_resolve_host_target", return_value=("/bin/oc", {}, "/")
                ),
            ):
                sync._cycle()
                sync._cycle()
            self.assertEqual(len(list(history_dir.iterdir())), 2)
            self.assertEqual(sync.metrics()["synced_count"], 3)

            # 3. Byte quota blocks a large update without writing to disk.
            sync_bytes = lhs.LiveBackgroundSync(
                fake_box,
                ws_path,
                data,
                conn,
                poll_interval=0.05,
                cooldown_polls=1,
                max_sessions_per_cycle=5,
                executable="/usr/bin/opencode",
                host_env={},
                state_root=state_root,
                worker_factory=lambda _ev: worker,
                max_history_files=100,
                max_history_bytes=100,  # Smaller than any archive!
            )
            before_files = {p.name: p.read_bytes() for p in history_dir.iterdir()}
            sessions_map["ses_three"]["updated"] = 500
            with (
                patch.object(lhs, "_check_host_service"),
                patch.object(
                    host_archive_service,
                    "archive_session_direct",
                    return_value={"ok": True},
                ),
                patch.object(
                    sync_bytes,
                    "_resolve_host_target",
                    return_value=("/bin/oc", {}, "/"),
                ),
            ):
                sync_bytes._cycle()
                sync_bytes._cycle()
            after_files = {p.name: p.read_bytes() for p in history_dir.iterdir()}
            self.assertEqual(before_files, after_files)
            self.assertEqual(sync_bytes.metrics()["synced_count"], 0)
            self.assertGreaterEqual(sync_bytes.metrics()["errors"], 1)
            self.assertTrue(sync_bytes.metrics()["write_clean"])


class TestM01MarkdownPreviewSanitization(unittest.TestCase):
    def test_markdown_escapes_all_raw_html_and_autolinks(self):
        payloads = (
            b"<script>alert(1)</script>",
            b'<iframe src="https://evil.invalid/frame"></iframe>',
            b'<img src="https://evil.invalid/pixel.png" onerror="alert(1)">',
            b'<meta http-equiv="refresh" content="0;url=https://evil.invalid">',
            b'<a href="file:///etc/passwd">read</a>',
            b"<svg/onload=alert(1)>",
            b"<!-- hidden --><script>x</script>",
            b"<?xml version='1.0'?><!DOCTYPE html>",
            b"<file:///etc/passwd>",
            b"<javascript:alert(1)>",
            b"<https://evil.invalid/autolink>",
        )
        for raw in payloads:
            with self.subTest(raw=raw):
                out = formats.prepare("md", raw)
                self.assertNotIn(b"<", out)
                self.assertIn(b"&lt;", out)

    def test_markdown_neutralizes_all_image_embeds(self):
        payloads = (
            b"![track](https://evil.invalid/pixel.png)",
            b"![local](file:///etc/passwd)",
            b"![rel](/etc/passwd)",
            b'![spaced](<https://evil.invalid/a b.png> "title")',
            b"![refimg][r]\n\n[r]: https://evil.invalid/img.png\n",
            b"![collapsed][]\n\n[collapsed]: https://evil.invalid/img.png\n",
            b"[![nested](https://evil.invalid/p.png)](https://example.com)",
            b"![a](javascript:alert(1))",
        )
        for raw in payloads:
            with self.subTest(raw=raw):
                out = formats.prepare("md", raw)
                self.assertNotIn(b"![", out)
                self.assertNotIn(b"<", out)
        # Inline image URLs must be stripped completely.
        out = formats.prepare("md", b"See ![pic](https://evil.invalid/track.png) now.")
        self.assertNotIn(b"evil.invalid", out)
        self.assertIn(b"pic", out)

    def test_markdown_neutralizes_dangerous_link_schemes_obfuscations_and_refs(self):
        unsafe_links = (
            b"[click](javascript:alert(1))",
            b"[click](JaVaScRiPt:alert(1))",
            b"[click](  javascript:alert(1)  )",
            b"[click](&#x6a;avascript:alert(1))",
            b"[click](java&#x09;script:alert(1))",
            b"[click](javascript\\:alert(1))",
            b'[click](<javascript:alert("(")>)',
            b"[click](file:///etc/passwd)",
            b"[click](data:text/html,<script>1</script>)",
            b"[click](vbscript:msgbox(1))",
            b"[click](smb://evil.invalid/share)",
            b"[click](/etc/passwd)",
            b"[click](../.ssh/id_rsa)",
            b"[click](//evil.invalid/unc)",
            b"[[click](file:///etc/passwd)](javascript:alert(1))",
            b"[click][ref]\n\n[ref]: file:///etc/passwd\n",
            b"[click][ref]\n\n[ref]:\n  javascript:alert(1)\n",
            b"> [ref]: file:///etc/passwd\n",
            b"[[a](file:///x)]: javascript:alert(1)\n",
        )
        for raw in unsafe_links:
            with self.subTest(raw=raw):
                out = formats.prepare("md", raw)
                lower = out.lower()
                self.assertNotIn(b"javascript:", lower)
                self.assertNotIn(b"file://", lower)
                self.assertNotIn(b"vbscript:", lower)
                self.assertNotIn(b"data:text/html", lower)
                self.assertNotIn(b"smb://", lower)
                self.assertNotIn(b"/etc/passwd", lower)
                self.assertNotIn(b"<", out)
                self.assertNotIn(b"![", out)

    def test_markdown_preserves_safe_formatting_and_safe_links(self):
        raw = (
            b"# Heading\n\n"
            b"> Blockquote with **bold** and *italic*.\n\n"
            b"See [docs](https://example.com/guide_(v2)) and [top](#heading).\n"
            b"[ref]: https://example.com/ref\n"
        )
        out = formats.prepare("md", raw)
        self.assertEqual(out, raw)

    def test_markdown_refuses_sanitization_uncovered_desktop_entry_header(self):
        raw = b"[](file:///etc/passwd)\n[Desktop Entry]\nExec=evil\n"
        with self.assertRaises(formats.InvalidFormat):
            formats.prepare("md", raw)

    def test_markdown_linear_time_on_pathological_nesting(self):
        start = time.monotonic()
        out1 = formats.prepare("md", b"[" * 5000 + b"x" + b"](javascript:1)" * 1000)
        out2 = formats.prepare("md", b"[a](" * 50000 + b")")
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 10.0)
        self.assertNotIn(b"javascript:", out1.lower())
        self.assertNotIn(b"<", out2)

    def test_fvp06_markdown_dos_unwrap_titles_and_commonmark_reference_bypasses(self):
        # 1. Eliminate O(N^2) scan on 256 KiB of "[](<" (linear vs ~557s quadratic).
        start = time.monotonic()
        dos_out = formats.prepare("md", b"[](<" * 65536)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 5.0)
        self.assertNotIn(b"<", dos_out)
        self.assertNotIn(b"](", dos_out)

        # 2. Prevent single-pass unwrap link reconstruction & bound deep chains fail-closed.
        for payload in (
            b"[[click]](javascript:0)(javascript:alert(1))",
            b"[[click]](javascript:0)(file:///etc/passwd)",
            b"[[[click]]](javascript:0)(javascript:1)(javascript:2)",
        ):
            with self.subTest(unwrap=payload):
                out = formats.prepare("md", payload)
                self.assertEqual(out, b"click")

        deep = b"[" * 20 + b"click" + b"]" * 20 + b"(javascript:0)" * 20
        deep_out = formats.prepare("md", deep)
        self.assertNotIn(b"](", deep_out)
        self.assertNotIn(b"<", deep_out)

        # 3. Unmatched '(' inside inline link titles + fail-closed malformed ']( '.
        for payload in (
            b'[click](javascript:alert(1) "(")',
            b"[click](file:///etc/passwd 'a(b')",
            b'[click](javascript:alert(1) "(a(b)")',
        ):
            with self.subTest(title_attack=payload):
                out = formats.prepare("md", payload)
                self.assertEqual(out, b"click")

        malformed = formats.prepare("md", b'[click](javascript:alert(1) "unclosed)')
        self.assertNotIn(b"](", malformed)
        self.assertIn(b"]\\(", malformed)

        # 4. All CommonMark reference link definition forms neutralized unless allowlisted.
        ref_attacks = (
            b"[foo\nbar]: javascript:alert(1)\n",
            b"[a\\[b\\]]: javascript:alert(1)\n",
            b"- - [x]: javascript:alert(1)\n",
            b"- > [x]: javascript:alert(1)\n",
            b"1. - > [x]:\n   > file:///etc/passwd\n",
            b"[foo\nbar]:\n  javascript:alert(1)\n",
        )
        for payload in ref_attacks:
            with self.subTest(ref_attack=payload):
                out = formats.prepare("md", payload)
                self.assertNotIn(b"]:", out)
                self.assertNotIn(b"javascript:", out.lower())
                self.assertNotIn(b"file://", out.lower())
                self.assertNotIn(b"/etc/passwd", out.lower())

        # Safe reference definitions with allowlisted URLs remain intact.
        self.assertEqual(
            formats.prepare("md", b"[ref]: https://example.com/ok\n"),
            b"[ref]: https://example.com/ok\n",
        )


class TestM07JsonRecursionErrorHardening(unittest.TestCase):
    def test_deep_json_triggers_recursion_error(self):
        with self.assertRaises(RecursionError):
            json.loads(DEEP_JSON)

    def test_live_export_worker_methods_convert_recursion_error_to_protocol_error(self):
        deep_result = subprocess.CompletedProcess([], 0, DEEP_JSON, "")
        for method, args in (
            ("sessions", ()),
            ("export", ("ses_deep",)),
            ("export_checked", ("ses_deep",)),
            ("activity", ()),
            ("db_session_hashes", ()),
        ):
            with self.subTest(method=method):
                worker = lhs.LiveExportWorker(
                    {"url": "http://127.0.0.1:9", "password": "pw"},
                    "/work/proj",
                    local=True,
                )
                with (
                    patch.object(worker, "run", return_value=deep_result),
                    self.assertRaises(lhs.LiveWorkerError) as raised,
                ):
                    getattr(worker, method)(*args)
                self.assertEqual(raised.exception.category, "protocol")
                self.assertTrue(worker._failed)

    def test_probe_activity_worker_catches_recursion_error(self):
        class RecursiveWorker:
            def start(self):
                pass

            def activity(self, timeout=None):
                raise RecursionError("deep json")

            def close(self):
                pass

        data = {"id": "w" * 32, "opencode_version": "2.5.1", "project": "/work/proj"}
        conn = {"url": "http://127.0.0.1:9", "password": "pw"}
        with self.assertRaises(box.BoxError):
            lhs.probe_activity_worker(
                box,
                data,
                conn,
                timeout=0.05,
                interval=0.01,
                worker_factory=RecursiveWorker,
            )

    def test_history_reader_start_run_enter_and_assert_idle_catch_recursion_error(self):
        data = {
            "id": "w" * 32,
            "opencode_version": "2.5.1",
            "project": "/work/proj",
        }
        live = {"workspace": "w" * 32, "url": "http://127.0.0.1:9999", "password": "pw"}
        fake_box = SimpleNamespace(
            opencode_v2_io=opencode_v2_io,
            host_archive_service=host_archive_service,
            workspace_service=SimpleNamespace(live_connection=lambda: live),
            history_recovery=SimpleNamespace(
                RecoveryError=history_recovery.RecoveryError,
                admit=contextlib.nullcontext,
            ),
            workspace_control=SimpleNamespace(ControlError=RuntimeError),
            container_project=lambda d: "/work/proj",
            CONTAINER_OPENCODE="/opt/oc-box/runtime/bin/opencode",
            BoxError=box.BoxError,
            run=lambda *a, **kw: subprocess.CompletedProcess([], 0, DEEP_JSON, ""),
        )
        reader_obj = history_reader.Reader(fake_box, data, remaining=lambda: 60.0)
        reader_obj.child = SimpleNamespace(
            poll=lambda: None,
            stdout=SimpleNamespace(fileno=lambda: 99),
        )
        reader_obj.connection = dict(live)
        with (
            patch.object(reader_obj, "command", side_effect=lambda cmd: cmd),
            patch.object(history_reader.select, "select", return_value=([], [], [])),
            self.assertRaises(box.BoxError) as raised,
        ):
            reader_obj.assert_idle()
        self.assertEqual(
            getattr(raised.exception, "history_reader_category", None), "active-query"
        )

        # _Exports.run catches RecursionError on malformed deeply nested JSON header
        exports = history_reader._Exports(fake_box, reader_obj, data)
        exports.child = SimpleNamespace(
            poll=lambda: None,
            stdout=SimpleNamespace(fileno=lambda: 99),
        )
        token = history_reader.CURRENT.set(reader_obj)
        try:
            with (
                patch.object(
                    history_reader.select, "select", return_value=([], [], [])
                ),
                patch.object(exports, "write"),
                patch.object(exports, "read", return_value=b'{"id": 1}'),
                patch.object(
                    history_reader.json,
                    "loads",
                    side_effect=RecursionError("deep json"),
                ),
                self.assertRaises(box.BoxError) as raised,
            ):
                exports.run(data, "sessions", {})
        finally:
            history_reader.CURRENT.reset(token)
        self.assertEqual(
            getattr(raised.exception, "history_reader_category", None),
            "history-response",
        )

    def test_history_recovery_catches_recursion_error(self):
        fake_box = SimpleNamespace(
            BoxError=box.BoxError,
            HistoryPending=box.HistoryPending,
            validate_project=lambda p: Path(p),
            find_workspace=lambda p: (Path("/tmp/ws.json"), {}),
            workspace_identity=SimpleNamespace(same_project=lambda d, p: True),
        )
        source = history_recovery.Source(
            container_id="c" * 64, stop_token="tok", mount_signature=()
        )
        data = {
            "id": "w" * 32,
            "project": "/work/proj",
            "home_volume": "hv",
            "opencode_version": "2.5.1",
        }
        report = SimpleNamespace(reason=None)
        with (
            patch.object(
                history_recovery.workspace_control, "admission", contextlib.nullcontext
            ),
            patch.object(history_recovery, "_unchanged"),
            patch.object(
                history_recovery,
                "_inspect",
                side_effect=RecursionError("deep container json"),
            ),
            patch.object(history_recovery.lifecycle_output, "record"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            ok = history_recovery.recover(
                fake_box,
                Path("/tmp/ws.json"),
                data,
                source,
                already_stopped=True,
                final_stop=None,
            )
        self.assertFalse(ok)
        _ = report

    def test_ui_state_read_snapshot_catches_recursion_error(self):
        meta = {
            "available": True,
            "generation": "a" * 32,
            "ownerClient": "b" * 32,
        }
        data = {"id": "w" * 32, "opencode_version": "2.5.1"}
        conn = {
            "workspace": "w" * 32,
            "url": "http://127.0.0.1:12345",
            "password": "pw",
            "ui_state": meta,
        }
        fake_box = SimpleNamespace(
            BoxError=box.BoxError,
            workspace_service=SimpleNamespace(
                validate_endpoint=lambda c: None,
                client_command=lambda b, d, c, cmd: cmd,
            ),
            container_project=lambda d: "/work/proj",
            run=lambda *a, **kw: subprocess.CompletedProcess([], 0, DEEP_JSON, ""),
        )
        snap = ui_state.read_snapshot(fake_box, data, conn)
        self.assertEqual(snap.status, "missing")
        self.assertEqual(snap.reason, "transport")

    def test_sharing_serve_and_attachments_catch_recursion_error(self):
        # sharing.serve converts deeply nested JSON to ShareError
        proc = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                "import sys; sys.stdout.write('[' * 10000 + ']' * 10000 + '\\n'); sys.stdout.flush()",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        try:
            with self.assertRaises(sharing.ShareError):
                sharing.serve(
                    proc,
                    None,
                    protocol=SimpleNamespace(catalogued=False, reply=lambda x: None),
                )
        finally:
            proc.stdin.close()
            proc.stdout.close()
            proc.wait(timeout=5)

        # attachments.native converts deeply nested JSON to AttachmentError
        fake_box = SimpleNamespace(
            BoxError=box.BoxError,
            PACKAGE=box.PACKAGE,
            CONTAINER_OPENCODE=box.CONTAINER_OPENCODE,
            container_project=lambda d: "/work/proj",
            workspace_service=SimpleNamespace(
                client_command=lambda b, d, c, cmd: SimpleNamespace(environment={})
            ),
            run=lambda *a, **kw: subprocess.CompletedProcess([], 0, DEEP_JSON, ""),
        )
        with self.assertRaises(attachments.AttachmentError):
            attachments.native(
                fake_box,
                {"opencode_version": "2.5.1"},
                {"url": "http://127.0.0.1:9", "password": "pw"},
                "ses_1",
            )

    def test_host_drop_transfer_line_catches_recursion_error(self):
        transfer = host_drop.Transfer(None, {}, {})
        transfer.buffer[:] = b'{"ok": true}\n'
        with (
            patch.object(
                host_drop.json, "loads", side_effect=RecursionError("deep json")
            ),
            self.assertRaisesRegex(host_drop.DropError, "transfer-response"),
        ):
            transfer._line(time.monotonic() + 5)


class TestL04HostClipboardTrustedBinary(unittest.TestCase):
    def test_preflight_ignores_ambient_path_and_rejects_untrusted_binaries(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-l04-") as tmp:
            fake_bin = Path(tmp) / "wl-paste"
            fake_bin.write_text("#!/bin/sh\necho pwn\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            # 1. Ambient PATH contains a planted wl-paste; preflight must NOT use it.
            env = {
                "WAYLAND_DISPLAY": "wayland-0",
                "PATH": f"{tmp}:/usr/bin:/bin",
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(
                    host_clipboard.shutil, "which", wraps=host_clipboard.shutil.which
                ) as which,
            ):
                try:
                    reader = host_clipboard.preflight()
                except host_clipboard.ClipboardError:
                    pass
                else:
                    self.assertFalse(reader.command[0].startswith(tmp))
                which.assert_called_once_with(
                    "wl-paste", path=host_clipboard._TRUSTED_PATH
                )

            # 2. _trusted_exec rejects user-owned executable (non-root uid).
            if os.getuid() != 0:
                self.assertFalse(host_clipboard._trusted_exec(str(fake_bin)))

            # 3. _trusted_exec rejects group-writable, world-writable, non-regular, non-exec.
            bad_stats = (
                SimpleNamespace(st_mode=stat.S_IFREG | 0o775, st_uid=0),
                SimpleNamespace(st_mode=stat.S_IFREG | 0o757, st_uid=0),
                SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=1000),
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0),
            )
            for st in bad_stats:
                with (
                    patch.object(host_clipboard.os, "stat", return_value=st),
                    patch.object(host_clipboard.os, "access", return_value=True),
                ):
                    self.assertFalse(host_clipboard._trusted_exec("/usr/bin/wl-paste"))

            good_stat = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)
            with (
                patch.object(host_clipboard.os, "stat", return_value=good_stat),
                patch.object(host_clipboard.os, "access", return_value=False),
            ):
                self.assertFalse(host_clipboard._trusted_exec("/usr/bin/wl-paste"))
            with (
                patch.object(host_clipboard.os, "stat", return_value=good_stat),
                patch.object(host_clipboard.os, "access", return_value=True),
            ):
                self.assertTrue(host_clipboard._trusted_exec("/usr/bin/wl-paste"))

            # 4. preflight refuses with fixed ClipboardError when _trusted_exec returns False.
            with (
                patch.dict(os.environ, {"DISPLAY": ":0"}, clear=True),
                patch.object(
                    host_clipboard.shutil, "which", return_value=str(fake_bin)
                ),
                patch.object(host_clipboard, "_trusted_exec", return_value=False),
                self.assertRaises(host_clipboard.ClipboardError) as raised,
            ):
                host_clipboard.preflight()
            self.assertNotIn(tmp, str(raised.exception))


class TestL05HistoryReaderDatabaseHardening(unittest.TestCase):
    SCHEMA = (
        "CREATE TABLE schedule ("
        "id TEXT PRIMARY KEY, session_id TEXT, status TEXT, last_message_id TEXT)"
    )

    def _make_db(self, path):
        with contextlib.closing(sqlite3.connect(path)) as conn, conn:
            conn.execute(self.SCHEMA)

    def test_parent_symlink_and_writable_parent_rejected_without_startup_projects(self):
        with tempfile.TemporaryDirectory(prefix="oc-box-l05-parent-") as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            db = real_dir / "oc-box-v2.db"
            self._make_db(db)
            # Sanity: clean directory passes with startup_projects=None.
            history_reader._check_database(db)

            # Symlink parent directory must refuse.
            link_dir = root / "link"
            link_dir.symlink_to(real_dir, target_is_directory=True)
            with self.assertRaises(history_reader.Refusal) as raised:
                history_reader._check_database(link_dir / "oc-box-v2.db")
            self.assertEqual(raised.exception.category, "database-unsafe")

            # Group-writable parent directory must refuse.
            real_dir.chmod(0o770)
            try:
                with (
                    # A group that others are in.
                    patch.object(history_reader, "_group_is_own", return_value=False),
                    self.assertRaises(history_reader.Refusal) as raised,
                ):
                    history_reader._check_database(db)
                self.assertEqual(raised.exception.category, "database-unsafe")
            finally:
                real_dir.chmod(0o700)

    def test_sidecar_symlinks_hardlinks_and_writable_modes_rejected_without_startup_projects(
        self,
    ):
        for suffix in ("-wal", "-shm", "-journal"):
            with tempfile.TemporaryDirectory(prefix="oc-box-l05-sidecar-") as tmp:
                root = Path(tmp)
                db = root / "oc-box-v2.db"
                self._make_db(db)
                sidecar = root / (db.name + suffix)
                decoy = root / "decoy"
                decoy.write_bytes(b"")

                # 1. Symlink sidecar -> refused
                sidecar.symlink_to(decoy)
                with (
                    self.subTest(suffix=suffix, kind="symlink"),
                    self.assertRaises(history_reader.Refusal) as raised,
                ):
                    history_reader._check_database(db)
                self.assertEqual(raised.exception.category, "database-unsafe")
                sidecar.unlink()

                # 2. Hardlink sidecar (st_nlink == 2) -> refused
                os.link(decoy, sidecar)
                with (
                    self.subTest(suffix=suffix, kind="hardlink"),
                    self.assertRaises(history_reader.Refusal) as raised,
                ):
                    history_reader._check_database(db)
                self.assertEqual(raised.exception.category, "database-unsafe")
                sidecar.unlink()

                # 3. Group-writable sidecar -> refused
                sidecar.write_bytes(b"")
                sidecar.chmod(0o660)
                with (
                    self.subTest(suffix=suffix, kind="group-writable"),
                    patch.object(history_reader, "_group_is_own", return_value=False),
                    self.assertRaises(history_reader.Refusal) as raised,
                ):
                    history_reader._check_database(db)
                self.assertEqual(raised.exception.category, "database-unsafe")
                sidecar.unlink()

                # 4. FIFO sidecar -> refused
                os.mkfifo(sidecar)
                with (
                    self.subTest(suffix=suffix, kind="fifo"),
                    self.assertRaises(history_reader.Refusal) as raised,
                ):
                    history_reader._check_database(db)
                self.assertEqual(raised.exception.category, "database-unsafe")

    def test_progress_handler_installed_and_pragma_readbacks_enforced_when_not_strict(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="oc-box-l05-pragma-") as tmp:
            db = Path(tmp) / "oc-box-v2.db"
            self._make_db(db)
            real_connect = sqlite3.connect

            # 1. Verify set_progress_handler is ALWAYS called even when version=None (strict=False).
            progress_calls = []

            class SpyConnection:
                def __init__(self, inner, *, override=None):
                    self._inner = inner
                    self._override = override or {}

                def set_progress_handler(self, handler, n):
                    progress_calls.append((handler, n))
                    return self._inner.set_progress_handler(handler, n)

                def execute(self, sql, *args, **kwargs):
                    if sql in self._override:
                        val = self._override[sql]
                        return SimpleNamespace(fetchone=lambda: val)
                    return self._inner.execute(sql, *args, **kwargs)

                def close(self):
                    return self._inner.close()

            with patch.object(
                history_reader.sqlite3,
                "connect",
                side_effect=lambda *a, **kw: SpyConnection(real_connect(*a, **kw)),
            ):
                history_reader._check_database(db, version=None)
            self.assertEqual(len(progress_calls), 1)
            self.assertTrue(callable(progress_calls[0][0]))
            self.assertEqual(progress_calls[0][1], 1000)

            # 2. Verify PRAGMA trusted_schema readback != (0,) refuses as database-unsafe.
            with (
                patch.object(
                    history_reader.sqlite3,
                    "connect",
                    side_effect=lambda *a, **kw: SpyConnection(
                        real_connect(*a, **kw),
                        override={"PRAGMA trusted_schema": (1,)},
                    ),
                ),
                self.assertRaises(history_reader.Refusal) as raised,
            ):
                history_reader._check_database(db, version=None)
            self.assertEqual(raised.exception.category, "database-unsafe")

            # 3. Verify PRAGMA query_only readback != (1,) refuses as database-unsafe.
            with (
                patch.object(
                    history_reader.sqlite3,
                    "connect",
                    side_effect=lambda *a, **kw: SpyConnection(
                        real_connect(*a, **kw),
                        override={"PRAGMA query_only": (0,)},
                    ),
                ),
                self.assertRaises(history_reader.Refusal) as raised,
            ):
                history_reader._check_database(db, version=None)
            self.assertEqual(raised.exception.category, "database-unsafe")

    def test_fvp03_helper_command_and_remote_unconditionally_pin_system_python_and_size_guard(
        self,
    ):
        # 1. File size stays strictly below HISTORY_SOURCE_MAX_PAYLOAD and
        #    helper argv uses tiny stdin-bootstrap (< 1 KiB, eliminating MAX_ARG_STRLEN).
        from oc_box import opencode_v2_io

        self.assertLess(
            os.path.getsize(history_reader.__file__),
            opencode_v2_io.HISTORY_SOURCE_MAX_PAYLOAD,
        )
        self.assertLess(len(history_reader._STDIN_BOOTSTRAP.encode("utf-8")), 1024)

        # 2. Reader._helper_command unconditionally pins /usr/bin/python3 -I -S -B
        #    even when audited_startup=False, audited_host=None, runtime_digest=None.
        data = {
            "id": "w" * 32,
            "container": "oc-box-test",
            "home": "/home/test",
            "opencode_version": "2.5.1",
            "project": "/work/proj",
        }
        fake_box = SimpleNamespace(
            PACKAGE=box.PACKAGE,
            CONTAINER_OPENCODE=box.CONTAINER_OPENCODE,
            ContainerCommand=box.ContainerCommand,
            maintenance_host_env=lambda: {"PATH": "/usr/bin:/bin"},
        )
        reader_obj = history_reader.Reader(fake_box, data, remaining=lambda: 60.0)
        self.assertFalse(reader_obj.audited_startup)
        self.assertIsNone(reader_obj._runtime_digest)

        lease_cmd = reader_obj._helper_command("lease", [box.CONTAINER_OPENCODE])
        self.assertNotIn("python3", lease_cmd)
        idx = lease_cmd.index("/usr/bin/python3")
        self.assertEqual(
            lease_cmd[idx : idx + 5], ["/usr/bin/python3", "-I", "-S", "-B", "-c"]
        )

        # With connection set, both outer bootstrap and inner helper pin /usr/bin/python3 -I -S -B.
        reader_obj.connection = {
            "url": "http://127.0.0.1:12345",
            "password": "synthetic-password",
            "workspace": data["id"],
        }
        cmd_cmd = reader_obj._helper_command("command", ["python3", "-c", "print(1)"])
        container_idx = cmd_cmd.index(data["container"])
        tail = cmd_cmd[container_idx + 1 :]
        self.assertEqual(tail[:5], ["/usr/bin/python3", "-I", "-S", "-B", "-c"])
        helper_idx = tail.index("/usr/bin/python3", 5)
        self.assertEqual(
            tail[helper_idx : helper_idx + 5],
            ["/usr/bin/python3", "-I", "-S", "-B", "-c"],
        )

        # 3. _remote(["command", home, "python3", ...]) rewrites python3 -> /usr/bin/python3
        #    unconditionally even when audited_digest is None.
        called = []

        def fake_call(argv, **kwargs):
            called.append(list(argv))
            return 0

        orig_cwd = os.getcwd()
        self.addCleanup(os.chdir, orig_cwd)
        with tempfile.TemporaryDirectory(prefix="oc-box-fvp03-") as tmp:
            with (
                patch.dict(os.environ, {}, clear=False),
                patch.object(history_reader.subprocess, "call", side_effect=fake_call),
            ):
                rc1 = history_reader._remote(
                    ["command", tmp, "python3", "-c", "print(1)"]
                )
                rc2 = history_reader._remote(
                    ["command", tmp, "python3", "-I", "-S", "-c", "print(2)"]
                )
        self.assertEqual((rc1, rc2), (0, 0))
        self.assertEqual(
            called,
            [
                ["/usr/bin/python3", "-I", "-S", "-B", "-c", "print(1)"],
                ["/usr/bin/python3", "-I", "-S", "-B", "-c", "print(2)"],
            ],
        )

    def test_osc52_vt500_escape_c0_malformed_utf8_9d_and_prev_kind_st_guard(self):
        # VT500 C0/DEL between ESC and ']' stripped by Osc52Filter
        for vec in (
            b"\x1b\x00]52;c;YWJj\x07",
            b"\x1b\x01]52;c;YWJj\x07",
            b"\x1b\x7f]52;c;YWJj\x07",
        ):
            flt = host_drop_input.Osc52Filter()
            self.assertEqual(flt.feed(vec) + flt.finish(), b"")
        # Malformed UTF-8 ending in 0x9d stripped by BOTH OutputFilter & Osc52Filter
        for cls in (host_drop_input.Osc52Filter, host_drop_input.OutputFilter):
            for vec, exp in (
                (b"\xe1\x9d52;c;YWJj\x07", b"\xe1"),
                (b"\xf0\x90\x9d52;c;YWJj\x07", b"\xf0\x90"),
                (b"\xf0\x9d\x9d52;c;YWJj\x07", b"\xf0\x9d"),
                (b"\xe1\x9d\x80ok", b"\xe1\x9d\x80ok"),
            ):
                flt = cls()
                self.assertEqual(flt.feed(vec) + flt.finish(), exp)
            flt = cls()
            out = flt.feed(b"\x1b]5\xfe\x1b]52;c;X\x072;c;YWJj\x07") + flt.finish()
            self.assertIn(b"\x1b\\", out)

    def test_markdown_blocks_codespan_bracket_bypass_and_is_linear_at_256k(self):
        from oc_box import file_open_formats

        for vec in (
            b"[`]`](javascript:alert(1))",
            b"[click `]` here](javascript:alert(1))",
            b"[``]``](javascript:alert(1))",
            b"[`]`](file:///etc/passwd)",
            b"[`]`](vbscript:msgbox(1))",
            b"[`]`](&#x6a;avascript:alert(1))",
        ):
            out = file_open_formats.prepare("md", vec)
            self.assertNotIn(b"javascript:", out)
            self.assertNotIn(b"file:///", out)
            self.assertNotIn(b"vbscript:", out)
            self.assertNotIn(b"&#x6a;", out)
        for payload in (
            b"]: # " * 52428,
            b"[" * 131071 + b"]" * 131071 + b"(",
            b"[" * 262140 + b"![]",
            ("".join("`" * n + "a" for n in range(1, 700)) + "](x)").encode()[:262144],
        ):
            t0 = time.monotonic()
            file_open_formats.prepare("md", payload)
            self.assertLess(time.monotonic() - t0, 5.0)


if __name__ == "__main__":
    unittest.main()
