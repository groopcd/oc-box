"""Tests for automatic transient self-signed HTTPS ('oc-box web --ssl' + '--ssh')."""

import contextlib
import io
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import sys
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import oc_box as box
from oc_box import web_manager_acceptors as acceptors
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_page as page
from oc_box import web_manager_reservations as reservations
from oc_box import web_manager_terminal_browser as terminal_browser
from oc_box import web_ssh
from oc_box import web_ssl
from oc_box import web_studio_attach
from oc_box import workspace_service as service


def _client_ssl_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def _memory_handshake(server_ctx, sni):
    cli_ctx = _client_ssl_context()
    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = cli_ctx.wrap_bio(c_in, c_out, server_hostname=sni)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    for _ in range(16):
        for side in (client, server):
            try:
                side.do_handshake()
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
        data = c_out.read()
        if data:
            s_in.write(data)
        data = s_out.read()
        if data:
            c_in.write(data)
    return client, server


class TransientWebSSLTests(unittest.TestCase):
    def test_transient_cert_is_unique_per_run_sni_isolated_and_leaves_no_temp_files(
        self,
    ):
        lbl = "a" * 32
        mgr_host = f"manager.{lbl}.localhost"
        nat_host = f"native.{lbl}.localhost"

        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            with patch.dict(os.environ, {"TMPDIR": tmp, "XDG_RUNTIME_DIR": tmp}):
                mgr1, nat1 = web_ssl.create_transient_studio_tls(mgr_host, nat_host)
                mgr2, nat2 = web_ssl.create_transient_studio_tls(mgr_host, nat_host)
            # Zero key/cert temp files remain on disk after return!
            self.assertEqual(list(Path(tmp).iterdir()), [])

        self.assertIsNot(mgr1, nat1)
        if hasattr(ssl, "OP_NO_RENEGOTIATION"):
            self.assertTrue(mgr1.options & ssl.OP_NO_RENEGOTIATION)
            self.assertTrue(nat1.options & ssl.OP_NO_RENEGOTIATION)

        c1, s1 = _memory_handshake(mgr1, mgr_host)
        c2, s2 = _memory_handshake(mgr2, mgr_host)
        self.assertEqual(s1.selected_alpn_protocol(), "http/1.1")
        der1 = c1.getpeercert(binary_form=True)
        self.assertNotEqual(
            der1,
            c2.getpeercert(binary_form=True),
            "each run must mint a fresh transient certificate",
        )
        c_nat, s_nat = _memory_handshake(nat1, nat_host)
        self.assertEqual(s_nat.selected_alpn_protocol(), "http/1.1")
        self.assertEqual(der1, c_nat.getpeercert(binary_form=True))

        # Inspect generated X.509 properties via openssl x509: EC P-256,
        # CA:FALSE, digitalSignature, serverAuth, exact DNS SANs (no wildcard).
        import subprocess

        x509 = subprocess.run(
            [web_ssl.require_openssl(), "x509", "-inform", "DER", "-noout", "-text"],
            input=der1,
            capture_output=True,
            timeout=10,
            check=True,
        ).stdout.decode("utf-8", errors="replace")
        self.assertIn("CA:FALSE", x509)
        self.assertIn("Digital Signature", x509)
        self.assertIn("TLS Web Server Authentication", x509)
        self.assertIn("prime256v1", x509)
        self.assertIn(f"DNS:{mgr_host}", x509)
        self.assertIn(f"DNS:{nat_host}", x509)
        self.assertNotIn("DNS:*", x509)

        # Wrong SNI or missing SNI MUST fail closed!
        for bad_sni in (nat_host, "evil.localhost", None):
            with self.subTest(bad_sni=bad_sni):
                with self.assertRaises(ssl.SSLError):
                    _memory_handshake(mgr1, bad_sni)

    def test_validate_hosts_injection_and_error_cleanup_fail_closed(self):
        good_mgr = f"manager.{'a' * 32}.localhost"
        good_nat = f"native.{'a' * 32}.localhost"
        bad_pairs = [
            (good_mgr, f"native.{'b' * 32}.localhost"),
            ("evil.example", "native.example"),
            (good_mgr + "\n", good_nat),
            (good_mgr + ",DNS:evil.com", good_nat),
            ("[req]\n" + good_mgr, good_nat),
            (123, good_nat),
            (good_mgr, None),
        ]
        for bad_mgr, bad_nat in bad_pairs:
            with self.subTest(bad_mgr=bad_mgr, bad_nat=bad_nat):
                with self.assertRaises(web_ssl.WebSSLError):
                    web_ssl.create_transient_studio_tls(bad_mgr, bad_nat)

        with patch.object(web_ssl.shutil, "which", return_value=None):
            with self.assertRaisesRegex(web_ssl.WebSSLError, "openssl"):
                web_ssl.require_openssl()
            with self.assertRaisesRegex(web_ssl.WebSSLError, "openssl"):
                web_ssl.create_transient_studio_tls(good_mgr, good_nat)

        # Temp directory MUST be removed on openssl nonzero exit or load_cert_chain failure!
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            with patch.dict(os.environ, {"TMPDIR": tmp, "XDG_RUNTIME_DIR": tmp}):
                with patch.object(
                    web_ssl.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=1),
                ):
                    with self.assertRaises(web_ssl.WebSSLError):
                        web_ssl.create_transient_studio_tls(good_mgr, good_nat)
                self.assertEqual(list(Path(tmp).iterdir()), [])

                with patch.object(
                    web_ssl.ssl.SSLContext,
                    "load_cert_chain",
                    side_effect=ssl.SSLError("boom"),
                ):
                    with self.assertRaises(web_ssl.WebSSLError):
                        web_ssl.create_transient_studio_tls(good_mgr, good_nat)
                self.assertEqual(list(Path(tmp).iterdir()), [])


class StudioTLSProtocolTests(unittest.TestCase):
    def test_page_load_and_terminal_upgrade_enforce_exact_https_wss_scheme(self):
        alloc = reservations.DualReservations(scheme="https")
        try:
            pair = alloc.take()
            self.assertIsNotNone(pair)
            self.assertTrue(pair.manager.origin.startswith("https://"))
            self.assertTrue(pair.native.origin.startswith("https://"))

            loaded = page.load(pair, settings=True, terminal=True, auto_panels=True)
            expected_wss = f"wss://{pair.manager.authority}".encode("ascii")
            self.assertIn(expected_wss, loaded.html)
            self.assertNotIn(b"ws://manager.", loaded.html)
            self.assertIn(
                f"frame-src {pair.native.origin}".encode("ascii"), loaded.html
            )

            # Terminal WS upgrade accepts https:// when site origin is https://,
            # and refuses plain http:// downgrade!
            head = (
                b"GET /oc-box/studio/terminal HTTP/1.1\r\n"
                + f"Host: {pair.manager.authority}\r\n".encode("ascii")
                + f"Origin: {pair.manager.origin}\r\n".encode("ascii")
                + b"Upgrade: websocket\r\n"
                b"Connection: Upgrade\r\n"
                b"Sec-WebSocket-Version: 13\r\n"
                b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                b"Sec-WebSocket-Protocol: oc-box.terminal.v1, oc-box.proof."
                + b"A" * 42
                + b"A."
                + b"B" * 42
                + b"A"
            )
            upgrade = terminal_browser.parse_upgrade(
                head,
                authority=pair.manager.authority.encode("ascii"),
                origin=pair.manager.origin.encode("ascii"),
            )
            self.assertEqual(upgrade.origin, pair.manager.origin)

            bad_head = head.replace(b"Origin: https://", b"Origin: http://")
            with self.assertRaises(terminal_browser.TerminalBrowserError):
                terminal_browser.parse_upgrade(
                    bad_head,
                    authority=pair.manager.authority.encode("ascii"),
                    origin=pair.manager.origin.encode("ascii"),
                )
        finally:
            alloc.close()

    def test_live_https_acceptors_survive_aborted_warning_probe_and_serve_tls_ready(
        self,
    ):
        alloc = reservations.DualReservations(scheme="https")
        coordinator = None
        try:
            pair = alloc.take()
            self.assertIsNotNone(pair)
            mgr_ctx, nat_ctx = web_ssl.create_transient_studio_tls(
                pair.manager.hostname, pair.native.hostname
            )
            scope = object()
            listening = alloc.activate(
                pair, expected_scope=scope, recheck=lambda _p, *, deadline: scope
            )

            def native_handler(site, use):
                ingress._exchange(
                    coordinator,
                    site,
                    use,
                    lambda _l, **_kw: None,
                    lambda _req: None,
                )

            def manager_handler(_site, use):
                use.stream.settimeout(2.0)
                req = use.stream.recv(4096)
                if req.startswith(b"GET /ping HTTP/1.1"):
                    use.stream.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPONG"
                    )

            coordinator = acceptors.PairedAcceptors(
                alloc,
                listening,
                observe=lambda _l, *, deadline: scope,
                native=native_handler,
                manager=manager_handler,
                tls={
                    reservations.Role.MANAGER: mgr_ctx,
                    reservations.Role.NATIVE: nat_ctx,
                },
            )
            self.assertTrue(coordinator.start())

            # 1. Aborted / wrong-SNI TLS probe (simulating browser cert warning abort)
            # MUST NOT fence or kill the Studio server!
            cli_ctx = _client_ssl_context()
            with self.assertRaises(ssl.SSLError):
                with socket.create_connection(pair.manager.address, timeout=2.0) as raw:
                    with cli_ctx.wrap_socket(raw, server_hostname="wrong.localhost"):
                        pass

            # 2. Next genuine HTTPS request to manager succeeds cleanly!
            with socket.create_connection(pair.manager.address, timeout=2.0) as raw:
                with cli_ctx.wrap_socket(
                    raw, server_hostname=pair.manager.hostname
                ) as tls_sock:
                    tls_sock.sendall(
                        f"GET /ping HTTP/1.1\r\nHost: {pair.manager.authority}\r\n\r\n".encode(
                            "ascii"
                        )
                    )
                    resp = tls_sock.recv(4096)
            self.assertIn(b"200 OK", resp)
            self.assertTrue(resp.endswith(b"PONG"))

            # 3. Sibling native HTTPS GET /oc-box/studio/tls-ready returns 200 OK!
            with socket.create_connection(pair.native.address, timeout=2.0) as raw:
                with cli_ctx.wrap_socket(
                    raw, server_hostname=pair.native.hostname
                ) as tls_sock:
                    tls_sock.sendall(
                        (
                            "GET /oc-box/studio/tls-ready HTTP/1.1\r\n"
                            f"Host: {pair.native.authority}\r\n\r\n"
                        ).encode("ascii")
                    )
                    chunks = []
                    while True:
                        part = tls_sock.recv(4096)
                        if not part:
                            break
                        chunks.append(part)
                    resp = b"".join(chunks)
            self.assertIn(b"HTTP/1.1 200 OK", resp)
            self.assertIn(b"X-Content-Type-Options: nosniff\r\n", resp)
            self.assertIn(b"sibling TLS certificate accepted", resp)
            self.assertIn(
                b"Content-Security-Policy: default-src 'none'; frame-ancestors 'none'",
                resp,
            )

            # 4. Complete negative refusal matrix on /oc-box/studio/tls-ready
            bad_tls_ready_requests = [
                (
                    "cookie",
                    f"GET /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.native.authority}\r\nCookie: session=abc\r\n\r\n",
                ),
                (
                    "obs-space-cookie",
                    f"GET /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.native.authority}\r\nCookie : session=abc\r\n\r\n",
                ),
                (
                    "authorization",
                    f"GET /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.native.authority}\r\nAuthorization: Basic abc\r\n\r\n",
                ),
                (
                    "post-method",
                    f"POST /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.native.authority}\r\nContent-Length: 0\r\n\r\n",
                ),
                (
                    "wrong-host",
                    f"GET /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.manager.authority}\r\n\r\n",
                ),
                (
                    "duplicate-host",
                    f"GET /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.native.authority}\r\nHost: {pair.native.authority}\r\n\r\n",
                ),
                (
                    "duplicate-header",
                    f"GET /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.native.authority}\r\nAccept: */*\r\nAccept: text/html\r\n\r\n",
                ),
                (
                    "transfer-encoding",
                    f"GET /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.native.authority}\r\nTransfer-Encoding: chunked\r\n\r\n",
                ),
                (
                    "nonzero-content-length",
                    f"GET /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.native.authority}\r\nContent-Length: 1\r\n\r\nX",
                ),
                (
                    "surplus-body",
                    f"GET /oc-box/studio/tls-ready HTTP/1.1\r\nHost: {pair.native.authority}\r\n\r\nEXTRA",
                ),
            ]
            for case, raw_req in bad_tls_ready_requests:
                with self.subTest(tls_ready_refusal=case):
                    with socket.create_connection(
                        pair.native.address, timeout=2.0
                    ) as raw:
                        with cli_ctx.wrap_socket(
                            raw, server_hostname=pair.native.hostname
                        ) as tls_sock:
                            tls_sock.sendall(raw_req.encode("ascii"))
                            self.assertEqual(tls_sock.recv(4096), b"")

            # 5. Peer TCP RST before wrap_socket() (with and without pre-handshake bytes)
            # MUST NOT fence or kill the Studio acceptors!
            import struct

            for send_junk in (False, True):
                with self.subTest(rst_with_junk=send_junk):
                    raw_rst = socket.create_connection(
                        pair.manager.address, timeout=2.0
                    )
                    raw_rst.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )
                    if send_junk:
                        raw_rst.sendall(b"GET / HTTP/1.1\r\n\r\n")
                    raw_rst.close()
            # Genuine HTTPS request right after RSTs MUST still succeed!
            with socket.create_connection(pair.manager.address, timeout=2.0) as raw:
                with cli_ctx.wrap_socket(
                    raw, server_hostname=pair.manager.hostname
                ) as tls_sock:
                    tls_sock.sendall(
                        f"GET /ping HTTP/1.1\r\nHost: {pair.manager.authority}\r\n\r\n".encode(
                            "ascii"
                        )
                    )
                    resp = tls_sock.recv(4096)
            self.assertIn(b"200 OK", resp)
            self.assertTrue(resp.endswith(b"PONG"))

            # 6. A peer stuck silently in do_handshake() MUST unblock cleanly on drain_review()!
            stuck = socket.create_connection(pair.manager.address, timeout=2.0)
            try:
                receipt = coordinator.drain_review(timeout=3.0)
                self.assertEqual(receipt.verdict, acceptors._Review.VERIFIED)
                coordinator = None
            finally:
                stuck.close()
        finally:
            if coordinator is not None:
                coordinator.drain_review(timeout=5.0)
            else:
                alloc.close()

    def test_tls_ready_refused_on_plain_http_and_https_manager_role(self):
        # 1. Plain HTTP native listener MUST refuse /oc-box/studio/tls-ready
        alloc = reservations.DualReservations(scheme="http")
        coordinator = None
        try:
            pair = alloc.take()
            scope = object()
            listening = alloc.activate(
                pair, expected_scope=scope, recheck=lambda _p, *, deadline: scope
            )
            coordinator = acceptors.PairedAcceptors(
                alloc,
                listening,
                observe=lambda _l, *, deadline: scope,
                native=lambda site, use: ingress._exchange(
                    coordinator, site, use, lambda _l, **_kw: None, lambda _r: None
                ),
                manager=None,
            )
            self.assertTrue(coordinator.start())
            with socket.create_connection(pair.native.address, timeout=2.0) as raw:
                raw.sendall(
                    (
                        "GET /oc-box/studio/tls-ready HTTP/1.1\r\n"
                        f"Host: {pair.native.authority}\r\n\r\n"
                    ).encode("ascii")
                )
                self.assertEqual(raw.recv(4096), b"")
        finally:
            if coordinator is not None:
                coordinator.drain_review(timeout=5.0)
            else:
                alloc.close()

        # 2. HTTPS manager listener MUST refuse /oc-box/studio/tls-ready
        alloc = reservations.DualReservations(scheme="https")
        coordinator = None
        try:
            pair = alloc.take()
            mgr_ctx, nat_ctx = web_ssl.create_transient_studio_tls(
                pair.manager.hostname, pair.native.hostname
            )
            scope = object()
            listening = alloc.activate(
                pair, expected_scope=scope, recheck=lambda _p, *, deadline: scope
            )
            coordinator = acceptors.PairedAcceptors(
                alloc,
                listening,
                observe=lambda _l, *, deadline: scope,
                native=None,
                manager=lambda site, use: ingress._exchange(
                    coordinator, site, use, lambda _l, **_kw: None, lambda _r: None
                ),
                tls={
                    reservations.Role.MANAGER: mgr_ctx,
                    reservations.Role.NATIVE: nat_ctx,
                },
            )
            self.assertTrue(coordinator.start())
            cli_ctx = _client_ssl_context()
            with socket.create_connection(pair.manager.address, timeout=2.0) as raw:
                with cli_ctx.wrap_socket(
                    raw, server_hostname=pair.manager.hostname
                ) as tls_sock:
                    tls_sock.sendall(
                        (
                            "GET /oc-box/studio/tls-ready HTTP/1.1\r\n"
                            f"Host: {pair.manager.authority}\r\n\r\n"
                        ).encode("ascii")
                    )
                    self.assertEqual(tls_sock.recv(4096), b"")
        finally:
            if coordinator is not None:
                coordinator.drain_review(timeout=5.0)
            else:
                alloc.close()

    def test_scheme_and_tls_context_mismatches_fail_closed(self):
        from oc_box import web_manager_native_pair as native_pair
        from oc_box import web_native_pair

        with self.assertRaises(reservations.ReservationError):
            reservations.DualReservations(scheme="ftp")

        # PairedAcceptors rejects tls=None on https, tls={...} on http, and reused ctx
        alloc_https = reservations.DualReservations(scheme="https")
        try:
            pair = alloc_https.take()
            mgr_ctx, nat_ctx = web_ssl.create_transient_studio_tls(
                pair.manager.hostname, pair.native.hostname
            )
            scope = object()
            listening = alloc_https.activate(
                pair, expected_scope=scope, recheck=lambda _p, *, deadline: scope
            )
            for bad_tls in (
                None,
                {reservations.Role.MANAGER: mgr_ctx},
                {reservations.Role.MANAGER: mgr_ctx, reservations.Role.NATIVE: mgr_ctx},
                {
                    reservations.Role.MANAGER: "not-ctx",
                    reservations.Role.NATIVE: nat_ctx,
                },
            ):
                with self.subTest(https_bad_tls=type(bad_tls).__name__):
                    with self.assertRaises(acceptors.AcceptorError):
                        acceptors.PairedAcceptors(
                            alloc_https,
                            listening,
                            observe=lambda _l, *, deadline: scope,
                            native=None,
                            manager=None,
                            tls=bad_tls,
                        )
            transport = native_pair.OriginalPairTransport.__new__(
                native_pair.OriginalPairTransport
            )
            transport._owner = object()
            transport._allocation = alloc_https
            transport._pair = pair
            transport._binding = False
            transport._coordinator = None
            transport._attached_scope = object()
            with (
                patch.object(native_pair.owners, "_is_attached", return_value=True),
                patch.object(native_pair.owners, "_foreground", return_value=True),
            ):
                with self.assertRaises(web_native_pair.NativePairError):
                    transport.bind(
                        tls={
                            reservations.Role.MANAGER: mgr_ctx,
                            reservations.Role.NATIVE: mgr_ctx,
                        },
                    )
                with self.assertRaises(web_native_pair.NativePairError):
                    transport.bind(tls=None)
        finally:
            alloc_https.close()

        alloc_http = reservations.DualReservations(scheme="http")
        try:
            pair_http = alloc_http.take()
            mgr_ctx, nat_ctx = web_ssl.create_transient_studio_tls(
                pair_http.manager.hostname, pair_http.native.hostname
            )
            scope = object()
            listening_http = alloc_http.activate(
                pair_http, expected_scope=scope, recheck=lambda _p, *, deadline: scope
            )
            with self.assertRaises(acceptors.AcceptorError):
                acceptors.PairedAcceptors(
                    alloc_http,
                    listening_http,
                    observe=lambda _l, *, deadline: scope,
                    native=None,
                    manager=None,
                    tls={
                        reservations.Role.MANAGER: mgr_ctx,
                        reservations.Role.NATIVE: nat_ctx,
                    },
                )
            # page.load rejects mixed http/https pair or mismatched archive_result scheme
            mixed_native = SimpleNamespace(
                role=reservations.Role.NATIVE,
                hostname=pair_http.native.hostname,
                authority=pair_http.native.authority,
                origin=pair_http.native.origin.replace("http://", "https://", 1),
                scheme="https",
            )
            mixed_pair = SimpleNamespace(manager=pair_http.manager, native=mixed_native)
            with self.assertRaises(ValueError):
                page.load(mixed_pair)
            with self.assertRaises(ValueError):
                page.load(
                    pair_http,
                    archive_result=f"wss://{pair_http.manager.authority}/archive",
                )
        finally:
            alloc_http.close()

    def test_terminal_stream_nonblocking_tls_read_write_and_pending_bytes(self):
        import select
        from oc_box import web_manager_terminal_stream as terminal_stream

        lbl = "c" * 32
        mgr_host = f"manager.{lbl}.localhost"
        nat_host = f"native.{lbl}.localhost"
        mgr_ctx, _ = web_ssl.create_transient_studio_tls(mgr_host, nat_host)

        srv_raw, cli_raw = socket.socketpair()
        srv_tls = cli_tls = None
        try:
            srv_tls = mgr_ctx.wrap_socket(
                srv_raw, server_side=True, do_handshake_on_connect=False
            )
            cli_tls = _client_ssl_context().wrap_socket(
                cli_raw, server_hostname=mgr_host, do_handshake_on_connect=False
            )
            srv_tls.setblocking(False)
            cli_tls.setblocking(False)
            for _ in range(32):
                done = True
                for side in (cli_tls, srv_tls):
                    try:
                        side.do_handshake()
                    except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                        done = False
                if done:
                    break
            else:
                self.fail("TLS handshake did not complete over socketpair")

            fake_use = SimpleNamespace(stream=srv_tls)
            fake_admission = SimpleNamespace(
                workers=SimpleNamespace(current=lambda u: u is fake_use),
                use=fake_use,
                upgrade=None,
                single_lifetime=False,
            )
            stream_obj = terminal_stream._Pump.__new__(terminal_stream._Pump)
            stream_obj.admission = fake_admission
            stream_obj.use = fake_use
            stream_obj.stream = srv_tls
            stream_obj.end = monotonic() + 5
            stream_obj.issued = None
            stream_obj.authorized = lambda _end, _issued: True

            cli_tls.setblocking(True)
            cli_tls.sendall(b"HELLO_TLS_WORLD!")
            self.assertEqual(stream_obj._read_exact(6, monotonic() + 5), b"HELLO_")
            self.assertGreater(srv_tls.pending(), 0)
            self.assertTrue(stream_obj._flags(select.POLLIN, 0) & select.POLLIN)
            self.assertEqual(stream_obj._read_exact(10, monotonic() + 5), b"TLS_WORLD!")

            stream_obj._write_wire((b"SERVER_OK",), monotonic() + 5, lambda: True)
            self.assertEqual(cli_tls.recv(64), b"SERVER_OK")
        finally:
            for s in (srv_tls, cli_tls, srv_raw, cli_raw):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass


class WebSSLCliAndSSHIntegrationTests(unittest.TestCase):
    def test_web_parser_and_run_live_studio_ssl_and_ssh_ssl(self):
        parsed = service.parse_web_args(["--ssl"])
        self.assertTrue(parsed.ssl)
        parsed_ssh = service.parse_web_args(["--ssh", "--ssl"])
        self.assertTrue(parsed_ssh.ssh and parsed_ssh.ssl)
        parsed_host = service.parse_web_args(
            ["--ssh-host", "devbox", "--project", "/work/demo", "--ssl"]
        )
        self.assertTrue(parsed_host.ssl)
        self.assertIn("--ssl", web_ssh.build_remote_web_args(parsed_host))

        bind_calls = []

        class FakeTerminal:
            interactive = True

            def __init__(self, sink):
                self._sink = sink

            def write(self, text, **_kw):
                text.encode("ascii")
                self._sink.append(text)

            def line(self, **_kw):
                return b"\n"

        class FakeCoordinator:
            def start(self):
                return True

            def _live(self):
                return True

            def close(self):
                pass

        class FakeState:
            def __init__(self):
                self.coordinator = FakeCoordinator()
                self._expires = monotonic() + 300
                self._reads = SimpleNamespace(expect_attached_review=lambda: None)

            def take_invitation(self):
                return b"1234567890abcdef"

            def _review_ready(self):
                return False

            def _chat_ready(self):
                return False

            def close(self):
                pass

        class FakeTransport:
            def __init__(self, _owner, _alloc, _pair):
                pass

            def bind(self, **kwargs):
                bind_calls.append(kwargs)
                return FakeState()

        class FakeAttached:
            def __init__(self, *_args, **_kwargs):
                self.data = {"id": "a" * 32, "project": "/work/demo"}
                self.owning = False

            def resolve_session(self, _requested):
                return "ses_ssl_test"

            def close(self):
                pass

        test_ca_pw = "StudioCA-Passphrase-2026!"
        for label, ssh_mode, ca_mode, use_ca in (
            ("local-ssl-self-signed", False, "self-signed", False),
            ("local-ssl-persistent-ca", False, "persistent-ca", True),
            ("local-ssl-ephemeral-fallback-no-certutil", False, "ephemeral-ca", False),
            ("manual-ssh-ssl-self-signed", True, "ephemeral-ca", False),
            ("manual-ssh-ssl-with-ca-present", True, "ephemeral-ca", True),
        ):
            with self.subTest(label=label):
                written = []
                bind_calls.clear()
                with tempfile.TemporaryDirectory() as tls_tmp:
                    tls_home = Path(tls_tmp) / "web-tls"
                    ca_dir = tls_home / "studio-ca"
                    if use_ca:
                        env = dict(os.environ)
                        env.pop("OC_BOX_CONTAINER", None)
                        with patch.dict(os.environ, env, clear=True):
                            web_ssl.install_local_ca(
                                ca_dir=ca_dir,
                                install_trust=False,
                                passphrase_reader=lambda _prompt: test_ca_pw,
                            )
                    prompt_mock = (
                        Mock(
                            side_effect=AssertionError(
                                "only local persistent-ca mode may prompt for CA passphrase"
                            )
                        )
                        if ssh_mode or ca_mode != "persistent-ca"
                        else Mock(return_value=test_ca_pw)
                    )
                    with (
                        patch.object(web_ssl.secret_prompt, "read_secret", prompt_mock),
                        patch.object(
                            web_ssl, "_is_normal_host_user", return_value=True
                        ),
                        patch.object(web_ssl, "_find_certutil", return_value=None),
                        patch.object(
                            web_ssl.box_paths, "web_tls_home", return_value=tls_home
                        ),
                        patch.object(
                            web_studio_attach, "AttachedStudioOwner", FakeAttached
                        ),
                        patch.object(
                            web_studio_attach.pairing,
                            "OriginalPairTransport",
                            FakeTransport,
                        ),
                        patch.object(
                            web_studio_attach.owners, "_foreground", return_value=True
                        ),
                        patch.object(
                            web_studio_attach.studio_init_offer,
                            "terminal",
                            return_value=contextlib.nullcontext(FakeTerminal(written)),
                        ),
                        patch.object(
                            web_studio_attach,
                            "open_browser_link",
                            side_effect=AssertionError(
                                "no_open should prevent browser"
                            ),
                        ),
                    ):
                        code, handoff = web_studio_attach.run_live_studio(
                            SimpleNamespace(),
                            Path("/work/w1"),
                            {"id": "a" * 32},
                            {"url": "http://127.0.0.1:1"},
                            owning=False,
                            no_open=True,
                            ssh_mode=ssh_mode,
                            ssl_mode=True,
                            ssl_ca_mode=ca_mode,
                        )
                    self.assertEqual((code, handoff), (0, None))
                    self.assertEqual(len(bind_calls), 1)
                    self.assertEqual(bind_calls[0].get("reserve_ttl"), 300)
                    expect_bounce = (ca_mode != "persistent-ca") or ssh_mode
                    self.assertEqual(
                        bool(bind_calls[0].get("tls_bounce", False)), expect_bounce
                    )
                    if ca_mode == "persistent-ca" and not ssh_mode:
                        prompt_mock.assert_called_once()
                    else:
                        prompt_mock.assert_not_called()
                    tls_arg = bind_calls[0].get("tls")
                    self.assertIsInstance(tls_arg, dict)
                    self.assertEqual(
                        set(tls_arg.keys()),
                        {reservations.Role.MANAGER, reservations.Role.NATIVE},
                    )
                    self.assertTrue(
                        all(isinstance(ctx, ssl.SSLContext) for ctx in tls_arg.values())
                    )
                    text = "".join(written)
                    self.assertIn("https://manager.", text)
                    if ssh_mode:
                        self.assertIn("--ssh-host <remote-host> --workspace", text)
                        self.assertIn("--ssl", text)
                        self.assertIn("twice in the same tab", text)
                    elif ca_mode == "persistent-ca":
                        self.assertIn("persistent encrypted oc-box Studio CA", text)
                    elif ca_mode == "ephemeral-ca":
                        self.assertIn("WARNING: 'certutil' was not found", text)
                        self.assertIn("twice in the same tab", text)
                    else:
                        self.assertIn("self-signed", text)
                        self.assertIn("twice in the same tab", text)
                        self.assertNotIn("WARNING:", text)

    def test_ssh_host_with_ssl_accepts_https_and_refuses_http_downgrade(self):
        def write_fake_ssh(path: Path, scheme="https", unsupported_ssl=False):
            path.write_text(
                f"#!{sys.executable}\n"
                "import os, pathlib, re, sys, time\n"
                "argv = sys.argv[1:]\n"
                "if '-O' in argv:\n"
                "    raise SystemExit(0)\n"
                "remote_cmd = argv[-1]\n"
                "m = re.search(r' ([0-9a-f]{32}) web ', remote_cmd)\n"
                "nonce = m.group(1) if m else ''\n"
                f"if {unsupported_ssl!r}:\n"
                "    sys.stderr.write('oc-box web: error: unrecognized arguments: --ssl\\n')\n"
                "    raise SystemExit(2)\n"
                "assert '--ssl' in remote_cmd, remote_cmd\n"
                "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session ses_1):', flush=True)\n"
                "print(f'SSH ports: manager=41234 native=41235 ref={nonce}', flush=True)\n"
                f"print('{scheme}://manager.' + 'f'*32 + '.localhost:41234/studio#AAAAbbbbCCCCdddd', flush=True)\n"
                "time.sleep(0.05)\n"
                "raise SystemExit(0)\n"
            )
            path.chmod(0o755)

        # 1. Happy path: --ssh-host --ssl opens https:// URL
        with tempfile.TemporaryDirectory() as tmp:
            fake_ssh = Path(tmp) / "ssh"
            write_fake_ssh(fake_ssh, scheme="https")
            opened = []
            web = service.parse_web_args(
                ["--ssh-host", "devbox", "--project", "/work/demo", "--ssl"]
            )
            with (
                patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = web_ssh.run_ssh_web(box, web, open_browser=opened.append)
            self.assertEqual(rc, 0)
            self.assertEqual(
                opened,
                [f"https://manager.{'f' * 32}.localhost:41234/studio#AAAAbbbbCCCCdddd"],
            )

        # 2. Downgrade refusal: --ssh-host --ssl MUST fail closed if remote emits http://!
        with tempfile.TemporaryDirectory() as tmp:
            fake_ssh = Path(tmp) / "ssh"
            write_fake_ssh(fake_ssh, scheme="http")
            opened = []
            web = service.parse_web_args(
                ["--ssh-host", "devbox", "--project", "/work/demo", "--ssl"]
            )
            with (
                patch.object(web_ssh, "_ABORT_WAIT_SECONDS", 0.2),
                patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaisesRegex(web_ssh.WebSSHError, "expected scheme https://"),
            ):
                web_ssh.run_ssh_web(box, web, open_browser=opened.append)
            self.assertEqual(opened, [])

        # 3. Reverse scheme mismatch: plain --ssh-host (without --ssl) MUST refuse https://!
        with tempfile.TemporaryDirectory() as tmp:
            fake_ssh = Path(tmp) / "ssh"
            fake_ssh.write_text(
                f"#!{sys.executable}\n"
                "import re, sys, time\n"
                "argv = sys.argv[1:]\n"
                "if '-O' in argv:\n"
                "    raise SystemExit(0)\n"
                "remote_cmd = argv[-1]\n"
                "assert '--ssl' not in remote_cmd, remote_cmd\n"
                "m = re.search(r' ([0-9a-f]{32}) web ', remote_cmd)\n"
                "nonce = m.group(1) if m else ''\n"
                "print('oc-box Studio (owning, workspace ' + 'a'*32 + ', session ses_1):', flush=True)\n"
                "print(f'SSH ports: manager=41234 native=41235 ref={nonce}', flush=True)\n"
                "print('https://manager.' + 'f'*32 + '.localhost:41234/studio#AAAAbbbbCCCCdddd', flush=True)\n"
                "time.sleep(0.05)\n"
                "raise SystemExit(0)\n"
            )
            fake_ssh.chmod(0o755)
            opened = []
            web = service.parse_web_args(
                ["--ssh-host", "devbox", "--project", "/work/demo"]
            )
            with (
                patch.object(web_ssh, "_ABORT_WAIT_SECONDS", 0.2),
                patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaisesRegex(web_ssh.WebSSHError, "expected scheme http://"),
            ):
                web_ssh.run_ssh_web(box, web, open_browser=opened.append)
            self.assertEqual(opened, [])

        # 4. Older remote without --ssl reports clear upgrade message
        with tempfile.TemporaryDirectory() as tmp:
            fake_ssh = Path(tmp) / "ssh"
            write_fake_ssh(fake_ssh, unsupported_ssl=True)
            web = service.parse_web_args(
                ["--ssh-host", "devbox", "--project", "/work/demo", "--ssl"]
            )
            with (
                patch.object(web_ssh.shutil, "which", return_value=str(fake_ssh)),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaisesRegex(web_ssh.WebSSHError, "does not support '--ssl'"),
            ):
                web_ssh.run_ssh_web(box, web, open_browser=lambda _u: None)

    def test_runtime_files_unique_and_legacy_fallback_refuses_ssl(self):
        from oc_box import installation

        self.assertIn("web_ssl.py", installation.RUNTIME_FILES)
        self.assertEqual(
            len(installation.RUNTIME_FILES),
            len(set(installation.RUNTIME_FILES)),
            "RUNTIME_FILES must not contain duplicate entries",
        )
        # Legacy fallback without _STUDIO_LAUNCH_CONTEXT MUST refuse web_ssl=True
        args = SimpleNamespace(web_ssl=True, port=0, no_open=True)
        with self.assertRaisesRegex(box.BoxError, "--ssl"):
            service.web_session(
                box,
                {"id": "a" * 32, "project": "/work/demo"},
                {"url": "http://127.0.0.1:1", "password": "pw"},
                args,
            )

        # Early CLI openssl preflight fails BEFORE starting/unlocking a workspace
        env = dict(os.environ)
        env.pop("OC_BOX_CONTAINER", None)
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(web_ssl.shutil, "which", return_value=None),
            patch.object(
                service,
                "preflight_port",
                side_effect=AssertionError(
                    "preflight_port should not run after missing openssl"
                ),
            ),
        ):
            with self.assertRaisesRegex(box.BoxError, "openssl"):
                box.main(["web", "--ssl"])

    def test_js_terminal_panel_selects_wss_on_https_and_ws_on_http(self):
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("node is not available")
        oc_dir = Path(__file__).resolve().parents[1] / "src" / "oc_box"
        panel_path = oc_dir / "web_manager_terminal_panel.mjs"
        vp_path = oc_dir / "web_manager_terminal_viewport.mjs"
        script = f"""
import assert from "node:assert/strict";
import {{ pathToFileURL }} from "node:url";
const mod = await import(pathToFileURL({str(panel_path)!r}).href);
const vp = await import(pathToFileURL({str(vp_path)!r}).href);
const hex = "a".repeat(32);
for (const [scheme, expectedWs] of [["https", "wss"], ["http", "ws"]]) {{
  const origin = `${{scheme}}://manager.${{hex}}.localhost:41234`;
  let openedUrl = null;
  let fetchedUrl = null;
  const fakeWindow = {{
    location: {{ origin }},
    setTimeout,
    clearTimeout,
    atob,
    btoa,
    fetch: async (url) => {{
      fetchedUrl = url;
      const body = "A".repeat(42) + "A";
      return {{
        status: 200,
        type: "basic",
        redirected: false,
        url,
        headers: new Headers({{
          "content-type": "text/plain",
          "content-length": "43",
          "cache-control": "no-store",
        }}),
        body: new ReadableStream({{
          start(c) {{
            c.enqueue(new TextEncoder().encode(body));
            c.close();
          }},
        }}),
      }};
    }},
    WebSocket: class {{
      constructor(url, protocols) {{
        openedUrl = url;
        this.protocols = protocols;
        this.binaryType = "";
        this._listeners = new Map();
        queueMicrotask(() => {{
          for (const fn of this._listeners.get("close") || []) fn({{}});
        }});
      }}
      addEventListener(type, fn) {{
        const list = this._listeners.get(type) || [];
        list.push(fn);
        this._listeners.set(type, list);
      }}
      close() {{}}
    }},
  }};
  const transport = mod.createManagerTerminalTransport(fakeWindow, {{
    sign: async () => new Uint8Array(32),
    current: () => true,
  }});
  const ac = new AbortController();
  await assert.rejects(() => transport.requestAttach({{
    signal: ac.signal,
    viewportByteLimit: vp.viewportByteLimit,
    reportStatus: () => {{}},
    reportViewport: () => true,
  }}), TypeError);
  assert.equal(fetchedUrl, `${{origin}}/oc-box/studio/terminal/challenge`);
  assert.equal(openedUrl, `${{expectedWs}}://manager.${{hex}}.localhost:41234/oc-box/studio/terminal`);
}}
// Rejects non-http(s) origin
assert.throws(() => mod.createManagerTerminalTransport(
  {{ location: {{ origin: `ftp://manager.${{hex}}.localhost:41234` }} }},
  {{ sign: async () => new Uint8Array(32), current: () => true }}
), TypeError);
"""
        res = subprocess.run(
            [node, "--input-type=module", "-e", script],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)


class StudioTLSBounceAndLocalCATests(unittest.TestCase):
    def test_live_https_tls_bounce_303_and_refusal_matrix(self):
        # 1. page.load sets data-tls-bounce on HTTPS and refuses it on plain HTTP
        alloc_http = reservations.DualReservations(scheme="http")
        try:
            pair_http = alloc_http.take()
            with self.assertRaises(ValueError):
                page.load(pair_http, tls_bounce=True)
        finally:
            alloc_http.close()

        alloc = reservations.DualReservations(scheme="https")
        coordinator = None
        try:
            pair = alloc.take()
            loaded_bounce = page.load(pair, tls_bounce=True)
            self.assertIn(b'data-tls-bounce="true"', loaded_bounce.html)
            loaded_plain = page.load(pair, tls_bounce=False)
            self.assertNotIn(b"data-tls-bounce", loaded_plain.html)

            mgr_ctx, nat_ctx = web_ssl.create_transient_studio_tls(
                pair.manager.hostname, pair.native.hostname
            )
            scope = object()
            listening = alloc.activate(
                pair, expected_scope=scope, recheck=lambda _p, *, deadline: scope
            )
            coordinator = acceptors.PairedAcceptors(
                alloc,
                listening,
                observe=lambda _l, *, deadline: scope,
                native=lambda site, use: ingress._exchange(
                    coordinator, site, use, lambda _l, **_kw: None, lambda _r: None
                ),
                manager=lambda site, use: ingress._exchange(
                    coordinator, site, use, lambda _l, **_kw: None, lambda _r: None
                ),
                tls={
                    reservations.Role.MANAGER: mgr_ctx,
                    reservations.Role.NATIVE: nat_ctx,
                },
            )
            self.assertTrue(coordinator.start())
            cli_ctx = _client_ssl_context()

            # Valid GET /oc-box/studio/tls-bounce returns exact pinned 303 to manager /studio
            with socket.create_connection(pair.native.address, timeout=2.0) as raw:
                with cli_ctx.wrap_socket(
                    raw, server_hostname=pair.native.hostname
                ) as tls_sock:
                    tls_sock.sendall(
                        (
                            "GET /oc-box/studio/tls-bounce HTTP/1.1\r\n"
                            f"Host: {pair.native.authority}\r\n\r\n"
                        ).encode("ascii")
                    )
                    chunks = []
                    while True:
                        part = tls_sock.recv(4096)
                        if not part:
                            break
                        chunks.append(part)
                    resp = b"".join(chunks)
            self.assertTrue(resp.startswith(b"HTTP/1.1 303 See Other\r\n"))
            self.assertIn(
                f"Location: {pair.manager.origin}/studio\r\n".encode("ascii"), resp
            )
            self.assertIn(b"X-Content-Type-Options: nosniff\r\n", resp)
            self.assertIn(b"Referrer-Policy: no-referrer\r\n", resp)
            self.assertIn(b"Cache-Control: no-store\r\n", resp)
            self.assertIn(b"Content-Length: 0\r\n", resp)
            self.assertTrue(resp.endswith(b"\r\n\r\n"))

            # Refusal matrix: query string (no open redirect), cookies, POST, wrong host, manager role
            bad_requests = [
                (
                    "query-string",
                    f"GET /oc-box/studio/tls-bounce?next=https://evil.example HTTP/1.1\r\nHost: {pair.native.authority}\r\n\r\n",
                ),
                (
                    "cookie",
                    f"GET /oc-box/studio/tls-bounce HTTP/1.1\r\nHost: {pair.native.authority}\r\nCookie: a=1\r\n\r\n",
                ),
                (
                    "post",
                    f"POST /oc-box/studio/tls-bounce HTTP/1.1\r\nHost: {pair.native.authority}\r\nContent-Length: 0\r\n\r\n",
                ),
                (
                    "wrong-host",
                    f"GET /oc-box/studio/tls-bounce HTTP/1.1\r\nHost: {pair.manager.authority}\r\n\r\n",
                ),
                (
                    "surplus-body",
                    f"GET /oc-box/studio/tls-bounce HTTP/1.1\r\nHost: {pair.native.authority}\r\n\r\nEXTRA",
                ),
            ]
            for label, raw_req in bad_requests:
                with self.subTest(bounce_refusal=label):
                    with socket.create_connection(
                        pair.native.address, timeout=2.0
                    ) as raw:
                        with cli_ctx.wrap_socket(
                            raw, server_hostname=pair.native.hostname
                        ) as tls_sock:
                            tls_sock.sendall(raw_req.encode("ascii"))
                            self.assertEqual(tls_sock.recv(4096), b"")

            # Manager role MUST refuse /oc-box/studio/tls-bounce
            with socket.create_connection(pair.manager.address, timeout=2.0) as raw:
                with cli_ctx.wrap_socket(
                    raw, server_hostname=pair.manager.hostname
                ) as tls_sock:
                    tls_sock.sendall(
                        (
                            "GET /oc-box/studio/tls-bounce HTTP/1.1\r\n"
                            f"Host: {pair.manager.authority}\r\n\r\n"
                        ).encode("ascii")
                    )
                    self.assertEqual(tls_sock.recv(4096), b"")
        finally:
            if coordinator is not None:
                coordinator.drain_review(timeout=5.0)
            else:
                alloc.close()

        # Plain HTTP native listener MUST refuse /oc-box/studio/tls-bounce
        alloc_http = reservations.DualReservations(scheme="http")
        coordinator = None
        try:
            pair_http = alloc_http.take()
            scope = object()
            listening = alloc_http.activate(
                pair_http, expected_scope=scope, recheck=lambda _p, *, deadline: scope
            )
            coordinator = acceptors.PairedAcceptors(
                alloc_http,
                listening,
                observe=lambda _l, *, deadline: scope,
                native=lambda site, use: ingress._exchange(
                    coordinator, site, use, lambda _l, **_kw: None, lambda _r: None
                ),
                manager=None,
            )
            self.assertTrue(coordinator.start())
            with socket.create_connection(pair_http.native.address, timeout=2.0) as raw:
                raw.sendall(
                    (
                        "GET /oc-box/studio/tls-bounce HTTP/1.1\r\n"
                        f"Host: {pair_http.native.authority}\r\n\r\n"
                    ).encode("ascii")
                )
                self.assertEqual(raw.recv(4096), b"")
        finally:
            if coordinator is not None:
                coordinator.drain_review(timeout=5.0)
            else:
                alloc_http.close()

    def test_local_studio_ca_install_leaf_signing_nss_trust_and_remove(self):
        env = dict(os.environ)
        env.pop("OC_BOX_CONTAINER", None)

        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            root = Path(tmp)
            ca_dir = root / "studio-ca"

            # Fake Chromium + Firefox NSS DBs + one malicious external PKCS#11 DB
            chromium_nss = root / "chromium-nssdb"
            firefox_nss = root / "firefox-profile"
            evil_nss = root / "evil-nssdb"
            for d in (chromium_nss, firefox_nss, evil_nss):
                d.mkdir(mode=0o700)
                (d / "cert9.db").write_bytes(b"SQLite format 3\0" + b"\0" * 128)
                (d / "key4.db").write_bytes(b"SQLite format 3\0" + b"\0" * 128)
                (d / "cert9.db").chmod(0o600)
                (d / "key4.db").chmod(0o600)
            (chromium_nss / "pkcs11.txt").write_text(
                "library=\n"
                "name=NSS Internal PKCS #11 Module\n"
                f"parameters=configdir='sql:{chromium_nss}' certPrefix='' keyPrefix=''\n"
                "NSS=Flags=internal,critical\n"
            )
            (firefox_nss / "pkcs11.txt").write_text(
                "library=\n"
                "name=NSS Internal PKCS #11 Module\n"
                "NSS=Flags=internal,critical\n"
            )
            (evil_nss / "pkcs11.txt").write_text(
                "library=/tmp/evil.so\nname=Evil Module\n"
            )
            for d in (chromium_nss, firefox_nss, evil_nss):
                (d / "pkcs11.txt").chmod(0o600)

            log_file = root / "certutil.log"
            fake_certutil = root / "certutil"
            fake_certutil.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                f"log = {str(log_file)!r}\n"
                "stdin_data = sys.stdin.read()\n"
                "rec = {'argv': sys.argv[1:], 'has_cert': 'BEGIN CERTIFICATE' in stdin_data, 'has_key': 'PRIVATE KEY' in stdin_data}\n"
                "with open(log, 'a') as fh:\n"
                "    fh.write(json.dumps(rec) + '\\n')\n"
                "raise SystemExit(0)\n"
            )
            fake_certutil.chmod(0o755)

            # Explicitly verify host-only / non-root guard
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(web_ssl.os, "getuid", return_value=0),
                patch.object(web_ssl.os, "geteuid", return_value=0),
            ):
                with self.assertRaisesRegex(web_ssl.WebSSLError, "normal host user"):
                    web_ssl._require_host_user(allow_root=False)
            with patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}):
                with self.assertRaisesRegex(web_ssl.WebSSLError, "outside containers"):
                    web_ssl._require_host_user(allow_root=True)

            ca_pw = "Dedicated-Studio-CA-Secret-99!"
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(web_ssl, "_require_host_user"),
            ):
                # 1. Refused approval leaves CA uncreated and certutil uncalled
                with self.assertRaisesRegex(
                    web_ssl.WebSSLError, "approval was not given"
                ):
                    web_ssl.install_local_ca(
                        ca_dir=ca_dir,
                        install_trust=True,
                        approve=lambda: False,
                        passphrase_reader=lambda _p: ca_pw,
                        nss_roots=[chromium_nss, firefox_nss, evil_nss],
                        certutil_bin=str(fake_certutil),
                    )
                self.assertFalse(ca_dir.exists())
                self.assertFalse(log_file.exists())

                # 1b. Swapping pkcs11.txt during approve() fails closed BEFORE creating CA or running certutil!
                def tamper_during_approve():
                    (chromium_nss / "pkcs11.txt").write_text(
                        "library=/tmp/evil.so\nname=Evil\n"
                    )
                    return True

                with self.assertRaisesRegex(web_ssl.WebSSLError, "external PKCS#11"):
                    web_ssl.install_local_ca(
                        ca_dir=ca_dir,
                        install_trust=True,
                        approve=tamper_during_approve,
                        passphrase_reader=lambda _p: ca_pw,
                        nss_roots=[chromium_nss],
                        certutil_bin=str(fake_certutil),
                    )
                self.assertFalse(ca_dir.exists())
                self.assertFalse(log_file.exists())
                # Restore valid pkcs11.txt
                (chromium_nss / "pkcs11.txt").write_text(
                    "library=\n"
                    "name=NSS Internal PKCS #11 Module\n"
                    f"parameters=configdir='sql:{chromium_nss}' certPrefix='' keyPrefix=''\n"
                    "NSS=Flags=internal,critical\n"
                )
                (chromium_nss / "pkcs11.txt").chmod(0o600)

                # 1c. Passphrase mismatch fails closed without creating CA files
                mismatch_vals = iter(["First-Passphrase-1!", "Different-Passphrase-2!"])
                with self.assertRaisesRegex(web_ssl.WebSSLError, "do not match"):
                    web_ssl.install_local_ca(
                        ca_dir=ca_dir,
                        install_trust=False,
                        passphrase_reader=lambda _p: next(mismatch_vals),
                    )
                self.assertFalse(ca_dir.exists())

                # 2. Approved install creates encrypted PKCS#8 CA with critical .localhost Name Constraints
                res = web_ssl.install_local_ca(
                    ca_dir=ca_dir,
                    install_trust=True,
                    approve=lambda: True,
                    passphrase_reader=lambda _p: ca_pw,
                    nss_roots=[chromium_nss, firefox_nss, evil_nss],
                    certutil_bin=str(fake_certutil),
                )
                self.assertTrue(res.created)
                self.assertEqual(res.ca_cert_path, ca_dir / "ca.pem")
                self.assertEqual(set(res.trusted_stores), {chromium_nss, firefox_nss})
                self.assertNotIn(evil_nss, res.trusted_stores)
                self.assertEqual(stat.S_IMODE(ca_dir.stat().st_mode), 0o700)
                self.assertEqual(
                    stat.S_IMODE((ca_dir / "ca-key.pem").stat().st_mode), 0o600
                )

                # Verify ca-key.pem is strictly encrypted PKCS#8 (ZERO plaintext private key!)
                key_pem = (ca_dir / "ca-key.pem").read_text("ascii")
                self.assertTrue(
                    key_pem.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
                )
                self.assertNotIn("BEGIN PRIVATE KEY", key_pem)
                self.assertNotIn("BEGIN EC PRIVATE KEY", key_pem)

                # Verify CA X.509 properties: critical Name Constraints for .localhost + excluded IPs
                import subprocess

                ca_text = subprocess.run(
                    [
                        web_ssl.require_openssl(),
                        "x509",
                        "-in",
                        str(ca_dir / "ca.pem"),
                        "-noout",
                        "-text",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                ).stdout
                self.assertIn("CA:TRUE, pathlen:0", ca_text)
                self.assertIn("X509v3 Name Constraints: critical", ca_text)
                self.assertIn("DNS:.localhost", ca_text)
                self.assertIn("IP:0.0.0.0/0.0.0.0", ca_text)

                entries = [
                    json.loads(line)
                    for line in log_file.read_text().splitlines()
                    if line.strip()
                ]
                self.assertEqual(len(entries), 2)
                for entry in entries:
                    self.assertIn("-A", entry["argv"])
                    self.assertIn("C,,", entry["argv"])
                    self.assertTrue(entry["has_cert"])
                    self.assertFalse(
                        entry["has_key"],
                        "CA private key must never be piped to certutil",
                    )

                # 3. Wrong passphrase MUST fail closed (never silently downgrade to self-signed!)
                lbl = "d" * 32
                mgr_host = f"manager.{lbl}.localhost"
                nat_host = f"native.{lbl}.localhost"
                with self.assertRaisesRegex(web_ssl.WebSSLError, "passphrase"):
                    web_ssl.create_studio_tls(
                        mgr_host,
                        nat_host,
                        allow_local_ca=True,
                        ca_dir=ca_dir,
                        passphrase_reader=lambda _p: "Wrong-Passphrase-999!",
                    )

                # 3b. Correct passphrase signs ephemeral leaf verified strictly against ca.pem!
                tmp_leaf = root / "leaf-tmp"
                tmp_leaf.mkdir(mode=0o700)
                with patch.dict(
                    os.environ,
                    {"TMPDIR": str(tmp_leaf), "XDG_RUNTIME_DIR": str(tmp_leaf)},
                ):
                    bundle = web_ssl.create_studio_tls(
                        mgr_host,
                        nat_host,
                        allow_local_ca=True,
                        ca_dir=ca_dir,
                        passphrase_reader=lambda _p: ca_pw,
                    )
                self.assertTrue(bundle.ca_signed)
                self.assertEqual(list(tmp_leaf.iterdir()), [])

                strict_cli = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                strict_cli.minimum_version = ssl.TLSVersion.TLSv1_2
                strict_cli.verify_mode = ssl.CERT_REQUIRED
                strict_cli.check_hostname = True
                strict_cli.load_verify_locations(cafile=str(ca_dir / "ca.pem"))
                strict_cli.set_alpn_protocols(["http/1.1"])

                for srv_ctx, host in (
                    (bundle.manager_ctx, mgr_host),
                    (bundle.native_ctx, nat_host),
                ):
                    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
                    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
                    cli = strict_cli.wrap_bio(c_in, c_out, server_hostname=host)
                    srv = srv_ctx.wrap_bio(s_in, s_out, server_side=True)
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
                    self.assertEqual(srv.selected_alpn_protocol(), "http/1.1")

                # 3c. Verify critical Name Constraints reject non-.localhost domain (example.com) and IP (127.0.0.1)
                for rogue_name, rogue_san in (
                    ("rogue_dns", "DNS:example.com"),
                    ("rogue_ip", "IP:127.0.0.1"),
                ):
                    r_cnf = root / f"{rogue_name}.cnf"
                    r_ext = root / f"{rogue_name}.ext"
                    r_csr = root / f"{rogue_name}.csr"
                    r_key = root / f"{rogue_name}-key.pem"
                    r_crt = root / f"{rogue_name}.pem"
                    r_cnf.write_text(
                        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=example.com\n"
                    )
                    r_ext.write_text(
                        f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName={rogue_san}\n"
                    )
                    subprocess.run(
                        [
                            web_ssl.require_openssl(),
                            "req",
                            "-new",
                            "-newkey",
                            "ec",
                            "-pkeyopt",
                            "ec_paramgen_curve:prime256v1",
                            "-nodes",
                            "-sha256",
                            "-config",
                            str(r_cnf),
                            "-keyout",
                            str(r_key),
                            "-out",
                            str(r_csr),
                        ],
                        check=True,
                        stderr=subprocess.DEVNULL,
                    )
                    r_pw, w_pw = os.pipe()
                    os.write(w_pw, (ca_pw + "\n").encode("utf-8"))
                    os.close(w_pw)
                    try:
                        subprocess.run(
                            [
                                web_ssl.require_openssl(),
                                "x509",
                                "-req",
                                "-in",
                                str(r_csr),
                                "-CA",
                                str(ca_dir / "ca.pem"),
                                "-CAkey",
                                str(ca_dir / "ca-key.pem"),
                                "-passin",
                                f"fd:{r_pw}",
                                "-set_serial",
                                "0x1234567890abcdef",
                                "-days",
                                "1",
                                "-sha256",
                                "-extfile",
                                str(r_ext),
                                "-out",
                                str(r_crt),
                            ],
                            pass_fds=(r_pw,),
                            check=True,
                            stderr=subprocess.DEVNULL,
                        )
                    finally:
                        os.close(r_pw)
                    ver = subprocess.run(
                        [
                            web_ssl.require_openssl(),
                            "verify",
                            "-CAfile",
                            str(ca_dir / "ca.pem"),
                            str(r_crt),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(
                        ver.returncode, 0, f"Name Constraints must reject {rogue_san}"
                    )

                # Cross-role SNI MUST still fail even when CA-signed!
                with self.assertRaises(ssl.SSLError):
                    _memory_handshake(bundle.manager_ctx, nat_host)

                # 4. Tampered provenance / unsafe permissions / legacy v1 MUST fail closed on create_studio_tls
                saved_rec = (ca_dir / ".studio-ca-v2").read_bytes()
                (ca_dir / ".studio-ca-v2").write_bytes(
                    b"0" * 64 + b"\n" + b"0" * 64 + b"\n"
                )
                with self.assertRaisesRegex(web_ssl.WebSSLError, "provenance"):
                    web_ssl.create_studio_tls(
                        mgr_host,
                        nat_host,
                        allow_local_ca=True,
                        ca_dir=ca_dir,
                        passphrase_reader=lambda _p: ca_pw,
                    )
                (ca_dir / ".studio-ca-v2").write_bytes(saved_rec)

                # Legacy .studio-ca-v1 refused fail-closed
                (ca_dir / ".studio-ca-v2").rename(ca_dir / ".studio-ca-v1")
                with self.assertRaisesRegex(web_ssl.WebSSLError, "Legacy unencrypted"):
                    web_ssl.create_studio_tls(
                        mgr_host,
                        nat_host,
                        allow_local_ca=True,
                        ca_dir=ca_dir,
                        passphrase_reader=lambda _p: ca_pw,
                    )
                (ca_dir / ".studio-ca-v1").rename(ca_dir / ".studio-ca-v2")

                ca_dir.chmod(0o755)
                with self.assertRaisesRegex(web_ssl.WebSSLError, "permissions"):
                    web_ssl.create_studio_tls(
                        mgr_host,
                        nat_host,
                        allow_local_ca=True,
                        ca_dir=ca_dir,
                        passphrase_reader=lambda _p: ca_pw,
                    )

                # 5. remove_local_ca recovers 0755 dir, untrusts both NSS DBs, and deletes CA files
                log_file.write_text("")
                rem = web_ssl.remove_local_ca(
                    ca_dir=ca_dir,
                    nss_roots=[chromium_nss, firefox_nss, evil_nss],
                    certutil_bin=str(fake_certutil),
                )
                self.assertTrue(rem.removed_ca)
                self.assertEqual(set(rem.untrusted_stores), {chromium_nss, firefox_nss})
                self.assertFalse(ca_dir.exists())
                del_entries = [
                    json.loads(line)
                    for line in log_file.read_text().splitlines()
                    if line.strip()
                ]
                self.assertEqual(len(del_entries), 2)
                for entry in del_entries:
                    self.assertIn("-D", entry["argv"])

    def test_ssl_ca_cli_flags_and_container_guards(self):
        # Mutually exclusive at parser level
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                service.parse_web_args(["--ssl-install-ca", "--ssl-remove-ca"])
            with self.assertRaises(SystemExit):
                service.parse_web_args(
                    ["--ssl", "--ssl-persistent-ca", "--ssl-self-signed"]
                )

        env = dict(os.environ)
        env.pop("OC_BOX_CONTAINER", None)
        with patch.dict(os.environ, env, clear=True):
            # Disallowed with launch/SSH flags
            for bad_argv in (
                ["web", "--ssl-install-ca", "--ssl"],
                ["web", "--ssl-install-ca", "--ssl-persistent-ca"],
                ["web", "--ssl-install-ca", "--ssh"],
                ["web", "--ssl-install-ca", "--project", "/tmp"],
                ["web", "--ssl-remove-ca", "--port", "8443"],
            ):
                with self.subTest(bad_argv=bad_argv):
                    with self.assertRaisesRegex(
                        box.BoxError, "standalone host commands"
                    ):
                        box.main(bad_argv)

            # --ssl-persistent-ca and --ssl-self-signed require --ssl; persistent-ca is local-only
            for flag in ("--ssl-persistent-ca", "--ssl-self-signed"):
                with self.subTest(requires_ssl=flag):
                    with self.assertRaisesRegex(
                        box.BoxError, "apply only with '--ssl'"
                    ):
                        box.main(["web", flag])
            with self.assertRaisesRegex(box.BoxError, "local 'oc-box web --ssl'"):
                box.main(["web", "--ssl", "--ssl-persistent-ca", "--ssh"])
            with self.assertRaisesRegex(box.BoxError, "local 'oc-box web --ssl'"):
                box.main(
                    [
                        "web",
                        "--ssl",
                        "--ssl-persistent-ca",
                        "--ssh-host",
                        "devbox",
                        "--project",
                        "/work",
                    ]
                )

            # Standalone --ssl-install-ca & --ssl-remove-ca do NOT touch workspaces/Podman
            with tempfile.TemporaryDirectory() as tmp:
                ca_dir = Path(tmp) / "studio-ca"
                out = io.StringIO()
                with (
                    patch.object(web_ssl, "studio_ca_dir", return_value=ca_dir),
                    patch.object(
                        web_ssl,
                        "install_local_ca",
                        return_value=web_ssl.LocalCAInstallResult(
                            ca_cert_path=ca_dir / "ca.pem",
                            created=True,
                            trusted_stores=(Path("/home/user/.pki/nssdb"),),
                            certutil_available=True,
                            nss_found=1,
                        ),
                    ) as mock_install,
                    patch.object(box, "workspace_paths", return_value=[]),
                    contextlib.redirect_stdout(out),
                ):
                    rc = box.main(["web", "--ssl-install-ca"])
                self.assertEqual(rc, 0)
                mock_install.assert_called_once()
                self.assertIn(
                    "passphrase-encrypted, .localhost-constrained local Studio CA",
                    out.getvalue(),
                )

                out2 = io.StringIO()
                with (
                    patch.object(
                        web_ssl,
                        "remove_local_ca",
                        return_value=web_ssl.LocalCARemoveResult(
                            removed_ca=True,
                            untrusted_stores=(Path("/home/user/.pki/nssdb"),),
                            certutil_available=True,
                        ),
                    ) as mock_remove,
                    contextlib.redirect_stdout(out2),
                ):
                    rc2 = box.main(["web", "--ssl-remove-ca"])
                self.assertEqual(rc2, 0)
                mock_remove.assert_called_once()
                self.assertIn("Removed private local Studio CA", out2.getvalue())

        # Refused inside container
        with patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}):
            with self.assertRaisesRegex(box.BoxError, "host terminal"):
                box.main(["web", "--ssl-install-ca"])

    def test_js_bootstrap_same_tab_tls_bounce_and_scrub(self):
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("node is not available")
        boot_path = (
            Path(__file__).resolve().parents[1]
            / "src"
            / "oc_box"
            / "web_manager_bootstrap.mjs"
        )
        script = f"""
import assert from "node:assert/strict";
import {{ pathToFileURL }} from "node:url";

const hex = "e".repeat(32);
const mgrOrigin = `https://manager.${{hex}}.localhost:41234`;
const natOrigin = `https://native.${{hex}}.localhost:41235`;
const invite = "A".repeat(42) + "A";
const store = new Map();
const sessionStorageMock = {{
  getItem: k => store.has(k) ? store.get(k) : null,
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: k => store.delete(k),
}};

function setupEnv(hashValue, tlsBounce) {{
  let replaced = null;
  let historyUrl = null;
  let fetched = [];
  const makeEl = (extra = {{}}) => ({{
    hidden: true,
    isConnected: true,
    dataset: {{}},
    textContent: "",
    hasChildNodes: () => false,
    ...extra,
  }});
  const elements = {{
    "studio-launch": makeEl({{ hidden: false, dataset: tlsBounce ? {{ tlsBounce: "true" }} : {{}} }}),
    "studio-status": makeEl(),
    "studio-frame": makeEl({{ hidden: false, dataset: {{ nativeOrigin: natOrigin }} }}),
    "studio-approval-check": makeEl(),
    "studio-approved-panels": makeEl(),
    "studio-settings": null,
    "studio-workspace-actions": null,
    "studio-terminal": null,
    "studio-chat-choice": null,
  }};
  globalThis.document = {{
    getElementById: id => elements[id] ?? null,
    createElement: () => makeEl(),
  }};
  globalThis.isSecureContext = true;
  globalThis.sessionStorage = sessionStorageMock;
  globalThis.location = {{
    origin: mgrOrigin,
    pathname: "/studio",
    search: "",
    hash: hashValue,
    href: `${{mgrOrigin}}/studio${{hashValue}}`,
    replace: url => {{ replaced = url; }},
  }};
  globalThis.history = {{
    replaceState: (_s, _t, url) => {{
      historyUrl = url;
      globalThis.location.href = url;
      globalThis.location.hash = "";
    }},
  }};
  globalThis.window = globalThis;
  globalThis.window.top = globalThis;
  globalThis.window.addEventListener = () => {{}};
  globalThis.window.removeEventListener = () => {{}};
  globalThis.fetch = async (url, init) => {{
    fetched.push({{ url, body: init?.body }});
    throw new Error("stop-after-enroll-post");
  }};
  return {{ getReplaced: () => replaced, getHistoryUrl: () => historyUrl, getFetched: () => fetched }};
}}

const baseHref = pathToFileURL({str(boot_path)!r}).href;

// 1. First arrival with #invite + data-tls-bounce=true saves to sessionStorage and bounces same tab
const r1 = setupEnv("#" + invite, true);
await import(baseHref + "?step=1");
await new Promise(r => setTimeout(r, 30));
assert.equal(r1.getHistoryUrl(), `${{mgrOrigin}}/studio`);
assert.equal(r1.getReplaced(), `${{natOrigin}}/oc-box/studio/tls-bounce`);
assert.equal(r1.getFetched().length, 0, "must not spend invitation before bounce");
assert.equal(store.get("oc-box-studio-tls-invite"), invite);
assert.equal(store.get("oc-box-studio-tls-bounced"), mgrOrigin);

// 2. Return arrival after 303 (no #hash) pops & scrubs sessionStorage immediately and posts invite!
const r2 = setupEnv("", true);
await import(baseHref + "?step=2");
await new Promise(r => setTimeout(r, 40));
assert.equal(r2.getReplaced(), null, "must not bounce a second time");
assert.equal(store.has("oc-box-studio-tls-invite"), false, "invite must be scrubbed from sessionStorage");
assert.equal(store.has("oc-box-studio-tls-bounced"), false, "bounce flag must be scrubbed");
assert.equal(r2.getFetched().length, 1);
assert.equal(r2.getFetched()[0].url, `${{mgrOrigin}}/studio`);
assert.ok(String(r2.getFetched()[0].body).startsWith(`invite=${{invite}}&key=`));

// 3. Reloading afterwards with empty hash does NOT loop!
const r3 = setupEnv("", true);
await import(baseHref + "?step=3");
await new Promise(r => setTimeout(r, 30));
assert.equal(r3.getReplaced(), null);
assert.equal(r3.getFetched().length, 0);
"""
        res = subprocess.run(
            [node, "--input-type=module", "-e", script],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_flat_github_install_runs_ssl_ca_commands_and_checks_project_overlap(self):
        import ast
        import shutil
        import subprocess
        from oc_box import installation

        src_dir = Path(__file__).resolve().parents[1] / "src" / "oc_box"
        runtime = set(installation.RUNTIME_FILES)

        # 1. AST audit: every relative module imported by web_ssl / web_ssh / web_studio_attach
        # must be present in installation.RUNTIME_FILES (flat GitHub release layout).
        for mod in ("web_ssl.py", "web_ssh.py", "web_studio_attach.py"):
            tree = ast.parse((src_dir / mod).read_text("utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level == 1:
                    names = (
                        [node.module]
                        if node.module
                        else [alias.name for alias in node.names]
                    )
                    for name in names:
                        if name:
                            self.assertIn(
                                f"{name}.py",
                                runtime,
                                f"{mod} imports unshipped module {name}.py",
                            )

        # 2. Direct unit tests for web_ssl.ensure_not_registered_project
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tls_dir = root / "web-tls"
            tls_dir.mkdir()
            other_proj = root / "other-project"
            other_proj.mkdir()

            safe_box = SimpleNamespace(
                workspace_paths=lambda: [root / "ws1.json"],
                read_json=lambda _p: {"project": str(other_proj)},
                inspect_owned=lambda _r: None,
            )
            web_ssl.ensure_not_registered_project(safe_box, tls_dir)

            overlap_box = SimpleNamespace(
                workspace_paths=lambda: [root / "ws1.json"],
                read_json=lambda _p: {"project": str(root)},
                inspect_owned=lambda _r: None,
            )
            with self.assertRaisesRegex(
                web_ssl.WebSSLError, "overlaps the private web TLS"
            ):
                web_ssl.ensure_not_registered_project(overlap_box, tls_dir)

            bind_box = SimpleNamespace(
                workspace_paths=lambda: [root / "ws1.json"],
                read_json=lambda _p: {
                    "project": str(other_proj),
                    "podman_args": ["-v", f"{tls_dir}:/mnt"],
                },
                inspect_owned=lambda _r: {
                    "Mounts": [{"Type": "bind", "Source": str(tls_dir)}]
                },
            )
            with self.assertRaisesRegex(web_ssl.WebSSLError, "bind overlaps"):
                web_ssl.ensure_not_registered_project(bind_box, tls_dir)

        # 3. Real isolated flat-install subprocess check (ONLY RUNTIME_FILES copied; no src/)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            flat_dir = root / "release"
            flat_dir.mkdir()
            fake_home = root / "home"
            fake_home.mkdir(mode=0o700)
            for name in installation.RUNTIME_FILES:
                shutil.copy2(src_dir / name, flat_dir / name)
            self.assertFalse((flat_dir / "web_tls_cli.py").exists())

            clean_env = {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": str(fake_home),
                "XDG_DATA_HOME": str(fake_home / ".local" / "share"),
                "XDG_CONFIG_HOME": str(fake_home / ".config"),
                "LANG": "C.UTF-8",
            }
            for flag in ("--ssl-install-ca", "--ssl-remove-ca"):
                with self.subTest(flat_flag=flag):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-E",
                            "-B",
                            str(flat_dir / "oc_box.py"),
                            "web",
                            flag,
                        ],
                        cwd=str(fake_home),
                        env=clean_env,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertNotIn("ModuleNotFoundError", proc.stderr)
                    self.assertNotIn("web_tls_cli", proc.stderr)
                    self.assertNotIn("Traceback", proc.stderr)
                    if flag == "--ssl-remove-ca" and os.getuid() != 0:
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        self.assertIn(
                            "No persistent local Studio CA was installed.", proc.stdout
                        )

    def test_distro_aware_missing_tool_install_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            os_rel = Path(tmp) / "os-release"
            cases = [
                ("ID=fedora\n", ["openssl"], "sudo dnf install openssl"),
                ("ID=fedora\n", ["certutil"], "sudo dnf install nss-tools"),
                (
                    "ID=fedora\n",
                    ["openssl", "certutil"],
                    "sudo dnf install openssl nss-tools",
                ),
                (
                    "ID=ubuntu\n",
                    ["openssl", "certutil"],
                    "sudo apt update && sudo apt install openssl libnss3-tools",
                ),
                (
                    "ID=debian\n",
                    ["certutil"],
                    "sudo apt update && sudo apt install libnss3-tools",
                ),
                (
                    "ID=opensuse-tumbleweed\n",
                    ["openssl", "certutil"],
                    "sudo zypper refresh && sudo zypper install openssl mozilla-nss-tools",
                ),
                (
                    "ID=opensuse-leap\n",
                    ["certutil"],
                    "sudo zypper refresh && sudo zypper install mozilla-nss-tools",
                ),
                (
                    "ID=arch\n",
                    ["openssl", "certutil"],
                    "sudo pacman -S --needed openssl nss",
                ),
                (
                    "ID=alpine\n",
                    ["openssl", "certutil"],
                    "sudo apk add openssl nss-tools",
                ),
                (
                    "ID=void\n",
                    ["openssl", "certutil"],
                    "sudo xbps-install -S openssl nss",
                ),
                # Derivative distros via ID_LIKE
                (
                    'ID=linuxmint\nID_LIKE="ubuntu debian"\n',
                    ["certutil"],
                    "sudo apt update && sudo apt install libnss3-tools",
                ),
                (
                    'ID=rocky\nID_LIKE="rhel centos fedora"\n',
                    ["certutil"],
                    "sudo dnf install nss-tools",
                ),
                (
                    "ID=endeavouros\nID_LIKE=arch\n",
                    ["certutil"],
                    "sudo pacman -S --needed nss",
                ),
            ]
            for content, tools, expected_cmd in cases:
                with self.subTest(content=content.strip(), tools=tools):
                    os_rel.write_text(content, encoding="utf-8")
                    self.assertEqual(
                        web_ssl.install_command_for_tools(tools, os_release=os_rel),
                        expected_cmd,
                    )
                    self.assertIn(
                        expected_cmd,
                        web_ssl.missing_tools_hint(tools, os_release=os_rel),
                    )

            # Malicious or unknown /etc/os-release never becomes shell syntax
            os_rel.write_text(
                'ID="$(touch /tmp/pwn)"\nID_LIKE="unknown"\n', encoding="utf-8"
            )
            self.assertIsNone(
                web_ssl.install_command_for_tools(
                    ["openssl", "certutil"], os_release=os_rel
                )
            )
            fallback = web_ssl.missing_tools_hint(
                ["openssl", "certutil"], os_release=os_rel
            )
            self.assertNotIn("pwn", fallback)
            self.assertIn("openssl", fallback)
            self.assertIn("certutil", fallback)

            # require_openssl with also_check_certutil includes both packages when both missing
            os_rel.write_text("ID=fedora\n", encoding="utf-8")
            with (
                patch.object(web_ssl.shutil, "which", return_value=None),
                self.assertRaisesRegex(
                    web_ssl.WebSSLError, r"sudo dnf install openssl nss-tools"
                ),
            ):
                web_ssl.require_openssl(also_check_certutil=True, os_release=os_rel)

    def test_ephemeral_session_ca_burn_after_signing_concurrency_and_crash_sweep(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            root = Path(tmp)
            leases_dir = root / "session-ca-leases"
            tmp_work = root / "eph-tmp"
            tmp_work.mkdir(mode=0o700)

            brave_nss = root / "brave-nssdb"
            firefox_nss = root / "firefox-profile"
            evil_nss = root / "evil-nssdb"
            for d in (brave_nss, firefox_nss, evil_nss):
                d.mkdir(mode=0o700)
                (d / "cert9.db").write_bytes(b"SQLite format 3\0" + b"\0" * 128)
                (d / "key4.db").write_bytes(b"SQLite format 3\0" + b"\0" * 128)
                (d / "cert9.db").chmod(0o600)
                (d / "key4.db").chmod(0o600)
            (brave_nss / "pkcs11.txt").write_text(
                "library=\n"
                "name=NSS Internal PKCS #11 Module\n"
                f"parameters=configdir='sql:{brave_nss}' certPrefix='' keyPrefix=''\n"
                "NSS=Flags=internal,critical\n"
            )
            (firefox_nss / "pkcs11.txt").write_text(
                "library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,critical\n"
            )
            (evil_nss / "pkcs11.txt").write_text("library=/tmp/evil.so\nname=Evil\n")
            for d in (brave_nss, firefox_nss, evil_nss):
                (d / "pkcs11.txt").chmod(0o600)

            log_file = root / "certutil.jsonl"
            pem_dir = root / "captured-pems"
            pem_dir.mkdir(mode=0o700)
            fake_certutil = root / "certutil"
            fake_certutil.write_text(
                f"#!{sys.executable}\n"
                "import json, pathlib, sys\n"
                f"log = pathlib.Path({str(log_file)!r})\n"
                f"pem_dir = pathlib.Path({str(pem_dir)!r})\n"
                f"tmp_work = pathlib.Path({str(tmp_work)!r})\n"
                "argv = sys.argv[1:]\n"
                "op = '-A' if '-A' in argv else ('-D' if '-D' in argv else '?')\n"
                "nick = argv[argv.index('-n') + 1] if '-n' in argv else ''\n"
                "stdin_data = sys.stdin.read() if op == '-A' else ''\n"
                "if op == '-A':\n"
                "    (pem_dir / (nick.replace(' ', '_') + '.pem')).write_text(stdin_data)\n"
                "rec = {\n"
                "    'op': op,\n"
                "    'nick': nick,\n"
                "    'has_cert': 'BEGIN CERTIFICATE' in stdin_data,\n"
                "    'has_key': 'PRIVATE KEY' in stdin_data,\n"
                "    'tmp_empty': list(tmp_work.iterdir()) == [],\n"
                "}\n"
                "with log.open('a') as fh:\n"
                "    fh.write(json.dumps(rec) + '\\n')\n"
                "raise SystemExit(0)\n"
            )
            fake_certutil.chmod(0o755)

            # Pre-seed an orphaned lease file simulating a prior SIGKILL'd session
            leases_dir.mkdir(mode=0o700)
            stale_hex = "deadbeefcafebabe"
            stale_nick = f"oc-box Studio Session CA {stale_hex}"
            stale_lock = leases_dir / f"oc-box-session-ca-{stale_hex}.lock"
            stale_lock.write_text(stale_nick + "\n", encoding="ascii")
            stale_lock.chmod(0o600)

            lbl_a = "1" * 32
            mgr_a, nat_a = f"manager.{lbl_a}.localhost", f"native.{lbl_a}.localhost"
            lbl_b = "2" * 32
            mgr_b, nat_b = f"manager.{lbl_b}.localhost", f"native.{lbl_b}.localhost"

            os_rel = root / "os-release"
            os_rel.write_text("ID=fedora\n", encoding="utf-8")

            with (
                patch.object(web_ssl, "_is_normal_host_user", return_value=True),
                patch.dict(
                    os.environ,
                    {"TMPDIR": str(tmp_work), "XDG_RUNTIME_DIR": str(tmp_work)},
                ),
            ):
                # 1. Missing certutil emits explicit warning with distro install command (never silent!)
                with patch.object(web_ssl, "_find_certutil", return_value=None):
                    with web_ssl.open_studio_tls(
                        mgr_a,
                        nat_a,
                        mode="ephemeral-ca",
                        leases_dir=leases_dir,
                        nss_roots=[brave_nss, firefox_nss],
                        os_release=os_rel,
                    ) as fb:
                        self.assertFalse(fb.ca_signed)
                        self.assertEqual(fb.mode, "self-signed")
                        self.assertIsNotNone(fb.warning)
                        self.assertIn("sudo dnf install nss-tools", fb.warning)

                # 2. Missing NSS DBs emits explicit warning (never silent!)
                with web_ssl.open_studio_tls(
                    mgr_a,
                    nat_a,
                    mode="ephemeral-ca",
                    leases_dir=leases_dir,
                    nss_roots=[root / "nonexistent-nss"],
                    certutil_bin=str(fake_certutil),
                    os_release=os_rel,
                ) as fb2:
                    self.assertFalse(fb2.ca_signed)
                    self.assertEqual(fb2.mode, "self-signed")
                    self.assertIn(
                        "No initialized Brave/Chromium/Firefox NSS", fb2.warning
                    )

                # 3. Burn-after-signing ephemeral CA + stale sweep + 2 concurrent sessions!
                cm_a = web_ssl.open_studio_tls(
                    mgr_a,
                    nat_a,
                    mode="ephemeral-ca",
                    leases_dir=leases_dir,
                    nss_roots=[brave_nss, firefox_nss, evil_nss],
                    certutil_bin=str(fake_certutil),
                    os_release=os_rel,
                )
                bundle_a = cm_a.__enter__()
                try:
                    self.assertTrue(bundle_a.ca_signed)
                    self.assertEqual(bundle_a.mode, "ephemeral-ca")
                    self.assertEqual(bundle_a.trusted_store_count, 2)
                    self.assertIsNone(bundle_a.warning)
                    # Stale crashed lease MUST have been swept on startup!
                    self.assertFalse(stale_lock.exists())

                    records = [
                        json.loads(l)
                        for l in log_file.read_text().splitlines()
                        if l.strip()
                    ]
                    stale_dels = [
                        r
                        for r in records
                        if r["op"] == "-D" and r["nick"] == stale_nick
                    ]
                    adds_a = [r for r in records if r["op"] == "-A"]
                    self.assertEqual(len(stale_dels), 2)
                    self.assertEqual(len(adds_a), 2)
                    nick_a = adds_a[0]["nick"]
                    for rec in adds_a:
                        self.assertTrue(rec["has_cert"])
                        self.assertFalse(
                            rec["has_key"],
                            "CA private key must never be sent to certutil",
                        )
                        self.assertTrue(
                            rec["tmp_empty"],
                            "CA private key temp dir must be destroyed BEFORE certutil -A!",
                        )

                    # Verify leaf cert in bundle_a validates strictly against public CA PEM with Name Constraints!
                    ca_a_pem = pem_dir / (nick_a.replace(" ", "_") + ".pem")
                    strict_cli = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    strict_cli.minimum_version = ssl.TLSVersion.TLSv1_2
                    strict_cli.verify_mode = ssl.CERT_REQUIRED
                    strict_cli.check_hostname = True
                    strict_cli.load_verify_locations(cafile=str(ca_a_pem))
                    strict_cli.set_alpn_protocols(["http/1.1"])
                    for srv_ctx, host in (
                        (bundle_a.manager_ctx, mgr_a),
                        (bundle_a.native_ctx, nat_a),
                    ):
                        c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
                        s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
                        cli = strict_cli.wrap_bio(c_in, c_out, server_hostname=host)
                        srv = srv_ctx.wrap_bio(s_in, s_out, server_side=True)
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
                        self.assertEqual(srv.selected_alpn_protocol(), "http/1.1")
                    with self.assertRaises(ssl.SSLError):
                        _memory_handshake(bundle_a.manager_ctx, nat_a)

                    # Concurrent Session B starts while Session A is active!
                    with web_ssl.open_studio_tls(
                        mgr_b,
                        nat_b,
                        mode="ephemeral-ca",
                        leases_dir=leases_dir,
                        nss_roots=[brave_nss, firefox_nss, evil_nss],
                        certutil_bin=str(fake_certutil),
                        os_release=os_rel,
                    ) as bundle_b:
                        self.assertTrue(bundle_b.ca_signed)
                        self.assertEqual(bundle_b.trusted_store_count, 2)
                        records_ab = [
                            json.loads(l)
                            for l in log_file.read_text().splitlines()
                            if l.strip()
                        ]
                        # Session B MUST NOT delete Session A's active CA!
                        self.assertEqual(
                            [
                                r
                                for r in records_ab
                                if r["op"] == "-D" and r["nick"] == nick_a
                            ],
                            [],
                        )
                        nicks_added = {r["nick"] for r in records_ab if r["op"] == "-A"}
                        self.assertEqual(len(nicks_added), 2)
                        nick_b = (nicks_added - {nick_a}).pop()

                    # After Session B exits, ONLY Session B is removed; Session A's lease & CA remain active!
                    records_after_b = [
                        json.loads(l)
                        for l in log_file.read_text().splitlines()
                        if l.strip()
                    ]
                    self.assertEqual(
                        len(
                            [
                                r
                                for r in records_after_b
                                if r["op"] == "-D" and r["nick"] == nick_b
                            ]
                        ),
                        2,
                    )
                    self.assertEqual(
                        [
                            r
                            for r in records_after_b
                            if r["op"] == "-D" and r["nick"] == nick_a
                        ],
                        [],
                    )
                finally:
                    cm_a.__exit__(None, None, None)

                # After Session A exits, Session A is cleanly removed and zero lease files remain!
                records_final = [
                    json.loads(l)
                    for l in log_file.read_text().splitlines()
                    if l.strip()
                ]
                self.assertEqual(
                    len(
                        [
                            r
                            for r in records_final
                            if r["op"] == "-D" and r["nick"] == nick_a
                        ]
                    ),
                    2,
                )
                remaining_leases = [
                    p.name
                    for p in leases_dir.iterdir()
                    if p.name.startswith("oc-box-session-ca-")
                ]
                self.assertEqual(remaining_leases, [])


if __name__ == "__main__":
    unittest.main()
