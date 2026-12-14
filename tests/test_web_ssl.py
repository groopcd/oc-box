"""Tests for automatic transient self-signed HTTPS ('oc-box web --ssl' + '--ssh')."""

import contextlib
import io
import json
import os
from pathlib import Path
import socket
import ssl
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

        for label, ssh_mode in (("local-ssl", False), ("manual-ssh-ssl", True)):
            with self.subTest(label=label):
                written = []
                bind_calls.clear()
                with (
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
                        side_effect=AssertionError("no_open should prevent browser"),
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
                    )
                self.assertEqual((code, handoff), (0, None))
                self.assertEqual(len(bind_calls), 1)
                self.assertEqual(bind_calls[0].get("reserve_ttl"), 300)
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
                self.assertIn("self-signed", text)
                if ssh_mode:
                    self.assertIn("--ssh-host <remote-host> --workspace", text)
                    self.assertIn("--ssl", text)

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


if __name__ == "__main__":
    unittest.main()
