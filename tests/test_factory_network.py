"""Open network access: the proxy and resolver outside the sandbox.

Offline: names come from an injected resolver, and loopback stand-ins play the
public server (127.0.0.2) and the private one (127.0.0.1).
"""

import contextlib
import io
import ipaddress
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

from oc_box import factory_agent, factory_engine, factory_orch_host, factory_sandbox
from oc_box import factory_relay as relay
from test_factory_agent import AgentFixture
from test_factory_sandbox import HOME, namespaces_available


PUBLIC, PRIVATE = "127.0.0.2", "127.0.0.1"


class Server:
    """A TCP stand-in that records what each connection sent."""

    def __init__(self, test, host, handle=None, port=0):
        self.listener = socket.create_server((host, port))
        test.addCleanup(self.listener.close)
        self.port = self.listener.getsockname()[1]
        self.received = []
        self._handle = handle or self.echo
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            record = bytearray()
            self.received.append(record)
            threading.Thread(
                target=self._serve, args=(client, record), daemon=True
            ).start()

    def _serve(self, client, record):
        # A proxy that is done with a reply may leave some of it unread.
        with client, contextlib.suppress(ConnectionError):
            client.settimeout(20)
            self._handle(client, record)

    def echo(self, client, record):
        while data := client.recv(65536):
            record += data
            client.sendall(b"echo:" + data)


def collect(client, record, settle=0.3):
    """Read a whole request, and anything that wrongly follows it."""
    client.settimeout(10)
    while b"\r\n\r\n" not in record:
        record += client.recv(65536) or b"\r\n\r\n"
    client.settimeout(settle)
    try:
        while data := client.recv(65536):
            record += data
    except TimeoutError:
        pass


def replies(*parts):
    """A server that sends these and keeps the connection open."""

    def handle(client, record):
        collect(client, record)
        for part in parts:
            client.sendall(part)
        client.settimeout(10)
        client.recv(1)

    return handle


def drain(client):
    received = b""
    while data := client.recv(65536):
        received += data
    return received


class ProxyCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, "open.sock")
        self.names = {
            "public.example": [PUBLIC],
            "private.example": [PRIVATE],
            "mixed.example": [PRIVATE, PUBLIC],
        }
        self.looked_up = []

    def resolve(self, host, port):
        self.looked_up.append(host)
        answer = self.names.get(host)
        if answer is None:
            raise socket.gaierror(socket.EAI_NONAME, "unknown")
        if answer and isinstance(answer[0], list):  # changes between lookups
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        return [(socket.AF_INET, (address, port)) for address in answer]

    def proxy(self, **options):
        options.setdefault("resolve", self.resolve)
        options.setdefault("public", lambda address: address == PUBLIC)
        proxy = relay.OpenProxy(self.path, **options)
        self.addCleanup(proxy.close)
        return proxy

    def connect(self, data=b""):
        client = socket.socket(socket.AF_UNIX)
        client.settimeout(10)
        client.connect(self.path)
        self.addCleanup(client.close)
        if data:
            # A proxy at its limit answers and closes without reading; its
            # reply is still there to read.
            with contextlib.suppress(BrokenPipeError):
                client.sendall(data)
        return client

    def tunnel(self, target, early=b""):
        head = f"CONNECT {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode()
        client = self.connect(head + early)
        reply = b""
        while b"\r\n\r\n" not in reply:
            if not (data := client.recv(1)):
                break
            reply += data
        return client, reply.split(b" ")[1].decode() if reply else ""

    def ask(self, request):
        client = self.connect(request)
        return drain(client)


class OpenTunnelTests(ProxyCase):
    def test_any_port_of_a_public_host_opens_without_tls(self):
        server = Server(self, PUBLIC)
        self.proxy()
        client, status = self.tunnel(f"public.example:{server.port}", b"early ")
        self.assertEqual(status, "200")
        self.assertEqual(client.recv(100), b"echo:early ")
        client.sendall(b"later")
        self.assertEqual(client.recv(100), b"echo:later")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(100), b"")

    def test_private_and_local_destinations_are_never_dialled(self):
        # The real policy and resolver: these need no name server.
        server = Server(self, PRIVATE)
        proxy = self.proxy(resolve=relay.resolve_addresses, public=relay.public_address)
        for host in (
            "127.0.0.1",
            "localhost",
            "127.1",
            "2130706433",
            "0.0.0.0",
            "[::]",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "[64:ff9b::7f00:1]",
            "[fe80::1]",
            "[fd00::1]",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "224.0.0.1",
        ):
            with self.subTest(host=host):
                _, status = self.tunnel(f"{host}:{server.port}")
                self.assertIn(status, ("403", "502"))
                request = f"GET http://{host}:{server.port}/ HTTP/1.1\r\n\r\n"
                self.assertRegex(self.ask(request.encode()), rb"^HTTP/1.1 (403|502) ")
        self.assertEqual(server.received, [])
        self.assertNotIn("allowed", proxy.stats)

    def test_an_enabled_service_opens_exactly_that_host_and_port(self):
        first, second = Server(self, PRIVATE), Server(self, PRIVATE)
        services = relay.Services([("Private.Example.", first.port)])
        self.proxy(services=services)
        for target, wanted in (
            (f"private.example:{first.port}", "200"),
            (f"PRIVATE.EXAMPLE.:{first.port}", "200"),
            (f"private.example:{second.port}", "403"),
            (f"{PRIVATE}:{first.port}", "403"),  # the same place by another name
        ):
            with self.subTest(target=target):
                self.assertEqual(self.tunnel(target)[1], wanted)
        services.enable("private.example", second.port)  # while it runs
        client, status = self.tunnel(f"private.example:{second.port}", b"now")
        self.assertEqual((status, client.recv(100)), ("200", b"echo:now"))

    def test_only_judged_addresses_of_a_name_are_dialled(self):
        public = Server(self, PUBLIC)
        private = Server(self, PRIVATE, port=public.port)
        self.proxy()
        client, status = self.tunnel(f"mixed.example:{public.port}", b"x")
        self.assertEqual((status, client.recv(100)), ("200", b"echo:x"))
        self.assertEqual(private.received, [])

    def test_a_name_that_rebinds_to_a_private_address_is_refused(self):
        public = Server(self, PUBLIC)
        private = Server(self, PRIVATE, port=public.port)
        self.names["rebind.example"] = [[PUBLIC], [PRIVATE]]
        self.proxy()
        target = f"rebind.example:{public.port}"
        self.assertEqual(self.tunnel(target)[1], "200")
        self.assertEqual(self.tunnel(target)[1], "403")
        self.assertEqual(private.received, [])
        self.assertEqual(self.looked_up, ["rebind.example"] * 2)  # once each

    def test_the_address_connected_to_is_judged_again(self):
        server = Server(self, PUBLIC)
        judged = iter([True, False])
        self.proxy(public=lambda address: next(judged))
        _, status = self.tunnel(f"public.example:{server.port}", b"secret")
        self.assertEqual(status, "403")
        time.sleep(0.2)
        self.assertEqual([bytes(record) for record in server.received], [b""])

    def test_a_private_name_and_a_missing_one_get_the_same_answer(self):
        server = Server(self, PRIVATE)
        self.proxy()
        for request in (
            "CONNECT {}:{} HTTP/1.1\r\n\r\n",
            "GET http://{}:{}/ HTTP/1.1\r\n\r\n",
        ):
            answers = [
                self.ask(request.format(name, server.port).encode())
                for name in ("private.example", "unknown.example")
            ]
            self.assertTrue(answers[0].startswith(b"HTTP/1.1 403 "), answers[0])
            self.assertEqual(answers[0], answers[1])
        self.assertEqual(server.received, [])

    def test_closing_cuts_open_tunnels(self):
        server = Server(self, PUBLIC)
        proxy = self.proxy()
        client, _ = self.tunnel(f"public.example:{server.port}")
        proxy.close()
        self.assertEqual(client.recv(100), b"")

    def test_a_silent_tunnel_is_closed(self):
        server = Server(self, PUBLIC)
        self.proxy(idle=0.3)
        client, _ = self.tunnel(f"public.example:{server.port}")
        started = time.monotonic()
        self.assertEqual(client.recv(100), b"")
        self.assertLess(time.monotonic() - started, 8)

    def test_connections_at_once_are_bounded(self):
        server = Server(self, PUBLIC)
        with unittest.mock.patch.object(relay, "OPEN_CONNECTIONS", 1):
            proxy = self.proxy()
        self.tunnel(f"public.example:{server.port}")
        self.assertEqual(self.tunnel(f"public.example:{server.port}")[1], "503")
        self.assertEqual(proxy.stats["busy"], 1)

    def test_only_outcomes_are_kept(self):
        server = Server(self, PUBLIC)
        proxy = self.proxy()
        self.tunnel(f"public.example:{server.port}")
        self.tunnel(f"private.example:{server.port}")
        with socket.create_server((PUBLIC, 0)) as closed:
            port = closed.getsockname()[1]
        self.tunnel(f"public.example:{port}")
        self.ask(b"nonsense\r\n\r\n")
        self.assertEqual(
            proxy.stats, {"allowed": 1, "denied": 1, "unreachable": 1, "invalid": 1}
        )


class PlainHttpTests(ProxyCase):
    OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"

    def url(self, server, path="/"):
        return f"http://public.example:{server.port}{path}"

    def test_one_request_is_rewritten_and_nothing_follows_it(self):
        server = Server(self, PUBLIC, replies(self.OK))
        self.proxy()
        reply = self.ask(
            f"GET {self.url(server, '/a%20b?q=1#part')} HTTP/1.1\r\n"
            "Host: elsewhere.example\r\nProxy-Authorization: Basic eDp5\r\n"
            "Connection: keep-alive, X-Drop\r\nX-Drop: 1\r\nX-Keep: 2\r\n"
            "Upgrade: h2c\r\n\r\n"
            "GET http://private.example/ HTTP/1.1\r\nCookie: other\r\n\r\n".encode()
        )
        self.assertEqual(
            bytes(server.received[0]),
            f"GET /a%20b?q=1 HTTP/1.1\r\nHost: public.example:{server.port}\r\n"
            "X-Keep: 2\r\nConnection: close\r\n\r\n".encode(),
        )
        head, _, body = reply.partition(b"\r\n\r\n")
        self.assertEqual(
            head.split(b"\r\n"),
            [b"HTTP/1.1 200 OK", b"Content-Length: 2", b"Connection: close"],
        )
        self.assertEqual(body, b"ok")
        self.assertEqual(self.looked_up, ["public.example"])

    def test_a_request_body_is_passed_on_exactly(self):
        for framing, body, sent in (
            ("Content-Length: 5", b"hello", b"hello"),
            (
                "Transfer-Encoding: chunked",
                b"3;x=y\r\nabc\r\n0\r\nT: 1\r\n\r\n",
                b"3;x=y\r\nabc\r\n0\r\nT: 1\r\n\r\n",
            ),
        ):
            with self.subTest(framing):
                server = Server(self, PUBLIC, replies(self.OK))
                if not hasattr(self, "listening"):
                    self.listening = self.proxy()
                reply = self.ask(
                    f"POST {self.url(server)} HTTP/1.1\r\n{framing}\r\n\r\n".encode()
                    + body
                    + b"GET http://private.example/ HTTP/1.1\r\n\r\n"
                )
                self.assertTrue(reply.endswith(b"ok"), reply)
                self.assertEqual(
                    bytes(server.received[0]).partition(b"\r\n\r\n")[2], sent
                )

    def test_a_reply_ends_where_its_framing_says(self):
        self.proxy()
        for label, method, parts, wanted in (
            (
                "chunked",
                "GET",
                [
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                    b"2\r\nok\r\n0\r\n\r\n",
                    b"trailing",
                ],
                b"2\r\nok\r\n0\r\n\r\n",
            ),
            ("head", "HEAD", [self.OK[:-2]], b""),
            ("no content", "GET", [b"HTTP/1.1 204 No Content\r\n\r\n", b"x"], b""),
            (
                "interim",
                "GET",
                [b"HTTP/1.1 100 Continue\r\n\r\n", self.OK],
                b"ok",
            ),
        ):
            with self.subTest(label):
                server = Server(self, PUBLIC, replies(*parts))
                reply = self.ask(
                    f"{method} {self.url(server)} HTTP/1.1\r\n\r\n".encode()
                )
                self.assertIn(b"Connection: close\r\n\r\n", reply)
                self.assertEqual(
                    reply.rpartition(b"Connection: close\r\n\r\n")[2], wanted
                )

    def test_a_server_that_does_not_speak_http_gets_a_gateway_error(self):
        server = Server(self, PUBLIC, replies(b"SSH-2.0-x\r\n\r\n"))
        self.proxy()
        reply = self.ask(f"GET {self.url(server)} HTTP/1.1\r\n\r\n".encode())
        self.assertTrue(reply.startswith(b"HTTP/1.1 502 "), reply)

    def test_unclear_requests_are_refused_before_anything_is_looked_up(self):
        proxy = self.proxy()
        post = b"POST http://public.example/ HTTP/1.1\r\n"
        for request in (
            b"GET https://public.example/",
            b"GET ftp://public.example/",
            b"GET /path",
            b"GET http://user:pw@public.example/",
            b"GET http://public.example:0/",
            b"GET http://public.example:65536/",
            b"CONNECT public.example",
            b"CONNECT public.example:443a",
            b"CONNECT user@public.example:443",
            b"CONNECT [public.example]:443",
            b"CONNECT ::1:443",
            b"CONNECT bad%20name:443",
        ):
            with self.subTest(request=request):
                reply = self.ask(request + b" HTTP/1.1\r\n\r\n")
                self.assertTrue(reply.startswith(b"HTTP/1.1 400 "), reply)
        for label, request in (
            (
                "length and chunked",
                post + b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n",
            ),
            ("two lengths", post + b"Content-Length: 1\r\nContent-Length: 1\r\n"),
            ("odd length", post + b"Content-Length: +1\r\n"),
            ("odd coding", post + b"Transfer-Encoding: gzip, chunked\r\n"),
            ("folded header", post + b"X: a\r\n b\r\n"),
            ("bare newline", post + b"X: a\nContent-Length: 3\r\n"),
            ("name with space", post + b"Content-Length : 3\r\n"),
            ("old version", b"GET http://public.example/ HTTP/2\r\n"),
            ("huge head", post + b"X: " + b"a" * 40000 + b"\r\n"),
            ("too many headers", post + b"X: a\r\n" * 101),
        ):
            with self.subTest(label):
                reply = self.ask(request + b"\r\n")
                self.assertTrue(reply.startswith(b"HTTP/1.1 400 "), reply[:80])
        self.assertEqual(self.looked_up, [])
        self.assertEqual(set(proxy.stats), {"invalid"})


def routes4(*rows):
    """A /proc/net/route table of (destination, gateway, mask)."""

    def word(address):
        return f"{int.from_bytes(socket.inet_aton(address), sys.byteorder):08X}"

    return "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n" + "".join(
        f"eth0\t{word(to)}\t{word(via)}\t0001\t0\t0\t0\t{word(mask)}\t0\t0\t0\n"
        for to, via, mask in rows
    )


def routes6(*rows):
    """A /proc/net/ipv6_route table of (destination, length, gateway)."""

    def word(address):
        return socket.inet_pton(socket.AF_INET6, address).hex()

    return "".join(
        f"{word(to)} {length:02x} {word('::')} 00 {word(via)} 00000100 00000001 "
        "00000000 00000001     eth0\n"
        for to, length, via in rows
    )


class RouteCase(unittest.TestCase):
    def routes(self, four=(), six=()):
        """Judge against these routes instead of this machine's."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        paths = {4: f"{directory.name}/route", 6: f"{directory.name}/ipv6_route"}
        Path(paths[4]).write_text(routes4(*four))
        Path(paths[6]).write_text(routes6(*six))
        patcher = unittest.mock.patch.object(relay, "_ROUTES", paths)
        patcher.start()
        self.addCleanup(patcher.stop)
        return paths


class PublicAddressTests(RouteCase):
    def setUp(self):
        self.routes()

    def test_only_addresses_on_the_public_internet_qualify(self):
        for address in (
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
            "64:ff9b::101:101",
        ):
            with self.subTest(address=address):
                self.assertTrue(relay.public_address(address))
        for address in (
            "",
            "example.com",
            "0.0.0.0",
            "10.1.2.3",
            "100.100.100.200",
            "127.0.0.2",
            "169.254.1.2",
            "172.16.0.1",
            "192.0.0.192",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "168.63.129.16",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::10.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:0:10.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "2001::1",
            "2001:2::1",
            "2001:20::1",
            "3fff::1",
            "100::1",
            "2002:a00:1::1",
            "2001:db8::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "fe80::1%lo",
            "fec0::1",
            "ff0e::1",
            "5f00::1",
        ):
            with self.subTest(address=address):
                self.assertFalse(relay.public_address(address))

    def test_an_older_pythons_address_tables_change_nothing(self):
        claims = {"is_global": True, "is_private": False, "is_multicast": False}
        with contextlib.ExitStack() as patches:
            for kind in (ipaddress.IPv4Address, ipaddress.IPv6Address):
                for name, value in claims.items():
                    claim = property(lambda self, value=value: value)
                    patches.enter_context(unittest.mock.patch.object(kind, name, claim))
            for address in ("10.0.0.1", "192.0.0.8", "2001:20::1", "3fff::1"):
                self.assertFalse(relay.public_address(address), address)
            self.assertTrue(relay.public_address("1.1.1.1"))

    def test_this_machines_own_address_is_not_public(self):
        self.assertTrue(relay._assigned_here(ipaddress.ip_address("127.0.0.1")))
        self.assertFalse(relay._assigned_here(ipaddress.ip_address("1.1.1.1")))
        with unittest.mock.patch.object(relay, "_assigned_here", lambda ip: True):
            self.assertFalse(relay.public_address("1.1.1.1"))

    def test_neighbours_and_gateways_are_not_public(self):
        self.routes(
            four=(
                ("0.0.0.0", "93.184.100.1", "0.0.0.0"),
                ("93.184.0.0", "0.0.0.0", "255.255.255.0"),
                ("151.101.0.0", "93.184.100.2", "255.255.0.0"),
                # A default route split in parts, as VPNs add it.
                ("0.0.0.0", "0.0.0.0", "128.0.0.0"),
                ("128.0.0.0", "0.0.0.0", "128.0.0.0"),
            ),
            six=(
                ("::", 0, "2600:db0:2::1"),
                ("2600:db0:1::", 64, "::"),
                ("2000::", 3, "::"),
                ("::", 0, "::"),
            ),
        )
        for address in (
            "93.184.0.7",
            "93.184.100.1",
            "93.184.100.2",
            "::ffff:93.184.0.7",
            "64:ff9b::5db8:7",
            "2600:db0:1::2",
            "2600:db0:2::1",
        ):
            with self.subTest(address=address):
                self.assertFalse(relay.public_address(address))
        for address in (
            "1.1.1.1",
            "93.184.1.7",
            "151.101.1.1",  # reached through a router, so not a neighbour
            "2606:4700::1",
            "2600:db0:2::2",
        ):
            with self.subTest(address=address):
                self.assertTrue(relay.public_address(address))

    def test_without_its_routes_an_address_is_not_public(self):
        paths = self.routes()
        os.unlink(paths[4])
        self.assertFalse(relay.public_address("1.1.1.1"))
        self.assertTrue(relay.public_address("2606:4700::1"))
        for broken in ("short line\n", "x" * 32 + " zz " + "0 " * 8 + "\n"):
            Path(paths[6]).write_text(broken)
            self.assertFalse(relay.public_address("2606:4700::1"), broken)

    def test_services_need_a_host_and_a_port_number(self):
        services = relay.Services([("::1", 8080), ("Model.Local.", 13305)])
        self.assertIn(("::1", 8080), services)
        self.assertIn(("model.local", 13305), services)
        self.assertEqual(len(services), 2)
        for host, port in (
            ("", 80),
            ("a b", 80),
            ("user@host", 80),
            ("host/path", 80),
            (None, 80),
            ("host", 0),
            ("host", 65536),
            ("host", "80"),
            ("host", True),
        ):
            with self.subTest(host=host, port=port):
                with self.assertRaises(ValueError):
                    services.enable(host, port)


# Namespaces of the script's own, and netlink to give them interfaces and routes.
NAMESPACE = r"""
import json, os, socket, struct, sys
from oc_box import factory_relay, factory_sandbox

EMPTY = struct.pack("BBHiII", 0, 0, 0, 0, 0, 0)

def attr(kind, data):
    size = 4 + len(data)
    return struct.pack("HH", size, kind) + data + b"\0" * (-size % 4)

def netlink(kind, body, flags=0x605):  # request, acknowledge, create
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as link:
        link.send(struct.pack("IHHII", 16 + len(body), kind, flags, 1, 0) + body)
        error = struct.unpack_from("i", link.recv(4096), 16)[0]
        if error:
            raise OSError(-error, os.strerror(-error))

def link_message(name, flags=0):
    return struct.pack("BBHiII", 0, 0, 0, socket.if_nametoindex(name), flags, flags)

def veth(name, peer):
    other = attr(1, EMPTY + attr(3, peer.encode() + b"\0"))
    kind = attr(18, attr(1, b"veth") + attr(2, other))
    try:
        netlink(16, EMPTY + attr(3, name.encode() + b"\0") + kind)
    except OSError:
        sys.exit(77)

def up(*names):
    for name in names:
        netlink(16, link_message(name, 1), 0x5)

def address(name, family, text, length):
    packed = socket.inet_pton(family, text)
    body = struct.pack("BBBBI", family, length, 0x02, 0, socket.if_nametoindex(name))
    netlink(20, body + attr(1, packed) + attr(2, packed))

def route(name, family, to=None, length=0, via=None, scope=0):
    body = struct.pack("BBBBBBBBI", family, length, 0, 0, 254, 3, scope, 1, 0)
    body += attr(4, struct.pack("I", socket.if_nametoindex(name)))
    for kind, value in ((1, to), (5, via)):
        if value:
            body += attr(kind, socket.inet_pton(family, value))
    netlink(24, body)

factory_sandbox._new_namespaces(os.getgid())
factory_sandbox._loopback_up()
"""

# A veth pair on public prefixes, with gateways and a default route split in
# parts. Prints what counts as public there.
NEIGHBOURS = (
    NAMESPACE
    + r"""
veth("lan0", "lan1")
up("lan0", "lan1")
address("lan0", socket.AF_INET, "93.184.0.1", 24)
address("lan0", socket.AF_INET6, "2600:db0:1::1", 64)
route("lan0", socket.AF_INET, via="93.184.0.254")
route("lan0", socket.AF_INET6, via="2600:db0:1::fe")
route("lan0", socket.AF_INET, "0.0.0.0", 1, scope=253)
route("lan0", socket.AF_INET6, "2000::", 3)
print(json.dumps({a: factory_relay.public_address(a) for a in sys.argv[1:]}))
"""
)

# A host with a second interface, and a container that sees only its link to
# the host, as pasta mirrors one interface.
SECOND_INTERFACE = (
    NAMESPACE
    + r"""
veth("host0", "guest0")
veth("other0", "other1")
up("host0", "other0", "other1")
address("host0", socket.AF_INET, "10.0.0.1", 24)
address("other0", socket.AF_INET, "151.101.5.1", 24)
address("other0", socket.AF_INET6, "2600:db0:9::1", 64)
server = socket.create_server(("151.101.5.1", 8080))
report = factory_relay.host_networks()
ready, go = os.pipe(), os.pipe()
guest = os.fork()
if not guest:
    factory_sandbox._syscall(
        factory_sandbox._number("unshare"), factory_sandbox._CLONE_NEWNET
    )
    factory_sandbox._loopback_up()
    os.write(ready[1], b"1")
    os.read(go[0], 1)
    up("guest0")
    address("guest0", socket.AF_INET, "10.0.0.2", 24)
    route("guest0", socket.AF_INET, via="10.0.0.1")
    host = factory_relay.HostNetworks()
    host.update(report)
    seen = {
        name: [factory_relay.public_address(name), host.public(name)]
        for name in ("151.101.5.1", "151.101.5.9", "2600:db0:9::1", "1.1.1.1")
    }
    for label, public in (("alone", factory_relay.public_address), ("told", host.public)):
        path = f"{sys.argv[1]}/{label}"
        proxy = factory_relay.OpenProxy(path, public=public)
        client = socket.socket(socket.AF_UNIX)
        client.connect(path)
        client.sendall(b"CONNECT 151.101.5.1:8080 HTTP/1.1\r\n\r\n")
        seen[label] = client.recv(64).split()[1].decode()
    print(json.dumps(seen), flush=True)
    os._exit(0)
os.read(ready[0], 1)
netlink(16, link_message("guest0") + attr(19, struct.pack("I", guest)), 0x5)
os.write(go[1], b"1")
sys.exit(os.waitstatus_to_exitcode(os.waitpid(guest, 0)[1]))
"""
)


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class NamespaceTests(unittest.TestCase):
    def run_script(self, script, *arguments):
        done = subprocess.run(
            [sys.executable, "-B", "-c", script, *arguments],
            env={**os.environ, "PYTHONPATH": str(Path(relay.__file__).parents[1])},
            capture_output=True,
            timeout=60,
        )
        if done.returncode == 77:
            self.skipTest("this kernel cannot make a veth pair here")
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        return json.loads(done.stdout)

    def test_a_neighbour_on_a_public_prefix_is_refused(self):
        expected = {
            "93.184.0.7": False,
            "93.184.0.254": False,
            "2600:db0:1::2": False,
            "2600:db0:1::fe": False,
            "1.1.1.1": True,
            "93.184.216.34": True,
            "2606:4700::1": True,
        }
        self.assertEqual(self.run_script(NEIGHBOURS, *expected), expected)

    def test_the_hosts_other_interfaces_are_refused_once_it_reports_them(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.assertEqual(
            self.run_script(SECOND_INTERFACE, directory.name),
            {
                # [the container's own view, with the host's report]
                "151.101.5.1": [True, False],
                "151.101.5.9": [True, False],
                "2600:db0:9::1": [True, False],
                "1.1.1.1": [True, True],
                "alone": "200",
                "told": "403",
            },
        )


FIB_TRIE = """Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
        /0 link UNICAST
     +-- 151.101.5.0/24 2 0 1
        |-- 151.101.5.0
           /24 link UNICAST
        |-- 151.101.9.0
           /24 universe UNICAST

Local:
     |-- 127.0.0.0
        /8 host LOCAL
     |-- 93.184.0.1
        /32 host LOCAL
     |-- 151.101.5.1
        /32 host LOCAL
     |-- 151.101.5.255
        /32 link BROADCAST
"""
IF_INET6 = """00000000000000000000000000000001 01 80 10 80       lo
26000db0000900000000000000000001 03 40 00 80   eth1
"""


class HostReportTests(RouteCase):
    def addresses(self, four=FIB_TRIE, six=IF_INET6):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        paths = {4: f"{directory.name}/fib_trie", 6: f"{directory.name}/if_inet6"}
        for version, content in ((4, four), (6, six)):
            if content is not None:
                Path(paths[version]).write_text(content)
        patcher = unittest.mock.patch.object(relay, "_ADDRESSES", paths)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_report_holds_every_address_network_and_gateway(self):
        self.routes(
            four=(
                ("0.0.0.0", "93.184.100.1", "0.0.0.0"),
                ("93.184.0.0", "0.0.0.0", "255.255.255.0"),
            ),
            six=(("::", 0, "fe80::1"), ("2600:db0:8::", 48, "::")),
        )
        self.addresses()
        self.assertEqual(
            relay.host_networks(),
            [
                "93.184.0.0/24",
                "93.184.100.1/32",
                "127.0.0.0/8",
                "151.101.5.0/24",
                "::1/128",
                "2600:db0:8::/48",
                "2600:db0:9::/64",
                "fe80::1/128",
            ],
        )

    def test_a_family_that_cannot_be_read_is_refused_whole(self):
        self.routes()
        many = "".join(
            f"     |-- 93.{n // 100}.{n % 100}.1\n        /32 host LOCAL\n"
            for n in range(3000)
        )
        for label, four, six in (
            ("absent", None, None),
            ("empty", "", ""),
            ("unclear", "|--\n/24 host LOCAL\n", "short\n"),
            ("too many", many, None),
        ):
            with self.subTest(label):
                self.addresses(four, six)
                self.assertEqual(relay.host_networks(), ["0.0.0.0/0", "::/0"])

    def test_nothing_is_public_without_a_current_report(self):
        self.routes()
        host = relay.HostNetworks(lifetime=0.3)
        self.assertFalse(host.public("1.1.1.1"))
        report = ["127.0.0.0/8", "151.101.5.0/24", "2600:db0:9::/64"]
        host.update(report)
        self.assertTrue(host.public("1.1.1.1"))
        for address in (
            "151.101.5.1",
            "::ffff:151.101.5.1",
            "64:ff9b::9765:501",
            "2600:db0:9::5",
            "10.0.0.1",
            "nonsense",
        ):
            self.assertFalse(host.public(address), address)
        time.sleep(0.4)
        self.assertFalse(host.public("1.1.1.1"))
        for wrong in (
            None,
            [],
            "1.1.1.1/32",
            [1],
            ["151.101.5.1/24"],
            ["nonsense"],
            ["9.9.9.9/32"] * 5000,
        ):
            host.update(report)
            host.update(wrong)
            self.assertFalse(host.public("1.1.1.1"), str(wrong)[:40])


class HostReportDeliveryTests(RouteCase):
    def test_an_engine_hears_the_report_with_init_and_then_again(self):
        script = (
            "import json, sys\n"
            "sys.stdin.readline()\n"
            "print(json.dumps({'event': 'ready'}), flush=True)\n"
            "for line in sys.stdin:\n"
            "    message = json.loads(line)\n"
            "    seen = [message['op'], message['args'].get('host_networks')]\n"
            "    print(json.dumps({'event': 'seen', 'seen': seen}), flush=True)\n"
            "    print(json.dumps({'seq': message['seq'], 'ok': True, 'data': {}}))\n"
            "    sys.stdout.flush()\n"
        )
        seen, again = [], threading.Event()

        def on_event(event):
            seen.append(event["seen"])
            if event["seen"][0] == "host-networks":
                again.set()

        with (
            unittest.mock.patch.object(relay, "host_networks", lambda: ["::1/128"]),
            unittest.mock.patch.object(factory_orch_host, "_HOST_SECONDS", 0.05),
        ):
            link = factory_orch_host.EngineLink(
                [sys.executable, "-c", script], b"{}", on_event=on_event
            )
            self.addCleanup(link.close, wait=10)
            link.call("ping")
            link.call("init", {"mode": "tool"})
            self.assertTrue(again.wait(10))
        self.assertEqual(
            seen[:3],
            [["ping", None], ["init", ["::1/128"]], ["host-networks", ["::1/128"]]],
        )

    def test_the_engine_takes_a_report_in_order_and_not_as_a_sign_of_life(self):
        self.routes()
        engine = factory_engine.Engine(io.BytesIO())
        self.assertFalse(engine.host_networks.public("1.1.1.1"))
        report = {"host_networks": ["127.0.0.0/8"]}
        line = json.dumps({"seq": 1, "op": "host-networks", "args": report})
        self.assertIs(engine.dispatch(line), False)
        self.assertTrue(engine.host_networks.public("1.1.1.1"))
        self.assertIs(engine.dispatch(json.dumps({"seq": 2, "op": "ping"})), True)


def query(name, kind=1, flags=0x0100, questions=1, group=1, ident=7):
    encoded = b"".join(
        bytes([len(label)]) + label
        for label in (name if isinstance(name, list) else name.encode().split(b"."))
    )
    header = struct.pack("!6H", ident, flags, questions, 0, 0, 0)
    return header + encoded + b"\x00" + struct.pack("!2H", kind, group)


def parsed(reply):
    """(response code, addresses) of a reply to one question."""
    _, flags, questions, count, _, _ = struct.unpack_from("!6H", reply)
    at = 12
    if questions:
        while reply[at]:
            at += reply[at] + 1
        at += 5
    addresses = []
    for _ in range(count):
        size = struct.unpack_from("!H", reply, at + 10)[0]
        addresses.append(str(ipaddress.ip_address(reply[at + 12 : at + 12 + size])))
        at += 12 + size
    assert at == len(reply)
    return flags & 0xF, addresses


class DnsReplyTests(unittest.TestCase):
    def setUp(self):
        self.names = {
            "public.example.": ["93.184.216.34", "2606:4700::1", "10.0.0.1"],
            "v4only.example.": ["93.184.216.34"],
            "private.example.": ["10.0.0.1", "127.0.0.1", "fd00::1"],
        }
        self.looked_up = []

    def lookup(self, name):
        self.looked_up.append(name)
        if name.lower() not in self.names:
            raise socket.gaierror(socket.EAI_NONAME, "unknown")
        return self.names[name.lower()]

    def reply(self, data):
        return relay.dns_reply(data, self.lookup)

    def test_a_and_aaaa_hold_public_addresses_only(self):
        answer = self.reply(query("Public.Example", ident=99))
        self.assertEqual(parsed(answer), (0, ["93.184.216.34"]))
        self.assertEqual(struct.unpack_from("!2H", answer), (99, 0x8180))
        self.assertIn(b"\x06Public\x07Example\x00", answer)  # the question as asked
        self.assertEqual(self.looked_up, ["Public.Example."])
        self.assertEqual(
            parsed(self.reply(query("public.example", 28))), (0, ["2606:4700::1"])
        )
        self.assertEqual(parsed(self.reply(query("v4only.example", 28))), (0, []))

    def test_a_name_with_only_private_addresses_does_not_exist(self):
        for kind in (1, 28):
            self.assertEqual(
                parsed(self.reply(query("private.example", kind))), (3, [])
            )
        self.assertEqual(parsed(self.reply(query("unknown.example"))), (3, []))

    def test_nothing_but_a_and_aaaa_questions_is_looked_up(self):
        for label, data, code in (
            ("mail", query("public.example", 15), 0),
            ("text", query("public.example", 16), 0),
            ("transfer", query("public.example", 252), 0),
            ("any", query("public.example", 255), 0),
            ("other class", query("public.example", group=3), 5),
            ("update", query("public.example", flags=0x2800), 4),
            ("two questions", query("public.example", questions=2), 1),
            ("no question", query("public.example", questions=0), 1),
            ("compressed", query("x")[:12] + b"\xc0\x0c\x00\x01\x00\x01", 1),
            ("cut short", query("public.example")[:-3], 1),
            ("unending", query("x")[:12] + b"\x05ab", 1),
            ("long name", query([b"a" * 63] * 4), 1),
            ("dot in a label", query([b"public.example"]), 3),
            ("bytes in a label", query([b"a\x00b", b"example"]), 3),
            ("root", query([]), 3),
        ):
            with self.subTest(label):
                self.assertEqual(parsed(self.reply(data)), (code, []))
        for data in (b"", b"\x00" * 11, query("public.example", flags=0x8180)):
            self.assertIsNone(self.reply(data))
        self.assertEqual(self.looked_up, [])

    def test_replies_fit_512_bytes(self):
        self.names["many.example."] = [f"93.184.{n}.1" for n in range(100)]
        self.names["many.example."] += [f"2606:4700::{n:x}" for n in range(1, 100)]
        for kind in (1, 28):
            answer = self.reply(query("many.example", kind))
            self.assertLessEqual(len(answer), 512)
            self.assertGreaterEqual(len(parsed(answer)[1]), 10)

    def test_a_failed_lookup_is_reported_as_one(self):
        for error, code in (
            (socket.gaierror(socket.EAI_AGAIN, "later"), 2),
            (socket.gaierror(socket.EAI_FAIL, "no"), 2),
            (OSError("down"), 2),
            (socket.gaierror(socket.EAI_NONAME, "no"), 3),
            (socket.gaierror(socket.EAI_NODATA, "no addresses"), 3),
        ):

            def fail(name, error=error):
                raise error

            with self.subTest(error=error):
                answer = relay.dns_reply(query("public.example"), fail)
                self.assertEqual(parsed(answer), (code, []))


class DnsResolverTests(unittest.TestCase):
    def test_queries_are_answered_in_tcp_framing(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = os.path.join(directory.name, "dns.sock")
        resolver = relay.DnsResolver(path, lookup=lambda name: ["93.184.216.34"])
        self.addCleanup(resolver.close)

        def connect():
            client = socket.socket(socket.AF_UNIX)
            client.settimeout(10)
            client.connect(path)
            self.addCleanup(client.close)
            return client

        client = connect()
        stream = client.makefile("rb")
        self.addCleanup(stream.close)
        for name in ("one.example", "two.example"):
            data = query(name)
            framed = len(data).to_bytes(2, "big") + data
            client.sendall(framed[:5])
            client.sendall(framed[5:])
            reply = stream.read(int.from_bytes(stream.read(2), "big"))
            self.assertEqual(parsed(reply), (0, ["93.184.216.34"]))
        for framed in (
            b"\xff\xff" + b"x" * 100,
            b"\x00\x01x",
            b"\x00\x0c" + b"\xff" * 12,
        ):
            with self.subTest(framed=framed[:4]):
                client = connect()
                client.sendall(framed)
                self.assertEqual(client.recv(100), b"")


class EngineNetworkTests(unittest.TestCase):
    """What the coordinator's ``network`` argument gives an agent."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.engine = factory_engine.Engine(io.BytesIO())
        self.engine.root = self.engine.home = self.engine.project = directory.name
        self.engine.run_id = "run"
        self.engine.routes = {"x/m": (None, None)}
        self.opened = 0

    def open(self, **args):
        """(what the agent was made with, whether an approved-host gate was)"""
        made = {}

        class Agent:
            variant, linked = None, ()

            def __init__(self, *args, **options):
                made.update(options)

            def create(self, base):
                return factory_agent.Checkout("a" * 40, False)

            def start(self):
                pass

            def session(self, **options):
                return "ses_1"

        self.opened += 1
        args.update(agent=f"t{self.opened}", ref="x/m", base="HEAD", rules=[])
        with (
            unittest.mock.patch.object(factory_engine, "EngineAgent", Agent),
            unittest.mock.patch.object(relay, "EgressProxy") as self.gate,
            unittest.mock.patch.object(self.engine, "_watch"),
        ):
            self.engine.op_open(args)
        return made, self.gate.called

    def test_true_opens_the_network_and_ask_keeps_the_approved_host_gate(self):
        for network in (True, "ask", False, None):
            with self.subTest(network=network):
                made, gated = self.open(network=network)
                proxied = factory_agent.PROXY_PORT in made["forward_extra"]
                self.assertEqual(
                    (made["network"], proxied, "HTTPS_PROXY" in made["env_extra"]),
                    ("open" if network is True else None, *[network == "ask"] * 2),
                )
                self.assertEqual(gated, network == "ask")
                self.assertEqual(made["public"], self.engine.host_networks.public)

    def test_the_approved_host_gate_refuses_the_hosts_networks(self):
        self.open(network="ask")
        resolve = self.gate.call_args.kwargs["resolve"]
        self.assertEqual(resolve("1.1.1.1"), [])  # nothing reported yet
        self.engine.host_networks.update(["127.0.0.0/8", "9.9.9.0/24"])
        self.assertEqual(resolve("9.9.9.9"), [])
        self.assertTrue(resolve("1.1.1.1"))

    def test_any_other_value_opens_nothing(self):
        for network in ("open", "yes", 1, "false"):
            with self.subTest(network=network):
                with self.assertRaises(factory_engine.Fault):
                    self.open(network=network)

    def test_an_agent_without_local_services_gets_none_of_the_runs(self):
        self.open(network=True, services=[["model.local", 13305]])
        for network in (True, "ask"):
            made, _ = self.open(network=network, local=False)
            self.assertEqual(made["services"], ())

    def test_services_are_enabled_for_the_run_also_later(self):
        made, _ = self.open(network=True, services=[["model.local", 13305]])
        services = made["services"]
        self.assertIn(("model.local", 13305), services)
        self.engine._operation("allow-service")({"host": "db.local", "port": 5432})
        self.assertIn(("db.local", 5432), services)
        for args in ({"host": "db.local"}, {"host": "a b", "port": 1}, {}):
            with self.subTest(args=args):
                with self.assertRaises(factory_engine.Fault):
                    self.engine.op_allow_service(args)
        self.assertEqual(len(services), 2)


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class OpenAgentTests(AgentFixture):
    def server_start(self, agent):
        """The spec of the server launch, which is not carried out."""
        seen = {}

        def record(spec, **options):
            seen.update(spec)
            seen["listening"] = [
                os.path.exists(path) for path in (spec.get("resolver"),) if path
            ]
            raise factory_sandbox.Refused("network")

        with unittest.mock.patch.object(factory_sandbox, "spawn", record):
            with self.assertRaises(factory_sandbox.Refused):
                agent.start()
        return seen

    def test_only_an_open_agents_server_gets_a_proxy_and_a_resolver(self):
        self.checkout()
        proxy = f"http://127.0.0.1:{factory_agent.PROXY_PORT}"
        port = str(factory_agent.PROXY_PORT)
        for name, options in (("closed", {}), ("open", {"network": "open"})):
            with self.subTest(name):
                agent = self.agent(
                    name, env_extra={"HTTP_PROXY": "http://other:1"}, **options
                )
                agent.create()
                spec = self.server_start(agent)
                env = spec["env"]
                if not options:
                    self.assertNotIn("resolver", spec)
                    self.assertNotIn(port, spec["forward"])
                    self.assertNotIn("NODE_USE_ENV_PROXY", env)
                    self.assertEqual(env["HTTP_PROXY"], "http://other:1")
                    self.assertNotIn(
                        "share", json.loads(env["OPENCODE_CONFIG_CONTENT"])
                    )
                    continue
                self.assertEqual(
                    {env[n] for n in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY")},
                    {proxy},
                )
                self.assertEqual(env["https_proxy"], proxy)
                self.assertIn("127.0.0.1", env["NO_PROXY"].split(","))
                self.assertEqual(env["NODE_USE_ENV_PROXY"], "1")
                self.assertEqual(spec["connections"], {port: relay.OPEN_CONNECTIONS})
                self.assertIn(port, spec["forward"])
                self.assertEqual(spec["listening"], [True])
                config = json.loads(env["OPENCODE_CONFIG_CONTENT"])
                self.assertEqual(config["share"], "disabled")
                # A failed start leaves nothing open.
                self.assertFalse(os.path.exists(spec["resolver"]))
                self.assertFalse(os.path.exists(spec["forward"][port]))
                # Commands the coordinator runs stay offline.
                step = agent.run_step(["/usr/bin/env"])
                self.assertNotIn(b"PROXY", step.output.upper())

    def test_an_unclear_network_setting_is_refused(self):
        for options, code in (
            ({"network": "bridge"}, "network"),
            ({"network": True}, "network"),
            ({"network": "open", "services": [("a b", 1)]}, "network"),
            ({"network": "open", "services": ["host:1"]}, "network"),
            (
                {
                    "network": "open",
                    "forward_extra": {factory_agent.PROXY_PORT: "/run/x.sock"},
                },
                "extra",
            ),
        ):
            with self.subTest(options=options):
                with self.assertRaises(factory_agent.AgentError) as refused:
                    self.agent(**options)
                self.assertEqual(refused.exception.code, code)


# Looks names up as programs do, and speaks to the forwarder both ways.
LOOKUP = r"""
import socket, sys
query = bytes.fromhex(sys.argv[1])
sys.stdout.write(open("/etc/resolv.conf").read())
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(20)
    udp.sendto(query, ("127.0.0.1", 53))
    print(udp.recv(512).hex())
with socket.create_connection(("127.0.0.1", 53), 20) as tcp:
    tcp.sendall(len(query).to_bytes(2, "big") + query)
    stream = tcp.makefile("rb")
    print(stream.read(int.from_bytes(stream.read(2), "big")).hex())
for family in (socket.AF_INET, socket.AF_INET6):
    print(socket.getaddrinfo("public.example", 443, family)[0][4][0])
try:
    socket.getaddrinfo("private.example", 443)
except socket.gaierror:
    print("unknown")
"""


class ForwarderTests(unittest.TestCase):
    def test_datagrams_reach_the_resolver_in_tcp_framing(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        upstream = socket.socket(socket.AF_UNIX)
        upstream.bind(os.path.join(directory.name, "dns.sock"))
        upstream.listen()
        self.addCleanup(upstream.close)
        seen = []

        def answer():
            while True:
                try:
                    client, _ = upstream.accept()
                except OSError:
                    return
                with client, client.makefile("rb") as stream:
                    query = stream.read(int.from_bytes(stream.read(2), "big"))
                    seen.append(query)
                    client.sendall(len(query + b"!").to_bytes(2, "big") + query + b"!")

        threading.Thread(target=answer, daemon=True).start()
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        listener.bind(("127.0.0.1", 0))
        threading.Thread(
            target=factory_sandbox._serve_datagrams,
            args=(listener, upstream.getsockname(), threading.BoundedSemaphore(1)),
            daemon=True,
        ).start()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(10)
            client.connect(listener.getsockname())
            client.send(b"x" * 5000)  # larger than any query: dropped
            client.send(b"query")
            self.assertEqual(client.recv(100), b"query!")
        self.assertEqual(seen, [b"query"])

    def test_lookups_are_counted_among_the_forwarders_threads(self):
        plain = factory_sandbox._forwarder_threads([32], True, False)
        limits = [32, factory_sandbox._DNS_LIMIT]
        self.assertGreaterEqual(
            factory_sandbox._forwarder_threads(limits, True, True) - plain,
            3 * factory_sandbox._DNS_LIMIT,
        )


@unittest.skipUnless(namespaces_available(), "host cannot run the agent sandbox")
class SandboxResolverTests(unittest.TestCase):
    def setUp(self):
        base = Path(HOME) / ".cache"
        base.mkdir(exist_ok=True)
        root = Path(os.path.realpath(tempfile.mkdtemp(prefix="oc-box-dns-", dir=base)))
        self.addCleanup(shutil.rmtree, root, True)
        for folder in (root / "box/tmp", root / "project", root / "ctl"):
            folder.mkdir(parents=True)
        self.root = root

    def spec(self, argv, **extra):
        return {
            "agent_dir": str(self.root / "box"),
            "project": str(self.root / "project"),
            "home": HOME,
            "cwd": str(self.root / "box"),
            "argv": argv,
            "env": {"PATH": "/usr/bin:/bin"},
            "gid": 100000 + secrets.randbelow(2**30),
            **extra,
        }

    def test_names_resolve_inside_through_the_resolver_alone(self):
        names = {
            "public.example.": ["93.184.216.34", "2606:4700::1"],
            "private.example.": ["10.0.0.1"],
        }
        path = str(self.root / "ctl/dns.sock")
        resolver = relay.DnsResolver(path, lookup=lambda name: names.get(name, []))
        self.addCleanup(resolver.close)
        outside = Path("/etc/resolv.conf").read_bytes()
        data = query("public.example")
        spec = self.spec(
            ["/usr/bin/python3", "-I", "-c", LOOKUP, data.hex()], resolver=path
        )
        self.addCleanup(factory_agent.reap, spec["gid"])
        process = factory_sandbox.spawn(
            spec,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        output, errors = process.communicate(timeout=90)
        self.assertEqual(process.returncode, 0, errors.decode())
        nameserver, udp, tcp, *found = output.decode().splitlines()
        self.assertEqual(nameserver, "nameserver 127.0.0.1")
        for reply in (udp, tcp):
            self.assertEqual(parsed(bytes.fromhex(reply)), (0, ["93.184.216.34"]))
        self.assertEqual(found, ["93.184.216.34", "2606:4700::1", "unknown"])
        self.assertEqual(Path("/etc/resolv.conf").read_bytes(), outside)

    def test_without_its_resolver_nothing_runs(self):
        marker = self.root / "box/started"
        spec = self.spec(
            ["/usr/bin/touch", str(marker)], resolver=str(self.root / "ctl/absent")
        )
        with self.assertRaises(factory_sandbox.Refused):
            factory_sandbox.spawn(spec)
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
