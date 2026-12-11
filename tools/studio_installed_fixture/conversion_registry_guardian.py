"""Offline candidate one-shot guardian for conversion_registry_fence.

The public entry point refuses before opening any sockets. The documented wire
contract is for a future verified disposable supervisor.

Run in a dedicated guest process, in the guardian namespace (no forwarding
or NAT) on the other end of the sealed veth. Its single-threaded supervisor
supplies the route-selected resolver and uplink from the independently
pinned guest topology. The guardian owns all listeners and tunnel descriptors.

Use an anonymous AF_UNIX SOCK_SEQPACKET pair created by the root supervisor,
with SO_PASSCRED initially on the fence endpoint only. Each packet must
come from the expected process. The guardian sends R with the absolute lease
deadline after binding the private resolver, then H with the hold deadline on
the first held registry query. Once the live stage and DNS-only kernel policy
agree, the fence sends G with a fresh token and the original owner, attach,
stage and pasta pidfds. The measured isolated link also supplies a separate
token for the reserved, local-only TCP witnesses. Only after restricted resolution and a successful
bind and listen does the guardian send L with that token. The fence may then
admit TCP, verify its rules, and send C with the same token. Until C the
guardian neither answers DNS nor accepts connections. EOF or any extra frame
revokes. The supervisor must wait for this exact process to exit and verify
the fence before advancing.
"""

from contextlib import ExitStack
import ctypes
import errno
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import select
import signal
import socket
import struct
from time import monotonic_ns

from . import conversion_stage_egress as stage_egress
from .conversion_registry_fence import (
    _CREDENTIALS,
    _HOLD_NS,
    _LOCAL,
    _NS,
    _PEER,
    _TIMED,
    _TOKEN_BYTES,
    _WITNESS_PORTS,
    _WITNESS_TOKEN,
    _control_packet,
    _require_guest_root,
    _require_verified_supervisor,
)


_PRIVATE_INTERFACE = "ocbguard0"
_NAME = b"\x08registry\x05npmjs\x03org\x00"
_HEADER = struct.Struct("!6H")
_QUESTION = struct.Struct("!HH")
_RR = struct.Struct("!HHIH")
_REGISTRY_PORT = 443
_A, _AAAA, _IN = 1, 28, 1
_CONNECT_NS = 6 * _NS
_MAX_LEASE_NS = 600 * _NS
_MAX_TUNNEL_NS = 180 * _NS
_BYTES = 256 * 1024 * 1024
_BLOCK = 65536
_QUERY_LIMIT = 1024
_SPECIAL = tuple(map(IPv4Network, ("192.0.0.0/24", "192.88.99.0/24")))
_REFUSAL = "conversion-registry-guardian-unverified"


class GuardianUnverified(ValueError):
    """Fixed refusal; DNS, socket and control data are private."""


def _require(ok):
    if not ok:
        raise GuardianUnverified(_REFUSAL)


def _query(packet):
    _require(len(packet) == _HEADER.size + len(_NAME) + _QUESTION.size)
    ident, flags, questions, answers, authority, extra = _HEADER.unpack_from(packet)
    kind, scope = _QUESTION.unpack_from(packet, len(packet) - _QUESTION.size)
    _require(
        (flags, questions, answers, authority, extra) == (0x0100, 1, 0, 0, 0)
        and packet[_HEADER.size : -_QUESTION.size].lower() == _NAME
        and scope == _IN
        and kind in (_A, _AAAA)
    )
    return ident, kind


def _reply(packet):
    ident, kind = _query(packet)
    found = int(kind == _A)
    answer = b"\xc0\x0c" + _RR.pack(_A, _IN, 0, 4) + IPv4Address(_PEER).packed
    return _HEADER.pack(ident, 0x8180, 1, found, 0, 0) + packet[12:] + answer * found


def _public_addresses(question, answer):
    # One A lookup, no CNAME chasing, extra records, search domains or TCP DNS.
    # Use only the address family provisioned on the dedicated uplink.
    _require(_HEADER.size <= len(answer) <= 512)
    _, flags, questions, count, authority, extra = _HEADER.unpack_from(answer)
    _require(
        answer[:2] == question[:2]
        and flags in (0x8180, 0x81A0)  # Recursive NOERROR, with optional AD.
        and questions == 1
        and 1 <= count <= 16
        and authority == extra == 0
        and answer[12 : len(question)] == question[12:]
    )
    offset = len(question)
    addresses = []
    for _ in range(count):
        if answer[offset : offset + 2] == b"\xc0\x0c":
            offset += 2
        else:
            _require(answer[offset : offset + len(_NAME)].lower() == _NAME)
            offset += len(_NAME)
        kind, scope, _, size = _RR.unpack_from(answer, offset)
        offset += _RR.size
        _require((kind, scope, size) == (_A, _IN, 4))
        ip = IPv4Address(answer[offset : offset + size])
        _require(
            ip.is_global
            and not ip.is_multicast
            and not any(ip in net for net in _SPECIAL)
        )
        addresses.append(str(ip))
        offset += size
    _require(offset == len(answer) and len(set(addresses)) == count)
    return tuple(addresses)


def _arm_lifetime(parent, deadline):
    """Kill this dedicated process even if it or the supervisor stops polling."""
    _require(os.uname().machine == "x86_64" and os.getppid() == parent > 1)
    libc = ctypes.CDLL(None, use_errno=True)
    # PR_SET_PDEATHSIG; checking after arm also covers death between checks.
    _require(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == parent)
    _require(monotonic_ns() < deadline <= monotonic_ns() + _MAX_LEASE_NS)
    # x86_64 Linux/glibc: SIGEV_SIGNAL with SIGKILL, CLOCK_MONOTONIC, absolute
    # itimerspec. This signal cannot be masked, consumed or handled.
    event = ctypes.create_string_buffer(struct.pack("=Qii48x", 0, signal.SIGKILL, 0))
    timer = ctypes.c_void_p()
    _require(libc.timer_create(1, ctypes.byref(event), ctypes.byref(timer)) == 0)
    seconds, nanos = divmod(deadline, _NS)
    limit = (ctypes.c_long * 4)(0, 0, seconds, nanos)
    _require(libc.timer_settime(timer, 1, ctypes.byref(limit), None) == 0)
    # Intentionally do not disarm: this process must exit after serve().


def _readable(read, write, deadline):
    remaining = max(0, deadline - monotonic_ns())
    ready, writable, _ = select.select(read, write, [], remaining / _NS)
    return ready, writable


def _device_socket(kind, device):
    stream = socket.socket(socket.AF_INET, kind)
    try:
        stream.setsockopt(
            socket.SOL_SOCKET, socket.SO_BINDTODEVICE, os.fsencode(device) + b"\0"
        )
        if kind == socket.SOCK_STREAM:
            _abort_on_close(stream)
        stream.setblocking(False)
    except BaseException:
        stream.close()
        raise
    return stream


def _abort_on_close(stream):
    # Avoid orphaned TCP send queues after kernel-forced guardian death.
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("=2i", 1, 0))


def _grant(control, parent, files, *, witnesses=False):
    payload, descriptors = _control_packet(
        control,
        1 + _TOKEN_BYTES + (_WITNESS_TOKEN if witnesses else 0),
        parent,
        files=files,
        rights=4,
    )
    _require(payload.startswith(b"G"))
    identities = set()
    for fd in descriptors:
        _require(os.readlink(f"/proc/thread-self/fd/{fd}") == "anon_inode:[pidfd]")
        info = os.fstat(fd)
        # SCM_RIGHTS always allocates distinct descriptor numbers, even for
        # aliases of one pidfd. Require distinct kernel pidfd identities.
        stamp = info.st_dev, info.st_ino
        _require(stamp not in identities)
        identities.add(stamp)
    if witnesses:
        return payload[1 : 1 + _TOKEN_BYTES], descriptors, payload[1 + _TOKEN_BYTES :]
    return payload[1:], descriptors


def _hold(dns, control, parent, deadline, files, *, witnesses=False):
    pending = {}
    seen = set()
    until = deadline
    while True:
        ready, _ = _readable([dns, control], [], until)
        _require(monotonic_ns() < until)
        if control in ready:
            _require(pending)
            grant = _grant(control, parent, files, witnesses=witnesses)
            return pending, *grant, until
        _require(dns in ready)
        packet, peer = dns.recvfrom(513)
        _require(peer[0] == _LOCAL)
        _, kind = _query(packet)
        slot = (kind, peer)
        # Stock npm (--maxsockets=4) can open concurrent RegistryProxy tunnels
        # that query the fixed registry name from distinct ephemeral ports
        # before the grant arrives; never allow repeated (kind, peer) slots or
        # more than 8 total held packets.
        _require(slot not in seen and len(seen) < 8)
        seen.add(slot)
        pending[kind if kind not in pending else slot] = (packet, peer)
        if len(seen) == 1:
            until = min(deadline, monotonic_ns() + _HOLD_NS)
            held = _TIMED.pack(b"H", until)
            _require(control.send(held, socket.MSG_DONTWAIT) == len(held))


def _announce(control, deadline):
    ready = _TIMED.pack(b"R", deadline)
    # Preserve the anonymous pair until the fence can verify it. No grant
    # can arrive until after H, with credential receipt enabled.
    _require(
        control.sendmsg(
            [ready],
            [
                (
                    socket.SOL_SOCKET,
                    socket.SCM_CREDENTIALS,
                    _CREDENTIALS.pack(os.getpid(), os.getuid(), os.getgid()),
                )
            ],
            socket.MSG_DONTWAIT,
        )
        == len(ready)
    )
    control.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)


def _resolve(uplink, resolver, closed, deadline):
    question = (
        os.urandom(2)
        + _HEADER.pack(0, 0x0100, 1, 0, 0, 0)[2:]
        + _NAME
        + _QUESTION.pack(_A, _IN)
    )
    with _device_socket(socket.SOCK_DGRAM, uplink) as upstream:
        upstream.connect((resolver, 53))
        for _ in range(3):
            _require(
                monotonic_ns() < deadline and not select.select(closed, [], [], 0)[0]
            )
            _require(upstream.send(question) == len(question))
            attempt = min(deadline, monotonic_ns() + int(1.2 * _NS))
            ready, _ = _readable([upstream, *closed], [], attempt)
            if ready == [upstream] and monotonic_ns() < deadline:
                return _public_addresses(question, upstream.recv(513))
            _require(not ready and monotonic_ns() < deadline)
        raise GuardianUnverified(_REFUSAL)


def _wait_for_commit(control, parent, closed, token, until):
    _require(monotonic_ns() < until and not select.select(closed, [], [], 0)[0])
    ready = b"L" + token
    _require(control.send(ready, socket.MSG_DONTWAIT) == len(ready))
    readable, _ = _readable(closed, [], until)
    _require(readable == [control] and monotonic_ns() < until)
    packet, _ = _control_packet(control, 1 + _TOKEN_BYTES, parent)
    _require(packet == b"C" + token)


class _Tunnel:
    def __init__(self, client, uplink, address, deadline):
        self.client = client
        self.upstream = _device_socket(socket.SOCK_STREAM, uplink)
        try:
            progress = self.upstream.connect_ex((address, _REGISTRY_PORT))
            _require(progress in (0, errno.EINPROGRESS))
        except BaseException:
            self.upstream.close()
            raise
        self.connecting = progress != 0
        self.deadline = min(deadline, monotonic_ns() + _MAX_TUNNEL_NS)
        self.connect_deadline = min(self.deadline, monotonic_ns() + _CONNECT_NS)
        self.pending = {self.client: b"", self.upstream: b""}
        self.peers = {self.client: self.upstream, self.upstream: self.client}
        self.eof = set()

    def close(self):
        self.client.close()
        self.upstream.close()

    def interests(self):
        if self.connecting:
            return [], [self.upstream], self.connect_deadline
        read = [
            source
            for source, target in self.peers.items()
            if source not in self.eof and not self.pending[target]
        ]
        write = [target for target, pending in self.pending.items() if pending]
        return read, write, self.deadline

    def advance(self, ready, writable, budget):
        if self.connecting:
            if self.upstream in writable:
                _require(
                    not self.upstream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                )
                self.connecting = False
            return budget
        for source, target in self.peers.items():
            if target in writable:
                data = self.pending[target]
                self.pending[target] = data[target.send(data) :]
            if source in ready:
                frame = source.recv(_BLOCK)
                if not frame:
                    target.shutdown(socket.SHUT_WR)
                    self.eof.add(source)
                    continue
                budget -= len(frame)
                _require(budget >= 0)
                self.pending[target] = frame
        return None if len(self.eof) == 2 else budget


class _Witness:
    """Fixed local echo. Reserved source ports can never open an uplink."""

    def __init__(self, client, token, deadline, maximum):
        self.client, self.token, self.deadline = client, token, deadline
        self.remaining = maximum
        self.read = bytearray()
        self.write = memoryview(b"")

    def close(self):
        self.client.close()

    def interests(self):
        if self.write:
            return [], [self.client], self.deadline
        return [self.client], [], self.deadline

    def advance(self, ready, writable, budget):
        if self.client in writable:
            self.write = self.write[self.client.send(self.write) :]
            if not self.write and not self.remaining:
                # This bounded connection is complete. A graceful close lets
                # the final echo reach the client without an abortive RST.
                self.client.setsockopt(
                    socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("=2i", 0, 0)
                )
                return None
        if self.client in ready:
            raw = self.client.recv(2 * _WITNESS_TOKEN - len(self.read))
            if not raw:
                return None
            self.read.extend(raw)
            if len(self.read) == 2 * _WITNESS_TOKEN:
                _require(self.read[:_WITNESS_TOKEN] == self.token)
                self.write = memoryview(bytes(self.read))
                self.read.clear()
                self.remaining -= 1
        return budget


def _serve(dns, listener, closed, uplink, addresses, deadline, *, witness=None):
    active = []
    budget = _BYTES
    queries = 0
    connections = 0
    seen_witnesses = set()
    try:
        while True:
            _require(monotonic_ns() < deadline)
            read, write, until = [*closed, dns, listener], [], deadline
            for tunnel in active:
                incoming, outgoing, expires = tunnel.interests()
                read.extend(incoming)
                write.extend(outgoing)
                until = min(until, expires)
            ready, writable = _readable(read, write, until)
            if any(fd in ready for fd in closed):
                return
            _require(monotonic_ns() < deadline)
            for tunnel in active[:]:
                if monotonic_ns() >= tunnel.interests()[2]:
                    tunnel.close()
                    active.remove(tunnel)
                    continue
                next_budget = tunnel.advance(ready, writable, budget)
                if next_budget is None:
                    tunnel.close()
                    active.remove(tunnel)
                else:
                    budget = next_budget
            if dns in ready:
                packet, peer = dns.recvfrom(513)
                queries += 1
                _require(peer[0] == _LOCAL and queries <= _QUERY_LIMIT)
                dns.sendto(_reply(packet), peer)
            if listener in ready:
                client, peer = listener.accept()
                try:
                    _require(
                        peer[0] == _LOCAL
                        and len(active) < 8
                        and connections < _QUERY_LIMIT
                    )
                    _abort_on_close(client)
                    client.setblocking(False)
                    if peer[1] in _WITNESS_PORTS:
                        _require(witness is not None and peer[1] not in seen_witnesses)
                        seen_witnesses.add(peer[1])
                        new = _Witness(
                            client,
                            witness,
                            deadline,
                            3 if peer[1] == _WITNESS_PORTS[1] else 1,
                        )
                    else:
                        address = addresses[connections % len(addresses)]
                        new = _Tunnel(client, uplink, address, deadline)
                        connections += 1
                except BaseException:
                    client.close()
                    raise
                active.append(new)
    finally:
        for tunnel in active:
            tunnel.close()


def serve(
    control,
    *,
    parent,
    namespace,
    private_ifindex,
    uplink,
    uplink_ifindex,
    resolver,
    deadline_ns,
    witnesses=False,
):
    """Refuse until a verified supervisor can admit a dedicated guardian."""
    _require_verified_supervisor(GuardianUnverified)
    try:
        _require_guest_root()
        _require(
            os.getppid() == parent > 1
            and control.family == socket.AF_UNIX
            and control.type == socket.SOCK_SEQPACKET
            and control.getsockname() == control.getpeername() == ""
            and control.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 0
            and control.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size
            )
            == _CREDENTIALS.pack(parent, 0, os.getgid())
            and stage_egress._network(Path("/proc/thread-self/ns/net"))
            == stage_egress._net_identity(namespace)
            and Path("/proc/sys/net/ipv4/ip_forward").read_bytes() == b"0\n"
            and Path("/proc/sys/net/ipv6/conf/all/forwarding").read_bytes() == b"0\n"
            and socket.if_nametoindex(_PRIVATE_INTERFACE) == private_ifindex > 1
            and uplink not in ("lo", _PRIVATE_INTERFACE)
            and socket.if_nametoindex(uplink) == uplink_ifindex > 1
            and str(IPv4Address(resolver)) == resolver
            and resolver not in (_LOCAL, _PEER)
        )
        parent_status = Path(f"/proc/{parent}/status")
        stage_egress._field(
            stage_egress._read(parent_status, 16384).splitlines(), b"Threads:", 1
        )
        _arm_lifetime(parent, deadline_ns)
        with ExitStack() as files:
            files.enter_context(control)
            dns = files.enter_context(
                _device_socket(socket.SOCK_DGRAM, _PRIVATE_INTERFACE)
            )
            dns.bind((_PEER, 53))
            _announce(control, deadline_ns)
            if witnesses:
                first, token, lifetime, witness, until = _hold(
                    dns, control, parent, deadline_ns, files, witnesses=True
                )
            else:
                first, token, lifetime, until = _hold(
                    dns, control, parent, deadline_ns, files
                )
                witness = None
            closed = [control, *lifetime]
            _require(not select.select(closed, [], [], 0)[0])
            addresses = _resolve(uplink, resolver, closed, until)
            _require(monotonic_ns() < until and not select.select(closed, [], [], 0)[0])
            listener = files.enter_context(
                _device_socket(socket.SOCK_STREAM, _PRIVATE_INTERFACE)
            )
            listener.bind((_PEER, _REGISTRY_PORT))
            listener.listen(8)
            _require(
                listener.getsockname() == (_PEER, _REGISTRY_PORT)
                and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
            )
            _wait_for_commit(control, parent, closed, token, until)
            for packet, peer in first.values():
                _require(
                    monotonic_ns() < until and not select.select(closed, [], [], 0)[0]
                )
                dns.sendto(_reply(packet), peer)
            _serve(
                dns, listener, closed, uplink, addresses, deadline_ns, witness=witness
            )
    except (OSError, ValueError, struct.error):
        raise GuardianUnverified(_REFUSAL) from None
