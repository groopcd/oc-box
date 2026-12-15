"""Single-use socket and packet evidence for the conversion veth fence."""

from contextlib import ExitStack
import ctypes
import errno
from ipaddress import IPv4Address
import os
import select
import signal
import socket
import struct
from time import monotonic_ns

from oc_box import studio_approval as protocol

from . import conversion_registry_fence as registry
from . import conversion_stage_egress as egress


_IP = 0x0800
_ETHERNET = 14
_PENDING = frozenset((errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK))
_TCP_INFO = getattr(socket, "TCP_INFO", 11)
_TCP_ESTABLISHED = 1
_TCP_SYN_SENT = 2
_PACKETS = 8192
_PORT = 443
_OBSERVE_NS = 450_000_000
_ACTION_NS = 2 * protocol.SECOND


def install_witness_filter(
    endpoint, *, local=registry._LOCAL, peer=registry._PEER, service=_PORT
):
    """Classic socket filter: keep only the four fixed TCP witness ingress tuples."""
    checks = (
        (0x28, 12, _IP),  # EtherType; fixed untagged veth Ethernet.
        (0x30, 14, 0x45),  # IPv4, no IP options.
        (0x30, 23, socket.IPPROTO_TCP),
        (0x20, 26, int(IPv4Address(local))),
        (0x20, 30, int(IPv4Address(peer))),
        (0x28, 36, service),
    )
    program = []
    for opcode, offset, value in checks:
        program.extend(((opcode, 0, 0, offset), (0x15, 0, 0, value)))
    program.append((0x28, 0, 0, 34))  # TCP source port.
    for port in registry._WITNESS_PORTS:
        program.append((0x15, 0, 0, port))
    reject = len(program)
    program.extend(((0x06, 0, 0, 0), (0x06, 0, 0, 256)))
    for index in range(1, len(checks) * 2, 2):
        opcode, _, _, value = program[index]
        program[index] = (opcode, 0, reject - index - 1, value)
    for index in range(len(checks) * 2 + 1, reject):
        opcode, _, _, value = program[index]
        program[index] = (opcode, reject - index, 0, value)

    class Filter(ctypes.Structure):
        _fields_ = [
            ("code", ctypes.c_uint16),
            ("jt", ctypes.c_uint8),
            ("jf", ctypes.c_uint8),
            ("operand", ctypes.c_uint32),
        ]

    class Program(ctypes.Structure):
        _fields_ = [
            ("length", ctypes.c_uint16),
            ("instructions", ctypes.POINTER(Filter)),
        ]

    instructions = (Filter * len(program))(*(Filter(*row) for row in program))
    request = Program(len(program), instructions)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.setsockopt(
        endpoint.fileno(),
        socket.SOL_SOCKET,
        26,  # SO_ATTACH_FILTER
        ctypes.byref(request),
        ctypes.sizeof(request),
    ):
        raise OSError(
            ctypes.get_errno(), "Cannot attach the fixed packet witness filter"
        )
    endpoint.setsockopt(socket.SOL_SOCKET, 44, 1)  # SO_LOCK_FILTER


def _tcp_frame(frame, local, peer, service, macs):
    """Project only the exact private direction and the four reserved ports."""
    if len(frame) < _ETHERNET + 40 or frame[12:14] != b"\x08\x00":
        return None
    if macs is not None and frame[:12] != macs:
        return None
    ip = frame[_ETHERNET:]
    if ip[0] != 0x45 or ip[9] != socket.IPPROTO_TCP or ip[12:20] != local + peer:
        return None
    length, fragment = struct.unpack_from("!H2xH", ip, 2)
    if not 40 <= length <= len(ip) or fragment & 0x3FFF:
        return None
    segment = ip[20:length]
    source, target = struct.unpack_from("!HH", segment)
    header = (segment[12] >> 4) * 4
    if (
        target != service
        or source not in registry._WITNESS_PORTS
        or not 20 <= header <= len(segment)
    ):
        return None
    return source, segment[13], segment[header:]


class _Packets:
    def __init__(
        self,
        endpoint,
        interface,
        *,
        local=registry._LOCAL,
        peer=registry._PEER,
        service=_PORT,
        macs=None,
    ):
        self.endpoint, self.interface = endpoint, interface
        self.local, self.peer = IPv4Address(local).packed, IPv4Address(peer).packed
        self.service = service
        self.macs = macs
        self.count = 0

    def read(self):
        """Read every queued frame; packet loss makes negative evidence inconclusive."""
        found = []
        while True:
            try:
                raw, address = self.endpoint.recvfrom(65536, socket.MSG_DONTWAIT)
            except BlockingIOError:
                break
            self.count += 1
            protocol.require(self.count <= _PACKETS and address[0] == self.interface)
            if address[2] == socket.PACKET_OUTGOING:
                continue
            packet = _tcp_frame(raw, self.local, self.peer, self.service, self.macs)
            if packet is not None:
                found.append(packet)
        # PACKET_STATISTICS returns and resets the kernel's per-socket drops.
        counters = self.endpoint.getsockopt(263, 6, 8)  # SOL_PACKET/PACKET_STATISTICS
        protocol.require(struct.unpack("=II", counters)[1] == 0)
        return found


def _remaining(deadline, check):
    check()
    return protocol.Wire.remaining(deadline)


def _wait(fd, deadline, check, *, write=False):
    while True:
        ready = select.select(
            [] if write else [fd],
            [fd] if write else [],
            [],
            min(0.05, _remaining(deadline, check)),
        )
        if ready[write]:
            return


def _state(stream, expected):
    return stream is not None and stream.getsockopt(
        socket.IPPROTO_TCP, _TCP_INFO, 1
    ) == bytes([expected])


def _connect(stream, address, deadline, check):
    status = stream.connect_ex(address)
    protocol.require(status == 0 or status in _PENDING)
    if status:
        _wait(stream, deadline, check, write=True)
    protocol.require(
        stream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
        and _state(stream, _TCP_ESTABLISHED)
    )


def _echo(stream, token, deadline, check):
    sent = token + os.urandom(registry._WITNESS_TOKEN)
    protocol.require(stream.send(sent) == len(sent))
    parts = bytearray()
    while len(parts) < len(sent):
        _wait(stream, deadline, check)
        piece = stream.recv(len(sent) - len(parts))
        protocol.require(piece)
        parts.extend(piece)
    protocol.require(parts == sent)
    return sent


def _quiet(streams, capture, denied, deadline, check):
    while True:
        check()
        protocol.require(not any(port in denied for port, _, _ in capture.read()))
        left = deadline - monotonic_ns()
        if left <= 0:
            return
        readable, _, _ = select.select(
            [capture.endpoint, *streams], [], [], min(0.05, left / protocol.SECOND)
        )
        # EOF/RST and successful responses are both invalid substitutes for denial.
        protocol.require(not any(stream in readable for stream in streams))


class Cutoff:
    """Exact established and fresh SYN witnesses under one fence generation."""

    def __init__(
        self,
        files,
        capture,
        make_socket,
        check,
        cutoff,
        *,
        address=(registry._PEER, _PORT),
    ):
        self.files, self.capture, self.make_socket = files, capture, make_socket
        self.check, self.cutoff, self.address = check, cutoff, address
        self.token = os.urandom(registry._WITNESS_TOKEN)
        self._phase = 0
        self._fence = self._established = self._binding = None

    def _until(self):
        self.check()
        until = min(self.cutoff, monotonic_ns() + _ACTION_NS)
        protocol.Wire.remaining(until)
        return until

    def _new(self, port, *, leaf):
        return self.files.enter_context(self.make_socket(port, leaf=leaf))

    def _control(self, until):
        with self.make_socket(registry._WITNESS_PORTS[3], leaf=False) as stream:
            _connect(stream, self.address, until, self.check)
            sent = _echo(stream, self.token, until, self.check)
        packets = self.capture.read()
        protocol.require(
            any(
                port == registry._WITNESS_PORTS[3] and payload == sent
                for port, _, payload in packets
            )
        )
        return packets

    def before(self, fence):
        protocol.require(self._phase == 0 and fence._deadline_ns == self.cutoff)
        self._fence = fence
        until = self._until()
        endpoint = registry._WITNESS_PORTS[0]
        with self.make_socket(endpoint, leaf=True) as stream:
            protocol.require(stream.connect_ex(self.address) in _PENDING)
            _quiet(
                [stream],
                self.capture,
                {endpoint},
                min(until, monotonic_ns() + _OBSERVE_NS),
                self.check,
            )
            protocol.require(_state(stream, _TCP_SYN_SENT))
        observed = fence.cutoff_counters()["early"]
        protocol.require(observed[0] > 0 and observed[1] >= 40 * observed[0])
        self._phase = 1

    def observe(self, binding):
        protocol.require(self._phase == 1)
        self._fence.active_binding(binding)
        binding.recheck()
        until = self._until()
        port = registry._WITNESS_PORTS[1]
        stream = self._new(port, leaf=True)
        _connect(stream, self.address, until, self.check)
        self._binding, self._established = binding, stream
        self._proof()
        self._phase = 2

    def prove_live(self):
        """Refresh the *same* established flow immediately before withdrawal."""
        protocol.require(self._phase == 2)
        self._proof()

    def _proof(self):
        self._binding.recheck()
        protocol.require(_state(self._established, _TCP_ESTABLISHED))
        until = self._until()
        port = registry._WITNESS_PORTS[1]
        sent = _echo(self._established, self.token, until, self.check)
        protocol.require(
            any(
                source == port and payload == sent
                for source, _, payload in self.capture.read()
            )
        )

    def deny(self, binding):
        """Compare kernel drops and live peer observations across the withdrawal."""
        protocol.require(
            self._phase == 2
            and binding is self._binding
            and self._fence._withdrawn
            and not self._fence._closed
            and _state(self._established, _TCP_ESTABLISHED)
        )
        self._phase = 3  # A refused challenge never gets another attempt.
        binding.recheck()
        until = self._until()
        sent = self.token + os.urandom(registry._WITNESS_TOKEN)
        established, fresh = registry._WITNESS_PORTS[1:3]
        self.capture.read()
        before = self._fence.cutoff_counters()
        protocol.require(self._established.send(sent) == len(sent))
        with self.make_socket(fresh, leaf=True) as candidate:
            protocol.require(candidate.connect_ex(self.address) in _PENDING)
            packets = self._control(until)
            protocol.require(
                not any(port in (established, fresh) for port, _, _ in packets)
            )
            _quiet(
                [self._established, candidate],
                self.capture,
                {established, fresh},
                min(until, monotonic_ns() + _OBSERVE_NS),
                self.check,
            )
            protocol.require(
                _state(candidate, _TCP_SYN_SENT)
                and _state(self._established, _TCP_ESTABLISHED)
            )
        after = self._fence.cutoff_counters()
        for name, minimum in (
            ("established", len(sent) + 40),
            ("fresh", 40),
            ("control", 40),
        ):
            protocol.require(
                after[name][0] > before[name][0]
                and after[name][1] >= before[name][1] + minimum
            )
        binding.recheck()
        self.check()
        protocol.Wire.remaining(until)
        return True, True


def _fixed_socket(port):
    stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
    try:
        stream.setsockopt(
            socket.SOL_SOCKET, socket.SO_BINDTODEVICE, registry._VETH.encode() + b"\0"
        )
        stream.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("=ii", 1, 0))
        stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        stream.bind((registry._LOCAL, port))
        return stream
    except BaseException:
        stream.close()
        raise


def _new_leaf_socket(port, leaf, deadline, check):
    """Create a socket in the leaf using a fixed direct child, never the supervisor."""
    from . import conversion_guest_io as guest

    protocol.require(port in registry._WITNESS_PORTS)
    with ExitStack() as files:
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        files.enter_context(parent)
        files.enter_context(child)
        parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        parent_pid = os.getpid()

        def create():
            if leaf is not None:
                flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                fd = os.open("cgroup.procs", flags, dir_fd=leaf)
                try:
                    pid = str(os.getpid()).encode("ascii")
                    protocol.require(os.write(fd, pid) == len(pid))
                finally:
                    os.close(fd)
                protocol.require(os.getppid() == parent_pid)
            with _fixed_socket(port) as stream:
                guest.send_fd(child, b"S", stream.fileno())

        task = files.enter_context(
            guest.child(create, keep=(child.fileno(), leaf), deadline_ns=deadline)
        )
        child.close()
        fd = guest.receive_fd(parent, task.pid, b"S", deadline, check)
        stream = socket.socket(fileno=fd)
        try:
            guest.reap(task, deadline)
            protocol.require(
                stream.family == socket.AF_INET
                and stream.type == socket.SOCK_STREAM
                and stream.getsockname() == (registry._LOCAL, port)
                and stream.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16)
                == registry._VETH.encode() + b"\0"
            )
            stream.setblocking(False)
            return stream
        except BaseException:
            stream.close()
            raise
