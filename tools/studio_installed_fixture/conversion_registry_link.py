"""Admit preprovisioned, boot-pinned conversion namespaces and guardian custody.

The outer disposable supervisor supplies *opened* namespace descriptors and
initial namespace, signed tool and deployment measurements. No namespace is
created, moved or reused here; no host route or interface is changed.

The root deployment loan is separate from the installed owner's approval
wire. Retain namespace FDs and signed tool pins before launching the owner;
never take topology selectors or file hashes from the unprivileged owner.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
import fcntl
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
from time import monotonic_ns
from typing import Callable

from oc_box import studio_approval as protocol

from . import conversion_cutoff as cutoff
from . import conversion_guest_io as guest
from . import conversion_registry_fence as registry
from . import conversion_registry_guardian as guardian
from . import conversion_stage_egress as egress


# The signed Debian iproute2 package installs /usr/sbin/ip as a symlink.
_IP = Path("/usr/bin/ip")
_NS_GET_USERNS = 0xB701
_NS_GET_NSTYPE = 0xB703
_USER_NS = 0x10000000
_NETWORK = "198.18.11.0/30"
_UPLINK_NETWORK = "10.0.2.0/24"
_UPLINK_GATEWAY = "10.0.2.2"
_RESOLVER = "10.0.2.3"
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_SHA = re.compile(r"[a-f0-9]{64}")
_IFNAME = re.compile(r"[a-zA-Z0-9_-]{1,15}")
_NL_HEADER = struct.Struct("=IHHII")
_NL_ATTR = struct.Struct("=HH")


@dataclass(frozen=True, slots=True, repr=False)
class Topology:
    boot: bytes
    initial_net: int
    userns: int
    approval: int
    guardian: int
    browser: int
    approval_index: int
    guardian_index: int
    approval_mac: str
    guardian_mac: str
    uplink: str
    uplink_index: int
    resolver: str

    def retain(self, files):
        return replace(
            self,
            **{
                name: egress._retain(files, getattr(self, name))
                for name in ("initial_net", "userns", "approval", "guardian", "browser")
            },
        )

    def identities(self):
        protocol.require(
            len(
                {
                    egress._net_identity(fd)
                    for fd in (
                        self.initial_net,
                        self.approval,
                        self.guardian,
                        self.browser,
                    )
                }
            )
            == 4
            and protocol.boot_identity() == self.boot
            and fcntl.ioctl(self.userns, _NS_GET_NSTYPE) == _USER_NS
            and os.fstat(self.userns).st_ino == 0xEFFFFFFD  # Linux initial user ns
            and os.path.samestat(os.fstat(self.userns), os.stat("/proc/1/ns/user"))
            and egress._net_identity(self.initial_net)
            == egress._network(Path("/proc/1/ns/net"))
        )
        for fd in (self.approval, self.guardian, self.browser):
            owner = fcntl.ioctl(fd, _NS_GET_USERNS)
            try:
                protocol.require(
                    os.path.samestat(os.fstat(owner), os.fstat(self.userns))
                )
            finally:
                os.close(owner)
        resolver = IPv4Address(self.resolver)
        protocol.require(
            str(resolver) == self.resolver
            and self.resolver == _RESOLVER
            and not (
                resolver.is_loopback
                or resolver.is_link_local
                or resolver.is_unspecified
                or resolver.is_multicast
                or self.resolver in (registry._LOCAL, registry._PEER)
            )
            and _IFNAME.fullmatch(self.uplink)
            and self.uplink not in ("lo", guardian._PRIVATE_INTERFACE)
            and type(self.uplink_index) is int
            and self.uplink_index > 1
            and type(self.approval_index) is int
            and self.approval_index > 1
            and type(self.guardian_index) is int
            and self.guardian_index > 1
            and _MAC.fullmatch(self.approval_mac)
            and _MAC.fullmatch(self.guardian_mac)
            and self.approval_mac != self.guardian_mac
        )

    def namespaces(self):
        self.identities()
        protocol.require(
            egress._network(Path("/proc/thread-self/ns/net"))
            == egress._net_identity(self.approval)
        )


@dataclass(frozen=True, slots=True, repr=False)
class _Executable:
    fd: int
    stamp: tuple

    def run(self, args, deadline, *, limit=24 * 1024, input_bytes=None):
        protocol.require(egress._executable_stamp(os.fstat(self.fd)) == self.stamp)
        return guest.bounded_command(
            (f"/proc/self/fd/{self.fd}", *args),
            deadline_ns=deadline,
            limit=limit,
            pass_fds=(self.fd,),
            input_bytes=input_bytes,
        )


def _pin_executable(files, path, digest, deadline):
    protocol.require(type(digest) is str and _SHA.fullmatch(digest))
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    files.callback(os.close, fd)
    row = os.fstat(fd)
    stamp = egress._executable_stamp(row)
    protocol.require(
        stat.S_ISREG(row.st_mode)
        and row.st_uid == 0
        and not row.st_mode & 0o7022
        and row.st_mode & 0o111
        and 4 <= row.st_size <= 64 * 1024**2
        and os.pread(fd, 4, 0) == b"\x7fELF"
    )
    checksum = hashlib.sha256()
    position = 0
    while position < row.st_size:
        protocol.Wire.remaining(deadline)
        raw = os.pread(fd, min(row.st_size - position, 1024**2), position)
        protocol.require(raw)
        checksum.update(raw)
        position += len(raw)
    protocol.require(
        checksum.hexdigest() == digest
        and not os.pread(fd, 1, position)
        and egress._executable_stamp(os.fstat(fd)) == stamp
        and egress._executable_stamp(path.lstat()) == stamp
    )
    return _Executable(fd, stamp)


def _json(value):
    def pairs(items):
        data = dict(items)
        protocol.require(len(data) == len(items))
        return data

    rows = json.loads(value, object_pairs_hook=pairs)
    protocol.require(
        type(rows) is list
        and len(rows) <= 40
        and all(type(row) is dict for row in rows)
    )
    return rows


def _ip(tool, deadline, *args):
    return _json(tool.run(("-j", "-d", *args), deadline))


def _read_sys(field, expected=b"0\n"):
    with open("/proc/sys/net/" + field, "rb") as source:
        protocol.require(source.read(16) == expected)


def _no_forward():
    _read_sys("ipv4/ip_forward")
    _read_sys("ipv6/conf/all/forwarding")


def _interfaces(rows, expected):
    links = {item["ifname"]: item for item in rows}
    protocol.require(
        len(links) == len(rows)
        and set(links) == expected
        and links["lo"]["link_type"] == "loopback"
        and links["lo"]["ifindex"] == 1
        and "UP" in links["lo"]["flags"]
    )
    return links


def _veth(row, index, other, mac):
    protocol.require(
        row["ifindex"] == index
        and row["link_index"] == other
        and row["address"] == mac
        and type(row["link_netnsid"]) is int
        and row["link_netnsid"] >= 0
        and row["link_type"] == "ether"
        and row["linkinfo"] == {"info_kind": "veth"}
        and {"UP", "LOWER_UP"} <= set(row["flags"])
        and not any(key in row for key in ("master", "linkinfo_slave_kind", "xdp"))
    )


def _netns_id(raw, sequence, local):
    length, message, flags, returned, pid = _NL_HEADER.unpack_from(raw)
    protocol.require(
        length == len(raw)
        and length >= 20
        and message == 88  # RTM_NEWNSID
        and flags == 0
        and returned == sequence
        and pid == local
    )
    if raw[16:20] != b"\0" * 4:
        raise protocol.Unverified()
    offset, identity = 20, None
    while offset < length:
        size, kind = _NL_ATTR.unpack_from(raw, offset)
        protocol.require(size == 8 and offset + size <= length)
        value = registry._FD.unpack_from(raw, offset + 4)[0]
        if kind == 1:  # NETNSA_NSID
            protocol.require(identity is None and value >= 0)
            identity = value
        else:
            raise protocol.Unverified()
        offset += size
    protocol.require(identity is not None)
    return identity


def _peer_namespace(fd, row, deadline):
    """Resolve rtnetlink's relative ID against the held peer namespace FD."""
    with socket.socket(
        socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, socket.NETLINK_ROUTE
    ) as wire:
        wire.bind((0, 0))
        pid, groups = wire.getsockname()
        protocol.require(pid > 0 and groups == 0)
        sequence = int.from_bytes(os.urandom(4), "little") or 1
        # RTM_GETNSID with NETNSA_FD: read-only; require prior NSID assignment
        # by deployment and never allocate a new ID from this observer.
        packet = (
            _NL_HEADER.pack(28, 90, 1, sequence, pid)
            + bytes(4)
            + _NL_ATTR.pack(8, 3)
            + registry._FD.pack(fd)
        )
        protocol.require(wire.sendto(packet, (0, 0)) == len(packet))
        protocol.require(
            select.select([wire], [], [], protocol.Wire.remaining(deadline))[0]
        )
        raw, ancillary, flags, source = wire.recvmsg(256, 0, socket.MSG_DONTWAIT)
        protocol.require(source == (0, 0) and not ancillary and not flags)
        protocol.require(_netns_id(raw, sequence, pid) == row["link_netnsid"])


def _address(tool, deadline, interface, ip):
    rows = _ip(tool, deadline, "-4", "address", "show", "dev", interface)
    protocol.require(len(rows) == 1 and rows[0]["ifname"] == interface)
    addresses = rows[0]["addr_info"]
    protocol.require(len(addresses) == 1)
    row = addresses[0]
    protocol.require(
        row["family"] == "inet"
        and row["local"] == ip
        and row["prefixlen"] == 30
        and row["scope"] == "global"
        and not any(
            row.get(flag)
            for flag in ("tentative", "deprecated", "temporary", "dadfailed")
        )
        and row["valid_life_time"] == row["preferred_life_time"] == 0xFFFFFFFF
    )
    protocol.require(
        not any(
            record.get("addr_info")
            for record in _ip(tool, deadline, "-6", "address", "show", "dev", interface)
        )
    )


def _rules(tool, deadline):
    for family, tables in (
        ("-4", ((0, "local"), (32766, "main"), (32767, "default"))),
        ("-6", ((0, "local"), (32766, "main"))),
    ):
        protocol.require(
            _ip(tool, deadline, family, "rule", "show")
            == [
                dict(priority=number, src="all", table=table, protocol="kernel")
                for number, table in tables
            ]
        )


def _approval_routes(tool, deadline, *, browser=False):
    wanted = "lo" if browser else registry._VETH
    for family in ("-4", "-6"):
        rows = _ip(tool, deadline, family, "route", "show", "table", "all")
        main = []
        for row in rows:
            if row.get("table") == "local":
                protocol.require(
                    row.get("dev") in ("lo", wanted)
                    and row["type"] in ("local", "broadcast")
                    and "gateway" not in row
                    and "nexthops" not in row
                )
            else:
                main.append(row)
        if browser or family == "-6":
            protocol.require(not main)
        else:
            protocol.require(len(main) in (1, 2))
            routes = {row["dst"]: row for row in main}
            protocol.require(
                len(routes) == len(main)
                and set(routes) == {_NETWORK, "default"}
                and all(row["dev"] == wanted and "nexthops" not in row for row in main)
                and routes[_NETWORK].get("scope") == "link"
            )
            protocol.require(routes["default"].get("gateway") == registry._PEER)


def _peer_neighbor(tool, deadline, interface, peer, mac):
    neighbors = _ip(tool, deadline, "-4", "neigh", "show", "dev", interface)
    protocol.require(len(neighbors) == 1)
    row = neighbors[0]
    protocol.require(
        row["dst"] == peer
        and row["lladdr"] == mac
        and row["state"] == ["PERMANENT"]
        and not row.get("proxy")
    )


def _basic_approval(topology, tool, deadline, *, route):
    topology.namespaces()
    _no_forward()
    _read_sys(f"ipv6/conf/{registry._VETH}/disable_ipv6", b"1\n")
    links = _interfaces(_ip(tool, deadline, "link", "show"), {"lo", registry._VETH})
    _veth(
        links[registry._VETH],
        topology.approval_index,
        topology.guardian_index,
        topology.approval_mac,
    )
    _peer_namespace(topology.guardian, links[registry._VETH], deadline)
    if route:
        _address(tool, deadline, registry._VETH, registry._LOCAL)
        _rules(tool, deadline)
        _approval_routes(tool, deadline)
        _peer_neighbor(
            tool, deadline, registry._VETH, registry._PEER, topology.guardian_mac
        )


def _basic_guardian(topology, tool, nft, deadline):
    protocol.require(
        egress._network(Path("/proc/thread-self/ns/net"))
        == egress._net_identity(topology.guardian)
    )
    _no_forward()
    private = guardian._PRIVATE_INTERFACE
    _read_sys(f"ipv6/conf/{private}/disable_ipv6", b"1\n")
    links = _interfaces(
        _ip(tool, deadline, "link", "show"), {"lo", private, topology.uplink}
    )
    _veth(
        links[private],
        topology.guardian_index,
        topology.approval_index,
        topology.guardian_mac,
    )
    _peer_namespace(topology.approval, links[private], deadline)
    protocol.require(links[topology.uplink]["ifindex"] == topology.uplink_index)
    _address(tool, deadline, private, registry._PEER)
    _rules(tool, deadline)
    _peer_neighbor(tool, deadline, private, registry._LOCAL, topology.approval_mac)
    for target, device in (
        (registry._LOCAL, private),
        (topology.resolver, topology.uplink),
    ):
        routes = _ip(tool, deadline, "-4", "route", "get", target)
        protocol.require(len(routes) == 1 and routes[0]["dev"] == device)
    routes = _ip(tool, deadline, "-4", "route", "show", "table", "all")
    nonlocal_routes = [row for row in routes if row.get("table") != "local"]
    protocol.require(
        len(nonlocal_routes) == 3
        and {row["dst"] for row in nonlocal_routes}
        == {"default", _UPLINK_NETWORK, _NETWORK}
    )
    for row in nonlocal_routes:
        device = private if row["dst"] == _NETWORK else topology.uplink
        protocol.require(row["dev"] == device and "nexthops" not in row)
        if row["dst"] == "default":
            protocol.require(row.get("gateway") == _UPLINK_GATEWAY)
        else:
            protocol.require(row.get("scope") == "link" and "gateway" not in row)
    protocol.require(
        all(
            row.get("table") == "local" and row.get("dev") == "lo"
            for row in _ip(tool, deadline, "-6", "route", "show", "table", "all")
        )
    )
    protocol.require(not nft.run(("-n", "list", "ruleset"), deadline, limit=8192))


@contextmanager
def _leaf(deadline, *, approval=False):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    prefix = "ocbox-studio-approve-" if approval else "ocbox-studio-pasta-"
    name = prefix + os.urandom(16).hex()
    with ExitStack() as files:
        root = os.open(registry._CGROUP_ROOT, flags)
        files.callback(os.close, root)
        protocol.Wire.remaining(deadline)
        protocol.require(os.stat("/proc/thread-self/ns/cgroup").st_ino == 0xEFFFFFFB)
        with open(f"/proc/self/fdinfo/{root}", "rb") as handle:
            matches = re.findall(rb"^mnt_id:\t([0-9]+)$", handle.read(4097), re.M)
        with open("/proc/self/mountinfo", "rb") as handle:
            raw = handle.read(128 * 1024 + 1)
        protocol.require(len(matches) == 1 and len(raw) <= 128 * 1024)
        row = [
            line.split()
            for line in raw.splitlines()
            if line.startswith(matches[0] + b" ")
        ]
        protocol.require(
            len(row) == 1
            and row[0][3:5] == [b"/", b"/sys/fs/cgroup"]
            and b"rw" in row[0][5].split(b",")
            and row[0][row[0].index(b"-") + 1] == b"cgroup2"
            and registry._private_root_owned(os.fstat(root))
        )
        os.mkdir(name, mode=0o755 if approval else 0o700, dir_fd=root)
        fd = None
        retired = False

        def remove():
            nonlocal retired
            if retired:
                return
            protocol.require(
                fd is not None
                and not registry._leaf_read(fd, "cgroup.procs")
                and not registry._leaf_read(fd, "cgroup.threads")
                and os.path.samestat(
                    os.stat(name, dir_fd=root, follow_symlinks=False), os.fstat(fd)
                )
            )
            os.rmdir(name, dir_fd=root)
            try:
                os.stat(name, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                retired = True
                return
            raise protocol.Unverified()

        try:
            fd = os.open(name, flags, dir_fd=root)
            files.callback(os.close, fd)
            if approval:
                os.fchmod(fd, 0o755)
            protocol.require(
                registry._private_root_owned(os.fstat(fd))
                and os.fstat(fd).st_gid == 0
                and not os.fstat(fd).st_mode & (0o022 if approval else 0o077)
                and registry._leaf_read(fd, "cgroup.type") == b"domain\n"
                and not registry._leaf_read(fd, "cgroup.procs")
                and not registry._leaf_read(fd, "cgroup.threads")
                and registry._leaf_read(fd, "cgroup.events")
                == b"populated 0\nfrozen 0\n"
            )
            yield name, fd, remove
        finally:
            # No task signals or forced cleanup via this cgroup. A populated
            # leaf remains physical evidence and makes cleanup unverified.
            if fd is not None:
                remove()


@dataclass(frozen=True, slots=True, repr=False)
class RegistryLink:
    leaf: str
    approval_ns: int
    browser_ns: int
    interface: int
    control: socket.socket
    guardian: egress.HeldProcess
    topology: Callable
    witness: cutoff.Cutoff
    nft: _Executable
    retire_leaf: Callable
    early: bool = False


class IsolatedLink:
    """Keep the exact guest link and cgroup through one approval attempt."""

    def __init__(self, topology, *, ip_sha256, nft_sha256):
        self.topology = topology
        self.ip_sha256, self.nft_sha256 = ip_sha256, nft_sha256
        self._used = False
        self._early = None

    @contextmanager
    def initial_deny(self, *, deadline_ns):
        """Install the stage fence with empty permissions before any case child."""
        registry._require_verified_supervisor(registry.FenceUnverified)
        registry._require_guest_root()
        protocol.require(not self._used and self._early is None)
        with ExitStack() as files:
            topology = self.topology.retain(files)
            ip = _pin_executable(files, _IP, self.ip_sha256, deadline_ns)
            nft = _pin_executable(files, registry._NFT, self.nft_sha256, deadline_ns)
            _basic_approval(topology, ip, deadline_ns, route=True)
            self._browser(topology, ip, nft, deadline_ns)

            def check_guardian():
                guest.join_network(topology.guardian)
                _basic_guardian(topology, ip, nft, deadline_ns)

            with guest.child(
                check_guardian,
                keep=(topology.guardian, topology.approval, ip.fd, nft.fd),
                deadline_ns=deadline_ns,
            ) as task:
                guest.reap(task, deadline_ns)
            leaf, cgroup, _ = files.enter_context(_leaf(deadline_ns))
            rules = registry._Rules(leaf, os.fstat(cgroup).st_ino, witness=True)

            def check(*, deadline_ns):
                _basic_approval(topology, ip, deadline_ns, route=True)
                _check_empty_leaf(leaf, cgroup)
                rules.readback(
                    nft.run(("-n", "-T", "-y", "list", "ruleset"), deadline_ns), 0, 0
                )
                return True

            protocol.require(not nft.run(("-n", "list", "ruleset"), deadline_ns))
            protocol.require(
                not nft.run(
                    ("-f", "-"),
                    deadline_ns,
                    input_bytes=rules.install().encode("ascii"),
                )
            )
            check(deadline_ns=deadline_ns)
            self._early = topology, ip, nft, leaf, cgroup, check
            try:
                yield check
            finally:
                self._early = None
                # The disposable approval namespace retains default deny
                # even if successful cleanup cannot be proved.
                check(deadline_ns=deadline_ns)

    @contextmanager
    def __call__(self, *, deadline_ns, approval):
        registry._require_verified_supervisor(registry.FenceUnverified)
        registry._require_guest_root()
        protocol.require(not self._used and type(self.topology) is Topology)
        self._used = True
        with ExitStack() as files:
            protocol.require(self._early is not None)
            topology, ip, nft, leaf, cgroup, initial = self._early
            initial(deadline_ns=deadline_ns)
            packet = files.enter_context(
                self._packet_monitor(topology, ip, nft, deadline_ns, approval)
            )
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            files.enter_context(parent)
            files.enter_context(child)
            parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            parent_pid = os.getpid()

            def serve():
                guest.join_network(topology.guardian)
                _basic_guardian(topology, ip, nft, deadline_ns)
                guest.lock_network_configuration()
                guardian.serve(
                    child,
                    parent=parent_pid,
                    namespace=topology.guardian,
                    private_ifindex=topology.guardian_index,
                    uplink=topology.uplink,
                    uplink_ifindex=topology.uplink_index,
                    resolver=topology.resolver,
                    deadline_ns=deadline_ns,
                    witnesses=True,
                )

            task = files.enter_context(
                guest.child(
                    serve,
                    deadline_ns=deadline_ns,
                    keep=(
                        child.fileno(),
                        ip.fd,
                        nft.fd,
                        self.topology.initial_net,
                        self.topology.userns,
                        self.topology.approval,
                        self.topology.guardian,
                        self.topology.browser,
                        topology.guardian,
                        topology.approval,
                    ),
                )
            )
            child.close()

            def check():
                approval.idle()
                process = task._live()
                protocol.require(
                    egress._network(process / "ns/net")
                    == egress._net_identity(topology.guardian)
                )
                protocol.Wire.remaining(deadline_ns)

            def new(port, *, leaf):
                return cutoff._new_leaf_socket(
                    port, cgroup if leaf else None, deadline_ns, check
                )

            witness = cutoff.Cutoff(
                files,
                cutoff._Packets(
                    packet,
                    guardian._PRIVATE_INTERFACE,
                    macs=bytes.fromhex(
                        (topology.guardian_mac + topology.approval_mac).replace(":", "")
                    ),
                ),
                new,
                check,
                deadline_ns,
            )

            def recheck():
                # This recheck must also work after the stage cutoff, during
                # the remaining review/fixture budget and final offline probe.
                _basic_approval(
                    topology, ip, monotonic_ns() + protocol.SECOND, route=False
                )

            def retire():
                _check_empty_leaf(leaf, cgroup)

            yield RegistryLink(
                leaf,
                topology.approval,
                topology.browser,
                topology.approval_index,
                parent,
                task,
                recheck,
                witness,
                nft,
                retire,
                True,
            )

    @staticmethod
    def _browser(topology, ip, nft, deadline):
        def check():
            guest.join_network(topology.browser)
            _no_forward()
            _interfaces(_ip(ip, deadline, "link", "show"), {"lo"})
            _approval_routes(ip, deadline, browser=True)
            protocol.require(
                not nft.run(("-n", "list", "ruleset"), deadline, limit=8192)
            )

        with guest.child(
            check, keep=(topology.browser, ip.fd, nft.fd), deadline_ns=deadline
        ) as task:
            guest.reap(task, deadline)

    @staticmethod
    @contextmanager
    def _packet_monitor(topology, ip, nft, deadline, approval):
        with ExitStack() as files:
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            files.enter_context(parent)
            files.enter_context(child)
            parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)

            def capture():
                guest.join_network(topology.guardian)
                _basic_guardian(topology, ip, nft, deadline)
                # Passive Ethernet receive only; this descriptor never has a
                # send path in any worker. Packet loss refuses the witness.
                with socket.socket(
                    socket.AF_PACKET, socket.SOCK_RAW, socket.htons(cutoff._IP)
                ) as packet:
                    packet.bind((guardian._PRIVATE_INTERFACE, cutoff._IP))
                    packet.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
                    cutoff.install_witness_filter(packet)
                    guest.send_fd(child, b"P", packet.fileno())

            task = files.enter_context(
                guest.child(
                    capture,
                    deadline_ns=deadline,
                    keep=(
                        child.fileno(),
                        topology.guardian,
                        topology.approval,
                        ip.fd,
                        nft.fd,
                    ),
                )
            )
            child.close()
            fd = guest.receive_fd(parent, task.pid, b"P", deadline, approval.idle)
            packet = files.enter_context(socket.socket(fileno=fd))
            guest.reap(task, deadline)
            protocol.require(
                packet.family == socket.AF_PACKET
                and packet.type == socket.SOCK_RAW
                and packet.getsockname()[0] == guardian._PRIVATE_INTERFACE
            )
            packet.setblocking(False)
            yield packet


def _check_empty_leaf(name, fd):
    protocol.require(
        os.path.samestat((registry._CGROUP_ROOT / name).lstat(), os.fstat(fd))
        and registry._leaf_read(fd, "cgroup.events") == b"populated 0\nfrozen 0\n"
        and not registry._leaf_read(fd, "cgroup.procs")
        and not registry._leaf_read(fd, "cgroup.threads")
    )
