"""Offline candidate nftables fence for a disposable-guest pasta link.

The public entry point refuses before touching the network. The following
deployment contract describes the missing supervisor, not evidence that the
candidate has been exercised against stock Podman and the guest kernel.

The privileged supervisor creates the approval namespace in the initial user
namespace. It has only loopback and a private veth, with the guardian as the
sole peer, no forwarding/NAT at the peer and no inherited network descriptors.
The approval's private mount namespace has exactly the guardian as the first
IPv4 nameserver. Stock Podman and pasta run there; the browsers and decline
never enter it. This component must run in that approval network namespace.

The supervisor traces the known stock attach's children from birth. It must
call capture() at the *first* stock pasta PTRACE_EVENT_EXEC, before releasing
the stop, and record_daemon_fork() at its held PTRACE_EVENT_FORK. Use an audited
stock non-AVX2 CPU profile so pasta does not switch executables. The cgroup is
a fresh, non-delegated, root-owned top-level leaf in the initial cgroup
namespace. Neither the leaf nor the private netns is reused after any outcome.
Use one absolute monotonic deadline for the fence and guardian, bounded by
the original production stage/outer case budget and never refreshed.

Only the separate conversion_registry_guardian can reach the public network.
Its exact process must acknowledge the listening socket before TCP admission;
the guardian releases held DNS and serves only after verified policy readback.
The nftables sets cut off even established private traffic when they expire.
close() removes both permissions, observes the guardian exit, and leaves the
default-deny chains installed until the supervisor destroys the namespace.
The witness-only permission is bounded to a single local TCP tuple after
TLS/DNS withdrawal and cleared before guardian reap and probe admission.
"""

from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
import ctypes
from dataclasses import replace
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import subprocess
from time import monotonic_ns

from . import conversion_stage_egress as stage_egress


_NFT = Path("/usr/sbin/nft")
_CGROUP_ROOT = Path("/sys/fs/cgroup")
_LEAF = re.compile(r"ocbox-studio-pasta-[0-9a-f]{32}")
_VETH = "ocbstage0"
_LOCAL = "198.18.11.2"
_PEER = "198.18.11.1"
_TABLE = "ocbox_studio"
_REFUSAL = "conversion-registry-fence-unverified"
_PROOF_UNAVAILABLE = "conversion-registry-egress-proof-unavailable"
_EXEC_STOP = (4 << 16) | (5 << 8) | 0x7F  # PTRACE_EVENT_EXEC, SIGTRAP, stopped.
_FORK_STOP = (1 << 16) | (5 << 8) | 0x7F  # PTRACE_EVENT_FORK, SIGTRAP, stopped.
_NS = 1_000_000_000
_COMMAND_TIME = 1
_DNS_SECONDS = 30  # Local queue only. The guardian separately bounds lookup hold.
_MAX_SECONDS = 600
_HOLD_NS = 5 * _NS
_TIMED = struct.Struct("!cQ")
_TOKEN_BYTES = 16
_WITNESS_PORTS = (49821, 49822, 49823, 49824)
_WITNESS_TOKEN = 16
_CREDENTIALS = struct.Struct("=3i")
_FD = struct.Struct("=i")


class FenceUnverified(ValueError):
    """Fixed refusal without process, route or firewall output."""


def _require(ok):
    if not ok:
        raise FenceUnverified(_REFUSAL)


_DEPLOYMENT = ContextVar("studio_conversion_deployment", default=None)


def _require_verified_supervisor(refusal):
    verifier = _DEPLOYMENT.get()
    try:
        _require(verifier is not None and verifier() is True)
    except (OSError, ValueError):
        raise refusal(_PROOF_UNAVAILABLE) from None


def _require_guest_root():
    _require(
        os.getuid() == os.geteuid() == 0
        and not any(os.path.lexists(p) for p in ("/.dockerenv", "/run/.containerenv"))
        and os.environ.get("OC_BOX_CONTAINER") != "1"
        and all(
            os.path.samefile(f"/proc/thread-self/ns/{name}", f"/proc/1/ns/{name}")
            for name in ("user", "cgroup")
        )
    )


def _control_packet(wire, size, sender, *, files=None, rights=0):
    """Read one fixed frame from the exact process on the private socketpair."""
    ancillary_size = socket.CMSG_SPACE(_CREDENTIALS.size)
    if rights:
        ancillary_size += socket.CMSG_SPACE(rights * _FD.size)
    with ExitStack() as received:
        packet, ancillary, flags, _ = wire.recvmsg(
            size + 1,
            ancillary_size,
            socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
        )
        credentials = []
        descriptors = []
        unexpected = False
        for level, kind, value in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                for (fd,) in _FD.iter_unpack(value):
                    received.callback(os.close, fd)
                    descriptors.append(fd)
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                credentials.append(value)
            else:
                unexpected = True
        _require(
            len(packet) == size
            and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and not unexpected
            and credentials == [_CREDENTIALS.pack(sender, os.getuid(), os.getgid())]
            and len(descriptors) == rights
        )
        if descriptors:
            files.enter_context(received.pop_all())
    return packet, descriptors


class _Rules:
    def __init__(self, leaf, inode, *, witness=False):
        _require(type(leaf) is str and _LEAF.fullmatch(leaf))
        self.leaf = leaf
        self.inode = inode
        self.witness = witness

    def _base(self, cgroup, *, counters_first=False):
        yield f"table inet {_TABLE} {{"

        def emit_sets():
            for name in self._permissions():
                yield from (
                    f"set {name} {{",
                    "type ipv4_addr",
                    "size 1",
                    "flags timeout",
                    "}",
                )

        def emit_counters():
            if self.witness:
                for name in ("early", "established", "fresh", "control"):
                    yield f"counter {name} {{"
                    yield "packets 0 bytes 0"
                    yield "}"

        if counters_first:
            yield from emit_counters()
            yield from emit_sets()
        else:
            yield from emit_sets()
            yield from emit_counters()
        for chain, interface in (("output", "oifname"), ("input", "iifname")):
            yield f"chain {chain} {{"
            yield f"type filter hook {chain} priority -300; policy drop;"
            yield f'{interface} "lo" accept'
            for name, protocol, port in (("dns", "udp", 53), ("tls", "tcp", 443)):
                if chain == "output":
                    packet = (
                        f"ip saddr {_LOCAL} ip daddr @{name} {protocol} dport {port} "
                        f"socket cgroupv2 level 1 {cgroup}"
                    )
                else:
                    packet = (
                        f"ip saddr @{name} ip daddr {_LOCAL} {protocol} sport {port}"
                    )
                if self.witness and name == "tls":
                    # The diagnostic outside-leaf source port is reserved
                    # exclusively for the short, local-only control window.
                    side = "sport" if chain == "output" else "dport"
                    packet += f" tcp {side} != {_WITNESS_PORTS[3]}"
                yield f'{interface} "{_VETH}" {packet} accept'
            if self.witness and chain == "output":
                yield (
                    f'{interface} "{_VETH}" ip saddr {_LOCAL} ip daddr @witness '
                    f'tcp sport {_WITNESS_PORTS[3]} tcp dport 443 counter name "control" accept'
                )
            elif self.witness:
                yield (
                    f'{interface} "{_VETH}" ip saddr @witness ip daddr {_LOCAL} '
                    f"tcp sport 443 tcp dport {_WITNESS_PORTS[3]} accept"
                )
            if self.witness:
                for name, port in zip(
                    ("early", "established", "fresh", "control"), _WITNESS_PORTS
                ):
                    if chain == "output":
                        packet = f"ip saddr {_LOCAL} ip daddr {_PEER} tcp sport {port} tcp dport 443"
                        if name != "control":
                            packet += f" socket cgroupv2 level 1 {cgroup}"
                        suffix = (
                            ' counter name "' + name + '"' if name != "control" else ""
                        )
                        yield f'{interface} "{_VETH}" {packet}{suffix} drop'
                    else:
                        yield (
                            f'{interface} "{_VETH}" ip saddr {_PEER} ip daddr {_LOCAL} '
                            f"tcp sport 443 tcp dport {port} drop"
                        )
            yield "}"
        yield from (
            "chain forward {",
            "type filter hook forward priority -300; policy drop;",
            "}",
        )
        yield "}"

    def _permissions(self):
        return ("dns", "tls", "witness") if self.witness else ("dns", "tls")

    def install(self):
        return "\n".join(self._base(f'"{self.leaf}"')) + "\n"

    def update(self, dns, tls, control=0):
        lines = []
        _require(not control or self.witness)
        for name, seconds in zip(self._permissions(), (dns, tls, control)):
            _require(type(seconds) is int and 0 <= seconds <= _MAX_SECONDS)
            lines.append(f"flush set inet {_TABLE} {name}")
            if seconds:
                lines.append(
                    f"add element inet {_TABLE} {name} {{ {_PEER} timeout {seconds}s }}"
                )
        return "\n".join(lines) + "\n"

    def readback(self, raw, dns, tls, control=0):
        # Compare the complete numeric ruleset, including the drop policies.
        # The stock printer may show the cgroup path or the kernel inode ID.
        # Numeric time printout truncates to seconds. A lease below the least
        # readable positive TTL cannot authorize a handoff.
        observed = []
        found = {}
        counted = set()
        counters = {}
        current_counter = None
        current_set = None
        for line in raw.decode("ascii").splitlines():
            line = " ".join(line.split())
            if not line:
                continue
            if line in {f"set {name} {{" for name in self._permissions()}:
                current_set = line.split()[1]
            if self.witness and line.startswith("counter ") and line.endswith(" {"):
                current_counter = line.split()[1]
                _require(
                    current_counter in ("early", "established", "fresh", "control")
                )
            if current_counter is not None and line.startswith("packets "):
                match = re.fullmatch(r"packets ([0-9]{1,20}) bytes ([0-9]{1,20})", line)
                _require(match and current_counter not in counters)
                counters[current_counter] = tuple(map(int, match.groups()))
                line = "packets 0 bytes 0"
            if line == "}":
                current_set = None
                current_counter = None
            if line == "size 1 # count 1":
                _require(
                    current_set in self._permissions() and current_set not in counted
                )
                counted.add(current_set)
                line = "size 1"
            if line.startswith("elements"):
                match = re.fullmatch(
                    rf"elements = \{{ {re.escape(_PEER)} timeout (\d+)s expires (\d+)s \}}",
                    line,
                )
                _require(
                    match
                    and current_set in self._permissions()
                    and current_set not in found
                )
                timeout, expires = map(int, match.groups())
                _require(0 < expires <= timeout)
                found[current_set] = timeout
                continue
            observed.append(line)
        expected = [line.rstrip(";") for line in self._base(f'"{self.leaf}"')]
        expected_variants = (
            (
                expected,
                [
                    line.rstrip(";")
                    for line in self._base(f'"{self.leaf}"', counters_first=True)
                ],
            )
            if self.witness
            else (expected,)
        )
        observed = [
            line.replace(
                f"socket cgroupv2 level 1 {self.inode} ",
                f'socket cgroupv2 level 1 "{self.leaf}" ',
            ).rstrip(";")
            for line in observed
        ]
        _require(observed in expected_variants)
        _require(
            found
            == {
                name: seconds
                for name, seconds in zip(self._permissions(), (dns, tls, control))
                if seconds
            }
            and counted <= found.keys()
        )
        _require(
            not self.witness
            or counters.keys() == {"early", "established", "fresh", "control"}
        )
        return counters


def _nft(*args, script=None):
    result = subprocess.run(
        [str(_NFT), *args],
        input=None if script is None else script.encode("ascii"),
        stdin=subprocess.DEVNULL if script is None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd="/",
        env={"PATH": os.defpath, "LC_ALL": "C"},
        timeout=_COMMAND_TIME,
        check=False,
    )
    _require(result.returncode == 0 and len(result.stdout) <= 8192)
    return result.stdout


def _leaf_read(fd, name):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
        value = stream.read(4097)
    _require(len(value) <= 4096)
    return value


def _private_root_owned(info):
    return info.st_uid == 0 and not info.st_mode & 0o022


def _pasta_resolver(proc):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(proc / "root/etc/resolv.conf", flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        expected = f"nameserver {_PEER}\n".encode("ascii")
        return (
            stat.S_ISREG(info.st_mode)
            and _private_root_owned(info)
            and stream.read(len(expected) + 1) == expected
        )


def _stock_exec_stop(pid, wait_status):
    if wait_status != _EXEC_STOP:
        return False
    info = ctypes.create_string_buffer(128)  # Linux siginfo_t, fixed UAPI size.
    ptrace = ctypes.CDLL(None, use_errno=True).ptrace
    return (
        ptrace(0x4202, pid, None, ctypes.byref(info)) == 0  # PTRACE_GETSIGINFO
        and struct.unpack_from("=iii", info) == (signal.SIGTRAP, 0, (4 << 8) | 5)
    )


def _forked_pid(pid, wait_status):
    _require(wait_status == _FORK_STOP)
    ptrace = ctypes.CDLL(None, use_errno=True).ptrace
    info = ctypes.create_string_buffer(128)
    child = ctypes.c_ulong()
    _require(
        ptrace(0x4202, pid, None, ctypes.byref(info)) == 0  # PTRACE_GETSIGINFO
        and struct.unpack_from("=iii", info) == (signal.SIGTRAP, 0, (1 << 8) | 5)
        and ptrace(0x4201, pid, None, ctypes.byref(child)) == 0  # PTRACE_GETEVENTMSG
        and 1 < child.value < 2**31
        and child.value != pid
    )
    return child.value


class _Fence:
    def __init__(
        self,
        files,
        leaf,
        fd,
        upstream,
        browser,
        interface,
        deadline_ns,
        wire,
        guardian,
        *,
        topology=None,
        executable=None,
    ):
        self._files = files
        self._leaf, self._fd = leaf, fd
        self._upstream, self._browser = upstream, browser
        self._interface = interface
        self._deadline_ns = deadline_ns
        self._wire = wire
        self._guardian = guardian
        self._topology = topology
        self._nft_executable = executable
        self._rules = _Rules(leaf, os.fstat(fd).st_ino, witness=topology is not None)
        self._expected = self._attach = self._podman_stamp = self._pasta_stamp = None
        self._dns_seconds = 0
        self._capture_attempted = self._activation_attempted = False
        self._closed = self._revoked = False
        self._active_binding = None
        self._guardian_status = None
        self._first_pasta = self._daemon = None
        self._launcher_attach = None
        self._withdrawn = False
        self._control_seconds = 0
        self._held = None

    def active_binding(self, binding):
        _require(
            self._active_binding is binding and not self._closed and not self._withdrawn
        )

    def withdraw_live(self, binding, *, deadline_ns):
        """Cut traffic while the guardian and original traffic subjects are live."""
        self.active_binding(binding)
        _require(deadline_ns == self._deadline_ns and monotonic_ns() < deadline_ns)
        self._guardian._live()
        binding.recheck()
        if self._rules.witness:
            self._control_seconds = self._seconds(8)
            self._set(control=self._control_seconds)
        else:
            self._set()
        self._withdrawn = True
        self._guardian._live()
        binding.recheck()
        _require(monotonic_ns() < deadline_ns)

    def verify_denied(self):
        self._readback()

    def verify_empty_leaf(self):
        self._scope()
        _require(not _leaf_read(self._fd, "cgroup.procs"))
        _require(not _leaf_read(self._fd, "cgroup.threads"))

    def reap_guardian(self):
        """Reap this exact direct child; pidfd readability alone is exit."""
        if self._guardian_status is None:
            _require(self._closed and self._guardian._exited())
            status = os.waitid(
                os.P_PIDFD, self._guardian.pidfd, os.WEXITED | os.WNOHANG
            )
            _require(status is not None and status.si_pid == self._guardian.pid)
            self._guardian_status = status
        return self._guardian_status

    def close_and_reap(self):
        try:
            self.close()
        finally:
            self.reap_guardian()

    def _scope(self):
        _require(
            stage_egress._network(Path("/proc/thread-self/ns/net"))
            == stage_egress._net_identity(self._upstream)
            != stage_egress._net_identity(self._browser)
            and dict(socket.if_nameindex()) == {1: "lo", self._interface: _VETH}
            and os.path.samestat(
                os.fstat(self._fd),
                (_CGROUP_ROOT / self._leaf).stat(follow_symlinks=False),
            )
            and _leaf_read(self._fd, "cgroup.type") == b"domain\n"
            and _leaf_read(self._fd, "cgroup.stat").splitlines()[:1]
            == [b"nr_descendants 0"]
        )
        if self._topology is not None:
            self._topology()

    def _readback(self, dns=0, tls=0, control=0):
        self._scope()
        return self._rules.readback(
            self._native("-n", "-T", "-y", "list", "ruleset"), dns, tls, control
        )

    def _native(self, *args, script=None):
        if self._nft_executable is None:
            return _nft(*args, script=script)
        return self._nft_executable.run(
            args,
            monotonic_ns() + _NS,
            limit=8192,
            input_bytes=None if script is None else script.encode("ascii"),
        )

    def cutoff_counters(self):
        """Kernel evidence in addition to the independently observed peer packets."""
        _require(self._rules.witness)
        return self._readback(control=self._control_seconds)

    def _set(self, dns=0, tls=0, control=0):
        self._scope()
        _require(
            not self._native("-f", "-", script=self._rules.update(dns, tls, control))
        )
        self._readback(dns, tls, control)

    def _seconds(self, maximum):
        # Reserve time for the transaction; no refresh and no rounding up.
        remaining = self._deadline_ns - monotonic_ns()
        seconds = min(maximum, remaining // _NS - _COMMAND_TIME)
        _require(seconds > 1)
        return seconds

    def capture(
        self,
        expected,
        attach,
        pasta,
        podman_elf,
        pasta_elf,
        *,
        wait_status,
        launcher_attach=None,
    ):
        """Move the supervised stock exec into the empty leaf before it runs.

        ``expected.init_pid`` may still be zero at this pre-start stop. All
        other stage inputs, including the independent script digest, are fixed.
        """
        _require(not (self._capture_attempted or self._closed))
        self._capture_attempted = True
        try:
            _require(
                type(expected) is stage_egress.Stage
                and type(expected.init_pid) is int
                and expected.init_pid >= 0
                and type(attach) is type(pasta) is stage_egress.HeldProcess
                and attach.pid != pasta.pid
            )
            self._readback()
            attach_proc, pasta_proc = attach._live(), pasta._live()
            attach_argv, pasta_argv = expected._commands()
            if expected._debian_pasta is not None:
                expected._debian_pasta.check(podman_elf, pasta_elf)
            podman_stamp = stage_egress._executable_stamp(os.fstat(podman_elf))
            pasta_stamp = stage_egress._executable_stamp(os.fstat(pasta_elf))
            if launcher_attach is not None:
                launcher = launcher_attach._live()
                stage_egress._field(
                    stage_egress._read(attach_proc / "status", 16384).splitlines(),
                    b"PPid:",
                    launcher_attach.pid,
                )
                _require(
                    expected._debian_pasta is not None
                    and stage_egress._argv(launcher) == attach_argv
                    and stage_egress._executable_stamp((launcher / "exe").stat())
                    == podman_stamp
                )
                self._launcher_attach = stage_egress.HeldProcess(
                    launcher_attach.pid,
                    stage_egress._retain(self._files, launcher_attach.pidfd),
                )
            status = stage_egress._read(pasta_proc / "status", 16384).splitlines()
            stage_egress._field(status, b"PPid:", attach.pid)
            stage_egress._field(status, b"TracerPid:", os.getpid())
            _require(
                _stock_exec_stop(pasta.pid, wait_status)
                and b"State:\tt (tracing stop)" in status
                and stage_egress._argv(attach_proc) == attach_argv
                and stage_egress._executable_stamp((attach_proc / "exe").stat())
                == podman_stamp
                and stage_egress._argv(pasta_proc) == pasta_argv
                and stage_egress._executable_stamp((pasta_proc / "exe").stat())
                == pasta_stamp
                and stage_egress._network(pasta_proc / "ns/net")
                == stage_egress._network(attach_proc / "ns/net")
                == stage_egress._net_identity(self._upstream)
                and _pasta_resolver(pasta_proc)
                and not _leaf_read(self._fd, "cgroup.procs")
            )
            # At the exec stop any inherited socket would predate enrollment.
            with os.scandir(pasta_proc / "fd") as files:
                for index, file in enumerate(files):
                    _require(index < 64 and not stat.S_ISSOCK(file.stat().st_mode))
            flags = os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW
            process_fd = os.open("cgroup.procs", flags, dir_fd=self._fd)
            try:
                operand = str(pasta.pid).encode("ascii")
                _require(os.write(process_fd, operand) == len(operand))
            finally:
                os.close(process_fd)
            self._member(pasta._live(), pasta.pid)
            self._attach = stage_egress.HeldProcess(
                attach.pid, stage_egress._retain(self._files, attach.pidfd)
            )
            self._first_pasta = stage_egress.HeldProcess(
                pasta.pid, stage_egress._retain(self._files, pasta.pidfd)
            )
            self._podman_stamp, self._pasta_stamp = podman_stamp, pasta_stamp
            self._dns_seconds = self._seconds(_DNS_SECONDS)
            self._set(dns=self._dns_seconds)
            self._expected = expected
        except (OSError, ValueError, subprocess.SubprocessError):
            self.close()
            raise FenceUnverified(_REFUSAL) from None

    def record_daemon_fork(self, *, wait_status):
        """Retain the daemon PID from the original pasta's held kernel fork."""
        try:
            _require(
                self._expected is not None
                and self._first_pasta is not None
                and self._daemon is None
                and not self._closed
                and monotonic_ns() < self._deadline_ns
            )
            parent = self._first_pasta
            proc = parent._live()
            pid = _forked_pid(parent.pid, wait_status)
            fd = os.pidfd_open(pid)
            self._files.callback(os.close, fd)
            daemon = stage_egress.HeldProcess(pid, fd)
            child = daemon._live()
            status = stage_egress._read(child / "status", 16384).splitlines()
            stage_egress._field(status, b"PPid:", parent.pid)
            stage_egress._field(status, b"TracerPid:", os.getpid())
            group = b"0::/" + self._leaf.encode("ascii") + b"\n"
            _require(
                b"State:\tt (tracing stop)" in status
                and stage_egress._read(proc / "cgroup", 4096) == group
                and stage_egress._read(child / "cgroup", 4096) == group
                and set(_leaf_read(self._fd, "cgroup.procs").split())
                == {str(member).encode("ascii") for member in (parent.pid, pid)}
                and monotonic_ns() < self._deadline_ns
            )
            parent._live()
            self._daemon = daemon
            return daemon
        except (OSError, ValueError, subprocess.SubprocessError):
            self.close()
            raise FenceUnverified(_REFUSAL) from None

    def _member(self, proc, pid):
        _require(
            stage_egress._read(proc / "cgroup", 4096)
            == b"0::/" + self._leaf.encode("ascii") + b"\n"
            and _leaf_read(self._fd, "cgroup.procs").split()
            == [str(pid).encode("ascii")]
        )

    def _check_handoff(self, binding, daemon, until):
        binding.recheck()
        self._member(daemon._live(), daemon.pid)
        self._guardian._live()
        _require(
            monotonic_ns() < until
            and not select.select([self._wire, self._guardian.pidfd], [], [], 0)[0]
        )

    def _wait_for_listener(self, token, until, *, approval=None):
        remaining = max(0, until - monotonic_ns())
        subjects = [self._wire, self._guardian.pidfd]
        if approval is not None:
            subjects.extend((approval.endpoint, approval.pidfd))
        ready, _, _ = select.select(subjects, [], [], remaining / _NS)
        _require(ready == [self._wire] and monotonic_ns() < until)
        packet, _ = _control_packet(self._wire, 1 + _TOKEN_BYTES, self._guardian.pid)
        _require(packet == b"L" + token)

    def hold_deadline(self):
        _require(
            not self._closed and not self._activation_attempted and self._held is None
        )
        packet, _ = _control_packet(self._wire, _TIMED.size, self._guardian.pid)
        kind, until = _TIMED.unpack(packet)
        now = monotonic_ns()
        _require(kind == b"H" and now < until <= min(self._deadline_ns, now + _HOLD_NS))
        self._held = packet
        return until

    def activate(self, binding, daemon, *, approval=None, witness=None):
        """After the initial local lookup is held, admit private TCP to the peer.

        ``daemon`` is the pidfd returned by record_daemon_fork(); discovering
        a PID by polling procfs is not a substitute. Call this
        only once the guardian's H packet is readable on the admitted wire.
        """
        admitted = False
        try:
            _require(
                not (self._activation_attempted or self._closed)
                and self._expected is not None
                and daemon is self._daemon
                and self._first_pasta is not None
                and self._first_pasta._exited()
                and (
                    witness is None
                    or type(witness) is bytes
                    and len(witness) == _WITNESS_TOKEN
                )
                and (self._rules.witness == (witness is not None))
            )
            self._activation_attempted = True
            if approval is not None:
                approval.idle()
            self._guardian._live()
            packet = self._held
            if packet is None:
                packet, _ = _control_packet(self._wire, _TIMED.size, self._guardian.pid)
            kind, until = _TIMED.unpack(packet)
            now = monotonic_ns()
            _require(
                kind == b"H" and now < until <= min(self._deadline_ns, now + _HOLD_NS)
            )
            _require(
                type(binding) is stage_egress._Binding
                and type(daemon) is stage_egress.HeldProcess
                and binding.expected.init_pid == binding.stage.pid > 0
                and self._expected.init_pid in (0, binding.stage.pid)
                and replace(binding.expected, init_pid=self._expected.init_pid)
                == self._expected
                and binding.attach.pid == self._attach.pid
                and os.path.samestat(
                    os.fstat(binding.attach.pidfd), os.fstat(self._attach.pidfd)
                )
                and binding.attach._live() == self._attach._live()
                and (
                    binding.launcher_attach is self._launcher_attach
                    or (
                        binding.launcher_attach is not None
                        and self._launcher_attach is not None
                        and binding.launcher_attach.pid == self._launcher_attach.pid
                        and os.path.samestat(
                            os.fstat(binding.launcher_attach.pidfd),
                            os.fstat(self._launcher_attach.pidfd),
                        )
                    )
                )
                and binding.pasta.pid == daemon.pid
                and os.path.samestat(
                    os.fstat(binding.pasta.pidfd), os.fstat(daemon.pidfd)
                )
                and binding.pasta._live() == daemon._live()
                and stage_egress._executable_stamp(os.fstat(binding.podman_elf))
                == self._podman_stamp
                and stage_egress._executable_stamp(os.fstat(binding.pasta_elf))
                == self._pasta_stamp
                and stage_egress._net_identity(binding.upstream)
                == stage_egress._net_identity(self._upstream)
                and stage_egress._net_identity(binding.browser)
                == stage_egress._net_identity(self._browser)
            )
            self._readback(dns=self._dns_seconds)
            self._check_handoff(binding, daemon, until)
            if approval is not None:
                approval.idle()
            subjects = (binding.owner, binding.attach, binding.stage, binding.pasta)
            rights = struct.pack("=4i", *(process.pidfd for process in subjects))
            token = os.urandom(_TOKEN_BYTES)
            grant = b"G" + token + (witness or b"")
            _require(
                self._wire.sendmsg(
                    [grant],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)],
                    socket.MSG_DONTWAIT,
                )
                == len(grant)
            )
            if approval is None:
                self._wait_for_listener(token, until)
            else:
                self._wait_for_listener(token, until, approval=approval)
            seconds = self._seconds(_MAX_SECONDS)
            # The firewall update and readback each have one command budget.
            self._check_handoff(binding, daemon, until - 2 * _COMMAND_TIME * _NS)
            self._set(dns=seconds, tls=seconds)
            self._check_handoff(binding, daemon, until)
            if approval is not None:
                approval.idle()
            _require(
                self._wire.send(b"C" + token, socket.MSG_DONTWAIT) == 1 + _TOKEN_BYTES
            )
            self._guardian._live()
            self._active_binding = binding
            admitted = True
        except (OSError, ValueError, struct.error, subprocess.SubprocessError):
            raise FenceUnverified(_REFUSAL) from None
        finally:
            if not admitted:
                self.close()

    def close(self):
        """Revoke both existing and new flows and verify the retained deny rules."""
        if self._revoked:
            return
        self._closed = True
        try:
            try:
                # EOF stops the guardian before we wait for kernel readback.
                self._wire.shutdown(socket.SHUT_WR)
            except OSError:
                if not self._guardian._exited():
                    signal.pidfd_send_signal(self._guardian.pidfd, signal.SIGKILL)
            finally:
                # Even a failed emergency signal cannot skip closing the
                # private grant when the exact namespace remains verifiable.
                try:
                    self._scope()
                    self._set()
                finally:
                    if not select.select([self._guardian.pidfd], [], [], 1)[0]:
                        signal.pidfd_send_signal(self._guardian.pidfd, signal.SIGKILL)
                        _require(select.select([self._guardian.pidfd], [], [], 1)[0])
                    _require(self._guardian._exited())
            self._readback()
        except (OSError, ValueError, subprocess.SubprocessError):
            raise FenceUnverified(_REFUSAL) from None
        self._revoked = True


@contextmanager
def kernel_fence(
    *,
    leaf,
    upstream,
    browser,
    interface,
    deadline_ns,
    control,
    guardian,
    approval=None,
    topology=None,
    executable=None,
    early=False,
):
    """Refuse until a verified supervisor can safely install default deny."""
    _require_verified_supervisor(FenceUnverified)
    with ExitStack() as stack:
        try:
            _require_guest_root()
            _require(
                _LEAF.fullmatch(leaf)
                and type(interface) is int
                and interface > 1
                and type(deadline_ns) is int
                and monotonic_ns() < deadline_ns <= monotonic_ns() + _MAX_SECONDS * _NS
                and control.family == socket.AF_UNIX
                and control.type == socket.SOCK_SEQPACKET
                and control.getsockname() == control.getpeername() == ""
                and control.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
                and type(guardian) is stage_egress.HeldProcess
            )
            nft = _NFT.lstat()
            _require(stat.S_ISREG(nft.st_mode) and _private_root_owned(nft))
            flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(_CGROUP_ROOT / leaf, flags)
            stack.callback(os.close, fd)
            _require(_private_root_owned(os.fstat(fd)))
            for name in ("cgroup.procs", "cgroup.threads"):
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                _require(stat.S_ISREG(info.st_mode) and _private_root_owned(info))
            if topology is not None:
                _require(executable is not None and not os.fstat(fd).st_mode & 0o077)
            upstream_copy = stage_egress._retain(stack, upstream)
            browser_copy = stage_egress._retain(stack, browser)
            guard = stage_egress.HeldProcess(
                guardian.pid, stage_egress._retain(stack, guardian.pidfd)
            )
            status = stage_egress._read(guard._live() / "status", 16384).splitlines()
            stage_egress._field(status, b"PPid:", os.getpid())
            wire = stack.enter_context(control.dup())
            if approval is not None:
                approval.idle()
            fence = _Fence(
                stack,
                leaf,
                fd,
                upstream_copy,
                browser_copy,
                interface,
                deadline_ns,
                wire,
                guard,
                topology=topology,
                executable=executable,
            )
            fence._scope()
            _require(not _leaf_read(fd, "cgroup.procs"))
            stack.callback(fence.close_and_reap)
            if not early:
                _require(not fence._native("-n", "list", "ruleset"))
                _require(not fence._native("-f", "-", script=fence._rules.install()))
            fence._readback()
            watched = [wire, guard.pidfd]
            if approval is not None:
                watched.extend((approval.endpoint, approval.pidfd))
            ready = select.select(
                watched, [], [], max(0, deadline_ns - monotonic_ns()) / _NS
            )[0]
            _require(ready == [wire] and monotonic_ns() < deadline_ns)
            packet, _ = _control_packet(wire, _TIMED.size, guard.pid)
            _require(packet == _TIMED.pack(b"R", deadline_ns))
            guard._live()
        except (
            AttributeError,
            OSError,
            TypeError,
            ValueError,
            struct.error,
            subprocess.SubprocessError,
        ):
            raise FenceUnverified(_REFUSAL) from None
        yield fence
