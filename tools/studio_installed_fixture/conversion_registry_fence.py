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
the stop, and retain the original pidfds through daemonization. Use an audited
stock non-AVX2 CPU profile so pasta does not switch executables. The cgroup is
a fresh, non-delegated, root-owned top-level leaf in the initial cgroup
namespace. Neither the leaf nor the private netns is reused after any outcome.
Use one absolute monotonic deadline for the fence and guardian, bounded by
the original production stage/outer case budget and never refreshed.

Only the separate conversion_registry_guardian can reach the public network.
The nftables sets cut off even established private traffic when they expire.
close() removes both permissions, observes the guardian exit, and leaves the
default-deny chains installed until the supervisor destroys the namespace.
"""

from contextlib import ExitStack, contextmanager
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
_NS = 1_000_000_000
_COMMAND_TIME = 1
_DNS_SECONDS = 30  # Local queue only. The guardian separately bounds lookup hold.
_MAX_SECONDS = 600


class FenceUnverified(ValueError):
    """Fixed refusal without process, route or firewall output."""


def _require(ok):
    if not ok:
        raise FenceUnverified(_REFUSAL)


def _require_verified_supervisor(refusal):
    # No stock capture, pinned link/routing proof or stage-to-probe revocation
    # witness is wired into the runner. Guest root alone cannot admit this path.
    raise refusal(_PROOF_UNAVAILABLE)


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


class _Rules:
    def __init__(self, leaf, inode):
        _require(type(leaf) is str and _LEAF.fullmatch(leaf))
        self.leaf = leaf
        self.inode = inode

    def _base(self, cgroup):
        yield f"table inet {_TABLE} {{"
        for name in ("dns", "tls"):
            yield from (
                f"set {name} {{",
                "type ipv4_addr",
                "size 1",
                "flags timeout",
                "}",
            )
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
                yield f'{interface} "{_VETH}" {packet} accept'
            yield "}"
        yield from (
            "chain forward {",
            "type filter hook forward priority -300; policy drop;",
            "}",
            "}",
        )

    def install(self):
        return "\n".join(self._base(f'"{self.leaf}"')) + "\n"

    def update(self, dns, tls):
        lines = []
        for name, seconds in (("dns", dns), ("tls", tls)):
            _require(type(seconds) is int and 0 <= seconds <= _MAX_SECONDS)
            lines.append(f"flush set inet {_TABLE} {name}")
            if seconds:
                lines.append(
                    f"add element inet {_TABLE} {name} {{ {_PEER} timeout {seconds}s }}"
                )
        return "\n".join(lines) + "\n"

    def readback(self, raw, dns, tls):
        # Compare the complete numeric ruleset, including the drop policies.
        # The stock printer may show the cgroup path or the kernel inode ID.
        # Numeric time printout truncates to seconds. A lease below the least
        # readable positive TTL cannot authorize a handoff.
        observed = []
        found = {}
        counted = set()
        current_set = None
        for line in raw.decode("ascii").splitlines():
            line = " ".join(line.split())
            if not line:
                continue
            if line in ("set dns {", "set tls {"):
                current_set = line.split()[1]
            if line == "}":
                current_set = None
            if line == "size 1 # count 1":
                _require(current_set in ("dns", "tls") and current_set not in counted)
                counted.add(current_set)
                line = "size 1"
            if line.startswith("elements"):
                match = re.fullmatch(
                    rf"elements = \{{ {re.escape(_PEER)} timeout (\d+)s expires (\d+)s \}}",
                    line,
                )
                _require(
                    match and current_set in ("dns", "tls") and current_set not in found
                )
                timeout, expires = map(int, match.groups())
                _require(0 < expires <= timeout)
                found[current_set] = timeout
                continue
            observed.append(line)
        expected = [line.rstrip(";") for line in self._base(f'"{self.leaf}"')]
        observed = [
            line.replace(
                f"socket cgroupv2 level 1 {self.inode} accept",
                f'socket cgroupv2 level 1 "{self.leaf}" accept',
            ).rstrip(";")
            for line in observed
        ]
        _require(observed == expected)
        _require(
            found
            == {
                name: seconds
                for name, seconds in (("dns", dns), ("tls", tls))
                if seconds
            }
            and counted <= found.keys()
        )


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


class _Fence:
    def __init__(
        self, files, leaf, fd, upstream, browser, interface, deadline_ns, wire, guardian
    ):
        self._files = files
        self._leaf, self._fd = leaf, fd
        self._upstream, self._browser = upstream, browser
        self._interface = interface
        self._deadline_ns = deadline_ns
        self._wire = wire
        self._guardian = guardian
        self._rules = _Rules(leaf, os.fstat(fd).st_ino)
        self._expected = self._attach = self._podman_stamp = self._pasta_stamp = None
        self._dns_seconds = 0
        self._attempted = self._active = self._closed = self._revoked = False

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

    def _readback(self, dns=0, tls=0):
        self._scope()
        self._rules.readback(_nft("-n", "-T", "-y", "list", "ruleset"), dns, tls)

    def _set(self, dns=0, tls=0):
        _require(not _nft("-f", "-", script=self._rules.update(dns, tls)))
        self._readback(dns, tls)

    def _seconds(self, maximum):
        # Reserve time for the transaction; no refresh and no rounding up.
        remaining = self._deadline_ns - monotonic_ns()
        seconds = min(maximum, remaining // _NS - _COMMAND_TIME)
        _require(seconds > 1)
        return seconds

    def capture(self, expected, attach, pasta, podman_elf, pasta_elf, *, wait_status):
        """Move the supervised stock exec into the empty leaf before it runs.

        ``expected.init_pid`` may still be zero at this pre-start stop. All
        other stage inputs, including the independent script digest, are fixed.
        """
        _require(not (self._attempted or self._closed))
        self._attempted = True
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
            podman_stamp = stage_egress._executable_stamp(os.fstat(podman_elf))
            pasta_stamp = stage_egress._executable_stamp(os.fstat(pasta_elf))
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
            self._podman_stamp, self._pasta_stamp = podman_stamp, pasta_stamp
            self._dns_seconds = self._seconds(_DNS_SECONDS)
            self._set(dns=self._dns_seconds)
            self._expected = expected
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

    def activate(self, binding, daemon):
        """After the initial local lookup is held, admit private TCP to the peer.

        ``daemon`` is the original pidfd from the traced daemonizing fork;
        discovering a PID by polling procfs is not a substitute. Call this
        only once the guardian's H packet is readable on the admitted wire.
        """
        try:
            _require(not (self._active or self._closed) and self._expected is not None)
            _require(self._wire.recv(2, socket.MSG_DONTWAIT) == b"H")
            self._guardian._live()
            _require(
                type(binding) is stage_egress._Binding
                and type(daemon) is stage_egress.HeldProcess
                and binding.expected.init_pid == binding.stage.pid > 0
                and self._expected.init_pid in (0, binding.stage.pid)
                and replace(binding.expected, init_pid=self._expected.init_pid)
                == self._expected
                and binding.attach.pid == self._attach.pid
                and binding.attach._live() == self._attach._live()
                and binding.pasta.pid == daemon.pid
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
            binding.recheck()
            self._member(daemon._live(), daemon.pid)
            self._readback(dns=self._dns_seconds)
            seconds = self._seconds(_MAX_SECONDS)
            self._set(dns=seconds, tls=seconds)
            binding.recheck()
            self._member(daemon._live(), daemon.pid)
            subjects = (binding.owner, binding.attach, binding.stage, binding.pasta)
            rights = struct.pack("=4i", *(process.pidfd for process in subjects))
            _require(
                self._wire.sendmsg(
                    [b"G"],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)],
                    socket.MSG_DONTWAIT,
                )
                == 1
            )
            self._active = True
        except (OSError, ValueError, subprocess.SubprocessError):
            self.close()
            raise FenceUnverified(_REFUSAL) from None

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
        except (OSError, ValueError, subprocess.SubprocessError):
            raise FenceUnverified(_REFUSAL) from None
        self._revoked = True


@contextmanager
def kernel_fence(*, leaf, upstream, browser, interface, deadline_ns, control, guardian):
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
            upstream_copy = stage_egress._retain(stack, upstream)
            browser_copy = stage_egress._retain(stack, browser)
            guard = stage_egress.HeldProcess(
                guardian.pid, stage_egress._retain(stack, guardian.pidfd)
            )
            status = stage_egress._read(guard._live() / "status", 16384).splitlines()
            stage_egress._field(status, b"PPid:", os.getpid())
            wire = stack.enter_context(control.dup())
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
            )
            fence._scope()
            _require(not _leaf_read(fd, "cgroup.procs"))
            _require(not _nft("-n", "list", "ruleset"))
            _require(not _nft("-f", "-", script=fence._rules.install()))
            fence._readback()
            _require(
                wire.recv(10, socket.MSG_DONTWAIT)
                == struct.pack("!cQ", b"R", deadline_ns)
            )
        except (
            AttributeError,
            OSError,
            TypeError,
            ValueError,
            subprocess.SubprocessError,
        ):
            raise FenceUnverified(_REFUSAL) from None
        try:
            yield fence
        finally:
            fence.close()
