"""Read-only process binding for a disposable Studio conversion egress gate.

The supervisor must independently pin the installed conversion owner after the
real affirmative review, its fresh store, and the stock Podman/pasta files.
It must obtain the exact stage container ID, loaded image, init PID and sandbox
key from that engine following the owner's `create`, matching the fresh
native-preflight token and `stage` phase. Derive the stage script digest from
the hash-verified installation and reviewed options, never from a candidate
process's argv. Use the original pidfds from supervisor custody, including
the pasta fork/exec lineage from the observed attach. Pin the stage Python
ELF from the exact reviewed image and read-only stage root. No argument,
result file, or case label alone authorizes egress.

The reviewed Podman 6.2 construction and the exact signed Debian 5.4.2
package both hand a concrete workload namespace to pasta. The default
address-mapping argument order differs. The original `podman start --attach
ID` must be a child of the conversion owner. The audited Debian re-exec is
one exact same-binary/argv child of that attach. The daemonized pasta need
not remain its child. Correlate its exact argv and executable
with the sandbox namespace and stage PID, and verify its upstream namespace
separately. The Debian profile positively binds exact package binaries and
does not admit the older common library's second-exec fallback.

Registry relay deployment contract (disposable guest only):

1. Keep the runner and both browser cases in the original loopback-only
   namespace. Give the approval a separate upstream namespace with one
   private point-to-point link to a privileged guardian. The peer has no
   general routing or NAT to QEMU's outside network. The decline, ordinary
   owner, offline probe and unrelated children get no grant. Independently
   read back pasta's route-selected interface and match the namespace and
   ifindex to the private link.
2. Before network socket creation, capture the stock pasta exec under the
   original attach, place it in a non-delegated cgroup v2 leaf, and install
   default-deny policy. Retain the daemonizing fork's provenance as it happens.
   No inherited uplink sockets or alternate route are admissible. An exec-stop
   capture is a candidate only if it preserves stock Podman and rootless
   helper behavior. Moving a running daemon to a leaf cannot relabel existing
   sockets. Read back effective kernel programs/rules and verify the egress
   socket's cgroup at the originating side, before the link. At the receiving
   side, an INET peer address/port, ifindex or namespace cookie does not
   identify the sending process; a PID from a separate poll does not bind it.
3. Before the full stage binding, permit that leaf only a local resolver
   rendezvous. Hold one bounded A/AAAA lookup pair for the exact
   `registry.npmjs.org` name within the stock resolver deadline. Make no
   public query and admit no TCP before `bind_stage()` and kernel policy
   readback agree on the same live grant generation. Isolate the queue by
   kernel admission on that unique link, and discard it on mismatch or
   expiration. Stock npm has zero fetch retries. Opening wider access until
   the stage shows up, or answering DNS and policing only TCP later, would
   leave the first-packet gap open.
4. Answer only that name with the private gateway address. Admit TCP 443
   only to that address from the same authorized leaf; have the gateway
   resolve only the fixed public registry and connect only to its returned
   public addresses on 443. Traffic is opaque end-to-end TLS: no CA,
   substitute registry, generic DNS forwarding or CONNECT listener. Scope
   depends on the independently verified production `RegistryProxy`,
   scriptless npm and npm's public TLS validation; DNS, an IP set or TLS SNI
   cannot establish the encrypted HTTP authority of an arbitrary client.
   Bound DNS requests and responses, concurrent TCP connections, aggregate
   bytes, and per-connection and total deadlines. A suitable ceiling is the
   stock stage's eight tunnels, 256 MiB aggregate and 180 seconds per tunnel,
   constrained by the original stage/case deadline.
5. On stage close, cancel, expiry, or guardian/control-channel loss, close
   the grant for *existing* as well as new traffic and close both ends of all
   tunnels. Use a supervisor-owned lifetime signal and a hard expiry enforced
   at the kernel boundary so a crashed supervisor cannot leave an allow rule
   installed indefinitely. A generic established-flow accept rule must not
   outlive the grant. Independently verify the withdrawn kernel policy,
   absence of relay sockets and effective denial before admitting the
   subsequent `--network=none` probe or later work. Observe exact process
   exit separately; it is not revocation proof. Measure external denial
   before and after the grant, denial to unrelated subjects and destinations
   while active, and cutoff of a pre-existing active TCP pair at revocation.

The missing effective interface is the privileged capture that joins the
owner/stage/pasta pidfds and stage sandbox to the exact pre-socket leaf and
private-link generation, then proves that generation governed the queued and
active flows in the kernel. It also needs a supervisor-owned lifetime signal
and verified revocation acknowledgement before the stage-to-probe boundary.
The native preflight exchanges admission and removal with a private
credential-checked receiver. The registry fence and guardian entry points
still refuse without the missing live supervisor.
Until a disposable supervisor demonstrates it, retain default deny. This
module provides only readback and cannot admit a public relay.
"""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import fcntl
import hashlib
import os
from pathlib import Path
import re
import select
import stat
from time import monotonic


_REFUSAL = "conversion-stage-network-binding-unverified"
_SHA = re.compile(r"[0-9a-f]{64}")
_SCRATCH = re.compile(r"oc-box-native-preflight-[a-z0-9_]{8}")
_NETNS = re.compile(r"netns-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_NS_GET_NSTYPE = 0xB703
_CLONE_NEWNET = 0x40000000
_DEBIAN_PROGRAMS = (
    (
        Path("/usr/bin/podman"),
        "6e4993e061eb88205003892252e2e13bbf49c12a6f67f519881b9b3c94e980e6",
    ),
    (
        Path("/usr/bin/pasta"),
        "74a104ab0bbf6296fe3f2e6b259026dbb55b9f203b7dfc9b88f3513423aa4dd4",
    ),
)


_PASTA_AVX2 = Path("/usr/bin/pasta.avx2")


def _pasta_exe_matches(proc, pasta_elf):
    observed = _executable_stamp((proc / "exe").stat())
    if observed == _executable_stamp(os.fstat(pasta_elf)):
        return True
    try:
        if _PASTA_AVX2.resolve(strict=True) != _PASTA_AVX2:
            return False
        info = _PASTA_AVX2.stat(follow_symlinks=False)
    except OSError:
        return False
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and bool(info.st_mode & 0o111)
        and not (info.st_mode & 0o7022)
        and observed == _executable_stamp(info)
    )


class StageEgressUnverified(ValueError):
    """Fixed refusal; do not retain argv, raw proc data or path details."""


def _require(ok):
    if not ok:
        raise StageEgressUnverified(_REFUSAL)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _DebianPastaProfile:
    stamps: tuple

    def check(self, podman_fd, pasta_fd):
        _require(
            tuple(_executable_stamp(os.fstat(fd)) for fd in (podman_fd, pasta_fd))
            == self.stamps
        )


def _identify_debian_pasta(podman_fd, pasta_fd, *, deadline):
    """Measure the exact Debian transport binaries before enabling its argv form."""
    _require(type(deadline) in (int, float) and monotonic() < deadline)
    stamps = []
    try:
        for fd, (path, expected) in zip(
            (podman_fd, pasta_fd), _DEBIAN_PROGRAMS, strict=True
        ):
            file = os.fstat(fd)
            stamp = _executable_stamp(file)
            _require(
                path.resolve(strict=True) == path
                and stamp == _executable_stamp(path.stat(follow_symlinks=False))
                and stat.S_ISREG(file.st_mode)
                and file.st_uid == 0
                and file.st_mode & 0o111
                and not file.st_mode & 0o7022
                and 4 <= file.st_size <= 64 * 1024**2
            )
            with open(f"/proc/self/fd/{fd}", "rb") as binary:
                magic = binary.read(4)
                _require(magic == b"\x7fELF")
                digest = hashlib.sha256(magic)
                remaining = file.st_size - 4
                while remaining:
                    _require(monotonic() < deadline)
                    chunk = binary.read(min(remaining, 1024**2))
                    _require(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                _require(
                    not binary.read(1)
                    and digest.hexdigest() == expected
                    and _executable_stamp(os.fstat(binary.fileno())) == stamp
                    and _executable_stamp(os.fstat(fd)) == stamp
                    and _executable_stamp(path.stat(follow_symlinks=False)) == stamp
                    and monotonic() < deadline
                )
            stamps.append(stamp)
    except OSError:
        raise StageEgressUnverified(_REFUSAL) from None
    return _DebianPastaProfile(tuple(stamps))


@dataclass(frozen=True, repr=False)
class Stage:
    """Inputs independently bound by the supervisor, never decoded from argv."""

    container_id: str
    init_pid: int
    scratch: Path
    runtime: Path
    sandbox_key: Path
    script_sha256: str
    podman: Path
    pasta: Path
    _debian_pasta: _DebianPastaProfile | None = None
    engine_prefix: tuple[str, ...] | None = None

    def _commands(self):
        _require(
            _SHA.fullmatch(self.container_id)
            and _SHA.fullmatch(self.script_sha256)
            and self.scratch.parent == Path("/tmp")
            and _SCRATCH.fullmatch(self.scratch.name)
            and self.runtime.is_absolute()
            and ".." not in self.runtime.parts
            and self.sandbox_key.parent == self.runtime / "netns"
            and _NETNS.fullmatch(self.sandbox_key.name)
            and self.podman.is_absolute()
            and self.podman.name == "podman"
            and self.pasta.is_absolute()
            and self.pasta.name == "pasta"
            and (
                self._debian_pasta is None
                or (
                    type(self._debian_pasta) is _DebianPastaProfile
                    and (self.podman, self.pasta)
                    == tuple(path for path, _ in _DEBIAN_PROGRAMS)
                )
            )
        )
        prefix = (os.fsencode(self.podman), b"--remote=false")
        if self.engine_prefix is not None:
            binary, local, *selectors = self.engine_prefix
            _require(
                self._debian_pasta is not None
                and re.fullmatch(r"/proc/[1-9][0-9]*/fd/[1-9][0-9]*", binary)
                and local == "--remote=false"
                and len(selectors) == 3
                and all(
                    entry.startswith(key + "/")
                    for key, entry in zip(
                        ("--root=", "--runroot=", "--volumepath="), selectors
                    )
                )
            )
            prefix = tuple(map(os.fsencode, self.engine_prefix))
        namespace = (b"--netns", os.fsencode(self.sandbox_key))
        mapping = (b"--map-guest-addr", b"169.254.1.2")
        tail = (
            mapping + namespace if self._debian_pasta is None else namespace + mapping
        )
        return (
            (
                *prefix,
                b"--default-mounts-file",
                os.fsencode(self.scratch / "home/.config/containers/mounts.conf"),
                b"start",
                b"--attach",
                self.container_id.encode("ascii"),
            ),
            (
                os.fsencode(self.pasta),
                b"--config-net",
                b"--no-map-gw",  # Production preflight's explicit extra option.
                b"--dns-forward",
                b"169.254.1.1",
                b"-t",
                b"none",
                b"-u",
                b"none",
                b"-T",
                b"none",
                b"-U",
                b"none",
                b"--no-map-gw",  # The engine also appends its default.
                b"--quiet",
                *tail,
            ),
        )


def _read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    _require(0 < len(raw) <= limit)
    return raw


def _sandbox_path(runtime, raw):
    path = Path(os.fsdecode(raw))
    _require(
        path.parent == runtime / "netns"
        and _NETNS.fullmatch(path.name)
        and os.fsencode(path) == raw
    )
    return path


def _argv(proc, limit=256 * 1024):
    raw = _read(proc / "cmdline", limit)
    _require(raw.endswith(b"\0"))
    return tuple(raw[:-1].split(b"\0"))


def _field(lines, name, value):
    _require(
        [line for line in lines if line.startswith(name)]
        == [name + b"\t" + str(value).encode("ascii")]
    )


@dataclass(frozen=True, repr=False)
class HeldProcess:
    pid: int
    pidfd: int

    def _exited(self):
        poll = select.poll()
        poll.register(self.pidfd, select.POLLIN)
        events = poll.poll(0)
        if not events:
            return False
        fd, flags = events[0]
        _require(fd == self.pidfd and flags & select.POLLIN)
        return True

    def _live(self):
        _require(not self._exited())
        _field(
            _read(Path(f"/proc/thread-self/fdinfo/{self.pidfd}"), 4096).splitlines(),
            b"Pid:",
            self.pid,
        )
        return Path("/proc") / str(self.pid)


def _retain(files, fd):
    copy = os.dup(fd)
    files.callback(os.close, copy)
    return copy


def _net_identity(fd):
    _require(fcntl.ioctl(fd, _NS_GET_NSTYPE) == _CLONE_NEWNET)
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def _network(path, *, nofollow=False):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags | (os.O_NOFOLLOW if nofollow else 0))
    try:
        return _net_identity(fd)
    finally:
        os.close(fd)


def _executable_stamp(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_ctime_ns


@dataclass(repr=False)
class _Binding:
    expected: Stage
    owner: HeldProcess
    attach: HeldProcess
    stage: HeldProcess
    pasta: HeldProcess
    podman_elf: int
    python_elf: int
    pasta_elf: int
    upstream: int
    browser: int
    launcher_attach: HeldProcess | None = None
    _workload: tuple[int, int] | None = None
    _lost: bool = False

    def _readback(self):
        attach_argv, pasta_argv = self.expected._commands()
        if self.expected._debian_pasta is not None:
            self.expected._debian_pasta.check(self.podman_elf, self.pasta_elf)
        self.owner._live()
        attach = self.attach._live()
        stage = self.stage._live()
        pasta = self.pasta._live()
        launcher, parent = None, self.owner.pid
        if self.launcher_attach is not None:
            _require(self.expected._debian_pasta is not None)
            launcher = self.launcher_attach._live()
            _field(_read(launcher / "status", 16 * 1024).splitlines(), b"PPid:", parent)
            _require(
                _executable_stamp((launcher / "exe").stat())
                == _executable_stamp(os.fstat(self.podman_elf))
                and _argv(launcher) == attach_argv
            )
            parent = self.launcher_attach.pid
        _field(_read(attach / "status", 16 * 1024).splitlines(), b"PPid:", parent)
        _require(
            _executable_stamp((attach / "exe").stat())
            == _executable_stamp(os.fstat(self.podman_elf))
            and _argv(attach) == attach_argv
            and _pasta_exe_matches(pasta, self.pasta_elf)
            and _argv(pasta) == pasta_argv
        )
        argv = _argv(stage)
        _require(
            _executable_stamp((stage / "exe").stat())
            == _executable_stamp(os.fstat(self.python_elf))
            and len(argv) == 5
            and argv[:3] == (b"/usr/bin/python3", b"-I", b"-c")
            and hashlib.sha256(argv[3]).hexdigest() == self.expected.script_sha256
            and argv[4] == b"2.4.1"
        )
        sandbox = attach / "root" / self.expected.sandbox_key.relative_to("/")
        upstream = _net_identity(self.upstream)
        browser = _net_identity(self.browser)
        workload = _network(stage / "ns/net")
        attach_net = _network(attach / "ns/net")
        _require(
            len({upstream, browser, workload}) == 3
            and (
                attach_net == upstream
                or (launcher is not None and attach_net == workload)
            )
            and _network(pasta / "ns/net") == upstream
            and (launcher is None or _network(launcher / "ns/net") == upstream)
            and _network(sandbox, nofollow=True) == workload
        )
        for process in (self.owner, self.attach, self.stage, self.pasta):
            process._live()
        if self.launcher_attach is not None:
            self.launcher_attach._live()
        return workload

    def recheck(self):
        """Repeat the snapshot before and during a separately enforced grant."""
        try:
            _require(
                not self._lost
                and self._workload is not None
                and self._readback() == self._workload
            )
        except (OSError, ValueError, TypeError, AttributeError):
            self._lost = True
            raise StageEgressUnverified(_REFUSAL) from None

    def require_stage_exit(self):
        """Observe exact original process exits; never reap or signal them."""
        try:
            _require(
                self._workload is not None
                and all(
                    process._exited()
                    for process in (self.attach, self.stage, self.pasta)
                )
                and (self.launcher_attach is None or self.launcher_attach._exited())
            )
        except OSError:
            raise StageEgressUnverified(_REFUSAL) from None


@contextmanager
def bind_stage(
    expected,
    *,
    owner,
    attach,
    stage,
    pasta,
    podman_elf,
    python_elf,
    pasta_elf,
    upstream,
    browser,
    launcher_attach=None,
):
    """Pin one production process group, without installing network policy.

    There must be a concurrent enforcing supervisor with a finite lease. This
    check cannot arbitrate races or recover a grant after a failed recheck.
    """
    with ExitStack() as files:
        try:
            processes = (owner, attach, stage, pasta)
            if launcher_attach is not None:
                processes += (launcher_attach,)
            _require(
                type(expected) is Stage
                and all(
                    type(process) is HeldProcess
                    and type(process.pid) is int
                    and 0 < process.pid < 2**31
                    for process in processes
                )
                and len({process.pid for process in processes}) == len(processes)
                and type(expected.init_pid) is int
                and stage.pid == expected.init_pid
            )
            binding = _Binding(
                expected,
                *(HeldProcess(p.pid, _retain(files, p.pidfd)) for p in processes[:4]),
                *(
                    _retain(files, fd)
                    for fd in (podman_elf, python_elf, pasta_elf, upstream, browser)
                ),
                launcher_attach=(
                    HeldProcess(
                        launcher_attach.pid, _retain(files, launcher_attach.pidfd)
                    )
                    if launcher_attach is not None
                    else None
                ),
            )
            binding._workload = binding._readback()
        except (OSError, ValueError, TypeError, AttributeError, OverflowError):
            raise StageEgressUnverified(_REFUSAL) from None
        try:
            yield binding
        finally:
            binding._workload = None
