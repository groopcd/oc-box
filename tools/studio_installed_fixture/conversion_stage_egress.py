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

For the reviewed Podman 6.2 pasta construction, `setupPasta` hands a concrete
namespace path to `createPastaArgs` and `pasta` forks. Thus the original exact
`podman start --attach ID` must be a child of the conversion owner, but the
long-lived `pasta` need not be a child of that attach command. Correlate its
exact argv and executable with the sandbox namespace and the stage PID;
verify its *upstream* namespace separately. Other pasta profiles are refused.

Deployment still requires a privileged, independent default-deny supervisor.
The approved upstream namespace/cgroup must restrict the exact pasta process,
not the guest UID or whole owner. Make the stock interface usable for pasta
setup with external routes denied. Independently read back the route-selected
interface and match its namespace and ifindex to the sole enforcing uplink.
If cgroup policy is used, establish socket custody before creation; moving
the daemon after it opens sockets does not prove their original cgroup.
Arrange a pre-first-packet rendezvous: Podman may run the stage before a
userspace poll sees it, and npm has no fetch retry. Ambiguous identities,
setup races or deadline loss cannot open the route. Keep browser cases and
the decline case off this path entirely.

Allow only DNS for `registry.npmjs.org` and TCP 443 to that same origin.
For example, route the scoped resolver answer to one dedicated gateway
address that relays only to the independently resolved registry, with TLS
passing through unchanged. An address set on a shared CDN, or SNI alone
for an arbitrary client, is insufficient. Verify the pinned production
`RegistryProxy` plus scriptless npm and public TLS server authentication;
provide no generic gateway, DNS forwarding, substitute registry, or CA.
Revoke the route and active relays on stage close, cancellation, deadline,
or parent loss, with independent kernel/broker readback before the offline
probe or any later work. Process exit is separately observable here; it does
not prove route, relay or namespace revocation. No supervisor or acceptance
verdict is provided by this module.
"""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import fcntl
import hashlib
import os
from pathlib import Path
import re
import select


_REFUSAL = "conversion-stage-network-binding-unverified"
_SHA = re.compile(r"[0-9a-f]{64}")
_SCRATCH = re.compile(r"oc-box-native-preflight-[a-z0-9_]{8}")
_NETNS = re.compile(r"netns-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_NS_GET_NSTYPE = 0xB703
_CLONE_NEWNET = 0x40000000


class StageEgressUnverified(ValueError):
    """Fixed refusal; do not retain argv, raw proc data or path details."""


def _require(ok):
    if not ok:
        raise StageEgressUnverified(_REFUSAL)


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
        )
        return (
            (
                os.fsencode(self.podman),
                b"--remote=false",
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
                b"--no-map-gw",  # Podman 6.2 also appends its default.
                b"--quiet",
                b"--map-guest-addr",
                b"169.254.1.2",
                b"--netns",
                os.fsencode(self.sandbox_key),
            ),
        )


def _read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    _require(0 < len(raw) <= limit)
    return raw


def _argv(proc):
    raw = _read(proc / "cmdline", 256 * 1024)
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
    _workload: tuple[int, int] | None = None
    _lost: bool = False

    def _readback(self):
        attach_argv, pasta_argv = self.expected._commands()
        self.owner._live()
        attach = self.attach._live()
        stage = self.stage._live()
        pasta = self.pasta._live()
        _field(
            _read(attach / "status", 16 * 1024).splitlines(), b"PPid:", self.owner.pid
        )
        _require(
            _executable_stamp((attach / "exe").stat())
            == _executable_stamp(os.fstat(self.podman_elf))
            and _argv(attach) == attach_argv
            and _executable_stamp((pasta / "exe").stat())
            == _executable_stamp(os.fstat(self.pasta_elf))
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
        _require(
            len({upstream, browser, workload}) == 3
            and _network(attach / "ns/net") == upstream
            and _network(pasta / "ns/net") == upstream
            and _network(sandbox, nofollow=True) == workload
        )
        for process in (self.owner, self.attach, self.stage, self.pasta):
            process._live()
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
):
    """Pin one production process group, without installing network policy.

    There must be a concurrent enforcing supervisor with a finite lease. This
    check cannot arbitrate races or recover a grant after a failed recheck.
    """
    with ExitStack() as files:
        try:
            processes = (owner, attach, stage, pasta)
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
                *(HeldProcess(p.pid, _retain(files, p.pidfd)) for p in processes),
                *(
                    _retain(files, fd)
                    for fd in (podman_elf, python_elf, pasta_elf, upstream, browser)
                ),
            )
            binding._workload = binding._readback()
        except (OSError, ValueError, TypeError, AttributeError, OverflowError):
            raise StageEgressUnverified(_REFUSAL) from None
        try:
            yield binding
        finally:
            binding._workload = None
