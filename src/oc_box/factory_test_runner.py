"""Run Factory's fixed Python test suite in a disposable local Podman container."""

import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import subprocess
import tempfile
from threading import Event
import time
from typing import Callable

if __package__:
    from . import native_preflight
else:
    import native_preflight


_IMAGE = re.compile(r"sha256:([a-f0-9]{64})")
_PODMAN = "/usr/bin/podman"
_PHASE = "factory-tests"
_MAX_ARCHIVE = 8 * 1024 * 1024
_MAX_FILES = 1024
_CLIENT_SECONDS = 60
_ENGINE_SECONDS = _CLIENT_SECONDS + 5
_CPU_QUOTA = _CPU_PERIOD = 100_000  # --cpus=1
_MEMORY = 256 * 1024 * 1024
_PIDS = 64
_TMPFS = "rw,nodev,nosuid,noexec,mode=1777,size=32m"
_USER = "65534:65534"
_PASS, _FAIL, _BAD_ARCHIVE, _BAD_LIMITS = 80, 81, 82, 83
_RECEIPTS = {
    _PASS: b"factory-unittest:passed\n",
    _FAIL: b"factory-unittest:failed\n",
    _BAD_LIMITS: b"factory-unittest:bad-limits\n",
}
_MAX_RECEIPT = max(map(len, _RECEIPTS.values()))
_CGROUP_LIMITS = {
    "cpu.max": f"{_CPU_QUOTA} {_CPU_PERIOD}\n".encode("ascii"),
    "memory.max": f"{_MEMORY}\n".encode("ascii"),
    "pids.max": f"{_PIDS}\n".encode("ascii"),
    "memory.swap.max": b"0\n",  # --memory-swap includes memory.
}

_MESSAGES = {
    "image": "Factory tests require an exact local Linux image ID.",
    "archive": "Factory test inputs are invalid.",
    "backend": "Factory tests require a local rootless Podman backend with resource limits.",
    "create": "Factory could not verify test container creation.",
    "layout": "Factory could not verify test container isolation.",
    "outcome": "Factory could not verify the test result.",
    "cleanup": "Factory could not verify test container cleanup.",
    "cancelled": "Factory tests were cancelled.",
}


class TestRunnerError(ValueError):
    """A fixed message that carries no engine diagnostics or repository data."""

    def __init__(self, category, *, uncertain=False):
        self.category = category
        self.uncertain = uncertain
        super().__init__(_MESSAGES[category])


# Only this shipped helper is embedded in the command. The first four stdin
# bytes frame the tar without depending on an attached client's EOF behavior.
_HELPER = (
    f"""MAX_ARCHIVE = {_MAX_ARCHIVE}
MAX_FILES = {_MAX_FILES}
PASS, FAIL, BAD_ARCHIVE, BAD_LIMITS = {_PASS}, {_FAIL}, {_BAD_ARCHIVE}, {_BAD_LIMITS}
RECEIPTS = {_RECEIPTS!r}
CGROUP_LIMITS = {_CGROUP_LIMITS!r}
"""
    + r"""
import os
from pathlib import Path
import re
import site
import sys
import tarfile
import unittest


def limits_are_enforced():
    cgroup = Path('/sys/fs/cgroup')
    try:
        # A private cgroup namespace puts the runner at its root. Also verify
        # the runner is a member of the cgroup whose controller files we read.
        pid = str(os.getpid()).encode('ascii')
        return (
            Path('/proc/self/cgroup').read_bytes() == b'0::/\n'
            and all(
                (cgroup / name).read_bytes() == value
                for name, value in CGROUP_LIMITS.items()
            )
            and pid in (cgroup / 'cgroup.procs').read_bytes().splitlines()
        )
    except OSError:
        return False


def extract(stream, root):
    size = int.from_bytes(stream.read(4), 'big')
    if not 1024 <= size <= MAX_ARCHIVE or size % 512:
        raise ValueError()
    archive = stream.read(size)
    if len(archive) != size:
        raise ValueError()
    position = 0
    count = 0
    zero = bytes(512)
    while position + 1024 <= size:
        header = archive[position:position + 512]
        if header == zero:
            if not count or any(memoryview(archive)[position:]):
                raise ValueError()
            return
        member = tarfile.TarInfo.frombuf(header, 'ascii', 'strict')
        parts = member.name.split('/')
        count += 1
        position += 512
        end = position + member.size
        following = end + (-member.size % 512)
        if (
            header[257:265] != tarfile.POSIX_MAGIC
            or member.type != tarfile.REGTYPE
            or member.linkname
            or member.mode not in (0o644, 0o755)
            or not 0 <= member.size <= MAX_ARCHIVE
            or following > size - 1024
             or count > MAX_FILES
             or any(part.lower() in ('', '.', '..', '.git', '__pycache__') or not re.fullmatch(r'[A-Za-z0-9._-]+', part)
                    for part in parts)
             or member.name.lower().endswith(('.pyc', '.pyo'))
            or any(memoryview(archive)[end:following])
        ):
            raise ValueError()
        destination = root.joinpath(*parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as target:
            target.write(memoryview(archive)[position:end])
            os.fchmod(target.fileno(), member.mode)
        position = following
    raise ValueError()


class SuiteResult(unittest.TextTestResult):
    passed = False

    def addSuccess(self, test):
        self.passed = True
        super().addSuccess(test)

    def addSubTest(self, test, subtest, err):
        if err is None:
            self.passed = True
        super().addSubTest(test, subtest, err)


def suite(root, output):
    try:
        os.chdir(root)
        # -I -S keeps user packages, .pth hooks and sitecustomize out of
        # startup. Import ordinary packages already in the trusted image.
        sys.path.extend(site.getsitepackages())
        sys.path[:0] = [str(root), str(root / 'src')]
        tests = unittest.TestLoader().discover(str(root / 'tests'))
        if not tests.countTestCases():
            return FAIL
        result = unittest.TextTestRunner(stream=output, resultclass=SuiteResult).run(tests)
        return PASS if result.passed and result.wasSuccessful() else FAIL
    except BaseException:
        return FAIL


if __name__ == '__main__':
    if not limits_are_enforced():
        os.write(1, RECEIPTS[BAD_LIMITS])
        os._exit(BAD_LIMITS)
    os.umask(0o077)
    root = Path('/tmp/project')
    root.mkdir()
    Path('/tmp/home').mkdir()
    receipt = os.dup(1)
    with open('/dev/null', 'r+') as quiet:
        # Suppress test output at the descriptor level, including subprocesses.
        os.dup2(quiet.fileno(), 1)
        os.dup2(quiet.fileno(), 2)
        try:
            extract(sys.stdin.buffer, root)
        except (OSError, ValueError, tarfile.TarError):
            os._exit(BAD_ARCHIVE)
        os.dup2(quiet.fileno(), 0)
        code = suite(root, quiet)
        os.write(receipt, RECEIPTS[code])
        os.close(receipt)
        os._exit(code)
"""
)

_ENTRYPOINT = "/usr/bin/env"
_ARGS = (
    "-i",
    "PATH=/usr/bin:/bin",
    "LANG=C.UTF-8",
    "HOME=/tmp/home",
    "TMPDIR=/tmp",
    "/usr/bin/python3",
    "-I",
    "-S",
    "-B",
    "-c",
    _HELPER,
)


def _create_args(scratch, name):
    return (
        "create",
        "--name",
        name,
        "--label",
        f"{native_preflight._LABEL}={scratch.token}",
        "--label",
        f"{native_preflight._PHASE}={_PHASE}",
        "--pull=never",
        "--network=none",
        "--no-hosts",
        "--no-hostname",
        "--ipc=none",
        "--pid=private",
        "--uts=private",
        "--cgroupns=private",
        "--env-host=false",
        "--http-proxy=false",
        "--unsetenv-all",
        "--image-volume=ignore",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--userns=keep-id:uid=65534,gid=65534",
        f"--user={_USER}",
        "--read-only",
        "--read-only-tmpfs=false",
        "--cgroups=enabled",
        "--cpus=1",
        f"--pids-limit={_PIDS}",
        f"--memory={_MEMORY}",
        f"--memory-swap={_MEMORY}",
        "--ulimit=core=0:0",
        "--log-driver=none",
        "--sdnotify=ignore",
        "--systemd=false",
        "--no-healthcheck",
        "--restart=no",
        "--stop-timeout=3",
        f"--timeout={_ENGINE_SECONDS}",
        "--interactive",
        "--tmpfs",
        f"/tmp:{_TMPFS},notmpcopyup",
        "--workdir=/tmp",
        f"--entrypoint={_ENTRYPOINT}",
        scratch.image,
        *_ARGS,
    )


def _scratch(root, image):
    uid = os.getuid()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine)
    if not uid or arch is None:
        raise TestRunnerError("backend")
    # Select the login account's default rootless store, without forwarding
    # launcher overrides, a provider environment, or the user's Podman config.
    env = native_preflight._private_env(root, {"HOME": pwd.getpwuid(uid).pw_dir})
    template = "\n".join(
        (
            "{{.Host.Security.Rootless}}",
            "{{.Host.ServiceIsRemote}}",
            "{{.Host.CgroupsVersion}}",
            "{{json .Host.CgroupControllers}}",
        )
    )
    scratch = native_preflight._Scratch(root, _PODMAN, env, image)
    code, output = scratch.call("info", "--format", template, category="backend")
    try:
        rootless, remote, cgroups, raw_controllers = output.splitlines()
        controllers = json.loads(raw_controllers)
        if (
            code
            or (rootless, remote, cgroups) != (b"true", b"false", b"v2")
            or not isinstance(controllers, list)
            or not all(item in controllers for item in ("cpu", "memory", "pids"))
        ):
            raise ValueError()
    except ValueError:
        raise TestRunnerError("backend") from None
    code, output = scratch.call(
        "image",
        "inspect",
        "--format",
        "{{.ID}}\n{{.Os}}\n{{.Architecture}}",
        image,
        category="stage-image",
    )
    if code or output.removeprefix(b"sha256:") != f"{image}\nlinux\n{arch}\n".encode(
        "ascii"
    ):
        raise TestRunnerError("image")
    return scratch


def _inspect_layout(scratch, name, ident):
    _, state, mounts, ports, network = scratch.inspect(ident, name, _PHASE, ident)
    if (
        state.get("Status") not in {"configured", "created"}
        or state["Running"]
        or state["Pid"]
        or state.get("Health") is not None
        or mounts not in (None, [])
        or ports not in (None, {})
        or network != "none"
    ):
        raise TestRunnerError("layout")
    fields = (
        ".Path",
        ".Args",
        ".Pod",
        ".Dependencies",
        ".HostConfig",
        ".EffectiveCaps",
        ".BoundingCaps",
        ".Config.User",
        ".Config.WorkingDir",
        ".Config.Tty",
        ".Config.OpenStdin",
        ".Config.Secrets",
        ".Config.SdNotifyMode",
        ".Config.Timeout",
        ".UseImageHosts",
        ".UseImageHostname",
    )
    code, output = scratch.call(
        "container",
        "inspect",
        "--format",
        "\n".join("{{json " + field + "}}" for field in fields),
        ident,
        category="backend",
    )
    try:
        (
            path,
            args,
            pod,
            dependencies,
            host,
            effective,
            bounding,
            user,
            workdir,
            tty,
            stdin,
            secret_mounts,
            notify,
            timeout,
            image_hosts,
            image_hostname,
        ) = (json.loads(line) for line in output.splitlines())
        options = set(host["Tmpfs"]["/tmp"].split(","))
        required_options = set(_TMPFS.split(","))
        if (
            code
            or path != _ENTRYPOINT
            or args != list(_ARGS)
            or pod != ""
            or dependencies not in (None, [])
            or not isinstance(host, dict)
            or any(
                host[key] not in (None, [])
                for key in (
                    "Binds",
                    "VolumesFrom",
                    "Devices",
                    "GroupAdd",
                    "CapAdd",
                )
            )
            or any(
                value not in (None, [])
                for value in (effective, bounding, secret_mounts)
            )
            or host["ReadonlyRootfs"] is not True
            or host["Privileged"] is not False
            or host["AutoRemove"] is not False
            or host["PublishAllPorts"] is not False
            # Podman omits this field when init is disabled.
            or host.get("Init", False) is not False
            or host["RestartPolicy"]["Name"] != "no"
            or set(host["Tmpfs"]) != {"/tmp"}
            or not required_options <= options
            or options - required_options - {"private", "rprivate", "notmpcopyup"}
            or any(
                host[key] != "private"
                for key in (
                    "PidMode",
                    "UTSMode",
                    "UsernsMode",
                    "CgroupMode",
                )
            )
            or host["IpcMode"] != "none"
            or host["Cgroups"] != "default"
            or host["SecurityOpt"] != ["no-new-privileges"]
            or host["Memory"] != _MEMORY
            or host["MemorySwap"] != _MEMORY
            or host["PidsLimit"] != _PIDS
            or host["CpuPeriod"] != _CPU_PERIOD
            or host["CpuQuota"] != _CPU_QUOTA
            or host["LogConfig"]["Type"] != "none"
            or user != _USER
            or workdir != "/tmp"
            or tty is not False
            or stdin is not True
            or notify != "ignore"
            or timeout != _ENGINE_SECONDS
            or image_hosts is not True
            or image_hostname is not True
        ):
            raise ValueError()
    except (ValueError, KeyError, TypeError, AttributeError):
        raise TestRunnerError("layout") from None


def _check_cancel(stop, cancelled):
    if stop.is_set() or cancelled():
        raise TestRunnerError("cancelled")


def _start(scratch, ident, archive, stop, cancelled):
    command = native_preflight._engine_command(
        scratch.podman,
        scratch.env,
        (
            "start",
            "--attach",
            "--interactive",
            "--detach-keys=",
            "--sig-proxy=false",
            ident,
        ),
    )
    deadline = time.monotonic() + _CLIENT_SECONDS
    payload = memoryview(len(archive).to_bytes(4, "big") + archive)
    child = subprocess.Popen(
        command,
        cwd="/",
        env=scratch.env,
        bufsize=0,
        start_new_session=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        stdin = child.stdin.fileno()
        stdout = child.stdout.fileno()
        os.set_blocking(stdin, False)
        os.set_blocking(stdout, False)
        receipt = bytearray()
        eof = False
        while True:
            _check_cancel(stop, cancelled)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TestRunnerError("outcome", uncertain=True)
            interval = min(remaining, 0.1)
            if eof:
                child.stdin.close()
                try:
                    code = child.wait(timeout=interval)
                except subprocess.TimeoutExpired:
                    continue
                # Only the pre-extraction refusal can be verified without
                # transporting the whole archive.
                if payload and (
                    code != _BAD_LIMITS or receipt != _RECEIPTS[_BAD_LIMITS]
                ):
                    raise TestRunnerError("outcome", uncertain=True)
                return code, bytes(receipt)
            ready, writable, _ = select.select(
                [stdout], [] if child.stdin.closed else [stdin], [], interval
            )
            if ready:
                chunk = os.read(stdout, _MAX_RECEIPT + 1 - len(receipt))
                eof = not chunk
                receipt.extend(chunk)
                if len(receipt) > _MAX_RECEIPT:
                    raise TestRunnerError("outcome", uncertain=True)
            if writable and not eof:
                try:
                    payload = payload[os.write(stdin, payload[:65536]) :]
                except BrokenPipeError:
                    child.stdin.close()
                if not payload:
                    child.stdin.close()
    finally:
        try:
            child.stdin.close()
            child.stdout.close()
        finally:
            try:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait(timeout=3)
            except (OSError, KeyboardInterrupt, subprocess.SubprocessError):
                raise native_preflight._Unreaped() from None


def _run(scratch, archive, stop, cancelled):
    name = f"oc-box-factory-tests-{scratch.token}"
    if scratch.exists(name):
        raise TestRunnerError("create")
    _check_cancel(stop, cancelled)
    ident = None
    unreaped = False
    category = "create"
    try:
        code, output = scratch.call(
            *_create_args(scratch, name),
            category="scratch-create",
            timeout=native_preflight._CREATE_SECONDS,
        )
        if code:
            raise TestRunnerError(category)
        ident = native_preflight._one_line(
            output, native_preflight.SHA256, "scratch-create"
        )
        category = "layout"
        _inspect_layout(scratch, name, ident)
        _check_cancel(stop, cancelled)
        category = "outcome"
        code, receipt = _start(scratch, ident, archive, stop, cancelled)
        _, state, *_ = scratch.inspect(ident, name, _PHASE, ident)
        if (
            state.get("Status") not in {"exited", "stopped"}
            or state["Running"]
            or state["Pid"]
            or state.get("OOMKilled") is not False
            or type(state.get("ExitCode")) is not int
            or code != state["ExitCode"]
            or code not in {_PASS, _FAIL, _BAD_ARCHIVE, _BAD_LIMITS}
            or receipt != _RECEIPTS.get(code, b"")
        ):
            raise TestRunnerError(category, uncertain=True)
    except native_preflight._Unreaped:
        unreaped = True
        raise TestRunnerError("cleanup", uncertain=True) from None
    except TestRunnerError:
        raise
    except (Exception, KeyboardInterrupt):
        raise TestRunnerError(category, uncertain=category != "layout") from None
    finally:
        # Never race cleanup with a mutating client that we could not reap.
        if not unreaped:
            try:
                scratch.clean(name, _PHASE, ident)
            except (Exception, KeyboardInterrupt):
                raise TestRunnerError("cleanup", uncertain=True) from None
    if code == _BAD_ARCHIVE:
        raise TestRunnerError("archive")
    if code == _BAD_LIMITS:
        raise TestRunnerError("layout")
    _check_cancel(stop, cancelled)
    return code == _PASS


def run_tests(
    image: str, archive: bytes, stop: Event, cancelled: Callable[[], bool]
) -> bool:
    """Return the verified suite result only after verified container cleanup."""
    match = _IMAGE.fullmatch(image) if isinstance(image, str) else None
    if match is None:
        raise TestRunnerError("image")
    if (
        type(archive) is not bytes
        or not 1024 <= len(archive) <= _MAX_ARCHIVE
        or len(archive) % 512
    ):
        raise TestRunnerError("archive")
    try:
        _check_cancel(stop, cancelled)
        with tempfile.TemporaryDirectory(
            prefix="oc-box-factory-tests-", dir="/tmp"
        ) as work:
            return _run(_scratch(Path(work), match[1]), archive, stop, cancelled)
    except TestRunnerError:
        raise
    except native_preflight._Unreaped:
        raise TestRunnerError("backend", uncertain=True) from None
    except native_preflight.Refusal as exc:
        raise TestRunnerError(
            "image" if exc.category == "stage-image" else "backend"
        ) from None
    except (Exception, KeyboardInterrupt):
        raise TestRunnerError("backend") from None
