"""Disposable local Podman compatibility probe for an exact native V2 artifact."""

import base64
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zlib

if __package__:
    from . import lifecycle_output, studio_approval, web_studio_compat
else:
    import lifecycle_output
    import studio_approval
    import web_studio_compat


VERSION = re.compile(r"2\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})")
SHA256 = re.compile(r"[a-f0-9]{64}")
CONFIRMED_REFUSALS = frozenset({"build-plugin"})
REFUSAL_CATEGORIES = frozenset(
    {
        "unsupported-version",
        "backend",
        "stage-image",
        "scratch-create",
        "stage",
        "sdk",
        "artifact",
        "studio-stage-admission",
        "studio-stage-revocation",
        "probe",
        "build-plugin",
        "cleanup",
    }
)
_IMAGE_REPOSITORY = "docker.io/library/node"
# Official Node 22 Bookworm platform manifests, not a mutable tag or local alias.
STAGE_IMAGES = {
    "x86_64": _IMAGE_REPOSITORY
    + "@sha256:69c6e263db01e9946c7743bbbe9f7b1ba0df384d27ec09e08e5832d6acd3daf3",
    "aarch64": _IMAGE_REPOSITORY
    + "@sha256:f796bda8a91392fe7b5c974ff42abaa5cc801eb6987dca967f1db8be493e0ee3",
}
_LABEL = "io.oc-box.native-preflight"
_PHASE = _LABEL + ".phase"
_STAGE_SECONDS = 210
_PROBE_SECONDS = 100
_CONTROL_SECONDS = 12
# Preparing the pinned image for keep-id on a fresh rootless store can be
# materially slower than inspecting an existing engine object.
_CREATE_SECONDS = 90
_EXE_PATH = "/scratch/runtime/bin/opencode"
_HOME = "/tmp/preflight-home"
_PROJECT = "/tmp/preflight-project"
_PATH = "/usr/local/bin:/usr/bin:/bin"
_CONTROL_OUTPUT = 16384
_CATEGORIES_BY_EXIT = {42: "sdk", 43: "artifact", 44: "build-plugin", 45: "cleanup"}
# The opt-in stage helper uses a closed exit alphabet to refine its original
# refusal status. Successful helpers still return only the strict fingerprint.
_STAGE_STEPS = (
    "cli-package-staging",
    "cli-artifact-verification",
    "sdk-lock-generation",
    "sdk-lock-verification",
    "sdk-materialization",
    "sdk-installed-tree-verification",
)
_STAGE_DETAIL_EXITS = {
    61: ("cli-package-staging", "failure", 41),
    62: ("cli-package-staging", "timeout", 41),
    63: ("cli-artifact-verification", "failure", 43),
    64: ("sdk-lock-generation", "failure", 42),
    65: ("sdk-lock-generation", "timeout", 42),
    66: ("sdk-lock-verification", "failure", 42),
    67: ("sdk-materialization", "failure", 42),
    68: ("sdk-materialization", "timeout", 42),
    69: ("sdk-installed-tree-verification", "failure", 42),
}
_PROBE_STEPS = (
    "sdk-installed-tree-verification",
    "cli-artifact-verification",
    "offline-build",
    "native-process-cleanup",
)
LOG_REASONS = {
    "build-plugin": "build-plugin-failed",
    "unsupported-version": "unsupported-version",
    "backend": "scope-unavailable",
    "stage-image": "stage-image",
    "scratch-create": "scratch-creation",
    "stage": "transport",
    "sdk": "verification",
    "artifact": "verification",
    "studio-stage-admission": "scope-unavailable",
    "studio-stage-revocation": "cleanup-unverified",
    "probe": "startup-failed",
    "cleanup": "cleanup-unverified",
}


class Refusal(ValueError):
    """A fixed category; never carry engine, npm or native diagnostic text."""

    def __init__(self, category, *, proof=None, exit_code=None, _timed_out=False):
        if category not in REFUSAL_CATEGORIES or (
            proof is not None
            and (category not in CONFIRMED_REFUSALS or not SHA256.fullmatch(proof))
        ):
            raise ValueError("Invalid native preflight refusal.")
        self.category = category
        self.proof = proof
        self.exit_code = (
            exit_code if type(exit_code) is int and -255 <= exit_code <= 255 else None
        )
        self._timed_out = _timed_out
        super().__init__(category)


def version_metrics(version):
    if version is None:
        return None
    fields = ("opencode_major", "opencode_minor", "opencode_patch")
    return dict(zip(fields, map(int, version.split("."))))


@contextlib.contextmanager
def _logged_phase(phase, version=None):
    with lifecycle_output.preparation(
        "native-preflight-" + phase, quiet=True, metrics=version_metrics(version)
    ) as report:
        try:
            yield report
        except Refusal as exc:
            report["reason"] = LOG_REASONS[exc.category]
            report["exit_code"] = exc.exit_code
            raise
        else:
            report.setdefault("exit_code", 0)
            report["outcome"] = "success"


class _Details:
    def __init__(self):
        self.warned = False
        try:
            self.enabled = lifecycle_output.details_enabled()
        except (Exception, KeyboardInterrupt):
            self.enabled = True
            self.disable()

    def unavailable(self):
        if self.enabled and not self.warned:
            self.warned = True
            with contextlib.suppress(Exception, KeyboardInterrupt):
                lifecycle_output.preparation_diagnostics_unavailable()

    def disable(self):
        self.unavailable()
        self.enabled = False

    def report(self, phase, step, code, *, exit_code=None):
        if self.enabled:
            try:
                lifecycle_output.preparation_detail(
                    "native-preflight-" + phase,
                    step,
                    "launcher",
                    code,
                    exit_code=exit_code,
                )
            except (Exception, KeyboardInterrupt):
                self.disable()

    @contextlib.contextmanager
    def step(self, phase, step):
        self.report(phase, step, "started")
        try:
            yield
        except BaseException as error:
            timed_out = isinstance(error, Refusal) and error._timed_out
            self.report(phase, step, "timeout" if timed_out else "failure")
            raise
        else:
            self.report(phase, step, "success")

    def stage_result(self, failure=None):
        # A terminal helper status confirms the completed prefix, not its
        # timing. Publish only the outcomes we know after the helper exits.
        completed = _STAGE_STEPS
        if failure is not None:
            step, code, exit_code = failure
            completed = completed[: completed.index(step)]
        for finished in completed:
            self.report("stage", finished, "success")
        if failure is not None:
            self.report("stage", step, code, exit_code=exit_code)

    def probe_result(self, exit_code):
        if exit_code == 0:
            for step in _PROBE_STEPS:
                self.report("probe", step, "success")
            return
        # A definitive Build refusal requires confirmed teardown. Conversely
        # failed teardown does not tell us whether the Build check passed.
        index = exit_code - 42
        for step in _PROBE_STEPS[: min(index, 2)]:
            self.report("probe", step, "success")
        self.report("probe", _PROBE_STEPS[index], "failure", exit_code=exit_code)
        if exit_code == 44:
            self.report("probe", "native-process-cleanup", "success")
        elif exit_code == 45:
            self.report("probe", "offline-build", "unavailable")


# Reused verbatim by the staging container and by the live runtime admission
# check. npm's postinstall *executes* the candidate; use --ignore-scripts and
# the explicit materialization mode instead. Never execute a wrapper to find
# out what it resolves to.
FINGERPRINT_SOURCE = r"""
import contextlib
import hashlib
import json
import os
import re
import secrets
import stat
import sys

_CLI = "lib/node_modules/@opencode/cli"
_EXE = _CLI + "/bin/opencode.exe"
_DIR = os.O_DIRECTORY | os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
_SHA = re.compile(r"[a-f0-9]{64}")
_VERSION = re.compile(r"2\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})")
_MAX_BINARY = 768 * 1024 * 1024


@contextlib.contextmanager
def directory(parent, path):
    fd = os.dup(parent)
    try:
        for component in path.split("/"):
            if component in ("", ".", ".."):
                raise ValueError()
            next_fd = os.open(component, _DIR, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def prefix_directory(prefix):
    if not os.path.isabs(prefix) or os.path.normpath(prefix) != prefix:
        raise ValueError()
    root = os.open("/", _DIR)
    try:
        with directory(root, prefix[1:]) as fd:
            yield fd
    finally:
        os.close(root)


def snapshot(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_ctime_ns, info.st_mtime_ns)


def native_digest(fd):
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or not info.st_mode & 0o111
        or info.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWOTH)
        or not 64 <= info.st_size <= _MAX_BINARY
    ):
        raise ValueError()
    elf = os.read(fd, 64)
    machine = {"x86_64": 62, "aarch64": 183}.get(os.uname().machine)
    if (
        len(elf) != 64 or elf[:7] != b"\x7fELF\x02\x01\x01"
        or int.from_bytes(elf[16:18], "little") not in (2, 3)
        or int.from_bytes(elf[18:20], "little") != machine
        or int.from_bytes(elf[20:24], "little") != 1
    ):
        raise ValueError()
    h = hashlib.sha256(elf)
    remaining = info.st_size - len(elf)
    while remaining:
        data = os.read(fd, min(1024 * 1024, remaining))
        if not data:
            raise ValueError()
        h.update(data)
        remaining -= len(data)
    if os.read(fd, 1) or snapshot(os.fstat(fd)) != snapshot(info):
        raise ValueError()
    return h.hexdigest()


@contextlib.contextmanager
def open_native(prefix):
    with prefix_directory(prefix) as base, directory(base, "bin") as bin_dir:
        alias = os.readlink("opencode", dir_fd=bin_dir)
        if alias not in ("../" + _EXE, prefix + "/" + _EXE):
            raise ValueError()
        with directory(base, _CLI + "/bin") as target:
            fd = os.open("opencode.exe", _FILE, dir_fd=target)
            try:
                proof = native_digest(fd)
                if (
                    snapshot(os.stat("opencode.exe", dir_fd=target, follow_symlinks=False))
                    != snapshot(os.fstat(fd))
                    or os.readlink("opencode", dir_fd=bin_dir) != alias
                ):
                    raise ValueError()
                yield fd, proof
            finally:
                os.close(fd)


@contextlib.contextmanager
def open_slot(prefix, digest):
    if not _SHA.fullmatch(digest):
        raise ValueError()
    with prefix_directory(prefix) as base, directory(base, ".oc-box-native-slots") as slots:
        slots_dev = os.fstat(slots).st_dev
        if not os.fstatvfs(slots).f_flag & os.ST_RDONLY:
            raise ValueError()
        with directory(slots, digest) as target:
            target_dev = os.fstat(target).st_dev
            if not os.fstatvfs(target).f_flag & os.ST_RDONLY or target_dev != slots_dev:
                raise ValueError()
            fd = os.open("opencode", _FILE, dir_fd=target)
            try:
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or not info.st_mode & 0o111
                    or info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
                    or not os.fstatvfs(fd).f_flag & os.ST_RDONLY
                    or info.st_dev != target_dev
                ):
                    raise ValueError()
                proof = native_digest(fd)
                if (
                    proof != digest
                    or not os.fstatvfs(fd).f_flag & os.ST_RDONLY
                    or snapshot(os.stat("opencode", dir_fd=target, follow_symlinks=False))
                    != snapshot(os.fstat(fd))
                ):
                    raise ValueError()
                yield fd, proof
            finally:
                os.close(fd)


def fingerprint(prefix):
    with open_native(prefix) as (_, proof):
        return proof


def platform_package(*, glibc_runtime=False, musl_runtime=False):
    if glibc_runtime and musl_runtime:
        raise ValueError()
    machine = os.uname().machine
    platform = {"x86_64": "x64", "aarch64": "arm64"}.get(machine)
    if platform is None:
        raise ValueError()
    variant = ""
    if platform == "x64":
        with open("/proc/cpuinfo", "rb") as stream:
            flags = stream.read(1024 * 1024 + 1)
        if len(flags) > 1024 * 1024:
            raise ValueError()
        if not re.search(rb"(^|\s)avx2(\s|$)", flags, re.IGNORECASE):
            variant = "-baseline"
    if musl_runtime:
        variant += "-musl"
    elif not glibc_runtime:
        try:
            gnu_libc = os.confstr("CS_GNU_LIBC_VERSION")
        except (AttributeError, OSError, ValueError):
            gnu_libc = None
        if not gnu_libc:
            variant += "-musl"
    return "@opencode/cli-linux-" + platform + variant


def package_json(fd):
    with os.fdopen(os.open("package.json", _FILE, dir_fd=fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise ValueError()
        value = json.loads(stream.read(65537))
    if not isinstance(value, dict):
        raise ValueError()
    return value


@contextlib.contextmanager
def platform_binary(base, package, version):
    # npm's ordinary global install nests the platform package; a global
    # install explicitly naming that package may place it beside the launcher.
    with contextlib.ExitStack() as stack:
        found = []
        for location in (_CLI + "/node_modules/" + package, "lib/node_modules/" + package):
            try:
                found.append(stack.enter_context(directory(base, location)))
            except FileNotFoundError:
                continue
        if len(found) != 1:
            raise ValueError()
        package_dir = found[0]
        metadata = package_json(package_dir)
        if metadata.get("name") != package or metadata.get("version") != version:
            raise ValueError()
        yield stack.enter_context(directory(package_dir, "bin"))


def wrapper_commands(metadata, package, version):
    commands = metadata.get("bin")
    dependencies = metadata.get("optionalDependencies")
    if (
        metadata.get("name") != "@opencode/cli" or metadata.get("version") != version
        or not isinstance(commands, dict)
        or commands.get("opencode") not in ("./bin/opencode.exe", "bin/opencode.exe")
        or commands.get("opencode2") != commands["opencode"]
        or not all(
            re.fullmatch(r"opencode(?:[0-9]+|-[A-Za-z0-9_-]+)?", alias)
            and target == commands["opencode"]
            for alias, target in commands.items()
        )
        or metadata.get("opencodeSourceBinary", "opencode") != "opencode"
        or not isinstance(dependencies, dict) or dependencies.get(package) != version
    ):
        raise ValueError()
    return commands


def materialize(prefix, version, expected=None):
    if not _VERSION.fullmatch(version) or (
        expected is not None and not _SHA.fullmatch(expected)
    ):
        raise ValueError()
    package = platform_package()
    with prefix_directory(prefix) as base, directory(base, _CLI) as cli:
        commands = wrapper_commands(package_json(cli), package, version)
        with platform_binary(base, package, version) as origin:
            fd = os.open("opencode", _FILE, dir_fd=origin)
            try:
                proof = native_digest(fd)
                if expected is not None and expected != proof:
                    raise ValueError()
                for parent in (base, cli):
                    try:
                        os.mkdir("bin", 0o755, dir_fd=parent)
                    except FileExistsError:
                        pass
                with directory(base, "bin") as bin_dir, directory(cli, "bin") as target:
                    for alias in commands:
                        try:
                            os.readlink(alias, dir_fd=bin_dir)
                        except FileNotFoundError:
                            pass
                    tmp = ".oc-box-native-" + secrets.token_hex(12)
                    os.link("opencode", tmp, src_dir_fd=origin, dst_dir_fd=target,
                            follow_symlinks=False)
                    try:
                        opened = os.fstat(fd)
                        linked = os.stat(tmp, dir_fd=target, follow_symlinks=False)
                        if snapshot(opened) != snapshot(linked):
                            raise ValueError()
                        # The link changed ctime. Rehash pinned bytes before
                        # exposing either launch alias.
                        os.lseek(fd, 0, os.SEEK_SET)
                        if native_digest(fd) != proof:
                            raise ValueError()
                        os.replace(tmp, "opencode.exe", src_dir_fd=target, dst_dir_fd=target)
                    finally:
                        try:
                            os.unlink(tmp, dir_fd=target)
                        except FileNotFoundError:
                            pass
                    for alias in commands:
                        tmp = ".oc-box-native-" + secrets.token_hex(12)
                        os.symlink("../" + _EXE, tmp, dir_fd=bin_dir)
                        try:
                            os.replace(tmp, alias, src_dir_fd=bin_dir, dst_dir_fd=bin_dir)
                        finally:
                            try:
                                os.unlink(tmp, dir_fd=bin_dir)
                            except FileNotFoundError:
                                pass
            finally:
                os.close(fd)
    if fingerprint(prefix) != proof:
        raise ValueError()
    return proof


if __name__ == "__main__":
    try:
        if len(sys.argv) == 2:
            print(fingerprint(sys.argv[1]))
        elif len(sys.argv) == 4 and sys.argv[2] == "--slot":
            with open_slot(sys.argv[1], sys.argv[3]) as (_, proof):
                print(proof)
        elif len(sys.argv) == 5 and sys.argv[2] == "--materialize":
            print(materialize(sys.argv[1], sys.argv[3], sys.argv[4]))
        else:
            raise ValueError()
    except Exception:
        raise SystemExit(1) from None
"""


EXEC_SOURCE = (
    FINGERPRINT_SOURCE.split('\n\nif __name__ == "__main__":', 1)[0]
    + r"""
try:
    prefix, expected = sys.argv[1:3]
    args = sys.argv[3:]
    slot = bool(args) and args[0] == "--slot"
    if slot:
        args = args[1:]
    if not args:
        raise ValueError()
    opener = open_slot(prefix, expected) if slot else open_native(prefix)
    with opener as (fd, proof):
        if proof != expected:
            raise ValueError()
        # A companion Python bridge may spawn the CLI after it has started.
        # Keep this fd open in that bridge and give it the fixed parent-fd name.
        os.set_inheritable(fd, True)
        name = f"/proc/{os.getpid()}/fd/{fd}"
        command = [name if item == prefix + "/bin/opencode" else item for item in args]
        env = dict(os.environ)
        if slot:
            slot_dir = prefix + "/.oc-box-native-slots/" + expected
            env["PATH"] = slot_dir + (":" + env["PATH"] if env.get("PATH") else "")
        os.execvpe(command[0], command, env)
except Exception:
    raise SystemExit(126) from None
"""
)


# A plain upgrade of an enrolled workspace still needs a positive artifact
# match before the durable floor can change. Fetch public package bytes only;
# do not start a Podman scratch container, run npm, or open either native store.
ARTIFACT_SOURCE = (
    FINGERPRINT_SOURCE.split('\n\nif __name__ == "__main__":', 1)[0]
    + r"""
import base64
import gzip
import http.client
import tarfile
import tempfile

REGISTRY = "registry.npmjs.org"
TRANSFER_LIMIT = 256 * 1024 * 1024
BLOCK = 1024 * 1024


@contextlib.contextmanager
def public_response(path):
    with contextlib.closing(http.client.HTTPSConnection(REGISTRY, timeout=15)) as conn:
        # A fixed origin with no redirects, ambient proxies, cookies or credentials.
        conn.request("GET", path, headers={"Accept-Encoding": "identity"})
        with conn.getresponse() as response:
            if response.status != 200 or response.getheader("Content-Encoding") not in (
                None, "identity",
            ):
                raise ValueError()
            yield response


def release_manifest(package, version):
    leaf = package.split("/", 1)[1]
    with public_response("/@opencode%2f" + leaf + "/" + version) as response:
        raw = response.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise ValueError()
    value = json.loads(raw)
    if value.get("name") != package or value.get("version") != version:
        raise ValueError()
    return value


def payload_digest(package, version):
    leaf = package.split("/", 1)[1]
    manifest = release_manifest(package, version)
    path = f"/@opencode/{leaf}/-/{leaf}-{version}.tgz"
    dist = manifest["dist"]
    algorithm, _, encoded = dist["integrity"].partition("-")
    if algorithm != "sha512" or dist["tarball"] != "https://" + REGISTRY + path:
        raise ValueError()
    integrity = base64.b64decode(encoded, validate=True)
    if len(integrity) != 64:
        raise ValueError()
    with tempfile.TemporaryFile() as archive, public_response(path) as response:
        checksum = hashlib.sha512()
        remaining = TRANSFER_LIMIT
        while chunk := response.read(min(BLOCK, remaining + 1)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError()
            checksum.update(chunk)
            archive.write(chunk)
        if checksum.digest() != integrity:
            raise ValueError()
        archive.seek(0)
        with gzip.GzipFile(fileobj=archive, mode="rb") as unpacked:
            return platform_payload(unpacked, package, version)


def platform_payload(stream, package, version):
    # Read the required regular files, never extract paths or parse tar
    # extensions. Bounded extra package files cannot affect the executable.
    seen = set()
    proof = None
    extra = 1024 * 1024
    for _ in range(33):
        header = stream.read(512)
        if header == bytes(512):
            break
        member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        if (
            not member.isfile()
            or member.size < 0
            or member.name in seen
            or not member.name.startswith("package/")
            or any(part in ("", ".", "..") for part in member.name.split("/"))
        ):
            raise ValueError()
        seen.add(member.name)
        if member.name == "package/package.json" and 0 < member.size <= 65536:
            manifest = json.loads(stream.read(member.size))
            if manifest.get("name") != package or manifest.get("version") != version:
                raise ValueError()
        elif member.name == "package/bin/opencode" and 64 <= member.size <= _MAX_BINARY:
            remaining = member.size
            digest = hashlib.sha256()
            while remaining:
                chunk = stream.read(min(BLOCK, remaining))
                if not chunk:
                    raise ValueError()
                digest.update(chunk)
                remaining -= len(chunk)
            proof = digest.hexdigest()
        elif member.name in ("package/package.json", "package/bin/opencode"):
            raise ValueError()
        else:
            extra -= member.size
            if extra < 0 or len(stream.read(member.size)) != member.size:
                raise ValueError()
        padding = (-member.size) % 512
        if stream.read(padding) != bytes(padding):
            raise ValueError()
    else:
        raise ValueError()
    tail = stream.read(10241)
    if (
        proof is None or "package/package.json" not in seen
        or not 512 <= len(tail) <= 10240 or any(tail)
    ):
        raise ValueError()
    return proof


def official_digest(version, *, musl_runtime=False):
    if not _VERSION.fullmatch(version):
        raise ValueError()
    # Guarded catalog workspaces are native Linux on glibc distributions;
    # standalone Alpine workspaces opt in to --musl explicitly.
    package = platform_package(
        glibc_runtime=not musl_runtime, musl_runtime=musl_runtime
    )
    metadata = release_manifest("@opencode/cli", version)
    wrapper_commands(metadata, package, version)
    return payload_digest(package, version)


if __name__ == "__main__":
    try:
        musl = len(sys.argv) == 3 and sys.argv[2] == "--musl"
        if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and not musl):
            raise ValueError()
        print(official_digest(sys.argv[1], musl_runtime=musl), flush=True)
    except Exception:
        raise SystemExit(1) from None
"""
)


_STAGE_PACKAGES = r"""
import contextlib
import json
import os
from pathlib import Path
import re
import resource
import select
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tarfile
import threading
import time
from urllib.parse import urlsplit


REGISTRY = "registry.npmjs.org"
TRANSFER = 256 * 1024 * 1024


class RegistryProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 8
    slots = threading.BoundedSemaphore(8)
    count_lock = threading.Lock()
    remaining = TRANSFER

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def admit(self, size):
        with self.count_lock:
            self.remaining -= size
            return self.remaining >= 0

    def handle_error(self, request, client_address):
        pass


class Tunnel(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(8)
        if not re.fullmatch(
            rb"CONNECT registry\.npmjs\.org:443 HTTP/1\.[01]\r\n", self.rfile.readline(512)
        ):
            return
        budget = 8192
        while budget > 0:
            line = self.rfile.readline(min(1024, budget))
            budget -= len(line)
            if line == b"\r\n":
                break
            if not line.endswith(b"\r\n"):
                return
        else:
            return
        with socket.create_connection((REGISTRY, 443), timeout=8) as upstream:
            self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            upstream.settimeout(8)
            peers = {self.connection: upstream, upstream: self.connection}
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                for source in select.select(list(peers), [], [], 1)[0]:
                    frame = source.recv(65536)
                    if not frame or not self.server.admit(len(frame)):
                        return
                    peers[source].sendall(frame)


def canonical_lock(path, version):
    packages = sdk["sdk_lock_packages"](path, version)
    if packages is None:
        return False
    for location, item in packages.items():
        if not location:
            continue
        url = urlsplit(item.get("resolved", ""))
        if (
            url.scheme != "https" or url.netloc != REGISTRY
            or not url.path.startswith("/") or not url.path.endswith(".tgz")
            or url.query or url.fragment or item.get("link")
            or not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", item.get("integrity", ""))
        ):
            return False
    return True


def publish_sdk(config, destination):
    # The audited 2.3.2 and 2.4.0 SDKs each contain ~20k entries / 132 MiB.
    # Leave bounded headroom; refuse large or ambiguous future layouts.
    remaining = 192 * 1024 * 1024
    entries = 32768
    for parent, directories, files in os.walk(config, followlinks=False):
        for item in directories + files:
            path = Path(parent) / item
            info = path.lstat()
            entries -= 1
            if stat.S_ISREG(info.st_mode):
                remaining -= info.st_size
            elif stat.S_ISLNK(info.st_mode):
                if os.path.isabs(os.readlink(path)) or not path.resolve(strict=True).is_relative_to(config):
                    raise ValueError()
            elif not stat.S_ISDIR(info.st_mode):
                raise ValueError()
            if entries < 0 or remaining < 0:
                raise ValueError()
    shutil.copytree(config, destination, symlinks=True)


def stage_cli(npm, runtime, wrapper_dir, package, version):
    wrapper_dir.mkdir()
    # A global install of the wrapper resolves every Linux x64 variant,
    # even with --omit=optional on supported npm. Pack only the tiny wrapper
    # and install exactly one platform artifact. Copy just the wrapper's
    # bounded manifest; never extract or run its scripts or launcher stub.
    npm("pack", "--pack-destination", str(wrapper_dir), f"@opencode/cli@{version}")
    wrapper = wrapper_dir / f"opencode-cli-{version}.tgz"
    info = wrapper.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 1 <= info.st_size <= 1024 * 1024:
        raise ValueError()
    manifest = None
    with tarfile.open(wrapper, "r:gz") as archive:
        for count, item in enumerate(archive):
            if count >= 64 or not 0 <= item.size <= 1024 * 1024:
                raise ValueError()
            if item.name != "package/package.json":
                continue
            if manifest is not None or not item.isreg() or not 1 <= item.size <= 65536:
                raise ValueError()
            with archive.extractfile(item) as source:
                manifest = source.read(65537)
            if len(manifest) != item.size:
                raise ValueError()
    if manifest is None:
        raise ValueError()
    npm("install", "--global", f"--prefix={runtime}", f"{package}@{version}")
    target = runtime / "lib/node_modules/@opencode/cli"
    target.mkdir(parents=True)
    with (target / "package.json").open("xb") as stream:
        stream.write(manifest)


def stage_refusal(exit_code, step, error):
    outcome = "timeout" if isinstance(error, subprocess.TimeoutExpired) else "failure"
    details = globals().get("_STAGE_DETAIL_EXITS", {})
    return SystemExit(details.get((step, outcome, exit_code), exit_code))


def fetch(version):
    resource.setrlimit(resource.RLIMIT_FSIZE, (768 * 1024 * 1024,) * 2)
    os.umask(0o077)
    os.environ["HOME"] = "/tmp/npm-home"
    Path(os.environ["HOME"]).mkdir()
    with RegistryProxy(("127.0.0.1", 0), Tunnel) as proxy:
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        address = f"http://127.0.0.1:{proxy.server_address[1]}"
        # npm's Node fetch stack uses this allowlisted tunnel. Do not execute
        # lifecycle scripts, run Git, send audit requests or read any .npmrc.
        options = [
            "npm", f"--registry=https://{REGISTRY}/",
            f"--userconfig={os.environ['HOME']}/user.npmrc",
            "--globalconfig=/dev/null", "--cache=/tmp/npm-cache",
            f"--https-proxy={address}", f"--proxy={address}", "--noproxy=",
            "--strict-ssl=true", "--git=/bin/false", "--no-audit", "--no-fund",
            "--ignore-scripts", "--maxsockets=4", "--fetch-retries=0",
            "--fetch-timeout=90000", "--loglevel=error",
        ]

        def npm(*args):
            subprocess.run(
                [*options, *args], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                cwd="/tmp", check=True, timeout=160,
            )

        try:
            package = artifact["platform_package"]()
            stage_cli(npm, Path("/tmp/runtime"), Path("/tmp/wrapper"), package, version)
        except Exception as error:
            raise stage_refusal(41, "cli-package-staging", error) from None
"""

_STAGE_MATERIALIZE = r"""        try:
            proof = artifact["materialize"]("/tmp/runtime", version)
            # npm extracts into bounded tmpfs. Copy only the verified CLI
            # target, not its package tree or registry cache, across phases.
            target = Path("/scratch/runtime")
            executable = artifact["_EXE"]
            (target / executable).parent.mkdir(parents=True)
            shutil.copyfile(Path("/tmp/runtime") / executable, target / executable)
            (target / executable).chmod(0o700)
            (target / "bin").mkdir()
            (target / "bin/opencode").symlink_to("../" + executable)
            if artifact["fingerprint"](str(target)) != proof:
                raise ValueError()
        except Exception as error:
            raise stage_refusal(43, "cli-artifact-verification", error) from None
"""

_STAGE_SDK = r"""        step = "sdk-lock-generation"
        try:
            config = Path("/tmp/sdk")
            config.mkdir()
            manifest = sdk["runtime_manifest"](
                {}, sdk["V2_PLUGIN_PACKAGE"], version, sdk["sdk_security_overrides"](version)
            )
            (config / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
            prefix = f"--prefix={config}"
            strategy = "--install-strategy=shallow"
            npm("install", prefix, strategy, "--package-lock-only")
            step = "sdk-lock-verification"
            if not canonical_lock(config / "package-lock.json", version):
                raise ValueError()
            step = "sdk-materialization"
            npm("ci", prefix, strategy)
            step = "sdk-installed-tree-verification"
            if not sdk["sdk_modules_match"](config, version):
                raise ValueError()
            publish_sdk(config, "/scratch/sdk")
        except Exception as error:
            raise stage_refusal(42, step, error) from None
        return proof


if __name__ == "__main__":
    try:
        print(fetch(sys.argv[1]), flush=True)
    except Exception:
        raise SystemExit(41) from None
"""

# Keep the owning stage's embedded source unchanged.
_STAGE = _STAGE_PACKAGES + _STAGE_MATERIALIZE + _STAGE_SDK

# The supervised fixture still fetches, verifies and publishes the genuine
# staged bytes. Its PID 1 then waits for the supervisor to withdraw the grant
# while the attach, workload namespace and pasta are still alive. No network
# destination or credentials are added here.
_STUDIO_STAGE = _STAGE.replace(
    "print(fetch(sys.argv[1]), flush=True)",
    """proof = fetch(sys.argv[1])
        ready = Path("/scratch/.studio-stage-ready")
        release = Path("/scratch/.studio-stage-release")
        with ready.open("xb") as marker:
            marker.write(b"ready\\n")
        deadline = time.monotonic() + """
    + str(_STAGE_SECONDS)
    + """
        while not release.exists():
            if time.monotonic() >= deadline:
                raise ValueError()
            time.sleep(0.02)
        fd = os.open(release, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as marker:
            if not stat.S_ISREG(os.fstat(fd).st_mode) or marker.read(11) != b"withdrawn\\n":
                raise ValueError()
        print(proof, flush=True)""",
    1,
)

# Only the standalone check uses this stage. Both stages source the exact
# wrapper and platform package through the same scriptless official npm path.
# The offline probe launches one command, so only bind the primary metadata.
_PRIMARY_STAGE_SOURCE = r"""
def publish_primary(prefix, target, package, version):
    with (
        artifact["prefix_directory"](prefix) as base,
        artifact["directory"](base, artifact["_CLI"]) as cli,
    ):
        metadata = artifact["package_json"](cli)
        commands = metadata.get("bin")
        dependencies = metadata.get("optionalDependencies")
        if (
            metadata.get("name") != "@opencode/cli" or metadata.get("version") != version
            or not isinstance(commands, dict)
            or commands.get("opencode") not in ("./bin/opencode.exe", "bin/opencode.exe")
            or metadata.get("opencodeSourceBinary", "opencode") != "opencode"
            or not isinstance(dependencies, dict) or dependencies.get(package) != version
        ):
            raise ValueError()
        with artifact["platform_binary"](base, package, version) as origin:
            fd = os.open("opencode", artifact["_FILE"], dir_fd=origin)
            with os.fdopen(fd, "rb") as source:
                proof = artifact["native_digest"](source.fileno())
                executable = target / artifact["_EXE"]
                executable.parent.mkdir(parents=True)
                source.seek(0)
                with executable.open("xb") as destination:
                    shutil.copyfileobj(source, destination, 1024 * 1024)
                executable.chmod(0o700)
    (target / "bin").mkdir()
    (target / "bin/opencode").symlink_to("../" + artifact["_EXE"])
    if artifact["fingerprint"](str(target)) != proof:
        raise ValueError()
    return proof
"""

_PRIMARY_STAGE = (
    _PRIMARY_STAGE_SOURCE
    + _STAGE_PACKAGES
    + r"""
        try:
            proof = publish_primary("/tmp/runtime", Path("/scratch/runtime"), package, version)
        except Exception as error:
            raise stage_refusal(43, "cli-artifact-verification", error) from None
"""
    + _STAGE_SDK
)


_PROBE = r"""
import json
import os
from pathlib import Path
import re
import resource
import select
import shutil
import subprocess
import sys
import time


def agrees(binary, version):
    exact = rb"(?:opencode[ \t]+)?v?" + re.escape(version.encode("ascii")) + rb"\r?\n"
    with subprocess.Popen(
        [binary, "--version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, start_new_session=True,
    ) as child:
        output = bytearray()
        deadline = time.monotonic() + 10
        try:
            while len(output) < 128 and time.monotonic() < deadline:
                if not select.select([child.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                    break
                chunk = os.read(child.stdout.fileno(), 128 - len(output))
                if not chunk:
                    return child.wait(timeout=1) == 0 and re.fullmatch(exact, output) is not None
                output.extend(chunk)
            return False
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2)


def probe(version, expected, settings):
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024,) * 2)
    os.umask(0o077)
    home = Path(settings["home"])
    project = Path(settings["project"])
    config = home / ".config/opencode"
    project.mkdir()
    os.chdir(project)
    shutil.copytree("/scratch/sdk", config, symlinks=True)
    if not sdk["sdk_modules_match"](config, version):
        raise SystemExit(42)
    build = config / "plugins/oc-box-build-permissions"
    build.mkdir(parents=True)
    (build / "package.json").write_text('{"type":"module","main":"index.js"}', encoding="utf-8")
    (build / "index.js").write_text(settings["plugin"], encoding="utf-8")
    profile = config / "oc-box-profile.json"
    profile.write_text(json.dumps(settings["profile"]), encoding="utf-8")
    os.environ.update({
        "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local/share"),
        "XDG_STATE_HOME": str(home / ".local/state"), "XDG_CACHE_HOME": str(home / ".cache"),
        "PWD": str(project), "SHELL": "/bin/bash", "OC_BOX_CONTAINER": "1",
        "OPENCODE_CONFIG": str(profile), "OPENCODE_CONFIG_CONTENT": json.dumps(settings["overlay"]),
        "OPENCODE_DISABLE_MODELS_FETCH": "1", "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_SANDBOX": "1", "OPENCODE_DB": "oc-box-v2.db",
    })
    binary = settings["binary"]
    try:
        if artifact["fingerprint"]("/scratch/runtime") != expected or not agrees(binary, version):
            raise ValueError()
    except Exception:
        raise SystemExit(43) from None
    exit_info, admitted = {}, False
    deadline = time.monotonic() + 66
    try:
        with bridge["server"](binary, exit_info=exit_info, startup_deadline=deadline) as request:
            admitted = True
            try:
                plugins = bridge["ready_plugins"](request, str(project), startup_deadline=deadline)
                build = [p for p in plugins if p.get("id") == "oc-box.build-permissions"]
                if len(build) != 1 or build[0]["state"]["status"] != "active" or not request.alive():
                    raise ValueError()
            except bridge["FixedError"] as error:
                # Only a definitive failed required plugin is cacheable. An
                # absent/malformed response or timeout says nothing permanent.
                if str(error) == bridge["BUILD_PLUGIN_FAILED"]:
                    raise SystemExit(44) from None
                raise
    finally:
        if exit_info.get("forced") or (admitted and exit_info != {"code": 0, "forced": False}):
            raise SystemExit(45)
    return expected


if __name__ == "__main__":
    try:
        result = probe(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]))
        print(result, flush=True)
    except Exception:
        raise SystemExit(46) from None
"""


class _CommandError(Exception):
    pass


class _CommandTimeout(_CommandError):
    pass


class _Unreaped(Exception):
    pass


def _engine_command(podman, env, args):
    prefix = (podman, "--remote=false") if isinstance(podman, str) else podman
    return (
        *prefix,
        "--default-mounts-file",
        str(Path(env["XDG_CONFIG_HOME"]) / "containers/mounts.conf"),
        *args,
    )


def _invoke(
    podman, env, args, *, limit=_CONTROL_OUTPUT, timeout=_CONTROL_SECONDS, approval=None
):
    """Bound the *only* output pipe, and reap our specific local engine client."""
    deadline = time.monotonic() + timeout
    child = subprocess.Popen(
        _engine_command(podman, env, args),
        env=env,
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    data = bytearray()
    watched = [child.stdout]
    if approval is not None:
        watched.extend((approval.endpoint, approval.pidfd))
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _CommandTimeout()
            ready = select.select(watched, [], [], remaining)[0]
            if not ready:
                raise _CommandTimeout()
            if ready != [child.stdout]:
                raise Refusal("studio-stage-revocation")
            chunk = os.read(child.stdout.fileno(), min(4096, limit + 1 - len(data)))
            if not chunk:
                if approval is not None:
                    approval.idle()
                code = child.wait(timeout=max(0, deadline - time.monotonic()))
                return code, bytes(data)
            data.extend(chunk)
            if len(data) > limit:
                raise _CommandError()
    finally:
        child.stdout.close()
        try:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait(timeout=3)
        except (OSError, KeyboardInterrupt, subprocess.SubprocessError):
            raise _Unreaped() from None


def _checked(podman, env, args, *, category, **kwargs):
    try:
        return _invoke(podman, env, args, **kwargs)
    except Refusal:
        raise
    except (_CommandTimeout, subprocess.TimeoutExpired):
        raise Refusal(category, _timed_out=True) from None
    except (OSError, ValueError, subprocess.SubprocessError, _CommandError):
        raise Refusal(category) from None


def _private_env(root, reviewed=None):
    if reviewed is None:
        data = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local/share")
        runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    else:
        data = reviewed.get("XDG_DATA_HOME") or reviewed["HOME"] + "/.local/share"
        runtime = reviewed.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    if not all(Path(path).is_absolute() for path in (data, runtime)):
        raise Refusal("backend")
    config = root / "home/.config"
    defaults = config / "containers"
    defaults.mkdir(parents=True)
    # libpod's subscription-mount lookup can read HOME independently of XDG.
    mounts = defaults / "mounts.conf"
    mounts.touch()
    hooks = root / "hooks"
    hooks.mkdir()
    engine = defaults / "containers.conf"
    engine.write_text(
        '[engine]\nevents_logger = "none"\nhooks_dir = ['
        + json.dumps(str(hooks))
        + "]\n",
        encoding="utf-8",
    )
    return {
        "PATH": _PATH + ":/usr/sbin:/sbin",
        "LANG": "C.UTF-8",
        "HOME": str(root / "home"),
        "XDG_CONFIG_HOME": str(config),
        "XDG_DATA_HOME": data,
        "XDG_RUNTIME_DIR": runtime,
        "CONTAINERS_CONF": str(engine),
    }


@contextlib.contextmanager
def _termination():
    """An ordinary CLI SIGTERM takes the same cleanup path as Ctrl-C."""
    main = threading.current_thread() is threading.main_thread()
    previous = signal.getsignal(signal.SIGTERM)
    changed = main and previous == signal.SIG_DFL

    def interrupted(_signum, _frame):
        raise KeyboardInterrupt

    if changed:
        signal.signal(signal.SIGTERM, interrupted)
    try:
        yield
    finally:
        if changed:
            signal.signal(signal.SIGTERM, previous)


def _one_line(output, pattern, category):
    try:
        value = output.decode("ascii")
    except UnicodeError:
        raise Refusal(category) from None
    if not value.endswith("\n") or not pattern.fullmatch(value[:-1]):
        raise Refusal(category)
    return value[:-1]


class _Scratch:
    def __init__(
        self,
        root,
        podman,
        env,
        image,
        *,
        studio=None,
        reference=None,
        still_accepted=None,
    ):
        self.podman, self.env, self.image = podman, env, image
        self.studio, self.reference = studio, reference
        self.still_accepted = still_accepted
        self.artifacts = root / "artifacts"
        self.artifacts.mkdir(mode=0o700)
        self.token = secrets.token_hex(16)
        self.retain = False

    def call(self, *args, category, **kwargs):
        podman = self.podman
        if self.studio is not None:
            podman = self.podman()
            if category != "cleanup":
                try:
                    left = (
                        self.studio.before_attach()
                        if category == "stage"
                        else studio_approval.Wire.remaining(self.studio.cutoff)
                    )
                except studio_approval.Unverified:
                    raise Refusal("studio-stage-admission") from None
                kwargs["timeout"] = min(kwargs.get("timeout", _CONTROL_SECONDS), left)
                if args[:2] == ("start", "--attach"):
                    kwargs["approval"] = self.studio.wire
        return _checked(podman, self.env, args, category=category, **kwargs)

    def exists(self, selector):
        code, output = self.call("container", "exists", selector, category="cleanup")
        if output or code not in (0, 1):
            raise Refusal("cleanup")
        return code == 0

    def inspect(self, selector, name, phase, ident=None):
        fields = (
            ".ID",
            ".Name",
            ".Config.Labels",
            ".State",
            ".Image",
            ".Mounts",
            ".HostConfig.PortBindings",
            ".HostConfig.NetworkMode",
        )
        template = "\n".join("{{json " + field + "}}" for field in fields)
        code, output = self.call(
            "container", "inspect", "--format", template, selector, category="cleanup"
        )
        try:
            if code:
                raise ValueError()
            cid, actual_name, labels, state, image, mounts, ports, network = (
                json.loads(line) for line in output.splitlines()
            )
            if (
                not SHA256.fullmatch(cid)
                or ident is not None
                and cid != ident
                or actual_name != name
                or labels.get(_LABEL) != self.token
                or labels.get(_PHASE) != phase
                or image != self.image
                or not isinstance(state, dict)
                or type(state.get("Running")) is not bool
                or type(state.get("Pid")) is not int
            ):
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise Refusal("cleanup") from None
        return cid, state, mounts, ports, network

    def clean(self, name, phase, ident):
        if ident is not None:
            if not self.exists(ident):
                # No launch can pass relying on an independently removed
                # container, but verified absence is enough for cleanup.
                if self.exists(name):
                    raise Refusal("cleanup")
                return
        elif not self.exists(name):
            return
        cid, state, *_ = self.inspect(ident or name, name, phase, ident)
        if state["Running"]:
            code, _ = self.call("stop", "--time=3", cid, category="cleanup")
            if code:
                raise Refusal("cleanup")
            _, state, *_ = self.inspect(cid, name, phase, cid)
        if (
            state["Running"]
            or state["Pid"] != 0
            or state.get("Status") not in {"created", "configured", "exited", "stopped"}
        ):
            raise Refusal("cleanup")
        code, _ = self.call("rm", cid, category="cleanup")
        if code or self.exists(cid) or self.exists(name):
            raise Refusal("cleanup")
        return cid

    def attached(self, phase, name, ident, timeout, details, detailed_stage, expected):
        offline = phase == "probe"
        observed = False
        try:
            with details.step(phase, phase + "-helper"):
                code, output = self.call(
                    "start",
                    "--attach",
                    ident,
                    category=phase,
                    limit=65,
                    timeout=timeout,
                )
                _, state, *_ = self.inspect(ident, name, phase, ident)
                if (
                    state.get("Status") not in {"exited", "stopped"}
                    or state["Running"]
                    or state["Pid"] != 0
                    or type(state.get("ExitCode")) is not int
                    or state["ExitCode"] != code
                    or state.get("OOMKilled")
                ):
                    raise Refusal(phase)
                if code:
                    stage_detail = (
                        _STAGE_DETAIL_EXITS.get(code) if detailed_stage else None
                    )
                    if stage_detail is not None:
                        code = stage_detail[2]
                    category = _CATEGORIES_BY_EXIT.get(code, phase)
                    if category in CONFIRMED_REFUSALS and (not offline or output):
                        category = phase
                    if details.enabled and not output:
                        if stage_detail is not None:
                            details.stage_result(stage_detail)
                            observed = True
                        elif offline and code in _CATEGORIES_BY_EXIT:
                            details.probe_result(code)
                            observed = True
                    raise Refusal(category, exit_code=code)
                proof = _one_line(output, SHA256, phase)
                if expected is not None and proof != expected:
                    raise Refusal("artifact")
                if details.enabled:
                    if offline:
                        details.probe_result(0)
                    else:
                        details.stage_result()
                observed = True
                return proof
        finally:
            if not observed:
                details.unavailable()

    @staticmethod
    def _create_args(name, phase, script, args, seconds, *, token, artifacts, image):
        offline = phase == "probe"
        network = "none" if offline else "pasta:--no-map-gw"
        access = "ro" if offline else "rw"
        temporary = 512 if offline else 896
        return (
            "create",
            "--name",
            name,
            "--label",
            f"{_LABEL}={token}",
            "--label",
            f"{_PHASE}={phase}",
            "--pull=never",
            "--network=" + network,
            "--no-hosts",
            # Podman rejects DNS flags with network=none. That namespace
            # already prevents DNS egress without a resolver override.
            *(() if offline else ("--dns-search=.",)),
            "--env-host=false",
            "--http-proxy=false",
            "--image-volume=ignore",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--userns=keep-id",
            "--read-only",
            "--read-only-tmpfs=false",
            "--pids-limit=96",
            "--memory=1536m",
            "--log-driver=none",
            "--stop-timeout=3",
            f"--timeout={seconds + 5}",
            "--tmpfs",
            f"/tmp:rw,nodev,nosuid,mode=1777,size={temporary}m",
            "--volume",
            f"{artifacts}:/scratch:{access},Z,nodev,nosuid",
            "--workdir=/tmp",
            "--entrypoint=/usr/bin/env",
            image,
            "-i",
            f"PATH={_PATH}",
            "LANG=C.UTF-8",
            "/usr/bin/python3",
            "-I",
            "-c",
            script,
            *args,
        )

    def run(self, phase, script, args, seconds, details, *, expected=None):
        name = f"oc-box-native-preflight-{self.token}-{phase}"
        if self.exists(name):
            raise Refusal("cleanup")
        ident = None
        offline = phase == "probe"
        detailed_stage = not offline and details.enabled
        if detailed_stage:
            exits = {value: key for key, value in _STAGE_DETAIL_EXITS.items()}
            script = f"_STAGE_DETAIL_EXITS = {exits!r}\n" + script
        create = self._create_args(
            name,
            phase,
            script,
            args,
            seconds,
            token=self.token,
            artifacts=self.artifacts,
            image=self.image,
        )
        try:
            code, output = self.call(
                *create,
                category="scratch-create",
                timeout=_CREATE_SECONDS,
            )
            if code:
                raise Refusal("scratch-create", exit_code=code)
            ident = _one_line(output, SHA256, "scratch-create")
            _, state, mounts, ports, network_mode = self.inspect(
                ident, name, phase, ident
            )
            self.validate_layout(offline, state, mounts, ports, network_mode)
            if self.studio is not None and not offline:
                try:
                    self.still_accepted()
                    prefix = self.podman()
                    digest = studio_approval.stage_digest(
                        self.reference,
                        self.image,
                        _engine_command(prefix, self.env, create),
                        _engine_command(prefix, self.env, ("start", "--attach", ident)),
                    )
                    self.studio.admit_stage(self.token, ident, digest, seconds)
                    self.still_accepted()
                except (OSError, ValueError):
                    raise Refusal("studio-stage-admission") from None
            proof = self.attached(
                phase, name, ident, seconds, details, detailed_stage, expected
            )
        except _Unreaped:
            self.retain = True
            if self.studio is not None:
                self.studio.cancel()
            raise Refusal("cleanup") from None
        except BaseException:
            if self.studio is not None:
                self.studio.cancel()
            raise
        finally:
            try:
                with details.step("cleanup", phase + "-container-cleanup"):
                    removed_id = self.clean(name, phase, ident)
            except (Refusal, KeyboardInterrupt, _Unreaped):
                # Do not remove a scratch directory a container may still use.
                self.retain = True
                raise Refusal("cleanup") from None
        return proof, ident, removed_id

    def validate_layout(self, offline, state, mounts, ports, network):
        if (
            state["Running"]
            or state["Pid"] != 0
            or state.get("Status") not in {"created", "configured"}
            or ports not in (None, {})
            or network not in (("none",) if offline else ("pasta", "pasta:--no-map-gw"))
            or not isinstance(mounts, list)
        ):
            raise Refusal("backend")
        stage_mounts = []
        for mount in mounts:
            if not isinstance(mount, dict):
                raise Refusal("backend")
            if mount.get("Type") == "tmpfs" and mount.get("Destination") == "/tmp":
                continue
            stage_mounts.append(mount)
        if len(stage_mounts) != 1:
            raise Refusal("backend")
        mount = stage_mounts[0]
        if (
            mount.get("Type") != "bind"
            or mount.get("Source") != str(self.artifacts)
            or mount.get("Destination") != "/scratch"
            or mount.get("RW") is not (not offline)
        ):
            raise Refusal("backend")


def _source(namespace, source, *, compact=False):
    """Embed a shipped helper without importing it from a mounted project."""
    header = ""
    expression = repr(source)
    if compact:
        encoded = base64.b64encode(zlib.compress(source.encode("utf-8"), 9))
        header = "import base64, zlib\n"
        expression = f"zlib.decompress(base64.b64decode({encoded!r}))"
    return header + (
        f"{namespace} = {{'__name__': '_oc_box_preflight_{namespace}'}}\n"
        f"exec({expression}, {namespace})\n"
    )


def _scripts(box, version, stage=_STAGE):
    package = Path(__file__).parent
    # Keep the complete SDK helper in both preflight phases while reserving
    # room in the startup worker's single Linux command-line argument.
    common = _source("artifact", FINGERPRINT_SOURCE) + _source(
        "sdk", (package / "sync_config.py").read_text(encoding="utf-8"), compact=True
    )
    bridge = _source(
        "bridge",
        (package / "opencode_v2_io.py").read_text(encoding="utf-8"),
        compact=True,
    )
    overlay = box.container_build_config(version, home=_HOME)
    profile = {
        **box.container_build_config(version),
        "shell": "/bin/bash",
        "update": "disable",
        "plugins": [_HOME + "/.config/opencode/plugins/oc-box-build-permissions"],
        "formatter": True,
    }
    settings = json.dumps(
        {
            "home": _HOME,
            "project": _PROJECT,
            "binary": _EXE_PATH,
            "plugin": box.container_build_plugin(version),
            "overlay": overlay,
            "profile": profile,
        }
    )
    return common + stage, common + bridge + _PROBE, settings


def _backend(root, reference, *, studio=None, engine=None, still_accepted=None):
    if studio is None:
        env = _private_env(root)
        podman = shutil.which("podman", path=env["PATH"])
        if podman is None:
            raise Refusal("backend")
        template = "{{.Host.Security.Rootless}}"
        wanted = b"true\n"
        prefix = podman
    else:
        podman, reviewed, store = engine
        env = _private_env(root, reviewed)
        if "CONTAINERS_STORAGE_CONF" in reviewed:
            env["CONTAINERS_STORAGE_CONF"] = reviewed["CONTAINERS_STORAGE_CONF"]
        if "CONTAINERS_CONF" in reviewed:
            env["CONTAINERS_CONF_OVERRIDE"] = env["CONTAINERS_CONF"]
            env["CONTAINERS_CONF"] = reviewed["CONTAINERS_CONF"]
        prefix = podman()
        template = (
            "{{.Host.Security.Rootless}}\n{{.Host.ServiceIsRemote}}\n"
            "{{.Store.GraphDriverName}}\n{{.Store.GraphRoot}}\n"
            "{{.Store.RunRoot}}\n{{.Store.VolumePath}}"
        )
        wanted = b"true\nfalse\noverlay\n" + b"".join(
            os.fsencode(row[0]) + b"\n" for row in store
        )
    code, output = _checked(
        prefix,
        env,
        ("info", "--format", template),
        category="backend",
    )
    if code or output != wanted:
        raise Refusal("backend")
    template = "{{.ID}}\n{{.Digest}}\n{{.Os}}\n{{.Architecture}}"
    code, output = _checked(
        podman() if studio is not None else podman,
        env,
        ("image", "inspect", "--format", template, reference),
        category="stage-image",
    )
    lines = output.splitlines()
    arch = b"amd64" if os.uname().machine == "x86_64" else b"arm64"
    digest = reference.split("@", 1)[1].encode("ascii")
    if code or len(lines) != 4 or lines[1:] != [digest, b"linux", arch]:
        raise Refusal("stage-image")
    image = _one_line(lines[0].removeprefix(b"sha256:") + b"\n", SHA256, "stage-image")
    return _Scratch(
        root,
        podman,
        env,
        image,
        studio=studio,
        reference=reference,
        still_accepted=still_accepted,
    )


def check(box, version):
    """Run the disposable check with the owning installation's alias rules."""
    return _check(box, version, _STAGE)


def check_release(box, version):
    """Check only the official primary command for standalone runtime-check."""
    return _check(box, version, _PRIMARY_STAGE)


def _studio_engine(files, box, engine):
    reviewed = dict(engine.environment)
    if "HOME" not in reviewed or reviewed.keys() & {
        "CONTAINER_HOST",
        "CONTAINER_CONNECTION",
        "CONTAINERS_CONF_OVERRIDE",
        "CONTAINERS_CONF_MODULES",
        "CONTAINERS_STORAGE_CONF_OVERRIDE",
        "STORAGE_DRIVER",
        "STORAGE_OPTS",
    }:
        raise studio_approval.Unverified()
    prefix = engine.prefix(box)
    elf = studio_approval.file_stamp(os.stat(prefix[0]))
    storage = None
    if "CONTAINERS_STORAGE_CONF" in reviewed:
        path = Path(reviewed["CONTAINERS_STORAGE_CONF"])
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        files.callback(os.close, fd)
        row = os.fstat(fd)
        studio_approval.require(
            path.is_absolute()
            and path.resolve(strict=True) == path
            and stat.S_ISREG(row.st_mode)
            and row.st_uid == os.getuid()
            and not row.st_mode & 0o7022
            and row.st_nlink == 1
            and 0 < row.st_size <= 65536
        )
        storage = (str(path), studio_approval.file_stamp(row))

    def recheck():
        try:
            studio_approval.require(
                engine.prefix(box) == prefix
                and studio_approval.file_stamp(os.stat(prefix[0])) == elf
            )
            if storage is not None:
                studio_approval.require(
                    path.resolve(strict=True) == path
                    and studio_approval.file_stamp(os.fstat(fd)) == storage[1]
                    and studio_approval.file_stamp(path.lstat()) == storage[1]
                )
            return prefix
        except (OSError, ValueError, box.BoxError):
            raise Refusal("studio-stage-admission") from None

    recheck()
    return recheck, reviewed, engine.store, elf, storage


def _check_studio_approval(
    box, version, *, deadline_ns, review=None, engine=None, still_accepted=None
):
    """Use the one accepted review and authenticated fixture channel, or refuse."""
    if not web_studio_compat.is_supported_studio_version(version):
        raise Refusal("unsupported-version")
    with contextlib.ExitStack() as files:
        try:
            studio_approval.require(
                type(deadline_ns) is int
                and review is not None
                and engine is not None
                and callable(still_accepted)
                and review._attempt._accepted_stop is not None
                and not review._attempt._review_consumed
                and review._attempt.graceful.owning_engine is engine
                and deadline_ns
                == int(review._attempt.deadline * studio_approval.SECOND)
            )
            studio_approval.Wire.remaining(deadline_ns)
            descriptor = os.environ.get(studio_approval.FD_ENV)
            studio_approval.require(descriptor is not None)
            recheck, reviewed, store, elf, storage = _studio_engine(files, box, engine)
            digest = studio_approval.review_digest(
                review.workspace_id,
                review.project,
                review.container_id,
                review._source[1],
                *review._source[-2:],
                elf,
                store,
                storage,
            )
            studio = studio_approval.Approval(files, descriptor, digest, deadline_ns)
        except (
            OSError,
            ValueError,
            box.BoxError,
            AttributeError,
            TypeError,
            LookupError,
        ):
            raise Refusal("studio-stage-admission") from None
        return _check(
            box,
            version,
            _STUDIO_STAGE,
            studio=studio,
            engine=(recheck, reviewed, store),
            still_accepted=still_accepted,
        )


def _check(
    box, version, stage_source, *, studio=None, engine=None, still_accepted=None
):
    """Return one SHA-256 after exact-artifact startup, activation and cleanup."""
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise Refusal("unsupported-version")
    if (
        sys.platform != "linux"
        or os.geteuid() == 0
        or os.environ.get("OC_BOX_CONTAINER") == "1"
        or Path("/run/.containerenv").exists()
        or Path("/.dockerenv").exists()
    ):
        raise Refusal("backend")
    reference = STAGE_IMAGES.get(os.uname().machine)
    if reference is None:
        raise Refusal("stage-image")
    details = _Details()
    scratch = None
    retain = False
    probe_result = None
    with _termination():
        try:
            root = Path(
                tempfile.mkdtemp(prefix="oc-box-native-preflight-", dir="/tmp")
            ).resolve()
        except (OSError, ValueError):
            raise Refusal("backend") from None
        try:
            with _logged_phase("stage", version):
                scratch = _backend(
                    root,
                    reference,
                    studio=studio,
                    engine=engine,
                    still_accepted=still_accepted,
                )
                stage, probe, settings = _scripts(box, version, stage_source)
                proof, _, removed_id = scratch.run(
                    "stage", stage, (version,), _STAGE_SECONDS, details
                )
            try:
                with _logged_phase("probe", version):
                    if studio is not None:
                        try:
                            studio.revoke(removed_id)
                            studio.wire.idle()
                        except (OSError, ValueError):
                            raise Refusal("studio-stage-revocation") from None
                    _, probe_id, probe_removed = scratch.run(
                        "probe",
                        probe,
                        (version, proof, settings),
                        _PROBE_SECONDS,
                        details,
                        expected=proof,
                    )
                    if studio is not None:
                        probe_result = (probe_id, probe_removed)
            except Refusal as error:
                if error.category in CONFIRMED_REFUSALS:
                    raise Refusal(
                        error.category, proof=proof, exit_code=error.exit_code
                    ) from None
                raise
        except _Unreaped:
            retain = True
            raise Refusal("cleanup") from None
        except Refusal:
            raise
        except (OSError, ValueError):
            raise Refusal("backend") from None
        finally:
            with _logged_phase("cleanup", version):
                with details.step("cleanup", "scratch-directory-cleanup"):
                    if retain or (scratch is not None and scratch.retain):
                        raise Refusal("cleanup") from None
                    try:
                        shutil.rmtree(root)
                        if os.path.lexists(root):
                            raise OSError()
                    except (OSError, KeyboardInterrupt):
                        raise Refusal("cleanup") from None
        if studio is not None:
            try:
                studio.complete(probe_result[0], removed=probe_result[1])
            except (OSError, ValueError):
                raise Refusal("studio-stage-revocation") from None
        return proof
