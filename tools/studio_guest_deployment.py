"""Privileged placement and unprivileged preparation for the ordered v2 batch.

Loaded from the pinned runner checkout, not an executable or a general
credential switcher. The only child programs are the exact runner and its
candidate-pinned case executable, using the two fixed fixture accounts.
"""

from contextlib import contextmanager
import ast
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import stat
import struct
import sys
import tarfile
import tempfile
from time import monotonic, monotonic_ns


_ORDER = ("brave", "firefox", "conversion-decline", "conversion-approve")
_BROWSERS = _ORDER[:2]
_CASE_NAMES = dict(zip(("b", "f", "d", "a"), _ORDER, strict=True))
_CASE_DIRS = {name: leaf for leaf, name in _CASE_NAMES.items()}
_CASE_ACCOUNTS = dict(
    zip(_ORDER, ("brave", "firefox", "brave", "firefox"), strict=True)
)
_RUN_PREFIX = "so-"
_BATCH_PREFIX = "studio-external-"
_TEMP_SUFFIX = r"[a-z0-9_]{8}"
_RUN_NAME = re.compile(_RUN_PREFIX + _TEMP_SUFFIX)
_BATCH_NAME = re.compile(_BATCH_PREFIX + _TEMP_SUFFIX)
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_BOOT_PATH = Path("/proc/sys/kernel/random/boot_id")
_NAMESPACES = ("user", "pid", "mnt", "net", "cgroup", "uts", "ipc", "time")
_GUEST_FLAGS = {
    "--ordered-disposable-guest",
    "--expect-worker-sha256",
    "--expect-guest-python-sha256",
    "--expect-guest-podman-sha256",
    "--expect-guest-boot-id",
    "--expect-guest-disk-uuid",
}
_BROWSER_FLAGS = {
    "--studio-browser-plan",
    "--expect-studio-browser-plan-sha256",
    "--studio-xorg-object",
}
_APPROVAL_FLAGS = {
    "--studio-conversion-approval-fd",
}
_STAGE_SECONDS = 65 * 60
_COPY_SECONDS = 10 * 60
_GUEST_STAGE = "--internal-ordered-stage-fd"
_STAGE_ROLES = ("full", "install")
_FRAME = 4096
_CHALLENGE = b"OGP2"
_RESULT = b"OGR2"
_PROC_MAX = 1024 * 1024
_PODMAN = Path("/usr/bin/podman")
# This is the platform descriptor in the candidate's native-preflight
# contract. A release changing the platform image needs independent review.
_PREFLIGHT_MANIFEST = "69c6e263db01e9946c7743bbbe9f7b1ba0df384d27ec09e08e5832d6acd3daf3"
_NATIVE_PREFLIGHT = "src/oc_box/native_preflight.py"
_CONVERSION_SOCKET_REFUSAL = (
    "The ordered conversion controller socket path is too long. "
    "Use a shorter work directory on the reviewed block filesystem."
)


class _ConversionSocketTooLong(ValueError):
    """Fixed diagnostic; do not emit the account's runtime path."""


def _require(condition):
    if not condition:
        raise ValueError("Unverified ordered Studio guest deployment.")


def _fingerprint(info):
    return info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode


def _bounded(path, maximum):
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    _require(0 < len(data) <= maximum)
    return data


def _guest_identity(expected_boot):
    _require(_UUID.fullmatch(expected_boot))
    boot = expected_boot.encode("ascii") + b"\n"
    fd = os.open(_BOOT_PATH, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o022
            and os.path.samestat(info, _BOOT_PATH.lstat())
            and _mount_id(fd) == _mount_id_at(Path("/proc/self"))
            and os.read(fd, 64) == boot
        )
    finally:
        os.close(fd)
    refs = []
    # Only the privileged entry reads PID 1's namespace descriptors. A case
    # child separately confirms the boot and its authenticated supervisor.
    for name in _NAMESPACES:
        current = os.stat(f"/proc/thread-self/ns/{name}")
        init = os.stat(f"/proc/1/ns/{name}")
        _require(os.path.samestat(current, init))
        refs.append((init.st_dev, init.st_ino))
    _require(
        _bounded(Path("/proc/self/uid_map"), 256).split() == [b"0", b"0", b"4294967295"]
        and _bounded(Path("/proc/self/gid_map"), 256).split()
        == [b"0", b"0", b"4294967295"]
        and not os.path.lexists("/.dockerenv")
        and not os.path.lexists("/run/.containerenv")
        and os.environ.get("OC_BOX_CONTAINER") != "1"
        and "container" not in os.environ
        and [name for _, name in socket.if_nameindex()] == ["lo"]
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wire:
        flags = fcntl.ioctl(wire, 0x8913, struct.pack("16s24x", b"lo"))
        _require(struct.unpack_from("H", flags, 16)[0] & 1)
    return boot, tuple(refs)


def _mount_id(fd):
    data = _bounded(Path(f"/proc/self/fdinfo/{fd}"), 4096)
    ident = re.findall(rb"^mnt_id:\s*([1-9][0-9]{0,19})$", data, re.MULTILINE)
    _require(len(ident) == 1)
    return ident[0]


def _mount_id_at(path):
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_DIRECTORY)
    try:
        return _mount_id(fd)
    finally:
        os.close(fd)


def _unescape(value):
    return re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), value)


def _disk(path):
    """Its actual kernel mount, not a lexical `/dev/...` name or st_dev alone."""
    ident = _mount_id_at(path)
    rows = []
    for line in _bounded(Path("/proc/self/mountinfo"), _PROC_MAX).splitlines():
        attributes, file_system = (part.split() for part in line.split(b" - ", 1))
        if attributes[0] == ident:
            rows.append((attributes, file_system))
    ((attributes, file_system),) = rows
    mount = Path(os.fsdecode(_unescape(attributes[4])))
    device = Path(os.fsdecode(_unescape(file_system[1])))
    info = device.stat()
    _require(
        path.is_relative_to(mount)
        and attributes[3] == b"/"
        and file_system[0] in (b"ext4", b"xfs", b"btrfs")
        and device.is_relative_to("/dev")
        and stat.S_ISBLK(info.st_mode)
        and b"rw" in attributes[5].split(b",")
    )
    if file_system[0] != b"btrfs":
        _require(path.stat().st_dev == info.st_rdev)
    return ident, info.st_rdev


@contextmanager
def _private_disk(runner, path, uuid):
    """Pin one reviewed block filesystem and retain a lock on its directory."""
    _require(_UUID.fullmatch(uuid))
    runner._guest_root_path(path, directory=True)
    _require(not any(c in str(path) for c in " \t,:\\\n\r"))
    link = Path("/dev/disk/by-uuid") / uuid
    block = link.resolve(strict=True)
    _require(
        link.is_symlink() and link.lstat().st_uid == 0 and block.is_relative_to("/dev")
    )
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY)
    device = os.open(block, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(device)
        _require(stat.S_ISBLK(info.st_mode) and info.st_uid == 0)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        held = _fingerprint(os.fstat(fd))
        initial = _disk(path)
        _require(
            initial == (_mount_id(fd), info.st_rdev)
            and os.fstat(fd).st_mode & 0o777 == 0o711
        )
        # Refuse a retained prior batch, even on a verified disk. Leave it in
        # place for the operator; there is no resume or cleanup authority here.
        _require(not os.listdir(fd))

        def check():
            _require(
                _fingerprint(path.lstat()) == held
                and _fingerprint(os.fstat(fd)) == held
                and link.resolve(strict=True) == block
                and os.path.samestat(os.fstat(device), block.stat())
                and _disk(path) == initial
            )
            return initial

        check()
        yield check
    finally:
        os.close(device)
        os.close(fd)


def _login(runner, case_name, *, deadline_ns=None):
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    name = "studio-" + case_name
    account = pwd.getpwnam(name)
    home = runner._STOCK_HOMES / name
    runtime = Path("/run/user") / str(account.pw_uid)
    _require(
        account.pw_uid != 0
        and account.pw_gid != 0
        and pwd.getpwuid(account.pw_uid) == account
        and account.pw_dir == str(home)
    )
    directory_pins = []
    for directory in (home, runtime):
        info = directory.lstat()
        _require(
            directory.resolve(strict=True) == directory
            and stat.S_ISDIR(info.st_mode)
            and info.st_uid == account.pw_uid
            and info.st_mode & 0o777 == 0o700
        )
        directory_pins.append(_fingerprint(info))
    bus = runtime / "bus"
    info = bus.lstat()
    _require(stat.S_ISSOCK(info.st_mode) and info.st_uid == account.pw_uid)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(
            2
            if deadline_ns is None
            else runner._approval_remaining(deadline_ns, seconds=2)
        )
        peer.connect(str(bus))
        pid, uid, _ = struct.unpack(
            "=iII", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        _require(pid > 1 and uid == account.pw_uid)
    # Require a real logind session in the exact runtime, excluding linger
    # alone and arbitrary shell processes started with a fabricated HOME.
    login = runner._guest_root_path(Path("/usr/bin/loginctl"))
    fields = ("UID", "Name", "RuntimePath", "Sessions", "State")
    values = _logind(runner, login, "show-user", str(account.pw_uid), fields, **budget)
    _require(
        values["UID"] == str(account.pw_uid)
        and values["Name"] == name
        and values["RuntimePath"] == str(runtime)
        and values["State"] in ("online", "active")
    )
    sessions = values["Sessions"].split()
    _require(0 < len(sessions) <= 8 and len(set(sessions)) == len(sessions))
    local = []
    for session in sessions:
        _require(re.fullmatch(r"[A-Za-z0-9]{1,32}", session))
        values = _logind(
            runner,
            login,
            "show-session",
            session,
            ("User", "Remote", "State", "Class"),
            **budget,
        )
        _require(values["User"] == str(account.pw_uid) and values["Remote"] == "no")
        if values["State"] in ("online", "active") and values["Class"] == "user":
            local.append(session)
    _require(len(local) == 1)
    _require(
        directory_pins == [_fingerprint(path.lstat()) for path in (home, runtime)]
        and _fingerprint(bus.lstat()) == _fingerprint(info)
    )
    return (
        account,
        *directory_pins,
        _fingerprint(info),
        pid,
        local[0],
    )


def _logind(runner, login, command, subject, fields, *, deadline_ns=None):
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    output = (
        runner.command(
            [
                login,
                command,
                subject,
                "--no-pager",
                *("--property=" + field for field in fields),
            ],
            runner._ENV,
            "/",
            seconds=5,
            maximum=4096,
            **budget,
        )
        .decode("ascii")
        .splitlines()
    )
    pairs = [line.split("=", 1) for line in output]
    _require(len(pairs) == len(fields))
    values = dict(pairs)
    _require(values.keys() == set(fields))
    return values


def _native_reap_support():
    # Same Linux pidfd UAPI as the conversion owner; no trial container.
    info = bytearray(88)
    struct.pack_into("=Q", info, 0, (1 << 3) | (1 << 5))
    fd = os.pidfd_open(os.getpid())
    try:
        fcntl.ioctl(fd, 0xC058FF0B, info, True)
        mask, _, pid, tgid = struct.unpack_from("=QQII", info)
        (supported,) = struct.unpack_from("=Q", info, len(info) - 8)
        _require(
            mask & 1
            and mask & 32
            and not mask & 8
            and supported & 8
            and pid == tgid == os.getpid()
        )
    finally:
        os.close(fd)


def _archive_digest(size, stream, deadline):
    digest = sha256()
    while size:
        _require(monotonic() < deadline)
        chunk = stream.read(min(size, 1024**2))
        _require(chunk)
        size -= len(chunk)
        digest.update(chunk)
    _require(not stream.read(1))
    return digest.hexdigest()


def _preflight_image(runner, contract, path, expected, deadline):
    """Verify a singleton offline OCI image without extracting tar data."""
    info = path.lstat()
    _require(0 < info.st_size <= runner._IMAGE_MAX and stat.S_ISREG(info.st_mode))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        initial = runner.stamp(os.fstat(fd))
        _require(initial == runner.stamp(info))
        _require(_archive_digest(info.st_size, source, deadline) == expected)
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r:") as archive:
            config = _preflight_manifest(contract, archive, deadline)
        _require(initial == runner.stamp(os.fstat(fd)) == runner.stamp(path.lstat()))
        return config


def _preflight_manifest(contract, archive, deadline):
    members = {}
    for member in archive:
        _require(len(members) < 64 and monotonic() < deadline)
        name = member.name
        _require(
            name not in members and not member.pax_headers and not member.issparse()
        )
        _require(
            (member.isdir() and name in ("blobs", "blobs/sha256"))
            or (
                member.isfile()
                and (
                    name in ("index.json", "oci-layout")
                    or re.fullmatch(r"blobs/sha256/[a-f0-9]{64}", name)
                )
            )
        )
        members[name] = member

    def metadata(member, digest=None):
        _require(member.isfile() and 0 < member.size <= 64 * 1024)
        with archive.extractfile(member) as stream:
            data = stream.read(member.size + 1)
        _require(
            len(data) == member.size
            and (digest is None or sha256(data).hexdigest() == digest)
        )
        return contract.load_json(data)

    def blob(descriptor, *types):
        _require(descriptor["mediaType"] in types and type(descriptor["size"]) is int)
        digest = descriptor["digest"]
        _require(re.fullmatch(r"sha256:[a-f0-9]{64}", digest))
        member = members["blobs/sha256/" + digest[7:]]
        _require(member.isfile() and 0 < member.size == descriptor["size"])
        return member, digest[7:]

    _require(metadata(members["oci-layout"]) == {"imageLayoutVersion": "1.0.0"})
    index = metadata(members["index.json"])
    (selected,) = index["manifests"]
    _require(index["schemaVersion"] == 2)
    if "platform" in selected:
        _require(selected["platform"] == {"architecture": "amd64", "os": "linux"})
    manifest, digest = blob(
        selected,
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
    _require(digest == _PREFLIGHT_MANIFEST)
    document = metadata(manifest, digest)
    _require(document["schemaVersion"] == 2)
    config, digest = blob(
        document["config"],
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json",
    )
    config_data = metadata(config, digest)
    _require(config_data["architecture"] == "amd64" and config_data["os"] == "linux")
    layers = document["layers"]
    _require(type(layers) is list and 0 < len(layers) <= 32)
    rootfs = config_data["rootfs"]
    _require(
        rootfs["type"] == "layers"
        and len(rootfs["diff_ids"]) == len(layers)
        and all(
            re.fullmatch(r"sha256:[a-f0-9]{64}", digest)
            for digest in rootfs["diff_ids"]
        )
    )
    used = {"index.json", "oci-layout", manifest.name, config.name}
    for layer in layers:
        member, layer_digest = blob(
            layer,
            "application/vnd.oci.image.layer.v1.tar+gzip",
            "application/vnd.oci.image.layer.v1.tar",
            "application/vnd.docker.image.rootfs.diff.tar.gzip",
        )
        _require(member.name not in used)
        used.add(member.name)
        with archive.extractfile(member) as stream:
            _require(_archive_digest(member.size, stream, deadline) == layer_digest)
    _require(used == {name for name, member in members.items() if member.isfile()})
    return digest


def _runner_argv(options, work, *, guest=False):
    words = []
    for key, value in options.items():
        if (
            key in _BROWSER_FLAGS
            or key in _APPROVAL_FLAGS
            or (key in _GUEST_FLAGS and not guest)
        ):
            continue
        words.append(key)
        if value is not True:
            words.append(str(work) if key == "--work-dir" else value)
    return tuple(words)


def _stage_binding(argv, role, batch, case):
    return sha256(
        b"oc-box/studio-order-v2/guest-preparation\0"
        + os.fsencode(role)
        + b"\0"
        + os.fsencode(batch)
        + b"\0"
        + struct.pack("!II", case.uid, case.gid)
        + b"\0".join(map(os.fsencode, argv))
    ).digest()


def _command_line(pid):
    raw = _bounded(Path(f"/proc/{pid}/cmdline"), 32 * 1024)
    _require(raw.endswith(b"\0"))
    return tuple(os.fsdecode(value) for value in raw[:-1].split(b"\0"))


def _executable(path, interpreter):
    options = (Path("/usr/bin"), Path("/bin"))
    if "/" not in path:
        matches = [prefix / path for prefix in options if (prefix / path).is_file()]
        _require(matches)
        return all(
            candidate.resolve(strict=True) == interpreter for candidate in matches
        )
    return Path(path).resolve(strict=True) == interpreter


def _stage_credentials(coordination, uid, gid, *, name="brave"):
    return coordination.CaseBinding(name, uid, gid, "0" * 64, "0" * 64)


class _StageChannel:
    def __init__(self, runner, coordination, args, argv, fd, role, boot):
        self.wire = socket.socket(fileno=fd)
        self.coordination = coordination
        try:
            self.batch = Path.cwd()
            self.parent = os.getppid()
            self.full_checks = role == "full"
            case = _stage_credentials(coordination, os.getuid(), os.getgid())
            name = _CASE_NAMES.get(self.batch.parent.name)
            _require(name is not None)
            account = pwd.getpwnam("studio-" + _CASE_ACCOUNTS[name])
            _require(
                role in _STAGE_ROLES
                and (role == "full") is (name == "brave")
                and (case.uid, case.gid) == (account.pw_uid, account.pw_gid)
                and args.ordered_disposable_guest
                and self.batch.parent == args.work_dir
                and _RUN_NAME.fullmatch(self.batch.parent.parent.name)
                and _BATCH_NAME.fullmatch(self.batch.name)
                and self.parent > 1
                and not os.getgroups()
                and os.getsid(0) == os.getpid()
                and os.environ
                == runner._case_environment(
                    case,
                    self.batch,
                )
            )
            null = os.stat("/dev/null")
            _require(
                all(
                    stat.S_ISCHR(info.st_mode) and info.st_rdev == null.st_rdev
                    for info in (os.fstat(stream) for stream in (0, 1, 2))
                )
            )
            interpreter = runner._case_interpreter(args.expect_guest_python_sha256)
            coordination._require_current_boot(boot)
            _require(boot[:-1].decode() == args.expect_guest_boot_id)
            credentials = coordination._CRED.pack(self.parent, 0, 0)
            _require(
                self.wire.family == socket.AF_UNIX
                and self.wire.type == socket.SOCK_SEQPACKET
                and self.wire.getsockname() == self.wire.getpeername() == ""
                and self.wire.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
                and self.wire.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, len(credentials)
                )
                == credentials
            )
            self.wire.setblocking(False)
            self.challenge = coordination._receive(self.wire, credentials, _FRAME)
            _require(
                len(self.challenge) == len(_CHALLENGE) + 64
                and self.challenge.startswith(_CHALLENGE)
                and self.challenge[-32:] == _stage_binding(argv, role, self.batch, case)
                and coordination._receive(self.wire, credentials, _FRAME) == b""
            )
            self.wire.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
            command = _command_line(self.parent)
            options = runner._case_options(
                command[5:],
                switches=runner._CASE_SWITCHES + ("--ordered-disposable-guest",),
            )
            _require(
                command[1:5] == ("-I", "-S", "-B", runner.__file__)
                and _executable(command[0], interpreter)
                and options["--ordered-disposable-guest"] is True
                and tuple(argv) == _runner_argv(options, self.batch.parent, guest=True)
                and self.batch.parent.parent.parent == Path(options["--work-dir"])
                and self.parent == os.getppid()
            )
        except BaseException:
            self.wire.close()
            raise
        self.boot = boot

    def finish(self, admission, launcher, checks, security):
        _require(self.parent == os.getppid())
        self.coordination._require_current_boot(self.boot)
        payload = json.dumps(
            {
                "admission": admission,
                "launcher": launcher,
                "checks": checks,
                "security": security,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        packet = _RESULT + self.challenge[len(_CHALLENGE) :] + payload
        _require(len(packet) <= _FRAME and self.wire.send(packet) == len(packet))


def stage(runner, args, argv, fd, role, boot, worker_sha):
    checkout = Path(runner.__file__).parents[1]
    git = runner.clean_git(
        checkout, args.expect_runner_commit, trusted_guest_checkout=True
    )
    _require(worker_sha == args.expect_worker_sha256)
    coordination, _ = runner.companion(
        runner._guest_root_path(checkout / runner._CASE_WORKER),
        git,
        checkout,
        expected=worker_sha,
    )
    channel = _StageChannel(
        runner, coordination, args, argv, fd, role, boot.encode() + b"\n"
    )
    try:
        return runner._main_batch(args, argv, preparation=channel)
    finally:
        channel.wire.close()


def _prepare(runner, coordination, interpreter, options, account, batch, role, boot):
    """One exact fresh child, with one bounded setup receipt followed by EOF."""
    argv = _runner_argv(options, batch.parent, guest=True)
    case = _stage_credentials(coordination, account.pw_uid, account.pw_gid)
    challenge = (
        _CHALLENGE + secrets.token_bytes(32) + _stage_binding(argv, role, batch, case)
    )
    parent, loan = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with parent, loan:
        for endpoint in (parent, loan):
            endpoint.setblocking(False)
        loan.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        _require(parent.send(challenge) == len(challenge))
        parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        parent.shutdown(socket.SHUT_WR)

        def command(_case, fd, _deadline):
            return [
                interpreter,
                "-I",
                "-S",
                "-B",
                runner.__file__,
                *argv,
                _GUEST_STAGE,
                str(fd),
                role,
                boot[:-1].decode("ascii"),
                options["--expect-worker-sha256"],
            ]

        with coordination.DirectCaseChild(
            command,
            env=runner._case_environment(case, batch),
            cwd=batch,
            credentials={"user": case.uid, "group": case.gid, "extra_groups": ()},
        ) as child:
            deadline = monotonic() + (
                _STAGE_SECONDS if role == "full" else _COPY_SECONDS
            )
            process = child.spawn(case, loan.fileno(), deadline)
            loan.close()
            data = coordination._read_result(
                process, parent, case, deadline, maximum=_FRAME
            )
    prefix = _RESULT + challenge[len(_CHALLENGE) :]
    _require(data.startswith(prefix) and len(data) > len(prefix))
    return data[len(prefix) :]


@contextmanager
def _new_run(path, run_mount):
    # Root-owned searchable ancestors expose no receipt contents. Only the
    # fixed case account can write its own new work parent and batch.
    run = Path(tempfile.mkdtemp(prefix=_RUN_PREFIX, dir=path))
    _require(_RUN_NAME.fullmatch(run.name))
    run.chmod(0o711)
    fd = os.open(run, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        initial = _fingerprint(os.fstat(fd))
        _require(_disk(run) == run_mount)
        output = run / "result"
        output.mkdir(mode=0o700)
        output_pin = _fingerprint(output.lstat())

        def recheck():
            _require(
                _fingerprint(os.fstat(fd)) == _fingerprint(run.lstat()) == initial
                and _disk(run) == run_mount
                and _fingerprint(output.lstat()) == output_pin
                and _disk(output) == run_mount
            )

        recheck()
        yield run, output, recheck
    finally:
        os.close(fd)


def _new_case(run, name, account, run_mount):
    parent = run / _CASE_DIRS[name]
    parent.mkdir(mode=0o700)
    batch = Path(tempfile.mkdtemp(prefix=_BATCH_PREFIX, dir=parent))
    _require(
        _BATCH_NAME.fullmatch(batch.name) and _disk(parent) == _disk(batch) == run_mount
    )
    for path in (batch, parent):
        os.chown(path, account.pw_uid, account.pw_gid, follow_symlinks=False)
    return batch


def _require_conversion_socket(batch, name, uid):
    # Decline uses batch/d/r; approval uses batch/a/r. Match the installed
    # workspace controller's real decimal UID and 24-hex-character socket.
    runtime = batch / _CASE_DIRS[name] / "r"
    address = runtime / f"oc-box-live-{uid}" / ("0" * 24 + ".sock")
    if len(os.fsencode(address)) >= 108:
        raise _ConversionSocketTooLong(_CONVERSION_SOCKET_REFUSAL)


def _require_conversion_placement(run, accounts):
    # mkdtemp adds exactly eight ASCII bytes to each batch name. Check
    # both conversions before any staging child, using their measured UIDs.
    for name in _ORDER[2:]:
        uid = accounts[_CASE_ACCOUNTS[name]][0].pw_uid
        batch = run / _CASE_DIRS[name] / (_BATCH_PREFIX + "0" * 8)
        _require_conversion_socket(batch, name, uid)


def _reserve_conversion(runner, coordination, name, account, batch, mount, boot):
    root = batch / runner._CONVERSION_STORE
    root.mkdir(mode=0o700)
    for relative in runner._CONVERSION_DIRS:
        (root / relative).mkdir(mode=0o700, parents=True)
    directories = {root}
    for relative in runner._CONVERSION_DIRS:
        directory = root / relative
        directories.add(directory)
        directories.update(
            path for path in directory.parents if path.is_relative_to(root)
        )
    _require(_disk(root) == mount)
    with _pinned_directories(directories, mount) as descriptors:
        for fd in descriptors:
            os.fchown(fd, account.pw_uid, account.pw_gid)
    binding = _stage_credentials(
        coordination, account.pw_uid, account.pw_gid, name=name
    )
    return runner._conversion_case_identity(
        coordination, binding, boot, root, initializing=True
    )


@contextmanager
def _pinned_directories(directories, mount):
    fds = []
    try:
        for path in sorted(directories):
            fd = os.open(
                path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
            )
            fds.append(fd)
            info = os.fstat(fd)
            _require(
                stat.S_ISDIR(info.st_mode)
                and info.st_uid == 0
                and stat.S_IMODE(info.st_mode) == 0o700
                and _mount_id(fd) == mount[0]
                and os.path.samestat(info, path.lstat())
            )
        yield fds
    finally:
        for fd in fds:
            os.close(fd)


def _mount_file(path, expected):
    """Read a child-owned input as data, with the supervisor's original mount."""
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        _require(
            stat.S_ISREG(info.st_mode)
            and _mount_id(fd) == expected[0]
            and path.resolve(strict=True) == path
            and _fingerprint(info) == _fingerprint(path.lstat())
        )
        return info
    finally:
        os.close(fd)


def _stage_manifest(code):
    """Read the pinned source contract as data; never import candidate runtime."""
    values = {}
    for node in ast.parse(code).body:
        if type(node) is ast.Assign:
            for target in node.targets:
                if type(target) is ast.Name and target.id in (
                    "_IMAGE_REPOSITORY",
                    "STAGE_IMAGES",
                ):
                    _require(target.id not in values)
                    values[target.id] = node.value
    repository = ast.literal_eval(values["_IMAGE_REPOSITORY"])
    images = values["STAGE_IMAGES"]
    _require(type(images) is ast.Dict)
    matches = [
        value
        for key, value in zip(images.keys, images.values, strict=True)
        if type(key) is ast.Constant and key.value == "x86_64"
    ]
    (entry,) = matches
    _require(
        type(entry) is ast.BinOp
        and type(entry.op) is ast.Add
        and type(entry.left) is ast.Name
        and entry.left.id == "_IMAGE_REPOSITORY"
    )
    return repository + ast.literal_eval(entry.right)


def _fresh_inputs(runner, contract, args, candidate, checkout, podman):
    paths = {}
    for key in (
        "wheel",
        "sdist",
        "opencode_v2",
        "image_archive",
        "preflight_image_archive",
        "test_deps_dir",
        "security_dir",
    ):
        path = getattr(args, key)
        runner._guest_root_path(path, directory=key.endswith("_dir"))
        _require(
            not any(
                path.is_relative_to(root) or root.is_relative_to(path)
                for root in (candidate, checkout, args.work_dir, runner._STOCK_HOMES)
            )
        )
        paths[key] = path

    test_dir = paths["test_deps_dir"]
    runner._guest_root_path(test_dir / "wheels.json")
    deps = runner.test_wheel_manifest(
        contract, test_dir / "wheels.json", args.expect_test_deps_sha256
    )
    for name in deps:
        runner._guest_root_path(test_dir / name)
    for name in ("security.json", *runner._SCANS):
        runner._guest_root_path(paths["security_dir"] / name)
    for name in _BROWSERS:
        path = getattr(args, name)
        runner.system_elf(path, getattr(args, "expect_" + name + "_sha256"))
        paths[name] = path
    _require(not os.path.samefile(paths["brave"], paths["firefox"]))
    runner.system_elf(podman, args.expect_guest_podman_sha256)
    return paths


def _installed_readback(
    runner, contract, case, batch, shared, source_git, interpreter, *, deadline_ns=None
):
    """Read the exact installation as root without importing or executing it."""
    budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
    uid = case.uid
    mount = _disk(batch)
    install = batch / "installation"
    library = (
        install / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}"
    )
    site = library / "site-packages"
    package = site / "oc_box"

    def owned(path, directory=False):
        if deadline_ns is not None:
            runner._approval_remaining(deadline_ns)
        info = path.lstat() if directory else _mount_file(path, mount)
        _require(
            path.resolve(strict=True) == path
            and info.st_uid == uid
            and not info.st_mode & 0o7077
            and (
                stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
            )
            and (not directory or _mount_id_at(path) == mount[0])
        )
        return info

    for directory in (install, install / "bin", library.parent, library, site, package):
        owned(directory, directory=True)
    python = install / "bin/python"
    _require(python.resolve(strict=True) == interpreter)
    launcher = install / "bin/oc-box"
    _require(owned(launcher).st_mode & 0o100)
    _, script = runner.read_pin(
        launcher, maximum=8192, expected=case.launcher_sha256, read=True, **budget
    )
    _require(script.startswith(b"#!" + os.fsencode(python) + b"\n"))
    cfg = install / "pyvenv.cfg"
    owned(cfg)
    _, settings = runner.read_pin(cfg, maximum=8192, read=True, **budget)
    _require(
        [
            line
            for line in settings.splitlines()
            if line.startswith(b"include-system-site-packages")
        ]
        == [b"include-system-site-packages = false"]
    )
    for entry in site.iterdir():
        if deadline_ns is not None:
            runner._approval_remaining(deadline_ns)
        name = entry.name
        _require(
            not entry.is_symlink()
            and not name.startswith(("sitecustomize", "usercustomize", "__editable__"))
            and not name.endswith(".egg-link")
        )
        if name.endswith(".pth"):
            owned(entry)
            _require(name == "distutils-precedence.pth")
            _, shim = runner.read_pin(entry, maximum=1024, read=True, **budget)
            _require(
                shim == b"import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = "
                b"os.environ.get(var, 'local') == 'local'; "
                b"enabled and __import__('_distutils_hack').add_shim();\n"
            )
    paths = shared["installation_package_sha256"]
    seen = set()
    for entry in package.rglob("*"):
        info = entry.lstat()
        if stat.S_ISDIR(info.st_mode):
            owned(entry, directory=True)
            continue
        owned(entry)
        relative = entry.relative_to(package).as_posix()
        runner.read_pin(
            entry, maximum=48 * runner._MIB, expected=paths[relative], **budget
        )
        seen.add(relative)
    _require(seen == paths.keys())
    for relative, digest in shared["installation_data_sha256"].items():
        owned(install / relative)
        runner.read_pin(
            install / relative, maximum=6 * runner._MIB, expected=digest, **budget
        )
    for relative in shared[contract.VIEWPORT_DEPENDENCY_PINS]:
        owned(site / relative)
    runner.verify_viewport_install(
        site, shared[contract.VIEWPORT_DEPENDENCY_PINS], owner=uid, **budget
    )
    fixture = batch / "inputs/live-fixtures"
    owned(fixture, directory=True)
    _require(
        {path.name for path in fixture.iterdir()}
        == shared["exercise_fixtures_sha256"].keys()
    )
    for name, digest in shared["exercise_fixtures_sha256"].items():
        _require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,100}", name))
        owned(fixture / name)
        runner.read_pin(fixture / name, maximum=runner._MIB, expected=digest, **budget)
    source = Path(case.exercise_argv[case.exercise_argv.index("--source") + 1])
    if deadline_ns is not None:
        # The preparation-time reader has no approval budget.
        source_git = runner.clean_git(
            source, shared["source"]["commit"], trusted_guest_checkout=True, **budget
        )
    runner.check_provider_inputs(
        source_git,
        source,
        batch / "inputs/provider-fixtures",
        shared["exercise_provider_donors_sha256"],
        owner=uid,
        **budget,
    )


def _validate_preparation(runner, contract, record, *, full, security_pin):
    _require(
        type(record) is dict
        and record.keys() == {"admission", "launcher", "checks", "security"}
    )
    _require(
        all(runner._SHA.fullmatch(record[key]) for key in ("admission", "launcher"))
    )
    checks = record["checks"]
    _require(type(checks) is dict)
    if not full:
        _require(
            checks == {"wheel_matches_source_and_noneditable_install": "passed"}
            and record["security"] is None
        )
        return
    _require(
        checks.keys() == contract._FINAL_PASS_CHECKS | {"source_regressions"}
        and all(checks[key] == "passed" for key in contract._FINAL_PASS_CHECKS)
    )
    counts = checks["source_regressions"]
    _require(
        type(counts) is dict
        and counts.keys() == {"ran", "skipped"}
        and all(type(value) is int for value in counts.values())
        and 0 <= counts["skipped"] < counts["ran"] <= 100_000
    )
    security = record["security"]
    _require(
        type(security) is dict
        and security.keys() == {"manifest_sha256", "policy"}
        and security["manifest_sha256"] == security_pin
        and contract._checks_match(
            security["policy"], contract._FINAL_SECURITY_REPORTS, "passed"
        )
    )


def _exercise_file_pins(runner, source_git, source):
    return {
        field: {
            leaf: runner.source_file(source_git, source, path)
            for leaf, path in files.items()
        }
        for field, files in (
            ("exercise_fixtures_sha256", runner.fixture_sources(source_git)),
            ("exercise_provider_donors_sha256", runner._provider_sources(source_git)),
        )
    }


def supervise(runner, argv, args, *, approval_review=None):
    """Prepare the four deployments and produce the sole batch result."""
    options = runner._case_options(
        argv, switches=runner._CASE_SWITCHES + ("--ordered-disposable-guest",)
    )
    guest = _guest_identity(args.expect_guest_boot_id)
    boot, _ = guest
    interpreter = runner._case_interpreter(args.expect_guest_python_sha256)
    here = Path(runner.__file__)
    _require(_command_line(os.getpid())[1:] == ("-I", "-S", "-B", str(here), *argv))
    checkout, source = here.parents[1], args.source
    _require(
        not source.is_relative_to(checkout) and not checkout.is_relative_to(source)
    )
    _require(
        not any(
            args.work_dir.is_relative_to(root) or root.is_relative_to(args.work_dir)
            for root in (source, checkout, runner._STOCK_HOMES)
        )
    )
    git = runner.clean_git(
        checkout, args.expect_runner_commit, trusted_guest_checkout=True
    )
    source_git = runner.clean_git(
        source, args.expect_commit, trusted_guest_checkout=True
    )
    helpers, helper_pins = {}, {}
    for name in (
        runner._HISTORY,
        runner._PREREQUISITE,
        runner._CONTRACT,
        runner._SECURITY,
    ):
        helper, pin = runner.companion(
            runner._guest_root_path(here.with_name(name)), git, checkout
        )
        helpers[name] = helper
        helper_pins["tools/" + name] = pin
    helper_pins[here.relative_to(checkout).as_posix()] = runner.source_file(
        git, checkout, here.relative_to(checkout).as_posix()
    )
    worker, _ = runner.companion(
        runner._guest_root_path(checkout / runner._CASE_WORKER),
        git,
        checkout,
        expected=args.expect_worker_sha256,
    )
    contract, history, preflight = (
        helpers[name]
        for name in (runner._CONTRACT, runner._HISTORY, runner._PREREQUISITE)
    )
    profile = runner.source_profile(source_git, contract)
    _require(profile in contract.WORKSPACE_ONLY_V2_PROFILES)
    order = tuple(contract._CASES_BY_PROFILE[profile])
    active_browsers = contract.profile_browsers(profile)
    _require(runner._SHA.fullmatch(args.expect_studio_browser_plan_sha256))
    _, plan_bytes = runner.read_pin(
        runner._guest_root_path(args.studio_browser_plan),
        maximum=8192,
        expected=args.expect_studio_browser_plan_sha256,
        read=True,
    )
    browser_review = (
        contract.load_json(plan_bytes),
        runner._guest_root_path(args.studio_xorg_object),
    )
    _require(args.expect_image_sha256 != args.expect_preflight_image_sha256)
    paths = _fresh_inputs(runner, contract, args, source, checkout, _PODMAN)
    native_pin = preflight._native_digest(paths["opencode_v2"])
    runner.source_file(
        source_git, source, runner._EXERCISE, expected=args.expect_exercise_sha256
    )
    runner._ordered_exercise_source(
        runner._guest_root_path(source / runner._EXERCISE),
        args.expect_exercise_sha256,
    )
    runner.source_file(source_git, source, _NATIVE_PREFLIGHT)
    _require(
        _stage_manifest(source_git("show", "HEAD:" + _NATIVE_PREFLIGHT))
        == "docker.io/library/node@sha256:" + _PREFLIGHT_MANIFEST
    )
    oracle, _ = runner.companion(
        runner._guest_root_path(source / runner._MANAGER_ORACLE),
        source_git,
        source,
        expected=args.expect_manager_oracle_sha256,
    )
    _, manager_checks = contract.workspace_only_oracle(oracle, profile)
    _native_reap_support()
    _preflight_image(
        runner,
        contract,
        paths["preflight_image_archive"],
        args.expect_preflight_image_sha256,
        monotonic() + _COPY_SECONDS,
    )
    identity = runner.source_snapshot(history, source_git, source, args.expect_commit)
    package, package_data = runner.wheel_members(paths["wheel"], identity, source_git)
    runner.read_pin(
        paths["wheel"], maximum=48 * runner._MIB, expected=args.expect_wheel_sha256
    )
    runner.read_pin(
        paths["sdist"], maximum=64 * runner._MIB, expected=args.expect_sdist_sha256
    )
    runner.read_pin(
        paths["image_archive"],
        maximum=runner._IMAGE_MAX,
        expected=args.expect_image_sha256,
    )
    accounts = {name: _login(runner, name) for name in _BROWSERS}
    _require(accounts["brave"][0].pw_uid != accounts["firefox"][0].pw_uid)
    _require(accounts["brave"][0].pw_gid != accounts["firefox"][0].pw_gid)
    stock = {}
    for name, evidence in accounts.items():
        account = evidence[0]
        subject = worker.CaseBinding(
            name, account.pw_uid, account.pw_gid, "0" * 64, "0" * 64
        )
        stock[name] = (
            subject,
            runner._stock_case_identity(worker, subject, boot),
            _disk(Path(account.pw_dir)),
        )
    _require(
        set(stock["brave"][1][0].directories).isdisjoint(
            stock["firefox"][1][0].directories
        )
    )
    reviewed_source = {
        "commit": args.expect_commit,
        "version": identity["version"],
        "release_channel": args.expect_channel,
        "dirty": False,
    }
    approved = {
        "source": reviewed_source,
        "runner": {"commit": args.expect_runner_commit, "sha256": helper_pins},
        "exercise_sha256": args.expect_exercise_sha256,
        "manager_oracle_sha256": args.expect_manager_oracle_sha256,
        "retained_wrapper_sha256": package["web_studio_installed.py"],
        "wheel_sha256": args.expect_wheel_sha256,
        "sdist_sha256": args.expect_sdist_sha256,
        "installation_package_sha256": package,
        "installation_data_sha256": package_data,
        "image_archive_sha256": args.expect_image_sha256,
        "preflight_image_archive_sha256": args.expect_preflight_image_sha256,
        "native_sha256": native_pin,
        "podman_executable_sha256": args.expect_guest_podman_sha256,
        "test_deps_sha256": args.expect_test_deps_sha256,
        "security_sha256": args.expect_security_sha256,
    }
    approved.update(_exercise_file_pins(runner, source_git, source))
    with runner._capture_modules(
        source, args.expect_commit, approved["exercise_fixtures_sha256"], browser=True
    ) as modules:
        modules.stock_browser.verify_reviewed_inputs(
            {
                name: (paths[name], getattr(args, f"expect_{name}_sha256"))
                for name in active_browsers
            },
            deadline=monotonic() + 20,
        )
    formats = contract.WORKSPACE_ONLY_FORMATS[profile]
    os.umask(0o077)
    with _private_disk(runner, args.work_dir, args.expect_guest_disk_uuid) as disk:
        mount = disk()
        with _new_run(args.work_dir, mount) as (run, output, check_run):
            phase = "guest-private-preparations"
            result = {
                "format": formats["result"],
                "profile": profile,
                "verdict": "INCOMPLETE",
                "external_acceptance_established": False,
                "source": reviewed_source,
                "runner": approved["runner"],
                "checks": {},
            }
            placements, plans = {}, []
            store_pins = {}
            shared = None
            first_receipt = None

            def recheck(case=None, *, deadline_ns=None):
                budget = {} if deadline_ns is None else {"deadline_ns": deadline_ns}
                if deadline_ns is not None:
                    _require(case is not None and case.name == "conversion-approve")
                    _require(monotonic_ns() < deadline_ns)
                _require(
                    _guest_identity(args.expect_guest_boot_id) == guest
                    and disk() == mount
                )
                check_run()
                for name, evidence in accounts.items():
                    _require(_login(runner, name, **budget) == evidence)
                    binding, prior, home_mount = stock[name]
                    _require(
                        runner._stock_case_identity(worker, binding, boot) == prior
                        and _disk(Path(evidence[0].pw_dir)) == home_mount
                    )
                if case is not None:
                    batch, parent_pin, batch_pin = placements[case.name]
                    _require(
                        _fingerprint(batch.parent.lstat()) == parent_pin
                        and _fingerprint(batch.lstat()) == batch_pin
                        and _disk(batch.parent) == _disk(batch) == mount
                        and not any(
                            os.path.lexists(batch / leaf)
                            for leaf in (
                                ".oc-box-id",
                                "result.json",
                                contract.LIVE_REPORT,
                            )
                        )
                    )
                    for child in (
                        "inputs",
                        "dist",
                        "home",
                        "inputs/live-fixtures",
                        "inputs/provider-fixtures",
                        "installation",
                        "installation/bin",
                    ):
                        directory = batch / child
                        _require(
                            directory.resolve(strict=True) == directory
                            and _disk(directory) == mount
                        )
                    for member in (
                        "admission.json",
                        "inputs/exercise.py",
                        "inputs/opencode",
                        "inputs/image.archive",
                        "inputs/preflight-image.archive",
                    ):
                        _mount_file(batch / member, mount)
                    for source_key in ("wheel", "sdist"):
                        _mount_file(batch / "dist" / paths[source_key].name, mount)
                    _installed_readback(
                        runner,
                        contract,
                        case,
                        batch,
                        shared,
                        source_git,
                        interpreter,
                        **budget,
                    )
                    if case.name not in _BROWSERS:
                        _require_conversion_socket(batch, case.name, case.uid)
                        root = batch / runner._CONVERSION_STORE
                        _require(_disk(root) == mount)
                        # The coordinator enforces the transition to a live
                        # current-boot marker after this case has completed.
                        before = not os.path.lexists(root / "podman-tmp/alive")
                        _require(
                            runner._conversion_case_identity(
                                worker,
                                case,
                                boot,
                                root,
                                initializing=before,
                                **budget,
                            )
                            == store_pins[case.name]
                        )
                if deadline_ns is not None:
                    _require(monotonic_ns() < deadline_ns)

            try:
                phase = "guest-conversion-controller-path"
                _require_conversion_placement(run, accounts)
                phase = "guest-private-preparations"
                for index, name in enumerate(order):
                    recheck()
                    account = accounts[_CASE_ACCOUNTS[name]][0]
                    batch = _new_case(run, name, account, mount)
                    if name not in _BROWSERS:
                        _require_conversion_socket(batch, name, account.pw_uid)
                    placements[name] = (
                        batch,
                        _fingerprint(batch.parent.lstat()),
                        _fingerprint(batch.lstat()),
                    )
                    data = _prepare(
                        runner,
                        worker,
                        interpreter,
                        options,
                        account,
                        batch,
                        "full" if index == 0 else "install",
                        boot,
                    )
                    record = contract.load_json(data)
                    _validate_preparation(
                        runner,
                        contract,
                        record,
                        full=index == 0,
                        security_pin=args.expect_security_sha256,
                    )
                    receipt = batch / "admission.json"
                    received = _mount_file(receipt, mount)
                    _require(
                        received.st_uid == account.pw_uid
                        and stat.S_IMODE(received.st_mode) == 0o400
                    )
                    _, admission = runner.checked_json(
                        contract,
                        receipt,
                        maximum=runner._ADMISSION_MAX,
                        expected=record["admission"],
                    )
                    contract.require_workspace_only_handoff(admission, profile=profile)
                    _require(
                        all(admission[key] == value for key, value in approved.items())
                        and admission["launcher_sha256"] == record["launcher"]
                        and admission.get(contract.OPERATOR_ORIGINAL_POLICY, False)
                        is args.allow_operator_original_send
                    )
                    for browser in active_browsers:
                        _require(
                            admission["browsers"][browser]["executable_sha256"]
                            == getattr(args, "expect_" + browser + "_sha256")
                        )
                    _, _, deps = runner.viewport_dependencies(
                        contract, batch, args.expect_test_deps_sha256
                    )
                    _require(admission[contract.VIEWPORT_DEPENDENCY_PINS] == deps)
                    if index == 0:
                        shared = admission
                        first_receipt = record["admission"]
                        runner.read_pin(
                            receipt,
                            maximum=runner._ADMISSION_MAX,
                            expected=first_receipt,
                            copy_to=output / "admission.json",
                        )
                        result.update(
                            admission_sha256=first_receipt,
                            checks=record["checks"],
                            security=record["security"],
                            artifacts={
                                "commit": args.expect_commit,
                                "release_channel": args.expect_channel,
                                "wheel_sha256": args.expect_wheel_sha256,
                                "sdist_sha256": args.expect_sdist_sha256,
                            },
                        )
                    _require(
                        admission == {**shared, "launcher_sha256": record["launcher"]}
                    )
                    identity_pin = (
                        stock[name][1]
                        if name in _BROWSERS
                        else _reserve_conversion(
                            runner,
                            worker,
                            name,
                            account,
                            batch,
                            mount,
                            boot,
                        )
                    )
                    store_pins[name] = identity_pin
                    plans.append(
                        runner.GuestCase(
                            name,
                            account.pw_uid,
                            account.pw_gid,
                            _runner_argv(options, batch.parent),
                            tuple(
                                map(
                                    os.fsdecode,
                                    runner._exercise_argv(
                                        source,
                                        checkout,
                                        batch,
                                        args.expect_commit,
                                        _PODMAN,
                                        paths,
                                        workspace_v2=True,
                                    ),
                                )
                            ),
                            record["admission"],
                            record["launcher"],
                            identity_pin[1],
                        )
                    )
                    recheck(plans[-1])
                _require(len({plan.launcher_sha256 for plan in plans}) == len(order))
                _require(len({plan.admission_sha256 for plan in plans}) == len(order))
                phase = "live-ordered-case-workers"
                if type(approval_review) is not runner.ConversionApprovalInput:
                    phase = "guest-conversion-approval-deployment"
                    raise ValueError("conversion-approval-deployment-unavailable")
                deployment = runner.GuestCaseBatch(
                    checkout,
                    args.expect_worker_sha256,
                    args.expect_guest_python_sha256,
                    _runner_argv(options, args.work_dir),
                    tuple(plans),
                    recheck,
                    boot,
                )
                coordinator, coordination = runner._run_workspace_only_v2_cases(
                    deployment,
                    shared,
                    monotonic() + runner._RUN_SECONDS,
                    oracle=oracle,
                    capture_dir=run,
                    capture_sessions={
                        name: accounts[name][-1] for name in active_browsers
                    },
                    browser_review=browser_review,
                    approval_review=approval_review,
                )
                phase = "live-observations"
                result["observations"] = contract.workspace_only_v2_worker_summary(
                    coordinator,
                    shared,
                    first_receipt,
                    oracle,
                    coordination=coordination,
                )
                phase = "final-guest-and-install-recheck"
                _require(
                    runner.source_snapshot(
                        history,
                        runner.clean_git(
                            source, args.expect_commit, trusted_guest_checkout=True
                        ),
                        source,
                        args.expect_commit,
                    )
                    == identity
                )
                runner.clean_git(
                    checkout, args.expect_runner_commit, trusted_guest_checkout=True
                )
                for plan in plans:
                    recheck(plan)
                    if plan.name not in _BROWSERS:
                        batch = placements[plan.name][0]
                        _require(
                            runner._conversion_case_identity(
                                worker,
                                plan,
                                boot,
                                batch / runner._CONVERSION_STORE,
                            )
                            == store_pins[plan.name]
                        )
                result.update(
                    verdict="PASS",
                    external_acceptance_established=True,
                    exercise_exit=0,
                    exercise_cancelled=False,
                )
                contract.require_workspace_only_pass_result(
                    result,
                    args.expect_runner_commit,
                    manager_checks,
                    profile=profile,
                )
                runner.new_json(output / "result.json", result)
            except (Exception, KeyboardInterrupt) as error:
                if isinstance(error, _ConversionSocketTooLong):
                    phase = "guest-conversion-controller-path"
                    print(_CONVERSION_SOCKET_REFUSAL, file=sys.stderr)
                result.update(
                    verdict="INCOMPLETE",
                    external_acceptance_established=False,
                    boundary=phase,
                )
                try:
                    check_run()
                    runner.new_json(output / "result.json", result)
                except (OSError, ValueError):
                    print(
                        "Studio batch result could not be recorded safely.",
                        file=sys.stderr,
                    )
                print(f"Studio installed batch INCOMPLETE: {phase}", file=sys.stderr)
                print(
                    f"Retained private batch directory name: {run.name}",
                    file=sys.stderr,
                )
                return 1
            print(f"Studio installed batch PASS: {run.name}")
            return 0
