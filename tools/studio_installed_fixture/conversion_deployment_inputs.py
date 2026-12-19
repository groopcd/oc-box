"""Read-only validation of an externally approved conversion deployment.

The expected seal digest comes from the independent guest authority. This
module supplies no signing key, signer, network configuration or fallback.
"""

from dataclasses import dataclass
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import pwd
import re
import stat
import struct

from oc_box import native_preflight, studio_approval as protocol, workspace_podman

from . import conversion_case_provision as provision
from . import conversion_placement as placement
from . import conversion_stage_egress as egress


_FORMAT = "studio-conversion-deployment-v2"
_ACCOUNT = "studio-firefox"
_HOME = Path("/var/lib/oc-box-studio-fixture") / _ACCOUNT
_COMMIT = re.compile(r"[a-f0-9]{40}")
_SHA = re.compile(r"[a-f0-9]{64}")
_NATIVE_LIMIT = 512 * 1024**2
_IMAGE_LIMIT = 4096 * 1024**2
_FILES = (
    ("base_image", "image.archive", _IMAGE_LIMIT, 0o400),
    ("preflight_image", "preflight-image.archive", _IMAGE_LIMIT, 0o400),
    ("native", "opencode", _NATIVE_LIMIT, 0o500),
)


class InputsRefused(ValueError):
    def __init__(self):
        super().__init__("conversion-approval-inputs-unverified")


def _require(ok):
    if not ok:
        raise InputsRefused()


def _hex(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _ids(uid, gid):
    return all(type(value) is int and 0 < value < 2**32 - 1 for value in (uid, gid))


@dataclass(frozen=True, slots=True, repr=False)
class ReviewedInputs:
    uid: int
    gid: int
    artifact_digests: tuple

    def account_current(self):
        """Use only the fixed fixture account and its genuine local runtime."""
        account = pwd.getpwnam(_ACCOUNT)
        _require(
            (account.pw_uid, account.pw_gid) == (self.uid, self.gid)
            and pwd.getpwuid(self.uid) == account
            and account.pw_dir == str(_HOME)
        )
        for path in (_HOME, Path("/run/user") / str(self.uid)):
            info = path.lstat()
            _require(
                path.resolve(strict=True) == path
                and stat.S_ISDIR(info.st_mode)
                and info.st_uid == self.uid
                and stat.S_IMODE(info.st_mode) == 0o700
            )
        runtime = Path("/run/user") / str(self.uid)
        bus = (runtime / "bus").lstat()
        _require(stat.S_ISSOCK(bus.st_mode) and bus.st_uid == self.uid)

    def artifacts_current(self, files, batch, deadline_ns):
        """Match the prepared case's exact read-only copies before any scope."""
        directory = batch / "inputs"
        pins = []
        for (_, leaf, limit, mode), digest in zip(
            _FILES, self.artifact_digests, strict=True
        ):
            protocol.Wire.remaining(deadline_ns)
            path = directory / leaf
            pin = workspace_podman._pin(
                files, str(path), self.uid, owner=self.uid, directory=False
            )
            fd = os.open(
                f"/proc/self/fd/{pin.fd}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
            )
            files.callback(os.close, fd)
            info = os.fstat(fd)
            _require(
                os.path.samestat(info, os.fstat(pin.fd))
                and stat.S_IMODE(info.st_mode) == mode
                and provision._digest(fd, limit, deadline_ns / protocol.SECOND)
                == digest
            )
            if leaf == "opencode":
                _native_elf(fd)
            pin.recheck()
            pins.append(pin)
        protocol.Wire.remaining(deadline_ns)
        return tuple(pins)


def _native_elf(fd):
    """Check the supplied native bytes without executing them."""
    header = os.pread(fd, 64, 0)
    _require(
        len(header) == 64
        and header[:7] == b"\x7fELF\x02\x01\x01"
        and struct.unpack_from("<HHI", header, 16) in ((2, 62, 1), (3, 62, 1))
    )


def _record(fd, expected, boot, source, runner):
    _require(
        _hex(expected, _SHA)
        and type(boot) is bytes
        and len(boot) == 16
        and _hex(source, _COMMIT)
        and _hex(runner, _COMMIT)
    )
    info = os.fstat(fd)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o7022
        and 0 < info.st_size <= 4096
        and fcntl.fcntl(fd, placement._F_GET_SEALS) == placement._SEALS
    )
    raw = os.pread(fd, info.st_size, 0)
    _require(len(raw) == info.st_size and sha256(raw).hexdigest() == expected)
    value = workspace_podman._json(raw)
    _require(
        type(value) is dict
        and value.keys()
        == {
            "format",
            "case",
            "account",
            "boot",
            "source",
            "runner",
            "namespaces",
            "link",
            "sha256",
            "sdk_policy_sha256",
            "artifacts",
        }
        and value["format"] == _FORMAT
        and value["case"] == placement.CASE
        and value["boot"] == boot.hex()
        and value["source"] == source
        and value["runner"] == runner
    )
    return value


def read(record_fd, *, expected_sha256, boot, source, runner):
    """Return the closed signed input record and its exact case binding."""
    try:
        record = _record(record_fd, expected_sha256, boot, source, runner)
        account, artifacts = record["account"], record["artifacts"]
        _require(
            type(account) is dict
            and account.keys() == {"name", "uid", "gid"}
            and account["name"] == _ACCOUNT
            and _ids(account["uid"], account["gid"])
            and type(artifacts) is dict
            and artifacts.keys()
            == {"stage_reference", "base_image", "preflight_image", "native"}
            and artifacts["stage_reference"] == native_preflight.STAGE_IMAGES["x86_64"]
        )
        digests = tuple(artifacts[key] for key, *_ in _FILES)
        _require(
            all(_hex(digest, _SHA) for digest in digests) and len(set(digests)) == 3
        )
        reviewed = ReviewedInputs(account["uid"], account["gid"], digests)
        reviewed.account_current()
        return record, reviewed
    except (OSError, ValueError, TypeError, LookupError):
        raise InputsRefused() from None


def retain(files, record_fd, namespace_fds, sdk_fd):
    """Keep only the external anonymous input descriptors, including their identities."""
    _require(type(namespace_fds) is tuple and len(namespace_fds) == 5)
    fds = (record_fd, sdk_fd, *namespace_fds)
    _require(all(type(fd) is int and fd >= 3 for fd in fds) and len(set(fds)) == 7)
    _require(all(not os.get_inheritable(fd) for fd in fds))
    copies = tuple(egress._retain(files, fd) for fd in fds)
    _require(len({placement._stamp(os.fstat(fd)) for fd in copies}) == 7)
    return copies


def warm_sdk(archive, expected, policy, deadline_ns):
    """Check the signed cache, policy and inventory without installing it."""
    info = os.fstat(archive)
    _require(
        type(deadline_ns) is int
        and stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o7022
        and fcntl.fcntl(archive, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
        and fcntl.fcntl(archive, placement._F_GET_SEALS) == placement._SEALS
        and _hex(expected, _SHA)
        and policy == provision.sdk_policy_sha256()
    )
    protocol.Wire.remaining(deadline_ns)
    provision.validate_sdk_archive(
        provision.WarmSDK(archive, expected), deadline_ns / protocol.SECOND
    )
    _require(protocol.file_stamp(os.fstat(archive)) == protocol.file_stamp(info))
    protocol.Wire.remaining(deadline_ns)
