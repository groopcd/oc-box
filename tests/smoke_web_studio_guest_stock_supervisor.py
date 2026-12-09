"""One offline resident-supervisor probe using the retained stock 2.4.1 ELF."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from time import monotonic
from unittest.mock import patch

from smoke_session_sync_v2 import FixtureFailure, require
from smoke_web_named_native import _CONTAINER, fixture_inspect

from oc_box import history_recovery, oc_box as box
from oc_box import private_memory
from oc_box import web_studio_guest_durable_fence as fence
from oc_box import web_studio_guest_native_host as host
from oc_box import web_studio_guest_owner as guest
from oc_box import web_studio_guest_resident_carrier as carrier
from oc_box import web_studio_guest_resident_producer as producer
from oc_box import web_studio_guest_resident_supervisor as supervisor
from oc_box import workspace_control, workspace_service


# In a private mount namespace *only* for the original exec. This replaces
# the Podman hop, not the fixed loader, its paths, authority, or native wire.
_GUEST_MOUNTS = """
root=$1
shift
cd /
if [ -d "$root/etc" ]; then
    /usr/bin/mount --no-mtab --bind "$root/etc" /etc
fi
/usr/bin/mount --no-mtab --bind "$root/opt" /opt
/usr/bin/mount --no-mtab --bind "$root/tmp" /tmp
exec "$@"
"""
_PEEK = os.WEXITED | os.WNOHANG | os.WNOWAIT


def _loopback():
    require(
        [name for _, name in socket.if_nameindex()] == ["lo"],
        "A disposable network namespace with only loopback is required.",
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        flags = fcntl.ioctl(probe, 0x8913, struct.pack("16s24x", b"lo"))
    require(struct.unpack_from("H", flags, 16)[0] & 1, "Loopback is down.")


def _stage(root, binary):
    source = os.open(binary, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    target = root / supervisor.NATIVE.removeprefix("/")
    target.parent.mkdir(parents=True)
    if os.geteuid() != 0:
        (root / "etc").mkdir(mode=0o755)
    (root / "tmp").mkdir()
    (root / "tmp").chmod(0o1777)
    with os.fdopen(source, "rb") as stream, target.open("xb") as output:
        info = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(info.st_mode) and 64 <= info.st_size <= supervisor._LIMIT,
            "The retained artifact is not a bounded regular ELF file.",
        )
        h = hashlib.sha256()
        left = info.st_size
        while left:
            piece = stream.read(min(left, 1024 * 1024))
            require(piece, "The retained artifact was truncated.")
            h.update(piece)
            output.write(piece)
            left -= len(piece)
        require(
            not stream.read(1) and h.hexdigest() == supervisor._SHA256,
            "The retained artifact does not match the reviewed stock SHA-256.",
        )
    target.chmod(0o500)


def _passive_inspect(data):
    inspect = fixture_inspect(data)

    def passive(*args, **kwargs):
        result = inspect(*args, **kwargs)
        output = kwargs["stdout"]
        output.seek(0)
        (row,) = json.load(output)
        row["Config"].update(
            Entrypoint=[history_recovery.PASSIVE_ENTRYPOINT],
            Cmd=["-c", history_recovery.PASSIVE_COMMAND],
            Env=["PATH=" + history_recovery.history_reader.PATH],
        )
        row["HostConfig"]["PidMode"] = "private"
        row["Mounts"][1]["Source"] = "/synthetic-private-volume"
        output.seek(0)
        output.truncate()
        output.write(json.dumps([row]).encode())
        return result

    return passive


def _observe_child(root, adopted, exec_pid):
    identity = adopted.ready.identity
    require(identity.version == "2.4.1", "Unexpected native version.")
    native = Path(f"/proc/{identity.native_pid}")
    with (native / "status").open("rb") as status:
        ppid = [
            line.split()[1]
            for line in status.read(8192).splitlines()
            if line.startswith(b"PPid:")
        ]
    require(ppid == [str(exec_pid).encode()], "Ready PID is not the resident's child.")
    executable = native / "exe"
    require(
        os.readlink(executable) == "/memfd:oc-box-resident-native (deleted)",
        "The original native PID did not exec the sealed inode.",
    )
    with executable.open("rb") as file:
        require(
            private_memory.is_sealed(file.fileno(), exact=True),
            "The running executable does not have the immutable seals.",
        )
    (profile,) = tuple((root / "tmp").iterdir())
    store = profile / "data/opencode/oc-box-v2.db"
    require(
        profile.name.startswith("oc-box-resident-")
        and stat.S_IMODE(profile.lstat().st_mode) == 0o700
        and os.readlink(native / "cwd") == f"/tmp/{profile.name}/work"
        and stat.S_ISREG(store.lstat().st_mode),
        "The native process did not initialize only the fresh fixture profile.",
    )
    return profile


def _retain(state, root, label):
    (root / "unconfirmed").write_text(label + "\n")
    print(
        f"INCOMPLETE stock supervisor: {label}. Retained {root.name}.",
        file=sys.stderr,
        flush=True,
    )
    child = state.retained_exec
    if child is None or child.returncode is not None:
        return
    # An unconfirmed live fixture stays parked in its original lock/custody.
    # No close, signal, reap, ordinary owner exit or automatic cleanup.
    if os.waitid(os.P_PID, child.pid, _PEEK) is None:
        while True:
            try:
                signal.pause()
            except KeyboardInterrupt:
                pass


def _exercise(root):
    env = {
        "HOME": str(root),
        "PATH": os.defpath,
        "XDG_RUNTIME_DIR": str(root),
        "OC_BOX_STATE_HOME": str(root / "state"),
        "OC_BOX_CONTAINER": "0",
    }
    project = root / "project"
    project.mkdir(mode=0o700)
    with (
        patch.dict(os.environ, env, clear=True),
        patch.object(guest, "_regular_host", return_value=True),
    ):
        path, data = box.create_workspace(project, "tumbleweed")
        data.update(ready=True, opencode_version="2.4.1")
        box.atomic_json(path, data)
        with (
            box.workspace_lock(path),
            patch.object(box, "podman", side_effect=_passive_inspect(data)),
        ):
            owner = workspace_service.Owner(
                box, path, data, guest_stop_token=workspace_control.capture(path)
            )
            proof = guest.GuestOwnerProof(owner, owner._guest_stop_token)
            state = producer.ResidentOwnerProducer(proof)
            candidate = carrier.prepare(state, deadline=monotonic() + 3)

            def spawn(plan, deadline, register):
                require(
                    candidate.argv[:6]
                    == ("podman", "exec", "-i", "--workdir", plan.workdir, _CONTAINER)
                    and candidate.engine_environment == plan.engine_environment
                    and fence.lookup(path, data["id"]).phase is fence.Phase.ARMED,
                    "The local exec did not match the held original launch.",
                )
                user_flags = ("--user", "--map-root-user") if os.geteuid() != 0 else ()
                register(
                    subprocess.Popen(
                        (
                            "/usr/bin/unshare",
                            *user_flags,
                            "--mount",
                            "--propagation",
                            "private",
                            "/bin/sh",
                            "-eu",
                            "-c",
                            _GUEST_MOUNTS,
                            "fixture",
                            str(root),
                            *candidate.argv[6:],
                        ),
                        env={},
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        bufsize=0,
                    )
                )

            label = "resident-readiness"
            try:
                bridge = producer.ResidentCarrier(
                    lambda plan, _: plan, spawn, authority_wire=True
                )
                adopted = state.start(bridge, deadline=monotonic() + fence._MAX_SECONDS)
                require(adopted is not None, "Resident readiness was not confirmed.")
                label = "sealed-child-and-fresh-store"
                child = state.retained_exec
                profile = _observe_child(root, adopted, child.pid)
                require(
                    owner.child is None, "The resident entered ordinary owner custody."
                )
                label = "exact-retirement"
                ticket = adopted.run.begin_retirement(deadline=monotonic() + 3)

                def authorize(identity, deadline):
                    # The fixture has no other holders, listeners, or jobs.
                    # This is not a production settlement or history witness.
                    return (
                        ticket
                        if (
                            identity is adopted.ready.identity
                            and monotonic() < deadline
                            and fence.lookup(path, data["id"]).phase
                            is fence.Phase.RETIRING
                            and profile.is_dir()
                        )
                        else None
                    )

                require(
                    adopted.custody.retire(
                        ticket, deadline=monotonic() + 4, authorize=authorize
                    )
                    is host.Result.RECEIPT_RECORDED
                    and adopted.custody.exit_code == child.returncode == 0
                    and fence.lookup(path, data["id"]).phase is fence.Phase.RECEIPT,
                    "The original exact receipt, EOF and reap were not verified.",
                )
                child.stdin.close()
                child.stdout.close()
                os.close(adopted.custody.pidfd)
            except (KeyboardInterrupt, Exception):
                _retain(state, root, label)
                raise FixtureFailure(label) from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opencode", type=Path, required=True)
    args = parser.parse_args()
    root = None
    try:
        _loopback()
        root = Path(tempfile.mkdtemp(prefix="ocb-stock-", dir="/tmp"))
        _stage(root, args.opencode)
        _exercise(root)
        shutil.rmtree(root)  # Only this fixture, after both exact reaps.
    except (OSError, ValueError, FixtureFailure) as error:
        # Fixed messages only; never dump native stdout/stderr or endpoint.
        print(f"FAIL stock supervisor: {type(error).__name__}.", file=sys.stderr)
        return 1
    print(
        "PASS stock 2.4.1 sealed ELF: original PID, fresh DB, strict EOF and durable receipt."
    )
    print(
        "Isolated loopback and local exec; no Podman, provider or real workspace store."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
