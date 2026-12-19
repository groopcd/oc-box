"""Serve the published Studio package for a private Windows browser fixture."""

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import pty
import re
import select
import signal
from subprocess import TimeoutExpired
import sys
import tempfile
import time
from unittest.mock import patch
from urllib.parse import urlsplit
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
COMMIT = "8b9ff2976c42ceab6a626b4ed5bf958ab2b8a39b"
WHEEL_SHA = "9e66286c3735eaecfcb3efa41510dc732b0a942c23c7ed2f457dc3882a6808dd"
INVITATION = re.compile(
    rb"https://manager\.[a-f0-9]+\.localhost:[0-9]+/studio#[A-Za-z0-9_-]+\r?\n"
)
FINISHED = b"STUDIO_ATTACHMENT_FIXTURE_NATIVE_UNCHANGED"


def serve(args, directory):
    distribution = directory / "wheel"
    with args.wheel.open("rb") as asset:
        if hashlib.file_digest(asset, "sha256").hexdigest() != WHEEL_SHA:
            raise RuntimeError("Invalid fixture wheel digest.")
    with ZipFile(args.wheel) as archive:
        archive.extractall(distribution)
    sys.path.insert(0, str(distribution))
    from oc_box import (
        oc_box as box,
        web_guest_duplex_exec as duplex_exec,
        web_guest_duplex_worker as duplex_worker,
        web_named_protocol,
        web_studio_attach as attach,
        workspace_control,
        workspace_service as service,
    )
    from oc_box.version_info import get_version_info

    assert Path(box.__file__).is_relative_to(distribution)
    assert get_version_info(box.APP)["commit"] == COMMIT
    sys.path.insert(0, str(ROOT / "tests"))
    from smoke_web_studio_live_v2 import native_api, start_native_server

    home, project, state = (directory / name for name in ("home", "project", "state"))
    for path in (home, project, state):
        path.mkdir(mode=0o700)
    native, endpoint, password = start_native_server(str(args.opencode), home, project)
    unchanged = False
    try:

        def request(method, route, payload=None):
            return native_api(endpoint, password, method, route, payload)

        version = request("GET", "/api/info")["version"]
        if version != "2.6.4":
            raise RuntimeError("Unexpected fixture OpenCode version.")
        session = request(
            "POST",
            "/api/session",
            {
                "location": {"directory": str(project)},
                "title": "WSL browser attachment fixture",
            },
        )["data"]["id"]

        def snapshot():
            exported = request("GET", f"/api/experimental/session/{session}/export")[
                "data"
            ]
            inbox = request("GET", f"/api/session/{session}/inbox")["data"]
            return exported["messages"], inbox

        initial = snapshot()
        if initial != ([], []):
            raise RuntimeError(
                "The fixture did not start with an empty native conversation."
            )

        def local_api(
            _box, _data, connection, method, route, payload=None, *, timeout=None
        ):
            assert connection["url"] == endpoint
            return request(method, route, payload)

        def local_duplex(binding):
            assert binding.identity.endpoint == endpoint
            return box.ContainerCommand(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    Path(duplex_worker.__file__).read_text(encoding="utf-8"),
                    str(urlsplit(endpoint).port),
                ],
                {"PATH": "/usr/bin:/bin"},
            )

        profile_home = {
            "HOME": str(home),
            "OC_BOX_STATE_HOME": str(state),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_DATA_HOME": str(home / ".local" / "share"),
            "XDG_STATE_HOME": str(home / ".local" / "state"),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "TERM": "xterm-256color",
        }
        with (
            patch.dict(os.environ, profile_home, clear=True),
            patch.object(
                web_named_protocol,
                "_running_instance",
                return_value=("c" * 64, "2026-12-19T00:00:00Z"),
            ),
            patch.object(service, "api", side_effect=local_api),
            patch.object(duplex_exec, "_command", side_effect=local_duplex),
        ):
            record, data = box.create_workspace(project, "ubuntu")
            data.update(ready=True, opencode_version=version)
            box.atomic_json(record, data)
            workspace_control.capture(record)
            connection = {
                "url": endpoint,
                "password": password,
                "workspace": data["id"],
                "version": version,
                "session": session,
            }
            attach.run_live_studio(
                box,
                record,
                data,
                connection,
                owning=False,
                no_open=True,
                ssl_mode=True,
                ssl_ca_mode="self-signed",
            )
        unchanged = snapshot() == initial
    finally:
        native.terminate()
        try:
            native.wait(timeout=8)
        except TimeoutExpired:
            native.kill()
            native.wait(timeout=5)
    if unchanged:
        print(FINISHED.decode("ascii"), flush=True)


def read_terminal(master, ready=None, seconds=30):
    deadline = time.monotonic() + seconds
    output = bytearray()
    while (remaining := deadline - time.monotonic()) > 0:
        if not select.select([master], [], [], remaining)[0]:
            break
        try:
            # Only fixed diagnostic booleans and the one-use URL ever leave here.
            chunk = os.read(master, 8192)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            break
        if not chunk:
            break
        output.extend(chunk)
        if ready and (matched := ready.search(output)):
            return bytes(matched.group()).strip()
        if not ready and FINISHED in output:
            return True
        del output[:-65536]
    return None


def stop_and_reap(child):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        result, _ = os.waitpid(child, os.WNOHANG)
        if result == child:
            return True
        time.sleep(0.05)
    os.kill(child, signal.SIGTERM)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        result, _ = os.waitpid(child, os.WNOHANG)
        if result == child:
            return True
        time.sleep(0.05)
    os.kill(child, signal.SIGKILL)
    os.waitpid(child, 0)
    return False


def main(args):
    kernel = platform.release()
    if os.getuid() == 0 or "-microsoft-standard-WSL2" not in kernel:
        raise SystemExit(
            "Expected an unprivileged user in the disposable WSL 2 fixture."
        )
    with tempfile.TemporaryDirectory(prefix="oc-box-wsl-studio-files-") as temporary:
        child, master = pty.fork()
        if child == 0:
            try:
                serve(args, Path(temporary))
            except BaseException:
                os._exit(1)
            os._exit(0)
        verified = False
        try:
            invitation = read_terminal(master, INVITATION, seconds=50)
            if invitation:
                print(
                    json.dumps(
                        {
                            "private_url": invitation.decode("ascii"),
                            "kernel": kernel,
                            "oc_box": "2.1.84.dev0",
                            "opencode": "2.6.4",
                            "source": COMMIT,
                        }
                    ),
                    flush=True,
                )
                if select.select([sys.stdin], [], [], 180)[0]:
                    sys.stdin.readline()
            else:
                print(json.dumps({"fixture": "studio-did-not-start"}), flush=True)
            try:
                os.write(master, b"\n")
                verified = bool(read_terminal(master, seconds=18))
            except OSError:
                pass
        finally:
            reaped = stop_and_reap(child)
            os.close(master)
    print(
        json.dumps(
            {
                "native_inbox_and_messages_unchanged": verified,
                "host_fixture_clean_exit": reaped,
            }
        ),
        flush=True,
    )
    return 0 if verified and reaped else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--opencode", type=Path, required=True)
    raise SystemExit(main(parser.parse_args()))
