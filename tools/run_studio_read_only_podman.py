#!/usr/bin/env python3
"""Observe one installed Studio read-only launch in a fresh disposable desktop VM."""

import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import pwd
import re
import resource
import select
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import termios
from contextlib import contextmanager, suppress
from time import monotonic, sleep
from types import ModuleType, SimpleNamespace
from unittest.mock import patch


_DONE = b"oc-box: Studio verified host history, stopped the original container, and released the workspace.\r\n"
_APPROVED = b"Read approval recorded. Use Show approved panels in the original manager page.\r\n"
_END = b"Press Enter or Ctrl-C to disconnect Studio.\r\n"
_OWNER_LIMIT = 8192
_MIB = 1024**2
_NATIVE = Path("/usr/bin/opencode")
_PODMAN = Path("/usr/bin/podman")
_CHAT_DRAFT = "Synthetic Chat draft 47"
_ORIGINAL_DRAFT = "Synthetic Original draft 53"


def require(condition):
    if not condition:
        raise ValueError("Unverified Studio read-only fixture.")


def trusted_helpers(checkout, commit):
    """Bootstrap the existing admission helpers from the reviewed driver Git tree."""
    relative = "tools/run_studio_external_acceptance.py"
    require(re.fullmatch(r"[a-f0-9]{40}", commit))
    data = subprocess.run(
        [
            "/usr/bin/git",
            "--no-replace-objects",
            "-C",
            checkout,
            "show",
            f"{commit}:{relative}",
        ],
        env={
            "PATH": "/usr/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_OPTIONAL_LOCKS": "0",
        },
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=15,
        check=True,
    ).stdout
    require(0 < len(data) <= _MIB and data == (checkout / relative).read_bytes())
    runner = ModuleType("_studio_read_only_runner")
    runner.__file__ = str(checkout / relative)
    exec(compile(data, runner.__file__, "exec"), runner.__dict__)
    git = runner.clean_git(checkout, commit)
    runner.source_file(git, checkout, "tools/run_studio_read_only_podman.py")

    def load(relative):
        return runner.companion(checkout / "tools" / relative, git, checkout)[0]

    return SimpleNamespace(
        runner=runner,
        git=git,
        load=load,
        guard=load("preflight_web_studio_guest_podman.py"),
        history=load("test_session_sync_podman.py"),
        exercise=load("exercise_studio_installed_podman.py"),
        stock=load("studio_installed_fixture/stock_window.py"),
        observation=load("studio_read_only_observation.py"),
    )


def desktop_env(ambient, home, runtime, user):
    require(ambient.get("XDG_RUNTIME_DIR") == str(runtime))
    require(
        ambient.get("DBUS_SESSION_BUS_ADDRESS") == f"unix:path={runtime}/bus"
        and (runtime / "bus").is_socket()
    )
    env = {
        "PATH": "/usr/bin",
        "HOME": str(home),
        "XDG_RUNTIME_DIR": str(runtime),
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
        "USER": user,
        "LOGNAME": user,
        "LANG": "C.UTF-8",
    }
    if display := ambient.get("DISPLAY"):
        require(re.fullmatch(r":[0-9]{1,3}(?:\.[0-9]{1,2})?", display))
        require(Path("/tmp/.X11-unix/X" + display[1:].split(".")[0]).is_socket())
        env["DISPLAY"] = display
        if authority := ambient.get("XAUTHORITY"):
            path = Path(authority)
            require(path.is_relative_to(home) or path.is_relative_to(runtime))
            private_file(path)
            env["XAUTHORITY"] = authority
    if wayland := ambient.get("WAYLAND_DISPLAY"):
        require(re.fullmatch(r"wayland-[0-9]{1,3}", wayland))
        require((runtime / wayland).is_socket())
        env["WAYLAND_DISPLAY"] = wayland
    require("DISPLAY" in env or "WAYLAND_DISPLAY" in env)
    return env


def private_file(path):
    info = path.lstat()
    require(
        path == path.resolve(strict=True)
        and info.st_uid == os.getuid()
        and stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and not info.st_mode & 0o7077
    )
    return info


def exact_exit(child, *, deadline):
    """Use kernel wait status for the original child, not inferred Popen ECHILD."""
    while monotonic() < deadline:
        status = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if status is not None:
            require(status.si_pid == child.pid)
            code = child.wait(timeout=1)
            require(
                (status.si_code == os.CLD_EXITED and status.si_status == code)
                or (
                    status.si_code in (os.CLD_KILLED, os.CLD_DUMPED)
                    and -status.si_status == code
                )
            )
            return code
        sleep(0.05)
    raise TimeoutError()


def _controlling_terminal():
    # This program is single-threaded at spawn. Keep the owner foreground in
    # its actual controlling terminal, without passing parent/browser input.
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    os.tcsetpgrp(0, os.getpgrp())


class OwnerPTY:
    def __init__(self, launcher, env, project, root):
        self.output = bytearray()
        self.eof = self.disconnect_sent = False
        self.sockets = None
        master, slave = pty.openpty()
        try:
            self.child = subprocess.Popen(
                [
                    launcher,
                    "web",
                    "--studio",
                    "--read-only",
                    "--session",
                    root,
                    "--project",
                    project,
                ],
                cwd=project,
                env=env,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                preexec_fn=_controlling_terminal,
            )
        except BaseException:
            os.close(master)
            raise
        finally:
            os.close(slave)
        self.master = master

    def pump(self, seconds=0.1):
        if self.eof or not select.select([self.master], [], [], seconds)[0]:
            return
        try:
            part = os.read(self.master, _OWNER_LIMIT + 1 - len(self.output))
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            part = b""  # Linux PTY master: the original slave side closed.
        self.output.extend(part)
        self.eof = not part
        require(len(self.output) <= _OWNER_LIMIT)

    def until(self, read, seconds):
        deadline = monotonic() + seconds
        while monotonic() < deadline:
            self.pump()
            if value := read():
                return value
            if self.eof:
                break
        raise TimeoutError()

    def approval(self, project, data, root):
        expected = (
            f"Studio read review for workspace {data['id']}\r\n"
            f"Project: {str(project)!a}\r\n"
            f"Subject: original manager document and its read-only Chat and Original OpenCode views for session {root}.\r\n"
            "Read capabilities: logs, sessions, status, storage, storage-measure\r\n"
            "Type APPROVE and press Enter to allow these reads: "
        ).encode("ascii")
        # Accept only the complete current review for the pre-bound root.
        return self.output.endswith(expected) and self.output.count(expected) == 1

    def finish(self):
        try:
            if not self.eof and _APPROVED + _END in self.output:
                try:
                    self.disconnect_sent = os.write(self.master, b"\n") == 1
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
            elif not self.eof:
                # One request to the exact direct child. Do not retry, signal a
                # group, issue Podman stop, or substitute a verified teardown.
                with suppress(ProcessLookupError):
                    os.kill(self.child.pid, signal.SIGINT)
            deadline = monotonic() + 180
            while not self.eof and monotonic() < deadline:
                self.pump()
            require(self.eof)
            return exact_exit(self.child, deadline=deadline)
        finally:
            if self.eof:
                os.close(self.master)


def native_seed(native, history_reader, project, data_home, scratch, *, root=None):
    """Create only synthetic history through stock native import on an empty store."""
    scratch.mkdir(mode=0o700)
    for subdir in ("config", "cache", "state", "run"):
        (scratch / subdir).mkdir(mode=0o700)
    env = history_reader.fence_environment(
        {
            "HOME": str(scratch),
            "PATH": "/usr/bin",
            "LANG": "C.UTF-8",
            "TMPDIR": str(scratch),
            "OPENCODE_TEST_HOME": str(scratch),
            "XDG_CONFIG_HOME": str(scratch / "config"),
            "XDG_DATA_HOME": str(data_home),
            "XDG_CACHE_HOME": str(scratch / "cache"),
            "XDG_STATE_HOME": str(scratch / "state"),
            "XDG_RUNTIME_DIR": str(scratch / "run"),
            **({"OPENCODE_DB": "oc-box-v2.db"} if root is not None else {}),
        },
        version="2.4.1",
    )
    result = {}
    with (
        contextmanager_chdir(project),
        patch.dict(os.environ, env, clear=True),
        native.server(
            str(_NATIVE),
            exact_history_source=True,
            exit_info=result,
            startup_deadline=monotonic() + 25,
        ) as request,
    ):
        deadline = monotonic() + 10
        info = request("GET", "/api/info", deadline=deadline)
        require(info["version"] == "2.4.1" and info["pid"] == request.child_pid)
        if root is not None:
            title, prompt, reply = seed_lines(root)
            project_id = hashlib.sha1(
                f"directory:{project}".encode(), usedforsecurity=False
            ).hexdigest()
            imported = {
                "info": {
                    "id": root,
                    "projectID": project_id,
                    "title": title,
                    "agent": "build",
                    "cost": 0,
                    "tokens": {
                        "input": 0,
                        "output": 0,
                        "reasoning": 0,
                        "cache": {"read": 0, "write": 0},
                    },
                    "time": {"created": 1, "updated": 3},
                    "location": {"directory": str(project)},
                },
                "messages": [
                    {
                        "id": "msg_studio_seed_user",
                        "type": "user",
                        "text": prompt,
                        "time": {"created": 1},
                    },
                    {
                        "id": "msg_studio_seed_reply",
                        "type": "assistant",
                        "agent": "build",
                        "model": {"providerID": "fixture", "id": "fixture"},
                        "time": {"created": 2, "completed": 3},
                        "content": [{"type": "text", "text": reply}],
                    },
                ],
                "location": {"directory": str(project)},
            }
            response = request(
                "POST", "/api/experimental/session/import", imported, deadline=deadline
            )
            require(response["data"]["id"] == root)
            export = request(
                "GET", f"/api/experimental/session/{root}/export", deadline=deadline
            )["data"]
            require(
                export["info"]["title"] == title
                and export["messages"] == imported["messages"]
                and export["info"]["projectID"] == project_id
                and export["info"]["location"]["directory"] == str(project)
            )
        else:
            require(
                not request("GET", "/api/session?limit=1", deadline=deadline)["data"]
            )
            export = None
    require(result == {"code": 0, "forced": False})
    return export, env


@contextmanager
def contextmanager_chdir(path):
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


def seed_lines(root):
    return (
        f"Synthetic Studio root {root[4:16]}",
        "Synthetic Studio seed question",
        "Synthetic Studio seed reply",
    )


def check_oci(path, manifest, config):
    """Bind the reviewed single local OCI manifest to its Podman image ID."""
    for digest in (manifest, config):
        require(re.fullmatch(r"[a-f0-9]{64}", digest))
    with tarfile.open(path, "r:") as archive:
        members = archive.getmembers()
        names = {member.name for member in members}
        require(len(names) == len(members) <= 64)

        def metadata(name, expected=None):
            member = archive.getmember(name)
            require(member.isfile() and 0 < member.size <= 64 * 1024)
            with archive.extractfile(member) as stream:
                data = stream.read(member.size + 1)
            require(len(data) == member.size)
            require(expected is None or hashlib.sha256(data).hexdigest() == expected)
            return json.loads(data)

        index = metadata("index.json")
        (entry,) = index["manifests"]
        require(index["schemaVersion"] == 2 and entry["digest"] == "sha256:" + manifest)
        document = metadata("blobs/sha256/" + manifest, manifest)
        require(
            document["schemaVersion"] == 2
            and document["config"]["digest"] == "sha256:" + config
        )
        image = metadata("blobs/sha256/" + config, config)
        require(image["architecture"] == "amd64" and image["os"] == "linux")


def setup_workspace(
    box,
    recovery,
    prepared,
    native,
    history_reader,
    podman,
    project,
    batch,
    base,
    native_sha,
):
    """Build the exact passive baseline, never through an ordinary workspace launch."""
    project.mkdir(mode=0o700)
    (project / "fixture.txt").write_text("Synthetic Studio workspace\n")
    path, data = box.create_workspace(box.validate_project(project), "tumbleweed")
    data.update(image=base, ready=True, opencode_version="2.4.1")
    box.atomic_json(path, data, durable=True)
    require(box.find_workspace(project) == (path, data))
    volume = data["home_volume"]
    podman("volume", "create", "--label", f"{box.LABEL}={data['id']}", volume)
    args = list(box.container_create_args(data, project))
    args[args.index("--pull=missing")] = "--pull=never"
    network = next(i for i, arg in enumerate(args) if arg.startswith("--network="))
    require(args[network + 1] == "--add-host")
    args[network : network + 3] = [
        "--network=none",
        "--restart=no",
        "--http-proxy=false",
        "--unsetenv-all",
        "--no-healthcheck",
        "--image-volume=ignore",
    ]
    container = podman(*args, seconds=90).decode("ascii").strip()
    require(re.fullmatch(r"[a-f0-9]{64}", container))

    def inspect():
        (value,) = json.loads(podman("container", "inspect", container))
        require(
            value["Id"] == container
            and value["Name"] == data["container"]
            and value["Image"].removeprefix("sha256:") == base
            and value["Config"]["Labels"][box.LABEL] == data["id"]
        )
        return value

    initial = inspect()
    mounts = recovery.passive_workspace_mounts(box, data, initial)
    require(
        len(initial["Mounts"]) == 2 and initial["HostConfig"]["NetworkMode"] == "none"
    )
    home = Path(mounts[2])
    require(
        home
        == Path.home() / ".local/share/containers/storage/volumes" / volume / "_data"
    )
    # First start/stop prepares the synthetic OS/home only. No ordinary
    # bootstrap, credentials, service, history sync or container replacement.
    podman("start", container, seconds=45)
    value = inspect()
    require(value["State"]["Running"] is True)
    target = "/opt/oc-box/runtime/bin/opencode"
    # The reviewed offline base may provide Python in /usr/local/bin. Only
    # provision the fixed guest path on this new writable layer.
    podman(
        "exec",
        container,
        "/bin/sh",
        "-ec",
        "test -x /usr/bin/python3 || "
        "{ test ! -e /usr/bin/python3 && test ! -L /usr/bin/python3 "
        "&& test -x /usr/local/bin/python3 && /bin/ln -s /usr/local/bin/python3 /usr/bin/python3; }; "
        "/usr/bin/python3 -I -S -B -c 'import fcntl, os, sqlite3; assert hasattr(os, \"pidfd_open\")'; "
        "test ! -e /etc/opencode && test ! -L /etc/opencode; "
        'test ! -e "$1" && test ! -L "$1"; /bin/mkdir -p /opt/oc-box/runtime/bin',
        "fixture",
        target,
    )
    podman("cp", _NATIVE, f"{container}:{target}", seconds=90)
    copied = podman("exec", container, "/usr/bin/sha256sum", target)
    require(copied == f"{native_sha}  {target}\n".encode("ascii"))
    reported_version = podman(
        "exec",
        container,
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin",
        "HOME=/tmp",
        target,
        "--version",
    )
    require(
        0 < len(reported_version) <= 64
        and box.opencode_compat.version(reported_version.decode("ascii")) == "2.4.1"
    )
    podman("stop", "--time", "5", container, seconds=45)
    stopped = inspect()
    require(recovery.verified_container_state(stopped, running=False))
    (volume_row,) = json.loads(podman("volume", "inspect", volume))
    require(
        volume_row["Name"] == volume
        and volume_row["Driver"] == "local"
        and volume_row["Mountpoint"] == str(home)
        and volume_row["MountCount"] == 0
        and volume_row["Labels"][box.LABEL] == data["id"]
        and not volume_row["Options"]
    )
    require(home == home.resolve(strict=True) and not any(home.iterdir()))
    for relative in (".config/opencode", ".local/share", ".local/state", ".cache"):
        (home / relative).mkdir(parents=True, mode=0o700)
    with (home / ".config/opencode/oc-box-profile.json").open("x") as stream:
        stream.write("{}\n")
    root = f"ses_{data['id'][:12]}_StudioReadOnly"
    seed, _ = native_seed(
        native,
        history_reader,
        project,
        home / ".local/share",
        batch / "source-seed",
        root=root,
    )
    _, host_env = native_seed(
        native,
        history_reader,
        path.parent / "controller",
        Path.home() / ".local/share",
        batch / "host-seed",
    )
    # The seed uses a scratch XDG state root. Stock prepared startup uses
    # this private home's state root and otherwise creates this directory.
    state = home / ".local/state/opencode"
    state.mkdir(mode=0o700)
    require(not any(state.iterdir()))
    # Positive prepared descriptor/profile/SQLite evidence, before owner start.
    with prepared.pin(str(project), str(home), deadline=monotonic() + 5):
        pass
    again = inspect()
    require(
        again["State"] == stopped["State"]
        and recovery.passive_workspace_mounts(box, data, again) == mounts
    )
    require(not (path.parent / "sessions-v2.json").exists())
    return SimpleNamespace(
        path=path,
        data=data,
        root=root,
        seed=seed,
        host_env=host_env,
        inspect=inspect,
        stopped=stopped,
        home=home,
        mounts=mounts,
    )


def observe_browser(helpers, owner, browser, args, workspace, terminal, checks):
    stock, obs = helpers.stock, helpers.observation

    def invite_line():
        matches = list(obs.INVITE.finditer(bytes(owner.output)))
        require(len(matches) <= 1)
        if (
            matches
            and b"Open this one-use Studio link privately, then return here for read approval.\r\n"
            in owner.output
        ):
            return matches[0]
        return None

    invite = owner.until(invite_line, 55)
    sockets = obs.listener_ports(owner.child.pid)
    expected_native = obs.native_route(invite, sockets, workspace.root)
    owner.sockets = sockets
    checks["original_owner_listener_pair"] = True
    manager_url = invite[1].decode("ascii")
    terminal.write("\nKeep the browser focused and wait for the panel instruction.\n")
    terminal.write("\nOpen this once in the stock browser's single tab now:\n")
    terminal.write(invite[0].decode("ascii").removesuffix("\r\n") + "\n")
    terminal.flush()
    del invite
    project = Path(workspace.data["project"])

    def current_review():
        return not owner.eof and owner.approval(project, workspace.data, workspace.root)

    # The exact PTY prompt provides readiness to bind after manual enrollment.
    # It does not substitute for the browser's awaiting-panel-check stage.
    owner.until(current_review, 30)
    with stock.bind_window(
        args.browser, browser, args.browser_elf, expected_url=manager_url
    ) as bound:
        owner.until(
            lambda: (
                not owner.eof
                and obs.observe_read_approval_gate(
                    stock, bound, stage="awaiting-panels"
                )
            ),
            30,
        )
        # A new PTY message or EOF during the AX read invalidates the review.
        owner.pump(0)
        require(current_review())
        review_end = len(owner.output)
        require(os.write(owner.master, b"APPROVE\n") == len(b"APPROVE\n"))
        confirmation = _APPROVED + _END
        owner.until(
            lambda: not owner.eof and owner.output.count(confirmation, review_end) == 1,
            15,
        )
        owner.output.clear()  # Discard the spent invitation and all raw review text.
        owner.output.extend(confirmation)
        checks["original_foreground_read_approval"] = True
        bound.recheck()
        terminal.write(
            "In the same tab, select Show approved panels. Keep the browser focused.\n"
        )
        terminal.flush()
        owner.until(
            lambda: (
                not owner.eof
                and obs.observe_read_approval_gate(stock, bound, stage="panels-shown")
            ),
            45,
        )
        terminal.write(
            f"In Local Chat draft, type exactly: {_CHAT_DRAFT}\n"
            "Keep Chat visible until the next instruction. Do not press Enter or Send.\n"
        )
        terminal.flush()
        title, prompt, reply = seed_lines(workspace.root)
        evidence = owner.until(
            lambda: bound.observe_rendered_turn(
                "chat",
                owner_tab_sha256=hashlib.sha256(
                    manager_url.encode("ascii")
                ).hexdigest(),
                root=workspace.root,
                seed_title=title,
                prompt_index=0,
                prompt=prompt,
                reply=reply,
            ),
            55,
        )
        require(type(evidence) is dict)
        checks["chat_seed_roles"] = True
        initial = owner.until(
            lambda: obs.stable_view(stock, bound, draft=_CHAT_DRAFT), 45
        )
        terminal.write(
            "Click Original OpenCode once and leave the Original view visible.\n"
        )
        terminal.flush()
        original = owner.until(
            lambda: obs.stable_view(stock, bound, original_url=expected_native), 50
        )
        require(obs.listener_ports(owner.child.pid) == sockets)
        checks["exact_original_open"] = True
        terminal.write(
            f"In the Original OpenCode composer, type only this draft: {_ORIGINAL_DRAFT}\n"
            "Do not press Enter or Send, open a new tab, or use another control. "
            "Keep Original OpenCode visible until the next instruction.\n"
        )
        terminal.flush()
        original_draft = owner.until(
            lambda: obs.stable_view(
                stock, bound, original_url=expected_native, draft=_ORIGINAL_DRAFT
            ),
            45,
        )
        require(
            len(original_draft) > len(original)
            and original_draft[: len(original)] == original
        )
        terminal.write("Click Chat, then leave it visible without editing its draft.\n")
        terminal.flush()
        require(
            owner.until(lambda: obs.stable_view(stock, bound, draft=_CHAT_DRAFT), 60)
            == initial
        )
        checks["local_chat_draft_retained"] = True
        terminal.write(
            "Click Original OpenCode once more to return to the same frame; do not submit any draft.\n"
        )
        terminal.flush()
        require(
            owner.until(
                lambda: obs.stable_view(stock, bound, original_url=expected_native), 35
            )
            == original
        )
        checks["original_return_same_root"] = True
        require(
            owner.until(
                lambda: obs.stable_view(
                    stock, bound, original_url=expected_native, draft=_ORIGINAL_DRAFT
                ),
                35,
            )
            == original_draft
            and obs.listener_ports(owner.child.pid) == sockets
        )
        # Historical route receipts and the unobserved combined role-and-draft
        # report field do not establish this distinct draft observation.
        checks["original_stock_draft_retained"] = True


def verify_final(helpers, fixture, obs, sockets, modules, exit_code, owner, checks):
    require(exit_code == 0 and owner.disconnect_sent and owner.output.count(_DONE) == 1)
    checks["retained_owner_verified_drain_history_native_eof_reap_stop_release"] = True
    require(sockets and not (sockets & obs.listener_ports()))
    checks["original_listeners_absent"] = True
    box, history, host_history, workspace_control, fence = modules
    path, data = fixture.path, fixture.data
    row = fixture.inspect()
    require(
        history.verified_container_state(row, running=False)
        and row["State"]["StartedAt"] != fixture.stopped["State"]["StartedAt"]
        and history.passive_workspace_mounts(box, data, row) == fixture.mounts
        and box.find_workspace(Path(data["project"])) == (path, data)
        and fence.lookup(path, data["id"]) is None
        and workspace_control.observe(path) is not None
    )
    checks["same_container_stopped"] = True
    lock = path.with_name("lock")
    old = private_file(lock)
    with lock.open("r") as stream:
        require(os.path.samestat(old, os.fstat(stream.fileno())))
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    checks["workspace_lock_released"] = True
    archive = box.archive_session(fixture.seed, data)
    ident = archive["info"]["id"]
    check_path = path.with_name("sessions-v2.json")
    saved_path = path.parent / "history" / (ident + ".json")
    for item in (check_path, saved_path):
        private_file(item)
    digest, payload = helpers.runner.read_pin(saved_path, maximum=_MIB, read=True)
    _, checkpoint = helpers.runner.read_pin(check_path, maximum=_MIB, read=True)
    saved, state = json.loads(payload), json.loads(checkpoint)
    require(
        state["sessions"] == [fixture.root]
        and state["last"] == fixture.root
        and state["host_sessions"] == {fixture.root: ident}
        and state["synced"] == {fixture.root: digest}
        and saved["messages"] == archive["messages"]
        and saved["info"]["title"] == archive["info"]["title"]
        and box.opencode_compat.directory(saved) == data["project"]
    )
    native = json.loads(
        helpers.runner.command(
            [_NATIVE, "--pure", "export", ident],
            fixture.host_env,
            path.parent / "controller",
            seconds=25,
            maximum=_MIB,
        )
    )
    host_history._verify_archive(
        saved, native, path.parent / "controller", equal=host_history._exact_json
    )
    checks["seed_history_and_archive_provenance_match"] = True


def main(argv=None):
    # The helper import never admits an ordinary checkout or host environment.
    import argparse

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("source", "work-dir", "wheel", "image-archive", "browser-elf"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in (
        "commit",
        "driver-commit",
        "wheel-sha256",
        "image-sha256",
        "image-manifest",
        "image-id",
        "podman-sha256",
        "browser-sha256",
    ):
        parser.add_argument("--expect-" + name, required=True)
    parser.add_argument("--browser", choices=("brave", "firefox"), required=True)
    parser.add_argument(
        "--confirm-disposable-desktop-and-read-approval",
        action="store_true",
        required=True,
    )
    args = parser.parse_args(argv)
    phase = "disposable-desktop"
    batch = None
    report = {
        "format": "oc-box-installed-studio-read-only-v1",
        "verdict": "INCOMPLETE",
        "external_acceptance_established": False,
        "browser": args.browser,
        "stock_independent_role_and_draft": None,
        "negative_mutation_proof": None,
        "checks": {},
    }
    checks = report["checks"]
    owner = None
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        require(os.isatty(0) and os.isatty(1) and os.tcgetpgrp(0) == os.getpgrp())
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.umask(0o077)
        checkout = Path(__file__).resolve(strict=True).parents[1]
        helpers = trusted_helpers(checkout, args.expect_driver_commit)
        runner, guard, history = helpers.runner, helpers.guard, helpers.history
        guard._host_guard()
        for flag, code in (("--container", 1), ("--vm", 0)):
            probe = subprocess.run(
                ["/usr/bin/systemd-detect-virt", flag, "--quiet"],
                env=runner._ENV,
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=10,
            )
            require(probe.returncode == code)
        user = pwd.getpwuid(os.getuid())
        home, runtime = Path(user.pw_dir), Path(f"/run/user/{user.pw_uid}")
        desktop = desktop_env(os.environ, home, runtime, user.pw_name)
        phase = "frozen-wheel-and-system-artifacts"
        for path in (
            args.source,
            args.wheel,
            args.image_archive,
            args.browser_elf,
            home,
        ):
            require(path == path.resolve(strict=True))
        require(
            not args.source.is_relative_to(checkout)
            and not checkout.is_relative_to(args.source)
            and not any(
                path.is_relative_to(root)
                for path in (args.wheel, args.image_archive)
                for root in (checkout, args.source, home)
            )
        )
        parent = guard._private_parent(history, args.work_dir, args.source, checkout)
        require(
            not parent.is_relative_to(home)
            and not any(root.is_relative_to(parent) for root in (checkout, args.source))
            and not any(c in str(parent) for c in " \t,:\\\n\r")
        )
        helpers.exercise.disk_mount(parent)
        helpers.exercise.disk_mount(home)
        git = runner.clean_git(args.source, args.expect_commit)
        identity = runner.source_snapshot(history, git, args.source, args.expect_commit)
        require(re.fullmatch(r"[a-f0-9]{64}", args.expect_image_id))
        require(
            args.wheel.name
            == f"oc_box-{identity['version'].split('+', 1)[0]}-py3-none-any.whl"
        )
        require(guard._system_podman() == _PODMAN)
        runner.system_elf(_PODMAN, args.expect_podman_sha256)
        runner.system_elf(_NATIVE, guard._native_digest(_NATIVE))
        runner.system_elf(args.browser_elf, args.expect_browser_sha256)
        report.update(
            candidate=args.expect_commit,
            driver=args.expect_driver_commit,
            wheel_sha256=args.expect_wheel_sha256,
            image_sha256=args.expect_image_sha256,
            image_manifest=args.expect_image_manifest,
            image_id=args.expect_image_id,
            native_sha256=guard._NATIVE_SHA,
            podman_sha256=args.expect_podman_sha256,
            browser_sha256=args.expect_browser_sha256,
            browser_version=runner.version_browser(
                args.browser_elf, args.browser, desktop, parent
            ),
        )
        batch = Path(tempfile.mkdtemp(prefix="studio-read-only-", dir=parent))
        installation = batch / "installation"
        python, launcher = (
            installation / "bin" / name for name in ("python", "oc-box")
        )
        wheel, image = batch / args.wheel.name, batch / "image.archive"
        for source, target, digest, limit in (
            (args.wheel, wheel, args.expect_wheel_sha256, 48 * _MIB),
            (args.image_archive, image, args.expect_image_sha256, 4096 * _MIB),
        ):
            runner.read_pin(source, maximum=limit, expected=digest, copy_to=target)
        check_oci(image, args.expect_image_manifest, args.expect_image_id)
        package, data = runner.wheel_members(wheel, identity, git)
        install_env = {
            **runner._ENV,
            "HOME": str(batch),
            "TMPDIR": str(batch),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PIP_CONFIG_FILE": "/dev/null",
        }
        runner.command(
            [sys.executable, "-I", "-B", "-m", "venv", installation],
            install_env,
            batch,
            seconds=100,
            quiet=True,
        )
        runner.pip_install(python, [wheel], install_env, batch)
        launcher_sha = runner.verify_install(
            python, launcher, package, data, identity["version"], install_env, batch
        )
        checks["pinned_noneditable_install"] = True
        phase = "fresh_default_rootless_store"
        require(not os.path.lexists(home / ".local/share/opencode"))
        require(not os.path.lexists(home / ".config/opencode"))
        require(not os.path.lexists(home / ".local/state/opencode"))
        require(
            not any(
                os.path.lexists(home / name)
                for name in (".config/BraveSoftware", ".config/mozilla", ".mozilla")
            )
        )
        owner_env = {
            key: value
            for key, value in desktop.items()
            if key not in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY")
        }
        owner_env.update(
            OC_BOX_STATE_HOME=str(batch / "registry"), PYTHONDONTWRITEBYTECODE="1"
        )
        with patch.dict(os.environ, owner_env, clear=True):
            # Isolated runner: import only the already verified wheel, without
            # .pth files, the source checkout or editable resolution.
            site = (
                installation
                / f"lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
            )
            sys.path.insert(0, str(site))
            from oc_box import (
                history_overlap_engine,
                history_overlap_engine_config,
                history_reader,
                history_recovery,
                oc_box as box,
                opencode_v2_io,
                web_studio_guest_durable_fence,
                web_studio_guest_host_history,
                web_studio_guest_passive_stop,
                web_studio_guest_prepared_profile,
                web_studio_installed,
                workspace_control,
            )

            require(box.PACKAGE == site / "oc_box")
            history_reader._check_system_config()
            history_reader._check_24_host_service(monotonic() + 2)
            engine_env = box.maintenance_host_env()
            boot = Path("/proc/sys/kernel/random/boot_id").read_bytes()
            require(
                re.fullmatch(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n", boot)
            )
            # Prove the same stock selection the installed owner will require.
            with history_overlap_engine_config.pin_config(
                engine_env, os.getuid()
            ) as config:
                info = json.loads(
                    runner.command(
                        [_PODMAN, "info", "--format=json"], engine_env, "/", seconds=35
                    )
                )
                config.recheck()
                config.require_local_store(info)
                guard._store_empty(info)
            report["podman_version"] = info["version"]["Version"]
            with (
                history_overlap_engine.pin_local_witness_engine(engine_env) as engine,
                web_studio_guest_passive_stop.qualified_catatonit(
                    deadline=monotonic() + 2
                ),
            ):

                def podman(*words, seconds=25):
                    guard._host_guard()
                    require(
                        Path("/proc/sys/kernel/random/boot_id").read_bytes() == boot
                    )
                    return runner.command(
                        [engine.command_path(), "--remote=false", *words],
                        engine_env,
                        "/",
                        seconds=seconds,
                        maximum=_MIB,
                    )

                def inventory(*commands):
                    return set(podman(*commands).decode("ascii").split())

                containers = (
                    "ps",
                    "--all",
                    "--external",
                    "--no-trunc",
                    "--format",
                    "{{.ID}}",
                )
                volumes = ("volume", "ls", "--format", "{{.Name}}")
                images = ("image", "ls", "--all", "--no-trunc", "--format", "{{.ID}}")
                require(
                    all(not inventory(*argv) for argv in (containers, volumes, images))
                )
                checks["empty_stock_rootless_store"] = True
                phase = "pinned_offline_image"
                podman("load", "--input", image, seconds=300)
                base = args.expect_image_id
                (loaded,) = json.loads(podman("image", "inspect", base))
                require(
                    {item.removeprefix("sha256:") for item in inventory(*images)}
                    == {base}
                    and loaded["Id"].removeprefix("sha256:") == base
                    and loaded["Architecture"] == "amd64"
                    and loaded["Os"] == "linux"
                    and not inventory(*containers)
                    and not inventory(*volumes)
                )
                checks["offline_image_bound"] = True
                phase = "stopped_existing_workspace"
                fixture = setup_workspace(
                    box,
                    history_recovery,
                    web_studio_guest_prepared_profile,
                    opencode_v2_io,
                    history_reader,
                    podman,
                    batch / "project",
                    batch,
                    base,
                    report["native_sha256"],
                )
                target = fixture.stopped["Id"]
                volume = fixture.data["home_volume"]
                require(
                    inventory(*containers) == {target}
                    and inventory(*volumes) == {volume}
                )
                checks["prepared_original_stopped"] = True
                phase = "stock_desktop_and_foreground"
                browser = subprocess.Popen(
                    [args.browser_elf, "about:blank"],
                    env=desktop,
                    cwd=home,
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    print(
                        "Leave one blank tab in the guest's stock browser. Arrange its window "
                        "and this unrecorded terminal so you can read instructions while the "
                        "browser stays focused. Return here and press Enter when ready.",
                        flush=True,
                    )
                    ready = select.select([sys.stdin], [], [], 90)[0]
                    require(ready and sys.stdin.readline(4) == "\n")
                    guard._host_guard()
                    require(fixture.inspect()["State"] == fixture.stopped["State"])
                    owner = OwnerPTY(
                        launcher, owner_env, Path(fixture.data["project"]), fixture.root
                    )
                    try:
                        observe_browser(
                            helpers, owner, browser, args, fixture, sys.stdout, checks
                        )
                    finally:
                        exit_code = owner.finish()
                        report["owner_exit"] = exit_code
                        checks["owner_exact_pty_eof_and_reap"] = True
                        diagnostics = [
                            step.name.lower()
                            for step in web_studio_installed.Step
                            if b"oc-box: " + step.value.encode("ascii") in owner.output
                        ]
                        if len(diagnostics) == 1:
                            report["owner_step"] = diagnostics[0]
                        if owner.sockets and owner.disconnect_sent:
                            verify_final(
                                helpers,
                                fixture,
                                helpers.observation,
                                owner.sockets,
                                (
                                    box,
                                    history_recovery,
                                    web_studio_guest_host_history,
                                    workspace_control,
                                    web_studio_guest_durable_fence,
                                ),
                                exit_code,
                                owner,
                                checks,
                            )
                finally:
                    print("Close the stock browser normally.", flush=True)
                    report["browser_exit"] = exact_exit(
                        browser, deadline=monotonic() + 35
                    )
                    checks["browser_direct_child_reaped"] = True
                    require(report["browser_exit"] == 0)
                require(
                    inventory(*containers) == {target}
                    and inventory(*volumes) == {volume}
                )
                checks["exact_store_resources_retained"] = True
        phase = "final_input_recheck"
        require(
            runner.source_snapshot(
                history,
                runner.clean_git(args.source, args.expect_commit),
                args.source,
                args.expect_commit,
            )
            == identity
            and runner.verify_install(
                python, launcher, package, data, identity["version"], install_env, batch
            )
            == launcher_sha
        )
        runner.clean_git(checkout, args.expect_driver_commit)
        runner.system_elf(args.browser_elf, args.expect_browser_sha256)
        runner.system_elf(_PODMAN, args.expect_podman_sha256)
        require(guard._native_digest(_NATIVE) == report["native_sha256"])
        phase = "independent-stock-role-draft-and-negative-mutation-unobserved"
    except KeyboardInterrupt:
        phase = "interrupted"
    except Exception:
        pass  # The report deliberately retains no terminal, native or browser bytes.
    report["boundary"] = phase
    if batch is not None:
        runner.new_json(batch / "read-only-result.json", report)
        print(f"Retained private fixture: {batch.name}", file=sys.stderr)
    print(f"Studio installed read-only INCOMPLETE: {phase}", file=sys.stderr)
    if owner is not None and not owner.eof:
        # Closing the PTY would hang up an unconfirmed foreground owner.
        # Leave it and the exact guest to the external disposal supervisor.
        print(
            "Original foreground retirement unconfirmed; fixture remains held.",
            file=sys.stderr,
        )
        while True:
            try:
                signal.pause()
            except KeyboardInterrupt:
                pass
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
