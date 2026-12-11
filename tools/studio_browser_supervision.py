"""Private root-side supervision of the ordered Studio browser primary pair."""

from contextlib import ExitStack, contextmanager
import ast
import fcntl
import hashlib
from pathlib import Path
import os
import re
import select
import socket
import stat
from time import monotonic, monotonic_ns, sleep


def _build_archive_plans(runner, operator, pins, entry):
    runner.require(
        type(entry) is dict
        and entry.keys() == {"earlier", "backup", "restore", "session_backup"}
    )
    specs = (
        ("earlier", operator.EarlierPlan),
        ("backup", operator.BackupPlan),
        ("restore", operator.RestorePlan),
        ("session_backup", operator.SessionBackupPlan),
    )
    built = {}
    for key, cls in specs:
        points = entry[key]
        runner.require(
            type(points) is dict
            and points.keys() == set(cls._POINTS)
            and all(type(point) is list for point in points.values())
        )
        built[key] = cls(*pins, tuple(tuple(points[step]) for step in cls._POINTS))
    return built


def review(runner, modules, value, object_path):
    """Build the schedule from independently pinned inputs, never actor frames."""
    operator = modules.operator_coordination
    fmt = value.get("format") if type(value) is dict else None
    is_v3 = fmt == "oc-box-studio-primary-plan-v3"
    expected_keys = (
        {
            "format",
            "conmon_sha256",
            "crun_sha256",
            "brave_repeat",
            "brave_archives",
            "firefox_archives",
            *runner._BROWSERS,
        }
        if is_v3
        else {
            "format",
            "conmon_sha256",
            "crun_sha256",
            "brave_repeat",
            *runner._BROWSERS,
        }
    )
    runner.require(
        type(value) is dict
        and value.keys() == expected_keys
        and fmt
        in (
            "oc-box-studio-primary-plan-v1",
            "oc-box-studio-primary-plan-v2",
            "oc-box-studio-primary-plan-v3",
        )
    )
    pins = value["conmon_sha256"], value["crun_sha256"]
    plans = {}
    for name in (*runner._BROWSERS, "brave_repeat"):
        points = value[name]
        runner.require(type(points) is dict)
        if is_v3 and name != "brave_repeat":
            dock_size = tuple(points.get("dock_size", [82, 25]))
            fit_size = tuple(points.get("fit_size", [90, 28]))
            point_keys = set(operator.ManagerPrimaryPlanV3._V3_POINTS)
            allowed_keys = point_keys | {"dock_size", "fit_size"}
            runner.require(
                point_keys <= points.keys() <= allowed_keys
                and all(type(points[step]) is list for step in point_keys)
            )
            plans[name] = operator.ManagerPrimaryPlanV3(
                *pins,
                tuple(
                    tuple(points[step])
                    for step in operator.ManagerPrimaryPlanV3._V3_POINTS
                ),
                dock_size=dock_size,
                fit_size=fit_size,
            )
            continue
        runner.require(all(type(point) is list for point in points.values()))
        allowed = (
            (operator.RepeatPlan,)
            if name == "brave_repeat"
            else operator._FIXED_PRIMARY_PLANS
        )
        matched = tuple(plan for plan in allowed if points.keys() == set(plan._POINTS))
        if matched:
            (plan,) = matched
            plans[name] = plan(
                *pins, tuple(tuple(points[step]) for step in plan._POINTS)
            )
        else:
            base = operator.ManagerPrimaryPlan._POINTS
            optional = tuple(
                role for role in operator._MANAGER_OPTIONAL if role in points
            )
            runner.require(
                fmt == "oc-box-studio-primary-plan-v2"
                and name != "brave_repeat"
                and points.keys() == set((*base, *optional))
            )
            plans[name] = operator.ManagerPrimaryPlanV2(
                *pins,
                tuple(tuple(points[step]) for step in (*base, *optional)),
                optional=optional,
            )
    if is_v3:
        for name in runner._BROWSERS:
            plans[name + "_archives"] = _build_archive_plans(
                runner, operator, pins, value[name + "_archives"]
            )
    runner.system_elf(Path("/usr/bin/conmon"), value["conmon_sha256"])
    runner.system_elf(Path("/usr/bin/crun"), value["crun_sha256"])
    _, object_bytes = runner.read_pin(
        runner._guest_root_path(object_path),
        maximum=128 * 1024,
        expected=modules._xorg_click_kernel._OBJECT_SHA256,
        read=True,
    )
    return plans, object_bytes


def _bounded(path, maximum):
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("studio-browser-process-unverified")
    return data


def _command(pid):
    data = _bounded(Path(f"/proc/{pid}/cmdline"), 32 * 1024)
    if not data or not data.endswith(b"\0"):
        return ()
    return tuple(os.fsdecode(word) for word in data[:-1].split(b"\0"))


def _primary_owner(
    runner, modules, files, actor, case, batch, bootstrap, workspace, deadline
):
    """Discover only the original installed foreground under the held exercise."""
    actor_pid, actor_fd = actor
    loader, operator = modules.xorg_click_loader, modules.operator_coordination
    python = batch / "installation/bin/python"
    prefix = (str(python), "-I", "-S", "-B", "-c")
    while monotonic() < deadline:
        loader._live_pidfd(actor_fd, actor_pid)
        matching = []
        for pid in _children(actor_pid):
            try:
                command = _command(pid)
            except FileNotFoundError:
                continue
            if command[:5] == prefix:
                matching.append((pid, command))
        runner.require(len(matching) <= 1)
        if matching:
            ((pid, command),) = matching
            runner.require(
                len(command) == 13
                and command[5] == bootstrap
                and re.fullmatch(r"[1-9][0-9]{0,9}", command[6])
                and 3 <= int(command[6]) < 2**31
                and command[7:12]
                == (
                    "web",
                    "--studio",
                    "--workspace",
                    workspace.workspace_id,
                    "--session",
                )
                and re.fullmatch(r"ses[A-Za-z0-9_-]{1,125}", command[12])
                and hashlib.sha256(command[12].encode("ascii")).hexdigest()
                == workspace.root_sha256
            )
            fd = os.pidfd_open(pid)
            files.callback(os.close, fd)
            proc = Path(f"/proc/{pid}")
            status = _bounded(proc / "status", 32 * 1024)
            tty = (proc / "fd/0").stat()
            runner.require(
                operator._status(status, b"Uid") == (case.uid,) * 4
                and operator._status(status, b"Gid") == (case.gid,) * 4
                and operator._status(status, b"PPid") == (actor_pid,)
                and operator._groups_cleared(status)
                and os.getsid(pid) == os.getpgid(pid) == pid
                and os.path.samefile(proc / "exe", python)
                and stat.S_ISCHR(tty.st_mode)
                and all(
                    os.path.samestat(tty, (proc / f"fd/{i}").stat()) for i in (1, 2)
                )
                and _command(pid) == command
            )
            loader._live_pidfd(fd, pid)
            loader._live_pidfd(actor_fd, actor_pid)
            return fd
        sleep(min(0.04, max(0, deadline - monotonic())))
    raise ValueError("studio-browser-primary-owner-unavailable")


def _require_reaped(runner, fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    # Linux adds POLLHUP after reaping. POLLIN alone means an exited zombie.
    runner.require(poll.poll(0) == [(fd, select.POLLIN | select.POLLHUP)])


@contextmanager
def _stopped_repeat(runner, registration, browser_fd, owner_fd, *, deadline, current):
    """Check exact reaps and keep the original registration locked through the loan."""
    _require_reaped(runner, browser_fd)
    _require_reaped(runner, owner_fd)
    with registration.stopped_lock():
        current()
        registration.verify_stopped(deadline=deadline)
        current()
        yield


class _RegisteredWorkspace:
    def __init__(self, runner, contract, files, batch, case, workspace, podman_sha256):
        self.runner, self.contract, self.case = runner, contract, case
        self.workspace, self.project = workspace, batch / "send-workspace/project"
        self.podman_sha256 = podman_sha256
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        registry = batch / "send-workspace/registry/workspaces" / workspace.workspace_id
        self.path = registry / "workspace.json"
        self.directory = os.open(registry, flags | os.O_DIRECTORY)
        files.callback(os.close, self.directory)
        self.registration = os.open(self.path.name, flags, dir_fd=self.directory)
        files.callback(os.close, self.registration)
        self.lock = os.open("lock", flags, dir_fd=self.directory)
        files.callback(os.close, self.lock)
        self.mount = runner._case_mount(batch)[1]
        self.project_pin = runner._case_mount(self.project)
        self.original = self._read()

    def _read(self):
        runner, uid, workspace = self.runner, self.case.uid, self.workspace
        info = os.fstat(self.registration)
        folder, lock = os.fstat(self.directory), os.fstat(self.lock)
        runner.require(
            self.path.parent.resolve(strict=True) == self.path.parent
            and os.path.samestat(folder, self.path.parent.lstat())
            and info.st_uid == lock.st_uid == folder.st_uid == uid
            and all(not row.st_mode & 0o7077 for row in (info, lock, folder))
            and all(
                stat.S_ISREG(row.st_mode) and row.st_nlink == 1 for row in (info, lock)
            )
            and runner.stamp(info) == runner.stamp(self.path.lstat())
            and os.path.samestat(
                lock, os.stat("lock", dir_fd=self.directory, follow_symlinks=False)
            )
            and (project := runner._case_mount(self.project))[1]
            == self.mount
            == runner._case_mount(self.path)[1]
            and os.path.samestat(project[0], self.project_pin[0])
            and self.project.resolve(strict=True) == self.project
            and stat.S_ISDIR(project[0].st_mode)
            and project[0].st_uid == uid
            and 0 < info.st_size <= 8192
        )
        raw = os.pread(self.registration, info.st_size + 1, 0)
        value = self.contract.load_json(raw)
        runner.require(
            len(raw) == info.st_size
            and runner.stamp(os.fstat(self.registration)) == runner.stamp(info)
            and type(value) is dict
            and value["id"] == workspace.workspace_id
            and value["container"] == "oc-box-" + workspace.workspace_id
            and value["home_volume"] == "oc-box-home-" + workspace.workspace_id
            and value["project"] == str(self.project)
            and value["ready"] is True
            and value["opencode_version"] == "2.4.1"
        )
        return raw, value

    @contextmanager
    def stopped_lock(self):
        """Observe the old lifecycle lock released and keep it held through sendmsg."""
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            self.runner.require(self._read() == self.original)
            yield
        finally:
            fcntl.flock(self.lock, fcntl.LOCK_UN)

    def verify_stopped(self, *, deadline):
        """Use the original account's local engine, never root's Podman store."""
        runner, case, workspace = self.runner, self.case, self.workspace
        batch = self.project.parents[1]
        podman = Path("/usr/bin/podman")
        pin = runner.system_elf(podman, self.podman_sha256)
        account = runner.pwd.getpwuid(case.uid)
        home = runner._STOCK_HOMES / f"studio-{case.name}"
        runtime = f"/run/user/{case.uid}"
        runner.require(
            case.name in ("brave", "firefox")
            and account.pw_dir == str(home)
            and account.pw_name == home.name
            and account.pw_gid == case.gid
        )
        # The stock browser uses its real home/store, including the local user
        # runtime directory; no extra selectors are taken from the exercise.
        env = {
            **runner._ENV,
            "PATH": "/usr/bin",
            "HOME": str(home),
            "USER": account.pw_name,
            "LOGNAME": account.pw_name,
            "XDG_RUNTIME_DIR": runtime,
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
            "OC_BOX_STATE_HOME": str(batch / "send-workspace/registry"),
        }
        seconds = min(5, deadline - monotonic())
        runner.require(seconds > 0)
        with runner.subprocess.Popen(
            [
                str(podman),
                "--remote=false",
                "container",
                "inspect",
                "--",
                workspace.container_id,
            ],
            env=env,
            cwd=batch,
            user=case.uid,
            group=case.gid,
            extra_groups=(),
            stdin=runner.subprocess.DEVNULL,
            stdout=runner.subprocess.PIPE,
            stderr=runner.subprocess.DEVNULL,
            close_fds=True,
        ) as child:
            out = child.stdout
            os.set_blocking(out.fileno(), False)
            poll = select.poll()
            poll.register(out, select.POLLIN)
            end = monotonic() + seconds
            data = bytearray()
            try:
                while True:
                    remaining = end - monotonic()
                    runner.require(
                        remaining > 0 and poll.poll(max(1, int(remaining * 1000)))
                    )
                    try:
                        chunk = os.read(out.fileno(), 4096)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        break
                    data.extend(chunk)
                    runner.require(len(data) <= 64 * 1024)
                remaining = end - monotonic()
                runner.require(remaining > 0 and child.wait(timeout=remaining) == 0)
            except BaseException:
                if child.poll() is None:
                    child.kill()  # The disposable, read-only inspect helper only.
                raise
        runner.require(runner.system_elf(podman, self.podman_sha256) == pin)
        rows = self.contract.load_json(bytes(data))
        runner.require(type(rows) is list and len(rows) == 1)
        (row,) = rows
        state = row["State"]
        runner.require(
            row["Id"] == workspace.container_id
            and row["Name"] == "oc-box-" + workspace.workspace_id
            and row["Image"].removeprefix("sha256:") == self.original[1]["image"]
            and row["Config"]["Labels"]["io.oc-box.workspace"] == workspace.workspace_id
            and state["Status"] == "exited"
            and state["Running"] is False
            and type(state["Pid"]) is int
            and state["Pid"] == 0
            and state["OOMKilled"] is False
            and state.get("Restarting", False) is False
            and state.get("Paused", False) is False
            and monotonic() < deadline
            and self._read() == self.original
        )


def _children(parent):
    data = _bounded(Path(f"/proc/{parent}/task/{parent}/children"), 512)
    words = data.split()
    if len(words) > 32 or not all(
        re.fullmatch(rb"[1-9][0-9]{0,9}", word) for word in words
    ):
        raise ValueError("studio-browser-process-unverified")
    return tuple(map(int, words))


def _direct(
    runner, modules, files, parent, prefix, image, case, deadline, *, tail=False
):
    """Find one exact child of this held process, not a system-wide PID scan."""
    parent_pid, parent_fd = parent
    loader = modules.xorg_click_loader
    while monotonic() < deadline:
        loader._live_pidfd(parent_fd, parent_pid)
        matched = []
        for pid in _children(parent_pid):
            try:
                command = _command(pid)
            except (FileNotFoundError, ProcessLookupError):
                continue  # A transient, unrelated exact-parent helper exited.
            same = command[: len(prefix)] == prefix if tail else command == prefix
            if same:
                matched.append((pid, command))
        runner.require(len(matched) <= 1)
        if matched:
            ((pid, command),) = matched
            fd = os.pidfd_open(pid)
            files.callback(os.close, fd)
            loader._live_pidfd(fd, pid)
            proc = Path(f"/proc/{pid}")
            info = proc.stat()
            status = _bounded(proc / "status", 32 * 1024)
            runner.require(
                (info.st_uid, info.st_gid) == (case.uid, case.gid)
                and status.splitlines().count(f"PPid:\t{parent_pid}".encode("ascii"))
                == 1
                and os.getsid(pid) == os.getpgid(pid) == pid
                and os.path.samefile(proc / "exe", image)
                and _command(pid) == command
            )
            loader._live_pidfd(parent_fd, parent_pid)
            loader._live_pidfd(fd, pid)
            return (pid, fd), command
        sleep(min(0.04, max(0, deadline - monotonic())))
    raise ValueError("studio-browser-process-unavailable")


def _check_child_tail(runner, command, prefix, words):
    result, *trail = command[len(prefix) :]
    base, operator, operator_pid = runner._operator_words(trail)
    base, actor, actor_pid = runner._xorg_actor_words(base)
    base, capture, capture_pid = runner._original_capture_words(base)
    runner.require(
        tuple(base) == words
        and all(pid == os.getpid() for pid in (capture_pid, actor_pid, operator_pid))
        and re.fullmatch(r"[1-9][0-9]{0,9}", result) is not None
        and 3 <= int(result) < 2**31
        and len({int(result), capture, actor, operator}) == 4
    )


def _seat(
    runner,
    modules,
    files,
    broker,
    actor,
    case,
    session,
    display,
    browser,
    digest,
    deadline,
):
    """Pin the operand-free browser child and the original display listener independently."""
    stock = modules.stock_window
    if case.name == "brave":
        runner.require(browser == modules.stock_browser._BRAVE_ELF)
        image = browser
    else:
        launch, binary = stock._DEBIAN_FIREFOX_LAUNCH
        runner.require((browser, digest) == launch)
        image = binary[0]
    (browser_pid, browser_fd), _ = _direct(
        runner,
        modules,
        files,
        actor,
        (str(browser),),
        image,
        case,
        deadline,
    )

    collect, loader = modules.x11_collect, modules.xorg_click_loader
    path = collect._X_SOCKETS / ("X" + display[1:])
    original = path.lstat()
    runner.require(
        path.resolve(strict=True) == path
        and stat.S_ISSOCK(original.st_mode)
        and original.st_uid == case.uid
    )
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
        endpoint.settimeout(collect._remaining(deadline))
        endpoint.connect(str(path))
        pid, uid, gid = collect._peer(endpoint)
        runner.require((uid, gid) == (case.uid, case.gid))
        (server_fd,) = broker.wire._FDS[0].unpack(
            endpoint.getsockopt(
                socket.SOL_SOCKET, runner._SO_PEERPIDFD, broker.wire._FDS[0].size
            )
        )
        files.callback(os.close, server_fd)
        runner.require(stock._file_stamp(original) == collect._stamp(path))
        loader._live_pidfd(server_fd, pid)
    collect._login_session(
        session, display, deadline, server_pid=pid, seat_uid=case.uid
    )
    loader._live_pidfd(server_fd, pid)
    return broker.StockSeat(
        session, display, browser_pid, browser_fd, digest, pid, server_fd
    )


@contextmanager
def primary(
    runner,
    modules,
    inputs,
    case,
    binding,
    boot,
    *,
    plan,
    repeat_plan=None,
    archive_plans=None,
    contract=None,
    batch=None,
    object_bytes,
    interpreter,
    interpreter_sha,
    runner_path,
    words,
    source,
    pins,
    session,
    display,
    browser,
    browser_sha,
    deadline,
):
    """Run the separate root operator and Xorg protocols beside the same child.

    They share the supervisor's ordered main thread, with the independent
    root Xorg remeasurement performed during each acknowledged action.
    """
    operator, broker = modules.operator_coordination, modules.xorg_click_broker
    broker_inputs = broker.BatchInputs(
        **{key: getattr(inputs, key) for key in broker.BatchInputs.__dataclass_fields__}
    )
    broker_case = broker.CaseBinding(
        **{
            key: getattr(binding, key)
            for key in broker.CaseBinding.__dataclass_fields__
        }
    )
    runner.require(
        type(plan) in operator._PRIMARY_PLANS
        and (
            (case.name == "brave" and type(repeat_plan) is operator.RepeatPlan)
            or (case.name == "firefox" and repeat_plan is None)
        )
    )

    _SLOT_NAMES = {
        "earlier": "earlier-workflow",
        "primary": "primary-pair",
        "repeat": "repeat-workflow",
        "backup": "backup-workflow",
        "restore": "restore-workflow",
        "session-backup": "session-backup-workflow",
    }

    def launch(files, role, reviewed):
        slot = _SLOT_NAMES[role]
        scope = operator.CaseScope(
            case.name,
            role,
            case.uid,
            case.gid,
            boot,
            case.admission_sha256,
            inputs.exercise_sha256,
            case.launcher_sha256,
            case.store_sha256,
            slot=slot,
        )
        channel = files.enter_context(operator.OperatorCase(scope, deadline=deadline))
        control, peer = broker.private_pair()
        files.enter_context(control)
        files.enter_context(peer)
        actions = tuple(broker.Action(tag, point) for tag, point in reviewed.actions())
        root = files.enter_context(
            broker.RootActionBroker(
                control,
                inputs=broker_inputs,
                case=broker_case,
                boot=boot,
                actions=actions,
                python=interpreter,
                python_sha256=interpreter_sha,
                fixture_dir=source / runner._FIXTURES,
                pins={
                    name + ".py": pins[name + ".py"]
                    for name in broker.supervisor._MEMBERS
                },
                object_bytes=object_bytes,
                deadline=int(deadline * 1e9),
                owner_role=role,
            )
        )
        return channel, root, peer, actions

    def action_window(files, actor, root, reviewed, actions, *, previous_seat=None):
        seat = None
        steps = iter(zip(reviewed._ACTIONS, actions, strict=True))

        def action_ready(step):
            nonlocal seat
            expected, action = next(steps)
            runner.require(step == expected and action.point == reviewed.point(step))
            expires = min(int(deadline * 1e9), monotonic_ns() + broker._MAX_STEP_NS)
            if seat is None:
                seat = _seat(
                    runner,
                    modules,
                    files,
                    broker,
                    actor,
                    case,
                    session,
                    display,
                    browser,
                    browser_sha,
                    expires / 1e9,
                )
                if previous_seat is not None:
                    runner.require(
                        seat.browser_pid != previous_seat.browser_pid
                        and seat.xorg_pid == previous_seat.xorg_pid
                        and os.path.samestat(
                            os.fstat(seat.xorg_pidfd),
                            os.fstat(previous_seat.xorg_pidfd),
                        )
                    )
            root.serve_next(seat, deadline=expires)

        def finish():
            runner.require(next(steps, None) is None and seat is not None)
            root.finish(
                deadline=min(int(deadline * 1e9), monotonic_ns() + broker._MAX_STEP_NS)
            )
            return seat

        return action_ready, finish

    with ExitStack() as files:
        if archive_plans is not None:
            chain = [
                ("primary", plan),
                *([("repeat", repeat_plan)] if repeat_plan is not None else []),
                ("backup", archive_plans["backup"]),
                ("restore", archive_plans["restore"]),
                ("session-backup", archive_plans["session_backup"]),
            ]
        else:
            chain = [("primary", plan)]
        initial_role, initial_plan = chain[0]
        review, root, peer, actions = launch(files, initial_role, initial_plan)
        terminal = files.enter_context(
            modules.operator_terminal.open_operator_terminal()
        )
        common = (str(interpreter), "-I", "-S", "-B")
        runner_prefix = (
            *common,
            str(runner_path),
            *case.runner_argv,
            runner._LOCAL_CASE_RUNNER,
        )
        exercise_prefix = (*common, *case.exercise_argv, runner._LOCAL_CASE_EXERCISE)
        used = False

        def serve(worker):
            nonlocal used
            runner.require(not used and worker.returncode is None)
            used = True
            worker_fd = os.pidfd_open(worker.pid)
            files.callback(os.close, worker_fd)
            runner.require(_command(worker.pid) == tuple(map(os.fsdecode, worker.args)))
            cutoff = min(deadline, monotonic() + 120)
            parent, parent_argv = _direct(
                runner,
                modules,
                files,
                (worker.pid, worker_fd),
                runner_prefix,
                interpreter,
                case,
                cutoff,
                tail=True,
            )
            _check_child_tail(runner, parent_argv, runner_prefix, words)
            actor, argv = _direct(
                runner,
                modules,
                files,
                parent,
                exercise_prefix,
                interpreter,
                case,
                cutoff,
                tail=True,
            )
            _check_child_tail(runner, argv, exercise_prefix, words)
            script = Path(case.exercise_argv[0])
            process = broker.ExerciseProcess(*actor, *parent, argv, script)
            root.attach(process)
            operator_peer = operator.ExercisePeer(*actor, parent[0], argv)
            action, finish = action_window(files, actor, root, initial_plan, actions)
            if archive_plans is None and repeat_plan is None:
                runner.require(
                    review.serve(
                        operator_peer, terminal, primary_plan=plan, action_ready=action
                    )
                )
                finish()
                return

            _, code = runner.read_pin(
                script, maximum=runner._MIB, expected=inputs.exercise_sha256, read=True
            )
            (bootstrap,) = (
                item.value.value
                for item in ast.parse(code).body
                if type(item) is ast.Assign
                and any(
                    type(name) is ast.Name and name.id == "_FOREGROUND_BOOTSTRAP"
                    for name in item.targets
                )
                and type(item.value) is ast.Constant
                and type(item.value.value) is str
            )
            if archive_plans is not None:
                registered = None
                prev_seat = None
                cur_channel, cur_action, cur_finish = review, action, finish
                with ExitStack() as chain_files:
                    for idx, (stage_role, stage_plan) in enumerate(chain):
                        has_next = idx + 1 < len(chain)
                        owner_fd = None
                        next_state = {}

                        def remember(workspace, _role=stage_role):
                            nonlocal registered, owner_fd
                            if registered is None:
                                registered = _RegisteredWorkspace(
                                    runner,
                                    contract,
                                    files,
                                    batch,
                                    case,
                                    workspace,
                                    inputs.podman_executable_sha256,
                                )
                            else:
                                runner.require(registered.workspace == workspace)
                            owner_fd = _primary_owner(
                                runner,
                                modules,
                                chain_files,
                                actor,
                                case,
                                batch,
                                bootstrap,
                                workspace,
                                min(deadline, monotonic() + 10),
                            )

                        @contextmanager
                        def loan(
                            workspace,
                            _idx=idx,
                            _finish=cur_finish,
                        ):
                            nonlocal prev_seat
                            runner.require(
                                registered is not None
                                and registered.workspace == workspace
                                and owner_fd is not None
                            )
                            seat = _finish()
                            prev_seat = seat

                            def current_store():
                                runner.require(
                                    runner._stock_case_identity(
                                        modules.case_worker_coordination, case, boot
                                    )[1]
                                    == case.store_sha256
                                )

                            with _stopped_repeat(
                                runner,
                                registered,
                                seat.browser_pidfd,
                                owner_fd,
                                deadline=deadline,
                                current=current_store,
                            ):
                                next_role, next_plan = chain[_idx + 1]
                                (
                                    next_channel,
                                    next_root,
                                    next_peer,
                                    next_actions,
                                ) = launch(chain_files, next_role, next_plan)
                                next_root.attach(process)
                                next_action, next_finish = action_window(
                                    chain_files,
                                    actor,
                                    next_root,
                                    next_plan,
                                    next_actions,
                                    previous_seat=seat,
                                )
                                next_state["next"] = (
                                    next_channel,
                                    next_action,
                                    next_finish,
                                )
                                with (
                                    next_peer,
                                    next_channel.loan() as next_operator_fd,
                                ):
                                    yield next_peer.fileno(), next_operator_fd

                        serve_kwargs = {"action_ready": cur_action}
                        if stage_role == "primary":
                            serve_kwargs["primary_plan"] = stage_plan

                            @contextmanager
                            def run_earlier(workspace):
                                nonlocal registered
                                (
                                    e_channel,
                                    e_root,
                                    e_peer,
                                    e_actions,
                                ) = launch(
                                    chain_files,
                                    "earlier",
                                    archive_plans["earlier"],
                                )
                                e_root.attach(process)
                                e_action, e_finish = action_window(
                                    chain_files,
                                    actor,
                                    e_root,
                                    archive_plans["earlier"],
                                    e_actions,
                                )
                                with e_peer, e_channel.loan() as e_op_fd:
                                    yield e_peer.fileno(), e_op_fd
                                runner.require(
                                    e_channel.serve(
                                        operator_peer,
                                        terminal,
                                        workflow_plan=archive_plans["earlier"],
                                        action_ready=e_action,
                                    )
                                )
                                e_seat = e_finish()
                                _require_reaped(runner, e_seat.browser_pidfd)
                                registered = _RegisteredWorkspace(
                                    runner,
                                    contract,
                                    files,
                                    batch,
                                    case,
                                    workspace,
                                    inputs.podman_executable_sha256,
                                )
                                with registered.stopped_lock():
                                    registered.verify_stopped(deadline=deadline)

                            serve_kwargs["earlier_handoff"] = run_earlier
                        elif stage_role == "repeat":
                            serve_kwargs["repeat_plan"] = stage_plan
                        else:
                            serve_kwargs["workflow_plan"] = stage_plan
                        if has_next:
                            serve_kwargs["repeat_handoff"] = (remember, loan)
                        runner.require(
                            cur_channel.serve(operator_peer, terminal, **serve_kwargs)
                        )
                        if has_next:
                            runner.require("next" in next_state)
                            cur_channel, cur_action, cur_finish = next_state["next"]
                        else:
                            cur_finish()
                return

            registered = owner_fd = seat = repeat_channel = repeat_finish = None
            ready = None
            with ExitStack() as repeat_files:

                def remember(workspace):
                    nonlocal registered, owner_fd
                    runner.require(registered is None)
                    registered = _RegisteredWorkspace(
                        runner,
                        contract,
                        files,
                        batch,
                        case,
                        workspace,
                        inputs.podman_executable_sha256,
                    )
                    owner_fd = _primary_owner(
                        runner,
                        modules,
                        files,
                        actor,
                        case,
                        batch,
                        bootstrap,
                        workspace,
                        min(deadline, monotonic() + 5),
                    )

                @contextmanager
                def loan(workspace):
                    nonlocal seat, repeat_channel, ready, repeat_finish
                    runner.require(
                        repeat_channel is None and registered.workspace is workspace
                    )
                    seat = finish()

                    def current_store():
                        runner.require(
                            runner._stock_case_identity(
                                modules.case_worker_coordination, case, boot
                            )[1]
                            == case.store_sha256
                        )

                    with _stopped_repeat(
                        runner,
                        registered,
                        seat.browser_pidfd,
                        owner_fd,
                        deadline=deadline,
                        current=current_store,
                    ):
                        repeat_channel, repeat_root, repeat_peer, repeat_actions = (
                            launch(
                                repeat_files,
                                "repeat",
                                repeat_plan,
                            )
                        )
                        repeat_root.attach(process)
                        ready, repeat_finish = action_window(
                            repeat_files,
                            actor,
                            repeat_root,
                            repeat_plan,
                            repeat_actions,
                            previous_seat=seat,
                        )
                        with repeat_peer, repeat_channel.loan() as operator_fd:
                            yield repeat_peer.fileno(), operator_fd

                runner.require(
                    review.serve(
                        operator_peer,
                        terminal,
                        primary_plan=plan,
                        action_ready=action,
                        repeat_handoff=(remember, loan),
                    )
                )
                runner.require(repeat_channel is not None)
                runner.require(
                    repeat_channel.serve(
                        operator_peer,
                        terminal,
                        repeat_plan=repeat_plan,
                        action_ready=ready,
                    )
                )
                repeat_finish()

        with review.loan() as operator_fd:
            operator_wire = files.enter_context(
                socket.socket(fileno=os.dup(operator_fd))
            )
        yield peer, operator_wire, serve
