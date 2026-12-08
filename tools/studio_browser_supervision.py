"""Private root-side supervision of the ordered Studio browser primary pair."""

from contextlib import ExitStack, contextmanager
from pathlib import Path
import os
import re
import socket
import stat
from time import monotonic, monotonic_ns, sleep


def review(runner, modules, value, object_path):
    """Build the schedule from independently pinned inputs, never actor frames."""
    operator = modules.operator_coordination
    runner.require(
        type(value) is dict
        and value.keys()
        == {"format", "conmon_sha256", "crun_sha256", *runner._BROWSERS}
        and value["format"] == "oc-box-studio-primary-plan-v1"
    )
    plans = {}
    for name in runner._BROWSERS:
        points = value[name]
        runner.require(
            type(points) is dict
            and points.keys() == set(operator.PrimaryPlan._POINTS)
            and all(type(point) is list for point in points.values())
        )
        plans[name] = operator.PrimaryPlan(
            value["conmon_sha256"],
            value["crun_sha256"],
            tuple(tuple(points[step]) for step in operator.PrimaryPlan._POINTS),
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
            except FileNotFoundError:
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
    scope = operator.CaseScope(
        case.name,
        "primary",
        case.uid,
        case.gid,
        boot,
        case.admission_sha256,
        inputs.exercise_sha256,
        case.launcher_sha256,
        case.store_sha256,
        slot="primary-pair",
    )
    with ExitStack() as files:
        review = files.enter_context(operator.OperatorCase(scope, deadline=deadline))
        control, peer = broker.private_pair()
        files.enter_context(control)
        files.enter_context(peer)
        actions = tuple(broker.Action(role, point) for role, point in plan.actions())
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
            )
        )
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
            root.attach(broker.ExerciseProcess(*actor, *parent, argv, script))
            operator_peer = operator.ExercisePeer(*actor, parent[0], argv)
            seat = None
            steps = iter(zip(operator._PRIMARY_ACTIONS, actions, strict=True))

            def action_ready(step):
                nonlocal seat
                expected, action = next(steps)
                runner.require(step == expected and action.point == plan.point(step))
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
                root.serve_next(seat, deadline=expires)

            runner.require(
                review.serve(
                    operator_peer,
                    terminal,
                    primary_plan=plan,
                    action_ready=action_ready,
                )
            )
            runner.require(next(steps, None) is None)
            root.finish(
                deadline=min(int(deadline * 1e9), monotonic_ns() + broker._MAX_STEP_NS)
            )

        with review.loan() as operator_fd:
            operator_wire = files.enter_context(
                socket.socket(fileno=os.dup(operator_fd))
            )
        yield peer, operator_wire, serve
