"""Start the detached Factory coordinator, only on an explicit user action.

``factory serve --detached`` runs in its own session with no terminal, so runs
survive closing the window that started them. The coordinator's private lock
keeps it single.
"""

import contextlib
import fcntl
import functools
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

if __package__:
    from . import factory_client, factory_orch_host, host_environment
    from . import factory_orch_protocol as protocol
    from .factory_client import FactoryError
else:
    import factory_client
    import factory_orch_host
    import factory_orch_protocol as protocol
    import host_environment
    from factory_client import FactoryError


_START_SECONDS = 30
_UNREAD = (
    FactoryError,
    OSError,
    ValueError,
    TypeError,
    KeyError,
    IndexError,
    AttributeError,
    RecursionError,
)


def command(workspace_id):
    """The detached coordinator's argv; it carries no secret."""
    launcher = Path(__file__).resolve().with_name("oc_box.py")
    return [
        sys.executable,
        *host_environment.ISOLATED,
        str(launcher),
        "factory",
        "serve",
        "--detached",
        "--workspace",
        workspace_id,
    ]


def running(workspace_id, *, state_root=None):
    """Whether the workspace's coordinator answers, whichever window started it.

    ``snapshot`` also requires the window that started it to still be open, so
    only an orchestrator action can tell.
    """
    try:
        factory_client.orch(workspace_id, "orch_snapshot", state_root=state_root)
    except FactoryError as error:
        if error.code not in ("unavailable", "unverified"):
            raise
        return False  # none, or still starting
    return True


def saved_runs(path):
    """The saved runs as snapshot rows, newest first, without a coordinator.

    ``path`` is the workspace registration. This only reads private state:
    nothing is started or changed. Titles are not saved, so a row has its ID.
    """
    if __package__:
        from . import factory_orch
    else:
        import factory_orch
    try:
        directory = os.open(
            path.parent / "factory", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
    except FileNotFoundError:
        return []
    except OSError:
        raise FactoryError("storage") from None
    try:
        return factory_orch.saved_rows(directory)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        raise FactoryError("storage") from None
    finally:
        os.close(directory)


def _git_folder(project):
    """The checkout's own Git folder, or None, found without running Git."""
    dot = os.path.join(project, ".git")
    try:
        info = os.stat(dot)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if stat.S_ISDIR(info.st_mode):
        return os.path.realpath(dot)
    # A linked worktree or a submodule names its folder in a file.
    with os.fdopen(os.open(dot, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
        line = stream.read(8192) if stat.S_ISREG(info.st_mode) else b""
    if not line.startswith(b"gitdir: "):
        raise ValueError
    named = os.fsdecode(line[8:].rstrip(b"\r\n"))
    return os.path.realpath(os.path.join(project, named))


def _workspaces_inside(path, project):
    """``(path, data)`` of the other workspaces whose project is in ``project``."""
    top = os.path.realpath(project)
    found = []
    for folder in sorted(path.parent.parent.iterdir()):
        if folder == path.parent or not folder.is_dir():
            continue
        other = folder / "workspace.json"
        try:
            data = json.loads(other.read_bytes())
        except FileNotFoundError:
            continue
        if os.path.commonpath([top, os.path.realpath(data["project"])]) == top:
            found.append((other, data))
    return found


def _unfinished_inside(project):
    """``(staging, unread)`` for every Git folder in or named from ``project``:
    the staging folder of an unfinished apply, else the folder that cannot be
    looked into, else two times None. Links are not followed into folders."""
    if __package__:
        from . import factory_engine_stages
    else:
        import factory_engine_stages
    unread = []

    def failed(error):
        if not isinstance(error, FileNotFoundError):
            unread.append(error.filename)

    for folder, folders, files in os.walk(project, onerror=failed):
        try:
            # By its name too: bare, submodule and worktree folders have no .git.
            found = [folder] if factory_engine_stages._STAGE in folders else []
            if ".git" in folders or ".git" in files:
                found.append(_git_folder(folder))
            for git_dir in filter(None, found):
                if staging := factory_engine_stages.unfinished(git_dir):
                    return staging, None
        except _UNREAD:
            unread.append(folder)
    return None, unread[0] if unread else None


def _inside_refusal(path, data, *, discard):
    """Why ``purge --all`` may not delete what the project folder holds."""
    ident, project = data["id"], data["project"]
    kept = "--discard-factory-results does not override this."
    plain = (
        "purge without --all, which keeps the project files: "
        f"'oc-box purge --workspace {ident}'"
    )
    try:
        for other, row in _workspaces_inside(path, project):
            if reason := purge_refusal(other, row, discard=discard):
                return (
                    f"{reason}\nThat workspace's project is inside {project}, which "
                    "--all deletes."
                )
        staging, unread = _unfinished_inside(project)
    except _UNREAD:
        staging, unread = None, path.parent.parent
    if staging:
        return (
            f"Nothing was deleted: an apply in a repository inside {project} did not "
            f"finish, and --all would delete it. {kept} Your original files are in "
            f"{staging}/old, as {staging}/journal lists them: put your files right "
            f"yourself and move {staging} out of the Git folder, then purge again. "
            f"Or {plain}."
        )
    if unread:
        return (
            f"Nothing was deleted: purge cannot tell what --all would delete, because "
            f"it cannot read {unread}. {kept} Make it readable, or {plain}."
        )
    return None


def _holders(lock):
    """The IDs of this user's processes that hold ``lock``."""
    found = []
    try:
        wanted = os.stat(lock)
        processes = os.listdir("/proc")
    except OSError:
        return found
    for process in filter(str.isdigit, processes):
        opened = f"/proc/{process}/fd"
        with contextlib.suppress(OSError):
            for descriptor in os.listdir(opened):
                with contextlib.suppress(OSError):
                    # Not by /proc/locks: on btrfs its device numbers differ.
                    if os.path.samestat(os.stat(f"{opened}/{descriptor}"), wanted):
                        info = Path(f"/proc/{process}/fdinfo/{descriptor}")
                        if b"FLOCK" in info.read_bytes():
                            found.append(process)
                            break
    return found


def _serves(process):
    """Whether ``process`` was started as a Factory coordinator."""
    try:
        argv = Path(f"/proc/{process}/cmdline").read_bytes().split(b"\0")
    except OSError:
        return False
    return (b"factory", b"serve") in zip(argv, argv[1:])


def _stuck_advice(lock):
    """How to end a coordinator that holds ``lock``, or None where none is seen
    to. Only for where the lock alone keeps purge back: beside another reason the
    coordinator may well be at work, on an apply for instance."""
    if not (found := [process for process in _holders(lock) if _serves(process)]):
        return None
    processes = " ".join(found)
    return (
        f"If it does not answer, it is stuck: process {processes} holds {lock}. "
        f"End it with 'kill {processes}', or 'kill -9 {processes}' if it stays, "
        "then purge again. That deletes nothing: purge looks again, and still "
        "refuses while an apply is unfinished or results are not applied."
    )


@contextlib.contextmanager
def _coordinator_held_off(path, ident):
    """Take the lock a coordinator holds while it serves, until the caller is
    done. It is made where none has served yet, so that a first one cannot start
    either. Yields None once it is taken, else why not."""
    folder = path.parent / "factory"
    lock = folder / "lock"
    directory = descriptor = reason = None
    try:
        try:
            with contextlib.suppress(FileExistsError):
                os.mkdir(folder, 0o700)
            directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            descriptor = os.open(
                "lock",
                os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                0o600,
                dir_fd=directory,
            )
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except FileNotFoundError:  # no registration left, so nothing to serve
            pass
        except BlockingIOError:
            found = _holders(lock)
            if found and not any(map(_serves, found)):
                # Another purge, say, halfway through deleting: never to be ended.
                reason = (
                    f"Nothing was deleted: Factory's lock of workspace {ident} is "
                    "held by its coordinator or by another command, such as a purge. "
                    "Wait for it to finish; a coordinator ends soon after the "
                    f"workspace closes, or with 'oc-box stop --workspace {ident}'. "
                    "Then purge again."
                )
            else:
                reason = (
                    "Nothing was deleted: Factory's coordinator of workspace "
                    f"{ident} is still running, so its results could change. It ends "
                    "by itself soon after the workspace closes. If it does not, run "
                    f"'oc-box stop --workspace {ident}', wait a minute, then purge "
                    "again."
                )
                advice = _stuck_advice(lock) or (
                    "If it still runs then, restart this computer, which releases "
                    f"{lock}."
                )
                reason = f"{reason}\n{advice}"
        except OSError as error:
            reason = (
                f"Nothing was deleted: purge cannot take Factory's lock {lock} "
                f"({error.strerror}), which keeps a coordinator from starting. Put "
                "that right, then purge again."
            )
        yield reason
    finally:
        for opened in (descriptor, directory):
            if opened is not None:
                os.close(opened)


@contextlib.contextmanager
def held_for_purge(path, data, *, discard, everything=False):
    """Yield why ``purge`` may not remove the workspace yet, or None.

    With None, no coordinator of what is deleted serves, or can start to, until
    the caller is done, so nothing changes what was looked at.
    """
    look = functools.partial(
        purge_refusal, path, data, discard=discard, everything=everything
    )
    with contextlib.ExitStack() as held:
        reason = look()
        if reason is None:
            inside = _workspaces_inside(path, data["project"]) if everything else []
            for registration, row in [(path, data), *inside]:
                reason = held.enter_context(
                    _coordinator_held_off(registration, row["id"])
                )
                if reason:
                    break
            else:
                reason = look()  # it may have written just before it ended
        else:
            # A stuck coordinator also stops what the refusal asks the user to run.
            registrations = [(path, data)]
            if everything:
                with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                    registrations += _workspaces_inside(path, data["project"])
            for registration, row in registrations:
                lock = registration.parent / "factory" / "lock"
                if any(map(_serves, _holders(lock))):
                    reason = (
                        f"{reason}\nIf Factory of workspace {row['id']} does not "
                        "answer, run 'oc-box stop --workspace "
                        f"{row['id']}' and wait a minute. If it still holds {lock}, "
                        "restarting this computer ends it; purge then looks again."
                    )
        yield reason


def purge_refusal(path, data, *, discard, everything=False):
    """Why ``purge`` may not remove the workspace yet, or None.

    ``path`` is the workspace registration. Only files are read: nothing is
    started, unlocked or changed. ``discard`` gives up results that wait to be
    applied. It covers neither an unfinished apply nor what cannot be read.
    ``everything`` is ``--all``, which deletes the project folder too.
    """
    reason = _own_refusal(path, data, discard=discard)
    if reason is None and everything:
        reason = _inside_refusal(path, data, discard=discard)
    return reason


def _own_refusal(path, data, *, discard):
    """``purge_refusal`` for the workspace and its checkout."""
    if __package__:
        from . import factory_engine_stages, factory_orch
    else:
        import factory_engine_stages
        import factory_orch
    ident, project, folder = data["id"], data["project"], path.parent / "factory"
    open_it = f"open the workspace with 'oc-box start --workspace {ident}'"
    if not os.path.isdir(project):
        open_it = f"put the project folder back, {open_it}"
    kept = "--discard-factory-results does not override this."
    try:
        with state_folder(path) as directory:
            runs = ([], []) if directory is None else factory_orch.held_runs(directory)
    except _UNREAD:
        runs = None
    try:
        git_dir = _git_folder(project)
        journal = git_dir and factory_engine_stages.unfinished(git_dir)
        looked = True
    except _UNREAD:
        journal, looked = None, False

    if runs and runs[0]:
        return (
            f"Nothing was deleted: an apply to {project} has not finished (Factory "
            f"run {', '.join(runs[0])}). {kept} First {open_it}, then run "
            f"'oc-box factory recover {runs[0][0]} --workspace {ident}'. If recovery "
            "cannot run, your original files are in oc-box-apply inside the "
            "project's Git folder: put your files right yourself, move that folder "
            f"out of the Git folder and move {folder} aside (which forgets this "
            "workspace's Factory runs), then purge again."
        )
    if runs is None:
        return (
            f"Nothing was deleted: Factory's saved runs in {folder} cannot be read, "
            "so purge cannot tell whether results wait or an apply is unfinished. "
            f"{kept} A newer oc-box may have written them, so update first. If they "
            "are damaged, check the project with 'git status', move that folder "
            "aside, then purge again."
        )
    if journal:
        return (
            f"Nothing was deleted: an apply to {project} did not finish, and no "
            f"saved Factory run of this workspace names it. {kept} Factory offers "
            f"recovery once a run meets it: {open_it}, take a run as far as apply, "
            f"then run 'oc-box factory recover RUN_ID --workspace {ident}'. If that "
            f"cannot run, your original files are in {journal}/old, as "
            f"{journal}/journal lists them: put your files right yourself, move "
            f"{journal} out of the Git folder, then purge again."
        )
    if not looked:
        return (
            f"Nothing was deleted: purge cannot tell whether an apply to {project} "
            f"finished, because it cannot read the project's Git folder. {kept} "
            "Make .git there readable, then purge again."
        )
    if runs[1] and not discard:
        listed = "".join(
            f"\n  {run}  {'checks failed, kept' if failed else 'waiting to be applied'}"
            for run, failed in runs[1]
        )
        return (
            "Nothing was deleted: these Factory results are not applied, and purge "
            f"would delete them:{listed}\nTo keep them, {open_it} and run "
            f"'oc-box factory show RUN_ID --workspace {ident}', which says how to "
            "apply or discard each. To purge anyway and lose them, add "
            f"--discard-factory-results to 'oc-box purge --workspace {ident}'."
        )
    return None


def tool_servers(path, *, allow=(), remove=()):
    """The MCP servers whose keys the workspace's agents get, after any change.

    ``path`` is the workspace registration. Only private host state is touched:
    nothing is started, and a run reads the list when it starts.
    """
    limit = protocol.TOOL_SERVERS, "servers-limit"
    return _private_list(path, "tool_servers", limit, allow, remove)


def services(path, *, allow=(), remove=()):
    """The local services a run's supervisor may open, after any change. Only
    private host state is touched, as for ``tool_servers``."""
    limit = protocol.SERVICES, "services-limit"
    return _private_list(path, "services", limit, allow, remove)


def required_checks(path, *, add=None, remove=None):
    """The checks required of the workspace's runs, after any change. Only
    private host state is touched, as for ``tool_servers``. ``add`` replaces the
    check of its name. Returns them, and whether ``remove`` named one."""
    if __package__:
        from . import factory_orch
    else:
        import factory_orch
    folder = path.parent / "factory"
    try:
        if add is not None:
            with contextlib.suppress(FileExistsError):
                os.mkdir(folder, 0o700)
        try:
            directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return [], False
        try:
            checks = factory_orch.read_required(directory)
            names = [check["name"] for check in checks]
            found = remove in names
            changed = [c for c in checks if c["name"] != remove]
            if add is not None:
                if add["name"] in names:
                    changed[names.index(add["name"])] = add
                elif len(changed) >= protocol.CHECKS:
                    raise FactoryError("required-limit")
                else:
                    changed.append(add)
            if changed != checks:
                factory_orch.save_required(directory, changed)
            return changed, found
        finally:
            os.close(directory)
    except FactoryError:
        raise
    except (OSError, ValueError, RecursionError):
        raise FactoryError("orch-checks") from None


@contextlib.contextmanager
def state_folder(path, *, create=False):
    """The workspace's private Factory state folder, or None where there is
    none; ``path`` is the workspace registration. Nothing is started."""
    folder = path.parent / "factory"
    directory = None
    try:
        if create:
            with contextlib.suppress(FileExistsError):
                os.mkdir(folder, 0o700)
        with contextlib.suppress(FileNotFoundError):
            directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise FactoryError("storage") from None
    try:
        yield directory
    finally:
        if directory is not None:
            os.close(directory)


def lacks(workspace_id, feature, *, state_root=None):
    """Whether a coordinator runs that does not say it has ``feature``: it would
    ignore what only its files say."""
    try:
        factory_client.orch(workspace_id, "orch_snapshot", state_root=state_root)
    except FactoryError as error:
        if error.code == "unavailable":
            return False  # none runs
        return True
    view = factory_client.snapshot(workspace_id, state_root=state_root)
    return view is None or feature not in view["capabilities"]


def _private_list(path, kind, limit, allow, remove):
    if __package__:
        from . import factory_orch
    else:
        import factory_orch
    read = getattr(factory_orch, "read_" + kind)
    save = getattr(factory_orch, "save_" + kind)
    folder = path.parent / "factory"
    try:
        if allow or remove:
            with contextlib.suppress(FileExistsError):
                os.mkdir(folder, 0o700)
        try:
            directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return []
        try:
            names = set(read(directory))
            changed = (names | set(allow)) - set(remove)
            if changed != names:
                if len(changed) > limit[0]:
                    raise FactoryError(limit[1])
                save(directory, changed)
            return sorted(changed)
        finally:
            os.close(directory)
    except FactoryError:
        raise
    except (OSError, ValueError, RecursionError):
        raise FactoryError("storage") from None


def ensure(box, path, data):
    """Make sure this workspace's coordinator runs and can orchestrate.

    Returns None once it answers, or raises ``FactoryError``: ``owner-required``
    without an open workspace, ``orch-unsupported`` for an older coordinator.
    """
    workspace_id = data.get("id") if isinstance(data, dict) else None
    if not isinstance(workspace_id, str) or not protocol.WORKSPACE_ID.fullmatch(
        workspace_id
    ):
        raise FactoryError("invalid")
    state_root = box.state_root()
    if running(workspace_id, state_root=state_root):
        return
    if not factory_orch_host.WorkspaceHost(box, path, data).owner_ready():
        raise FactoryError("owner-required")
    try:
        process = subprocess.Popen(
            command(workspace_id),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            cwd="/",
        )
    except OSError:
        raise FactoryError("unavailable") from None
    deadline = time.monotonic() + _START_SECONDS
    while True:
        exited = process.poll() is not None
        if running(workspace_id, state_root=state_root):
            return
        if exited or time.monotonic() > deadline:
            raise FactoryError("unavailable")
        time.sleep(0.1)


def working(workspace_id, *, state_root=None):
    """True while a run still works or waits, which keeps the workspace open."""
    try:
        view = factory_client.orch(workspace_id, "orch_snapshot", state_root=state_root)
    except FactoryError:
        return False
    return any(
        run["state"] not in (*protocol.FINISHED_STATES, "ready") for run in view["runs"]
    )
