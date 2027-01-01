"""Start the detached Factory coordinator, only on an explicit user action.

``factory serve --detached`` runs in its own session with no terminal, so runs
survive closing the window that started them. The coordinator's private lock
keeps it single.
"""

import contextlib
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


def purge_refusal(path, data, *, discard):
    """Why ``purge`` may not remove the workspace yet, or None.

    ``path`` is the workspace registration. Only files are read: nothing is
    started, unlocked or changed. ``discard`` gives up results that wait to be
    applied. It covers neither an unfinished apply nor what cannot be read.
    """
    if __package__:
        from . import factory_engine_stages, factory_orch
    else:
        import factory_engine_stages
        import factory_orch
    unread = (
        FactoryError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        RecursionError,
    )
    ident, project, folder = data["id"], data["project"], path.parent / "factory"
    open_it = f"open the workspace with 'oc-box start --workspace {ident}'"
    if not os.path.isdir(project):
        open_it = f"put the project folder back, {open_it}"
    kept = "--discard-factory-results does not override this."
    try:
        with state_folder(path) as directory:
            runs = ([], []) if directory is None else factory_orch.held_runs(directory)
    except unread:
        runs = None
    try:
        git_dir = _git_folder(project)
        journal = git_dir and factory_engine_stages.unfinished(git_dir)
        looked = True
    except unread:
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
