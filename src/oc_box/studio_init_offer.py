"""Foreground offer for the optional one-time Web Studio conversion."""

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import termios
from time import monotonic


_OFFER_SECONDS = 45


@contextmanager
def terminal():
    """Do not interrupt attached, piped, background, or in-container starts."""
    if (
        os.environ.get("OC_BOX_CONTAINER") == "1"
        or not sys.stdin.isatty()
        or not sys.stdout.isatty()
    ):
        yield None
        return
    if __package__:
        from .web_manager_foreground import _terminal
    else:
        from web_manager_foreground import _terminal

    with ExitStack() as stack:
        try:
            foreground = stack.enter_context(_terminal())
        except (OSError, termios.error):
            foreground = None
        yield foreground


def _ask(terminal, text, *, deadline, cancelled):
    try:
        if cancelled() or monotonic() >= deadline:
            return None
        terminal.discard_typeahead()
        terminal.write(text, deadline=deadline)
        return terminal.line(deadline=deadline, cancelled=cancelled)
    except (OSError, EOFError, termios.error):
        return None


def confirm(terminal, review, *, deadline, cancelled):
    """Present one exact review; the safeguard still rechecks before writing."""
    if terminal is None or review is None:
        return False
    offer_deadline = min(deadline, monotonic() + _OFFER_SECONDS)
    answer = _ask(
        terminal,
        "\nThis workspace currently doesn't support the new Web Studio.\n"
        f"Workspace: {review.workspace_id!a}\n"
        f"Project (retain): {review.project!a}\n"
        f"Stopped container (park during verification): {review.container_id!a}\n"
        "The safeguard retains the private home and snapshots the installed OS. "
        "The replacement briefly starts and stops to verify graceful shutdown. "
        "This changes the container ID; it does not open Studio.\n"
        "Convert now? [y/N] ",
        deadline=offer_deadline,
        cancelled=cancelled,
    )
    return (
        answer is not None
        and answer.lower() in (b"y\n", b"y\r\n", b"yes\n", b"yes\r\n")
        and not cancelled()
        and monotonic() < offer_deadline
    )


def _store_roots(info):
    host, store = info["host"], info["store"]
    if (
        host["serviceIsRemote"] is not False
        or host["security"]["rootless"] is not True
        or store.get("graphDriverName") != "overlay"
    ):
        raise ValueError("A local rootless overlay engine is required.")
    roots = []
    for key in ("graphRoot", "runRoot", "volumePath"):
        path = Path(store[key])
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError("The engine store could not be pinned.")
        row = path.lstat()
        if not stat.S_ISDIR(row.st_mode) or row.st_uid != os.getuid():
            raise ValueError("The engine store could not be pinned.")
        roots.append((path, row.st_dev, row.st_ino))
    return tuple(roots)


def _prepare_review(stack, box, path, data, deadline):
    if __package__:
        from . import entrypoint_migration as migration, web_named_protocol as native
        from . import web_studio_guest_passive_stop as passive
        from .runtime_safeguard import ReviewedEngine
        from .web_studio_guest_owner import _regular_host
        from .web_studio_guest_resident_producer import _pin_engine
    else:
        import entrypoint_migration as migration
        import web_named_protocol as native
        import web_studio_guest_passive_stop as passive
        from runtime_safeguard import ReviewedEngine
        from web_studio_guest_owner import _regular_host
        from web_studio_guest_resident_producer import _pin_engine

    if __package__:
        from . import web_studio_compat as compat
    else:
        import web_studio_compat as compat
    if (
        not _regular_host()
        or data.get("standalone") is True
        or not compat.is_supported_studio_version(data.get("opencode_version"))
        or data.get("ready") is not True
        or data.get("distro") == "alpine"
        or data.get("devices")
        or data.get("podman_args")
        or data.get("restore_incomplete")
        or migration.durable_registry(data)
    ):
        return None
    env = migration.engine_environment(box)
    prefix = stack.enter_context(_pin_engine(env))
    engine = None

    def selected_prefix():
        return prefix() if engine is None else engine.prefix(box)

    def run(remote, *argv, check, timeout):
        if remote != "--remote=false" or monotonic() >= deadline:
            raise ValueError("The reviewed local engine is unavailable.")
        return box.run(
            [*selected_prefix(), *argv],
            cwd="/",
            env=env,
            capture=True,
            private=True,
            check=check,
            timeout=min(timeout, deadline - monotonic()),
            stdin=subprocess.DEVNULL,
        )

    def observe_store():
        return _store_roots(
            json.loads(
                run(
                    "--remote=false", "info", "--format=json", check=True, timeout=5
                ).stdout
            )
        )

    store = observe_store()
    initial = native._inspect_one(
        box,
        "container",
        data["container"],
        env=env,
        engine=selected_prefix(),
        deadline=min(deadline, monotonic() + 5),
    )
    if not (
        initial["Config"]["Labels"].get(box.LABEL) == data["id"]
        and initial["HostConfig"].get("Init", False) is False
        and migration._stopped(initial, ("exited", "stopped"))
    ):
        return None  # Be specific: flag metadata cannot qualify a running init.
    # Hold the witnessed directories so a replaced name cannot recycle an
    # inode while the accepted launch still holds the reviewed executable.
    for root, device, inode in store:
        fd = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        row = os.fstat(fd)
        if (row.st_dev, row.st_ino) != (device, inode):
            return None
    engine = ReviewedEngine(tuple(sorted(env.items())), prefix, store)
    if (
        observe_store() != store
        or native._inspect_one(
            box,
            "container",
            data["container"],
            env=env,
            engine=selected_prefix(),
            deadline=min(deadline, monotonic() + 5),
        )
        != initial
    ):
        return None
    helper, fd, approved, init_current = stack.enter_context(
        passive.qualified_catatonit(deadline=deadline)
    )

    def qualify(candidate, *, deadline):
        if (
            candidate is not capability
            or monotonic() >= deadline
            or not init_current()
            or migration.engine_environment(box) != env
        ):
            return None
        selected_prefix()
        return capability

    def prove(pending, *, deadline):
        if (
            qualify(capability, deadline=deadline) is not capability
            or observe_store() != store
        ):
            return None
        proof = passive.prove_staged_init(
            pending,
            box=box,
            data=data,
            prefix=selected_prefix(),
            env=env,
            run=run,
            init_fd=fd,
            deadline=deadline,
            catatonit=approved,
        )
        if (
            qualify(capability, deadline=deadline) is capability
            and observe_store() == store
        ):
            return proof
        return None

    capability = migration.GracefulInit(str(helper), run, qualify, prove, engine)
    review = migration.review_graceful(box, path, data, capability, deadline=deadline)
    return None if review is None else (review, capability, env)


@contextmanager
def qualified_review(box, path, data, *, deadline):
    """Keep the one exact helper, reviewed source, and engine through consent."""
    with ExitStack() as stack:
        try:
            reviewed = _prepare_review(stack, box, path, data, deadline)
        except (
            box.BoxError,
            OSError,
            ValueError,
            TypeError,
            KeyError,
            subprocess.SubprocessError,
        ):
            reviewed = None
        yield reviewed


@contextmanager
def owning_review(box, path, data, args):
    """Offer exactly once on an eligible owning start; keep the engine pinned."""
    if __package__:
        from . import web_studio_compat as compat
    else:
        import web_studio_compat as compat
    if (
        args.command != "start"
        or data.get("standalone") is True
        or not compat.is_supported_studio_version(data.get("opencode_version"))
        or any(
            getattr(args, flag, None)
            for flag in (
                "distro",
                "cpus",
                "memory",
                "podman_arg",
                "device",
                "clear_podman_args",
                "clear_devices",
                "import_session",
                "runtime_guard",
                "convert_legacy_container",
                "rebuild_legacy_container",
            )
        )
        or getattr(args, "pids_limit", None) is not None
    ):
        yield None
        return
    with terminal() as foreground:
        if foreground is None:
            yield None
            return
        if __package__:
            from . import workspace_control
        else:
            import workspace_control

        try:
            original_stop = workspace_control.observe(path)
        except workspace_control.ControlError:
            # The optional Studio offer must not change ordinary handling of
            # already-ineligible control state.
            yield None
            return

        def cancelled():
            try:
                return workspace_control.observe(path) != original_stop
            except workspace_control.ControlError:
                return True

        def refuse_if_revoked():
            if cancelled():
                raise box.BoxError(
                    "Workspace stop intent changed during the Studio conversion review. "
                    "No conversion or startup was admitted."
                )

        try:
            version = getattr(args, "_opencode_release", None) or (
                box.detect_opencode_release(isolated=True)
            )
        except box.BoxError:
            version = None
        refuse_if_revoked()
        if not compat.is_supported_studio_version(version) or version != data.get(
            "opencode_version"
        ):
            yield None
            return

        deadline = monotonic() + 660
        with qualified_review(box, path, data, deadline=deadline) as qualified:
            # Ineligible and revoked can both return no review; compare the
            # original baseline before deciding whether ordinary start is safe.
            refuse_if_revoked()
            if qualified is None:
                yield None
                return
            review, _, environment = qualified
            if review._stop != original_stop:
                raise box.BoxError(
                    "The reviewed Studio stop baseline no longer matches."
                )
            accepted = confirm(
                foreground, review, deadline=deadline, cancelled=cancelled
            )
            refuse_if_revoked()
            yield (review, environment) if accepted else None
