"""Foreground orchestration for the installed, retained Studio owner."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from enum import Enum
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
from threading import current_thread, main_thread
from time import monotonic

if __package__:
    from . import (
        entrypoint_migration as migration,
        history_overlap_engine as local,
        studio_init_offer,
        workspace_control,
        workspace_podman,
        workspace_service,
    )
    from . import web_named_protocol as engine
    from .web_manager_archive_receiver import Retirement as ArchiveReceiverRetirement
    from . import web_manager_foreground as browser, web_manager_retained as retained
    from . import web_manager_operations as operations
    from . import web_manager_workspace_actions as actions
    from . import web_studio_compat
    from . import web_studio_guest_durable_fence as fence
    from . import web_studio_guest_host_history as archive
    from . import web_studio_guest_live_history as history
    from . import web_studio_guest_native_host as native
    from . import web_studio_guest_owner as guest
    from . import web_studio_guest_passive_stop as passive
    from . import web_studio_guest_crun_trace as crun_trace
    from . import web_studio_guest_terminal_oci_load as oci_load
    from .web_studio_guest_prepared_carrier import (
        CheckedHistory,
        WorkspaceHistoryReceipt,
    )
    from . import web_studio_guest_prepared_wire as prepared_wire
    from .web_studio_guest_prepared_profile import NativeSendReview
    from .web_studio_guest_resident_producer import _EnginePin, _PreparedHomeBinding
    from .history_recovery import passive_workspace_mounts
    from .studio_init_offer import _store_roots
    from .web_guest_worker_drain import DrainReview, _PendingTerminal
    from .web_manager_stock_send import _choice as _stock_send_id
    from .web_manager_stock_session import valid_session
else:
    import entrypoint_migration as migration
    import history_overlap_engine as local
    import studio_init_offer
    import workspace_control
    import workspace_podman
    import workspace_service
    import web_named_protocol as engine
    from web_manager_archive_receiver import Retirement as ArchiveReceiverRetirement
    import web_manager_foreground as browser
    import web_manager_operations as operations
    import web_manager_retained as retained
    import web_manager_workspace_actions as actions
    import web_studio_compat
    import web_studio_guest_durable_fence as fence
    import web_studio_guest_host_history as archive
    import web_studio_guest_live_history as history
    import web_studio_guest_native_host as native
    import web_studio_guest_owner as guest
    import web_studio_guest_passive_stop as passive
    import web_studio_guest_crun_trace as crun_trace
    import web_studio_guest_terminal_oci_load as oci_load
    from web_studio_guest_prepared_carrier import (
        CheckedHistory,
        WorkspaceHistoryReceipt,
    )
    import web_studio_guest_prepared_wire as prepared_wire
    from web_studio_guest_prepared_profile import NativeSendReview
    from web_studio_guest_resident_producer import _EnginePin, _PreparedHomeBinding
    from history_recovery import passive_workspace_mounts
    from studio_init_offer import _store_roots
    from web_guest_worker_drain import DrainReview, _PendingTerminal
    from web_manager_stock_send import _choice as _stock_send_id
    from web_manager_stock_session import valid_session


class HistoryPolicy(Enum):
    HOST_ARCHIVE = "host-archive"
    WORKSPACE_ONLY = "workspace-only"


class Step(Enum):
    FOREGROUND_REQUIRED = (
        "Studio requires a foreground controlling terminal on the host."
    )
    SCOPE_UNVERIFIED = (
        "Studio could not verify the selected workspace and reviewed stop baseline."
    )
    INPUT_UNVERIFIED = (
        "Full Studio cannot verify a native session terminal on the original "
        "stopped workspace. Use --send-only for reviewed text Send or "
        "--read-only for browsing."
    )
    SEND_REVIEW_UNVERIFIED = "Studio did not receive an exact foreground Send review."
    ENGINE_UNVERIFIED = "Studio could not verify a pinned local rootless Podman engine."
    INIT_UNVERIFIED = "Studio could not qualify the original host's catatonit helper."
    PASSIVE_START_UNVERIFIED = (
        "Studio could not verify passive startup of the original stopped container."
    )
    PREPARED_UNVERIFIED = "Studio could not complete its retained foreground lifecycle."
    PINS_RELEASE_UNVERIFIED = "Studio could not verify release of all launcher handles."
    NATIVE_START_UNVERIFIED = (
        "Studio could not verify the original prepared OpenCode worker."
    )
    BROWSER_DRAIN_UNVERIFIED = (
        "Studio could not verify that all original browser workers drained."
    )
    SOURCE_HISTORY_UNVERIFIED = (
        "Studio could not verify settled history on the original worker."
    )
    SESSION_TREE_UNVERIFIED = "Studio could not verify the optional session-tree check on the original worker."
    HOST_ARCHIVE_UNVERIFIED = (
        "Studio could not verify the host archive and workspace checkpoint."
    )
    WORKSPACE_HISTORY_UNVERIFIED = (
        "Studio could not verify that history remains in the original workspace."
    )
    NATIVE_REAP_UNVERIFIED = (
        "Studio could not verify retirement of the original OpenCode worker."
    )
    STOP_UNVERIFIED = "Studio could not verify the original container stopped and the workspace released."
    COMPLETE = "Studio verified host history, stopped the original container, and released the workspace."
    WORKSPACE_COMPLETE = (
        "Studio saved history in the workspace, verified the original container "
        "stopped, and released the workspace. Host history was left unchanged."
    )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class Result:
    step: Step
    browser: browser.Outcome | None = None
    launch: object = None
    history: archive.HostHistoryReceipt | WorkspaceHistoryReceipt | None = None
    release: retained.Release | None = None
    workspace_action: operations.Status | None = None
    retained: bool = False
    interrupted: bool = False
    archive_repeat: archive._Repeat | None = None
    archive_receiver_retirement: ArchiveReceiverRetirement | None = None

    @property
    def diagnostic(self):
        message = self.step.value
        if (
            self.step is Step.HOST_ARCHIVE_UNVERIFIED
            and type(self.archive_repeat) is archive._Repeat
        ):
            message += " " + self.archive_repeat.diagnostic
        if self.retained:
            message += (
                " The original attempt remains retained; no fallback was attempted."
            )
        if self.archive_receiver_retirement is ArchiveReceiverRetirement.UNCONFIRMED:
            message += (
                " Studio could not verify retirement of its archive result connection."
            )
        return message

    @property
    def exit_code(self):
        if self.interrupted or self.browser is browser.Outcome.INTERRUPTED:
            return 130
        if self.retained or (
            self.archive_receiver_retirement is ArchiveReceiverRetirement.UNCONFIRMED
        ):
            return 1
        if (
            self.workspace_action is not None
            and self.workspace_action.state is not operations.State.COMPLETED
        ):
            return 1
        if self.step in (Step.COMPLETE, Step.WORKSPACE_COMPLETE) and self.browser in (
            browser.Outcome.CLOSED,
            browser.Outcome.EXPIRED,
        ):
            return 0
        return 1


# A hash-pinned acceptance bootstrap can arm one child-local observation before
# running the installed console script. It owns provenance and evidence export;
# this scope only connects the normal entrypoint to its own foreground/result.
_OBSERVATION_SPENT = object()
_observation = None
_OBSERVATION_SECONDS = 600
_OBSERVATION_STEP_SECONDS = 90


def _observation_tty():
    if not os.ttyname(0).startswith("/dev/pts/"):
        raise OSError()
    stamps = []
    for fd in (0, 1):
        browser._Terminal(fd).check()  # Must be this process group's controlling PTY.
        info = os.fstat(fd)
        stamps.append((info.st_dev, info.st_ino, info.st_rdev))
    if stamps[0] != stamps[1]:
        raise OSError()
    return stamps[0]


class _InstalledObservation:
    def __init__(self, launcher, path, root, deadline, service):
        self._launcher, self._path, self._root = launcher, path, root
        self._deadline, self._service = deadline, service
        self._pid, self._parent = os.getpid(), os.getppid()
        self._tty = _observation_tty()
        self._argv = (
            str(launcher),
            "web",
            "--studio",
            "--workspace",
            path.parent.name,
            "--session",
            root,
        )
        self._launch = self._result = None
        self._complete = False

    @property
    def result(self):
        """The actual matched launcher result, if observation completed in scope."""
        return self._result

    def _current(self):
        try:
            return (
                current_thread() is main_thread()
                and os.getpid() == os.getsid(0) == os.getpgrp() == self._pid
                and os.getppid() == self._parent
                and monotonic() < self._deadline
                and getattr(sys.modules["__main__"], "__file__", None)
                == str(self._launcher)
                and tuple(sys.argv) == self._argv
                and _observation_tty() == self._tty
            )
        except Exception:
            return False

    def _service_wait(self, run, scope, terminal, grant, selected_root):
        if self._service is None or self._complete:
            return

        def current():
            return (
                self._current()
                and scope._original_resident_launch() is run
                and scope.owner.path == self._path
                and selected_root == self._root
                and run.state._selected_session is run.transport._selected
                and run.state._selected_session.session == self._root
                and run.state._reads._grant_is_current(grant)
            )

        try:
            if not current() or (self._launch is not None and self._launch is not run):
                raise retained.ScopeError()
            if not run.state._chat_ready():
                return  # The paired Chat admission may still be settling.
            terminal.check()
            self._launch = run
            deadline = min(
                self._deadline,
                grant.expires_at,
                monotonic() + _OBSERVATION_STEP_SECONDS,
            )
            if monotonic() >= deadline:
                raise retained.ScopeError()
            # The pinned fixture's calls cooperate with this absolute bound.
            # The production proposal loop cannot preempt arbitrary Python.
            done = self._service(run, deadline=deadline)
            terminal.check()
            if (
                type(done) is not bool
                or not current()
                or not run.state._chat_ready()
                or monotonic() >= deadline
            ):
                raise retained.ScopeError()
            self._complete = done
        except (Exception, SystemExit):
            self._service = None  # Missing evidence; no retry or lifecycle effect.


@contextmanager
def _observe_installed_workspace(launcher, path, root, *, deadline, service):
    """Arm the bootstrap's bounded wait-step function in its dedicated child.

    The bootstrap must verify the installed script/package and fixture bytes
    independently, then execute that script as __main__ with its normal argv.
    Its step returns False for pending or True when ready for result readback.
    This is trusted in-process fixture code, not an import or launch mechanism.
    """
    global _observation
    if current_thread() is not main_thread() or _observation is not None:
        raise retained.ScopeError()
    _observation = _OBSERVATION_SPENT
    try:
        package = Path(__file__).parent
        now = monotonic()
        _require(
            __package__ == "oc_box"
            and sys.flags.isolated
            and sys.flags.no_site
            and sys.dont_write_bytecode
            and guest._regular_host()
            and isinstance(launcher, Path)
            and launcher.name == "oc-box"
            and launcher.resolve(strict=True) == launcher
            and Path(sys.executable) == launcher.with_name("python")
            and package.parent.name == "site-packages"
            and package.is_relative_to(launcher.parent.parent)
            and os.getpid() == os.getsid(0) == os.getpgrp()
            and isinstance(path, Path)
            and path.resolve(strict=True) == path
            and fence._path(path, path.parent.name) == path
            and valid_session(root)
            and type(deadline) in (float, int)
            and now < deadline <= now + _OBSERVATION_SECONDS
            and callable(service)
        )
        observation = _InstalledObservation(launcher, path, root, deadline, service)
    except Exception:
        raise retained.ScopeError() from None
    _observation = observation
    try:
        yield observation
    finally:
        _observation = _OBSERVATION_SPENT
        observation._service = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class PassiveGeneration:
    """Same original scope and pinned local engine that performed passive boot."""

    path: object
    workspace: str
    container_id: str
    started_at: str
    mounts: tuple
    environment: tuple
    prefix: object
    stop_token: str
    store: tuple = ()
    reservation: fence._StartupReservation | None = None
    init: passive.CatatonitInit | None = None
    home: _PreparedHomeBinding | None = None
    native_send_review: NativeSendReview | None = None
    held_init: passive._Init | None = None
    measured_oci: oci_load.MeasuredCrunRuntime | None = None
    crun_root: Path | None = None


def _require(ok):
    if not ok:
        raise retained.ScopeError()


def _production_input_verified(box, path, data, selected_root):
    return (
        sys.platform == "linux"
        and os.uname().machine == "x86_64"
        and guest._regular_host() is True
        and browser._WORKSPACE_TERMINAL_ENABLED is True
        and type(data) is dict
        and isinstance(path, Path)
        and fence._path(path, data.get("id")) == path
        and valid_session(selected_root)
        and type(data.get("project")) is str
        and bool(data.get("project"))
    )


def _send_review_mode(mode):
    return (
        mode is browser.Mode.REVIEWED_SEND_2_4_1
        or mode is browser.Mode.REVIEWED_WORKSPACE_2_4_1
    )


def _review_native_send(terminal, data, selected_root):
    deadline = monotonic() + 45
    terminal.discard_typeahead()
    terminal.write(
        "\nReview Send access on this Studio launch only.\n"
        f"Workspace: {data['id']}\n"
        f"Project: {data['project']!a}\n"
        f"Native root: {selected_root}\n"
        "Use the provider and default-variant model already selected in this workspace.\n"
        "Enter only IDs, never a key or configuration. Enter alone declines.\n"
        "Type SEND <root> <provider-id> <model-id>: ",
        deadline=deadline,
    )
    while (remaining := deadline - monotonic()) > 0:
        terminal.check()
        if not select.select([terminal.fd], [], [], min(0.1, remaining))[0]:
            continue
        terminal.check()
        if monotonic() >= deadline:
            break
        try:
            raw = os.read(terminal.fd, 400)  # One canonical line, at most three IDs.
        except BlockingIOError:
            continue
        terminal.discard_typeahead()
        if raw.endswith(b"\n") and monotonic() < deadline:
            command, root, provider_id, model_id = (
                raw[:-1].removesuffix(b"\r").decode("ascii").split(" ")
            )
            if (
                command == "SEND"
                and root == selected_root
                and _stock_send_id(provider_id)
                and _stock_send_id(model_id)
            ):
                return NativeSendReview(root, provider_id, model_id)
        break
    return None


def _no_controller(owner):
    try:
        owner.address.lstat()
    except FileNotFoundError:
        return True
    return False


def run_workspace(
    box, path, data, selected_root, *, reviewed_stop, read_only=False, send_only=False
):
    """Run only a locally selected existing workspace, outside ordinary admission.

    The caller supplies the launcher module, its original registration, an
    explicit native root selection, and the stop baseline observed in the
    review (None means positive absence). There are no provider, callback,
    executable, environment, or cleanup overrides. Send-only requires its own
    foreground review. Installed Studio keeps native history in the workspace
    in every mode.
    """
    global _observation
    if current_thread() is not main_thread() or not guest._regular_host():
        return Result(Step.FOREGROUND_REQUIRED)
    candidate = _observation
    if type(candidate) is _InstalledObservation:
        _observation = _OBSERVATION_SPENT
    if (
        type(read_only) is not bool
        or type(send_only) is not bool
        or (read_only and send_only)
    ):
        return Result(Step.SCOPE_UNVERIFIED)
    if send_only:
        mode = getattr(browser.Mode, "REVIEWED_SEND_2_4_1", None)
        if mode is None:
            return Result(Step.INPUT_UNVERIFIED)
    elif read_only:
        mode = browser.Mode.READ_ONLY_2_4_1
    else:
        mode = browser.Mode.REVIEWED_WORKSPACE_2_4_1

    observation = None
    if (
        type(candidate) is _InstalledObservation
        and mode is browser.Mode.REVIEWED_WORKSPACE_2_4_1
        and box is sys.modules.get("oc_box.oc_box")
        and getattr(box, "__file__", None) == str(Path(__file__).with_name("oc_box.py"))
        and path == candidate._path
        and selected_root == candidate._root
        and candidate._current()
    ):
        observation = candidate

    # Some inner barriers deliberately turn SIGINT into an unconfirmed receipt
    # to retain custody. Remember the original signal even in those cases.
    interrupted = False

    def note_sigint(signum, frame):
        nonlocal interrupted
        interrupted = True
        signal.default_int_handler(signum, frame)

    previous = signal.getsignal(signal.SIGINT)
    tracking = previous is signal.default_int_handler
    try:
        if tracking:
            signal.signal(signal.SIGINT, note_sigint)
        result = _run_workspace(
            box,
            path,
            data,
            selected_root,
            reviewed_stop,
            mode=mode,
            observation=observation,
        )
    finally:
        if tracking:
            signal.signal(signal.SIGINT, previous)
    if interrupted:
        result = replace(result, interrupted=True)
    if (
        observation is not None
        and observation._complete
        and result.launch is observation._launch
        and observation._current()
    ):
        observation._result = result
    return result


def _run_workspace(
    box, path, data, selected_root, reviewed_stop, *, mode, observation=None
):
    # Not a with-scope: on uncertainty the retained owner keeps these exact
    # pins, independent of the wrapper's return or its caller.
    pins = ExitStack()
    owner = scope = None
    step = Step.FOREGROUND_REQUIRED
    try:
        with studio_init_offer.terminal() as terminal:
            _require(terminal is not None)
            step = Step.SCOPE_UNVERIFIED
            _require(
                retained._active is None
                and workspace_service.LIFECYCLE_LOCK.get() is None
                and workspace_service.live_connection() is None
                and box.runtime_safeguard.current() is None
                and type(data) is dict
                and isinstance(path, Path)
                and fence._path(path, data.get("id")) == path
                and valid_session(selected_root)
                and (
                    reviewed_stop is None or engine._match(engine._HEX64, reviewed_stop)
                )
            )
            native_send_review = None
            if mode is browser.Mode.REVIEWED_WORKSPACE_2_4_1:
                step = Step.INPUT_UNVERIFIED
                _require(
                    _production_input_verified(box, path, data, selected_root) is True
                )
            if _send_review_mode(mode):
                step = Step.SEND_REVIEW_UNVERIFIED
                native_send_review = _review_native_send(terminal, data, selected_root)
                _require(
                    type(native_send_review) is NativeSendReview
                    and native_send_review.root == selected_root
                )

            step = Step.ENGINE_UNVERIFIED
            env = migration.engine_environment(box)
            witness = pins.enter_context(local.pin_local_witness_engine(env))
            _require(dict(witness.environment) == env)

            step = Step.INIT_UNVERIFIED
            _, _, approved_init, init_current = pins.enter_context(
                passive.qualified_catatonit(deadline=monotonic() + 2.0)
            )

            step = Step.SCOPE_UNVERIFIED
            terminal.check()
            owner = workspace_service.Owner(box, path, data)
            _require(_no_controller(owner))
            scope = retained.prepare(
                owner, capture_stop=True, reviewed_stop=reviewed_stop
            )
            _require(scope is owner._retained_studio and scope._release is None)
            scope._installed_resources = pins

            def bound_prefix():
                if booting:
                    terminal.check()
                    _require(init_current() and _no_controller(owner))
                return witness.command_path(), "--remote=false"

            step = Step.PASSIVE_START_UNVERIFIED
            prefix = _EnginePin(tuple(sorted(env.items())), bound_prefix)
            booting = True
            try:
                # The boot path rechecks this same engine (and thus the TTY
                # and helper) in the final stopped-original admission check.
                generation = scope.boot_passive(
                    prefix=prefix,
                    environment=env,
                    approved_init=approved_init,
                    deadline=monotonic() + fence._MAX_SECONDS,
                    **(
                        {"native_send_review": native_send_review}
                        if native_send_review is not None
                        else {}
                    ),
                    **(
                        {"measure_oci": True}
                        if mode is browser.Mode.REVIEWED_WORKSPACE_2_4_1
                        else {}
                    ),
                )
                _require(generation.native_send_review is native_send_review)
            finally:
                booting = False  # Cleanup cannot depend on the terminal.

            step = Step.PREPARED_UNVERIFIED
            if observation is not None:
                scope._installed_observation = observation
            try:
                result = run_prepared(
                    scope,
                    selected_root,
                    approved_init=approved_init,
                    generation=generation,
                    mode=mode,
                    history_policy=HistoryPolicy.WORKSPACE_ONLY,
                )
            finally:
                if observation is not None:
                    del scope._installed_observation
            _require(type(result) is Result)
            if result.step in (Step.COMPLETE, Step.WORKSPACE_COMPLETE):
                step = Step.STOP_UNVERIFIED
                _require(
                    result.step is Step.WORKSPACE_COMPLETE
                    and type(result.history) is WorkspaceHistoryReceipt
                    and type(result.release) is retained.Release
                    and result.release.verdict is DrainReview.VERIFIED
                    and result.release is scope._release
                    and owner._retained_studio is None
                    and retained._active is not scope
                )
    except KeyboardInterrupt:
        result = Result(step, interrupted=True)
    except Exception:
        result = Result(step)

    held = owner._retained_studio if owner is not None else None
    if held is None and scope is retained._active:
        held = scope
    if held is not None:
        # Also retain if prepare was interrupted after taking the lock but
        # before returning the original scope or finishing stop capture.
        held._installed_resources = pins
        return replace(result, retained=True)
    try:
        pins.close()
    except KeyboardInterrupt:
        return replace(result, interrupted=True)
    except Exception:
        if result.step is Step.WORKSPACE_COMPLETE:
            return replace(result, step=Step.PINS_RELEASE_UNVERIFIED)
    return result


def _engine_store(box, prefix, env, deadline):
    return _store_roots(
        json.loads(
            box.run(
                [*prefix, "info", "--format=json"],
                cwd="/",
                env=env,
                capture=True,
                private=True,
                stdin=subprocess.DEVNULL,
                timeout=fence._remaining(deadline),
            ).stdout
        )
    )


def verify_passive_generation(owner, generation, approved_init, *, deadline):
    """Recheck the original process-local passive start before native adoption."""
    scope = owner._retained_studio
    _require(
        type(scope) is retained._RetainedStudio
        and scope._passive_generation is generation
        and type(generation) is PassiveGeneration
        and generation.path == owner.path
        and generation.workspace == owner.data["id"]
        and generation.stop_token == owner._guest_stop_token
        and generation.init is approved_init
        and type(approved_init) is passive.CatatonitInit
        and type(generation.held_init) is passive._Init
        and generation.held_init._approved_init is approved_init
        and type(generation.reservation) is fence._StartupReservation
        and type(generation.prefix) is _EnginePin
        and type(generation.home) is _PreparedHomeBinding
        and (
            generation.native_send_review is None
            or type(generation.native_send_review) is NativeSendReview
        )
        and (
            generation.measured_oci is None
            or (
                type(generation.measured_oci) is oci_load.MeasuredCrunRuntime
                and generation.measured_oci.container_id == generation.container_id
                and generation.measured_oci.init_pid == generation.held_init._pid
            )
        )
    )
    env = dict(generation.environment)
    prefix = generation.prefix()
    generation.reservation.check(deadline=deadline)
    _require(
        migration.engine_environment(owner.box) == env
        and _engine_store(owner.box, prefix, env, deadline) == generation.store
        and engine._running_instance(
            owner.box,
            owner.data,
            generation.container_id,
            env=env,
            require_passive=True,
            deadline=deadline,
            prepared_mounts=True,
            engine=prefix,
        )
        == (generation.container_id, generation.started_at, generation.mounts)
        and generation.prefix() == prefix
    )
    generation.home.check(
        engine._prepared_home(
            owner.box,
            owner.data,
            generation.mounts[2],
            env=env,
            deadline=deadline,
            engine=prefix,
        )
    )
    generation.held_init.current()
    if generation.measured_oci is not None:
        _require(
            crun_trace._start_ticks(generation.held_init._pid)
            == generation.measured_oci.init_start_ticks
        )
    _require(generation.prefix() == prefix)
    generation.reservation.check(deadline=deadline)


def _crun_runtime_root(env, bound_store, uid):
    xdg = env.get("XDG_RUNTIME_DIR")
    if type(xdg) is str and xdg:
        base = Path(xdg)
        _require(base.is_absolute() and base.resolve(strict=True) == base)
        info = base.lstat()
        _require(info.st_uid == uid and (info.st_mode & 0o777) == 0o700)
        return base / "crun"
    return bound_store[1][0].parent / "crun"


def start_passive(
    box,
    path,
    data,
    *,
    stop_token,
    prefix,
    environment,
    approved_init,
    resources,
    deadline,
    native_send_review=None,
    measure_oci=False,
):
    """Start only a positively stopped original, under the retained foreground.

    No creation, reset, upgrade, auth refresh, native job handling, or hidden
    stop fallback is admitted. After an uncertain attempt the existing control
    fence stays in place. The returned proof is process-local, not a launch
    invitation or ordinary controller.
    """
    held = workspace_service.LIFECYCLE_LOCK.get()
    _require(
        type(held) is tuple
        and held[0] == path
        and workspace_service._original_lifecycle_context()
        and data.get("ready") is True
        and web_studio_compat.is_supported_studio_version(data.get("opencode_version"))
        and not data.get("restore_incomplete")
        and not data.get("podman_args")
        and not data.get("devices")
        and not migration.in_progress(data)
        and type(prefix) is _EnginePin
        and tuple(sorted(dict(environment).items())) == prefix.environment
        and type(approved_init) is passive.CatatonitInit
        and type(resources) is ExitStack
        and type(measure_oci) is bool
        and (native_send_review is None or type(native_send_review) is NativeSendReview)
        and isinstance(stop_token, str)
        and re.fullmatch(r"[a-f0-9]{64}", stop_token) is not None
    )
    ident = data["id"]
    _require(
        re.fullmatch(r"[a-f0-9]{32}", ident) is not None
        and data["container"] == "oc-box-" + ident
    )
    _require(data["home_volume"] == "oc-box-home-" + ident)
    env = dict(environment)
    exact_prefix = prefix()
    _require(
        type(exact_prefix) is tuple
        and len(exact_prefix) == 2
        and exact_prefix[1] == "--remote=false"
        and re.fullmatch(rf"/proc/{os.getpid()}/fd/[1-9][0-9]*", exact_prefix[0])
    )

    def store(until=deadline):
        return _engine_store(box, exact_prefix, env, until)

    def original(until=deadline):
        fence._remaining(until)
        _require(
            workspace_service.LIFECYCLE_LOCK.get() is held
            and workspace_service._original_lifecycle_context()
            and prefix() == exact_prefix
            and migration.engine_environment(box) == env
        )
        selected_path, selected = box.find_workspace(data["project"])
        _require(selected_path == path and selected == data)

    def inspect(container):
        return engine._inspect_one(
            box, "container", container, env=env, engine=exact_prefix, deadline=deadline
        )

    def stopped(instance):
        host = instance["HostConfig"]
        network = host.get("NetworkMode")
        _require(
            migration._stopped(instance, ("exited", "stopped"))
            and len(instance["Mounts"]) == 2
            and host.get("Init") is True
            and host.get("Privileged") is False
            and host.get("PortBindings") in (None, {})
            and type(network) is str
            and network.split(":", 1)[0]
            in ("pasta", "slirp4netns", "bridge", "private", "none")
            and not any(
                host.get(key) for key in ("AutoRemove", "Devices", "VolumesFrom")
            )
        )
        return passive_workspace_mounts(box, data, instance)

    original()
    runtime = guest.guarded_resident_record(box, path, data)
    bound_store = store()
    before = inspect(data["container"])
    target = before["Id"]
    _require(
        engine._match(engine._HEX64, target)
        and (runtime is None or runtime.container == target)
    )
    mount_signature = stopped(before)
    home_source = mount_signature[2]
    _require(home_source == str(bound_store[2][0] / data["home_volume"] / "_data"))

    def observe_home(*, stopped, until=deadline):
        return engine._prepared_home(
            box,
            data,
            home_source,
            env=env,
            deadline=until,
            engine=exact_prefix,
            stopped=stopped,
        )

    uid = os.geteuid()
    home = _PreparedHomeBinding(
        observe_home(stopped=True),
        workspace_podman._pin(resources, home_source, uid, owner=uid, directory=True),
    )

    def verify_stopped(_):
        original()
        _require(
            store() == bound_store
            and guest.guarded_resident_record(box, path, data) == runtime
        )
        same = inspect(target)
        _require(
            same["Id"] == target
            and same["Name"] == before["Name"] == data["container"]
            and same["State"].get("StartedAt") == before["State"].get("StartedAt")
            and same["State"].get("FinishedAt") == before["State"].get("FinishedAt")
            and stopped(same) == mount_signature
        )
        home.check(observe_home(stopped=True))
        return target

    reservation = fence.reserve_start(
        path,
        ident,
        target,
        baseline=stop_token,
        verify_stopped=verify_stopped,
        deadline=deadline,
    )
    with workspace_control.admission(
        path, timeout=min(2.0, fence._remaining(deadline))
    ):
        reservation.check(deadline=deadline)
        verify_stopped(deadline)
        _require(workspace_control.mark_uncertain_if_current(path, stop_token) is True)
        _require(prefix() == exact_prefix)
        measured_oci = None
        crun_root = None
        if measure_oci:
            crun_root = _crun_runtime_root(env, bound_store, uid)
            measured_oci = crun_trace.trace_passive_start(
                box,
                exact_prefix=exact_prefix,
                env=env,
                container_id=target,
                crun_root=crun_root,
                deadline=monotonic() + min(30.0, crun_trace._MAX_SECONDS),
            )
            post_deadline = monotonic() + fence._MAX_SECONDS
        else:
            started = box.run(
                [*exact_prefix, "start", target],
                cwd="/",
                env=env,
                capture=True,
                private=True,
                stdin=subprocess.DEVNULL,
                timeout=fence._remaining(deadline),
            )
            _require(started.returncode == 0)
            post_deadline = deadline
        container, started_at, mounts = engine._running_instance(
            box,
            data,
            target,
            env=env,
            require_passive=True,
            deadline=post_deadline,
            prepared_mounts=True,
            engine=exact_prefix,
        )
        _require(
            container == target
            and mounts == mount_signature
            and started_at != before["State"].get("StartedAt")
        )
        # Keep the first live init pin with the original installed scope.
        # A future protected issuer must not reconstruct it from a PID.
        init = passive.hold_running_init(
            resources,
            box,
            data,
            container_id=target,
            started_at=started_at,
            expected_mounts=mounts,
            prefix=exact_prefix,
            env=env,
            deadline=post_deadline,
            approved_init=approved_init,
        )
        if measured_oci is not None:
            _require(
                measured_oci.container_id == target
                and measured_oci.init_pid == init._pid
                and measured_oci.init_start_ticks == crun_trace._start_ticks(init._pid)
            )
        home.check(observe_home(stopped=False, until=post_deadline))
        init.current()
        original(post_deadline)
        _require(
            store(post_deadline) == bound_store
            and guest.guarded_resident_record(box, path, data) == runtime
        )
        # A concurrent stop token is preserved, not repaired or adopted.
        workspace_control.finish_transition(path)
        reservation.check(deadline=post_deadline)
    return PassiveGeneration(
        path,
        ident,
        target,
        started_at,
        mounts,
        tuple(sorted(env.items())),
        prefix,
        stop_token,
        bound_store,
        reservation,
        approved_init,
        home,
        native_send_review,
        held_init=init,
        measured_oci=measured_oci,
        crun_root=crun_root,
    )


def run_prepared(
    scope,
    selected_root,
    *,
    approved_init,
    generation,
    mode=browser.Mode.REVIEWED_SETTINGS_2_4_1,
    history_policy=HistoryPolicy.HOST_ARCHIVE,
):
    """Run one already-prepared passive owner, then finalize only with positive proof.

    The caller verified and started the one passive Podman generation under
    the retained lock. No ordinary Owner, generic stop, standalone export,
    force-capable cleanup, or second launch is a fallback here.
    """
    review_required = _send_review_mode(mode)
    if (
        type(scope) is not retained._RetainedStudio
        or type(generation) is not PassiveGeneration
        or type(history_policy) is not HistoryPolicy
        or generation is not scope._passive_generation
        or not valid_session(selected_root)
        or (
            mode is not browser.Mode.READ_ONLY_2_4_1
            and mode is not browser.Mode.REVIEWED_SETTINGS_2_4_1
            and not review_required
        )
        or (
            mode is browser.Mode.REVIEWED_WORKSPACE_2_4_1
            and history_policy is not HistoryPolicy.WORKSPACE_ONLY
        )
        or (
            review_required
            and (
                type(generation.native_send_review) is not NativeSendReview
                or generation.native_send_review.root != selected_root
            )
        )
        or (not review_required and generation.native_send_review is not None)
    ):
        raise retained.ScopeError()
    result = None
    try:
        result = _run_prepared(
            scope,
            selected_root,
            approved_init,
            generation,
            mode=mode,
            history_policy=history_policy,
        )
    finally:
        launch = getattr(scope, "_resident_launch", None)
        finished = None
        try:
            if mode is browser.Mode.REVIEWED_WORKSPACE_2_4_1:
                resident = getattr(scope, "_resident_owner", None)
                if (
                    type(resident) is browser.HeldResidentOwner
                    and type(resident.custody) is browser.Custody
                ):
                    resident.custody.abort_pending_terminal()
            if getattr(launch, "_workspace_handoff", None) is not None:
                finished = actions.finish_resident_archive(
                    scope,
                    archive_receipt=None if result is None else result.history,
                    release=None if result is None else result.release,
                )
                if result is not None and type(finished) is actions._FinishedArchive:
                    result = replace(result, workspace_action=finished.status)
        finally:
            receiver = getattr(launch, "_archive_receiver", None)
            if receiver is not None:
                retirement = ArchiveReceiverRetirement.UNCONFIRMED
                try:
                    retirement = receiver.finish(
                        finished.delivery
                        if type(finished) is actions._FinishedArchive
                        else None
                    )
                except KeyboardInterrupt:
                    if result is None:
                        raise
                    result = replace(result, interrupted=True)
                except Exception:
                    pass  # Keep the independent native and writer outcomes.
                if result is not None:
                    result = replace(
                        result,
                        archive_receiver_retirement=(
                            ArchiveReceiverRetirement.VERIFIED
                            if retirement is ArchiveReceiverRetirement.VERIFIED
                            else ArchiveReceiverRetirement.UNCONFIRMED
                        ),
                    )
    return result


def _run_prepared(
    scope,
    selected_root,
    approved_init,
    generation,
    *,
    mode=browser.Mode.REVIEWED_SETTINGS_2_4_1,
    history_policy=HistoryPolicy.HOST_ARCHIVE,
):
    native_owner = scope.start_prepared_native(
        deadline=monotonic() + min(fence._MAX_SECONDS, 8),
        approved_init=approved_init,
        generation=generation,
        **(
            {"terminal_root": selected_root}
            if mode is browser.Mode.REVIEWED_WORKSPACE_2_4_1
            else {}
        ),
    )
    if native_owner is None:
        return Result(Step.NATIVE_START_UNVERIFIED)
    launch = scope.launch_prepared_native(
        mode=mode,
        capabilities=browser._CAPABILITIES,
        selected_root=selected_root,
    )
    outcome = launch.outcome
    terminal_pending = None
    if not launch.cleanup_verified:
        if (
            mode is not browser.Mode.REVIEWED_WORKSPACE_2_4_1
            or history_policy is not HistoryPolicy.WORKSPACE_ONLY
            or type(terminal_pending := scope.pending_prepared_terminal_shutdown())
            is not _PendingTerminal
        ):
            return Result(Step.BROWSER_DRAIN_UNVERIFIED, outcome, launch)
    checked = scope.checked_prepared_history(
        deadline=monotonic() + min(history._MAX_SECONDS, fence._MAX_SECONDS),
        **(
            {"terminal_pending": terminal_pending}
            if terminal_pending is not None
            else {}
        ),
    )
    if checked is None or (
        terminal_pending is not None
        and (
            type(checked) is not CheckedHistory
            or checked._terminal_pending is not terminal_pending
        )
    ):
        return Result(Step.SOURCE_HISTORY_UNVERIFIED, outcome, launch)
    handoff = getattr(launch, "_workspace_handoff", None)
    if handoff is not None and handoff.session_backup is not None:
        tree_result = scope.in_foreground(
            lambda _: native_owner.custody.check_session_tree(
                checked, handoff, deadline=monotonic() + prepared_wire.TREE_SECONDS
            )
        )
        if tree_result is None:
            return Result(Step.SESSION_TREE_UNVERIFIED, outcome, launch)
    if history_policy is HistoryPolicy.WORKSPACE_ONLY:
        receipt = scope.keep_prepared_workspace_history(
            checked,
            deadline=monotonic() + min(history._MAX_SECONDS, fence._MAX_SECONDS),
        )
        if type(receipt) is not WorkspaceHistoryReceipt or (
            terminal_pending is not None and receipt.source is not checked
        ):
            return Result(Step.WORKSPACE_HISTORY_UNVERIFIED, outcome, launch)
        complete = Step.WORKSPACE_COMPLETE
    else:
        archived = scope.archive_prepared_history(
            checked, deadline=monotonic() + archive._MAX_SECONDS
        )
        if archived.status is not archive.Status.VERIFIED:
            return Result(
                Step.HOST_ARCHIVE_UNVERIFIED,
                outcome,
                launch,
                archive_repeat=archived.repeat
                if type(archived) is archive.Review
                else None,
            )
        receipt = archived.receipt
        complete = Step.COMPLETE
    reaped = scope.retire_prepared_native(
        receipt, deadline=monotonic() + native.retirement._MAX_SECONDS
    )
    if reaped is not native.Result.RECEIPT_RECORDED:
        return Result(Step.NATIVE_REAP_UNVERIFIED, outcome, launch, receipt)
    released = scope.finish_prepared_native(
        receipt, deadline=monotonic() + fence._MAX_SECONDS
    )
    if released.verdict is not DrainReview.VERIFIED:
        return Result(Step.STOP_UNVERIFIED, outcome, launch, receipt, released)
    return Result(complete, outcome, launch, receipt, released)
