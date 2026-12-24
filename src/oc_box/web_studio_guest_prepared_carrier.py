"""Fixed internal prepared exec; no installed launcher or peer-loss waiver."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, replace
from datetime import datetime
import hashlib
import os
import re
import select
import termios
from threading import current_thread, main_thread
from time import monotonic

if __package__:
    from . import web_named_protocol as runtime
    from . import web_studio_compat
    from . import web_studio_guest_native_host as host
    from . import web_studio_guest_live_history as history
    from . import web_studio_guest_prepared_profile as profile
    from . import web_studio_guest_prepared_supervisor as supervisor
    from . import web_studio_guest_prepared_wire as prepared_wire
    from . import web_studio_guest_prepared_work as work
    from . import web_studio_guest_resident_carrier as resident
    from . import workspace_control
    from .history_recovery import passive_workspace_mounts
    from .web_guest_worker_drain import _PendingTerminal
else:
    import web_named_protocol as runtime
    import web_studio_compat
    import web_studio_guest_native_host as host
    import web_studio_guest_live_history as history
    import web_studio_guest_prepared_profile as profile
    import web_studio_guest_prepared_supervisor as supervisor
    import web_studio_guest_prepared_wire as prepared_wire
    import web_studio_guest_prepared_work as work
    import web_studio_guest_resident_carrier as resident
    import workspace_control
    from history_recovery import passive_workspace_mounts
    from web_guest_worker_drain import _PendingTerminal


_PAYLOAD_SHA256 = "8d6acb1e6d5bfa4e1376295e11e0380989a3db424a0e0216af3b6e5e7e1895a3"
_FIXTURE_PAYLOAD_SHA256 = (
    "5a12a4d7c8e5fb8d695443ed607a9571f62917334c4b048d181b456046a582a5"
)
_PACKED_LOADER = """\
def _prepared_code():
    try:
        from base64 import b64decode, b64encode
        from hashlib import sha256
        from zlib import decompressobj

        encoded = {encoded!r}
        packed = b64decode(encoded, validate=True)
        if b64encode(packed) != encoded:
            raise ValueError
        size = {size}
        decoder = decompressobj()
        source = decoder.decompress(packed, size + 1)
        if (
            len(source) != size
            or not decoder.eof
            or decoder.unused_data
            or decoder.unconsumed_tail
            or sha256(source).hexdigest() != {digest!r}
        ):
            raise ValueError
        return compile(source, "<string>", "exec", dont_inherit=True)
    except (KeyboardInterrupt, Exception):
        raise SystemExit(1) from None

exec(_prepared_code(), globals())
"""
_FIXTURE_SCOPE = "_studio_fixture_provider_startup"
_require = host._require


class _FixtureStartup:
    def __init__(self, retained, image_id, observe):
        self._retained, self._image_id, self._observe = retained, image_id, observe
        self._held = self._stamp = None

    def check(self, held, deadline):
        producer = held._owner
        owner = producer._owner
        _require(
            vars(owner).get(_FIXTURE_SCOPE) is self
            and owner is self._retained.owner
            and owner._retained_studio is self._retained
            and producer._foreground()
            and (self._held is None or self._held is held)
        )
        self._retained._require_held()
        plan = producer._plan
        target = plan.target
        engine = producer._engine()
        env = dict(plan.engine_environment)
        info = runtime._inspect_one(
            producer._box,
            "container",
            target.container_id,
            env=env,
            deadline=deadline,
            engine=engine,
        )
        state, config, network = (
            info["State"],
            info["HostConfig"],
            info["NetworkSettings"],
        )
        image = info.get("Image")
        _require(
            info.get("Id") == target.container_id
            and state.get("StartedAt") == target.started_at
            and state.get("Status") == "running"
            and state.get("Running") is True
            and state.get("Paused") is False
            and state.get("Restarting") is False
            and type(image) is str
            and image.removeprefix("sha256:") == self._image_id
            and config.get("NetworkMode") == "none"
            and config.get("PublishAllPorts") is False
            and "PortBindings" in config
            and config["PortBindings"] in (None, {})
            and "Ports" in network
            and network["Ports"] in (None, {})
        )
        # The source-pinned disposable fixture separately witnesses the original
        # private store, prepared native auth/config and the exact staged file.
        stamp = self._observe(target, deadline, engine=engine, env=env)
        _require(
            type(stamp) is tuple
            and len(stamp) == 3
            and all(type(value) is int and value >= 0 for value in stamp)
            and stamp[1] > 0
            and stamp[2] > 0
            and (self._stamp is None or stamp == self._stamp)
            and producer._engine() == engine
        )
        host.retirement._remaining(deadline)
        self._held, self._stamp = held, stamp


@contextmanager
def _permit_fixture_provider(retained, *, image_id, observe):
    """Trusted external-fixture seam; no option, environment or workspace input."""
    if __package__:
        from .web_manager_retained import _RetainedStudio
    else:
        from web_manager_retained import _RetainedStudio

    _require(
        type(retained) is _RetainedStudio
        and not retained._resident_requested
        and runtime._match(runtime._HEX64, image_id)
        and callable(observe)
    )
    retained._outside()
    owner = retained.owner
    approval = _FixtureStartup(retained, image_id, observe)
    _require(vars(owner).setdefault(_FIXTURE_SCOPE, approval) is approval)
    try:
        yield
    finally:
        if vars(owner).get(_FIXTURE_SCOPE) is approval:
            del vars(owner)[_FIXTURE_SCOPE]


@dataclass(frozen=True, slots=True, repr=False)
class _Candidate:
    argv: tuple
    environment: tuple
    frame: bytes
    _fixture: _FixtureStartup | None = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class CheckedHistory:
    """Private receipt of complete native reads, not of host archival or reap.

    The terminal correlation, when present, stays host-local and unresolved
    until the exact workspace's independently verified stop.
    """

    identity: host.GuestOwnerIdentity
    _payload: bytes
    _terminal_pending: _PendingTerminal | None = None

    def unpack(self):
        return host.named_native_json(self._payload)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class WorkspaceHistoryReceipt:
    """Original checked native history kept in its private workspace store."""

    source: CheckedHistory
    digest: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _SessionTreeResult:
    """A normalized match may lack uniform raw path evidence."""

    source: CheckedHistory
    handoff: object
    matched: bool
    path_kind: prepared_wire.TreePathKind | None = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _RestoreExchange:
    """Local dispatch record and guest claims, never finalization authority."""

    identity: object
    requested: tuple
    possibly_sent: tuple
    outcome: prepared_wire.RestoreOutcome | None
    reported_verified: tuple
    contents: object = None
    header: bytes | None = None


class _RestoreContents:
    """Keep only keyed local digests of the approved metadata and history."""

    __slots__ = ("_key", "_members")

    def __init__(self, members):
        self._key = os.urandom(32)
        self._members = {
            row["info"]["id"]: (
                self._info_digest(row["info"]),
                self._digest(row["messages"]),
            )
            for row in members
        }

    def _info_digest(self, info):
        if __package__:
            from . import session_backups
        else:
            import session_backups

        return self._digest(session_backups._studio_root_info(info))

    def _digest(self, value):
        if __package__:
            from . import session_backups
        else:
            import session_backups

        encoded = session_backups._json(value, prepared_wire.HISTORY_LIMIT)
        return hashlib.blake2b(encoded, key=self._key, digest_size=32).digest()

    def verify(self, inventory, exports):
        _require(
            type(inventory) is type(exports) is list
            and len(inventory) == len(exports) <= prepared_wire.HISTORY_REQUESTS
        )
        seen = set()
        for row, exported in zip(inventory, exports, strict=True):
            _require(
                type(row) is dict
                and type(ident := row.get("id")) is str
                and ident not in seen
                and type(exported) is dict
                and type(info := exported.get("info")) is dict
                and info.get("id") == ident
            )
            seen.add(ident)
            if ident in self._members:
                metadata, transcript = self._members[ident]
                _require(
                    exported.keys() == {"info", "messages"}
                    and type(messages := exported["messages"]) is list
                    and self._info_digest(row) == self._info_digest(info) == metadata
                    and self._digest(messages) == transcript
                )
        _require(self._members.keys() <= seen)


def _pack_payload(payload, *, fixture):
    """Pack only a pinned canonical source; zlib output itself is not pinned."""
    source = payload.encode("ascii")
    expected = _FIXTURE_PAYLOAD_SHA256 if fixture else _PAYLOAD_SHA256
    _require(
        0 < len(source) <= resident._PREPARED_SOURCE_LIMIT
        and hashlib.sha256(source).hexdigest() == expected
    )
    from base64 import b64encode
    from zlib import compress

    loader = _PACKED_LOADER.format(
        encoded=b64encode(compress(source, level=9)), size=len(source), digest=expected
    )
    _require(len(loader.encode("ascii")) <= resident._PREPARED_ARGV_LIMIT)
    return loader


def _review_terminal_intent(held, selected_root, *, deadline):
    """Review once on the original unserved workspace, before arming exec."""
    if __package__:
        from . import studio_init_offer
        from .web_studio_guest_resident_producer import _PreparedWorkspace
    else:
        import studio_init_offer
        from web_studio_guest_resident_producer import _PreparedWorkspace

    if type(held) is not _PreparedWorkspace or current_thread() is not main_thread():
        return None
    producer, scope = held._owner, held._scope
    plan = producer._plan
    owner, run = producer._owner, plan.target

    def cancelled():
        return (
            producer._plan is not plan
            or producer._owner is not owner
            or held._scope is not scope
            or producer._attempted
            or producer._run is not None
            or producer._child is not None
            or producer._managed_gateway is not None
            or held._provider_review is not None
            or vars(owner).get(_FIXTURE_SCOPE) is not None
            or not held._current
            or not producer._foreground()
            or not workspace_control.unchanged(producer._path, producer._baseline)
        )

    try:
        _require(
            producer._foreground()
            and producer._prepared_requested
            and not getattr(owner, "_terminal_review_attempted", False)
        )
        # Spend even on refusal or loss of the controlling TTY. Only an
        # explicit decline can take the unchanged non-Terminal route.
        owner._terminal_review_attempted = True
        _require(
            not cancelled()
            and scope.run
            == (run.workspace_id, run.container_id, run.started_at, run.generation)
            and scope.seal == plan.seal
            and scope.cwd == plan.workdir
            and scope.native_send_review is plan.native_send_review
            and (
                scope.native_send_review is None
                or (
                    type(scope.native_send_review) is profile.NativeSendReview
                    and scope.native_send_review.root == selected_root
                )
            )
            and scope.terminal_intent is None
        )
        profile._budget(deadline)
        intent = profile.TerminalIntent(selected_root)
        _require(
            held.current(min(deadline, monotonic() + min(host.fence._MAX_SECONDS, 8)))
            is scope
            and not cancelled()
        )
        with studio_init_offer.terminal() as terminal:
            if terminal is None:
                return None
            answer = studio_init_offer._ask(
                terminal,
                "\nStudio Terminal review for this launch only.\n"
                f"Workspace: {scope.run[0]}\n"
                f"Project: {producer._proof.data['project']!a}\n"
                f"Root session: {intent.root}\n"
                "Enter alone declines this attempt.\n"
                "Type CREATE TERMINAL to record approval for this one attempt: ",
                deadline=deadline,
                cancelled=cancelled,
            )
            terminal.discard_typeahead()
            if answer not in (
                b"\n",
                b"\r\n",
                b"CREATE TERMINAL\n",
                b"CREATE TERMINAL\r\n",
            ):
                return None
            _require(
                held.current(
                    min(deadline, monotonic() + min(host.fence._MAX_SECONDS, 8))
                )
                is scope
                and not cancelled()
            )
            terminal.check()
            profile._budget(deadline)
            if answer in (b"\n", b"\r\n"):
                owner._terminal_review_declined = scope
                return None
        reviewed = replace(scope, terminal_intent=intent)
        frame = prepared_wire.encode(reviewed)
        _require(prepared_wire.decode(frame, plan.seal) == reviewed and not cancelled())
        profile._budget(deadline)
        return reviewed
    except (OSError, EOFError, ValueError, termios.error):
        return None


def build(held, *, deadline):
    # No installed carrier route until the original guest's creator
    # exclusion is established before native startup and held through bind.
    owner = held._owner
    if getattr(owner._owner, "_terminal_review_attempted", False):
        _require(
            getattr(owner._owner, "_terminal_review_declined", None) is held._scope
        )
        _require(workspace_control.unchanged(owner._path, owner._baseline))
    scope = held.current(deadline)
    plan = owner._plan
    _require(
        plan.native_binary == resident.NATIVE
        and scope.native_send_review is plan.native_send_review
        and scope.terminal_intent is None
    )
    frame = prepared_wire.encode(scope)
    _require(prepared_wire.decode(frame, plan.seal) == scope)
    fixture = vars(owner._owner).get(_FIXTURE_SCOPE)
    if fixture is not None:
        _require(
            type(fixture) is _FixtureStartup
            and fixture._held is None
            and scope.native_send_review is None
        )
        fixture.check(held, deadline)
    payload = _pack_payload(
        resident._source_payload(prepared=True, fixture=fixture is not None),
        fixture=fixture is not None,
    )
    _require(held.current(deadline) is scope)
    owner_data = getattr(owner, "data", None)
    version = (
        owner_data.get("opencode_version", "2.4.1")
        if isinstance(owner_data, dict)
        else "2.4.1"
    )
    version_env = (
        () if version == "2.4.1" else (f"OC_BOX_STUDIO_NATIVE_VERSION={version}",)
    )
    return _Candidate(
        (
            *owner._engine(),
            "exec",
            "-i",
            "--workdir",
            scope.cwd,
            plan.target.container_id,
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            *version_env,
            "/usr/bin/python3",
            "-I",
            "-S",
            "-B",
            "-c",
            payload,
        ),
        plan.engine_environment,
        frame,
        fixture,
    )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _TerminalPin:
    foreground: object
    root: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _TerminalBinding:
    pin: _TerminalPin
    created: object


class Custody(host.ResidentExecCustody):
    """Prepared scope delivery and native-spawn grant on one held exec."""

    _ready_protocol = prepared_wire.READY
    _protected = False
    _protected_candidate = None

    def __init__(self, owner, held, candidate):
        if __package__:
            from .web_studio_guest_terminal_issuer import ProtectedCandidate
        else:
            from web_studio_guest_terminal_issuer import ProtectedCandidate

        self._preserve_ready_interrupt = owner._startup is not None
        _require(
            type(candidate) in (_Candidate, ProtectedCandidate) and held._owner is owner
        )
        self._protected = type(candidate) is ProtectedCandidate
        self._protected_candidate = candidate if self._protected else None
        child = owner._child
        _require(tuple(child.args) == candidate.argv)
        self._held = held
        self._frame = candidate.frame
        self._fixture = candidate._fixture
        self._delivered = False
        self._startup_sqlite = None
        self._native_send_granted = None
        self._history_attempted = False
        self._restore_review = None
        self._restore_attempted = False
        self._restore_exchange = None
        self._tree_attempted = False
        self._tree_result = None
        self._retirement_attempted = False
        self._checked = None
        self._workspace_receipt = None
        self._first_terminal = None
        self._terminal_create_attempted = False
        self._terminal_uncertain = False
        self._pending_terminal_socket_client = None
        self._terminal_socket_client = None
        super().__init__(
            child,
            original_pid=child.pid,
            seal=owner._plan.seal,
            run=owner._run,
            scope=owner._plan,
            current=held.runtime,
            authority_wire=True,
        )

    def _check_read(self, deadline, ticket):
        if ticket is not None or self._ready is not None:
            super()._check_read(deadline, ticket)
            return
        # A partial startup frame has no authority. The scope send, each
        # grant, and READY adoption all recheck the full original workspace.
        _require(self._on_owner_thread())
        self._check_handles(deadline)
        fence_until = min(deadline, monotonic() + host.fence._MAX_SECONDS)
        self._run.check_exec_custody(deadline=fence_until)

    def _check_retirement_query_read(self, deadline, ticket):
        # A query fragment conveys no authority. Keep the original pipes and
        # durable ticket checked while buffering it. A matching complete
        # query still needs archive/drain authorization and the full runtime
        # and mount check immediately before its grant.
        _require(
            self._on_owner_thread() and self._ready is not None and ticket is not None
        )
        self._check_handles(deadline)
        self._run.check_exec_custody(
            deadline=deadline, identity=self._ready.identity, ticket=ticket
        )

    def _send_scope(self, prefix, deadline):
        _require(self._sequence == 1 and not self._delivered)
        expected = prepared_wire.REQUEST + self._seal
        raw = bytearray(prefix)
        while len(raw) < len(expected):
            part = self._read(len(expected) + 1 - len(raw), deadline)
            _require(part)
            raw.extend(part)
        _require(raw == expected)
        self._check(deadline, None)
        self._held._pins.check(deadline)
        self._check(deadline, None)
        _require(
            os.fpathconf(self._tx[0], "PC_PIPE_BUF") >= len(self._frame)
            and self._wait(peek=True) is None
            and not self._readable.poll(0)
        )
        host.retirement._remaining(deadline)
        _require(os.write(self._tx[0], self._frame) == len(self._frame))
        self._delivered = True

    def _authority_prefix(self, deadline, *, ticket=None, authorize=None):
        if ticket is not None:
            return super()._authority_prefix(
                deadline,
                ticket=ticket,
                authorize=authorize,
                check_query_read=self._check_retirement_query_read,
            )
        while True:
            prefix = self._read(1, deadline)
            if prefix == prepared_wire.REQUEST[:1]:
                self._send_scope(prefix, deadline)
            elif prefix == host.authority.QUERY[:1]:
                self._authorize_request(prefix, deadline, ticket=None, authorize=None)
            else:
                _require(self._delivered and self._sequence >= 3)
                return prefix

    def _grant(self, sequence, phase, ticket, deadline):
        if sequence != 2 or ticket is not None:
            return super()._grant(sequence, phase, ticket, deadline)
        if self._protected:
            _require(
                self._delivered
                and self._sequence == 1
                and self._frame.startswith(prepared_wire.TERMINAL_INTENT)
                and self._protected_candidate is not None
                and self._protected_candidate.sibling_pid > 1
                and self._protected_candidate.sibling_pidfd >= 3
            )
            watch = select.poll()
            watch.register(self._protected_candidate.sibling_pidfd, select.POLLIN)
            _require(not watch.poll(0))
        else:
            _require(
                self._delivered
                and self._sequence == 1
                and not self._frame.startswith(prepared_wire.TERMINAL_INTENT)
            )
        # This is the only grant on which the fixed guest may spawn native.
        # Re-prove the source, then let custody recheck arm and stop intent
        # before the write, all under the same short ordinary admission.
        fence_until = min(deadline, monotonic() + host.fence._MAX_SECONDS)
        with workspace_control.admission(
            self._held._owner._path,
            timeout=min(2.0, host.fence._remaining(fence_until)),
        ):
            self._check(fence_until, None)
            startup = work.prove(self._held._pins, deadline, capture=True)
            if self._fixture is not None:
                self._fixture.check(self._held, deadline)
            self._check(fence_until, None)
            self._held._pins.check(deadline)
            scope = self._held._scope
            review = scope.native_send_review
            _require(
                review is self._scope.native_send_review
                and self._frame == prepared_wire.encode(scope)
                and (review is None or self._fixture is None)
            )
            self._run.check_exec_custody(deadline=fence_until)
            self._write_grant(sequence, phase, deadline)
            self._startup_sqlite = startup
            self._native_send_granted = review

    def _ready_frame(self, raw):
        ready = super()._ready_frame(raw)
        owner = self._held._owner
        before = self._held._pins
        # Guest has already proved the exact process holds all three files.
        # Independently recheck the same allowed transition on the host.
        after = owner._prepared_resources.enter_context(
            before.reopen(deadline=self._ready_until)
        )
        supervisor._transition(
            before, after, startup=self._startup_sqlite, deadline=self._ready_until
        )
        _require(
            supervisor._same_fd(before.cwd, after.cwd)
            and supervisor._same_fd(before.home, after.home)
            and supervisor._same_fd(before.store, after.store)
        )
        after.check(self._ready_until)
        return ready

    def ready(self, *, deadline):
        self._ready_until = deadline
        return super().ready(deadline=deadline)

    def _first_terminal_decision(self, root):
        scope = self._held._scope
        owner = self._held._owner
        if not (
            self._on_owner_thread()
            and self._ready is not None
            and self._result is None
            and self._run._identity is self._ready.identity
            and type(root) is str
            and type(self._native_send_granted) is profile.NativeSendReview
            and scope.native_send_review is self._native_send_granted
            and root == self._native_send_granted.root
            and workspace_control.unchanged(owner._path, owner._baseline)
        ):
            return None
        intent = scope.terminal_intent
        if getattr(owner._owner, "_terminal_review_declined", None) is scope:
            return False if intent is None else None
        return (
            True
            if type(intent) is profile.TerminalIntent and intent.root == root
            else None
        )

    def _terminal_prepair(self, foreground, root):
        _require(
            self._first_terminal_decision(root) is True
            and foreground._first_terminal_review == root
            and foreground.allocation is None
            and foreground.pair is None
            and foreground.transport is None
            and foreground.state is None
            and foreground.sockets is None
            and foreground.browser is None
            and foreground._terminal_broker is None
            and self._held._owner._managed_gateway is None
            and self._held._owner._reviewed_gateway is None
        )

    def _terminal_exchange(
        self, foreground, record, *, deadline, pending=None, prepair_root=None
    ):
        if __package__:
            from .web_manager_foreground import _ForegroundLaunch
        else:
            from web_manager_foreground import _ForegroundLaunch

        kind = type(record)
        first = self._first_terminal
        pending_bind = (
            prepair_root is not None
            and kind is prepared_wire.TerminalBind
            and self._terminal_create_attempted
            and type(first) is _TerminalBinding
            and first.pin.foreground is foreground
            and first.pin.root == prepair_root
            and (record.pty, record.pid)
            == (first.created.pty_id, first.created.pty_pid)
        )
        _require(
            self._on_owner_thread()
            and (not self._terminal_uncertain or pending_bind)
            and (
                (
                    kind is prepared_wire.TerminalExit
                    and pending is not None
                    and prepair_root is None
                )
                or (
                    kind
                    in (
                        prepared_wire.TerminalPin,
                        prepared_wire.TerminalCreate,
                        prepared_wire.TerminalBind,
                    )
                    and type(prepair_root) is str
                    and pending is None
                )
            )
            and (kind is not prepared_wire.TerminalBind or pending_bind)
            and (
                kind is not prepared_wire.TerminalCreate
                or (
                    prepair_root == record.root
                    and self._terminal_create_attempted
                    and type(first) is _TerminalPin
                    and first.foreground is foreground
                    and first.root == record.root
                )
            )
            and not (
                self._history_attempted
                or self._restore_attempted
                or self._retirement_attempted
            )
            and self._restore_review is None
            and self._fixture is None
            and self._result is None
            and self._ready is not None
            and self._run._identity is self._ready.identity
            and type(self._native_send_granted) is profile.NativeSendReview
            and self._native_send_granted is self._held._scope.native_send_review
            and type(foreground) is _ForegroundLaunch
            and foreground._workspace_only is True
            and foreground._send_only_chat is True
            and foreground._identity is self._ready.identity
            and foreground.owner is self._held._owner._prepared_owner
            and foreground.owner.custody is self
            and type(deadline) in (int, float)
            and 0 < deadline - monotonic() <= prepared_wire.TERMINAL_SECONDS
        )
        self._terminal_uncertain = True
        path = self._held._owner._path
        identity = self._ready.identity
        retained = foreground.owner.owner._retained_studio

        def recheck():
            _require(retained._resident_launch is foreground)
            if prepair_root is not None:
                self._terminal_prepair(foreground, prepair_root)
            if pending is None:
                _require(
                    foreground.outcome is None and foreground.owner._control_withheld()
                )
            else:
                _require(foreground._resident_shutdown_current(pending))
            self._check_handles(deadline)
            self._run.check_live_borrow(identity, deadline=deadline)
            _require(self._wait(peek=True) is None and not self._readable.poll(0))

        def checkpoint():
            if pending is not None:
                # This witness takes admission itself. Keep it, and full
                # runtime inspection, outside the short writer gates.
                _require(
                    foreground._resident_work_fenced(
                        deadline=deadline, terminal_pending=pending
                    )
                    is identity
                )
            self._check_outer(deadline)
            recheck()

        @contextmanager
        def admitted():
            checkpoint()
            with (
                workspace_control.admission(
                    path, timeout=min(1, host.retirement._remaining(deadline))
                ),
                workspace_control.retirement_gate(
                    path, timeout=min(1, host.retirement._remaining(deadline))
                ),
            ):
                recheck()
                yield

        sequence = self._sequence + 1
        frame = prepared_wire.terminal_frame(record, self._seal, sequence)
        with admitted():
            _require(os.fpathconf(self._tx[0], "PC_PIPE_BUF") >= len(frame))
            _require(os.write(self._tx[0], frame) == len(frame))
        authority = host.authority
        query = authority.record(
            authority.QUERY, authority.SETTLING, self._seal, sequence
        )
        _require(self._read_history(len(query), deadline) == query)
        with admitted():
            self._write_grant(sequence, authority.SETTLING, deadline)
        created = None
        if kind is prepared_wire.TerminalCreate:
            result = self._read_history(
                prepared_wire.TERMINAL_CREATE_RESULT_SIZE, deadline
            )
            created = prepared_wire.parse_terminal_create_result(
                result, frame, self._seal, sequence
            )
        else:
            _require(
                self._read_history(prepared_wire.TERMINAL_ACK_SIZE, deadline)
                == prepared_wire.terminal_ack(self._seal, frame)
            )
        checkpoint()
        # CREATE still needs BIND; a loan-backed BIND also needs publication.
        # Keep the fence if the foreground is interrupted between stages.
        self._terminal_uncertain = created is not None or (
            kind is prepared_wire.TerminalBind
            and self._pending_terminal_socket_client is not None
        )
        return created

    def hold_terminal_socket_client(self, channel):
        """Retain one issuer-authenticated channel privately through BIND."""
        if __package__:
            from .web_studio_guest_terminal_loan import OwnerSocketClient
        else:
            from web_studio_guest_terminal_loan import OwnerSocketClient

        intent = self._held._scope.terminal_intent
        _require(
            type(channel) is OwnerSocketClient
            and type(intent) is profile.TerminalIntent
            and self._first_terminal_decision(intent.root) is True
            and self._pending_terminal_socket_client is None
            and self._terminal_socket_client is None
            and not self._terminal_create_attempted
            and not self._terminal_uncertain
            and channel._seal == self._seal
            and channel._port
            == history.native.named_native_port(self._ready.identity.endpoint)
        )
        channel.check_before_bind()
        self._pending_terminal_socket_client = channel

    def prepare_first_terminal(
        self, foreground, root, *, deadline
    ) -> _TerminalBinding | None:
        """One reviewed pre-pair create on the original authenticated pipes."""
        if __package__:
            from .web_manager_resident_terminal import NativeTerminal
        else:
            from web_manager_resident_terminal import NativeTerminal

        pending_channel = None
        try:
            _require(
                self._on_owner_thread()
                and not self._terminal_create_attempted
                and self._first_terminal is None
                and not self._terminal_uncertain
            )
            pending_channel = self._pending_terminal_socket_client
            self._terminal_prepair(foreground, root)
            self._terminal_create_attempted = True
            options = {"deadline": deadline, "prepair_root": root}
            pin = _TerminalPin(foreground, root)
            self._terminal_exchange(
                foreground, prepared_wire.TerminalPin(root), **options
            )
            self._first_terminal = pin
            created = self._terminal_exchange(
                foreground, prepared_wire.TerminalCreate(root), **options
            )
            if created is None:
                return None
            exact = NativeTerminal(
                self._ready.identity,
                root,
                created.pty,
                self._held._scope.cwd,
                created.pid,
            )
            binding = self._first_terminal = _TerminalBinding(pin, exact)
            self._terminal_exchange(foreground, created, **options)
            # Keep the post-BIND channel private until the exact
            # foreground installs this binding before any pairing.
            pending_channel = None
            return binding
        except Exception:
            return None
        finally:
            if pending_channel is not None:
                self._terminal_uncertain = True
                self._close_terminal_socket_client()

    def _close_terminal_socket_client(self):
        if __package__:
            from .web_studio_guest_terminal_loan import _defer_interrupt
        else:
            from web_studio_guest_terminal_loan import _defer_interrupt

        with _defer_interrupt():
            closed = None
            for name in ("_pending_terminal_socket_client", "_terminal_socket_client"):
                channel = getattr(self, name)
                if channel is not None:
                    try:
                        if channel is not closed:
                            channel.close()
                    except (OSError, ValueError):
                        # Keep the exact reference if even local cleanup
                        # could not be confirmed; admission stays fenced.
                        continue
                    else:
                        closed = channel
                        setattr(self, name, None)
            return (
                self._pending_terminal_socket_client is None
                and self._terminal_socket_client is None
            )

    def accept_first_terminal(self, foreground, binding, root, *, deadline):
        """Install the exact foreground binding before releasing loan custody."""
        try:
            self._terminal_prepair(foreground, root)
            channel = self._pending_terminal_socket_client
            _require(
                type(binding) is _TerminalBinding
                and binding is self._first_terminal
                and binding.pin.foreground is foreground
                and binding.pin.root == root
                and binding.created.identity is self._ready.identity
                and foreground._terminal_binding is None
                and self._terminal_socket_client is None
                and self._terminal_uncertain is (channel is not None)
            )
            self._check_outer(deadline)
            self._check_handles(deadline)
            self._run.check_live_borrow(self._ready.identity, deadline=deadline)
            _require(self._wait(peek=True) is None and not self._readable.poll(0))
            self._terminal_prepair(foreground, root)
            if channel is not None:
                channel.check_before_bind()
            host.retirement._remaining(deadline)
            if __package__:
                from .web_studio_guest_terminal_loan import _defer_interrupt
            else:
                from web_studio_guest_terminal_loan import _defer_interrupt

            with _defer_interrupt():
                foreground._terminal_binding = binding
                self._terminal_socket_client = channel
                self._pending_terminal_socket_client = None
            self._terminal_uncertain = False
            return binding
        except BaseException:
            self.abort_first_terminal(foreground)
            raise

    def abort_first_terminal(self, foreground):
        """Fence an interrupted handoff without giving up the native owner."""
        if not self._on_owner_thread():
            return False
        first = self._first_terminal
        if type(first) is _TerminalBinding and first.pin.foreground is foreground:
            self._terminal_uncertain = True
            return self._close_terminal_socket_client()
        if foreground.owner.custody is self:
            return self.abort_pending_terminal()
        return False

    def abort_pending_terminal(self):
        """Retire an unpublished loan even if foreground admission never ran."""
        if (
            self._on_owner_thread()
            and self._pending_terminal_socket_client is not None
            and self._terminal_socket_client is None
        ):
            self._terminal_uncertain = True
            return self._close_terminal_socket_client()
        return False

    def finish_first_terminal(self, binding, pending, *, deadline):
        """Return the exact worker-owned exit receipt after the guest accepts it."""
        if __package__:
            from .web_manager_resident_terminal import NativeAttempt
        else:
            from web_manager_resident_terminal import NativeAttempt

        if not (
            self._on_owner_thread()
            and not self._terminal_uncertain
            and type(binding) is _TerminalBinding
            and binding is self._first_terminal
        ):
            return None
        try:
            if __package__:
                from .web_guest_worker_drain import _NativeTerminalExit
            else:
                from web_guest_worker_drain import _NativeTerminalExit

            _require(
                type(pending) is _PendingTerminal
                and type(receipt := pending.native_exit) is _NativeTerminalExit
                and type(attempt := receipt.attempt) is NativeAttempt
                and pending.attempt is attempt
                and attempt.terminal is binding.created
                and attempt.minted_project is not None
            )
            # Worker-owned exit alone is not counted drain. Freeze the
            # authenticated loan client only after the original foreground
            # proves ingress closed and every terminal/relay activity retired.
            if __package__:
                from .web_guest_duplex_exec import _bound_socket_client
            else:
                from web_guest_duplex_exec import _bound_socket_client

            foreground = binding.pin.foreground
            identity = binding.created.identity
            _require(
                foreground._resident_work_fenced(
                    deadline=deadline, terminal_pending=pending
                )
                is identity
            )
            channel = _bound_socket_client(foreground.owner, identity)
            _require(channel is not None)
            channel.fence_for_exit()
            self._terminal_exchange(
                foreground,
                prepared_wire.TerminalExit(
                    binding.created.pty_id,
                    binding.created.pty_pid,
                ),
                deadline=deadline,
                pending=pending,
            )
            channel.close()
            self._first_terminal = pending
            return receipt
        except (KeyboardInterrupt, Exception):
            self._terminal_uncertain = True
            return None

    def _read_history(self, size, deadline):
        value = bytearray()
        while len(value) < size:
            self._check_handles(deadline)
            _require(self._wait(peek=True) is None)
            events = host.retirement._poll(self._readable, deadline).get(self._rx[0], 0)
            if not events:
                continue
            _require(events == select.POLLIN)
            try:
                part = os.read(self._rx[0], min(65536, size - len(value)))
            except BlockingIOError:
                continue
            _require(part)
            value.extend(part)
        return bytes(value)

    def _restore_pipes_current(self, review, identity, deadline):
        launch = review.launch
        _require(
            self._restore_review is review
            and launch._resident_restore is review
            and launch.owner.custody is self
            and launch._identity is identity
            and launch._resident_workers_drained()
        )
        self._check_handles(deadline)
        self._run.check_live_borrow(identity, deadline=deadline)
        _require(self._wait(peek=True) is None)

    def _restore_checkpoint(self, review, identity, deadline):
        _require(review.launch._resident_work_fenced(deadline=deadline) is identity)
        self._check_outer(deadline)
        self._restore_pipes_current(review, identity, deadline)
        _require(not self._readable.poll(0))

    def exchange_restore(self, review, *, deadline):
        """One reviewed exchange on the original pipes, before history SETTLE."""
        if __package__:
            from . import session_backups
            from .web_manager_foreground import (
                Outcome,
                _ForegroundLaunch,
                _ResidentRestoreReview,
            )
        else:
            import session_backups
            from web_manager_foreground import (
                Outcome,
                _ForegroundLaunch,
                _ResidentRestoreReview,
            )

        if (
            not self._on_owner_thread()
            or self._restore_attempted
            or self._history_attempted
            or self._retirement_attempted
            or self._ready is None
            or self._result is not None
            or self._checked is not None
            or type(review) is not _ResidentRestoreReview
            or self._restore_review is not review
            or type(launch := review.launch) is not _ForegroundLaunch
            or launch._resident_restore is not review
            or launch.outcome is not Outcome.CLOSED
            or launch.owner.custody is not self
            or launch._identity is not self._ready.identity
        ):
            return None
        if monotonic() >= review.deadline:
            review.prepared.close()
            return None
        if (
            type(deadline) not in (int, float)
            or not 0 < deadline - monotonic() <= 30
            or deadline > review.deadline
        ):
            return None
        self._restore_attempted = True
        identity = self._ready.identity
        path = self._held._owner._path
        requested = ()
        possibly_sent = []
        outcome = None
        reported_verified = ()
        contents = None
        header = None

        def recheck(until):
            self._restore_pipes_current(review, identity, until)

        def checkpoint():
            self._restore_checkpoint(review, identity, min(deadline, monotonic() + 5))

        try:
            checkpoint()
            sequence = self._sequence + 1
            header, payload = review.prepared.take(seal=self._seal, sequence=sequence)
            _, _, count = prepared_wire.parse_restore_header(
                header, self._seal, sequence
            )
            source = review.prepared.source
            _require(
                source.workspace == identity.workspace_id
                and source.directory == self._held._scope.cwd
                and source.subpath == ""
            )
            members = session_backups._decode_studio_root_requests(
                prepared_wire.verify_restore_payload(header, payload),
                member_count=count,
                workspace=source.workspace,
                project=source.project,
                directory=source.directory,
            )
            requested = tuple(row["info"]["id"] for row in members)
            contents = _RestoreContents(members)
            del members
            checkpoint()
            host.retirement._remaining(deadline)
            _require(os.write(self._tx[0], header) == len(header))
            writable = select.poll()
            writable.register(self._tx[0], select.POLLOUT)
            remaining = memoryview(payload)
            while remaining:
                # The body cannot grant any write. Preserve original exec and
                # stop checks around every bounded write on the held pipe.
                recheck(min(deadline, monotonic() + 5))
                _require(not self._readable.poll(0))
                if not host.retirement._poll(writable, deadline):
                    continue
                recheck(min(deadline, monotonic() + 5))
                _require(not self._readable.poll(0))
                host.retirement._remaining(deadline)
                try:
                    size = os.write(self._tx[0], remaining[:65536])
                except BlockingIOError:
                    continue
                _require(size > 0)
                remaining = remaining[size:]
            del payload, remaining

            while True:
                prefix = self._read_history(1, deadline)
                if prefix == prepared_wire.RESTORE_RESULT[:1]:
                    frame = prefix + self._read_history(
                        prepared_wire.RESTORE_RESULT_SIZE - 1, deadline
                    )
                    candidate, attempted, verified = prepared_wire.parse_restore_result(
                        frame, header
                    )
                    _require(
                        attempted <= len(possibly_sent)
                        and (
                            candidate is prepared_wire.RestoreOutcome.UNCERTAIN
                            or attempted == len(possibly_sent)
                        )
                        and not self._readable.poll(0)
                    )
                    checkpoint()
                    outcome, reported_verified = candidate, requested[:verified]
                    break
                _require(prefix == prepared_wire.RESTORE_QUERY[:1])
                frame = prefix + self._read_history(
                    prepared_wire.RESTORE_QUERY_SIZE - 1, deadline
                )
                ordinal = len(possibly_sent) + 1
                prepared_wire.parse_restore_query(frame, header, ordinal)
                checkpoint()
                grant = prepared_wire.restore_grant(header, ordinal)
                # Order the short, nonblocking grant against stop-intent
                # publication. Do not retain either gate across native I/O.
                with (
                    workspace_control.admission(
                        path, timeout=min(1, host.retirement._remaining(deadline))
                    ),
                    workspace_control.retirement_gate(
                        path, timeout=min(1, host.retirement._remaining(deadline))
                    ),
                ):
                    recheck(min(deadline, monotonic() + 5))
                    _require(not self._readable.poll(0))
                    host.retirement._remaining(deadline)
                    possibly_sent.append(requested[ordinal - 1])
                    _require(os.write(self._tx[0], grant) == len(grant))
        except Exception:
            pass
        finally:
            review.prepared.close()
            self._restore_exchange = _RestoreExchange(
                identity,
                requested,
                tuple(possibly_sent),
                outcome,
                reported_verified,
                contents if outcome is prepared_wire.RestoreOutcome.FULL else None,
                header if outcome is prepared_wire.RestoreOutcome.FULL else None,
            )
        return self._restore_exchange

    def _checked_workspace_history(self, receipt):
        inventory, exports = receipt.unpack()
        _require(
            type(inventory) is type(exports) is list
            and len(inventory) == len(exports) <= prepared_wire.HISTORY_REQUESTS
        )
        box, data = self._held._owner._box, self._held._owner._proof.data
        directory = self._held._scope.cwd
        seen = set()
        for row, exported in zip(inventory, exports, strict=True):
            info = history.native.web_session_info(row)
            ident = info["id"]
            _require(
                ident not in seen
                and re.fullmatch(r"ses[A-Za-z0-9_-]{1,124}", ident) is not None
                and info["location"]["directory"] == directory
                and box.opencode_compat.native(exported)
            )
            seen.add(ident)
            box.validate_session_export(exported, ident)
            _require(box.opencode_compat.directory(exported) == directory)
        _require(box.container_project(data) == directory)
        return inventory, exports

    def verify_restored_history(self, exchange, checked):
        """Check the workspace snapshot and exact fresh contents, without adopting it."""
        if (
            not self._on_owner_thread()
            or type(exchange) is not _RestoreExchange
            or exchange is not self._restore_exchange
            or exchange.outcome is not prepared_wire.RestoreOutcome.FULL
            or not exchange.requested
            or exchange.possibly_sent != exchange.requested
            or exchange.reported_verified != exchange.requested
            or type(exchange.contents) is not _RestoreContents
            or type(checked) is not CheckedHistory
            or checked.identity is not exchange.identity
            or type(checked._payload) is not bytes
            or not 0 < len(checked._payload) <= prepared_wire.HISTORY_LIMIT
        ):
            return False
        try:
            inventory, exports = self._checked_workspace_history(checked)
            exchange.contents.verify(inventory, exports)
            return True
        except Exception:
            return False

    def decode_restored_history(self, exchange, frame, payload):
        """Check the batch-bound frame and fresh contents without adopting it."""
        if (
            not self._on_owner_thread()
            or type(exchange) is not _RestoreExchange
            or exchange is not self._restore_exchange
            or exchange.outcome is not prepared_wire.RestoreOutcome.FULL
            or type(payload) is not bytes
        ):
            return None
        try:
            _require(
                prepared_wire.restore_checked_size(frame, exchange.header)
                == len(payload)
            )
            _require(
                frame == prepared_wire.restore_checked_frame(exchange.header, payload)
            )
            checked = CheckedHistory(exchange.identity, payload)
            _require(self.verify_restored_history(exchange, checked))
            return checked
        except Exception:
            return None

    def read_restored_history(self, exchange, *, deadline):
        """One batch-bound read on the original pipes. Do not adopt or finalize."""
        review = self._restore_review
        if (
            not self._on_owner_thread()
            or not self._restore_attempted
            or self._history_attempted
            or self._retirement_attempted
            or self._result is not None
            or self._checked is not None
            or review is None
            or self._ready is None
            or type(exchange) is not _RestoreExchange
            or exchange is not self._restore_exchange
            or exchange.identity is not self._ready.identity
            or exchange.outcome is not prepared_wire.RestoreOutcome.FULL
            or type(exchange.contents) is not _RestoreContents
            or not exchange.requested
            or exchange.possibly_sent != exchange.requested
            or exchange.reported_verified != exchange.requested
            or type(deadline) not in (int, float)
            or not 0 < deadline - monotonic() <= history._MAX_SECONDS
            or deadline > review.deadline
        ):
            return None
        self._history_attempted = True
        try:
            request = prepared_wire.restore_snapshot_request(exchange.header)
            self._restore_checkpoint(review, exchange.identity, deadline)
            with workspace_control.retirement_gate(
                self._held._owner._path,
                timeout=min(1, host.retirement._remaining(deadline)),
            ):
                self._restore_pipes_current(review, exchange.identity, deadline)
                _require(not self._readable.poll(0))
                host.retirement._remaining(deadline)
                _require(os.write(self._tx[0], request) == len(request))
            frame = self._read_history(prepared_wire.RESTORE_CHECKED_SIZE, deadline)
            size = prepared_wire.restore_checked_size(frame, exchange.header)
            payload = self._read_history(size, deadline)
            end = self._read_history(prepared_wire.RESTORE_CHECKED_END_SIZE, deadline)
            _require(end == prepared_wire.restore_checked_end(frame, exchange.header))
            self._restore_pipes_current(review, exchange.identity, deadline)
            _require(not self._readable.poll(0))
            checked = self.decode_restored_history(exchange, frame, payload)
            if checked is None:
                return None
            self._restore_checkpoint(review, exchange.identity, deadline)
            host.retirement._remaining(deadline)
            return checked
        except (KeyboardInterrupt, Exception):
            return None

    def checked_history(self, *, deadline, current, terminal_pending=None):
        """One resident snapshot, under the original drained foreground scope."""
        # A restore exchange may have changed the source. It must not be
        # hidden by taking a fresh ordinary snapshot after an uncertain delta.
        if (
            not self._on_owner_thread()
            or self._history_attempted
            or self._restore_attempted
        ):
            return None
        if self._restore_review is not None:
            if monotonic() >= self._restore_review.deadline:
                self._restore_review.prepared.close()
            return None
        self._history_attempted = True
        try:
            _require(
                self._ready is not None
                and self._result is None
                and self._run._identity is self._ready.identity
                and type(deadline) in (int, float)
                and 0 < deadline - monotonic() <= history._MAX_SECONDS
            )
            identity = self._ready.identity
            first = self._first_terminal
            _require(
                not self._terminal_uncertain
                and type(first) is not _TerminalBinding
                and (type(first) is not _PendingTerminal or terminal_pending is first)
                and (
                    terminal_pending is None
                    or (
                        type(terminal_pending) is _PendingTerminal
                        and terminal_pending.attempt.terminal.identity is identity
                        and web_studio_compat.is_supported_studio_version(
                            identity.version
                        )
                        and (
                            getattr(terminal_pending.attempt, "minted_project", None)
                            is None
                            or terminal_pending is first
                        )
                    )
                )
            )

            def checkpoint():
                _require(current(deadline=deadline) is identity)
                self._check_outer(deadline)
                self._run.check_live_borrow(identity, deadline=deadline)
                _require(self._wait(peek=True) is None and not self._readable.poll(0))

            checkpoint()
            request = prepared_wire.SETTLE + self._seal
            _require(os.write(self._tx[0], request) == len(request))
            for _ in range(2):
                sequence = self._sequence + 1
                authority = host.authority
                query = authority.record(
                    authority.QUERY, authority.SETTLING, self._seal, sequence
                )
                _require(self._read_history(len(query), deadline) == query)
                checkpoint()
                self._write_grant(sequence, authority.SETTLING, deadline)
            expected = prepared_wire.CHECKED + self._seal
            _require(self._read_history(len(expected), deadline) == expected)
            size = int.from_bytes(self._read_history(4, deadline), "big")
            _require(0 < size <= prepared_wire.HISTORY_LIMIT)
            receipt = CheckedHistory(
                identity, self._read_history(size, deadline), terminal_pending
            )
            self._checked_workspace_history(receipt)
            checkpoint()
            self._checked = receipt
        except (KeyboardInterrupt, Exception):
            return None
        return self._checked

    def check_session_tree(self, checked, handoff, *, deadline):
        """One optional check after CHECKED, before any retirement ticket."""
        if __package__:
            from .web_manager_workspace_actions import _ResidentArchiveHandoff
        else:
            from web_manager_workspace_actions import _ResidentArchiveHandoff

        if (
            not self._on_owner_thread()
            or self._tree_attempted
            or self._retirement_attempted
            or type(checked) is not CheckedHistory
            or checked is not self._checked
            or type(handoff) is not _ResidentArchiveHandoff
            or handoff.session_backup is None
            or not 0 < deadline - monotonic() <= prepared_wire.TREE_SECONDS
        ):
            return None
        self._tree_attempted = True
        launch = handoff.actions._launch
        identity = checked.identity

        def checkpoint():
            _require(
                launch._workspace_handoff is handoff
                and launch.owner.custody is self
                and launch._history is checked
                and launch._resident_work_fenced(
                    deadline=deadline, terminal_pending=checked._terminal_pending
                )
                is identity
            )
            self._check_outer(deadline)
            self._run.check_live_borrow(identity, deadline=deadline)
            _require(self._wait(peek=True) is None and not self._readable.poll(0))

        try:
            checkpoint()
            plan = handoff.session_backup
            request = prepared_wire.tree_request(
                prepared_wire.final_request(self._seal, checked._payload),
                plan.root,
                prepared_wire.tree_digest(plan.members),
            )
            _require(os.write(self._tx[0], request) == len(request))
            reply = self._read_history(prepared_wire.TREE_RESULT_SIZE, deadline)
            matched, path_kind = prepared_wire.parse_tree_result(
                reply, self._seal, request
            )
            if path_kind is not None:
                nonempty = path_kind is prepared_wire.TreePathKind.NONEMPTY
                _require(
                    plan.members
                    and all(
                        (type(member[4]) is str and bool(member[4]))
                        if nonempty
                        else member[4] is None
                        for member in plan.members
                    )
                )
            if matched:
                # Qualify the actual immutable exports before accepting the
                # optional pass, without retaining a second decoded snapshot.
                matched = (
                    handoff.actions._checked_backup_exports(checked, plan) is not None
                )
            checkpoint()
            self._tree_result = _SessionTreeResult(
                checked, handoff, matched, path_kind if matched else None
            )
        except (KeyboardInterrupt, Exception):
            return None
        return self._tree_result

    def retire(self, ticket, *, deadline, authorize):
        """A generic callback cannot authorize the prepared owner's EOF."""
        return host.Result.RETAIN_ORIGINAL

    def keep_workspace_history(self, checked, *, foreground, deadline):
        """Bind one checked snapshot to the original persistent workspace."""
        try:
            _require(
                self._workspace_receipt is None
                and self._result is None
                and not self._retirement_attempted
            )
            self._check_workspace_history(checked, foreground, deadline)
            _require(
                foreground._resident_work_fenced(
                    deadline=deadline, terminal_pending=checked._terminal_pending
                )
                is checked.identity
            )
            self._check_workspace_store(deadline)
            digest = hashlib.sha256(self._seal)
            digest.update(checked._payload)
            host.fence._remaining(deadline)
            self._workspace_receipt = WorkspaceHistoryReceipt(
                checked, digest.hexdigest()
            )
            return self._workspace_receipt
        except (KeyboardInterrupt, Exception):
            return None

    def _check_workspace_history(self, checked, foreground, deadline):
        # Source evidence is shared with the archive path; the two outcomes
        # cannot coexist for the same owned snapshot.
        if __package__:
            from . import web_studio_guest_host_history as archive
            from .web_manager_foreground import _ForegroundLaunch
        else:
            import web_studio_guest_host_history as archive
            from web_manager_foreground import _ForegroundLaunch

        _require(
            self._on_owner_thread()
            and type(foreground) is _ForegroundLaunch
            and foreground.owner is self._held._owner._prepared_owner
            and getattr(self, archive._CLAIM, None) is None
            and not self._restore_attempted
            and type(checked) is CheckedHistory
            and checked is foreground._history is self._checked
            and self._ready is not None
            and checked.identity is self._ready.identity
            and (
                checked._terminal_pending is None
                or foreground._resident_shutdown_current(checked._terminal_pending)
            )
        )
        self._check_handles(deadline)
        self._held._owner._local()
        host.fence._remaining(deadline)

    def _check_workspace_store(self, deadline):
        pins = self._held._pins
        pins.check_roots(deadline)
        with ExitStack() as stack:
            database, observed = profile._artifact(
                stack, pins.store, profile._DB, pins._mounts[1]
            )
            # Normal SQLite shutdown may checkpoint the WAL. Verify the
            # original database identity, not exact pre-shutdown file bytes.
            _require(
                observed[:3] == pins.evidence.database[:3]
                and observed[3] >= 100
                and profile._read(database, 16) == b"SQLite format 3\0"
                and profile._file_stamp(os.fstat(database)) == observed
            )
        host.fence._remaining(deadline)

    def _check_history_handoff(self, receipt, *, foreground, deadline):
        if type(receipt) is WorkspaceHistoryReceipt:
            _require(receipt is self._workspace_receipt)
            self._check_workspace_history(receipt.source, foreground, deadline)
            return receipt.source
        return self._check_archive_handoff(
            receipt, foreground=foreground, deadline=deadline
        )

    def retire_prepared(self, receipt, *, foreground, deadline):
        """Make one original EOF attempt after drain and verified history."""
        if __package__:
            from . import web_studio_guest_host_history as archive
            from .web_manager_foreground import _ForegroundLaunch
        else:
            import web_studio_guest_host_history as archive
            from web_manager_foreground import _ForegroundLaunch

        if (
            not self._on_owner_thread()
            or type(foreground) is not _ForegroundLaunch
            or foreground.owner is not self._held._owner._prepared_owner
            or self._retirement_attempted
            or (self._tree_attempted and self._tree_result is None)
            or self._result is not None
            or type(deadline) not in (int, float)
            or not 0 < deadline - monotonic() <= host.retirement._MAX_SECONDS
        ):
            return host.Result.RETAIN_ORIGINAL
        self._retirement_attempted = True

        def verify(until):
            checked = self._check_history_handoff(
                receipt, foreground=foreground, deadline=until
            )
            _require(foreground._resident_shutdown_current(checked._terminal_pending))
            if type(receipt) is WorkspaceHistoryReceipt:
                self._check_workspace_store(until)
            else:
                _require(
                    archive.verify_publication(
                        receipt, foreground=foreground, deadline=until
                    )
                    is receipt
                )
            return checked

        try:
            checked = verify(deadline)
            handoff = getattr(foreground, "_workspace_handoff", None)
            if getattr(handoff, "session_backup", None) is not None:
                _require(
                    type(result := self._tree_result) is _SessionTreeResult
                    and result.handoff is handoff
                    and result.source is checked
                )
            _require(
                foreground._resident_work_fenced(
                    deadline=deadline, terminal_pending=checked._terminal_pending
                )
                is checked.identity
            )
            ticket = self._run.begin_retirement(deadline=deadline)
            verify(deadline)
            self._check(deadline, ticket)
            _require(self._wait(peek=True) is None and not self._readable.poll(0))
            request = prepared_wire.final_request(self._seal, checked._payload)
            _require(os.write(self._tx[0], request) == len(request))
            expected = prepared_wire.FINAL_READY + self._seal
            while expected:
                data = self._read(len(expected), deadline, ticket=ticket)
                _require(data and expected.startswith(data))
                expected = expected[len(data) :]

            def authorize(identity, until):
                _require(verify(until) is checked and identity is checked.identity)
                return ticket

            return super().retire(ticket, deadline=deadline, authorize=authorize)
        except (KeyboardInterrupt, Exception):
            return host.Result.RETAIN_ORIGINAL

    def _check_archive_handoff(self, receipt, *, foreground, deadline):
        """Bind destination verification to the original foreground and pass."""
        _require(self._on_owner_thread())
        if __package__:
            from . import web_studio_guest_host_history as archive
        else:
            import web_studio_guest_host_history as archive

        self._check_handles(deadline)
        _require(
            type(receipt) is archive.HostHistoryReceipt
            and type(receipt._pass) is archive._Pass
            and receipt._pass is getattr(self, archive._CLAIM, None)
            and receipt._pass.receipt is receipt
            and receipt._pass.child is None
            and receipt._pass.run is foreground
            and receipt._pass.custody is self
            and self._checked is not None
            and self._checked._terminal_pending is None
            and receipt._pass.source is receipt.source is self._checked
            and self._checked.identity is self._ready.identity
        )
        self._held._owner._local()
        host.fence._remaining(deadline)
        return self._checked

    def _verify_stopped_passive(self, ticket, *, history_receipt, foreground, deadline):
        """Re-inspect only the exact positively reaped and stopped original.

        This is the post-effect verifier for a separately admitted exact stop.
        It does not stop or remove anything, treat failed inspection as
        absence, re-use running liveness, or turn the durable row into a reap.
        """
        owner = self._held._owner

        def check_custody():
            self._check_history_handoff(
                history_receipt, foreground=foreground, deadline=deadline
            )
            _require(
                self._result is host.Result.RECEIPT_RECORDED
                and self._exit_code == 0
                and owner._custody is self
                and owner._prepared_owner._same_custody()
            )
            self._held._pins.check_roots(deadline)
            self._run.check_retirement_record(ticket, deadline=deadline)

        check_custody()
        self._inspect_original_stopped(deadline)
        check_custody()
        return owner._plan.target

    def _inspect_original_stopped(self, deadline):
        """Check exact passive state independently of the durable slot phase."""
        owner = self._held._owner
        plan = owner._plan
        engine = owner._engine()
        info = runtime._inspect_one(
            owner._box,
            "container",
            plan.target.container_id,
            env=dict(plan.engine_environment),
            deadline=deadline,
            engine=engine,
        )
        state = info["State"]
        started, finished = state.get("StartedAt"), state.get("FinishedAt")
        mounts = info["Mounts"]

        def _iso_key(raw):
            m = re.search(r"\.(\d+)", raw)
            nanos = int(m[1][:9].ljust(9, "0")) if m else 0
            normalized = re.sub(r"\.\d+", "", raw, count=1)
            if normalized.endswith("Z"):
                normalized = normalized[:-1] + "+00:00"
            return (datetime.fromisoformat(normalized), nanos)

        _require(
            info.get("Id") == plan.target.container_id
            and started == plan.target.started_at
            and runtime._match(runtime._STARTED, finished)
            and finished != started
            and _iso_key(finished) >= _iso_key(started)
            and state.get("Status") in ("exited", "stopped")
            and state.get("Running") is False
            and state.get("Paused") is False
            and state.get("Restarting") is False
            and type(state.get("Pid")) is int
            and state["Pid"] == 0
            and type(state.get("ConmonPid", 0)) is int
            and state.get("ConmonPid", 0) == 0
            and info["HostConfig"].get("Privileged") is False
            and passive_workspace_mounts(owner._box, owner._proof.data, info)
            == self._held._mounts[0]
            and len(mounts) == 2
            and all(item.get("RW") is True for item in mounts)
        )
        _require(owner._engine() == engine)
        return finished
