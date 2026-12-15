"""Protected operations on the placed original prepared supervisor.

The ordinary packed entry cannot enter this module. A protected issuer must
first prove the original backing, pre-exec placement, startup-input closure
and creator exclusion, then deliver the normal prepared authority pipes.
The issuer's confirmed parked OCI install must also be bound to this
supervisor. Local readbacks cannot replace that confirmation.
"""

from contextlib import ExitStack
import os
from pathlib import Path
import resource
import select
import signal
import socket
import subprocess
from time import monotonic

if __package__:
    from . import studio_terminal_placement as placement_mod
    from . import studio_terminal_shell_view as shell_view
    from . import web_studio_guest_prepared_supervisor as supervisor
    from . import web_studio_guest_terminal_oci as oci
    from . import web_studio_guest_terminal_oci_load as oci_load
    from . import web_studio_guest_terminal_loan as loan
    from . import web_studio_guest_terminal_peer as peer
    from . import web_studio_guest_terminal_sibling as sibling
else:
    import studio_terminal_placement as placement_mod
    import studio_terminal_shell_view as shell_view
    import web_studio_guest_prepared_supervisor as supervisor
    import web_studio_guest_terminal_oci as oci
    import web_studio_guest_terminal_oci_load as oci_load
    import web_studio_guest_terminal_loan as loan
    import web_studio_guest_terminal_peer as peer
    import web_studio_guest_terminal_sibling as sibling


prepared = supervisor.prepared
wire = supervisor.prepared_wire
history = supervisor.history
resident = supervisor.resident
terminal = supervisor.terminal_exit
_require = prepared._require


def _confirmed_oci_state():
    """Refuse until a qualified protected carrier binds the local readbacks."""
    # The private OCI exchange can authenticate the issuer's confirmation,
    # but no approved carrier supplies the creation-time crun observation
    # or binds the exchange to this supervisor's independent exec gate.
    raise oci.TerminalOCIError()


class _PlacedSupervisor(supervisor._Supervisor):
    """Reuse checked exports and finalization with the sibling process fence."""

    _placed = None

    def _live_history_source(self, *, terminal=None):
        _require(type(self._placed) is _PlacedPrepared and terminal is None)
        return self._placed._live_history_source()

    def finish_terminal_owner(self, server):
        """Finish the placed lifecycle on the issuer's original pipes and loan."""
        # The issuer invokes this only in its existing retain-on-uncertainty
        # owner lifecycle; this method does not close native stdin on refusal.
        placed = self._placed
        _require(
            type(placed) is _PlacedPrepared
            and type(server) is loan.OwnerSocketServer
            and server._peer is placed._peer
            and server._seal == self.authority._seal
            and placed._loan_server is None
            and placed._bound is None
            and placed._exited is None
            and self.authority._held is self.entry
        )
        try:
            loan_fd, host_pidfd = server.fileno(), server._pidfd
            _require(min(loan_fd, host_pidfd) >= 3 and loan_fd != host_pidfd)
            channel_pins = tuple(os.fstat(fd) for fd in (loan_fd, host_pidfd))

            def unspent_loan():
                _require(
                    server.fileno() == loan_fd
                    and server._pidfd == host_pidfd
                    and not server._serial
                    and not server._fenced
                    and all(
                        os.path.samestat(os.fstat(fd), stamp)
                        for fd, stamp in zip(
                            (loan_fd, host_pidfd), channel_pins, strict=True
                        )
                    )
                )
                server.check_exit()

            if placed._bound is None:
                # Nothing reads the loan requests before BIND ACK.
                idle = select.poll()
                idle.register(self.authority._rx[0], select.POLLIN)
                idle.register(self.authority._tx[0], 0)
                idle.register(loan_fd, select.POLLIN)
                idle.register(host_pidfd, select.POLLIN)
                while placed._bound is None:
                    idle.poll(250)
                    deadline = monotonic() + wire.TERMINAL_SECONDS
                    unspent_loan()
                    if not self.authority._events(deadline):
                        continue
                    prefix = os.read(self.authority._rx[0], 1)
                    _require(
                        prefix
                        in (
                            wire.TERMINAL_PIN[:1],
                            wire.TERMINAL_CREATE[:1],
                            wire.TERMINAL_BIND[:1],
                        )
                    )
                    placed.serve_terminal_frame(
                        prefix, deadline=deadline, before_bind_ack=unspent_loan
                    )
            witness = placed.wait_for_terminal_exit(server, channel_pins)
        except BaseException:
            self.authority._lost = True
            server.close()
            raise
        self.authority.wait_for_retirement()
        expected = placed.checked_history(deadline=monotonic() + history._MAX_SECONDS)
        self.authority.wait_for_retirement()
        self._finalize_or_check_tree(
            expected, monotonic() + resident.retirement._MAX_SECONDS
        )
        self.authority.wait_for_retirement()
        result = placed.retire_checked(
            witness, deadline=monotonic() + resident.retirement._MAX_SECONDS
        )
        if (
            result.delivery is resident.control.Delivery.WRITTEN_WITHOUT_ACK
            and not self.authority._interrupted
        ):
            return 0
        return None


class _LivePreparedFiles:
    """Readiness pins of one native child, reused at write and ACK boundaries."""

    def __init__(self, owner, identity):
        self._owner, self._identity = owner, identity
        self._scope, self._entry, self._authority = (
            owner._scope,
            owner.entry,
            owner.authority,
        )
        self._child, self._native = owner.child, owner.native
        self._held = owner.ready_profile
        self.store = Path(self._scope.home) / ".local/share/opencode"
        self._sqlite = tuple(os.fstat(fd) for fd in self._held.sqlite)
        self._output = select.poll()
        self._output.register(self._entry._startup._rx[0], select.POLLIN)

    def check(self, candidate, deadline):
        owner, held = self._owner, self._held
        _require(
            owner.authority is self._authority
            and candidate is self._identity is self._authority._identity
            and owner._scope is self._scope
            and owner.entry is self._entry is self._authority._held
            and owner.child is self._child
            and owner.native == self._native
            and owner.ready_profile is held
            and not self._output.poll(0)
        )
        held.check_roots(deadline)
        with ExitStack() as pins:
            fd = prepared._absolute(pins, self.store, deadline)
            _require(supervisor._same_fd(held.store, fd))
            for attempt in range(4):
                stamps = []
                for name, original in zip(prepared._SQLITE, self._sqlite, strict=True):
                    now = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    _require(
                        os.path.samestat(original, now)
                        and original.st_mode == now.st_mode
                    )
                    stamps.append(prepared._file_stamp(now))
                try:
                    supervisor._native_files(
                        held,
                        self._child,
                        self._identity.pid,
                        self._native,
                        stamps,
                        deadline,
                    )
                    break
                except prepared.PreparedProfileError:
                    if attempt == 3:
                        raise
                    changed = False
                    for name, original, before in zip(
                        prepared._SQLITE, self._sqlite, stamps, strict=True
                    ):
                        after = os.stat(name, dir_fd=fd, follow_symlinks=False)
                        _require(
                            os.path.samestat(original, after)
                            and original.st_mode == after.st_mode
                        )
                        if prepared._file_stamp(after) != before:
                            changed = True
                    if not changed:
                        raise
        _require(not self._output.poll(0))
        return self


class _PlacedEntry(supervisor._PreparedEntry):
    def __init__(self, placed, password):
        super().__init__(placed.owner, password)
        self._placed = placed
        self._peer_password = password

    def _startup_current(self, deadline):
        # Use the same stdout checkpoint and original authority query as the
        # prepared entry. PID 1 here is the supervisor, never an idle init.
        current = supervisor.entry.ResidentGuestEntry._startup_current
        if current(self, deadline) is not self._startup_scope:
            return None
        identity = self._startup.identity
        if identity is not None and not self.verified:
            placed = self._placed
            owner = placed.owner
            placed._placement(identity.pid, deadline=deadline)
            owner.ready_profile = supervisor._verify_ready(
                owner._pins,
                owner.profile,
                owner.child,
                identity.pid,
                owner.native,
                deadline,
                startup=owner._startup_sqlite,
            )
            password, self._peer_password = self._peer_password, None
            placed._peer = owner._pins.enter_context(
                peer.pin_original_peer(
                    owner.child, identity, owner.native, password, deadline=deadline
                )
            )
            placed._listener = placed._socket_census(identity, deadline)
            resident._no_system_config()
            placed._placement(identity.pid, deadline=deadline)
            placed._native_selection(identity, deadline)
            if current(self, deadline) is not self._startup_scope:
                return None
            self.verified = True
        return self._startup_scope


class _PlacedFirstTerminal(terminal._FirstTerminal):
    """The exact shell and daemon census in the original sibling PID view."""

    def __init__(self, placed, native, deadline):
        owner = placed.owner
        self._placed, self._identity, self._selected_root = placed, native, placed.root
        self._baseline = {1, native.pid}
        self._passive = ()
        self._resources = owner._pins
        self._native = terminal._Process(self._resources, native.pid)
        _require(
            self._native._stamp[0] == 1 == os.getpid()
            and os.path.samestat(os.fstat(owner.native), self._native._exe)
        )
        self._census(self._baseline, deadline)
        self._attempted = self._only_daemon = False
        self._exit_attempted = self._normal_exit = False
        self._shell = self._daemon = None

    def _census(self, expected, deadline):
        self._native.current()
        self._placed._placement(*sorted(expected - {1}), deadline=deadline)
        self._native.current()

    def _capture_graph(self, daemon, shell, deadline):
        self._census(self._baseline | {daemon.pid, shell.pid}, deadline)
        super()._capture_graph(daemon, shell, deadline)

    def loan_processes(self, *, deadline):
        """Check either exact live tree or exact daemon after the shell is reaped."""
        daemon, shell = self._daemon, self._shell
        if shell.gone():
            daemon.current()
            self._census(self._baseline | {daemon.pid}, deadline)
            daemon.current()
            shell.reaped()
            return (daemon.pid,)
        self._capture_graph(daemon, shell, deadline)
        return daemon.pid, shell.pid

    def check_after_owner_eof(self, monitor, *, deadline, current):
        _require(
            self._normal_exit
            and self._only_daemon
            and current(deadline) is self._identity
        )
        self._shell.reaped()
        self._placed._sibling.reap_adopted_daemon(
            self._daemon, self._native, monitor, deadline=deadline
        )
        self._placed._placement(deadline=deadline)
        _require(current(deadline) is self._identity)


class _PlacedPrepared:
    """The one direct child and CREATE/BIND on the original authority pipes."""

    _terminal_placement = None

    def __init__(
        self,
        owner,
        local,
        shell,
        bun_cache,
        *,
        deadline,
        confirmed_oci=None,
        terminal_placement=None,
    ):
        if confirmed_oci is None:
            active_lsms, original_speculation = _confirmed_oci_state()
        else:
            if type(confirmed_oci) is not oci_load._ConfirmedOCIState:
                raise oci.TerminalOCIError()
            active_lsms, original_speculation = confirmed_oci.consume()
        _require(
            terminal_placement is None
            or type(terminal_placement) is placement_mod._TerminalPlacement
        )
        _require(
            type(owner) is _PlacedSupervisor
            and owner._placed is None
            and type(local) is sibling._LocalSibling
            and type(shell) is shell_view._ShellView
            and type(bun_cache) is shell_view._BunCache
            and type(owner.authority) is prepared.GuestAuthority
            and type(scope := owner._scope) is prepared.PreparedScope
            and type(intent := scope.terminal_intent) is prepared.TerminalIntent
            and type(review := scope.native_send_review) is prepared.NativeSendReview
            and review.root == intent.root
            and owner._fixture is False
            and owner.profile is local._profile is shell._profile
            and owner.profile._paths == (scope.cwd, scope.home)
            and owner.profile.evidence == scope.evidence
            and owner.authority._seal == scope.seal
            and owner.authority._sequence == 2
            and owner.authority._spawn_checked is True
            and owner.authority._held is owner.authority._identity is None
            and type(owner.child) is subprocess.Popen
            and owner.entry is None
            and type(owner._startup_sqlite) is prepared._SQLiteContent
            and owner._startup_sqlite.pins is owner.profile
            and owner._attempted is True
            and resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and signal.getsignal(signal.SIGINT) == owner._interrupt
        )
        self.owner, self._scope, self.root = owner, scope, review.root
        self._sibling, self._active_lsms, self._shell = local, active_lsms, shell
        self._original_speculation = original_speculation
        self._bun_cache = bun_cache
        self._terminal_placement = terminal_placement
        self._peer = self._listener = self._requests = self._terminal = None
        self._source = None
        self._created = self._project = None
        self._create_quiet = None
        self._create_attempted = self._bind_attempted = False
        self._quiet_endpoint = None
        self._bound = None
        self._exited = None
        self._loan_server = None
        self._loan_drained = False
        self._retirement_attempted = False
        self._placement(owner.child.pid, deadline=deadline)
        owner._placed = self

    def _placement(self, *children, deadline):
        _require(
            self.owner._scope is self._scope
            and self.owner.profile is self._sibling._profile is self._shell._profile
        )
        try:
            oci.verify_placed_restrictions(
                self._sibling,
                self._active_lsms,
                *children,
                speculation=self._original_speculation,
                deadline=deadline,
            )
        except oci.TerminalOCIError:
            self._active_lsms = None
            raise
        _require(
            self._bun_cache.check_placed(self._shell, self._sibling, deadline=deadline)
            is self._bun_cache
            and socket.if_nameindex() == [(1, "lo")]
        )

    def _native_selection(self, identity, deadline):
        # The issuer must already enforce the pre-exec environment. This
        # bounded kernel readback does not retroactively authorize startup.
        selected = self._shell.shared_executables(deadline=deadline)
        _require(
            os.path.samestat(os.fstat(selected.native), os.fstat(self.owner.native))
        )
        raw = prepared._read_proc(identity.pid, "environ")
        _require(raw.endswith(b"\0"))
        entries = raw[:-1].split(b"\0")
        for key, value in (
            (b"BUN_TMPDIR", shell_view._BUN_CACHE_PATH),
            (b"OPENCODE_PTY_BIN", selected.daemon_path),
        ):
            prefix = key + b"="
            _require(
                [item for item in entries if item.startswith(prefix)]
                == [prefix + os.fsencode(value)]
            )
        self._bun_cache.check_loaded(identity.pid, self._sibling, deadline=deadline)

    def observe_ready(self, password, *, deadline):
        """Adopt an existing direct child; there is no native spawn in this module.

        A future issuer must prove the initial ELF view, embedded cache and
        executable startup policy before it can pass the exact child here.
        """
        owner, authority = self.owner, self.owner.authority
        _require(
            owner._attempted
            and owner.entry is authority._held is authority._identity is None
            and authority._sequence == 2
            and authority._spawn_checked
            and not authority._events(deadline)
        )
        self._placement(owner.child.pid, deadline=deadline)
        owner.entry = authority._held = _PlacedEntry(self, password)
        _require(
            owner.entry.ready(deadline=deadline)
            is supervisor.entry.Readiness.WRITTEN_WITHOUT_ACK
            and owner.entry.verified
            and type(self._peer) is peer._OriginalTerminalPeer
        )
        identity = authority._identity = owner.entry._startup.identity
        self._source = _LivePreparedFiles(owner, identity)
        self._quiet_endpoint = {"url": identity.url, "password": password}
        return identity

    def _ready(self, *extra, deadline, check_placement=True):
        owner = self.owner
        authority = owner.authority
        identity = authority._identity
        _require(
            type(identity) is history.startup.NativeIdentity
            and owner.entry is authority._held
            and owner.entry._startup.identity is identity
            and owner.entry.verified
            and owner.entry._outer_live(deadline, quiet=True)
            and not authority._events(deadline)
        )
        supervisor._child_alive(owner.child, identity.pid, deadline)
        if check_placement:
            self._placement(identity.pid, *extra, deadline=deadline)
        resident._no_system_config()
        self._native_selection(identity, deadline)
        _require(type(self._source) is _LivePreparedFiles)
        self._source.check(identity, deadline)
        return identity

    def _grant(self, deadline):
        grant = object()
        authority = self.owner.authority
        _require(authority._ask(supervisor.SETTLING, grant, deadline) is grant)

    def _socket_census(self, identity, deadline):
        port = history.native.named_native_port(identity.url)
        return supervisor._terminal_socket_census(identity.pid, port, deadline)

    @property
    def _route(self):
        return f"/api/experimental/session/{self.root}/terminal"

    def _before_create_dispatch(self, deadline):
        quiet = self._create_quiet
        _require(type(quiet) is history._DataVersion)
        self._ready(deadline=deadline)
        quiet(deadline)

    def pin_before_create(self, *, deadline):
        """Handle the original one-shot Terminal PIN frame."""
        _require(self._terminal is self._requests is None)
        self._grant(deadline)
        identity = self._ready(deadline=deadline)
        self._requests = self._peer.first_terminal_requests(
            self.root,
            self._scope.cwd,
            before_dispatch=self._before_create_dispatch,
        )
        _require(self._requests("GET", self._route, deadline=deadline) == {"data": []})
        self._terminal = _PlacedFirstTerminal(self, identity, deadline)
        self._ready(deadline=deadline)

    def _root_project(self, *, deadline):
        row = supervisor._native_terminal_data(
            self._requests("GET", f"/api/session/{self.root}", deadline=deadline)
        )
        _require(
            type(row) is dict
            and row.get("id") == self.root
            and "parentID" not in row
            and "subpath" not in row
            and row.get("location") == {"directory": self._scope.cwd}
            and type(project := row.get("projectID")) is str
            and supervisor._PROJECT_ID.fullmatch(project) is not None
            and type(times := row.get("time")) is dict
            and "archived" not in times
            and all(
                type(times.get(key)) in (int, float) and 0 <= times[key] <= 2**53 - 1
                for key in ("created", "updated")
            )
        )
        return project

    def create(self, *, deadline):
        """Dispatch at most one stock CREATE using the same authenticated socket."""
        _require(self._terminal is not None and not self._create_attempted)
        self._create_attempted = True
        identity = self._ready(deadline=deadline)
        request, route = self._requests, self._route
        store = Path(self._scope.home) / ".local/share/opencode"
        project = None

        def fenced(candidate, until):
            _require(candidate is identity is self._ready(deadline=until))
            return identity

        def empty(_read):
            nonlocal project
            history.native.history_source_quiet(request, deadline=deadline, exact=True)
            project = self._root_project(deadline=deadline)
            for path, expected in (
                (f"/api/session/{self.root}/inbox", []),
                (route, []),
                (route + "/read", None),
            ):
                _require(request("GET", path, deadline=deadline) == {"data": expected})

        # Keep the existing SQLite/activity witness and separately constrain
        # the selected root reads and sole POST to the pinned TCP peer.
        with ExitStack() as pins:
            quiet = history.observe_quiet(
                identity,
                self._quiet_endpoint,
                store,
                fenced=fenced,
                deadline=deadline,
                during=empty,
                _retain=pins,
            )
            self._grant(deadline)
            fenced(identity, deadline)
            if type(quiet) is not history._DataVersion or project is None:
                return None
            quiet(deadline)
            _require(self._socket_census(identity, deadline) == self._listener)
            self._create_quiet = quiet
            try:
                created = supervisor._native_terminal_record(
                    supervisor._native_terminal_data(
                        request("POST", route, deadline=deadline)
                    ),
                    self.root,
                    self._scope.cwd,
                )
            finally:
                self._create_quiet = None
        self._project = project
        self._terminal.capture(created.pid, deadline=deadline)
        self._check_capture(created, deadline=deadline)
        self._created = created
        return created

    def bind(self, record, *, deadline):
        """Recheck the original shell; only a written ACK makes BIND current."""
        _require(
            not self._bind_attempted
            and self._created is not None
            and type(record) is wire.TerminalBind
            and record == self._created
        )
        self._bind_attempted = True
        self._grant(deadline)
        self._check_capture(record, deadline=deadline)
        return self._terminal

    def _check_capture(self, record, *, deadline):
        witness = self._terminal
        extras = witness._daemon.pid, witness._shell.pid
        identity = self._ready(*extras, deadline=deadline)
        witness._capture_graph(witness._daemon, witness._shell, deadline)
        history._exact_native(identity, self._requests, deadline)
        route = self._route
        listing = supervisor._native_terminal_data(
            self._requests("GET", route, deadline=deadline)
        )
        detail = supervisor._native_terminal_data(
            self._requests(
                "GET",
                f"/api/experimental/persistent-pty/{record.pty}",
                deadline=deadline,
            )
        )
        _require(
            type(listing) is list
            and len(listing) == 1
            and supervisor._native_terminal_record(
                listing[0], self.root, self._scope.cwd
            )
            == supervisor._native_terminal_record(detail, self.root, self._scope.cwd)
            == record
            and self._requests("GET", route + "/read", deadline=deadline)
            == {"data": None}
            and self._root_project(deadline=deadline) == self._project
        )
        self._shell.check_selected_daemon(witness._daemon, deadline=deadline)
        shell_view.check_first_shell(witness._shell, self._shell, deadline=deadline)
        if self._terminal_placement is not None:
            self._terminal_placement.check_pty(
                witness._daemon, witness._shell, deadline=deadline
            )
        witness._capture_graph(witness._daemon, witness._shell, deadline)
        _require(self._ready(*extras, deadline=deadline) is identity)

    def observe_exit(self, record, *, deadline):
        """Consume the original host's drained, attached exit proof once."""
        _require(
            type(self._loan_server) is loan.OwnerSocketServer
            and self._loan_server._fenced
            and type(self._bound) is wire.TerminalBind
            and type(record) is wire.TerminalExit
            and (record.pty, record.pid) == (self._bound.pty, self._bound.pid)
        )
        self._bound = None
        self._loan_server.check_exit()
        self._grant(deadline)
        witness = self._terminal
        identity = self._ready(witness._daemon.pid, deadline=deadline)
        history._exact_native(identity, self._requests, deadline)
        witness.observe_normal_exit(record.pid, deadline=deadline)
        _require(self._ready(witness._daemon.pid, deadline=deadline) is identity)
        self._loan_server.check_exit()
        self._exited = witness
        return witness

    def serve_terminal_frame(self, prefix, *, deadline, before_bind_ack=None):
        """Consume one typed frame on the original main-thread authority pipes."""
        owner, authority = self.owner, self.owner.authority
        _require(
            type(owner.entry) is _PlacedEntry
            and owner.entry is authority._held
            and owner.entry._placed is self
            and prefix
            in (
                wire.TERMINAL_PIN[:1],
                wire.TERMINAL_CREATE[:1],
                wire.TERMINAL_BIND[:1],
                wire.TERMINAL_EXIT[:1],
            )
            and not owner._final_ready
            and owner._history_witness is None
        )
        seal = authority._seal
        frame = prefix + authority._read(wire.TERMINAL_SIZE - 1, deadline)
        record = wire.parse_terminal_frame(frame, seal, authority._sequence + 1)
        kind = type(record)
        exited = None
        if kind in (wire.TerminalPin, wire.TerminalCreate):
            _require(record.root == self.root)
        if kind is wire.TerminalPin:
            self.pin_before_create(deadline=deadline)
        elif kind is wire.TerminalCreate:
            created = self.create(deadline=deadline)
        elif kind is wire.TerminalBind:
            self.bind(record, deadline=deadline)
        else:
            exited = self.observe_exit(record, deadline=deadline)
        result = (
            wire.terminal_create_result(frame, seal, authority._sequence, created)
            if kind is wire.TerminalCreate
            else wire.terminal_ack(seal, frame)
        )
        if kind is wire.TerminalBind:
            _require(callable(before_bind_ack))
            captured = self._terminal
            self._shell.check_selected_daemon(captured._daemon, deadline=deadline)
            self._ready(captured._daemon.pid, captured._shell.pid, deadline=deadline)
        if kind is wire.TerminalExit:
            self._loan_server.check_exit()
        _require(not authority._events(deadline))
        if kind is wire.TerminalBind:
            before_bind_ack()
        if kind is wire.TerminalExit:
            # From here the fenced channel has no remaining work. Close on
            # the guest side before publishing ACK, so a host receiving it
            # can close without racing the final guest channel check.
            self._loan_server.close()
            _require(not authority._events(deadline))
        _require(os.write(authority._tx[0], result) == len(result))
        if kind is wire.TerminalBind:
            self._bound = record
        return exited

    def wait_for_terminal_exit(self, server, channel_pins):
        """Enter only after BIND ACK; prioritize authority over socket borrows."""
        owner = self.owner
        authority = owner.authority
        _require(
            type(server) is loan.OwnerSocketServer
            and server._peer is self._peer
            and server._seal == authority._seal
            and server._pidfd is not None
            and not server._fenced
            and server._serial == 0
            and self._loan_server is None
            and type(self._bound) is wire.TerminalBind
            and self._bound == self._created
            and type(terminal_witness := self._terminal) is _PlacedFirstTerminal
            and owner._placed is self
            and authority._held is owner.entry
        )
        self._loan_server = server

        def current(deadline):
            _require(
                self._loan_server is server
                and owner._placed is self
                and self._bound == self._created
                and self._terminal is terminal_witness
                and type(self._bound) is wire.TerminalBind
            )
            extras = terminal_witness.loan_processes(deadline=deadline)
            self._shell.check_selected_daemon(
                terminal_witness._daemon, deadline=deadline
            )
            _require(
                self._ready(*extras, deadline=deadline, check_placement=False)
                is terminal_witness._identity
            )
            _require(
                server.fileno() == descriptor
                and server._pidfd == watch
                and not lifetime.poll(0)
                and not authority._events(deadline)
            )

        try:
            control, output = authority._rx[0], authority._tx[0]
            descriptor, watch = server.fileno(), server._pidfd
            _require(len({control, output, descriptor, watch}) == 4 and descriptor >= 3)
            _require(
                all(
                    os.path.samestat(os.fstat(fd), stamp)
                    for fd, stamp in zip((descriptor, watch), channel_pins, strict=True)
                )
            )
            poller = select.poll()
            for fd in (control, descriptor, watch):
                poller.register(fd, select.POLLIN)
            poller.register(output, 0)
            lifetime = select.poll()
            lifetime.register(watch, select.POLLIN)
            lifetime.register(output, 0)
            while True:
                events = dict(poller.poll(250))
                deadline = monotonic() + wire.TERMINAL_SECONDS
                _require(
                    server.fileno() == descriptor
                    and server._pidfd == watch
                    and not events.get(watch)
                    and not events.get(output)
                )
                if authority._events(deadline):
                    server.fence_for_exit()
                    prefix = os.read(control, 1)
                    _require(prefix == wire.TERMINAL_EXIT[:1])
                    exited = self.serve_terminal_frame(prefix, deadline=deadline)
                    _require(exited is terminal_witness is self._exited)
                    self._loan_drained = True
                    return exited
                if events.get(descriptor):
                    _require(events[descriptor] == select.POLLIN)
                    server.serve_next(deadline=deadline, current=current)
        except BaseException:
            authority._lost = True
            server.close()
            raise

    def _live_history_source(self):
        owner, witness = self.owner, self._exited
        _require(
            type(witness) is _PlacedFirstTerminal
            and self._terminal is witness
            and self._loan_drained
            and owner._placed is self
        )
        identity, held = owner.authority._identity, owner.ready_profile
        store = self._source.store

        def source_stamp(deadline):
            with ExitStack() as pins:
                fd = prepared._absolute(pins, store, deadline)
                _require(supervisor._same_fd(held.store, fd))
                return (
                    held.companions(fd, deadline),
                    tuple(
                        prepared._file_stamp(os.fstat(item)) for item in held.sqlite[:2]
                    ),
                )

        def fenced(candidate, deadline):
            _require(candidate is identity)
            _require(self._ready(witness._daemon.pid, deadline=deadline) is identity)
            witness.check_history(identity, deadline=deadline)
            return identity

        return identity, store, source_stamp, fenced

    def checked_history(self, *, deadline, prefix=b""):
        """Use the prepared export and finalization frames on the same pipes."""
        owner, witness = self.owner, self._exited
        _require(
            type(witness) is _PlacedFirstTerminal
            and witness is self._terminal
            and self._loan_drained
            and owner._history_witness is owner._terminal_history is None
            and not owner._final_ready
        )
        # There is no general GET tunnel on the protected Terminal request
        # lane. Its existing exact read-only inventory must agree with the
        # shell/daemon proof before beginning the ordinary checked export.
        _require(self._requests("GET", self._route, deadline=deadline) == {"data": []})
        expected = owner._checked_history(
            self._quiet_endpoint["password"], deadline, prefix=prefix
        )
        owner._terminal_history = witness
        self._quiet_endpoint = None
        return expected

    def retire_checked(self, witness, *, deadline):
        """Retire through the original monitor after the checked history handoff."""
        owner, authority = self.owner, self.owner.authority
        _require(
            not self._retirement_attempted
            and type(owner.entry) is _PlacedEntry
            and owner.entry is authority._held
            and owner.entry._placed is self
            and owner.entry._startup.identity is authority._identity
            and witness is self._terminal
            and type(witness) is _PlacedFirstTerminal
            and self._loan_drained
            and type(owner._history_witness) is history._DataVersion
            and owner._final_ready
            and owner._terminal_history is witness
        )
        self._retirement_attempted = True
        # The retained entry owns stdin and wait status. Its existing
        # retirement callback checks the source before EOF, then invokes
        # this witness to reap only the adopted stock daemon.
        witness.check_history(authority._identity, deadline=deadline)
        return owner.entry.retire(deadline=deadline)
