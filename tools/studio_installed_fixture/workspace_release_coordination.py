"""Fixture-only custody of one primary workspace projection for a later child.

The pinned exercise supplies the independently verified scope and launches each
installed foreground directly, with its one inherited descriptor. This seam
does not launch a child or replace any installed entry, provider, or Send gate.
After both Send channels retire, the primary child publishes from the actual
closed witness and installed result. The exercise collects that packet and
reaps the same primary before loaning the repeat fd. The repeat foreground
requests it from the bound parent only after its own live scope is established.
The repeat observer consumes a process-local receipt once, then independently
compares the received digests with native readback before arming.
"""

from contextlib import contextmanager, suppress
from dataclasses import dataclass, fields
from hashlib import sha256
import json
import os
import re
import select
import socket
import struct
from threading import current_thread, main_thread
from time import monotonic
from weakref import WeakKeyDictionary

from . import send_coordination as send


_PRIMARY = ("primary", "primary_original_open_code")
_SHA = re.compile(r"[0-9a-f]{64}")
_PROJECTION = {
    "workspace_sha256",
    "container_sha256",
    "root_sha256",
    "generation_sha256",
    "started_at_sha256",
    "scope_sha256",
    "history_sha256",
    "history_count",
    "event_id_sha256s",
    "event_sequence",
    "receipts",
}
_RECEIPT = ("user_id_sha256", "assistant_id_sha256")
_RELEASE = b"OWR1P"
_REQUEST = b"OWR1R"
_LIMIT = 3072
# One case fits within the external runner's 35-minute batch limit. One
# absolute deadline spans both owners; neither launch renews it.
_MAX_SECONDS = 35 * 60
_SCOPE = "workspace-release-scope-unverified"
_WIRE = "workspace-release-channel-unverified"
_REAP = "workspace-release-primary-reap-unverified"
_ISSUED = WeakKeyDictionary()


class WorkspaceReleaseRefused(ValueError):
    """Fixed refusal category, without a payload or private process data."""


def _require(ok, category=_WIRE):
    if not ok:
        raise WorkspaceReleaseRefused(category)


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _digest(value):
    _require(type(value) is str and 0 < len(value) <= 128 and value.isascii(), _SCOPE)
    return sha256(value.encode("ascii")).hexdigest()


def _deadline(value):
    now = monotonic()
    _require(type(value) in (float, int) and now < value <= now + _MAX_SECONDS)


@dataclass(frozen=True, slots=True, repr=False)
class ReleaseScope:
    """Digests fixed independently by the verified candidate and case binding.

    The source is the frozen candidate and the admission is this exact batch.
    No scope value may be discovered from either child's release packet.
    """

    source_sha256: str
    admission_sha256: str
    workspace_sha256: str
    container_sha256: str
    root_sha256: str

    def __post_init__(self):
        _require(all(map(_sha, self._wire())), _SCOPE)

    def _wire(self):
        return [getattr(self, field.name) for field in fields(self)]

    def _matches(self, identity, root):
        return (
            self.workspace_sha256 == _digest(identity.workspace_id)
            and self.container_sha256 == _digest(identity.container_id)
            and self.root_sha256 == _digest(root)
        )


@dataclass(frozen=True, slots=True, repr=False)
class _PrimaryProjection:
    scope: ReleaseScope
    generation_sha256: str
    started_at_sha256: str
    native_scope_sha256: str
    history_sha256: str
    history_count: int
    event_id_sha256s: tuple[str, ...]
    event_sequence: int
    native_ids: tuple[tuple[str, str], ...]  # ordered Chat, Original OpenCode
    provider_receipt_sha256s: tuple[str, str]


class ReceivedWorkspaceRelease:
    """Opaque one-use receipt. Only the authenticated child can enroll it."""

    __slots__ = ("__weakref__",)


@dataclass(frozen=True, slots=True, repr=False)
class RepeatAdmission:
    """The authenticated new epoch and the exact primary release sent to it."""

    primary_owner_sha256: str
    repeat_owner_sha256: str
    primary_stop_receipt_sha256: str


def owner_digest(epoch):
    _require(len(epoch) == 2 and all(map(_sha, epoch)), _SCOPE)
    return sha256(
        b"oc-box/studio/repeat-owner/v1\0" + b"".join(map(bytes.fromhex, epoch))
    ).hexdigest()


def _record(scope, projection, providers):
    """Accept precisely the bounded digest fields exported by the native witness."""
    _require(type(projection) is dict and projection.keys() == _PROJECTION)
    _require(
        all(_sha(projection[key]) for key in _PROJECTION if key.endswith("_sha256"))
        and projection["workspace_sha256"] == scope.workspace_sha256
        and projection["container_sha256"] == scope.container_sha256
        and projection["root_sha256"] == scope.root_sha256,
        _SCOPE,
    )
    count, sequence = projection["history_count"], projection["event_sequence"]
    events, receipts = projection["event_id_sha256s"], projection["receipts"]
    _require(
        type(count) is int
        and 0 < count < 40
        and type(sequence) is int
        and 0 <= sequence < 2**53
        and type(events) is list
        and len(events) == 6
        and all(map(_sha, events))
        and events == sorted(set(events))
        and type(receipts) is dict
        and receipts.keys() == set(_PRIMARY)
        and type(providers) is list
        and len(providers) == 2
        and all(map(_sha, providers))
        and providers[0] != providers[1]
    )
    ids = []
    for role in _PRIMARY:
        row = receipts[role]
        _require(
            type(row) is dict
            and row.keys() == set(_RECEIPT)
            and all(_sha(row[key]) for key in _RECEIPT)
        )
        ids.append(tuple(row[key] for key in _RECEIPT))
    _require(len({value for pair in ids for value in pair}) == 4)
    return _PrimaryProjection(
        scope,
        projection["generation_sha256"],
        projection["started_at_sha256"],
        projection["scope_sha256"],
        projection["history_sha256"],
        count,
        tuple(events),
        sequence,
        tuple(ids),
        tuple(providers),
    )


def _encode(prefix, value):
    packet = prefix + json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")
    _require(len(packet) <= _LIMIT)
    return packet


def _decode(packet, prefix, keys, scope):
    _require(packet.startswith(prefix))
    try:
        value = json.loads(packet[len(prefix) :].decode("ascii"))
        _require(
            type(value) is dict
            and value.keys() == keys
            and value["binding"] == scope._wire()
            and packet == _encode(prefix, value)
        )
    except (ValueError, RecursionError, OverflowError):
        raise WorkspaceReleaseRefused(_WIRE) from None
    return value


def _projection(packet, scope):
    value = _decode(packet, _RELEASE, {"binding", "release", "providers"}, scope)
    return _record(scope, value["release"], value["providers"])


def _epoch(record):
    return record.generation_sha256, record.started_at_sha256


def _different(old, new):
    _require(
        all(before != after for before, after in zip(old, new, strict=True)), _SCOPE
    )


def _socketpair():
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        for endpoint in (parent, child):
            endpoint.setblocking(False)
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    except BaseException:
        parent.close()
        child.close()
        raise
    return parent, child


def _read(sock, pid, current, deadline):
    while True:
        current()
        try:
            data, controls, flags, _ = sock.recvmsg(
                _LIMIT, socket.CMSG_SPACE(send._CRED.size), socket.MSG_CMSG_CLOEXEC
            )
        except BlockingIOError:
            send._poll(sock, select.POLLIN, min(send._STEP, send._remaining(deadline)))
            continue
        for level, kind, value in controls:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                for (fd,) in struct.iter_unpack("=i", value):
                    os.close(fd)
        _require(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
        _require(
            not (data or controls)
            or (
                bool(data)
                and controls
                == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, send._credentials(pid))]
            )
        )
        current()
        return data


def _read_one(sock, pid, current, deadline):
    packet = _read(sock, pid, current, deadline)
    _require(packet and _read(sock, pid, current, deadline) == b"")
    return packet


def _write_one(sock, packet, current):
    current()
    _require(sock.send(packet) == len(packet))
    sock.shutdown(socket.SHUT_WR)
    current()


@contextmanager
def _fixed_errors():
    try:
        yield
    except WorkspaceReleaseRefused:
        raise
    except Exception:
        raise WorkspaceReleaseRefused(_WIRE) from None


class WorkspaceReleaseRelay:
    """Parent custody from one primary launch to one independent repeat launch."""

    def __init__(self, scope, *, deadline):
        with _fixed_errors():
            _require(type(scope) is ReleaseScope, _SCOPE)
            _deadline(deadline)
            self._sock, self._loan = _socketpair()
        self._scope, self._deadline = scope, deadline
        self._owner = current_thread(), os.getpid()
        self._phase = "new"
        self._primary = self._packet = self._record = None

    def _owned(self):
        _require(self._owner == (current_thread(), os.getpid()))

    @contextmanager
    def _inherit(self):
        try:
            with _fixed_errors():
                send._remaining(self._deadline)
            yield self._loan.fileno()
        except BaseException:
            self.close()
            raise
        finally:
            self._loan.close()

    @contextmanager
    def primary_fd(self):
        """Loan once to the verified original Popen via pass_fds."""
        self._owned()
        _require(self._phase == "new")
        self._phase = "primary"
        with self._inherit() as fd:
            yield fd

    def collect(self, primary, *, chat, original):
        """Consume the exact primary packet, EOF and independent zero direct reap."""
        self._owned()
        _require(self._phase == "primary" and self._loan.fileno() < 0)
        self._phase = "spent"
        try:
            with _fixed_errors():
                _require(
                    type(primary) is send.HeldSendChild
                    and not primary.custody_lost
                    and primary.exit_code is None
                )
                primary._owned()
                for attempt, role in zip((chat, original), _PRIMARY, strict=True):
                    _require(
                        type(attempt) is send.ParentSendAttempt
                        and attempt._child is primary
                        and attempt._wire.role == send._role(role)
                        and attempt.readback()
                        == send.SendChannelReadback(send.SendPhase.RETIRED, False)
                    )
                    attempt._owned()

                def current():
                    send._remaining(self._deadline)
                    # Permit an unreaped zombie with a still-pinned kernel
                    # identity; a queued packet alone never proves its exit.
                    primary._peek()

                packet = _read_one(self._sock, primary._pid, current, self._deadline)
                record = _projection(packet, self._scope)
                # HeldSendChild.reap bounds a single wait to its own window.
                # A late cleanup retry never authorizes this already-spent relay.
                until = min(self._deadline, monotonic() + send._MAX_SECONDS)
                code = primary.reap(deadline=until)
                _require(
                    type(code) is int
                    and code == primary.exit_code == 0
                    and not primary.custody_lost,
                    _REAP,
                )
            self._primary, self._packet, self._record = primary, packet, record
            self._phase = "collected"
        finally:
            self._sock.close()

    @contextmanager
    def repeat_fd(self):
        """Only after primary release/reap, loan once to the new direct launch."""
        self._owned()
        _require(self._phase == "collected")
        self._phase = "spent"
        try:
            with _fixed_errors():
                send._remaining(self._deadline)
                self._sock, self._loan = _socketpair()
        except BaseException:
            self.close()
            raise
        self._phase = "repeat"
        with self._inherit() as fd:
            yield fd

    def deliver(self, repeat):
        """Join the fresh child's live generation request before sending once."""
        self._owned()
        _require(self._phase == "repeat" and self._loan.fileno() < 0)
        self._phase = "spent"
        try:
            with _fixed_errors():
                _require(
                    type(repeat) is send.HeldSendChild
                    and repeat._process is not self._primary._process
                    and repeat._pid != self._primary._pid
                )

                def current():
                    send._remaining(self._deadline)
                    repeat._live()

                packet = _read_one(self._sock, repeat._pid, current, self._deadline)
                request = _decode(packet, _REQUEST, {"binding", "epoch"}, self._scope)
                epoch = request["epoch"]
                _require(
                    type(epoch) is list and len(epoch) == 2 and all(map(_sha, epoch))
                )
                _different(_epoch(self._record), epoch)
                _write_one(self._sock, self._packet, current)
                return RepeatAdmission(
                    owner_digest(_epoch(self._record)),
                    owner_digest(epoch),
                    sha256(self._packet).hexdigest(),
                )
        finally:
            self.close()

    def close(self):
        self._owned()
        self._phase = "spent"
        self._packet = self._record = None
        # Close our loans and endpoints; direct child cleanup still belongs
        # to their held owners, including on an uncertain release.
        self._sock.close()
        self._loan.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _adopt(inherited, parent):
    _require(
        current_thread() is main_thread()
        and parent > 0
        and type(inherited) is int
        and inherited >= 3
        and os.get_inheritable(inherited)
    )
    sock = None
    try:
        os.set_inheritable(inherited, False)
        sock = socket.socket(fileno=inherited)
        _require(
            sock.family == socket.AF_UNIX
            and sock.type == socket.SOCK_SEQPACKET
            and sock.getsockname() == sock.getpeername() == ""
            and sock.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
            and sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, send._CRED.size)
            == send._credentials(parent)
            and os.getppid() == parent
        )
        sock.setblocking(False)
        return sock
    except BaseException:
        with suppress(OSError):
            if sock is None:
                os.close(inherited)
            else:
                sock.close()
        raise


class _ReleaseChild:
    """Adopt before other children start, and take this socket only once."""

    def __init__(self, fd, scope, *, deadline):
        with _fixed_errors():
            self._parent, self._pid = os.getppid(), os.getpid()
            self._sock = _adopt(fd, self._parent)
            try:
                _require(type(scope) is ReleaseScope, _SCOPE)
                _deadline(deadline)
            except BaseException:
                self._sock.close()
                raise
        self._scope, self._deadline = scope, deadline
        self._spent = False

    def _owned(self):
        _require(current_thread() is main_thread() and os.getpid() == self._pid)

    def _current(self):
        send._remaining(self._deadline)
        _require(os.getppid() == self._parent)

    @contextmanager
    def _use(self):
        self._owned()
        _require(not self._spent)
        self._spent = True
        with self._sock, _fixed_errors():
            self._current()
            yield

    def close(self):
        self._owned()
        self._spent = True
        self._sock.close()


def _committed_providers(witness, series, scope):
    from .provider_receipts import ProviderReceipt, ProviderSequence, _CLAIMED_WITNESSES

    _require(
        type(series) is ProviderSequence
        and series._witness is witness
        and series._identity is witness._lease.identity
        and witness in _CLAIMED_WITNESSES
        and series._thread is current_thread()
        and series._browser == "brave"
        and series._admission_sha == scope.admission_sha256
        and not series._failed
        and series._pending is None
        and tuple(plan.role for plan in series._plans) == _PRIMARY
        and len(series._receipts) == len(_PRIMARY),
        _SCOPE,
    )
    result = []
    for receipt, role in zip(series._receipts, _PRIMARY, strict=True):
        _require(type(receipt) is ProviderReceipt and receipt.role == role, _SCOPE)
        result.append(receipt.digest)
    return result


class PrimaryReleaseChild(_ReleaseChild):
    """Only the closed original installed witness can export a release."""

    def publish(self, witness, result, *, providers):
        with self._use():
            from .native_send_witness import PreparedSendWitness, sessions

            _require(
                type(witness) is PreparedSendWitness
                and sessions._foreground(witness._source)
                and self._scope._matches(witness._lease.identity, witness._root),
                _SCOPE,
            )
            receipts = _committed_providers(witness, providers, self._scope)
            projection = witness.workspace_release_projection(result)
            record = _record(self._scope, projection, receipts)
            identity = witness._lease.identity
            _require(
                _epoch(record)
                == (_digest(identity.generation), _digest(identity.started_at)),
                _SCOPE,
            )
            packet = _encode(
                _RELEASE,
                {
                    "binding": self._scope._wire(),
                    "release": projection,
                    "providers": receipts,
                },
            )
            _write_one(self._sock, packet, self._current)


def _repeat_binding(run, root, scope):
    from . import native_send_witness as native

    _require(
        type(run) is native._ForegroundLaunch
        and run._workspace_only is True
        and run._send_only_chat is True
        and native.conversation._session_id(root)
        and run.outcome is None
        and run.retirement is None,
        _SCOPE,
    )
    owner, source, state = run.owner, run.transport, run.state
    _require(
        type(owner) is native.HeldResidentOwner
        and type(owner.custody) is native.Custody
        and type(source) is native.OriginalPairTransport
        and native.sessions._foreground(source),
        _SCOPE,
    )
    lease, profile = native.sessions._source_binding(source), source._selected
    _require(
        type(lease) is native._ResidentLease
        and lease.owner is owner
        and lease.identity is run._identity is owner.identity
        and state is not None
        and state is source._state
        and profile is not None
        and profile is state._selected_session
        and profile.session == root
        and state._chat_ready()
        and source.reviewed_send_ready()
        and owner._control_withheld()
        and scope._matches(lease.identity, root),
        _SCOPE,
    )
    return (
        owner,
        source,
        lease,
        state,
        profile,
        state._chat,
        source._coordinator,
        lease.identity,
    )


def _same_binding(before, after):
    return all(old is new for old, new in zip(before, after, strict=True))


def _live_repeat(run, root, scope, deadline):
    before = _repeat_binding(run, root, scope)
    coordinator = before[-2]
    _require(coordinator._scope_current(deadline=deadline) is True, _SCOPE)
    _require(_same_binding(before, _repeat_binding(run, root, scope)), _SCOPE)
    send._remaining(deadline)
    return before


@dataclass(frozen=True, slots=True, repr=False)
class _RepeatRelease:
    child: object
    run: object
    root: str
    bound: tuple
    epoch: tuple[str, str]
    primary: _PrimaryProjection
    primary_packet_sha256: str

    def _matches(self, binding):
        identity = binding[-1]
        return _same_binding(self.bound, binding) and self.epoch == (
            _digest(identity.generation),
            _digest(identity.started_at),
        )

    def current(self):
        """Check the local binding without starting another native observation."""
        try:
            self.child._owned()
            self.child._current()
            return self.child._scope is self.primary.scope and self._matches(
                _repeat_binding(self.run, self.root, self.primary.scope)
            )
        except Exception:
            return False


def _consume_repeat(receipt, run, root):
    with _fixed_errors():
        _require(type(receipt) is ReceivedWorkspaceRelease, _SCOPE)
        claim = _ISSUED.pop(receipt, None)
        _require(
            claim is not None
            and type(claim.child) is RepeatReleaseChild
            and claim.run is run
            and claim.root == root
            and claim.current(),
            _SCOPE,
        )
        current = _live_repeat(run, root, claim.primary.scope, claim.child._deadline)
        _require(claim._matches(current) and claim.current(), _SCOPE)
        return claim


class RepeatReleaseChild(_ReleaseChild):
    """Receive once on the current repeat owner, before any repeat gesture."""

    def receive(self, run, root):
        _require(type(self) is RepeatReleaseChild, _SCOPE)
        with self._use():
            bound = _live_repeat(run, root, self._scope, self._deadline)
            identity = bound[-1]
            epoch = (_digest(identity.generation), _digest(identity.started_at))
            packet = _encode(_REQUEST, {"binding": self._scope._wire(), "epoch": epoch})
            _write_one(self._sock, packet, self._current)
            data = _read_one(self._sock, self._parent, self._current, self._deadline)
            received = _projection(data, self._scope)
            _different(_epoch(received), epoch)
            claim = _RepeatRelease(
                self, run, root, bound, epoch, received, sha256(data).hexdigest()
            )
            current = _live_repeat(run, root, self._scope, self._deadline)
            _require(claim._matches(current) and claim.current(), _SCOPE)
        # Publish only after the inherited endpoint has also closed.
        receipt = ReceivedWorkspaceRelease()
        _ISSUED[receipt] = claim
        return receipt
