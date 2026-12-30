"""Unserved kernel allocation for the manager-first browser pair.

Socket evidence only. No owner, authentication, browser input, Gateway URL
alias, acceptor, or permission to serve. A host owner verifier must separately
establish and retain the original lease, and fence this allocation on loss.
"""

from contextlib import suppress
from dataclasses import dataclass
from enum import Enum
import secrets
import socket
from threading import Lock, current_thread
from time import monotonic
from typing import Protocol

if __package__:
    from . import workspace_service as service
else:
    import workspace_service as service


_LOOPBACK = "127.0.0.1"
_ACTIVATION_SECONDS = 5.0
_BACKLOG = 64  # Bound kernel backlog while admitting parallel browser asset bursts.


def _reusing(stream, call, argument):
    """Bind or listen on a port that only ended connections may still hold.

    Linux refuses a port with a listener all the same. The option is off again at
    once: the socket is checked to be without it, and meanwhile nothing else can
    bind the port.
    """
    stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        call(argument)
    finally:
        stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)


class Role(Enum):
    NATIVE = "native"
    MANAGER = "manager"


_ROLES = (Role.NATIVE, Role.MANAGER)


class ReservationError(ValueError):
    def __init__(self, *, cleanup_confirmed: bool):
        self.cleanup_confirmed = cleanup_confirmed
        message = "The original browser loopback pair could not be reserved."
        if not cleanup_confirmed:
            message += " Local socket cleanup could not be verified."
        super().__init__(message)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ReservedSite:
    role: Role
    hostname: str
    address: tuple[str, int]
    _socket: socket.socket
    _identity: tuple[int, int, int]
    scheme: str = "http"

    @property
    def authority(self):
        return f"{self.hostname}:{self.address[1]}"

    @property
    def origin(self):
        return f"{self.scheme}://{self.authority}"

    def _current(self, *, listening):
        return service._gateway_listener_snapshot(
            self._socket, accepting=listening
        ) == (
            self._identity,
            self.address,
        )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _PrelistenPair:
    native: _ReservedSite
    manager: _ReservedSite


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ListeningPair:
    prelisten: _PrelistenPair
    _scope: object


class ForegroundRecheck(Protocol):
    def __call__(self, pair: _PrelistenPair, *, deadline: float) -> object | None:
        """Check the exact pair and return the original scope or None."""
        ...


@dataclass(frozen=True, slots=True)
class CloseReview:
    native: bool
    manager: bool

    @property
    def confirmed(self):
        return self.native and self.manager


class ActivationError(ValueError):
    def __init__(self, retirement: CloseReview | None = None):
        self.retirement = retirement
        message = "The original browser loopback pair could not be activated."
        if retirement is not None and not retirement.confirmed:
            message += " Local socket cleanup could not be verified."
        super().__init__(message)


class _Phase(Enum):
    RESERVED = "reserved"
    CLAIMED = "claimed"
    ACTIVATING = "activating"
    LISTENING = "listening"
    FENCED = "fenced"


class _ActivationRefused(Exception):
    pass


def _retire(entry):
    if entry is None:
        return True  # This role was never created.
    stream, identity = entry
    try:
        if identity is None:
            # Startup only: the new object was never exposed. Attempt cleanup
            # but do not claim an exact close without an initial stamp.
            stream.close()
            return False
        return service._close_exact_gateway_socket(stream, identity)
    except (OSError, ValueError):
        return False


def _retire_pair(opened):
    try:
        native = _retire(opened.get(Role.NATIVE))
    finally:
        manager = _retire(opened.get(Role.MANAGER))
    return CloseReview(native, manager)


class DualReservations:
    """Reserve both private prelisten TCP sockets, or refuse the whole pair.

    The foreground caller owns this handle through close(). The role records
    are not authority tokens and must never be serialized. A recheck is a
    bounded observation, not an atomic fence against a subsequent change.
    No caller should close, duplicate, or activate either socket out of band.
    """

    def __init__(
        self,
        *,
        _retain=None,
        manager_port=0,
        manager_port_hint=0,
        native_port_hint=0,
        native_port=0,
        scheme="http",
    ):
        if scheme not in ("http", "https"):
            raise ReservationError(cleanup_confirmed=True)
        for candidate in (
            manager_port,
            manager_port_hint,
            native_port_hint,
            native_port,
        ):
            if type(candidate) is not int or not 0 <= candidate <= 65535:
                raise ReservationError(cleanup_confirmed=True)
        self._lock = Lock()
        self._foreground = current_thread()
        self._phase = _Phase.RESERVED
        self._listening = None
        self._acceptors = None
        self._retirement = None
        self._opened = opened = {}
        self._fallback_retire_failed = set()
        if _retain is not None:
            _retain(self)
        addresses = {}
        try:
            roles = (
                (Role.MANAGER, Role.NATIVE)
                if (manager_port or manager_port_hint)
                else _ROLES
            )
            for role in roles:
                # A port asked for is that port or nothing; a hint may move.
                strict_port = (
                    manager_port if role is Role.MANAGER else native_port
                ) & 0xFFFF
                hint_port = (
                    0
                    if strict_port
                    else (
                        (manager_port_hint & 0xFFFF)
                        if role is Role.MANAGER
                        else (native_port_hint & 0xFFFF)
                    )
                )
                if (
                    hint_port
                    and role is Role.NATIVE
                    and Role.MANAGER in addresses
                    and hint_port == addresses[Role.MANAGER][1]
                ):
                    hint_port = 0
                if hint_port and not 1024 <= hint_port <= 65535:
                    hint_port = 0
                stream = socket.socket(
                    socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP
                )
                opened[role] = stream, None
                identity = service._gateway_socket_identity(stream)
                opened[role] = stream, identity
                if strict_port:
                    _reusing(stream, stream.bind, (_LOOPBACK, strict_port))
                elif hint_port:
                    try:
                        _reusing(stream, stream.bind, (_LOOPBACK, hint_port))
                    except OSError:
                        # Fall back cleanly to a kernel-chosen ephemeral port
                        # on a fresh socket so the identity snapshot stays exact.
                        if not _retire(opened.pop(role)):
                            self._fallback_retire_failed.add(role)
                            raise service._GatewayListenerError() from None
                        stream = socket.socket(
                            socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP
                        )
                        opened[role] = stream, None
                        identity = service._gateway_socket_identity(stream)
                        opened[role] = stream, identity
                        stream.bind((_LOOPBACK, 0))
                else:
                    stream.bind((_LOOPBACK, 0))
                observed, address = service._gateway_listener_snapshot(
                    stream, accepting=False
                )
                if observed != identity:
                    raise service._GatewayListenerError()
                addresses[role] = address
            if (
                addresses[Role.NATIVE] == addresses[Role.MANAGER]
                or opened[Role.NATIVE][1][1:] == opened[Role.MANAGER][1][1:]
            ):
                raise service._GatewayListenerError()
            label = secrets.token_hex(16)
            sites = {
                role: _ReservedSite(
                    role,
                    f"{role.value}.{label}.localhost",
                    addresses[role],
                    *opened[role],
                    scheme=scheme,
                )
                for role in _ROLES
            }
            self._pair = _PrelistenPair(
                native=sites[Role.NATIVE], manager=sites[Role.MANAGER]
            )
            if not self._current_pair():
                raise service._GatewayListenerError()
        except BaseException as error:
            retired = self.close()
            if isinstance(error, (OSError, ValueError)):
                raise ReservationError(cleanup_confirmed=retired.confirmed) from None
            raise

    def __copy__(self):
        raise TypeError("A browser loopback allocation cannot be copied.")

    def __deepcopy__(self, _memo):
        return self.__copy__()

    def _current_pair(self, *, native_listening=False, manager_listening=False) -> bool:
        verified = False
        try:
            verified = self._pair.native._current(
                listening=native_listening
            ) and self._pair.manager._current(listening=manager_listening)
            return verified
        except (OSError, ValueError):
            return False
        finally:
            if not verified:
                self._phase = _Phase.FENCED

    def take(self) -> _PrelistenPair | None:
        """Return the exact prelisten pair once, never a partial or replacement."""
        with self._lock:
            if self._phase is not _Phase.RESERVED or not self._current_pair():
                return None
            self._phase = _Phase.CLAIMED
            return self._pair

    def current(self, pair: _PrelistenPair) -> _PrelistenPair | None:
        """Recheck both original roles for the exact taken pair only."""
        with self._lock:
            if (
                self._phase is _Phase.CLAIMED
                and pair is self._pair
                and self._current_pair()
            ):
                return self._pair
            return None

    def _require_activation(
        self, deadline, *, native_listening=False, manager_listening=False
    ):
        if not (
            self._phase is _Phase.ACTIVATING
            and monotonic() < deadline
            and self._current_pair(
                native_listening=native_listening, manager_listening=manager_listening
            )
            and monotonic() < deadline
        ):
            raise _ActivationRefused()

    def activate(
        self,
        pair: _PrelistenPair,
        *,
        expected_scope: object,
        recheck: ForegroundRecheck,
        timeout: float = _ACTIVATION_SECONDS,
    ) -> _ListeningPair:
        """One foreground-only kernel transition, no accept or dispatch.

        The trusted recheck must honor one absolute monotonic deadline and
        freshly return the same original scope at both barriers. The callback
        runs synchronously outside the socket-state lock; a late response is
        refused, but this primitive cannot interrupt a misbehaving callback.
        No scope value or callback is owner attestation here.
        """
        attempted = False
        try:
            with self._lock:
                if (
                    current_thread() is not self._foreground
                    or self._phase is not _Phase.CLAIMED
                    or pair is not self._pair
                ):
                    raise ActivationError()
                attempted = True
                self._phase = _Phase.ACTIVATING
                if (
                    expected_scope is None
                    or type(expected_scope) is bool
                    or not callable(recheck)
                    or type(timeout) not in (int, float)
                    or not 0 < timeout <= _ACTIVATION_SECONDS
                ):
                    raise _ActivationRefused()
                deadline = monotonic() + timeout
                self._require_activation(deadline)

            if (
                monotonic() >= deadline
                or recheck(pair, deadline=deadline) is not expected_scope
            ):
                raise _ActivationRefused()
            with self._lock:
                self._require_activation(deadline)
                native = pair.native._socket
                _reusing(native, native.listen, _BACKLOG)
                self._require_activation(deadline, native_listening=True)
                manager = pair.manager._socket
                _reusing(manager, manager.listen, _BACKLOG)
                self._require_activation(
                    deadline, native_listening=True, manager_listening=True
                )

            if (
                monotonic() >= deadline
                or recheck(pair, deadline=deadline) is not expected_scope
            ):
                raise _ActivationRefused()
            with self._lock:
                self._require_activation(
                    deadline, native_listening=True, manager_listening=True
                )
                self._listening = _ListeningPair(pair, expected_scope)
                self._phase = _Phase.LISTENING
                return self._listening
        except BaseException as error:
            if not attempted:
                raise
            retirement = self.close()
            if not isinstance(error, Exception):
                raise
        raise ActivationError(retirement) from None

    def _listening_current_locked(self, listening):
        if self._phase is not _Phase.LISTENING or listening is not self._listening:
            return None
        verified = False
        try:
            verified = self._current_pair(native_listening=True, manager_listening=True)
            return self._listening if verified else None
        finally:
            if not verified:
                self._close_locked()

    def listening_current(self, listening: _ListeningPair) -> _ListeningPair | None:
        """Recheck both original listening roles, never owner or worker proof."""
        with self._lock:
            return self._listening_current_locked(listening)

    def _claim_acceptors(self, listening, acceptors):
        with self._lock:
            if (
                current_thread() is not self._foreground
                or self._phase is not _Phase.LISTENING
                or listening is not self._listening
                or acceptors is None
                or self._acceptors is not None
            ):
                return False
            self._acceptors = acceptors
            return True

    def _owns_acceptors(self, listening, acceptors):
        # Claim identity remains observable after fencing for exact cleanup.
        with self._lock:
            return (
                acceptors is not None
                and acceptors is self._acceptors
                and listening is self._listening
            )

    def _accept_for(self, listening, acceptors, site):
        """Nonblocking exact accept, serialized against reservation close."""
        with self._lock:
            if (
                self._acceptors is None
                or acceptors is not self._acceptors
                or self._listening_current_locked(listening) is not listening
                or (
                    site is not listening.prelisten.native
                    and site is not listening.prelisten.manager
                )
            ):
                raise ActivationError()
            site._socket.setblocking(False)
            stream, peer = site._socket.accept()
        # A connection this side closes first holds the port for a minute. With
        # this, the next launch can still take it (see ``_reusing``).
        with suppress(OSError):
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return stream, peer

    def fence(self) -> None:
        """Permanently revoke the pair; call on owner/stop loss before teardown."""
        with self._lock:
            if self._phase in (_Phase.ACTIVATING, _Phase.LISTENING):
                self._close_locked()
            else:
                self._phase = _Phase.FENCED

    def _close_locked(self) -> CloseReview:
        self._phase = _Phase.FENCED
        if self._retirement is None:
            self._retirement = CloseReview(False, False)
            review = _retire_pair(self._opened)
            self._retirement = CloseReview(
                native=review.native
                and Role.NATIVE not in self._fallback_retire_failed,
                manager=review.manager
                and Role.MANAGER not in self._fallback_retire_failed,
            )
        return self._retirement

    def close(self) -> CloseReview:
        """Fence and attempt exact local close of both roles, without retry."""
        with self._lock:
            return self._close_locked()
