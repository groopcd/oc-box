"""Unserved original owner binding for the paired browser acceptors."""

import sys
from threading import Event, Lock, current_thread
from time import monotonic

if __package__:
    from . import web_manager_acceptors as acceptors
    from . import web_manager_reservations as ports
    from . import web_studio_guest_binding as bindings
    from . import web_studio_guest_owner as guest
    from .web_studio_guest_resident_producer import HeldResidentOwner
else:
    import web_manager_acceptors as acceptors
    import web_manager_reservations as ports
    import web_studio_guest_binding as bindings
    import web_studio_guest_owner as guest
    from web_studio_guest_resident_producer import HeldResidentOwner


_OBSERVE_SECONDS = 15.0


def _is_attached(owner):
    mod = sys.modules.get("oc_box.web_studio_attach") or sys.modules.get(
        "web_studio_attach"
    )
    cls = getattr(mod, "AttachedStudioOwner", None)
    return cls is not None and type(owner) is cls


def _foreground(owner):
    if type(owner) is HeldResidentOwner:
        return owner._in_original_scope()
    return current_thread() is owner._foreground and owner._in_original_scope()


class _OwnerObserver:
    """Only observe this held owner; never acquire, recreate or release it."""

    def __init__(self, owner, identity, pair, resident=None):
        self._owner, self._identity, self._pair = owner, identity, pair
        self._foreground = current_thread()
        self._resident = resident
        self.listening = None
        self._observe_lock = Lock()
        self._lost = Event()

    def _read(self, deadline, *, activate=False):
        acquired = verified = False
        try:
            if self._lost.is_set() or not monotonic() < deadline:
                return None
            # Do not let a worker pool spawn concurrent inspect processes
            # for the same owner. No positive observation is cached.
            acquired = self._observe_lock.acquire(
                timeout=max(0.0, deadline - monotonic())
            )
            if (
                acquired
                and not self._lost.is_set()
                and monotonic() < deadline
                and (
                    current_thread() is not self._foreground
                    or self._owner._in_original_scope()
                )
                and (
                    self._owner.current(deadline=deadline)
                    if self._resident is None
                    else self._resident.current(deadline, inspect=activate)
                )
                is self._identity
                and not self._lost.is_set()
                and monotonic() < deadline
            ):
                verified = True
                return self._identity
        finally:
            if not verified:
                self._lost.set()
            if acquired:
                self._observe_lock.release()

    def at_activation(self, pair, *, deadline):
        if pair is self._pair and _foreground(self._owner):
            return self._read(deadline, activate=True)
        return None

    def __call__(self, listening, *, deadline):
        if self.listening is not None and listening is self.listening:
            return self._read(deadline)
        return None


def bind_owner(
    owner, allocation, pair, *, native, manager, capacity=64, _resident=None, _tls=None
):
    """Spend the real owner's single claim and return unstarted acceptors.

    Only the original foreground with the live lifecycle scope can bind.
    No caller-supplied witness or probe may stand in for the actual owner.
    Keep the allocation and returned coordinator, and verify exact retirement
    before the normal foreground owner can unwind. If never starting the
    coordinator, close the original allocation explicitly.
    """
    if type(owner) is HeldResidentOwner:
        if __package__:
            from .web_manager_native_pair import OriginalPairTransport
        else:
            from web_manager_native_pair import OriginalPairTransport
        if not (
            type(_resident) is bindings._ResidentLease
            and _resident.owner is owner
            and _resident.identity is owner.identity
            and type(holder := _resident.gateway) is OriginalPairTransport
            and holder._resident_lease is _resident
            and holder._owner is owner
            and holder._allocation is allocation
            and holder._pair is pair
            and holder._resident_ready is owner.identity
            and owner._control_withheld()
        ):
            raise guest.GuestOwnerError()
    elif _is_attached(owner):
        if _resident is not None or owner.owner._guest_proof is not owner:
            raise guest.GuestOwnerError()
    elif (
        _resident is not None
        or type(owner) is not guest.GuestOwnerProof
        or owner.owner._guest_proof is not owner
    ):
        raise guest.GuestOwnerError()
    if (
        not _foreground(owner)
        or type(allocation) is not ports.DualReservations
        or type(pair) is not ports._PrelistenPair
        or current_thread() is not allocation._foreground
        or allocation.current(pair) is not pair
    ):
        raise guest.GuestOwnerError()
    try:
        deadline = monotonic() + _OBSERVE_SECONDS
        identity = (
            owner.current(deadline=deadline)
            if _resident is None
            else _resident.current(deadline)
        )
        if (
            type(identity) is not guest.GuestOwnerIdentity
            or not _foreground(owner)
            or allocation.current(pair) is not pair
            or (_resident is None and not owner.claim_gateway(identity))
        ):
            raise guest.GuestOwnerError()
        probe = _OwnerObserver(owner, identity, pair, _resident)
        probe.listening = allocation.activate(
            pair, expected_scope=identity, recheck=probe.at_activation
        )
        return acceptors.PairedAcceptors(
            allocation,
            probe.listening,
            observe=probe,
            native=native,
            manager=manager,
            capacity=capacity,
            **({"tls": _tls} if _tls is not None else {}),
        )
    except BaseException:
        allocation.close()
        raise
