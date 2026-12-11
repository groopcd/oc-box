"""Strict receipt reader for an already admitted provider child.

Receipt readback cannot grant a provider, switch its role, or advance a case
by itself. The original primary Chat uses its pinned v1 wire.
"""

from __future__ import annotations

from dataclasses import dataclass
from subprocess import Popen
from time import monotonic
from typing import Callable

from oc_box.web_studio_guest_owner import GuestOwnerIdentity
from studio_guest_provider_driver import GuestProviderDriver, _COMPLETE

from . import provider_role_wire as wire
from .provider_receipts import (
    ProviderEvidenceRefused,
    RoleRequestWitness,
    _CLAIMED_CHILDREN,
    _Slot,
    _require,
)


@dataclass(frozen=True, repr=False, slots=True)
class AdmittedRoleChild:
    """Original child/owner custody from a separately verified fixture producer.

    ``current`` must return this exact binding, checking its admitted scope
    before the read and through exact direct-child completion. This record
    alone is neither a verified admission nor evidence of guest-side reap.
    """

    child: Popen
    owner: GuestOwnerIdentity
    admission_sha256: str
    role: str
    root: str
    current: Callable[[float], AdmittedRoleChild | None]


class RoleProviderPipe(GuestProviderDriver):
    """Consume only the already admitted child for the reserved same slot."""

    def __init__(self, slot, admitted, *, deadline):
        _require(type(slot) is _Slot, "fixture-role-provider-slot-unverified")
        series, plan = slot._sequence, slot.plan
        self._slot = slot
        self._observed = None
        try:
            scope = None if plan._v1_matches() else wire.profile(plan.role)
            _require(
                slot._current()
                and not (slot._spent or series._witness._busy)
                and plan.role not in series._witness._receipts
                and (
                    scope is None
                    or (plan.root, plan.transcript, plan.reply)
                    == (scope.root, scope.transcript, scope.reply)
                )
                and type(admitted) is AdmittedRoleChild
                and type(admitted.child) is Popen
                and admitted.child not in _CLAIMED_CHILDREN
                and type(admitted.owner) is GuestOwnerIdentity
                and admitted.owner is series._identity
                and admitted.admission_sha256 == series._admission_sha
                and admitted.role == plan.role
                and admitted.root == plan.root
                and callable(admitted.current)
                and type(deadline) in (float, int)
                and monotonic() < deadline <= monotonic() + 90,
                "fixture-role-provider-custody-unverified",
            )
            self._admitted, self._scope = admitted, scope
            slot._spent = True
            _CLAIMED_CHILDREN.add(admitted.child)
            super().__init__(
                admitted.child,
                deadline=deadline,
                current=self._current_role,
                verify_send=lambda until: slot.verify_send(admitted.owner, until),
            )
        except (Exception, KeyboardInterrupt) as error:
            series._failed = True
            if isinstance(error, KeyboardInterrupt):
                raise
            raise ProviderEvidenceRefused(
                "fixture-role-provider-custody-unverified"
            ) from None

    def _current_role(self, deadline):
        until = min(deadline, monotonic() + 10)
        admitted = self._admitted
        return (
            self._slot._current()
            and monotonic() < until
            and admitted.current(until) is admitted
            and monotonic() < until
            and self._slot._current()
        )

    def ready(self):
        series = self._slot._sequence
        _require(
            not series._witness._busy
            and self._slot.plan.role not in series._witness._receipts
        )
        if self._scope is None:
            return super().ready()
        return self._ready(wire.ready_frame(self._scope))

    def _read_role_result(self, deadline):
        size = len(wire.result_frame(self._scope, "0" * 64, "0" * 64))
        raw = bytearray()
        while len(raw) < size:
            block = self._read(size - len(raw), deadline)
            _require(block, "fixture-role-provider-result-unverified")
            raw.extend(block)
        return wire.checked_result(bytes(raw), self._scope)

    def finish(self):
        """Return the bound child observation only after verified EOF and reap."""
        slot, admitted = self._slot, self._admitted
        try:
            _require(not slot._finishing)
            slot._finishing = True
            if self._scope is None:
                # The original Chat donor counts the one fixed request. Its
                # unchanged v1 result does not report observed text digests.
                self._finish(lambda until: self._expect(_COMPLETE, until))
                _require(self.cleanup_confirmed and slot._native is not None)
                return None
            request, reply = self._finish(self._read_role_result)
            _require(self.cleanup_confirmed and slot._native is not None)
            persisted = slot._sequence._witness._receipts.get(admitted.role)
            _require(persisted is not None and persisted[0] is slot._native)
            observation = RoleRequestWitness(
                admitted.child,
                admitted.owner,
                admitted.admission_sha256,
                admitted.role,
                admitted.root,
                request,
                reply,
            )
            slot.plan.check_witness(
                observation,
                admission_sha256=admitted.admission_sha256,
                child=admitted.child,
                owner=admitted.owner,
            )
            _require(self._current_role(self._deadline))
            self._observed = observation
            return observation
        except (Exception, KeyboardInterrupt) as error:
            slot._sequence._failed = True
            if isinstance(error, KeyboardInterrupt):
                raise
            raise ProviderEvidenceRefused(
                "fixture-role-provider-result-unverified"
            ) from None

    def __exit__(self, kind, *args):
        try:
            return super().__exit__(kind, *args)
        finally:
            if kind is not None or self._phase != "complete":
                self._slot._sequence._failed = True
