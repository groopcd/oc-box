"""Opt-in Settings proposal transport; never a foreground approval endpoint.

The original enrollment derives HMAC(settings-key/v1 NUL || slot) under the
enrollment key, in the domain below. Cookie-free manager POSTs use a fresh
challenge, then canonical `choices=.....&challenge=...&proof=...` forms.
Positions follow BOOLEAN_FIELDS; '-', '0', and '1' are omit, off, and on.
The propose and continue MACs each cover that exact ASCII word, a NUL and
the raw 32-byte nonce in their own domain. Propose only returns a second
nonce. Continue's 204 acknowledges the exchange, never approval or a save.
After verified continuation retirement, a separate status MAC binds the
continuation nonce and a fresh client nonce. Its reply MAC also covers the
fixed result code. Neither status exchange can review, dispatch or retry work.
"""

from dataclasses import dataclass, field
import hmac
import secrets
from threading import Lock
from time import monotonic

if __package__:
    from . import web_manager_ingress as ingress, web_manager_owner as owners
    from . import web_manager_reservations as ports, web_manager_settings as settings
    from .web_manager_operations import State, Status
    from .workspace_preferences import BOOLEAN_FIELDS
else:
    import web_manager_ingress as ingress
    import web_manager_owner as owners
    import web_manager_reservations as ports
    import web_manager_settings as settings
    from web_manager_operations import State, Status
    from workspace_preferences import BOOLEAN_FIELDS


_KEY = b"oc-box/studio-manager/settings-key/v1\0"
_PROPOSE = b"oc-box/studio-manager/settings-propose/v1\0"
_CONTINUE = b"oc-box/studio-manager/settings-continue/v1\0"
_AVAILABILITY_REQUEST = b"oc-box/studio-manager/settings-availability-request/v1\0"
_AVAILABILITY_ARMED = b"oc-box/studio-manager/settings-availability-armed/v1\0"
_STATUS_REQUEST = b"oc-box/studio-manager/settings-status-request/v1\0"
_STATUS_RESULT = b"oc-box/studio-manager/settings-status-result/v1\0"
_NONCE_SECONDS = 8
_REVIEW_SECONDS = 15
_STATUS_SECONDS = 45
_MAX_STATUS_CHECKS = 8
_OP = ingress.Operation
_RESULT = ingress.SettingsResult
_FINAL_RESULTS = {
    State.COMPLETED: _RESULT.SAVED,
    State.REFUSED: _RESULT.NOT_ADMITTED,
    State.CANCELLED: _RESULT.NOT_ADMITTED,
    State.EXPIRED: _RESULT.NOT_ADMITTED,
}


def _settings_key(enrolled, slot):
    return hmac.digest(enrolled, _KEY + slot, "sha256")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Challenge:
    nonce: bytes
    deadline: float


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _AwaitingContinuation:
    nonce: bytes
    deadline: float
    choices: bytes
    proposal: settings.SettingsRequest


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Ready:
    proposal: settings.SettingsRequest
    deadline: float


@dataclass(slots=True, eq=False, repr=False)
class _ResultReceipt:
    nonce: bytes
    deadline: float
    review_deadline: float
    result: ingress.SettingsResult = _RESULT.PENDING
    seen: set[bytes] = field(default_factory=set)


class SettingsProposals:
    """One bounded proposal on an exact approved document and original owner."""

    def __init__(self, document, grant, key, *, read_only=False, demo=False):
        if type(key) is not bytes or len(key) != 32:
            raise settings.SettingsError()
        self._bridge = settings.SettingsReviewBridge(
            document, grant, read_only=read_only, demo=demo
        )
        self._document, self._grant, self._key = document, grant, key
        self._coordinator = document._coordinator
        self._lock = Lock()
        self._state = self._retiring = self._receipt = None
        self._reviewing = self._writes_fenced = False
        self._availability_reported = False
        self._reviewed_once = False

    def _live(self):
        return self._key is not None and self._document._grant_is_current(self._grant)

    def _publish(self, request, state):
        # Called with the settings lock. Only fixed non-secret bytes cross the
        # exact request worker, using the existing bounded response writer.
        exchange = request._exchange
        self._state = state
        written = False
        try:
            written = exchange._write_settings(
                request, state.nonce, min(exchange.deadline, state.deadline)
            )
        finally:
            if not written:
                self._key = self._state = self._receipt = None

    def _write_status(self, request, deadline):
        # Called under the Settings lock; the receipt never carries a plan,
        # coordinator token, workspace selector, or permission to write.
        receipt = self._receipt
        if receipt is None or len(receipt.seen) >= _MAX_STATUS_CHECKS:
            return
        nonce, proof = request.fields
        binding = receipt.nonce + nonce
        if nonce in receipt.seen or not hmac.compare_digest(
            proof, hmac.digest(self._key, _STATUS_REQUEST + binding, "sha256")
        ):
            return
        receipt.seen.add(nonce)
        result = receipt.result
        if (
            result is _RESULT.PENDING
            and not self._reviewing
            and monotonic() >= receipt.review_deadline
        ):
            result = _RESULT.UNVERIFIED
        tag = hmac.digest(self._key, _STATUS_RESULT + result.value + binding, "sha256")
        request._exchange._write_settings(
            request,
            ingress._SettingsStatusReply(result, tag),
            min(deadline, receipt.deadline),
        )

    def dispatch(self, request):
        exchange = request._exchange
        if (
            request.operation not in ingress._SETTINGS_OPERATIONS
            or request.role is not ports.Role.MANAGER
            or request.origin != self._grant.scope.manager_origin
            or request._native_cookie is not None
            or type(exchange) is not ingress._RequestExchange
            or exchange.snapshot is not self._document._snapshot
            or getattr(self._coordinator._active, "exchange", None) is not exchange
            or not exchange.current(request)
            or not self._document._observe_grant(
                self._grant, deadline=exchange.deadline
            )
        ):
            return
        with self._lock:
            if not self._live() or not exchange.local(request):
                return
            now = monotonic()
            deadline = min(self._grant.expires_at, exchange.deadline)
            if self._receipt is not None and now >= self._receipt.deadline:
                self._receipt = None
            if now >= deadline:
                return
            if request.operation is _OP.SETTINGS_STATUS:
                self._write_status(request, deadline)
                return
            if self._retiring or self._reviewing or self._writes_fenced:
                return
            held = self._state
            if held is not None and now >= held.deadline:
                self._state = held = None
            if request.operation is _OP.SETTINGS_AVAILABILITY:
                # This exchange carries no proposal, receipt, or write decision.
                # Only this already-armed original-key transport can report it.
                nonce, proof = request.fields
                if not self._availability_reported and hmac.compare_digest(
                    proof,
                    hmac.digest(self._key, _AVAILABILITY_REQUEST + nonce, "sha256"),
                ):
                    self._availability_reported = True
                    exchange._write_settings(
                        request,
                        hmac.digest(self._key, _AVAILABILITY_ARMED + nonce, "sha256"),
                        deadline,
                    )
                return
            if request.operation is _OP.SETTINGS_CHALLENGE:
                if held is None:
                    self._publish(
                        request,
                        _Challenge(
                            secrets.token_bytes(32),
                            min(self._grant.expires_at, now + _NONCE_SECONDS),
                        ),
                    )
                return

            choices, nonce, proof = request.fields
            proposing = request.operation is _OP.SETTINGS_PROPOSE
            if type(held) is not (
                _Challenge if proposing else _AwaitingContinuation
            ) or not hmac.compare_digest(nonce, held.nonce):
                return
            self._state = None  # The matching attempt spends its nonce on refusal too.
            domain = _PROPOSE if proposing else _CONTINUE
            if (not proposing and choices != held.choices) or not hmac.compare_digest(
                proof,
                hmac.digest(self._key, domain + choices + b"\0" + nonce, "sha256"),
            ):
                return
            if proposing:
                proposal = settings.SettingsRequest(
                    {
                        name: value == ord("1")
                        for name, value in zip(BOOLEAN_FIELDS, choices, strict=True)
                        if value != ord("-")
                    }
                )
                self._publish(
                    request,
                    _AwaitingContinuation(
                        secrets.token_bytes(32),
                        min(self._grant.expires_at, now + _NONCE_SECONDS),
                        choices,
                        proposal,
                    ),
                )
                return

            active = getattr(self._coordinator._active, "registration", None)
            witness = exchange.identity
            acknowledged = False

            def retired(confirmed):
                with self._lock:
                    if self._retiring is witness:
                        self._retiring = None
                        if confirmed is not True or not acknowledged:
                            self._key = self._receipt = None
                        elif self._key is not None and monotonic() < min(
                            deadline, held.deadline
                        ):
                            self._state = _Ready(
                                held.proposal,
                                min(self._grant.expires_at, now + _REVIEW_SECONDS),
                            )
                            self._receipt = _ResultReceipt(
                                held.nonce,
                                min(self._grant.expires_at, now + _STATUS_SECONDS),
                                self._state.deadline,
                            )
                return confirmed is True

            if (
                active is None
                or active[0] is not self._coordinator._manager
                or not self._coordinator._workers.on_retirement(active[2], retired)
            ):
                self._key = self._receipt = None
                return
            self._retiring = witness
            acknowledged = exchange._write_settings(
                request, None, min(deadline, held.deadline)
            )

    def review_local(self, *, confirm_local):
        """Only foreground confirmation may dispatch the freshly proven proposal."""
        if not callable(confirm_local) or not owners._foreground(self._document._owner):
            return None
        with self._lock:
            ready = self._state
            if (
                type(ready) is not _Ready
                or self._reviewing
                or not self._live()
                or monotonic() >= ready.deadline
            ):
                return None
            self._reviewing = True
            receipt = self._receipt

        def observe():
            with self._lock:
                if (
                    self._state is ready
                    and self._live()
                    and monotonic() < ready.deadline
                ):
                    return ready.proposal
            return None

        result = None
        try:
            review_token = self._bridge.request(
                ready.proposal, observe=observe, expires_at=ready.deadline
            )
            if review_token is not None:
                result = self._bridge.review_local(
                    review_token, confirm_local=confirm_local
                )
            return result
        finally:
            with self._lock:
                final = (
                    _FINAL_RESULTS.get(result.state, _RESULT.UNVERIFIED)
                    if type(result) is Status
                    else _RESULT.UNVERIFIED
                )
                if final is _RESULT.UNVERIFIED:
                    self._writes_fenced = True
                if (
                    receipt is not None
                    and self._receipt is receipt
                    and monotonic() < receipt.deadline
                    and self._live()
                ):
                    receipt.result = final
                self._reviewing = False
                self._state = None
                self._reviewed_once = True

    def close(self):
        with self._lock:
            self._key = self._state = self._receipt = None
        self._bridge.close()
