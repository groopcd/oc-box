"""Unserved native-first handoff to one isolated, locally approved manager.

This is not a pairing verifier, browser bootstrap, prompt, or listener. A host
adapter must produce and independently verify both identities and their
association, keep the original owner lease, and enforce original origin and
ingress policy. Neither cookies, codes, nor browser-supplied identity fields
belong here. There is no production proof producer wired to this coordinator.
"""

from dataclasses import dataclass, field
from enum import Enum, auto
from threading import Event, Lock
from time import monotonic
from typing import Callable, Protocol

if __package__:
    from . import web_manager_access as access
    from .web_studio_guest import GuestGrant
else:
    import web_manager_access as access
    from web_studio_guest import GuestGrant


REVIEW_SECONDS = 60
_VERIFY_SECONDS = 5
_JOIN_CAPABILITIES = frozenset(
    {
        access.Capability.STATUS,
        access.Capability.SESSIONS,
        access.Capability.LOGS,
        access.Capability.STORAGE,
        access.Capability.STORAGE_MEASURE,
    }
)


def _expiry(value):
    return type(value) in (int, float) and 0 < value < float("inf")


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class NativePairing:
    """Opaque server identity from a trusted native verifier, not proof by itself."""

    scope: access.ManagerScope
    expires_at: float
    _claim_lock: Lock = field(default_factory=Lock, init=False)
    _claimed: Event = field(default_factory=Event, init=False)

    def __post_init__(self):
        if type(self.scope) is not access.ManagerScope or not _expiry(self.expires_at):
            raise access.ManagerAccessError()


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class LocalReview:
    """Exact immutable presentation record; keep it in the foreground host UI."""

    scope: access.ManagerScope
    capabilities: frozenset[access.Capability]
    expires_at: float


class NativePairingVerifier(Protocol):
    def __call__(
        self,
        scope: access.ManagerScope,
        native: NativePairing,
        browser: GuestGrant,
        *,
        deadline: float,
        cancelled: Callable[[], bool],
    ) -> NativePairing | None: ...


class ForegroundConfirmation(Protocol):
    def __call__(
        self, review: LocalReview, *, deadline: float, cancelled: Callable[[], bool]
    ) -> LocalReview | None: ...


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ManagerRedemption:
    """Private result for the isolated manager adapter; never serialize it."""

    access: access.ManagerAccess
    grant: access.ManagerGrant


class _Phase(Enum):
    NEW = auto()
    VERIFYING = auto()
    WAITING = auto()
    REVIEWING = auto()
    APPROVING = auto()
    APPROVED = auto()
    REDEEMING = auto()
    REDEEMED = auto()
    CLOSED = auto()


class ManagerJoin:
    """One exact original pairing, isolated guest browser and request, no retry.

    Construct only on the host. ``observe_owner()`` and ``observe_browser(browser)``
    are bounded trusted lookups as in ManagerAccess. The latter must verify the
    exact manager-origin browser from a distinct site admission, not a native
    guest registry, a browser assertion, or a reconstructed BrowserSession.

    ``verify_pairing(scope, native, browser, *, deadline, cancelled)`` must
    freshly prove that this native pairing is authenticated to the original
    native service AND that this exact manager browser is its linked isolated
    companion. It returns the original native object only on positive proof.
    Returning an input just because it has the right type, or verifying only a
    native cookie, is not that proof. ``confirm_local(review, *, deadline,
    cancelled)`` presents the exact review in the independent foreground host
    UI and returns that same object only on explicit approval. Neither callback
    can be selected by request input. Both must honor the monotonic deadline
    and cancellation predicate and must not forward or retain credentials here.

    Only ``request_review`` is for the native adapter. Only ``redeem`` is for
    the separate manager adapter, which must supply its live server-side
    browser lookup and actual verified origin. The other methods are host-only.
    Capabilities are fixed by local policy; terminal control and mutations
    require another approval path. There is no browser-visible handoff token.
    The producer must preserve identity across observations and stop this
    coordinator before retiring or replacing its owner or browser authority.
    """

    def __init__(
        self,
        scope: access.ManagerScope,
        native: NativePairing,
        browser: GuestGrant,
        *,
        capabilities: frozenset[access.Capability],
        observe_owner: Callable[[], access.ManagerScope | None],
        observe_browser: Callable[[GuestGrant], GuestGrant | None],
        verify_pairing: NativePairingVerifier,
        confirm_local: ForegroundConfirmation,
    ):
        if (
            type(scope) is not access.ManagerScope
            or type(native) is not NativePairing
            or native.scope is not scope
            or type(browser) is not GuestGrant
            or not _expiry(browser.expires_at)
            or type(capabilities) is not frozenset
            or not capabilities
            or any(
                type(capability) is not access.Capability for capability in capabilities
            )
            or not capabilities <= _JOIN_CAPABILITIES
            or not all(
                callable(callback)
                for callback in (
                    observe_owner,
                    observe_browser,
                    verify_pairing,
                    confirm_local,
                )
            )
        ):
            raise access.ManagerAccessError()
        with native._claim_lock:
            if native._claimed.is_set():
                raise access.ManagerAccessError()
            native._claimed.set()
        self._scope = scope
        self._native = native
        self._browser = browser
        self._capabilities = capabilities
        self._observe_owner = observe_owner
        self._observe_browser = observe_browser
        self._verify_pairing = verify_pairing
        self._confirm_local = confirm_local
        # Own this registry so our cancellation can fence approval even while
        # ManagerAccess is running its out-of-lock owner/browser checks.
        self._access = access.ManagerAccess(
            scope,
            observe_owner=observe_owner,
            observe_browser=self._browser_for_use,
        )
        self._lock = Lock()
        self._stopped = Event()
        self._phase = _Phase.NEW
        self._deadline = min(native.expires_at, browser.expires_at)
        self._review = None
        self._grant = None

    def _browser_for_use(self, browser):
        if browser is not self._browser or self._stopped.is_set():
            return None
        with self._lock:
            redeemed = self._phase is _Phase.REDEEMED
        if not redeemed:
            # Approval and redemption have already checked the link within
            # their one-use review window. No browser can obtain this access
            # object until the redeem transition finishes.
            return self._observe_browser(browser)
        deadline = min(
            self._native.expires_at, browser.expires_at, monotonic() + _VERIFY_SECONDS
        )
        if (
            monotonic() < deadline
            and self._observe_browser(browser) is browser
            and self._verify_pairing(
                self._scope,
                self._native,
                browser,
                deadline=deadline,
                cancelled=self._stopped.is_set,
            )
            is self._native
            and self._observe_owner() is self._scope
            and self._observe_browser(browser) is browser
            and monotonic() < deadline
            and self._in_phase(_Phase.REDEEMED)
        ):
            return browser
        # ManagerAccess retires the grant on loss instead of reissuing it.
        return None

    def _close_locked(self):
        self._phase = _Phase.CLOSED
        self._stopped.set()
        self._review = self._grant = None
        self._access.close()

    def _expire_locked(self):
        if self._phase not in (_Phase.CLOSED, _Phase.REDEEMED):
            if monotonic() >= self._deadline:
                self._close_locked()

    def _in_phase(self, phase):
        with self._lock:
            self._expire_locked()
            return self._phase is phase

    def _fail_if(self, phase):
        with self._lock:
            if self._phase is phase:
                self._close_locked()

    def _current(self, phase):
        if not self._in_phase(phase):
            return False
        deadline = min(self._deadline, monotonic() + _VERIFY_SECONDS)
        try:
            return (
                self._observe_owner() is self._scope
                and self._observe_browser(self._browser) is self._browser
                and monotonic() < deadline
                and not self._stopped.is_set()
                and self._verify_pairing(
                    self._scope,
                    self._native,
                    self._browser,
                    deadline=deadline,
                    cancelled=self._stopped.is_set,
                )
                is self._native
                and monotonic() < deadline
                and not self._stopped.is_set()
                and self._observe_owner() is self._scope
                and self._observe_browser(self._browser) is self._browser
                and monotonic() < deadline
                and self._in_phase(phase)
            )
        except Exception:  # noqa: BLE001 - never expose verifier diagnostics.
            return False

    def request_review(self, native: NativePairing, *, origin: str) -> bool:
        """Native adapter: at most one fixed acknowledgement, no review or grant."""
        if native is not self._native or type(origin) is not str:
            return False
        if origin != self._scope.native_origin:
            return False
        with self._lock:
            self._expire_locked()
            if self._phase is not _Phase.NEW:
                return False
            self._deadline = min(self._deadline, monotonic() + REVIEW_SECONDS)
            self._phase = _Phase.VERIFYING
        try:
            if not self._current(_Phase.VERIFYING):
                return False
            with self._lock:
                self._expire_locked()
                if self._phase is not _Phase.VERIFYING:
                    return False
                self._phase = _Phase.WAITING
                return True
        finally:
            self._fail_if(_Phase.VERIFYING)

    def take_review(self) -> LocalReview | None:
        """Foreground host: get the one review for display, not a browser receipt."""
        with self._lock:
            self._expire_locked()
            if self._phase is not _Phase.WAITING:
                return None
            self._phase = _Phase.REVIEWING
            self._review = LocalReview(self._scope, self._capabilities, self._deadline)
            return self._review

    def approve(self, review: LocalReview) -> bool:
        """Foreground host: spend the exact review, then stage private admission."""
        with self._lock:
            self._expire_locked()
            if self._phase is not _Phase.REVIEWING or self._review is not review:
                return False
            self._review = None
            self._phase = _Phase.APPROVING
        try:
            approved = self._confirm_local(
                review, deadline=self._deadline, cancelled=self._stopped.is_set
            )
            if approved is not review or not self._current(_Phase.APPROVING):
                return False
            grant = self._access.approve(self._browser, self._capabilities)
            with self._lock:
                self._expire_locked()
                if self._phase is not _Phase.APPROVING:
                    return False
                self._grant = grant
                self._phase = _Phase.APPROVED
                return True
        except Exception:  # noqa: BLE001 - refuse without local prompt diagnostics.
            return False
        finally:
            self._fail_if(_Phase.APPROVING)

    def redeem(self, browser: GuestGrant, *, origin: str) -> ManagerRedemption | None:
        """Manager adapter only: return the one private grant on its exact origin."""
        if browser is not self._browser or type(origin) is not str:
            return None
        if origin != self._scope.manager_origin:
            return None
        with self._lock:
            self._expire_locked()
            if self._phase is not _Phase.APPROVED:
                return None
            grant = self._grant
            self._phase = _Phase.REDEEMING
        try:
            if not self._current(_Phase.REDEEMING):
                return None
            # A normal access check also verifies expiry, revocation and latest
            # owner/browser liveness; it is not a substitute for the join proof.
            if (
                self._access.require(
                    grant,
                    browser=browser,
                    origin=origin,
                    capability=min(self._capabilities, key=lambda cap: cap.value),
                )
                is not self._scope
            ):
                return None
            with self._lock:
                self._expire_locked()
                if self._phase is not _Phase.REDEEMING:
                    return None
                self._grant = None
                self._phase = _Phase.REDEEMED
                return ManagerRedemption(self._access, grant)
        except access.ManagerAccessError:
            return None
        finally:
            self._fail_if(_Phase.REDEEMING)

    def expire(self) -> None:
        """Host lifecycle tick: drop an expired staged request; no timer is started."""
        with self._lock:
            self._expire_locked()

    def cancel(self) -> bool:
        """Host only: cancel an unused request, including an in-flight local review."""
        with self._lock:
            self._expire_locked()
            if self._phase in (_Phase.NEW, _Phase.REDEEMED, _Phase.CLOSED):
                return False
            self._close_locked()
            return True

    def close(self) -> None:
        """Host teardown: fence everything, including a redeemed ManagerAccess."""
        with self._lock:
            self._close_locked()
