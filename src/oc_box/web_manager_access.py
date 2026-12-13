"""Host-approved manager permissions, separate from native browser sign-in.

Internal, unserved boundary. The caller must independently verify a live
owner, the actual request origin, browser authentication and foreground
approval. These records are not a listener, bearer, cookie or owner proof.
"""

import re
from dataclasses import dataclass
from enum import Enum
from threading import Lock, current_thread
from time import monotonic

if __package__:
    from .web_admission import BrowserSession
    from .web_studio_guest import GuestGrant
else:
    from web_admission import BrowserSession
    from web_studio_guest import GuestGrant


_NATIVE_ORIGIN = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})")
_MANAGER_ORIGIN = re.compile(r"http://127\.0\.0\.2:([1-9][0-9]{0,4})")
_LIMIT = 16
_TTL = 1800
_REFUSAL = "Browser manager access is not available."


class ManagerAccessError(ValueError):
    def __init__(self):
        super().__init__(_REFUSAL)


class Capability(Enum):
    STATUS = "status"
    SESSIONS = "sessions"
    LOGS = "logs"
    STORAGE = "storage"
    STORAGE_MEASURE = "storage-measure"
    TERMINAL_CONTROL = "terminal-control"
    WORKSPACE_PREFERENCES = "workspace-preferences"
    SESSION_ARCHIVE = "session-archive"
    SESSION_DELETE = "session-delete"
    WORKSPACE_REMOVE = "workspace-remove"
    BACKUP = "backup"
    RESTORE = "restore"


def _origin(pattern, value):
    if type(value) is not str or len(value) > 22:
        return False
    match = pattern.fullmatch(value)
    return match is not None and int(match[1]) <= 65535


def _id(value, size):
    return (
        type(value) is str
        and len(value) == size
        and re.fullmatch(r"[a-f0-9]+", value) is not None
    )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ManagerScope:
    """Exact manager/owner binding for the candidate separated loopback sites."""

    workspace_id: str
    owner_generation: str
    container_id: str
    native_origin: str
    manager_origin: str

    def __post_init__(self):
        # Native and management content must not share an origin or just vary
        # a port on one cookie host. Deployment still needs browser validation.
        if not (
            _id(self.workspace_id, 32)
            and _id(self.owner_generation, 32)
            and _id(self.container_id, 64)
            and _origin(_NATIVE_ORIGIN, self.native_origin)
            and _origin(_MANAGER_ORIGIN, self.manager_origin)
        ):
            raise ManagerAccessError()


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ResidentTerminalScope:
    """A distinct scope derived from the exact activated resident pair.

    Never accepted by legacy ManagerJoin, settings, or other manager
    capabilities. Origin strings cannot construct it.
    """

    owner: object
    coordinator: object
    identity: object
    _listening: object

    def __init__(self, owner, coordinator, *, deadline):
        if __package__:
            from .web_manager_acceptors import PairedAcceptors
            from .web_studio_guest_owner import GuestOwnerIdentity
            from .web_studio_guest_resident_producer import HeldResidentOwner
        else:
            from web_manager_acceptors import PairedAcceptors
            from web_studio_guest_owner import GuestOwnerIdentity
            from web_studio_guest_resident_producer import HeldResidentOwner

        if (
            type(owner) is not HeldResidentOwner
            or type(coordinator) is not PairedAcceptors
            or type(deadline) not in (int, float)
            or not monotonic() < deadline < float("inf")
            or current_thread() is not coordinator._foreground
            or coordinator._allocation._foreground is not coordinator._foreground
            or not owner._control_withheld()
        ):
            raise ManagerAccessError()
        identity = owner.identity
        if (
            type(identity) is not GuestOwnerIdentity
            or not _id(identity.workspace_id, 32)
            or not _id(identity.generation, 32)
            or not _id(identity.container_id, 64)
        ):
            raise ManagerAccessError()
        object.__setattr__(self, "owner", owner)
        object.__setattr__(self, "coordinator", coordinator)
        object.__setattr__(self, "identity", identity)
        object.__setattr__(self, "_listening", coordinator._listening)
        if (
            not self._pair_current()
            or not coordinator._scope_current(deadline=deadline)
            or not owner._control_withheld()
            or not self._pair_current()
            or monotonic() >= deadline
        ):
            raise ManagerAccessError()

    def _pair_current(self):
        coordinator = self.coordinator
        listening = self._listening
        return (
            coordinator._listening is listening
            and listening._scope is self.identity is self.owner.identity
            and coordinator._native.site is listening.prelisten.native
            and coordinator._manager.site is listening.prelisten.manager
            and coordinator._site_current(coordinator._native)
            and coordinator._site_current(coordinator._manager)
            and coordinator._owns()
            and coordinator._live()
        )

    @property
    def workspace_id(self):
        return self.identity.workspace_id

    @property
    def owner_generation(self):
        return self.identity.generation

    @property
    def container_id(self):
        return self.identity.container_id

    @property
    def native_origin(self):
        return self._listening.prelisten.native.origin

    @property
    def manager_origin(self):
        return self._listening.prelisten.manager.origin


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class AttachedTerminalScope:
    """Terminal-only scope derived from an active live attached/owned Studio pair."""

    owner: object
    coordinator: object
    identity: object
    _listening: object

    def __init__(self, owner, coordinator, *, deadline):
        if __package__:
            from . import web_manager_owner as owners
            from .web_manager_acceptors import PairedAcceptors
            from .web_studio_guest_owner import GuestOwnerIdentity
        else:
            import web_manager_owner as owners
            from web_manager_acceptors import PairedAcceptors
            from web_studio_guest_owner import GuestOwnerIdentity

        if (
            not owners._is_attached(owner)
            or type(coordinator) is not PairedAcceptors
            or type(deadline) not in (int, float)
            or not monotonic() < deadline < float("inf")
        ):
            raise ManagerAccessError()
        identity = owner.identity
        if (
            type(identity) is not GuestOwnerIdentity
            or not _id(identity.workspace_id, 32)
            or not _id(identity.generation, 32)
            or not _id(identity.container_id, 64)
        ):
            raise ManagerAccessError()
        object.__setattr__(self, "owner", owner)
        object.__setattr__(self, "coordinator", coordinator)
        object.__setattr__(self, "identity", identity)
        object.__setattr__(self, "_listening", coordinator._listening)
        if not self._pair_current() or monotonic() >= deadline:
            raise ManagerAccessError()

    def _pair_current(self):
        coordinator = self.coordinator
        listening = self._listening
        return (
            coordinator._listening is listening
            and listening._scope is self.identity is self.owner.identity
            and coordinator._native.site is listening.prelisten.native
            and coordinator._manager.site is listening.prelisten.manager
            and coordinator._site_current(coordinator._native)
            and coordinator._site_current(coordinator._manager)
            and coordinator._owns()
            and coordinator._live()
            and self.owner._in_original_scope()
        )

    @property
    def workspace_id(self):
        return self.identity.workspace_id

    @property
    def owner_generation(self):
        return self.identity.generation

    @property
    def container_id(self):
        return self.identity.container_id

    @property
    def native_origin(self):
        return self._listening.prelisten.native.origin

    @property
    def manager_origin(self):
        return self._listening.prelisten.manager.origin


_TERMINAL_ONLY = frozenset({Capability.TERMINAL_CONTROL})
_SCOPE_TYPES = (ManagerScope, ResidentTerminalScope, AttachedTerminalScope)
_TERMINAL_ONLY_SCOPES = (ResidentTerminalScope, AttachedTerminalScope)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ManagerGrant:
    scope: ManagerScope | ResidentTerminalScope | AttachedTerminalScope
    browser: BrowserSession | GuestGrant
    capabilities: frozenset[Capability]
    expires_at: float


def _browser_expires(browser, now):
    if type(browser) not in (BrowserSession, GuestGrant):
        return False
    expiry = browser.expires_at
    return type(expiry) in (int, float) and now < expiry < float("inf")


class ManagerAccess:
    """One host-owned registry. Scope, browser identity and approvals never widen.

    The probes must be bounded and return the exact original scope and current
    authenticated browser objects, not booleans asserted by browser code. Do
    not call host approval from request dispatch. A returned scope authorizes
    only the checked use, not a native lease or a mutation without the
    downstream review, revalidation, and cleanup contract.
    """

    def __init__(self, scope, *, observe_owner, observe_browser):
        if type(scope) not in _SCOPE_TYPES or not (
            callable(observe_owner) and callable(observe_browser)
        ):
            raise ManagerAccessError()
        self._scope = scope
        self._observe_owner = observe_owner
        self._observe_browser = observe_browser
        self._grants = {}
        self._closed = False
        self._lock = Lock()

    def _expire(self, now):
        for browser, grant in tuple(self._grants.items()):
            if not _browser_expires(browser, now):
                del self._grants[browser]
            elif grant is not None and grant.expires_at <= now:
                # This same authenticated browser cannot reopen an expired
                # manager grant. Keep its slot until browser authentication ends.
                self._grants[browser] = None

    def _current(self, browser):
        try:
            owner = self._observe_owner()
        except Exception:  # noqa: BLE001 - uncertain observation is not owner authority.
            owner = None
        if owner is not self._scope:
            self.close()
            return False
        try:
            return self._observe_browser(browser) is browser
        except Exception:  # noqa: BLE001 - no raw auth callback error reaches the browser.
            return False

    def approve(self, browser, capabilities):
        """Create a grant after explicit local scope approval by a trusted caller."""
        now = monotonic()
        if (
            not _browser_expires(browser, now)
            or type(capabilities) is not frozenset
            or not capabilities
            or any(type(capability) is not Capability for capability in capabilities)
            or (
                type(self._scope) in _TERMINAL_ONLY_SCOPES
                and capabilities != _TERMINAL_ONLY
            )
        ):
            raise ManagerAccessError()
        with self._lock:
            self._expire(now)
            if self._closed or len(self._grants) >= _LIMIT or browser in self._grants:
                raise ManagerAccessError()
        if not self._current(browser):
            raise ManagerAccessError()
        with self._lock:
            now = monotonic()
            self._expire(now)
            if (
                self._closed
                or not _browser_expires(browser, now)
                or len(self._grants) >= _LIMIT
                or browser in self._grants
            ):
                raise ManagerAccessError()
            grant = ManagerGrant(
                self._scope, browser, capabilities, min(browser.expires_at, now + _TTL)
            )
            self._grants[browser] = grant
            return grant

    def require(self, grant, *, browser, origin, capability):
        """Check exact origin, target and approval before any backend work."""
        if (
            type(grant) is not ManagerGrant
            or grant.scope is not self._scope
            or grant.browser is not browser
            or type(browser) not in (BrowserSession, GuestGrant)
            or type(origin) is not str
            or origin != self._scope.manager_origin
            or type(capability) is not Capability
        ):
            raise ManagerAccessError()
        with self._lock:
            self._expire(monotonic())
            if (
                self._grants.get(browser) is not grant
                or capability not in grant.capabilities
            ):
                raise ManagerAccessError()
        if not self._current(browser):
            self.revoke(grant)
            raise ManagerAccessError()
        with self._lock:
            # Revocation/expiry wins if it happens during the out-of-lock probe.
            self._expire(monotonic())
            if self._grants.get(browser) is not grant:
                raise ManagerAccessError()
            return self._scope

    def revoke(self, grant):
        """Fence this grant; not proof that an already admitted action ended."""
        if (
            type(grant) is not ManagerGrant
            or grant.scope is not self._scope
            or type(grant.browser) not in (BrowserSession, GuestGrant)
        ):
            return False
        with self._lock:
            if self._grants.get(grant.browser) is not grant:
                return False
            self._grants[grant.browser] = None
            return True

    def close(self):
        """Permanently fence the profile. The transport must drain separately."""
        with self._lock:
            self._closed = True
            self._grants.clear()
