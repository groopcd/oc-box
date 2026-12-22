"""Unserved bootstrap and document possession, not sign-in or a grant."""

import codecs
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import re
import secrets
from threading import Lock
from time import monotonic

if __package__:
    from . import web_manager_document_reads as document_reads
    from . import web_manager_ingress as ingress, web_manager_owner as owners
    from . import web_manager_reservations as ports, web_native_pair as native
    from . import web_manager_settings_proposals as settings_proposals
    from . import web_manager_stock_composer as composer
    from . import web_manager_stock_send as stock_send
    from . import web_studio_compat as compat
    from .web_manager_stock_session import SelectedSession, valid_session
else:
    import web_manager_document_reads as document_reads
    import web_manager_ingress as ingress
    import web_manager_owner as owners
    import web_manager_reservations as ports
    import web_manager_settings_proposals as settings_proposals
    import web_manager_stock_composer as composer
    import web_manager_stock_send as stock_send
    import web_native_pair as native
    import web_studio_compat as compat
    from web_manager_stock_session import SelectedSession, valid_session


_TTL = 30
# The paired application needs time for an independent host review and use of
# the resulting five-minute grant. This is an absolute cap, not a renewal.
_PROVED_TTL = _TTL + document_reads._REVIEW_SECONDS + document_reads._GRANT_SECONDS
_ASSET_PARALLEL = 48
_ASSET_USES = 4
_DOCUMENT_SECONDS = 8
_MOUNT_SECONDS = 8
_STOCK_STARTUP_SECONDS = 60
_MOUNT_DOMAIN = b"oc-box/studio-manager/before-mount/v1\0"
_RESERVE_SECONDS = 20
_SIZE = 32
_CHAT_KEY = b"oc-box/studio-manager/chat-key/v1\0"
_CHAT_ACTION = b"oc-box/studio-manager/chat-action/v1\0"
_CHAT_REFRESH_READS = frozenset({1, 5, 6, 10, 12, 17, 19, 20, 22, 23, 24})
_CHAT_SESSION_READS = frozenset({1, 10, 12, 17, 19})
_CHAT_SELECTION_ACTIONS = frozenset({4, 13, 14})
_ORIGINAL_MOUNT = b"oc-box/studio-manager/original-mount/v1\0"


def _nonce():
    return secrets.token_bytes(_SIZE)


def _value(value):
    return type(value) is bytes and len(value) == _SIZE


def _matches(expected, actual):
    return _value(expected) and _value(actual) and hmac.compare_digest(expected, actual)


def _proof(key, purpose, *values):
    # Retain the lab domain separator and fixed-width WebCrypto transcript.
    return hmac.digest(
        key, b"studio-tab-fixture/v1/" + purpose + b"\0" + b"".join(values), "sha256"
    )


def _frame_commitment(slot, opening):
    return sha256(b"studio-tab-fixture/v1/frame\0" + slot + opening).digest()


def _document_key(enrolled, slot):
    return hmac.digest(
        enrolled, b"oc-box/studio-manager/document-key/v1\0" + slot, "sha256"
    )


def _document_proof(key, challenge):
    return hmac.digest(
        key, b"oc-box/studio-manager/document-proof/v1\0" + challenge, "sha256"
    )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ReservedNative:
    """Trusted foreground reservation, not evidence that native mint succeeded."""

    listening: ports._ListeningPair
    code: str
    expires_at: float


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class BootstrapEvent:
    operation: ingress.Operation
    value: bytes | None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class NativeAttempt:
    """Only for the private native relay on the admitted frame worker."""

    listening: ports._ListeningPair
    exchange: object
    origin: str
    code: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class NativeReply:
    """Exact attempt result from a trusted relay; still not write evidence."""

    attempt: NativeAttempt
    raw: bytes


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class ResponseWitness:
    """Complete local write, not proof of receipt, cookie storage or sign-in."""

    listening: ports._ListeningPair
    exchange: object
    enrollment: object
    digest: bytes
    expires_at: float


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _CheckedPairing:
    """Private native transport record, not a browser-side observation."""

    listening: ports._ListeningPair
    exchange: object
    digest: bytes


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class DocumentPossession:
    """One exact enrolled document proof, not a session, grant or approval."""

    response: ResponseWitness
    pairing: _CheckedPairing
    manager_exchange: object
    expires_at: float


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class DocumentChallenge:
    """Public nonce to sign, never native evidence or a manager grant."""

    nonce: bytes
    expires_at: float


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _NativeReturn:
    response: ResponseWitness
    pairing: _CheckedPairing
    exchange: object


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _BeforeMountAttempt(_NativeReturn):
    """Spent opening challenge on the exact native confirmation worker."""

    chat: bool = False
    original: "_ChatAdmission | None" = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ChatProof:
    attempt: _BeforeMountAttempt
    profile: SelectedSession
    project: str
    cookie: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ChatAdmission:
    """Only the proved manager document on this verified native root."""

    document: DocumentPossession
    mount: "BeforeMountAssociation"
    proof: _ChatProof
    key: bytes


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ChatAttempt:
    admission: _ChatAdmission
    exchange: object
    text: str | None
    select_session: str | None = None
    rail: bool = False
    live_action: tuple[int, str | None] | None = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _MountChallenge:
    response_exchange: object
    slot: bytes
    nonce: bytes
    expected: bytes


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class BeforeMountAssociation:
    """Launch association before stock navigation; not live frame evidence."""

    response: ResponseWitness
    pairing: _CheckedPairing
    exchange: object
    expires_at: float


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _StockReadAttempt(_NativeReturn):
    entry: BeforeMountAssociation
    path: bytes


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _StockAssetAttempt(_StockReadAttempt):
    """One exact manifest path of the checked stock entry."""

    profile: SelectedSession | None = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _StockEventAttempt(_StockReadAttempt):
    """One exact native event worker for the checked stock entry."""


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _StockSendAttempt(_StockReadAttempt):
    profile: SelectedSession
    project: str
    prompt: stock_send.Prompt
    blocked: bool = False


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _StockComposerAttempt(_StockReadAttempt):
    profile: SelectedSession
    project: str
    kind: str
    choice: composer.Choice | None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _StockSessionAttempt(_StockReadAttempt):
    profile: SelectedSession
    project: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _StockReply:
    attempt: _NativeReturn
    raw: bytes
    assets_linked: bool = False
    session_project: str | None = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ReadLaunch:
    before_mount: BeforeMountAssociation
    document: DocumentPossession


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class NativeRoleObservation:
    """Fresh issued-cookie evidence, explicitly not an iframe identity."""

    response: ResponseWitness
    pairing: _CheckedPairing
    exchange: object
    observed_at: float
    expires_at: float


def _checked_reply(reply, attempt):
    if type(reply) is not NativeReply or reply.attempt is not attempt:
        return None
    raw = reply.raw
    if (
        type(raw) is not bytes
        or not 0 < len(raw) <= ingress._HEAD_LIMIT
        or not raw.startswith(b"HTTP/1.1 302 Found\r\n")
        or attempt.code.encode("ascii") in raw
        or b"basic " in raw.lower()
    ):
        return None
    try:
        parsed = native._reply(raw)
        native._parse_cookie(parsed, attempt.listening.prelisten.native.authority)
    except native.NativePairError:
        return None
    _, headers, _ = parsed
    optional = {
        "access-control-allow-origin": [attempt.origin],
        "access-control-allow-credentials": ["true"],
        "vary": ["Origin"],
        "connection": ["close"],
    }
    if headers.keys() - (
        {"location", "set-cookie", "transfer-encoding", "content-length", "date"}
        | optional.keys()
    ):
        return None
    if any(len(values) != 1 for values in headers.values()) or any(
        name in headers and headers[name] != expected
        for name, expected in optional.items()
    ):
        return None
    if (
        "date" in headers
        and re.fullmatch(
            r"[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT",
            headers["date"][0],
        )
        is None
    ):
        return None
    return raw


class _Possession:
    def __init__(
        self,
        owner,
        allocation,
        coordinator,
        reserved,
        observe_pairing,
        observe_return,
        observe_events,
        match_mount_cookie,
        stock_mount,
        stock_session,
        send_enabled,
        composer_enabled,
        read_handler,
        manager_status,
        manager_workspace_reads,
        manager_page,
        manager_settings,
        chat,
        read_only_chat,
        send_only_chat,
        *,
        grant_seconds=None,
        auto_panels=False,
        live_operations=False,
        factory_enabled=False,
    ):
        self._owner, self._allocation = owner, allocation
        self._chat_enabled = bool(chat)
        self._read_only_chat = bool(read_only_chat)
        self._send_only_chat = bool(send_only_chat)
        self._auto_panels_enabled = bool(auto_panels)
        self._live_ops_enabled = bool(live_operations)
        self._factory_enabled = factory_enabled
        self._chat_requires_read_grant = self._read_only_chat or self._send_only_chat
        self._chat_key = self._chat_proof = self._chat = self._chat_active = None
        self._chat_sequence = 0
        self._chat_read_sequences = {}
        self._chat_read_active = {}
        self._chat_selection_epoch = 0
        self._chat_selection_pending = False
        self._chat_send_blocked = False
        self._original_nonce = None
        self._original_page = self._original_script = self._original_spent = False
        self.coordinator = coordinator
        self._listening = coordinator._listening
        now = monotonic()
        invite_ttl = 300 if grant_seconds is not None else _TTL
        self._expires = min(now + invite_ttl, reserved.expires_at)
        self._proved_expires = (
            now + invite_ttl + document_reads._REVIEW_SECONDS + grant_seconds
            if grant_seconds is not None
            else now + _PROVED_TTL
        )
        self._lock = Lock()
        self._snapshot = ingress.PhaseSnapshot(self._listening, ingress.Phase.INVITED)
        self._invite, self._code = _nonce(), reserved.code
        self._announced = self._closed = False
        self._key = self._slot = self._commitment = self._binding = None
        self._enrollment = self._attempt = self._response = None
        self._observe_pairing = observe_pairing
        self._observe_return = observe_return
        self._observe_events = observe_events
        self._stock_event = None
        self._event_used = False
        self._match_mount_cookie = match_mount_cookie
        self._stock_mount = stock_mount
        self._manager_page = manager_page
        self._frame_offered = self._frame_script_offered = False
        self._selected_session = stock_session
        self._session_ready = False
        self._send_gate = stock_send.Gate() if send_enabled else None
        self._composer_gate = (
            composer.Gate()
            if composer_enabled or self._chat_requires_read_grant
            else None
        )
        self._session_project = None
        self._session_attempts = {}
        self._session_reads_used = {}
        self._stock_entry = None
        self._stock_read_attempts = {}
        self._stock_reads_used = set()
        self._stock_assets = False
        owner_version = getattr(owner, "version", None)
        if not compat.is_supported_studio_version(owner_version):
            owner_data = getattr(owner, "data", None)
            owner_version = (
                owner_data.get("opencode_version")
                if isinstance(owner_data, dict)
                else None
            )
        self._stock_version = (
            owner_version
            if compat.is_supported_studio_version(owner_version)
            else compat.PINNED_241_VERSION
        )
        self._asset_attempts = {}
        self._assets_used = {}
        self._mount = self._mount_deadline = self._mount_receipt = None
        self._mount_offered = False
        self._native_used = False
        self._native_return = self._native_observation = None
        self._document_key = self._document_slot = self._challenge = None
        self._pairing = self._document_response = self._document = (
            self._document_deadline
        ) = None
        self._read_key = None
        self._settings_enabled = bool(manager_settings)
        self._settings_key = self._settings_proposals = None
        self._reads = (
            document_reads._DocumentReads(
                owner,
                coordinator,
                observe_pairing,
                read_handler,
                status=manager_status,
                workspace_reads=manager_workspace_reads,
                browser_page=manager_page,
            )
            if manager_status or manager_workspace_reads or read_handler is not None
            else None
        )
        self._terminal_broker = None
        if self._selected_session is not None:
            self._phase(ingress.Phase.INVITED)

    def _phase(self, phase):
        self._snapshot = ingress.PhaseSnapshot(
            self._listening,
            phase,
            native_return=self._observe_return is not None
            and self._match_mount_cookie is None,
            before_mount=self._match_mount_cookie is not None,
            stock_mount=self._stock_mount,
            stock_assets=self._stock_assets,
            stock_events=self._observe_events is not None,
            selected_session=self._selected_session,
            session_ready=self._session_ready,
            stock_send=self._send_gate is not None,
            stock_composer=self._composer_gate is not None,
            chat=self._chat_enabled,
            stock_version=self._stock_version,
        )

    def _clear(self):
        self._closed = True
        self._chat_key = self._chat_proof = self._chat = self._chat_active = None
        self._chat_read_active = {}
        self._chat_selection_pending = False
        self._original_nonce = None
        self._phase(ingress.Phase.CLOSED)
        self._invite = self._code = self._key = self._slot = None
        self._commitment = self._binding = self._enrollment = None
        self._attempt = self._response = None
        self._native_return = self._native_observation = None
        self._mount = self._mount_deadline = self._mount_receipt = None
        self._stock_entry = None
        self._stock_event = None
        self._session_ready = False
        if self._send_gate is not None:
            self._send_gate.active = None
            self._send_gate.dispatched = None
            self._send_gate.seen.clear()
        if self._composer_gate is not None:
            self._composer_gate.reading.clear()
            self._composer_gate.choosing = None
        self._session_project = None
        self._session_attempts.clear()
        self._session_reads_used.clear()
        self._stock_assets = False
        self._stock_read_attempts.clear()
        self._stock_reads_used.clear()
        self._asset_attempts.clear()
        self._assets_used.clear()
        self._mount_offered = False
        self._document_key = self._document_slot = self._challenge = None
        self._read_key = None
        self._settings_key = None
        self._pairing = self._document_response = self._document = (
            self._document_deadline
        ) = None

    def _live(self):
        if not self._closed and (
            monotonic() >= self._expires
            or self.coordinator._fenced.is_set()
            or (
                self._mount_deadline is not None and monotonic() >= self._mount_deadline
            )
            or (
                self._document_deadline is not None
                and monotonic() >= self._document_deadline
            )
            # The stock surface (including Send) shares the original document's
            # grant from its one deferred mount through its last native request.
            or (self._stock_entry is not None and not self._chat_reads_current())
        ):
            self._clear()
        return not self._closed

    def close(self):
        """Revoke this state and the original workers; not a drain verdict."""
        self.revoke_manager_reads()
        with self._lock:
            self._clear()
        try:
            self.coordinator.fence()
        finally:
            self._allocation.close()

    def take_invitation(self):
        """Return the one host fragment value to the original foreground only."""
        if not owners._foreground(self._owner):
            return None
        if not self.coordinator._scope_current(deadline=self._expires):
            self.close()
            return None
        with self._lock:
            if self._live() and not self._announced:
                self._announced = True
                return self._invite
        return None

    def _observe_phase(self, listening, *, deadline, role=None):
        if self._reads is not None and role is ports.Role.MANAGER:
            read_phase = self._reads.phase(listening, deadline=deadline)
            if read_phase is not None:
                return read_phase
        with self._lock:
            if listening is self._listening and monotonic() < deadline and self._live():
                return self._snapshot
        return None

    def _apply(self, request):
        exchange = request._exchange
        if (
            type(exchange) is not ingress._RequestExchange
            or getattr(self.coordinator._active, "exchange", None) is not exchange
            or not exchange.current(request)
        ):
            return None
        op = request.operation
        with self._lock:
            if (
                not self._live()
                or not self._announced
                or not ingress._same_stock_phase(exchange.snapshot, self._snapshot, op)
                or not exchange.local(request)
            ):
                return None
            if (
                op
                in (
                    ingress.Operation.MANAGER_DOCUMENT,
                    ingress.Operation.MANAGER_TERMINAL_ASSET,
                )
                or op in ingress._PAGE_ASSETS
            ):
                return BootstrapEvent(op, None)
            if op is ingress.Operation.NATIVE_DOCUMENT:
                return BootstrapEvent(op, self._slot)
            if op is ingress.Operation.NATIVE_BOOTSTRAP:
                return BootstrapEvent(op, None)
            if op in ingress._ORIGINAL_OPERATIONS:
                return self._apply_original(request)
            if op is ingress.Operation.ENROLL:
                invite, key = request.fields
                if not _matches(self._invite, invite) or not _value(key):
                    return None
                self._slot, self._key = _nonce(), key
                if self._observe_pairing is not None:
                    self._document_slot = self._slot
                    self._document_key = _document_key(key, self._slot)
                if self._reads is not None:
                    self._read_key = document_reads._read_key(key, self._slot)
                if self._settings_enabled:
                    self._settings_key = settings_proposals._settings_key(
                        key, self._slot
                    )
                if self._chat_enabled:
                    self._chat_key = hmac.digest(key, _CHAT_KEY + self._slot, "sha256")
                self._enrollment, self._invite = object(), None
                self._phase(ingress.Phase.REGISTERED)
                return BootstrapEvent(op, self._slot)
            if op is ingress.Operation.PIN:
                slot, commitment, proof = request.fields
                if (
                    (self._manager_page and not self._frame_script_offered)
                    or not _matches(self._slot, slot)
                    or not _value(commitment)
                    or not _matches(_proof(self._key, b"pin", slot, commitment), proof)
                ):
                    return None
                self._commitment, self._binding = commitment, _nonce()
                self._key = None
                self._phase(ingress.Phase.PINNED)
                return BootstrapEvent(op, self._binding)
            if op is ingress.Operation.REDEEM:
                binding, opening = request.fields
                if (
                    not _matches(self._binding, binding)
                    or not _value(opening)
                    or not _matches(
                        self._commitment, _frame_commitment(self._slot, opening)
                    )
                ):
                    return None
                self._attempt = NativeAttempt(
                    self._listening, exchange.identity, request.origin, self._code
                )
                if self._match_mount_cookie is not None:
                    nonce = _nonce()
                    self._mount = _MountChallenge(
                        exchange.identity,
                        self._slot,
                        nonce,
                        hmac.digest(
                            opening, _MOUNT_DOMAIN + self._slot + nonce, "sha256"
                        ),
                    )
                self._code = self._commitment = self._slot = self._binding = None
                self._phase(ingress.Phase.CLOSED)  # No second pre-native request.
                return self._attempt
            if op in (
                ingress.Operation.DOCUMENT_CHALLENGE,
                ingress.Operation.DOCUMENT_PROOF,
            ):
                return self._apply_document(request)
            if op in ingress._MOUNT_OPERATIONS:
                return self._apply_mount(request)
            if op is ingress.Operation.STOCK_ASSET:
                entry, path = self._stock_entry, request.stock_path
                profile = (
                    self._selected_session
                    if self._session_project is not None
                    else None
                )
                if (
                    not self._stock_assets
                    or entry is None
                    or ingress._stock_asset_spec(
                        path, profile, version=self._stock_version
                    )
                    is None
                    or self._assets_used.get(path, 0) >= _ASSET_USES
                    or path in self._asset_attempts
                    or len(self._asset_attempts) >= _ASSET_PARALLEL
                    or not self._pairing_current()
                ):
                    return None
                attempt = _StockAssetAttempt(
                    self._response,
                    self._pairing,
                    exchange.identity,
                    entry,
                    path,
                    profile,
                )
                self._asset_attempts[path] = attempt
                return attempt
            if op is ingress.Operation.STOCK_READ:
                entry, path = self._stock_entry, request.stock_path
                if (
                    not self._stock_mount
                    or entry is None
                    or path not in ingress.STOCK_STARTUP_READS
                    or path in self._stock_reads_used
                    or path in self._stock_read_attempts
                    or monotonic() >= entry.expires_at
                    or not self._pairing_current()
                ):
                    return None
                attempt = _StockReadAttempt(
                    self._response, self._pairing, exchange.identity, entry, path
                )
                self._stock_read_attempts[path] = attempt
                return attempt
            if op is ingress.Operation.STOCK_SESSION:
                entry, path = self._stock_entry, request.stock_path
                profile = self._selected_session
                if (
                    entry is None
                    or profile is None
                    or not self._session_ready
                    or self._session_project is None
                    or (rule := profile.reads.get(path)) is None
                    or self._session_reads_used.get(path, 0) >= rule.uses
                    or sum(a.path == path for a in self._session_attempts.values())
                    >= rule.uses
                    or not self._pairing_current()
                ):
                    return None
                attempt = _StockSessionAttempt(
                    self._response,
                    self._pairing,
                    exchange.identity,
                    entry,
                    path,
                    profile,
                    self._session_project,
                )
                self._session_attempts[exchange.identity] = attempt
                return attempt
            if op is ingress.Operation.STOCK_SEND:
                entry, profile = self._stock_entry, self._selected_session
                gate = self._send_gate
                if (
                    request.role is not ports.Role.NATIVE
                    or not self._session_ready
                    or gate is None
                    or gate.active is not None
                    or (
                        self._composer_gate is not None
                        and self._composer_gate.choosing is not None
                    )
                    or entry is None
                    or profile is None
                    or self._session_project is None
                    or request.stock_path != stock_send.target(profile)
                    or type(request._stock_prompt) is not stock_send.Prompt
                    or not self._pairing_current()
                ):
                    return None
                gate.active = _StockSendAttempt(
                    self._response,
                    self._pairing,
                    exchange.identity,
                    entry,
                    request.stock_path,
                    profile,
                    self._session_project,
                    request._stock_prompt,
                    blocked=self._chat_send_blocked or self._chat_write_active(),
                )
                return gate.active
            if op in (ingress.Operation.STOCK_COMPOSER, ingress.Operation.STOCK_CHOICE):
                return self._apply_composer(request)
            if op is ingress.Operation.STOCK_EVENTS:
                entry = self._stock_entry
                if (
                    self._observe_events is None
                    or entry is None
                    or self._stock_event is not None
                    or self._event_used
                    or not self._pairing_current()
                ):
                    return None
                self._stock_event = _StockEventAttempt(
                    self._response,
                    self._pairing,
                    exchange.identity,
                    entry,
                    b"/api/event",
                )
                return self._stock_event
            if op is ingress.Operation.NATIVE_RETURN:
                if (
                    self._observe_return is None
                    or self._native_used
                    or self._match_mount_cookie is not None
                ):
                    return None
                if not self._pairing_current():
                    self._clear()
                    return None
                self._native_used = True
                self._native_return = _NativeReturn(
                    self._response, self._pairing, exchange.identity
                )
                return self._native_return
        return None

    def _offer_browser_reply(self, request, event):
        exchange = request._exchange
        deadline = min(self._expires, exchange.deadline)
        op = request.operation
        word = event.value if type(event) is BootstrapEvent else None
        if type(event) is DocumentChallenge:
            word = event.nonce
            deadline = min(deadline, event.expires_at)
        elif type(event) is DocumentPossession:
            deadline = min(deadline, event.expires_at)
        spend = op in (
            ingress.Operation.ENROLL,
            ingress.Operation.PIN,
            ingress.Operation.DOCUMENT_CHALLENGE,
            ingress.Operation.DOCUMENT_PROOF,
        )
        written = frame_attempt = False
        try:
            if not exchange.current_after_phase(request, deadline):
                return
            with self._lock:
                if not self._live() or not exchange.local(request):
                    return
                phase = self._snapshot.phase
                if op is ingress.Operation.ENROLL:
                    expected = phase is ingress.Phase.REGISTERED and self._slot is word
                elif op is ingress.Operation.PIN:
                    expected = phase is ingress.Phase.PINNED and self._binding is word
                elif op is ingress.Operation.DOCUMENT_CHALLENGE:
                    expected = self._challenge is event and self._pairing_current()
                elif op is ingress.Operation.DOCUMENT_PROOF:
                    expected = (
                        phase is ingress.Phase.DOCUMENT_PROVED
                        and self._document is None
                        and event.manager_exchange is exchange.identity
                        and event.response is self._response
                        and self._pairing_current()
                    )
                else:
                    expected = exchange.snapshot is self._snapshot
                    if op is ingress.Operation.NATIVE_DOCUMENT:
                        expected = (
                            expected
                            and phase is ingress.Phase.REGISTERED
                            and not self._frame_offered
                        )
                        frame_attempt = expected
                    elif op is ingress.Operation.NATIVE_BOOTSTRAP:
                        expected = (
                            expected
                            and self._frame_offered
                            and not self._frame_script_offered
                        )
                        frame_attempt = expected
                    elif op is ingress.Operation.ORIGINAL_DOCUMENT:
                        expected = (
                            expected
                            and self._original_current(request._native_cookie)
                            and self._original_nonce is word
                            and not self._original_page
                        )
                    elif op is ingress.Operation.ORIGINAL_BOOTSTRAP:
                        expected = (
                            expected
                            and self._original_current(request._native_cookie)
                            and self._original_page
                            and not self._original_script
                        )
                if not expected:
                    return
                try:
                    written = exchange._write_bootstrap(request, word, deadline)
                    if written:
                        if op is ingress.Operation.NATIVE_DOCUMENT:
                            self._frame_offered = True
                        elif op is ingress.Operation.NATIVE_BOOTSTRAP:
                            self._frame_script_offered = True
                        elif op is ingress.Operation.ORIGINAL_DOCUMENT:
                            self._original_page = True
                        elif op is ingress.Operation.ORIGINAL_BOOTSTRAP:
                            self._original_script = True
                        elif op is ingress.Operation.DOCUMENT_PROOF:
                            self._document = event
                            if (
                                type(self._chat_proof) is _ChatProof
                                and type(self._mount_receipt) is BeforeMountAssociation
                                and self._chat_proof.attempt.exchange
                                is self._mount_receipt.exchange
                                and self._mount_receipt.pairing is event.pairing
                                and _value(self._chat_key)
                            ):
                                self._chat = _ChatAdmission(
                                    event,
                                    self._mount_receipt,
                                    self._chat_proof,
                                    self._chat_key,
                                )
                                # Extend only a positively acknowledged,
                                # one-time Chat admission. Invitation, mount,
                                # and document challenge lifetimes are not
                                # renewed; their original review receipts stay
                                # independently bounded.
                                self._document_deadline = None
                                self._expires = self._proved_expires
                            self._chat_key = self._chat_proof = None
                finally:
                    if (spend or frame_attempt) and not written:
                        self._clear()
        finally:
            if (spend or frame_attempt) and not written:
                with self._lock:
                    # A spent proof or uncertain bootstrap write never reopens.
                    self._clear()

    def _apply_mount(self, request):
        challenge = self._mount
        if challenge is None or (
            request.operation is ingress.Operation.STOCK_MOUNT
            and (not self._stock_mount or self._chat_requires_read_grant)
        ):
            return None
        if (
            not self._pairing_current()
            or challenge.response_exchange is not self._response.exchange
        ):
            self._clear()
            return None
        if (
            self._match_mount_cookie(
                self._response, self._pairing, request._native_cookie
            )
            is not True
        ):
            return None
        if request.operation is ingress.Operation.MOUNT_CHALLENGE:
            (slot,) = request.fields
            if not _matches(challenge.slot, slot):
                return None
            self._phase(ingress.Phase.MOUNT_CHALLENGE)
            return challenge
        nonce, proof = request.fields
        if not self._mount_offered or not _matches(challenge.nonce, nonce):
            return None
        self._mount = None
        self._phase(ingress.Phase.CLOSED)
        if not _matches(challenge.expected, proof):
            self._clear()
            return None
        self._native_return = _BeforeMountAttempt(
            self._response,
            self._pairing,
            request._exchange.identity,
            chat=self._chat_enabled
            and request.operation is ingress.Operation.MOUNT_CONFIRM,
        )
        return self._native_return

    def _offer_mount(self, request, challenge):
        exchange = request._exchange
        with self._lock:
            if not self._live() or self._mount is not challenge:
                return
            deadline = min(self._mount_deadline, exchange.deadline)
        if not exchange.current_after_phase(request, deadline):
            return
        with self._lock:
            if (
                self._live()
                and self._mount is challenge
                and not self._mount_offered
                and self._pairing_current()
                and exchange._write_mount_reply(request, challenge.nonce, deadline)
            ):
                # The fixed, bounded write and this state change share the
                # lock so a fast confirmation cannot precede the offer.
                self._mount_offered = True

    def _pairing_current(self):
        response, pairing = self._response, self._pairing
        return (
            response is not None
            and response is self._document_response
            and response.enrollment is self._enrollment
            and type(pairing) is _CheckedPairing
            and pairing.listening is response.listening is self._listening
            and pairing.exchange is response.exchange
            and pairing.digest == response.digest
            and self._observe_pairing(response) is pairing
        )

    def _chat_reads_current(self):
        """Under the possession lock; restricted views need the signed grant."""
        if not self._chat_requires_read_grant:
            return True
        chat = self._chat
        return type(chat) is _ChatAdmission and self._reads._approved_browser_document(
            chat.mount, chat.document
        )

    def _original_current(self, cookie):
        """Under the possession lock; cookie alone is not mount authority."""
        chat = self._chat
        return (
            self._stock_mount
            and not self._auto_panels_enabled
            and self._live()
            and not self._original_spent
            and self._stock_entry is None
            and type(chat) is _ChatAdmission
            and chat.document.response is self._response
            and chat.document.pairing is self._pairing
            and self._pairing_current()
            and self._chat_reads_current()
            and type(cookie) is str
            and hmac.compare_digest(cookie, chat.proof.cookie)
        )

    def _apply_original(self, request):
        if not self._original_current(request._native_cookie):
            return None
        op = request.operation
        if op is ingress.Operation.ORIGINAL_DOCUMENT:
            if self._original_nonce is not None:
                return None
            self._original_nonce = _nonce()
            return BootstrapEvent(op, self._original_nonce)
        if not self._original_page or not _value(self._original_nonce):
            return None
        if op is ingress.Operation.ORIGINAL_BOOTSTRAP:
            return None if self._original_script else BootstrapEvent(op, None)
        nonce, proof = request.fields
        if (
            not self._original_script
            or self._native_return is not None
            or not _matches(self._original_nonce, nonce)
            or not _matches(
                hmac.digest(self._chat.key, _ORIGINAL_MOUNT + nonce, "sha256"), proof
            )
        ):
            return None
        self._original_spent = True  # Never reload or issue replacement authority.
        self._original_nonce = None
        self._native_return = _BeforeMountAttempt(
            self._response,
            self._pairing,
            request._exchange.identity,
            original=self._chat,
        )
        return self._native_return

    def _chat_large_admissible(self, ordinal, kind, size):
        if (
            kind not in (11, 13, 14)
            or not ingress._CHAT_HEADER
            < size
            <= ingress._CHAT_HEADER + ingress._CHAT_LIVE_ATTACH_MAX
            or self._read_only_chat
            or self._send_only_chat
            or not self._auto_panels_enabled
            or not owners._is_attached(self._owner)
        ):
            return False
        with self._lock:
            grant = self._chat
            return (
                self._live()
                and type(grant) is _ChatAdmission
                and self._pairing_current()
                and self._chat_reads_current()
                and self._chat_active is None
                and not self._chat_send_blocked
                and ordinal > self._chat_sequence
            )

    def _dispatch_chat(self, request, relay):
        exchange, data = request._exchange, request._chat
        if (
            request.role is not ports.Role.MANAGER
            or getattr(self.coordinator._active, "exchange", None) is not exchange
            or type(data) not in (bytes, memoryview)
            or len(data) < ingress._CHAT_HEADER
            or not exchange.current(request)
        ):
            return
        view = memoryview(data)
        body_view = None
        try:
            prefix = bytes(view[:5])
            tag = bytes(view[5:37])
            body_view = view[37:]
            ordinal = int.from_bytes(prefix[:4], "big")
            kind = prefix[4]
            if self._read_only_chat and kind not in (1, 3):
                return
            if self._send_only_chat and kind not in (1, 2, 3):
                return
            attached_full = (
                owners._is_attached(self._owner)
                and not self._read_only_chat
                and not self._send_only_chat
            )
            live_panels = attached_full and self._auto_panels_enabled
            independent_read = live_panels and kind in _CHAT_REFRESH_READS
            session_read = independent_read and kind in _CHAT_SESSION_READS
            selection_action = live_panels and kind in _CHAT_SELECTION_ACTIONS
            live_switch = kind == 4 and live_panels
            live_rail = kind == 5 and live_panels
            live_factory = (
                kind in (20, 21, 22, 23, 24, 25)
                and live_panels
                and self._factory_enabled
            )
            live_read_op = (kind in (6, 8, 10, 12, 17, 19) and live_panels) or (
                kind in (20, 22, 23, 24) and live_factory
            )
            live_write_op = (
                kind in (7, 9) and attached_full and self._settings_enabled
            ) or (kind in (21, 25) and live_factory)
            live_send_attach = kind == 11 and live_panels
            live_command_op = kind in (13, 14) and live_panels
            live_preview_op = kind == 15 and live_panels
            live_question_op = kind == 16 and live_panels
            live_queue_write = kind == 18 and live_panels
            max_body = (
                ingress._CHAT_LIVE_ATTACH_MAX
                if (live_send_attach or live_command_op)
                else ingress._CHAT_ORCH_MAX
                if kind == 25
                else ingress._CHAT_TEXT_MAX
            )
            if len(body_view) > max_body:
                return
            if (
                (kind in (1, 3, 5, 6, 8, 10, 12, 17, 20) and len(body_view) != 0)
                or (
                    kind in (2, 4, 7, 9, 11, 13, 14, 15, 16, 18, 19, 21, 22, 23, 24, 25)
                    and len(body_view) == 0
                )
                or (
                    kind not in (1, 2, 3)
                    and not live_switch
                    and not live_rail
                    and not live_read_op
                    and not live_write_op
                    and not live_send_attach
                    and not live_command_op
                    and not live_preview_op
                    and not live_question_op
                    and not live_queue_write
                )
            ):
                return
            deadline = min(exchange.deadline, self._expires)

            def admissible_ordinal():
                # The signed opcode fixes its replay lane. Read arrival order
                # must never advance the ordered action's high-water mark.
                if independent_read:
                    return ordinal > self._chat_read_sequences.get(kind, 0) and (
                        not session_read or ordinal > self._chat_selection_epoch
                    )
                return self._chat_active is None and ordinal > self._chat_sequence

            with self._lock:
                grant = self._chat
                if (
                    not self._live()
                    or type(grant) is not _ChatAdmission
                    or not self._pairing_current()
                    or not self._chat_reads_current()
                    or not admissible_ordinal()
                ):
                    return
                grant_key = grant.key
            mac = hmac.new(grant_key, _CHAT_ACTION, "sha256")
            mac.update(prefix)
            mac.update(body_view)
            if not _matches(mac.digest(), tag):
                return
            if kind in (2, 4, 7, 9, 11, 13, 14, 15, 16, 18, 19, 21, 22, 23, 24, 25):
                try:
                    text = codecs.decode(body_view, "utf-8")
                except UnicodeError:
                    return
            else:
                text = None
            if live_switch and not valid_session(text):
                return
        finally:
            if body_view is not None:
                body_view.release()
            view.release()
        is_send = kind in (2, 11, 16, 18)
        if kind in (13, 14) and isinstance(text, str):
            try:
                parsed_cmd = json.loads(text)
            except ValueError:
                return
            if not isinstance(parsed_cmd, dict):
                return
            cmd_action = parsed_cmd.get("action")
            if (
                kind == 13 and cmd_action in ("command", "compact", "skill", "shell")
            ) or (kind == 14 and cmd_action == "create_and_send"):
                is_send = True
        with self._lock:
            if (
                not self._live()
                or self._chat is not grant
                or not self._pairing_current()
                or not self._chat_reads_current()
                or not admissible_ordinal()
            ):
                return
            if independent_read:
                # Spend a valid read even when the slot is busy, so it cannot
                # be replayed after that slot or an in-progress selection clears.
                self._chat_read_sequences[kind] = ordinal
                if kind in self._chat_read_active or (
                    session_read and self._chat_selection_pending
                ):
                    return
            else:
                self._chat_sequence = ordinal  # Never replay a spent action.
            selection_epoch = self._chat_selection_epoch if session_read else None
            send, choices = self._send_gate, self._composer_gate
            blocked = is_send and (
                self._chat_send_blocked
                or (send is not None and (send.active is not None or send.unconfirmed))
                or (
                    choices is not None
                    and (choices.choosing is not None or choices.uncertain)
                )
            )
            live_any = (
                live_switch
                or live_rail
                or live_read_op
                or live_write_op
                or live_send_attach
                or live_command_op
                or live_preview_op
                or live_question_op
                or live_queue_write
            )
            attempt = _ChatAttempt(
                grant,
                exchange.identity,
                None if (blocked or live_any) else text,
                select_session=text if live_switch else None,
                rail=live_rail,
                live_action=(
                    (kind, text)
                    if (
                        not blocked
                        and (
                            live_read_op
                            or live_write_op
                            or live_send_attach
                            or live_command_op
                            or live_preview_op
                            or live_question_op
                            or live_queue_write
                        )
                    )
                    else None
                ),
            )
            if independent_read:
                self._chat_read_active[kind] = attempt
            else:
                self._chat_active = attempt
                if selection_action:
                    # Ordered ordinals are monotonic: this also rejects a
                    # delayed, not-yet-admitted read sent before the switch.
                    self._chat_selection_epoch = ordinal
                    self._chat_selection_pending = True

        def exact():
            active = (
                self._chat_read_active.get(kind)
                if independent_read
                else self._chat_active
            )
            return (
                self._live()
                and active is attempt
                and (not session_read or self._chat_selection_epoch == selection_epoch)
                and self._chat is grant
                and grant.document.response is grant.mount.response is self._response
                and grant.document.pairing is grant.mount.pairing is self._pairing
                and grant.proof.profile is self._selected_session
                and self._pairing_current()
                and self._chat_reads_current()
                and exchange.local(request)
            )

        def current():
            with self._lock:
                if not exact():
                    return False
            if not exchange.current_after_phase(
                request, deadline, independent_read=independent_read
            ):
                return False
            with self._lock:
                return exact()

        accounted = not is_send or blocked
        try:
            if not current():
                accounted = True  # No native work attempted.
                return
            if blocked:
                value = (
                    "refused"
                    if kind == 2
                    else {
                        "ok": False,
                        "status": "refused",
                        "message": "Send blocked after an unconfirmed send.",
                    }
                    if kind in (13, 14)
                    else {"status": "refused"}
                )
            elif kind == 3:
                with self._lock:
                    value = {"mounted": self._stock_entry is not None}
            else:
                value = relay(attempt, deadline=deadline, current=current)
            if kind == 2:
                if value not in ("queued", "refused", "unconfirmed"):
                    return
                with self._lock:
                    if value == "unconfirmed":
                        self._chat_send_blocked = True
                value = {"status": value}
            elif kind in (11, 16, 18):
                done = "queued" if kind == 11 else "settled"
                allowed = (done, "refused", "unconfirmed")
                if kind == 18:
                    allowed += ("delivered",)
                if type(value) is not dict or value.get("status") not in allowed:
                    return
                if value.get("status") == "unconfirmed":
                    with self._lock:
                        self._chat_send_blocked = True
            elif kind in (13, 14):
                if type(value) is not dict:
                    return
                if value.get("status") == "unconfirmed":
                    with self._lock:
                        self._chat_send_blocked = True
            if type(value) is not dict or not current():
                return
            reply = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
            if independent_read:

                @contextmanager
                def release_chunk():
                    with self._lock:
                        yield exact()

                exchange._write_chat_read(request, reply, deadline, release_chunk)
                return
            with self._lock:
                wrote = (
                    exchange._write_chat(
                        request, reply, deadline, ingress._CHAT_PREVIEW_REPLY_MAX
                    )
                    if kind == 15
                    else exchange._write_chat(request, reply, deadline)
                )
                if exact() and wrote:
                    accounted = True
        finally:
            with self._lock:
                if not accounted:
                    # A lost acknowledgement must not invite another Send.
                    self._chat_send_blocked = True
                if independent_read:
                    if self._chat_read_active.get(kind) is attempt:
                        del self._chat_read_active[kind]
                elif self._chat_active is attempt:
                    self._chat_active = None
                    if selection_action:
                        self._chat_selection_pending = False

    def _chat_write_active(self):
        return self._chat_active is not None and (
            self._chat_active.text is not None
            or (
                self._chat_active.live_action is not None
                and self._chat_active.live_action[0] in (11, 13, 14, 16)
            )
        )

    def _apply_document(self, request):
        # Called only by the exact worker and while holding the state lock.
        if not self._pairing_current():
            self._clear()
            return None
        if request.operation is ingress.Operation.DOCUMENT_CHALLENGE:
            (slot,) = request.fields
            if not _matches(self._document_slot, slot):
                return None
            self._document_slot = None
            self._document_deadline = min(
                self._expires, monotonic() + _DOCUMENT_SECONDS
            )
            self._challenge = DocumentChallenge(_nonce(), self._document_deadline)
            self._phase(ingress.Phase.DOCUMENT_CHALLENGE)
            return self._challenge
        challenge, proof = request.fields
        if self._challenge is None or not _matches(self._challenge.nonce, challenge):
            return None
        expected = _document_proof(self._document_key, challenge)
        # Even a failed proof for this exact challenge spends it.
        self._document_key = self._challenge = None
        self._phase(
            ingress.Phase.DOCUMENT_PROVED
            if self._stock_mount
            or self._auto_panels_enabled
            or (self._observe_return is not None and self._match_mount_cookie is None)
            else ingress.Phase.CLOSED
        )
        if not _matches(expected, proof):
            self._clear()
            return None
        document = DocumentPossession(
            self._response,
            self._pairing,
            request._exchange.identity,
            self._document_deadline,
        )
        if self._manager_page:
            return document  # The exact writer acknowledges only the proved document.
        self._document = document
        return None

    def _publish_document(self, request, challenge, deliver):
        exchange = request._exchange
        deadline = min(exchange.deadline, challenge.expires_at)
        if not exchange.current_after_phase(request, deadline):
            return
        with self._lock:
            if (
                not self._live()
                or self._challenge is not challenge
                or not exchange.local(request)
            ):
                return
            if not self._pairing_current():
                self._clear()
                return
        deliver(challenge, deadline=deadline)

    def _return_current(self, attempt):
        # Called under the state lock; these tables never share admission.
        if type(attempt) is _StockComposerAttempt:
            gate = self._composer_gate
            return (
                gate is not None
                and self._session_ready
                and self._selected_session is attempt.profile
                and self._session_project == attempt.project
                and (
                    gate.reading.get(attempt.kind) is attempt
                    if attempt.choice is None
                    else gate.choosing is attempt
                )
            )
        if type(attempt) is _StockSendAttempt:
            return (
                self._send_gate is not None
                and self._send_gate.active is attempt
                and self._session_ready
                and self._selected_session is attempt.profile
                and self._session_project == attempt.project
            )
        if type(attempt) is _StockAssetAttempt:
            return self._asset_attempts.get(attempt.path) is attempt and (
                attempt.profile is None
                or (
                    self._selected_session is attempt.profile
                    and self._session_project is not None
                )
            )
        if type(attempt) is _StockReadAttempt:
            return self._stock_read_attempts.get(attempt.path) is attempt
        if type(attempt) is _StockSessionAttempt:
            return (
                self._session_ready
                and self._selected_session is attempt.profile
                and self._session_project == attempt.project
                and self._session_attempts.get(attempt.exchange) is attempt
            )
        if type(attempt) is _StockEventAttempt:
            return self._stock_event is attempt
        return self._native_return is attempt

    def _apply_composer(self, request):
        gate, entry, profile = (
            self._composer_gate,
            self._stock_entry,
            self._selected_session,
        )
        if (
            request.role is not ports.Role.NATIVE
            or gate is None
            or not self._session_ready
            or entry is None
            or profile is None
            or self._session_project is None
            or not self._pairing_current()
        ):
            return None
        choice = request._stock_choice
        kind = composer.kind_at(request.stock_path)
        if choice is None:
            if kind not in composer.LIMITS or kind in gate.reading:
                return None
        elif (
            type(choice) is not composer.Choice
            or choice.kind != kind
            or gate.choosing is not None
            or (self._send_gate is not None and self._send_gate.active is not None)
            or self._chat_send_blocked
            or self._chat_write_active()
        ):
            return None
        if choice is not None and self._chat_requires_read_grant:
            # The stock idle Send performs a default-model prelude. Admit only
            # its shape; the native verifier must prove it is a no-op.
            cookie = request._native_cookie
            if (
                self._read_only_chat
                or kind != "model"
                or type(choice.value) is not dict
                or choice.value.keys() != {"id", "providerID"}
                or self._send_gate is None
                or self._send_gate.unconfirmed
                or gate.uncertain
                or not self._chat_reads_current()
                or self._chat.proof.profile is not profile
                or self._chat.proof.project != self._session_project
                or type(cookie) is not str
                or not cookie.isascii()
                or not hmac.compare_digest(cookie, self._chat.proof.cookie)
            ):
                return None
        if request.stock_path != composer.target(
            profile, kind, mutation=choice is not None
        ):
            return None
        attempt = _StockComposerAttempt(
            self._response,
            self._pairing,
            request._exchange.identity,
            entry,
            request.stock_path,
            profile,
            self._session_project,
            kind,
            choice,
        )
        if choice is None:
            gate.reading[kind] = attempt
        else:
            gate.choosing = attempt
        return attempt

    def _finish_stock_events(self, request, attempt):
        exchange = request._exchange
        deadline = self._expires
        setup_deadline = min(deadline, exchange.deadline)

        def exact_locked():
            return (
                self._live()
                and self._stock_event is attempt
                and self._stock_entry is attempt.entry
                and self._response is attempt.response
                and self._pairing is attempt.pairing
                and self._pairing_current()
            )

        def exact():
            with self._lock:
                return exact_locked()

        def alive(limit):
            return exact() and exchange._event_alive(request, limit)

        def current(limit):
            return exact() and exchange._event_current(request, limit) and exact()

        def write(raw, limit):
            with self._lock:
                if not exact_locked():
                    return False
                if self._selected_session is not None and not self._session_ready:
                    # The bounded first write contains the validated connected
                    # preface. A fast follow-on request must see its state.
                    if not exchange._write_event(request, raw, limit):
                        return False
                    self._session_ready = True
                    self._phase(self._snapshot.phase)
                    return True
            return exchange._write_event(request, raw, limit)

        try:
            self._observe_events(
                attempt,
                request._native_cookie,
                setup_deadline=setup_deadline,
                deadline=deadline,
                alive=alive,
                current=current,
                write=write,
            )
        finally:
            with self._lock:
                if self._stock_event is attempt:
                    self._stock_event = None
                    if self._session_ready:
                        self._session_ready = False
                        self._phase(self._snapshot.phase)

    def _finish_native_return(self, request, attempt):
        exchange = request._exchange
        before_mount = type(attempt) is _BeforeMountAttempt
        chat = before_mount and attempt.chat
        original = before_mount and attempt.original is not None
        stock_asset = type(attempt) is _StockAssetAttempt
        stock_mutation = type(attempt) is _StockSendAttempt
        stock_composer = type(attempt) is _StockComposerAttempt
        session_read = type(attempt) is _StockSessionAttempt
        stock_read = stock_asset or session_read or type(attempt) is _StockReadAttempt
        stock_reply = self._stock_mount and (
            before_mount or stock_read or stock_mutation or stock_composer
        )
        deadline = min(self._expires, exchange.deadline)
        stock_delivered = False
        if stock_read and not (stock_asset or session_read):
            deadline = min(deadline, attempt.entry.expires_at)
        if before_mount and not original:
            with self._lock:
                if (
                    not self._live()
                    or self._native_return is not attempt
                    or self._mount_deadline is None
                ):
                    return
                deadline = min(deadline, self._mount_deadline)

        def exact():
            return (
                self._live()
                and self._return_current(attempt)
                and self._response is attempt.response
                and self._pairing is attempt.pairing
                and self._pairing_current()
                and (
                    not original
                    or (self._chat is attempt.original and self._chat_reads_current())
                )
                and (
                    not (stock_read or stock_mutation or stock_composer)
                    or self._stock_entry is attempt.entry
                )
                and exchange.local(request)
                and monotonic() < deadline
            )

        def current():
            with self._lock:
                if not exact():
                    return False
            if not exchange.current_after_phase(request, deadline):
                return False
            with self._lock:
                return exact()

        try:
            if not current():
                return
            result = self._observe_return(
                attempt, request._native_cookie, deadline=deadline, current=current
            )
            if not current():
                return
            if before_mount:
                # The browser can ask its next phase as soon as the checked
                # reply arrives. Hold phase admission until the write and
                # its separate post-write owner check have been accounted for.
                with self._lock:
                    if not exact():
                        return
                    receipt = BeforeMountAssociation(
                        attempt.response, attempt.pairing, attempt.exchange, deadline
                    )
                    published_stock = False
                    prior_phase = self._snapshot.phase
                    if chat:
                        written = (
                            type(result) is _ChatProof
                            and result.attempt is attempt
                            and result.profile is self._selected_session
                            and exchange._write_mount_reply(request, None, deadline)
                        )
                    elif stock_reply:
                        valid = (
                            type(result) is _StockReply
                            and result.attempt is attempt
                            and (
                                self._selected_session is None
                                or type(result.session_project) is str
                            )
                        )
                        if valid and self._stock_mount:
                            # Publish the stock entry and asset snapshot before
                            # writing the HTML bytes so the browser's immediate
                            # preload requests do not race stock_assets=False
                            # during the post-write owner recheck. Give the
                            # multi-module stock startup reads their own bounded
                            # window within self._expires instead of reusing the
                            # single mount request's shorter exchange deadline.
                            self._stock_entry = BeforeMountAssociation(
                                attempt.response,
                                attempt.pairing,
                                attempt.exchange,
                                min(
                                    self._expires,
                                    monotonic() + _STOCK_STARTUP_SECONDS,
                                ),
                            )
                            self._stock_assets = result.assets_linked is True
                            self._session_project = result.session_project
                            self._phase(
                                prior_phase
                                if original
                                else ingress.Phase.DOCUMENT_READY
                            )
                            published_stock = True
                        written = valid and exchange._write_stock_reply(
                            request, result.raw, deadline
                        )
                    else:
                        written = result is attempt and exchange._write_mount_reply(
                            request, None, deadline
                        )
                    if (
                        not written
                        or not exchange.current_after_phase(request, deadline)
                        or not exact()
                    ):
                        if published_stock:
                            self._stock_entry = None
                            self._stock_assets = False
                            self._session_project = None
                            self._phase(prior_phase)
                            if written:
                                self._clear()
                        return
                    if not original:
                        self._mount_receipt = receipt
                    if chat:
                        self._chat_proof = result
                    self._native_return = None
                    self._mount_deadline = None
                    if not published_stock:
                        self._phase(
                            prior_phase if original else ingress.Phase.DOCUMENT_READY
                        )
                return
            if stock_composer and attempt.choice is not None:
                # The stock composer awaits the agent change and can begin
                # its model change or Send as soon as it receives the 204.
                # Keep the write and release of its exact mutation slot
                # serialized against admission of that follow-on request.
                with self._lock:
                    if (
                        exact()
                        and type(result) is _StockReply
                        and result.attempt is attempt
                        and exchange._write_stock_reply(request, result.raw, deadline)
                    ):
                        exchange.current_after_phase(request, deadline)
                    if self._composer_gate.choosing is attempt:
                        self._composer_gate.choosing = None
                return
            if stock_reply:
                if (
                    type(result) is not _StockReply
                    or result.attempt is not attempt
                    or not exchange._write_stock_reply(request, result.raw, deadline)
                    or not current()
                ):
                    return
                stock_delivered = stock_mutation
                return
            if result is not attempt:
                return
            with self._lock:
                if exact():
                    self._native_observation = NativeRoleObservation(
                        attempt.response,
                        attempt.pairing,
                        attempt.exchange,
                        monotonic(),
                        deadline,
                    )
        finally:
            with self._lock:
                if stock_composer:
                    gate = self._composer_gate
                    if gate.reading.get(attempt.kind) is attempt:
                        del gate.reading[attempt.kind]
                    elif gate.choosing is attempt:
                        gate.choosing = None
                elif stock_mutation:
                    gate = self._send_gate
                    if gate.dispatched is attempt:
                        if not stock_delivered:
                            gate.unconfirmed = True
                        gate.dispatched = None
                    if gate.active is attempt:
                        gate.active = None
                elif session_read:
                    if self._session_attempts.get(attempt.exchange) is attempt:
                        del self._session_attempts[attempt.exchange]
                elif stock_read:
                    table = (
                        self._asset_attempts
                        if stock_asset
                        else self._stock_read_attempts
                    )
                    if table.get(attempt.path) is attempt:
                        del table[attempt.path]
                elif self._native_return is attempt:
                    self._native_return = None
                    if before_mount and not original and self._mount_receipt is None:
                        self._clear()

    def _finish(self, request, attempt, relay):
        exchange = request._exchange
        deadline = min(self._expires, exchange.deadline)

        def current():
            with self._lock:
                if not self._live() or self._attempt is not attempt:
                    return False
            if not exchange.current_after_phase(request, deadline):
                return False
            with self._lock:
                return (
                    self._live()
                    and self._attempt is attempt
                    and exchange.local(request)
                )

        try:
            if not current():
                return
            raw = _checked_reply(
                relay(attempt, deadline=deadline, current=current), attempt
            )
            if raw is None or not current():
                return
            with self._lock:
                if (
                    self._live()
                    and self._attempt is attempt
                    and exchange.local(request)
                    and exchange._write_pair_reply(request, raw, deadline)
                    and exchange.current_after_phase(request, deadline)
                    and self._live()
                    and exchange.local(request)
                ):
                    self._response = ResponseWitness(
                        self._listening,
                        attempt.exchange,
                        self._enrollment,
                        sha256(raw).digest(),
                        self._expires,
                    )
                    if self._observe_pairing is not None:
                        self._document_response = self._response
                        self._pairing = self._observe_pairing(self._response)
                        if self._pairing_current():
                            if self._match_mount_cookie is None:
                                self._phase(ingress.Phase.DOCUMENT_READY)
                            elif (
                                self._mount is not None
                                and self._mount.response_exchange is attempt.exchange
                            ):
                                self._mount_deadline = min(
                                    self._expires, monotonic() + _MOUNT_SECONDS
                                )
                                self._phase(ingress.Phase.MOUNT_READY)
                            else:
                                self._clear()
                        else:
                            self._clear()
        finally:
            with self._lock:
                if self._attempt is attempt:
                    self._attempt = None
                    if self._response is None:
                        self._clear()

    def take_response(self):
        """Spend the local-write witness once, on the original foreground."""
        if self._observe_pairing is not None or not owners._foreground(self._owner):
            return None
        with self._lock:
            if not self._live() or self._response is None:
                return None
            response = self._response
        if not self.coordinator._scope_current(deadline=self._expires):
            self.close()
            return None
        with self._lock:
            if self._live() and self._response is response:
                self._clear()
                return response
        return None

    def take_document(self):
        """Spend the independent document receipt on the original foreground."""
        if not owners._foreground(self._owner):
            return None
        with self._lock:
            if not self._live() or self._document is None:
                return None
            document = self._document
        if not self.coordinator._scope_current(deadline=document.expires_at):
            self.close()
            return None
        with self._lock:
            if self._live() and self._document is document:
                current = (
                    document.response is self._response
                    and document.pairing is self._pairing
                    and self._pairing_current()
                )
                self._clear()
                return document if current else None
        return None

    def take_native_observation(self):
        """One short-lived foreground observation, not an association verdict."""
        return self._take_observation("_native_observation")

    def take_before_mount(self):
        """One short-lived launch association, not current frame authority."""
        return self._take_observation("_mount_receipt")

    def _review_ready(self):
        """A foreground scheduling hint from the exact written launch records."""
        if not owners._foreground(self._owner):
            return False
        with self._lock:
            return (
                self._live()
                and type(self._mount_receipt) is BeforeMountAssociation
                and type(self._document) is DocumentPossession
                and monotonic()
                < min(self._mount_receipt.expires_at, self._document.expires_at)
            )

    def _chat_ready(self):
        if not owners._foreground(self._owner):
            return False
        with self._lock:
            return (
                self._live()
                and type(self._chat) is _ChatAdmission
                and self._pairing_current()
            )

    def approve_manager_reads(self, capabilities, *, confirm_local, grant_seconds=None):
        """Consume the exact launch receipts, then independently review locally.

        The original foreground can take the review path or the diagnostic
        receipts, never both. The trusted callback must show this exact
        workspace, finite capabilities and document-only subject, and return
        the same review only after explicit local approval, within its bound.
        No browser request, header, or callback can supply that decision.
        """
        if (
            self._reads is None
            or not owners._foreground(self._owner)
            or not callable(confirm_local)
            or type(capabilities) is not frozenset
            or not capabilities
            or any(
                type(capability) is not document_reads.Capability
                for capability in capabilities
            )
            or not capabilities <= self._reads.capabilities
        ):
            return None
        with self._lock:
            mount, document = self._mount_receipt, self._document
            if (
                not self._live()
                or type(mount) is not BeforeMountAssociation
                or type(document) is not DocumentPossession
                or not _value(self._read_key)
            ):
                return None
            deadline = min(mount.expires_at, document.expires_at)
        if monotonic() >= deadline or not self.coordinator._scope_current(
            deadline=deadline
        ):
            return None
        with self._lock:
            if (
                not self._live()
                or self._mount_receipt is not mount
                or self._document is not document
                or mount.response is not self._response
                or document.response is not self._response
                or mount.pairing is not self._pairing
                or document.pairing is not self._pairing
                or not self._pairing_current()
                or monotonic() >= deadline
            ):
                self._clear()
                return None
            key = self._read_key
            if self._stock_mount or self._auto_panels_enabled:
                # Spend both review records while the independently bounded
                # browser role remains tied to the same pairing and owner.
                self._mount_receipt = self._document = self._read_key = None
                self._document_deadline = None
            else:
                self._clear()
        grant = self._reads.approve(
            _ReadLaunch(mount, document),
            key,
            capabilities,
            confirm_local=confirm_local,
            grant_seconds=grant_seconds,
        )
        if grant is not None:
            with self._lock:
                if self._chat_requires_read_grant:
                    self._expires = min(self._expires, grant.expires_at)
                elif grant_seconds is not None and self._proved_expires > self._expires:
                    self._expires = min(self._proved_expires, grant.expires_at)
        return grant

    def arm_manager_settings(self, grant, *, read_only=False, demo=False):
        """Original foreground opt-in; this admits proposals, not mutations."""
        if not owners._foreground(self._owner):
            return None
        with self._lock:
            if (
                self._closed
                or not self._settings_enabled
                or not _value(self._settings_key)
                or not self._reads._grant_is_current(grant)
            ):
                return None
            key, self._settings_key = self._settings_key, None
        try:
            transport = settings_proposals.SettingsProposals(
                self._reads, grant, key, read_only=read_only, demo=demo
            )
        except ValueError:
            return None
        with self._lock:
            if not self._closed and self._reads._grant_is_current(grant):
                self._settings_proposals = transport
                return transport
        transport.close()
        return None

    def revoke_manager_reads(self):
        """Fence this admission only; it neither stops native nor drains workers."""
        if self._reads is not None:
            self._reads.close()
        with self._lock:
            self._settings_key = None
            transport = self._settings_proposals
        if transport is not None:
            transport.close()

    def _take_observation(self, attribute):
        if not owners._foreground(self._owner):
            return None
        with self._lock:
            if not self._live():
                return None
            observed = getattr(self, attribute)
            if observed is None:
                return None
            setattr(self, attribute, None)
        if monotonic() >= observed.expires_at:
            return None
        if not self.coordinator._scope_current(deadline=observed.expires_at):
            self.close()
            return None
        with self._lock:
            if (
                self._live()
                and self._response is observed.response
                and self._pairing is observed.pairing
                and self._pairing_current()
                and monotonic() < observed.expires_at
            ):
                return observed
        return None


def bind_possession(
    owner,
    allocation,
    pair,
    *,
    reserve,
    manager,
    frame,
    redeem,
    _document=None,
    _observe_pairing=None,
    _observe_return=None,
    _observe_events=None,
    _match_mount_cookie=None,
    _stock_mount=False,
    _stock_session=None,
    _stock_send=False,
    _stock_composer=False,
    _manager_read=None,
    _manager_status=False,
    _manager_workspace_reads=False,
    _manager_page=False,
    _manager_settings=False,
    _retain_coordinator=None,
    _resident=None,
    _chat=None,
    _read_only_chat=False,
    _send_only_chat=False,
    _workspace_only=False,
    _archive_result=None,
    _manager_terminal=False,
    _auto_panels=False,
    _single_lifetime_terminal=True,
    _grant_seconds=None,
    _live_operations=False,
    _tls=None,
    _tls_bounce=False,
):
    """Build the unstarted host state without a serving entrypoint.

    Trusted ``reserve`` runs once in the original foreground. Only the private
    ``redeem`` sees the code and must independently verify original native
    transport/retirement, with no retry. Document callbacks receive only the
    public event, never a request, key, opening, code, or worker. The private
    pairing lookup for the opt-in must be a nonblocking, exact record lookup.
    ``_send_only_chat`` requires the original document's signed read approval
    and the bounded stock prompt lane. Only the default-model prelude can reach
    the native no-op verifier; it does not grant chooser writes.
    ``_workspace_only`` retains those restrictions with separate manager proposals.
    """
    attached = owners._is_attached(owner)
    if (
        not all(callable(callback) for callback in (reserve, redeem))
        or (_retain_coordinator is not None and not callable(_retain_coordinator))
        or (not _manager_page and not callable(frame))
        or type(_manager_page) is not bool
        or (
            _manager_page
            and (
                not (_manager_status or _manager_workspace_reads)
                or manager is not None
                or _document is not None
                or not callable(_observe_pairing)
            )
        )
        or (
            not _manager_page
            and (
                not callable(manager)
                or (
                    not (_document is None and _observe_pairing is None)
                    and not (callable(_document) and callable(_observe_pairing))
                )
            )
        )
        or (
            _observe_return is not None
            and not (callable(_observe_return) and callable(_observe_pairing))
        )
        or (
            _match_mount_cookie is not None
            and not (callable(_match_mount_cookie) and callable(_observe_return))
        )
        or type(_stock_mount) is not bool
        or (
            _stock_session is not None
            and (
                type(_stock_session) is not SelectedSession
                or not (
                    (_stock_mount and _observe_events is not None)
                    or (_auto_panels and _chat is not None)
                )
            )
        )
        or type(_stock_send) is not bool
        or (_stock_send and _stock_session is None)
        or type(_stock_composer) is not bool
        or (_stock_composer and _stock_session is None)
        or type(_read_only_chat) is not bool
        or type(_send_only_chat) is not bool
        or type(_workspace_only) is not bool
        or type(_manager_terminal) is not bool
        or type(_auto_panels) is not bool
        or type(_single_lifetime_terminal) is not bool
        or type(_live_operations) is not bool
        or type(_tls_bounce) is not bool
        or (_tls_bounce and _tls is None)
        or (
            _auto_panels
            and (not attached or _match_mount_cookie is None or _stock_mount)
        )
        or (not _single_lifetime_terminal and not attached)
        or (_live_operations and not attached)
        or (_grant_seconds is not None and not attached)
        or (_manager_terminal and not (_workspace_only or attached))
        or (_read_only_chat and _send_only_chat)
        or (_workspace_only and not _send_only_chat)
        or (
            (_read_only_chat or _send_only_chat)
            and (
                _chat is None
                or _auto_panels
                or _live_operations
                or not _manager_workspace_reads
                or _stock_send is not _send_only_chat
                or _stock_composer
                or (not attached and _manager_settings is not _workspace_only)
                or (attached and _manager_settings)
            )
        )
        or (
            _chat is not None
            and not (
                callable(_chat)
                and (_resident is not None or attached)
                and _manager_page
                and (_stock_mount or _auto_panels)
                and _stock_session is not None
            )
        )
        or (
            _observe_events is not None
            and (not callable(_observe_events) or not _stock_mount)
        )
        or type(_manager_status) is not bool
        or type(_manager_workspace_reads) is not bool
        or type(_manager_settings) is not bool
        or (_manager_settings and not (_manager_status or _manager_workspace_reads))
        or (_manager_status and _manager_workspace_reads)
        or (_stock_mount and _match_mount_cookie is None)
        or (
            (_manager_status or _manager_workspace_reads)
            and (not (_stock_mount or _auto_panels) or _manager_read is not None)
        )
        or (
            _manager_read is not None
            and not (callable(_manager_read) and callable(_match_mount_cookie))
        )
    ):
        raise ingress.IngressError()

    def manager_input(request, *, deadline, current):
        if request.operation in ingress._WORKSPACE_ACTIONS:
            state._reads.dispatch_workspace_action(request)
            return
        if request.operation in ingress._SESSION_ACTIONS:
            state._reads.dispatch_session_action(request)
            return
        if request.operation is ingress.Operation.CHAT:
            if _chat is not None:
                state._dispatch_chat(request, _chat)
            return
        if request.operation in ingress._SETTINGS_OPERATIONS:
            transport = state._settings_proposals
            if transport is not None:
                transport.dispatch(request)
            return
        if request.operation in ingress._READ_OPERATIONS:
            state._reads.dispatch(request)
            return
        event = state._apply(request)
        if _manager_page:
            if type(event) in (BootstrapEvent, DocumentChallenge, DocumentPossession):
                state._offer_browser_reply(request, event)
        elif type(event) is DocumentChallenge:
            state._publish_document(request, event, _document)
        elif type(event) is BootstrapEvent:
            manager(event, deadline=min(deadline, state._expires))

    def frame_input(request, *, deadline, current):
        event = state._apply(request)
        if type(event) is BootstrapEvent:
            if _manager_page:
                state._offer_browser_reply(request, event)
            else:
                frame(event, deadline=min(deadline, state._expires))
        elif type(event) is NativeAttempt:
            state._finish(request, event, redeem)
        elif type(event) is _MountChallenge:
            state._offer_mount(request, event)
        elif type(event) is _StockEventAttempt:
            state._finish_stock_events(request, event)
        elif type(event) in (
            _NativeReturn,
            _BeforeMountAttempt,
            _StockReadAttempt,
            _StockAssetAttempt,
            _StockSendAttempt,
            _StockComposerAttempt,
            _StockSessionAttempt,
        ):
            state._finish_native_return(request, event)

    factory_enabled = (
        _auto_panels
        and _chat is not None
        and not (_read_only_chat or _send_only_chat or _workspace_only)
        and owners._is_attached(owner)
        and getattr(owner, "_factory_local", False) is True
    )
    try:
        fixed_page = (
            ingress.page.load(
                pair,
                settings=_manager_settings,
                selected=_stock_session,
                chat=_chat is not None,
                read_only_chat=_read_only_chat,
                send_only_chat=_send_only_chat,
                workspace_only=_workspace_only,
                archive_result=_archive_result,
                **({"terminal": True} if _manager_terminal else {}),
                **({"auto_panels": True} if _auto_panels else {}),
                **(
                    {"single_lifetime_terminal": False}
                    if not _single_lifetime_terminal
                    else {}
                ),
                **({"live_operations": True} if _live_operations else {}),
                **({"factory": True} if factory_enabled else {}),
                **({"tls_bounce": True} if _tls_bounce else {}),
            )
            if _manager_page
            else None
        )
    except (OSError, ValueError):
        raise ingress.IngressError() from None
    coordinator = ingress.bind_ingress(
        owner,
        allocation,
        pair,
        observe_phase=lambda listening, **options: state._observe_phase(
            listening, **options
        ),
        manager=manager_input,
        native=frame_input,
        _pair_reply=True,
        _manager_reads=_manager_status
        or _manager_workspace_reads
        or _manager_read is not None,
        _manager_page=fixed_page,
        _manager_settings=_manager_settings,
        _stock_session=_stock_session is not None,
        **({"_read_only_chat": True} if _read_only_chat else {}),
        **({"_send_only_chat": True} if _send_only_chat else {}),
        **(
            {
                "_chat_admit": lambda ordinal, kind, size: state._chat_large_admissible(
                    ordinal, kind, size
                )
            }
            if _chat is not None
            else {}
        ),
        **(
            {"_terminal_broker": lambda: state._terminal_broker}
            if _manager_terminal
            else {}
        ),
        **({"_resident": _resident} if _resident is not None else {}),
        **({"_tls": _tls} if _tls is not None else {}),
    )
    try:
        if _retain_coordinator is not None:
            _retain_coordinator(coordinator)
        deadline = monotonic() + _RESERVE_SECONDS
        if not coordinator._scope_current(deadline=deadline):
            raise ingress.IngressError()
        held = reserve(coordinator._listening, deadline=deadline)
        if (
            type(held) is not ReservedNative
            or held.listening is not coordinator._listening
            or type(held.code) is not str
            or native._CODE.fullmatch(held.code) is None
            or type(held.expires_at) not in (int, float)
            or not monotonic() < held.expires_at < float("inf")
            or not coordinator._scope_current(deadline=min(deadline, held.expires_at))
        ):
            raise ingress.IngressError()
        state = _Possession(
            owner,
            allocation,
            coordinator,
            held,
            _observe_pairing,
            _observe_return,
            _observe_events,
            _match_mount_cookie,
            _stock_mount,
            _stock_session,
            _stock_send,
            _stock_composer,
            _manager_read,
            _manager_status,
            _manager_workspace_reads,
            _manager_page,
            _manager_settings,
            _chat is not None,
            _read_only_chat,
            _send_only_chat,
            grant_seconds=_grant_seconds,
            auto_panels=_auto_panels,
            live_operations=_live_operations,
            factory_enabled=factory_enabled,
        )
        return state
    except BaseException as error:
        allocation.close()
        if isinstance(error, Exception):
            raise ingress.IngressError() from None
        raise
