"""Unserved manager-first HTTP admission; no dispatcher or native relay."""

import base64
from dataclasses import dataclass
from enum import Enum
import re
import select
import socket
import ssl
from threading import Lock
from time import monotonic
from types import MappingProxyType
from typing import Callable

if __package__:
    from . import web_manager_owner as owners, web_manager_reservations as ports
    from . import web_manager_page as page
    from . import web_manager_stock_composer as composer
    from . import web_manager_stock_send as stock_send
    from . import web_manager_terminal_browser as terminal_wire
    from .web_manager_reads import ReadKind, ReadQuery
    from .web_manager_stock_session import SelectedSession
    from . import web_native_pair as native
    from . import web_studio_compat as compat
else:
    import web_manager_owner as owners
    import web_manager_page as page
    import web_manager_reservations as ports
    import web_manager_stock_composer as composer
    import web_manager_stock_send as stock_send
    import web_manager_terminal_browser as terminal_wire
    import web_native_pair as native
    import web_studio_compat as compat
    from web_manager_reads import ReadKind, ReadQuery
    from web_manager_stock_session import SelectedSession


MANAGER_PATH = b"/studio"
NATIVE_PATH = b"/oc-box/studio/frame"
DOCUMENT_PATH = b"/oc-box/studio/document"
CHAT_PATH = b"/oc-box/studio/chat"
_CHAT_HEADER = 37  # 4-byte ordinal, 1-byte action, 32-byte HMAC.
_CHAT_TEXT_MAX = 4096
_CHAT_ORCH_MAX = 16 * 1024  # a Factory goal or message, kind 25
_CHAT_LIVE_ATTACH_MAX = 36 * 1024 * 1024
_CHAT_REPLY_MAX = 512 * 1024
_CHAT_REPLY_CHUNK = 16 * 1024
_CHAT_PREVIEW_REPLY_MAX = 6 * 1024 * 1024
_LARGE_CHAT_READ_SECONDS = 15.0
_LARGE_CHAT_STALL_SECONDS = 3.0
_LARGE_CHAT_GRACE_SECONDS = 2.0
_LARGE_CHAT_MIN_RATE = 256 * 1024  # 256 KiB/s minimum loopback throughput
_DEFAULT_LARGE_CHAT_LOCK = Lock()
MOUNT_CHALLENGE_PATH = b"/oc-box/studio/before-mount/challenge"
MOUNT_CONFIRM_PATH = b"/oc-box/studio/before-mount/confirm"
READ_CHALLENGE_PREFIX = b"/oc-box/studio/read/challenge/"
READ_PROOF_PREFIX = b"/oc-box/studio/read/confirm/"
SETTINGS_CHALLENGE_PATH = b"/oc-box/studio/settings/challenge"
SETTINGS_PROPOSE_PATH = b"/oc-box/studio/settings/propose"
SETTINGS_CONTINUE_PATH = b"/oc-box/studio/settings/continue"
SETTINGS_AVAILABILITY_PATH = b"/oc-box/studio/settings/availability"
SETTINGS_STATUS_PATH = b"/oc-box/studio/settings/status"
SESSION_ACTION_PROPOSE_PATH = b"/oc-box/studio/session-archive/propose"
SESSION_ACTION_STATUS_PATH = b"/oc-box/studio/session-archive/status"
SESSION_TREE_INSPECT_PATH = b"/oc-box/studio/session-tree/inspect"
WORKSPACE_ACTION_PROPOSE_PATH = b"/oc-box/studio/workspace-operation/propose"
WORKSPACE_ACTION_STATUS_PATH = b"/oc-box/studio/workspace-operation/status"
SESSION_BACKUP_PROPOSE_PATH = b"/oc-box/studio/session-backup/propose"
SESSION_BACKUP_STATUS_PATH = b"/oc-box/studio/session-backup/status"
_STOCK_ENTRY_SIZE = 9401
_STOCK_ENTRY_CHUNK = (f"{_STOCK_ENTRY_SIZE:x}\r\n".encode("ascii"), b"\r\n0\r\n\r\n")
_STOCK_ENTRY_WIRE_SIZE = _STOCK_ENTRY_SIZE + sum(map(len, _STOCK_ENTRY_CHUNK))
# Exact unqueried GETs from the pinned health detector and global bootstrap.
STOCK_STARTUP_READS = MappingProxyType(
    {
        b"/api/info": 8192,
        b"/api/location": 4096,
        b"/api/project": 8192,
    }
)
_FORM = b"application/x-www-form-urlencoded"
_HEAD_LIMIT = 8192  # Includes the request line and CRLF terminator.
_STATUS_LIMIT = 2048
_APPROVAL_LIMIT = 128
_READ_RESULT_LIMITS = {
    ReadKind.STATUS: _STATUS_LIMIT,
    ReadKind.SESSIONS: 16 * 1024,
    ReadKind.LOGS: 64 * 1024,
    ReadKind.STORAGE: 2048,
    ReadKind.MEASURE: 2048,
}
_REQUEST_SECONDS = 5.0
_STOCK_REQUEST_SECONDS = 20.0
_STOCK_ASSET_SECONDS = 15.0
_TREE_REVIEW_SECONDS = 30.0
_HEAD_END = b"\r\n\r\n"
_NAME = re.compile(rb"[A-Za-z0-9-]{1,64}")
_WORD = re.compile(rb"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
_CHOICES = re.compile(rb"[01-]{5}")
_FORBIDDEN = frozenset(
    {
        b"authorization",
        b"forwarded",
        b"via",
        b"transfer-encoding",
        b"content-encoding",
        b"trailer",
        b"te",
        b"expect",
        b"http2-settings",
        b"upgrade",
    }
)


class Phase(Enum):
    INVITED = "invited"
    REGISTERED = "registered"
    PINNED = "pinned"
    MOUNT_READY = "mount-ready"
    MOUNT_CHALLENGE = "mount-challenge"
    DOCUMENT_READY = "document-ready"
    DOCUMENT_CHALLENGE = "document-challenge"
    DOCUMENT_PROVED = "document-proved"
    MANAGER_READS = "manager-reads"
    CLOSED = "closed"


class Operation(Enum):
    MANAGER_DOCUMENT = "manager-document"
    MANAGER_BOOTSTRAP = "manager-bootstrap"
    MANAGER_PANELS = "manager-panels"
    MANAGER_LOGS_COPY = "manager-logs-copy"
    MANAGER_SESSION_PANEL = "manager-session-panel"
    MANAGER_WORKSPACE_ACTION_PANEL = "manager-workspace-action-panel"
    MANAGER_SETTINGS_PANEL = "manager-settings-panel"
    MANAGER_TERMINAL_ASSET = "manager-terminal-asset"
    TERMINAL_CHALLENGE = "terminal-challenge"
    CHAT_TRANSCRIPT = "chat-transcript-asset"
    CHAT_COMPOSER = "chat-composer-asset"
    MANAGER_STUDIO_STYLE = "manager-studio-style"
    MANAGER_LIVE_PANELS = "manager-live-panels"
    MANAGER_SLASH = "manager-slash"
    MANAGER_ORCH_PANEL = "manager-orch-panel"
    CHAT_TRANSCRIPT_STYLE = "chat-transcript-style"
    CHAT_COMPOSER_STYLE = "chat-composer-style"
    CHAT = "native-chat"
    ORIGINAL_DOCUMENT = "original-document"
    ORIGINAL_BOOTSTRAP = "original-bootstrap"
    ORIGINAL_MOUNT = "original-mount"
    ENROLL = "enroll"
    PIN = "pin"
    NATIVE_DOCUMENT = "native-document"
    NATIVE_BOOTSTRAP = "native-bootstrap"
    REDEEM = "redeem"
    DOCUMENT_CHALLENGE = "document-challenge"
    DOCUMENT_PROOF = "document-proof"
    NATIVE_RETURN = "native-return"
    MOUNT_CHALLENGE = "mount-challenge"
    MOUNT_CONFIRM = "mount-confirm"
    STOCK_MOUNT = "stock-mount"
    STOCK_READ = "stock-read"
    STOCK_ASSET = "stock-asset"
    STOCK_EVENTS = "stock-events"
    STOCK_SESSION = "stock-session"
    STOCK_SEND = "stock-send"
    STOCK_COMPOSER = "stock-composer"
    STOCK_CHOICE = "stock-choice"
    READ_CHALLENGE = "read-challenge"
    READ_PROOF = "read-proof"
    APPROVAL_CHALLENGE = "approval-challenge"
    APPROVAL_PROOF = "approval-proof"
    SETTINGS_CHALLENGE = "settings-challenge"
    SETTINGS_PROPOSE = "settings-propose"
    SETTINGS_CONTINUE = "settings-continue"
    SETTINGS_AVAILABILITY = "settings-availability"
    SETTINGS_STATUS = "settings-status"
    SESSION_ACTION_PROPOSE = "session-action-propose"
    SESSION_ACTION_STATUS = "session-action-status"
    SESSION_TREE_INSPECT = "session-tree-inspect"
    WORKSPACE_ACTION_PROPOSE = "workspace-action-propose"
    WORKSPACE_ACTION_STATUS = "workspace-action-status"
    SESSION_BACKUP_PROPOSE = "session-backup-propose"
    SESSION_BACKUP_STATUS = "session-backup-status"


class SettingsResult(Enum):
    PENDING = b"p"
    SAVED = b"s"
    NOT_ADMITTED = b"n"
    UNVERIFIED = b"u"


@dataclass(frozen=True, slots=True, repr=False)
class _SettingsStatusReply:
    result: SettingsResult
    tag: bytes


_MOUNT_OPERATIONS = (
    Operation.MOUNT_CHALLENGE,
    Operation.MOUNT_CONFIRM,
    Operation.STOCK_MOUNT,
)
_STOCK_OPERATIONS = (
    Operation.STOCK_MOUNT,
    Operation.ORIGINAL_MOUNT,
    Operation.STOCK_READ,
    Operation.STOCK_ASSET,
    Operation.STOCK_SESSION,
    Operation.STOCK_SEND,
    Operation.STOCK_COMPOSER,
    Operation.STOCK_CHOICE,
)
_APPROVAL_OPERATIONS = (Operation.APPROVAL_CHALLENGE, Operation.APPROVAL_PROOF)
_READ_OPERATIONS = (
    Operation.READ_CHALLENGE,
    Operation.READ_PROOF,
) + _APPROVAL_OPERATIONS
_PAGE_ASSETS = {
    Operation.MANAGER_BOOTSTRAP: page.SCRIPT_PATH,
    Operation.MANAGER_PANELS: page.PANELS_PATH,
    Operation.MANAGER_LOGS_COPY: page.LOGS_COPY_PATH,
    Operation.MANAGER_SESSION_PANEL: page.SESSION_PANEL_PATH,
    Operation.MANAGER_WORKSPACE_ACTION_PANEL: page.WORKSPACE_ACTION_PANEL_PATH,
    Operation.MANAGER_SETTINGS_PANEL: page.SETTINGS_PANEL_PATH,
    Operation.CHAT_TRANSCRIPT: page.CHAT_TRANSCRIPT_PATH,
    Operation.CHAT_COMPOSER: page.CHAT_COMPOSER_PATH,
    Operation.MANAGER_STUDIO_STYLE: page.STUDIO_STYLE_PATH,
    Operation.MANAGER_LIVE_PANELS: page.LIVE_PANELS_PATH,
    Operation.MANAGER_SLASH: page.SLASH_PATH,
    Operation.MANAGER_ORCH_PANEL: page.ORCH_PANEL_PATH,
    Operation.CHAT_TRANSCRIPT_STYLE: page.CHAT_TRANSCRIPT_STYLE_PATH,
    Operation.CHAT_COMPOSER_STYLE: page.CHAT_COMPOSER_STYLE_PATH,
}
_READ_TARGETS = {
    ReadQuery(ReadKind.STATUS): b"status",
    ReadQuery(ReadKind.SESSIONS): b"sessions",
    ReadQuery(ReadKind.SESSIONS, session_step="older"): b"sessions/older",
    ReadQuery(ReadKind.SESSIONS, session_step="newer"): b"sessions/newer",
    ReadQuery(ReadKind.STORAGE): b"storage",
    ReadQuery(ReadKind.MEASURE): b"measure",
    **{
        ReadQuery(ReadKind.LOGS, source, level): f"logs/{source}/{level}".encode(
            "ascii"
        )
        for source in ("activity", "preparation")
        for level in ("debug", "info", "warn", "error")
    },
}
_READ_RULES = {
    b"POST " + prefix + target + b" HTTP/1.1": (
        operation,
        (Phase.MANAGER_READS,),
        names,
        query,
    )
    for query, target in _READ_TARGETS.items()
    for prefix, operation, names in (
        (READ_CHALLENGE_PREFIX, Operation.READ_CHALLENGE, ()),
        (READ_PROOF_PREFIX, Operation.READ_PROOF, (b"challenge", b"proof")),
    )
}
_READ_RULES.update(
    {
        b"POST " + READ_CHALLENGE_PREFIX + b"approval HTTP/1.1": (
            Operation.APPROVAL_CHALLENGE,
            (Phase.MANAGER_READS,),
            (),
            None,
        ),
        b"POST " + READ_PROOF_PREFIX + b"approval HTTP/1.1": (
            Operation.APPROVAL_PROOF,
            (Phase.MANAGER_READS,),
            (b"challenge", b"proof"),
            None,
        ),
    }
)
_SETTINGS_RULES = {
    b"POST " + path + b" HTTP/1.1": (operation, (Phase.MANAGER_READS,), names, None)
    for path, operation, names in (
        (SETTINGS_CHALLENGE_PATH, Operation.SETTINGS_CHALLENGE, ()),
        (
            SETTINGS_AVAILABILITY_PATH,
            Operation.SETTINGS_AVAILABILITY,
            (b"challenge", b"proof"),
        ),
        (
            SETTINGS_STATUS_PATH,
            Operation.SETTINGS_STATUS,
            (b"challenge", b"proof"),
        ),
        (
            SETTINGS_PROPOSE_PATH,
            Operation.SETTINGS_PROPOSE,
            (b"choices", b"challenge", b"proof"),
        ),
        (
            SETTINGS_CONTINUE_PATH,
            Operation.SETTINGS_CONTINUE,
            (b"choices", b"challenge", b"proof"),
        ),
    )
}
_SETTINGS_OPERATIONS = tuple(rule[0] for rule in _SETTINGS_RULES.values())
_SESSION_ACTION_RULES = {
    b"POST " + path + b" HTTP/1.1": (
        action,
        (Phase.MANAGER_READS,),
        (b"catalog", b"word", b"proof"),
        None,
    )
    for path, action in (
        (SESSION_ACTION_PROPOSE_PATH, Operation.SESSION_ACTION_PROPOSE),
        (SESSION_ACTION_STATUS_PATH, Operation.SESSION_ACTION_STATUS),
        (SESSION_TREE_INSPECT_PATH, Operation.SESSION_TREE_INSPECT),
    )
}
_SESSION_ACTIONS = tuple(rule[0] for rule in _SESSION_ACTION_RULES.values())
_WORKSPACE_ACTION_RULES = {
    b"POST " + path + b" HTTP/1.1": (
        action,
        (Phase.MANAGER_READS,),
        (b"ticket", b"catalog", b"word", b"proof")
        if action is Operation.SESSION_BACKUP_PROPOSE
        else (b"ticket", b"word", b"proof"),
        None,
    )
    for path, action in (
        (WORKSPACE_ACTION_PROPOSE_PATH, Operation.WORKSPACE_ACTION_PROPOSE),
        (WORKSPACE_ACTION_STATUS_PATH, Operation.WORKSPACE_ACTION_STATUS),
        (SESSION_BACKUP_PROPOSE_PATH, Operation.SESSION_BACKUP_PROPOSE),
        (SESSION_BACKUP_STATUS_PATH, Operation.SESSION_BACKUP_STATUS),
    )
}
_SESSION_BACKUP_ACTIONS = (
    Operation.SESSION_BACKUP_PROPOSE,
    Operation.SESSION_BACKUP_STATUS,
)
_WORKSPACE_ACTIONS = (
    Operation.WORKSPACE_ACTION_PROPOSE,
    Operation.WORKSPACE_ACTION_STATUS,
    *_SESSION_BACKUP_ACTIONS,
)


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class PhaseSnapshot:
    """Private phase identity from the launch state, replaced on each transition."""

    listening: ports._ListeningPair
    phase: Phase
    native_return: bool = False
    before_mount: bool = False
    stock_mount: bool = False
    stock_assets: bool = False
    stock_events: bool = False
    selected_session: SelectedSession | None = None
    session_ready: bool = False
    stock_send: bool = False
    stock_composer: bool = False
    chat: bool = False
    stock_version: str = compat.PINNED_241_VERSION


def _same_stock_phase(before, now, operation):
    if now is before:
        return True
    # An in-flight read-only stock asset/read request remains valid when
    # GET /api/event latches session_ready False -> True on the exact same
    # listening pair and phase without altering any other permission.
    return (
        type(before) is PhaseSnapshot
        and type(now) is PhaseSnapshot
        and operation in (Operation.STOCK_ASSET, Operation.STOCK_READ)
        and before.session_ready is False
        and now.session_ready is True
        and now.listening is before.listening
        and now.phase is before.phase
        and now.native_return is before.native_return
        and now.before_mount is before.before_mount
        and now.stock_mount is before.stock_mount
        and now.stock_assets is before.stock_assets
        and now.stock_events is before.stock_events
        and now.selected_session is before.selected_session
        and now.stock_send is before.stock_send
        and now.stock_composer is before.stock_composer
        and now.chat is before.chat
        and now.stock_version == before.stock_version
    )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _RequestExchange:
    snapshot: PhaseSnapshot
    identity: object
    deadline: float
    local: Callable
    current: Callable
    current_after_phase: Callable
    _write_pair_reply: Callable
    _write_mount_reply: Callable
    _write_stock_reply: Callable
    _event_alive: Callable
    _event_current: Callable
    _write_event: Callable
    _write_read_nonce: Callable
    _write_read_result: Callable
    _write_bootstrap: Callable
    _write_settings: Callable | None = None
    _write_chat: Callable | None = None
    _write_session_action: Callable | None = None
    _write_workspace_action: Callable | None = None
    _tree_alive: Callable | None = None
    _write_tree_result: Callable | None = None
    _write_chat_read: Callable | None = None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class Request:
    """Framing only, not possession proof. Form material must not be logged."""

    operation: Operation
    role: ports.Role
    origin: str | None
    fields: tuple[bytes, ...]
    _exchange: _RequestExchange | None = None
    _native_cookie: str | None = None
    read_query: ReadQuery | None = None
    stock_path: bytes | None = None
    _stock_prompt: stock_send.Prompt | None = None
    _stock_choice: composer.Choice | None = None
    _chat: bytes | memoryview | None = None


class IngressError(ValueError):
    def __init__(self):
        super().__init__("The browser bootstrap request was not admitted.")


# Fixed method, role, target, phase and form schema. No manager application traffic.
_RULES = (
    (
        ports.Role.MANAGER,
        b"GET",
        MANAGER_PATH,
        Operation.MANAGER_DOCUMENT,
        (Phase.INVITED,),
        (),
    ),
    (
        ports.Role.MANAGER,
        b"POST",
        MANAGER_PATH,
        Operation.ENROLL,
        (Phase.INVITED,),
        (b"invite", b"key"),
    ),
    (
        ports.Role.MANAGER,
        b"POST",
        MANAGER_PATH,
        Operation.PIN,
        (Phase.REGISTERED,),
        (b"slot", b"commitment", b"proof"),
    ),
    (
        ports.Role.NATIVE,
        b"GET",
        NATIVE_PATH,
        Operation.NATIVE_DOCUMENT,
        (Phase.REGISTERED, Phase.PINNED),
        (),
    ),
    (
        ports.Role.NATIVE,
        b"POST",
        NATIVE_PATH,
        Operation.REDEEM,
        (Phase.PINNED,),
        (b"binding", b"opening"),
    ),
    (
        ports.Role.NATIVE,
        b"POST",
        MOUNT_CHALLENGE_PATH,
        Operation.MOUNT_CHALLENGE,
        (Phase.MOUNT_READY,),
        (b"slot",),
    ),
    (
        ports.Role.NATIVE,
        b"POST",
        MOUNT_CONFIRM_PATH,
        Operation.MOUNT_CONFIRM,
        (Phase.MOUNT_CHALLENGE,),
        (b"challenge", b"proof"),
    ),
    (
        ports.Role.NATIVE,
        b"GET",
        b"/api/event",
        Operation.STOCK_EVENTS,
        (Phase.DOCUMENT_READY, Phase.DOCUMENT_CHALLENGE, Phase.DOCUMENT_PROVED),
        (),
    ),
    (
        ports.Role.NATIVE,
        b"POST",
        b"/",
        Operation.STOCK_MOUNT,
        (Phase.MOUNT_CHALLENGE,),
        (b"challenge", b"proof"),
    ),
    (
        ports.Role.MANAGER,
        b"POST",
        DOCUMENT_PATH,
        Operation.DOCUMENT_CHALLENGE,
        (Phase.DOCUMENT_READY,),
        (b"slot",),
    ),
    (
        ports.Role.MANAGER,
        b"POST",
        DOCUMENT_PATH,
        Operation.DOCUMENT_PROOF,
        (Phase.DOCUMENT_CHALLENGE,),
        (b"challenge", b"proof"),
    ),
    (
        ports.Role.NATIVE,
        b"GET",
        b"/",
        Operation.NATIVE_RETURN,
        (Phase.DOCUMENT_READY, Phase.DOCUMENT_CHALLENGE, Phase.DOCUMENT_PROVED),
        (),
    ),
) + tuple(
    (
        ports.Role.NATIVE,
        b"GET",
        path,
        Operation.STOCK_READ,
        (Phase.DOCUMENT_READY, Phase.DOCUMENT_CHALLENGE, Phase.DOCUMENT_PROVED),
        (),
    )
    for path in STOCK_STARTUP_READS
)
_PAGE_RULES = (
    tuple(
        (ports.Role.MANAGER, b"GET", path, operation, (Phase.INVITED,), ())
        for operation, path in _PAGE_ASSETS.items()
    )
    + tuple(
        (
            ports.Role.MANAGER,
            b"GET",
            path,
            Operation.MANAGER_TERMINAL_ASSET,
            (Phase.INVITED,),
            (),
        )
        for path in page.TERMINAL_PATHS
    )
    + (
        (
            ports.Role.NATIVE,
            b"GET",
            page.FRAME_PATH,
            Operation.NATIVE_BOOTSTRAP,
            (Phase.REGISTERED,),
            (),
        ),
        (
            ports.Role.NATIVE,
            b"GET",
            page.ORIGINAL_PATH,
            Operation.ORIGINAL_DOCUMENT,
            (Phase.DOCUMENT_PROVED,),
            (),
        ),
        (
            ports.Role.NATIVE,
            b"GET",
            page.ORIGINAL_SCRIPT_PATH,
            Operation.ORIGINAL_BOOTSTRAP,
            (Phase.DOCUMENT_PROVED,),
            (),
        ),
    )
)
_ORIGINAL_OPERATIONS = (
    Operation.ORIGINAL_DOCUMENT,
    Operation.ORIGINAL_BOOTSTRAP,
    Operation.ORIGINAL_MOUNT,
)


def _stock_asset_spec(path, selected, *, version=compat.PINNED_241_VERSION):
    if compat.is_supported_studio_version(
        version
    ) and compat.is_canonical_stock_asset_path(
        path, rune=native._prefers_json_pair(version)
    ):
        cap = (
            compat.MAX_DYNAMIC_WASM_ASSET_BYTES
            if path.split(b"?", 1)[0] == b"/app_bg.wasm"
            else compat.MAX_DYNAMIC_ASSET_BYTES
        )
        return (cap, None)
    return None


_LOCALE_COOKIE = re.compile(r"[A-Za-z0-9_-]{2,16}")


def _issued_cookie(site, cookie):
    if cookie is None:
        raise IngressError()
    expected = native._cookie_name(site.authority)
    found = None
    saw_locale = False
    parts = cookie.decode("ascii").split("; ")
    if not 1 <= len(parts) <= 2:
        raise IngressError()
    for part in parts:
        cookie_name, sep, token = part.partition("=")
        if not sep:
            raise IngressError()
        if cookie_name == expected:
            if found is not None or native._VALUE.fullmatch(token) is None:
                raise IngressError()
            found = token
        elif cookie_name == "oc_locale":
            if saw_locale or _LOCALE_COOKIE.fullmatch(token) is None:
                raise IngressError()
            saw_locale = True
        else:
            raise IngressError()
    if found is None:
        raise IngressError()
    return f"{expected}={found}"


def _head(
    head,
    site,
    *,
    manager_reads=False,
    manager_settings=False,
    selected=None,
    session_ready=False,
    send_enabled=False,
    composer_enabled=False,
    chat=False,
    read_only_chat=False,
    send_only_chat=False,
    live_attach_chat=False,
    workspace_only=False,
    terminal_enabled=False,
    deferred_mount=False,
    stock_version=compat.PINNED_241_VERSION,
):
    start, *lines = head.split(b"\r\n")
    if not 1 <= len(lines) <= 32:
        raise IngressError()
    fields = {}
    for line in lines:
        name, colon, value = line.partition(b":")
        name = name.lower()
        if (
            not colon
            or _NAME.fullmatch(name) is None
            or name in fields
            or name in _FORBIDDEN
            or name.startswith((b"proxy-", b"x-forwarded-", b"sec-websocket-"))
            or any(not 32 <= ch <= 126 for ch in value)
        ):
            raise IngressError()
        fields[name] = value.strip(b" ")
    origin = fields.get(b"origin")
    expected = site.origin.encode("ascii")
    if (
        fields.get(b"host") != site.authority.encode("ascii")
        or origin not in (None, expected)
        or fields.get(b"connection", b"close").lower() not in (b"close", b"keep-alive")
    ):
        raise IngressError()
    if (
        chat
        and site.role is ports.Role.MANAGER
        and start == b"POST " + CHAT_PATH + b" HTTP/1.1"
    ):
        length = fields.get(b"content-length", b"")
        allow_large_chat = (
            live_attach_chat and not read_only_chat and not send_only_chat
        )
        max_chat_body = _CHAT_LIVE_ATTACH_MAX if allow_large_chat else _CHAT_TEXT_MAX
        length_pattern = (
            rb"[1-9][0-9]{0,7}" if allow_large_chat else rb"[1-9][0-9]{0,3}"
        )
        if (
            origin != expected
            or b"cookie" in fields
            or fields.get(b"content-type") != b"application/octet-stream"
            or re.fullmatch(length_pattern, length) is None
            or not _CHAT_HEADER <= (size := int(length)) <= _CHAT_HEADER + max_chat_body
            or (read_only_chat and size != _CHAT_HEADER)
        ):
            raise IngressError()
        return (
            Operation.CHAT,
            (Phase.DOCUMENT_PROVED, Phase.MANAGER_READS),
            (),
            size,
            origin,
            None,
            None,
            None,
        )
    if (
        terminal_enabled
        and site.role is ports.Role.MANAGER
        and start == b"POST " + terminal_wire.CHALLENGE_PATH + b" HTTP/1.1"
    ):
        if (
            origin != expected
            or b"cookie" in fields
            or fields.get(b"content-type") != b"application/octet-stream"
            or fields.get(b"content-length") != b"32"
        ):
            raise IngressError()
        return (
            Operation.TERMINAL_CHALLENGE,
            (Phase.MANAGER_READS,),
            (),
            32,
            origin,
            None,
            None,
            None,
        )
    rule = (
        _READ_RULES.get(start)
        if manager_reads and site.role is ports.Role.MANAGER
        else None
    )
    reviewed_views = read_only_chat or send_only_chat
    manager_proposals = not reviewed_views or (
        workspace_only and send_only_chat and manager_settings
    )
    if rule is None and site.role is ports.Role.MANAGER and manager_proposals:
        if manager_settings:
            rule = _SETTINGS_RULES.get(start)
        if rule is None and manager_reads:
            rule = _SESSION_ACTION_RULES.get(start) or _WORKSPACE_ACTION_RULES.get(
                start
            )
    if rule is not None:
        operation, phases, names, query = rule
        if origin != expected or b"cookie" in fields:
            raise IngressError()
        if not names:
            if (
                fields.get(b"content-length", b"0") == b"0"
                and b"content-type" not in fields
            ):
                return operation, phases, names, 0, origin, None, query, None
        else:
            size = _form_size(names)
            if fields.get(b"content-type") == _FORM and fields.get(
                b"content-length"
            ) == str(size).encode("ascii"):
                return operation, phases, names, size, origin, None, query, None
        raise IngressError()
    selected_rules = ()
    if type(selected) is SelectedSession and site.role is ports.Role.NATIVE:
        if (
            composer_enabled
            and (matched := composer.match(start, selected)) is not None
        ):
            path, kind, mutation = matched
            if mutation and (read_only_chat or (send_only_chat and kind != "model")):
                raise IngressError()
            try:
                size = composer.framing(fields, origin, expected, mutation=mutation)
            except native.NativePairError:
                raise IngressError() from None
            return (
                Operation.STOCK_CHOICE if mutation else Operation.STOCK_COMPOSER,
                (Phase.DOCUMENT_PROVED,)
                if mutation and send_only_chat
                else (
                    Phase.DOCUMENT_READY,
                    Phase.DOCUMENT_CHALLENGE,
                    Phase.DOCUMENT_PROVED,
                ),
                (),
                size,
                origin,
                _issued_cookie(site, fields.get(b"cookie")),
                None,
                path,
            )
        if (
            send_enabled
            and not read_only_chat
            and start == b"POST " + stock_send.target(selected) + b" HTTP/1.1"
        ):
            try:
                size = stock_send.content_length(fields, origin, expected)
            except native.NativePairError:
                raise IngressError() from None
            return (
                Operation.STOCK_SEND,
                (Phase.DOCUMENT_READY, Phase.DOCUMENT_CHALLENGE, Phase.DOCUMENT_PROVED),
                (),
                size,
                origin,
                _issued_cookie(site, fields.get(b"cookie")),
                None,
                stock_send.target(selected),
            )
        if start == b"POST / HTTP/1.1":
            raise IngressError()  # No alternative mount for a selected session.
        original_mount = deferred_mount or reviewed_views
        selected_rules = (
            (
                ports.Role.NATIVE,
                b"POST",
                selected.mount,
                Operation.ORIGINAL_MOUNT if original_mount else Operation.STOCK_MOUNT,
                (Phase.DOCUMENT_PROVED,)
                if original_mount
                else (Phase.MOUNT_CHALLENGE,),
                (b"challenge", b"proof"),
            ),
        ) + tuple(
            (
                ports.Role.NATIVE,
                b"GET",
                path,
                Operation.STOCK_SESSION,
                (
                    Phase.DOCUMENT_READY,
                    Phase.DOCUMENT_CHALLENGE,
                    Phase.DOCUMENT_PROVED,
                ),
                (),
            )
            for path in selected.reads
            if path != b"/api/project" or session_ready
        )
    if (
        site.role is ports.Role.NATIVE
        and compat.is_supported_studio_version(stock_version)
        and start.startswith(b"GET ")
        and start.endswith(b" HTTP/1.1")
    ):
        dyn_path = start[4:-9]
        if _stock_asset_spec(dyn_path, selected, version=stock_version) is not None:
            selected_rules += (
                (
                    ports.Role.NATIVE,
                    b"GET",
                    dyn_path,
                    Operation.STOCK_ASSET,
                    (
                        Phase.DOCUMENT_READY,
                        Phase.DOCUMENT_CHALLENGE,
                        Phase.DOCUMENT_PROVED,
                    ),
                    (),
                ),
            )
    for role, method, path, operation, phases, names in (
        selected_rules + _RULES + _PAGE_RULES
    ):
        if role is not site.role or start != b" ".join((method, path, b"HTTP/1.1")):
            continue
        if (read_only_chat and operation is Operation.CHAT_COMPOSER) or (
            reviewed_views
            and not workspace_only
            and operation is Operation.MANAGER_SETTINGS_PANEL
        ):
            raise IngressError()
        if operation is Operation.MANAGER_TERMINAL_ASSET and not (
            (workspace_only or not reviewed_views) and terminal_enabled
        ):
            raise IngressError()
        cookie = fields.get(b"cookie")
        observed_cookie = None
        if (
            operation
            in (
                Operation.NATIVE_RETURN,
                Operation.STOCK_READ,
                Operation.STOCK_ASSET,
                Operation.STOCK_EVENTS,
                Operation.STOCK_SESSION,
            )
            or operation in _MOUNT_OPERATIONS
            or operation in _ORIGINAL_OPERATIONS
        ):
            if operation is Operation.STOCK_EVENTS and (
                fields.get(b"accept", b"*/*") not in (b"*/*", b"text/event-stream")
                or fields.keys() & {b"last-event-id", b"range"}
            ):
                raise IngressError()
            if operation is Operation.STOCK_SESSION and fields.keys() & {
                b"range",
                b"x-opencode-directory",
                b"x-opencode-workspace",
            }:
                raise IngressError()
            if operation is Operation.STOCK_ASSET and fields.keys() & {
                b"range",
                b"if-range",
            }:
                raise IngressError()
            observed_cookie = _issued_cookie(site, cookie)
        elif cookie is not None:
            raise IngressError()
        if not names:
            if (
                fields.get(b"content-length", b"0") == b"0"
                and b"content-type" not in fields
            ):
                stock_path = (
                    path
                    if operation
                    in (
                        Operation.STOCK_ASSET,
                        Operation.STOCK_READ,
                        Operation.STOCK_SESSION,
                        Operation.MANAGER_TERMINAL_ASSET,
                    )
                    else None
                )
                return (
                    operation,
                    phases,
                    names,
                    0,
                    origin,
                    observed_cookie,
                    None,
                    stock_path,
                )
        else:
            # One exact length per canonical form; never parse decimal input.
            size = _form_size(names)
            if (
                origin == expected
                and fields.get(b"content-type") == _FORM
                and fields.get(b"content-length") == str(size).encode("ascii")
            ):
                return (
                    operation,
                    phases,
                    names,
                    size,
                    origin,
                    observed_cookie,
                    None,
                    None,
                )
    raise IngressError()


def _form_size(names):
    return (
        sum(len(name) + (6 if name == b"choices" else 44) for name in names)
        + len(names)
        - 1
    )


def _form(body, names):
    if not names:
        return ()
    parts = body.split(b"&")
    if len(parts) != len(names):
        raise IngressError()
    result = []
    for name, part in zip(names, parts):
        field, sep, word = part.partition(b"=")
        if field != name or not sep:
            raise IngressError()
        if name == b"choices":
            if _CHOICES.fullmatch(word) is None or word == b"-----":
                raise IngressError()
            result.append(word)
        else:
            if _WORD.fullmatch(word) is None:
                raise IngressError()
            result.append(base64.urlsafe_b64decode(word + b"="))
    return tuple(result)


def _validate_chat_prefix(
    kind,
    size,
    *,
    read_only_chat,
    send_only_chat,
    manager_settings,
    live_attach_chat,
    factory=False,
):
    if not 1 <= kind <= 25:
        raise IngressError()
    if read_only_chat and kind not in (1, 3):
        raise IngressError()
    if send_only_chat and kind not in (1, 2, 3):
        raise IngressError()
    if kind in (7, 9) and (not manager_settings or read_only_chat or send_only_chat):
        raise IngressError()
    if kind in (
        4,
        5,
        6,
        8,
        10,
        11,
        12,
        13,
        14,
        15,
        16,
        17,
        18,
        19,
        20,
        21,
        22,
        23,
        24,
        25,
    ) and (not live_attach_chat or read_only_chat or send_only_chat):
        raise IngressError()
    if kind in (20, 21, 22, 23, 24, 25) and not factory:
        raise IngressError()
    if kind in (1, 3, 5, 6, 8, 10, 12, 17, 20) and size != _CHAT_HEADER:
        raise IngressError()
    if (
        kind in (2, 4, 7, 9, 11, 13, 14, 15, 16, 18, 19, 21, 22, 23, 24, 25)
        and size <= _CHAT_HEADER
    ):
        raise IngressError()
    limit = _CHAT_ORCH_MAX if kind == 25 else _CHAT_TEXT_MAX
    if kind not in (11, 13, 14) and size > _CHAT_HEADER + limit:
        raise IngressError()


def _exchange(
    coordinator,
    site,
    use,
    observe_phase,
    handle,
    *,
    pair_reply=False,
    manager_reads=False,
    manager_settings=False,
    manager_page=None,
    stock_session=False,
    terminal_broker=None,
    read_only_chat=False,
    send_only_chat=False,
    chat_admit=None,
    large_chat_lock=None,
):
    deadline = monotonic() + (
        _STOCK_REQUEST_SECONDS
        if stock_session and site.role is ports.Role.NATIVE
        else _REQUEST_SECONDS
    )

    def live():
        return monotonic() < deadline and coordinator._worker_current(site, use)

    if not live():
        return
    listening = coordinator._listening
    stream = use.stream

    def recv(size):
        if not live():
            raise IngressError()
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise IngressError()
        stream.settimeout(remaining)
        data = stream.recv(size)
        if not data:
            raise IngressError()
        return data

    written = False

    def _probe_stream():
        """Nonblocking idle/eof/data probe safe for both TCP and TLS sockets."""
        stream.setblocking(False)
        if isinstance(stream, ssl.SSLSocket):
            if stream.pending() > 0:
                return "data"
            try:
                chunk = stream.recv(1)
            except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                return "idle"
            return "eof" if chunk == b"" else "data"
        try:
            chunk = stream.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            return "idle"
        return "eof" if chunk == b"" else "data"

    def no_surplus(*, allow_eof=True):
        if not live():
            return False
        # A nonblocking probe catches already-queued bytes even if recv split
        # exactly at the declared length. There is never a second dispatch.
        status = _probe_stream()
        if status == "idle":
            return True
        if status != "eof":
            return False
        return allow_eof and (
            written
            or operation
            not in (
                Operation.STOCK_SEND,
                Operation.STOCK_CHOICE,
                Operation.CHAT,
                Operation.SESSION_ACTION_PROPOSE,
                Operation.SESSION_TREE_INSPECT,
                Operation.WORKSPACE_ACTION_PROPOSE,
                Operation.TERMINAL_CHALLENGE,
            )
        )

    def phase():
        if live():
            if manager_reads:
                return observe_phase(listening, role=site.role, deadline=deadline)
            return observe_phase(listening, deadline=deadline)
        return None

    buffer = bytearray()
    end = -1
    while end < 0:
        if len(buffer) >= _HEAD_LIMIT:
            raise IngressError()
        buffer.extend(recv(min(4096, _HEAD_LIMIT + 1 - len(buffer))))
        end = buffer.find(_HEAD_END)
    if end + len(_HEAD_END) > _HEAD_LIMIT:
        raise IngressError()
    head = bytes(buffer[:end])
    first_line = head.partition(b"\r\n")[0]
    if (
        site.role is ports.Role.NATIVE
        and site.scheme == "https"
        and first_line
        in (
            b"GET /oc-box/studio/tls-ready HTTP/1.1",
            b"GET /oc-box/studio/tls-bounce HTTP/1.1",
        )
    ):
        # Static zero-cookie helpers so users can accept the sibling self-signed
        # HTTPS certificate in a top-level navigation (same-tab 303 bounce or
        # standalone fallback page) before cross-origin iframe enrollment.
        if end + len(_HEAD_END) != len(buffer):
            raise IngressError()
        req_lines = head.split(b"\r\n")[1:]
        if not 1 <= len(req_lines) <= 48:
            raise IngressError()
        seen_host = None
        seen_headers = set()
        for raw_line in req_lines:
            name_raw, colon, val_raw = raw_line.partition(b":")
            if (
                not colon
                or _NAME.fullmatch(name_raw) is None
                or any(not 32 <= ch <= 126 for ch in val_raw)
            ):
                raise IngressError()
            name = name_raw.lower()
            if name in seen_headers or name in _FORBIDDEN or name == b"cookie":
                raise IngressError()
            seen_headers.add(name)
            val = val_raw.strip(b" ")
            if name == b"host":
                seen_host = val
            elif name == b"content-length" and val != b"0":
                raise IngressError()
        if seen_host != site.authority.encode("ascii") or _probe_stream() not in (
            "idle",
            "eof",
        ):
            raise IngressError()
        if first_line == b"GET /oc-box/studio/tls-bounce HTTP/1.1":
            manager_site = listening.prelisten.manager
            if (
                manager_site.role is not ports.Role.MANAGER
                or manager_site.scheme != "https"
                or not manager_site.origin.startswith("https://manager.")
            ):
                raise IngressError()
            location = (manager_site.origin + "/studio").encode("ascii")
            reply_bytes = (
                b"HTTP/1.1 303 See Other\r\n"
                b"Location: " + location + b"\r\n"
                b"X-Content-Type-Options: nosniff\r\n"
                b"Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n"
                b"Referrer-Policy: no-referrer\r\n"
                b"Cache-Control: no-store\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n"
            )
        else:
            body = (
                b'<!doctype html><html lang="en"><head><meta charset="utf-8">'
                b"<title>oc-box Studio TLS</title></head><body>"
                b"<p>oc-box Studio sibling TLS certificate accepted. "
                b"Close this tab and return to the Studio tab.</p>"
                b"</body></html>"
            )
            reply_bytes = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n"
                b"X-Content-Type-Options: nosniff\r\n"
                b"Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n"
                b"Referrer-Policy: no-referrer\r\n"
                b"Cache-Control: no-store\r\n"
                b"Connection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
        remaining = deadline - monotonic()
        if remaining > 0 and live():
            stream.settimeout(min(2.0, remaining))
            stream.sendall(reply_bytes)
        return
    terminal_enabled = (
        terminal_broker is not None
        and site.role is ports.Role.MANAGER
        and manager_page is not None
        and (manager_page.workspace_only or manager_page.live_terminal)
        and manager_page.terminal_assets is not None
    )
    if terminal_enabled and head.partition(b"\r\n")[0] == terminal_wire._START:
        snapshot = phase()
        if (
            end + len(_HEAD_END) != len(buffer)
            or not no_surplus(allow_eof=False)
            or type(snapshot) is not PhaseSnapshot
            or snapshot.listening is not listening
            or snapshot.phase is not Phase.MANAGER_READS
        ):
            raise IngressError()
        try:
            upgrade = terminal_wire.parse_upgrade(
                head,
                authority=site.authority.encode("ascii"),
                origin=site.origin.encode("ascii"),
            )
        except terminal_wire.TerminalBrowserError:
            raise IngressError() from None
        del buffer, head
        broker = terminal_broker()
        if broker is not None and phase() is snapshot and no_surplus(allow_eof=False):
            broker.serve(use, upgrade, deadline=deadline)
        return
    selected = None
    selected_snapshot = None
    if stock_session and site.role is ports.Role.NATIVE:
        selected_snapshot = phase()
        if (
            type(selected_snapshot) is not PhaseSnapshot
            or selected_snapshot.listening is not listening
            or type(selected_snapshot.selected_session) is not SelectedSession
        ):
            raise IngressError()
        selected = selected_snapshot.selected_session
    read_only_chat = bool(
        read_only_chat or (manager_page is not None and manager_page.read_only_chat)
    )
    send_only_chat = bool(
        send_only_chat or (manager_page is not None and manager_page.send_only_chat)
    )
    live_attach_chat = bool(
        manager_page is not None and manager_page.live_panels is not None
    )
    operation, phases, names, size, origin, cookie, query, stock_path = _head(
        head,
        site,
        manager_reads=manager_reads,
        manager_settings=manager_settings,
        selected=selected,
        session_ready=selected_snapshot is not None and selected_snapshot.session_ready,
        send_enabled=selected_snapshot is not None and selected_snapshot.stock_send,
        composer_enabled=selected_snapshot is not None
        and selected_snapshot.stock_composer,
        chat=manager_page is not None and manager_page.chat_transcript is not None,
        read_only_chat=read_only_chat,
        send_only_chat=send_only_chat,
        live_attach_chat=live_attach_chat,
        workspace_only=manager_page is not None and manager_page.workspace_only,
        terminal_enabled=terminal_enabled,
        deferred_mount=(
            selected_snapshot is not None
            and selected_snapshot.chat
            and selected_snapshot.phase is Phase.DOCUMENT_PROVED
        ),
        stock_version=(
            selected_snapshot.stock_version
            if selected_snapshot is not None
            else compat.PINNED_241_VERSION
        ),
    )
    if operation in (
        Operation.CHAT,
        Operation.STOCK_ASSET,
        Operation.STOCK_READ,
        Operation.STOCK_SESSION,
        Operation.STOCK_COMPOSER,
        Operation.STOCK_EVENTS,
        Operation.STOCK_SEND,
        Operation.STOCK_CHOICE,
        Operation.ORIGINAL_MOUNT,
        Operation.STOCK_MOUNT,
    ):
        deadline = max(deadline, monotonic() + _STOCK_ASSET_SECONDS)
    elif (
        operation is Operation.READ_PROOF
        and manager_page is not None
        and b'data-live-operations="true"' in manager_page.html
    ):
        live_read_seconds = (
            45.0 if query is not None and query.kind is ReadKind.MEASURE else 20.0
        )
        deadline = max(deadline, monotonic() + live_read_seconds)
    if manager_page is None and (
        operation in _PAGE_ASSETS
        or operation is Operation.NATIVE_BOOTSTRAP
        or operation in _APPROVAL_OPERATIONS
        or operation in _SESSION_ACTIONS
        or operation in _WORKSPACE_ACTIONS
    ):
        raise IngressError()
    if operation in (
        Operation.MANAGER_SETTINGS_PANEL,
        Operation.SETTINGS_AVAILABILITY,
        Operation.SETTINGS_STATUS,
    ) and (manager_page is None or manager_page.settings_panel is None):
        raise IngressError()
    if operation is Operation.MANAGER_SLASH and (
        manager_page is None or manager_page.slash_panel is None
    ):
        raise IngressError()
    snapshot = phase() if selected_snapshot is None else selected_snapshot
    if (
        type(snapshot) is not PhaseSnapshot
        or snapshot.listening is not listening
        or type(snapshot.phase) is not Phase
        or snapshot.phase not in phases
        or (operation is Operation.NATIVE_RETURN and snapshot.native_return is not True)
        or (operation in _MOUNT_OPERATIONS and snapshot.before_mount is not True)
        or (operation in _STOCK_OPERATIONS and snapshot.stock_mount is not True)
        or (
            operation in _ORIGINAL_OPERATIONS
            and (
                snapshot.stock_mount is not True
                or live_attach_chat
                or not snapshot.chat
                or manager_page is None
                or manager_page.chat_transcript is None
            )
        )
        or (operation is Operation.STOCK_ASSET and snapshot.stock_assets is not True)
        or (operation is Operation.STOCK_EVENTS and snapshot.stock_events is not True)
        or (operation is Operation.STOCK_SESSION and snapshot.session_ready is not True)
        or (
            operation is Operation.STOCK_SEND
            and (snapshot.stock_send is not True or snapshot.session_ready is not True)
        )
        or (
            operation in (Operation.STOCK_COMPOSER, Operation.STOCK_CHOICE)
            and (
                snapshot.stock_composer is not True
                or snapshot.session_ready is not True
            )
        )
        or (
            operation is Operation.MOUNT_CONFIRM
            and snapshot.stock_mount is True
            and not snapshot.chat
        )
    ):
        raise IngressError()
    body = buffer[end + len(_HEAD_END) :]
    del buffer
    acquired_large_chat = False
    chat_lock = (
        large_chat_lock if large_chat_lock is not None else _DEFAULT_LARGE_CHAT_LOCK
    )
    chat_view = None
    request = None
    chat_payload = None
    try:
        try:
            if len(body) > size:
                raise IngressError()
            if operation is Operation.CHAT:
                # Validate the 5-byte prefix (4-byte ordinal + 1-byte kind) BEFORE
                # extending timeouts or allocating/reading large attachment bodies.
                while len(body) < 5:
                    body.extend(recv(5 - len(body)))
                ordinal = int.from_bytes(body[:4], "big")
                kind = body[4]
                _validate_chat_prefix(
                    kind,
                    size,
                    read_only_chat=read_only_chat,
                    send_only_chat=send_only_chat,
                    manager_settings=manager_settings,
                    live_attach_chat=live_attach_chat,
                    factory=getattr(manager_page, "factory", False),
                )
                if size > _CHAT_HEADER + _CHAT_TEXT_MAX and kind != 25:
                    if (
                        chat_admit is not None
                        and chat_admit(ordinal, kind, size) is not True
                    ):
                        raise IngressError()
                    if not chat_lock.acquire(blocking=False):
                        raise IngressError()
                    acquired_large_chat = True
                    read_started = monotonic()
                    read_deadline = read_started + _LARGE_CHAT_READ_SECONDS
                    while len(body) < size:
                        now = monotonic()
                        if now >= read_deadline or not coordinator._worker_current(
                            site, use
                        ):
                            raise IngressError()
                        elapsed = now - read_started
                        if (
                            elapsed >= _LARGE_CHAT_GRACE_SECONDS
                            and len(body) < elapsed * _LARGE_CHAT_MIN_RATE
                        ):
                            raise IngressError()
                        want = size - len(body)
                        stream.settimeout(
                            min(_LARGE_CHAT_STALL_SECONDS, read_deadline - now)
                        )
                        chunk = stream.recv(
                            min(65536, want) if want > 65536 else want + 1
                        )
                        if not chunk:
                            raise IngressError()
                        body.extend(chunk)
                    if len(body) != size or not no_surplus():
                        raise IngressError()
                    deadline = max(deadline, monotonic() + 45.0)
                else:
                    while len(body) < size:
                        want = size - len(body)
                        body.extend(
                            recv(min(65536, want) if want > 65536 else want + 1)
                        )
                    if len(body) != size or not no_surplus():
                        raise IngressError()
                    if kind in (13, 14, 25):  # 25 may start the coordinator
                        deadline = max(deadline, monotonic() + 45.0)
                    elif kind == 7:
                        # Allow the bounded actuator to verify Podman and cgroup readback.
                        deadline = max(deadline, monotonic() + 30.0)
                    elif kind in (12, 15, 21):
                        deadline = max(deadline, monotonic() + 15.0)
            else:
                while len(body) < size:
                    want = size - len(body)
                    body.extend(recv(min(65536, want) if want > 65536 else want + 1))
                if len(body) != size or not no_surplus():
                    raise IngressError()
        except BaseException:
            body.clear()
            raise
        prompt = None
        choice = None
        if operation is Operation.STOCK_SEND:
            try:
                prompt = stock_send.parse(bytes(body))
            except native.NativePairError:
                raise IngressError() from None
        if operation is Operation.STOCK_CHOICE:
            try:
                choice = composer.choice(bytes(body), composer.kind_at(stock_path))
            except native.NativePairError:
                raise IngressError() from None

        def current():
            if (
                not live()
                or not _same_stock_phase(snapshot, phase(), operation)
                or not live()
            ):
                return False
            if not coordinator._scope_current(deadline=deadline):
                coordinator.fence()
                return False
            return (
                _same_stock_phase(snapshot, phase(), operation)
                and no_surplus()
                and live()
            )

        if operation is Operation.TERMINAL_CHALLENGE:
            broker = terminal_broker()
            if broker is not None and current():
                nonce = broker.challenge(use, proof=bytes(body), deadline=deadline)
                if type(nonce) is bytes and len(nonce) == 32 and current():
                    remaining = deadline - monotonic()
                    if remaining > 0:
                        stream.settimeout(remaining)
                        stream.sendall(
                            page.reply(
                                base64.urlsafe_b64encode(nonce).rstrip(b"="),
                                b"text/plain",
                            )
                        )
            return

        def local(candidate):
            return candidate is not None and candidate is request and live()

        def current_after_phase(candidate, effect_deadline, *, independent_read=False):
            if not local(candidate) or monotonic() >= effect_deadline:
                return False
            # A read can expire while the owner observer is busy. Keep its
            # exchange deadline separate from the owner observation budget.
            owner_deadline = (
                None if independent_read else min(deadline, effect_deadline)
            )
            if not coordinator._scope_current(deadline=owner_deadline):
                coordinator.fence()
                return False
            return local(candidate) and no_surplus() and monotonic() < effect_deadline

        def write(candidate, raw, effect_deadline):
            nonlocal written
            if written or not local(candidate) or not no_surplus():
                return False
            remaining = min(deadline, effect_deadline) - monotonic()
            if remaining <= 0:
                return False
            written = True
            stream.settimeout(remaining)
            stream.sendall(raw)
            return local(candidate) and monotonic() < effect_deadline

        def write_pair_reply(candidate, raw, effect_deadline):
            # Only the possession component uses this seam, with a checked native
            # response. The worker registry remains the sole closer.
            return (
                pair_reply is True
                and operation is Operation.REDEEM
                and type(raw) is bytes
                and 0 < len(raw) <= _HEAD_LIMIT
                and write(candidate, raw, effect_deadline)
            )

        def write_mount_reply(candidate, nonce, effect_deadline):
            if pair_reply is not True or snapshot.before_mount is not True:
                return False
            close = b"Cache-Control: no-store\r\nConnection: close\r\n\r\n"
            if (
                operation is Operation.MOUNT_CHALLENGE
                and type(nonce) is bytes
                and len(nonce) == 32
            ):
                raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 43\r\n"
                raw += close + base64.urlsafe_b64encode(nonce).rstrip(b"=")
            elif operation is Operation.MOUNT_CONFIRM and nonce is None:
                raw = b"HTTP/1.1 204 No Content\r\n" + close
            else:
                return False
            return write(candidate, raw, effect_deadline)

        def write_stock_reply(candidate, raw, effect_deadline):
            version = snapshot.stock_version
            body_limit = (
                (_stock_asset_spec(stock_path, selected, version=version)[0] + 4096)
                if operation is Operation.STOCK_ASSET
                else STOCK_STARTUP_READS[stock_path]
                if operation is Operation.STOCK_READ
                else selected.reads[stock_path].max_body
                if operation is Operation.STOCK_SESSION
                else stock_send.MAX_REPLY
                if operation is Operation.STOCK_SEND
                else composer.LIMITS[composer.kind_at(stock_path)]
                if operation is Operation.STOCK_COMPOSER
                else composer.MAX_REPLY
                if operation is Operation.STOCK_CHOICE
                else compat.MAX_DYNAMIC_ENTRY_WIRE_BYTES
                if operation in (Operation.STOCK_MOUNT, Operation.ORIGINAL_MOUNT)
                else native._MAX_BODY
            )
            return (
                snapshot.stock_mount is True
                and operation in _STOCK_OPERATIONS
                and type(raw) is bytes
                and 0 < len(raw) <= native._MAX_HEAD + 4 + body_limit
                and write(candidate, raw, effect_deadline)
            )

        def event_alive(candidate, effect_deadline):
            if (
                pair_reply is not True
                or operation is not Operation.STOCK_EVENTS
                or snapshot.stock_events is not True
                or candidate is None
                or candidate is not request
                or monotonic() >= effect_deadline
                or not coordinator._worker_current(site, use)
            ):
                return False
            # A receive-only stream has no next request. EOF also stops it,
            # even while the native service is quiet.
            try:
                return _probe_stream() == "idle"
            except OSError:
                return False

        def event_current(candidate, effect_deadline):
            if not event_alive(candidate, effect_deadline):
                return False
            if not coordinator._scope_current(deadline=effect_deadline):
                coordinator.fence()
                return False
            return event_alive(candidate, effect_deadline)

        def write_event(candidate, raw, effect_deadline):
            nonlocal written
            if (
                not written
                and monotonic() >= deadline
                or type(raw) is not bytes
                or not 0 < len(raw) <= _HEAD_LIMIT + 32768
                or not event_alive(candidate, effect_deadline)
            ):
                return False
            remaining = effect_deadline - monotonic()
            if remaining <= 0:
                return False
            # Retain this frame's OGD credit until the complete bounded write.
            stream.settimeout(min(1.0, remaining))
            stream.sendall(raw)
            written = True
            return event_alive(candidate, effect_deadline)

        def write_read_nonce(candidate, nonce, effect_deadline):
            if (
                manager_reads is not True
                or operation
                not in (Operation.READ_CHALLENGE, Operation.APPROVAL_CHALLENGE)
                or snapshot.phase is not Phase.MANAGER_READS
                or type(nonce) is not bytes
                or len(nonce) != 32
            ):
                return False
            raw = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 43\r\n"
                b"Cache-Control: no-store\r\nConnection: close\r\n\r\n"
                + base64.urlsafe_b64encode(nonce).rstrip(b"=")
            )
            return write(candidate, raw, effect_deadline)

        def write_read_result(candidate, approved_query, body, effect_deadline):
            if operation is Operation.APPROVAL_PROOF and query is None:
                limit = _APPROVAL_LIMIT
            elif operation is Operation.READ_PROOF and query is not None:
                limit = _READ_RESULT_LIMITS.get(query.kind, 0)
            else:
                return False
            if (
                manager_reads is not True
                or site.role is not ports.Role.MANAGER
                or snapshot.phase is not Phase.MANAGER_READS
                or query is not approved_query
                or type(body) is not bytes
                or not 0 < len(body) <= limit
            ):
                return False
            raw = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                )
                + body
            )
            return write(candidate, raw, effect_deadline)

        def write_settings(candidate, value, effect_deadline):
            if (
                manager_settings is not True
                or site.role is not ports.Role.MANAGER
                or snapshot.phase is not Phase.MANAGER_READS
                or operation not in _SETTINGS_OPERATIONS
            ):
                return False
            if operation is Operation.SETTINGS_CONTINUE:
                if value is not None:
                    return False
                raw = b"HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
            elif operation is Operation.SETTINGS_STATUS:
                if (
                    type(value) is not _SettingsStatusReply
                    or type(value.result) is not SettingsResult
                    or type(value.tag) is not bytes
                    or len(value.tag) != 32
                ):
                    return False
                raw = page.reply(
                    value.result.value
                    + base64.urlsafe_b64encode(value.tag).rstrip(b"="),
                    b"text/plain",
                )
            elif type(value) is bytes and len(value) == 32:
                raw = page.reply(
                    base64.urlsafe_b64encode(value).rstrip(b"="), b"text/plain"
                )
            else:
                return False
            return write(candidate, raw, effect_deadline)

        def write_chat(candidate, body, effect_deadline, max_bytes=_CHAT_REPLY_MAX):
            return (
                operation is Operation.CHAT
                and site.role is ports.Role.MANAGER
                and type(body) is bytes
                and 0 < len(body) <= max_bytes
                and write(
                    candidate, page.reply(body, b"application/json"), effect_deadline
                )
            )

        def write_chat_read(candidate, body, effect_deadline, release_chunk):
            nonlocal written
            if (
                written
                or operation is not Operation.CHAT
                or site.role is not ports.Role.MANAGER
                or type(body) is not bytes
                or not 0 < len(body) <= _CHAT_REPLY_MAX
                or not local(candidate)
                or not no_surplus()
            ):
                return False
            end = min(deadline, effect_deadline)
            raw = memoryview(page.reply(body, b"application/json"))
            poller = select.poll()
            written = True  # A partial reply must never allow a second write.
            # no_surplus() set nonblocking mode. Never probe or otherwise read
            # the socket between retries of the same TLS write.
            for offset in range(0, len(raw), _CHAT_REPLY_CHUNK):
                chunk = raw[offset : offset + _CHAT_REPLY_CHUNK]
                while chunk:
                    if not local(candidate) or monotonic() >= end:
                        return False
                    if not coordinator._scope_current():
                        coordinator.fence()
                        return False
                    try:
                        with release_chunk() as allowed:
                            if not allowed or monotonic() >= end:
                                return False
                            sent = stream.send(chunk)
                    except ssl.SSLWantReadError:
                        events = select.POLLIN
                    except (BlockingIOError, ssl.SSLWantWriteError):
                        events = select.POLLOUT
                    else:
                        if sent <= 0:
                            return False
                        chunk = chunk[sent:]
                        continue
                    # The exact-grant lock is free while the peer drains.
                    poller.register(stream, events)
                    poller.poll(max(1, min(100, int((end - monotonic()) * 1000))))
            return True

        def write_review_action(
            candidate, body, effect_deadline, propose, status, codes
        ):
            if (
                site.role is not ports.Role.MANAGER
                or snapshot.phase is not Phase.MANAGER_READS
            ):
                return False
            if operation is propose and body is None:
                raw = b"HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
            elif (
                operation is status
                and type(body) is bytes
                and len(body) == 44
                and body[:1] in codes
                and _WORD.fullmatch(body[1:]) is not None
            ):
                raw = page.reply(body, b"text/plain")
            else:
                return False
            return write(candidate, raw, effect_deadline)

        def write_session_action(candidate, body, effect_deadline):
            return write_review_action(
                candidate,
                body,
                effect_deadline,
                Operation.SESSION_ACTION_PROPOSE,
                Operation.SESSION_ACTION_STATUS,
                b"pnsu",
            )

        def tree_alive(candidate, effect_deadline):
            # Only the original request worker may observe this receive-only peer.
            # Both EOF and any surplus input end the proposal. The five-second
            # framing/phase budget is unchanged for every request.
            if (
                operation is not Operation.SESSION_TREE_INSPECT
                or site.role is not ports.Role.MANAGER
                or snapshot.phase is not Phase.MANAGER_READS
                or candidate is None
                or candidate is not request
                or monotonic() >= min(effect_deadline, deadline + _TREE_REVIEW_SECONDS)
                or not coordinator._worker_current(site, use)
            ):
                return False
            try:
                return _probe_stream() == "idle"
            except OSError:
                return False

        def write_tree_result(candidate, body, effect_deadline):
            nonlocal written
            if (
                written
                or type(body) is not bytes
                or len(body) != 44
                or body[:1] not in (b"s", b"n")
                or _WORD.fullmatch(body[1:]) is None
                or not tree_alive(candidate, effect_deadline)
            ):
                return False
            remaining = (
                min(effect_deadline, deadline + _TREE_REVIEW_SECONDS) - monotonic()
            )
            if remaining <= 0:
                return False
            written = True
            stream.settimeout(min(1.0, remaining))
            stream.sendall(page.reply(body, b"text/plain"))
            return tree_alive(candidate, effect_deadline)

        def write_workspace_action(candidate, body, effect_deadline):
            actions = (
                _SESSION_BACKUP_ACTIONS
                if operation in _SESSION_BACKUP_ACTIONS
                else (
                    Operation.WORKSPACE_ACTION_PROPOSE,
                    Operation.WORKSPACE_ACTION_STATUS,
                )
            )
            return write_review_action(
                candidate, body, effect_deadline, *actions, b"prhnsua"
            )

        def write_bootstrap(candidate, word, effect_deadline):
            if type(manager_page) is not page._Page:
                return False
            fixed_word = type(word) is bytes and len(word) == 32
            if site.role is ports.Role.NATIVE:
                if operation is Operation.NATIVE_DOCUMENT and fixed_word:
                    raw = manager_page.frame(word)
                elif operation is Operation.NATIVE_BOOTSTRAP and word is None:
                    raw = manager_page.frame_script
                elif operation is Operation.ORIGINAL_DOCUMENT and fixed_word:
                    raw = manager_page.original(word)
                elif operation is Operation.ORIGINAL_BOOTSTRAP and word is None:
                    raw = manager_page.frame_script
                else:
                    return False
            elif site.role is not ports.Role.MANAGER:
                return False
            elif operation in (
                Operation.ENROLL,
                Operation.PIN,
                Operation.DOCUMENT_CHALLENGE,
            ):
                if not fixed_word:
                    return False
                raw = page.reply(
                    base64.urlsafe_b64encode(word).rstrip(b"="), b"text/plain"
                )
            elif word is not None:
                return False
            elif operation is Operation.DOCUMENT_PROOF:
                raw = b"HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
            elif operation is Operation.MANAGER_DOCUMENT:
                raw = manager_page.html
            elif operation is Operation.MANAGER_BOOTSTRAP:
                raw = manager_page.bootstrap
            elif operation is Operation.MANAGER_PANELS:
                raw = manager_page.panels
            elif operation is Operation.MANAGER_LOGS_COPY:
                raw = manager_page.logs_copy
            elif operation is Operation.MANAGER_SESSION_PANEL:
                raw = manager_page.session_panel
            elif operation is Operation.MANAGER_WORKSPACE_ACTION_PANEL:
                raw = manager_page.workspace_action_panel
            elif operation is Operation.MANAGER_SETTINGS_PANEL:
                raw = manager_page.settings_panel
            elif operation is Operation.CHAT_TRANSCRIPT:
                raw = manager_page.chat_transcript
            elif operation is Operation.CHAT_COMPOSER:
                raw = manager_page.chat_composer
            elif operation is Operation.MANAGER_STUDIO_STYLE:
                raw = manager_page.studio_style
            elif operation is Operation.MANAGER_LIVE_PANELS:
                raw = manager_page.live_panels
            elif operation is Operation.MANAGER_SLASH:
                raw = manager_page.slash_panel
            elif operation is Operation.MANAGER_ORCH_PANEL:
                raw = manager_page.orch_panel
            elif operation is Operation.CHAT_TRANSCRIPT_STYLE:
                raw = manager_page.chat_transcript_style
            elif operation is Operation.CHAT_COMPOSER_STYLE:
                raw = manager_page.chat_composer_style
            elif operation is Operation.MANAGER_TERMINAL_ASSET:
                raw = manager_page.terminal_assets.get(stock_path)
            else:
                return False
            return type(raw) is bytes and write(candidate, raw, effect_deadline)

        exchange = _RequestExchange(
            snapshot,
            object(),
            deadline,
            local,
            lambda candidate: local(candidate) and current(),
            current_after_phase,
            write_pair_reply,
            write_mount_reply,
            write_stock_reply,
            event_alive,
            event_current,
            write_event,
            write_read_nonce,
            write_read_result,
            write_bootstrap,
            write_settings,
            write_chat,
            write_session_action,
            write_workspace_action,
            tree_alive,
            write_tree_result,
            write_chat_read,
        )
        chat_payload = None
        if operation is Operation.CHAT:
            if acquired_large_chat:
                chat_view = memoryview(body).toreadonly()
                chat_payload = chat_view
            else:
                chat_payload = bytes(body)
        request = Request(
            operation,
            site.role,
            origin.decode("ascii") if origin is not None else None,
            _form(body, names),
            exchange,
            cookie,
            query,
            stock_path,
            prompt,
            choice,
            chat_payload,
        )
        if current():
            coordinator._active.exchange = exchange
            try:
                handle(request, deadline=deadline, current=current)
            finally:
                del coordinator._active.exchange
    finally:
        request = None  # Break the request/exchange reference cycle.
        chat_payload = None
        if chat_view is not None:
            chat_view.release()
        if acquired_large_chat:
            try:
                body.clear()
            finally:
                chat_lock.release()
    # No default response, raw fallback, or second request.


def bind_ingress(
    owner,
    allocation,
    pair,
    *,
    observe_phase,
    manager,
    native,
    capacity=64,
    _pair_reply=False,
    _manager_reads=False,
    _manager_settings=False,
    _manager_page=None,
    _stock_session=False,
    _resident=None,
    _terminal_broker=None,
    _tls=None,
    _read_only_chat=False,
    _send_only_chat=False,
    _chat_admit=None,
):
    """Bind role handlers to the original owner/worker, without starting them.

    ``observe_phase`` is a trusted bounded lookup of the exact current phase
    record for the original listening pair, not a phase producer from input.
    Explicit handlers get no stream or forwarded headers. Any later effect
    must use the exact ``current`` guard and also atomically validate its
    own handoff state. Neither framing nor this guard proves possession.
    """
    if not callable(observe_phase) or any(
        handler is not None and not callable(handler)
        for handler in (manager, native, _terminal_broker, _chat_admit)
    ):
        raise IngressError()

    large_chat_lock = Lock()

    def route(handler):
        if handler is None:
            return None

        def ingress(site, use):
            try:
                options = {"pair_reply": True} if _pair_reply is True else {}
                if _manager_reads is True:
                    options["manager_reads"] = True
                if _manager_settings is True:
                    options["manager_settings"] = True
                if _manager_page is not None:
                    options["manager_page"] = _manager_page
                if _stock_session is True:
                    options["stock_session"] = True
                if _terminal_broker is not None:
                    options["terminal_broker"] = _terminal_broker
                if _read_only_chat is True:
                    options["read_only_chat"] = True
                if _send_only_chat is True:
                    options["send_only_chat"] = True
                if _chat_admit is not None:
                    options["chat_admit"] = _chat_admit
                if (
                    _manager_page is not None and _manager_page.live_panels is not None
                ) or _chat_admit is not None:
                    options["large_chat_lock"] = large_chat_lock
                _exchange(coordinator, site, use, observe_phase, handler, **options)
            except (OSError, IngressError):
                pass  # Close uniformly; never log wire bytes or callback diagnostics.

        return ingress

    coordinator = owners.bind_owner(
        owner,
        allocation,
        pair,
        manager=route(manager),
        native=route(native),
        capacity=capacity,
        **({"_resident": _resident} if _resident is not None else {}),
        **({"_tls": _tls} if _tls is not None else {}),
    )
    return coordinator
