"""One ordered browser exercise's private invitation and crop reviews.

The supervisor owns the separate controlling TTY; it never lends it. Create
``OperatorCase`` under the admitted root supervisor, loan its close-on-exec
endpoint once through the existing verified launch chain, then ``serve`` with
the independently pinned exercise, its original pidfd and exact launch argv.
Every intermediary must close its copy before the exercise sends. The exercise
adopts the endpoint before starting other children.

The primary pair uses one invitation and separate three-rectangle reviews on
the same tab. Manual preparation and close acknowledgements are scheduling
only. The admitted exercise and its live owner/window checks own the evidence.
"""

import base64
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from math import ceil
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import struct
from threading import current_thread, main_thread
from time import monotonic


_BROWSERS = ("brave", "firefox")
_SLOTS = {
    "primary": "primary",
    "primary_original_open_code": "primary",
    "repeat": "repeat",
    "primary-pair": "primary",
    "repeat-workflow": "repeat",
    "earlier-workflow": "earlier",
    "backup-workflow": "backup",
    "restore-workflow": "restore",
    "session-backup-workflow": "session-backup",
}
_PRIMARY_ACTIONS = {
    "show-panels": "show-panels",
    "chat-send": "primary",
    "chat-refresh-primary": "refresh-chat",
    "open-original": "open-original",
    "original-send": "primary_original_open_code",
    "check-original-turn": "check-original-turn",
    "return-chat": "return-chat",
    "chat-refresh-original": "refresh-chat",
}
_PAIR_CROPS = {"crop-primary": "primary", "crop-original": "primary_original_open_code"}
_PAIR_STEPS = (
    "show-panels",
    "chat-send",
    "chat-refresh-primary",
    "chat-visible-primary",
    "open-original",
    "original-visible-primary",
    "crop-primary",
    "original-send",
    "check-original-turn",
    "original-visible-original",
    "crop-original",
    "return-chat",
    "chat-refresh-original",
    "chat-visible-original",
    "close-browser",
)
_MANAGER_NAVIGATION = ("open-sessions", "open-logs", "open-storage", "open-terminals")
_STORAGE_REFRESH = "storage-refresh"
_STORAGE_MEASURE = "storage-measure"
_SESSIONS_REFRESH = "sessions-refresh"
_SESSIONS_FAVORITE = "sessions-favorite"
_SESSIONS_INSPECT = "sessions-inspect-tree"
_MANAGER_OPTIONAL = (
    _SESSIONS_REFRESH,
    _SESSIONS_FAVORITE,
    _SESSIONS_INSPECT,
    _STORAGE_REFRESH,
    _STORAGE_MEASURE,
)
_MANAGER_PANEL_ORDER = (
    _MANAGER_NAVIGATION[0],
    *_MANAGER_OPTIONAL[:3],
    *_MANAGER_NAVIGATION[1:3],
    *_MANAGER_OPTIONAL[3:],
    _MANAGER_NAVIGATION[-1],
)
_MANAGER_REOPEN = "manager-show-original"
_MANAGER_ACTIONS = {
    _MANAGER_REOPEN: "open-original",
    **dict(zip(_MANAGER_NAVIGATION, _MANAGER_NAVIGATION, strict=True)),
}
_MANAGER_STORAGE_ROLES = (
    *_MANAGER_NAVIGATION[:-1],
    _STORAGE_REFRESH,
    _MANAGER_NAVIGATION[-1],
)
_REPEAT_ACTIONS = {
    "show-panels": "show-panels",
    "repeat-open-draft": "open-original",
    "repeat-chat-draft-check": "return-chat",
    "repeat-original-draft-check": "open-original",
    "repeat-chat-for-send": "return-chat",
    "repeat-send": "repeat",
    "repeat-refresh": "refresh-chat",
    "repeat-open-result": "open-original",
    "repeat-return-chat": "return-chat",
}
_REPEAT_CROPS = {"crop-repeat": "repeat"}
REPEAT_CHAT_DRAFT = "Synthetic repeat Chat draft 61"
REPEAT_ORIGINAL_DRAFT = "Synthetic repeat Original draft 67"
_REPEAT_STEPS = (
    "show-panels",
    "repeat-chat-draft",
    "repeat-open-draft",
    "repeat-original-draft",
    "repeat-chat-draft-check",
    "repeat-chat-preserved",
    "repeat-original-draft-check",
    "repeat-original-preserved",
    "repeat-chat-for-send",
    "repeat-send",
    "repeat-refresh",
    "repeat-chat-visible",
    "repeat-open-result",
    "repeat-original-visible",
    "crop-repeat",
    "repeat-return-chat",
    "close-browser",
)
_TERMINAL_ACTIONS = (
    "terminal-attach",
    "terminal-dock-size-controls",
    "terminal-dock-resize",
    "terminal-popout",
    "terminal-redock",
)
PRIMARY_CHAT_DRAFT = "Synthetic Chat draft 47"
PRIMARY_ORIGINAL_DRAFT = "Synthetic Original draft 53"
_PRIMARY_DRAFT_ACTIONS = {
    "primary-open-draft": "open-original",
    "primary-chat-draft-check": "return-chat",
    "primary-original-draft-check": "open-original",
    "primary-chat-for-send": "return-chat",
}
_PRIMARY_DRAFT_STEPS = (
    "primary-chat-draft",
    "primary-open-draft",
    "primary-original-draft",
    "primary-chat-draft-check",
    "primary-chat-preserved",
    "primary-original-draft-check",
    "primary-original-preserved",
    "primary-chat-for-send",
)
_EARLIER_ACTIONS = {"show-panels": "show-panels"}
_EARLIER_STEPS = ("show-panels", "close-browser")
_BACKUP_ACTIONS = {
    "show-panels": "show-panels",
    "open-backups": "open-backups",
    "workspace-backup": "workspace-backup",
}
_BACKUP_STEPS = ("show-panels", "open-backups", "workspace-backup", "close-browser")
_RESTORE_ACTIONS = {
    "show-panels": "show-panels",
    "open-backups": "open-backups",
    "workspace-restore": "workspace-restore",
}
_RESTORE_STEPS = ("show-panels", "open-backups", "workspace-restore", "close-browser")
_SESSION_BACKUP_ACTIONS = {
    "show-panels": "show-panels",
    "open-sessions": "open-sessions",
    "session-backup-select": "session-backup-select",
    "session-backup-request": "session-backup-request",
}
_SESSION_BACKUP_STEPS = (
    "show-panels",
    "open-sessions",
    "session-backup-select",
    "session-backup-request",
    "close-browser",
)
_BOOT = re.compile(rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n")
_SHA = re.compile(r"[a-f0-9]{64}")
_MANAGER = re.compile(
    r"http://manager\.[a-f0-9]{32}\.localhost:([1-9][0-9]{0,4})/studio"
)
_GEO = struct.Struct("!14H")
_CRED = struct.Struct("=iII")
_FD = struct.Struct("=i")
_SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)  # Linux amd64 UAPI.
_DOMAIN = b"oc-box/studio-ordered-operator/v1\0"
_MAGIC = b"OSO1"
_READY, _HELLO, _BOUND = b"R", b"H", b"B"
_INVITE, _SHOWN, _CROP = b"I", b"S", b"C"
_APPROVED, _LAST, _RETIRED = b"A", b"X", b"T"
_PLAN, _PLAN_V2, _PLAN_V3, _PREPARE, _PREPARED = b"P", b"V", b"3", b"D", b"Y"
_WORKSPACE, _WORKSPACE_BOUND, _REPEAT_REQUEST, _REPEAT_LOAN = b"W", b"K", b"Q", b"L"
_EARLIER_REQUEST, _EARLIER_LOAN = b"E", b"N"
_REPEAT_BINDING = struct.Struct("!16s32s32s")
_FD_PAIR = struct.Struct("=2i")
_MAX_FRAME = 512
_CASE_SECONDS = 35 * 60
_INVITATION_SECONDS = 60
_REVIEW_SECONDS = 60
_NAMESPACES = ("user", "pid", "mnt", "net", "cgroup", "uts", "ipc", "time")


class OperatorRefused(ValueError):
    """Fixed failure category; no invitation, typed answer, or peer metadata."""


def _require(condition, category="studio-operator-channel-unverified"):
    if not condition:
        raise OperatorRefused(category)


@contextmanager
def _private_errors():
    try:
        yield
    except OperatorRefused:
        raise
    except Exception:
        raise OperatorRefused("studio-operator-channel-unverified") from None


def _remaining(deadline):
    left = deadline - monotonic()
    _require(left > 0, "studio-operator-channel-timeout")
    return left


def _deadline(deadline):
    _require(
        type(deadline) in (float, int) and 0 < deadline - monotonic() <= _CASE_SECONDS,
        "studio-operator-deadline-unverified",
    )


@contextmanager
def _defer_sigint():
    """Record SIGINT until a syscall result has a cleanup owner."""
    interrupted = False

    def defer(*_):
        nonlocal interrupted
        interrupted = True

    previous = signal.signal(signal.SIGINT, defer)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)
        if interrupted:
            raise KeyboardInterrupt


def _hex(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _unsigned(value):
    return type(value) is int and 0 <= value < 2**32 - 1


def _manager(url):
    match = _MANAGER.fullmatch(url) if type(url) is str else None
    _require(
        match is not None and int(match[1]) <= 65535,
        "studio-operator-invitation-unverified",
    )
    return url


@dataclass(frozen=True, slots=True, repr=False)
class Invitation:
    """A single canonical loopback manager URL with its exact private fragment."""

    link: str

    @property
    def manager_url(self):
        return self.link.partition("#")[0]

    def __post_init__(self):
        _require(type(self.link) is str and len(self.link) <= 128)
        url, separator, token = self.link.partition("#")
        _manager(url)
        _require(
            separator and re.fullmatch(r"[A-Za-z0-9_-]{43}", token),
            "studio-operator-invitation-unverified",
        )
        decoded = base64.urlsafe_b64decode(token + "=")
        _require(
            len(decoded) == 32
            and base64.urlsafe_b64encode(decoded)[:-1].decode("ascii") == token,
            "studio-operator-invitation-unverified",
        )


@dataclass(frozen=True, slots=True, repr=False)
class RepeatWorkspace:
    """Opaque registration, container and native-root binding within this case."""

    workspace_id: str
    container_id: str
    root_sha256: str

    def __post_init__(self):
        _require(
            type(self.workspace_id) is str
            and re.fullmatch(r"[a-f0-9]{32}", self.workspace_id)
            and _hex(self.container_id)
            and _hex(self.root_sha256)
        )

    def pack(self):
        return _REPEAT_BINDING.pack(
            bytes.fromhex(self.workspace_id),
            bytes.fromhex(self.container_id),
            bytes.fromhex(self.root_sha256),
        )

    @classmethod
    def unpack(cls, data):
        _require(len(data) == _REPEAT_BINDING.size)
        return cls(*(value.hex() for value in _REPEAT_BINDING.unpack(data)))


@dataclass(frozen=True, slots=True, repr=False)
class CropReview:
    """The Original view's three exact, ordered rectangles; never pixel data."""

    stage: tuple[int, int]
    rects: tuple[tuple[int, int, int, int], ...]

    def __post_init__(self):
        _require(
            type(self.stage) is tuple
            and len(self.stage) == 2
            and all(type(dim) is int and 1 <= dim <= 32767 for dim in self.stage)
            and type(self.rects) is tuple
            and len(self.rects) == 3,
            "studio-operator-crop-unverified",
        )
        for rect in self.rects:
            _require(
                type(rect) is tuple
                and len(rect) == 4
                and all(type(value) is int for value in rect),
                "studio-operator-crop-unverified",
            )
            x, y, width, height = rect
            _require(
                1 <= width <= 512
                and 1 <= height <= 56
                and 0 <= x <= self.stage[0] - width
                and 0 <= y <= self.stage[1] - height,
                "studio-operator-crop-unverified",
            )
        _require(len(set(self.rects)) == 3, "studio-operator-crop-unverified")

    def _pack(self):
        return _GEO.pack(*self.stage, *(part for rect in self.rects for part in rect))

    @classmethod
    def _unpack(cls, data):
        values = _GEO.unpack(data)
        return cls(values[:2], tuple(values[start : start + 4] for start in (2, 6, 10)))


@dataclass(frozen=True, slots=True, repr=False)
class PrimaryPlan:
    """Root-reviewed action/crop points and pinned stock provider helpers."""

    conmon_sha256: str
    crun_sha256: str
    points: tuple[tuple[int, int], ...]

    _POINTS = (
        *_PRIMARY_ACTIONS,
        "primary-seed",
        "primary-copy",
        "original-seed",
        "original-copy",
    )
    _WIRE = struct.Struct(f"!32s32s{len(_POINTS) * 2}H")
    _ACTIONS, _STEPS, _CROPS = _PRIMARY_ACTIONS, _PAIR_STEPS, _PAIR_CROPS

    def __post_init__(self):
        _require(
            _hex(self.conmon_sha256)
            and _hex(self.crun_sha256)
            and type(self.points) is tuple
            and len(self.points) == len(self._POINTS)
            and all(
                type(point) is tuple
                and len(point) == 2
                and all(type(value) is int and 0 <= value <= 32767 for value in point)
                for point in self.points
            ),
            "studio-operator-primary-plan-unverified",
        )

    def point(self, step):
        return self.points[self._POINTS.index(step)]

    @property
    def manager_roles(self):
        return ()

    def actions(self):
        """The exact ordered (broker role, screen point) schedule."""
        return tuple((role, self.point(step)) for step, role in self._ACTIONS.items())

    def _pack(self):
        return self._WIRE.pack(
            bytes.fromhex(self.conmon_sha256),
            bytes.fromhex(self.crun_sha256),
            *(value for point in self.points for value in point),
        )

    @classmethod
    def _unpack(cls, data):
        first, second, *points = cls._WIRE.unpack(data)
        return cls(
            first.hex(),
            second.hex(),
            tuple(zip(points[::2], points[1::2], strict=True)),
        )


class ManagerPrimaryPlan(PrimaryPlan):
    """Original primary plus four exact read-panel visits before ordinary close."""

    __slots__ = ()
    _ACTIONS = {**_PRIMARY_ACTIONS, **_MANAGER_ACTIONS}
    _STEPS = (*_PAIR_STEPS[:-1], *_MANAGER_ACTIONS, _PAIR_STEPS[-1])
    _POINTS = (*PrimaryPlan._POINTS, *_MANAGER_ACTIONS)
    _WIRE = struct.Struct(f"!32s32s{len(_POINTS) * 2}H")

    @property
    def manager_roles(self):
        return _MANAGER_NAVIGATION


class StoragePrimaryPlan(ManagerPrimaryPlan):
    """Read-panel plan with one isolated inventory refresh between Storage and Terminals."""

    __slots__ = ()
    _ACTIONS = {
        **_PRIMARY_ACTIONS,
        _MANAGER_REOPEN: "open-original",
        **dict(zip(_MANAGER_STORAGE_ROLES, _MANAGER_STORAGE_ROLES, strict=True)),
    }
    _STEPS = (
        *_PAIR_STEPS[:-1],
        _MANAGER_REOPEN,
        *_MANAGER_STORAGE_ROLES,
        _PAIR_STEPS[-1],
    )
    _POINTS = (*ManagerPrimaryPlan._POINTS, _STORAGE_REFRESH)
    _WIRE = struct.Struct(f"!32s32s{len(_POINTS) * 2}H")

    @property
    def manager_roles(self):
        return _MANAGER_STORAGE_ROLES


class ManagerPrimaryPlanV2(ManagerPrimaryPlan):
    """Closed optional 19f7d7d slots with an explicit wire revision and bitmap."""

    __slots__ = ("_optional",)
    _MARK = b"M2"
    _MASK = (1 << len(_MANAGER_OPTIONAL)) - 1

    def __init__(self, conmon_sha256, crun_sha256, points, *, optional):
        _require(
            type(optional) is tuple
            and optional
            == tuple(role for role in _MANAGER_OPTIONAL if role in optional)
            and (_SESSIONS_REFRESH in optional) == (_SESSIONS_FAVORITE in optional)
            and (_SESSIONS_INSPECT not in optional or _SESSIONS_FAVORITE in optional)
            and (_STORAGE_MEASURE not in optional or _STORAGE_REFRESH in optional)
            and any(role != _STORAGE_REFRESH for role in optional)
        )
        object.__setattr__(self, "_optional", optional)
        super().__init__(conmon_sha256, crun_sha256, points)
        for roles in (
            (_SESSIONS_REFRESH, _SESSIONS_FAVORITE, _SESSIONS_INSPECT),
            (_STORAGE_REFRESH, _STORAGE_MEASURE),
        ):
            selected = tuple(self.point(role) for role in roles if role in optional)
            _require(len(set(selected)) == len(selected))

    @property
    def _POINTS(self):
        return (*ManagerPrimaryPlan._POINTS, *self._optional)

    def __setattr__(self, name, value):
        raise AttributeError("Reviewed manager plan is immutable.")

    def __delattr__(self, name):
        raise AttributeError("Reviewed manager plan is immutable.")

    @property
    def manager_roles(self):
        return tuple(
            role
            for role in _MANAGER_PANEL_ORDER
            if role in _MANAGER_NAVIGATION or role in self._optional
        )

    @property
    def _ACTIONS(self):
        roles = self.manager_roles
        return {
            **_PRIMARY_ACTIONS,
            _MANAGER_REOPEN: "open-original",
            **dict(zip(roles, roles, strict=True)),
        }

    @property
    def _STEPS(self):
        return (
            *_PAIR_STEPS[:-1],
            _MANAGER_REOPEN,
            *self.manager_roles,
            _PAIR_STEPS[-1],
        )

    def _pack(self):
        mask = sum(
            1 << index
            for index, role in enumerate(_MANAGER_OPTIONAL)
            if role in self._optional
        )
        return struct.pack(
            f"!2sB32s32s{len(self._POINTS) * 2}H",
            self._MARK,
            mask,
            bytes.fromhex(self.conmon_sha256),
            bytes.fromhex(self.crun_sha256),
            *(value for point in self.points for value in point),
        )

    @classmethod
    def _unpack(cls, data):
        _require(
            len(data) >= 3 and data.startswith(cls._MARK) and not data[2] & ~cls._MASK
        )
        optional = tuple(
            role
            for index, role in enumerate(_MANAGER_OPTIONAL)
            if data[2] & (1 << index)
        )
        wire = struct.Struct(
            f"!2sB32s32s{(len(ManagerPrimaryPlan._POINTS) + len(optional)) * 2}H"
        )
        _require(len(data) == wire.size)
        _, _, first, second, *points = wire.unpack(data)
        return cls(
            first.hex(),
            second.hex(),
            tuple(zip(points[::2], points[1::2], strict=True)),
            optional=optional,
        )


class ManagerPrimaryPlanV3(ManagerPrimaryPlanV2):
    """Full v2 acceptance schedule: separate primary drafts, all read panels, and Terminal movement."""

    __slots__ = ("dock_size", "fit_size")
    _MARK = b"M3"
    _V3_POINTS = (
        *ManagerPrimaryPlan._POINTS,
        *_MANAGER_OPTIONAL,
        *_TERMINAL_ACTIONS,
        "primary-editor",
    )
    _V3_WIRE = struct.Struct(f"!2s32s32s{len(_V3_POINTS) * 2}H4H")
    _DRAFT_POINT_ALIAS = {
        "primary-open-draft": "open-original",
        "primary-chat-draft-check": "return-chat",
        "primary-original-draft-check": "open-original",
        "primary-chat-for-send": "return-chat",
    }

    def __init__(
        self,
        conmon_sha256,
        crun_sha256,
        points,
        *,
        dock_size=(82, 25),
        fit_size=(90, 28),
    ):
        _require(
            type(dock_size) is tuple
            and len(dock_size) == 2
            and all(type(n) is int and 20 <= n <= 400 for n in dock_size)
            and dock_size != (80, 24)
            and type(fit_size) is tuple
            and len(fit_size) == 2
            and all(type(n) is int and 20 <= n <= 400 for n in fit_size)
            and fit_size != dock_size
        )
        object.__setattr__(self, "dock_size", dock_size)
        object.__setattr__(self, "fit_size", fit_size)
        super().__init__(conmon_sha256, crun_sha256, points, optional=_MANAGER_OPTIONAL)

    @property
    def _POINTS(self):
        return self._V3_POINTS

    def point(self, step):
        target = self._DRAFT_POINT_ALIAS.get(step, step)
        return self.points[self._V3_POINTS.index(target)]

    @property
    def terminal_roles(self):
        return _TERMINAL_ACTIONS

    @property
    def _ACTIONS(self):
        return {
            "show-panels": "show-panels",
            **_PRIMARY_DRAFT_ACTIONS,
            "chat-send": "primary",
            "chat-refresh-primary": "refresh-chat",
            "open-original": "open-original",
            "original-send": "primary_original_open_code",
            "check-original-turn": "check-original-turn",
            "return-chat": "return-chat",
            "chat-refresh-original": "refresh-chat",
            _MANAGER_REOPEN: "open-original",
            **dict(zip(_MANAGER_PANEL_ORDER, _MANAGER_PANEL_ORDER, strict=True)),
            **dict(zip(_TERMINAL_ACTIONS, _TERMINAL_ACTIONS, strict=True)),
        }

    @property
    def _STEPS(self):
        return (
            "show-panels",
            "status-refresh",
            "settings-save",
            *_PRIMARY_DRAFT_STEPS,
            *_PAIR_STEPS[1:-1],
            _MANAGER_REOPEN,
            "open-sessions",
            "sessions-refresh",
            "sessions-favorite",
            "sessions-filter-archived",
            "sessions-filter-current",
            "sessions-filter-all",
            "sessions-favorites-only-on",
            "sessions-favorites-only-off",
            "sessions-favorites-recheck",
            "sessions-favorites-clear",
            "sessions-archive-toggle",
            "sessions-archive-refresh",
            "sessions-unarchive-toggle",
            "sessions-unarchive-refresh",
            "sessions-inspect-tree",
            "open-logs",
            "logs-follow",
            "logs-pause",
            "open-storage",
            "storage-refresh",
            "storage-measure",
            "open-terminals",
            "terminal-attach",
            "terminal-dock-size-controls",
            "terminal-dock-resize",
            "terminal-dock-drag",
            "terminal-popout",
            "terminal-redock",
            "terminal-input-and-ctrl-bracket",
            "terminal-passive-popout",
            "terminal-passive-close",
            "terminal-blocked-popup",
            _PAIR_STEPS[-1],
        )

    def _pack(self):
        return self._V3_WIRE.pack(
            self._MARK,
            bytes.fromhex(self.conmon_sha256),
            bytes.fromhex(self.crun_sha256),
            *(value for point in self.points for value in point),
            *self.dock_size,
            *self.fit_size,
        )

    @classmethod
    def _unpack(cls, data):
        _require(len(data) == cls._V3_WIRE.size and data.startswith(cls._MARK))
        _, first, second, *rest = cls._V3_WIRE.unpack(data)
        dock_size = (rest[-4], rest[-3])
        fit_size = (rest[-2], rest[-1])
        coords = rest[:-4]
        return cls(
            first.hex(),
            second.hex(),
            tuple(zip(coords[::2], coords[1::2], strict=True)),
            dock_size=dock_size,
            fit_size=fit_size,
        )


class RepeatPlan(PrimaryPlan):
    """Brave's repeat schedule and only its three extra visual hits."""

    __slots__ = ()
    _POINTS = (*_REPEAT_ACTIONS, "repeat-editor", "repeat-seed", "repeat-copy")
    _WIRE = struct.Struct(f"!32s32s{len(_POINTS) * 2}H")
    _ACTIONS, _STEPS, _CROPS = _REPEAT_ACTIONS, _REPEAT_STEPS, _REPEAT_CROPS


class EarlierPlan(PrimaryPlan):
    """Retired earlier owner schedule supplying one genuine ODM1 scope."""

    __slots__ = ()
    _POINTS = tuple(_EARLIER_ACTIONS)
    _WIRE = struct.Struct(f"!32s32s{len(_POINTS) * 2}H")
    _ACTIONS, _STEPS, _CROPS = _EARLIER_ACTIONS, _EARLIER_STEPS, {}


class BackupPlan(PrimaryPlan):
    """Workspace portable-backup owner schedule."""

    __slots__ = ()
    _POINTS = tuple(_BACKUP_ACTIONS)
    _WIRE = struct.Struct(f"!32s32s{len(_POINTS) * 2}H")
    _ACTIONS, _STEPS, _CROPS = _BACKUP_ACTIONS, _BACKUP_STEPS, {}


class RestorePlan(PrimaryPlan):
    """Workspace fresh-restore owner schedule."""

    __slots__ = ()
    _POINTS = tuple(_RESTORE_ACTIONS)
    _WIRE = struct.Struct(f"!32s32s{len(_POINTS) * 2}H")
    _ACTIONS, _STEPS, _CROPS = _RESTORE_ACTIONS, _RESTORE_STEPS, {}


class SessionBackupPlan(PrimaryPlan):
    """Session-tree backup owner schedule."""

    __slots__ = ()
    _POINTS = tuple(_SESSION_BACKUP_ACTIONS)
    _WIRE = struct.Struct(f"!32s32s{len(_POINTS) * 2}H")
    _ACTIONS, _STEPS, _CROPS = (
        _SESSION_BACKUP_ACTIONS,
        _SESSION_BACKUP_STEPS,
        {},
    )


_FIXED_PRIMARY_PLANS = (PrimaryPlan, ManagerPrimaryPlan, StoragePrimaryPlan)
_PRIMARY_PLANS = (*_FIXED_PRIMARY_PLANS, ManagerPrimaryPlanV2, ManagerPrimaryPlanV3)
_ARCHIVE_PLANS = (EarlierPlan, BackupPlan, RestorePlan, SessionBackupPlan)
_WORKFLOWS = {
    "primary-pair": _PRIMARY_PLANS,
    "repeat-workflow": (RepeatPlan,),
    "earlier-workflow": (EarlierPlan,),
    "backup-workflow": (BackupPlan,),
    "restore-workflow": (RestorePlan,),
    "session-backup-workflow": (SessionBackupPlan,),
}


@dataclass(frozen=True, slots=True, repr=False)
class CaseScope:
    """Independent original-launch pins and one fixed review slot."""

    browser: str
    owner_role: str
    uid: int
    gid: int
    boot: bytes
    admission_sha256: str
    exercise_sha256: str
    launcher_sha256: str
    store_sha256: str
    slot: str = "primary_original_open_code"

    def __post_init__(self):
        _require(
            type(self.browser) is str
            and self.browser in _BROWSERS
            and type(self.owner_role) is str
            and type(self.slot) is str
            and _SLOTS.get(self.slot) == self.owner_role
            and (self.owner_role != "repeat" or self.browser == "brave")
            and _unsigned(self.uid)
            and self.uid != 0
            and _unsigned(self.gid)
            and self.gid != 0
            and type(self.boot) is bytes
            and _BOOT.fullmatch(self.boot) is not None
            and all(
                _hex(pin)
                for pin in (
                    self.admission_sha256,
                    self.exercise_sha256,
                    self.launcher_sha256,
                    self.store_sha256,
                )
            ),
            "studio-operator-case-unverified",
        )

    def _binding(self):
        return sha256(
            _DOMAIN
            + bytes([_BROWSERS.index(self.browser)])
            + bytes([tuple(_SLOTS).index(self.slot)])
            + struct.pack("!II", self.uid, self.gid)
            + self.boot
            + b"".join(
                bytes.fromhex(pin)
                for pin in (
                    self.admission_sha256,
                    self.exercise_sha256,
                    self.launcher_sha256,
                    self.store_sha256,
                )
            )
        ).digest()


@dataclass(frozen=True, slots=True, repr=False)
class ExercisePeer:
    """Exact independently measured exercise and its unreaped local runner."""

    pid: int
    pidfd: int
    parent_pid: int
    argv: tuple[str, ...]

    def __post_init__(self):
        _require(
            type(self.pid) is int
            and 1 < self.pid < 2**31
            and type(self.parent_pid) is int
            and 1 < self.parent_pid < 2**31
            and self.pid != self.parent_pid
            and type(self.pidfd) is int
            and self.pidfd >= 3
            and type(self.argv) is tuple
            and len(self.argv) <= 256
            and len(self.argv) > 5
            and all(type(word) is str and "\0" not in word for word in self.argv)
            and self.argv[1:4] == ("-I", "-S", "-B")
            and Path(self.argv[0]).is_absolute()
            and Path(self.argv[4]).is_absolute()
            and len(_argv(self.argv)) <= 32 * 1024,
            "studio-operator-exercise-unverified",
        )


def _argv(words):
    return b"\0".join(map(os.fsencode, words)) + b"\0"


def _null_streams(stats):
    rdev = os.stat("/dev/null").st_rdev
    return all(stat.S_ISCHR(info.st_mode) and info.st_rdev == rdev for info in stats)


def _bounded(path, size, category="studio-operator-channel-unverified"):
    with path.open("rb") as stream:
        raw = stream.read(size + 1)
    _require(len(raw) <= size, category)
    return raw


def _stamp(info):
    return info.st_dev, info.st_ino


def _file_stamp(info):
    return _stamp(info) + (
        info.st_uid,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _mount(fd):
    raw = _bounded(Path(f"/proc/self/fdinfo/{fd}"), 4096)
    rows = re.findall(rb"^mnt_id:\s+([1-9][0-9]{0,19})$", raw, re.MULTILINE)
    _require(len(rows) == 1, "studio-operator-domain-unverified")
    return rows[0]


def _boot():
    path = Path("/proc/sys/kernel/random/boot_id")
    flags = os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW
    root = os.open("/proc", os.O_PATH | flags | os.O_DIRECTORY)
    try:
        fd = os.open(path, os.O_RDONLY | flags)
        try:
            info = os.fstat(fd)
            _require(
                stat.S_ISREG(info.st_mode)
                and info.st_uid == 0
                and not info.st_mode & 0o022
                and _stamp(info) == _stamp(path.lstat())
                and _mount(fd) == _mount(root),
                "studio-operator-domain-unverified",
            )
            boot = os.read(fd, 64)
        finally:
            os.close(fd)
    finally:
        os.close(root)
    _require(_BOOT.fullmatch(boot), "studio-operator-domain-unverified")
    return boot


def _domain(process):
    return tuple(_stamp((process / "ns" / name).stat()) for name in _NAMESPACES)


def _pid_live(fd, pid):
    path = Path(f"/proc/self/fdinfo/{fd}")
    _require(
        os.readlink(f"/proc/self/fd/{fd}") == "anon_inode:[pidfd]"
        and re.findall(rb"^Pid:\s+(-?[0-9]+)$", _bounded(path, 4096), re.MULTILINE)
        == [str(pid).encode("ascii")],
        "studio-operator-peer-unverified",
    )
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    _require(not poll.poll(0), "studio-operator-peer-not-live")


def _status(status, name):
    rows = re.findall(
        rb"^" + name + rb":\s+([0-9 \t]+)$",
        status,
        re.MULTILINE,
    )
    _require(len(rows) == 1, "studio-operator-exercise-unverified")
    return tuple(map(int, rows[0].split()))


def _groups_cleared(status):
    return re.findall(rb"^Groups:[ \t]*([0-9 \t]*)$", status, re.MULTILINE) == [b""]


class _Exercise:
    def __init__(self, scope, peer, domain, deadline):
        self.peer, self._scope = peer, scope
        self._root = Path(f"/proc/{peer.pid}")
        self._argv = _argv(peer.argv)
        self._domain = domain
        self._python = Path(peer.argv[0])
        self._script = Path(peer.argv[4])
        expected = scope.exercise_sha256
        fd = os.open(
            self._script, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        )
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            _require(
                stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1
                and info.st_uid == scope.uid
                and stat.S_IMODE(info.st_mode) in (0o400, 0o500)
                and 0 < info.st_size <= 1024**2,
                "studio-operator-exercise-unverified",
            )
            data = stream.read(info.st_size + 1)
            self._script_stamp = _file_stamp(info)
            _require(
                len(data) == info.st_size
                and sha256(data).hexdigest() == expected
                and _file_stamp(os.fstat(fd)) == self._script_stamp,
                "studio-operator-exercise-unverified",
            )
        self.current(deadline)

    def current(self, deadline):
        peer, scope, root = self.peer, self._scope, self._root
        _remaining(deadline)
        _pid_live(peer.pidfd, peer.pid)
        status = _bounded(root / "status", 32 * 1024)
        _require(
            _boot() == scope.boot
            and _domain(root) == self._domain == _domain(Path("/proc/self"))
            and _status(status, b"Uid") == (scope.uid,) * 4
            and _status(status, b"Gid") == (scope.gid,) * 4
            and _status(status, b"PPid") == (peer.parent_pid,)
            and _groups_cleared(status)
            and os.getsid(peer.pid) == os.getpgid(peer.pid) == peer.pid
            and _stamp((root / "exe").stat()) == _stamp(self._python.stat())
            and _file_stamp(self._script.lstat()) == self._script_stamp
            and _bounded(
                root / "cmdline", len(self._argv), "studio-operator-exercise-unverified"
            )
            == self._argv
            and _null_streams(root.joinpath(f"fd/{fd}").stat() for fd in (0, 1, 2)),
            "studio-operator-exercise-unverified",
        )
        _pid_live(peer.pidfd, peer.pid)
        _remaining(deadline)


class _Wire:
    def __init__(self, sock, *, peer_pid, uid, gid):
        self.sock = sock
        self._cred = _CRED.pack(peer_pid, uid, gid)
        self._check()
        self.sock.setblocking(False)

    def _check(self):
        _require(
            self.sock.family == socket.AF_UNIX
            and self.sock.type == socket.SOCK_SEQPACKET
            and self.sock.getsockname() == self.sock.getpeername() == ""
            and not os.get_inheritable(self.sock.fileno())
        )

    def _receive(self, *, into=None):
        with ExitStack() as unexpected:
            # Even an invalid packet can install descriptors. Register them
            # before re-enabling SIGINT or checking any packet fields.
            files = unexpected if into is None else into
            with _defer_sigint():
                try:
                    raw, controls, flags, _ = self.sock.recvmsg(
                        _MAX_FRAME,
                        socket.CMSG_SPACE(_CRED.size)
                        + socket.CMSG_SPACE(_FD_PAIR.size),
                        socket.MSG_CMSG_CLOEXEC,
                    )
                except BlockingIOError:
                    return None
                rights, credentials, valid = [], [], True
                for level, kind, value in controls:
                    if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                        size = len(value) // _FD.size * _FD.size
                        valid &= size == len(value)
                        for (fd,) in _FD.iter_unpack(value[:size]):
                            if into is None:
                                files.callback(os.close, fd)
                                rights.append(fd)
                            else:
                                # Python's socket constructor leaves an
                                # invalid input FD open on failure.
                                try:
                                    endpoint = socket.socket(fileno=fd)
                                except OSError:
                                    files.callback(os.close, fd)
                                    valid = False
                                else:
                                    files.callback(endpoint.close)
                                    rights.append(endpoint)
                    elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                        credentials.append(value)
                    else:
                        valid = False
                _require(valid and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
                if not (raw or controls):
                    return b""
                _require(
                    bool(raw)
                    and credentials == [self._cred]
                    and raw.startswith(_MAGIC)
                    and len(rights) == (0 if into is None else 2)
                )
                self._check()
                return raw if into is None else (raw, tuple(rights))

    def receive(self, pidfd, deadline, current, *, into=None):
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        poll = select.poll()
        poll.register(self.sock, select.POLLIN)
        poll.register(pidfd, select.POLLIN)
        while True:
            _remaining(deadline)
            packet = self._receive(into=into)
            if packet is not None:
                current(deadline)
                return packet
            events = poll.poll(ceil(_remaining(deadline) * 1000))
            _remaining(deadline)
            _require(
                events
                and all(
                    fd == self.sock.fileno()
                    and not mask & (select.POLLERR | select.POLLNVAL)
                    for fd, mask in events
                ),
                "studio-operator-peer-not-live",
            )

    def quiet(self):
        _require(self._receive() is None)

    def send(self, body, *, descriptors=()):
        self._check()
        # Linux autobinds an unnamed sender if its own SO_PASSCRED is on.
        # Credential reception is enabled only while this end is reading.
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
        _require(0 < len(body) <= _MAX_FRAME)
        # Preserve actual sender credentials even if the peer is between
        # sending a reply and enabling credential reception for its next read.
        credentials = _CRED.pack(os.getpid(), os.getuid(), os.getgid())
        controls = [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials)]
        if descriptors:
            _require(len(descriptors) == 2 and descriptors[0] != descriptors[1])
            controls.append(
                (socket.SOL_SOCKET, socket.SCM_RIGHTS, _FD_PAIR.pack(*descriptors))
            )
        _require(self.sock.sendmsg([body], controls) == len(body))


def _credentials(sock):
    return _CRED.unpack(
        sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size)
    )


def _supervisor():
    _require(
        current_thread() is main_thread()
        and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0,
        "studio-operator-supervisor-unverified",
    )


def _frame(operation, binding, payload=b""):
    return _MAGIC + operation + binding + payload


def _review_binding(binding, origin, proposal):
    return sha256(_DOMAIN + b"crop\0" + binding + origin + proposal).digest()


class OperatorCase:
    """One root-side socket loan and exact TTY handler, without process waits."""

    def __init__(self, scope, *, deadline):
        with _private_errors():
            _supervisor()
            _deadline(deadline)
            _require(type(scope) is CaseScope and _boot() == scope.boot)
            self._scope, self._deadline = scope, deadline
            self._pid = os.getpid()
            self._domain = _domain(Path("/proc/self"))
            _require(
                self._domain == _domain(Path("/proc/1")),
                "studio-operator-domain-unverified",
            )
            self._loaned = self._spent = False
            self._host, self._loan = socket.socketpair(
                socket.AF_UNIX, socket.SOCK_SEQPACKET
            )
            try:
                self._host.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            except BaseException:
                self._host.close()
                self._loan.close()
                raise

    def _owned(self):
        _supervisor()
        _require(self._pid == os.getpid())

    @contextmanager
    def loan(self):
        """Loan only the exercise endpoint; close this copy after dispatch."""
        self._owned()
        _require(not (self._loaned or self._spent))
        self._loaned = True
        try:
            _remaining(self._deadline)
            yield self._loan.fileno()
        finally:
            self._loan.close()

    def serve(
        self,
        peer,
        terminal,
        *,
        manager_url=None,
        primary_plan=None,
        repeat_plan=None,
        workflow_plan=None,
        action_ready=None,
        repeat_handoff=None,
        earlier_handoff=None,
    ):
        """Serve only the root terminal's ``invitation`` and ``crop`` methods.

        The caller supplies the independently pinned exact exercise, retains
        its pidfd and process custody, and keeps the separate TTY in scope.
        ``manager_url`` may be a separately known fragment-free origin.
        Otherwise it is taken only from the authenticated, reviewed exercise,
        which has already checked its exact installed owner and listeners.
        A True return means the operator exchange retired. For a paired plan
        the root runner can service its independent scheduled action after
        issuing that preparation acknowledgement; the actor is then free to
        measure its placement and request the already scheduled loan.
        Supply the review's full case deadline; its TTY approval is additionally
        capped at sixty seconds. The grounded window owner rechecks its own
        bindings after this channel retires.
        """
        self._owned()
        _require(self._loaned and self._loan.fileno() == -1 and not self._spent)
        self._spent = True
        with self._host, _private_errors():
            scope, deadline = self._scope, self._deadline
            _require(type(peer) is ExercisePeer)
            workflow = _WORKFLOWS.get(scope.slot)
            if workflow_plan is not None:
                _require(primary_plan is None and repeat_plan is None)
                plan = workflow_plan
            else:
                plan = primary_plan if scope.slot == "primary-pair" else repeat_plan
            _require(
                (primary_plan is None or scope.slot == "primary-pair")
                and (repeat_plan is None or scope.slot == "repeat-workflow")
                and (plan is None if workflow is None else type(plan) in workflow)
            )
            _require(
                action_ready is None
                or (workflow is not None and callable(action_ready))
            )
            _require(
                repeat_handoff is None
                or (
                    workflow is not None
                    and type(repeat_handoff) is tuple
                    and len(repeat_handoff) == 2
                    and all(map(callable, repeat_handoff))
                    and (
                        scope.browser == "brave"
                        or type(plan) in (ManagerPrimaryPlanV3, *_ARCHIVE_PLANS)
                    )
                )
            )
            if manager_url is not None:
                _manager(manager_url)
            exercise = _Exercise(scope, peer, self._domain, deadline)
            wire = _Wire(self._host, peer_pid=peer.pid, uid=scope.uid, gid=scope.gid)

            def current(until):
                self._owned()
                exercise.current(until)

            def receive(until=deadline):
                return wire.receive(peer.pidfd, until, current)

            binding = scope._binding()
            _require(receive() == _frame(_READY, binding))
            wire.quiet()
            binding += secrets.token_bytes(32)
            wire.send(_frame(_HELLO, binding))
            _require(receive() == _frame(_BOUND, binding))
            if plan is not None:
                opcode = (
                    _PLAN_V3
                    if type(plan) is ManagerPrimaryPlanV3
                    else _PLAN_V2
                    if type(plan) is ManagerPrimaryPlanV2
                    else _PLAN
                )
                wire.send(_frame(opcode, binding, plan._pack()))
                if earlier_handoff is not None:
                    _require(
                        type(plan) is ManagerPrimaryPlanV3 and callable(earlier_handoff)
                    )
                    prefix = _frame(_EARLIER_REQUEST, binding)
                    packet = receive()
                    _require(packet.startswith(prefix))
                    earlier_ws = RepeatWorkspace.unpack(packet[len(prefix) :])
                    wire.quiet()
                    with earlier_handoff(earlier_ws) as descriptors:
                        current(deadline)
                        wire.send(
                            _frame(_EARLIER_LOAN, binding, earlier_ws.pack()),
                            descriptors=descriptors,
                        )
                    # Wait for the caller-supplied earlier_handoff callback's
                    # serve step to complete before primary begins blank prep.
                self._prepare(
                    wire,
                    receive,
                    current,
                    terminal,
                    binding,
                    b"",
                    0,
                    "blank",
                    plan,
                )
            workspace = None
            if repeat_handoff is not None:
                remember, loan = repeat_handoff
                prefix = _frame(_WORKSPACE, binding)
                packet = receive()
                _require(packet.startswith(prefix))
                workspace = RepeatWorkspace.unpack(packet[len(prefix) :])
                remember(workspace)
                wire.quiet()
                wire.send(_frame(_WORKSPACE_BOUND, binding, workspace.pack()))
            prefix = _frame(_INVITE, binding)
            packet = receive()
            _require(packet.startswith(prefix))
            invitation = Invitation(packet[len(prefix) :].decode("ascii"))
            _require(manager_url is None or invitation.manager_url == manager_url)
            origin = sha256(invitation.manager_url.encode("ascii")).digest()
            del packet
            wire.quiet()
            display_deadline = min(deadline, monotonic() + _INVITATION_SECONDS)
            current(display_deadline)
            _require(
                terminal.invitation(
                    scope.browser,
                    scope.owner_role,
                    invitation.link,
                    deadline=display_deadline,
                )
                is None,
                "studio-operator-invitation-display-unverified",
            )
            del invitation
            current(display_deadline)
            wire.quiet()
            wire.send(_frame(_SHOWN, binding, origin))

            if plan is not None:
                for index, step in enumerate(plan._STEPS, 1):
                    if step in plan._CROPS:
                        if not self._pair_crop(
                            wire,
                            receive,
                            current,
                            terminal,
                            binding,
                            origin,
                            index,
                            plan._CROPS[step],
                        ):
                            return False
                    else:
                        self._prepare(
                            wire,
                            receive,
                            current,
                            terminal,
                            binding,
                            origin,
                            index,
                            step,
                            plan,
                        )
                        if action_ready is not None and step in plan._ACTIONS:
                            action_ready(step)
                end = _frame(_LAST, binding, origin)
                _require(receive() == end)
                if workspace is None:
                    _require(receive() == b"")
                    wire.send(_frame(_RETIRED, binding, origin))
                else:
                    wire.quiet()
                    wire.send(_frame(_RETIRED, binding, origin))
                    key = origin + workspace.pack()
                    _require(receive() == _frame(_REPEAT_REQUEST, binding, key))
                    _require(receive() == b"")
                    with loan(workspace) as descriptors:
                        current(deadline)
                        wire.send(
                            _frame(_REPEAT_LOAN, binding, key), descriptors=descriptors
                        )
                return True

            prefix = _frame(_CROP, binding, origin)
            wire.send(prefix)
            packet = receive()
            _require(
                packet.startswith(prefix) and len(packet) == len(prefix) + _GEO.size
            )
            proposal = packet[len(prefix) :]
            review = CropReview._unpack(proposal)
            review_deadline = min(deadline, monotonic() + _REVIEW_SECONDS)
            wire.quiet()
            current(review_deadline)
            try:
                answer = terminal.crop(
                    scope.browser,
                    scope.slot,
                    review.stage,
                    review.rects,
                    deadline=review_deadline,
                )
            except Exception:
                raise OperatorRefused("studio-operator-crop-unverified") from None
            current(review_deadline)
            _require(type(answer) is bool, "studio-operator-crop-unverified")
            # A negative answer closes the channel without approval.
            wire.quiet()
            if not answer:
                return False
            reviewed = _review_binding(binding, origin, proposal)
            wire.send(_frame(_APPROVED, reviewed))
            _require(receive(review_deadline) == _frame(_LAST, reviewed))
            # Receive exact protocol EOF before freeing the exercise to
            # capture. Its process exit is still owned by the outer worker.
            _require(receive(review_deadline) == b"")
            wire.send(_frame(_RETIRED, reviewed))
            return True

    def _prepare(
        self, wire, receive, current, terminal, binding, origin, index, step, plan
    ):
        key = origin + bytes([index])
        _require(receive() == _frame(_PREPARE, binding, key))
        wire.quiet()
        until = min(
            self._deadline, monotonic() + (20 if step == "close-browser" else 60)
        )
        point = plan.point(step) if step in plan._ACTIONS else None
        _require(
            terminal.prepare(self._scope.browser, step, point, deadline=until) is True,
            "studio-operator-preparation-unverified",
        )
        current(until)
        wire.quiet()
        wire.send(_frame(_PREPARED, binding, key))

    def _pair_crop(
        self, wire, receive, current, terminal, binding, origin, index, slot
    ):
        key = origin + bytes([index])
        prefix = _frame(_CROP, binding, key)
        packet = receive()
        _require(packet.startswith(prefix) and len(packet) == len(prefix) + _GEO.size)
        proposal = packet[len(prefix) :]
        review = CropReview._unpack(proposal)
        wire.quiet()
        deadline = min(self._deadline, monotonic() + _REVIEW_SECONDS)
        answer = terminal.crop(
            self._scope.browser,
            slot,
            review.stage,
            review.rects,
            deadline=deadline,
        )
        current(deadline)
        _require(type(answer) is bool)
        if answer:
            wire.quiet()
            wire.send(_frame(_APPROVED, _review_binding(binding, key, proposal)))
        return answer

    def close(self):
        self._owned()
        self._spent = True
        self._loan.close()
        self._host.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class ExerciseOperator:
    """Exercise-only endpoint; holds no TTY and passes no fds to its children."""

    def __init__(self, fd, scope, *, deadline):
        _require(type(fd) is int and fd >= 3)
        with ExitStack() as files:
            with _defer_sigint():
                try:
                    sock = socket.socket(fileno=fd)
                except BaseException:
                    os.close(fd)
                    raise
                files.callback(sock.close)
            self._bind(sock, scope, deadline=deadline)
            try:
                self._handshake(scope, deadline)
            except BaseException:
                self.close()
                raise
            files.pop_all()  # The constructed operator owns the socket.

    @classmethod
    def borrow(cls, sock, scope, *, deadline, into):
        """Use a socket already held by the adopter."""
        _require(type(into) is ExitStack)
        channel = cls.__new__(cls)
        channel._bind(sock, scope, deadline=deadline)
        into.callback(channel.close)
        channel._handshake(scope, deadline)
        return channel

    def _bind(self, sock, scope, *, deadline):
        with _private_errors():
            _require(type(sock) is socket.socket and sock.fileno() >= 3)
            sock.set_inheritable(False)
            self._pidfd = None
            _deadline(deadline)
            _require(type(scope) is CaseScope and current_thread() is main_thread())
            pid = os.getpid()
            _require(
                os.getuid() == os.geteuid() == scope.uid
                and os.getgid() == os.getegid() == scope.gid
                and not os.getgroups()
                and os.getsid(0) == os.getpgrp() == pid
                and _null_streams(os.fstat(stream) for stream in (0, 1, 2)),
                "studio-operator-exercise-unverified",
            )
            self._pid, self._scope, self._deadline = pid, scope, deadline
            self._domain = _domain(Path("/proc/self"))
            self._parent = os.getppid()
            supervisor, uid, gid = _credentials(sock)
            _require(supervisor > 1 and supervisor != pid and uid == gid == 0)
            self._supervisor, self._origin = supervisor, None
            self._wire = _Wire(sock, peer_pid=supervisor, uid=0, gid=0)

    def _handshake(self, scope, deadline):
        with _private_errors():
            with _defer_sigint():
                (self._pidfd,) = _FD.unpack(
                    self._wire.sock.getsockopt(
                        socket.SOL_SOCKET, _SO_PEERPIDFD, _FD.size
                    )
                )
                _require(not os.get_inheritable(self._pidfd))
            binding = scope._binding()
            self._current(deadline)
            self._wire.send(_frame(_READY, binding))
            hello = self._receive(deadline)
            prefix = _frame(_HELLO, binding)
            _require(hello.startswith(prefix) and len(hello) == len(prefix) + 32)
            self._binding = hello[len(_MAGIC) + 1 :]
            self._wire.send(_frame(_BOUND, self._binding))
            self._plan = None
            self._index = 0
            self._repeat_workspace = None
            self._primary_retired = False
            self._repeat_spent = False
            workflow = _WORKFLOWS.get(scope.slot)
            if workflow is not None:
                packet = self._receive(deadline)
                v3_prefix = _frame(_PLAN_V3, self._binding)
                if packet.startswith(v3_prefix):
                    _require(ManagerPrimaryPlanV3 in workflow)
                    self._plan = ManagerPrimaryPlanV3._unpack(packet[len(v3_prefix) :])
                    return
                revised = _frame(_PLAN_V2, self._binding)
                if packet.startswith(revised):
                    _require(ManagerPrimaryPlanV2 in workflow)
                    self._plan = ManagerPrimaryPlanV2._unpack(packet[len(revised) :])
                    return
                prefix = _frame(_PLAN, self._binding)
                _require(packet.startswith(prefix))
                payload = packet[len(prefix) :]
                matches = tuple(
                    plan
                    for plan in workflow
                    if plan not in (ManagerPrimaryPlanV2, ManagerPrimaryPlanV3)
                    and len(payload) == plan._WIRE.size
                )
                _require(len(matches) == 1)
                self._plan = matches[0]._unpack(payload)

    def _owned(self):
        _require(self._pid == os.getpid() and current_thread() is main_thread())

    def _current(self, deadline):
        self._owned()
        _remaining(deadline)
        _require(
            self._pidfd is not None
            and _boot() == self._scope.boot
            and _domain(Path("/proc/self")) == self._domain
            and os.getppid() == self._parent,
            "studio-operator-domain-unverified",
        )
        _pid_live(self._pidfd, self._supervisor)

    def _receive(self, deadline):
        return self._wire.receive(self._pidfd, deadline, self._current)

    @property
    def primary_plan(self):
        self._current(self._deadline)
        _require(type(self._plan) in _PRIMARY_PLANS)
        return self._plan

    @property
    def repeat_plan(self):
        self._current(self._deadline)
        _require(type(self._plan) is RepeatPlan)
        return self._plan

    def crop_role(self, step):
        return self._plan._CROPS.get(step) if self._plan is not None else None

    def _pair_step(self, step, deadline):
        self._current(deadline)
        _require(
            self._plan is not None
            and deadline <= self._deadline
            and ("blank", *self._plan._STEPS)[self._index : self._index + 1] == (step,)
            and (self._origin is None) == (step == "blank")
        )
        return (self._origin or b"") + bytes([self._index])

    def prepare(self, step, *, deadline):
        """Wait for one exact manual preparation, without sending graphical input."""
        self._owned()
        try:
            with _private_errors():
                key = self._pair_step(step, deadline)
                _require(step not in self._plan._CROPS)
                self._wire.send(_frame(_PREPARE, self._binding, key))
                _require(
                    self._receive(deadline) == _frame(_PREPARED, self._binding, key)
                )
                self._index += 1
        except BaseException:
            self.close()
            raise

    def invitation(self, invitation, *, deadline=None):
        """Display exactly one consumed, separately verified foreground link."""
        self._owned()
        try:
            with _private_errors():
                _require(self._origin is None and type(invitation) is Invitation)
                _require(self._plan is None or self._index == 1)
                deadline = self._deadline if deadline is None else deadline
                _require(monotonic() < deadline <= self._deadline)
                origin = sha256(invitation.manager_url.encode("ascii")).digest()
                self._current(deadline)
                self._wire.send(
                    _frame(_INVITE, self._binding, invitation.link.encode("ascii"))
                )
                _require(
                    self._receive(deadline) == _frame(_SHOWN, self._binding, origin)
                )
                self._origin = origin
        except BaseException:
            self.close()
            raise

    @property
    def workflow_plan(self):
        self._current(self._deadline)
        _require(self._plan is not None)
        return self._plan

    def take_earlier_sockets(self, workspace, *, deadline, into):
        """Request the pre-primary retired earlier-owner pair for ManagerPrimaryPlanV3."""
        self._owned()
        _require(type(into) is ExitStack)
        try:
            with _private_errors():
                _require(
                    type(self._plan) is ManagerPrimaryPlanV3
                    and self._origin is None
                    and self._index == 0
                    and type(workspace) is RepeatWorkspace
                    and monotonic() < deadline <= self._deadline
                )
                self._current(deadline)
                key = workspace.pack()
                self._wire.send(_frame(_EARLIER_REQUEST, self._binding, key))
                packet = self._wire.receive(
                    self._pidfd, deadline, self._current, into=into
                )
                _require(type(packet) is tuple)
                payload, endpoints = packet
                _require(payload == _frame(_EARLIER_LOAN, self._binding, key))
                return endpoints
        except BaseException:
            self.close()
            raise

    def bind_repeat_workspace(self, workspace, *, deadline):
        """Pin this Brave primary's registered target before its invitation."""
        _require(self._scope.browser == "brave" and type(self._plan) in _PRIMARY_PLANS)
        return self.bind_followup_workspace(workspace, deadline=deadline)

    def bind_followup_workspace(self, workspace, *, deadline):
        """Pin this workflow's registered target before its invitation for chained follow-up."""
        self._owned()
        try:
            with _private_errors():
                _require(
                    self._plan is not None
                    and self._origin is None
                    and self._index == 1
                    and self._repeat_workspace is None
                    and type(workspace) is RepeatWorkspace
                    and monotonic() < deadline <= self._deadline
                )
                self._current(deadline)
                key = workspace.pack()
                self._wire.send(_frame(_WORKSPACE, self._binding, key))
                _require(
                    self._receive(deadline)
                    == _frame(_WORKSPACE_BOUND, self._binding, key)
                )
                self._repeat_workspace = workspace
        except BaseException:
            self.close()
            raise

    def crop(self, review, *, manager_url, deadline, step=None):
        """Approve the exact current Original review once, or raise."""
        self._owned()
        needs_close = True
        try:
            with _private_errors():
                manager_url = _manager(manager_url)
                _require(
                    type(deadline) in (int, float)
                    and monotonic() < deadline <= self._deadline
                    and type(review) is CropReview
                    and self._origin == sha256(manager_url.encode("ascii")).digest(),
                    "studio-operator-crop-unverified",
                )
                proposal = review._pack()
                if self._plan is not None:
                    key = self._pair_step(step, deadline)
                    _require(step in self._plan._CROPS)
                    self._wire.send(_frame(_CROP, self._binding, key) + proposal)
                    _require(
                        self._receive(deadline)
                        == _frame(
                            _APPROVED, _review_binding(self._binding, key, proposal)
                        ),
                        "studio-operator-crop-unverified",
                    )
                    self._index += 1
                    needs_close = False
                    return
                _require(step is None)
                prefix = _frame(_CROP, self._binding, self._origin)
                _require(self._receive(deadline) == prefix)
                self._current(deadline)
                self._wire.send(prefix + proposal)
                reviewed = _review_binding(self._binding, self._origin, proposal)
                _require(
                    self._receive(deadline) == _frame(_APPROVED, reviewed),
                    "studio-operator-crop-unverified",
                )
                self._wire.quiet()
                self._current(deadline)
                self._wire.send(_frame(_LAST, reviewed))
                self._wire.sock.shutdown(socket.SHUT_WR)
                _require(
                    self._receive(deadline) == _frame(_RETIRED, reviewed),
                    "studio-operator-crop-unverified",
                )
                _require(self._receive(deadline) == b"")
        finally:
            if needs_close:
                self.close()

    def finish_primary(self, *, deadline):
        self._finish(_PRIMARY_PLANS, deadline)

    def finish_repeat(self, *, deadline):
        self._finish((RepeatPlan,), deadline)

    def finish_workflow(self, *, deadline):
        self._finish((*_PRIMARY_PLANS, RepeatPlan, *_ARCHIVE_PLANS), deadline)

    def _finish(self, workflow, deadline):
        """Retire the one-use channel; browser and owner reap are separate."""
        self._owned()
        deferred = False
        try:
            with _private_errors():
                self._current(deadline)
                _require(
                    type(self._plan) in workflow
                    and self._origin is not None
                    and deadline <= self._deadline
                    and self._index == len(self._plan._STEPS) + 1
                )
                self._wire.send(_frame(_LAST, self._binding, self._origin))
                if self._repeat_workspace is None:
                    self._wire.sock.shutdown(socket.SHUT_WR)
                _require(
                    self._receive(deadline)
                    == _frame(_RETIRED, self._binding, self._origin)
                )
                if self._repeat_workspace is None:
                    _require(self._receive(deadline) == b"")
                else:
                    self._primary_retired = deferred = True
        finally:
            if not deferred:
                self.close()

    def take_repeat_sockets(self, workspace, *, deadline, into):
        """Receive one repeat pair into the active caller's cleanup stack."""
        self._owned()
        _require(type(into) is ExitStack)
        try:
            with _private_errors():
                _require(
                    self._primary_retired
                    and not self._repeat_spent
                    and type(workspace) is RepeatWorkspace
                    and workspace == self._repeat_workspace
                    and monotonic() < deadline <= self._deadline
                )
                self._repeat_spent = True
                self._current(deadline)
                key = self._origin + workspace.pack()
                self._wire.send(_frame(_REPEAT_REQUEST, self._binding, key))
                self._wire.sock.shutdown(socket.SHUT_WR)
                packet = self._wire.receive(
                    self._pidfd, deadline, self._current, into=into
                )
                _require(type(packet) is tuple)
                payload, endpoints = packet
                _require(payload == _frame(_REPEAT_LOAN, self._binding, key))
                _require(self._receive(deadline) == b"")
                return endpoints
        finally:
            self.close()

    def close(self):
        self._owned()
        with _defer_sigint():
            try:
                if self._pidfd is not None:
                    pidfd, self._pidfd = self._pidfd, None
                    os.close(pidfd)
            finally:
                if self._wire is not None:
                    self._wire.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
