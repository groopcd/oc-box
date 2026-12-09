"""Guest-supervisor-only display of a one-use link and exact crop review."""

from contextlib import contextmanager
import base64
import fcntl
import os
import re
import secrets
import select
import stat
import termios
from threading import current_thread, main_thread
from time import monotonic

from .operator_coordination import (
    PRIMARY_CHAT_DRAFT,
    PRIMARY_ORIGINAL_DRAFT,
    REPEAT_CHAT_DRAFT,
    REPEAT_ORIGINAL_DRAFT,
    _BACKUP_ACTIONS,
    _EARLIER_ACTIONS,
    _MANAGER_ACTIONS,
    _MANAGER_OPTIONAL,
    _PRIMARY_ACTIONS,
    _PRIMARY_DRAFT_ACTIONS,
    _REPEAT_ACTIONS,
    _RESTORE_ACTIONS,
    _SESSION_BACKUP_ACTIONS,
    _TERMINAL_ACTIONS,
)


_CATEGORY = "studio-operator-terminal-unverified"
_LINK = re.compile(
    r"http://manager\.[a-f0-9]{32}\.localhost:([1-9][0-9]{0,4})/studio"
    r"#([A-Za-z0-9_-]{43})"
)
_PRIMARY_INSTRUCTIONS = {
    "blank": "In the newly launched stock browser, make its single existing tab show about:blank.",
    "show-panels": "Position the pointer on Show approved panels.",
    "status-refresh": "In Status, click Refresh status to load the live workspace snapshot.",
    "settings-save": "Open Settings, change Native image preview to Turn on, and click Request host review.",
    "primary-chat-draft": f"Type only this unsent Chat draft: {PRIMARY_CHAT_DRAFT}",
    "primary-open-draft": "Position the pointer on Original OpenCode.",
    "primary-original-draft": f"Type only this unsent Original draft: {PRIMARY_ORIGINAL_DRAFT}",
    "primary-chat-draft-check": "Position the pointer on Chat.",
    "primary-chat-preserved": "Leave the previously entered Chat draft visible without editing it.",
    "primary-original-draft-check": "Position the pointer on Original OpenCode.",
    "primary-original-preserved": "Leave the previously entered Original draft visible without editing it.",
    "primary-chat-for-send": "Position the pointer on Chat.",
    "chat-send": "Type the reviewed primary fixture line into Chat. Position the pointer on Send.",
    "chat-refresh-primary": "Position the pointer on Refresh transcript.",
    "chat-visible-primary": "Leave the primary fixture turn visible in Chat.",
    "open-original": "Position the pointer on Original OpenCode.",
    "original-visible-primary": "Leave the primary fixture turn and its Copy response control visible in Original OpenCode.",
    "original-send": "Type the reviewed second fixture line into Original OpenCode. Position the pointer on its Send.",
    "check-original-turn": "Position the pointer on Check turn in the first-party controls above Original OpenCode.",
    "original-visible-original": "Leave the second fixture turn and its Copy response control visible in Original OpenCode.",
    "return-chat": "Position the pointer on Chat.",
    "chat-refresh-original": "Position the pointer on Refresh transcript.",
    "chat-visible-original": "Leave the second fixture turn visible in Chat.",
    "manager-show-original": "Position the pointer on Original OpenCode in the same tab.",
    "open-sessions": "Position the pointer on the approved Sessions panel control.",
    "sessions-refresh": "Position the pointer on Refresh sessions.",
    "sessions-favorite": "Position the pointer on Favorite for the original synthetic Chat root.",
    "sessions-filter-archived": "In Sessions, select the Archived filter option.",
    "sessions-filter-current": "In Sessions, select the Current (unarchived) filter option.",
    "sessions-filter-all": "In Sessions, restore the All filter option.",
    "sessions-favorites-only-on": "In Sessions, check Favorites only on this page.",
    "sessions-favorites-only-off": "In Sessions, uncheck Favorites only on this page.",
    "sessions-favorites-recheck": "In Sessions, click Refresh sessions to confirm in-document favorite persistence.",
    "sessions-favorites-clear": "In Sessions, click Clear document favorites.",
    "sessions-archive-toggle": "In Sessions, click Unarchive on the synthetic archived root.",
    "sessions-archive-refresh": "In Sessions, click Refresh sessions to confirm the unarchived catalog state.",
    "sessions-unarchive-toggle": "In Sessions, click Archive on that same root to restore it.",
    "sessions-unarchive-refresh": "In Sessions, click Refresh sessions to confirm the restored archived catalog state.",
    "sessions-inspect-tree": "Position the pointer on Inspect tree for the approved archived fixture.",
    "open-logs": "Position the pointer on the approved Logs panel control.",
    "logs-follow": "In Logs, click Follow logs to start live tailing.",
    "logs-pause": "In Logs, click Pause follow to stop live tailing.",
    "open-storage": "Position the pointer on the approved Storage panel control.",
    "storage-refresh": "Position the pointer on Refresh storage. Leave Measure usage untouched.",
    "storage-measure": "Position the pointer on Measure usage after the inventory read.",
    "open-terminals": "Position the pointer on the approved Terminals panel control.",
    "terminal-attach": "Position the pointer on Request terminal attachment.",
    "terminal-dock-size-controls": "Position the pointer on the dock exact-size disclosure summary.",
    "terminal-dock-resize": "Position the pointer on Resize local client.",
    "terminal-dock-drag": "Drag the docked terminal resize grip to the next size step.",
    "terminal-popout": "Position the pointer on Open in new window.",
    "terminal-redock": "Position the pointer on Return to dock and close window in the popup.",
    "terminal-input-and-ctrl-bracket": "Focus the docked terminal input surface, type a harmless shell echo, and press Ctrl-] to verify local detach refusal.",
    "terminal-passive-popout": "Click Open in new window to reopen the terminal popup for browser-close verification.",
    "terminal-passive-close": "Close the reopened terminal popup using the browser window close control.",
    "terminal-blocked-popup": "Click Open in new window on the CSP-sandboxed blocked-popup document and keep the dock usable.",
    "open-backups": "Position the pointer on the approved Backup/Restore panel control.",
    "workspace-backup": "Position the pointer on Request: Back up workspace.",
    "workspace-restore": "Position the pointer on Request: Restore workspace.",
    "session-backup-select": "Position the pointer on Select for backup for the seeded tree.",
    "session-backup-request": "Position the pointer on Request: Back up sessions.",
    "close-browser": "Close the exact fixture window from the stock browser UI.",
    "repeat-chat-draft": f"Type only this unsent Chat draft: {REPEAT_CHAT_DRAFT}",
    "repeat-open-draft": "Position the pointer on Original OpenCode.",
    "repeat-original-draft": f"Type only this unsent Original draft: {REPEAT_ORIGINAL_DRAFT}",
    "repeat-chat-draft-check": "Position the pointer on Chat.",
    "repeat-chat-preserved": "Leave the previously entered Chat draft visible without editing it.",
    "repeat-original-draft-check": "Position the pointer on Original OpenCode.",
    "repeat-original-preserved": "Leave the previously entered Original draft visible without editing it.",
    "repeat-chat-for-send": "Position the pointer on Chat.",
    "repeat-send": "Replace the Chat draft with the reviewed repeat fixture line. Position the pointer on Send.",
    "repeat-refresh": "Position the pointer on Refresh transcript.",
    "repeat-chat-visible": "Leave the repeat turn visible in Chat.",
    "repeat-open-result": "Position the pointer on Original OpenCode.",
    "repeat-original-visible": "Leave the repeat turn and its Copy response control visible in Original OpenCode.",
    "repeat-return-chat": "Position the pointer on Chat.",
}


class OperatorTerminalRefused(ValueError):
    def __init__(self):
        super().__init__(_CATEGORY)


def _require(ok):
    if not ok:
        raise OperatorTerminalRefused()


def _remaining(deadline):
    _require(type(deadline) in (int, float))
    left = deadline - monotonic()
    _require(0 < left <= 600)
    return left


def _crop_review(stage, rects):
    _require(
        type(stage) is tuple
        and len(stage) == 2
        and all(type(value) is int and 1 <= value <= 32767 for value in stage)
        and type(rects) is tuple
        and len(rects) == 3
    )
    for rect in rects:
        _require(
            type(rect) is tuple
            and len(rect) == 4
            and all(type(value) is int for value in rect)
        )
        x, y, width, height = rect
        _require(
            1 <= width <= 512
            and 1 <= height <= 56
            and 0 <= x <= stage[0] - width
            and 0 <= y <= stage[1] - height
        )
    _require(len(set(rects)) == 3)


class _Terminal:
    def __init__(self, fd):
        self._fd = fd
        self._owner = os.getpid(), current_thread()
        self._stamp = self._identity()
        self._invited = set()
        self._reviewed = set()
        self._busy = False

    def _identity(self):
        info = os.fstat(self._fd)
        _require(stat.S_ISCHR(info.st_mode) and os.isatty(self._fd))
        return info.st_dev, info.st_ino, info.st_rdev

    def _check(self):
        _require(
            self._owner == (os.getpid(), current_thread())
            and self._identity() == self._stamp
            and os.tcgetpgrp(self._fd) == os.getpgrp()
            and termios.tcgetattr(self._fd)[3] & termios.ICANON
            and fcntl.fcntl(self._fd, fcntl.F_GETFL) & os.O_NONBLOCK
        )

    @contextmanager
    def _use(self):
        _require(not self._busy)
        self._busy = True
        try:
            self._check()
            yield
            self._check()
        except (OSError, ValueError, termios.error):
            raise OperatorTerminalRefused() from None
        finally:
            self._busy = False

    def _write(self, message, deadline):
        self._check()
        _require(
            select.select([], [self._fd], [], _remaining(deadline))[1] == [self._fd]
        )
        self._check()
        _remaining(deadline)
        _require(os.write(self._fd, message) == len(message))

    def invitation(self, browser, owner_role, link, *, deadline):
        """Display once on the external operator TTY; never launch a browser."""
        _require(
            (
                browser == "brave"
                and owner_role
                in (
                    "earlier",
                    "primary",
                    "repeat",
                    "backup",
                    "restore",
                    "session-backup",
                )
            )
            or (
                browser == "firefox"
                and owner_role
                in ("earlier", "primary", "backup", "restore", "session-backup")
            )
        )
        key = browser, owner_role
        _require(key not in self._invited and type(link) is str)
        self._invited.add(key)
        match = _LINK.fullmatch(link)
        _require(match is not None and int(match[1]) <= 65535)
        token = base64.urlsafe_b64decode(match[2] + "=")
        _require(base64.urlsafe_b64encode(token).decode("ascii")[:-1] == match[2])
        with self._use():
            self._write(
                b"\nOpen this one-use Studio link manually in the existing stock tab.\n"
                + link.encode("ascii")
                + b"\n",
                deadline,
            )

    def crop(self, browser, slot, stage, rects, *, deadline):
        """Review only this slot's three rectangles, two samples, no pixels."""
        _require(
            (
                browser == "brave"
                and slot in ("primary", "primary_original_open_code", "repeat")
            )
            or (
                browser == "firefox"
                and slot in ("primary", "primary_original_open_code")
            )
        )
        owner_role = "repeat" if slot == "repeat" else "primary"
        key = browser, slot
        _require((browser, owner_role) in self._invited and key not in self._reviewed)
        self._reviewed.add(key)
        _crop_review(stage, rects)
        phrase = f"CAPTURE {secrets.token_hex(8)}"
        prompt = [
            f"\nStudio Original OpenCode: exact GNOME stage crops ({stage[0]}x{stage[1]})\n"
        ]
        for label, (x, y, width, height) in zip(
            ("Sent bubble", "Assistant text", "Copy response glyph"), rects, strict=True
        ):
            prompt.append(f"  {label}: x={x}, y={y}, width={width}, height={height}\n")
        prompt.append(
            "These three rectangles only, twice; cursor hidden. Keep Original in place.\n"
            f"Type {phrase} and press Enter to approve: "
        )
        return self._decision("".join(prompt).encode("ascii"), phrase, deadline)

    def prepare(self, browser, step, point, *, deadline):
        """Schedule only the exact primary fixture's fixed manual preparation."""
        _require(
            browser in ("brave", "firefox")
            and step in _PRIMARY_INSTRUCTIONS
            and (point is not None)
            == (
                step in _PRIMARY_ACTIONS
                or step in _PRIMARY_DRAFT_ACTIONS
                or step in _REPEAT_ACTIONS
                or step in _MANAGER_ACTIONS
                or step in _MANAGER_OPTIONAL
                or step in _TERMINAL_ACTIONS
                or step in _EARLIER_ACTIONS
                or step in _BACKUP_ACTIONS
                or step in _RESTORE_ACTIONS
                or step in _SESSION_BACKUP_ACTIONS
            )
        )
        if point is not None:
            _require(
                type(point) is tuple
                and len(point) == 2
                and all(type(part) is int and 0 <= part <= 32767 for part in point)
            )
        phrase = f"READY {secrets.token_hex(8)}"
        geometry = f" Reviewed point: ({point[0]}, {point[1]})." if point else ""
        instruction = _PRIMARY_INSTRUCTIONS[step]
        message = (
            f"\nStudio {browser}: {instruction}{geometry}\n"
            "Do not activate Send or click a scheduled fixture button. "
            "Keep the browser focused; respond on this separate terminal.\n"
            f"Type {phrase} and press Enter when ready: "
        )
        return self._decision(message.encode("ascii"), phrase, deadline)

    def _decision(self, prompt, phrase, deadline):
        with self._use():
            _require(not select.select([self._fd], [], [], 0)[0])
            self._write(prompt, deadline)
            _require(
                select.select([self._fd], [], [], _remaining(deadline))[0] == [self._fd]
            )
            self._check()
            _remaining(deadline)
            answer = os.read(self._fd, 128)
            _require(not select.select([self._fd], [], [], 0)[0])
            if answer == (phrase + "\n").encode("ascii"):
                return True
            _require(answer == b"\n")
            return False


@contextmanager
def open_operator_terminal():
    """Open only the root guest supervisor's genuine foreground controlling TTY."""
    _require(
        current_thread() is main_thread()
        and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
    )
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
        try:
            terminal = _Terminal(fd)
            terminal._check()
            yield terminal
        finally:
            os.close(fd)
    except (OSError, ValueError, termios.error):
        raise OperatorTerminalRefused() from None
