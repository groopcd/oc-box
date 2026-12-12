"""Answer one synthetic workspace backup review on its original host PTY."""

import fcntl
import os
from pathlib import Path
import re
import struct
import termios
from time import monotonic

from . import foreground_invitation as tty


_PATH = b"Absolute archive path on this host (Enter to decline): "
_KIND = b"Type FULL or PORTABLE for the new backup: "
_APPROVE = b"APPROVE ARCHIVE HANDOFF"
_INSTRUCTION = (
    b"Approval closes this Studio connection and starts the original "
    b"owner's normal history and shutdown sequence. No writer will "
    b"run unless its native exit, stop and release are verified. "
    b"Studio rechecks the verified result connection before "
    b"committing. A later disconnect does not cancel a committed handoff. "
    b"The archive password stays on this terminal. The final result is "
    b"printed here and can be shown by a verified browser result connection.\r\n"
    b"Type APPROVE ARCHIVE HANDOFF and press Enter: "
)
_START = b"\x1b[?2004h"
_CLEAR = b"\r\x1b[2K"
_COLUMNS = 120


class BackupPromptUnverified(ValueError):
    def __init__(self):
        super().__init__("installed-workspace-backup-prompt-unverified")


def _require(ok):
    if not ok:
        raise BackupPromptUnverified()


def _tty_flags(master, child, deadline):
    stamp = tty._binding(master, child)
    fd = fcntl.ioctl(master, tty._TIOCGPTPEER, os.O_RDONLY | os.O_NOCTTY | os.O_CLOEXEC)
    try:
        flags = termios.tcgetattr(fd)[3]
        cols = (
            termios.tcgetwinsize(fd)[1]
            if hasattr(termios, "tcgetwinsize")
            else struct.unpack("HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8))[
                1
            ]
        )
        _require(
            tty._identity(fd) == stamp
            and cols == _COLUMNS
            and tty._binding(master, child) == stamp
            and monotonic() < deadline
        )
    finally:
        os.close(fd)
    return stamp, flags


def _private_terminal(master, child, deadline):
    stamp, flags = _tty_flags(master, child, deadline)
    _require(
        not flags
        & (
            termios.ECHO
            | termios.ECHONL
            | termios.ICANON
            | termios.ISIG
            | termios.IEXTEN
        )
    )
    return stamp


def _path(value):
    return (
        isinstance(value, Path)
        and value.is_absolute()
        and re.fullmatch(r"/[A-Za-z0-9_./-]{1,1000}", str(value))
        and ".." not in value.parts
    )


def _phrase(value):
    return type(value) is bytearray and re.fullmatch(rb"[a-f0-9]{32}", value)


def _claim(master, child, workspace, project, root, deadline):
    scope = tty._review_scope(master, child, workspace, project, root, deadline)
    _require(not getattr(child, "_studio_archive_review_spent", False))
    child._studio_archive_review_spent = True
    return scope, tty._binding(master, child)


def _masked(prompt, count):
    position = len(prompt) + count
    return (
        _CLEAR
        + prompt
        + b"*" * count
        + f" [{count} chars, masked]\r\x1b[{position}C".encode("ascii")
    )


def _masked_input(master, child, slave, prompt, passphrase, deadline):
    ready = _START + _masked(prompt, 0)

    def initial(body):
        _require(passphrase not in body)
        return tty._unique_prompt(body, _START, ready)

    tty._read(master, child, deadline=deadline, match=initial)
    _require(_private_terminal(master, child, deadline) == slave)
    # Stage the value while echo is off, then prove that the only repaint is
    # the exact masked field. Submit Enter separately; surplus text refuses.
    _require(os.write(master, passphrase) == len(passphrase))
    masked = _masked(prompt, len(passphrase))

    def canonical_repaint(body):
        _require(masked.startswith(body))
        return True if body == masked else None

    tty._read(master, child, deadline=deadline, match=canonical_repaint)
    _require(_private_terminal(master, child, deadline) == slave)
    _require(os.write(master, b"\n") == 1)


def review_portable_backup(
    master, child, *, workspace, project, root, output, passphrase, deadline
):
    """Use only exact review and masked editor frames, never record a transcript."""
    try:
        _require(_path(output) and output.suffix == ".ocbox" and _phrase(passphrase))
        scope, slave = _claim(master, child, workspace, project, root, deadline)
        review = (
            b"Workspace: "
            + scope
            + f"Archive: {str(output)!a}\r\nBackup kind: portable\r\n".encode("ascii")
            + _INSTRUCTION
        )
        tty._review_sequence(
            master,
            child,
            (
                (_PATH, _PATH, os.fsencode(output) + b"\n"),
                (_KIND, _KIND, b"PORTABLE\n"),
                (b"Workspace: ", review, _APPROVE + b"\n"),
            ),
            deadline,
        )
        _masked_input(
            master,
            child,
            slave,
            b"New backup passphrase (8+ characters): ",
            passphrase,
            deadline,
        )
        _masked_input(
            master, child, slave, b"Confirm backup passphrase: ", passphrase, deadline
        )
    except Exception:
        raise BackupPromptUnverified() from None
