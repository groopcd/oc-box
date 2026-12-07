"""Two exact host reviews for one authenticated portable workspace restore."""

import json
import os
import termios
from time import monotonic, sleep

from . import archive_backup_prompt as backup, foreground_invitation as tty


_DESTINATION = b"Absolute NEW project path on this host (Enter to decline): "
_UNLOCK = b"Enter passphrase: "
_AGE_CLOSED = b"\r\r\n\x1b[F\x1b[K"
_CONFIRM = b"Type RESTORE and press Enter to approve this authenticated archive: "


class RestorePromptUnverified(ValueError):
    def __init__(self):
        super().__init__("installed-workspace-restore-prompt-unverified")


def _require(ok):
    if not ok:
        raise RestorePromptUnverified()


def _unlock(master, child, slave, passphrase, deadline):
    tty._read(
        master,
        child,
        deadline=deadline,
        match=lambda body: tty._unique_prompt(body, _UNLOCK, _UNLOCK),
    )
    # The native age prompt may become readable just before its no-echo mode.
    # There is one bounded observation window, and no input during that race.
    limit = min(deadline, monotonic() + 0.5)
    while True:
        stamp, flags = backup._tty_flags(master, child, limit)
        _require(stamp == slave and flags & termios.ICANON and flags & termios.ISIG)
        if not flags & (termios.ECHO | termios.ECHONL):
            break
        sleep(min(0.005, max(0, limit - monotonic())))
    answer = passphrase + b"\n"
    try:
        _require(os.write(master, answer) == len(answer))
    finally:
        answer[:] = bytes(len(answer))


def review_portable_restore(
    master,
    child,
    *,
    workspace,
    project,
    root,
    archive,
    destination,
    summary,
    passphrase,
    recheck,
    deadline,
):
    """Write no secret before native age turns off echo or after a changed review."""
    try:
        _require(
            backup._path(archive)
            and archive.suffix == ".ocbox"
            and backup._path(destination)
            and backup._phrase(passphrase)
            and summary["destination"] == str(destination)
        )
        scope, slave = backup._claim(master, child, workspace, project, root, deadline)
        recheck()
        review = (
            b"Workspace: "
            + scope
            + f"Archive: {str(archive)!a}\r\nFresh restore destination: {str(destination)!a}\r\n".encode(
                "ascii"
            )
            + backup._INSTRUCTION
        )
        tty._review_sequence(
            master,
            child,
            (
                (backup._PATH, backup._PATH, os.fsencode(archive) + b"\n"),
                (_DESTINATION, _DESTINATION, os.fsencode(destination) + b"\n"),
                (b"Workspace: ", review, backup._APPROVE + b"\n"),
            ),
            deadline,
        )
        _unlock(master, child, slave, passphrase, deadline)
        authenticated = (
            _AGE_CLOSED
            + json.dumps(summary, ensure_ascii=True, indent=2)
            .replace("\n", "\r\n")
            .encode("ascii")
            + b"\r\n"
            + _CONFIRM
        )

        def exact(body):
            _require(passphrase not in body)
            _require(authenticated.startswith(body))
            return True if body == authenticated else None

        tty._read(master, child, deadline=deadline, match=exact)
        recheck(before_write=True)
        stamp, flags = backup._tty_flags(master, child, deadline)
        _require(stamp == slave and flags & termios.ICANON and flags & termios.ISIG)
        _require(os.write(master, b"RESTORE\n") == 8)
    except Exception:
        raise RestorePromptUnverified() from None
