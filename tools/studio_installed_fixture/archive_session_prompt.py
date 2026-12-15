"""The original controlling PTY's read review, separate writer review and passwords."""

import os

from . import (
    archive_backup_prompt as backup,
    archive_session_scope as seed,
    foreground_invitation as tty,
)


_SOURCE = b"Session backup source review: "
_OUTPUT = b"Absolute, new .ocsession output on this host (Enter to decline): "


class SessionBackupPromptUnverified(ValueError):
    def __init__(self):
        super().__init__("installed-session-backup-prompt-unverified")


def review_session_backup(
    master, child, *, workspace, expected, output, passphrase, deadline
):
    try:
        if not (
            type(expected) is seed.Seed
            and backup._path(output)
            and output.suffix == ".ocsession"
            and backup._phrase(passphrase)
        ):
            raise SessionBackupPromptUnverified()
        _, slave = backup._claim(
            master, child, workspace, expected.directory, expected.chat, deadline
        )
        source = (
            _SOURCE + seed.ROOT.encode("ascii") + b"\r\n"
            b"Inspect metadata across the original private store to verify its tree. "
            b"Type REVIEW SESSION BACKUP to allow this read: "
        )
        review = (
            f"Workspace: {workspace}\r\n"
            f"Native project: {expected.project!a}\r\n"
            f"Directory: {expected.directory!a}\r\n"
            f"Native subpath: {None!a}\r\nArchive: {str(output)!a}\r\n"
            "Ordered tree (local workspace, no remote worktree IDs):\r\n"
            + "".join(
                f"  {ident!a} parent={parent!a}\r\n"
                for ident, parent, *_ in expected.members
            )
            + "Approval disconnects Studio. The exact tree will be checked again on "
            "the original owner. Only verified release permits the encrypted writer. "
            "The password stays on this terminal.\r\n"
            "Type APPROVE SESSION BACKUP and press Enter: "
        ).encode("ascii")
        tty._review_sequence(
            master,
            child,
            (
                (_SOURCE, source, b"REVIEW SESSION BACKUP\n"),
                (_OUTPUT, _OUTPUT, os.fsencode(output) + b"\n"),
                (b"Workspace: ", review, b"APPROVE SESSION BACKUP\n"),
            ),
            deadline,
        )
        backup._masked_input(
            master,
            child,
            slave,
            b"New backup passphrase (8+ characters): ",
            passphrase,
            deadline,
        )
        backup._masked_input(
            master,
            child,
            slave,
            b"Confirm backup passphrase: ",
            passphrase,
            deadline,
        )
    except Exception:
        raise SessionBackupPromptUnverified() from None
