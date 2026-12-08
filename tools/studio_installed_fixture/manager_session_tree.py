"""Match one exact retained tree request and response on the original host PTY."""

import os
from time import monotonic

from . import foreground_invitation as tty, session_tree_target as target
from . import manager_session_metadata as metadata
from . import manager_sessions_actions as ui


_PROMPT = b"Studio read-only tree inspection: "
_OUTPUT = b"Verified read-only session tree:"
_WARNING = (
    "Inspect session metadata across all directories in this private workspace store "
    "to detect hidden descendants. Only the exact in-scope tree will be shown. "
    "This cannot authorize deletion."
)


def members(snapshot, chat):
    """Require the whole bounded fixture inventory and its exact archived edge."""
    metadata._require(
        type(snapshot) is metadata.Snapshot and chat not in (target.ROOT, target.CHILD)
    )
    rows = {row.session: row for row in snapshot.rows}
    root = metadata.SessionRow(target.ROOT, target.TITLE, None, True)
    child = metadata.SessionRow(
        target.CHILD, target.TITLE + " child", target.ROOT, True
    )
    metadata._require(
        len(snapshot.rows) == 3
        and rows.keys() == {chat, target.ROOT, target.CHILD}
        and rows.get(root.session) == root
        and rows.get(child.session) == child
        and rows[chat].parent is None
        and not rows[chat].archived
    )
    return root, child


def review(master, held, snapshot, *, workspace, directory, chat, current, deadline):
    """Approve once on the held PTY, then match all host-verified rows in order."""
    expected = members(snapshot, chat)
    tty._review_scope(master, held, workspace, directory, chat, deadline)
    project = metadata.project_id(directory)
    prompt = (
        f"Studio read-only tree inspection: {target.ROOT!a}\r\n"
        f"Workspace: {workspace}; native project: {project!a}\r\n"
        f"Directory: {directory!a}\r\n{_WARNING}\r\n"
        "Keep this Sessions page open. Type INSPECT TREE and press Enter to approve this read: "
    ).encode("ascii")
    body = (
        _OUTPUT
        + b"\r\n"
        + b"".join(
            f"  {row.session!a}  parent={'none' if row.parent is None else ascii(row.parent)}  archived\r\n".encode(
                "ascii"
            )
            for row in expected
        )
    )
    metadata._require(not getattr(held, "_studio_tree_spent", False))
    held._studio_tree_spent = True
    try:
        slave = tty._binding(master, held)
        tty._read(
            master,
            held,
            deadline=deadline,
            match=lambda data: tty._unique_prompt(data, _PROMPT, prompt),
        )
        metadata._require(
            current() == ui.TREE_PENDING
            and tty._binding(master, held) == slave
            and monotonic() < deadline
        )
        metadata._require(os.write(master, b"INSPECT TREE\n") == len(b"INSPECT TREE\n"))
        tty._read(
            master,
            held,
            deadline=deadline,
            match=lambda data: tty._unique_prompt(data, _OUTPUT, body),
        )
        metadata._require(
            current() in (ui.TREE_PENDING, ui.TREE_COMPLETE)
            and tty._binding(master, held) == slave
            and monotonic() < deadline
        )
    except Exception:
        raise metadata.SessionsMetadataUnverified() from None
