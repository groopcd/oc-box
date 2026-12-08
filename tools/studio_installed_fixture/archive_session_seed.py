"""Add one independently checked synthetic tree beside the original Chat root."""

from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path
import re
from time import monotonic
from unittest.mock import patch
from urllib.parse import quote

from oc_box import (
    history_reader,
    opencode_v2_io as native,
    session_backups,
    tui_operation_io,
)
from oc_box import web_studio_guest_prepared_profile as prepared

from . import provider_profile as profile
from . import archive_stopped_history
from .archive_session_scope import CHILD, MEMBERS, ROOT, TITLE, Seed


class SessionTreeUnverified(ValueError):
    def __init__(self):
        super().__init__("installed-session-backup-tree-unverified")


def _require(ok):
    if not ok:
        raise SessionTreeUnverified()


def _planned(directory, project):
    plans = []
    for index, ident in enumerate(MEMBERS):
        plan = deepcopy(profile.planned_seed(directory, project))
        info = plan["info"]
        info.update(id=ident, title=TITLE if index == 0 else TITLE + " child")
        if index:
            info["parentID"] = ROOT
        for message in plan["messages"]:
            message["id"] += f"_tree_{index}"
            if message["type"] == "user":
                message["text"] = f"Synthetic archive member {index}"
        plans.append(plan)
    return plans


def snapshot(original, deadline):
    bound = min(deadline, monotonic() + 8)
    with prepared.pin(*original.staged._paths, deadline=bound) as pins:
        snapshot = prepared._snapshot_sqlite(pins, bound).digests
    return snapshot


def history(original, deadline):
    bound = min(deadline, monotonic() + 8)
    with prepared.pin(*original.staged._paths, deadline=bound) as pins:
        return archive_stopped_history.observe(pins, bound)


@contextmanager
def _working_project(project):
    previous = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.chdir(project)
        yield
    finally:
        try:
            os.fchdir(previous)
        finally:
            os.close(previous)


def verify_send_messages(chat, root, send_evidence):
    """Keep the accepted Send IDs and exact user/assistant text in the original."""

    def digest(text):
        return sha256(text.encode("utf-8")).hexdigest()

    messages = {digest(row["id"]): row for row in chat["messages"]}
    for row in send_evidence:
        user = messages.get(row["user_id_sha256"])
        assistant = messages.get(row["assistant_id_sha256"])
        _require(
            row["root_sha256"] == digest(root)
            and type(user) is dict
            and user.get("type") == "user"
            and type(assistant) is dict
            and assistant.get("type") == "assistant"
            and digest(user["text"]) == row["prompt_sha256"]
            and all(part["type"] == "text" for part in assistant["content"])
            and digest("".join(part["text"] for part in assistant["content"]))
            == row["reply_sha256"]
        )


def _seed_tree(
    request,
    original,
    project,
    directory,
    deadline,
    *,
    send_evidence=(),
    archived_inspection=None,
    verify_native=None,
):
    def get(method, route, **bounds):
        _require(method == "GET")
        return request(
            method,
            route,
            deadline=min(deadline, bounds.get("deadline", deadline), monotonic() + 8),
            max_body=min(128 * 1024, bounds.get("max_body", 128 * 1024)),
        )

    def inventory():
        page = get("GET", "/api/session?limit=8&order=asc")
        items, cursor = page["data"], page["cursor"]
        _require(type(items) is list and 1 <= len(items) <= 3 and type(cursor) is dict)
        if following := cursor.get("next"):
            final = get(
                "GET",
                "/api/session?limit=8&order=asc&cursor=" + quote(following, safe=""),
            )
            _require(final["data"] == [] and final["cursor"].get("next") is None)
        rows = {native.web_session_info(info)["id"]: info for info in items}
        _require(len(rows) == len(items))
        return rows

    native.history_source_quiet(get, deadline=deadline, exact=True)
    before = inventory()
    _require(set(before) == {original.root})
    chat = native.checked_export(get, original.root)
    verify_send_messages(chat, original.root, send_evidence)
    if archived_inspection is not None:
        archived_inspection.verify_chat(chat, project)
        archived_inspection.verify_remaining_chat(get, inventory, chat, deadline)
    selected = []
    plans = _planned(directory, project)
    for plan in plans:
        wanted = plan["info"]
        if archived_inspection is not None:
            archived_inspection.before_write(verify_native)
        reply = request(
            "POST",
            "/api/experimental/session/import",
            plan,
            deadline=min(deadline, monotonic() + 8),
            max_body=128 * 1024,
        )
        _require(
            type(reply) is dict
            and reply.keys() == {"data"}
            and reply["data"]["id"] == wanted["id"]
        )
    rows = inventory()
    _require(set(rows) == {original.root, *MEMBERS})
    for plan in plans:
        wanted = plan["info"]
        ident = wanted["id"]
        exported = native.checked_export(get, ident)
        detail = get("GET", f"/api/session/{ident}")["data"]
        for row in (rows[ident], detail, exported["info"]):
            _require(
                row["id"] == ident
                and row["projectID"] == project
                and row["location"] == {"directory": directory}
                and row["title"] == wanted["title"]
                and row.get("parentID") == wanted.get("parentID")
                and ("parentID" in row) == ("parentID" in wanted)
                and not {
                    "subpath",
                    "workspaceID",
                    "fork",
                    "permissions",
                    "revert",
                }.intersection(row)
            )
        _require(
            session_backups._json(exported["messages"])
            == session_backups._json(plan["messages"])
        )
        selected.append(exported)
    _require(
        rows[original.root] == before[original.root]
        and session_backups._json(native.checked_export(get, original.root))
        == session_backups._json(chat)
    )
    native.history_source_quiet(get, deadline=deadline, exact=True)
    if archived_inspection is not None:
        return archived_inspection.archive(
            request,
            get,
            inventory,
            chat,
            selected,
            deadline,
            verify_native=verify_native,
        )
    return selected


def prepare(handoff, original, *, deadline, send_evidence=()):
    """Use the exact pinned 2.4.1 seed tool before the installed owner starts."""
    return _prepare(handoff, original, deadline=deadline, send_evidence=send_evidence)


def prepare_archived_inspection(handoff, original, stage, *, deadline):
    """Manager-only opt-in; encrypted workspace archives keep their seed."""
    _require(stage is not None)
    return _prepare(handoff, original, deadline=deadline, archived_inspection=stage)


@contextmanager
def _seed_server(pinned, directory, environment, exit_info, deadline):
    with (
        _working_project(directory),
        patch.dict(os.environ, environment, clear=True),
        native.server(
            pinned,
            exact_history_source=True,
            exit_info=exit_info,
            startup_deadline=min(deadline, monotonic() + 25),
        ) as request,
    ):
        yield request


def _prepare(
    handoff, original, *, deadline, send_evidence=(), archived_inspection=None
):
    try:
        tui_operation_io.protect_private_input()
        handoff.prerequisite._host_guard()
        if archived_inspection is not None:
            # The exact manager stage already admitted the untouched history
            # under its held lock. Ordinary initial admission is fenced
            # throughout this potentially mutating attempt.
            from .manager_archived_tree_stage import _ArchivedInspection

            _require(
                type(archived_inspection) is _ArchivedInspection
                and archived_inspection.original is original
                and archived_inspection.handoff is handoff
                and archived_inspection.deadline == deadline
                and not archived_inspection.spent
            )
            archived_inspection.require_enrolled()
            archived_inspection.current()
        else:
            from .workspace_setup import PreparedSendWorkspace

            if type(original) is PreparedSendWorkspace:
                original.require_session_backup_seed(
                    initial=not send_evidence, deadline=deadline
                )
            elif send_evidence:
                original.require_stopped(deadline=deadline)
            else:
                original.require_initial(deadline=deadline)
        data = handoff.receipt
        binary, digest = handoff.args.opencode_v2, data["native_sha256"]
        _require(re.fullmatch(r"[a-f0-9]{64}", digest))
        directory, home = original.staged._paths
        scratch = handoff.args.batch / (
            "manager-archived-tree-seed"
            if archived_inspection is not None
            else "session-backup-seed"
        )
        scratch.mkdir(mode=0o700)
        for name in ("config", "cache", "state", "run"):
            (scratch / name).mkdir(mode=0o700)
        environment = history_reader.fence_environment(
            {
                "HOME": str(scratch),
                "PATH": "/usr/bin",
                "LANG": "C.UTF-8",
                "TMPDIR": str(scratch),
                "OPENCODE_TEST_HOME": str(scratch),
                "XDG_CONFIG_HOME": str(scratch / "config"),
                "XDG_DATA_HOME": str(Path(home) / ".local/share"),
                "XDG_CACHE_HOME": str(scratch / "cache"),
                "XDG_STATE_HOME": str(scratch / "state"),
                "XDG_RUNTIME_DIR": str(scratch / "run"),
                "OPENCODE_DB": prepared._DB,
            },
            version="2.4.1",
        )
        history_reader._check_system_config()
        history_reader._check_24_host_service(min(deadline, monotonic() + 2))
        exit_info = {}
        with (
            native._pinned_history_source_binary(binary, digest, deadline) as (
                pinned,
                recheck,
            ),
            _seed_server(
                pinned,
                directory,
                environment,
                exit_info,
                deadline,
            ) as request,
        ):
            executable = native._source_stat_identity(os.stat(pinned))

            def verify_native():
                native._history_source_24_identity(
                    request, "2.4.1", pinned, executable, deadline
                )
                recheck()

            verify_native()
            location = request(
                "GET",
                "/api/location",
                deadline=min(deadline, monotonic() + 8),
                max_body=8192,
            )
            project = location["project"]
            ident = project["id"]
            _require(
                re.fullmatch(r"[A-Za-z0-9_-]{1,128}", ident)
                and ident != "global"
                and location["directory"]
                == project["directory"]
                == project["canonical"]
                == directory
                and not project.get("subpath")
            )
            if archived_inspection is not None:
                from .manager_session_metadata import project_id

                _require(ident == project_id(directory))
            selected = _seed_tree(
                request,
                original,
                ident,
                directory,
                deadline,
                send_evidence=send_evidence,
                archived_inspection=archived_inspection,
                verify_native=verify_native,
            )
            verify_native()
        _require(exit_info == {"code": 0, "forced": False})
        if archived_inspection is not None:
            archived_inspection.current()
        else:
            original.require_stopped(deadline=deadline)
        payload = {
            "source": {
                "origin": "workspace",
                "store": original.workspace_id,
                "id": ROOT,
            },
            "sessions": selected,
        }
        session_backups._review(payload)
        members = (
            (ROOT, None, ident, directory, None, None),
            (CHILD, ROOT, ident, directory, None, None),
        )
        messages = tuple(
            sha256(session_backups._json(entry["messages"])).digest()
            for entry in selected
        )
        return Seed(
            original.root,
            ident,
            directory,
            members,
            messages,
        )
    except Exception:
        raise SessionTreeUnverified() from None
