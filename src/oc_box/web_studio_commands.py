"""Live Web Studio slash-command, model/agent catalog, and session-tab actions.

This module backs the signed ``POST /oc-box/studio/chat`` opcodes 12, 13, and 14
on live full-mode attached/owned Studio workspaces. All user-authored prompt,
command, shell, and side-question text is delivered over private stdin (never
argv or container env), and all responses stay strictly bounded for the 512 KiB
Studio chat reply budget.
"""

import base64
import json
import math
import re
from urllib.parse import quote

if __package__:
    from . import ui_state, workspace_service
    from .web_manager_stock_session import valid_session
else:
    import ui_state
    import workspace_service
    from web_manager_stock_session import valid_session


_COMMAND_NAME_RE = re.compile(r"^[A-Za-z0-9_.:/@-]{1,128}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:/@+-]{1,200}$")
_MESSAGE_ID_RE = re.compile(r"^msg[A-Za-z0-9_-]{1,125}$")
_MIME_TOKEN_RE = re.compile(r"text/[a-z0-9.+-]{1,48}")

_ALLOWED_EXACT_MIMES = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "application/pdf",
        "application/json",
        "application/xml",
        "application/javascript",
        "application/x-yaml",
        "application/toml",
    }
)
_MAX_FILES = 4
_MAX_FILE_BYTES = 20 * 1024 * 1024
_MAX_TOTAL_BYTES = 25 * 1024 * 1024
_MAX_PROMPT_BYTES = 16384
_MAX_BTW_BYTES = 4096
_MAX_SHELL_BYTES = 4096
_MAX_EXPORT_BYTES = 460 * 1024
_MAX_CATALOG_BYTES = 460 * 1024
_MAX_DIFF_PATCH_BYTES = 64 * 1024


def _clean_text(value, limit=256, *, multiline=False):
    if not isinstance(value, str):
        return ""
    if multiline:
        cleaned = "".join(
            ch
            if (ord(ch) >= 32 and not (127 <= ord(ch) < 160)) or ch in "\t\n"
            else " "
            for ch in value
        )
    else:
        cleaned = "".join(
            ch if ord(ch) >= 32 and not (127 <= ord(ch) < 160) else " "
            for ch in value.strip()
        )
    encoded = cleaned.encode("utf-8")
    if len(encoded) > limit:
        cleaned = encoded[:limit].decode("utf-8", errors="ignore")
    return cleaned if multiline else cleaned.strip()


def _valid_user_text(text, max_bytes):
    return (
        isinstance(text, str)
        and len(text.encode("utf-8")) <= max_bytes
        and not any(
            (ord(ch) < 32 or 127 <= ord(ch) < 160) and ch not in "\t\n" for ch in text
        )
    )


def parse_inline_files(raw_files, *, allow_empty=False):
    """Validate up to 4 inline base64 attachments (<=20 MiB each, <=25 MiB total)."""
    if raw_files is None and allow_empty:
        return [], None
    if not isinstance(raw_files, list):
        return None, "Attachment request is out of bounds."
    if not raw_files:
        if allow_empty:
            return [], None
        return None, "Attachment request is out of bounds."
    if len(raw_files) > _MAX_FILES:
        return None, "Attachment request is out of bounds."

    total_raw = 0
    validated = []
    for item in raw_files:
        if not isinstance(item, dict):
            return None, "Malformed attachment entry."
        mime = str(item.get("mime") or "").strip().lower().split(";", 1)[0]
        if mime not in _ALLOWED_EXACT_MIMES and _MIME_TOKEN_RE.fullmatch(mime) is None:
            return None, "Unsupported attachment file type."
        b64 = item.get("data")
        if not isinstance(b64, str) or not b64 or len(b64) > 28_000_000:
            return None, "Attachment exceeds size limit."
        try:
            raw = base64.b64decode(b64, validate=True)
        except (ValueError, UnicodeError):
            return None, "Attachment encoding is invalid."
        if not 0 < len(raw) <= _MAX_FILE_BYTES:
            return None, "Attachment exceeds 20 MiB limit."
        total_raw += len(raw)
        if total_raw > _MAX_TOTAL_BYTES:
            return None, "Total attachment size exceeds 25 MiB limit."
        raw_name = str(item.get("name") or "attachment")
        safe_name = (
            raw_name.replace("\\", "/").rsplit("/", 1)[-1].strip() or "attachment"
        )
        safe_name = (
            "".join(ch for ch in safe_name if 32 <= ord(ch) < 127)[:120].strip()
            or "attachment"
        )
        validated.append(
            {
                "uri": f"data:{mime};base64,{b64}",
                "name": safe_name,
                "source": {"type": "inline"},
            }
        )
    return validated, None


def _use_mock_api(owner):
    custom_instance_api = "api_request" in getattr(owner, "__dict__", {})
    custom_module_api = workspace_service.api is not workspace_service._DEFAULT_API
    box = getattr(getattr(owner, "owner", None), "box", None)
    default_exec = (
        getattr(box, "_DEFAULT_EXEC_COMMAND", None) if box is not None else None
    )
    custom_exec = (
        default_exec is not None
        and getattr(box, "exec_command", None) is not default_exec
    )
    return custom_instance_api or (custom_module_api and not custom_exec)


def _post_private(
    owner,
    route,
    body,
    *,
    timeout=60.0,
    expect_204=False,
    return_data=False,
    method="POST",
):
    """POST/PATCH JSON via private stdin on real workspaces, keeping mock hooks intact."""
    if _use_mock_api(owner):
        try:
            reply = owner.api_request(method, route, body)
        except Exception:
            return {"ok": False, "dispatched": True, "status": 0}
        if expect_204:
            return {"ok": True, "dispatched": True, "status": 204, "data": None}
        data = reply.get("data") if isinstance(reply, dict) else None
        if isinstance(data, dict):
            return {"ok": True, "dispatched": True, "status": 200, "data": data}
        return {"ok": False, "dispatched": True, "status": 200, "data": None}

    if hasattr(owner, "_in_original_scope") and not owner._in_original_scope():
        return {"ok": False, "dispatched": False, "status": 0}
    return workspace_service.api_post_stdin(
        owner.owner.box,
        owner.pinned_data(),
        owner._connection,
        route,
        body,
        timeout=timeout,
        return_data=return_data,
        method=method,
    )


def _unwrap_data(payload):
    if isinstance(payload, dict) and "data" in payload:
        return payload.get("data")
    return payload


def _verify_live_session(owner, session_id):
    if not valid_session(session_id):
        return None
    try:
        detail = owner.api_request("GET", f"/api/session/{session_id}")
        sess = _unwrap_data(detail)
        if (
            not isinstance(sess, dict)
            or sess.get("id") != session_id
            or (isinstance(sess.get("time"), dict) and "archived" in sess["time"])
        ):
            return None
        return sess
    except Exception:
        return None


def commit_staged_revert(owner, session_id):
    """Commit any staged OpenCode revert before delivering a new prompt/command."""
    if not valid_session(session_id):
        return False
    try:
        sess = _verify_live_session(owner, session_id)
        if not isinstance(sess, dict):
            return False
        revert = sess.get("revert")
        if not isinstance(revert, dict) or not _MESSAGE_ID_RE.fullmatch(
            str(revert.get("messageID") or "")
        ):
            return False
        owner.api_request("POST", f"/api/session/{session_id}/revert/commit", {})
        return True
    except Exception:
        return False


def notify_tui_tab(owner, action, session_id):
    """Best-effort live TUI tab open/close over the public-SDK ui-state RPC."""
    if action not in ("close", "open") or not valid_session(session_id):
        return False
    try:
        metadata = ui_state._metadata(owner._connection)
        if metadata is None:
            return False
        return bool(
            ui_state.request_tab_action(
                metadata, owner.workdir, action, session_id, owner.api_request
            )
        )
    except Exception:
        return False


def _validate_model_ref(raw):
    if not isinstance(raw, dict):
        return None
    pid = raw.get("providerID")
    mid = raw.get("id")
    variant = raw.get("variant")
    if (
        not isinstance(pid, str)
        or not isinstance(mid, str)
        or _SAFE_TOKEN_RE.fullmatch(pid) is None
        or _SAFE_TOKEN_RE.fullmatch(mid) is None
    ):
        return None
    ref = {"providerID": pid, "id": mid}
    if variant is not None and variant != "":
        if not isinstance(variant, str) or _SAFE_TOKEN_RE.fullmatch(variant) is None:
            return None
        ref["variant"] = variant
    return ref


def live_command_catalog(owner, active_session=None):
    """Collect bounded slash-command, skill, agent, and model metadata for Studio."""
    q = "?location%5Bdirectory%5D=" + quote(owner.workdir, safe="")
    commands = []
    skills = []
    agents = []
    models = []
    providers = {}
    current = {
        "sessionID": active_session if valid_session(active_session) else "",
        "agent": "",
        "model": None,
    }

    try:
        raw = _unwrap_data(owner.api_request("GET", "/api/command" + q))
        if isinstance(raw, list):
            seen = set()
            for row in raw[:256]:
                if not isinstance(row, dict):
                    continue
                name = row.get("name")
                if (
                    not isinstance(name, str)
                    or _COMMAND_NAME_RE.fullmatch(name) is None
                    or name in seen
                ):
                    continue
                seen.add(name)
                desc = _clean_text(row.get("description") or "", 240)
                commands.append({"name": name, "description": desc})
    except Exception:
        pass

    try:
        raw = _unwrap_data(owner.api_request("GET", "/api/skill" + q))
        if isinstance(raw, list):
            seen = set()
            for row in raw[:256]:
                if not isinstance(row, dict):
                    continue
                sid = row.get("id")
                if (
                    not isinstance(sid, str)
                    or _SAFE_TOKEN_RE.fullmatch(sid) is None
                    or sid in seen
                ):
                    continue
                seen.add(sid)
                sname = _clean_text(row.get("name") or sid, 128) or sid
                desc = _clean_text(row.get("description") or "", 240)
                skills.append({"id": sid, "name": sname, "description": desc})
    except Exception:
        pass

    try:
        raw = _unwrap_data(owner.api_request("GET", "/api/agent" + q))
        if isinstance(raw, list):
            seen = set()
            for row in raw[:128]:
                if not isinstance(row, dict) or row.get("hidden") is True:
                    continue
                aid = row.get("id") or row.get("name")
                if (
                    not isinstance(aid, str)
                    or _SAFE_TOKEN_RE.fullmatch(aid) is None
                    or aid in seen
                ):
                    continue
                seen.add(aid)
                aname = _clean_text(row.get("name") or aid, 96) or aid
                mode = _clean_text(row.get("mode") or "primary", 32) or "primary"
                desc = _clean_text(row.get("description") or "", 240)
                agents.append(
                    {"id": aid, "name": aname, "mode": mode, "description": desc}
                )
    except Exception:
        pass

    try:
        raw = _unwrap_data(owner.api_request("GET", "/api/provider" + q))
        if isinstance(raw, list):
            for row in raw[:128]:
                if not isinstance(row, dict):
                    continue
                pid = row.get("id")
                if not isinstance(pid, str) or _SAFE_TOKEN_RE.fullmatch(pid) is None:
                    continue
                providers[pid] = _clean_text(row.get("name") or pid, 96) or pid
    except Exception:
        pass

    try:
        raw = _unwrap_data(owner.api_request("GET", "/api/model" + q))
        if isinstance(raw, list):
            seen = set()
            for row in raw[:1024]:
                if not isinstance(row, dict):
                    continue
                if row.get("enabled") is False:
                    continue
                status = str(row.get("status") or "").lower()
                if status == "deprecated":
                    continue
                mtype = row.get("type")
                if isinstance(mtype, str) and mtype and mtype != "chat":
                    continue
                pid = row.get("providerID")
                mid = row.get("modelID") or row.get("id")
                if (
                    not isinstance(pid, str)
                    or not isinstance(mid, str)
                    or _SAFE_TOKEN_RE.fullmatch(pid) is None
                    or _SAFE_TOKEN_RE.fullmatch(mid) is None
                ):
                    continue
                key = (pid, mid)
                if key in seen:
                    continue
                seen.add(key)
                mname = _clean_text(row.get("name") or mid, 128) or mid
                variants_raw = row.get("variants")
                variants = []
                if isinstance(variants_raw, dict):
                    for vk in list(variants_raw.keys())[:16]:
                        if isinstance(vk, str) and _SAFE_TOKEN_RE.fullmatch(vk):
                            variants.append(vk)
                elif isinstance(variants_raw, list):
                    for vk in variants_raw[:16]:
                        vid = (
                            vk
                            if isinstance(vk, str)
                            else vk.get("id")
                            if isinstance(vk, dict)
                            else None
                        )
                        if (
                            isinstance(vid, str)
                            and _SAFE_TOKEN_RE.fullmatch(vid)
                            and vid not in variants
                        ):
                            variants.append(vid)
                models.append(
                    {
                        "id": mid,
                        "providerID": pid,
                        "providerName": providers.get(pid, pid),
                        "name": mname,
                        "variants": variants,
                    }
                )
                if len(models) >= 512:
                    break
    except Exception:
        pass

    if valid_session(active_session):
        sess = _verify_live_session(owner, active_session)
        if isinstance(sess, dict):
            if isinstance(sess.get("agent"), str):
                current["agent"] = _clean_text(sess["agent"], 96)
            mref = _validate_model_ref(sess.get("model"))
            if mref is not None:
                current["model"] = mref

    result = {
        "commands": commands,
        "skills": skills,
        "agents": agents,
        "models": models,
        "current": current,
    }
    while (
        len(
            json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode(
                "utf-8"
            )
        )
        > _MAX_CATALOG_BYTES
        and models
    ):
        models.pop()
    return result


def live_run_command(owner, active_session, payload):
    """Execute a server slash command or built-in Studio slash action."""
    if not isinstance(payload, dict):
        return {"ok": False, "message": "Invalid command request."}
    action = payload.get("action")
    if not isinstance(action, str):
        return {"ok": False, "message": "Missing command action."}
    q = "?location%5Bdirectory%5D=" + quote(owner.workdir, safe="")

    # Workspace-scoped actions that do not require an active session:
    if action == "reload":
        try:
            owner.api_request("POST", "/api/location/reload", {})
            return {
                "ok": True,
                "message": "Reloaded OpenCode config, commands, skills, agents, and MCPs.",
            }
        except Exception:
            return {"ok": False, "message": "Could not reload OpenCode configuration."}

    if action == "mcps":
        try:
            raw = _unwrap_data(owner.api_request("GET", "/api/mcp" + q))
            servers = []
            if isinstance(raw, list):
                for row in raw[:64]:
                    if not isinstance(row, dict):
                        continue
                    name = _clean_text(row.get("name") or "", 96)
                    if not name:
                        continue
                    status_val = row.get("status")
                    if isinstance(status_val, dict):
                        status_str = _clean_text(
                            str(status_val.get("status") or "unknown"), 32
                        )
                    else:
                        status_str = _clean_text(str(status_val or "unknown"), 32)
                    title = _clean_text(row.get("title") or "", 128)
                    servers.append(
                        {
                            "name": name,
                            "status": status_str or "unknown",
                            "title": title,
                        }
                    )
            return {"ok": True, "kind": "mcps", "servers": servers}
        except Exception:
            return {"ok": False, "message": "Could not read MCP server status."}

    sid = active_session
    if not valid_session(sid):
        return {"ok": False, "message": "No active session selected."}

    if action == "command":
        name = payload.get("name")
        raw_text = payload.get("text", "")
        if (
            not isinstance(name, str)
            or _COMMAND_NAME_RE.fullmatch(name) is None
            or not _valid_user_text(raw_text, _MAX_PROMPT_BYTES)
        ):
            return {
                "ok": False,
                "status": "refused",
                "message": "Invalid slash command.",
            }
        files, ferr = parse_inline_files(payload.get("files"), allow_empty=True)
        if ferr is not None:
            return {"ok": False, "status": "refused", "message": ferr}
        if _verify_live_session(owner, sid) is None:
            return {
                "ok": False,
                "status": "refused",
                "message": "Session is unavailable.",
            }
        commit_staged_revert(owner, sid)
        body = {"name": name, "text": raw_text, "delivery": "queue"}
        if files:
            body["files"] = files
        res = _post_private(
            owner, f"/api/session/{sid}/command", body, timeout=60.0, expect_204=True
        )
        if isinstance(res, dict) and res.get("ok") is True:
            return {
                "ok": True,
                "status": "queued",
                "kind": "command",
                "name": name,
                "message": f"Ran /{name}.",
            }
        if isinstance(res, dict) and res.get("status") in (400, 404, 422):
            return {
                "ok": False,
                "status": "refused",
                "message": f"Command /{name} was not recognized by OpenCode.",
            }
        if isinstance(res, dict) and res.get("dispatched") is False:
            return {
                "ok": False,
                "status": "refused",
                "message": "Could not reach native OpenCode.",
            }
        return {
            "ok": False,
            "status": "unconfirmed",
            "message": f"Command /{name} dispatch could not be confirmed.",
        }

    if action == "compact":
        if _verify_live_session(owner, sid) is None:
            return {
                "ok": False,
                "status": "refused",
                "message": "Session is unavailable.",
            }
        res = _post_private(
            owner,
            f"/api/session/{sid}/compact",
            {"delivery": "queue"},
            timeout=30.0,
            expect_204=True,
        )
        if isinstance(res, dict) and res.get("ok") is True:
            return {
                "ok": True,
                "status": "queued",
                "message": "Session compaction queued.",
            }
        if isinstance(res, dict) and (
            res.get("dispatched") is False or res.get("status") in (400, 404, 422)
        ):
            return {
                "ok": False,
                "status": "refused",
                "message": "Could not compact session.",
            }
        return {
            "ok": False,
            "status": "unconfirmed",
            "message": "Session compaction dispatch could not be confirmed.",
        }

    if action == "interrupt":
        try:
            reply = owner.api_request("POST", f"/api/session/{sid}/interrupt", {})
            interrupted = bool(
                isinstance(reply, dict) and reply.get("interrupted") is True
            )
            return {
                "ok": True,
                "interrupted": interrupted,
                "message": (
                    "Interrupted active OpenCode run."
                    if interrupted
                    else "Session is already idle."
                ),
            }
        except Exception:
            return {"ok": False, "message": "Could not interrupt session."}

    if action == "undo":
        sess = _verify_live_session(owner, sid)
        if sess is None:
            return {"ok": False, "message": "Session is unavailable."}
        existing_revert = None
        if isinstance(sess.get("revert"), dict):
            rmid = sess["revert"].get("messageID")
            if isinstance(rmid, str) and _MESSAGE_ID_RE.fullmatch(rmid):
                existing_revert = rmid
        try:
            active_raw = _unwrap_data(owner.api_request("GET", "/api/session/active"))
            if isinstance(active_raw, dict) and sid in active_raw:
                owner.api_request("POST", f"/api/session/{sid}/interrupt", {})
                try:
                    owner.api_request(
                        "POST", f"/api/experimental/session/{sid}/wait", {}
                    )
                except Exception:
                    pass
        except Exception:
            pass
        try:
            msg_payload = owner.api_request(
                "GET", f"/api/session/{sid}/message?limit=40&order=desc&type=user"
            )
            rows = _unwrap_data(msg_payload)
            if not isinstance(rows, list):
                rows = []
        except Exception:
            return {
                "ok": False,
                "message": "Could not inspect session history for undo.",
            }

        # Walk descending (newest first). If already reverted at existing_revert,
        # skip everything at or newer than existing_revert so repeated /undo steps back.
        target_id = None
        past_revert = existing_revert is None
        for row in rows:
            if not isinstance(row, dict):
                continue
            mid = row.get("id")
            if not isinstance(mid, str) or _MESSAGE_ID_RE.fullmatch(mid) is None:
                continue
            if not past_revert:
                if mid == existing_revert:
                    past_revert = True
                continue
            if row.get("type") == "user":
                target_id = mid
                break
        if target_id is None:
            return {"ok": False, "message": "Nothing earlier to undo in this session."}
        try:
            owner.api_request(
                "POST", f"/api/session/{sid}/revert/stage", {"messageID": target_id}
            )
            return {
                "ok": True,
                "revert": {"messageID": target_id},
                "message": "Reverted last turn. Run /redo to restore or send a message to commit.",
            }
        except Exception:
            return {"ok": False, "message": "Could not stage revert for this session."}

    if action == "redo":
        sess = _verify_live_session(owner, sid)
        if sess is None:
            return {"ok": False, "message": "Session is unavailable."}
        if not isinstance(sess.get("revert"), dict):
            return {"ok": False, "message": "No reverted turn to restore."}
        try:
            owner.api_request("DELETE", f"/api/session/{sid}/revert")
            return {"ok": True, "message": "Restored reverted turn."}
        except Exception:
            return {"ok": False, "message": "Could not restore reverted turn."}

    if action == "fork":
        if _verify_live_session(owner, sid) is None:
            return {"ok": False, "message": "Session is unavailable."}
        try:
            reply = owner.api_request("POST", f"/api/session/{sid}/fork", {})
            info = _unwrap_data(reply)
            new_id = info.get("id") if isinstance(info, dict) else None
            if not isinstance(new_id, str) or not valid_session(new_id):
                return {"ok": False, "message": "Could not verify forked session."}
            title = _clean_text(info.get("title") or new_id, 256) or new_id
            tui_synced = notify_tui_tab(owner, "open", new_id)
            return {
                "ok": True,
                "switchSession": new_id,
                "title": title,
                "tuiSynced": tui_synced,
                "message": f"Forked session into {title}.",
            }
        except Exception:
            return {"ok": False, "message": "Could not fork session."}

    if action == "rename":
        raw_title = payload.get("title")
        clean_title = _clean_text(raw_title or "", 256)
        if not clean_title:
            return {"ok": False, "message": "Usage: /rename <new title>"}
        if _verify_live_session(owner, sid) is None:
            return {"ok": False, "message": "Session is unavailable."}
        res = _post_private(
            owner,
            f"/api/session/{sid}",
            {"title": clean_title},
            timeout=15.0,
            expect_204=True,
            method="PATCH",
        )
        if isinstance(res, dict) and res.get("ok") is True:
            return {
                "ok": True,
                "title": clean_title,
                "message": f'Renamed session to "{clean_title}".',
            }
        return {"ok": False, "message": "Could not rename session."}

    if action == "model":
        model_ref = _validate_model_ref(payload.get("model"))
        if model_ref is None:
            return {"ok": False, "message": "Invalid model selection."}
        if _verify_live_session(owner, sid) is None:
            return {"ok": False, "message": "Session is unavailable."}
        try:
            owner.api_request("POST", f"/api/session/{sid}/model", {"model": model_ref})
            suffix = f"#{model_ref['variant']}" if "variant" in model_ref else ""
            return {
                "ok": True,
                "model": model_ref,
                "message": f"Model set to {model_ref['providerID']}/{model_ref['id']}{suffix}.",
            }
        except Exception:
            return {"ok": False, "message": "Could not update session model."}

    if action == "agent":
        agent_name = payload.get("agent")
        if (
            not isinstance(agent_name, str)
            or _SAFE_TOKEN_RE.fullmatch(agent_name) is None
        ):
            return {"ok": False, "message": "Invalid agent name."}
        if _verify_live_session(owner, sid) is None:
            return {"ok": False, "message": "Session is unavailable."}
        try:
            owner.api_request(
                "POST", f"/api/session/{sid}/agent", {"agent": agent_name}
            )
            return {
                "ok": True,
                "agent": agent_name,
                "message": f"Agent set to {agent_name}.",
            }
        except Exception:
            return {"ok": False, "message": "Could not update session agent."}

    if action == "skill":
        skill_id = payload.get("id")
        if not isinstance(skill_id, str) or _SAFE_TOKEN_RE.fullmatch(skill_id) is None:
            return {
                "ok": False,
                "status": "refused",
                "message": "Invalid skill identifier.",
            }
        if _verify_live_session(owner, sid) is None:
            return {
                "ok": False,
                "status": "refused",
                "message": "Session is unavailable.",
            }
        commit_staged_revert(owner, sid)
        res = _post_private(
            owner,
            f"/api/experimental/session/{sid}/skill",
            {"id": skill_id, "resume": True},
            timeout=30.0,
            expect_204=True,
        )
        if isinstance(res, dict) and res.get("ok") is True:
            return {
                "ok": True,
                "status": "queued",
                "message": f"Loaded skill {skill_id}.",
            }
        if isinstance(res, dict) and (
            res.get("dispatched") is False or res.get("status") in (400, 404, 422)
        ):
            return {
                "ok": False,
                "status": "refused",
                "message": f"Could not load skill {skill_id}.",
            }
        return {
            "ok": False,
            "status": "unconfirmed",
            "message": f"Skill {skill_id} dispatch could not be confirmed.",
        }

    if action == "diff":
        if _verify_live_session(owner, sid) is None:
            return {"ok": False, "message": "Session is unavailable."}
        try:
            raw = _unwrap_data(owner.api_request("GET", f"/api/session/{sid}/diff"))
            files = []
            patch_budget = _MAX_DIFF_PATCH_BYTES
            if isinstance(raw, list):
                for row in raw[:64]:
                    if not isinstance(row, dict):
                        continue
                    fname = _clean_text(row.get("file") or row.get("path") or "", 240)
                    if not fname:
                        continue
                    add = row.get("additions")
                    rem = row.get("deletions")
                    status_str = _clean_text(str(row.get("status") or ""), 32)
                    patch = ""
                    raw_patch = row.get("patch")
                    if isinstance(raw_patch, str) and patch_budget > 0:
                        cleaned = _clean_text(
                            raw_patch, min(patch_budget, 8192), multiline=True
                        )
                        patch_budget -= len(cleaned.encode("utf-8"))
                        patch = cleaned
                    files.append(
                        {
                            "file": fname,
                            "status": status_str,
                            "additions": int(add) if isinstance(add, int) else 0,
                            "deletions": int(rem) if isinstance(rem, int) else 0,
                            "patch": patch,
                        }
                    )
            return {"ok": True, "kind": "diff", "files": files}
        except Exception:
            return {"ok": False, "message": "Could not load session diff."}

    if action == "btw":
        prompt = payload.get("prompt")
        if not _valid_user_text(prompt, _MAX_BTW_BYTES) or not prompt.strip():
            return {"ok": False, "message": "Usage: /btw <side question>"}
        if _verify_live_session(owner, sid) is None:
            return {"ok": False, "message": "Session is unavailable."}
        res = _post_private(
            owner,
            f"/api/session/{sid}/generate",
            {"prompt": prompt.strip()},
            timeout=42.0,
            return_data=True,
        )
        data = res.get("data") if isinstance(res, dict) else None
        if isinstance(res, dict) and res.get("ok") is True and isinstance(data, dict):
            answer = _clean_text(
                str(data.get("text") or ""), 128 * 1024, multiline=True
            )
            cost = data.get("cost")
            safe_cost = (
                float(cost)
                if type(cost) in (int, float) and math.isfinite(cost) and cost >= 0
                else 0.0
            )
            return {
                "ok": True,
                "kind": "btw",
                "prompt": _clean_text(prompt.strip(), 512),
                "text": answer,
                "cost": safe_cost,
            }
        return {
            "ok": False,
            "message": "Side question (/btw) failed or is unsupported by this OpenCode release.",
        }

    if action == "export":
        if _verify_live_session(owner, sid) is None:
            return {"ok": False, "message": "Session is unavailable."}
        try:
            raw = owner.api_request(
                "GET", f"/api/experimental/session/{sid}/export?sanitize=true"
            )
            reply = {
                "ok": True,
                "kind": "export",
                "filename": f"{sid}.json",
                "data": raw,
                "message": f"Exported {sid}.json.",
            }
            outer = json.dumps(reply, ensure_ascii=False, separators=(",", ":")).encode(
                "utf-8"
            )
            if len(outer) > _MAX_EXPORT_BYTES:
                return {
                    "ok": False,
                    "message": "Session export exceeds the browser relay limit; export from the host CLI instead.",
                }
            return reply
        except Exception:
            return {"ok": False, "message": "Could not export session."}

    if action == "shell":
        cmd = payload.get("command")
        if not _valid_user_text(cmd, _MAX_SHELL_BYTES) or not cmd.strip():
            return {
                "ok": False,
                "status": "refused",
                "message": "Shell command is empty.",
            }
        if _verify_live_session(owner, sid) is None:
            return {
                "ok": False,
                "status": "refused",
                "message": "Session is unavailable.",
            }
        commit_staged_revert(owner, sid)
        res = _post_private(
            owner,
            f"/api/session/{sid}/shell",
            {"command": cmd.strip()},
            timeout=30.0,
            expect_204=True,
        )
        if isinstance(res, dict) and res.get("ok") is True:
            return {"ok": True, "status": "queued", "message": "Shell command queued."}
        if isinstance(res, dict) and res.get("dispatched") is False:
            return {
                "ok": False,
                "status": "refused",
                "message": "Could not reach native OpenCode.",
            }
        return {
            "ok": False,
            "status": "unconfirmed",
            "message": "Shell command dispatch could not be confirmed.",
        }

    return {"ok": False, "message": "Unsupported slash command action."}


def live_session_tab_action(owner, active_session, payload):
    """Handle Studio new-chat creation (lazy or explicit) and TUI tab sync."""
    if not isinstance(payload, dict):
        return {"ok": False, "message": "Invalid session action."}
    action = payload.get("action")

    if action in ("close_tab", "open_tab"):
        sid = payload.get("sessionID")
        if not valid_session(sid):
            return {"ok": False, "message": "Invalid session ID."}
        sess = _verify_live_session(owner, sid)
        if action == "open_tab" and (sess is None or sess.get("parentID") is not None):
            return {"ok": False, "message": "Session is unavailable or not a root tab."}
        rpc_action = "close" if action == "close_tab" else "open"
        synced = notify_tui_tab(owner, rpc_action, sid)
        return {"ok": True, "sessionID": sid, "tuiSynced": synced}

    if action not in ("create", "create_and_send"):
        return {"ok": False, "message": "Unsupported session action."}

    # Validate optional model/agent/title and any pending first message BEFORE
    # calling POST /api/session so invalid inputs never leave orphan sessions.
    create_body = {"location": {"directory": owner.workdir}}
    if "model" in payload and payload["model"] is not None:
        mref = _validate_model_ref(payload["model"])
        if mref is None:
            return {
                "ok": False,
                "status": "refused",
                "message": "Invalid model selection.",
            }
        create_body["model"] = mref
    if "agent" in payload and payload["agent"] is not None:
        agent_name = payload["agent"]
        if (
            not isinstance(agent_name, str)
            or _SAFE_TOKEN_RE.fullmatch(agent_name) is None
        ):
            return {
                "ok": False,
                "status": "refused",
                "message": "Invalid agent selection.",
            }
        create_body["agent"] = agent_name
    if "title" in payload and payload["title"] is not None:
        clean_title = _clean_text(payload["title"], 256)
        if clean_title:
            create_body["title"] = clean_title

    send_kind = None
    cmd_name = None
    raw_text = ""
    raw_files = None
    shell_cmd = None
    if action == "create_and_send":
        if isinstance(payload.get("commandName"), str) and payload["commandName"]:
            send_kind = "command"
            cmd_name = payload["commandName"]
            raw_text = payload.get("text", "")
            raw_files = payload.get("files")
            if _COMMAND_NAME_RE.fullmatch(cmd_name) is None or not _valid_user_text(
                raw_text, _MAX_PROMPT_BYTES
            ):
                return {
                    "ok": False,
                    "status": "refused",
                    "message": "Invalid slash command.",
                }
            _, ferr = parse_inline_files(raw_files, allow_empty=True)
            if ferr is not None:
                return {"ok": False, "status": "refused", "message": ferr}
        elif (
            isinstance(payload.get("shellCommand"), str)
            and payload["shellCommand"].strip()
        ):
            send_kind = "shell"
            shell_cmd = payload["shellCommand"].strip()
            if not _valid_user_text(shell_cmd, _MAX_SHELL_BYTES):
                return {
                    "ok": False,
                    "status": "refused",
                    "message": "Invalid shell command.",
                }
        else:
            send_kind = "prompt"
            raw_text = payload.get("text", "")
            raw_files = payload.get("files")
            if not _valid_user_text(raw_text, _MAX_PROMPT_BYTES):
                return {
                    "ok": False,
                    "status": "refused",
                    "message": "Message is out of bounds.",
                }
            parsed_files, ferr = parse_inline_files(raw_files, allow_empty=True)
            if ferr is not None:
                return {"ok": False, "status": "refused", "message": ferr}
            if not raw_text.strip() and not parsed_files:
                return {
                    "ok": False,
                    "status": "refused",
                    "message": "Message cannot be empty.",
                }

    res_create = _post_private(
        owner, "/api/session", create_body, timeout=20.0, return_data=True
    )
    info = (
        res_create.get("data")
        if isinstance(res_create, dict) and res_create.get("ok")
        else None
    )
    new_sid = info.get("id") if isinstance(info, dict) else None
    if not isinstance(new_sid, str) or not valid_session(new_sid):
        return {
            "ok": False,
            "status": "refused",
            "message": "Could not create a new OpenCode session.",
        }

    tui_synced = notify_tui_tab(owner, "open", new_sid)
    item = owner._rail_item(info, {new_sid}) or {
        "id": new_sid,
        "title": _clean_text(info.get("title") or new_sid, 256) or new_sid,
        "archived": False,
        "inTabs": True,
        "updated": 0,
        "running": False,
        "lastAssistant": "",
    }
    if action == "create":
        return {
            "ok": True,
            "switchSession": new_sid,
            "session": item,
            "tuiSynced": tui_synced,
            "message": "Created new session.",
        }

    # Dispatch the first message/command into the newly created session.
    if send_kind == "command":
        outcome = live_run_command(
            owner,
            new_sid,
            {
                "action": "command",
                "name": cmd_name,
                "text": raw_text,
                "files": raw_files,
            },
        )
        return {
            **outcome,
            "switchSession": new_sid,
            "session": item,
            "tuiSynced": tui_synced,
        }
    if send_kind == "shell":
        outcome = live_run_command(
            owner, new_sid, {"action": "shell", "command": shell_cmd}
        )
        return {
            **outcome,
            "switchSession": new_sid,
            "session": item,
            "tuiSynced": tui_synced,
        }

    if isinstance(raw_files, list) and raw_files:
        outcome = owner.live_send_with_files(
            new_sid, {"text": raw_text, "files": raw_files}
        )
        status = (
            outcome.get("status", "unconfirmed")
            if isinstance(outcome, dict)
            else "unconfirmed"
        )
        return {
            "ok": status == "queued",
            "status": status,
            "message": outcome.get("message", "") if isinstance(outcome, dict) else "",
            "switchSession": new_sid,
            "session": item,
            "tuiSynced": tui_synced,
        }

    res = _post_private(
        owner,
        f"/api/session/{new_sid}/prompt",
        {"text": raw_text, "delivery": "queue", "resume": True},
        timeout=60.0,
    )
    admitted = res.get("data") if isinstance(res, dict) else None
    if (
        isinstance(res, dict)
        and res.get("ok") is True
        and isinstance(admitted, dict)
        and admitted.get("sessionID") == new_sid
        and admitted.get("type") == "user"
        and admitted.get("delivery") == "queue"
    ):
        return {
            "ok": True,
            "status": "queued",
            "switchSession": new_sid,
            "session": item,
            "tuiSynced": tui_synced,
        }
    status = (
        "refused"
        if isinstance(res, dict) and res.get("dispatched") is False
        else "unconfirmed"
    )
    return {
        "ok": False,
        "status": status,
        "switchSession": new_sid,
        "session": item,
        "tuiSynced": tui_synced,
        "message": "Created new session, but prompt delivery could not be confirmed.",
    }
