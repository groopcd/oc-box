"""Studio's Factory orchestrator view: the host side.

The browser's signed requests reach this workspace's coordinator only through the
validated client. Nothing is retried. A write whose reply was lost is reported as
unconfirmed, and one that was never sent as refused.

Every string in a reply that came from the coordinator is untrusted plain text.
"""

import json

if __package__:
    from . import factory_orch_protocol as protocol
else:
    import factory_orch_protocol as protocol


_PAGES = ("orch_models", "orch_diff", "orch_output", "orch_transcript")
# Studio never shuts the coordinator down, and has no control to remove runs.
_HOST_ONLY = ("orch_shutdown", "orch_delete", "orch_clear")
_WRITES = tuple(a for a in protocol.WRITE_ACTIONS if a not in _HOST_ONLY)
_TYPED = ("goal", "message", "text")


def _request(text, workspace_id):
    """The browser's envelope. Only a first ``view`` may not name the workspace."""
    try:
        request = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if (
        type(request) is not dict
        or request.keys() != {"workspace_id", "action", "generation", "payload"}
        or type(request["action"]) is not str
        or request["workspace_id"]
        not in ((workspace_id, "") if request["action"] == "view" else (workspace_id,))
        or type(generation := request["generation"]) is not str
        or (generation and not protocol.GENERATION.fullmatch(generation))
        or type(request["payload"]) is not dict
    ):
        return None
    return request["action"], generation or None, request["payload"]


def _refusal(error):
    return {"status": "refused", "code": error.code, "message": str(error)}


def _words(run):
    """The shared fixed wording for one run, so the browser holds no copy of it."""
    result = run["result"] or {}
    apply = result.get("apply", {})
    reason = protocol.REASON_TEXT.get(run["reason"], "")
    if run["reason"] in ("budget", "checks"):
        reason = run["summary"]  # names whose limit it was, or the failed checks
    kept = protocol.keeps_work(run)
    setup = (run.get("plan") or {}).get("setup")
    option = [protocol.SYSTEM_INSTALLS_TEXT] if run.get("system_installs") else []
    return {
        "reason": reason,
        # Set only for a failed run whose work stays until it is discarded.
        "kept": protocol.kept_text(run) if kept else "",
        "warnings": [protocol.WARNING_TEXT[name] for name in run["warnings"]] + option,
        "blockers": [protocol.BLOCKER_TEXT[name] for name in apply.get("blockers", ())],
        "network": protocol.NETWORK_WARNING,
        "attempts": protocol.ATTEMPTS,
        "retry_warning": protocol.RETRY_WARNING,
        "fix": protocol.FIX_TEXT,
        "move": protocol.MOVE_TEXT,
        "verify": protocol.VERIFY_TEXT,
        "not_tested": protocol.NOT_TESTED_TEXT,
        "asked_title": protocol.ASKED_TEXT,
        "unused": protocol.UNUSED_TEXT,
        "dropped": protocol.DROPPED_TEXT,
        "check_replaced": protocol.CHECK_REPLACED_TEXT,
        "check_restored": protocol.CHECK_RESTORED_TEXT,
        "check_lost": protocol.CHECK_LOST_TEXT,
        "conflicts": (
            f"Conflicts, {protocol.conflict_outcome(run)}"
            if result.get("conflicts")
            else ""
        ),
        "setup": protocol.setup_sections(setup) if setup else [],
        "details_lost": (
            protocol.DETAILS_LOST_TEXT if result.get("details_lost") else ""
        ),
        # Which answers each question can take: not all of it may be showable.
        "answers": {
            request["id"]: protocol.request_answers(request)
            for request in run["requests"]
        },
        # How to word a request for a package or service.
        "asked": {
            request["id"]: {
                "title": protocol.REQUEST_WORDS.get(
                    request["action"], "asks for something"
                ),
                "warning": protocol.REQUEST_WARNINGS.get(request["action"], ""),
            }
            for request in run["requests"]
            if request["kind"] in protocol.ASKED_KINDS
        },
    }


def _sandbox_text(code):
    if __package__:
        from .factory_sandbox import REASONS
    else:
        from factory_sandbox import REASONS
    return REASONS[code]


def _stopped(client, path):
    """No coordinator listens. Listing what it saved starts and changes nothing."""
    if __package__:
        from . import factory_orch_daemon
    else:
        import factory_orch_daemon
    try:
        return {"status": "stopped", "saved": factory_orch_daemon.saved_runs(path)}
    except client.FactoryError as error:
        return {"status": "stopped", "saved": [], "message": str(error)}


def _view(client, state_root, path, workspace_id, generation, payload):
    """The run list, and the selected run unless the browser already has it."""
    run_id, revision = payload.get("run_id"), payload.get("revision")
    try:
        snapshot = client.orch(workspace_id, "orch_snapshot", state_root=state_root)
    except client.FactoryError as error:
        if error.code == "unavailable":  # no coordinator is listening
            return _stopped(client, path)
        return {**_refusal(error), "status": error.code}
    view = {
        "status": "ready",
        "snapshot": snapshot,
        "sandbox": (
            _sandbox_text(snapshot["unavailable"]) if snapshot["unavailable"] else ""
        ),
        "run": None,
        "unchanged": False,
        "words": None,
    }
    row = next((row for row in snapshot["runs"] if row["id"] == run_id), None)
    if row is None:
        return view
    if generation == snapshot["generation"] and revision == row["revision"]:
        return {**view, "unchanged": True}
    try:
        run = client.orch(
            workspace_id,
            "orch_run",
            {"run_id": run_id, "extras": True, "rounds": True},
            state_root=state_root,
            generation=snapshot["generation"],
        )["run"]
    except client.FactoryError as error:
        return {**view, "error": str(error)}  # the list stands; the detail is missing
    return {**view, "run": run, "words": _words(run)}


def read(client, state_root, path, workspace_id, text):
    """Answer one read from the orchestrator view. ``path`` is workspace.json."""
    request = _request(text, workspace_id)
    if request is None:
        return {"status": "refused"}
    action, generation, payload = request
    if not callable(getattr(client, "orch", None)):
        return {"status": "orch-unsupported", "workspace_id": workspace_id}
    if action == "view":
        view = _view(client, state_root, path, workspace_id, generation, payload)
        return {**view, "workspace_id": workspace_id}
    if action not in _PAGES or generation is None:
        return {"status": "refused"}
    try:
        data = client.orch(
            workspace_id,
            action,
            payload,
            state_root=state_root,
            generation=generation,
        )
    except client.FactoryError as error:
        return _refusal(error)
    return {"status": "ok", "data": data}


def write(client, box, path, data, workspace_id, text):
    """Carry out one explicit user action, at most once."""
    request = _request(text, workspace_id)
    if request is None or not callable(getattr(client, "orch", None)):
        return {"status": "refused"}
    action, generation, payload = request
    if action != "connect" and (action not in _WRITES or generation is None):
        return {"status": "refused"}
    payload = {
        key: protocol.normalize(value)
        if key in _TYPED and isinstance(value, str)
        else value
        for key, value in payload.items()
    }
    if __package__:
        from . import factory_orch_daemon
    else:
        import factory_orch_daemon
    state_root = box.state_root()
    try:
        # Every write is an explicit user action, so it may start the coordinator.
        factory_orch_daemon.ensure(box, path, data)
        if action == "connect":
            return {"status": "ok"}
        snapshot = client.orch(workspace_id, "orch_snapshot", state_root=state_root)
        if snapshot["generation"] != generation:
            return {"status": "changed"}
    except client.FactoryError as error:
        return _refusal(error)  # nothing was asked to change a run
    if action == "orch_start":
        payload["source"] = "studio"
    try:
        reply = client.orch(
            workspace_id,
            action,
            payload,
            state_root=state_root,
            generation=generation,
        )
    except client.FactoryError as error:
        if error.code == "unverified":
            return {"status": "unconfirmed", "message": str(error)}
        return _refusal(error)
    return {"status": "ok", "data": reply}
