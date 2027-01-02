"""Studio's Factory orchestrator view: the host side.

The browser's signed requests reach this workspace's coordinator only through the
validated client. Nothing is retried. A write whose reply was lost is reported as
unconfirmed, and one that was never sent as refused.

``access`` says where the launch may be used from. ``"local"`` may do what Studio
offers; anything else is treated as ``"remote"`` (``web --ssh``): it follows and
steers runs, which includes answering a planner's question, while applying,
recovering, discarding, deleting and starting wait for the computer that runs
oc-box. This is checked here, not only in the page. It limits this view, not what
the rest of full Studio can do in the workspace.

Every string in a reply that came from the coordinator is untrusted plain text.
"""

import json

if __package__:
    from . import factory_orch_protocol as protocol
else:
    import factory_orch_protocol as protocol


_PAGES = ("orch_models", "orch_diff", "orch_output", "orch_transcript")
# Studio never shuts the coordinator down, and has no control to clear runs.
_HOST_ONLY = ("orch_shutdown", "orch_clear")
_WRITES = tuple(a for a in protocol.WRITE_ACTIONS if a not in _HOST_ONLY)
_TYPED = ("goal", "message", "text", "comment")
# The writes of a remote launch. Everything else, and starting the coordinator,
# is refused: a list of its own, so that a new action is not offered by itself.
_REMOTE_WRITES = (
    "orch_approve",
    "orch_answer",
    "orch_message",
    "orch_stop_agent",
    "orch_stop",
    "orch_pause",
    "orch_resume",
)
HOST_ONLY_TEXT = "Over SSH, do this on the computer that runs oc-box."
DENY_ONLY_TEXT = (
    "Over SSH this can only be denied. Approve it on the computer that runs oc-box."
)


def remote_answers(kind, action):
    """What a remote launch may answer a question with: never "for this run",
    and no root install, local service or website. A Python or npm package may be
    approved, which as everywhere covers the rest of the run. A planner's
    question is answered in words that become part of the goal, so whoever can
    use the view can steer planning with them."""
    packaged = kind == "package" and action in ("python", "npm")
    if packaged or kind in ("permission", "question"):
        return ("once", "deny")
    return ("deny",)


def _answers(request, remote):
    answers = protocol.request_answers(request)
    if not remote:
        return answers
    allowed = remote_answers(request["kind"], request["action"])
    return tuple(answer for answer in answers if answer in allowed)


def _host_only():
    return {"status": "refused", "code": "host-only", "message": HOST_ONLY_TEXT}


def _typed(key, value):
    """Typed text, tidied before it is validated."""
    if key in _TYPED and isinstance(value, str):
        return protocol.normalize(value)
    if key == "comments" and isinstance(value, list):
        return [
            {**item, "text": protocol.normalize(item["text"])}
            if isinstance(item, dict) and isinstance(item.get("text"), str)
            else item
            for item in value
        ]
    return value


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


def _words(run, remote=False):
    """The shared fixed wording for one run, so the browser holds no copy of it."""
    result = run["result"] or {}
    apply = result.get("apply", {})
    reason = protocol.REASON_TEXT.get(run["reason"], "")
    if run["reason"] in ("budget", "checks"):
        reason = run["summary"]  # names whose limit it was, or the failed checks
    kept = protocol.keeps_work(run)
    setup = (run.get("plan") or {}).get("setup")
    option = [protocol.SYSTEM_INSTALLS_TEXT] if run.get("system_installs") else []
    if second := (run.get("models") or {}).get("reviewer2"):
        option.append(f"Second reviewer: {second}. {protocol.REVIEWER2_TEXT}")
    if run.get("reviewer_web"):
        option.append(protocol.REVIEWER_WEB_TEXT)
    listed = {"state": run.get("state"), "recoverable": run.get("recoverable")}
    return {
        "reason": reason,
        # Set only for a failed run whose work stays until it is discarded.
        "kept": protocol.kept_text(run) if kept else "",
        "keeps": bool(kept),
        # Set only where this launch may delete the run.
        "delete": (
            protocol.delete_text(run)
            if not remote and protocol.removable(listed)
            else ""
        ),
        "warnings": [protocol.WARNING_TEXT[name] for name in run["warnings"]]
        + option
        + (
            [f"{protocol.CRLF_TEXT} {', '.join(result['crlf'])}"]
            if result.get("crlf")
            else []
        ),
        "blockers": [protocol.BLOCKER_TEXT[name] for name in apply.get("blockers", ())]
        + (
            [protocol.OUTDATED_TEXT]
            if run.get("state") == "ready" and result and "write_set" not in result
            else []
        ),
        # Above the box that accepts it, only where apply asks for that.
        "unprotected": (
            protocol.NEEDS_TEXT["unprotected"]
            if "unprotected" in apply.get("needs", ())
            else ""
        ),
        # Over and under the paths a recovery named.
        "unrestored": list(protocol.unrestored_notes(run) or ("", "", "")),
        "network": protocol.NETWORK_WARNING,
        "attempts": protocol.ATTEMPTS,
        "retry_warning": protocol.RETRY_WARNING,
        "fix": protocol.FIX_TEXT,
        "move": protocol.MOVE_TEXT,
        "verify": protocol.VERIFY_TEXT,
        "not_tested": protocol.NOT_TESTED_TEXT,
        "said_title": protocol.SAID_TEXT,
        "asked_title": protocol.ASKED_TEXT,
        "unused": protocol.UNUSED_TEXT,
        "dropped": protocol.DROPPED_TEXT,
        "check_replaced": protocol.CHECK_REPLACED_TEXT,
        "check_restored": protocol.CHECK_RESTORED_TEXT,
        "check_lost": protocol.CHECK_LOST_TEXT,
        "check_dropped": protocol.CHECK_DROPPED_TEXT,
        "required": protocol.REQUIRED_TEXT,
        "required_fails": protocol.REQUIRED_FAILS_TEXT,
        "replies": protocol.REPLIES_TEXT,
        "conflicts": (
            f"Conflicts, {protocol.conflict_outcome(run)}"
            if result.get("conflicts")
            else ""
        ),
        "setup": protocol.setup_sections(setup) if setup else [],
        # Where the details are not those of the run: gone, or read from a report.
        "details_lost": (
            protocol.DETAILS_LOST_TEXT
            if result.get("details_lost")
            else protocol.FROM_REPORT_TEXT
            if result.get("from_report")
            else ""
        ),
        # Which answers each question can take: not all of it may be showable.
        "answers": {
            request["id"]: _answers(request, remote) for request in run["requests"]
        },
        # Why a remote launch is offered fewer.
        "deny_only": {
            request["id"]: DENY_ONLY_TEXT
            for request in run["requests"]
            if remote
            and "once" in protocol.request_answers(request)
            and "once" not in _answers(request, remote)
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


def _view(client, state_root, path, workspace_id, generation, payload, remote):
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
        # Wording of the start form, which shows before any run.
        "form": {
            "reviewer2": protocol.REVIEWER2_TEXT,
            "reviewer_web": protocol.REVIEWER_WEB_TEXT,
        },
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
            {
                "run_id": run_id,
                "extras": True,
                "rounds": True,
                "replies": True,
                "said": True,
                "messages": True,
                "writes": True,
            },
            state_root=state_root,
            generation=snapshot["generation"],
        )["run"]
    except client.FactoryError as error:
        return {**view, "error": str(error)}  # the list stands; the detail is missing
    return {**view, "run": run, "words": _words(run, remote)}


def read(client, state_root, path, workspace_id, text, *, access):
    """Answer one read from the orchestrator view. ``path`` is workspace.json."""
    request = _request(text, workspace_id)
    if request is None:
        return {"status": "refused"}
    action, generation, payload = request
    remote = access != "local"
    if not callable(getattr(client, "orch", None)):
        return {"status": "orch-unsupported", "workspace_id": workspace_id}
    if action == "view":
        view = _view(
            client, state_root, path, workspace_id, generation, payload, remote
        )
        return {**view, "workspace_id": workspace_id, "remote": remote}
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


def _refuse_remote_answer(client, state_root, workspace_id, generation, payload):
    """Why a remote launch may not send this answer, or None. The question is
    read from the coordinator, so that the page cannot say what it asks."""
    if not protocol.valid_request("orch_answer", payload):
        return {"status": "refused"}
    if payload["answer"] == "deny":  # it allows nothing, whatever was asked
        return None
    run = client.orch(
        workspace_id,
        "orch_run",
        {"run_id": payload["run_id"]},
        state_root=state_root,
        generation=generation,
    )["run"]
    asked = next(
        (item for item in run["requests"] if item["id"] == payload["request_id"]), None
    )
    if asked is None:
        return _refusal(client.FactoryError("request-gone"))
    if payload["answer"] not in _answers(asked, True):
        return _host_only()
    return None


def write(client, box, path, data, workspace_id, text, *, access):
    """Carry out one explicit user action, at most once."""
    request = _request(text, workspace_id)
    if request is None or not callable(getattr(client, "orch", None)):
        return {"status": "refused"}
    action, generation, payload = request
    remote = access != "local"
    if action != "connect" and (action not in _WRITES or generation is None):
        return {"status": "refused"}
    if remote and action not in _REMOTE_WRITES:
        return _host_only()
    payload = {key: _typed(key, value) for key, value in payload.items()}
    payload.pop("via", None)  # this launch says where it came from, not the page
    if __package__:
        from . import factory_orch_daemon
    else:
        import factory_orch_daemon
    state_root = box.state_root()
    try:
        # Every local write is an explicit user action, so it may start the
        # coordinator. A remote one never starts it.
        if not remote:
            factory_orch_daemon.ensure(box, path, data)
        if action == "connect":
            return {"status": "ok"}
        snapshot = client.orch(workspace_id, "orch_snapshot", state_root=state_root)
        if snapshot["generation"] != generation:
            return {"status": "changed"}
        if remote and action == "orch_answer":
            refused = _refuse_remote_answer(
                client, state_root, workspace_id, generation, payload
            )
            if refused:
                return refused
    except client.FactoryError as error:
        return _refusal(error)  # nothing was asked to change a run
    if action == "orch_start":
        payload["source"] = "studio"
    if remote and action in ("orch_answer", "orch_message"):
        payload["via"] = "ssh"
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
