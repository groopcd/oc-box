"""Bounded local client for the opt-in Factory coordinator."""

import json
import os
import socket
import struct
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

if __package__:
    from . import factory_orch_protocol, workspace_service
else:
    import factory_orch_protocol
    import workspace_service

WORKSPACE_ID = factory_orch_protocol.WORKSPACE_ID
GENERATION = factory_orch_protocol.GENERATION
RUN_ID = factory_orch_protocol.RUN_ID
MODEL = factory_orch_protocol.MODEL
REQUEST_LIMIT = 4096
REPLY_LIMIT = 64 * 1024
STATUS_REPLY_LIMIT = 96 * 1024
VERSION = 1
# Options of a request that a coordinator from before them calls invalid.
NEWER_OPTIONS = {
    "orch_start": ("reviewer2_model", "reviewer_web", "ask_first"),
    "orch_answer": ("via",),
    "orch_message": ("via",),
    "orch_fix": ("comments", "findings"),
}
NEWER_ACTIONS = ("orch_revise",)

ERRORS = {
    "unavailable": "Factory is not available for this workspace.",
    "invalid": "Invalid Factory request.",
    "unverified": "Factory could not verify the request outcome. Check the run list before retrying.",
    "request-conflict": "This Factory start request key already belongs to different inputs.",
    "receipt-expired": "This Factory start receipt is no longer available. Check the run list before starting another run.",
    "receipt-capacity": "This Factory coordinator has reached its start receipt limit. Check the run list before starting another run.",
    "already-serving": "A Factory coordinator already serves this workspace. See 'oc-box factory status'.",
    "owner-gone": "A Factory coordinator still serves this workspace, but the window that started it is closed or not answering, so this is unavailable. See 'oc-box factory status'.",
    "not-found": "No matching Factory run was found in this workspace.",
    "models-unavailable": "Factory could not read the active workspace's enabled chat models.",
    "digest-mismatch": "The patch digest does not match the candidate. Inspect the proposal before approving it.",
    "storage": "Factory state could not be verified. Stop Factory and inspect the private state before restarting.",
    "orch-unsupported": "This Factory coordinator cannot run the orchestrator. Stop it and start Factory again.",
    "orch-limit": "Factory has as many unfinished, unrecovered or kept runs as it allows. Finish, stop, recover or discard one first.",
    "orch-project-model": "The project's config defines or changes the chosen model's endpoint or key, so Factory will not use it. Choose a model from your own setup.",
    "output-lost": "That check's output was not kept after a restart.",
    "orch-models": "Factory cannot use the chosen models. Choose enabled models that have an API key and whose endpoint and key the project's config does not set.",
    "plan-changed": "The plan changed or no longer waits for approval. Read it again.",
    "request-gone": "That question no longer waits for an answer.",
    "answer-required": "Type your answer, or deny to skip the question.",
    "revisions-used": "This plan has had all 5 revisions. Approve it or stop the run.",
    "request-hidden": "'run' is not offered for this request, so nothing was allowed. Answer once, or deny.",
    "request-unreadable": "Not all of this request can be shown, so nothing was allowed. It can only be denied.",
    "request-later": "That question is not shown yet. Answer the ones shown first.",
    "agent-finished": "That agent has already finished.",
    "not-retryable": "That task cannot be retried now. Read the run again.",
    "not-offered": "That is not offered for this run now. Read the run again.",
    "round-mismatch": "The run's rounds are not the ones named. Run 'oc-box factory "
    "show' and use the apply command it prints, with its --round.",
    "message-required": "No check failed and no reviewer asked for changes, so say "
    "what to change.",
    "rounds-used": "This run has had both of its fix rounds.",
    "fix-too-long": "That is too long once its unusual characters are written out, "
    "so it could not be shown whole. Shorten it.",
    "bad-comment": "A comment names a file or line that is not in this result's diff, or a finding that is not in its reviews. Read the result again.",
    "no-rounds-left": "This run has had all 6 rounds, so no more can be started.",
    "not-stoppable": "This Factory run or agent cannot be stopped or removed now.",
    "loss-changed": "The run keeps changes it did not before. Read it again before deleting it.",
    "not-removable": "Only an applied, discarded, failed or stopped run can be removed. Discard a ready run first, and recover an unfinished apply.",
    "orch-outdated": "The running Factory coordinator is from an older release. Run 'oc-box stop' (it interrupts working runs; runs waiting to be applied carry over), open the workspace again and retry. With no run unfinished, 'oc-box factory shutdown' is enough.",
    "orch-restarted": "Factory restarted while you were deciding, so nothing was sent. Check the run and try again.",
    "shutdown-active": "A Factory run is still working or waiting for you. Let it finish or stop it first.",
    "shutdown-ready": "A run's changes still wait for you. Apply, recover or discard it first.",
    "shutdown-kept": "A run whose checks failed still keeps its changes, which cannot be applied. Discard it first.",
    "recover-first": "Recover this run's unfinished apply before discarding it. Discarding now would lose the way to recover your files.",
    "results-loading": "The run's saved results are still loading. Try again in a moment.",
    "head-mismatch": "That commit is not this run's result. Use the one 'oc-box factory show' reports.",
    "apply-outdated": factory_orch_protocol.OUTDATED_TEXT,
    "write-mismatch": "Those are not the changes this run would write. Read the "
    "results again and use the apply command 'oc-box factory show' prints.",
    "not-appliable": "These changes cannot be applied now. Read the run's results.",
    "workspace-stopped": "The workspace container is not running.",
    "owner-required": "Open the workspace with 'oc-box start' first.",
    "ack-required": "Confirm the flagged files, replaced checks, review objections and warnings before applying.",
    "orch-checks": "The workspace's required checks cannot be read, so nothing was started or applied. See 'oc-box factory checks' on the host.",
    "required-limit": "A workspace requires at most 4 checks. Remove one first.",
    "servers-limit": "A workspace gives agents at most 32 local MCP servers. "
    "Remove one first.",
    "services-limit": "The supervisor may open at most 32 services. Remove one first.",
    "checks-changed": "The required checks changed since this run verified its changes, so they cannot be applied. Start a new run, or restore the checks.",
}


class FactoryError(ValueError):
    def __init__(self, code):
        self.code = code if code in ERRORS else "unverified"
        super().__init__(ERRORS[self.code])


def address(workspace_id, *, state_root=None, create=False):
    if not isinstance(workspace_id, str) or not WORKSPACE_ID.fullmatch(workspace_id):
        raise FactoryError("invalid")
    if state_root is None:
        if __package__:
            from .oc_box import state_root
        else:
            from oc_box import state_root

        root = state_root()
    else:
        root = Path(state_root)
    box = SimpleNamespace(state_root=lambda: root, BoxError=FactoryError)
    try:
        live = workspace_service.socket_path(box, {"id": workspace_id}, create=create)
        endpoint = live.with_name("f-" + live.name)
        if len(os.fsencode(endpoint)) >= 108:
            raise FactoryError("unavailable")
        return endpoint
    except (OSError, ValueError):
        raise FactoryError("unavailable") from None


def same_user(stream, *, peer_pid=None):
    pid, uid, _ = struct.unpack(
        "3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    return uid == os.getuid() and (peer_pid is None or pid == peer_pid)


def read_record(stream, limit, *, timeout=1):
    deadline = time.monotonic() + timeout
    line = bytearray()
    while len(line) < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        stream.settimeout(remaining)
        part = stream.recv(min(4096, limit - len(line)))
        if not part:
            break
        line.extend(part)
        if b"\n" in part:
            break
    if not line.endswith(b"\n") or b"\n" in line[:-1]:
        raise FactoryError("invalid")
    value = json.loads(line)
    if not isinstance(value, dict):
        raise FactoryError("invalid")
    return value


def encode_record(value, limit, *, ensure_ascii=True):
    try:
        wire = (
            json.dumps(value, ensure_ascii=ensure_ascii, separators=(",", ":")).encode()
            + b"\n"
        )
    except UnicodeError:
        raise FactoryError("invalid") from None
    if len(wire) > limit:
        raise FactoryError("invalid")
    return wire


def reply_limit(action):
    if action == "snapshot":  # an older coordinator's lists its runs
        return STATUS_REPLY_LIMIT
    if isinstance(action, str) and action in factory_orch_protocol.LARGE_ACTIONS:
        return factory_orch_protocol.LARGE_REPLY_LIMIT
    return REPLY_LIMIT


def call(
    workspace_id, action, payload=None, *, state_root=None, expected_generation=None
):
    """Send one request to the exact workspace's same-user coordinator."""
    return _exchange(
        workspace_id,
        action,
        payload,
        state_root,
        expected_generation,
        REQUEST_LIMIT,
    )


def _exchange(workspace_id, action, payload, state_root, generation, request_limit):
    endpoint = address(workspace_id, state_root=state_root)
    request = {
        "version": VERSION,
        "workspace_id": workspace_id,
        "action": action,
        "payload": {} if payload is None else payload,
    }
    if generation is not None:
        if not isinstance(generation, str) or not GENERATION.fullmatch(generation):
            raise FactoryError("invalid")
        request["generation"] = generation
    wire = encode_record(request, request_limit, ensure_ascii=False)
    dispatched = False
    try:
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(3)
            stream.connect(str(endpoint))
            if not same_user(stream):
                raise FactoryError("unavailable")
            dispatched = True
            stream.sendall(wire)
            response = read_record(stream, reply_limit(action), timeout=3)
    except (OSError, ValueError, RecursionError) as error:
        code = "unverified" if dispatched else "unavailable"
        if isinstance(error, FactoryError) and error.code == "unavailable":
            code = error.code
        raise FactoryError(code) from None
    if (
        response.get("version") != VERSION
        or response.get("workspace_id") != workspace_id
    ):
        raise FactoryError("unverified")
    if isinstance(response.get("error"), str):
        raise FactoryError(response["error"])
    if not isinstance(response.get("data"), dict):
        raise FactoryError("unverified")
    return response["data"]


def orch(workspace_id, action, payload=None, *, state_root=None, generation=None):
    """One validated orchestrator request to the exact workspace's coordinator.

    Writes need the generation of the snapshot the user acted on. After
    ``unverified``, read the run list before sending anything again.
    """
    payload = {} if payload is None else payload
    if not factory_orch_protocol.valid_request(action, payload) or (
        generation is None and action in factory_orch_protocol.WRITE_ACTIONS
    ):
        raise FactoryError("invalid")
    try:
        data = _exchange(
            workspace_id,
            action,
            payload,
            state_root,
            generation,
            factory_orch_protocol.REQUEST_LIMIT,
        )
    except FactoryError as error:
        # One from before these keys calls the request invalid; reading again
        # without the newest of them changes nothing.
        order = ("writes", "messages", "said", "replies", "rounds", "extras")
        newer = next((key for key in order if key in payload), None)
        if error.code == "invalid" and action == "orch_run" and newer:
            fewer = {key: value for key, value in payload.items() if key != newer}
            return orch(
                workspace_id,
                action,
                fewer,
                state_root=state_root,
                generation=generation,
            )
        # An older coordinator calls every action it does not know invalid.
        if error.code == "invalid" and _lacks_orchestrator(workspace_id, state_root):
            raise FactoryError("orch-unsupported") from None
        if (
            error.code == "invalid"
            and _sent(payload)  # not one too large to send at all
            and (
                action in NEWER_ACTIONS
                or any(key in payload for key in NEWER_OPTIONS.get(action, ()))
            )
        ):
            raise FactoryError("orch-outdated") from None
        # It takes a newer action for a legacy one, refused without its window.
        if action in ("orch_delete", "orch_clear") and error.code in (
            "invalid",
            "owner-gone",
        ):
            raise FactoryError("orch-outdated") from None
        raise
    if not factory_orch_protocol.valid_reply(action, data):
        raise FactoryError("unverified")
    if action in ("orch_snapshot", "orch_run") and (
        data["workspace_id"] != workspace_id
        or generation not in (None, data["generation"])
        or (action == "orch_run" and data["run"]["id"] != payload["run_id"])
    ):
        raise FactoryError("unverified")
    return data


def _sent(payload):
    """Whether a request with ``payload`` fits what is sent, its envelope included."""
    size = len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode())
    return size < factory_orch_protocol.REQUEST_LIMIT - 512


def _lacks_orchestrator(workspace_id, state_root):
    view = snapshot(workspace_id, state_root=state_root)
    return (
        view is not None
        and factory_orch_protocol.CAPABILITY not in view["capabilities"]
    )


def snapshot(workspace_id, *, state_root=None):
    """Read Factory state without starting the coordinator or preparing a workspace."""
    try:
        view = call(workspace_id, "snapshot", state_root=state_root)
    except FactoryError:
        return None
    if (
        view.get("ready") is not True
        or view.get("workspace_id") != workspace_id
        or not isinstance(view.get("generation"), str)
        or not GENERATION.fullmatch(view["generation"])
        or not isinstance(view.get("capabilities"), list)
        or not isinstance(view.get("workflows"), list)
        or not isinstance(view.get("runs"), list)
    ):
        return None
    return view


def why_unavailable(workspace_id, *, state_root=None):
    """The error to report where there is no ``snapshot``. Only reads."""
    try:
        call(workspace_id, "snapshot", state_root=state_root)
    except FactoryError as error:
        return error
    return FactoryError("unavailable")


def new_review_request_key(generation):
    """Make a key for one user-approved start against the displayed generation."""
    if not isinstance(generation, str) or not GENERATION.fullmatch(generation):
        raise FactoryError("invalid")
    return generation + "." + uuid.uuid4().hex
