"""Bounded local client for the opt-in Factory coordinator."""

import json
import os
import re
import socket
import struct
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

if __package__:
    from . import factory_edit, factory_orch_protocol, workspace_service
else:
    import factory_edit
    import factory_orch_protocol
    import workspace_service

WORKSPACE_ID = factory_orch_protocol.WORKSPACE_ID
GENERATION = factory_orch_protocol.GENERATION
REVIEW_REQUEST_KEY = factory_orch_protocol.REQUEST_KEY
REVIEW_WORKFLOW = "diff-review"
REVIEW_WORKFLOW_VERSION = 1
IMPLEMENTATION_WORKFLOW = "python-implementation"
IMPLEMENTATION_WORKFLOW_VERSION = 1
RUN_ID = factory_orch_protocol.RUN_ID
MODEL = factory_orch_protocol.MODEL
TEST_IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
REQUEST_LIMIT = 4096
REPLY_LIMIT = 64 * 1024
STATUS_REPLY_LIMIT = 96 * 1024
VERSION = 1
_STATUS_ACTIONS = {
    "snapshot",
    "configure_review",
    "pause_queue",
    "resume_queue",
    "cancel_run",
    "reconcile_run",
}

ERRORS = {
    "unavailable": "Factory is not available for this workspace.",
    "invalid": "Invalid Factory request.",
    "invalid-edit": "Choose a full commit ID, a relative Python file path, and a bounded edit goal.",
    "unverified": "Factory could not verify the request outcome. Check the run list before retrying.",
    "request-conflict": "This Factory start request key already belongs to different inputs.",
    "receipt-expired": "This Factory start receipt is no longer available. Check the run list before starting another run.",
    "receipt-capacity": "This Factory coordinator has reached its start receipt limit. Check the run list before starting another run.",
    "busy": "The Factory queue is full.",
    "already-serving": "A Factory coordinator already serves this workspace. See 'oc-box factory status'.",
    "owner-gone": "A Factory coordinator still serves this workspace, but the window that started it is closed or not answering, so this is unavailable. See 'oc-box factory status'.",
    "not-found": "No matching Factory run was found in this workspace.",
    "models-required": "Choose a provider/model for each Factory role first.",
    "implementation-models-required": "Choose a provider/model for implementation and each review role.",
    "models-changed": "The displayed Factory review models changed. Review the current models before queuing again.",
    "not-cancellable": "This Factory run is no longer cancellable.",
    "not-reconcilable": "This Factory run does not have a pending outcome to verify.",
    "findings-unavailable": "Factory could not read verified findings for this review step.",
    "models-unavailable": "Factory could not read the active workspace's enabled chat models.",
    "patch-unavailable": "The patch is not available in this Factory coordinator. Check the native sessions for the original results.",
    "not-approvable": "Approval requires a successful independent review and a verified isolated test pass for this patch.",
    "not-testable": "This proposal is not available for testing. Inspect a reviewed proposal and use its exact digest.",
    "not-retirable": "Only proposals with an uncertain outcome can be retired.",
    "digest-mismatch": "The patch digest does not match the candidate. Inspect the proposal before approving it.",
    "storage": "Factory state could not be verified. Stop Factory and inspect the private state before restarting.",
    "orch-unsupported": "This Factory coordinator cannot run the orchestrator. Stop it and start Factory again.",
    "orch-limit": "Factory has as many unfinished, unrecovered or kept runs as it allows. Finish, stop, recover or discard one first.",
    "orch-project-model": "The project's config defines or changes the chosen model's endpoint or key, so Factory will not use it. Choose a model from your own setup.",
    "output-lost": "That check's output was not kept after a restart.",
    "orch-models": "Factory cannot use the chosen models. Choose enabled models that have an API key and whose endpoint and key the project's config does not set.",
    "plan-changed": "The plan changed or no longer waits for approval. Read it again.",
    "request-gone": "That question no longer waits for an answer.",
    "request-hidden": "Not all that answer would allow can be shown, so nothing was allowed. Answer once instead of run, or deny.",
    "agent-finished": "That agent has already finished.",
    "not-stoppable": "This Factory run or agent cannot be stopped or removed now.",
    "not-removable": "Only an applied, discarded, failed or stopped run can be removed. Discard a ready run first, and recover an unfinished apply.",
    "orch-outdated": "The running Factory coordinator is from an older release. Run 'oc-box stop' (it interrupts working runs; runs waiting to be applied carry over), open the workspace again and retry. With no run unfinished, 'oc-box factory shutdown' is enough.",
    "orch-restarted": "Factory restarted while you were deciding, so nothing was sent. Check the run and try again.",
    "shutdown-active": "A Factory run is still working or waiting for you. Let it finish or stop it first.",
    "shutdown-ready": "A run's changes still wait for you. Apply, recover or discard it first.",
    "recover-first": "Recover this run's unfinished apply before discarding it. Discarding now would lose the way to recover your files.",
    "results-loading": "The run's saved results are still loading. Try again in a moment.",
    "head-mismatch": "That commit is not this run's result. Use the one 'oc-box factory show' reports.",
    "not-appliable": "These changes cannot be applied now. Read the run's results.",
    "workspace-stopped": "The workspace container is not running.",
    "owner-required": "Open the workspace with 'oc-box start' first.",
    "ack-required": "Confirm the flagged files and review objections before applying.",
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
    if isinstance(action, str):
        if action in _STATUS_ACTIONS:
            return STATUS_REPLY_LIMIT
        if action in factory_orch_protocol.LARGE_ACTIONS:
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
        # An older coordinator calls every action it does not know invalid.
        if error.code == "invalid" and _lacks_orchestrator(workspace_id, state_root):
            raise FactoryError("orch-unsupported") from None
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


def read_models(box, path, data, *, expected_generation):
    """Read the opted-in live workspace catalog without changing configured models."""
    if __package__:
        from . import factory_native as native
    else:
        import factory_native as native

    if not isinstance(expected_generation, str) or not GENERATION.fullmatch(
        expected_generation
    ):
        raise FactoryError("invalid")
    workspace_id = data["id"]
    state_root = box.state_root()

    def current():
        view = snapshot(workspace_id, state_root=state_root)
        return (
            view is not None
            and view["generation"] == expected_generation
            and "model_catalog" in view["capabilities"]
        )

    if not current():
        raise FactoryError("unavailable")
    try:
        with native.NativeReview(box, path, data) as review:
            models = review.models()
            if not current():
                raise FactoryError("unavailable")
    except native.NativeError:
        raise FactoryError("models-unavailable") from None
    return {
        "workspace_id": workspace_id,
        "generation": expected_generation,
        "models": models,
    }


def new_review_request_key(generation):
    """Make a key for one user-approved start against the displayed generation."""
    if not isinstance(generation, str) or not GENERATION.fullmatch(generation):
        raise FactoryError("invalid")
    return generation + "." + uuid.uuid4().hex


def start_review_workflow(
    workspace_id,
    *,
    base,
    head,
    coder,
    reviewer,
    source,
    request_key,
    expected_generation,
    state_root=None,
):
    """Admit once; repeat the exact key and inputs to resolve a lost reply.

    The envelope generation must always be current. A key from an earlier
    generation can only look up a retained receipt, never admit work. A
    receipt expires after 24 hours or when its run is evicted.
    """
    return _start_workflow(
        workspace_id,
        {
            "workflow": REVIEW_WORKFLOW,
            "workflow_version": REVIEW_WORKFLOW_VERSION,
            "base": base,
            "head": head,
            "coder": coder,
            "reviewer": reviewer,
            "source": source,
        },
        request_key,
        expected_generation,
        state_root,
    )


def start_implementation_workflow(
    workspace_id,
    *,
    base,
    path,
    goal,
    image,
    implementer,
    reviewer,
    independent_reviewer,
    source,
    request_key,
    expected_generation,
    state_root=None,
):
    """Admit one implementation run with a user-selected trusted local image.

    Use a fresh request key for a new goal. Retrying a key resolves the original
    admission and cannot replace its goal, which is not stored in the receipt.
    """
    return _start_workflow(
        workspace_id,
        {
            "workflow": IMPLEMENTATION_WORKFLOW,
            "workflow_version": IMPLEMENTATION_WORKFLOW_VERSION,
            "base": base,
            "path": path,
            "goal": goal,
            "image": image,
            "implementer": implementer,
            "reviewer": reviewer,
            "independent_reviewer": independent_reviewer,
            "source": source,
        },
        request_key,
        expected_generation,
        state_root,
    )


def _start_workflow(workspace_id, inputs, request_key, expected_generation, state_root):
    if (
        not isinstance(request_key, str)
        or not REVIEW_REQUEST_KEY.fullmatch(request_key)
        or not isinstance(expected_generation, str)
        or not GENERATION.fullmatch(expected_generation)
    ):
        raise FactoryError("invalid")
    result = call(
        workspace_id,
        "start_workflow",
        {**inputs, "request_key": request_key},
        state_root=state_root,
        expected_generation=expected_generation,
    )
    if (
        result.keys() != {"run_id"}
        or not isinstance(result["run_id"], str)
        or not RUN_ID.fullmatch(result["run_id"])
    ):
        raise FactoryError("unverified")
    return result


def _readable_review(text):
    """Show an implementation review as its decision and notes, not its JSON."""
    review = factory_edit._reply_object(text)
    if (
        review is None
        or not {"digest", "decision"} <= review.keys()
        or not review.keys() <= {"digest", "decision", "notes"}
        or review["decision"] not in ("approve", "changes-requested")
        or type(review["digest"]) is not str
        or not re.fullmatch(r"[0-9a-f]{64}", review["digest"])
        or type(review.get("notes", "")) is not str
    ):
        return text
    notes = review.get("notes", "").strip()
    return (
        f"Decision: {review['decision']}\nReviewed digest: {review['digest']}"
        + (f"\n\n{notes}" if notes else "")
    )


def read_findings(box, path, data, run_id, role, *, expected_generation):
    """Resolve one completed step and read its native turn without holding the queue."""
    if __package__:
        from . import factory_native as native
    else:
        import factory_native as native

    if not isinstance(expected_generation, str) or not GENERATION.fullmatch(
        expected_generation
    ):
        raise FactoryError("invalid")
    workspace_id = data["id"]
    payload = {"run_id": run_id, "role": role}
    options = {
        "state_root": box.state_root(),
        "expected_generation": expected_generation,
    }
    target = call(workspace_id, "finding_target", payload, **options)
    if (
        target.keys() != {"run_id", "role", "session_id", "message_id", "model"}
        or target["run_id"] != run_id
        or target["role"] != role
        or not native._fits(native._SESSION, target["session_id"])
        or not native._fits(native._MESSAGE, target["message_id"])
        or not native._fits(MODEL, target["model"])
    ):
        raise FactoryError("findings-unavailable")
    try:
        with native.NativeReview(box, path, data) as review:
            text, truncated = review.findings(
                target["session_id"], target["message_id"], target["model"]
            )
            # The row could have been retired, evicted, or replaced while we
            # read it. Only release the result for the same owner and target.
            if call(workspace_id, "finding_target", payload, **options) != target:
                raise FactoryError("findings-unavailable")
    except native.NativeError:
        raise FactoryError("findings-unavailable") from None
    return {
        **payload,
        "session_id": target["session_id"],
        "model": target["model"],
        "text": text,
        "truncated": truncated,
    }
