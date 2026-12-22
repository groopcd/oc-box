"""Host CLI for the explicitly launched Factory coordinator."""

import argparse
import json
import os
from pathlib import Path
import re
import sys
import termios

if __package__:
    from . import factory_edit
else:
    import factory_edit


_ACTIONS = {
    "configure": "configure_review",
    "start-review": "start_review",
    "propose-edit": "start_edit",
    "inspect-edit": "inspect_edit",
    "test-edit": "test_edit",
    "approve-edit": "approve_edit",
    "retire-edit": "retire_edit",
    "cancel": "cancel_run",
    "reconcile": "reconcile_run",
    "pause": "pause_queue",
    "resume": "resume_queue",
}
_RUN_ACTIONS = {
    "cancel",
    "reconcile",
    "findings",
    "inspect-edit",
    "test-edit",
    "approve-edit",
    "retire-edit",
}
_DIGEST_ACTIONS = {"test-edit", "approve-edit"}
_IMPLEMENTATION_ROLES = ("implementer", "reviewer", "independent_reviewer")
_FULL_COMMIT = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
_SHA256 = re.compile(r"[a-f0-9]{64}")
_IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
_EDIT_STATES = (
    "awaiting_test",
    "test_queued",
    "testing",
    "test_failed",
    "awaiting_approval",
    "changes_requested",
    "approved",
)
_GOAL_LIMIT = 1024
_RUN_REASONS = {
    "admission": "Review could not be submitted",
    "capture": "Diff could not be captured",
    "interrupted": "Review work was interrupted",
    "outcome": "Review result could not be verified",
    "deadline": "Review exceeded its deadline",
}
_IMPLEMENTATION_REASONS = {
    "admission": "Implementation stage could not be submitted",
    "capture": "Pinned source could not be read",
    "interrupted": "Implementation was interrupted",
    "outcome": "Implementation result could not be verified",
    "deadline": "Implementation exceeded its deadline",
    "candidate": "Candidate could not be validated",
    "artifact": "Sealed candidate is unavailable",
    "test": "Isolated tests did not pass",
}
# The tested code writes its own report, so a pass is not independent proof.
_SELF_REPORTED = "The test result is self-reported, so read the patch before approving"


def parser():
    result = argparse.ArgumentParser(
        prog="oc-box factory",
        description="Manage opt-in Factory reviews, Python implementation runs and edit proposals for a registered workspace. Queued work needs a running coordinator, from 'oc-box factory serve' or from 'oc-box start --factory' (only on the launch that starts the workspace).",
        allow_abbrev=False,
    )
    commands = result.add_subparsers(dest="action", required=True, metavar="ACTION")

    def command(name, description):
        sub = commands.add_parser(
            name,
            help=description,
            description=description,
            allow_abbrev=False,
        )
        selectors = sub.add_mutually_exclusive_group()
        selectors.add_argument(
            "--project",
            type=Path,
            metavar="PATH",
            help="registered project (default: current directory)",
        )
        selectors.add_argument(
            "--workspace", metavar="ID", help="registered workspace ID"
        )
        return sub

    def model_options(sub, roles=("coder", "reviewer")):
        sub.add_argument("--model", metavar="MODEL", help="default model for all roles")
        for role in roles:
            sub.add_argument(
                "--" + role.replace("_", "-"),
                metavar="MODEL",
                help=role.replace("_", " ")
                + " override as provider/model or provider/model#variant",
            )

    def run_command(name, description):
        sub = command(name, description)
        sub.add_argument("run_id", metavar="RUN_ID", help="Factory run ID")
        return sub

    command(
        "serve",
        "Run Factory in the foreground for an already-running private V2 workspace.",
    )
    status = command(
        "status", "Show current Factory status without launching anything."
    )
    status.add_argument(
        "--json", action="store_true", help="emit one bounded status object"
    )
    catalog = command("models", "List the active workspace's enabled chat models.")
    catalog.add_argument(
        "--json", action="store_true", help="emit the bounded model catalog"
    )
    model_options(command("configure", "Save the default review model assignments."))
    start = command(
        "start-review", "Queue a diff review with two independent sessions."
    )
    start.add_argument(
        "--base", metavar="REVISION", required=True, help="base Git revision"
    )
    start.add_argument(
        "--head", metavar="REVISION", required=True, help="head Git revision"
    )
    model_options(start)
    findings = run_command("findings", "Read one completed Factory review's findings.")
    findings.add_argument(
        "--role", required=True, choices=("coder", "reviewer", "independent_reviewer")
    )
    implementation = command(
        "implement",
        "Run the bounded Python plan, implementation, review and test workflow. Read the goal from stdin (up to 1024 UTF-8 bytes).",
    )
    implementation.add_argument(
        "--base", metavar="FULL_COMMIT", required=True, help="full base Git commit ID"
    )
    implementation.add_argument(
        "--path",
        metavar="FILE",
        required=True,
        help="committed .py file to change (repository-relative, up to 12288 bytes)",
    )
    implementation.add_argument(
        "--image",
        metavar="sha256:IMAGE_ID",
        required=True,
        help="trusted local Podman image content ID; the image needs /usr/bin/python3",
    )
    model_options(implementation, _IMPLEMENTATION_ROLES)
    propose = command(
        "propose-edit",
        "Queue a proposal for one pinned Python file. Read the goal from stdin (up to 1024 UTF-8 bytes).",
    )
    propose.add_argument(
        "--base", metavar="FULL_COMMIT", required=True, help="full base Git commit ID"
    )
    propose.add_argument(
        "--path", metavar="FILE", required=True, help="repository-relative Python file"
    )
    model_options(propose)
    run_command(
        "inspect-edit",
        "Print one verified proposal patch to stdout and its SHA-256 digest and state to stderr.",
    )
    test = run_command(
        "test-edit",
        "Queue the fixed Python tests for one proposal digest in a local rootless Podman container.",
    )
    approve = run_command(
        "approve-edit",
        "Approve a proposal by its exact digest after it passes testing. Leave the patch unapplied. "
        + _SELF_REPORTED
        + ".",
    )
    for sub in (test, approve):
        sub.add_argument(
            "--digest",
            metavar="SHA256",
            required=True,
            help="exact lowercase SHA-256 from inspect-edit",
        )
    test.add_argument(
        "--image",
        metavar="sha256:IMAGE_ID",
        required=True,
        help="already-local Podman image content ID (sha256: and 64 lowercase hex characters)",
    )
    run_command(
        "retire-edit",
        "Retire the record of an uncertain proposal without changing its native sessions.",
    )
    run_command("cancel", "Request cancellation of a specific run.")
    run_command(
        "reconcile",
        "Request verification of an uncertain run without repeating admission.",
    )
    command("pause", "Pause the Factory queue.")
    command("resume", "Resume the Factory queue.")
    bridge = command(
        "bridge",
        "Temporarily expose Factory tools to one existing native V2 root session.",
    )
    bridge.add_argument(
        "--session",
        metavar="ID",
        required=True,
        help="explicit native caller session ID",
    )
    bridge.add_argument(
        "--base",
        metavar="COMMIT",
        help="base full commit ID (with --head, authorize one review)",
    )
    bridge.add_argument(
        "--head",
        metavar="COMMIT",
        help="head full commit ID (with --base, authorize one review)",
    )
    return result


def _read_goal(box):
    try:
        stream = sys.stdin
        if stream.isatty():
            fd = stream.fileno()
            attributes = termios.tcgetattr(fd)
            private = attributes.copy()
            private[3] = (private[3] | termios.ICANON) & ~(
                termios.ECHO | termios.ECHONL
            )
            termios.tcsetattr(fd, termios.TCSAFLUSH, private)
            try:
                print(
                    "Enter the Factory goal on one line (input hidden):",
                    file=sys.stderr,
                    flush=True,
                )
                raw = stream.buffer.readline(_GOAL_LIMIT + 2).removesuffix(b"\n")
            finally:
                termios.tcsetattr(fd, termios.TCSAFLUSH, attributes)
                print(file=sys.stderr)
        else:
            raw = stream.buffer.read(_GOAL_LIMIT + 1)
        goal = raw.decode("utf-8") if len(raw) <= _GOAL_LIMIT else ""
    except (OSError, UnicodeError, termios.error):
        raise box.BoxError("Factory could not read a UTF-8 goal from stdin.") from None
    if not factory_edit.valid_goal(goal):
        raise box.BoxError(
            "Supply a non-empty, printable Factory goal of up to 1024 UTF-8 bytes on stdin."
        )
    return goal


def _show_patch(client, run_id, reply):
    if (
        not isinstance(reply, dict)
        or reply.keys() != {"run_id", "base", "path", "digest", "patch", "state"}
        or reply["run_id"] != run_id
    ):
        raise client.FactoryError("unverified")
    base, path, digest, patch, state = (
        reply[key] for key in ("base", "path", "digest", "patch", "state")
    )
    if (
        not isinstance(base, str)
        or not _FULL_COMMIT.fullmatch(base)
        or not factory_edit.valid_path(path)
        or not isinstance(digest, str)
        or not _SHA256.fullmatch(digest)
        or not isinstance(patch, str)
        or not patch
        or not all(char.isprintable() or char in "\t\n" for char in patch)
        or state not in _EDIT_STATES
    ):
        raise client.FactoryError("unverified")
    # Match the coordinator's versioned digest of the pinned edit, not a hash
    # of the diff alone. The stdout bytes remain exactly the received patch.
    if factory_edit.patch_digest(base, path, patch) != digest:
        raise client.FactoryError("unverified")
    sys.stdout.buffer.write(patch.encode("utf-8"))
    sys.stdout.buffer.flush()
    print(f"Factory proposal: {state}; SHA-256: {digest}", file=sys.stderr)


def _show_status(client, workspace_id, state_root, *, as_json):
    view = client.snapshot(workspace_id, state_root=state_root)
    if view is None:
        view = {
            "workspace_id": workspace_id,
            "ready": False,
            "paused": None,
            "capabilities": [],
            "workflows": [],
            "runs": [],
        }
    if as_json:
        print(json.dumps(view, ensure_ascii=True, separators=(",", ":")))
    elif not view["ready"]:
        print(
            "Factory is unavailable for this workspace. See 'oc-box factory serve --help'."
        )
    else:
        print("Factory queue: " + ("paused" if view["paused"] else "ready"))
        for workflow in view["workflows"]:
            if workflow.get("id") == client.IMPLEMENTATION_WORKFLOW:
                print(f"{workflow['label']}: models chosen per run")
                continue
            models = workflow["models"]
            print(
                workflow["label"]
                + ": "
                + (
                    ", ".join(
                        f"{role}={models[role]}"
                        for role in ("coder", "reviewer")
                        if role in models
                    )
                    or "models not configured"
                )
            )
        for run in view["runs"]:
            print(f"{run['id']}  {run['state']}  {run['label']}")
            for step in run["steps"]:
                native = "  " + step["session_id"] if step.get("session_id") else ""
                print(f"  {step['label']} ({step['model']}): {step['state']}{native}")
            if result := run.get("test_result"):
                print(f"  Run isolated Python tests: {result}")
            reasons = _RUN_REASONS
            if run.get("workflow") == client.IMPLEMENTATION_WORKFLOW:
                reasons = _IMPLEMENTATION_REASONS
            if reason := reasons.get(run.get("reason")):
                print(f"  Reason: {reason}")
            if run["state"] == "awaiting_approval":
                print(f"  {_SELF_REPORTED}: oc-box factory inspect-edit {run['id']}")


def cli(box, arguments):
    argument_parser = parser()
    args, unexpected = argument_parser.parse_known_args(arguments)
    action = args.action
    if unexpected:
        if action in ("propose-edit", "implement"):
            argument_parser.error(
                "Unexpected arguments; supply the Factory goal on stdin."
            )
        if action == "test-edit":
            argument_parser.error(
                "Unexpected arguments; Factory runs fixed Python tests."
            )
        argument_parser.error("unrecognized arguments: " + " ".join(unexpected))
    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise box.BoxError("Run 'oc-box factory' from a host terminal.")

    if __package__:
        from . import factory_client
    else:
        import factory_client

    default_model = getattr(args, "model", None)
    roles = _IMPLEMENTATION_ROLES if action == "implement" else ("coder", "reviewer")
    models = {}
    for role in roles:
        value = getattr(args, role, None)
        if value is None:
            value = default_model
        if value is not None:
            models[role] = value
    if any(not factory_client.MODEL.fullmatch(value) for value in models.values()):
        raise box.BoxError(
            "Choose a model as provider/model or provider/model#variant."
        )
    if action in _RUN_ACTIONS and not factory_client.RUN_ID.fullmatch(args.run_id):
        raise box.BoxError("Invalid Factory run ID.")
    if action in _DIGEST_ACTIONS and not _SHA256.fullmatch(args.digest):
        raise box.BoxError(
            "Pass the exact SHA-256 digest from 'oc-box factory inspect-edit'."
        )
    if action == "test-edit" and not _IMAGE_ID.fullmatch(args.image):
        raise box.BoxError(
            "Pass --image as a local Podman image content ID: 'sha256:' "
            "followed by 64 lowercase hex characters."
        )
    if action in ("propose-edit", "implement"):
        if not _FULL_COMMIT.fullmatch(args.base):
            raise box.BoxError(
                "A Factory edit proposal requires --base as a full commit ID."
            )
        if not factory_edit.valid_path(args.path):
            raise box.BoxError(
                "A Factory edit proposal requires --path as a repository-relative Python file."
            )
    if action == "implement":
        if models.keys() != set(_IMPLEMENTATION_ROLES):
            raise box.BoxError(
                "Use --model for all roles or choose a model for each role."
            )
        if not _IMAGE_ID.fullmatch(args.image):
            raise box.BoxError(
                "Pass an already-local trusted image as sha256:IMAGE_ID."
            )
    if action == "bridge" and (args.base is not None or args.head is not None):
        if not all(
            _FULL_COMMIT.fullmatch(value or "") for value in (args.base, args.head)
        ) or len(args.base) != len(args.head):
            raise box.BoxError(
                "A Factory bridge review requires both --base and --head as full commit IDs of the same length."
            )

    try:
        path, data = box.find_workspace(args.project, args.workspace)
        if path is None or not isinstance(data, dict):
            raise box.BoxError("Factory requires a registered workspace.")
        workspace_id = data.get("id")
        if not isinstance(
            workspace_id, str
        ) or not factory_client.WORKSPACE_ID.fullmatch(workspace_id):
            raise box.BoxError("Invalid Factory workspace registration.")

        if action == "status":
            _show_status(
                factory_client, workspace_id, box.state_root(), as_json=args.json
            )
        elif action == "models":
            view = factory_client.snapshot(workspace_id, state_root=box.state_root())
            if view is None:
                raise factory_client.FactoryError("unavailable")
            catalog = factory_client.read_models(
                box, path, data, expected_generation=view["generation"]
            )
            if args.json:
                print(json.dumps(catalog, ensure_ascii=True, separators=(",", ":")))
            else:
                for item in catalog["models"]:
                    print(f"{item['model']}  {item['label']}")
                if not catalog["models"]:
                    print("No enabled chat models in this workspace.")
        elif action == "implement":
            state_root = box.state_root()
            view = factory_client.snapshot(workspace_id, state_root=state_root)
            if view is None or not any(
                workflow.get("id") == factory_client.IMPLEMENTATION_WORKFLOW
                and workflow.get("version")
                == factory_client.IMPLEMENTATION_WORKFLOW_VERSION
                for workflow in view["workflows"]
                if isinstance(workflow, dict)
            ):
                raise factory_client.FactoryError("unavailable")
            generation = view["generation"]
            reply = factory_client.start_implementation_workflow(
                workspace_id,
                base=args.base,
                path=args.path,
                image=args.image,
                source="cli",
                goal=_read_goal(box),
                **models,
                request_key=factory_client.new_review_request_key(generation),
                expected_generation=generation,
                state_root=state_root,
            )
            print(f"Factory implementation queued: {reply['run_id']}")
        elif action == "findings":
            view = factory_client.snapshot(workspace_id, state_root=box.state_root())
            if view is None:
                raise factory_client.FactoryError("unavailable")
            result = factory_client.read_findings(
                box,
                path,
                data,
                args.run_id,
                args.role,
                expected_generation=view["generation"],
            )
            print(result["text"])
            if result["truncated"]:
                print(
                    f"Factory findings clipped; see native session {result['session_id']} for the full review.",
                    file=sys.stderr,
                )
        elif action == "serve":
            if __package__:
                from . import factory_service
            else:
                import factory_service
            print(
                "Starting Factory in the foreground. Check 'oc-box factory status' for readiness.",
                flush=True,
            )
            factory_service.serve(box, path, data)
        elif action == "bridge":
            if __package__:
                from . import factory_mcp
            else:
                import factory_mcp
            factory_mcp.bridge(
                box, path, data, args.session, base=args.base, head=args.head
            )
        else:
            payload = models
            if action == "start-review":
                payload.update(base=args.base, head=args.head)
            elif action == "propose-edit":
                payload.update(base=args.base, path=args.path, goal=_read_goal(box))
            elif action in _RUN_ACTIONS:
                payload = {"run_id": args.run_id}
                if action in _DIGEST_ACTIONS:
                    payload["digest"] = args.digest
                if action == "test-edit":
                    payload["image"] = args.image
            reply = factory_client.call(
                workspace_id, _ACTIONS[action], payload, state_root=box.state_root()
            )
            if action in ("start-review", "propose-edit"):
                run_id = reply.get("run_id")
                if not isinstance(run_id, str) or not factory_client.RUN_ID.fullmatch(
                    run_id
                ):
                    raise factory_client.FactoryError("unverified")
                kind = "review" if action == "start-review" else "edit proposal"
                print(f"Factory {kind} queued: {run_id}")
            elif action == "inspect-edit":
                _show_patch(factory_client, args.run_id, reply)
            elif action == "test-edit":
                if reply != {"run_id": args.run_id, "state": "test_queued"}:
                    raise factory_client.FactoryError("unverified")
                print(f"Factory edit tests queued: {args.run_id}")
            elif action == "approve-edit":
                if reply != {
                    "run_id": args.run_id,
                    "digest": args.digest,
                    "state": "approved",
                }:
                    raise factory_client.FactoryError("unverified")
                print("Factory edit proposal approval recorded.")
            else:
                print(
                    {
                        "cancel": "Factory cancellation requested.",
                        "configure": "Factory review models saved.",
                        "reconcile": "Factory outcome verification requested.",
                        "retire-edit": "Factory proposal record retired. Native sessions are unchanged.",
                        "pause": "Factory queue paused.",
                        "resume": "Factory queue resumed.",
                    }[action]
                )
    except factory_client.FactoryError as error:
        raise box.BoxError(str(error)) from None
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise box.BoxError(
            "Factory could not verify the request. Check Factory status before retrying."
        ) from None
    return 0
