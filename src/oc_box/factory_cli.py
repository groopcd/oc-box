"""Host CLI for the explicitly launched Factory coordinator."""

import argparse
import json
import os
from pathlib import Path
import re
import sys
import termios
import time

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
# Orchestrator commands: their run and agent arguments are checked together.
_ORCH_ACTIONS = {
    "goal",
    "agent-models",
    "runs",
    "show",
    "approve-plan",
    "answer",
    "message",
    "stop-run",
    "stop-agent",
    "pause-run",
    "resume-run",
    "diff",
    "output",
    "transcript",
    "apply",
    "recover",
    "discard",
    "delete-run",
    "clear-finished",
    "shutdown",
    "tool-keys",
}
_APPLY_WAIT = 600
_LOAD_WAIT = 60  # for saved results after the coordinator starts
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
        description="Run opt-in Factory agents, reviews, Python implementation runs and edit proposals for a registered workspace. Orchestrator commands ('goal', 'show', 'apply', ...) start a background coordinator for an open workspace. Other queued work needs a running coordinator, from 'oc-box factory serve' or from /factory in the OpenCode 2.x terminal that started the workspace.",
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

    serve = command(
        "serve",
        "Run Factory in the foreground for an already-running private V2 workspace.",
    )
    serve.add_argument(
        "--detached",
        action="store_true",
        help="run without a terminal, as orchestrator commands start it",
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
    _orchestrator_commands(command, run_command)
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


def _orchestrator_commands(command, run_command):
    goal = command(
        "goal",
        "Start a run toward a goal read from stdin (up to 4000 UTF-8 bytes): a planner splits it into tasks, agents build them in sandboxed copies, and the combined changes are checked and reviewed. Nothing reaches your checkout until you apply it.",
    )
    goal.add_argument(
        "--base", metavar="COMMIT", default="HEAD", help="HEAD or a full commit ID"
    )
    goal.add_argument("--model", metavar="MODEL", help="default model for all roles")
    for role in ("planner", "builder", "reviewer"):
        goal.add_argument(
            "--" + role,
            metavar="MODEL",
            help=f"{role} override as provider/model or provider/model#variant",
        )
    goal.add_argument(
        "--approval",
        choices=("ask", "start"),
        default="ask",
        help="approve the plan first (default) or start right away",
    )
    goal.add_argument(
        "--permissions",
        choices=("ask", "auto"),
        default="ask",
        help="ask before agent commands (default) or allow them in the sandbox",
    )
    goal.add_argument(
        "--agents",
        type=int,
        choices=range(1, 5),
        default=3,
        help="agents at once (default: 3)",
    )
    keys = command(
        "tool-keys",
        "List or change the MCP servers whose keys agents get. A local server with an environment block is left out unless listed here. Agents can read those keys and could send them to any public server.",
    )
    keys.add_argument(
        "--allow", action="append", default=[], metavar="SERVER", help="give its keys"
    )
    keys.add_argument(
        "--remove", action="append", default=[], metavar="SERVER", help="stop giving"
    )
    models = command("agent-models", "List the models Factory agents can use.")
    models.add_argument("--json", action="store_true", help="emit the model list")
    runs = command("runs", "List the orchestrator runs.")
    runs.add_argument("--json", action="store_true", help="emit one JSON object")
    show = run_command("show", "Show a run's plan, agents, questions and results.")
    show.add_argument("--json", action="store_true", help="emit one JSON object")
    run_command("approve-plan", "Start the agents on the shown plan.")
    answer = run_command("answer", "Answer an agent's question.")
    answer.add_argument("request_id", metavar="REQUEST_ID", help="shown by 'show'")
    answer.add_argument(
        "answer",
        choices=("once", "run", "deny"),
        help="allow once, allow for this run, or deny",
    )
    answer.add_argument(
        "--reply", action="store_true", help="also send a message read from stdin"
    )
    message = run_command("message", "Send a builder a message read from stdin.")
    message.add_argument("agent_id", metavar="AGENT_ID")
    run_command("stop-run", "Stop a run and discard its results.")
    stop_agent = run_command("stop-agent", "Stop one builder and skip its task.")
    stop_agent.add_argument("agent_id", metavar="AGENT_ID")
    run_command("pause-run", "Start nothing new in a run; running turns finish.")
    run_command("resume-run", "Continue a paused run.")
    run_command("diff", "Print the combined changes.")
    output = run_command("output", "Print the output of one check.")
    output.add_argument("check", metavar="CHECK", help="check name shown by 'show'")
    transcript = run_command("transcript", "Print one agent's activity.")
    transcript.add_argument("agent_id", metavar="AGENT_ID")
    apply = run_command(
        "apply",
        "Write a ready run's changes into your checkout, uncommitted. Refuses when the checkout changed in a way that does not fit.",
    )
    apply.add_argument(
        "--head", metavar="COMMIT", required=True, help="the head shown by 'show'"
    )
    apply.add_argument(
        "--ack-flags", action="store_true", help="confirm the flagged files"
    )
    apply.add_argument(
        "--ack-findings", action="store_true", help="confirm the reviewers' objections"
    )
    run_command(
        "recover",
        "Finish an apply that was interrupted: put the original files back.",
    )
    run_command(
        "discard",
        "Remove a ready or finished run's results. A run with an unfinished apply must be recovered first.",
    )
    delete = run_command(
        "delete-run",
        "Remove an applied, discarded, failed or stopped run from the list, with any changes it keeps.",
    )
    delete.add_argument("--confirm", action="store_true", help="remove it")
    clear = command(
        "clear-finished",
        "Remove every applied, discarded, failed and stopped run from the list, with any changes they keep, and old Factory program folders.",
    )
    clear.add_argument("--confirm", action="store_true", help="remove them")
    command("shutdown", "Stop the Factory coordinator when no run is unfinished.")


def _read_text(box, limit, label):
    """Multi-line text from stdin; never from argv."""
    try:
        if sys.stdin.isatty():
            print(f"Enter the {label}; finish with Ctrl-D:", file=sys.stderr)
        raw = sys.stdin.buffer.read(limit + 1)
        value = raw.decode("utf-8") if len(raw) <= limit else ""
    except (OSError, UnicodeError):
        value = ""
    if __package__:
        from . import factory_orch_protocol as protocol
    else:
        import factory_orch_protocol as protocol
    value = protocol.normalize(value).strip("\n")
    if not protocol.is_text(value, limit, lines=True, empty=False):
        raise box.BoxError(
            f"Supply a non-empty, printable {label} of up to {limit} UTF-8 bytes on stdin."
        )
    return value


def _indent(text, prefix="      "):
    return text.replace("\n", "\n" + prefix)


def _print_run(protocol, run):
    if __package__:
        from .factory_terminal_orch import command_text  # quoted as the screens do
    else:
        from factory_terminal_orch import command_text

    print("  ".join(filter(None, (run["id"], protocol.own_title(run)))))
    reason = f" ({run['reason']})" if run["reason"] else ""
    paused = ", paused" if run["paused"] else ""
    print(f"State: {run['state']}{reason}{paused} - {run['summary']}")
    print(
        f"Base: {run['base']}  Plan: {run['approval']}  Permissions: "
        f"{run['permissions']}  Agents at once: {run['max_agents']}"
    )
    print(
        "Stages: "
        + ", ".join(
            f"{stage['id']} {stage['state']}"
            + (f" ({stage['detail']})" if stage["detail"] else "")
            for stage in run["stages"]
        )
    )
    for warning in run["warnings"]:
        print("Warning: " + protocol.WARNING_TEXT[warning])
    if run["reason"]:
        # A spent budget or a failed check is named in the run's summary.
        named = run["reason"] in ("budget", "checks")
        text = run["summary"] if named else protocol.REASON_TEXT[run["reason"]]
        print("Reason: " + text)
    if plan := run["plan"]:
        print(f"Plan (revision {plan['revision']}): {_indent(plan['summary'])}")
        for task in plan["tasks"]:
            paths = f"  [{', '.join(task['paths'])}]" if task["paths"] else ""
            print(f"  {task['id']} {task['name']}: {_indent(task['goal'])}{paths}")
        for check in plan["checks"]:
            tried = protocol.BASELINE_TEXT.get(check.get("baseline"))
            name = check["name"] + (f" ({tried})" if tried else "")
            print(f"  Check {name}: {command_text(check['argv'])}")
        for argv in plan["prepare"]:
            print(f"  Prepare: {command_text(argv)}")
    if run["agents"]:
        print("Agents:")
    for agent in run["agents"]:
        total = agent["changes_total"]
        files = f" ({total} file{'s' * (total != 1)})" if total else ""
        print(
            f"  {agent['id']}  {agent['name']}  {agent['state']}{files}"
            f"  {agent['latest']}"
        )
    for request in run["requests"]:
        if request["kind"] == "network":
            print(
                f"Question {request['id']} from {request['agent_id']}: reach "
                f"{request['host']}. {protocol.NETWORK_WARNING}"
                + ("" if request["held"] else " (the connection already gave up)")
            )
        else:
            asked = _indent("; ".join(request["resources"]))
            print(
                f"Question {request['id']} from {request['agent_id']}: "
                f"{request['action']}: {asked}"
            )
            answers = protocol.request_answers(request)
            if answers != protocol.ANSWERS:
                print("  " + request["message"])
            if request["patterns"] and "run" in answers:
                print("  'run' also allows: " + _indent("; ".join(request["patterns"])))
        choices = "|".join(protocol.request_answers(request))
        print(f"  oc-box factory answer {run['id']} {request['id']} {choices}")
    if run["notes"]:
        print("Notes:")
    for note in run["notes"]:
        print(
            f"  {note['from']} -> {note['to']} ({note['kind']}, {note['delivery']}): "
            f"{_indent(note['text'])}"
        )
    if result := run["result"]:
        _print_result(protocol, run, result)
    if run["state"] == "awaiting_plan":
        print(f"Start the agents: oc-box factory approve-plan {run['id']}")
    if protocol.keeps_work(run):
        print(protocol.KEPT_TEXT)
        print(f"Discard them: oc-box factory discard {run['id']}")
    if run["recoverable"]:
        print(f"Recover the unfinished apply: oc-box factory recover {run['id']}")
        print("It can be discarded once the apply is recovered.")


def _print_result(protocol, run, result):
    print(f"Result head: {result['head']} ({result['files_total']} files)")
    for file in result["files"]:
        counts = (
            "binary"
            if file["added"] is None
            else f"+{file['added']} -{file['removed']}"
        )
        print(f"  {file['status']} {file['path']}  {counts}")
    if (more := result["files_total"] - len(result["files"])) > 0:
        print(f"  \u2026 {more} more not shown")
    for flag in result["flags"]:
        print(f"  Flagged: {flag['path']} ({flag['category']})")
    if (more := result["flags_total"] - len(result["flags"])) > 0:
        print(f"  Flagged: \u2026 {more} more not shown")
    for path in result["conflicts"]:
        print(f"  Conflict resolved: {path}")
    for check in result["checks"]:
        base = (
            "" if check["baseline"] == "not-run" else f", on base {check['baseline']}"
        )
        # What is left of the checks after a restart is one line, not a check.
        label = check["name"] if result["details_lost"] else f"Check {check['name']}"
        print(f"  {label}: {check['state']}{base}")
    if not result["checks"]:
        print("  Checks: not tested")
    if result["details_lost"]:
        print("  " + protocol.DETAILS_LOST_TEXT)
    for review in result["reviews"]:
        print(f"  Review {review['agent_id']}: {review['decision']}")
        if review["notes"]:
            print(f"    {_indent(review['notes'])}")
        for finding in review["findings"]:
            print(
                f"    {finding['path']}:{finding['line'] or ''} "
                f"{_indent(finding['text'])}"
            )
    apply = result["apply"]
    for blocker in apply["blockers"]:
        if blocker != "state":
            print("  " + protocol.BLOCKER_TEXT[blocker])
    if run["state"] == "ready" and apply["allowed"]:
        flags = "".join(f" --ack-{need}" for need in apply["needs"])
        for need in apply["needs"]:
            print("  " + protocol.NEEDS_TEXT[need])
        print(
            f"  Apply: oc-box factory apply {run['id']} --head {result['head']}{flags}"
        )


def _orchestrate(box, client, path, data, args):
    """The orchestrator's host commands."""
    if __package__:
        from . import factory_orch_daemon
        from . import factory_orch_protocol as protocol
    else:
        import factory_orch_daemon
        import factory_orch_protocol as protocol

    action, workspace_id = args.action, data["id"]
    state_root = box.state_root()

    def ask(name, payload=None, generation=None):
        deadline = time.monotonic() + _LOAD_WAIT
        while True:
            try:
                return client.orch(
                    workspace_id,
                    name,
                    payload,
                    state_root=state_root,
                    generation=generation,
                )
            except client.FactoryError as error:
                # A restarted coordinator is still reading the saved results,
                # and said so before doing anything.
                if error.code != "results-loading" or time.monotonic() > deadline:
                    raise
                time.sleep(0.2)

    def write(name, payload, view):
        return ask(name, payload, view["generation"])

    def pages(name, payload):
        offset, chunks = 0, []
        while offset is not None:
            reply = ask(name, {**payload, "offset": offset})
            chunks.append(reply.get("text", reply.get("entries")))
            offset = reply["next"]
        return chunks

    text = None
    if action == "goal":
        models = {
            role: getattr(args, role) or args.model
            for role in ("planner", "builder", "reviewer")
        }
        if not all(m and client.MODEL.fullmatch(m) for m in models.values()):
            raise box.BoxError(
                "Choose a model with --model, or for each of --planner, --builder "
                "and --reviewer, as provider/model or provider/model#variant."
            )
        if args.base != "HEAD" and not _FULL_COMMIT.fullmatch(args.base):
            raise box.BoxError("Pass --base as HEAD or a full commit ID.")
        text = _read_text(box, protocol.GOAL_BYTES, "goal")
    elif action == "message":
        text = _read_text(box, protocol.MESSAGE_BYTES, "message")
    elif action == "answer":
        text = _read_text(box, protocol.ANSWER_BYTES, "reply") if args.reply else ""

    if action == "tool-keys":
        if not all(map(protocol.server_name, args.allow + args.remove)):
            raise box.BoxError("A server name is 1 to 100 printable characters.")
        names = factory_orch_daemon.tool_servers(
            path, allow=args.allow, remove=args.remove
        )
        if not names:
            print("Agents get no MCP server's keys.")
        else:
            print("Agents get the keys of: " + ", ".join(names))
        if args.allow:
            print("Agents can read these keys and could send them to a public server.")
        if args.allow or args.remove:
            print("This applies to runs started from now on.")
        return

    if action in ("runs", "shutdown"):
        if not factory_orch_daemon.running(workspace_id, state_root=state_root):
            saved = factory_orch_daemon.saved_runs(path) if action == "runs" else []
            if action == "runs" and args.json:
                reply = {"workspace_id": workspace_id, "running": False, "runs": saved}
                print(json.dumps(reply, ensure_ascii=True, separators=(",", ":")))
                return
            print("No Factory coordinator is running for this workspace.")
            for row in saved:
                print(f"{row['id']}  {row['state']}  ({row['summary']})")
            if saved:
                print(
                    "To open one, have the workspace open with 'oc-box start', then "
                    "run 'oc-box factory show RUN_ID'."
                )
            return
    else:
        factory_orch_daemon.ensure(box, path, data)
    view = ask("orch_snapshot")
    run = {"run_id": getattr(args, "run_id", None)}

    if action == "runs":
        if args.json:
            print(json.dumps(view, ensure_ascii=True, separators=(",", ":")))
            return
        for row in view["runs"]:
            recover = "  [recover available]" if row["recoverable"] else ""
            named = (row["id"], row["state"], protocol.own_title(row))
            print(f"{'  '.join(filter(None, named))}  ({row['summary']}){recover}")
        if not view["runs"]:
            print("No orchestrator runs.")
    elif action == "goal":
        payload = {
            "request_key": client.new_review_request_key(view["generation"]),
            "base": args.base,
            "goal": text,
            "approval": args.approval,
            "permissions": args.permissions,
            "max_agents": args.agents,
            "source": "cli",
            **{role + "_model": model for role, model in models.items()},
        }
        run_id = write("orch_start", payload, view)["run_id"]
        print(f"Factory run started: {run_id}")
        print(f"Follow it with: oc-box factory show {run_id}")
    elif action == "agent-models":
        deadline = time.monotonic() + 90
        while (listing := ask("orch_models"))["state"] == "loading":
            if time.monotonic() > deadline:
                break
            time.sleep(1)
        if args.json:
            print(json.dumps(listing, ensure_ascii=True, separators=(",", ":")))
            return
        if listing["state"] != "ready":
            raise client.FactoryError("models-unavailable")
        for item in listing["models"]:
            note = "" if item["supported"] else "  (not usable by Factory agents)"
            print(f"{item['model']}  {item['label']}{note}")
    elif action == "show":
        deadline = time.monotonic() + _LOAD_WAIT
        shown = ask("orch_run", run)
        while (  # a ready run without its result is still being read
            view["owner"]
            and shown["run"]["state"] == "ready"
            and shown["run"]["result"] is None
            and time.monotonic() < deadline
        ):
            time.sleep(0.2)
            shown = ask("orch_run", run)
        if args.json:
            print(json.dumps(shown, ensure_ascii=True, separators=(",", ":")))
        else:
            _print_run(protocol, shown["run"])
    elif action == "approve-plan":
        plan = ask("orch_run", run)["run"]["plan"]
        if plan is None:
            raise client.FactoryError("plan-changed")
        write("orch_approve", {**run, "plan_revision": plan["revision"]}, view)
        print("Plan approved.")
    elif action == "answer":
        payload = {
            **run,
            "request_id": args.request_id,
            "answer": args.answer,
            "message": text,
        }
        write("orch_answer", payload, view)
        print("Answer sent.")
    elif action == "message":
        write("orch_message", {**run, "agent_id": args.agent_id, "text": text}, view)
        print("Message sent; 'show' reports its delivery.")
    elif action == "stop-agent":
        write("orch_stop_agent", {**run, "agent_id": args.agent_id}, view)
        print("Agent stopped; its task is skipped.")
    elif action in ("stop-run", "pause-run", "resume-run", "discard"):
        # Also asked here: a coordinator of an older release would discard it.
        if action == "discard" and any(
            row["id"] == args.run_id and row["recoverable"] for row in view["runs"]
        ):
            raise box.BoxError(
                client.ERRORS["recover-first"]
                + f" Run: oc-box factory recover {args.run_id}"
            )
        name = {
            "stop-run": "orch_stop",
            "pause-run": "orch_pause",
            "resume-run": "orch_resume",
            "discard": "orch_discard",
        }[action]
        write(name, run, view)
        print(
            {
                "stop-run": "Run stopped.",
                "pause-run": "Run paused; running turns finish.",
                "resume-run": "Run resumed.",
                "discard": "Results discarded.",
            }[action]
        )
    elif action == "delete-run":
        row = next((r for r in view["runs"] if r["id"] == args.run_id), None)
        if row is None:
            raise client.FactoryError("not-found")
        if not protocol.removable(row):
            raise client.FactoryError("not-removable")
        if not args.confirm:
            kept = " and the changes it keeps" * protocol.keeps_work(row)
            raise box.BoxError(
                f"{row['id']} ({row['state']}) would be removed from the run list"
                f"{kept}; your checkout is not changed. Add --confirm to remove it."
            )
        write("orch_delete", run, view)
        print("Run removed from the list.")
    elif action == "clear-finished":
        rows = [row for row in view["runs"] if protocol.removable(row)]
        for row in rows:
            named = (row["id"], row["state"], protocol.own_title(row))
            kept = "  (its kept changes go too)" * protocol.keeps_work(row)
            print("  ".join(filter(None, named)) + kept)
        if not rows:
            print("No finished run to remove.")
        if not args.confirm:
            raise box.BoxError(
                "Add --confirm to remove these runs from the list, and old Factory "
                "program folders nothing uses. Your checkout is not changed."
            )
        run_ids = [row["id"] for row in rows]
        removed = write("orch_clear", {"run_ids": run_ids}, view)["removed"]
        print(
            f"Removed {removed} finished run{'' if removed == 1 else 's'}. Old "
            "program folders go too, where nothing can still be using them."
        )
    elif action == "diff":
        for chunk in pages("orch_diff", run):
            sys.stdout.write(chunk)
    elif action == "output":
        for chunk in pages("orch_output", {**run, "check": args.check}):
            sys.stdout.write(chunk)
    elif action == "transcript":
        payload = {**run, "agent_id": args.agent_id}
        for entries in pages("orch_transcript", payload):
            for entry in entries:
                print(f"{entry['kind']}: {_indent(entry['text'], '  ')}")
    elif action in ("apply", "recover"):
        if action == "apply":
            payload = {
                **run,
                "head": args.head,
                "ack_flags": args.ack_flags,
                "ack_findings": args.ack_findings,
            }
            write("orch_apply", payload, view)
        else:
            write("orch_recover", run, view)
        deadline = time.monotonic() + _APPLY_WAIT
        shown = ask("orch_run", run)["run"]
        while shown["state"] == "applying" and time.monotonic() < deadline:
            time.sleep(0.5)
            shown = ask("orch_run", run)["run"]
        detail = next(s["detail"] for s in shown["stages"] if s["id"] == "apply")
        if shown["state"] == "applied":
            print("Applied: the changes are in your checkout, uncommitted.")
        else:
            print(f"Run state: {shown['state']} - {shown['summary']}")
            if detail:
                print(detail)
            result = shown["result"]
            if action == "recover":
                if shown["recoverable"]:
                    raise box.BoxError("Recovery did not finish; try it again.")
            elif shown["recoverable"]:
                raise box.BoxError(
                    "Recover the unfinished apply first: oc-box factory recover "
                    + shown["id"]
                )
            elif result and "checkout" in result["apply"]["blockers"]:
                raise box.BoxError(protocol.BLOCKER_TEXT["checkout"])
            else:
                raise box.BoxError("The changes were not applied.")
    elif action == "shutdown":
        write("orch_shutdown", {}, view)
        print("Factory coordinator stopped.")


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


def _held_runs(client, workspace_id, state_root):
    """The unfinished runs of a coordinator that lost its window, or None when that
    is not why there is no legacy view. Only reads."""
    if client.why_unavailable(workspace_id, state_root=state_root).code != "owner-gone":
        return None
    if __package__:
        from . import factory_orch_protocol as protocol
    else:
        import factory_orch_protocol as protocol
    try:
        view = client.orch(workspace_id, "orch_snapshot", state_root=state_root)
    except client.FactoryError:
        return None
    return [
        row
        for row in view["runs"]
        if row["state"] not in protocol.FINISHED_STATES or protocol.keeps_work(row)
    ]


def _print_held(runs):
    print(
        "A Factory coordinator is running for this workspace; the window that "
        "started it is closed or not answering."
    )
    if __package__:
        from . import factory_orch_protocol as protocol
    else:
        import factory_orch_protocol as protocol
    for row in runs:
        named = (row["id"], row["state"], protocol.own_title(row))
        print(f"  {'  '.join(filter(None, named))}  ({row['summary']})")
    if not runs:
        print("It holds no unfinished run and ends shortly.")
        return
    ready = [row for row in runs if row["state"] == "ready"]
    blocked = [row for row in ready if row["recoverable"]]
    if blocked:
        print(
            "Recover each unfinished apply first: 'oc-box factory recover RUN_ID'. "
            "Such a run cannot be discarded until then."
        )
    if len(blocked) < len(ready):
        print(
            "Apply or discard each ready run; 'oc-box factory show RUN_ID' gives "
            "the command."
        )
    kept = [row for row in runs if protocol.keeps_work(row)]
    if kept:
        print(
            "Discard each run whose checks failed once you have read it: "
            "'oc-box factory discard RUN_ID'."
        )
    if len(ready) + len(kept) < len(runs):
        print(
            "Let the others finish, or end one with 'oc-box factory stop-run RUN_ID'."
        )
    print(
        "Or end it all with 'oc-box stop': working runs are interrupted, and ready "
        "results and kept changes stay saved without their plan and review details."
    )
    print(
        "Until it ends, the review and implementation workflows and "
        "'oc-box factory serve' are unavailable."
    )


def _show_status(client, workspace_id, state_root, *, as_json):
    view = client.snapshot(workspace_id, state_root=state_root)
    held = None
    if view is None:
        held = _held_runs(client, workspace_id, state_root)
        view = {
            "workspace_id": workspace_id,
            "ready": False,
            "paused": None,
            "capabilities": [],
            "workflows": [],
            "runs": [],
        }
        if held is not None:
            view["coordinator"] = "owner-gone"
            view["orchestrator_runs"] = held
    if as_json:
        print(json.dumps(view, ensure_ascii=True, separators=(",", ":")))
    elif held is not None:
        _print_held(held)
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
    if (
        action in _RUN_ACTIONS | _ORCH_ACTIONS
        and hasattr(args, "run_id")
        and not factory_client.RUN_ID.fullmatch(args.run_id)
    ):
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

        if action in _ORCH_ACTIONS:
            _orchestrate(box, factory_client, path, data, args)
        elif action == "status":
            _show_status(
                factory_client, workspace_id, box.state_root(), as_json=args.json
            )
        elif action == "models":
            view = factory_client.snapshot(workspace_id, state_root=box.state_root())
            if view is None:
                raise factory_client.why_unavailable(
                    workspace_id, state_root=box.state_root()
                )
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
            if view is None:
                raise factory_client.why_unavailable(
                    workspace_id, state_root=state_root
                )
            if not any(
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
                raise factory_client.why_unavailable(
                    workspace_id, state_root=box.state_root()
                )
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
        elif action == "serve" and args.detached:
            if __package__:
                from . import factory_service
            else:
                import factory_service
            factory_service.serve(box, path, data, detached=True)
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
