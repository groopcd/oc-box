"""Host CLI for the explicitly launched Factory coordinator."""

import argparse
import base64
import binascii
import contextlib
import errno
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time


# Orchestrator commands: their run and agent arguments are checked together.
_ORCH_ACTIONS = {
    "goal",
    "agent-models",
    "runs",
    "show",
    "approve-plan",
    "revise-plan",
    "answer",
    "message",
    "stop-run",
    "stop-agent",
    "retry",
    "fix",
    "move",
    "verify",
    "pause-run",
    "resume-run",
    "diff",
    "output",
    "screenshots",
    "transcript",
    "apply",
    "recover",
    "discard",
    "delete-run",
    "clear-finished",
    "shutdown",
    "tool-keys",
    "services",
    "checks",
    "reports",
}
_APPLY_WAIT = 600
_LOAD_WAIT = 60  # for saved results after the coordinator starts
_FULL_COMMIT = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")


def parser():
    result = argparse.ArgumentParser(
        prog="oc-box factory",
        description="Run opt-in Factory agents for a registered workspace. Commands such as 'goal', 'show' and 'apply' start a background coordinator for an open workspace when one is needed.",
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
    _orchestrator_commands(command, run_command)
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
        "--reviewer2",
        metavar="MODEL",
        help="another model for the second reviewer; its provider receives the "
        "changes and the project files it reads (default: the first one's)",
    )
    goal.add_argument(
        "--reviewer-web",
        action="store_true",
        help="let the second reviewer fetch web pages to check facts, where "
        "OpenCode has a webfetch tool; a page can mislead it, and it can send out "
        "what it reads",
    )
    goal.add_argument(
        "--ask-first",
        action="store_true",
        help="let the planner ask you questions before its plan; answer each with "
        "'answer RUN_ID REQUEST_ID once --reply', or deny to skip it",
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
        help="ask before shell commands and configuration edits (default), "
        "or do not ask; your deny rules always stay",
    )
    goal.add_argument(
        "--agents",
        type=int,
        choices=range(1, 5),
        default=3,
        help="agents at once (default: 3)",
    )
    goal.add_argument(
        "--supervisor-installs",
        action="store_true",
        help="let the run's supervisor approve system packages, which root installs into your workspace container; by default you decide each one",
    )
    keys = command(
        "tool-keys",
        "List or change the local MCP servers agents get. A local server is left out unless listed here. Agents can read any keys in its settings and command line, and could send them to any public server.",
    )
    keys.add_argument(
        "--allow", action="append", default=[], metavar="SERVER", help="give it"
    )
    keys.add_argument(
        "--remove", action="append", default=[], metavar="SERVER", help="stop giving"
    )
    services = command(
        "services",
        "List or change the local services a run's supervisor may open for its agents when they ask. You decide any other. A service that runs commands lets agents leave their sandbox.",
    )
    services.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="let the supervisor open it",
    )
    services.add_argument(
        "--remove",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="remove it from the list",
    )
    checks = command(
        "checks",
        "List or change the checks you require of every run: your own commands, "
        "which run first in each check copy, and without whose reported pass "
        "nothing can be applied. The workspace container runs them and reports the "
        "verdicts, so a hostile workspace could report a pass. "
        "'checks --add NAME [--protect GLOB]... -- CMD [ARG]...' adds or "
        "replaces one. This fixes which command runs, not what project code does "
        "when it runs: a Makefile, conftest.py or module the agents wrote can make "
        "it pass, which --protect and the reviewers help to catch. An older oc-box "
        "release ignores these checks.",
    )
    change = checks.add_mutually_exclusive_group()
    change.add_argument("--add", metavar="NAME", help="require the command after --")
    change.add_argument("--remove", metavar="NAME", help="stop requiring it")
    checks.add_argument(
        "--protect",
        action="append",
        default=[],
        metavar="GLOB",
        help="with --add: a change to a matching path needs your confirmation; "
        "* also matches /",
    )
    checks.add_argument(
        "argv", nargs="*", metavar="CMD", help="with --add, after --: the command"
    )
    reports = command(
        "reports",
        "Turn saved run reports of this workspace on or off, or list, show or "
        "remove them. Off by default. A report keeps a run's goal, plan, your "
        "comments, check output and review results on this computer, as written: "
        "nothing looks for secrets in them. While on, a report also shows a "
        "result's review notes, check output and fix instructions again after a "
        "restart of Factory.",
    )
    which = reports.add_mutually_exclusive_group()
    which.add_argument("--on", action="store_true", help="save reports from now on")
    which.add_argument(
        "--off", action="store_true", help="save no more; keep what is there"
    )
    which.add_argument("--show", metavar="RUN_ID", help="print one report")
    which.add_argument("--remove", metavar="RUN_ID", help="remove one report")
    which.add_argument("--clear", action="store_true", help="remove every report")
    models = command("agent-models", "List the models Factory agents can use.")
    models.add_argument("--json", action="store_true", help="emit the model list")
    runs = command("runs", "List the orchestrator runs.")
    runs.add_argument("--json", action="store_true", help="emit one JSON object")
    show = run_command("show", "Show a run's plan, agents, questions and results.")
    show.add_argument("--json", action="store_true", help="emit one JSON object")
    approve = run_command("approve-plan", "Start the agents on the shown plan.")
    approve.add_argument(
        "--revision",
        type=int,
        metavar="N",
        help="the plan revision you read; required once a plan was revised",
    )
    run_command(
        "revise-plan",
        "Ask the planner to change the waiting plan, with a comment read from "
        "stdin (up to 2000 UTF-8 bytes). A plan can be revised 5 times.",
    )
    answer = run_command("answer", "Answer an agent's question or request.")
    answer.add_argument("request_id", metavar="REQUEST_ID", help="shown by 'show'")
    answer.add_argument(
        "answer",
        choices=("once", "run", "deny"),
        help="allow once, allow for this run, or deny; a request for a package or service takes once or deny",
    )
    answer.add_argument(
        "--reply", action="store_true", help="also send a message read from stdin"
    )
    message = run_command("message", "Send a builder a message read from stdin.")
    message.add_argument("agent_id", metavar="AGENT_ID")
    run_command(
        "stop-run",
        "Stop a run and discard its results. While a round runs, only the round ends.",
    )
    stop_agent = run_command(
        "stop-agent",
        "Stop one builder, or drop a failed one, and skip its task.",
    )
    stop_agent.add_argument("agent_id", metavar="AGENT_ID")
    retry = run_command(
        "retry",
        "Try a failed builder's or the resolver's task again, in a fresh copy. "
        "What the last attempt did outside its copy is not undone.",
    )
    retry.add_argument("agent_id", metavar="AGENT_ID")
    retry.add_argument(
        "-m",
        "--message",
        action="store_true",
        help="also send a message read from stdin",
    )
    fix = run_command(
        "fix",
        "Start a fix round for a result with failed checks or requested changes: a "
        "fixer works on it, then it is checked and reviewed again. Each round has "
        "a model allowance of its own, and the previous result stays unless the "
        "new one is complete and breaks no check.",
    )
    said = fix.add_mutually_exclusive_group()
    said.add_argument(
        "-m",
        "--message",
        action="store_true",
        help="also send a message read from stdin",
    )
    said.add_argument(
        "-c",
        "--comments",
        action="store_true",
        help="send comments on the diff read from stdin, one per line: "
        "path:12: text, path:old:12: text for a removed line, or path: text",
    )
    said.add_argument(
        "--again",
        action="store_true",
        help="send what the last fix round was asked, which was not adopted",
    )
    fix.add_argument(
        "--finding",
        action="append",
        default=[],
        metavar="R:N",
        help="settle only this reviewer finding, as 'show' numbers it (r1:2)",
    )
    fix.add_argument(
        "--head",
        metavar="COMMIT",
        help="the result's head as 'show' prints it, needed with --comments",
    )
    fix.add_argument("--confirm", action="store_true", help="start the round")
    for name, description in (
        (
            "move",
            "Move a result onto your newer HEAD: merge it, with a resolver where it "
            "collides, then check and review it again. It has a model allowance of "
            "its own and needs your confirmation again before apply.",
        ),
        (
            "verify",
            "Run again the checks without a result and the reviewers without a "
            "readable verdict, with a model allowance of its own.",
        ),
    ):
        sub = run_command(name, description)
        sub.add_argument("--confirm", action="store_true", help="start the round")
    run_command("pause-run", "Start nothing new in a run; running turns finish.")
    run_command("resume-run", "Continue a paused run.")
    run_command("diff", "Print the combined changes.")
    output = run_command("output", "Print the output of one check.")
    output.add_argument("check", metavar="CHECK", help="check name shown by 'show'")
    screenshots = run_command(
        "screenshots",
        "Save the pictures a screenshot check took as PNG files. Agent code made "
        "them: they can show anything, including fake oc-box messages.",
    )
    screenshots.add_argument(
        "check", metavar="CHECK", help="check name shown by 'show'"
    )
    screenshots.add_argument(
        "--output",
        type=Path,
        metavar="FOLDER",
        help="folder to save into (default: a new private temporary folder)",
    )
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
        "--write-set",
        metavar="DIGEST",
        required=True,
        help="the changes to write, as 'show' names them",
    )
    apply.add_argument(
        "--ack-flags", action="store_true", help="confirm the flagged files"
    )
    apply.add_argument(
        "--ack-replaced",
        action="store_true",
        help="confirm the checks the planner replaced",
    )
    apply.add_argument(
        "--ack-findings", action="store_true", help="confirm the reviewers' objections"
    )
    apply.add_argument(
        "--ack-unprotected",
        action="store_true",
        help="accept an apply your computer cannot protect, where 'show' warns of it",
    )
    apply.add_argument(
        "--round",
        type=int,
        metavar="N",
        help="the rounds the run had when you read it, as 'show' says",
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


def _every_unrestored(ask, payload, run):
    """``run`` with all the paths a recovery named, not only their first page."""
    if page := run.get("unrestored"):
        paths, after = list(page["paths"]), page["next"]
        while after is not None:
            found = ask("orch_run", {**payload, "unrestored": after})["run"]
            more = found.get("unrestored") or {"paths": [], "next": None}
            paths += more["paths"]
            after = more["next"]
        run["unrestored"] = {**page, "paths": paths, "next": None}
    return run


def _print_unrestored(protocol, run):
    if page := run.get("unrestored"):
        print(f"{protocol.UNRESTORED_TEXT} ({page['total']}):")
        for path in page["paths"]:
            print(f"  {path}")
        if run["recoverable"]:
            print(protocol.RESTORE_TEXT)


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
    if second := (run.get("models") or {}).get("reviewer2"):
        print(f"Second reviewer: {second}. {protocol.REVIEWER2_TEXT}")
    if run.get("reviewer_web"):
        print(protocol.REVIEWER_WEB_TEXT)
    if run.get("system_installs"):
        print(protocol.SYSTEM_INSTALLS_TEXT)
    if latest := run.get("round"):
        print(latest["text"])
    if usage := run.get("usage"):
        print("Used: " + usage["text"])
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
            name = protocol.check_name(check) + (f" ({tried})" if tried else "")
            print(f"  Check {name}: {command_text(check['argv'])}")
            if check.get("required") and check.get("baseline") == "failed":
                print("    " + protocol.REQUIRED_FAILS_TEXT)
            if "replaced" in check:
                before = command_text(check["replaced"])
                print(f"    {protocol.CHECK_REPLACED_TEXT}: {before}")
            if check.get("restored"):
                print("    " + protocol.CHECK_RESTORED_TEXT)
        for check in plan.get("dropped", ()):
            removed = f"{check['name']}: {command_text(check['argv'])}"
            print(f"  {protocol.CHECK_DROPPED_TEXT}: {removed}")
        for argv in plan["prepare"]:
            print(f"  Prepare: {command_text(argv)}")
        if setup := plan.get("setup"):
            for title, lines, warning in protocol.setup_sections(setup):
                print(f"  {title}:")
                for line in (*lines, *([warning] if warning else [])):
                    print(f"    {line}")
    if run["agents"]:
        print("Agents:")
    for agent in run["agents"]:
        total = agent["changes_total"]
        files = f" ({total} file{'s' * (total != 1)})" if total else ""
        print(
            f"  {agent['id']}  {agent['name']}  {agent['state']}{files}"
            f"  {agent['latest']}"
        )
        if usage := agent.get("usage"):
            print("    Used: " + usage["text"])
        if failure := agent.get("failure"):
            attempt = f"attempt {agent['attempt']} of {protocol.ATTEMPTS}"
            words = f"Failed ({attempt}): {failure['text']}"
            print("    " + " ".join(filter(None, (words, failure["no_retry"]))))
    _print_offers(protocol, run)
    for request in run["requests"]:
        if request["kind"] == "network":
            print(
                f"Question {request['id']} from {request['agent_id']}: reach "
                f"{request['host']}. {protocol.NETWORK_WARNING}"
                + ("" if request["held"] else " (the connection already gave up)")
            )
        elif request["kind"] == "question":
            print(f"Question {request['id']} from the planner:")
            print("  " + _indent(request["message"]))
            answer = f"oc-box factory answer {run['id']} {request['id']}"
            print(f"  {answer} once --reply  (type the answer; 'deny' skips it)")
            continue
        elif request["kind"] in protocol.ASKED_KINDS:
            words = protocol.REQUEST_WORDS.get(request["action"], "asks for something")
            named = ", ".join(request["resources"])
            print(
                f"Question {request['id']} from {request['agent_id']}: {words}: {named}"
            )
            print("  Reason: " + request["message"])
            if warning := protocol.REQUEST_WARNINGS.get(request["action"]):
                print("  " + warning)
        else:
            asked = _indent("; ".join(request["resources"]))
            print(
                f"Question {request['id']} from {request['agent_id']}: "
                f"{request['action']}: {asked}"
            )
            answers = protocol.request_answers(request)
            if request["message"]:  # that a subagent asks, or why not every answer
                print("  " + _indent(request["message"]))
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
    if run["truncated"]:
        whole = f" 'oc-box factory diff {run['id']}' shows every change."
        print(
            "Too long to show whole: some detail is left out."
            + (whole if result else "")
        )
    for kind, words in (
        ("fix", "Start a fix round"),
        ("move", "Move it onto your newer commit"),
        ("verify", "Verify it again"),
    ):
        if offer := protocol.offered(run, kind):
            said = ""
            if offer.get("needs_message"):
                words, said = "Ask for a change (read from stdin)", " -m"
            print(f"{words}: oc-box factory {kind} {run['id']}{said}")
            unused = ("unused_message", "unused_comments", "unused_findings")
            if kind == "fix" and any((run["result"] or {}).get(k) for k in unused):
                again = f"oc-box factory fix {run['id']} --again"
                print(f"Send that message again: {again}")
    if run["state"] == "awaiting_plan":
        revision = (run.get("plan") or {}).get("revision", 1)
        which = f" --revision {revision}" if revision > 1 else ""
        print(f"Start the agents: oc-box factory approve-plan {run['id']}{which}")
        print(f"Ask for changes: oc-box factory revise-plan {run['id']}")
    if protocol.keeps_work(run):
        print(protocol.kept_text(run))
        print(f"Discard them: oc-box factory discard {run['id']}")
    _print_unrestored(protocol, run)
    if run["recoverable"]:
        print(f"Recover the unfinished apply: oc-box factory recover {run['id']}")
        print("It can be discarded once the apply is recovered.")


def _print_offers(protocol, run):
    """What the user can do about failed agents; the run waits for one of these."""
    # A round is offered for a finished result, which waits for nothing.
    offers = [
        o for o in run.get("offers", ()) if o["action"] not in protocol.ROUND_KINDS
    ]
    if not offers:
        return
    print("The run waits for you:")
    if any(offer["action"] == "retry" for offer in offers):
        print("  " + protocol.RETRY_WARNING)
    for offer in offers:
        if offer["action"] == "retry":
            command, note = "retry", "  (-m also sends a message from stdin)"
        else:
            command, note = "stop-agent", "  (drops its task)"
        agent = offer["agent_id"]
        print(f"  oc-box factory {command} {run['id']} {agent}{note}")
    print(f"  oc-box factory stop-run {run['id']}  (finished tasks' work is lost too)")


def _print_result(protocol, run, result):
    if __package__:
        from .factory_terminal_orch import replaced_lines, reply_lines, round_lines
    else:
        from factory_terminal_orch import replaced_lines, reply_lines, round_lines

    print(f"Result head: {result['head']} ({result['files_total']} files)")
    if old := result.get("moved_from"):
        print(f"  {protocol.moved_text(old, run['base'])}")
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
        print(f"  Conflict {protocol.conflict_outcome(run)}: {path}")
    if dropped := result.get("dropped"):
        named = ", ".join(f"{task['id']} {task['name']}" for task in dropped)
        print(f"  {protocol.DROPPED_TEXT}: {named}")
    for check in result["checks"]:
        base = (
            "" if check["baseline"] == "not-run" else f", on base {check['baseline']}"
        )
        # What is left of the checks after a restart is one line, not a check.
        label = check["name"]
        if not result["details_lost"]:
            label = f"Check {protocol.check_name(check)}"
        print(f"  {label}: {check['state']}{base}")
        for line in replaced_lines(check):
            print(line)
    if not result["checks"]:
        print(f"  {protocol.NOT_TESTED_TEXT}")
    if result["details_lost"]:
        print("  " + protocol.DETAILS_LOST_TEXT)
    if result.get("from_report"):
        print("  " + protocol.FROM_REPORT_TEXT)
    for review in result["reviews"]:
        print(f"  Review {review['agent_id']}: {review['decision']}")
        if review["notes"]:
            print(f"    {_indent(review['notes'])}")
        for number, finding in enumerate(review["findings"], 1):
            print(
                f"    [{review['agent_id']}:{number}] {finding['path']}:"
                f"{finding['line'] or ''} {_indent(finding['text'])}"
            )
    for line in (*round_lines(result), *reply_lines(result)):  # as the screens do
        print(line)
    apply = result["apply"]
    for blocker in apply["blockers"]:
        if blocker != "state":
            print("  " + protocol.BLOCKER_TEXT[blocker])
    if run["state"] == "ready" and apply["allowed"]:
        flags = "".join(f" --ack-{need}" for need in apply["needs"])
        for need in apply["needs"]:
            print("  " + protocol.NEEDS_TEXT[need])
        if latest := run.get("round"):
            flags = f" --round {latest['number']}{flags}"
        if not result["checks"]:  # next to the command that confirms it
            print(f"  {protocol.NOT_TESTED_TEXT}")
        if "write_set" not in result:
            print(f"  {protocol.OUTDATED_TEXT}")
            return
        if endings := result.get("crlf"):
            print(f"  {protocol.CRLF_TEXT}")
            for path in endings:
                print(f"    {path}")
            if (more := result["crlf_total"] - len(endings)) > 0:
                print(f"    … {more} more")
        print(
            f"  Apply: oc-box factory apply {run['id']} --head {result['head']}"
            f" --write-set {result['write_set']}{flags}"
        )


def _checks(box, protocol, daemon, client, path, data, args):
    """List or change the required checks. Only private host state is touched."""
    if __package__:
        from .factory_terminal_orch import command_text
    else:
        from factory_terminal_orch import command_text

    add = None
    if args.add is not None:
        add = {"name": args.add, "argv": args.argv, "protect": args.protect}
        if not protocol.required_check(add):
            raise box.BoxError(
                f"A check needs a name of up to {protocol.NAME_BYTES} bytes, a command "
                f"after -- of up to {protocol.ARGS} arguments of {protocol.ARG_BYTES} "
                f"bytes each, and at most {protocol.PROTECT} different --protect "
                "globs, all of printable text shown as written."
            )
        if daemon.lacks(data["id"], "required-checks", state_root=box.state_root()):
            raise box.BoxError(
                "The running Factory coordinator cannot say that it enforces required "
                "checks. Run 'oc-box factory shutdown', or 'oc-box stop' to interrupt "
                "its runs, then add the check."
            )
    elif args.argv or args.protect:
        raise box.BoxError("A command and --protect go with --add NAME.")
    checks, found = daemon.required_checks(path, add=add, remove=args.remove)
    if args.remove is not None and not found:
        raise box.BoxError(f"No required check is named {args.remove!a}.")
    if not checks:
        print("No required checks.")
    else:
        print("Required of every run, and run first in its check copies:")
    for check in checks:
        print(f"  {check['name']}: {command_text(check['argv'])}")
        for glob in check["protect"]:
            print(f"    protects: {glob}")
    if add is not None:
        print("Runs started from now on run it. A run that has not passed it")
        print("cannot be applied.")


def _quoted(text):
    """Saved text, escaped again, so that none of it can pose as a line."""
    if __package__:
        from .factory_text import visible
    else:
        from factory_text import visible
    lines = visible(str(text), prose=True).split("\n")
    return "\n".join(f"  | {line}" for line in lines)


def _print_report(protocol, report):
    if __package__:
        from .factory_terminal_orch import command_text, replaced_lines
        from .factory_text import visible
    else:
        from factory_terminal_orch import command_text, replaced_lines
        from factory_text import visible

    def word(value):
        return visible(str(value), prose=True).replace("\n", " ")

    def when(seconds):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(seconds))

    reason = f" ({word(report['reason'])})" if report.get("reason") else ""
    print(f"Report of {word(report['run_id'])}, saved {when(report['updated_at'])}")
    print(f"Started {when(report['created_at'])}. State: {word(report['state'])}{reason}")
    print(f"Base: {word(report['base'])}  Head: {word(report.get('head') or '-')}")
    models = ", ".join(f"{word(k)} {word(v)}" for k, v in report["models"].items())
    print(f"Models: {models}")
    options = ", ".join(
        f"{word(k)} {word(v)}" for k, v in report["options"].items() if v is not False
    )
    print(f"Options: {options}")
    print("Goal:")
    print(_quoted(report.get("goal", "")))
    if plan := report.get("plan"):
        print(f"Plan (revision {plan['revision']}):")
        print(_quoted(plan["summary"]))
        for task in plan["tasks"]:
            print(f"  {word(task['id'])} {word(task['name'])}")
            print(_quoted(task["goal"]))
        for check in plan["checks"]:
            tried = protocol.BASELINE_TEXT.get(check.get("baseline"))
            name = word(protocol.check_name(check)) + (f" ({tried})" if tried else "")
            print(f"  Check {name}: {word(command_text(check['argv']))}")
            for line in replaced_lines(check):
                print(word(line))
        for check in plan.get("dropped", ()):
            print(f"  Dropped check {word(check['name'])}: {word(command_text(check['argv']))}")
    for title, comments in (
        ("Your comments on the plan:", report["comments"]["plan"]),
        ("Asked of fix rounds:", report["comments"]["fix"]),
    ):
        if comments:
            print(title)
            for comment in comments:
                print(_quoted(comment))
    for entry in report.get("rounds", ()):
        outcome = word(entry["outcome"] or "not finished")
        print(f"Round {entry['number']} ({word(entry['kind'])}): {outcome}")
    if result := report.get("result"):
        files = result["files_total"]
        print(f"Changes: {files} file{'s' * (files != 1)}")
        for item in result["files"]:
            print(f"  {word(item['status'])} {word(item['path'])}")
        for flag in result["flags"]:
            print(f"  Flagged: {word(flag['path'])} ({word(flag['category'])})")
        for conflict in result["conflicts"]:
            print(f"  Conflict: {word(conflict)}")
        print("Checks:")
        for check in result["checks"]:
            print(f"  {word(protocol.check_name(check))}: {word(check['state'])}")
            if check["output"]:
                print(_quoted(check["output"].removesuffix("\n")))
        if not result["checks"]:
            print(f"  {protocol.NOT_TESTED_TEXT}")
        reviews = [("", r) for r in result["reviews"]]
        reviews += [
            (" (earlier result)", r)
            for entry in result["earlier"]
            for r in entry["reviews"]
        ]
        for note, review in reviews:
            print(f"Review {word(review['agent_id'])}{note}: {word(review['decision'])}")
            if review["notes"]:
                print(_quoted(review["notes"]))
            for finding in review["findings"]:
                print(f"  {word(finding['path'])}:{word(finding['line'] or '')}")
                print(_quoted(finding["text"]))
    if given := report.get("acknowledged"):
        print(f"Confirmed at apply: {', '.join(map(word, given))}")


def _reports(box, protocol, daemon, path, data, args):
    """The saved run reports. Only private host files are read and changed."""
    if __package__:
        from . import factory_reports
    else:
        import factory_reports

    run_id = args.show or args.remove
    if run_id and not protocol.RUN_ID.fullmatch(run_id):
        raise box.BoxError("Invalid Factory run ID.")
    with daemon.state_folder(path, create=args.on or args.off) as folder:
        if args.on or args.off:
            factory_reports.set_enabled(folder, args.on)
        on = folder is not None and factory_reports.enabled(folder)
        if args.show:
            report = None if folder is None else factory_reports.read(folder, run_id)
            if report is None:
                raise box.BoxError("No report of that run is saved.")
            try:
                _print_report(protocol, report)
            except (KeyError, TypeError, ValueError):
                raise box.BoxError("That report is damaged.") from None
            return
        if args.remove:
            if folder is None or not factory_reports.remove(folder, run_id):
                raise box.BoxError("No report of that run is saved.")
            print("Report removed.")
            return
        if args.clear:
            count = 0 if folder is None else factory_reports.clear(folder)
            print(f"Removed {count} report{'' if count == 1 else 's'}.")
            return
        listed = [] if folder is None else factory_reports.listing(folder)
    print(f"Saved run reports are {'on' if on else 'off'}.")
    if args.on:
        print(
            "Each run's goal, plan, your comments, check output and review results "
            "are then kept on this computer as written. Any secret they quote is "
            "in the report."
        )
        if daemon.lacks(data["id"], "reports", state_root=box.state_root()):
            print(
                "The running Factory coordinator may save none until it is replaced "
                "('oc-box factory shutdown', or 'oc-box stop')."
            )
    for run_id, report in listed:
        if report is None:
            print(f"{run_id}  (damaged)")
            continue
        state = str(report.get("state", ""))[:20]
        goal = str(report.get("goal", "")).strip().split("\n")[0][:60]
        print(_quoted(f"{run_id}  {state}  {goal}").removeprefix("  | "))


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

    if action == "checks":
        _checks(box, protocol, factory_orch_daemon, client, path, data, args)
        return
    if action == "reports":
        _reports(box, protocol, factory_orch_daemon, path, data, args)
        return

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
        if args.reviewer2 is not None:
            models["reviewer2"] = args.reviewer2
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
    elif action == "revise-plan":
        text = _read_text(box, protocol.MESSAGE_BYTES, "comment")
    elif action == "answer":
        text = _read_text(box, protocol.ANSWER_BYTES, "reply") if args.reply else ""
    elif action in ("retry", "fix"):
        limit = protocol.MESSAGE_BYTES
        text = _read_text(box, limit, "message") if args.message else ""
    picks, comments = [], []
    if action == "fix":
        picks = [protocol.parse_finding(name) for name in args.finding]
        if None in picks:
            raise box.BoxError("Name a finding as r1:2, as 'show' numbers it.")
        if args.comments:
            if not args.head:
                raise box.BoxError(
                    "Pass --head with --comments, from the result they are about."
                )
            lines = _read_text(box, protocol.INSTRUCTION_BYTES, "comments")
            comments, problem = protocol.parse_comments(lines)
            if comments is None:
                raise box.BoxError(problem)

    if action == "services":
        if __package__:
            from . import factory_needs
        else:
            import factory_needs
        spelled = {}
        for name in args.allow + args.remove:
            found = factory_needs.parse("service", [name])
            if found is None:
                raise box.BoxError("Name a service as HOST:PORT or [ADDRESS]:PORT.")
            spelled[name] = found[0]
        names = factory_orch_daemon.services(
            path,
            allow=[spelled[n] for n in args.allow],
            remove=[spelled[n] for n in args.remove],
        )
        if not names:
            print("The supervisor opens no local service; you decide each request.")
        else:
            print("The supervisor may open: " + ", ".join(names))
        if args.allow:
            print("Agents could send what they can read to these services.")
        if args.allow or args.remove:
            print("This applies to runs started from now on.")
        return

    if action == "tool-keys":
        if not all(map(protocol.server_name, args.allow + args.remove)):
            raise box.BoxError("A server name is 1 to 100 printable characters.")
        names = factory_orch_daemon.tool_servers(
            path, allow=args.allow, remove=args.remove
        )
        if not names:
            print("Agents get no local MCP server.")
        else:
            print("Agents get these local MCP servers: " + ", ".join(names))
        if args.allow:
            print("Agents can read their keys and could send them to a public server.")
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
                if row["recoverable"]:
                    print(f"  oc-box factory recover {row['id']}")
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
            print(_run_line(protocol, row))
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
        if args.supervisor_installs:
            payload["system_installs"] = True
        if args.reviewer_web:
            payload["reviewer_web"] = True
        if args.ask_first:
            payload["ask_first"] = True
        if payload.get("reviewer2_model") == payload["reviewer_model"]:
            del payload["reviewer2_model"]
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
        run = {**run, "extras": True, "rounds": True, "replies": True, "said": True}
        run["messages"] = run["writes"] = True
        shown = ask("orch_run", run)
        while (  # a ready run without its result is still being read
            view["owner"]
            and shown["run"]["state"] == "ready"
            and shown["run"]["result"] is None
            and time.monotonic() < deadline
        ):
            time.sleep(0.2)
            shown = ask("orch_run", run)
        _every_unrestored(ask, run, shown["run"])
        if args.json:
            print(json.dumps(shown, ensure_ascii=True, separators=(",", ":")))
        else:
            _print_run(protocol, shown["run"])
    elif action == "revise-plan":
        plan = ask("orch_run", run)["run"]["plan"]
        if plan is None:
            raise client.FactoryError("plan-changed")
        payload = {**run, "plan_revision": plan["revision"], "comment": text}
        write("orch_revise", payload, view)
        print("Asked the planner to revise the plan; 'show' follows it.")
    elif action == "approve-plan":
        plan = ask("orch_run", run)["run"]["plan"]
        if plan is None:
            raise client.FactoryError("plan-changed")
        # A plan can be revised from the workspace after the user read it.
        if args.revision is None and plan["revision"] > 1:
            raise box.BoxError(
                "The plan was revised. Read it with 'oc-box factory show "
                f"{run['run_id']}', which gives the command to approve it."
            )
        revision = plan["revision"] if args.revision is None else args.revision
        write("orch_approve", {**run, "plan_revision": revision}, view)
        print(f"Plan revision {revision} approved.")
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
    elif action == "retry":
        shown = ask("orch_run", {**run, "extras": True})["run"]
        agent = next((a for a in shown["agents"] if a["id"] == args.agent_id), None)
        offer = {"action": "retry", "agent_id": args.agent_id}
        if offer not in shown.get("offers", ()):
            why = ((agent or {}).get("failure") or {}).get("no_retry")
            raise box.BoxError(why or client.ERRORS["not-retryable"])
        attempt = agent["attempt"] + 1
        payload = {
            **run,
            "agent_id": args.agent_id,
            "attempt": attempt,
            "message": text,
        }
        write("orch_retry_agent", payload, view)
        print(f"Attempt {attempt} of {protocol.ATTEMPTS} started; 'show' follows it.")
    elif action in ("fix", "move", "verify"):
        shown = ask("orch_run", {**run, "extras": True, "rounds": True})["run"]
        latest = shown.get("round") or {"number": 0, "fixes": 0}
        if not (offer := protocol.offered(shown, action)):
            code = "not-offered"
            if latest["number"] >= protocol.RUN_ROUNDS:
                code = "no-rounds-left"
            elif action == "fix" and latest["fixes"] >= protocol.ROUNDS:
                code = "rounds-used"
            raise box.BoxError(client.ERRORS[code])
        if action == "fix" and args.head and args.head != shown["result"]["head"]:
            raise box.BoxError(client.ERRORS["head-mismatch"])
        if action == "fix" and args.again:
            result = shown["result"]
            text = result.get("unused_message", "")
            comments = result.get("unused_comments", [])
            picks = picks or result.get("unused_findings", [])
            if not (text or comments or picks):
                raise box.BoxError("No fix message is waiting to be sent again.")
        if not args.confirm:
            words = {
                "fix": protocol.FIX_TEXT,
                "move": protocol.MOVE_TEXT,
                "verify": protocol.VERIFY_TEXT,
            }[action]
            raise box.BoxError(f"{words} Add --confirm to start it.")
        said = (text or "").strip() or comments or picks
        if offer.get("needs_message") and not said:
            raise box.BoxError(
                client.ERRORS["message-required"] + " Pass -m and type it on stdin."
            )
        payload = {
            **run,
            "head": shown["result"]["head"],
            "round": latest["number"] + 1,
        }
        if action == "fix":
            payload["message"] = text
            if comments:
                payload["comments"] = comments
            if picks:
                payload["findings"] = picks
        write("orch_" + action, payload, view)
        started = {
            "fix": f"Fix round {latest['fixes'] + 1} of {protocol.ROUNDS}",
            "move": "The move",
            "verify": "The new verification",
        }[action]
        print(f"{started} started; 'show' follows it.")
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
                f"{kept}; your checkout is not changed. "
                f"{protocol.REPORTS_KEPT_TEXT} Add --confirm to remove it."
            )
        write("orch_delete", {**run, "kept": protocol.keeps_work(row)}, view)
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
                "program folders nothing uses. Your checkout is not changed. "
                + protocol.REPORTS_KEPT_TEXT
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
        text = "".join(pages("orch_output", {**run, "check": args.check}))
        # A check need not end its last line; a shell prompt would join it.
        sys.stdout.write(text if not text or text.endswith("\n") else text + "\n")
    elif action == "screenshots":
        selected = {**run, "check": args.check}
        try:
            _save_screenshots(box, ask, selected, args.output)
        except client.FactoryError as error:
            # Both also mean that a run which is there has no such picture.
            if error.code not in ("not-found", "output-lost"):
                raise
            raise box.BoxError(_no_pictures(client, ask, selected, error)) from None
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
                "write_set": args.write_set,
                "ack_flags": args.ack_flags,
                "ack_findings": args.ack_findings,
            }
            for need in ("replaced", "unprotected"):  # older ones take neither
                if getattr(args, f"ack_{need}"):
                    payload[f"ack_{need}"] = True
            if args.round is not None:
                payload["result_round"] = args.round
            write("orch_apply", payload, view)
        else:
            write("orch_recover", run, view)
            run = {**run, "writes": True}  # for the paths it names
        deadline = time.monotonic() + _APPLY_WAIT
        shown = ask("orch_run", run)["run"]
        while shown["state"] == "applying" and time.monotonic() < deadline:
            time.sleep(0.5)
            shown = ask("orch_run", run)["run"]
        detail = next(s["detail"] for s in shown["stages"] if s["id"] == "apply")
        if shown["state"] == "applied":
            print("Applied: the changes are in your checkout, uncommitted.")
            _print_unrestored(protocol, _every_unrestored(ask, run, shown))
        else:
            print(f"Run state: {shown['state']} - {shown['summary']}")
            if detail:
                print(detail)
            _print_unrestored(protocol, _every_unrestored(ask, run, shown))
            sys.stdout.flush()  # redirected, the error below would overtake a name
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


def _window_gone(client, workspace_id, state_root):
    """Whether the window that started the running coordinator is closed."""
    return client.why_unavailable(workspace_id, state_root=state_root).code == (
        "owner-gone"
    )


def _run_line(protocol, row):
    recover = "  [recover available]" if row["recoverable"] else ""
    named = (row["id"], row["state"], protocol.own_title(row))
    return f"{'  '.join(filter(None, named))}  ({row['summary']}){recover}"


def _print_held(protocol, runs, open_window):
    print(
        "A Factory coordinator is running for this workspace; the window that "
        "started it is closed or not answering."
    )
    for row in runs:
        named = (row["id"], row["state"], protocol.own_title(row))
        print(f"  {'  '.join(filter(None, named))}  ({row['summary']})")
        if row["recoverable"]:
            print(f"    oc-box factory recover {row['id']}")
    if not runs:
        print("It holds no unfinished run and ends shortly.")
        return
    blocked = [row for row in runs if row["recoverable"]]
    ready = [
        row for row in runs if row["state"] == "ready" and not row["recoverable"]
    ]
    if (ready or blocked) and not open_window:
        print(
            "Nothing can be applied or recovered while the workspace is closed: run "
            "'oc-box start' first."
        )
    if blocked:
        print(
            "Recover each unfinished apply first, with the command under it. Such a "
            "run cannot be discarded until then."
        )
    if ready:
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
    if any(row not in ready + blocked + kept for row in runs):
        print(
            "Let the others finish, or end one with 'oc-box factory stop-run RUN_ID'."
        )
    print(
        "Or end it all with 'oc-box stop': working runs are interrupted, and ready "
        "results and kept changes stay saved without their plan, and without review "
        "details unless saved run reports are on."
    )
    print("Until it ends, 'oc-box factory serve' is unavailable.")


def _is_roots(info):
    return info.st_uid == 0


def _only_root_writes(info):
    """Whether only root can change the folder ``info`` describes."""
    return _is_roots(info) and not info.st_mode & 0o022


def _system_link_target(link):
    """Where ``link``, an absolute path, leads if the system set it up, else None:
    it, and every link it leads through, is root's, below folders that are all,
    up to ``/``, root's and writable by no one else. oc-box and the workspace run
    as the user, who can then neither make nor swap any of it. Each folder is
    held open from its check until what it holds has been read."""
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    held = [os.open(link.anchor, flags)]
    try:
        # Of each held folder below the first: its name, and whether it and all
        # above it are root's alone.
        names, sound = [], [_only_root_writes(os.fstat(held[0]))]
        parts, followed = list(link.parts[1:]), 0

        def leave():
            os.close(held.pop())
            names.pop()
            sound.pop()

        while parts:
            part = parts.pop(0)
            if part == "..":
                if names:
                    leave()
                continue
            info = os.stat(part, dir_fd=held[-1], follow_symlinks=False)
            if not stat.S_ISLNK(info.st_mode):
                held.append(os.open(part, flags, dir_fd=held[-1]))
                names.append(part)
                sound.append(sound[-1] and _only_root_writes(os.fstat(held[-1])))
                continue
            followed += 1
            if followed > 8 or not (sound[-1] and _is_roots(info)):
                return None
            target = Path(os.readlink(part, dir_fd=held[-1]))
            if target.is_absolute():
                while names:
                    leave()
            parts[:0] = target.parts[1:] if target.is_absolute() else target.parts
        return Path(link.anchor, *names)
    finally:
        for descriptor in held:
            os.close(descriptor)


def _past_system_links(path):
    """``path``, absolute, with the system's links above the home folder resolved,
    as /home -> var/home on Fedora Atomic. Only such a link on the way down to the
    home folder is followed; any other is left for ``_open_folder`` to refuse."""
    named = Path(os.path.abspath(os.path.expanduser("~")))
    home = Path(os.path.realpath(named))
    above = {*named.parents, *home.parents}
    resolved = Path(path.anchor)
    for number, part in enumerate(path.parts[1:], 2):
        step = resolved / part
        if step.is_symlink():
            target = _system_link_target(step)
            if target != home and target not in home.parents:
                return step.joinpath(*path.parts[number:])
            step = target
        resolved = step
        if resolved not in above:  # the home folder itself, or off the way to it
            return resolved.joinpath(*path.parts[number:])
    return resolved


def _open_folder(path):
    """A descriptor of the folder ``path``, absolute and made if missing, reached
    through no symbolic link: what is created relative to it lands there."""
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(path.anchor, flags)
    try:
        for number, part in enumerate(path.parts[1:], 2):
            if number == len(path.parts):
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o700, dir_fd=descriptor)
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _no_pictures(client, ask, selected, error):
    """Why there are no pictures to save of ``selected``'s check. A run that is
    not there raises that instead."""
    if __package__:
        from . import factory_orch_protocol as protocol, factory_screenshot
        from .factory_text import visible
    else:
        import factory_orch_protocol as protocol
        import factory_screenshot
        from factory_text import visible

    run = ask("orch_run", {"run_id": selected["run_id"], "extras": True})["run"]
    if error.code == "output-lost":
        return "This run has no pictures: they are not kept after Factory restarts."
    result = run.get("result")
    if not result:
        if run["state"] in ("applied", "discarded", "stopped"):
            return f"This run has no pictures: it was {run['state']}."
        return "This run has no pictures: it has no checked result."
    checks = {check["name"]: check for check in result["checks"]}
    if (check := checks.get(selected["check"])) is None:
        names = ", ".join(visible(name, prose=True) for name in checks)
        listed = f" Its checks: {names}." if names else ""
        return f"This run has no check of that name, so no pictures.{listed}"
    # A large view names the commands in the plan only.
    planned = (run.get("plan") or {}).get("checks", ())
    argv = check.get("argv") or next(
        (c.get("argv") for c in planned if c["name"] == check["name"]), None
    )
    if argv and not factory_screenshot.is_screenshot(argv):
        return "That check has no pictures: it is not a screenshot check."
    if check["state"] in ("waiting", "running"):
        return "That check has no pictures yet: it has not finished."
    try:
        said = ask("orch_output", {**selected, "offset": 0})["text"].splitlines()
    except client.FactoryError:
        said = []
    # Only the driver's own fixed reasons are repeated, never other output.
    for reason in (
        factory_screenshot.NO_BROWSER,
        factory_screenshot.NO_TEXT,
        factory_screenshot.NEEDS_SOCKETS,
    ):
        if reason in said:
            return f"That check has no pictures. {reason}"
    return (
        "That check has no pictures: none were taken or kept. "
        "'oc-box factory output' shows what it said."
    )


def _save_screenshots(box, ask, selected, folder):
    """Fetch a screenshot check's pictures and write them, checked once more, under
    names chosen here. Nothing is printed to the terminal but the paths: agent
    code drew the pictures."""
    if __package__:
        from .file_preview_png import validate_canonical
    else:
        from file_preview_png import validate_canonical

    pictures, number, count = [], 0, 1
    while number < count:
        pages, offset = [], 0
        while offset is not None:
            reply = ask("orch_shot", {**selected, "number": number, "offset": offset})
            pages.append(reply["data"])
            offset, count, size = reply["next"], reply["count"], reply["size"]
        try:
            png = base64.b64decode("".join(pages), validate=True)
            validate_canonical(png)
        except (ValueError, binascii.Error):
            raise box.BoxError("A screenshot is not a safe PNG image.") from None
        number += 1
        pictures.append((f"{selected['run_id']}-{number}-{size}.png", png))
    try:
        if folder is None:
            made = tempfile.mkdtemp(prefix="oc-box-screenshots-")
            folder = os.path.realpath(made)  # TMPDIR may lead through a link
        folder = Path(os.path.abspath(folder))
        descriptor = _open_folder(_past_system_links(folder))
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            for name, png in pictures:
                created = os.open(name, flags, 0o600, dir_fd=descriptor)
                with os.fdopen(created, "wb") as handle:
                    handle.write(png)
        finally:
            os.close(descriptor)
    except FileExistsError:
        raise box.BoxError("A file of that name exists already; choose --output.") from None
    except OSError as error:
        if error.errno in (errno.ENOTDIR, errno.ELOOP):
            raise box.BoxError(
                "The screenshot folder must be a folder reached through no symbolic "
                "link, apart from the system's own above your home folder."
            ) from None
        raise box.BoxError(f"Could not save the screenshots: {error.strerror}.") from None
    print(
        "Made by agent code: a picture can show anything, including fake oc-box "
        "messages."
    )
    for name, _ in pictures:
        print(folder / name)


def _show_status(client, workspace_id, state_root, *, as_json, path=None):
    if __package__:
        from . import factory_orch_daemon
        from . import factory_orch_protocol as protocol
    else:
        import factory_orch_daemon
        import factory_orch_protocol as protocol

    silent = False
    try:
        view = client.orch(workspace_id, "orch_snapshot", state_root=state_root)
    except client.FactoryError as error:
        if error.code not in ("unavailable", "unverified"):
            raise
        view, silent = None, error.code == "unverified"  # none, or still starting
    gone = view is not None and _window_gone(client, workspace_id, state_root)
    rows = [] if view is None else view["runs"]
    if gone:
        rows = [
            row
            for row in rows
            if row["state"] not in protocol.FINISHED_STATES
            or protocol.keeps_work(row)
            or row["recoverable"]
        ]
    elif view is None and not silent and path is not None:
        # An unfinished apply keeps no coordinator, and must stay in sight.
        saved = factory_orch_daemon.saved_runs(path)
        rows = [row for row in saved if row["recoverable"]]
    if as_json:
        reply = {
            "workspace_id": workspace_id,
            "ready": view is not None and not gone,
            "orchestrator_runs": rows,
        }
        if gone:
            reply["coordinator"] = "owner-gone"
        print(json.dumps(reply, ensure_ascii=True, separators=(",", ":")))
    elif silent:
        print("Factory did not answer for this workspace. Try again in a moment.")
    elif view is None:
        print(
            "Factory is not running for this workspace. A goal starts it once the "
            "workspace is open ('oc-box start'). 'oc-box factory runs' lists saved runs."
        )
        for row in rows:
            print(
                f"{row['id']}: an apply to your checkout did not finish. Open the "
                "workspace with 'oc-box start' first, then run:\n"
                f"  oc-box factory recover {row['id']}"
            )
    elif gone:
        _print_held(protocol, rows, view.get("owner"))
    else:
        print("Factory is running for this workspace.")
        for row in rows:
            print(_run_line(protocol, row))
        if not rows:
            print("No orchestrator runs.")


def cli(box, arguments):
    command = []
    # What follows -- is a check's command, which argparse must not read.
    if arguments[:1] == ["checks"] and "--" in arguments:
        cut = arguments.index("--")
        arguments, command = arguments[:cut], arguments[cut + 1 :]
    args = parser().parse_args(arguments)
    if command:
        args.argv += command
    action = args.action
    if os.environ.get("OC_BOX_CONTAINER") == "1":
        raise box.BoxError("Run 'oc-box factory' from a host terminal.")

    if __package__:
        from . import factory_client
    else:
        import factory_client

    if (
        action in _ORCH_ACTIONS
        and hasattr(args, "run_id")
        and not factory_client.RUN_ID.fullmatch(args.run_id)
    ):
        raise box.BoxError("Invalid Factory run ID.")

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
                factory_client,
                workspace_id,
                box.state_root(),
                as_json=args.json,
                path=path,
            )
        else:
            if __package__:
                from . import factory_service
            else:
                import factory_service
            if not args.detached:
                print(
                    "Starting Factory in the foreground. Check 'oc-box factory status' for readiness.",
                    flush=True,
                )
            factory_service.serve(box, path, data, detached=args.detached)
    except factory_client.FactoryError as error:
        raise box.BoxError(str(error)) from None
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise box.BoxError(
            "Factory could not verify the request. Check Factory status before retrying."
        ) from None
    return 0
