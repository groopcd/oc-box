"""A Factory orchestrator that serves the real socket with synthetic runs.

Studio, Textual and terminal tests use it. It runs nothing and reads no project.

    python3 tests/fake_orchestrator.py --state-root DIR --scenario mockup

    with FakeOrchestrator(state_root, workspace_id, "plan") as fake:
        ...  # factory_client.orch(workspace_id, ..., state_root=state_root)
        fake.advance()  # one step for every run that is not waiting
        fake.fail_next("plan-changed")  # the next write is refused
        fake.calls  # [(action, payload)] of every well-formed write
"""

import argparse
import contextlib
import copy
import hashlib
import os
import socket
import sys
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from oc_box import factory_client, factory_service
from oc_box import factory_orch_protocol as protocol
from oc_box.factory_client import FactoryError


SCENARIOS = (
    "mockup",
    "plan",
    "ready",
    "failed",
    "unavailable",
    "limits",
    "recover",
)
WORKSPACE = "1" * 32
BASE = "a" * 40
HEAD = "b" * 40


def write_set(head):
    """What the host would name the changes of the result ``head``."""
    return hashlib.sha256(head.encode()).hexdigest()


_named = write_set  # ``_orch_apply`` takes the client's under this name
PLANNER_MODEL = "example-a/sol"
BUILDER_MODEL = "example-a/sol"
REVIEWER_MODEL = "example-b/sonnet#high"
MODELS = (
    {"model": PLANNER_MODEL, "label": "GPT-6.2 Sol", "supported": True},
    {"model": "example-b/sonnet", "label": "Claude Sonnet 5.5", "supported": True},
    {"model": REVIEWER_MODEL, "label": "Claude Sonnet 5.5", "supported": True},
    {
        "model": "github-copilot/sonnet",
        "label": "Claude Sonnet 5.5 (Copilot)",
        "supported": False,
    },
)
CHECK = {"name": "Unit tests", "argv": ["python3", "-m", "pytest", "-q"]}
TASKS = (
    ("t1", "Command", "Add the workspace summary command.", ["src/"]),
    ("t2", "Tests", "Cover the new command and a missing workspace.", ["tests/"]),
    ("t3", "Docs", "Document the command.", ["docs/", "README.md"]),
)
FILES = (
    ("src/example_cli.py", "M", 41, 3),
    ("tests/test_summary.py", "A", 48, 0),
    ("docs/cli.md", "M", 12, 1),
)
FLAGS = ((".github/workflows/ci.yml", "ci"), ("scripts/release.sh", "script"))
_STAGE = {
    "planning": 0,
    "awaiting_plan": 0,
    "preparing": 1,
    "building": 1,
    "combining": 2,
    "verifying": 3,
    "ready": 4,
    "applying": 4,
}
_SUMMARY = {
    "planning": "Planning",
    "awaiting_plan": "Waiting for your approval",
    "preparing": "Installing dependencies",
    "building": "Building",
    "combining": "Combining changes",
    "verifying": "Checks and reviews running",
    "ready": "Changes ready to review",
    "applying": "Applying to your checkout",
    "applied": "Applied to your checkout",
    "discarded": "Discarded",
    "stopped": "Stopped",
}
_ROW = (
    "id title group state reason paused summary attention revision created_at "
    "recoverable"
).split()


def _role(agent_id):
    if agent_id == "planner":
        return "planner"
    return "reviewer" if agent_id in protocol.REVIEWER_IDS else "builder"


def _agent(agent_id, name, state, *, task="", latest="", changes=()):
    role = _role(agent_id)
    return {
        "id": agent_id,
        "role": role,
        "name": name,
        "model": {
            "planner": PLANNER_MODEL,
            "builder": BUILDER_MODEL,
            "reviewer": REVIEWER_MODEL,
        }[role],
        "state": state,
        "group": protocol.agent_group(state),
        "task": task,
        "latest": latest,
        "changes": [
            {"path": path, "added": added, "removed": removed}
            for path, added, removed in changes
        ],
        "changes_total": len(changes),
    }


SETUP = {
    "servers": [
        {
            "name": "docs",
            "type": "remote",
            "program": "",
            "variables": [],
            "project": False,
        },
        {
            "name": "search",
            "type": "local",
            "program": "npx",
            "variables": ["SEARCH_API_KEY"],
            "project": False,
        },
    ],
    "left_out": ["MCP server files: it does not run in the workspace"],
    "more": 0,
}


def _plan(tasks=TASKS, checks=(CHECK,)):
    return {
        "revision": 1,
        "summary": f"The planner split this into {len(tasks)} tasks.",
        "tasks": [
            {"id": task, "name": name, "goal": goal, "paths": list(paths)}
            for task, name, goal, paths in tasks
        ],
        "checks": [{"baseline": "passed", **copy.deepcopy(c)} for c in checks],
        "prepare": [["uv", "sync", "--frozen"]],
        "setup": copy.deepcopy(SETUP),
    }


def _result(*, files=FILES, flags=(), check="passed", findings=(), conflicts=()):
    """``findings`` are the second reviewer's objections."""
    blockers = ["checks"] if check in ("failed", "timeout") else []
    needs = [
        need for need, present in (("flags", flags), ("findings", findings)) if present
    ]
    return {
        "head": HEAD,
        "files": [
            {"path": path, "status": status, "added": added, "removed": removed}
            for path, status, added, removed in files
        ],
        "files_total": len(files),
        "flags": [{"path": path, "category": category} for path, category in flags],
        "flags_total": len(flags),
        "conflicts": list(conflicts),
        "checks": [
            {
                **copy.deepcopy(CHECK),
                "state": check,
                "baseline": "passed" if check == "failed" else "not-run",
                "exit": {"passed": 0, "failed": 1}.get(check),
            }
        ],
        "reviews": [
            {
                "agent_id": "r1",
                "decision": "approve",
                "findings": [],
                "notes": "The change does what was asked.",
            },
            {
                "agent_id": "r2",
                "decision": "changes-requested" if findings else "approve",
                "findings": [
                    {"path": path, "line": line, "text": text}
                    for path, line, text in findings
                ],
                "notes": "",
            },
        ],
        "details_lost": False,
        "apply": {"allowed": not blockers, "needs": needs, "blockers": blockers},
    }


DIFF = (
    "diff --git a/src/example_cli.py b/src/example_cli.py\n"
    "--- a/src/example_cli.py\n"
    "+++ b/src/example_cli.py\n"
    "@@ -1,2 +1,4 @@\n"
    " def main():\n"
    "-    return 0\n"
    "+    summary = summarize()\n"
    "+    print(summary)\n"
    "+    return 0\n"
)


class FakeOrchestrator:
    """Serve one scenario on the workspace's Factory socket while entered."""

    def __init__(self, state_root, workspace_id=WORKSPACE, scenario="mockup"):
        if scenario not in SCENARIOS:
            raise ValueError(f"Unknown scenario: {scenario}")
        self.state_root = Path(state_root)
        self.workspace_id = workspace_id
        self.generation = uuid.uuid4().hex
        self.revision = 1
        self.available, self.unavailable = True, None
        self.owner = True
        self.line_endings = []  # paths the host would write with CRLF
        self.unprotected = False  # whether only the workspace could write them
        self.models_state, self.models = "ready", list(MODELS)
        self.calls = []
        self.closed = False
        self.address = None
        self._runs = []  # oldest first
        self._keys = {}  # request key: (inputs, run ID)
        self._failures = []
        self._count = 0
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._server = self._thread = None
        getattr(self, "_scenario_" + scenario)()

    # ---- serving --------------------------------------------------------------
    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.close()

    def start(self):
        self.address = factory_client.address(
            self.workspace_id, state_root=self.state_root, create=True
        )
        with socket.socket(socket.AF_UNIX) as probe:
            try:
                probe.connect(str(self.address))
            except ConnectionRefusedError:  # left by a killed fixture
                self.address.unlink()
            except FileNotFoundError:
                pass
        self._server = socket.socket(socket.AF_UNIX)
        self._server.bind(str(self.address))  # refuses while another one serves
        os.chmod(self.address, 0o600)
        self._server.listen(8)
        self._server.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        if self._thread is not None:
            # Wake the accept at once instead of waiting out its timeout.
            with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX) as wake:
                wake.connect(str(self.address))
            self._thread.join()
            self._thread = None
            self._server.close()
            self.address.unlink(missing_ok=True)
        self.closed = True

    def _serve(self):
        while not self._stop.is_set():
            try:
                stream, _ = self._server.accept()
            except TimeoutError:
                continue
            with stream:
                if self._stop.is_set():
                    break
                try:
                    self._answer(stream)
                except (OSError, factory_client.FactoryError):
                    pass
            if self.closed:  # after orch_shutdown
                self._server.close()
                self.address.unlink(missing_ok=True)
                return

    def _answer(self, stream):
        stream.settimeout(1)
        if not factory_client.same_user(stream):
            return
        response = {
            "version": factory_client.VERSION,
            "workspace_id": self.workspace_id,
        }
        limit = factory_client.REPLY_LIMIT
        try:
            request = factory_client.read_record(stream, protocol.REQUEST_LIMIT)
            if (
                set(request) - {"generation"}
                != {"version", "workspace_id", "action", "payload"}
                or request["version"] != factory_client.VERSION
                or request["workspace_id"] != self.workspace_id
                or not isinstance(request["action"], str)
                or type(request["payload"]) is not dict
            ):
                raise FactoryError("invalid")
            action = request["action"]
            limit = factory_client.reply_limit(action)
            with self._lock:
                data = self._dispatch(
                    action, request["payload"], request.get("generation")
                )
            if data is None:  # a lost reply
                return
            response["data"] = data
        except FactoryError as error:
            response["error"] = error.code
        except (ValueError, RecursionError):
            response["error"] = "invalid"
        stream.sendall(
            factory_client.encode_record(response, limit, ensure_ascii=False)
        )

    def _dispatch(self, action, payload, generation):
        write = action in protocol.WRITE_ACTIONS
        if (write and generation is None) or generation not in (None, self.generation):
            raise FactoryError("unavailable")
        if action == "snapshot" and not payload:
            return factory_service._snapshot(self)
        if not protocol.valid_request(action, payload):
            raise FactoryError("invalid")
        if write:
            self.calls.append((action, copy.deepcopy(payload)))
        failure = self._take_failure(action, write)
        if failure not in (None, "unverified"):
            raise FactoryError(failure)
        data = getattr(self, "_" + action)(**payload)
        # "unverified": the write happened, but the reply never arrives.
        return None if failure else data

    # ---- test controls ----------------------------------------------------------
    @property
    def run_ids(self):
        """Newest first, as the snapshot lists them."""
        with self._lock:
            return [run.view["id"] for run in reversed(self._runs)]

    def fail_next(self, code, action=None):
        """Refuse the next write, or the next ``action``, with ``code``.

        With ``"unverified"`` the request takes effect but its reply is lost.
        """
        if code not in factory_client.ERRORS:
            raise ValueError(f"Unknown Factory error: {code}")
        with self._lock:
            self._failures.append((code, action))

    def _take_failure(self, action, write):
        for index, (code, wanted) in enumerate(self._failures):
            if wanted == action or (wanted is None and write):
                del self._failures[index]
                return code
        return None

    def advance(self, run_id=None):
        """Move every run that is not waiting or paused (or one run) one step."""
        with self._lock:
            for run in list(self._runs):
                view = run.view
                if run_id not in (None, view["id"]) or view["requests"]:
                    continue
                if view["paused"] and view["state"] != "applying":
                    continue
                step = getattr(self, "_after_" + view["state"], None)
                if step is not None:
                    step(run)
                    self._touch(run)

    def _after_planning(self, run):
        view = run.view
        self._agent_of(run, "planner").update(
            state="done", latest=f"{len(TASKS)} tasks"
        )
        view["base"] = BASE if view["base"] == "HEAD" else view["base"]
        view["plan"] = _plan()
        self._say(run, "planner", "reply", view["plan"]["summary"])
        view["state"] = "awaiting_plan"
        if view["approval"] == "start":
            view["state"] = "preparing"

    def _after_preparing(self, run):
        view = run.view
        view["state"] = "building"
        for index, task in enumerate(view["plan"]["tasks"]):
            working = index < view["max_agents"]
            view["agents"].append(
                _agent(
                    task["id"],
                    task["name"],
                    "working" if working else "queued",
                    task=task["goal"],
                )
            )
            self._say(run, task["id"], "prompt", task["goal"])

    def _after_building(self, run):
        view = run.view
        builders = [a for a in view["agents"] if a["role"] == "builder"]
        for agent in builders:
            if agent["state"] == "working":
                agent.update(state="done", latest="1 file changed")
                agent["changes"] = [
                    {"path": "src/example_cli.py", "added": 4, "removed": 1}
                ]
                agent["changes_total"] = 1
        queued = [a for a in builders if a["state"] == "queued"]
        for agent in queued[: view["max_agents"]]:
            agent["state"] = "working"
        if not queued and not any(a["state"] == "asking" for a in builders):
            if any(a["state"] == "done" for a in builders):
                view["state"] = "combining"
            else:
                view.update(state="failed", reason="no-changes")

    def _after_combining(self, run):
        view = run.view
        view["state"] = "verifying"
        for agent_id in protocol.REVIEWER_IDS:
            view["agents"].append(
                _agent(agent_id, f"Reviewer {agent_id[1]}", "working")
            )

    def _after_verifying(self, run):
        view = run.view
        for agent in view["agents"]:
            if agent["role"] == "reviewer":
                agent.update(state="done", latest="Approves")
        view["state"] = "ready"
        view["result"] = _result()
        run.diff, run.outputs = DIFF, {CHECK["name"]: "3 passed in 0.21s\n"}

    def _after_applying(self, run):
        run.view["state"] = "applied"

    # ---- run bookkeeping ------------------------------------------------------
    def _add(
        self,
        title,
        state,
        *,
        reason=None,
        agents=(),
        plan=None,
        result=None,
        failed_stage=None,
        approval="ask",
        permissions="ask",
        max_agents=3,
        base=BASE,
        source="cli",
        models=None,
        diff="",
        outputs=None,
    ):
        self._count += 1
        view = {
            "id": f"F-{self._count:016x}",
            "title": protocol.clip(title, protocol.TITLE_BYTES),
            "group": protocol.run_group(state),
            "state": state,
            "reason": reason,
            "paused": False,
            "summary": "",
            "attention": 0,
            "revision": 0,
            "recoverable": False,
            "created_at": int(time.time()) - 3600 + self._count,
            "source": source,
            "base": base,
            "approval": approval,
            "permissions": permissions,
            "max_agents": max_agents,
            "models": models
            or {
                "planner": PLANNER_MODEL,
                "builder": BUILDER_MODEL,
                "reviewer": REVIEWER_MODEL,
            },
            "warnings": [],
            "truncated": False,
            "stages": [],
            "plan": plan,
            "agents": list(agents),
            "requests": [],
            "notes": [],
            "result": result,
        }
        run = SimpleNamespace(
            view=view,
            failed_stage=failed_stage,
            diff=diff,
            outputs=dict(outputs or {}),
            transcripts={},
            interrupted=False,  # an unfinished apply blocks this ready run
            aside=None,  # the result while a round runs
            fixes=0,
            message="",  # of the running fix round
            moved=False,  # an apply was refused as HEAD has moved
        )
        self._runs.append(run)
        self._touch(run)
        return run

    def hold(self, run_id, agent_id="t1", *, no_retry=""):
        """A builder, or the resolver, failed and waits for the user."""
        with self._lock:
            run = self._find(run_id)
            text = protocol.REASON_TEXT["agent"]
            self._agent_of(run, agent_id).update(
                state="failed",
                latest=text,
                attempt=1,
                failure={"reason": "agent", "text": text, "no_retry": no_retry},
            )
            self._touch(run)

    def meter(self, run_id, agent_id="t1"):
        """An agent's and its run's model usage, as the coordinator words it."""
        with self._lock:
            run = self._find(run_id)
            for holder, limits in (
                (self._agent_of(run, agent_id), ()),
                (run.view, (300, 8_000_000)),
            ):
                usage = {"requests": 12, "tokens": 80_000}
                if limits:
                    usage |= {"max_requests": limits[0], "max_tokens": limits[1]}
                text = protocol.usage_text(12, 80_000, *limits)
                holder["usage"] = {**usage, "text": text}
            self._touch(run)

    def _held(self, view):
        return [
            agent
            for agent in view["agents"]
            if agent.get("failure") and agent["state"] == "failed"
        ]

    def _offers(self, view):
        offers = []
        for agent in self._held(view):
            if not agent["failure"]["no_retry"]:
                offers.append({"action": "retry", "agent_id": agent["id"]})
            if agent["id"] in protocol.TASK_IDS:
                offers.append({"action": "drop", "agent_id": agent["id"]})
        return offers

    def _round_offers(self, run):
        view, result = run.view, run.view["result"]
        if (
            result is None
            or view["state"] not in ("ready", "failed")
            or view["recoverable"]
            or (view.get("round") or {}).get("number", 0) >= protocol.RUN_ROUNDS
        ):
            return []
        asked = any(
            c["state"] in ("failed", "timeout") for c in result["checks"]
        ) or any(r["decision"] == "changes-requested" for r in result["reviews"])
        unverified = any(
            c["state"] in ("waiting", "running") for c in result["checks"]
        ) or any(r["decision"] in ("pending", "invalid") for r in result["reviews"])
        offers = []
        if run.fixes < protocol.ROUNDS:
            offers.append(
                {"action": "fix"} if asked else {"action": "fix", "needs_message": True}
            )
        if run.moved or protocol.keeps_work(view):
            offers.append({"action": "move"})
        if unverified:
            offers.append({"action": "verify"})
        return offers

    def _set_round(self, run, kind, number, outcome):
        run.view["round"] = {
            "number": number,
            "fixes": run.fixes,
            "kind": kind,
            "outcome": outcome,
            "text": protocol.round_text(kind, run.fixes, outcome)
            + (protocol.used_up_text(number, run.fixes) if outcome else ""),
        }

    def end_round(self, run_id, outcome="adopted", head="c" * 40, files=("app.py",)):
        """Finish the round a run is in; an adopted one has a new head, except a
        verification."""
        with self._lock:
            run = self._find(run_id)
            view = run.view
            state, result = run.aside
            run.aside = None
            kind = view["round"]["kind"]
            if outcome == "adopted" and kind == "fix":
                objected = [
                    r for r in result["reviews"] if r["decision"] == "changes-requested"
                ]
                earlier = [{"round": 0, "reviews": copy.deepcopy(objected)}]
                result |= {"head": head, "earlier": earlier if objected else []}
                result |= {"round_files": list(files), "round_files_total": len(files)}
                if run.message:
                    result["asked"] = [run.message]
            elif outcome == "adopted" and kind == "move":
                result |= {"head": head, "moved_from": view["base"]}
                view["base"], run.moved = "d" * 40, False
                result["apply"]["blockers"] = []
            elif outcome == "adopted":
                for review in result["reviews"]:
                    if review["decision"] in ("pending", "invalid"):
                        review["decision"] = "approve"
                result["apply"] = {"allowed": True, "needs": [], "blockers": []}
            if kind == "fix" and run.message:
                result["unused_message"] = "" if outcome == "adopted" else run.message
            view.update(state=state, result=result)
            self._set_round(run, kind, view["round"]["number"], outcome)
            self._touch(run)

    def _touch(self, run):
        view = run.view
        waiting = {request["agent_id"] for request in view["requests"]}
        waiting |= {agent["id"] for agent in self._held(view)}
        for agent in view["agents"]:
            agent["group"] = protocol.agent_group(
                agent["state"], agent["id"] in waiting
            )
        state = view["state"]
        view["recoverable"] = state == "uncertain" or (
            state == "ready" and run.interrupted
        )
        view["group"] = protocol.run_group(state, bool(waiting))
        view["attention"] = len(view["requests"]) or int(
            state in ("awaiting_plan", "ready")
        )
        view["summary"] = self._summary(view)
        view["stages"] = self._stages(run)
        view["revision"] += 1
        self.revision += 1

    def _failed_check(self, view):
        names = ", ".join(c["name"] for c in view["result"]["checks"])
        return f"Check failed: {names}"

    def _summary(self, view):
        state = view["state"]
        if view["requests"]:
            count = len(view["requests"])
            return f"{count} question{'s' * (count > 1)} waiting"
        if held := self._held(view):
            return f"{held[0]['id']} failed: retry or drop"
        if view["paused"]:
            return "Paused"
        if state == "building":
            count = sum(a["state"] == "working" for a in view["agents"])
            return f"{count} agent{'s' * (count != 1)} working"
        if state == "failed" and view["reason"] == "checks" and view["result"]:
            return self._failed_check(view)[:60] + protocol.KEPT_SUFFIX
        if state in ("failed", "uncertain"):
            return protocol.REASON_TEXT[view["reason"] or "uncertain"]
        return _SUMMARY[state]

    def _stages(self, run):
        view = run.view
        state = view["state"]
        if state in _STAGE:
            current, status = _STAGE[state], "active"
        elif state == "applied":
            current, status = len(protocol.STAGES), "done"
        elif state == "discarded":
            current, status = len(protocol.STAGES) - 1, "waiting"
        else:
            current = 1 if run.failed_stage is None else run.failed_stage
            status = "failed"
        builders = [a for a in view["agents"] if a["role"] == "builder"]
        counts = " · ".join(
            f"{number} {name}"
            for name in ("done", "working", "asking", "queued")
            if (number := sum(a["state"] == name for a in builders))
        )
        details = {
            "plan": protocol.PLAN_WAITS_TEXT if state == "awaiting_plan" else "",
            "build": counts,
            "combine": "",
            "verify": "Checks and 2 reviews",
            "apply": "Your decision",
        }
        if view["reason"] == "checks" and view["result"]:
            details["verify"] = self._failed_check(view)
        return [
            {
                "id": stage,
                "state": "done"
                if index < current
                else status
                if index == current
                else "waiting",
                "detail": details[stage],
            }
            for index, stage in enumerate(protocol.STAGES)
        ]

    def _say(self, run, agent_id, kind, text):
        entries = run.transcripts.setdefault(agent_id, [])
        entries.append(
            {
                "seq": entries[-1]["seq"] + 1 if entries else 1,
                "kind": kind,
                "text": protocol.clip(text, protocol.ENTRY_BYTES, lines=True),
            }
        )
        used = sum(len(entry["text"].encode()) for entry in entries)
        while used > protocol.TRANSCRIPT_LIMIT:
            used -= len(entries.pop(0)["text"].encode())

    def _note(self, run, sender, to, kind, text, delivery):
        notes = run.view["notes"]
        notes.append(
            {
                "seq": notes[-1]["seq"] + 1 if notes else 1,
                "time": int(time.time()),
                "from": sender,
                "to": to,
                "kind": kind,
                "text": text,
                "delivery": delivery,
            }
        )

    def _request(self, run, request_id, agent_id, kind, **fields):
        run.view["requests"].append(
            {
                "id": request_id,
                "agent_id": agent_id,
                "kind": kind,
                "action": "",
                "resources": [],
                "patterns": [],
                "host": "",
                "message": "",
                "held": True,
                "created_at": int(time.time()),
                **fields,
            }
        )
        self._touch(run)

    def _find(self, run_id):
        for run in self._runs:
            if run.view["id"] == run_id:
                return run
        raise FactoryError("not-found")

    def _agent_of(self, run, agent_id):
        for agent in run.view["agents"]:
            if agent["id"] == agent_id:
                return agent
        raise FactoryError("not-found")

    def _unfinished(self):
        return [
            run
            for run in self._runs
            if run.view["state"] not in protocol.FINISHED_STATES
        ]

    def _end_agents(self, run):
        for agent in run.view["agents"]:
            if agent["state"] not in protocol.FINISHED_AGENT_STATES:
                agent["state"] = "stopped"
        run.view["requests"].clear()

    # ---- reads --------------------------------------------------------------------
    def _orch_snapshot(self):
        views = [run.view for run in reversed(self._runs)]
        used = sum(
            agent["state"] in protocol.SLOT_STATES
            for run in self._unfinished()
            for agent in run.view["agents"]
        )
        return {
            "workspace_id": self.workspace_id,
            "generation": self.generation,
            "revision": self.revision,
            "available": self.available,
            "unavailable": self.unavailable,
            "owner": self.owner,
            "slots": {"used": min(used, protocol.SLOTS), "total": protocol.SLOTS},
            "attention": sum(view["group"] == "needs_you" for view in views),
            "runs": [{key: view[key] for key in _ROW} for view in views],
        }

    def _orch_run(
        self,
        run_id,
        extras=False,
        rounds=False,
        replies=False,
        said=False,
        messages=False,
        writes=False,
    ):
        view = copy.deepcopy(self._find(run_id).view)
        if view["result"] is not None:
            if replies:
                view["result"].setdefault("replies", [])
            else:
                view["result"].pop("replies", None)
        for agent in view["agents"]:
            if extras:
                agent.setdefault("usage", None)
                agent.setdefault("attempt", 1)
                agent.setdefault("failure", None)
            else:
                agent.pop("usage", None)
                agent.pop("attempt", None)
                agent.pop("failure", None)
        if view["result"] is not None:
            added = {
                "earlier": [],
                "round_files": [],
                "round_files_total": 0,
                "moved_from": None,
                "asked": [],
                "unused_message": "",
            }
            for key, empty in added.items():
                if rounds:
                    view["result"].setdefault(key, empty)
                else:
                    view["result"].pop(key, None)
        if rounds:
            view.setdefault("round", None)
        else:
            view.pop("round", None)
        if writes and view["result"] is not None and view["result"]["head"]:
            view["result"]["write_set"] = write_set(view["result"]["head"])
            if self.line_endings:
                view["result"]["crlf"] = list(self.line_endings)
                view["result"]["crlf_total"] = len(self.line_endings)
            if self.unprotected:
                apply = view["result"]["apply"]
                needs = [*apply["needs"], "unprotected"]
                view["result"]["apply"] = {**apply, "needs": needs}
        if extras:
            view.setdefault("usage", None)
            view["offers"] = self._offers(view)
            if rounds:
                view["offers"] += self._round_offers(self._find(run_id))
            if view["result"] is not None:
                view["result"]["dropped"] = [
                    {"id": agent["id"], "name": agent["name"]}
                    for agent in view["agents"]
                    if agent["id"] in protocol.TASK_IDS and agent["state"] == "stopped"
                ]
        return {
            "workspace_id": self.workspace_id,
            "generation": self.generation,
            "run": protocol.fit_run(view),
        }

    def _orch_retry_agent(self, run_id, agent_id, attempt, message):
        run = self._find(run_id)
        offer = {"action": "retry", "agent_id": agent_id}
        agent = self._agent_of(run, agent_id)
        if offer not in self._offers(run.view) or attempt != agent["attempt"] + 1:
            raise FactoryError("not-retryable")
        agent.update(state="working", latest="", attempt=attempt, failure=None)
        return self._done(run)

    def _orch_fix(self, run_id, head, round, message, comments=(), findings=()):
        run = self._find(run_id)
        offer = protocol.offered({"offers": self._round_offers(run)}, "fix")
        said = message.strip() or comments or findings
        if offer and offer.get("needs_message") and not said:
            raise FactoryError("message-required")
        reply = self._start_round("fix", run_id, head, round)
        run.message = message
        return reply

    def _orch_move(self, run_id, head, round):
        return self._start_round("move", run_id, head, round)

    def _orch_verify(self, run_id, head, round):
        return self._start_round("verify", run_id, head, round)

    def _start_round(self, kind, run_id, head, number):
        run = self._find(run_id)
        view = run.view
        started = (view.get("round") or {}).get("number", 0)
        offers = {"offers": self._round_offers(run)}
        if protocol.offered(offers, kind) is None or number != started + 1:
            raise FactoryError("not-offered")
        if head != view["result"]["head"]:
            raise FactoryError("head-mismatch")
        run.aside = view["state"], view["result"]
        run.fixes += kind == "fix"
        state = {"fix": "building", "move": "combining", "verify": "verifying"}[kind]
        view.update(state=state, reason=None, result=None)
        self._set_round(run, kind, number, None)
        return self._done(run)

    def _orch_models(self, model=None):
        models = self.models if self.models_state == "ready" else []
        if model is not None:
            models = [
                item
                for item in models
                if item["model"] == model or item["model"].startswith(f"{model}#")
            ]
        return protocol.fit_models({"state": self.models_state, "models": models})

    def _orch_diff(self, run_id, offset):
        run = self._find(run_id)
        if run.view["result"] is None:
            raise FactoryError("not-found")
        text, after = protocol.page(run.diff, offset)
        return {"head": run.view["result"]["head"], "text": text, "next": after}

    def _orch_output(self, run_id, check, offset):
        outputs = self._find(run_id).outputs
        if check not in outputs:
            raise FactoryError("not-found")
        text, after = protocol.page(outputs[check], offset)
        return {"text": text, "next": after}

    def _orch_transcript(self, run_id, agent_id, offset):
        run = self._find(run_id)
        self._agent_of(run, agent_id)
        entries, after = protocol.page_entries(
            run.transcripts.get(agent_id, []), offset
        )
        return {"entries": entries, "next": after}

    # ---- writes -------------------------------------------------------------------
    def _orch_start(self, **payload):
        key = payload["request_key"]
        if key in self._keys:
            inputs, run_id = self._keys[key]
            if inputs != payload:
                raise FactoryError("request-conflict")
            return {"run_id": run_id}
        if key.partition(".")[0] != self.generation:
            raise FactoryError("receipt-expired")
        if self.unavailable is not None:
            raise FactoryError("unavailable")
        if not self.owner:
            raise FactoryError("owner-required")
        if len(self._unfinished()) >= protocol.UNFINISHED_RUNS:
            raise FactoryError("orch-limit")
        usable = {model["model"] for model in self.models if model["supported"]}
        models = {role: payload[role + "_model"] for role in protocol.ROLES}
        if self.models_state != "ready" or not usable.issuperset(models.values()):
            raise FactoryError("orch-models")
        if len(self._runs) >= protocol.KEPT_RUNS:
            oldest = next(
                run
                for run in self._runs
                if run.view["state"] in protocol.FINISHED_STATES
                and not run.view["recoverable"]
            )
            self._runs.remove(oldest)
        run = self._add(
            payload["goal"].replace("\n", " "),
            "planning",
            agents=[_agent("planner", "Planner", "working")],
            approval=payload["approval"],
            permissions=payload["permissions"],
            max_agents=payload["max_agents"],
            base=payload["base"],
            source=payload["source"],
            models=models,
        )
        run.view["agents"][0]["model"] = models["planner"]
        if second := payload.get("reviewer2_model"):
            run.view["models"] = {**models, "reviewer2": second}
        if payload.get("reviewer_web"):
            run.view["reviewer_web"] = True
        self._say(run, "planner", "prompt", payload["goal"])
        self._keys[key] = (dict(payload), run.view["id"])
        return {"run_id": run.view["id"]}

    def _done(self, run):
        self._touch(run)
        return {"ok": True}

    def _orch_approve(self, run_id, plan_revision):
        run = self._find(run_id)
        view = run.view
        if (
            view["state"] != "awaiting_plan"
            or view["plan"]["revision"] != plan_revision
        ):
            raise FactoryError("plan-changed")
        view["state"] = "preparing"
        return self._done(run)

    def _orch_revise(self, run_id, plan_revision, comment):
        run = self._find(run_id)
        view = run.view
        if view["state"] != "awaiting_plan" or view["plan"]["revision"] != plan_revision:
            raise FactoryError("plan-changed")
        view["plan"]["revision"] += 1
        view["plan"]["summary"] = f"Revised: {comment}"[: protocol.PLAN_SUMMARY_BYTES]
        return self._done(run)

    def _orch_answer(self, run_id, request_id, answer, message, via=None):
        run = self._find(run_id)
        requests = run.view["requests"]
        asked = next((item for item in requests if item["id"] == request_id), None)
        if asked is None:
            raise FactoryError("request-gone")
        same = ("kind", "action", "patterns", "host")
        answered = [
            item
            for item in requests
            if item is asked
            or (answer == "run" and all(item[key] == asked[key] for key in same))
        ]
        for item in answered:
            requests.remove(item)
            agent = self._agent_of(run, item["agent_id"])
            if agent["state"] == "asking" and not any(
                other["agent_id"] == agent["id"] for other in requests
            ):
                agent["state"] = "working"
            reply = f"You answered {answer}. {message}".strip()
            self._say(run, agent["id"], "status", reply)
        return self._done(run)

    def _orch_message(self, run_id, agent_id, text, via=None):
        run = self._find(run_id)
        agent = self._agent_of(run, agent_id)
        if agent["role"] != "builder":
            raise FactoryError("invalid")
        if agent["state"] in protocol.FINISHED_AGENT_STATES:
            raise FactoryError("agent-finished")
        delivery = (
            "queued" if agent["state"] in ("queued", "preparing") else "delivered"
        )
        self._note(run, "you", agent_id, protocol.MESSAGE_KIND, text, delivery)
        self._say(run, agent_id, "note", text)
        return self._done(run)

    def _orch_stop_agent(self, run_id, agent_id):
        run = self._find(run_id)
        agent = self._agent_of(run, agent_id)
        if agent in self._held(run.view) and agent_id in protocol.TASK_IDS:
            agent["failure"] = None
        elif agent["state"] in protocol.FINISHED_AGENT_STATES:
            raise FactoryError("agent-finished")
        if agent["role"] != "builder":
            raise FactoryError("not-stoppable")
        agent["state"] = "stopped"
        run.view["requests"][:] = [
            item for item in run.view["requests"] if item["agent_id"] != agent_id
        ]
        if "skipped" not in run.view["warnings"]:
            run.view["warnings"].append("skipped")
        return self._done(run)

    def _active(self, run_id):
        run = self._find(run_id)
        if run.view["state"] in (*protocol.FINISHED_STATES, "ready"):
            raise FactoryError("not-stoppable")
        return run

    def _orch_stop(self, run_id):
        run = self._active(run_id)
        run.failed_stage = _STAGE[run.view["state"]]
        self._end_agents(run)
        run.view.update(state="stopped", result=None)
        return self._done(run)

    def _orch_pause(self, run_id):
        run = self._active(run_id)
        run.view["paused"] = True
        return self._done(run)

    def _orch_resume(self, run_id):
        run = self._active(run_id)
        run.view["paused"] = False
        return self._done(run)

    def _orch_discard(self, run_id):
        run = self._find(run_id)
        if run.view["state"] not in (*protocol.FINISHED_STATES, "ready"):
            raise FactoryError("not-stoppable")
        if run.view["recoverable"]:
            raise FactoryError("recover-first")
        run.view["result"] = None
        run.diff, run.outputs = "", {}
        if run.view["state"] != "applied":
            run.view.update(state="discarded", reason=None)
        return self._done(run)

    def _orch_delete(self, run_id, kept=None):
        view = self._find(run_id).view
        if not protocol.removable(view):
            raise FactoryError("not-removable")
        if kept is False and protocol.keeps_work(view):
            raise FactoryError("loss-changed")
        self._runs.remove(self._find(run_id))
        self.revision += 1
        return {"ok": True}

    def _orch_clear(self, run_ids):
        gone = [
            run
            for run in self._runs
            if run.view["id"] in run_ids and protocol.removable(run.view)
        ]
        for run in gone:
            self._runs.remove(run)
        self.revision += 1
        return {"ok": True, "removed": len(gone)}

    def _orch_apply(
        self,
        run_id,
        head,
        ack_flags,
        ack_findings,
        ack_replaced=False,
        result_round=0,
        write_set=None,
        ack_unprotected=False,
    ):
        run = self._find(run_id)
        view = run.view
        if view["state"] != "ready":
            raise FactoryError("not-appliable")
        number = (view.get("round") or {}).get("number", 0)
        if view["result"]["head"] != head:
            raise FactoryError("head-mismatch")
        if result_round != number:
            raise FactoryError("round-mismatch")
        if write_set != _named(head):
            raise FactoryError("write-mismatch")
        apply = view["result"]["apply"]
        if set(apply["blockers"]) - {"checkout"}:  # "checkout" may be retried
            raise FactoryError("not-appliable")
        acknowledged = {
            "flags": ack_flags,
            "replaced": ack_replaced,
            "findings": ack_findings,
            "unprotected": ack_unprotected,
        }
        needs = [*apply["needs"], *(["unprotected"] if self.unprotected else [])]
        if not all(acknowledged[need] for need in needs):
            raise FactoryError("ack-required")
        view["state"] = "applying"
        apply["blockers"] = []
        return self._done(run)

    def _orch_recover(self, run_id):
        run = self._find(run_id)
        view = run.view
        if not view["recoverable"]:
            raise FactoryError("not-appliable")
        run.interrupted = False
        view.update(state="ready", reason=None)
        if view["result"] is not None:
            view["result"]["apply"]["blockers"] = []
        return self._done(run)

    def _orch_shutdown(self):
        if unfinished := self._unfinished():
            ready = all(run.view["state"] == "ready" for run in unfinished)
            raise FactoryError("shutdown-ready" if ready else "shutdown-active")
        self.closed = True
        return {"ok": True}

    # ---- scenarios ----------------------------------------------------------------
    def _scenario_mockup(self):
        failed = self._add(
            "Import cleanup",
            "failed",
            reason="checks",
            plan=_plan(),
            result=_result(check="failed"),
            failed_stage=3,
            diff=DIFF,
            outputs={CHECK["name"]: "1 failed, 2 passed in 0.34s\n"},
        )
        failed.view["agents"] = [_agent("planner", "Planner", "done")]
        self._add(
            "CLI docs refresh",
            "applied",
            agents=[_agent("planner", "Planner", "done")],
            plan=_plan(),
            result=_result(),
            diff=DIFF,
        )
        self._add(
            "Flaky import test",
            "building",
            agents=[
                _agent("planner", "Planner", "done", latest="1 task"),
                _agent("t1", "Fix", "working", latest="Running the test again"),
            ],
            plan=_plan((("t1", "Fix", "Make the import test stable.", ["tests/"]),)),
        )
        self._add(
            "Config loader tidy-up",
            "ready",
            agents=[
                _agent("planner", "Planner", "done"),
                _agent("t1", "Loader", "done", latest="3 files changed"),
                _agent("r1", "Reviewer 1", "done", latest="Approves"),
                _agent("r2", "Reviewer 2", "done", latest="Approves"),
            ],
            plan=_plan((("t1", "Loader", "Tidy the config loader.", ["src/"]),)),
            result=_result(),
            diff=DIFF,
            outputs={CHECK["name"]: "3 passed in 0.21s\n"},
        )
        run = self._add(
            "Add a workspace summary command",
            "building",
            agents=[
                _agent("planner", "Planner", "done", latest="3 tasks"),
                _agent(
                    "t1",
                    "Command",
                    "working",
                    task=TASKS[0][2],
                    latest="Editing src/example_cli.py",
                    changes=(("src/example_cli.py", 41, 3),),
                ),
                _agent(
                    "t2",
                    "Tests",
                    "asking",
                    task=TASKS[1][2],
                    latest="Wants to install a package",
                    changes=(
                        ("tests/test_summary.py", 48, 0),
                        ("tests/helpers.py", 6, 1),
                    ),
                ),
                _agent(
                    "t3",
                    "Docs",
                    "done",
                    task=TASKS[2][2],
                    latest="2 files changed",
                    changes=(("docs/cli.md", 12, 1), ("README.md", 2, 0)),
                ),
                _agent("r1", "Reviewer 1", "queued", latest="Starts after combining"),
                _agent("r2", "Reviewer 2", "queued", latest="Starts after combining"),
            ],
            plan=_plan(),
        )
        self._note(
            run,
            "t1",
            "t2",
            "interface",
            "summary() now returns a dict, not text.",
            "delivered",
        )
        self._note(
            run,
            "t3",
            "coordinator",
            "finding",
            "The --json flag has no help text.",
            "timeline",
        )
        self._note(
            run,
            "you",
            "t1",
            "message",
            "Keep the output under 20 lines.",
            "delivered",
        )
        self._request(
            run,
            "q1",
            "t2",
            "permission",
            action="bash",
            resources=["pip install pytest-mock"],
            patterns=["pip install *"],
            message="Uses the network. The agent waits until you answer.",
        )
        self._request(
            run,
            "q2",
            "t1",
            "network",
            action="network",
            host="api.example.com",
            held=False,
        )
        self._say(run, "t2", "prompt", TASKS[1][2])
        self._say(run, "t2", "reply", "I will add tests for the summary command.")
        self._say(run, "t2", "tool", "edit tests/test_summary.py")

    def _scenario_plan(self):
        run = self._add(
            "Add a workspace summary command",
            "awaiting_plan",
            agents=[_agent("planner", "Planner", "done", latest="3 tasks")],
            plan=_plan(),
        )
        self._say(run, "planner", "reply", run.view["plan"]["summary"])

    def _scenario_ready(self):
        run = self._add(
            "Add a workspace summary command",
            "ready",
            agents=[
                _agent("planner", "Planner", "done", latest="3 tasks"),
                *(_agent(task, name, "done") for task, name, _, _ in TASKS),
                _agent("r1", "Reviewer 1", "done", latest="Approves"),
                _agent("r2", "Reviewer 2", "done", latest="Requests changes"),
            ],
            plan=_plan(),
            result=_result(
                files=(*FILES, *((path, "M", 2, 1) for path, _ in FLAGS)),
                flags=FLAGS,
                findings=(
                    ("src/example_cli.py", 3, "A missing workspace is not handled."),
                ),
            ),
            diff=DIFF,
            outputs={CHECK["name"]: "3 passed in 0.21s\n"},
        )
        run.view["warnings"] = ["uncommitted"]

    def _scenario_failed(self):
        builders = [
            _agent("planner", "Planner", "done"),
            _agent("t1", "Command", "done"),
        ]
        self._add(
            "Start without a sandbox",
            "failed",
            reason="sandbox",
            agents=[_agent("planner", "Planner", "failed")],
            failed_stage=0,
        )
        self._add(
            "Overlapping rewrite",
            "failed",
            reason="conflicts",
            agents=copy.deepcopy(builders),
            plan=_plan(),
            result=_result(check="waiting", conflicts=("src/example_cli.py",)),
            failed_stage=2,
        )
        self._add(
            "Import cleanup",
            "failed",
            reason="checks",
            agents=copy.deepcopy(builders),
            plan=_plan(),
            result=_result(check="failed"),
            failed_stage=3,
            diff=DIFF,
            outputs={CHECK["name"]: "1 failed, 2 passed in 0.34s\n"},
        )

    def _scenario_recover(self):
        """A ready run blocked by an unfinished apply, and an uncertain one."""
        doubtful = self._add(
            "Rename the settings module",
            "uncertain",
            reason="uncertain",
            plan=_plan(),
            result=_result(),
            diff=DIFF,
            failed_stage=4,
        )
        doubtful.view["result"]["apply"].update(allowed=False, blockers=["state"])
        blocked = self._add(
            "Add a workspace summary command",
            "ready",
            plan=_plan(),
            result=_result(),
            diff=DIFF,
        )
        blocked.interrupted = True
        blocked.view["result"]["apply"]["blockers"] = ["checkout"]
        self._touch(blocked)
        blocked.view["stages"][4]["detail"] = "Recover the unfinished apply first"

    def _scenario_unavailable(self):
        self.available, self.unavailable = False, "kernel"

    def _scenario_limits(self):
        """Everything at its largest; the first run's view must be trimmed."""

        def full(limit, *, lines=False, tag=""):
            unit = 'é "\\' + ("\n" if lines else " ")
            text = tag + unit * (limit // len(unit.encode()) + 1)
            text = text.encode()[:limit].decode("utf-8", "ignore")
            return text + "x" * (limit - len(text.encode()))

        def path(number):
            return full(protocol.PATH_BYTES, tag=f"{number}/")

        names = [full(protocol.NAME_BYTES, tag=str(n)) for n in range(6)]
        argv = [full(protocol.ARG_BYTES)] * protocol.ARGS
        checks = [{"name": names[n], "argv": argv} for n in range(protocol.CHECKS)]
        plan = _plan(
            [
                (
                    task,
                    names[number],
                    full(protocol.TASK_BYTES, lines=True),
                    [path(n) for n in range(protocol.TASK_PATHS)],
                )
                for number, task in enumerate(protocol.TASK_IDS)
            ],
            checks,
        )
        plan["summary"] = full(protocol.PLAN_SUMMARY_BYTES, lines=True)
        server = {
            "name": full(protocol.NAME_BYTES),
            "type": "local",
            "program": full(protocol.PROGRAM_BYTES),
            "variables": [full(protocol.VARIABLE_BYTES)] * protocol.SERVER_VARIABLES,
            "project": True,
        }
        plan["setup"] = protocol.listed_setup(
            {"servers": [server] * 20, "left_out": []}
        )
        result = _result(
            files=[(path(n), "M", 99999, 99999) for n in range(protocol.FILES)],
            flags=[(path(n), "script") for n in range(protocol.FLAGS)],
            findings=[
                (path(n), 1, full(protocol.FINDING_BYTES, lines=True))
                for n in range(protocol.FINDINGS)
            ],
            conflicts=[path(n) for n in range(protocol.CONFLICTS)],
        )
        result["checks"] = [
            {**check, "state": "passed", "baseline": "not-run", "exit": 0}
            for check in copy.deepcopy(checks)
        ]
        for review in result["reviews"]:
            review["findings"] = copy.deepcopy(result["reviews"][1]["findings"])
            review["notes"] = full(protocol.REVIEW_NOTES_BYTES, lines=True)

        def agents(state):
            return [
                _agent(
                    agent_id,
                    full(protocol.NAME_BYTES),
                    state,
                    task=full(protocol.TASK_BYTES, lines=True),
                    latest=full(protocol.LATEST_BYTES),
                    changes=[(path(n), 9, 9) for n in range(protocol.CHANGES)],
                )
                for agent_id in protocol.AGENT_IDS
            ]

        long_diff = "".join(f"+line {n}: {full(80)}\n" for n in range(3000))
        output = full(protocol.OUTPUT_TAIL, lines=True)
        for number in range(protocol.KEPT_RUNS - protocol.UNFINISHED_RUNS):
            self._add(
                full(protocol.TITLE_BYTES, tag=f"{number} "),
                ("applied", "discarded", "failed", "stopped")[number % 4],
                reason="checks" if number % 4 == 2 else None,
                failed_stage=3,
            )
        self._add("Planning run", "planning", agents=agents("working")[:1])
        self._add("Building run", "building", agents=agents("working")[:5], plan=plan)
        self._add(
            "Ready run at its largest",
            "ready",
            agents=agents("done"),
            plan=plan,
            result=result,
            diff=long_diff,
            outputs={name: output for name in names[: protocol.CHECKS]},
        )
        run = self._add(
            full(protocol.TITLE_BYTES),
            "verifying",
            agents=agents("working"),
            plan=plan,
            result=copy.deepcopy(result),
            max_agents=protocol.MAX_AGENTS,
            diff=long_diff,
            outputs={name: output for name in names[: protocol.CHECKS]},
        )
        run.view["warnings"] = list(protocol.WARNINGS)
        for number in range(protocol.NOTES_PER_RUN):
            self._note(
                run,
                "you",
                "t1",
                "message",
                full(protocol.MESSAGE_BYTES, lines=True, tag=f"{number} "),
                "delivered",
            )
        items = [full(protocol.RESOURCE_BYTES, lines=True)] * protocol.REQUEST_ITEMS
        for number in range(protocol.PENDING_REQUESTS + 2):  # two wait their turn
            self._request(
                run,
                f"q{number + 1}",
                "t1",
                "permission",
                action=full(protocol.ACTION_BYTES),
                resources=items,
                patterns=items,
                message=full(protocol.PROMPT_BYTES, lines=True),
            )
        for number in range(40):
            self._say(run, "t1", "reply", full(protocol.ENTRY_BYTES, lines=True))
        self.models = [
            {
                "model": f"example/{'m' * 100}-{number}",
                "label": full(protocol.LABEL_BYTES),
                "supported": True,
            }
            for number in range(protocol.MODELS)
        ]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--state-root", required=True)
    parser.add_argument("--workspace", default=WORKSPACE)
    parser.add_argument("--scenario", choices=SCENARIOS, default="mockup")
    parser.add_argument(
        "--advance", type=float, default=0, metavar="SECONDS", help="advance this often"
    )
    args = parser.parse_args(argv)
    with FakeOrchestrator(args.state_root, args.workspace, args.scenario) as fake:
        print(f"ready {fake.address} generation {fake.generation}", flush=True)
        try:
            while not fake.closed:
                time.sleep(args.advance or 0.2)
                if args.advance:
                    fake.advance()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
