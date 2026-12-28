"""Foreground review of a confirmed interrupted native subagent session."""

import collections
import contextlib
import json
import os
import re
import select
import selectors
import shlex
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

if __package__:
    from . import (
        interrupted_repair_jobs,
        opencode_compat,
        opencode_v2_io,
        workspace_control,
        workspace_service,
    )
    from .web_named_native_profile import named_native_worker_source
else:
    import interrupted_repair_jobs
    import opencode_compat
    import opencode_v2_io
    import workspace_control
    import workspace_service
    from web_named_native_profile import named_native_worker_source


_V2_VERSION = re.compile(r"2\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
SESSION = re.compile(r"ses[A-Za-z0-9_-]{1,125}")
MESSAGE = re.compile(r"msg[A-Za-z0-9_-]{1,125}")
AGENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
CONTAINER = re.compile(r"[a-f0-9]{64}")
LIMIT = 64
_MAX_NATIVE_TIME = 2**53 - 1
FLAGS = {
    "unfinished",
    "original_completed",
    "claim",
    "busy",
    "compacting",
    "archived",
    "child_revert",
    "parent_revert",
    "parent_is_child",
    "parent_archived",
    "shell_or_compaction_running",
}
COUNTS = {"child_count", "inbox_count", "job_count"}
ROW_KEYS = (
    FLAGS
    | COUNTS
    | {
        "session",
        "parent",
        "agent",
        "message",
        "tail_message",
        "last_kind",
        "created_at",
        "job",
        "job_status",
        "job_kind",
    }
)
WORKER_LIMIT = 128 * 1024
_INCOMPLETE = "The private interrupted-history check did not complete."
# The closed categories printed by interrupted_repair_observer.py.
_OBSERVER_REFUSALS = {
    "deadline": "The private interrupted-history check timed out.",
    "subject-changed": (
        "An interrupted session changed while it was being checked. "
        "Wait until it is idle and try again."
    ),
    "target-unavailable": "The reviewed session could no longer be read.",
    "metadata-bound": "Interrupted-session records exceed the safe limits for this check.",
    "sqlite-schema": "Guided repair does not support this OpenCode database layout.",
    **{
        category: f"{_INCOMPLETE} Reason: {category}."
        for category in (
            "descriptor-state",
            "metadata-read-unavailable",
            "metadata-shape",
            "path-binding",
            "platform",
            "process-binding",
            "process-descriptors",
            "request",
            "sqlite-descriptors",
            "sqlite-state",
            "version",
            "write-isolation",
        )
    },
}


def _supported_version(value):
    if type(value) is not str or _V2_VERSION.fullmatch(value) is None:
        return False
    try:
        return opencode_compat.major(value) == 2
    except ValueError:
        return False


class Unverified(ValueError):
    """Fixed refusal; worker stderr and private native data are not errors."""


class OwnerLost(Unverified):
    """End the guide instead of waiting with an invalid lease."""


def _probe_worker_source(package):
    probe = (package / "interrupted_repair_probe.py").read_text(encoding="utf-8")
    bridge = (package / "opencode_v2_io.py").read_text(encoding="utf-8")
    return named_native_worker_source(probe + "\n" + bridge)


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _rows(reply):
    if type(reply) is not dict or not (
        {"rows"}
        <= set(reply)
        <= {
            "rows",
            "orphan_job_count",
            "orphan_shell_count",
            "orphan_children",
            "titles",
        }
    ):
        raise Unverified("Invalid interrupted-session metadata.")
    if "titles" in reply:
        titles = reply["titles"]
        if (
            type(titles) is not dict
            or len(titles) > LIMIT
            or any(
                not _matches(SESSION, key) or type(value) is not str
                for key, value in titles.items()
            )
        ):
            raise Unverified("Invalid interrupted-session metadata.")
    if "orphan_job_count" in reply:
        orphan = reply["orphan_job_count"]
        if type(orphan) is not int or not 0 <= orphan <= 10000:
            raise Unverified("Invalid interrupted-session metadata.")
    if "orphan_shell_count" in reply:
        shells = reply["orphan_shell_count"]
        if (
            "orphan_job_count" not in reply
            or type(shells) is not int
            or not 0 <= shells <= 10000
            or shells > reply["orphan_job_count"]
        ):
            raise Unverified("Invalid interrupted-session metadata.")
    if "orphan_children" in reply:
        children = reply["orphan_children"]
        if (
            "orphan_shell_count" not in reply
            or type(children) is not list
            or len(children) > reply["orphan_job_count"] - reply["orphan_shell_count"]
            or any(not _matches(SESSION, child) for child in children)
        ):
            raise Unverified("Invalid interrupted-session metadata.")
    rows = reply["rows"]
    if type(rows) is not list or len(rows) > LIMIT:
        raise Unverified("Invalid interrupted-session metadata.")
    result = {}
    for row in rows:
        if (
            type(row) is not dict
            or set(row) not in (ROW_KEYS, ROW_KEYS | {"root"})
            or any(not _matches(SESSION, row[key]) for key in ("session", "parent"))
            or row["session"] == row["parent"]
            or (
                "root" in row
                and (
                    not _matches(SESSION, row["root"])
                    or not row["parent_is_child"]
                    or row["root"] in (row["session"], row["parent"])
                )
            )
            or row["session"] in result
            or not _matches(AGENT, row["agent"])
            or not _matches(MESSAGE, row["message"])
            or not _matches(MESSAGE, row["tail_message"])
            or row["last_kind"]
            not in (
                "assistant",
                "user",
                "idle",
                "shell",
                "system",
                "synthetic",
                "compaction",
                "agent-switched",
                "model-switched",
                "location-switched",
                "skill",
            )
            or type(row["created_at"]) is not int
            or not 0 <= row["created_at"] <= _MAX_NATIVE_TIME
            or any(type(row[key]) is not bool for key in FLAGS)
            or any(
                type(row[key]) is not int or not 0 <= row[key] <= 10000
                for key in COUNTS
            )
            or (row["job"] is not None and not _matches(MESSAGE, row["job"]))
            or row["job_status"]
            not in (None, "running", "completed", "error", "cancelled")
            or row["job_kind"] not in (None, "subagent")
        ):
            raise Unverified("Invalid interrupted-session metadata.")
        result[row["session"]] = row
    return result


def _orphan_job_count(reply):
    if type(reply) is dict and "orphan_job_count" in reply:
        return reply["orphan_job_count"]
    return 0


def _orphan_shell_count(reply):
    if type(reply) is dict and "orphan_shell_count" in reply:
        return reply["orphan_shell_count"]
    return None


def _titles(reply):
    """Titles as text that cannot control or visually reorder the terminal."""
    found = reply.get("titles", {}) if type(reply) is dict else {}
    cleaned = {}
    for key, value in found.items():
        text = interrupted_repair_jobs._sanitize_text(value, 80) or ""
        # Bidi overrides, zero-width characters and the like are not printable.
        text = "".join(character for character in text if character.isprintable())
        if text:
            cleaned[key] = text
    return cleaned


def _quiet_leaf(row):
    return (not row["parent_is_child"] or "root" in row) and not any(
        row[key]
        for key in (
            "compacting",
            "archived",
            "child_revert",
            "parent_revert",
            "parent_archived",
            "shell_or_compaction_running",
            "child_count",
            "inbox_count",
        )
    )


def _unfinished(row):
    return (
        row["last_kind"] == "assistant"
        and row["tail_message"] == row["message"]
        and row["unfinished"]
        and not row["original_completed"]
    )


def _no_job(row):
    return row["job_count"] == 0 and all(
        row[key] is None for key in ("job", "job_status", "job_kind")
    )


def _candidate(row):
    return (
        _quiet_leaf(row)
        and _unfinished(row)
        and (
            (
                row["job_count"] == 1
                and row["job"] is not None
                and row["job_status"] == "running"
                and row["job_kind"] == "subagent"
            )
            or _no_job(row)
        )
    )


def _refusal(payload, errors):
    """Explain a failed worker using only fixed text, never its output."""
    try:
        category = json.loads(payload)["refused"]
    except (ValueError, TypeError, KeyError, RecursionError):
        category = None
    if type(category) is str and category in _OBSERVER_REFUSALS:
        return _OBSERVER_REFUSALS[category]
    fixed = opencode_v2_io.fixed_message(errors.decode("utf-8", "replace"))
    # These two bridge messages advise a sync, which is wrong inside the guide.
    fixed = {
        opencode_v2_io.UNSETTLED: "The session has not finished replying yet.",
        opencode_v2_io.CHANGED: "The session changed or did not answer as expected.",
    }.get(fixed, fixed)
    return f"{_INCOMPLETE} {fixed}" if fixed else _INCOMPLETE


def _worker_reply(command, settings, environment):
    """Bound all three private pipes while the isolated worker runs."""
    deadline = time.monotonic() + 22
    outgoing = memoryview(json.dumps(settings).encode("utf-8"))
    process = subprocess.Popen(
        command,
        env=environment,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    payload = bytearray()
    errors = bytearray()
    try:
        with selectors.DefaultSelector() as io:
            for pipe in (process.stdin, process.stdout, process.stderr):
                os.set_blocking(pipe.fileno(), False)
                io.register(
                    pipe,
                    selectors.EVENT_WRITE
                    if pipe is process.stdin
                    else selectors.EVENT_READ,
                )
            while io.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not (ready := io.select(remaining)):
                    raise Unverified("The private interrupted-history check timed out.")
                for key, event in ready:
                    pipe = key.fileobj
                    if event == selectors.EVENT_WRITE:
                        outgoing = outgoing[os.write(pipe.fileno(), outgoing) :]
                        if outgoing:
                            continue
                    else:
                        chunk = os.read(pipe.fileno(), 8192)
                        if chunk:
                            if pipe is process.stdout:
                                payload.extend(chunk)
                            else:
                                errors.extend(chunk)
                            if max(len(payload), len(errors)) > WORKER_LIMIT:
                                raise Unverified(
                                    "The private interrupted-history reply was too large."
                                )
                            continue
                    io.unregister(pipe)
                    pipe.close()
        if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
            raise Unverified(_refusal(payload, errors))
        return json.loads(payload)
    finally:
        for pipe in (process.stdin, process.stdout, process.stderr):
            pipe.close()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=3)


_UNSET = object()


def _verified_mounts(box, data, info):
    return box._workspace_mounts_verified(data, info)


class Owner:
    """Reuse the local workspace owner, pinning its container and native PID."""

    def __init__(self, box, path, data, *, engine_env=_UNSET, recheck_route=None):
        self.box, self.path, self.data = box, path, data
        self.recheck_route = recheck_route
        self.version = data.get("opencode_version")
        if not _supported_version(self.version):
            raise Unverified(
                "Guided repair requires an OpenCode 2.x workspace (canonical 2.x.y release)."
            )
        self.directory = box.container_project(data)
        if engine_env is _UNSET:
            engine_env = None
            if data.get("devices"):
                safeguard = getattr(box, "runtime_safeguard", None)
                if safeguard is not None:
                    engine_env = safeguard.client_engine(box, path, data)
        self.environment = (
            engine_env.copy() if engine_env is not None else box.maintenance_host_env()
        )
        info = self.inspect(data)
        self.container, self.started = info["Id"], info["State"]["StartedAt"]
        self.pinned = {**data, "container": self.container}
        self.pid = None
        self.control = None
        self.orphan_job_count = 0
        self.orphan_shell_count = None
        self.orphan_children = []
        self.titles = {}
        try:
            self.stop_token, uncertain = workspace_control.disposal_observation(path)
        except workspace_control.ControlError:
            raise Unverified(
                "The original workspace shutdown state could not be verified."
            ) from None
        if uncertain:
            raise Unverified(
                "The original workspace shutdown state could not be verified."
            )

    def inspect(self, data):
        box = self.box
        try:
            path, selected = box.find_workspace(self.data["project"])
            if path != self.path or selected != self.data:
                raise Unverified("The selected workspace registration changed.")
            info = box.inspect_owned(
                data, local_only=True, env=self.environment, private=True, timeout=5
            )
        except (box.BoxError, OSError, ValueError, subprocess.SubprocessError):
            raise Unverified(
                "The selected workspace or container could not be verified."
            ) from None
        if (
            not isinstance(info, dict)
            or not _matches(CONTAINER, info.get("Id"))
            or not isinstance(info.get("State"), dict)
            or not info["State"].get("StartedAt")
            or not box.history_recovery.verified_container_state(info, running=True)
            or not _verified_mounts(box, self.data, info)
        ):
            raise Unverified(
                "The original workspace was not verified running with its registered mounts."
            )
        return info

    def lease_ok(self):
        try:
            poll = select.poll()
            poll.register(self.control.fileno(), select.POLLIN | select.POLLRDHUP)
            if poll.poll(0) or not workspace_control.unchanged(
                self.path, self.stop_token
            ):
                raise OwnerLost(
                    "The private owner closed or a workspace stop was requested."
                )
        except (OSError, workspace_control.ControlError):
            raise OwnerLost(
                "The private owner or workspace stop state changed."
            ) from None

    def recheck(self):
        if self.recheck_route is not None:
            self.recheck_route()
        self.lease_ok()
        info = self.inspect(self.pinned)
        if info["Id"] != self.container or info["State"]["StartedAt"] != self.started:
            raise OwnerLost("The original workspace owner changed.")

    def worker(self, source, settings, *arguments):
        try:
            if source == "opencode_v2_io.py":
                script = _probe_worker_source(self.box.PACKAGE)
            else:
                script = (self.box.PACKAGE / source).read_text(encoding="utf-8")
            command = [
                "podman",
                "--remote=false",
                "exec",
                "-i",
                "--workdir",
                self.directory,
                self.container,
                "/usr/bin/env",
                "-i",
                "PATH=/usr/bin:/bin",
                "python3",
                "-I",
                "-S",
                "-B",
                "-c",
                script,
                *arguments,
            ]
            return _worker_reply(command, settings, self.environment)
        except Unverified:
            raise
        except (
            self.box.BoxError,
            OSError,
            RecursionError,
            ValueError,
            subprocess.SubprocessError,
        ):
            raise Unverified(_INCOMPLETE) from None

    def probe(self, connection, target=None, expect=None, *, action=None):
        if action not in (None, "discard") or (
            action == "discard" and (target is None or expect != "tail")
        ):
            raise Unverified("Invalid interrupted-history probe action.")
        settings = {
            "endpoint": {key: connection[key] for key in ("url", "password")},
            "directory": self.directory,
            "version": self.version,
            "target": None
            if target is None
            else {
                key: target[key]
                for key in ("session", "parent", "root", "agent", "message")
                if key in target
            },
            "expect": expect,
        }
        if action is not None:
            settings["action"] = action
        reply = self.worker(
            "opencode_v2_io.py",
            settings,
            "interrupted-repair-probe",
            self.box.CONTAINER_OPENCODE,
        )
        allowed_checks = (
            ("active", "discarded") if action == "discard" else ("active", "verified")
        )
        if (
            type(reply) is not dict
            or set(reply) != {"pid", "active", "check"}
            or type(reply["pid"]) is not int
            or reply["pid"] <= 1
            or (self.pid is not None and reply["pid"] != self.pid)
            or type(reply["active"]) is not list
            or len(reply["active"]) > 1024
            or any(not _matches(SESSION, item) for item in reply["active"])
            or reply["check"] not in allowed_checks
        ):
            raise Unverified(
                "The original private OpenCode service could not be verified."
            )
        self.pid = reply["pid"]
        return set(reply["active"]), reply["check"]

    def observe(self, target=None):
        targets = (
            None
            if target is None
            else [{key: target[key] for key in ("session", "message")}]
        )
        reply = self.worker(
            "interrupted_repair_observer.py",
            {
                "version": self.version,
                "directory": self.directory,
                "home": self.data["home"],
                "pid": self.pid,
                "targets": targets,
            },
        )
        rows = _rows(reply)
        if target is None:
            self.orphan_job_count = _orphan_job_count(reply)
            self.orphan_shell_count = _orphan_shell_count(reply)
            self.orphan_children = reply.get("orphan_children", [])
            self.titles = _titles(reply)
        return rows

    def discard(self, connection, reviewed):
        self.recheck()
        _, native = self.probe(connection, reviewed, "tail", action="discard")
        if native == "active":
            raise Unverified(
                "The child or its parent is active; wait until both are idle."
            )
        if native != "discarded":
            raise Unverified(
                "The interrupted child session could not be verified discarded."
            )
        self.recheck()

    def check(self, connection, reviewed, stage):
        self.recheck()
        if stage == "discarded":
            observed = self.observe(reviewed)
            if observed:
                raise Unverified(
                    "The discarded child session still appears in OpenCode."
                )
            self.probe(connection)
            self.recheck()
            return
        expect = "settled" if stage == "settled" else "tail"
        _, native = self.probe(connection, reviewed, expect)
        if native != "verified":
            raise Unverified(
                "The child or its parent is active; wait until both are idle."
            )
        observed = self.observe(reviewed).get(reviewed["session"])
        if (
            observed is None
            or any(
                observed.get(key) != reviewed.get(key)
                for key in ("parent", "root", "agent", "message")
            )
            or not _quiet_leaf(observed)
        ):
            raise Unverified("The reviewed child, parent, or original reply changed.")
        if stage == "reviewed":
            if _no_job(reviewed):
                ready = _candidate(observed) and _no_job(observed)
            else:
                ready = (
                    _candidate(observed)
                    and observed["job_count"] == 1
                    and observed["job"] == reviewed["job"]
                )
        elif stage == "cancelled":
            ready = _no_job(observed) and _unfinished(observed)
        else:
            ready = (
                _no_job(observed)
                and observed["original_completed"]
                and not (
                    observed["unfinished"] or observed["claim"] or observed["busy"]
                )
                and observed["last_kind"] == "idle"
            )
        if not ready:
            raise Unverified("The requested repair step is not yet verified.")
        _, native = self.probe(connection, reviewed)
        self.recheck()
        if native != "verified":
            raise Unverified("The child or its parent became active.")


def _format_age(created_at, *, now_ms=None):
    now = int(time.time() * 1000) if now_ms is None else now_ms
    delta = (now - created_at) // 1000
    if delta < 60:
        return "now"
    if delta < 3600:
        return f"{delta // 60}m"
    if delta < 86400:
        return f"{delta // 3600}h"
    return f"{delta // 86400}d"


def _format_table(candidates, *, now_ms=None):
    now = int(time.time() * 1000) if now_ms is None else now_ms
    rows = [
        (
            str(index),
            row["session"],
            row["parent"],
            row["agent"],
            _format_age(row["created_at"], now_ms=now),
        )
        for index, row in enumerate(candidates, 1)
    ]
    num_w = max(1, *(len(item[0]) for item in rows))
    child_w = max(len("Child"), *(len(item[1]) for item in rows))
    parent_w = max(len("Parent"), *(len(item[2]) for item in rows))
    agent_w = max(len("Agent"), *(len(item[3]) for item in rows))
    lines = [
        f"\nEligible interrupted subagent sessions ({len(candidates)}):",
        f"  {'#':>{num_w}}  {'Child':<{child_w}}  {'Parent':<{parent_w}}  {'Agent':<{agent_w}}  Age",
    ]
    for number, child, parent, agent, age in rows:
        lines.append(
            f"  {number:>{num_w}}  {child:<{child_w}}  {parent:<{parent_w}}  {agent:<{agent_w}}  {age}"
        )
    return "\n".join(lines)


def _parse_selection(spec, count):
    spec = spec.strip()
    if not spec or count <= 0:
        return None
    if spec == "all":
        return list(range(count))
    indices = []
    seen = set()
    for raw in spec.split(","):
        token = raw.strip()
        if re.fullmatch(r"[1-9][0-9]*", token) is None:
            return None
        number = int(token)
        if not 1 <= number <= count or number in seen:
            return None
        seen.add(number)
        indices.append(number - 1)
    return indices


def _parse_command(text, remaining):
    text = text.strip()
    count = len(remaining)
    if not text or text == "quit":
        return "quit", []
    by_session = {row["session"]: index for index, row in enumerate(remaining)}
    if text in by_session:
        return "guide", [by_session[text]]
    if text == "guide":
        if count == 1:
            return "guide", [0]
        return "invalid", f"Specify a candidate number from 1 to {count}: guide <N>."
    if text.startswith("guide "):
        rest = text[len("guide ") :].strip()
        if rest in by_session:
            return "guide", [by_session[rest]]
        if re.fullmatch(r"[1-9][0-9]*", rest) and 1 <= int(rest) <= count:
            return "guide", [int(rest) - 1]
        return "invalid", f"Specify a candidate number from 1 to {count}: guide <N>."
    if text == "discard":
        return (
            "invalid",
            f"Specify what to discard: discard all, discard <N>, or discard 1,3 (1..{count}).",
        )
    if text.startswith("discard "):
        rest = text[len("discard ") :].strip()
        indices = _parse_selection(rest, count)
        if indices is None:
            return (
                "invalid",
                f"Specify 'all', a number 1..{count}, or comma-separated numbers (e.g. 1,3).",
            )
        return "discard", indices
    return (
        "invalid",
        "Unknown action. Use 'guide <N>', 'discard <all|N|N,M,...>', or 'quit'.",
    )


def _wait_for_verification(owner, connection, row, stage):
    while (
        _prompt(
            owner, "Type check to verify, or press Enter to leave this child pending: "
        )
        == "check"
    ):
        try:
            owner.check(connection, row, stage)
        except OwnerLost:
            raise
        except Unverified as exc:
            print(f"Could not verify: {exc}")
        else:
            return True
    return False


def _guide_child(owner, connection, row):
    child, parent, agent = (row[key] for key in ("session", "parent", "agent"))
    has_job = not _no_job(row)
    job_label = row["job"] if has_job else "none (already cleared)"
    print(
        f"\nInterrupted child: {child}\nImmediate parent: {parent}\nSaved job: {job_label}"
    )
    if has_job:
        print(
            "Repair abandons the saved subagent job and appends one short model turn in this child."
        )
    else:
        print(
            "Repair appends one short model turn in this child to settle its interrupted tail."
        )
    if (
        _prompt(
            owner,
            "Type the child ID to review and open its parent, or press Enter to skip: ",
        )
        != child
    ):
        return False
    owner.check(connection, row, "reviewed")
    options = SimpleNamespace(port=0, no_open=False, web_session=parent)
    pinned_connection = {**connection, "_runtime_container": owner.container}
    with (
        workspace_service._device_engine_scope(
            owner.pinned, owner.container, owner.environment
        ),
        workspace_service.open_web_session(
            owner.box, owner.pinned, pinned_connection, options
        ),
    ):
        owner.check(connection, row, "reviewed")
        if has_job:
            print(
                "From the opened parent, ask OpenCode to run only this Code Mode action after checking "
                "the child is still idle:\n"
                f'  await tools.opencode.session.interrupt({{sessionID: "{child}"}});\n'
                "If the tool is unavailable, skip this child or explicitly enable Full Code Mode "
                "for this workspace yourself and restore the setting afterward. "
                "This guide makes no configuration changes."
            )
            if not _wait_for_verification(owner, connection, row, "cancelled"):
                return False
            settle_intro = "Saved job removal verified. From the same parent send:\n"
        else:
            settle_intro = "No saved subagent job remains for this child. From the opened parent send:\n"
        print(
            settle_intro
            + f'  Use the native subagent tool once with agent "{agent}" and sessionID "{child}". '
            'Reuse that exact child. Tell it: "Do not resume earlier work, use tools, '
            'or change anything. Reply with exactly: OK."'
        )
        return _wait_for_verification(owner, connection, row, "settled")


def _discard_children(owner, connection, selected):
    count = len(selected)
    print(f"\nSelected leaf child session(s) to permanently discard ({count}):")
    for row in selected:
        print(f"  {row['session']}  (parent: {row['parent']}, agent: {row['agent']})")
    print(
        "Warning: Discarding permanently deletes these leaf child subagent sessions "
        "and their orphaned running jobs via OpenCode's native API. "
        "All parent conversations remain intact."
    )
    expected = f"discard {count}"
    answer = _prompt(
        owner,
        f"Type '{expected}' to delete {count} stalled leaf child session(s), "
        "or press Enter to cancel: ",
    )
    if answer != expected:
        print("Discard cancelled. No sessions were deleted.")
        return [], False
    discarded = []
    for row in selected:
        owner.check(connection, row, "reviewed")
        owner.discard(connection, row)
        owner.check(connection, row, "discarded")
        print("Discarded: " + row["session"])
        discarded.append(row["session"])
    return discarded, True


def _explanation(error):
    """Only this module's own refusals are fixed text that is safe to print."""
    return f"{error} " if isinstance(error, Unverified) else ""


def _review_candidates(owner, connection, candidates, *, box_error=(), now_ms=None):
    errors = (Unverified, OSError, ValueError, subprocess.SubprocessError) + (
        box_error if isinstance(box_error, tuple) else (box_error,)
    )
    remaining = list(candidates)
    settled = 0
    discarded = 0
    show_table = True
    while remaining:
        if show_table:
            print(_format_table(remaining, now_ms=now_ms))
            print("Actions: guide <N> | discard <all|N|N,M,...> | quit (or Enter)")
            show_table = False
        answer = _prompt(owner, "Action: ")
        action, payload = _parse_command(answer, remaining)
        if action == "quit":
            break
        if action == "invalid":
            print(payload)
            continue
        if action == "guide":
            row = remaining[payload[0]]
            try:
                verified = _guide_child(owner, connection, row)
            except OwnerLost:
                raise
            except errors as exc:
                print(
                    "Could not verify this repair step. "
                    f"{_explanation(exc)}Inspect the child in its parent before retrying."
                )
                return False, settled, discarded
            if verified:
                print("Settled: " + row["session"])
                remaining.pop(payload[0])
                settled += 1
            else:
                print("Still pending: " + row["session"])
            show_table = True
        elif action == "discard":
            selected = [remaining[index] for index in payload]
            try:
                removed, confirmed = _discard_children(owner, connection, selected)
            except OwnerLost:
                raise
            except errors as exc:
                print(
                    "Could not verify this discard step. "
                    f"{_explanation(exc)}Inspect the workspace before retrying."
                )
                return False, settled, discarded
            if confirmed:
                removed_set = set(removed)
                remaining = [
                    row for row in remaining if row["session"] not in removed_set
                ]
                discarded += len(removed)
                show_table = True
    return not remaining, settled, discarded


def _require_foreground():
    try:
        if (
            sys.stdin.isatty()
            and sys.stdout.isatty()
            and os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()
        ):
            return
    except OSError:
        pass
    raise Unverified("Guided repair requires the foreground host terminal.")


def _prompt(owner, message):
    _require_foreground()
    print(message, end="", flush=True)
    ready = select.poll()
    ready.register(sys.stdin.fileno(), select.POLLIN)
    while True:
        owner.lease_ok()
        if ready.poll(250):
            break
    answer = input()
    owner.lease_ok()
    _require_foreground()
    return answer


@contextlib.contextmanager
def _close_on_suspend():
    def stopped(_signal, _frame):
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTSTP, stopped)
    try:
        yield
    finally:
        signal.signal(signal.SIGTSTP, previous)


def _print_orphan_hint(workspace_id, count, *, shell_count=None):
    command = shlex.join(
        ("oc-box", "sync", "--repair-interrupted", "--workspace", workspace_id)
    )
    if shell_count is None:
        print(
            f"Note: Found {count} running shell or subagent job row(s) "
            "that can be cleared only while the workspace is stopped. "
            f"Quit the workspace and run:\n  {command}"
        )
        return
    dead_subagents = max(0, count - shell_count)
    if dead_subagents > 0:
        print(
            f"Note: Found {dead_subagents} subagent job row(s) with no half-written reply "
            "(finished, missing, or cut off before or between replies). They can be cleared "
            "only while the workspace is stopped. If they remain after you quit, stop the "
            f"workspace and run:\n  {command}"
        )
    if shell_count > 0:
        print(
            f"Note: Found {shell_count} running shell job row(s) "
            "(may be active in this workspace or stale from an earlier run). "
            "If none are active, quitting the workspace clears dead rows automatically, "
            f"or stop the workspace and run:\n  {command}"
        )


def _print_running(skipped, titles):
    counts = collections.Counter(row.get("root", row["parent"]) for row in skipped)
    print(
        "Still running in OpenCode; open these conversations to let them finish "
        "or interrupt them:"
    )
    for session, count in counts.most_common():
        line = f"  {session}  ({count} subagent{'s' if count != 1 else ''})"
        if session in titles:
            line += f"  {titles[session]!r}"
        print(line)


def _print_between_replies(count):
    if count:
        print(
            f"Note: {count} subagent(s) are running without a half-written reply "
            "(waiting for a reply, or between steps). Let them finish or interrupt them."
        )


def guide(box, args):
    if (
        sys.platform != "linux"
        or os.geteuid() == 0
        or os.environ.get("OC_BOX_CONTAINER") == "1"
        or os.path.lexists("/.dockerenv")
        or os.path.lexists("/run/.containerenv")
        or not sys.stdin.isatty()
        or not sys.stdout.isatty()
    ):
        raise box.BoxError(
            "Run 'oc-box sync --repair-interrupted' in an interactive host terminal."
        )
    path, data = box.find_workspace(args.project, args.workspace)
    if not data:
        raise box.BoxError(
            "No registered workspace was found for this selection. "
            "Start or select an existing OpenCode 2.x workspace first."
        )
    if data.get("restore_incomplete"):
        raise box.BoxError(
            "Guided repair is unavailable because this workspace has an incomplete restore. "
            "Preserve it and restore the original backup to a fresh destination."
        )
    if data.get("ready") is not True:
        raise box.BoxError(
            "Guided repair requires a workspace that has completed setup. "
            "Start the workspace normally first."
        )
    if not _supported_version(data.get("opencode_version")):
        raise box.BoxError(
            "Guided repair requires an OpenCode 2.x workspace (canonical 2.x.y release)."
        )
    if box._stop_guard_binding(path, data) != ((), None) or data.get("slot_volume"):
        raise box.BoxError(
            "Guided repair is unavailable while a runtime-safeguard or legacy-conversion guard is active on this workspace."
        )
    if any(
        name.startswith(("CONTAINER_", "CONTAINERS_", "PODMAN_", "STORAGE_"))
        or name == "DOCKER_HOST"
        for name in os.environ
    ):
        raise box.BoxError(
            "Guided repair requires default local Podman settings without "
            "CONTAINER_*, CONTAINERS_*, PODMAN_*, STORAGE_*, or DOCKER_HOST environment overrides."
        )
    routing = contextlib.ExitStack()
    try:
        _require_foreground()
        recheck_route = routing.enter_context(
            box._ordinary_workspace_route(path, data, "sync")
        )
        engine_env = None
        if data.get("devices"):
            safeguard = getattr(box, "runtime_safeguard", None)
            if safeguard is not None:
                engine_env = safeguard.client_engine(box, path, data)
        if not workspace_service.controller_running(box, data, create_runtime=False):
            return interrupted_repair_jobs.guide_stopped(
                box, path, data, engine_env=engine_env
            )
        owner = Owner(
            box, path, data, engine_env=engine_env, recheck_route=recheck_route
        )
        with (
            _close_on_suspend(),
            workspace_service._attach_control(
                box, path, data, create_runtime=False
            ) as attached,
        ):
            owner.control = attached.stream
            connection = attached.connection
            owner.recheck()
            if connection.get("web_mode") == workspace_service._NAMED_ONLY:
                raise Unverified(
                    "Guided repair requires a private owner with native local web access."
                )
            active, _ = owner.probe(connection)
            rows = owner.observe()
            recent, _ = owner.probe(connection)
            owner.recheck()
            orphan_count = getattr(owner, "orphan_job_count", 0)
            orphan_shells = getattr(owner, "orphan_shell_count", None)
            # A running subagent between replies has a job row but is not orphaned.
            between_replies = sum(
                child in active | recent
                for child in getattr(owner, "orphan_children", ())
            )
            orphan_count -= between_replies
            eligible_all = [row for row in rows.values() if _candidate(row)]
            candidates = [
                row
                for row in eligible_all
                if not (active | recent).intersection(
                    (row["session"], row["parent"], row.get("root"))
                )
            ]
            skipped = [row for row in eligible_all if row not in candidates]
            skipped_active = len(skipped)
            titles = getattr(owner, "titles", {})
            if not candidates:
                if skipped_active > 0:
                    print(
                        "No idle eligible interrupted subagent runs were verified right now "
                        f"({skipped_active} skipped because the child or its parent session "
                        "is currently active; wait until idle and re-run). No sync was run."
                    )
                    _print_running(skipped, titles)
                else:
                    print(
                        "No eligible interrupted subagent runs were verified. No sync was run."
                    )
                _print_between_replies(between_replies)
                if orphan_count > 0:
                    _print_orphan_hint(
                        data["id"], orphan_count, shell_count=orphan_shells
                    )
                return 0
            if orphan_count > 0:
                _print_orphan_hint(data["id"], orphan_count, shell_count=orphan_shells)
            if skipped_active > 0:
                print(
                    f"Note: Skipped {skipped_active} interrupted subagent session(s) "
                    "because the child or its parent is currently active."
                )
                _print_running(skipped, titles)
            _print_between_replies(between_replies)
            all_resolved, _settled, discarded = _review_candidates(
                owner, connection, candidates, box_error=box.BoxError
            )
        if not all_resolved:
            return 1
        command = shlex.join(("oc-box", "sync", "--workspace", data["id"]))
        if discarded:
            print(
                "All reviewed interrupted subagent sessions have been resolved in OpenCode. "
                "Quit the workspace normally. "
                f"If exit-time sync does not complete, run once:\n  {command}"
            )
        else:
            print(
                "The reviewed children are settled in OpenCode. Quit the workspace normally. "
                f"If exit-time sync does not complete, run once:\n  {command}"
            )
        return 0
    except (Unverified, interrupted_repair_jobs.JobsError) as exc:
        raise box.BoxError(str(exc)) from None
    except (EOFError, KeyboardInterrupt):
        print("Guided repair review ended. No additional sync was run.")
        return 1
    finally:
        routing.close()
