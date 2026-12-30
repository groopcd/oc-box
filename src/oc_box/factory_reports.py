"""Saved run reports, off unless the host user turns them on for a workspace.

A report holds a run's goal and options, its plan, the user's comments, check
output, review results and the changed paths. No diff, transcript, agent's note,
permission question, package or service request or grant is copied into one.
Its free text is saved as written and not scrubbed, so it can quote a key or
another secret. The coordinator writes reports and the host command reads them.
The coordinator reads one back only to show a result it reopened after a restart,
and never to decide anything. None is logged, and none is sent over the channel.
"""

import contextlib
import json
import os
import re
import stat
import time
import uuid

if __package__:
    from . import factory_orch_protocol as protocol
else:
    import factory_orch_protocol as protocol


SETTING_FILE = "reports.json"  # in the private Factory state folder
FOLDER = "reports"  # in the same
KEPT = 50  # the newest written
LIMIT = 256 * 1024
OUTPUT_BYTES = 16 * 1024  # the end of each check's output
_NAME = re.compile(rf"(?:{protocol.RUN_ID.pattern})\.json")
# States at which a report is written, besides a new plan.
STATES = ("awaiting_plan", "ready", *protocol.FINISHED_STATES)


def enabled(directory):
    """Whether the user turned reports on; anything unreadable is off."""
    try:
        return _load(directory, SETTING_FILE, 1024) == {"version": 1, "on": True}
    except (OSError, ValueError, RecursionError):
        return False


def set_enabled(directory, on):
    data = json.dumps({"version": 1, "on": bool(on)}).encode()
    _store(directory, SETTING_FILE, data)


def read(directory, run_id):
    """A run's saved report, or None."""
    try:
        with _folder(directory) as folder:
            value = _load(folder, _file(run_id), LIMIT)
    except FileNotFoundError:
        return None
    if value is not None and not isinstance(value, dict):
        raise ValueError
    return value


def write(directory, report):
    data = _fitted(report)
    with _folder(directory, create=True) as folder:
        _store(folder, _file(report["run_id"]), data)
        _prune(folder)


def listing(directory):
    """``(run ID, report or None where unreadable)``, the newest written first."""
    try:
        with _folder(directory) as folder:
            found = []
            for name in _reports(folder):
                try:
                    report = _load(folder, name, LIMIT)
                except (OSError, ValueError, RecursionError):
                    report = None
                if not isinstance(report, dict):
                    report = None
                found.append((name.removesuffix(".json"), report))
    except FileNotFoundError:
        return []
    return found


def remove(directory, run_id):
    try:
        with _folder(directory) as folder:
            os.unlink(_file(run_id), dir_fd=folder)
    except FileNotFoundError:
        return False
    return True


def clear(directory):
    """Remove every report; how many there were."""
    try:
        with _folder(directory) as folder:
            names = _reports(folder)
            for name in names:
                os.unlink(name, dir_fd=folder)
    except FileNotFoundError:
        return 0
    return len(names)


def detail(report, run_id, base, head):
    """``(checks, outputs, reviews, earlier, conflicts, history)`` of the result a
    saved report holds, if it is this very one; None otherwise. All of it is untrusted
    and only its shape was looked at."""
    try:
        if (report["run_id"], report["base"], report["head"]) != (run_id, base, head):
            return None
        saved = report["result"]
        if saved["details_lost"] is not False:
            return None
        checks, outputs = [], {}
        for check in saved["checks"]:
            check = dict(check)
            output = check.pop("output")
            if not isinstance(output, str):
                return None
            outputs[check["name"]] = output
            checks.append(check)
        keys = ("reviews", "earlier", "conflicts", "history")
        return checks, outputs, *(saved[key] for key in keys)
    except (KeyError, TypeError, ValueError):
        return None


def content(run, previous, history):
    """``run``'s report, keeping of the ``previous`` one what the run no longer
    holds; None where there is nothing to say. A run loaded after a restart only
    updates how an existing report ended."""
    now = int(time.time())
    ended = {"updated_at": now, "state": run.state, "reason": run.reason}
    if run.acknowledged is not None:
        ended["acknowledged"] = run.acknowledged
    if run.restored:
        return None if previous is None else {**previous, **ended}
    if not run.plan and run.result is None:
        return None  # only a goal: quick starts and stops must not crowd out reports
    report = {
        "version": 1,
        "run_id": run.id,
        "created_at": run.created_at,
        **ended,
        "base": run.base,
        "head": run.head,
        "models": dict(run.models),
        "options": {
            "approval": run.approval,
            "permissions": run.permissions,
            "max_agents": run.max_agents,
            "source": run.source,
            "system_installs": run.system_installs,
            "reviewer_web": run.reviewer_web,
        },
        "goal": run.goal,
        "comments": {
            "plan": list(run.plan_comments),
            "fix": list(run.fix_requests),
        },
        "rounds": list(run.round_log),
    }
    if run.plan:
        keys = ("revision", "summary", "tasks", "checks", "dropped")
        report["plan"] = {key: run.plan[key] for key in keys if key in run.plan}
    if run.result is not None:
        report["result"] = _result(run, history)
    elif previous and "result" in previous:  # applied or discarded since
        report["result"], report["head"] = previous["result"], previous.get("head")
    return report


def _result(run, history):
    result = run.result
    checks = []
    for check in result["checks"]:
        name = protocol.clip(check["name"], protocol.NAME_BYTES)
        output = run.outputs.get(name, "").encode()[-OUTPUT_BYTES:]
        checks.append({**check, "output": output.decode("utf-8", "ignore")})
    keys = ("files", "files_total", "flags", "flags_total", "conflicts", "details_lost")
    return {
        **{key: result[key] for key in keys},
        "checks": checks,
        "reviews": result["reviews"],
        "earlier": list(run.earlier),
        "history": history,
    }


def _fitted(report):
    """``report`` as it is saved, check output and older detail cut to fit."""

    def data():
        return json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode()

    if len(encoded := data()) <= LIMIT:
        return encoded
    result = report.get("result")
    if result is None:
        raise ValueError
    report = {**report, "result": dict(result)}
    result = report["result"]
    for size in (4096, 0):
        result["checks"] = [
            {**check, "output": check["output"][-size:] if size else ""}
            for check in result["checks"]
        ]
        if len(encoded := data()) <= LIMIT:
            return encoded
    result["files"] = result["files"][:50]
    if history := result.get("history"):
        result["history"] = {**history, "round_files": history["round_files"][:50]}
    if len(encoded := data()) <= LIMIT:
        return encoded
    # Without the earlier objections it is not shown as the result again.
    result["earlier"], result["details_lost"] = [], True
    if len(encoded := data()) <= LIMIT:
        return encoded
    raise ValueError


def _file(run_id):
    if not protocol.RUN_ID.fullmatch(run_id):
        raise ValueError
    return run_id + ".json"


def _reports(folder):
    """The report files of the open ``folder``, newest written first."""

    def written(name):
        try:
            return os.stat(name, dir_fd=folder, follow_symlinks=False).st_mtime_ns
        except FileNotFoundError:  # removed meanwhile
            return 0

    # Opened anew: on btrfs a descriptor does not list what was added since.
    fresh = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=folder)
    try:
        names = [name for name in os.listdir(fresh) if _NAME.fullmatch(name)]
    finally:
        os.close(fresh)
    return sorted(names, key=written, reverse=True)


def _prune(folder):
    for name in _reports(folder)[KEPT:]:
        os.unlink(name, dir_fd=folder)


@contextlib.contextmanager
def _folder(directory, *, create=False):
    if create:
        with contextlib.suppress(FileExistsError):
            os.mkdir(FOLDER, 0o700, dir_fd=directory)
    descriptor = os.open(
        FOLDER, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory
    )
    try:
        info = os.fstat(descriptor)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError
        yield descriptor
    finally:
        os.close(descriptor)


def _load(directory, name, limit):
    """A private file's JSON, or None when there is none."""
    try:
        descriptor = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise ValueError
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError
    return json.loads(data)


def _store(directory, file, data):
    """Replace a private file, whole or not at all."""
    name = ".report-" + uuid.uuid4().hex
    try:
        descriptor = os.open(
            name,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory,
        )
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, file, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name, dir_fd=directory)
