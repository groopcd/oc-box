#!/usr/bin/env python3
"""Compare private external Studio shutdown records. Run no host actions."""

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat


SOURCE = "4ee390b8cda721167d8eeec596df0b58e715c39d"
NATIVE = "ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152"
FORMAT = "oc-box-studio-shutdown-review-v2"
CASES = ("clean", "interrupted", "final-fsync")
COMMON = ("drain", "archive", "reap", "term")
PUBLICATION = ("stopped", "move", "final-fsync")
TAIL = {
    "clean": (*PUBLICATION, "unblock", "result"),
    "interrupted": ("interrupt", "result"),
    "final-fsync": (*PUBLICATION, "result"),
}
IDENTITY = ("source", "launcher_sha256", "native_sha256", "observer_sha256")
TARGET = ("workspace", "container", "owner", "started_at")
ENGINE = ("engine_sha256", "store_sha256")
PROCESSES = ("foreground_sha256", "init_sha256", "exec_sha256", "child_sha256")
RUN = (
    *TARGET,
    *ENGINE,
    "registry",
    "slot",
    "armed_sha256",
    "stop_marker_sha256",
    "resources_sha256",
    *PROCESSES,
)
_LIMIT = 32 * 1024  # Three traces with repeated identity fields, also when indented.
_SHA = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[0-9a-f]{32}")
_TIME = re.compile(
    r"((?:19[7-9][0-9]|[2-9][0-9]{3})-[0-9]{2}-[0-9]{2}T"
    r"[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?"
    r"(Z|[+-](?:0[0-9]|1[0-4]):[0-5][0-9])"
)


def _require(ok):
    if not ok:
        raise ValueError()


def _shape(row, keys):
    _require(type(row) is dict and row.keys() == set(keys))


def _object(pairs):
    row = dict(pairs)
    _require(len(row) == len(pairs))
    return row


def _read(path):
    def safe(info):
        return (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and not info.st_mode & 0o077
            and info.st_nlink == 1
            and 0 < info.st_size <= _LIMIT
        )

    def stamp(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_uid,
            info.st_mode,
            info.st_nlink,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        _require(safe(info))
        data = stream.read(_LIMIT + 1)
        after = os.fstat(fd)
        named = path.lstat()
        _require(
            len(data) == info.st_size and stamp(info) == stamp(after) == stamp(named)
        )
    return json.loads(data, object_pairs_hook=_object)


def _token(pattern, value):
    _require(type(value) is str and pattern.fullmatch(value) is not None)


def _stamp(value):
    _require(
        type(value) is list
        and len(value) == 2
        and all(type(part) is int and 0 <= part < 2**64 for part in value)
        and value[1] > 0
    )


def _time(value):
    _token(_TIME, value)
    whole, fraction, zone = _TIME.fullmatch(value).groups()
    if zone == "Z":
        zone = "+00:00"  # Python 3.10 requires a numeric UTC offset.
    # Compare instants without losing the sub-microsecond part. The identity
    # check separately requires the unchanged literal StartedAt.
    return datetime.fromisoformat(whole + zone), int((fraction or "").ljust(9, "0"))


def _select(row, keys):
    return {key: row[key] for key in keys}


def _exact(got, expected):
    # JSON booleans and numeric types must not stand in for observed integers.
    _require(type(got) is type(expected))
    if type(got) is dict:
        _shape(got, expected)
        for key in expected:
            _exact(got[key], expected[key])
    elif type(got) is list:
        _require(len(got) == len(expected))
        for item, wanted in zip(got, expected):
            _exact(item, wanted)
    else:
        _require(got == expected)


def _binding(value):
    _shape(value, IDENTITY)
    _exact(value["source"], SOURCE)
    _exact(value["native_sha256"], NATIVE)
    _token(_SHA, value["launcher_sha256"])
    _token(_SHA, value["observer_sha256"])


def _run(value):
    _shape(value, RUN)
    for key in RUN:
        if key in ("workspace", "owner"):
            _token(_ID, value[key])
        elif key == "started_at":
            _time(value[key])
        elif key in ("registry", "slot"):
            _stamp(value[key])
        else:
            _token(_SHA, value[key])
    _require(value["registry"] != value["slot"])


def _stopped(seen, run, engine):
    _require(type(seen) is dict)
    finished = seen.get("finished_at")
    _require(_time(finished) > _time(run["started_at"]))
    status = seen.get("status")
    _require(status in ("exited", "stopped"))
    _exact(
        seen,
        {
            **engine,
            "finished_at": finished,
            "status": status,
            "running": False,
            "paused": False,
            "restarting": False,
            "pid": 0,
            "oom_killed": False,
            "original_init_exited": True,
        },
    )


def _trial(case, run, observed):
    _shape(observed, ("binding", "events"))
    _exact(observed["binding"], run)
    events = observed["events"]
    stages = (*COMMON, *TAIL[case])
    _require(type(events) is list and len(events) <= len(stages))
    target = _select(run, TARGET)
    engine = {**target, **_select(run, (*ENGINE, "init_sha256"))}
    original_slot = {
        **target,
        **_select(run, ("registry", "slot", "armed_sha256", "stop_marker_sha256")),
    }
    clean = case == "clean"
    interrupted = case == "interrupted"
    checkpoint = pending = None
    term_effect = None
    foreground = _select(run, ("foreground_sha256",))
    stopped = False
    for stage, event in zip(stages, events):
        _shape(event, ("stage", "evidence"))
        _exact(event["stage"], stage)
        seen = event["evidence"]
        if stage == "drain":
            expected = {
                **target,
                **foreground,
                "controller_absent": True,
                "original_workers_drained": True,
            }
        elif stage == "archive":
            _shape(seen, ("checkpoint_sha256", "archives_sha256"))
            for value in seen.values():
                _token(_SHA, value)
            checkpoint = seen.copy()
            continue
        elif stage == "reap":
            expected = {
                **target,
                **foreground,
                **_select(run, ("exec_sha256", "child_sha256")),
                "controller_absent": True,
                "exact_receipt": True,
                "strict_eof": True,
                "child_exit": 0,
                "exec_exit": 0,
            }
        elif stage == "term":
            # The interrupted caller never waits for the TERM CLI. Its direct
            # submission must be witnessed, without inventing a CLI result.
            _require(type(seen) is dict)
            process = seen.get("term_process_sha256")
            _token(_SHA, process)
            _require(all(process != run[key] for key in PROCESSES))
            term_effect = {
                **engine,
                **foreground,
                "term_process_sha256": process,
                "effect": "container-kill-TERM",
            }
            expected = {**term_effect, "exit": None if interrupted else 0}
        elif stage == "stopped":
            _stopped(seen, run, engine)
            stopped = True
            continue
        elif stage == "move":
            _require(type(seen) is dict)
            pending = seen.get("pending")
            _stamp(pending)
            _require(pending not in (run["registry"], run["slot"]))
            expected = {
                **original_slot,
                "checkpoint_sha256": checkpoint["checkpoint_sha256"],
                "pending": pending,
                "active_absent": True,
            }
        elif stage == "final-fsync":
            expected = {
                "registry": run["registry"],
                "slot": run["slot"],
                "pending": pending,
                "outcome": "EIO" if case == "final-fsync" else "synced",
            }
        elif stage == "unblock":
            expected = {"registry": run["registry"], "pending": pending}
        elif stage == "interrupt":
            expected = {
                **engine,
                **foreground,
                "term_process_sha256": term_effect["term_process_sha256"],
                "signal": "SIGINT",
                "recipient": "original-foreground",
                "boundary": "inside-original-term-spawn",
            }
        else:  # Retained artifact + independent lifetime and effect postchecks.
            expected = {
                **original_slot,
                **checkpoint,
                **foreground,
                "init_sha256": run["init_sha256"],
                "resources_sha256": run["resources_sha256"],
                "controller_absent": True,
                "slot_location": "active-receipt" if interrupted else "finished",
                "finished_absent": interrupted,
                "pending": None if clean else pending,
                "result": "complete" if clean else "stop-unverified",
                "exit": 0 if clean else 1,
                "scope": "released" if clean else "retained",
                "route": "unobstructed" if clean else "fenced",
                "release_verdict": "verified" if clean else "unconfirmed",
                "complete_effect_trace": True,
                "shutdown_attempts": 1,
                "init_term_deliveries": 1,
                "effects": [term_effect],
            }
            if interrupted:
                _require(type(seen) is dict and "stopped" in seen)
                postcheck = seen["stopped"]
                if postcheck is not None:
                    _stopped(postcheck, run, engine)
                    stopped = True
                expected.update(result="interrupted", exit=130, stopped=postcheck)
        _exact(seen, expected)
    missing = stages[len(events)] if len(events) < len(stages) else None
    return stopped, missing


def review(fixture, observation):
    """Return fixed comparison results, never an authorization or host pass."""
    for record in (fixture, observation):
        _shape(record, ("format", "identity", "runs"))
        _exact(record["format"], FORMAT)
        _binding(record["identity"])
        _shape(record["runs"], CASES)
    _exact(observation["identity"], fixture["identity"])
    runs = fixture["runs"]
    reviewed = [run for run in runs.values() if run is not None]
    for run in reviewed:
        _run(run)
    # Faults are separate fresh original runs, never retries of the clean run
    # or of a retained generation. Engine binary may legitimately be shared.
    for key in ("workspace", "container", "owner", "store_sha256"):
        _require(len({row[key] for row in reviewed}) == len(reviewed))
    processes = {row[key] for row in reviewed for key in PROCESSES}
    _require(len(processes) == len(reviewed) * len(PROCESSES))

    evidence = {}
    for case in CASES:
        row = observation["runs"][case]
        if runs[case] is None:
            _require(row is None)
            evidence[case] = (False, "reviewed original binding")
        else:
            evidence[case] = (
                (False, COMMON[0]) if row is None else _trial(case, runs[case], row)
            )
    return evidence


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Studio shutdown review: invalid-options\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--template", choices=("fixture", "observation"))
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--observation", type=Path)
    args = parser.parse_args(argv)
    if args.template and args.fixture is None and args.observation is None:
        runs = {
            case: dict.fromkeys(RUN, None) if args.template == "fixture" else None
            for case in CASES
        }
        print(
            json.dumps(
                {
                    "format": FORMAT,
                    "identity": dict(zip(IDENTITY, (SOURCE, None, NATIVE, None))),
                    "runs": runs,
                },
                indent=2,
            )
        )
        return 0
    if args.template or args.fixture is None or args.observation is None:
        parser.error("use --template alone or supply --fixture and --observation")
    try:
        evidence = review(_read(args.fixture), _read(args.observation))
    except (OSError, ValueError, RecursionError):
        print("INCOMPLETE: invalid records, source, or original-run evidence.")
        return 2
    for case, (stopped, missing) in evidence.items():
        if missing:
            status = (
                "stop observed; release unverified" if stopped else "stop unverified"
            )
            print(f"INCOMPLETE {case}: {status}; missing {missing}.")
        elif case == "clean":
            print("clean: stop and original-scope release recorded.")
        elif case == "interrupted":
            status = "stop recorded" if stopped else "stop unverified"
            print(
                f"interrupted: exit 130; {status}; original scope retained and fenced."
            )
        else:
            print(f"{case}: stop recorded; original scope retained and fenced.")
    if any(missing for _, missing in evidence.values()):
        return 1
    print("REVIEW READY: compare independent fixture evidence; not host acceptance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
