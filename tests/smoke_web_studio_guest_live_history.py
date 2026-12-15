"""Focused stock 2.4.1 live quiet probe; run in a loopback-only net namespace."""

import argparse
from contextlib import closing
from dataclasses import replace
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
from time import monotonic
from unittest.mock import patch

from smoke_session_sync_v2 import FixtureFailure, private_environment, require
from smoke_web_studio_guest_native import _pin

from oc_box import opencode_v2_io as native, web_studio_guest_live_history as history


_TABLES = ("automation", "job", "kv", "machine", "session_inbox", "session_v2")


def _observe(identity, endpoint, data, fenced):
    return history.observe_quiet(
        identity, endpoint, data, fenced=fenced, deadline=monotonic() + 4
    )


def _held(identity, deadline):
    # This fixture is the only holder of this endpoint, in its private net
    # namespace, with no scheduled work, plugins, provider or shell tools.
    return identity if monotonic() < deadline else None


def _stock(request, data, foreign):
    def check(route):
        return request("GET", route, deadline=monotonic() + 2, max_body=8192)

    require(
        check("/api/experimental/migration/v1") == {"status": "completed"},
        "Stock database migration was not complete.",
    )
    info = check("/api/info")
    endpoint = request.endpoint
    identity = history.startup.NativeIdentity(
        endpoint["url"], request.child_pid, "2.4.1"
    )
    live_files = (data / "oc-box-v2.db", data / "oc-box-v2.db-wal")
    before = tuple(path.read_bytes() for path in live_files)
    for name in ("oc-box-v2.db", "oc-box-v2.db-wal", "oc-box-v2.db-shm"):
        (foreign / name).touch(mode=0o600, exist_ok=False)
    require(
        _observe(identity, endpoint, data, _held) is identity
        and _observe(replace(identity, pid=os.getpid()), endpoint, data, _held) is None
        and _observe(identity, endpoint, foreign, _held) is None
        and _observe(identity, endpoint, data, lambda *_: True) is None,
        "The stock quiet or original PID/store/fence check failed.",
    )
    require(
        tuple(path.read_bytes() for path in live_files) == before,
        "The read-only stock probe changed the DB or WAL.",
    )
    # Read schema for the WAL negatives. No session, history or native source
    # is modified by this test; the writes below use a separate SQLite fixture.
    path = data / "oc-box-v2.db"
    with closing(
        sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)
    ) as db:
        schema = tuple(
            db.execute(
                "SELECT sql FROM sqlite_master WHERE name = ?", (table,)
            ).fetchone()[0]
            for table in _TABLES
        )
    return schema, info, endpoint


def _wal_refusals(data, schema, info, endpoint):
    data.mkdir(mode=0o700)
    identity = history.startup.NativeIdentity(endpoint["url"], os.getpid(), "2.4.1")

    def request(method, route, **kwargs):
        require(method == "GET", "Quiet attempted a native write.")
        return {
            "/api/info": {**info, "pid": identity.pid},
            "/api/session/active": {"data": {}},
            "/api/experimental/job": {"data": []},
        }[route]

    path = data / "oc-box-v2.db"
    with closing(sqlite3.connect(path, timeout=1)) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        for ddl in schema:
            writer.execute(ddl)
        writer.execute(
            "INSERT INTO session_v2 "
            "(id,project_id,slug,directory,version,time_created,time_updated,time_busy,time_idle) "
            "VALUES ('ses_fixture','global','fixture','/synthetic','2.4.1',1,2,1,2)"
        )
        writer.commit()
        require(
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0),
            "Synthetic WAL baseline was not checkpointed.",
        )
        baseline = path.read_bytes()
        with patch.object(native, "endpoint_request", return_value=request):
            require(
                _observe(identity, endpoint, data, _held) is identity,
                "The settled synthetic busy/idle projection was refused.",
            )
            for stage, clear in (
                (
                    "INSERT INTO session_inbox VALUES "
                    "('inbox_fixture','ses_fixture','user','{}','queue',1,1)",
                    "DELETE FROM session_inbox",
                ),
                (
                    "UPDATE session_v2 SET time_suspended=3,resume_attempts=1",
                    "UPDATE session_v2 SET time_suspended=NULL,resume_attempts=0",
                ),
                (
                    "UPDATE session_v2 SET time_busy=3",
                    "UPDATE session_v2 SET time_busy=1",
                ),
                (
                    "INSERT INTO job VALUES "
                    "('notice','job','ses_fixture',NULL,'shell',NULL,'completed',NULL,NULL,'{}',1,2)",
                    "DELETE FROM job",
                ),
            ):
                writer.execute(stage)
                writer.commit()
                require(path.read_bytes() == baseline, "Synthetic row escaped the WAL.")
                require(
                    _observe(identity, endpoint, data, _held) is None,
                    "A WAL-only inbox item, claim, drain or terminal job was missed.",
                )
                writer.execute(clear)
                writer.commit()

        pairs = 0

        def commit_between_pairs(method, route, **kwargs):
            nonlocal pairs
            if route == "/api/session/active":
                pairs += 1
                if pairs == 2:
                    writer.execute("INSERT INTO kv VALUES ('fixture','{}',1,1)")
                    writer.commit()
            return request(method, route, **kwargs)

        with patch.object(
            native, "endpoint_request", return_value=commit_between_pairs
        ):
            require(
                _observe(identity, endpoint, data, _held) is None and pairs == 2,
                "A concurrent WAL commit between two quiet pairs was missed.",
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opencode", type=Path, required=True)
    args = parser.parse_args()
    try:
        require(
            socket.if_nameindex() == [(1, "lo")]
            and not os.path.lexists("/etc/opencode"),
            "Run the fixture without network interfaces other than loopback or system configuration.",
        )
        binary = str(args.opencode.resolve(strict=True))
        with tempfile.TemporaryDirectory(prefix="studio-live-history-") as directory:
            root, cwd, exit_info = Path(directory), os.getcwd(), {}
            project = root / "synthetic-project"
            project.mkdir()
            env = private_environment(root / "native")
            config = json.loads(env["OPENCODE_CONFIG_CONTENT"])
            config.update(automations=False, warming=False)
            config["policies"].extend(
                {"action": action, "resource": "*", "effect": "deny"}
                for action in ("provider.use", "tool.use")
            )
            env["OPENCODE_CONFIG_CONTENT"] = json.dumps(config)
            env["OPENCODE_FLAGS"] = "-machines,-sqlite_fts"
            _pin(binary, env, project)
            previous_umask = os.umask(0o077)
            try:
                os.chdir(project)
                with (
                    patch.dict(os.environ, env, clear=True),
                    native.server(
                        binary, exit_info=exit_info, startup_deadline=monotonic() + 10
                    ) as request,
                ):
                    schema, info, endpoint = _stock(
                        request, Path(env["XDG_DATA_HOME"]) / "opencode", project
                    )
                require(
                    exit_info == {"code": 0, "forced": False},
                    "Native fixture shutdown was not clean.",
                )
                _wal_refusals(root / "synthetic-wal", schema, info, endpoint)
            finally:
                os.chdir(cwd)
                os.umask(previous_umask)
    except Exception as error:
        if type(error) is FixtureFailure:
            print(str(error), file=sys.stderr)
        else:
            print(
                "Studio guest live history fixture could not be verified.",
                file=sys.stderr,
            )
        return 1
    print(
        "PASS OpenCode 2.4.1: exact quiet owner, wrong scope, WAL activity and drift."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
