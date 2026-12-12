"""Offline source, route and store checks, with no live launcher or Podman."""

from contextlib import ExitStack, closing, contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools import check_studio_manager_browser_acceptance as oracle
from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import browser_manager
from tools.studio_installed_fixture import deferred_merge_inputs as inputs
from tools.studio_installed_fixture import deferred_merge_grant as grant
from tools.studio_installed_fixture import deferred_merge_store as store
from tools.studio_installed_fixture import deferred_merge_witness as merge
from tools.studio_installed_fixture import foreground_controls as controls
from tools.studio_installed_fixture import prepared_terminal_identity as terminal_id

from test_web_studio_guest_restore_delta import (
    ROOT,
    ROOT_MESSAGE,
    SCHEMA,
    _message,
    _session,
)


def deadline():
    return monotonic() + 8


def ipc_deadline():
    return monotonic() + 30


@contextmanager
def _workspace(tmp):
    project, home = tmp / "project", tmp / "home"
    project.mkdir(mode=0o700)
    for relative in (
        ".config/opencode",
        ".local/share/opencode",
        ".local/state",
        ".cache",
    ):
        (home / relative).mkdir(parents=True, mode=0o700)
    (home / ".config/opencode" / store.prepared._PROFILE).write_text("{}")
    database = home / ".local/share/opencode/oc-box-v2.db"
    with closing(sqlite3.connect(database)) as writer:
        writer.executescript(SCHEMA)
        writer.execute("PRAGMA wal_autocheckpoint=0")
        _session(writer, ROOT)
        _message(writer, ROOT_MESSAGE, ROOT)
        writer.commit()
        yield project, home, database, writer


class DetachedStoreTests(unittest.TestCase):
    def sample(self, project, home):
        until = deadline()
        with store.prepared.pin(str(project), str(home), deadline=until) as pins:
            # The existing native guard's job-schema checks have their own
            # fixtures. Exercise real WAL reconstruction and SQL here.
            with patch.object(store.delta.live, "_durable_quiet"):
                return store._sqlite(pins, until)

    def test_real_wal_read_is_side_effect_free_and_matches_the_stopped_checkpoint(self):
        with TemporaryDirectory() as root:
            with _workspace(Path(root)) as (project, home, database, _):
                paths = [
                    database,
                    Path(str(database) + "-wal"),
                    Path(str(database) + "-shm"),
                ]
                before = [path.read_bytes() for path in paths]
                live = self.sample(project, home)
                self.assertEqual(
                    live[1:], ((ROOT,), {ROOT: ((ROOT_MESSAGE, "assistant"),)})
                )
                self.assertEqual([path.read_bytes() for path in paths], before)
            self.assertTrue(all(not path.exists() for path in paths[1:]))
            self.assertEqual(self.sample(project, home), live)
            with closing(sqlite3.connect(database)) as writer, writer:
                writer.execute("UPDATE session_message SET data = '{}'")
            self.assertNotEqual(self.sample(project, home), live)

    def test_history_catalog_refuses_new_missing_and_reordered_projection(self):
        inventory = [{"id": ROOT}]
        rows = [
            {"id": ROOT_MESSAGE, "type": "assistant"},
            {"id": "msg_other", "type": "idle"},
        ]
        checked = inventory, [{"messages": rows}]
        sql = "digest", (ROOT,), {ROOT: tuple((row["id"], row["type"]) for row in rows)}
        inputs._matching_catalog(checked, sql)
        for changed in (
            ("digest", (), {}),
            ("digest", (ROOT, "ses_unexpected"), sql[2]),
            ("digest", (ROOT,), {ROOT: tuple(reversed(sql[2][ROOT]))}),
        ):
            with self.assertRaises(merge.DeferredMergeUnverified):
                inputs._matching_catalog(checked, changed)

    def test_project_snapshot_requires_regular_no_follow_files(self):
        with TemporaryDirectory() as root:
            directory = Path(root)
            leaf = directory / "marker"
            leaf.write_text("fixture")
            with ExitStack() as stack:
                fd = store.prepared._absolute(stack, directory, deadline())
                before = store._tree(fd, deadline())
                leaf.write_text("changed")
                self.assertNotEqual(store._tree(fd, deadline()), before)
                leaf.rename(directory / "old")
                leaf.symlink_to(directory / "old")
                with self.assertRaises(store.prepared.PreparedProfileError):
                    store._tree(fd, deadline())

    def test_home_snapshot_ignores_only_one_live_pty_runtime_dir_and_catches_stopped_leak(
        self,
    ):
        with TemporaryDirectory() as root:
            home = Path(root)
            pty = home / ".local/state/opencode/pty"
            run = pty / "32e477a8-998a-4bb8-b2d2-fc3a834922cf"
            run.mkdir(parents=True, mode=0o700)
            (run / "service.json").write_text("{}")
            (run / "service.lock").write_text("")
            (run / "service.json").chmod(0o600)
            (run / "service.lock").chmod(0o600)
            with ExitStack() as stack:
                fd = store.prepared._absolute(stack, home, deadline())
                live = store._tree(fd, deadline(), home=True, running=True)
                # Leftover daemon dir on stopped readback must NOT match live.
                self.assertNotEqual(
                    store._tree(fd, deadline(), home=True, running=False), live
                )
                # Unexpected file inside the live daemon dir must fail closed.
                extra = run / "unexpected.txt"
                extra.write_text("bad")
                extra.chmod(0o600)
                with self.assertRaises(merge.DeferredMergeUnverified):
                    store._tree(fd, deadline(), home=True, running=True)
                extra.unlink()
                # A second live daemon dir must fail closed.
                second = pty / "42e477a8-998a-4bb8-b2d2-fc3a834922cf"
                second.mkdir(mode=0o700)
                with self.assertRaises(merge.DeferredMergeUnverified):
                    store._tree(fd, deadline(), home=True, running=True)
                second.rmdir()
                # Clean daemon removal on stop matches the live digest exactly.
                (run / "service.json").unlink()
                (run / "service.lock").unlink()
                run.rmdir()
                self.assertEqual(
                    store._tree(fd, deadline(), home=True, running=False), live
                )


class MirrorTests(unittest.TestCase):
    @contextmanager
    def mirror(self):
        with TemporaryDirectory() as root, ExitStack() as stack:
            path = Path(root)
            file = path / "mirror.db"
            file.write_bytes(b"private synthetic database sentinel")
            uid = store.os.getuid()

            def pin(path, directory=False):
                return store.workspace_podman._pin(
                    stack, str(path), uid, owner=uid, directory=directory
                )

            yield (
                file,
                store.MirrorWatch(
                    stack, ((pin(path, True), None),), (pin(file),), deadline()
                ),
            )

    def test_watch_samples_metadata_then_reads_bytes_after_protected_interval(self):
        with self.mirror() as (_, watcher):
            initial = watcher.sample(deadline())
            self.assertEqual(watcher.sample(deadline()), initial)
            self.assertEqual(watcher.finish(deadline()), initial)
            with self.assertRaises(merge.DeferredMergeUnverified):
                watcher.sample(deadline())

    def test_access_without_mutation_and_rename_are_sticky_refusals(self):
        for access in (
            lambda path: path.read_bytes(),
            lambda path: path.rename(path.with_name("replacement.db")),
        ):
            with self.subTest(access=access), self.mirror() as (path, watcher):
                watcher.sample(deadline())
                access(path)
                for _ in range(2):
                    with self.assertRaises(merge.DeferredMergeUnverified):
                        watcher.sample(deadline())

    def test_unsealed_caller_cannot_enroll_an_arbitrary_host_mirror(self):
        with patch.object(Path, "mkdir") as create:
            with self.assertRaises(merge.DeferredMergeUnverified):
                with store.watch_synthetic_mirror(
                    object(), Path("/synthetic"), deadline=deadline()
                ):
                    self.fail("unqualified mirror enrollment")
            create.assert_not_called()


class DocumentAndScopeTests(unittest.TestCase):
    def _scope(self):
        identity = "1" * 32
        return grant.relay.ReleaseScope(
            "a" * 64, "b" * 64, grant.relay._digest(identity), "c" * 64, "d" * 64
        ), merge.operations.Scope(identity, "2" * 32, "3" * 32)

    def test_route_absence_uses_same_production_parser_as_positive_backup(self):
        ingress = grant.ingress
        site = ingress.ports._ReservedSite(
            ingress.ports.Role.MANAGER, "127.0.0.1", ("127.0.0.1", 1234), None, ()
        )
        self.assertEqual(grant._manager_route_absence(site), grant._NO_ROUTE)
        alias = b"POST " + grant._NO_ROUTE[0] + b" HTTP/1.1"
        with patch.dict(
            ingress._WORKSPACE_ACTION_RULES,
            {
                alias: ingress._WORKSPACE_ACTION_RULES[
                    b"POST " + ingress.SESSION_BACKUP_PROPOSE_PATH + b" HTTP/1.1"
                ]
            },
        ):
            with self.assertRaises(merge.DeferredMergeUnverified):
                grant._manager_route_absence(site)

    def test_retired_packet_binds_candidate_admission_and_scope_but_is_not_a_loan(self):
        scope, old = self._scope()
        start = "e" * 64
        packet = grant._encode(scope, old, start)
        self.assertEqual(grant._decode(packet, scope), (old, start))
        different = grant.relay.ReleaseScope("f" * 64, *scope._wire()[1:])
        with self.assertRaises(merge.DeferredMergeUnverified):
            grant._decode(packet, different)
        with self.assertRaises(merge.DeferredMergeUnverified):
            grant.take_retired(grant.RetiredGrant(old, scope, start), Mock())

    def test_parent_collects_original_packet_and_exact_reap_before_later_child_loan(
        self,
    ):
        scope, old = self._scope()
        packet = grant._encode(scope, old, "e" * 64)
        earlier_source = (
            "import socket,sys\n"
            "with socket.socket(fileno=int(sys.argv[1])) as sock:\n"
            " sock.send(bytes.fromhex(sys.argv[2])); sock.shutdown(socket.SHUT_WR)\n"
        )
        current_source = (
            "import socket,sys\n"
            "with socket.socket(fileno=int(sys.argv[1])) as sock:\n"
            " assert sock.recv(3072) == bytes.fromhex(sys.argv[2]); assert not sock.recv(1)\n"
        )
        with grant.GrantRelay(scope, deadline=deadline()) as channel:
            with channel.primary_fd() as fd:
                earlier = grant.send.HeldSendChild(
                    subprocess.Popen(
                        [
                            sys.executable,
                            "-ISB",
                            "-c",
                            earlier_source,
                            str(fd),
                            packet.hex(),
                        ],
                        pass_fds=(fd,),
                    )
                )
            try:
                channel.collect_earlier(earlier)
                self.assertEqual(earlier.exit_code, 0)
                with channel.repeat_fd() as fd:
                    current = grant.send.HeldSendChild(
                        subprocess.Popen(
                            [
                                sys.executable,
                                "-ISB",
                                "-c",
                                current_source,
                                str(fd),
                                packet.hex(),
                            ],
                            pass_fds=(fd,),
                        )
                    )
                try:
                    channel.deliver_current(current)
                finally:
                    self.assertEqual(current.reap(deadline=deadline()), 0)
            finally:
                self.assertEqual(earlier.reap(deadline=deadline()), 0)

    def test_native_observer_read_vocabulary_excludes_other_directories_and_mutations(
        self,
    ):
        directory = "/project/original"
        good = (
            "/api/info",
            "/api/session?directory=%2Fproject%2Foriginal&order=asc&limit=100",
            f"/api/session/{ROOT}/message?limit=100&cursor=a%2Bb",
            f"/api/experimental/session/{ROOT}/export",
        )
        self.assertTrue(
            all(inputs._read_route(route, ROOT, directory) for route in good)
        )
        refused = (
            "/api/session?directory=%2Fproject%2Fother&order=asc&limit=100",
            "/api/experimental/session/import",
            "/api/session/ses_other/inbox",
            f"/api/session/{ROOT}/message?limit=100&cursor=payload&extra=1",
        )
        self.assertFalse(
            any(inputs._read_route(route, ROOT, directory) for route in refused)
        )

    def test_capability_projection_uses_acceptance_contract_digest(self):
        binding = {
            "workspace_id": "a" * 32,
            "container_id": "b" * 64,
            "project_sha256": "c" * 64,
            "home_sha256": "d" * 64,
        }
        self.assertEqual(
            store._workspace_digest(b"scope", binding),
            contract.workspace_only_scope_digest(binding),
        )

    def test_retirement_refuses_live_or_unconfirmed_earlier_result(self):
        scope, old = self._scope()
        earlier = object.__new__(grant.EarlierGrant)
        earlier._spent = False
        observation = SimpleNamespace(result=object(), _root="ses_fixture")
        fake = SimpleNamespace(
            _run=SimpleNamespace(cleanup_verified=False),
            _reads=Mock(),
            _broker=Mock(),
            _scope=old,
            _identity=SimpleNamespace(
                workspace_id=old.workspace, container_id="2" * 64
            ),
            _observation=observation,
            _stopped_result=Mock(),
        )
        earlier._document = SimpleNamespace(admission=fake)
        with self.assertRaises(merge.DeferredMergeUnverified):
            earlier._retired(observation, scope)
        fake._stopped_result.assert_not_called()
        self.assertTrue(earlier._spent)


_PRIMARY_DEFERRED_CHILD = """
import json
import os
import socket
import sys
from threading import current_thread
from time import monotonic
from types import SimpleNamespace
from unittest.mock import patch

from tools.studio_installed_fixture import (
    deferred_merge_grant as grant,
    deferred_merge_inputs as inputs,
    deferred_merge_store as store,
    deferred_merge_witness as merge,
    foreground_controls as controls,
    prepared_terminal_identity as terminal_id,
    workspace_release_coordination as release,
)

cfg = json.loads(sys.argv[1])
result_fd = int(sys.argv[2])
release_fd = int(sys.argv[3]) if sys.argv[3] else None
deadline = monotonic() + 10
scope = controls.release_scope(
    cfg["commit"],
    cfg["admission"],
    cfg["workspace"],
    cfg["root"],
    release._digest(cfg["container"]),
)
case_plan = bytes.fromhex(cfg["case_plan"])
mode = cfg["mode"]
browser = cfg["browser"]
os.set_inheritable(result_fd, True)
result = controls._ChildResult(result_fd, scope, "primary", case_plan, deadline=deadline)
sys.stdout.buffer.write(b"R")
sys.stdout.buffer.flush()

evidence = cfg["evidence"]
turns_digest = store._workspace_digest(
    b"native-turns",
    [evidence[role]["native"] for role in ("primary", "primary_original_open_code")],
)
binding_scope = {
    "workspace_id": cfg["workspace"],
    "container_id": cfg["container"],
    "project_sha256": cfg["project_sha256"],
    "home_sha256": cfg["home_sha256"],
}
scope_digest = store._workspace_digest(b"scope", binding_scope)
mirror = cfg["mirror"]
snapshot = {
    "scope_sha256": scope_digest,
    "workspace_state_sha256": cfg["workspace_state_sha256"],
    "host_mirror_sha256": mirror,
}
observed = inputs.DeferredObservations(
    grant.DocumentObservation(("sessions",), ("session-backup",), grant._NO_ROUTE),
    binding_scope,
    mirror,
    mirror,
    {name: dict(snapshot) for name in ("before", "after_stale", "after_forged")},
    turns_digest,
)

if cfg["deferred"]:
    # Receive ODM1 over the primary control socket with SO_PASSCRED + SO_PASSPIDFD.
    run = SimpleNamespace(transport=SimpleNamespace(_selected=SimpleNamespace(session=cfg["root"])))
    bound = (object(),)
    with (
        patch.object(release, "_live_repeat", return_value=bound),
        patch.object(release, "_repeat_binding", return_value=bound),
    ):
        retired = result.receive_retired_grant(run)
    assert type(retired) is grant.RetiredGrant
    # Verify take_retired enforces one-use and distinct generation/session/started_at.
    admission = SimpleNamespace(
        _current=lambda: None,
        _identity=SimpleNamespace(
            workspace_id=cfg["workspace"],
            container_id=cfg["container"],
            generation="9" * 32,
            started_at="current-start",
        ),
        _observation=SimpleNamespace(_root=cfg["root"]),
        _scope=SimpleNamespace(manager_session="8" * 32),
    )
    stale = grant.take_retired(retired, admission)
    assert stale.workspace == cfg["workspace"]

if cfg["terminal"]:
    ctx = terminal_id._context(
        scope,
        result._case_sha256,
        browser,
        cfg["project"],
        cfg["manager_url"],
        cfg["native_origin"],
    )
    pkt = terminal_id._FRAME + ctx + terminal_id._reading("ptyFixture", 15, 10)
    assert result._sock.send(pkt) == len(pkt)
    result._terminal_spent = True
    assert sys.stdin.buffer.read(1) == b"x"

if release_fd is not None:
    os.set_inheritable(release_fd, True)
    rel_child = release.PrimaryReleaseChild(release_fd, scope, deadline=deadline)
    projection = {
        "workspace_sha256": scope.workspace_sha256,
        "container_sha256": scope.container_sha256,
        "root_sha256": scope.root_sha256,
        "generation_sha256": "a" * 64,
        "started_at_sha256": "b" * 64,
        "scope_sha256": scope_digest,
        "history_sha256": "d" * 64,
        "history_count": 7,
        "event_id_sha256s": [str(i) * 64 for i in range(6)],
        "event_sequence": 7,
        "receipts": {
            role: {key: evidence[role]["native"][key] for key in release._RECEIPT}
            for role in ("primary", "primary_original_open_code")
        },
    }
    providers = [evidence[role]["provider_receipt_sha256"] for role in ("primary", "primary_original_open_code")]
    rel_packet = release._encode(
        release._RELEASE,
        {"binding": scope._wire(), "release": projection, "providers": providers},
    )
    with rel_child._use():
        release._write_one(rel_child._sock, rel_packet, rel_child._current)

if mode == "unissued-receipt":
    try:
        result.publish(browser=browser, evidence=evidence, deferred=inputs.DeferredReceipt())
    except controls.ForegroundResultRefused:
        sys.exit(0)
    sys.exit(2)

if mode == "valid" or mode == "nonzero-exit":
    sentinel_result = object()
    issuer = SimpleNamespace(
        _joined=True,
        _owned=lambda: None,
        _admission=SimpleNamespace(_stopped_result=lambda: sentinel_result),
    )
    local_receipt = inputs.DeferredReceipt()
    inputs._FINISHED[local_receipt] = inputs._Attestation(
        (os.getpid(), current_thread()),
        (os.getpid(), cfg["workspace"], cfg["container"], cfg["root"]),
        deadline,
        issuer,
        sentinel_result,
        observed,
    )
    result.publish(browser=browser, evidence=evidence, deferred=local_receipt)
    sys.exit(7 if mode == "nonzero-exit" else 0)

# Adversarial raw-wire modes to prove parent-side verification catches tampering.
deferred_wire = inputs._wire_observations(observed)
if mode == "tampered-turns":
    deferred_wire["primary_stopped_turns_sha256"] = "0" * 64
elif mode == "tampered-mirror":
    deferred_wire["mirror_after_sha256"] = "0" * 64
elif mode == "tampered-route":
    deferred_wire["document"]["absent_routes"] = ["/api/other"]
elif mode == "forbidden-op":
    deferred_wire["document"]["operation_capabilities"] = ["session-merge"]
elif mode == "tampered-snapshot":
    deferred_wire["snapshots"]["after_forged"]["workspace_state_sha256"] = "0" * 64
elif mode == "tampered-workspace":
    deferred_wire["scope"]["workspace_id"] = "9" * 32

if mode == "osr1-instead-of-osr3":
    record = {
        "binding": scope._wire(),
        "browser": browser,
        "case_sha256": result._case_sha256,
        "role": "primary",
        "sends": evidence,
    }
    packet = controls._encode_result(controls._RESULT, record, limit=release._LIMIT)
else:
    record = {
        "binding": scope._wire(),
        "browser": browser,
        "case_sha256": result._case_sha256,
        "role": "primary",
        "sends": evidence,
        "deferred": deferred_wire,
    }
    packet = controls._encode_result(
        controls._DEFERRED_RESULT, record, limit=controls._DEFERRED_RESULT_LIMIT
    )

sock = result._sock
if mode == "grandchild-sender":
    pid = os.fork()
    if pid == 0:
        sock.send(packet)
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
elif mode == "oversize-osr3":
    sock.send(packet.ljust(controls._DEFERRED_RESULT_LIMIT + 1, b"x"))
else:
    sock.send(packet)
    if mode == "trailing-osr3":
        sock.send(packet)
sock.shutdown(socket.SHUT_WR)
"""


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"),
    "Linux credentialed sockets and pidfd waits required",
)
class CrossProcessDeferredMergeTests(unittest.TestCase):
    def _hash(self, value):
        return hashlib.sha256(value.encode("ascii")).hexdigest()

    def _evidence(self, root_sha):
        rows = {}
        for role, (prompt, reply, user, assistant, provider) in (
            ("primary", ("Prompt A", "Reply A", "1", "2", "3")),
            ("primary_original_open_code", ("Prompt B", "Reply B", "4", "5", "6")),
        ):
            rows[role] = {
                "queue_id_sha256": user * 64,
                "native": {
                    "root_sha256": root_sha,
                    "user_id_sha256": user * 64,
                    "assistant_id_sha256": assistant * 64,
                    "prompt_sha256": self._hash(prompt),
                    "reply_sha256": self._hash(reply),
                },
                "checks": dict.fromkeys(controls._CHECKS, True),
                "provider_requests": 1,
                "provider_receipt_sha256": provider * 64,
            }
        return rows

    def _collect_earlier(self, scope, *, grandchild=False):
        old = merge.operations.Scope("1" * 32, "2" * 32, "3" * 32)
        packet = grant._encode(scope, old, "e" * 64)
        if grandchild:
            earlier_source = (
                "import os, socket, sys\n"
                "with socket.socket(fileno=int(sys.argv[1])) as sock:\n"
                " pid = os.fork()\n"
                " if pid == 0:\n"
                "  sock.send(bytes.fromhex(sys.argv[2])); os._exit(0)\n"
                " assert os.waitpid(pid, 0) == (pid, 0)\n"
                " sock.shutdown(socket.SHUT_WR)\n"
            )
        else:
            earlier_source = (
                "import socket, sys\n"
                "with socket.socket(fileno=int(sys.argv[1])) as sock:\n"
                " sock.send(bytes.fromhex(sys.argv[2])); sock.shutdown(socket.SHUT_WR)\n"
            )
        relay = grant.GrantRelay(scope, deadline=ipc_deadline())
        with relay.primary_fd() as fd:
            earlier = grant.send.HeldSendChild(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-ISB",
                        "-c",
                        earlier_source,
                        str(fd),
                        packet.hex(),
                    ],
                    pass_fds=(fd,),
                )
            )
        return relay, earlier

    def _run_primary(
        self, *, browser="brave", mode="valid", terminal=False, deferred=True
    ):
        commit, admission = "a" * 40, "b" * 64
        workspace, container, root = "1" * 32, "c" * 64, "sesFixture"
        scope = controls.release_scope(
            commit, admission, workspace, root, grant.relay._digest(container)
        )
        project_sha = self._hash("project-mount")
        home_sha = self._hash("home-mount")
        mirror = self._hash("external-mirror")
        workspace_state = self._hash("workspace-state")
        evidence = self._evidence(scope.root_sha256)
        prefix = b""
        if terminal:
            prefix += controls._TERMINAL_CASE_PREFIX
        if deferred:
            prefix += controls._DEFERRED_CASE_PREFIX
        case_plan = prefix + b"fixture-case"

        grant_relay, earlier = self._collect_earlier(scope)
        try:
            grant_relay.collect_earlier(earlier)
            self.assertEqual(earlier.exit_code, 0)
        finally:
            earlier.reap(deadline=ipc_deadline())

        cfg = {
            "commit": commit,
            "admission": admission,
            "workspace": workspace,
            "container": container,
            "root": root,
            "browser": browser,
            "case_plan": case_plan.hex(),
            "mode": mode,
            "terminal": terminal,
            "deferred": deferred,
            "evidence": evidence,
            "project_sha256": project_sha,
            "home_sha256": home_sha,
            "mirror": mirror,
            "workspace_state_sha256": workspace_state,
            "project": "/fixture/project",
            "manager_url": f"http://manager.{'a' * 32}.localhost:8080/studio",
            "native_origin": f"http://native.{'a' * 32}.localhost:8081",
        }
        until = ipc_deadline()
        with (
            ExitStack() as stack,
            grant_relay,
            grant.relay.WorkspaceReleaseRelay(scope, deadline=until) as rel_relay,
        ):
            plan = controls.ParentForegroundControls(
                "primary", rel_relay, browser=browser, deadline=until
            )
            stack.callback(plan.close)
            plan.reserve(commit, admission, workspace, root, case_plan=case_plan)
            with ExitStack() as loans:
                res_fd = loans.enter_context(plan._result_loan).fileno()
                fds = [res_fd]
                rel_arg = ""
                if browser == "brave":
                    rel_fd = loans.enter_context(rel_relay.primary_fd())
                    fds.append(rel_fd)
                    rel_arg = str(rel_fd)
                repo = Path(__file__).resolve().parents[1]
                child_env = {
                    **os.environ,
                    "PYTHONPATH": os.pathsep.join(
                        (str(repo / "src"), str(repo), str(repo / "tests"))
                    ),
                }
                child = subprocess.Popen(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        _PRIMARY_DEFERRED_CHILD,
                        json.dumps(cfg),
                        str(res_fd),
                        rel_arg,
                    ],
                    env=child_env,
                    pass_fds=tuple(fds),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
            held = plan.held = controls.send.HeldSendChild(child)
            plan._spent = True
            for attempt in plan.attempts:
                attempt._inherit.close()
                attempt._wire.sock.close()
                attempt._child = held
                attempt._phase = controls.send.SendPhase.RETIRED
            try:
                # Wait until child has adopted _ChildResult (as take_invitation
                # guarantees in live execution) before writing ODM1.
                self.assertEqual(child.stdout.read(1), b"R")
                child.stdout.close()
                if deferred and mode != "missing-grant":
                    plan.deliver_deferred_grant(grant_relay)
                    # Second delivery must refuse.
                    with self.assertRaises(ValueError):
                        plan.deliver_deferred_grant(grant_relay)
                if terminal:
                    # Consume OST1 frame before releasing child to send OSR3.
                    raw = grant.relay._read(
                        plan._result, held._pid, held._live, ipc_deadline()
                    )
                    ctx = terminal_id._context(
                        scope,
                        plan._case_sha256,
                        browser,
                        cfg["project"],
                        cfg["manager_url"],
                        cfg["native_origin"],
                    )
                    self.assertEqual(
                        terminal_id._decode(raw, ctx), ("ptyFixture", 15, 10)
                    )
                    plan._terminal_spent = plan._terminal_received = True
                    child.stdin.write(b"x")
                    child.stdin.flush()
                child.stdin.close()
                if mode == "unissued-receipt":
                    self.assertEqual(held.reap(deadline=ipc_deadline()), 0)
                    return None
                if mode == "valid":
                    collected = plan._collect_result()
                    self.assertEqual(collected, evidence)
                    self.assertEqual(held.exit_code, 0)
                    receipt = plan.take_deferred_receipt()
                    with self.assertRaises(controls.ForegroundResultRefused):
                        plan.take_deferred_receipt()
                    # Re-enrolling on an already collected plan must refuse.
                    with self.assertRaises(merge.DeferredMergeUnverified):
                        inputs._enroll_cross_process(
                            plan, object(), deadline=ipc_deadline()
                        )
                    return (
                        receipt,
                        held,
                        collected,
                        cfg,
                    )
                with self.assertRaises(controls.ForegroundResultRefused):
                    plan._collect_result()
                with self.assertRaises(controls.ForegroundResultRefused):
                    plan.take_deferred_receipt()
                return None
            finally:
                if child.stdout and not child.stdout.closed:
                    child.stdout.close()
                if child.stdin and not child.stdin.closed:
                    child.stdin.close()
                if held.exit_code is None:
                    if child.poll() is None and mode == "missing-grant":
                        child.kill()
                    held.reap(deadline=ipc_deadline())
                if child.returncode is None:
                    child.kill()
                    child.wait(timeout=3)

    def test_cross_process_deferred_merge_joins_real_primary_manager_for_brave_and_firefox(
        self,
    ):
        for browser, terminal in (
            ("brave", False),
            ("brave", True),
            ("firefox", False),
        ):
            with self.subTest(browser=browser, terminal=terminal), ExitStack() as files:
                receipt, held, collected, cfg = self._run_primary(
                    browser=browser, terminal=terminal, deferred=True
                )
                profile = contract.WORKSPACE_ONLY_V2_PROFILE
                handoff = SimpleNamespace(
                    profile=profile,
                    receipt_sha=cfg["admission"],
                    identity={"commit": cfg["commit"]},
                    receipt={
                        "launcher_sha256": "d" * 64,
                        "native_sha256": "e" * 64,
                        "browsers": {
                            browser: {
                                "version": (
                                    "Brave Browser 1.2.3"
                                    if browser == "brave"
                                    else "Mozilla Firefox 1.2.3"
                                )
                            }
                        },
                        "exercise_fixtures_sha256": {},
                        "podman_executable_sha256": "f" * 64,
                    },
                )
                original = SimpleNamespace(
                    workspace_id=cfg["workspace"],
                    container_id=cfg["container"],
                    root=cfg["root"],
                    staged=SimpleNamespace(
                        _paths=("/fixture/project", "/fixture/home")
                    ),
                    mounts=(
                        "/fixture/project",
                        "/guest/project",
                        "/fixture/home",
                        "/guest/home",
                    ),
                    store=SimpleNamespace(
                        browser=browser, store_sha256="c" * 64, podman_version="5.4.2"
                    ),
                )
                with (
                    patch.object(
                        browser_manager.workspace_podman,
                        "_pin",
                        side_effect=[Mock(stamp=(1, 2, 3)), Mock(stamp=(1, 4, 3))],
                    ),
                    patch.object(
                        browser_manager.store,
                        "_digest",
                        side_effect=[cfg["project_sha256"], cfg["home_sha256"]],
                    ),
                ):
                    manager = browser_manager.PrimaryManager(
                        files,
                        handoff,
                        original,
                        contract,
                        oracle,
                        case=SimpleNamespace(),
                        deadline=deadline(),
                    )
                tab_digest = self._hash("original-tab")
                sends = {}
                for role in ("primary", "primary_original_open_code"):
                    native = collected[role]["native"]
                    text = {
                        "prompt_sha256": native["prompt_sha256"],
                        "reply_sha256": native["reply_sha256"],
                    }
                    view = dict(
                        text,
                        owner_tab_sha256=tab_digest,
                        root_sha256=native["root_sha256"],
                    )
                    sends[role] = {
                        **collected[role],
                        "origin_view": contract._SEND_ROLES["firefox"][role],
                        "expected": text,
                        "gesture": {
                            "source": "unattended-stock",
                            "owner_tab_sha256": tab_digest,
                            "target_sha256": self._hash(role + "-target"),
                        },
                        "checks": dict.fromkeys(contract._SEND_CHECKS, True),
                        "views": dict.fromkeys(contract._SEND_VIEWS, view),
                    }
                manager._drawn = True
                manager._tab_digest = tab_digest
                manager._live_held = held
                manager._case.primary = SimpleNamespace(process=held._process)
                manager._case.primary_send_attempts = lambda: sends

                manager.join_deferred(receipt)
                with self.assertRaises(ValueError):
                    manager.join_deferred(receipt)
                published = manager.publish()
                checks = published.manager["observation"]["checks"]
                self.assertEqual(checks["session-merge-route-not-offered"], "VERIFIED")
                self.assertEqual(
                    checks["session-merge-capability-not-offered"], "VERIFIED"
                )
                self.assertTrue(
                    published.deferred["stale_proposal_refused_before_dispatch"]
                )
                self.assertTrue(
                    published.deferred["forged_proposal_refused_before_dispatch"]
                )
                self.assertEqual(
                    published.history["host_mirror"],
                    {"before": cfg["mirror"], "primary": cfg["mirror"]},
                )

    def test_cross_process_refuses_tampering_wrong_sender_and_protocol_drift(self):
        for mode in (
            "unissued-receipt",
            "missing-grant",
            "osr1-instead-of-osr3",
            "grandchild-sender",
            "tampered-turns",
            "tampered-mirror",
            "tampered-route",
            "forbidden-op",
            "tampered-snapshot",
            "tampered-workspace",
            "oversize-osr3",
            "trailing-osr3",
            "nonzero-exit",
        ):
            with self.subTest(mode=mode):
                self._run_primary(browser="firefox", mode=mode, deferred=True)
        # Unsolicited OSR3 when deferred_merge was not claimed in case_plan.
        self._run_primary(browser="firefox", mode="tampered-turns", deferred=False)

    def test_grant_relay_rejects_grandchild_sender_via_passpidfd(self):
        scope = controls.release_scope(
            "a" * 40, "b" * 64, "1" * 32, "sesFixture", grant.relay._digest("c" * 64)
        )
        relay, earlier = self._collect_earlier(scope, grandchild=True)
        with relay:
            try:
                with self.assertRaises(grant.relay.WorkspaceReleaseRefused):
                    relay.collect_earlier(earlier)
            finally:
                earlier.reap(deadline=deadline())

    def test_cross_process_consume_checks_pid_workspace_container_root_and_custody(
        self,
    ):
        receipt, held, _, cfg = self._run_primary(browser="firefox", deferred=True)
        base = dict(
            primary_owner_pid=held._pid,
            workspace=cfg["workspace"],
            container=cfg["container"],
            root=cfg["root"],
            deadline=deadline(),
        )
        observed = inputs.consume(receipt, **base)
        self.assertEqual(observed.mirror_after_sha256, cfg["mirror"])
        with self.assertRaises(merge.DeferredMergeUnverified):
            inputs.consume(receipt, **base)

        wrong_cases = (
            (
                "wrong-pid",
                lambda fresh_held: dict(primary_owner_pid=fresh_held._pid + 1),
            ),
            ("wrong-workspace", lambda _: dict(workspace="9" * 32)),
            ("wrong-container", lambda _: dict(container="9" * 64)),
            ("wrong-root", lambda _: dict(root="sesWrong")),
            ("expired", lambda _: dict(deadline=monotonic() - 1)),
        )
        for label, build_override in wrong_cases:
            with self.subTest(case=label):
                fresh, fresh_held, _, fresh_cfg = self._run_primary(
                    browser="firefox", deferred=True
                )
                call_args = {
                    "primary_owner_pid": fresh_held._pid,
                    "workspace": fresh_cfg["workspace"],
                    "container": fresh_cfg["container"],
                    "root": fresh_cfg["root"],
                    "deadline": deadline(),
                    **build_override(fresh_held),
                }
                with self.assertRaises(merge.DeferredMergeUnverified):
                    inputs.consume(fresh, **call_args)
                # Failed consume still popped the one-use receipt (no retry!).
                with self.assertRaises(merge.DeferredMergeUnverified):
                    inputs.consume(
                        fresh,
                        primary_owner_pid=fresh_held._pid,
                        workspace=fresh_cfg["workspace"],
                        container=fresh_cfg["container"],
                        root=fresh_cfg["root"],
                        deadline=deadline(),
                    )
