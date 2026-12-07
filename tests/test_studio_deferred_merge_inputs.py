"""Offline source, route and store checks, with no live launcher or Podman."""

from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from tools import studio_external_acceptance_contract as contract
from tools.studio_installed_fixture import deferred_merge_inputs as inputs
from tools.studio_installed_fixture import deferred_merge_grant as grant
from tools.studio_installed_fixture import deferred_merge_store as store
from tools.studio_installed_fixture import deferred_merge_witness as merge

from test_web_studio_guest_restore_delta import (
    ROOT,
    ROOT_MESSAGE,
    SCHEMA,
    _message,
    _session,
)


def deadline():
    return monotonic() + 5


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
