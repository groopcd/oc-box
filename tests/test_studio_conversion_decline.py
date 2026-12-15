"""Offline decline composition checks; no guest or Podman is invoked."""

from contextlib import ExitStack, closing
from copy import deepcopy
from dataclasses import replace
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic
from types import FunctionType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from tools.studio_installed_fixture import conversion_decline as decline
from tools.studio_installed_fixture import conversion_owner as transport

from test_studio_conversion_owner import FixtureCase
from test_web_studio_guest_restore_delta import ROOT, SCHEMA, _sequence, _session


class OwnerExit(FixtureCase):
    def drive(self, owner):
        return decline._drive(
            owner,
            self.target,
            ROOT,
            Mock(),
            inspect=Mock(),
            request=Mock(),
            top=Mock(),
            deadline=monotonic() + 3,
        )

    def test_decline_retains_the_exact_terminal_until_eof_and_measures_exit(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        child = self.owner(
            f"""
import os, signal, time
signal.signal(signal.SIGHUP, signal.SIG_IGN)
os.write(1, {review!r})
assert os.read(0, 8) == b'n\\n'
if os.fork() == 0:
    time.sleep(0.35)
    os._exit(0)
os._exit(37)
"""
        )
        result, ready = self.drive(child)
        self.assertIsNone(ready)
        self.assertTrue(
            result.offer_matched and result.answer_written and result.pty_eof
        )
        self.assertEqual(result.exit_code, 37)
        self.assertFalse(result.quit_dispatched)

    def test_later_duplicate_and_signal_never_supply_ordinary_completion(self):
        review = self.target._review().replace(b"\r\n", b"\n")
        for suffix in (
            f"os.write(1, {review!r})",
            "os.kill(os.getpid(), signal.SIGTERM)",
        ):
            with self.subTest(suffix=suffix):
                child = self.owner(
                    "import os, signal\n"
                    f"os.write(1, {review!r}); assert os.read(0, 8) == b'n\\n'\n"
                    + suffix
                )
                with self.assertRaises(decline.DeclineRefused):
                    self.drive(child)

    def test_finish_refuses_unwitnessed_or_different_ordinary_generation(self):
        catalog = {
            "containers": {self.target.original_id},
            "volumes": {self.data["home_volume"]},
            "images": {self.target.image},
        }
        state = self.row["State"]

        def finish(row, ready=None):
            with patch.object(decline, "box", self.box):
                return decline._final_transition(
                    self.target, self.data, row, state, ready, **catalog
                )

        self.assertIs(finish(self.row).new_start_generation, False)
        changed = deepcopy(self.row)
        changed["State"].update(
            StartedAt="2026-01-01T00:00:02Z", FinishedAt="2026-01-01T00:00:03Z"
        )
        with self.assertRaisesRegex(decline.DeclineRefused, "unobserved-transition"):
            finish(changed)
        generation = transport._ContainerGeneration(
            self.data["id"],
            self.target.original_id,
            self.target.image,
            changed["State"]["StartedAt"],
        )
        ready = transport.NativeReady(
            generation, ROOT, 21, (1, 2), (1, 3), ("", ""), 22, None
        )
        self.assertIs(finish(changed, ready).new_start_generation, True)
        with self.assertRaisesRegex(decline.DeclineRefused, "unobserved-transition"):
            finish(
                changed,
                replace(
                    ready,
                    container=replace(generation, started_at=self.target.started_at),
                ),
            )
        with self.assertRaisesRegex(decline.DeclineRefused, "unobserved-transition"):
            finish(changed, SimpleNamespace(container=generation))

    def test_exit_projection_requires_exact_integer_and_actual_eof(self):
        result = transport.OwnerReadback(
            True, True, False, False, 1, True, False, False
        )
        self.assertTrue(decline._ordinary(result, quit_dispatched=False))
        for changed in (
            replace(result, exit_code=True),
            replace(result, exit_code=130),
            replace(result, pty_eof=1),
            replace(result, quit_dispatched=True),
        ):
            with self.subTest(changed=changed):
                self.assertFalse(decline._ordinary(changed, quit_dispatched=False))


class IndependentReadbacks(unittest.TestCase):
    def test_refuses_checkout_entry_before_the_engine(self):
        with patch.object(decline, "_Engine") as engine:
            with self.assertRaises(decline.DeclineRefused):
                decline.run(
                    SimpleNamespace(),
                    disk_mount=Mock(),
                    deadline=monotonic() + 30,
                    context=SimpleNamespace(),
                )
            engine.assert_not_called()

    def test_native_read_is_scoped_and_only_private_stdin_carries_the_peer_secret(self):
        store = Mock()
        peer = {"url": "http://127.0.0.1:1234", "password": "synthetic-peer-secret"}
        directory = "/project/decline"
        route = transport.ui_state._target("snapshot", directory)
        body = {"input": {"generation": "synthetic-review", "ownerClient": "owner"}}
        deadline = monotonic() + 4

        def capture(container, cutoff, *argv, stdin):
            self.assertEqual((container, cutoff), ("a" * 64, deadline))
            self.assertNotIn(peer["password"], " ".join(argv))
            self.assertEqual(json.load(stdin)[:4], [peer, "POST", route, body])
            return b'{"data":{}}'

        store._exec.side_effect = capture
        request = (store, "a" * 64, ROOT, directory, peer)
        self.assertEqual(
            decline._native_request(*request, "POST", route, body, deadline=deadline),
            {"data": {}},
        )
        with self.assertRaisesRegex(decline.DeclineRefused, "native-read-route"):
            decline._native_request(
                *request, "POST", "/api/session", body, deadline=deadline
            )
        self.assertEqual(store._exec.call_count, 1)

    def test_loopback_inventory_and_both_positive_route_denials_are_required(self):
        boot = b"x" * 16
        with ExitStack() as stack:
            fd = os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
            stack.callback(os.close, fd)
            witness = decline._Isolation(fd, boot)
            interfaces = stack.enter_context(
                patch.object(decline.socket, "if_nameindex", return_value=[(1, "lo")])
            )
            stack.enter_context(
                patch.object(
                    decline.studio_approval, "boot_identity", return_value=boot
                )
            )
            endpoints = {
                family: Mock(connect_ex=Mock(return_value=errno.ENETUNREACH))
                for family in (socket.AF_INET, socket.AF_INET6)
            }

            def probe(family, kind):
                self.assertEqual(kind, socket.SOCK_DGRAM)
                return closing(endpoints[family])

            stack.enter_context(
                patch.object(decline.socket, "socket", side_effect=probe)
            )
            witness.check(os.getpid())
            endpoints[socket.AF_INET].connect_ex.assert_called_once_with(
                ("192.0.2.1", 443)
            )
            endpoints[socket.AF_INET6].connect_ex.assert_called_once_with(
                ("2001:db8::1", 443)
            )
            endpoints[socket.AF_INET6].connect_ex.return_value = 0
            with self.assertRaisesRegex(
                decline.DeclineRefused, "external-route-present"
            ):
                witness.check()
            interfaces.return_value += [(2, "other")]
            with self.assertRaisesRegex(decline.DeclineRefused, "namespace-unverified"):
                witness.check()

    def test_readonly_native_history_detects_content_changes_and_refuses_live_wal(self):
        with TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp).resolve(strict=True)
            stamp = decline._pin(stack, root, directory=True)
            path = root / "database"
            with closing(sqlite3.connect(path)) as writer, writer:
                writer.executescript(SCHEMA)
                _session(writer, ROOT)
                _sequence(writer, ROOT, 2)
                writer.executemany(
                    "INSERT INTO session_message VALUES (?, ?, ?, ?, 1, 1, '{}')",
                    [
                        ("msg_studio_seed_user", ROOT, "user", 1),
                        ("msg_studio_seed_idle", ROOT, "idle", 2),
                    ],
                )
            path.chmod(0o600)

            def read():
                # The stock durable-job schema is tested in the existing native
                # history coverage. This test exercises the closed row projection.
                with patch.object(decline.history.live, "_durable_quiet"):
                    return decline._history_snapshot(path, ROOT, stamp, monotonic() + 2)

            baseline = read()
            self.assertEqual(read(), baseline)
            self.assertTrue(decline._history_unchanged_after_view(baseline, baseline))
            with closing(sqlite3.connect(path)) as writer, writer:
                writer.execute(
                    "UPDATE session_v2 SET time_viewed = time_idle WHERE id = ?",
                    (ROOT,),
                )
                writer.execute(
                    "UPDATE event_sequence SET seq = seq + 1 WHERE aggregate_id = ?",
                    (ROOT,),
                )
            viewed = read()
            self.assertNotEqual(viewed, baseline)
            self.assertTrue(decline._history_unchanged_after_view(baseline, viewed))
            with closing(sqlite3.connect(path)) as writer, writer:
                writer.execute(
                    'UPDATE session_message SET data = \'{"text":"changed"}\' WHERE seq = 1'
                )
            changed = read()
            self.assertNotEqual(changed, baseline)
            self.assertFalse(decline._history_unchanged_after_view(baseline, changed))
            (root / "database-wal").write_bytes(b"not checkpointed")
            with self.assertRaisesRegex(
                decline.DeclineRefused, "history-not-checkpointed"
            ):
                read()


class OrderedStore(unittest.TestCase):
    # Literal paths and encoding from the ordered supervisor handoff. Do
    # not derive the test's expected digest from the decline fixture.
    layout = (
        ".",
        "runtime",
        "data/containers/storage",
        "podman-run",
        "data/containers/storage/volumes",
        "podman-tmp",
    )
    boot = b"3ce26163-b13c-40e4-9926-f50567cf01b4\n"

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        scratch = temp.name
        self.batch = Path(scratch).resolve(strict=True)
        self.store = self.batch / "conversion-store"
        for name in self.layout:
            path = self.store / name
            path.mkdir(mode=0o700, parents=True)
            for parent in path.parents:
                if parent == self.batch:
                    break
                parent.chmod(0o700)
        self.mount = self.mount_at(self.batch)
        self.context = SimpleNamespace(
            boot=self.boot,
            store_root=self.store,
            store_sha256=self.digest(self.store, self.boot),
        )
        self.isolation = Mock(boot=UUID(self.boot.decode().strip()).bytes)
        self.deadline = monotonic() + 5
        self.handoff = SimpleNamespace(
            args=SimpleNamespace(batch=self.batch, podman=self.batch / "podman"),
            mount=self.mount,
            receipt={"podman_executable_sha256": "a" * 64},
        )

    def mount_at(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
                identity = next(
                    line.split()[1] for line in stream if line.startswith("mnt_id:")
                )
            return int(identity)
        finally:
            os.close(fd)

    def digest(self, root, boot):
        entries = []
        for part in self.layout:
            path = root / part
            info = path.stat()
            entries.append((str(path), (info.st_dev, info.st_ino)))
        return sha256(
            b"studio-conversion-store-v2\0"
            + boot
            + json.dumps(entries, separators=(",", ":")).encode("ascii")
        ).hexdigest()

    def pin(self, stack):
        return decline._OrderedStore.pin(
            stack, self.handoff, self.context, self.isolation, self.mount_at
        )

    def test_recomputes_digest_and_refuses_alternate_roots_or_stale_boot(self):
        original = vars(self.context).copy()
        with ExitStack() as stack:
            self.assertEqual(self.pin(stack).digest, original["store_sha256"])
        for field, value in (
            ("store_sha256", "0" * 64),
            ("store_root", self.batch / "another-store"),
            ("boot", b"ddd32479-889e-4cad-a396-1bb38ff5f9e7\n"),
        ):
            with self.subTest(field=field), ExitStack() as stack:
                vars(self.context).update({**original, field: value})
                with self.assertRaises(decline.DeclineRefused):
                    self.pin(stack)
        vars(self.context).update(original)
        child = self.store / "podman-run"
        prior = child.rename(self.batch / "prior-run")
        child.symlink_to(prior, target_is_directory=True)
        with ExitStack() as stack, self.assertRaises(NotADirectoryError):
            self.pin(stack)

    def test_admission_requires_the_same_ordered_parent_receipt_and_launcher(self):
        def disk_mount(_):
            return self.mount

        # Only the exact sealed exercise loader can supply this function.
        load = FunctionType((lambda: None).__code__, {"disk_mount": disk_mount})
        owner = SimpleNamespace(
            args=self.handoff.args,
            parent=os.getppid(),
            profile="studio-workspace-only-v2",
            receipt={"launcher_sha256": "a" * 64},
            receipt_sha="b" * 64,
            mount=self.mount,
            site=self.batch,
            recheck_inputs=lambda: self.batch,
            prerequisite=SimpleNamespace(_host_guard=Mock()),
        )
        loader = type("FixtureLoader", (), {"load": load})()
        loader.handoff = owner
        loader.fixtures = {decline.__name__}
        context = SimpleNamespace(
            **vars(self.context),
            parent_pid=owner.parent,
            admission_sha256=owner.receipt_sha,
            launcher_sha256=owner.receipt["launcher_sha256"],
        )
        with (
            patch.object(decline, "__spec__", SimpleNamespace(loader=loader)),
            patch.object(decline.sys, "meta_path", [loader]),
            patch.object(decline.box, "PACKAGE", self.batch / "oc_box"),
        ):
            decline._admit(owner, context, disk_mount, self.deadline)
            for name, changed in (
                ("parent_pid", context.parent_pid + 1),
                ("admission_sha256", "c" * 64),
                ("launcher_sha256", "c" * 64),
            ):
                with self.subTest(name=name):
                    swapped = SimpleNamespace(**{**vars(context), name: changed})
                    with self.assertRaisesRegex(
                        decline.DeclineRefused, "guest-admission"
                    ):
                        decline._admit(owner, swapped, disk_mount, self.deadline)

    def test_observe_uses_the_handoff_source_git_selector(self):
        source = self.batch / "source"
        git = Mock()
        fixture_runner = Mock()
        fixture_runner.companion.side_effect = decline.DeclineRefused("end-of-test")
        handoff = SimpleNamespace(
            args=SimpleNamespace(source=source),
            runner=fixture_runner,
            source_git=Mock(return_value=git),
        )
        with (
            patch.object(decline, "_admit"),
            self.assertRaisesRegex(decline.DeclineRefused, "end-of-test"),
        ):
            decline._observe(handoff, self.context, self.mount_at, self.deadline)
        handoff.source_git.assert_called_once_with()
        fixture_runner.clean_git.assert_not_called()
        fixture_runner.companion.assert_called_once_with(
            source / decline._DONOR, git, source
        )

    def test_refuses_retained_contents_and_replaced_directories(self):
        stale = self.store / "podman-tmp/alive"
        stale.write_bytes(self.boot)
        with (
            ExitStack() as stack,
            self.assertRaisesRegex(decline.DeclineRefused, "store-not-empty"),
        ):
            self.pin(stack)
        stale.unlink()
        with ExitStack() as stack:
            ordered = self.pin(stack)
            current = self.store / "podman-run"
            current.rename(self.store / "prior-run")
            current.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                ordered.recheck()

    def engine(self, stack, native_info):
        ordered = self.pin(stack)
        scratch = self.batch / "d"
        scratch.mkdir(mode=0o700)
        env = decline._environment(scratch, self.store)
        self.assertEqual(env["XDG_RUNTIME_DIR"], str(scratch / "r"))
        self.assertEqual(os.listdir(self.store / "runtime"), [])
        for second_store in ("graph", "runroot", "volumes", "engine-tmp", "libpod"):
            self.assertFalse((scratch / second_store).exists())
        graph, runroot, volumes, temp = map(
            lambda part: str(self.store / part), self.layout[2:]
        )
        for key, assignments in (
            ("CONTAINERS_STORAGE_CONF", {"graphroot": graph, "runroot": runroot}),
            (
                "CONTAINERS_CONF",
                {
                    "volume_path": volumes,
                    "tmp_dir": temp,
                    "static_dir": str(Path(graph) / "libpod"),
                },
            ),
        ):
            values = Path(env[key]).read_text().splitlines()
            for name, value in assignments.items():
                self.assertIn(f"{name} = {json.dumps(value)}", values)
        original_pin = decline._pin
        podman = Mock()
        stack.enter_context(
            patch.object(
                decline,
                "_pin",
                side_effect=lambda stack, path, **kwargs: (
                    podman
                    if kwargs.get("system")
                    else original_pin(stack, path, **kwargs)
                ),
            )
        )
        stack.enter_context(patch.object(decline.stock_store, "_check_binary"))
        stack.enter_context(
            patch.object(
                decline.box,
                "maintenance_host_env",
                return_value={
                    key: value
                    for key, value in env.items()
                    if not key.startswith("CONTAINERS_")
                },
            )
        )
        result = {
            "store": {
                "graphRoot": graph,
                "runRoot": runroot,
                "volumePath": volumes,
                "graphDriverName": "overlay",
                "transientStore": False,
                "graphOptions": {},
                "imageCopyTmpDir": env["TMPDIR"],
                "configFile": env["CONTAINERS_STORAGE_CONF"],
                "containerStore": dict.fromkeys(
                    ("number", "running", "paused", "stopped"), 0
                ),
                "imageStore": {"number": 0},
            },
            "host": {"serviceIsRemote": False, "security": {"rootless": True}},
            "version": {"Version": "6.2.0"},
        }
        self.calls = []
        marker = Path(temp) / "alive"

        def capture(executable, argv, selected, deadline, limit, **_):
            self.assertIs(executable, podman)
            self.assertEqual(argv, ("--remote=false", "info", "--format", "json"))
            if not self.calls:
                self.assertFalse(marker.exists())
            self.calls.append(selected)
            reply = native_info(result, marker, len(self.calls))
            return 0, json.dumps(reply).encode("ascii")

        stack.enter_context(
            patch.object(
                decline.workspace_podman,
                "_capture_pinned",
                side_effect=capture,
            )
        )
        return decline._Engine(
            stack,
            scratch,
            self.handoff,
            self.isolation,
            ordered,
            env,
            self.deadline,
        )

    def test_native_initializes_the_exact_store_and_digest_matches(self):
        def info(reply, marker, attempt):
            if attempt == 1:
                marker.write_bytes(self.boot)
                marker.chmod(0o600)
            return reply

        with ExitStack() as stack:
            engine = self.engine(stack, info)
            marker = self.store / "podman-tmp/alive"
            self.assertEqual(marker.read_bytes(), self.boot)
            self.assertEqual(engine.digest, self.context.store_sha256)
            self.assertEqual(len(self.calls), 3)
            self.assertIn("CONTAINERS_CONF", self.calls[0])
            self.assertNotIn("CONTAINERS_CONF", self.calls[-1])
            marker.write_bytes(self.boot.replace(b"3", b"2"))
            with self.assertRaises(ValueError):
                engine.recheck()

    def test_native_absent_boot_marker_never_gets_synthesized_or_retried(self):
        with (
            ExitStack() as stack,
            self.assertRaisesRegex(decline.DeclineRefused, "store-boot-unverified"),
        ):
            self.engine(stack, lambda reply, _marker, _attempt: reply)
        self.assertFalse((self.store / "podman-tmp/alive").exists())
        self.assertEqual(len(self.calls), 1)

    def test_native_alternate_store_refuses_even_with_matching_boot_marker(self):
        def info(reply, marker, _attempt):
            marker.write_bytes(self.boot)
            marker.chmod(0o600)
            return {**reply, "store": {**reply["store"], "runRoot": "/different/store"}}

        with (
            ExitStack() as stack,
            self.assertRaisesRegex(decline.DeclineRefused, "store-info-unverified"),
        ):
            self.engine(stack, info)
        self.assertEqual(len(self.calls), 1)
