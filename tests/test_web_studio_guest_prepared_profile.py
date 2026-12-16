"""Focused read-only adoption checks; no native start or engine."""

import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import replace
import base64
import hmac
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from hashlib import sha256
import json
import os
import re
from pathlib import Path
import select
import socket
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread, current_thread
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zlib

from oc_box import history_recovery, oc_box as box, studio_init_offer
from oc_box import web_guest_duplex_exec as exec_bridge
from oc_box import web_guest_worker_drain as workers
from oc_box import web_manager_foreground as foreground
from oc_box.web_manager_access import Capability, ResidentTerminalScope
from oc_box import web_manager_ingress as ingress
from oc_box import web_manager_native_pair as pair_transport
from oc_box import web_manager_possession as possession
from oc_box import web_manager_reservations as ports
from oc_box import web_manager_resident_terminal as terminal
from oc_box import web_manager_stock_composer as stock_composer
from oc_box import web_manager_stock_send as stock_send
from oc_box import web_native_pair as native_wire
from oc_box import web_manager_resident_sessions as sessions
from oc_box import web_studio_guest_binding as binding
from oc_box import web_studio_guest_durable_fence as fence
from oc_box import web_studio_guest_gateway as gateway
from oc_box import web_studio_guest_host_history as host_history
from oc_box import web_studio_guest_owner as guest
from oc_box import web_studio_guest_owner_coordinator as coordinator
from oc_box import web_studio_guest_passive_stop as passive_stop
from oc_box import web_studio_guest_prepared_carrier as prepared_carrier
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_wire as prepared_wire
from oc_box import web_studio_guest_resident_authority as wire
from oc_box import web_studio_guest_resident_carrier as carrier
from oc_box import web_studio_guest_resident_producer as producer

from smoke_web_named_native import _CONTAINER, fixture_inspect
from test_web_manager_ingress import wire as browser_wire
from test_web_manager_possession import form
from test_web_studio_guest_owner import frame, set_up_guest_owner


_PAIR_CODE = "Z" * 22
_COOKIE = "r" * 10 + "." + "s" * 43
_CHAT_ROOT = "ses_fixture_chat"
_ORIGINAL_ENTRY = b"<!doctype html><html><p>Original fixture</p></html>".ljust(
    9401, b" "
)
_CONNECTED = b'data: {"id":"evt_fixture","type":"server.connected","data":{}}\n\n'
_CONNECTED_PREFIX = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
    b"Transfer-Encoding: chunked\r\nCache-Control: no-cache, no-transform\r\n"
    b"X-Accel-Buffering: no\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
    + f"{len(_CONNECTED):x}\r\n".encode()
    + _CONNECTED
    + b"\r\n"
)


class CarrierPackagePathTests(unittest.TestCase):
    @contextmanager
    def venv_package(self):
        with TemporaryDirectory() as temporary:
            prefix = Path(temporary).resolve() / "venv"
            python = f"python{sys.version_info.major}.{sys.version_info.minor}"
            suffix = Path(python) / "site-packages" / "oc_box"
            package = prefix / "lib" / suffix
            package.mkdir(parents=True)
            (package / "distribution.json").write_text(
                json.dumps(
                    {"installer": "python-package", "name": "oc-box", "version": "1.0"}
                ),
                encoding="utf-8",
            )
            alias = prefix / "lib64"
            alias.symlink_to("lib")
            with (
                patch.object(sys, "prefix", str(prefix)),
                patch.object(carrier, "__file__", str(alias / suffix / "carrier.py")),
            ):
                yield alias, package

    def test_only_the_relative_venv_alias_opens_the_pinned_package(self):
        with self.venv_package() as (alias, package):
            with carrier._package_directory() as pinned:
                self.assertEqual(os.fstat(pinned).st_ino, package.stat().st_ino)

            for target in ("../outside", str(alias.parent / "lib")):
                with self.subTest(target=target):
                    alias.unlink()
                    alias.symlink_to(target)
                    with self.assertRaises(carrier.GuestOwnerError):
                        with carrier._package_directory():
                            self.fail("An unapproved alias reached the package")

    def test_venv_alias_does_not_allow_linked_or_unmarked_package_files(self):
        with self.venv_package() as (_, package):
            marker = package / "distribution.json"
            marker.write_text("{}", encoding="utf-8")
            with self.assertRaises(carrier.GuestOwnerError):
                with carrier._package_directory():
                    self.fail("An unmarked package was opened")
            moved = package.with_name("elsewhere")
            package.rename(moved)
            package.symlink_to(moved, target_is_directory=True)
            with self.assertRaises(OSError):
                with carrier._package_directory():
                    self.fail("A symlink below the venv alias was followed")

    def test_venv_alias_and_canonical_tree_are_rechecked_after_reading(self):
        for replace_alias in (True, False):
            with (
                self.subTest(replace_alias=replace_alias),
                self.venv_package() as (
                    alias,
                    package,
                ),
            ):
                with self.assertRaises(carrier.GuestOwnerError):
                    with carrier._package_directory():
                        if replace_alias:
                            other = alias.with_name("replacement")
                            other.symlink_to("lib")
                            other.replace(alias)
                        else:
                            package.rename(package.with_name("original"))
                            package.mkdir()


class WorkspaceHistoryProofTests(unittest.TestCase):
    def test_workspace_receipt_binds_the_original_checked_store(self):
        with TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            path = root / prepared._DB
            path.write_bytes(b"SQLite format 3\0" + b"\0" * 100)
            path.chmod(0o600)
            store = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, store)
            pins = SimpleNamespace(
                store=store,
                _mounts=(None, prepared._mount(store)),
                check_roots=Mock(),
                evidence=SimpleNamespace(database=prepared._file_stamp(path.stat())),
            )
            checked = prepared_carrier.CheckedHistory(object(), b"[[],[]]")
            launch = object.__new__(foreground._ForegroundLaunch)
            launch.owner = object()
            launch._history = checked
            launch._resident_work_fenced = Mock(return_value=checked.identity)
            custody = object.__new__(prepared_carrier.Custody)
            custody._held = SimpleNamespace(
                _pins=pins,
                _owner=SimpleNamespace(_prepared_owner=launch.owner, _local=Mock()),
            )
            custody._workspace_receipt = custody._result = None
            custody._retirement_attempted = custody._restore_attempted = False
            custody._checked = checked
            custody._ready = SimpleNamespace(identity=checked.identity)
            custody._seal = b"s" * 16
            custody._on_owner_thread = lambda: True
            custody._check_handles = Mock()
            deadline = monotonic() + 5

            with patch.object(custody, host_history._CLAIM, object(), create=True):
                self.assertIsNone(
                    custody.keep_workspace_history(
                        checked, foreground=launch, deadline=deadline
                    )
                )
            receipt = custody.keep_workspace_history(
                checked, foreground=launch, deadline=deadline
            )
            self.assertIs(type(receipt), prepared_carrier.WorkspaceHistoryReceipt)
            forged = prepared_carrier.WorkspaceHistoryReceipt(checked, receipt.digest)
            with self.assertRaises(prepared_carrier.host.CustodyError):
                custody._check_history_handoff(
                    forged, foreground=launch, deadline=deadline
                )

            # Legitimate shutdown may change the database bytes, not its identity.
            with path.open("ab") as stream:
                stream.write(b"\0" * 16)
            custody._check_workspace_store(deadline)
            replacement = root / "replacement.db"
            replacement.write_bytes(path.read_bytes())
            replacement.chmod(0o600)
            replacement.replace(path)
            with self.assertRaises(prepared_carrier.host.CustodyError):
                custody._check_workspace_store(deadline)


class PreparedCarrierPackingTests(unittest.TestCase):
    def checked_code(self, loader):
        # Exercise only the envelope check. Capture the canonical bytes where
        # they would be compiled, without running any bundled source.
        definition, _ = ast.parse(loader).body
        compiler = Mock(return_value=object())
        namespace = {"compile": compiler}
        exec(
            compile(
                ast.Module(body=[definition], type_ignores=[]), "<envelope>", "exec"
            ),
            namespace,
        )
        return namespace["_prepared_code"], compiler

    def test_build_packs_the_original_source_for_each_pinned_profile(self):
        for fixture in (False, True):
            with self.subTest(fixture=fixture):
                original = SimpleNamespace()
                if fixture:
                    setattr(
                        original,
                        prepared_carrier._FIXTURE_SCOPE,
                        prepared_carrier._FixtureStartup(None, None, None),
                    )
                scope = SimpleNamespace(
                    cwd="/fixture/project",
                    native_send_review=None,
                    terminal_intent=None,
                )
                owner = SimpleNamespace(
                    _owner=original,
                    _plan=SimpleNamespace(
                        native_binary=carrier.NATIVE,
                        seal=object(),
                        target=SimpleNamespace(container_id="a" * 64),
                        engine_environment=(),
                        native_send_review=None,
                    ),
                    _engine=lambda: ("podman",),
                )
                held = SimpleNamespace(_owner=owner, current=lambda _: scope)
                canonical = carrier._source_payload(prepared=True, fixture=fixture)
                with (
                    patch.object(prepared_carrier._FixtureStartup, "check"),
                    patch.object(prepared_wire, "encode", return_value=b"frame"),
                    patch.object(prepared_wire, "decode", return_value=scope),
                ):
                    candidate = prepared_carrier.build(held, deadline=monotonic() + 3)
                self.assertEqual(
                    candidate.argv[-6:-1], ("/usr/bin/python3", "-I", "-S", "-B", "-c")
                )
                self.assertLessEqual(
                    len(candidate.argv[-1].encode("ascii")),
                    carrier._PREPARED_ARGV_LIMIT,
                )
                checked, compiler = self.checked_code(candidate.argv[-1])
                self.assertIs(checked(), compiler.return_value)
                compiler.assert_called_once_with(
                    canonical.encode("ascii"), "<string>", "exec", dont_inherit=True
                )
                with self.assertRaises(prepared_carrier.host.CustodyError):
                    prepared_carrier._pack_payload(canonical, fixture=not fixture)
                with (
                    patch("zlib.compress", return_value=b"x" * (127 * 1024)),
                    self.assertRaises(prepared_carrier.host.CustodyError),
                ):
                    prepared_carrier._pack_payload(canonical, fixture=fixture)

    def test_loader_refuses_wrong_or_incomplete_representation_before_compile(self):
        source = b"pass\n"
        size = len(source)
        digest = sha256(source).hexdigest()
        packed = zlib.compress(source)
        for defect, data, expected_size, expected_digest in (
            ("length", packed, size + 1, digest),
            ("overflow", zlib.compress(source * 10), size, digest),
            ("digest", packed, size, "0" * 64),
            ("not at EOF", packed[:-1], size, digest),
            ("trailing bytes", packed + b"extra", size, digest),
            ("second stream", packed + zlib.compress(b""), size, digest),
        ):
            with self.subTest(defect=defect):
                loader = prepared_carrier._PACKED_LOADER.format(
                    encoded=base64.b64encode(data),
                    size=expected_size,
                    digest=expected_digest,
                )
                checked, compiler = self.checked_code(loader)
                with self.assertRaises(SystemExit) as caught:
                    checked()
                self.assertEqual(caught.exception.code, 1)
                compiler.assert_not_called()


class PreparedStartupReadTests(unittest.TestCase):
    def test_fragmented_startup_query_still_needs_a_full_check_before_a_grant(self):
        seal = b"s" * 16
        query = wire.record(wire.QUERY, wire.STARTUP, seal, 3)
        for workspace_current in (True, False):
            with self.subTest(workspace_current=workspace_current):
                custody = object.__new__(prepared_carrier.Custody)
                custody._authority_wire = True
                custody._sequence, custody._seal = 2, seal
                custody._scope = object()
                custody._ready = None
                custody._on_owner_thread = Mock(return_value=True)
                custody._check_handles = Mock()
                custody._run = SimpleNamespace(check_exec_custody=Mock())
                custody._current = Mock(
                    return_value=custody._scope if workspace_current else object()
                )
                custody._wait = Mock(return_value=None)
                custody._readable, custody._rx = object(), (3,)
                custody._write_grant = Mock()
                deadline = monotonic() + 2
                with (
                    patch.object(
                        prepared_carrier.host.retirement,
                        "_poll",
                        return_value={3: select.POLLIN},
                    ),
                    patch.object(
                        prepared_carrier.host.os,
                        "read",
                        side_effect=(query[1:4], query[4:]),
                    ),
                ):
                    if workspace_current:
                        custody._authorize_request(
                            query[:1], deadline, ticket=None, authorize=None
                        )
                    else:
                        with self.assertRaises(prepared_carrier.host.CustodyError):
                            custody._authorize_request(
                                query[:1], deadline, ticket=None, authorize=None
                            )
                custody._current.assert_called_once_with(deadline)
                self.assertEqual(
                    custody._run.check_exec_custody.call_count,
                    3 if workspace_current else 2,
                )
                self.assertEqual(custody._wait.call_count, 2)
                if workspace_current:
                    custody._write_grant.assert_called_once_with(
                        3, wire.STARTUP, deadline
                    )
                else:
                    custody._write_grant.assert_not_called()

    def test_fragmented_retirement_query_still_needs_full_runtime_proof(self):
        host = prepared_carrier.host
        seal, ticket, identity = b"q" * 16, object(), object()
        deadline = monotonic() + 2
        query = host.authority.record(host.authority.QUERY, wire.RETIRING, seal, 6)
        receipt_prefix = host.wire._REAPED[:1]
        for runtime_current in (True, False):
            with self.subTest(runtime_current=runtime_current):
                custody = object.__new__(prepared_carrier.Custody)
                custody._sequence, custody._seal = 5, seal
                custody._ready = SimpleNamespace(identity=identity)
                custody._authority_wire = True
                custody._readable, custody._rx = object(), (3,)
                custody._on_owner_thread = Mock(return_value=True)
                custody._check_handles = Mock()
                custody._run = SimpleNamespace(check_exec_custody=Mock())
                custody._check = Mock(
                    side_effect=None if runtime_current else host.CustodyError()
                )
                authorize = Mock(return_value=ticket)

                def write_grant(sequence, phase, limit):
                    custody._check.assert_called_once_with(deadline, ticket)
                    custody._sequence = sequence

                custody._write_grant = Mock(side_effect=write_grant)
                with (
                    patch.object(
                        host.retirement, "_poll", return_value={3: select.POLLIN}
                    ),
                    patch.object(
                        host.os,
                        "read",
                        side_effect=(query[:1], query[1:4], query[4:], receipt_prefix),
                    ),
                ):
                    if runtime_current:
                        self.assertEqual(
                            custody._authority_prefix(
                                deadline, ticket=ticket, authorize=authorize
                            ),
                            receipt_prefix,
                        )
                    else:
                        with self.assertRaises(host.CustodyError):
                            custody._authority_prefix(
                                deadline, ticket=ticket, authorize=authorize
                            )
                authorize.assert_called_once_with(identity, deadline)
                checks = 4 if runtime_current else 3
                self.assertEqual(custody._check_handles.call_count, checks)
                calls = custody._run.check_exec_custody.call_args_list
                self.assertEqual(len(calls), checks)
                for args, kwargs in calls:
                    self.assertEqual(args, ())
                    self.assertEqual(
                        kwargs,
                        dict(deadline=deadline, identity=identity, ticket=ticket),
                    )
                self.assertEqual(custody._check.call_count, 2 if runtime_current else 1)
                if runtime_current:
                    custody._write_grant.assert_called_once_with(
                        6, wire.RETIRING, deadline
                    )
                else:
                    custody._write_grant.assert_not_called()


class PreparedProfileTests(unittest.TestCase):
    def profile_fixture(self, stack, *, fixture_send=False):
        # A resident attempt leaves a durable arm. Each case needs its own
        # workspace, profile, and stop token, including within a subtest matrix.
        set_up_guest_owner(self, stack)
        root = (
            Path(self.data["project"]).parent
            / "volumes"
            / self.data["home_volume"]
            / "_data"
        )
        store = root / ".local/share/opencode"
        config = root / ".config/opencode/oc-box-profile.json"
        for directory in (
            store / "blobs",
            config.parent,
            root / ".cache",
            root / ".local/state",
        ):
            directory.mkdir(parents=True, mode=0o700)
        config.write_bytes(b'{"update":"disable"}\n')
        with sqlite3.connect(store / "oc-box-v2.db") as db:
            db.execute("CREATE TABLE fixture (value TEXT)")
        db.close()
        # Sidecar sentinels deliberately have no native semantics. The
        # adopter must not open a DB connection or edit any of these files.
        (store / "oc-box-v2.db-wal").write_bytes(b"synthetic wal")
        (store / "oc-box-v2.db-shm").write_bytes(b"synthetic shm")
        companion = store / "blobs/blob_fixture"
        companion.write_bytes(b"synthetic companion data")
        self.data["home"] = str(root)
        box.atomic_json(self.path, self.data)
        container = fixture_inspect(self.data)
        image_id = "f" * 64

        def inspect(*args, **kwargs):
            output = kwargs["stdout"]
            if args[:2] == ("volume", "inspect"):
                self.assertEqual(args[-1], self.data["home_volume"])
                self.assertTrue(kwargs["private"])
                self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
                self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
                row = {
                    "Name": self.data["home_volume"],
                    "Mountpoint": str(root),
                    "Labels": {box.LABEL: self.data["id"]},
                    "Driver": "local",
                    "Scope": "local",
                    "Options": {},
                    "MountCount": 1,
                    "CreatedAt": "2026-03-04T05:06:07Z",
                }
                result = subprocess.CompletedProcess(args, 0)
            else:
                result = container(*args, **kwargs)
                output.seek(0)
                (row,) = json.load(output)
                row["Config"].update(
                    Entrypoint=[history_recovery.PASSIVE_ENTRYPOINT],
                    Cmd=["-c", history_recovery.PASSIVE_COMMAND],
                    Env=["PATH=" + history_recovery.history_reader.PATH],
                )
                row["HostConfig"].update(PidMode="private", Privileged=False)
                row["Mounts"][0]["RW"] = True
                row["Mounts"][1].update(Source=str(root), RW=True)
                if fixture_send:
                    row["Image"] = "sha256:" + image_id
                    row["HostConfig"].update(NetworkMode="none", PublishAllPorts=False)
                    row["NetworkSettings"] = {"Ports": {}}
            output.seek(0)
            output.truncate()
            output.write(json.dumps([row]).encode())
            return result

        stack.enter_context(patch.object(self.podman, "side_effect", inspect))
        stack.enter_context(box.workspace_lock(self.path))
        proof = guest.GuestOwnerProof(self.owner, self.token)
        state = producer.ResidentOwnerProducer(proof)
        if fixture_send:
            # Model the external witness with synthetic data. The carrier
            # still verifies and retains fixture authority on this startup.
            def observe(target, deadline, *, engine, env):
                self.assertEqual(target.container_id, _CONTAINER)
                self.assertEqual(engine, state._engine())
                self.assertEqual(env, proof._engine_env)
                self.assertLess(monotonic(), deadline)
                info = companion.stat()
                return info.st_dev, info.st_ino, info.st_size

            retained = SimpleNamespace(
                owner=self.owner, _require_held=proof._check_local
            )
            stack.enter_context(patch.object(self.owner, "_retained_studio", retained))
            stack.enter_context(
                patch.object(
                    self.owner,
                    prepared_carrier._FIXTURE_SCOPE,
                    prepared_carrier._FixtureStartup(retained, image_id, observe),
                    create=True,
                )
            )
        return state, store, config, proof

    def check_guest_selection(self, scope, config):
        # Synthetic peer only; it has no engine or inherited admission
        # context. Real pipe framing and filesystem pins, modeled guest
        # mount IDs and passive process inventory.
        real_mount = prepared._mount
        roots = (Path(scope.cwd), Path(scope.home))

        def guest_mount(fd):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            for index, root in enumerate(roots):
                if path.is_relative_to(root):
                    return (1 << 60) + index
            return real_mount(fd)

        # The host directories here really are not distinct guest mounts.
        with (
            self.assertRaises(prepared.PreparedProfileError),
            prepared.pin(scope.cwd, scope.home, deadline=monotonic() + 2, guest=True),
        ):
            self.fail("An ordinary directory was accepted as an exact guest mount.")
        with ExitStack() as stack:
            pipes = []
            for _ in range(2):
                read, write = os.pipe()
                pipes.append(
                    (
                        stack.enter_context(os.fdopen(read, "rb", buffering=0)),
                        stack.enter_context(os.fdopen(write, "wb", buffering=0)),
                    )
                )
            (guest_in, host_out), (host_in, guest_out) = pipes
            authority = wire.GuestAuthority(guest_in, guest_out)

            def grants():
                host_out.write(wire.BOOT + scope.seal)
                for sequence in (1, 2):
                    self.assertTrue(select.select([host_in], [], [], 2)[0])
                    self.assertEqual(
                        host_in.read(wire.RECORD_SIZE),
                        wire.record(wire.QUERY, wire.STARTUP, scope.seal, sequence),
                    )
                    host_out.write(
                        wire.record(wire.GRANT, wire.STARTUP, scope.seal, sequence)
                    )

            with (
                ThreadPoolExecutor(max_workers=1) as pool,
                patch.object(prepared, "_exclusive_resident") as exclusive,
                patch.object(prepared, "_mount", side_effect=guest_mount),
            ):
                peer = pool.submit(grants)
                deadline = monotonic() + 3
                self.assertTrue(authority.begin(deadline=deadline))
                with prepared.adopt(authority, scope, deadline=deadline) as (cwd, env):
                    self.assertTrue(os.path.samestat(os.fstat(cwd), os.stat(scope.cwd)))
                    self.assertEqual(env["OPENCODE_CONFIG"], str(config))
                    self.assertEqual(env["OPENCODE_DB"], "oc-box-v2.db")
                    self.assertEqual(env["XDG_DATA_HOME"], scope.home + "/.local/share")
                    self.assertNotIn("OPENCODE_TEST_HOME", env)
                peer.result(timeout=3)
                self.assertEqual(exclusive.call_count, 2)

    def test_exact_prepared_scope_preserves_existing_artifacts_and_requires_guest_mounts(
        self,
    ):
        with ExitStack() as stack:
            state, store, config, proof = self.profile_fixture(stack)
            files = [config, *(file for file in store.rglob("*") if file.is_file())]
            old = {file: file.read_bytes() for file in files}
            deadline = monotonic() + 5
            with state.prepare_workspace(deadline=deadline) as held:
                scope = held.current(deadline)
                self.assertIs(held.current(deadline), scope)
                self.assertEqual(
                    scope.run,
                    (self.data["id"], _CONTAINER, proof._run[1], proof._generation),
                )
                self.assertEqual(scope.cwd, box.container_project(self.data))
                self.assertEqual(scope.home, self.data["home"])
                self.assertIsNotNone(scope.evidence.wal)
                self.assertIsNotNone(scope.evidence.shm)
                self.check_guest_selection(scope, config)
                project, home = prepared._locations(
                    scope.home + "/projects/one", scope.home, guest=True
                )
                self.assertEqual(project.relative_to(home).as_posix(), "projects/one")
                with self.assertRaises(prepared.PreparedProfileError):
                    prepared._locations(
                        scope.home + "/.local/share", scope.home, guest=True
                    )
                self.assertIsNone(state.retained_exec)
                self.assertTrue(
                    all(
                        call.kwargs["env"] == proof._engine_env
                        for call in self.podman.call_args_list
                    )
                )
                self.assertIs(
                    fence.lookup(self.path, self.data["id"]).status, fence.Status.ABSENT
                )
            self.assertEqual({file: file.read_bytes() for file in files}, old)

    def test_replaced_live_sidecar_refuses_without_fresh_fallback(self):
        with ExitStack() as stack:
            state, store, _, _ = self.profile_fixture(stack)
            deadline = monotonic() + 5
            with state.prepare_workspace(deadline=deadline) as held:
                held.current(deadline)
                sidecar = store / "oc-box-v2.db-wal"
                original = Path(self.path.parent) / "original-wal"
                sidecar.rename(original)
                sidecar.write_bytes(original.read_bytes())
                with self.assertRaises(guest.GuestOwnerError):
                    held.current(deadline)
                original.replace(sidecar)
                with self.assertRaises(guest.GuestOwnerError):
                    held.current(deadline)
            with self.assertRaises(guest.GuestOwnerError):
                carrier.prepare(state, deadline=deadline)
            self.assertIsNone(state.retained_exec)
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).status, fence.Status.ABSENT
            )

    def test_terminal_review_is_one_unserved_attempt_bound_to_the_original_scope(self):
        for case in (
            "approved",
            "declined",
            "extra-input",
            "no-tty",
            "eof",
            "expired",
            "stop-intent",
            "generation-changed",
            "scope-replaced",
            "send-review",
            "other-send-root",
        ):
            with self.subTest(case=case), ExitStack() as stack:
                state, _, _, proof = self.profile_fixture(stack)
                deadline = monotonic() + 5
                if case in ("send-review", "other-send-root"):
                    state._plan = replace(
                        state._plan,
                        native_send_review=prepared.NativeSendReview(
                            _CHAT_ROOT if case == "send-review" else "ses_other_root",
                            "fixture",
                            "model",
                        ),
                    )
                held = stack.enter_context(state.prepare_workspace(deadline=deadline))
                original = held.current(deadline)
                terminal = Mock()
                open_terminal = stack.enter_context(
                    patch.object(
                        studio_init_offer,
                        "terminal",
                        return_value=nullcontext(
                            None if case == "no-tty" else terminal
                        ),
                    )
                )
                allocate = stack.enter_context(patch.object(ports, "DualReservations"))
                popen = stack.enter_context(patch.object(subprocess, "Popen"))

                def answer(*, deadline, cancelled):
                    self.assertFalse(cancelled())
                    if case == "declined":
                        return b"\n"
                    if case == "extra-input":
                        return b"CREATE TERMINAL extra\n"
                    if case == "eof":
                        raise EOFError()
                    if case == "expired":
                        stack.enter_context(
                            patch.object(prepared, "monotonic", return_value=deadline)
                        )
                    if case == "stop-intent":
                        prepared_carrier.workspace_control.request_stop(self.path)
                        self.assertTrue(cancelled())
                    if case == "generation-changed":
                        state._plan = replace(
                            state._plan,
                            target=replace(state._plan.target, generation="f" * 32),
                        )
                        self.assertTrue(cancelled())
                    if case == "scope-replaced":
                        held._scope = replace(original)
                        self.assertTrue(cancelled())
                    return b"CREATE TERMINAL\n"

                terminal.line.side_effect = answer
                handoff = prepared_carrier._review_terminal_intent(
                    held, _CHAT_ROOT, deadline=deadline
                )
                if case in ("approved", "send-review"):
                    self.assertIs(type(handoff), prepared.PreparedScope)
                    self.assertEqual(
                        handoff.terminal_intent, prepared.TerminalIntent(_CHAT_ROOT)
                    )
                    self.assertIs(
                        handoff.native_send_review, original.native_send_review
                    )
                    self.assertEqual(
                        handoff.run,
                        (self.data["id"], _CONTAINER, proof._run[1], proof._generation),
                    )
                    self.assertIs(handoff.evidence, original.evidence)
                    self.assertIsNone(original.terminal_intent)
                else:
                    self.assertIsNone(handoff)
                self.assertIsNone(
                    prepared_carrier._review_terminal_intent(
                        held, "ses_different_root", deadline=deadline
                    )
                )
                if case == "other-send-root":
                    open_terminal.assert_not_called()
                else:
                    open_terminal.assert_called_once_with()
                if case in ("other-send-root", "no-tty"):
                    terminal.line.assert_not_called()
                else:
                    terminal.line.assert_called_once()
                    terminal.write.assert_called_once()
                    prompt = terminal.write.call_args.args[0]
                    self.assertIn(f"Workspace: {self.data['id']}", prompt)
                    self.assertIn(f"Root session: {_CHAT_ROOT}", prompt)
                if case == "declined":
                    with (
                        patch.object(
                            state, "_engine", return_value=("podman", "--remote=false")
                        ),
                        patch.object(
                            state, "_prepared_mounts", return_value=held._mounts
                        ),
                    ):
                        candidate = prepared_carrier.build(held, deadline=deadline)
                        self.assertEqual(
                            prepared_wire.decode(candidate.frame, original.seal),
                            original,
                        )
                        prepared_carrier.workspace_control.request_stop(self.path)
                        with self.assertRaises(prepared_carrier.host.CustodyError):
                            prepared_carrier.build(held, deadline=deadline)
                    held._scope = replace(original)
                with self.assertRaises(prepared_carrier.host.CustodyError):
                    prepared_carrier.build(held, deadline=deadline)
                allocate.assert_not_called()
                popen.assert_not_called()
                self.assertIsNone(state.retained_exec)
                self.assertIs(
                    fence.lookup(self.path, self.data["id"]).status, fence.Status.ABSENT
                )

    def test_terminal_intent_uses_a_distinct_exact_scope_frame(self):
        with ExitStack() as stack:
            state, _, _, _ = self.profile_fixture(stack)
            deadline = monotonic() + 5
            held = stack.enter_context(state.prepare_workspace(deadline=deadline))
            scope = held.current(deadline)
            review = prepared.NativeSendReview(_CHAT_ROOT, "fixture", "model")
            send = replace(scope, native_send_review=review)
            intent = prepared.TerminalIntent(_CHAT_ROOT)
            terminal = replace(scope, terminal_intent=intent)
            tag = prepared_wire.TERMINAL_INTENT

            old_body = prepared_wire.encode(scope).rstrip(b"\0")
            self.assertEqual(json.loads(old_body)[0], list(scope.run))
            self.assertEqual(len(json.loads(old_body)), 5)
            send_body = prepared_wire.encode(send).rstrip(b"\0")
            self.assertEqual(
                json.loads(send_body)[-1], [_CHAT_ROOT, "fixture", "model"]
            )
            self.assertEqual(len(json.loads(send_body)), 6)
            frame = prepared_wire.encode(terminal)
            self.assertEqual(len(frame), prepared_wire.SIZE)
            self.assertTrue(frame.startswith(tag))
            self.assertEqual(prepared_wire.decode(frame, scope.seal), terminal)
            held._scope = terminal
            with self.assertRaises(prepared_carrier.host.CustodyError):
                prepared_carrier.build(held, deadline=deadline)
            combined = replace(terminal, native_send_review=review)
            combined_frame = prepared_wire.encode(combined)
            self.assertEqual(prepared_wire.decode(combined_frame, scope.seal), combined)
            with self.assertRaises(prepared.PreparedProfileError):
                prepared_wire.encode(
                    replace(
                        combined,
                        native_send_review=replace(review, root="ses_other_root"),
                    )
                )
            for raw, seal in (
                (frame, b"r" * 16),
                (frame[:-1], scope.seal),
                (frame + b"\0", scope.seal),
                (frame.replace(_CHAT_ROOT.encode(), b"bad session"), scope.seal),
                (frame[len(tag) :].ljust(prepared_wire.SIZE, b"\0"), scope.seal),
                ((tag + old_body).ljust(prepared_wire.SIZE, b"\0"), scope.seal),
                ((tag + send_body).ljust(prepared_wire.SIZE, b"\0"), scope.seal),
            ):
                with self.assertRaises(prepared.PreparedProfileError):
                    prepared_wire.decode(raw, seal)
            with self.assertRaises(prepared.PreparedProfileError):
                prepared_wire.terminal_frame(intent, scope.seal, 2)
            with self.assertRaises(prepared.PreparedProfileError):
                prepared_wire.parse_terminal_frame(
                    frame[: prepared_wire.TERMINAL_SIZE], scope.seal, 2
                )

    def test_terminal_scope_refuses_before_host_or_guest_native_spawn_grant(self):
        with ExitStack() as stack:
            state, _, _, _ = self.profile_fixture(stack)
            deadline = monotonic() + 5
            held = stack.enter_context(state.prepare_workspace(deadline=deadline))
            scope = replace(
                held.current(deadline),
                terminal_intent=prepared.TerminalIntent(_CHAT_ROOT),
                native_send_review=prepared.NativeSendReview(
                    _CHAT_ROOT, "fixture", "model"
                ),
            )
            custody = object.__new__(prepared_carrier.Custody)
            custody._delivered, custody._sequence = True, 1
            custody._frame = prepared_wire.encode(scope)
            custody._write_grant = Mock()
            with (
                patch.object(prepared_carrier.workspace_control, "admission") as admit,
                self.assertRaises(prepared_carrier.host.CustodyError),
            ):
                custody._grant(2, wire.STARTUP, None, deadline)
            admit.assert_not_called()
            custody._write_grant.assert_not_called()

            pipes = []
            for _ in range(2):
                read, write = os.pipe()
                pipes.append(
                    (
                        stack.enter_context(os.fdopen(read, "rb", buffering=0)),
                        stack.enter_context(os.fdopen(write, "wb", buffering=0)),
                    )
                )
            (guest_in, host_out), (host_in, guest_out) = pipes
            authority = wire.GuestAuthority(guest_in, guest_out)

            def peer():
                host_out.write(wire.BOOT + scope.seal)
                self.assertTrue(select.select([host_in], [], [], 2)[0])
                self.assertEqual(
                    host_in.read(wire.RECORD_SIZE),
                    wire.record(wire.QUERY, wire.STARTUP, scope.seal, 1),
                )
                host_out.write(wire.record(wire.GRANT, wire.STARTUP, scope.seal, 1))
                request = prepared_wire.REQUEST + scope.seal
                self.assertTrue(select.select([host_in], [], [], 2)[0])
                self.assertEqual(host_in.read(len(request)), request)
                host_out.write(custody._frame)

            with (
                ThreadPoolExecutor(max_workers=1) as pool,
                patch.object(prepared, "pin", return_value=nullcontext(held._pins)),
                patch.object(prepared, "_exclusive_resident") as census,
            ):
                exchange = pool.submit(peer)
                self.assertTrue(authority.begin(deadline=deadline))
                received = prepared_wire.receive(authority, deadline)
                self.assertEqual(received, scope)
                with self.assertRaises(prepared.PreparedProfileError):
                    with prepared.adopt(authority, received, deadline=deadline):
                        self.fail("Terminal intent granted guest startup")
                exchange.result(timeout=2)
            census.assert_called_once_with()
            self.assertTrue(authority._lost)
            self.assertFalse(authority._spawn_checked)
            self.assertEqual(authority._sequence, 1)
            self.assertFalse(select.select([host_in], [], [], 0)[0])

    def test_ineligible_init_refuses_before_native_start_or_arm(self):
        with ExitStack() as stack:
            state, _, _, _ = self.profile_fixture(stack)
            engine = ("/pinned-engine", "--remote=false")
            stack.enter_context(
                patch.object(
                    producer, "_pin_engine", return_value=nullcontext(lambda: engine)
                )
            )

            def pinned_inspect(argv, **kwargs):
                self.assertEqual(tuple(argv[:2]), engine)
                self.assertEqual(kwargs.pop("cwd"), "/")
                return self.podman(*argv[2:], **kwargs)

            stack.enter_context(patch.object(box, "run", side_effect=pinned_inspect))
            profile = stack.enter_context(
                patch.object(
                    passive_stop,
                    "require_graceful_init",
                    side_effect=guest.GuestOwnerError,
                )
            )
            self.assertIsNone(
                state.start_prepared(
                    deadline=monotonic() + 4, require_graceful_stop=True
                )
            )
            profile.assert_called_once()
            self.assertFalse(state._attempted)
            self.assertIsNone(state.retained_exec)
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).status, fence.Status.ABSENT
            )

    def test_lost_installed_boot_init_refuses_under_spawn_admission(self):
        state = object.__new__(producer.ResidentOwnerProducer)
        state._attempted = state._prepared_requested = False
        engine = producer._EnginePin((), lambda: ("/pinned/podman", "--remote=false"))
        state._proof = SimpleNamespace(
            _engine=engine, _floor=None, _claim_resident=Mock()
        )
        state._owner = SimpleNamespace(_guest_control_withheld=Mock(return_value=True))
        state._path = Path("/synthetic/workspace.json")
        state._baseline = "c" * 64
        target = object()
        state._plan = SimpleNamespace(target=target)
        state._foreground = Mock(return_value=True)
        state._open_prepared = Mock()
        state._child = None
        held = state._open_prepared.return_value
        held.runtime.return_value = state._plan
        init = object.__new__(passive_stop._Init)
        startup = object.__new__(fence._StartupReservation)
        home = object.__new__(producer._PreparedHomeBinding)
        helper = passive_stop.CatatonitInit((), "d" * 64)
        deadline = monotonic() + 4

        def graceful(candidate, *, deadline, approved_init, held_init):
            self.assertIs(candidate, held)
            self.assertIs(approved_init, helper)
            self.assertIs(held_init, init)
            init.current()

        with (
            patch.object(
                producer.workspace_service,
                "_original_lifecycle_context",
                return_value=True,
            ),
            patch.object(
                producer.workspace_control, "admission", return_value=nullcontext()
            ) as admission,
            patch.object(passive_stop, "require_graceful_init", side_effect=graceful),
            patch.object(
                init,
                "current",
                side_effect=[None, prepared_carrier.host.CustodyError()],
            ),
            patch.object(prepared_carrier.work, "prove"),
            patch.object(prepared_carrier, "build"),
            patch.object(fence, "arm") as arm,
            patch.object(subprocess, "Popen") as spawn,
        ):
            self.assertIsNone(
                state.start_prepared(
                    deadline=deadline,
                    require_graceful_stop=True,
                    approved_init=helper,
                    startup=startup,
                    boot_mounts=("/p", "/project", "/v", "/home"),
                    boot_home=home,
                    boot_init=init,
                )
            )
            admission.assert_called_once()
            self.assertIs(arm.call_args.kwargs["startup"], startup)
            self.assertIs(state._run, arm.return_value)
            self.assertEqual(init.current.call_count, 2)
            arm.return_value.check_exec_custody.assert_not_called()
            spawn.assert_not_called()
            self.assertTrue(state._attempted)
            self.assertIsNone(state.retained_exec)

    @contextmanager
    def _resident_fixture(
        self,
        *,
        pairing=False,
        chat=False,
        settlement=False,
        retirement=False,
        retire_tail=b"",
        pause=None,
        pre_pair=None,
        fixture_send=False,
    ):
        # Replace Podman and native only. Keep the arm, OGD and sockets real.
        with ExitStack() as stack:
            state, _, _, proof = self.profile_fixture(stack, fixture_send=fixture_send)
            actual_foreground = current_thread()
            kernel_pid = os.getpid()
            password = frame()["endpoint"]["password"]
            credential = (
                "Basic " + base64.b64encode(("opencode:" + password).encode()).decode()
            )
            hits = []
            directory = state._plan.workdir
            selected = {
                "id": "ses_review_fixture",
                "projectID": "global",
                "location": {"directory": directory},
                "subpath": directory.removeprefix("/"),
                "title": "Synthetic selection",
                "time": {"created": 3, "updated": 4},
            }
            session_path = "/api/session/" + selected["id"]
            route = "/api/session/" + _CHAT_ROOT
            messages = [
                {
                    "id": "msg_fixture1",
                    "type": "user",
                    "time": {"created": 1},
                    "text": "Original message",
                },
            ]

            class Native(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, *_):
                    pass

                def do_GET(self):
                    auth = self.headers.get("Authorization")
                    cookie = self.headers.get("Cookie")
                    cookie_name = native_wire._cookie_name(self.headers["Host"])
                    authenticated = auth == credential
                    hits.append((self.client_address[1], self.path, authenticated))
                    if self.path == "/api/info" and (
                        authenticated
                        or (pairing and cookie == cookie_name + "=" + _COOKIE)
                    ):
                        return self.reply(
                            200,
                            {
                                "version": "2.4.1",
                                "pid": kernel_pid,
                                "urls": [endpoint],
                                "hostname": "fixture",
                                "paths": {"tmp": "/tmp"},
                                "capabilities": {"persistentPty": True},
                            },
                        )
                    if self.path == "/api/location" and authenticated:
                        value = {
                            "directory": directory,
                            "project": {
                                "id": "fixture" if chat else "global",
                                "directory": directory if chat else "/",
                                "canonical": directory if chat else "/",
                            },
                        }
                        return self.reply(
                            *(pre_pair(self.path, value) if pre_pair else (200, value))
                        )
                    if self.path == session_path and authenticated:
                        return self.reply(200, {"data": selected})
                    if (
                        pairing
                        and self.path == "/auth/connect/" + _PAIR_CODE
                        and auth is None
                        and cookie is None
                    ):
                        origin = self.headers.get("Origin")
                        if (
                            not isinstance(origin, str)
                            or re.fullmatch(
                                r"https?://[a-z0-9.-]{1,253}(?::[1-9][0-9]{0,4})?",
                                origin,
                            )
                            is None
                        ):
                            return self.reply(400, {})
                        safe_origin = origin.replace("\r", "").replace("\n", "")
                        self.send_response_only(302)
                        self.send_header("Location", "/")
                        self.send_header(
                            "Set-Cookie",
                            cookie_name
                            + "="
                            + _COOKIE
                            + "; Max-Age=2592000; Path=/; HttpOnly; SameSite=Lax",
                        )
                        self.send_header("Access-Control-Allow-Origin", safe_origin)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.close_connection = True
                        return
                    if chat and (
                        authenticated or cookie == cookie_name + "=" + _COOKIE
                    ):
                        if self.path == "/api/event" and not authenticated:
                            self.wfile.write(_CONNECTED_PREFIX)
                            self.connection.settimeout(8)
                            try:
                                self.connection.recv(1)
                            except OSError:
                                pass
                            self.close_connection = True
                            return
                        server = (
                            base64.urlsafe_b64encode(
                                ("http://" + self.headers["Host"]).encode()
                            )
                            .rstrip(b"=")
                            .decode()
                        )
                        if (
                            self.path == f"/server/{server}/session/{_CHAT_ROOT}"
                            and cookie == cookie_name + "=" + _COOKIE
                            and self.headers.get("Accept") == "text/html"
                        ):
                            self.send_response_only(200)
                            self.send_header("Content-Type", "text/html")
                            self.send_header("Transfer-Encoding", "chunked")
                            self.send_header("Vary", "Origin, Accept-Encoding")
                            self.send_header("Connection", "close")
                            self.send_header("Cache-Control", "no-cache")
                            self.send_header("X-Content-Type-Options", "nosniff")
                            self.send_header(
                                "Content-Security-Policy",
                                pair_transport._CHUNKED_ENTRY_CSP,
                            )
                            self.end_headers()
                            self.wfile.write(
                                b"24b9\r\n" + _ORIGINAL_ENTRY + b"\r\n0\r\n\r\n"
                            )
                            self.close_connection = True
                            return
                        if self.path == route:
                            value = {
                                "data": {
                                    "id": _CHAT_ROOT,
                                    "projectID": "fixture",
                                    "title": "Original chat",
                                    "location": {"directory": directory},
                                    "time": {
                                        "created": 1,
                                        "updated": len(messages),
                                    },
                                }
                            }
                            return self.reply(
                                *(
                                    pre_pair(self.path, value)
                                    if authenticated and pre_pair
                                    else (200, value)
                                )
                            )
                        if self.path == "/api/location":
                            return self.reply(
                                200,
                                {
                                    "directory": directory,
                                    "project": {
                                        "id": "fixture",
                                        "directory": directory,
                                        "canonical": directory,
                                    },
                                },
                            )
                        if self.path in (route + "/inbox", "/api/session/active"):
                            return self.reply(
                                200,
                                {"data": [] if self.path.endswith("/inbox") else {}},
                            )
                        if self.path.partition("?")[0] in (
                            "/api/agent",
                            "/api/model",
                            "/api/provider",
                        ):
                            return self.reply(
                                200, {"location": {"directory": directory}, "data": []}
                            )
                        if self.path.startswith(route + "/message?"):
                            page = (
                                []
                                if "type=location-switched" in self.path
                                else list(reversed(messages))
                            )
                            return self.reply(
                                200,
                                {
                                    "data": page,
                                    "cursor": {"next": None, "previous": None},
                                },
                            )
                        for item in messages:
                            if self.path == route + "/message/" + item["id"]:
                                return self.reply(200, {"data": item})
                    return (
                        self.reply(200, {"ok": True})
                        if self.path == "/fixture"
                        else self.reply(401, {})
                    )

                def do_POST(self):
                    authenticated = self.headers.get("Authorization") == credential
                    hits.append((self.client_address[1], self.path, authenticated))
                    if (
                        pairing
                        and self.path == "/api/pair"
                        and authenticated
                        and self.headers["Content-Length"] == "0"
                        and self.headers["Origin"] == "http://" + self.headers["Host"]
                    ):
                        return self.reply(200, {"code": _PAIR_CODE, "expires_in": 300})
                    if chat and self.path == route + "/prompt":
                        cookie_name = native_wire._cookie_name(self.headers["Host"])
                        if (
                            authenticated
                            or self.headers.get("Cookie") != cookie_name + "=" + _COOKIE
                        ):
                            return self.reply(401, {})
                        body = json.loads(
                            self.rfile.read(int(self.headers["Content-Length"]))
                        )
                        text = body.get("text")
                        if text not in (
                            "One new reply",
                            "Unconfirmed reply",
                            "Stock reply",
                        ):
                            return self.reply(400, {})
                        if pause is not None and text in pause:
                            entered, release = pause[text]
                            entered.set()
                            if not release.wait(5):
                                return self.reply(500, {})
                        if text == "Unconfirmed reply":
                            return self.reply(200, {"unexpected": True})
                        row = {
                            "id": body.get("id", "msg_fixture2"),
                            "type": "user",
                            "time": {"created": len(messages) + 1},
                        }
                        payload = {"text": text}
                        if text == "Stock reply":
                            payload["metadata"] = body["metadata"]
                        elif body != {
                            "text": text,
                            "delivery": "queue",
                            "resume": True,
                        }:
                            return self.reply(400, {})
                        messages.append({**row, "text": body["text"]})
                        return self.reply(
                            200,
                            {
                                "data": {
                                    **row,
                                    "sessionID": _CHAT_ROOT,
                                    "payload": payload,
                                    "delivery": "queue",
                                }
                            },
                        )
                    self.reply(401, {})

                def reply(self, status, value):
                    body = json.dumps(value, separators=(",", ":")).encode()
                    connection = (
                        "keep-alive"
                        if self.headers.get("Connection") == "keep-alive"
                        else "close"
                    )
                    self.send_response_only(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", connection)
                    self.end_headers()
                    self.wfile.write(body)
                    self.close_connection = connection == "close"

            native = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Native))
            endpoint = f"http://127.0.0.1:{native.server_port}"
            thread = Thread(
                target=native.serve_forever, kwargs={"poll_interval": 0.025}
            )
            thread.start()
            stack.callback(thread.join, 2)
            stack.callback(native.shutdown)
            native_ready = frame()
            native_ready["endpoint"]["url"] = endpoint
            native_ready["native"].update(pid=kernel_pid, urls=[endpoint])
            seal = state._plan.seal
            ready = (
                json.dumps(
                    native_ready | {"protocol": prepared_wire.READY, "seal": seal.hex()}
                ).encode("ascii")
                + b"\n"
            )
            # Use a harmless private 0o700 ELF stub instead of locating or running Podman
            # (sys.executable may live in a 0o775 hostedtoolcache directory on CI).
            engine_stub = self.path.parent / "podman-fixture"
            engine_stub.write_bytes(b"\x7fELF")
            engine_stub.chmod(0o700)
            original_which = producer.shutil.which
            stack.enter_context(
                patch.object(
                    producer.shutil,
                    "which",
                    side_effect=lambda command, **options: (
                        str(engine_stub)
                        if command == "podman"
                        else original_which(command, **options)
                    ),
                )
            )
            inspect = self.podman.side_effect

            def pinned_inspect(argv, **kwargs):
                self.assertEqual(tuple(argv[:2]), state._engine())
                self.assertEqual(kwargs.pop("cwd"), "/")
                self.assertEqual(kwargs["env"], proof._engine_env)
                return inspect(*argv[2:], **kwargs)

            stack.enter_context(patch.object(box, "run", side_effect=pinned_inspect))
            scripts = [
                "import os, sys",
                "source = sys.stdin.buffer",
                f"assert source.read({len(wire.BOOT + seal)}) == {wire.BOOT + seal!r}",
            ]
            for sequence in (1, 2, 3):
                query = wire.record(wire.QUERY, wire.STARTUP, seal, sequence)
                grant = wire.record(wire.GRANT, wire.STARTUP, seal, sequence)
                scripts.extend(
                    (
                        f"os.write(1, {query!r})",
                        f"assert source.read({len(grant)}) == {grant!r}",
                    )
                )
                if sequence == 1:
                    scripts.extend(
                        (
                            f"os.write(1, {prepared_wire.REQUEST + seal!r})",
                            f"assert len(source.read({prepared_wire.SIZE})) == {prepared_wire.SIZE}",
                        )
                    )
            settle = prepared_wire.SETTLE + seal
            checked = b"[[],[]]"
            checked_header = (
                prepared_wire.CHECKED + seal + len(checked).to_bytes(4, "big")
            )
            scripts.append(f"os.write(1, {ready!r})")
            if settlement:
                scripts.append(f"assert source.read({len(settle)}) == {settle!r}")
                for sequence in (4, 5):
                    query = wire.record(wire.QUERY, wire.SETTLING, seal, sequence)
                    grant = wire.record(wire.GRANT, wire.SETTLING, seal, sequence)
                    scripts.extend(
                        (
                            f"os.write(1, {query!r})",
                            f"assert source.read({len(grant)}) == {grant!r}",
                        )
                    )
                scripts.append(f"os.write(1, {checked_header + checked!r})")
            if retirement:
                self.assertTrue(settlement)
                final = prepared_wire.final_request(seal, checked)
                ready_for_retire = prepared_wire.FINAL_READY + seal
                retire = prepared_carrier.host.wire._RETIRE + seal
                query = wire.record(wire.QUERY, wire.RETIRING, seal, 6)
                grant = wire.record(wire.GRANT, wire.RETIRING, seal, 6)
                reaped = prepared_carrier.host.wire._REAPED + seal
                scripts.extend(
                    (
                        f"assert source.read({len(final)}) == {final!r}",
                        f"os.write(1, {ready_for_retire!r})",
                        f"assert source.read({len(retire)}) == {retire!r}",
                        f"os.write(1, {query!r})",
                        f"assert source.read({len(grant)}) == {grant!r}",
                        f"os.write(1, {reaped + retire_tail!r})",
                    )
                )
            else:
                scripts.append("assert source.read() == b''")

            def spawn(argv, **kwargs):
                self.assertEqual(kwargs["env"], proof._engine_env)
                self.assertEqual(argv[:2], state._engine())
                self.assertIs(
                    fence.lookup(self.path, self.data["id"]).phase, fence.Phase.ARMED
                )
                child = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-B", "-c", "\n".join(scripts)],
                    **kwargs,
                )
                child.args = argv  # Substitute the hop at the original exec boundary.

                def dispose():
                    child.stdin.close()
                    try:
                        self.assertEqual(child.wait(timeout=3), 0)
                    finally:
                        child.stdout.close()

                stack.callback(dispose)
                for operation in ("poll", "wait"):
                    stack.enter_context(
                        patch.object(
                            child, operation, side_effect=AssertionError("legacy reap")
                        )
                    )
                return child

            relay_threads = []

            def relay_spawn(argv, **kwargs):
                self.assertEqual(tuple(argv[:2]), state._engine())
                self.assertEqual(
                    argv[2:7], ["exec", "-i", "--workdir", "/", _CONTAINER]
                )
                self.assertEqual(argv[-2:], [str(native.server_port), str(kernel_pid)])
                self.assertEqual(kwargs["env"], proof._engine_env)
                self.assertNotIn(password, " ".join(argv))
                self.assertNotIn(_PAIR_CODE, " ".join(argv))
                self.assertNotIn("OPENCODE_PASSWORD", kwargs["env"])
                if current_thread() is not actual_foreground:
                    self.assertIsNone(gateway.workspace_service.LIFECYCLE_LOCK.get())
                    self.assertFalse(
                        gateway.workspace_service._original_lifecycle_context()
                    )
                relay_threads.append(current_thread())
                return subprocess.Popen([sys.executable, *argv[11:]], **kwargs)

            stack.enter_context(
                patch.object(
                    producer,
                    "subprocess",
                    SimpleNamespace(Popen=spawn, PIPE=-1, DEVNULL=-3),
                )
            )
            stack.enter_context(
                patch.object(
                    exec_bridge,
                    "subprocess",
                    SimpleNamespace(
                        Popen=relay_spawn,
                        PIPE=subprocess.PIPE,
                        DEVNULL=subprocess.DEVNULL,
                        SubprocessError=subprocess.SubprocessError,
                    ),
                )
            )
            stack.enter_context(
                patch.object(
                    proof, "current", side_effect=AssertionError("legacy path")
                )
            )
            stack.enter_context(patch.object(prepared_carrier.work, "prove"))
            deadline = monotonic() + 8
            owner = state.start_prepared(deadline=deadline)
            self.assertIsNotNone(owner)
            stack.callback(os.close, owner.custody.pidfd)
            stack.callback(state._prepared_resources.close)
            yield (
                stack,
                owner,
                state,
                hits,
                relay_threads,
                deadline,
                (directory, selected, session_path),
            )

    def test_prepared_gateway_borrows_the_original_authenticated_relay(self):
        with self._resident_fixture(settlement=True) as (
            stack,
            owner,
            state,
            hits,
            relay_threads,
            deadline,
            (directory, selected, session_path),
        ):
            with ThreadPoolExecutor(max_workers=1) as pool:
                self.assertFalse(
                    pool.submit(owner._in_original_scope).result(timeout=2)
                )
            relay = gateway._ManagedGateway(owner, studio=True)
            with self.assertRaises(binding.GuestBindingError):
                gateway._ManagedGateway(owner)
            run = coordinator.ForegroundGuestRun(relay)
            with patch.object(fence, "arm", side_effect=AssertionError("second arm")):
                self.assertIs(
                    run.arm_gateway(deadline=deadline),
                    coordinator.Step.ARMED_BEFORE_GATEWAY,
                )
            self.assertIs(run._durable, owner.run)
            self.assertTrue(relay.start())
            stack.callback(relay.drain)
            self.assertIsNone(run.checked_history(deadline=monotonic() + 8))
            self.assertGreaterEqual(len(hits), 1)
            self.assertEqual(hits[0][1:], ("/api/info", True))
            client = HTTPConnection(
                "127.0.0.1", int(relay.url.rsplit(":", 1)[1]), timeout=5
            )
            try:
                client.request("GET", "/fixture", headers={"Connection": "close"})
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), b'{"ok":true}')
            finally:
                client.close()
            self.assertEqual(
                hits[1:],
                [
                    (hits[1][0], "/api/info", True),
                    (hits[1][0], "/fixture", False),
                ],
            )
            self.assertIs(relay_threads[0], current_thread())
            self.assertIsNot(relay_threads[1], current_thread())
            before_target = len(hits)
            available_until = monotonic() + 15
            reviewed = []

            def confirm(target, *, deadline, cancelled):
                self.assertFalse(cancelled())
                self.assertLessEqual(deadline, available_until)
                self.assertIs(target.identity, owner.identity)
                self.assertEqual(
                    (target.directory, target.project_id, target.session_id),
                    (directory, "global", selected["id"]),
                )
                self.assertFalse(target.archived)
                reviewed.append(target)
                return target

            held = sessions.review_target(
                relay, selected["id"], confirm_local=confirm, deadline=available_until
            )
            self.assertIsNotNone(held)
            self.assertIs(held.current(deadline=available_until), reviewed[0])
            selected["time"]["archived"] = 5
            self.assertIsNone(held.current(deadline=available_until))
            self.assertIsNone(held.current(deadline=available_until))  # No retry.
            requests = hits[before_target:]
            self.assertEqual(len(requests), 16)
            for offset in range(0, len(requests), 4):
                port = requests[offset][0]
                self.assertEqual(
                    requests[offset : offset + 4],
                    [
                        (port, "/api/info", True),
                        (port, "/api/location", True),
                        (port, session_path, True),
                        (port, "/api/location", True),
                    ],
                )
            self.assertFalse(relay._relays)
            review = run.review_exit(0, deadline=monotonic() + 8)
            self.assertIs(review.step, coordinator.Step.READ_ONLY_NATIVE)
            self.assertIs(review.identity, owner.identity)
            self.assertIsNotNone(review.history_refusal)
            self.assertTrue(relay._fenced.is_set())
            receipt = run.checked_history(deadline=monotonic() + 8)
            self.assertIs(receipt.identity, owner.identity)
            self.assertEqual(receipt.unpack(), [[], []])
            self.assertIs(run._step, coordinator.Step.CHECKED_HISTORY)
            self.assertIsNone(run.checked_history(deadline=monotonic() + 8))
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).phase, fence.Phase.ARMED
            )
            with self.assertRaises(box.BoxError):
                self.owner.shutdown()
            self.assertIsNone(self.owner.child)
            self.assertFalse(self.owner.closing)
            self.assertFalse(state.retained_exec.stdin.closed)
            self.assertIsNone(state.retained_exec.returncode)

    def test_prepared_resident_mints_one_hidden_code_on_original_paired_ingress(self):
        with self._resident_fixture(pairing=True, settlement=True, retirement=True) as (
            stack,
            owner,
            _,
            hits,
            threads,
            _,
            _,
        ):
            allocation = ports.DualReservations()
            stack.callback(allocation.close)
            pair = allocation.take()
            transport = pair_transport.OriginalPairTransport(owner, allocation, pair)
            events = []

            def receive(event, **_):
                events.append(event)

            with patch.object(fence, "arm", side_effect=AssertionError("second arm")):
                state = transport.bind(manager=receive, frame=receive)
            stack.callback(state.coordinator.drain_review)
            stack.callback(state.close)
            self.assertIs(state.coordinator._listening._scope, owner.identity)
            self.assertIs(transport._relay_scope(owner.identity).owner, owner)
            self.assertTrue(transport.mint_retired)
            invite = state.take_invitation()
            self.assertIsNotNone(invite)
            self.assertNotIn(_PAIR_CODE.encode(), invite)
            self.assertIsNone(state.take_invitation())
            self.assertTrue(state.coordinator.start())
            self.assertEqual(len(hits), 4)
            self.assertEqual(
                hits[:2],
                [(hits[0][0], "/api/info", True), (hits[0][0], "/api/info", False)],
            )
            self.assertEqual(
                hits[2:],
                [(hits[2][0], "/api/info", True), (hits[2][0], "/api/pair", True)],
            )
            self.assertEqual(threads, [current_thread(), current_thread()])

            def request(site, method, path, *fields):
                with socket.create_connection(site.address, timeout=5) as peer:
                    peer.sendall(
                        browser_wire(
                            site,
                            method,
                            path,
                            origin=site.origin,
                            **({"body": form(*fields)} if fields else {}),
                        )
                    )
                    with peer.makefile("rb") as stream:
                        return stream.read(65536)

            raw_path = b"/auth/connect/" + _PAIR_CODE.encode()
            self.assertEqual(request(pair.native, b"GET", raw_path), b"")
            self.assertEqual(len(hits), 4)
            key, opening = b"k" * 32, b"o" * 32
            self.assertEqual(
                request(
                    pair.manager,
                    b"POST",
                    ingress.MANAGER_PATH,
                    (b"invite", invite),
                    (b"key", key),
                ),
                b"",
            )
            slot = events.pop(0).value
            commitment = possession._frame_commitment(slot, opening)
            self.assertEqual(
                request(
                    pair.manager,
                    b"POST",
                    ingress.MANAGER_PATH,
                    (b"slot", slot),
                    (b"commitment", commitment),
                    (b"proof", possession._proof(key, b"pin", slot, commitment)),
                ),
                b"",
            )
            binding_value = events.pop(0).value
            exchange = (
                pair.native,
                b"POST",
                ingress.NATIVE_PATH,
                (b"binding", binding_value),
                (b"opening", opening),
            )
            reply = request(*exchange)
            requested_cookie = (
                native_wire._cookie_name(pair.native.authority) + "=" + _COOKIE
            )
            self.assertEqual(
                native_wire._parse_cookie(
                    native_wire._reply(reply), pair.native.authority
                ),
                _COOKIE,
            )
            self.assertIn(requested_cookie.encode(), reply)
            self.assertNotIn(_PAIR_CODE.encode(), reply)
            self.assertNotIn(b"Basic ", reply)
            self.assertEqual(request(*exchange), b"")
            self.assertIsNotNone(state.take_response())
            self.assertEqual([path for _, path, _ in hits].count("/api/pair"), 1)
            self.assertEqual([path for _, path, _ in hits].count(raw_path.decode()), 1)
            self.assertTrue(
                all(thread is not current_thread() for thread in threads[2:])
            )
            launch = foreground._ForegroundLaunch(owner, owner.identity, frozenset())
            launch.allocation, launch.pair = allocation, pair
            launch.transport, launch.state = transport, state
            launch.outcome = foreground.Outcome.CLOSED
            self.assertIsNone(launch.checked_resident_history(deadline=monotonic() + 8))
            self.assertFalse(owner.custody._history_attempted)
            self.assertIs(launch.retire(), foreground.DrainReview.VERIFIED)
            receipt = launch.checked_resident_history(deadline=monotonic() + 8)
            self.assertIs(type(receipt), prepared_carrier.CheckedHistory)
            self.assertIs(receipt.identity, owner.identity)
            self.assertEqual(receipt.unpack(), [[], []])
            self.assertIsNone(launch.checked_resident_history(deadline=monotonic() + 8))
            forged = prepared_carrier.CheckedHistory(owner.identity, b"[[],[]]")
            self.assertIs(
                host_history.archive(launch, forged, deadline=monotonic() + 8).status,
                host_history.Status.REFUSED,
            )
            result = host_history.archive(launch, receipt, deadline=monotonic() + 8)
            self.assertIs(result.status, host_history.Status.VERIFIED)
            self.assertIs(result.receipt.source, receipt)
            self.assertIs(result.receipt._pass.run, launch)
            self.assertEqual(result.receipt.count, 0)
            self.assertIs(
                host_history.archive(launch, receipt, deadline=monotonic() + 8).status,
                host_history.Status.REFUSED,
            )
            self.assertFalse(owner.custody._child.stdin.closed)
            self.assertIs(
                owner.custody.retire(
                    object(), deadline=monotonic() + 4, authorize=lambda *_: True
                ),
                prepared_carrier.host.Result.RETAIN_ORIGINAL,
            )
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).phase, fence.Phase.ARMED
            )
            self.assertIs(
                owner.custody.retire_prepared(
                    result.receipt, foreground=launch, deadline=monotonic() + 4
                ),
                prepared_carrier.host.Result.RECEIPT_RECORDED,
            )
            self.assertEqual(owner.custody.exit_code, 0)
            self.assertIs(
                fence.lookup(self.path, self.data["id"]).phase, fence.Phase.RECEIPT
            )
            self.assertIs(
                owner.custody.retire_prepared(
                    result.receipt, foreground=launch, deadline=monotonic() + 4
                ),
                prepared_carrier.host.Result.RETAIN_ORIGINAL,
            )

    def test_terminal_pending_survives_checked_history_and_exact_reap_until_original_stop(
        self,
    ):
        for case in (
            "exact-stop",
            "changed-generation",
            "native-surplus",
            "restore",
            "restore-not-ready",
        ):
            original_stop = case in ("exact-stop", "restore", "restore-not-ready")
            with (
                self.subTest(case=case),
                self._resident_fixture(
                    pairing=True,
                    settlement=True,
                    retirement=True,
                    retire_tail=b"x" if case == "native-surplus" else b"",
                ) as (
                    stack,
                    owner,
                    producer,
                    _,
                    _,
                    _,
                    _,
                ),
            ):
                allocation = ports.DualReservations()
                stack.callback(allocation.close)
                pair = allocation.take()
                transport = pair_transport.OriginalPairTransport(
                    owner, allocation, pair
                )
                state = transport.bind(
                    manager=lambda *a, **k: None, frame=lambda *a, **k: None
                )
                coordinator = state.coordinator
                stack.callback(coordinator.drain_review)
                stack.callback(state.close)
                self.assertTrue(coordinator.start())
                launch = foreground._ForegroundLaunch(
                    owner,
                    owner.identity,
                    frozenset(),
                    workspace_only=True,
                    send_only_chat=True,
                    settings=True,
                )
                launch.transport, launch.state = transport, state
                launch.allocation, launch.pair = allocation, pair
                launch.outcome = foreground.Outcome.CLOSED

                scope = ResidentTerminalScope(
                    owner, coordinator, deadline=monotonic() + 2
                )
                target = terminal.NativeTerminal(
                    owner.identity,
                    _CHAT_ROOT,
                    "pty_fixture",
                    owner.custody._scope.workdir,
                    pty_pid=42,
                )
                call = object()
                registry = coordinator._workers
                admission = SimpleNamespace(
                    single_lifetime=True, workers=registry, _claim=call
                )
                prepared = terminal._PreparedTerminal(
                    terminal.TerminalReview(scope, object(), "/fixture", target, True),
                    None,
                    admission,
                    None,
                )
                attempt = prepared._native_attempt = terminal.NativeAttempt(
                    target, "synthetic"
                )
                state._terminal_broker = launch._terminal_broker = SimpleNamespace(
                    prepared=prepared
                )
                self.assertTrue(owner._terminal_claim.acquire(blocking=False))

                local, peer = socket.socketpair()
                stack.callback(peer.close)
                completed = Event()

                def reaped_terminal(use):
                    activity = registry._admit_terminal(
                        use, call=call, wake=lambda: None
                    )
                    registry._finish_terminal(
                        use, activity, attempted=True, attempt=attempt
                    )
                    completed.set()

                self.assertTrue(registry.dispatch(local, reaped_terminal))
                self.assertTrue(completed.wait(2))
                self.assertIsNone(launch._workspace_terminal_stop_pending())
                self.assertIs(launch.retire(), foreground.DrainReview.UNCONFIRMED)
                self.assertFalse(launch.cleanup_verified)
                self.assertFalse(launch._resident_workers_drained())
                pending = launch._workspace_terminal_stop_pending()
                self.assertIs(type(pending), workers._PendingTerminal)
                self.assertIs(pending.attempt, attempt)
                for obj, key, wrong in (
                    (launch, "_workspace_only", False),
                    (
                        launch,
                        "browser",
                        replace(
                            launch.browser,
                            native_acceptor=workers.DrainReview.UNCONFIRMED,
                        ),
                    ),
                    (transport, "_mint_count", object()),
                    (launch, "_terminal_closure", None),
                    (state, "_terminal_broker", object()),
                    (registry, "_failed", True),
                    (registry, "_pending_terminal", replace(pending)),
                ):
                    with (
                        self.subTest(blocker=key),
                        patch.object(obj, key, wrong, create=True),
                    ):
                        self.assertIsNone(launch._workspace_terminal_stop_pending())
                        self.assertIsNone(
                            launch.checked_resident_history(
                                deadline=monotonic() + 8, terminal_pending=pending
                            )
                        )
                self.assertFalse(owner.custody._history_attempted)
                self.assertIsNone(
                    launch.checked_resident_history(deadline=monotonic() + 8)
                )
                checked = launch.checked_resident_history(
                    deadline=monotonic() + 8, terminal_pending=pending
                )
                self.assertIs(checked._terminal_pending, pending)
                self.assertEqual(checked.unpack(), [[], []])
                self.assertIs(
                    host_history.archive(
                        launch, checked, deadline=monotonic() + 8
                    ).status,
                    host_history.Status.REFUSED,
                )
                custody = owner.custody
                receipt = custody.keep_workspace_history(
                    checked, foreground=launch, deadline=monotonic() + 5
                )
                self.assertIs(receipt.source, checked)
                reap = custody.retire_prepared(
                    receipt, foreground=launch, deadline=monotonic() + 4
                )
                if case == "native-surplus":
                    self.assertIs(reap, prepared_carrier.host.Result.RETAIN_ORIGINAL)
                    with patch.object(passive_stop.subprocess, "Popen") as spawn:
                        self.assertIs(
                            passive_stop.stop_and_release(
                                launch,
                                owner.run._ticket,
                                history_receipt=receipt,
                                deadline=monotonic() + 3,
                            ),
                            passive_stop.Result.REFUSED,
                        )
                        spawn.assert_not_called()
                    self.assertFalse(owner.run._release_attempted)
                    self.assertIs(
                        fence.lookup(self.path, self.data["id"]).phase,
                        fence.Phase.RETIRING,
                    )
                    continue
                self.assertIs(reap, prepared_carrier.host.Result.RECEIPT_RECORDED)
                self.assertEqual(custody._child.returncode, 0)
                self.assertIs(
                    fence.lookup(self.path, self.data["id"]).phase, fence.Phase.RECEIPT
                )

                run, plan, prefix = owner.run, producer._plan, producer._engine()
                stopped = passive_stop.engine._inspect_one(
                    box,
                    "container",
                    plan.target.container_id,
                    engine=prefix,
                    env=dict(plan.engine_environment),
                    deadline=monotonic() + 3,
                )
                init = Mock(_pid=42)
                stopped["State"].update(
                    Status="exited",
                    Running=False,
                    Paused=False,
                    Restarting=False,
                    Pid=0,
                    ConmonPid=0,
                    FinishedAt="2026-03-04T05:06:07Z",
                )
                changed = dict(
                    stopped,
                    State=dict(stopped["State"], StartedAt="2026-03-04T05:06:06Z"),
                )
                cli = Mock(wait=Mock(return_value=0))
                events = []

                def term(argv, **kwargs):
                    self.assertEqual(
                        argv,
                        (
                            *prefix,
                            "container",
                            "kill",
                            "--signal=TERM",
                            plan.target.container_id,
                        ),
                    )
                    self.assertEqual(kwargs["env"], dict(plan.engine_environment))
                    self.assertEqual(custody._child.returncode, 0)
                    self.assertFalse(run._release_attempted)
                    events.append("TERM")
                    return cli

                def init_exit(*, current, deadline):
                    current(deadline)
                    cli.wait.assert_called_once()
                    events.append("init-exit")

                def inspect(_box, kind, container_id, *, engine, env, deadline):
                    self.assertEqual(
                        (kind, container_id, engine),
                        ("container", plan.target.container_id, prefix),
                    )
                    self.assertEqual(env, dict(plan.engine_environment))
                    self.assertIn("init-exit", events)
                    events.append("inspect")
                    if run._release_attempted and not original_stop:
                        return changed
                    return stopped

                init.wait.side_effect = init_exit
                ticket = run._ticket
                restore_target = (
                    fence.StoppedRestore(
                        plan.target.workspace_id,
                        plan.target.container_id,
                        ("ses_" + "f" * 32,),
                        "d" * 64,
                    )
                    if case.startswith("restore")
                    else None
                )
                with (
                    patch.object(passive_stop, "hold_running_init", return_value=init),
                    patch.object(passive_stop.subprocess, "Popen", side_effect=term),
                    patch.object(
                        passive_stop.engine, "_inspect_one", side_effect=inspect
                    ),
                    patch.object(
                        passive_stop.engine,
                        "_prepared_home",
                        return_value=custody._held._mounts[1],
                    ),
                    patch.object(custody._held, "runtime", return_value=plan),
                    patch.object(
                        prepared,
                        "verify_original_stop",
                        wraps=prepared.verify_original_stop,
                    ) as verify,
                ):
                    if restore_target is None:
                        result = passive_stop.stop_and_release(
                            launch,
                            ticket,
                            history_receipt=receipt,
                            deadline=monotonic() + 3,
                        )
                    else:
                        ready = Mock(
                            return_value=restore_target if case == "restore" else None
                        )
                        result = passive_stop.stop_for_restore(
                            launch,
                            ticket,
                            history_receipt=receipt,
                            target=restore_target,
                            verify_ready=ready,
                            deadline=monotonic() + 3,
                        )
                        ready.assert_called_once()
                        if case == "restore-not-ready":
                            verify.assert_not_called()
                            self.assertIs(result, passive_stop.Result.REFUSED)
                            self.assertEqual(events, [])
                            self.assertEqual(
                                fence.lookup(self.path, self.data["id"]).phase,
                                fence.Phase.RECEIPT,
                            )
                            continue
                        self.assertIs(type(result), fence._StoppedRestoreReservation)
                        self.assertIs(
                            result.check_pending(
                                restore_target, deadline=monotonic() + 3
                            ),
                            restore_target,
                        )
                        self.assertIs(
                            result._verify_stopped(monotonic() + 3), restore_target
                        )
                    verify.assert_called_once()
                    self.assertIs(verify.call_args.args[0], pending)
                    self.assertIs(verify.call_args.kwargs["ticket"], ticket)
                if case == "restore":
                    self.assertEqual(
                        events,
                        [
                            "TERM",
                            "init-exit",
                            "inspect",
                            "inspect",
                            "inspect",
                            "inspect",
                        ],
                    )
                    status = fence.lookup(self.path, self.data["id"])
                    self.assertIs(status.status, fence.Status.UNRESOLVED)
                    self.assertIsNone(status.phase)
                    continue
                self.assertEqual(events, ["TERM", "init-exit", "inspect", "inspect"])
                self.assertIs(
                    result,
                    passive_stop.Result.RELEASE_AUTHORIZED
                    if original_stop
                    else passive_stop.Result.RETAIN_UNCONFIRMED,
                )
                stop = getattr(custody, passive_stop._CLAIM)
                self.assertIs(stop.terminal_stopped, pending if original_stop else None)
                self.assertIs(launch.retirement, foreground.DrainReview.UNCONFIRMED)
                self.assertTrue(owner._terminal_claim.locked())
                status = fence.lookup(self.path, self.data["id"])
                if original_stop:
                    self.assertIs(status.status, fence.Status.ABSENT)
                else:
                    self.assertIs(status.phase, fence.Phase.RECEIPT)

    def test_resident_refuses_unproved_selected_root_before_pair_code_mint(self):
        location, detail = "/api/location", "/api/session/" + _CHAT_ROOT
        for case, reads in (
            ("missing-location", [location]),
            ("foreign-location", [location]),
            ("over-limit", [location]),
            ("project-directory", [location]),
            ("canonical-directory", [location]),
            ("global", [location]),
            ("missing-root", [location, detail]),
            ("other-root", [location, detail]),
            ("other-project", [location, detail]),
            ("other-directory", [location, detail]),
            ("subpath", [location, detail]),
            ("archived", [location, detail]),
            ("child", [location, detail]),
            ("changed-project", [location, detail, location]),
        ):
            with self.subTest(case=case):
                requested_paths = []

                def pre_pair(path, value):
                    requested_paths.append(path)
                    if path == location:
                        project = value["project"]
                        if case == "missing-location":
                            return 404, {}
                        if case == "foreign-location":
                            value["directory"] = "/foreign"
                        elif case == "over-limit":
                            value["directory"] = "/" + "x" * 4096
                        elif case == "project-directory":
                            project["directory"] = "/foreign"
                        elif case == "canonical-directory":
                            project["canonical"] = "/foreign"
                        elif case == "global":
                            project.update(id="global", directory="/", canonical="/")
                        elif case == "changed-project" and len(requested_paths) == 3:
                            project["id"] = "replacement"
                    else:
                        if case == "missing-root":
                            return 404, {}
                        row = value["data"]
                        if case == "other-root":
                            row["id"] = "ses_other_root"
                        elif case == "other-project":
                            row["projectID"] = "foreign"
                        elif case == "other-directory":
                            row["location"] = {"directory": "/foreign"}
                        elif case == "subpath":
                            row["subpath"] = "nested"
                        elif case == "archived":
                            row["time"]["archived"] = 3
                        elif case == "child":
                            row["parentID"] = "ses_other_root"
                    return 200, value

                with self._resident_fixture(
                    pairing=True, chat=True, pre_pair=pre_pair
                ) as (stack, owner, _, hits, threads, _, _):
                    allocation = ports.DualReservations()
                    stack.callback(allocation.close)
                    pair = allocation.take()
                    transport = pair_transport.OriginalPairTransport(
                        owner, allocation, pair
                    )

                    for error in (ingress.IngressError, native_wire.NativePairError):
                        with self.assertRaises(error):
                            transport.bind(
                                before_mount=True,
                                stock_mount=True,
                                stock_events=True,
                                stock_session=_CHAT_ROOT,
                                manager_page=True,
                                manager_status=True,
                            )
                    self.assertIsNone(transport._state)
                    self.assertIsNone(transport._selected_project)
                    self.assertTrue(transport.mint_retired)
                    self.assertTrue(allocation._retirement.confirmed)
                    self.assertEqual(threads, [current_thread()] * 2)
                    self.assertEqual(requested_paths, reads)
                    self.assertEqual(
                        hits[2:],
                        [(hits[2][0], path, True) for path in ["/api/info", *reads]],
                    )

    def test_manager_chat_and_lazy_original_share_one_proved_native_launch(self):
        self._exercise_manager_chat_and_lazy_original(read_only=False)

    def test_read_only_chat_requires_signed_host_grant_and_denies_writers(self):
        self._exercise_manager_chat_and_lazy_original(read_only=True)

    def _exercise_manager_chat_and_lazy_original(self, *, read_only):
        pauses = {
            text: (Event(), Event()) for text in ("Stock reply", "Unconfirmed reply")
        }
        with self._resident_fixture(
            pairing=True, chat=True, pause=pauses, fixture_send=not read_only
        ) as (
            stack,
            owner,
            _,
            hits,
            _,
            _,
            _,
        ):
            stack.enter_context(
                patch.object(
                    pair_transport, "_ENTRY_SHA256", sha256(_ORIGINAL_ENTRY).hexdigest()
                )
            )
            allocation = ports.DualReservations()
            stack.callback(allocation.close)
            pair = allocation.take()
            transport = pair_transport.OriginalPairTransport(owner, allocation, pair)
            state = transport.bind(
                before_mount=True,
                stock_mount=True,
                stock_events=True,
                stock_session=_CHAT_ROOT,
                stock_send=not read_only,
                manager_page=True,
                manager_status=not read_only,
                manager_workspace_reads=read_only,
                chat=True,
                read_only_chat=read_only,
            )
            self.assertEqual(
                hits[2:],
                [
                    (hits[2][0], path, True)
                    for path in (
                        "/api/info",
                        "/api/location",
                        "/api/session/" + _CHAT_ROOT,
                        "/api/location",
                        "/api/pair",
                    )
                ],
            )
            self.assertEqual(transport._selected_project, "fixture")
            invite_expires = state._expires
            self.assertLessEqual(invite_expires - monotonic(), possession._TTL)
            stack.callback(state.coordinator.drain_review)
            stack.callback(state.close)
            invite = state.take_invitation()
            self.assertTrue(state.coordinator.start())
            cookie = (
                native_wire._cookie_name(pair.native.authority) + "=" + _COOKIE
            ).encode()

            def request(
                site,
                path,
                *fields,
                headers=(),
                binary=None,
                method=None,
                content_type=b"application/octet-stream",
            ):
                if binary is not None:
                    wire = (
                        browser_wire(
                            site,
                            b"POST",
                            path,
                            origin=site.origin,
                            headers=(
                                *headers,
                                b"Content-Type: " + content_type,
                                b"Content-Length: " + str(len(binary)).encode(),
                            ),
                        )
                        + binary
                    )
                else:
                    wire = browser_wire(
                        site,
                        method or (b"POST" if fields else b"GET"),
                        path,
                        origin=site.origin,
                        headers=headers,
                        body=form(*fields) if fields else b"",
                    )
                with socket.create_connection(site.address, timeout=5) as peer:
                    try:
                        peer.sendall(wire)
                        with peer.makefile("rb") as stream:
                            return stream.read(1024 * 1024)
                    except ConnectionResetError:
                        return b""  # Ingress may close before reading the body.

            def word(reply):
                status, _, value = native_wire._reply(reply)
                self.assertEqual(status, 200)
                return base64.urlsafe_b64decode(value + b"=")

            key, opening = b"K" * 32, b"O" * 32
            page = request(pair.manager, ingress.MANAGER_PATH)
            self.assertIn(b'id="studio-open-chat"', page)
            self.assertIn(b'id="studio-open-stock"', page)
            self.assertNotIn(b"<iframe", page)
            self.assertTrue(
                request(pair.manager, ingress.page.CHAT_TRANSCRIPT_PATH).startswith(
                    b"HTTP/1.1 200"
                )
            )
            composer = request(pair.manager, ingress.page.CHAT_COMPOSER_PATH)
            if read_only:
                self.assertIn(b"Studio browser: read-only.", page)
                self.assertIn(b'<textarea id="studio-chat-draft"', page)
                self.assertNotIn(b'id="workspace-studio-composer"', page)
                self.assertNotIn(b'id="studio-workspace-actions"', page)
                # The read-panel bootstrap imports this asset before enrollment.
                self.assertTrue(
                    request(
                        pair.manager, ingress.page.WORKSPACE_ACTION_PANEL_PATH
                    ).startswith(b"HTTP/1.1 200")
                )
                self.assertEqual(composer, b"")
            else:
                self.assertTrue(composer.startswith(b"HTTP/1.1 200"))
            slot = word(
                request(
                    pair.manager,
                    ingress.MANAGER_PATH,
                    (b"invite", invite),
                    (b"key", key),
                )
            )
            self.assertTrue(
                request(pair.native, ingress.NATIVE_PATH).startswith(b"HTTP/1.1 200")
            )
            self.assertTrue(
                request(pair.native, ingress.page.FRAME_PATH).startswith(
                    b"HTTP/1.1 200"
                )
            )
            commitment = possession._frame_commitment(slot, opening)
            pin = word(
                request(
                    pair.manager,
                    ingress.MANAGER_PATH,
                    (b"slot", slot),
                    (b"commitment", commitment),
                    (b"proof", possession._proof(key, b"pin", slot, commitment)),
                )
            )
            self.assertTrue(
                request(
                    pair.native,
                    ingress.NATIVE_PATH,
                    (b"binding", pin),
                    (b"opening", opening),
                ).startswith(b"HTTP/1.1 302")
            )
            native_headers = (b"Cookie: " + cookie,)
            self.assertEqual(
                request(
                    pair.native, ingress.page.ORIGINAL_PATH, headers=native_headers
                ),
                b"",
            )
            challenge = word(
                request(
                    pair.native,
                    ingress.MOUNT_CHALLENGE_PATH,
                    (b"slot", slot),
                    headers=native_headers,
                )
            )
            mount_fields = (
                (b"challenge", challenge),
                (
                    b"proof",
                    hmac.digest(
                        opening, possession._MOUNT_DOMAIN + slot + challenge, "sha256"
                    ),
                ),
            )
            native_mount = state._selected_session.mount
            if read_only:
                self.assertEqual(
                    request(
                        pair.native, native_mount, *mount_fields, headers=native_headers
                    ),
                    b"",
                )
            self.assertTrue(
                request(
                    pair.native,
                    ingress.MOUNT_CONFIRM_PATH,
                    *mount_fields,
                    headers=native_headers,
                ).startswith(b"HTTP/1.1 204")
            )
            self.assertIsNone(state._stock_entry)
            chat_key = hmac.digest(key, possession._CHAT_KEY + slot, "sha256")

            def frame_action(ordinal, kind, body=b"", sign=chat_key):
                prefix = ordinal.to_bytes(4, "big") + bytes((kind,))
                return (
                    prefix
                    + hmac.digest(
                        sign, possession._CHAT_ACTION + prefix + body, "sha256"
                    )
                    + body
                )

            def perform(data):
                return request(pair.manager, ingress.CHAT_PATH, binary=data)

            first = frame_action(1, 1)
            self.assertEqual(
                perform(first), b""
            )  # Native confirmation alone is not the document.
            self.assertEqual(state._expires, invite_expires)
            challenge = word(
                request(pair.manager, ingress.DOCUMENT_PATH, (b"slot", slot))
            )
            self.assertTrue(
                request(
                    pair.manager,
                    ingress.DOCUMENT_PATH,
                    (b"challenge", challenge),
                    (
                        b"proof",
                        possession._document_proof(
                            possession._document_key(key, slot), challenge
                        ),
                    ),
                ).startswith(b"HTTP/1.1 204")
            )
            self.assertEqual(state._expires, state._proved_expires)
            self.assertGreater(state._expires - invite_expires, 300.0)
            self.assertLessEqual(state._document.expires_at, invite_expires)
            self.assertIsNone(state.take_invitation())
            self.assertEqual(perform(frame_action(1, 1, sign=state._read_key)), b"")
            if read_only:

                def verify_unavailable():
                    native_requests = list(hits)
                    self.assertEqual(perform(first), b"")
                    self.assertEqual(
                        request(
                            pair.native,
                            ingress.page.ORIGINAL_PATH,
                            headers=native_headers,
                        ),
                        b"",
                    )
                    self.assertEqual(hits, native_requests)

                verify_unavailable()
                read_key = state._read_key
                grant = state.approve_manager_reads(
                    frozenset({Capability.STATUS}),
                    confirm_local=lambda review, **_: review,
                )
                self.assertIsNotNone(grant)
                verify_unavailable()  # Host review alone has not proved the approval reply.
                nonce = word(
                    request(
                        pair.manager,
                        ingress.READ_CHALLENGE_PREFIX + b"approval",
                        method=b"POST",
                    )
                )
                self.assertIn(
                    b'{"capabilities":["status"]}',
                    request(
                        pair.manager,
                        ingress.READ_PROOF_PREFIX + b"approval",
                        (b"challenge", nonce),
                        (
                            b"proof",
                            hmac.digest(
                                read_key,
                                b"oc-box/studio-manager/read-proof/v1\0approval\0"
                                + nonce,
                                "sha256",
                            ),
                        ),
                    ),
                )
            projected = perform(first)
            self.assertIn(b"Original message", projected)
            self.assertNotIn(b"projectID", projected)
            self.assertNotIn(_COOKIE.encode(), projected)
            self.assertEqual(perform(first), b"")
            if not read_only:
                self.assertIsNone(
                    state.approve_manager_reads(
                        frozenset({Capability.STATUS}),
                        confirm_local=lambda *_, **__: None,
                    )
                )
                self.assertTrue(
                    state._chat_ready()
                )  # Declining panels does not revoke reviewed-mode Chat.
            self.assertIn(b'{"mounted":false}', perform(frame_action(2, 3)))
            self.assertNotIn(native_mount.decode(), [path for _, path, _ in hits])
            self.assertEqual(request(pair.native, ingress.page.ORIGINAL_PATH), b"")
            lazy = request(
                pair.native, ingress.page.ORIGINAL_PATH, headers=native_headers
            )
            self.assertTrue(lazy.startswith(b"HTTP/1.1 200"))
            self.assertIn(ingress.page.ORIGINAL_SCRIPT_PATH, lazy)
            nonce = base64.urlsafe_b64decode(
                re.search(rb'data-original="([A-Za-z0-9_-]+)"', lazy)[1] + b"="
            )
            self.assertTrue(
                request(
                    pair.native,
                    ingress.page.ORIGINAL_SCRIPT_PATH,
                    headers=native_headers,
                ).startswith(b"HTTP/1.1 200")
            )
            self.assertEqual(
                request(
                    pair.native,
                    native_mount,
                    (b"challenge", nonce),
                    (b"proof", b"F" * 32),
                    headers=native_headers,
                ),
                b"",
            )
            auth = hmac.digest(chat_key, possession._ORIGINAL_MOUNT + nonce, "sha256")
            self.assertIn(
                _ORIGINAL_ENTRY,
                request(
                    pair.native,
                    native_mount,
                    (b"challenge", nonce),
                    (b"proof", auth),
                    headers=native_headers,
                ),
            )
            with state._lock:
                self.assertIsNotNone(state._stock_entry)
                self.assertGreater(
                    state._stock_entry.expires_at,
                    monotonic() + ingress._STOCK_REQUEST_SECONDS,
                )
                self.assertLessEqual(state._stock_entry.expires_at, state._expires)
            self.assertEqual(
                request(
                    pair.native,
                    native_mount,
                    (b"challenge", nonce),
                    (b"proof", auth),
                    headers=native_headers,
                ),
                b"",
            )
            self.assertEqual(
                request(
                    pair.native, ingress.page.ORIGINAL_PATH, headers=native_headers
                ),
                b"",
            )
            self.assertIn(b'{"mounted":true}', perform(frame_action(3, 3)))
            self.assertNotIn(
                "/api/session/" + _CHAT_ROOT + "/prompt", [path for _, path, _ in hits]
            )
            action = frame_action(4, 2, b"One new reply")
            if not read_only:
                self.assertIn(b'{"status":"queued"}', perform(action))
                self.assertEqual(perform(action), b"")
                self.assertIn(b"One new reply", perform(frame_action(5, 1)))
            event = stack.enter_context(
                socket.create_connection(pair.native.address, timeout=5)
            )
            event.sendall(
                browser_wire(pair.native, b"GET", b"/api/event", headers=native_headers)
            )
            source = stack.enter_context(event.makefile("rb"))
            self.assertEqual(source.read(len(_CONNECTED_PREFIX)), _CONNECTED_PREFIX)
            with state._lock:
                self.assertTrue(state._session_ready)

            def stock(ordinal):
                text = "Stock reply"
                blob = json.dumps(
                    {
                        "id": f"msg_{ordinal:012x}" + "a" * 14,
                        "text": text,
                        "files": [],
                        "agents": [],
                        "skills": [],
                        "metadata": {
                            "displayText": text,
                            "comments": [],
                            "attachments": [],
                            "agent": "build",
                            "model": {"modelID": "fixture", "providerID": "test"},
                        },
                        "delivery": "queue",
                    }
                ).encode()
                return request(
                    pair.native,
                    stock_send.target(state._selected_session),
                    headers=native_headers,
                    binary=blob,
                    content_type=b"application/json",
                )

            if read_only:
                native_requests = list(hits)
                self.assertEqual(perform(action), b"")
                self.assertEqual(stock(1), b"")
                for kind, body in (
                    ("agent", b'{"agent":"plan"}'),
                    ("model", b'{"model":{"id":"fixture","providerID":"test"}}'),
                ):
                    self.assertEqual(
                        request(
                            pair.native,
                            stock_composer.target(
                                state._selected_session, kind, mutation=True
                            ),
                            headers=native_headers,
                            binary=body,
                            content_type=b"application/json",
                        ),
                        b"",
                    )
                for path, field in (
                    (ingress.SESSION_ACTION_PROPOSE_PATH, b"catalog"),
                    (ingress.WORKSPACE_ACTION_PROPOSE_PATH, b"ticket"),
                ):
                    self.assertEqual(
                        request(
                            pair.manager,
                            path,
                            (field, key),
                            (b"word", key),
                            (b"proof", key),
                        ),
                        b"",
                    )
                self.assertEqual(
                    request(
                        pair.manager, ingress.SETTINGS_CHALLENGE_PATH, method=b"POST"
                    ),
                    b"",
                )
                self.assertEqual(hits, native_requests)
                for kind in ("provider", "model", "agent"):
                    self.assertIn(
                        b'"data":[]',
                        request(
                            pair.native,
                            stock_composer.target(state._selected_session, kind),
                            headers=native_headers,
                        ),
                    )
                self.assertIn(b"Original message", perform(frame_action(5, 1)))
                state.revoke_manager_reads()
                native_requests = list(hits)
                self.assertEqual(perform(frame_action(6, 1)), b"")
                self.assertEqual(
                    request(
                        pair.native,
                        state._selected_session.detail,
                        headers=native_headers,
                    ),
                    b"",
                )
                self.assertEqual(hits, native_requests)
                paths = [path for _, path, _ in hits]
                self.assertEqual(paths.count("/api/pair"), 1)
                self.assertEqual(paths.count(native_mount.decode()), 1)
                return

            with ThreadPoolExecutor(max_workers=1) as pool:
                running = pool.submit(stock, 1)
                try:
                    self.assertTrue(pauses["Stock reply"][0].wait(4))
                    self.assertIn(
                        b'{"status":"refused"}',
                        perform(frame_action(6, 2, b"One new reply")),
                    )
                finally:
                    pauses["Stock reply"][1].set()
                self.assertIn(b'"delivery":"queue"', running.result(timeout=5))
                running = pool.submit(perform, frame_action(7, 2, b"Unconfirmed reply"))
                try:
                    self.assertTrue(pauses["Unconfirmed reply"][0].wait(4))
                    self.assertEqual(stock(2), stock_send.REFUSED)
                finally:
                    pauses["Unconfirmed reply"][1].set()
                self.assertIn(b'{"status":"unconfirmed"}', running.result(timeout=5))
            self.assertEqual(stock(3), stock_send.REFUSED)
            self.assertIn(
                b'{"status":"refused"}', perform(frame_action(8, 2, b"One new reply"))
            )
            paths = [path for _, path, _ in hits]
            self.assertEqual(paths.count("/api/pair"), 1)
            self.assertEqual(paths.count("/api/session/" + _CHAT_ROOT + "/prompt"), 3)
            self.assertEqual(paths.count(native_mount.decode()), 1)
