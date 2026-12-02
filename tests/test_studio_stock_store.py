from contextlib import ExitStack, contextmanager
from copy import deepcopy
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box.history_overlap_engine_config import _ConfigWitness
from oc_box.history_overlap_order import OverlapRefusal
from tools.studio_installed_fixture import stock_store as store


_BOOT = b"11223344-2233-4455-6677-8899aabbccdd\n"
_OLD_BOOT = b"55443322-2211-4400-6600-ddccbbaa9988\n"
_SHA = "a" * 64


class Fixture:
    def __init__(self, browser="brave", uid=1005):
        self.browser, self.uid = browser, uid
        account = f"studio-{browser}"
        self.home = Path("/var/lib/oc-box-studio-fixture") / account
        self.runtime = f"/run/user/{uid}"
        self.account = SimpleNamespace(
            pw_name=account, pw_dir=str(self.home), pw_uid=uid
        )
        self.env = {
            "PATH": "/usr/bin",
            "HOME": str(self.home),
            "USER": account,
            "XDG_RUNTIME_DIR": self.runtime,
        }
        graph = str(self.home / ".local/share/containers/storage")
        self.roots = (graph, f"{self.runtime}/containers", graph + "/volumes")
        self.alive = f"{self.runtime}/libpod/tmp/alive"
        self.boot_files = {store._BOOT_ID: _BOOT, self.alive: _BOOT}
        self.mounts = {}
        self.pins = {}
        self.disk_mount = Mock(return_value=b"15")
        self.info = {
            "host": {"security": {"rootless": True}, "serviceIsRemote": False},
            "plugins": {"volume": ["local"]},
            "store": {
                "graphRoot": self.roots[0],
                "runRoot": self.roots[1],
                "volumePath": self.roots[2],
                "graphOptions": {},
                "graphDriverName": "overlay",
                "transientStore": False,
                "containerStore": dict.fromkeys(
                    ("number", "running", "paused", "stopped"), 0
                ),
                "imageStore": {"number": 0},
            },
            "version": {"Version": "6.2.0"},
        }
        self.engine = SimpleNamespace(
            profile=self.roots,
            environment=self.env.copy(),
            _config=_ConfigWitness(None, self.env, uid),
            _json=Mock(side_effect=lambda *_: deepcopy(self.info)),
            _query=Mock(return_value=b""),
            recheck=Mock(),
        )
        self.check_binary = Mock()
        self.entered_engine = False

    def pin(self, _stack, path, uid, *, owner, directory):
        assert uid == owner
        if self.boot_files.get(path) == "missing":
            raise FileNotFoundError("untrusted detail")
        default_mount = 23 if path.startswith(self.runtime) else 15
        if path == store._BOOT_ID:
            default_mount = 8
        mount = self.mounts.get(path, default_mount)
        mode = (stat.S_IFDIR | 0o700) if directory else (stat.S_IFREG | 0o600)
        expected = 1, self.uid * 100 + len(self.pins), mount, owner, mode
        pin = SimpleNamespace(path=path, stamp=expected, recheck=Mock())
        self.pins[path] = pin
        return pin

    @contextmanager
    def engine_witness(self, environment):
        assert environment == self.env
        self.entered_engine = True
        self.engine.executable = self.pins["/usr/bin/podman"]
        self.engine._roots = tuple(self.pins[path] for path in self.roots)
        yield self.engine

    @contextmanager
    def verify(self):
        with ExitStack() as stack:
            for target, name, options in (
                (
                    store.entrypoint_migration,
                    "engine_environment",
                    {"side_effect": lambda _: self.env.copy()},
                ),
                (store.workspace_podman, "_host_uid", {"return_value": self.uid}),
                (store.pwd, "getpwuid", {"return_value": self.account}),
                (store.os, "getuid", {"return_value": self.uid}),
                (store.history_overlap_remote, "_open_proc", {"return_value": 4}),
                (store.workspace_uninstall, "_mount_id", {"return_value": 8}),
                (store.workspace_podman, "_pin", {"side_effect": self.pin}),
                (
                    store.workspace_podman,
                    "_read_pin",
                    {"side_effect": lambda pin, _: self.boot_files[pin.path]},
                ),
                (
                    store.history_overlap_engine,
                    "pin_local_witness_engine",
                    {"side_effect": self.engine_witness},
                ),
                (store, "_check_binary", {"side_effect": self.check_binary}),
            ):
                stack.enter_context(patch.object(target, name, **options))
            yield stack.enter_context(
                store.verify_empty_stock_case(
                    self.browser, podman_sha256=_SHA, disk_mount=self.disk_mount
                )
            )


class StockStoreTests(unittest.TestCase):
    def test_requires_native_empty_inventory_and_expires_recheck(self):
        fixture = Fixture()
        with fixture.verify() as (proof, recheck):
            self.assertEqual(proof.browser, "brave")
            self.assertEqual(proof.podman_version, "6.2.0")
            self.assertRegex(proof.store_sha256, r"^[0-9a-f]{64}$")
            fixture.disk_mount.assert_called_once_with(fixture.home)
            fixture.check_binary.assert_called_once_with(
                fixture.pins["/usr/bin/podman"], _SHA
            )
            arguments = [call.args[0] for call in fixture.engine._query.call_args_list]
            self.assertEqual(
                arguments,
                [
                    ("ps", "--all", "--external", "--no-trunc", "--format", "{{.ID}}"),
                    ("volume", "ls", "--format", "{{.Name}}"),
                    ("image", "ls", "--all", "--no-trunc", "--format", "{{.ID}}"),
                ],
            )
            self.assertEqual(
                [call.args[0] for call in fixture.engine._json.call_args_list],
                [("info", "--format", "json")] * 2,
            )
            recheck()
        with self.assertRaises(store.StockStoreRefused):
            recheck()

    def refused(self, fixture):
        with self.assertRaisesRegex(
            store.StockStoreRefused, "stock browser store was not verified"
        ):
            with fixture.verify():
                self.fail("unsafe fixture yielded a proof")

    def test_refuses_foreign_home_stale_or_missing_boot_and_alias_before_engine(self):
        for reason in (
            "home",
            "wrong-case-account",
            "old-boot",
            "missing",
            "shadow-proc",
            "graph-bind",
            "cache-bind",
            "not-local-block",
        ):
            with self.subTest(reason=reason):
                fixture = Fixture()
                if reason == "home":
                    fixture.account.pw_dir = fixture.env["HOME"] = "/home/personal"
                elif reason == "wrong-case-account":
                    fixture.account.pw_name = "studio-firefox"
                elif reason == "old-boot":
                    fixture.boot_files[fixture.alive] = _OLD_BOOT
                elif reason == "missing":
                    fixture.boot_files[fixture.alive] = "missing"
                elif reason == "shadow-proc":
                    fixture.mounts[store._BOOT_ID] = 9
                elif reason == "graph-bind":
                    fixture.mounts[fixture.roots[0]] = 16
                elif reason == "cache-bind":
                    fixture.mounts[fixture.alive] = 24
                else:
                    fixture.disk_mount.return_value = b"16"
                self.refused(fixture)
                self.assertFalse(fixture.entered_engine)

    def test_refuses_nonempty_or_failed_native_inventories_even_with_zero_counters(
        self,
    ):
        for slot in range(3):
            for response in (b"secret resource\n", OverlapRefusal("engine-witness")):
                with self.subTest(slot=slot, result=type(response).__name__):
                    fixture = Fixture()
                    fixture.engine._query.side_effect = [b""] * slot + [response]
                    self.refused(fixture)
                    self.assertEqual(fixture.engine._query.call_count, slot + 1)

    def test_refuses_wrong_effective_roots_or_nonempty_metadata(self):
        for leaf, value in (
            ("runRoot", "/tmp/other-runroot"),
            ("imageStore", {"number": False}),
            ("containerStore", {"number": 1}),
        ):
            with self.subTest(leaf=leaf):
                fixture = Fixture()
                fixture.info["store"][leaf] = value
                self.refused(fixture)
                fixture.engine._query.assert_not_called()

    def test_refuses_different_production_engine_or_store_pins(self):
        for mismatch in ("executable", "root"):
            with self.subTest(mismatch=mismatch):
                fixture = Fixture()
                original_witness = fixture.engine_witness

                @contextmanager
                def mismatched_witness(environment):
                    with original_witness(environment) as engine:
                        if mismatch == "executable":
                            pin = engine.executable
                            engine.executable = SimpleNamespace(
                                path=pin.path, stamp=(*pin.stamp, 99)
                            )
                        else:
                            graph, *remaining = engine._roots
                            other = SimpleNamespace(
                                path="/var/lib/other", stamp=graph.stamp
                            )
                            engine._roots = (other, *remaining)
                        yield engine

                fixture.engine_witness = mismatched_witness
                self.refused(fixture)
                fixture.engine._query.assert_not_called()

    def test_final_info_must_still_show_the_same_empty_local_store(self):
        for changed in ("version", "remote", "imageCount"):
            with self.subTest(changed=changed):
                fixture = Fixture()
                final = deepcopy(fixture.info)
                if changed == "version":
                    final["version"]["Version"] = "6.2.1"
                elif changed == "remote":
                    final["host"]["serviceIsRemote"] = True
                else:
                    final["store"]["imageStore"]["number"] = 1
                fixture.engine._json.side_effect = [fixture.info, final]
                self.refused(fixture)
                self.assertEqual(fixture.engine._query.call_count, 3)

    def test_detects_boot_and_store_changes_between_queries(self):
        for changed in ("boot", "graph", "environment"):
            with self.subTest(changed=changed):
                fixture = Fixture()

                def change(*_):
                    if changed == "boot":
                        fixture.boot_files[store._BOOT_ID] = _OLD_BOOT
                    elif changed == "graph":
                        fixture.pins[fixture.roots[0]].recheck.side_effect = OSError(
                            "moved"
                        )
                    else:
                        fixture.env["CONTAINER_HOST"] = "unused"
                    return b""

                fixture.engine._query.side_effect = change
                self.refused(fixture)
                self.assertEqual(fixture.engine._query.call_count, 1)

    def test_distinct_same_guest_requires_independent_directories_and_accounts(self):
        with Fixture().verify() as (brave, _):
            pass
        with Fixture("firefox", 1006).verify() as (firefox, _):
            pass
        store.require_distinct_same_guest(brave, firefox)
        for other in (
            brave,
            replace(firefox, _uid=brave._uid),
            replace(firefox, _boot=_OLD_BOOT),
            replace(firefox, _directories=brave._directories),
        ):
            with self.assertRaises(store.StockStoreRefused):
                store.require_distinct_same_guest(brave, other)

    def test_packaged_executable_is_checked_through_the_pinned_descriptor(self):
        with tempfile.TemporaryFile() as binary:
            payload = b"\x7fELF synthetic executable bytes"
            binary.write(payload)
            binary.flush()
            os.fchmod(binary.fileno(), 0o700)
            pin = SimpleNamespace(fd=binary.fileno(), recheck=Mock())
            store._check_binary(pin, hashlib.sha256(payload).hexdigest())
            pin.recheck.assert_called_once_with()
            with self.assertRaises(store.StockStoreRefused):
                store._check_binary(pin, _SHA)
