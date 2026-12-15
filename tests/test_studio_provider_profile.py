"""Offline evidence tests for the installed synthetic provider profile."""

from contextlib import ExitStack
from copy import deepcopy
import json
import os
from pathlib import Path
import sqlite3
import stat
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.studio_installed_fixture import provider_profile as profile
from oc_box.web_manager_resident_terminal import NativeTerminal
from oc_box.web_studio_guest_prepared_carrier import _TerminalBinding, _TerminalPin


_HOME = "/fixture/home"
_CWD = "/fixture/project"
_PROJECT = "synthetic-project"
_ROOT = "ses_managed_guest_fixture"
_MODEL = "gpt-studio-browser-fixture"
_CONFIG_FILE = _HOME + "/.config/opencode/oc-box-profile.json"
_PROVIDER_ROUTE = "/api/provider?location%5Bdirectory%5D=%2Ffixture%2Fproject"
_DEFAULT_MODEL_ROUTE = "/api/model/default?location%5Bdirectory%5D=%2Ffixture%2Fproject"
_FIXTURE_SETTINGS = {
    "baseURL": "http://127.0.0.1:38971/v1",
    "apiKey": "synthetic-not-a-credential",
}


class FixtureFiles(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(TemporaryDirectory()))
        self.home = self.root / _HOME[1:]
        self.project = self.root / _CWD[1:]
        self.config = self.home / ".config/opencode"
        self.file = self.config / "oc-box-profile.json"
        self.store = self.home / ".local/share/opencode"
        for directory in (self.config, self.store, self.project, self.root / "etc"):
            directory.mkdir(parents=True)

    def stage(self):
        return profile.stage_profile(
            self.project,
            self.home,
            workspace_id="a" * 32,
            image_id="b" * 64,
            deadline=monotonic() + 5,
        )

    def test_stages_fixed_profile_exclusively_and_releases_descriptor(self):
        with self.stage() as staged:
            info = json.loads(self.file.read_bytes())
            self.assertEqual(list(info["providers"]), ["fixture"])
            self.assertEqual(
                info["providers"]["fixture"]["settings"], _FIXTURE_SETTINGS
            )
            self.assertEqual(
                info["model"],
                {"providerID": "fixture", "model": _MODEL, "variant": "default"},
            )
            self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o400)
            self.assertTrue(os.path.samestat(self.file.stat(), os.fstat(staged._fd)))
            self.assertEqual(
                staged._stamp[-1], profile.startup_inputs._SEND_PROFILE_SHA256
            )
            self.assertEqual(
                (profile._ROOT, profile._PROVIDER, profile._MODEL),
                profile.startup_inputs._SEND_REVIEW,
            )
            with self.assertRaises(profile.ProviderEvidenceRefused), self.stage():
                self.fail("overwrote a selected profile")
        self.assertFalse(staged._open)
        with self.assertRaises(OSError):
            os.fstat(staged._fd)

    def test_existing_link_is_not_opened_or_replaced(self):
        destination = self.root / "unrelated"
        self.file.symlink_to(destination)
        with self.assertRaises(profile.ProviderEvidenceRefused), self.stage():
            self.fail("followed a competing config link")
        self.assertFalse(destination.exists())
        self.assertTrue(self.file.is_symlink())

    def test_child_reopens_same_profile_and_refuses_a_byte_identical_replacement(self):
        def reopen(binding):
            return profile.pin_staged_profile(
                self.project,
                self.home,
                workspace_id="a" * 32,
                image_id="b" * 64,
                expected=binding,
                deadline=monotonic() + 5,
            )

        with self.stage() as staged:
            binding = staged.binding()
            for _ in range(2):
                with reopen(binding) as observer:
                    self.assertEqual(observer.binding(), binding)
                    self.assertFalse(observer._unused_case)
                    self.assertTrue(
                        os.path.samestat(os.fstat(staged._fd), os.fstat(observer._fd))
                    )
            data = self.file.read_bytes()
            self.file.unlink()
            self.file.write_bytes(data)
            self.file.chmod(0o400)
            with self.assertRaises(profile.ProviderEvidenceRefused), reopen(binding):
                self.fail("adopted a replacement profile")
            self.assertEqual(self.file.read_bytes(), data)

    def test_refused_foreground_observation_is_not_replayed(self):
        run = profile._ForegroundLaunch(None, None, ())
        original = run._terminal_binding = _TerminalBinding(
            _TerminalPin(run, _ROOT),
            NativeTerminal(None, _ROOT, "pty_original", _CWD, 142),
        )
        with self.stage() as staged:
            observe = staged.observe_profile(run)
            run._terminal_binding = _TerminalBinding(original.pin, original.created)
            identity, deadline = object(), monotonic() + 5
            with patch.object(
                staged, "_observe", side_effect=ValueError("private")
            ) as check:
                for _ in range(2):
                    with self.assertRaises(profile.ProviderEvidenceRefused) as refused:
                        observe(identity, deadline)
                    self.assertEqual(str(refused.exception), profile._PROFILE)
                check.assert_called_once_with(run, identity, original, deadline)

    def test_guest_scan_refuses_the_original_source_path_and_ancestor_overrides(self):
        def stamp(path):
            info = path.stat()
            return info.st_dev, info.st_ino, info.st_mode

        def mount(fd):
            # Only the two prepared leaf directories start mount boundaries.
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            return (
                2
                if path.is_relative_to(self.home)
                else 3
                if path.is_relative_to(self.project)
                else 1
            )

        with self.stage() as staged:
            scope = SimpleNamespace(
                cwd=_CWD,
                home=_HOME,
                evidence=SimpleNamespace(
                    profile=staged._stamp,
                    roots=tuple(
                        map(
                            stamp,
                            (
                                self.project,
                                self.home,
                                self.home / ".config",
                                self.config,
                                self.home / ".local",
                                self.home / ".local/share",
                                self.store,
                            ),
                        )
                    ),
                ),
            )

            def sample():
                with ExitStack() as stack:
                    root = profile.prepared._open(stack, self.root, profile._GUEST_DIR)
                    project, _, evidence = profile._guest_paths(
                        stack, root, scope, monotonic() + 5
                    )
                    self.assertTrue(
                        os.path.samestat(self.project.stat(), os.fstat(project))
                    )
                    return evidence

            with patch.object(profile.prepared, "_mount", side_effect=mount):
                old = sample()
                for path in (
                    self.root / "opencode.json",
                    self.project.parent / ".opencode",
                    self.project / "opencode.jsonc",
                    self.config / "project",
                    self.root / "etc/opencode",
                    self.store / "auth.json",
                ):
                    with self.subTest(path=path.name):
                        path.symlink_to(self.root / "absent")
                        with self.assertRaises(profile.ProviderEvidenceRefused):
                            sample()
                        path.unlink()
                self.assertNotEqual(
                    sample(), old
                )  # Original ancestor directories changed.
                copy = self.root / "replacement"
                copy.write_bytes(self.file.read_bytes())
                copy.chmod(0o400)
                copy.replace(self.file)
                with self.assertRaises(profile.ProviderEvidenceRefused):
                    sample()

    def test_native_sqlite_pins_refuse_detached_sidecar(self):
        names = ("oc-box-v2.db", "oc-box-v2.db-wal", "oc-box-v2.db-shm")
        for name in names:
            (self.store / name).write_bytes(b"synthetic")
        with ExitStack() as stack:
            process = profile.prepared._open(
                stack, f"/proc/{os.getpid()}", profile._GUEST_DIR
            )
            fds = tuple(
                stack.enter_context((self.store / name).open("rb")).fileno()
                for name in names
            )
            mount = profile.prepared._mount(fds[0])

            def sample():
                stamps = tuple(
                    profile.prepared._file_stamp((self.store / name).stat())
                    for name in names
                )
                with ExitStack() as sample_pins:
                    profile._native_store(
                        sample_pins, process, stamps, mount, monotonic() + 5
                    )

            sample()
            replacement = self.store / "replacement"
            replacement.write_bytes(b"synthetic")
            replacement.replace(self.store / names[1])
            with self.assertRaises(profile.ProviderEvidenceRefused):
                sample()

    def test_private_sqlite_projection_never_accepts_credential_or_catalog_rows(self):
        database = self.store / "oc-box-v2.db"
        for statement in (
            None,
            "INSERT INTO credential (id) VALUES ('synthetic')",
            "INSERT INTO kv (key) VALUES ('models-dev:v3:catalog')",
            "INSERT INTO kv (key) VALUES ('wellknown:sources')",
        ):
            with self.subTest(statement=statement):
                with sqlite3.connect(database) as db:
                    self.assertEqual(
                        db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",)
                    )
                    db.execute("DROP TABLE IF EXISTS credential")
                    db.execute("DROP TABLE IF EXISTS kv")
                    db.execute(
                        "CREATE TABLE credential (id TEXT PRIMARY KEY, label TEXT,"
                        " integration_id TEXT, value TEXT, connector_id TEXT, method_id TEXT,"
                        " active INTEGER, time_created INTEGER, time_updated INTEGER)"
                    )
                    db.execute(
                        "CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT,"
                        " time_created INTEGER, time_updated INTEGER)"
                    )
                    if statement is not None:
                        db.execute(statement)
                db.close()
                with database.open("rb") as stream:
                    fd = stream.fileno()
                    stamp = profile.prepared._file_stamp(os.fstat(fd))
                    pins = SimpleNamespace(
                        sqlite=(fd, None, None),
                        evidence=SimpleNamespace(sqlite_stamps=(stamp, None, None)),
                        check=lambda deadline: None,
                    )
                    if statement is None:
                        profile._no_stored_overrides(pins, monotonic() + 5)
                    else:
                        with self.assertRaises(profile.ProviderEvidenceRefused):
                            profile._no_stored_overrides(pins, monotonic() + 5)


class NativeReadback(unittest.TestCase):
    def setUp(self):
        self.review = profile.prepared.NativeSendReview(_ROOT, "fixture", _MODEL)
        self.scope = SimpleNamespace(
            cwd=_CWD, home=_HOME, native_send_review=self.review
        )
        self.identity = SimpleNamespace(
            native_pid=123, endpoint="http://127.0.0.1:9876"
        )
        self.selection = SimpleNamespace(directory=_CWD, session=_ROOT)
        self.seed = profile.planned_seed(_CWD, _PROJECT)
        self.config = profile._config()
        self.replies = {
            "/api/info": {
                "version": "2.4.1",
                "urls": [self.identity.endpoint],
                "pid": 123,
            },
            "/api/location": {
                "directory": _CWD,
                "project": {"id": _PROJECT, "canonical": _CWD, "directory": _CWD},
            },
            "/api/session/" + _ROOT: {"data": self.seed["info"]},
            "/api/config": [
                {"type": "directory", "path": _HOME + "/.config/opencode"},
                {"type": "document", "path": _CONFIG_FILE, "info": self.config},
                {"type": "document", "info": profile.supervisor._policy(self.review)},
            ],
            _PROVIDER_ROUTE: {
                "location": {"directory": _CWD},
                "data": [
                    {
                        "id": "fixture",
                        "name": "fixture",
                        "activation": "enabled",
                        "package": "@opencode/ai/providers/openai-compatible",
                        "settings": dict(_FIXTURE_SETTINGS),
                    }
                ],
            },
            _DEFAULT_MODEL_ROUTE: {
                "location": {"directory": _CWD},
                "data": {
                    "id": _MODEL,
                    "providerID": "fixture",
                    "modelID": _MODEL,
                    "name": "Synthetic Studio browser Send",
                    "package": "@opencode/ai/providers/openai-compatible",
                    "settings": dict(_FIXTURE_SETTINGS),
                    "enabled": True,
                    "status": "active",
                    "cost": [],
                    "variants": [],
                    "time": {"released": 0},
                    "limit": {"context": 32000, "output": 2000},
                    "capabilities": {
                        "tools": False,
                        "input": ["text"],
                        "output": ["text"],
                    },
                },
            },
        }

    def readback(self, reader):
        profile._native_config(
            reader, self.scope, _PROJECT, self.identity, self.selection
        )

    def test_seed_matches_provider_roles_and_native_idle(self):
        self.assertEqual(
            self.seed["info"]["time"],
            {"created": 1, "updated": 3, "busy": 1, "idle": 3},
        )
        self.assertEqual(self.seed["info"]["outcome"], "succeeded")
        self.assertEqual(
            self.seed["info"]["model"],
            {"providerID": "fixture", "id": _MODEL, "variant": "default"},
        )
        user, idle = self.seed["messages"]
        self.assertEqual((user["type"], user["text"]), ("user", "SYNTHETIC_" + _ROOT))
        self.assertEqual((idle["type"], idle["outcome"]), ("idle", "succeeded"))

    def test_matches_only_the_exact_authenticated_observed_profile(self):
        self.readback(self.replies.__getitem__)
        for label, change in (
            (
                "catalog ID only",
                lambda v: v[_PROVIDER_ROUTE]["data"][0].pop("settings"),
            ),
            (
                "wrong endpoint",
                lambda v: v[_PROVIDER_ROUTE]["data"][0]["settings"].update(
                    baseURL="https://else.invalid"
                ),
            ),
            (
                "model override",
                lambda v: v[_DEFAULT_MODEL_ROUTE]["data"]["settings"].update(
                    baseURL="http://127.0.0.1:38791/v1"
                ),
            ),
            (
                "variant override",
                lambda v: v[_DEFAULT_MODEL_ROUTE]["data"]["variants"].append(
                    {"id": "alternate"}
                ),
            ),
            (
                "non-text",
                lambda v: v[_DEFAULT_MODEL_ROUTE]["data"]["capabilities"][
                    "input"
                ].append("image"),
            ),
            (
                "alternate config",
                lambda v: v["/api/config"].insert(
                    2, {"type": "document", "path": _CWD + "/opencode.json", "info": {}}
                ),
            ),
            (
                "alternate selector",
                lambda v: v["/api/config"][1].update(path=_HOME + "/opencode.json"),
            ),
            ("wrong policy", lambda v: v["/api/config"][2]["info"]["policies"].pop()),
            ("wrong process", lambda v: v["/api/info"].update(pid=124)),
            (
                "wrong variant",
                lambda v: v["/api/session/" + _ROOT]["data"]["model"].pop("variant"),
            ),
        ):
            with self.subTest(label=label):
                replies = deepcopy(self.replies)
                change(replies)
                with self.assertRaises(profile.ProviderEvidenceRefused) as refused:
                    self.readback(replies.__getitem__)
                self.assertEqual(str(refused.exception), profile._PROFILE)

    def test_refuses_changed_root_during_readback(self):
        seen = False

        def read(route):
            nonlocal seen
            value = deepcopy(self.replies[route])
            if route == "/api/session/" + _ROOT:
                if seen:
                    value["data"]["time"]["updated"] = 4
                seen = True
            return value

        with self.assertRaises(profile.ProviderEvidenceRefused):
            self.readback(read)

    def test_requires_running_singleton_for_exact_bound_terminal(self):
        created = NativeTerminal(self.identity, _ROOT, "pty_original", _CWD, 142)
        route = f"/api/experimental/session/{_ROOT}/terminal"
        row = {
            "id": created.pty_id,
            "sessionID": created.session_id,
            "cwd": created.directory,
            "status": "running",
            "pid": created.pty_pid,
        }

        def sample(value):
            profile._native_terminal({route: value}.__getitem__, created)

        sample({"data": [row]})
        for label, value in (
            ("unknown", {"data": None}),
            ("not an envelope", [row]),
            ("no terminal", {"data": []}),
            ("extra terminal", {"data": [row, row | {"id": "pty_other"}]}),
            ("wrong id", {"data": [row | {"id": "pty_other"}]}),
            ("wrong root", {"data": [row | {"sessionID": "ses_other"}]}),
            ("wrong directory", {"data": [row | {"cwd": "/another"}]}),
            ("not running", {"data": [row | {"status": "exited"}]}),
            ("changed pid", {"data": [row | {"pid": 143}]}),
            ("wrong pid type", {"data": [row | {"pid": 142.0}]}),
        ):
            with (
                self.subTest(label=label),
                self.assertRaisesRegex(
                    profile.ProviderEvidenceRefused, "effective-profile-unverified"
                ),
            ):
                sample(value)

    def test_declined_terminal_requires_empty_native_terminal_list(self):
        route = f"/api/experimental/session/{_ROOT}/terminal"

        def sample(value):
            profile._native_terminal(
                {route: value}.__getitem__, profile.DECLINED_TERMINAL
            )

        sample({"data": []})
        for label, value in (
            ("non-empty", {"data": [{"id": "pty_unexpected"}]}),
            ("unknown", {"data": None}),
            ("not an envelope", []),
        ):
            with (
                self.subTest(label=label),
                self.assertRaisesRegex(
                    profile.ProviderEvidenceRefused, "effective-profile-unverified"
                ),
            ):
                sample(value)

    def test_exact_native_selectors_deny_ambient_inputs(self):
        password = "synthetic-service-only"
        expected = profile.supervisor._environment(self.scope, password)

        def raw(values):
            return b"".join(
                os.fsencode(f"{key}={value}") + b"\0" for key, value in values
            )

        pairs = tuple(expected.items())
        profile._check_environment(raw(reversed(pairs)), self.scope, password)
        for additions in (
            ("OPENCODE_TEST_HOME", "/synthetic"),
            ("OPENCODE_CONFIG_DIR", "/another"),
            ("OPENCODE_MODELS_PATH", "/alternate"),
            ("OPENAI_API_KEY", "synthetic-should-not-be-read"),
            ("HTTP_PROXY", "http://localhost:9000"),
            ("HOME", _HOME),
        ):
            with (
                self.subTest(name=additions[0]),
                self.assertRaises(profile.ProviderEvidenceRefused),
            ):
                profile._check_environment(
                    raw((*pairs, additions)), self.scope, password
                )


if __name__ == "__main__":
    unittest.main()
