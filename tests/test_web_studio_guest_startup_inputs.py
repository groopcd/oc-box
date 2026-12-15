"""Synthetic, no-spawn checks for the prepared guest's named startup inputs."""

from contextlib import closing, contextmanager, ExitStack
from dataclasses import replace
from hashlib import sha256
import json
import os
import select
import sqlite3
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import private_memory
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_supervisor as supervisor
from oc_box import web_studio_guest_prepared_terminal as terminal
from oc_box import web_studio_guest_startup_inputs as inputs
from test_web_studio_guest_prepared_work import KV_SCHEMA, _session_table
from test_web_studio_guest_static_config import GuestStaticConfigFixture
from tools.studio_installed_fixture import provider_profile as provider


_PASSWORD = "a" * 42 + "A"
_INERT = b'{"automations":false,"plugins":[],"mcp":{"servers":{}},"warming":false}'
_STAGED_REVIEW = prepared.NativeSendReview(
    provider._ROOT, provider._PROVIDER, provider._MODEL
)
_EXECUTABLE = b"synthetic sealed descriptor; never executed"
_CREDENTIAL_SCHEMA = """CREATE TABLE credential (
 id TEXT PRIMARY KEY, label TEXT NOT NULL, integration_id TEXT, value TEXT NOT NULL,
 connector_id TEXT, method_id TEXT, active INTEGER,
 time_created INTEGER NOT NULL, time_updated INTEGER NOT NULL)"""


class GuestStartupInputsTests(GuestStaticConfigFixture, unittest.TestCase):
    @staticmethod
    def _executable(stack, *, sealed=True, content=_EXECUTABLE):
        # Prove binding to the same descriptor metadata and seals. No native
        # binary is loaded or executed by this fixture.
        fd = os.memfd_create(
            "oc-box-resident-native", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        stack.callback(os.close, fd)
        os.write(fd, content)
        os.fchmod(fd, 0o500)
        if sealed:
            private_memory.seal(fd)
        return fd

    @contextmanager
    def startup(
        self,
        cwd="/work/project",
        *,
        profile=_INERT,
        optional_roots=True,
        review=None,
        store_setup=None,
        executable=_EXECUTABLE,
    ):
        def populate(root, home, _project):
            (root / "etc").mkdir()
            if optional_roots:
                (home / ".local/state/opencode/pty").mkdir(parents=True)
                (home / ".cache/opencode/bin").mkdir(parents=True)
            if store_setup is not None:
                (home / ".config/opencode" / prepared._PROFILE).chmod(0o400)
                store_setup(stack, home / ".local/share/opencode", cwd)

        with ExitStack() as stack:
            owner = stack.enter_context(
                self.owner(cwd, profile=profile, populate=populate)
            )
            if review is not None:
                owner._scope = replace(owner._scope, native_send_review=review)
            owner.native = self._executable(stack, content=executable)
            owner._startup_sqlite = prepared._snapshot_sqlite(
                owner.profile, self.deadline
            )
            env = supervisor._environment(owner._scope, _PASSWORD)
            open_fd = prepared._open

            def open_at(held, name, flags, parent=None):
                if parent is None and name == ".":
                    name = self.project
                return open_fd(held, name, flags, parent)

            def location(held, pins, deadline):
                # The canonical-location adapter already has its own procfs
                # tests. Mount IDs and the init namespace/root compare are
                # synthetic here; retain real descriptors for the path walk.
                project, _ = prepared._locations(*pins._paths, guest=True)
                fd = None
                chain = []
                for path in (*reversed(project.parents), project):
                    prepared._budget(deadline)
                    fd = prepared._open(
                        held, path.name if fd is not None else "/", inputs._DIR, fd
                    )
                    chain.append((fd, prepared._mount(fd)))
                return "synthetic-namespace", chain

            stack.enter_context(patch.object(prepared, "_open", side_effect=open_at))
            stack.enter_context(
                patch.object(prepared, "_canonical_location", side_effect=location)
            )
            stack.enter_context(patch.object(os, "getcwd", return_value=cwd))
            yield owner, env

    def pin(self, owner, env, *, staged_send=False):
        return inputs.pin_startup_inputs(
            owner, env=env, deadline=self.deadline, staged_send=staged_send
        )

    @contextmanager
    def placed_startup(self, owner, env, *, root=provider._ROOT):
        # Reuse the original prepared facts and exercise the real input
        # scanner. The detached loader/cache placement is synthetic here.
        placed = terminal._PlacedSupervisor(owner.authority, owner._scope)
        placed._scope = replace(
            placed._scope, terminal_intent=prepared.TerminalIntent(root)
        )
        placed.profile, placed.native = owner.profile, owner.native
        placed._startup_sqlite = owner._startup_sqlite
        view = object.__new__(inputs.shell_view._ShellView)
        cache = object.__new__(inputs.shell_view._BunCache)
        local = object.__new__(inputs.sibling._LocalSibling)
        view._profile = local._profile = owner.profile
        daemon = "/usr/lib/x86_64-linux-gnu/oc-box-opencode-pty"
        config = env | {
            "BUN_TMPDIR": "/run/oc-box-studio-bun",
            "OPENCODE_PTY_BIN": daemon,
        }
        selected = inputs.shell_view._PlacedSharedELFs(placed.native, daemon)
        with (
            patch.object(
                type(view), "shared_executables", return_value=selected
            ) as executables,
            patch.object(type(cache), "check_placed", return_value=cache),
            patch.object(type(local), "census", return_value=local),
        ):
            yield placed, (placed, view, cache, local), config, executables

    def placed_pin(self, selection, env, *, password=_PASSWORD):
        return inputs.pin_placed_startup_inputs(
            *selection, env=env, password=password, deadline=self.deadline
        )

    def placed_spawn_args(self, owner, env):
        return {
            "argv": (
                inputs.resident.NATIVE,
                *inputs.resident.startup._ARGS,
            ),
            "native_fd": owner.native,
            "cwd": owner._scope.cwd,
            "home": owner._scope.home,
            "env": env,
            "deadline": self.deadline,
        }

    @contextmanager
    def send_startup(
        self,
        *,
        profile=provider._CONFIG_BYTES,
        review=_STAGED_REVIEW,
        executable=_EXECUTABLE,
        change=None,
        corrupt_wal=False,
    ):
        def setup(stack, store, cwd):
            main, wal, _ = (store / name for name in prepared._SQLITE)
            main.unlink()
            db = stack.enter_context(closing(sqlite3.connect(main)))
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            db.execute("PRAGMA wal_autocheckpoint=0")
            for schema in (_CREDENTIAL_SCHEMA, KV_SCHEMA, _session_table()):
                db.execute(schema)
            db.execute(
                "INSERT INTO session_v2 (id, directory, path, agent, model)"
                " VALUES (?, ?, '', 'build', ?)",
                (provider._ROOT, cwd, json.dumps(provider._MODEL_REF)),
            )
            db.commit()
            self.assertEqual(
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone(), (0, 0, 0)
            )
            checkpoint = main.read_bytes()
            db.execute("INSERT INTO kv VALUES ('fixture:idle', '{}', 0, 0)")
            if change is not None:
                db.execute(change)
            db.commit()
            self.assertEqual(main.read_bytes(), checkpoint)
            self.assertGreater(wal.stat().st_size, 0)
            if corrupt_wal:
                data = wal.read_bytes()
                wal.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))

        # Substitute only the expected executable digest. The real check reads
        # and verifies the sealed fd; profile bytes and review are not patched.
        digest = sha256(_EXECUTABLE).hexdigest()
        with (
            patch.object(inputs, "_SEND_NATIVE_SHA256", digest),
            patch.object(inputs.resident, "_SHA256", digest),
            self.startup(
                profile=profile,
                review=review,
                store_setup=setup,
                executable=executable,
            ) as staged,
        ):
            yield staged

    def test_exact_staged_send_inputs_recheck_without_native_or_source_writes(self):
        with self.send_startup() as (owner, env):
            store = self.home / ".local/share/opencode"
            files = [store / name for name in prepared._SQLITE]
            before = [path.stat() for path in files]
            original_connect = sqlite3.connect
            with (
                patch.object(sqlite3, "connect", wraps=original_connect) as connect,
                patch.object(prepared, "_read", side_effect=AssertionError),
                patch.object(owner.authority, "_ask", side_effect=AssertionError),
            ):
                with self.assertRaises(inputs.StartupInputsRefusal):
                    with self.pin(owner, env):
                        self.fail("The inert observer accepted a staged Send profile.")
                with self.pin(owner, env, staged_send=True) as observation:
                    observation.check_before_spawn(env=env, deadline=self.deadline)
            calls = [call.args for call in connect.call_args_list]
            if hasattr(sqlite3.Connection, "deserialize"):
                self.assertEqual(calls, [(":memory:",)] * 2)
            else:
                self.assertEqual(len(calls), 4)
                self.assertEqual(calls[0], (":memory:",))
                self.assertTrue(
                    calls[1][0].startswith("file:/dev/shm/ocb-sq-")
                    and calls[1][0].endswith("/image.db?mode=ro&immutable=1&nofollow=1")
                )
                self.assertEqual(calls[2], (":memory:",))
                self.assertTrue(
                    calls[3][0].startswith("file:/dev/shm/ocb-sq-")
                    and calls[3][0].endswith("/image.db?mode=ro&immutable=1&nofollow=1")
                )
            after = [path.stat() for path in files]
            self.assertEqual(after, before)
            self.assertEqual(
                [item.st_atime_ns for item in after],
                [item.st_atime_ns for item in before],
            )
            self.assertFalse(select.select([self.host_in], [], [], 0)[0])

    def test_placed_policy_rechecks_exact_exec_inputs_once_without_grant(self):
        with (
            self.send_startup() as (owner, env),
            self.placed_startup(owner, env) as (placed, selection, stock, executable),
            patch.object(owner.authority, "_ask", side_effect=AssertionError),
        ):
            # The Terminal extension must not become an option on the
            # original staged Send observer or accept the ordinary owner.
            with (
                self.assertRaises(inputs.StartupInputsRefusal),
                self.pin(owner, stock, staged_send=True),
            ):
                self.fail("The ordinary observer accepted Terminal selectors.")
            with (
                self.assertRaises(inputs.StartupInputsRefusal),
                self.placed_pin((owner, *selection[1:]), stock),
            ):
                self.fail("The Terminal observer accepted an ordinary owner.")
            exec_inputs = self.placed_spawn_args(placed, stock)
            with self.placed_pin(selection, stock) as guard:
                self.assertIsNone(guard.check_before_spawn(**exec_inputs))
                self.assertIsNone(guard._password)
                self.assertGreaterEqual(executable.call_count, 4)
                self.assertFalse(select.select([self.host_in], [], [], 0)[0])
                with self.assertRaises(inputs.StartupInputsRefusal):
                    guard.check_before_spawn(**exec_inputs)
            with (
                self.assertRaises(inputs.StartupInputsRefusal),
                self.placed_pin(selection, stock),
            ):
                self.fail("Rebased a second observer on the same prepared claim.")

    def test_placed_policy_refuses_unknown_or_changed_startup_inputs(self):
        for change in (
            {"PATH": "/synthetic"},
            {"LD_PRELOAD": "/synthetic"},
            {"OPENAI_API_KEY": "synthetic"},
            {"OPENCODE_CONFIG_CONTENT": "{}"},
            {"OPENCODE_CONFIG": "/synthetic"},
            {"HOME": "/synthetic"},
            {"PWD": "/synthetic"},
            {"BUN_TMPDIR": "/synthetic"},
            {"OPENCODE_PTY_BIN": "/synthetic"},
            {"OPENCODE_PASSWORD": "b" * 42 + "A"},
        ):
            with (
                self.subTest(key=next(iter(change))),
                self.send_startup() as (owner, env),
                self.placed_startup(owner, env) as (_, selection, stock, _),
                self.assertRaises(inputs.StartupInputsRefusal),
                self.placed_pin(selection, stock | change),
            ):
                self.fail("The Terminal observer accepted unreviewed input.")
        for key in ("BUN_TMPDIR", "OPENCODE_PTY_BIN"):
            with (
                self.subTest(absent=key),
                self.send_startup() as (owner, env),
                self.placed_startup(owner, env) as (_, selection, stock, _),
            ):
                del stock[key]
                with (
                    self.assertRaises(inputs.StartupInputsRefusal),
                    self.placed_pin(selection, stock),
                ):
                    self.fail("A required Terminal selector was missing.")

    def test_placed_policy_refuses_unproved_review_and_managed_input(self):
        for review in (None, replace(_STAGED_REVIEW, provider_id="other")):
            with (
                self.subTest(review=review),
                self.send_startup(review=review) as (owner, env),
                self.placed_startup(owner, env) as (_, selection, stock, _),
                self.assertRaises(inputs.StartupInputsRefusal),
                self.placed_pin(selection, stock),
            ):
                self.fail("Accepted an unproved provider review.")
        with (
            self.send_startup() as (owner, env),
            self.placed_startup(owner, env, root="sesOther") as (
                _,
                selection,
                stock,
                _,
            ),
            self.assertRaises(inputs.StartupInputsRefusal),
            self.placed_pin(selection, stock),
        ):
            self.fail("Accepted an unrelated Terminal root.")
        for name in ("opencode", "ld.so.preload"):
            with (
                self.subTest(name=name),
                self.send_startup() as (owner, env),
                self.placed_startup(owner, env) as (_, selection, stock, _),
            ):
                path = self.root / "etc" / name
                path.symlink_to("missing")
                with (
                    self.assertRaises(inputs.StartupInputsRefusal),
                    self.placed_pin(selection, stock),
                ):
                    self.fail("Accepted a competing original managed input.")

    def test_placed_policy_cannot_rebase_or_retry_a_changed_exec(self):
        for change in (
            "argv",
            "native_fd",
            "cwd",
            "home",
            "env",
            "scope",
            "daemon",
            "managed",
        ):
            with (
                self.subTest(change=change),
                self.send_startup() as (owner, env),
                self.placed_startup(owner, env) as (
                    placed,
                    selection,
                    stock,
                    executable,
                ),
                self.placed_pin(selection, stock) as guard,
            ):
                arguments = self.placed_spawn_args(placed, stock)
                if change in ("cwd", "home"):
                    arguments[change] = "/synthetic"
                elif change == "argv":
                    arguments["argv"] += ("--synthetic",)
                elif change == "native_fd":
                    arguments["native_fd"] = placed.native + 1
                elif change == "env":
                    arguments["env"] = stock.copy()
                elif change == "scope":
                    placed._scope = replace(placed._scope)
                elif change == "daemon":
                    executable.return_value = executable.return_value._replace(
                        daemon_path="/synthetic"
                    )
                else:
                    (self.root / "etc/opencode").mkdir()
                with self.assertRaises(inputs.StartupInputsRefusal):
                    guard.check_before_spawn(**arguments)
                with self.assertRaises(inputs.StartupInputsRefusal):
                    guard.check_before_spawn(**self.placed_spawn_args(placed, stock))

    def test_staged_send_refuses_changed_profile_review_or_sealed_image(self):
        for change in (
            {"profile": provider._CONFIG_BYTES + b"\n"},
            {"profile": provider._CONFIG_BYTES.replace(b":38971", b":38972")},
            {
                "profile": provider._CONFIG_BYTES.replace(
                    b"openai-compatible", b"openai"
                )
            },
            {"review": None},
            {"review": replace(_STAGED_REVIEW, root="ses_another_root")},
            {"review": replace(_STAGED_REVIEW, model_id="other")},
            {"executable": b"different contents in a correctly sealed memfd"},
        ):
            with (
                self.subTest(change=change),
                self.send_startup(**change) as (owner, env),
            ):
                with self.assertRaisesRegex(
                    inputs.StartupInputsRefusal, "^The existing Studio"
                ):
                    with self.pin(owner, env, staged_send=True):
                        self.fail("Accepted an unreviewed staged Send input.")

    def test_staged_send_uses_committed_wal_for_root_credentials_and_cache(self):
        with (
            self.send_startup(change="UPDATE session_v2 SET path = NULL") as (
                owner,
                env,
            ),
            self.pin(owner, env, staged_send=True) as observation,
        ):
            observation.check_before_spawn(env=env, deadline=self.deadline)

        for label, change in (
            (
                "credential",
                "INSERT INTO credential VALUES ('hidden', '', NULL, '', NULL, NULL, 0, 0, 0)",
            ),
            ("catalog", "INSERT INTO kv VALUES ('models-dev:v3:catalog', '{}', 0, 0)"),
            ("well-known", "INSERT INTO kv VALUES ('wellknown:sources', '{}', 0, 0)"),
            ("unknown key", "INSERT INTO kv VALUES (X'01', '{}', 0, 0)"),
            ("child", "UPDATE session_v2 SET parent_id = 'ses_parent'"),
            ("location", "UPDATE session_v2 SET directory = '/foreign'"),
            ("subpath", "UPDATE session_v2 SET path = 'nested'"),
            ("blob path", "UPDATE session_v2 SET path = X''"),
            (
                "model",
                "UPDATE session_v2 SET model = json_set(model, '$.variant', 'other')",
            ),
            ("malformed model", "UPDATE session_v2 SET model = 'not-json'"),
        ):
            with (
                self.subTest(label=label),
                self.send_startup(change=change) as (owner, env),
                self.assertRaises(inputs.StartupInputsRefusal),
                self.pin(owner, env, staged_send=True),
            ):
                self.fail("Accepted an unqualified committed WAL projection.")

        with (
            self.send_startup(corrupt_wal=True) as (owner, env),
            self.assertRaises(inputs.StartupInputsRefusal),
            self.pin(owner, env, staged_send=True),
        ):
            self.fail("Fell back to the checkpoint after a bad WAL.")

    def test_staged_send_refuses_a_mismatched_spawn_snapshot_on_the_same_pins(self):
        with self.send_startup() as (owner, env):
            proof = owner._startup_sqlite
            owner._startup_sqlite = replace(
                proof, digests=(proof.digests[0], b"x" * 32, proof.digests[2])
            )
            with (
                patch.object(sqlite3, "connect", side_effect=AssertionError),
                self.assertRaises(inputs.StartupInputsRefusal),
                self.pin(owner, env, staged_send=True),
            ):
                self.fail("Projected bytes from a different spawn snapshot.")

    def test_inert_profile_rechecks_original_nested_roots_and_does_not_change_files(
        self,
    ):
        for profile, optional in ((b"{}\n", False), (_INERT, True)):
            with (
                self.subTest(profile=profile),
                self.startup(
                    "/home/demo/group/project", profile=profile, optional_roots=optional
                ) as (owner, env),
            ):
                config = self.home / ".config/opencode"
                os.utime(config, ns=(1, config.stat().st_mtime_ns))
                paths = [config, config / prepared._PROFILE]
                if optional:
                    pty = self.home / ".local/state/opencode/pty"
                    os.utime(pty, ns=(1, pty.stat().st_mtime_ns))
                    paths.append(pty)
                self._check_atime(owner, env, paths)
                self.assertFalse(select.select([self.host_in], [], [], 0)[0])

    def _check_atime(self, owner, env, paths):
        original_env = env.copy()
        original = tuple(path.stat() for path in paths)
        with (
            patch.object(prepared, "_read", side_effect=AssertionError),
            patch.object(owner.authority, "_ask", side_effect=AssertionError),
            self.pin(owner, env) as guard,
        ):
            guard.check_before_spawn(env=env, deadline=self.deadline)
        self.assertEqual(tuple(path.stat() for path in paths), original)
        self.assertEqual(
            tuple(path.stat().st_atime_ns for path in paths),
            tuple(item.st_atime_ns for item in original),
        )
        self.assertEqual(original_env, env)
        with self.assertRaises(inputs.StartupInputsRefusal):
            guard.check_before_spawn(env=env, deadline=self.deadline)

    def test_refuses_named_competitors_in_original_scope_before_opening_them(self):
        with self.startup() as (owner, env):
            locals_ = (
                self.root / "opencode.jsonc",
                self.root / "home/.opencode",
                self.project.parent / ".agents",
                self.project / ".env.local",
                self.home / ".claude",
                self.home / ".mcp.json",
                self.home / ".bashrc",
                self.home / ".config/opencode/project",
                self.home / ".config/opencode/plugins",
                self.home / ".local/share/opencode/auth.json",
                self.home / ".local/share/opencode/opencode.db",
                self.home / ".local/state/opencode/service-extra.json",
                self.home / ".local/state/opencode/pty/synthetic-daemon",
                self.home / ".cache/opencode/bin/bash",
                self.root / "etc/opencode",
                self.root / "etc/ld.so.preload",
            )
            for path in locals_:
                with self.subTest(name=path.name):
                    path.symlink_to("missing")
                    try:
                        with self.assertRaises(inputs.StartupInputsRefusal) as refusal:
                            with self.pin(owner, env):
                                self.fail("A competing startup input was accepted.")
                        self.assertNotIn(str(path), str(refusal.exception))
                    finally:
                        path.unlink()

    def test_refuses_unknown_profile_syntax_and_configuration_without_rewrite(self):
        for profile in (
            b'{"plugins":["unknown-plugin"]}',
            b'{"mcp":{"servers":{"name":{"type":"local","command":["unknown"]}}}}',
            b'{"providers":{"foreign":{"package":"foreign"}}}',
            b'{"shell":"/foreign/shell"}',
            b'{"update":"{env:UNKNOWN}"}',
            b'{"update":"{file:unknown}"}',
            b'{"warming":false,"warming":false}',
            b'{"mcp":{"servers":{},"servers":{}}}',
            b'{"formatter":0}',
            b'{"formatter":false,}',
            b"{/* JSONC */}",
            b" " * inputs._MAX_PROFILE + b"{}",
        ):
            with (
                self.subTest(profile=profile[:60]),
                self.startup(profile=profile) as (owner, env),
            ):
                with self.assertRaises(inputs.StartupInputsRefusal):
                    with self.pin(owner, env):
                        self.fail("An unaudited configuration was accepted.")
                self.assertEqual(
                    (self.home / ".config/opencode" / prepared._PROFILE).read_bytes(),
                    profile,
                )

    def test_mutation_after_initial_scan_cannot_be_rebased(self):
        with self.startup() as (owner, env), self.pin(owner, env) as guard:
            path = self.home / ".bashrc"
            path.touch()
            with self.assertRaises(inputs.StartupInputsRefusal):
                guard.check_before_spawn(env=env, deadline=self.deadline)
            path.unlink()
            with self.assertRaises(inputs.StartupInputsRefusal):
                guard.check_before_spawn(env=env, deadline=self.deadline)

    def test_removed_home_input_still_refuses_after_restoring_mtime(self):
        with self.startup() as (owner, env), self.pin(owner, env) as guard:
            original = self.home.stat()
            path = self.home / ".bashrc"
            path.touch()
            path.unlink()
            os.utime(self.home, ns=(original.st_atime_ns, original.st_mtime_ns))
            with self.assertRaises(inputs.StartupInputsRefusal):
                guard.check_before_spawn(env=env, deadline=self.deadline)

    def test_mount_or_profile_replacement_refuses_at_recheck(self):
        for change in ("mount", "profile", "store"):
            with self.subTest(change=change), self.startup() as (owner, env):
                with self.pin(owner, env) as guard:
                    if change == "mount":
                        self.mount_overrides[self.home.parent] = 99
                    elif change == "profile":
                        path = self.home / ".config/opencode" / prepared._PROFILE
                        path.rename(path.with_suffix(".old"))
                        path.write_bytes(_INERT)
                    else:
                        path = self.home / ".local/share/opencode" / prepared._DB
                        path.write_bytes(path.read_bytes() + b"unreviewed")
                    with self.assertRaises(inputs.StartupInputsRefusal):
                        guard.check_before_spawn(env=env, deadline=self.deadline)

    def test_refuses_changed_owner_executable_recovery_evidence_or_exec_environment(
        self,
    ):
        for change in (
            "owner",
            "unsealed",
            "executable",
            "recovery",
            "env",
            "replay",
            "late",
        ):
            with (
                self.subTest(change=change),
                self.startup() as (owner, env),
                self.pin(owner, env) as guard,
                ExitStack() as stack,
            ):
                deadline = self.deadline
                if change == "owner":
                    owner._scope = replace(owner._scope)
                elif change in ("unsealed", "executable"):
                    replacement = self._executable(stack, sealed=change == "executable")
                    os.dup2(replacement, owner.native, inheritable=False)
                elif change == "recovery":
                    owner._startup_sqlite = replace(owner._startup_sqlite)
                elif change == "env":
                    env["BASH_ENV"] = "synthetic"
                elif change == "replay":
                    env = env.copy()
                else:
                    deadline = monotonic() - 1
                with self.assertRaises(inputs.StartupInputsRefusal):
                    guard.check_before_spawn(env=env, deadline=deadline)
