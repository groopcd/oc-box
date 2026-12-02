"""Synthetic, no-spawn checks for the prepared guest's named startup inputs."""

from contextlib import contextmanager, ExitStack
from dataclasses import replace
import os
import select
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import private_memory
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_supervisor as supervisor
from oc_box import web_studio_guest_startup_inputs as inputs
from test_web_studio_guest_static_config import GuestStaticConfigFixture


_PASSWORD = "a" * 42 + "A"
_INERT = b'{"automations":false,"plugins":[],"mcp":{"servers":{}},"warming":false}'


class GuestStartupInputsTests(GuestStaticConfigFixture, unittest.TestCase):
    @staticmethod
    def _executable(stack, *, sealed=True):
        # Prove binding to the same descriptor metadata and seals. No native
        # binary is loaded or executed by this fixture.
        fd = os.memfd_create(
            "oc-box-resident-native", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        stack.callback(os.close, fd)
        os.fchmod(fd, 0o500)
        if sealed:
            private_memory.seal(fd)
        return fd

    @contextmanager
    def startup(self, cwd="/work/project", *, profile=_INERT, optional_roots=True):
        def populate(root, home, _project):
            (root / "etc").mkdir()
            if optional_roots:
                (home / ".local/state/opencode/pty").mkdir(parents=True)
                (home / ".cache/opencode/bin").mkdir(parents=True)

        with (
            self.owner(cwd, profile=profile, populate=populate) as owner,
            ExitStack() as stack,
        ):
            owner.native = self._executable(stack)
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

    def pin(self, owner, env):
        return inputs.pin_startup_inputs(owner, env=env, deadline=self.deadline)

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
