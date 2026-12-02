"""Synthetic guest-namespace metadata and pipe checks, without a native child."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from dataclasses import replace
import os
from pathlib import Path
import select
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_supervisor as supervisor
from oc_box import web_studio_guest_resident_authority as wire
from oc_box import web_studio_guest_static_config as static


class GuestStaticConfigFixture:
    @contextmanager
    def owner(self, cwd="/work/project", *, profile=b"{}\n", populate=None):
        with ExitStack() as stack:
            root = Path(
                stack.enter_context(TemporaryDirectory(prefix="ocb-guest-config-"))
            )
            home = "/home/demo"
            self.root, self.home, self.project = root, root / home[1:], root / cwd[1:]
            store = self.home / ".local/share/opencode"
            config = self.home / ".config/opencode"
            for path in (
                self.project,
                store,
                config,
                self.home / ".local/state",
                self.home / ".cache",
            ):
                path.mkdir(mode=0o700, parents=True)
            (store / prepared._DB).write_bytes(b"SQLite format 3\0".ljust(100, b"\0"))
            (config / prepared._PROFILE).write_bytes(profile)
            if populate is not None:
                populate(root, self.home, self.project)
            self.mount_overrides = {}

            open_fd = prepared._open

            def open_at(stack, name, flags, parent=None):
                if parent is None and name == "/":
                    name = root
                return open_fd(stack, name, flags, parent)

            def mount(fd):
                path = Path(os.readlink(f"/proc/self/fd/{fd}"))
                if path in self.mount_overrides:
                    return self.mount_overrides[path]
                if path.is_relative_to(self.project):
                    return 102
                if path.is_relative_to(self.home):
                    return 101
                return 100

            stack.enter_context(patch.object(prepared, "_open", side_effect=open_at))
            stack.enter_context(patch.object(prepared, "_mount", side_effect=mount))
            stack.enter_context(patch.object(prepared, "_exclusive_resident"))
            self.deadline = monotonic() + 6
            with prepared.pin(cwd, home, deadline=self.deadline, guest=True) as pins:
                scope = prepared.PreparedScope(
                    ("1" * 32, "2" * 64, "2026-03-04T05:06:07Z", "3" * 32),
                    b"s" * 16,
                    cwd,
                    home,
                    pins.evidence,
                )

            def pipe():
                r, w = os.pipe()
                return tuple(
                    stack.enter_context(os.fdopen(fd, mode, buffering=0))
                    for fd, mode in ((r, "rb"), (w, "wb"))
                )

            guest_in, self.host_out = pipe()
            self.host_in, guest_out = pipe()
            authority = wire.GuestAuthority(guest_in, guest_out)
            owner = supervisor._Supervisor(authority, scope)

            def grant():
                self.host_out.write(wire.BOOT + scope.seal)
                for sequence in (1, 2):
                    self.assertTrue(select.select([self.host_in], [], [], 2)[0])
                    self.assertEqual(
                        self.host_in.read(wire.RECORD_SIZE),
                        wire.record(wire.QUERY, wire.STARTUP, scope.seal, sequence),
                    )
                    self.host_out.write(
                        wire.record(wire.GRANT, wire.STARTUP, scope.seal, sequence)
                    )

            with ThreadPoolExecutor(max_workers=1) as peer:
                granted = peer.submit(grant)
                self.assertTrue(authority.begin(deadline=self.deadline))
                owner.profile = stack.enter_context(
                    prepared._adopt_pins(authority, scope, deadline=self.deadline)
                )
                granted.result(timeout=2)
            yield owner


class GuestStaticConfigTests(GuestStaticConfigFixture, unittest.TestCase):
    def observe(self, owner):
        return static.pin_guest_ancestors(owner, deadline=self.deadline)

    def test_guest_parents_only_with_real_metadata_and_no_new_grant_or_content_read(
        self,
    ):
        with self.owner("/home/demo/groups/project") as owner:
            # The complementary host observation covers the home and project
            # mount, not the namespace's /home and / inspected here.
            for path in (self.home, self.project.parent, self.project):
                (path / "opencode.json").write_text("synthetic: not this check's scope")
            with (
                patch.object(prepared, "_read", side_effect=AssertionError),
                patch.object(os, "scandir", side_effect=AssertionError),
                self.observe(owner) as snapshot,
            ):
                snapshot.check(deadline=self.deadline)
                self.assertFalse(select.select([self.host_in], [], [], 0)[0])
            with self.assertRaises(static.GuestStaticConfigRefusal):
                snapshot.check(deadline=self.deadline)
            (self.root / "home/config.json").touch()
            with (
                self.assertRaises(static.GuestStaticConfigRefusal),
                self.observe(owner),
            ):
                self.fail("A competing guest-only parent of the home was accepted.")

    def test_guest_config_names_refuse_files_links_directories_and_fifos(self):
        with self.owner() as owner:
            for path, create, remove in (
                (
                    self.root / "opencode.json",
                    lambda p: p.write_text("synthetic sentinel"),
                    Path.unlink,
                ),
                (
                    self.project.parent / ".opencode",
                    lambda p: p.symlink_to("missing"),
                    Path.unlink,
                ),
                (self.project.parent / "config.json", Path.mkdir, Path.rmdir),
                (self.project.parent / "opencode.jsonc", os.mkfifo, Path.unlink),
            ):
                with self.subTest(name=path.name):
                    create(path)
                    with (
                        patch.object(prepared, "_read", side_effect=AssertionError),
                        self.assertRaises(static.GuestStaticConfigRefusal) as refused,
                        self.observe(owner),
                    ):
                        self.fail("A guest config competitor was accepted.")
                    self.assertNotIn(str(path), str(refused.exception))
                    self.assertNotIn("synthetic sentinel", str(refused.exception))
                    remove(path)

    def test_mount_or_unsafe_ancestor_refuses(self):
        with self.owner() as owner:
            ancestor = self.project.parent
            self.mount_overrides[ancestor] = 105
            with (
                self.assertRaises(static.GuestStaticConfigRefusal),
                self.observe(owner),
            ):
                self.fail("An extra ancestor mount was accepted.")
            self.mount_overrides.clear()
            ancestor.chmod(0o777)
            with (
                self.assertRaises(static.GuestStaticConfigRefusal),
                self.observe(owner),
            ):
                self.fail("A writable guest ancestor was accepted.")
            ancestor.chmod(0o755)
            replacement = ancestor.with_name("moved")
            ancestor.rename(replacement)
            # Keep the mock mount ID of the moved inode. The symlink itself,
            # not losing the simulated mount, must be the refusal.
            self.mount_overrides[replacement / self.project.name] = 102
            ancestor.symlink_to(replacement.name, target_is_directory=True)
            with (
                self.assertRaises(static.GuestStaticConfigRefusal),
                self.observe(owner),
            ):
                self.fail("A symlinked guest ancestor was accepted.")

    def test_project_inode_substitution_refuses_even_with_matching_mount_id(self):
        with self.owner() as owner, self.observe(owner) as snapshot:
            original = self.project.with_name("moved-project")
            self.project.rename(original)
            self.mount_overrides[original] = 102
            self.project.mkdir(mode=0o700)
            with self.assertRaises(static.GuestStaticConfigRefusal):
                snapshot.check(deadline=self.deadline)

    def test_bounded_scan_refuses_concurrent_mutation_and_does_not_rebaseline(self):
        with self.owner() as owner:
            with self.observe(owner) as snapshot:
                original = static._absent
                ancestor = self.project.parent

                def mutate(fd, deadline):
                    original(fd, deadline)
                    if os.path.samestat(os.fstat(fd), ancestor.stat()):
                        path = ancestor / "config.json"
                        path.touch()
                        path.unlink()
                        os.utime(ancestor, ns=(0, 0))

                with (
                    patch.object(static, "_absent", side_effect=mutate),
                    self.assertRaises(static.GuestStaticConfigRefusal),
                ):
                    snapshot.check(deadline=self.deadline)
                with self.assertRaises(static.GuestStaticConfigRefusal):
                    snapshot.check(deadline=self.deadline)

    def test_original_pre_spawn_scope_and_quiet_pipes_stay_required(self):
        with self.owner() as owner:
            for flag in ("_fixture", "_attempted"):
                with (
                    self.subTest(flag=flag),
                    patch.object(owner, flag, True),
                    self.assertRaises(static.GuestStaticConfigRefusal),
                    self.observe(owner),
                ):
                    self.fail("A non-ordinary or attempted start was accepted.")
            with self.observe(owner) as snapshot:
                with (
                    patch.object(owner, "_scope", replace(owner._scope)),
                    self.assertRaises(static.GuestStaticConfigRefusal),
                ):
                    snapshot.check(deadline=self.deadline)
                with self.assertRaises(static.GuestStaticConfigRefusal):
                    snapshot.check(deadline=self.deadline)
            with self.observe(owner) as snapshot:
                self.host_out.write(b"x")  # Pending control, never interpreted here.
                with self.assertRaises(static.GuestStaticConfigRefusal):
                    snapshot.check(deadline=self.deadline)
                self.assertEqual(owner.authority._source.read(1), b"x")

    def test_late_check_refuses_before_filesystem_probe(self):
        with self.owner() as owner:
            with (
                patch.object(prepared, "_open", side_effect=AssertionError),
                self.assertRaises(static.GuestStaticConfigRefusal),
                static.pin_guest_ancestors(owner, deadline=monotonic() - 1),
            ):
                self.fail("A late check was accepted.")
