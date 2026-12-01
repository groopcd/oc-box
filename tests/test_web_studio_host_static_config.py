"""Synthetic host-only provider config refusal; no launcher or native process."""

from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
from unittest.mock import patch

from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_host_static_config as static
from oc_box.web_studio_guest_resident_producer import _PreparedWorkspace
from fixture_context import ContextTestCase


_PROFILE = b'{"update":"disable"}\n'
_REVIEWED = sha256(_PROFILE).digest()


class HostStaticConfigTests(ContextTestCase):
    def setUp(self):
        root = Path(self.enter_context(TemporaryDirectory(prefix="ocb-studio-static-")))
        self.home = root / "volume"
        self.project = root / "workspace" / "project"
        self.ancestor = self.home / "projects" / "tree"
        self.underlay = self.ancestor / "example"
        store = self.home / ".local/share/opencode"
        self.profile = self.home / ".config/opencode/oc-box-profile.json"
        for directory in (
            self.project,
            self.underlay,
            store,
            self.profile.parent,
            self.home / ".cache",
            self.home / ".local/state",
        ):
            directory.mkdir(parents=True, mode=0o700)
        self.profile.write_bytes(_PROFILE)
        # Prepared profile pins only check the header here; no SQLite is run.
        (store / prepared._DB).write_bytes(b"SQLite format 3\0".ljust(100, b"\0"))
        target = SimpleNamespace(
            workspace_id="fixture-workspace",
            container_id="container",
            started_at="started",
            generation="generation",
        )
        self.foreground = True
        self.owner = SimpleNamespace(
            _plan=SimpleNamespace(
                target=target, seal=b"f" * 32, native_send_review=None
            ),
            _foreground=lambda: self.foreground,
        )

    @contextmanager
    def fixture(self, *, cwd="/home/demo/projects/tree/example", home="/home/demo"):
        with prepared.pin(
            str(self.project), str(self.home), deadline=monotonic() + 5
        ) as pins:
            signature = str(self.project), cwd, str(self.home), home
            held = _PreparedWorkspace(self.owner, (signature, None), pins)
            try:
                yield held
            finally:
                held._current = False

    def observe(self, held, digest=_REVIEWED, deadline=None):
        return static.pin_host_config(
            held,
            reviewed_profile_digest=digest,
            deadline=monotonic() + 5 if deadline is None else deadline,
        )

    def test_namespace_ancestor_split_and_no_config_byte_read(self):
        # These filesystem parents/underlays are not visible as guest paths.
        (self.project.parent / "opencode.json").write_text("unmounted host parent")
        (self.underlay / "opencode.json").write_text("hidden home underlay")
        with self.fixture() as workspace:
            with patch.object(prepared, "_read", side_effect=AssertionError):
                with self.observe(workspace) as held:
                    self.assertEqual(
                        held.guest_only_ancestors,
                        (PurePosixPath("/home"), PurePosixPath("/")),
                    )
                    held.check(deadline=monotonic() + 5)
        with self.assertRaises(static.StaticConfigRefusal):
            held.check(deadline=monotonic() + 5)
        with self.fixture(cwd="/work/example") as workspace:
            with self.observe(workspace) as held:
                self.assertEqual(
                    held.guest_only_ancestors,
                    (PurePosixPath("/work"), PurePosixPath("/")),
                )

    def test_known_competitors_refuse_without_interpreting_entry_type_or_bytes(self):
        targets = (
            (self.project / "opencode.jsonc", lambda path: os.mkfifo(path, 0o600)),
            (
                self.ancestor / ".opencode",
                lambda path: path.symlink_to("not-present", target_is_directory=True),
            ),
            (self.home / "opencode.json", lambda path: path.write_text("invalid JSON")),
            (
                self.profile.parent / "oc-box-v1-provider-config.json",
                lambda path: path.write_text("private sentinel"),
            ),
            (self.profile.parent / "config.json", lambda path: path.write_text("{}")),
        )
        with self.fixture() as workspace:
            for path, create in targets:
                with self.subTest(name=path.name):
                    create(path)
                    with patch.object(prepared, "_read", side_effect=AssertionError):
                        with self.assertRaises(static.StaticConfigRefusal) as result:
                            with self.observe(workspace):
                                self.fail("A competing static source was accepted.")
                    self.assertNotIn(str(path), str(result.exception))
                    self.assertNotIn("private sentinel", str(result.exception))
                    path.unlink()

    def test_review_digest_binding_depth_and_deadline_refuse(self):
        with self.fixture() as workspace:
            scope = workspace._scope
            for selected, digest, deadline in (
                (scope, b"x" * 32, None),
                (scope, _REVIEWED.hex(), None),
                (replace(scope, evidence=replace(scope.evidence)), _REVIEWED, None),
                (replace(scope, cwd="/outside"), _REVIEWED, None),
                (scope, _REVIEWED, monotonic() - 1),
            ):
                with self.subTest(cwd=selected.cwd, digest_type=type(digest)):
                    workspace._scope = selected
                    with self.assertRaises(static.StaticConfigRefusal):
                        with self.observe(workspace, digest, deadline):
                            self.fail("Invalid or late prepared input was accepted.")
        with (
            self.fixture(cwd="/work/" + "/".join(["p"] * 64)) as workspace,
            self.assertRaises(static.StaticConfigRefusal),
        ):
            with self.observe(workspace):
                self.fail("An overdeep guest path was accepted.")

    def test_same_bytes_replacement_before_observation_refuses(self):
        with self.fixture() as workspace:
            replacement = self.profile.with_suffix(".new")
            replacement.write_bytes(_PROFILE)
            replacement.replace(self.profile)
            with self.assertRaises(static.StaticConfigRefusal):
                with self.observe(workspace):
                    self.fail("Matched bytes cannot substitute a prepared file.")

    def test_ancestor_substitution_refuses_and_cannot_rebaseline(self):
        with self.fixture() as workspace:
            with self.observe(workspace) as held:
                original = self.ancestor.with_name("original")
                self.ancestor.rename(original)
                self.ancestor.mkdir(mode=0o700)
                with self.assertRaises(static.StaticConfigRefusal):
                    held.check(deadline=monotonic() + 5)
                self.ancestor.rmdir()
                original.rename(self.ancestor)
                with self.assertRaises(static.StaticConfigRefusal):
                    held.check(deadline=monotonic() + 5)

    def test_loss_of_prepared_foreground_refuses_recheck(self):
        with self.fixture() as workspace:
            with self.observe(workspace) as held:
                self.foreground = False
                with self.assertRaises(static.StaticConfigRefusal):
                    held.check(deadline=monotonic() + 5)
                self.foreground = True
                with self.assertRaises(static.StaticConfigRefusal):
                    held.check(deadline=monotonic() + 5)

    def test_competitor_appearing_and_disappearing_during_scan_refuses(self):
        original = static._absent

        def mutate(fd, names, deadline):
            original(fd, names, deadline)
            if os.path.samestat(os.fstat(fd), self.project.stat()):
                transient = self.project / "opencode.json"
                transient.touch()
                transient.unlink()
                os.utime(self.project, ns=(0, 0))

        with self.fixture() as workspace:
            with (
                patch.object(static, "_absent", side_effect=mutate),
                self.assertRaises(static.StaticConfigRefusal),
            ):
                with self.observe(workspace):
                    self.fail("Mutation within the metadata snapshot was accepted.")
