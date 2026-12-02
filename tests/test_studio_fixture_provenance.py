"""Fixture provenance cases with synthetic bytes and no installed exercise."""

import hashlib
from importlib import import_module
from importlib.util import module_from_spec
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import exercise_studio_installed_podman as exercise
from tools import run_studio_external_acceptance as runner


def _digest(data):
    return hashlib.sha256(data).hexdigest()


class FixtureProvenanceCases(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name).resolve()
        self.source = self.root / "source"
        (self.source / "tests").mkdir(parents=True)
        self.copies = self.root / "batch/inputs/provider-fixtures"
        self.copies.parent.mkdir(parents=True)
        self.blobs = {
            "tests/" + name: f"chosen = {name!r}\n".encode()
            for name in runner._PROVIDER_DONORS
        }
        for path, data in self.blobs.items():
            (self.source / path).write_bytes(data)
        (self.source / "tests/unrelated.py").write_bytes(b"unexpected = True\n")
        self.modes = {}

    def git(self, operation, *args):
        if operation == "ls-tree":
            self.assertEqual(
                args,
                (
                    "-z",
                    "HEAD",
                    "--",
                    *("tests/" + name for name in runner._PROVIDER_DONORS),
                ),
            )
            return b"".join(
                f"{self.modes.get(name, '100644')} blob {'a' * 40}\t{name}\0".encode()
                for name in args[3:]
                if name in self.blobs
            )
        self.assertEqual(operation, "show")
        self.assertEqual(len(args), 1)
        prefix, name = args[0].split(":", 1)
        self.assertEqual(prefix, "HEAD")
        return self.blobs[name]

    def test_exact_four_git_blobs_copied_with_closed_private_inventory(self):
        pins = runner.copy_provider_inputs(self.git, self.source, self.copies)
        self.assertEqual(
            pins, {Path(path).name: _digest(data) for path, data in self.blobs.items()}
        )
        self.assertEqual({path.name for path in self.copies.iterdir()}, pins.keys())
        runner.check_provider_inputs(self.git, self.source, self.copies, pins)
        (self.copies / "unrelated.py").write_bytes(b"raise RuntimeError\n")
        with self.assertRaises(runner.Refused):
            runner.check_provider_inputs(self.git, self.source, self.copies, pins)

    def test_git_mode_or_missing_blob_prevents_copy(self):
        name = "tests/" + runner._PROVIDER_DONORS[-1]
        self.modes[name] = "120000"
        with self.assertRaises(runner.Refused):
            runner.copy_provider_inputs(self.git, self.source, self.copies)
        del self.blobs[name]  # Leave the original worktree file in place.
        with self.assertRaises(runner.Refused):
            runner.copy_provider_inputs(self.git, self.source, self.copies)
        self.assertFalse(self.copies.exists())

    def test_matching_hash_cannot_replace_git_source_or_justify_symlink_copy(self):
        pins = runner.copy_provider_inputs(self.git, self.source, self.copies)
        name = runner._PROVIDER_DONORS[0]
        path = self.copies / name
        path.unlink()
        path.symlink_to(self.source / "tests" / name)
        with self.assertRaises(runner.Refused):
            runner.check_provider_inputs(self.git, self.source, self.copies, pins)
        path.unlink()
        altered = b"raise RuntimeError('unreviewed')\n"
        path.write_bytes(altered)
        path.chmod(0o400)
        (self.source / "tests" / name).write_bytes(altered)
        pins[name] = _digest(altered)
        with self.assertRaises(runner.Refused):
            runner.check_provider_inputs(self.git, self.source, self.copies, pins)

    def loader(self):
        donors = runner.copy_provider_inputs(self.git, self.source, self.copies)
        fixture_dir = self.copies.parent / "live-fixtures"
        fixture_dir.mkdir()
        helper = fixture_dir / "helper.py"
        fixture_code = b"chosen = 'fixture'\n"
        helper.write_bytes(fixture_code)
        helper.chmod(0o400)
        site = self.root / "installation/site-packages"
        package = site / "oc_box"
        package.mkdir(parents=True)
        installed = {
            "__init__.py": b"chosen = 'package'\n",
            "leaf.py": b"chosen = 'installed'\n",
        }
        for name, data in installed.items():
            file = package / name
            file.write_bytes(data)
            file.chmod(0o600)
        standard = self.root / "stdlib"
        (standard / "lib-dynload").mkdir(parents=True)
        return exercise._FixtureImports(
            SimpleNamespace(
                runner=runner,
                site=site,
                args=SimpleNamespace(
                    batch=self.copies.parents[1], fixture_dir=fixture_dir
                ),
                receipt={
                    "exercise_provider_donors_sha256": donors,
                    "exercise_fixtures_sha256": {helper.name: _digest(fixture_code)},
                    "installation_package_sha256": {
                        name: _digest(data) for name, data in installed.items()
                    },
                },
            ),
            standard,
        )

    def test_modules_execute_only_the_closed_pinned_bytes(self):
        loader = self.loader()
        for name, value in (
            *((Path(name).stem, name) for name in runner._PROVIDER_DONORS),
            ("oc_box.leaf", "installed"),
            (exercise._FIXTURE_PACKAGE + ".helper", "fixture"),
        ):
            with self.subTest(name=name):
                module = module_from_spec(loader.find_spec(name))
                loader.exec_module(module)
                self.assertEqual(module.chosen, value)
                self.assertNotIn(str(self.source), module.__file__)
        for name in (
            "tests.studio_fixture_provider",
            "studio_unreviewed",
            "oc_box.missing",
            exercise._FIXTURE_PACKAGE + ".missing",
        ):
            with self.subTest(name=name), self.assertRaises(ImportError):
                loader.find_spec(name)
        with self.assertRaises(ImportError):
            loader.find_spec("studio_fixture_provider", target=object())

    def test_installed_module_cannot_follow_even_a_digest_matching_symlink(self):
        loader = self.loader()
        spec = loader.find_spec("oc_box.leaf")
        installed = Path(spec.origin)
        outside = self.source / "leaf.py"
        outside.write_bytes(installed.read_bytes())
        installed.unlink()
        installed.symlink_to(outside)
        with self.assertRaises(ValueError):
            loader.exec_module(module_from_spec(spec))

    def test_post_binding_substitution_and_dynamic_ambient_import_refuse(self):
        loader = self.loader()
        spec = loader.find_spec("studio_fixture_provider")
        copy = Path(spec.origin)
        copy.chmod(0o600)
        copy.write_bytes(b"raise RuntimeError('unreviewed bytes executed')\n")
        copy.chmod(0o400)
        with self.assertRaises(runner.Refused):
            loader.exec_module(module_from_spec(spec))
        (self.source / "unreviewed_studio_fixture.py").write_bytes(
            b"raise RuntimeError('ambient module executed')\n"
        )
        with (
            patch.object(sys, "meta_path", [loader]),
            patch.object(sys, "path", [str(self.source)]),
        ):
            with self.assertRaises(ImportError):
                import_module("unreviewed_studio_fixture")
