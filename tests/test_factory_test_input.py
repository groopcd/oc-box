import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from oc_box import factory_edit, factory_native, factory_test_input


SOURCE_PATH = "src/fixture.py"
SOURCE = b"value = 1\n"
REPLACEMENT = 'value = "café"\n'


@unittest.skipUnless(
    shutil.which("git"), "Git is required for the Factory archive fixture"
)
class TestInputTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name).resolve()
        self.git("init", "-q", "--template=")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "core.autocrlf", "false")
        self.write(SOURCE_PATH, SOURCE)
        self.worker = factory_native.NativeReview(None, None, {})
        self.worker._project = str(self.repo)
        self.worker._connection = self.worker._pinned_data = {}

        class LocalCommand(list):
            environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}

        def command(_box, _data, _connection, script):
            return LocalCommand((sys.executable, "-I", "-S", "-B", "-c", script))

        for patcher in (
            patch.object(
                factory_native.workspace_service, "history_worker_command", command
            ),
            patch.object(self.worker, "_check"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def git(self, *args):
        return (
            subprocess.check_output(
                ("git", "-C", str(self.repo), *args),
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
            .decode("ascii")
            .strip()
        )

    def write(self, name, data, mode=0o644):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)

    def commit(self):
        self.git("add", "--", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def candidate(
        self, base, *, source=SOURCE, replacement=REPLACEMENT, path=SOURCE_PATH
    ):
        return factory_edit.build_candidate(
            base, path, source, json.dumps({"replacement": replacement})
        )

    def test_archive_has_all_and_only_pinned_regular_files_with_the_sealed_edit(self):
        expected = {
            ".gitattributes": (
                0o644,
                b"*.bin filter=fixture\n* export-ignore\n*.py export-subst\n",
            ),
            ".github/workflows/test.yml": (0o644, b"name: fixture\n"),
            ".gitignore": (0o644, b"local.secret\n"),
            "bin/check": (0o755, b"#!/bin/sh\nexit 0\n"),
            "src-aux/fixture.bin": (0o644, b"\0\xff\r\n"),
        }
        for name, (mode, data) in expected.items():
            self.write(name, data, mode)
        self.write(SOURCE_PATH, SOURCE, 0o755)
        base = self.commit()
        self.write(SOURCE_PATH, b"value = 'later commit'\n")
        self.write("later.py", b"pass\n")
        self.commit()
        self.write(SOURCE_PATH, b"value = 'staged'\n")
        self.git("add", "--", SOURCE_PATH)
        self.write(SOURCE_PATH, b"value = 'dirty'\n")
        self.write(".gitattributes", b"* export-ignore\n")
        self.write("untracked.py", b"pass\n")
        self.write("local.secret", b"ignored fixture\n")
        self.git("config", "filter.fixture.smudge", "/bin/false")
        self.git("config", "filter.fixture.required", "true")
        # A Git command that read the checkout index would reject this fixture.
        self.write(".git/index", b"not an index")

        bundle = self.worker.capture_test_tree(base)
        candidate = self.candidate(base)
        archive_bytes = factory_test_input.build_archive(candidate, bundle)
        self.assertEqual(
            factory_test_input.build_archive(
                candidate, self.worker.capture_test_tree(base)
            ),
            archive_bytes,
        )
        self.assertEqual(archive_bytes[257:265], b"ustar\x0000")
        expected[SOURCE_PATH] = (0o755, REPLACEMENT.encode("utf-8"))
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as archive:
            self.assertEqual(archive.getnames(), sorted(expected))
            for member in archive:
                with self.subTest(path=member.name):
                    self.assertEqual(member.type, tarfile.REGTYPE)
                    self.assertEqual((member.uid, member.gid, member.mtime), (0, 0, 0))
                    self.assertEqual(
                        (member.uname, member.gname, member.pax_headers), ("", "", {})
                    )
                    self.assertEqual(
                        (member.mode, archive.extractfile(member).read()),
                        expected[member.name],
                    )

    def test_snapshot_refuses_committed_python_bytecode(self):
        self.write(SOURCE_PATH, SOURCE)
        for path in (
            "src/uncompiled.pyc",
            "tests/__pycache__/cached-file",
            "src/legacy.pyo",
        ):
            with self.subTest(path=path):
                self.write(path, b"opaque fixture bytes")
                base = self.commit()
                with self.assertRaises(factory_native.NativeError):
                    self.worker.capture_test_tree(base)
                (self.repo / path).unlink()

    def test_archive_refuses_different_replacement_patch_base_path_or_source(self):
        base = self.commit()
        bundle = self.worker.capture_test_tree(base)
        original = self.candidate(base)
        for candidate, category in (
            (replace(original, replacement="value = 2\n"), "candidate"),
            (replace(original, patch="synthetic private patch\n"), "candidate"),
            (replace(original, digest="b" * 64), "candidate"),
            (replace(original, base="b" * 40), "tree"),
            (self.candidate(base, path="missing.py"), "candidate"),
            (self.candidate(base, source=b"value = 0\n"), "candidate"),
        ):
            with (
                self.subTest(category=category),
                self.assertRaises(factory_test_input.TestInputError) as error,
            ):
                factory_test_input.build_archive(candidate, bundle)
            self.assertEqual(error.exception.category, category)
            self.assertNotIn("synthetic private patch", str(error.exception))

    def test_capture_and_archive_refuse_worker_tampering(self):
        self.write("marker.txt", b"fixture-original\n")
        base = self.commit()
        bundle = self.worker.capture_test_tree(base)
        for tampered in (
            bundle.replace(b"fixture-original", b"fixture-injected"),
            bundle.replace(b"marker.txt", b"secret.txt"),
            bundle[:-1],
            bundle + b"unexpected trailing bytes",
        ):
            self.assertNotEqual(tampered, bundle)
            with patch.object(self.worker, "_worker", return_value=tampered):
                with self.assertRaises(factory_native.NativeError) as error:
                    self.worker.capture_test_tree(base)
                self.assertEqual(error.exception.category, "capture-tree")
            with self.assertRaises(factory_test_input.TestInputError) as error:
                factory_test_input.build_archive(self.candidate(base), tampered)
            self.assertEqual(error.exception.category, "tree")
            self.assertNotIn("fixture-injected", str(error.exception))

    def test_size_bound_counts_output_headers_padding_and_replacement_growth(self):
        limit = factory_test_input._ARCHIVE_LIMIT
        usable = limit // tarfile.RECORDSIZE * tarfile.RECORDSIZE
        # One block for the small source, two headers, and two end-of-archive blocks.
        size = usable - 5 * tarfile.BLOCKSIZE
        self.write("large.bin", b"x" * (size + 1))
        with self.assertRaises(factory_native.NativeError) as error:
            self.worker.capture_test_tree(self.commit())
        self.assertEqual(error.exception.category, "capture-tree")

        self.write("large.bin", b"x" * size)
        base = self.commit()
        bundle = self.worker.capture_test_tree(base)
        self.assertEqual(
            len(factory_test_input.build_archive(self.candidate(base), bundle)), usable
        )
        growth = self.candidate(base, replacement="# " + "a" * tarfile.BLOCKSIZE + "\n")
        with self.assertRaises(factory_test_input.TestInputError) as error:
            factory_test_input.build_archive(growth, bundle)
        self.assertEqual(error.exception.category, "size")
