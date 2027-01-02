import base64
import contextlib
import dataclasses
import errno
import fcntl
import functools
import hashlib
import io
import json
import os
import resource
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import unittest.mock
import zlib
from pathlib import Path
from types import SimpleNamespace

from oc_box import factory_agent, factory_result, factory_sandbox
from oc_box import factory_checkout as checkout
from oc_box import factory_engine_stages as stages
from oc_box import factory_orch_host
from oc_box import factory_writeset


GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/nonexistent",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "User",
    "GIT_AUTHOR_EMAIL": "user@example.invalid",
    "GIT_COMMITTER_NAME": "User",
    "GIT_COMMITTER_EMAIL": "user@example.invalid",
}
SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(checkout.__file__)))


def git(repository, *args):
    return subprocess.run(
        ["git", "-C", str(repository), *args],
        env=GIT_ENV,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def snapshot(root):
    """The working tree as a user sees it, including file identity and times."""
    found = {}
    for directory, names, files in os.walk(root):
        if directory == str(root):  # Git's own folder, wherever it is
            names[:] = [name for name in names if name not in (".git", ".repo")]
        for name in [*names, *files]:
            path = os.path.join(directory, name)
            info = os.lstat(path)
            key = os.path.relpath(path, root)
            if os.path.islink(path):
                found[key] = ("link", os.readlink(path), info.st_ino)
            elif os.path.isdir(path):
                found[key] = ("dir", info.st_mode)
            else:
                found[key] = (
                    info.st_mode,
                    info.st_ino,
                    info.st_mtime_ns,
                    Path(path).read_bytes(),
                )
    return found


def encode(data):
    return base64.b64encode(data).decode("ascii")


def number(value):
    """A size as a delta spells it."""
    out = bytearray()
    while True:
        out.append(value & 127 | (128 if value >> 7 else 0))
        value >>= 7
        if not value:
            return bytes(out)


def packed(kind, data, extra=b""):
    """One object of a pack."""
    size = len(data)
    head, byte, size = bytearray(), kind << 4 | size & 15, size >> 4
    while size:
        head.append(byte | 128)
        byte, size = size & 127, size >> 7
    return bytes(head) + bytes([byte]) + extra + zlib.compress(data)


class BoundsTests(unittest.TestCase):
    """What both sandbox scripts bound, run here on their own."""

    def setUp(self):
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix="oc-box-bounds-")))
        self.addCleanup(shutil.rmtree, self.root, True)
        git(self.root, "init", "-q")

    def script(self, program, memory=None, **limits):
        """What ``program`` prints, run after the bounds as a script of a sandbox
        does, with at most ``memory`` bytes of data in it or any process of it."""
        head = factory_result.BOUNDS_SCRIPT + (
            f"command = ['git', '-C', {str(self.root)!r}]\n"
            f"env = {GIT_ENV!r}\n"
            f"limits.update({ {**factory_result.limits(), **limits}!r})\n"
        )
        process = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", head + program],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if memory:
            resource.prlimit(process.pid, resource.RLIMIT_DATA, (memory, memory))
        output, errors = process.communicate(timeout=120)
        self.assertEqual(process.returncode, 0, errors.decode()[-600:])
        return json.loads(output)

    def made(self, *args, data=None):
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            env=GIT_ENV,
            input=data,
            check=True,
            capture_output=True,
        ).stdout.strip().decode()

    def tree(self, *entries):
        """``(mode, type, object, name)`` entries as a tree."""
        lines = "".join(f"{m} {t} {o}\t{n}\n" for m, t, o, n in entries)
        return self.made("mktree", "--missing", data=lines.encode())

    def blob(self, data):
        return self.made("hash-object", "-w", "--stdin", data=data)

    def test_delta_instructions_count_against_the_budget(self):
        # Each delta makes 40,000 bytes out of 320,000 bytes of instructions.
        copy = bytes([0xFF, 0, 0, 0, 0, 1, 0, 0])  # one byte, spelled in full
        delta = number(16) + number(40000) + copy * 40000
        objects = [packed(3, b"x" * 16), *[packed(7, delta, b"\1" * 20)] * 4]
        pack = b"PACK\0\0\0\2" + len(objects).to_bytes(4, "big") + b"".join(objects)
        bundle = self.root / "bundle"
        bundle.write_bytes(b"# v2 git bundle\n-" + b"0" * 40 + b"\n\n" + pack)
        program = f"measure(open({str(bundle)!r}, 'rb').read()); done(spent)"
        self.assertEqual(
            self.script(program, unpacked=1 << 20),
            {"error": "artifact", "limit": "unpacked"},
        )
        self.assertEqual(self.script(program)["unpacked"], 16 + 4 * (len(delta) + 40000))

    def test_a_listing_is_cut_short_before_it_is_built(self):
        # Ten names for one folder, seven deep: ten million files, which Git
        # would queue, at several GiB, before printing the first.
        tree = self.tree(("100644", "blob", self.blob(b"x"), "f"))
        for _ in range(7):
            tree = self.tree(*[("040000", "tree", tree, f"d{n}") for n in range(10)])
        program = f"done(differences({self.tree()!r}, {tree!r}))"
        self.assertEqual(
            self.script(program, memory=300 << 20, files=1000),
            {"error": "artifact", "limit": "files"},
        )

    def test_the_listing_is_the_one_git_gives(self):
        one, two = self.blob(b"one\n"), self.blob(b"two\n")
        commit = "0123456789012345678901234567890123456789"
        folder = self.tree(("100644", "blob", one, "z"))
        old = self.tree(
            ("100644", "blob", one, "a"),
            ("100644", "blob", one, "a.txt"),
            ("040000", "tree", folder, "a0"),
            ("100644", "blob", one, "gone"),
            ("120000", "blob", one, "link"),
            ("160000", "commit", commit, "sub"),
            ("100644", "blob", one, "swap"),
            ("040000", "tree", folder, "was-folder"),
        )
        new = self.tree(
            ("100755", "blob", two, "a"),
            ("100644", "blob", one, "a.txt"),
            ("040000", "tree", self.tree(("100644", "blob", two, "z")), "a0"),
            ("100644", "blob", two, "added"),
            ("120000", "blob", two, "link"),
            ("100644", "blob", two, "sub"),
            ("120000", "blob", two, "swap"),
            ("100644", "blob", two, "was-folder"),
            ("040000", "tree", folder, "b"),
        )
        said = self.made("diff-tree", "-r", "--no-renames", "--no-abbrev", old, new)
        expected = [
            [line.split("\t")[0][1:].split(), line.split("\t")[1]]
            for line in said.split("\n")
        ]
        got = self.script(f"done(differences({old!r}, {new!r}))")
        self.assertEqual(got, expected)

    def test_what_a_helper_complains_of_is_not_all_held(self):
        # 64 MiB of warnings, then the reason.
        program = (
            "import sys\n"
            "for _ in range(64): sys.stderr.buffer.write(b'w' * (1 << 20))\n"
            "sys.stderr.buffer.write(b'fatal: Out of memory, malloc failed')\n"
            "sys.exit(1)\n"
        )
        tracemalloc.start()
        try:
            with self.assertRaises(factory_sandbox.OverLimit) as raised:
                factory_sandbox.bounded_run(
                    [sys.executable, "-I", "-c", program], input=b"", timeout=60
                )
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(raised.exception.limit, "memory")
        self.assertLess(peak, 16 << 20)

    def test_a_helper_over_its_memory_or_time_says_which(self):
        for limit, program, timeout in (
            ("memory", "bytearray(3 << 30)", 60),
            ("time", "import time; time.sleep(30)", 1),
        ):
            with self.subTest(limit):
                with self.assertRaises(factory_sandbox.OverLimit) as raised:
                    factory_sandbox.bounded_run(
                        [sys.executable, "-I", "-c", program],
                        input=b"",
                        timeout=timeout,
                    )
                self.assertEqual(raised.exception.limit, limit)


class CheckoutFixture(unittest.TestCase):
    FILES = {
        "app.py": b"value = 1\n",
        "keep.txt": b"keep\n",
        "old/name.txt": b"moved\n",
        "gone/deep/only.txt": b"delete me\n",
        "tool.sh": b"#!/bin/sh\n",
        "blob.bin": b"\x00\x01\x02",
        "becomes-folder": b"file\n",
        "becomes-file/inside.txt": b"inside\n",
        ".gitignore": b".env\n",
    }

    def setUp(self):
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix="oc-box-apply-")))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.project = self.root / "project"
        self.project.mkdir()
        git(self.project, "init", "-q", "-b", "main")
        for name, data in self.FILES.items():
            self.write(name, data)
        os.symlink("app.py", self.project / "alias")
        git(self.project, "add", "-A")
        git(self.project, "commit", "-qm", "base")
        self.base = git(self.project, "rev-parse", "HEAD")
        self.host = self.root / "host"  # the coordinator's private folder
        self.host.mkdir(0o700)
        descriptor = os.open(self.host, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        self.journal = checkout.Journal(descriptor)

    def write(self, name, data):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def committed(self, path):
        line = git(self.project, "ls-tree", self.base, "--", path)
        if not line:
            return None
        mode, kind, oid = line.split("\t")[0].split(" ")
        return None if kind == "tree" else [mode, oid]

    def blob(self, oid):
        return subprocess.run(
            ["git", "-C", str(self.project), "cat-file", "blob", oid],
            env=GIT_ENV,
            check=True,
            capture_output=True,
        ).stdout

    def payload(self, *changes):
        """The engine's export of ``(path, data)`` writes, ``(path, None)``
        deletes and ``(path, data, mode)``."""
        return self.exported(self.entries(*changes))

    def exported(self, entries):
        stream = io.BytesIO()
        stages._export(
            str(self.project), self.base, lambda contents=True: iter(entries), stream
        )
        return stream.getvalue()

    def entries(self, *changes):
        """``changes`` as the engine reads them back from a stored result."""
        entries = []
        for path, data, *mode in changes:
            mode = mode[0] if mode else "100644"
            old = self.committed(path)
            if old:
                old = (*old, b"" if old[0] == "160000" else self.blob(old[1]))
            new = None if data is None else (mode, None, data)
            entries.append((path, old, new, None))
        return entries

    def writeset(self, payload):
        return factory_writeset.read_export(io.BytesIO(payload), self.base)[0]

    def everything(self):
        """One change of every supported kind."""
        return self.payload(
            ("app.py", b"value = 2\n"),
            ("new/nested/file.py", b"print()\n"),
            ("old/name.txt", None),
            ("renamed/name.txt", b"moved\n"),
            ("gone/deep/only.txt", None),
            ("tool.sh", b"#!/bin/sh\n", "100755"),
            ("blob.bin", b"\x00\xff" * 100),
            ("alias", b"keep.txt", "120000"),
            ("becomes-folder", None),
            ("becomes-folder/child.txt", b"child\n"),
            ("becomes-file/inside.txt", None),
            ("becomes-file", b"now a file\n"),
        )

    def apply(self, payload, **options):
        writeset = self.writeset(payload)
        # As said on the screen confirmed just before.
        options.setdefault("crlf", checkout.line_endings(str(self.project), writeset))
        return checkout.apply(
            str(self.project), writeset, journal=self.journal, **options
        )

    def recover(self):
        return checkout.recover(str(self.project), journal=self.journal)

    def assert_refused(self, code, payload, paths=None, **options):
        before = snapshot(self.project)
        with self.assertRaises(checkout.ApplyError) as raised:
            self.apply(payload, **options)
        self.assertEqual(raised.exception.code, code)
        if paths is not None:
            self.assertEqual(raised.exception.paths, paths)
        self.assertEqual(snapshot(self.project), before)
        return raised.exception

    def child(self, before):
        """A script for another process that applies the export on its stdin."""
        return (
            "import io, os, signal, sys\n"
            f"sys.path.insert(0, {SOURCE!r})\n"
            "from oc_box import factory_checkout as checkout, factory_writeset\n"
            f"{before}"
            "data = sys.stdin.buffer.read()\n"
            "stream = io.BytesIO(data)\n"
            f"writeset = factory_writeset.read_export(stream, {self.base!r})[0]\n"
            f"folder = os.open({str(self.host)!r}, os.O_RDONLY | os.O_DIRECTORY)\n"
            "def run():\n"
            f"    return checkout.apply({str(self.project)!r}, writeset,\n"
            "                          journal=checkout.Journal(folder))['state']\n"
        )

    def process(self, payload, signal_name, number):
        """Apply in a child that signals itself at the given hard link."""
        script = self.child(
            "real, seen = os.link, []\n"
            "def link(*a, **k):\n"
            "    seen.append(1)\n"
            f"    if len(seen) == {number}:\n"
            f"        os.kill(os.getpid(), signal.{signal_name})\n"
            "    return real(*a, **k)\n"
            "os.link = link\n"
        ) + ("try:\n    run()\nexcept KeyboardInterrupt:\n    print('interrupted')\n")
        return subprocess.run(
            [sys.executable, "-I", "-B", "-c", script],
            input=payload,
            capture_output=True,
            timeout=120,
        )

    def assert_no_leftovers(self):
        self.assertEqual(list((self.project / ".git").glob("oc-box-apply*")), [])


class ApplyTests(CheckoutFixture):
    def test_every_kind_of_change_lands_uncommitted_and_unstaged(self):
        os.chmod(self.project / "app.py", 0o600)
        self.write("notes-of-mine.txt", b"untracked\n")
        self.write("keep.txt", b"my own edit\n")
        reply = self.apply(self.everything())

        self.assertEqual(reply["state"], "applied")
        self.assertIn("gone/deep/only.txt", reply["removed"])
        project = self.project
        self.assertEqual((project / "app.py").read_bytes(), b"value = 2\n")
        self.assertEqual((project / "app.py").stat().st_mode & 0o777, 0o600)
        self.assertEqual((project / "new/nested/file.py").read_bytes(), b"print()\n")
        self.assertEqual((project / "renamed/name.txt").read_bytes(), b"moved\n")
        self.assertFalse((project / "old").exists())
        self.assertFalse((project / "gone").exists())
        self.assertTrue(os.access(project / "tool.sh", os.X_OK))
        self.assertEqual((project / "blob.bin").read_bytes(), b"\x00\xff" * 100)
        self.assertEqual(os.readlink(project / "alias"), "keep.txt")
        self.assertEqual(
            (project / "becomes-folder/child.txt").read_bytes(), b"child\n"
        )
        self.assertEqual((project / "becomes-file").read_bytes(), b"now a file\n")
        # The user's own unrelated work is untouched; nothing is staged.
        self.assertEqual((project / "keep.txt").read_bytes(), b"my own edit\n")
        self.assertEqual(git(project, "diff", "--cached", "--name-only"), "")
        self.assertEqual(git(project, "rev-parse", "HEAD"), self.base)
        self.assert_no_leftovers()
        with self.assertRaises(checkout.ApplyError) as raised:
            self.apply(self.payload(("app.py", b"value = 3\n")))
        self.assertEqual(raised.exception.code, "dirty")

    def test_the_digest_names_every_byte_mode_and_path(self):
        first = self.writeset(self.payload(("app.py", b"value = 2\n"))).digest()
        self.assertRegex(first, "^[a-f0-9]{64}$")
        self.assertEqual(
            self.writeset(self.payload(("app.py", b"value = 2\n"))).digest(), first
        )
        for other in (
            self.payload(("app.py", b"value = 3\n")),
            self.payload(("app.py", b"value = 2\n", "100755")),
            self.payload(("app.py", None)),
            self.payload(("app.py", b"value = 2\n"), ("keep.txt", None)),
            self.payload(("other.py", b"value = 2\n")),
        ):
            self.assertNotEqual(self.writeset(other).digest(), first)

    def test_apply_runs_no_program(self):
        writeset = self.writeset(self.payload(("app.py", b"value = 2\n")))
        with unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("a program ran")
        ):
            checkout.apply(str(self.project), writeset, journal=self.journal)
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\n")

    def test_a_moved_head_is_refused(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        git(self.project, "commit", "-qm", "more", "--allow-empty")
        self.assert_refused("moved", payload)

    def test_changes_to_affected_paths_are_never_overwritten(self):
        def edit():
            self.write("app.py", b"mine\n")

        def stage_only():
            self.write("app.py", b"mine\n")
            git(self.project, "add", "app.py")
            self.write("app.py", b"value = 1\n")

        def delete():
            os.unlink(self.project / "app.py")

        def chmod():
            os.chmod(self.project / "app.py", 0o755)

        def become_link():
            os.unlink(self.project / "app.py")
            os.symlink("keep.txt", self.project / "app.py")

        def line_endings():
            self.write("app.py", b"value = 1\r\n")

        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", None))
        for change in (edit, stage_only, delete, chmod, become_link, line_endings):
            with self.subTest(change=change.__name__):
                git(self.project, "reset", "-q", "--hard")
                change()
                self.assert_refused("dirty", payload, ["app.py"])

    def test_untracked_and_ignored_files_are_in_the_way(self):
        for name, payload in (
            ("new.txt", self.payload(("new.txt", b"theirs\n"))),
            (".env", self.payload((".env", b"theirs\n"))),
            (
                "becomes-file/mine.txt",
                self.payload(
                    ("becomes-file/inside.txt", None), ("becomes-file", b"x\n")
                ),
            ),
        ):
            with self.subTest(name=name):
                self.write(name, b"SYNTHETIC-USER-DATA\n")
                self.assert_refused("untracked", payload)
                os.unlink(self.project / name)
        self.write("folder", b"mine\n")
        self.assert_refused("untracked", self.payload(("folder/a.txt", b"x\n")))

    def test_hostile_paths_are_refused(self):
        outside = self.root / "outside"
        outside.mkdir()
        for path, code in (
            (".git/config", "unsafe"),
            (".GIT/hooks/post-checkout", "unsafe"),
            ("sub/.git/config", "unsafe"),
            (".git./config", "unsafe"),
            (".g\u200cit/config", "unsafe"),
            (".git::$INDEX_ALLOCATION/config", "unsafe"),
            ("git~1/config", "unsafe"),
            ("../outside/x", "unsafe"),
            ("a/../../outside/x", "unsafe"),
            (str(outside / "x"), "unsafe"),
            ("a//b", "unsafe"),
            ("./a", "unsafe"),
            ("bad\nname", "unsafe"),
            ("bidi\u202ename", "unsafe"),
            ("bytes\udcff", "unsafe"),
            (".gitmodules", "submodule"),
            (".oc-box-id", "unsafe"),  # the host's mark of the workspace
            (".OC-BOX-ID", "unsafe"),
        ):
            with self.subTest(path=path):
                entry = path, None, ("100644", None, b"x"), None
                payload = self.exported([entry])
                self.assert_refused(code, payload)
        self.assert_refused(
            "submodule", self.payload(("vendor", self.base.encode(), "160000"))
        )
        self.assertEqual(list(outside.iterdir()), [])

    def test_nothing_is_written_through_a_link_or_into_a_nested_repository(self):
        outside = self.root / "outside"
        outside.mkdir()
        os.symlink(outside, self.project / "escape")
        self.assert_refused("symlink", self.payload(("escape/x", b"x\n")))
        nested = self.project / "nested"
        nested.mkdir()
        git(nested, "init", "-q")
        self.assert_refused("submodule", self.payload(("nested/x", b"x\n")))
        self.assertEqual(list(outside.iterdir()), [])

    def test_new_links_must_stay_inside_the_checkout(self):
        os.symlink(self.root, self.project / "escape")
        for target in (
            b"/etc/passwd",
            b"../outside",
            b"old/../../outside",
            b"..",
            b".git/config",
            b"escape/x",
            b"escape",
            b"link",
        ):
            with self.subTest(target=target):
                self.assert_refused("symlink", self.payload(("link", target, "120000")))
        self.assert_refused(
            "symlink",
            self.payload(("one", b"two/x", "120000"), ("two", b"old", "120000")),
        )
        self.apply(self.payload(("old/link", b"../app.py", "120000")))
        self.assertEqual((self.project / "old/link").read_bytes(), b"value = 1\n")

    def test_checkout_configuration_and_new_attributes_run_nothing(self):
        marker = self.root / "ran"
        command = f"touch {marker}; cat"
        for key in ("filter.evil.clean", "filter.evil.smudge", "core.fsmonitor"):
            git(self.project, "config", key, command)
        hook = self.project / ".git/hooks/post-index-change"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
        hook.chmod(0o755)
        self.apply(
            self.payload(
                (".gitattributes", b"* filter=evil\n"), ("app.py", b"value = 2\n")
            )
        )
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\n")
        self.assertFalse(marker.exists())

    def test_no_lock_file_stays_behind(self):
        self.apply(self.payload(("app.py", b"value = 2\n")))
        self.assert_no_leftovers()
        self.assert_refused("dirty", self.payload(("app.py", b"value = 3\n")))
        self.assert_no_leftovers()
        self.recover()
        self.assert_no_leftovers()

    def test_a_lock_on_a_file_already_removed_does_not_count(self):
        lock = self.project / ".git/oc-box-apply.lock"
        real, raced = fcntl.flock, []

        def removed_first(descriptor, operation):
            if not raced:  # the previous holder finishes just before we lock
                raced.append(True)
                lock.unlink()
            return real(descriptor, operation)

        payload = self.payload(("app.py", b"value = 2\n"))
        with unittest.mock.patch.object(fcntl, "flock", removed_first):
            with checkout._locked(str(self.project)):
                # Held on the file that is there now, so others are kept out.
                self.assertTrue(lock.exists())
                self.assert_refused("busy", payload)
                self.assertTrue(lock.exists())
        self.assert_no_leftovers()

    def test_only_one_of_many_concurrent_holders_at_a_time(self):
        project, holders, worst = str(self.project), [], []

        def take():
            for _ in range(40):
                with contextlib.suppress(checkout.ApplyError):
                    with checkout._locked(project):
                        holders.append(True)
                        worst.append(len(holders))
                        time.sleep(0.001)
                        holders.pop()

        threads = [threading.Thread(target=take) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(max(worst), 1)
        self.assert_no_leftovers()

    def test_the_workspace_marker_is_not_uncommitted_work(self):
        def dirty():
            return factory_agent._inspect(str(self.project), "HEAD").dirty

        self.write(".oc-box-id", b"0" * 32)
        self.assertFalse(dirty())
        for change in ("new.txt", "app.py"):
            with self.subTest(change=change):
                self.write(change, b"mine\n")
                self.assertTrue(dirty())
                git(self.project, "checkout", "-q", "app.py")
                (self.project / "new.txt").unlink(missing_ok=True)
        # A marker someone committed counts like any other tracked file.
        git(self.project, "add", ".oc-box-id")
        git(self.project, "commit", "-qm", "marker")
        self.write(".oc-box-id", b"1" * 32)
        self.assertTrue(dirty())

    def test_a_half_done_git_operation_is_refused(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        for name in ("MERGE_HEAD", "CHERRY_PICK_HEAD", "rebase-merge"):
            with self.subTest(name=name):
                marker = self.project / ".git" / name
                marker.write_text(self.base + "\n")
                self.assert_refused("operation", payload)
                marker.unlink()

    def test_a_conflicted_revert_rebase_or_am_is_refused(self):
        def stops(*args, patch=None):
            done = subprocess.run(
                ["git", "-C", str(self.project), *args],
                env=GIT_ENV,
                input=patch,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(done.returncode, 0, args)  # half done

        def commit(data):
            self.write("keep.txt", data)
            git(self.project, "commit", "-qam", "change")

        def refused(marker):
            self.assertTrue((self.project / ".git" / marker).exists(), marker)
            self.base = git(self.project, "rev-parse", "HEAD")
            self.assert_refused("operation", self.payload(("app.py", b"value = 9\n")))

        git(self.project, "branch", "side")
        commit(b"two\n")
        commit(b"three\n")
        stops("revert", "--no-edit", "HEAD~1")
        refused("REVERT_HEAD")
        git(self.project, "revert", "--abort")

        git(self.project, "checkout", "-q", "side")
        commit(b"side\n")
        stops("rebase", "--apply", "main")
        refused("rebase-apply")
        git(self.project, "rebase", "--abort")

        patch = git(self.project, "format-patch", "-1", "--stdout") + "\n"
        git(self.project, "checkout", "-q", "main")
        stops("am", "-3", patch=patch)
        refused("rebase-apply")

    def test_a_checkout_file_too_large_to_compare_is_refused_unread(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        os.truncate(self.project / "app.py", 3 << 20)
        with unittest.mock.patch.object(checkout, "MAX_CONTENT", 1 << 20):
            self.assert_refused("large", payload, ["app.py"])

    def test_a_file_that_grows_while_hashed_is_not_read_to_its_end(self):
        handle = io.BytesIO(b"x" * 100)
        self.assertEqual(list(checkout._pieces(handle, 10)), [None])
        self.assertEqual(handle.tell(), 11)
        handle = io.BytesIO(b"a\r\n" * 100)
        self.assertFalse(checkout._hash_as_lf(handle, hashlib.sha256(), None, 9))
        self.assertLessEqual(handle.tell(), 10)

    def test_paths_behind_a_link_do_not_cost_a_git_process_each(self):
        os.symlink("old", self.project / "link")
        behind = [f"link/{number}" for number in range(200)]
        paths = [*behind, ".env", "seen.py"]
        asked, real, broken = [], stages._git, []

        def counted(project, *args, **options):
            if "check-ignore" in args:
                asked.append(args)
                if broken:
                    raise stages.ApplyError("repository")
            return real(project, *args, **options)

        def ignored():
            asked.clear()
            excludes = str(self.root / "none")
            return stages._ignored_here(str(self.project), paths, excludes)

        with unittest.mock.patch.object(stages, "_git", counted):
            self.assertEqual(ignored(), {*behind, ".env"})
            self.assertEqual(len(asked), 2)
            broken.append(True)  # then nothing can be told, and all is flagged
            self.assertEqual(ignored(), set(paths))
            self.assertEqual(len(asked), 2)

    def test_a_large_file_of_the_users_own_is_refused_without_asking_git(self):
        # Git would load the whole file to say how its lines end, and could run
        # out of memory: the host reads it itself, in pieces.
        payload = self.payload(("app.py", b"value = 2\n"))
        self.write("app.py", b"a line of the user's own\r\n" * (3 << 20))
        with unittest.mock.patch.object(factory_sandbox, "bounded_run") as asked:
            self.assert_refused("dirty", payload)
        asked.assert_not_called()

    def test_a_second_apply_on_the_same_checkout_is_busy(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        with checkout._locked(str(self.project)):
            self.assert_refused("busy", payload)


@contextlib.contextmanager
def enforcing(*written_on_host, also=()):
    """As on an SELinux host: a file written there carries a label that the
    container may read but not set, and the ``also`` attributes. Yields the
    refused attempts."""
    real = {
        name: getattr(os, name)
        for name in ("listxattr", "getxattr", "setxattr", "removexattr")
    }
    hosts = {os.stat(path).st_ino for path in written_on_host}
    refused = []

    def listxattr(target, *args):
        extra = also if os.stat(target).st_ino in hosts else ()
        return sorted({*real["listxattr"](target, *args), "security.selinux", *extra})

    def getxattr(target, name, *args):
        if name in also:
            return b"rules"
        if name != "security.selinux":
            return real["getxattr"](target, name, *args)
        user = b"unconfined_u" if os.stat(target).st_ino in hosts else b"system_u"
        return user + b":object_r:container_file_t:s0\0"

    def guarded(call):
        def change(target, name, *args):
            if name.startswith("security."):
                refused.append(name)
                raise PermissionError(13, "Permission denied")
            return real[call](target, name, *args)

        return change

    with unittest.mock.patch.multiple(
        os,
        listxattr=listxattr,
        getxattr=getxattr,
        setxattr=guarded("setxattr"),
        removexattr=guarded("removexattr"),
    ):
        yield refused


class SecurityLabelTests(CheckoutFixture):
    def rewrite_as_an_editor_does(self, name):
        path = self.project / name
        shutil.copy(path, self.project / "x")
        os.replace(self.project / "x", path)
        self.assertEqual(git(self.project, "status", "--porcelain"), "")
        return path

    def test_a_file_rewritten_on_the_host_can_still_be_replaced(self):
        path = self.rewrite_as_an_editor_does("app.py")
        os.setxattr(path, "user.note", b"keep")
        with enforcing(path) as refused:
            self.assertNotEqual(
                os.getxattr(path, "security.selinux"),
                os.getxattr(self.project / "keep.txt", "security.selinux"),
            )
            self.assertEqual(self.apply(self.everything())["state"], "applied")
        self.assertEqual(refused, [])
        self.assertEqual(path.read_bytes(), b"value = 2\n")
        self.assertEqual(os.getxattr(path, "user.note"), b"keep")

    def test_only_labels_the_kernel_remakes_may_be_lost(self):
        path = self.rewrite_as_an_editor_does("app.py")
        payload = self.payload(("app.py", b"value = 2\n"))
        for name in ("security.NTACL", "security.SMACK64", "security.capability"):
            with self.subTest(name=name), enforcing(path, also=[name]) as refused:
                self.assert_refused("attributes", payload, ["app.py"])
                self.assertEqual(refused, [])
                self.assert_no_leftovers()
        with enforcing(path, also=["security.ima", "security.evm"]) as refused:
            self.assertEqual(self.apply(payload)["state"], "applied")
        self.assertEqual(refused, [])

    def test_every_other_attribute_is_still_kept_or_nothing_is_written(self):
        path = self.rewrite_as_an_editor_does("app.py")
        os.setxattr(path, "user.note", b"keep")
        real = os.setxattr

        def refuse(target, name, *args):
            if name == "user.note":
                raise PermissionError(13, "Permission denied")
            return real(target, name, *args)

        with enforcing(path), unittest.mock.patch.object(os, "setxattr", refuse):
            self.assert_refused("attributes", self.everything(), ["app.py"])
        self.assert_no_leftovers()

    def test_putting_originals_back_touches_no_attributes(self):
        path = self.rewrite_as_an_editor_does("app.py")
        before = snapshot(self.project)
        done = self.process(self.everything(), "SIGKILL", 4)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        forbidden = AssertionError("recovery must not write attributes")
        with unittest.mock.patch.multiple(
            os,
            setxattr=unittest.mock.Mock(side_effect=forbidden),
            removexattr=unittest.mock.Mock(side_effect=forbidden),
        ):
            self.assertEqual(self.recover()["state"], "restored")
        # The very same files, so their labels and access rules are untouched.
        self.assertEqual(snapshot(self.project), before)
        self.assertTrue(path.is_file())


class InterruptionTests(CheckoutFixture):
    def fail_on(self, name, number, error, owner=os):
        real = getattr(owner, name)
        calls = []

        def replacement(*args, **kwargs):
            calls.append(None)
            if len(calls) == number:
                raise error
            return real(*args, **kwargs)

        return unittest.mock.patch.object(owner, name, replacement)

    def test_a_failure_at_any_step_leaves_the_checkout_as_it_was(self):
        payload = self.everything()
        before = snapshot(self.project)
        failures = 0
        steps = [(os, "rmdir"), (os, "mkdir"), (os, "link"), (os, "symlink")]
        steps += [(os, "rename"), (os, "fsync"), (checkout, "_rename_noreplace")]
        for owner, name in steps:
            for number in range(1, 200):
                with self.subTest(name=name, number=number):
                    try:
                        with self.fail_on(name, number, OSError(28, "full"), owner):
                            self.apply(payload)
                    except checkout.ApplyError as error:
                        self.assertIn(error.code, ("failed", "filesystem"))
                        self.assertEqual(snapshot(self.project), before)
                        self.assert_no_leftovers()
                        failures += 1
                        continue
                # Past the last call of this kind: put the checkout back.
                git(self.project, "reset", "-q", "--hard")
                git(self.project, "clean", "-qfd")
                before = snapshot(self.project)
                break
        self.assertGreater(failures, 40)

    def test_an_interrupt_is_rolled_back_and_passed_on(self):
        before = snapshot(self.project)
        with self.fail_on("link", 4, KeyboardInterrupt()):
            with self.assertRaises(KeyboardInterrupt):
                self.apply(self.everything())
        self.assertEqual(snapshot(self.project), before)
        self.assert_no_leftovers()

    def test_an_edit_made_during_apply_survives(self):
        real = checkout._move

        def edit_first(source_fd, source, *args, **kwargs):
            if source == "app.py":
                self.write("app.py", b"saved just now\n")
            return real(source_fd, source, *args, **kwargs)

        with unittest.mock.patch.object(checkout, "_move", edit_first):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(self.everything())
        self.assertEqual(raised.exception.code, "dirty")
        self.assertEqual((self.project / "app.py").read_bytes(), b"saved just now\n")
        self.assertEqual((self.project / "old/name.txt").read_bytes(), b"moved\n")
        self.assert_no_leftovers()

    def test_a_file_that_appears_during_apply_is_not_overwritten(self):
        real = os.link

        def appear(source, target, **kwargs):
            if target == "file.py":
                self.write("new/nested/file.py", b"appeared\n")
            return real(source, target, **kwargs)

        with unittest.mock.patch.object(os, "link", appear):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(self.everything())
        self.assertEqual(raised.exception.code, "untracked")
        self.assertEqual(
            (self.project / "new/nested/file.py").read_bytes(), b"appeared\n"
        )
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 1\n")
        self.assert_no_leftovers()

    def test_a_commit_made_during_apply_rolls_it_back(self):
        real = os.link

        def commit(source, target, **kwargs):
            if target == "file.py":
                git(self.project, "commit", "-qm", "meanwhile", "--allow-empty")
            return real(source, target, **kwargs)

        before = snapshot(self.project)
        with unittest.mock.patch.object(os, "link", commit):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(self.everything())
        self.assertEqual(raised.exception.code, "moved")
        self.assertEqual(snapshot(self.project), before)

    def test_what_an_earlier_release_left_unfinished_is_still_put_back(self):
        before = snapshot(self.project)
        project, stage = self.project, self.project / ".git/oc-box-apply"
        for part in ("new", "old", "dirs"):
            (stage / part).mkdir(parents=True)

        def new(number, path, data):
            (stage / f"new/{number}").write_bytes(data)
            os.link(stage / f"new/{number}", project / path)
            return ["100644", hashlib.sha256(data).hexdigest()]

        old = [self.committed("app.py"), None, self.committed("gone/deep/only.txt")]
        (project / "app.py").rename(stage / "old/0")
        (project / "gone/deep/only.txt").rename(stage / "old/2")
        (project / "gone/deep").rename(stage / "dirs/0")
        (project / "gone").rename(stage / "dirs/1")
        written = [new(0, "app.py", b"two\n"), new(1, "added.txt", b"added\n"), None]
        paths = ["app.py", "added.txt", "gone/deep/only.txt"]
        journal = {
            "state": "applying",
            "head": None,
            "filemode": True,
            "ops": [
                {"path": path, "old": was, "new": now, "crlf": False}
                for path, was, now in zip(paths, old, written)
            ],
            "make": [],
            "remove": ["gone/deep", "gone"],
        }
        (stage / "journal").write_text(json.dumps(journal))
        (project / "gone").write_bytes(b"in the way\n")
        with self.assertRaises(checkout.ApplyError) as raised:
            checkout.recover(str(project))
        self.assertEqual(raised.exception.code, "incomplete")
        self.assertTrue((stage / "dirs/1").is_dir())
        (project / "gone").unlink()
        self.assertIsNone(self.recover())
        self.assertEqual(checkout.recover(str(project))["state"], "restored")
        self.assertEqual(snapshot(project), before)
        self.assert_no_leftovers()

    def test_an_interrupted_process_rolls_back(self):
        before = snapshot(self.project)
        done = self.process(self.everything(), "SIGINT", 4)
        self.assertEqual(done.stdout, b"interrupted\n")
        self.assertEqual(snapshot(self.project), before)
        self.assert_no_leftovers()

    def test_a_killed_apply_blocks_until_it_is_recovered(self):
        before = snapshot(self.project)
        payload = self.everything()
        # The first link is the hard link check, before anything has moved.
        for number in range(1, 9):
            with self.subTest(number=number):
                done = self.process(payload, "SIGKILL", number)
                self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
                if number > 1:
                    self.assertNotEqual(snapshot(self.project), before)
                    with self.assertRaises(checkout.ApplyError) as raised:
                        self.apply(payload)
                    self.assertEqual(raised.exception.code, "interrupted")
                    self.assertEqual(self.recover()["state"], "restored")
                else:
                    self.recover()
                self.assertEqual(snapshot(self.project), before)
                self.assert_no_leftovers()
        self.assertEqual(self.recover()["state"], "clean")
        self.assertEqual(self.apply(payload)["state"], "applied")

    def test_recovery_keeps_what_the_user_changed_since(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        done = self.process(payload, "SIGKILL", 3)
        self.assertEqual(done.returncode, -signal.SIGKILL)
        self.write("app.py", b"edited after the crash\n")
        reply = self.recover()
        self.assertEqual(
            reply,
            {"state": "restored", "head": None, "kept": ["app.py"], "saved": []},
        )
        self.assertEqual(
            (self.project / "app.py").read_bytes(), b"edited after the crash\n"
        )
        self.assertEqual((self.project / "keep.txt").read_bytes(), b"keep\n")
        self.assert_no_leftovers()

    def test_two_versions_of_the_users_content_are_both_kept(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        done = self.process(payload, "SIGKILL", 2)
        self.assertEqual(done.returncode, -signal.SIGKILL)
        # A late write through an open handle, then a new file in its place.
        (self.project / ".git/oc-box-apply/old/0").write_bytes(b"late write\n")
        self.write("app.py", b"newer\n")
        reply = self.recover()
        ((path, place),) = reply["saved"]
        self.assertEqual((reply["state"], path), ("restored", "app.py"))
        self.assertEqual((self.project / ".git" / place).read_bytes(), b"late write\n")
        self.assertEqual((self.project / "app.py").read_bytes(), b"newer\n")
        self.assert_no_leftovers()

    def test_a_save_during_apply_never_blocks_later_ones(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        real = os.link

        def edit_in_place(source, target, **kwargs):
            if target == "keep.txt" and source.startswith("/proc/self/fd/"):
                self.write("app.py", b"value = 2\nmine\n")  # our new file
                self.write("keep.txt", b"also mine\n")
            return real(source, target, **kwargs)

        with unittest.mock.patch.object(os, "link", edit_in_place):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(payload)
        self.assertEqual(raised.exception.code, "kept")
        self.assertEqual(raised.exception.paths, ["app.py"])
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\nmine\n")
        self.assertEqual((self.project / "keep.txt").read_bytes(), b"also mine\n")
        self.assert_no_leftovers()
        self.assert_refused("dirty", payload)
        git(self.project, "reset", "-q", "--hard")
        self.assertEqual(self.apply(payload)["state"], "applied")


class HardeningTests(CheckoutFixture):
    def test_a_journal_too_large_to_read_back_is_refused_before_moving(self):
        with unittest.mock.patch.object(checkout, "_JOURNAL_LIMIT", 200):
            self.assert_refused("limit", self.everything())
        self.assert_no_leftovers()

    def test_rollback_does_not_depend_on_the_journal_file(self):
        before = snapshot(self.project)
        real = os.link

        def damage(source, target, **kwargs):
            if target == "file.py":
                (self.project / ".git/oc-box-apply/journal").write_text("{")
                raise OSError(28, "full")
            return real(source, target, **kwargs)

        with unittest.mock.patch.object(os, "link", damage):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(self.everything())
        self.assertEqual(raised.exception.code, "failed")
        self.assertEqual(snapshot(self.project), before)
        self.assert_no_leftovers()

    def test_a_damaged_journal_is_reported_and_never_guessed_at(self):
        stage = self.project / ".git/oc-box-apply"
        stage.mkdir()
        record = self.host / "apply-journal.json"

        def numbered(**folders):
            op = {"path": "a/b", "old": None, "new": None, "crlf": False}
            record = {"state": "applying", "head": None, "filemode": True, "id": "x"}
            record.update(ops=[op], make_numbers=[], remove_numbers=[], folders=[])
            return json.dumps({**record, **folders})

        # Folder 1 is the only one above the only file.
        bad = [numbered(make_numbers=[number]) for number in (0, 2, 65, -63, True)]
        bad += [numbered(make_numbers=value) for value in ([1.0], ["1"], 1)]
        bad += [numbered(remove_numbers=[1])]  # nothing to make it again with
        bad += [numbered(remove_numbers=[1], folders=[kept]) for kept in (-1, True)]
        for text in ("{", "[]", '{"state": "applying", "ops": [{}]}', *bad):
            with self.subTest(text=text):
                (stage / "journal").write_text(text)
                with self.assertRaises(checkout.ApplyError) as raised:
                    checkout.recover(str(self.project))
                self.assertEqual(raised.exception.code, "incomplete")
                self.assertTrue((stage / "journal").exists())
                record.write_text(text)
                with self.assertRaises(checkout.ApplyError) as raised:
                    self.recover()
                self.assertEqual(raised.exception.code, "incomplete")
                self.assertTrue(record.exists())
                record.unlink()

    def test_paths_too_deep_or_long_to_write_are_refused(self):
        # The workspace's writer builds its write set without the host's reader,
        # so the writer refuses these itself.
        old = tuple(self.committed("app.py"))
        for path in ("d/" * 70 + "f", "zz/" + "n" * 300, "/".join(["n" * 200] * 11)):
            with self.subTest(path=path[:20]):
                entries = {
                    "app.py": (old, None, b""),
                    path: (None, "100644", b"x"),
                }
                writeset = factory_writeset.WriteSet(self.base, entries)
                before = snapshot(self.project)
                with self.assertRaises(checkout.ApplyError) as raised:
                    checkout.apply(str(self.project), writeset, journal=self.journal)
                self.assertEqual(raised.exception.code, "unsafe")
                self.assertEqual(snapshot(self.project), before)
        self.assert_no_leftovers()

    def test_more_folders_than_a_result_may_touch_are_refused_before_writing(self):
        entries = {f"n{n}/sub/f": (None, "100644", b"x\n") for n in range(4)}
        writeset = factory_writeset.WriteSet(self.base, entries)
        before = snapshot(self.project)
        project = str(self.project)
        writers = {
            "host": lambda: checkout.apply(project, writeset, journal=self.journal),
            "workspace": lambda: checkout.apply_in_workspace(project, writeset),
        }
        for name, write in writers.items():
            with self.subTest(name), unittest.mock.patch.object(
                factory_result, "FOLDER_LIMIT", 7
            ):
                with self.assertRaises(checkout.ApplyError) as raised:
                    write()
                self.assertEqual(raised.exception.code, "limit")
                self.assertEqual(snapshot(self.project), before)
                self.assert_no_leftovers()
        with unittest.mock.patch.object(factory_result, "FOLDER_LIMIT", 8):
            self.assertEqual(writers["host"]()["state"], "applied")

    def test_a_file_staged_below_a_new_file_is_refused(self):
        # Only the index holds it: nothing on disk shows it.
        for name in ("place/staged", "place.txt", "place-other/staged"):
            self.write(name, b"mine\n")
        git(self.project, "add", "place/staged", "place.txt", "place-other")
        (self.project / "place/staged").unlink()
        (self.project / "place").rmdir()
        payload = self.payload(("place", b"x\n"))
        self.assert_refused("dirty", payload, ["place"])
        git(self.project, "rm", "-q", "--cached", "place/staged")
        self.assertEqual(self.apply(payload)["state"], "applied")

    def test_names_are_compared_as_a_folding_filesystem_reads_them(self):
        for path in (
            "docs/.g\ufe0fit/config",
            "docs/G\u034fIT~1/x",
            ".\ufe0f./x",
        ):
            with self.subTest(path=ascii(path)):
                self.assert_refused("unsafe", self.payload((path, b"x")))
        # Folders that differ in case only are one folder on such a filesystem.
        spelled = (
            ("docs/HEAD", b"ref: refs/heads/main\n"),
            ("Docs/objects/k", b""),
            ("DOCS/re\ufe0ffs/k", b""),
            ("dOcs/config", b"[core]\n"),
        )
        self.assert_refused("bare", self.payload(*spelled))
        for name in ("heart \u2764\ufe0f.md", "Docs/readme", "docs/README"):
            self.assertFalse(stages.unsafe_path(name), ascii(name))

    def test_warnings_and_blocks_follow_equivalent_spellings(self):
        for name in (".GitModules", "x/.gitmod\ufe0fules"):
            self.assertEqual(
                stages.blocked_reason(name, None, "100644", b""), "submodule"
            )
        for name, category in (
            (".github\ufe0f/workflows/ci.yml", "ci"),
            ("Make\u034ffile", "build"),
            ("a.s\ufe0fh", "script"),
        ):
            with self.subTest(name=ascii(name)):
                self.assertIn(category, factory_result.categories("100644", name))

    def test_trailing_dots_and_spaces_some_filesystems_drop_are_seen_through(self):
        for name in (".gitmodules.", "x/.GitModules ", ".gitmodules:s"):
            with self.subTest(name=name):
                self.assertEqual(
                    stages.blocked_reason(name, None, "100644", b""), "submodule"
                )
        for name, category in (("Makefile.", "build"), ("a.sh ", "script")):
            with self.subTest(name=name):
                self.assertIn(category, factory_result.categories("100644", name))
        self.assertIn("script", factory_result.categories("100644", "run:me.sh"))
        for name, category in (
            ("Makefile::$DATA", "build"),
            (".github:x/workflows/ci.yml", "ci"),
        ):
            with self.subTest(name=name):
                self.assertIn(category, factory_result.categories("100644", name))
        spelled = (
            ("docs./HEAD.", b"ref: refs/heads/main\n"),
            ("docs/objects /k", b""),
            ("docs/refs./k", b""),
            ("docs/config ", b"[core]\n"),
        )
        self.assert_refused("bare", self.payload(*spelled))
        for name in ("...", "notes ", ":odd", "a./b"):
            self.assertFalse(stages.unsafe_path(name), ascii(name))

    def test_names_are_folded_one_character_at_a_time_as_linux_does(self):
        # Folding a whole name would leave the accent on the other letter.
        one, other = "\u1fb3\u0301", "\u03b1\u03b9\u0301"
        self.assertEqual(factory_result.fs_name(one), factory_result.fs_name(other))
        spelled = (
            (f"{one}/HEAD", b"ref: refs/heads/main\n"),
            (f"{one}/config", b"[core]\n"),
            (f"{other}/objects/k", b""),
            (f"{other}/refs/k", b""),
        )
        self.assert_refused("bare", self.payload(*spelled))

    def test_a_link_may_name_a_file_that_differs_from_it_in_case_only(self):
        payload = self.payload(("Keep.txt", b"keep.txt", "120000"))
        self.assertEqual(self.apply(payload)["state"], "applied")
        self.assertEqual(os.readlink(self.project / "Keep.txt"), "keep.txt")
        self.assert_refused("symlink", self.payload(("self", b"self", "120000")))

    def test_a_link_through_a_link_spelled_otherwise_is_refused(self):
        self.assert_refused(
            "symlink",
            self.payload(("Sub", b"keep.txt", "120000"), ("x", b"sub/f", "120000")),
        )

    def test_a_folder_git_would_read_as_a_repository_is_refused(self):
        config = b'[core]\n\tpager = "touch ran; cat"\n'
        head = ("vendor/HEAD", b"ref: refs/heads/main\n")
        for extra in (
            (("vendor/objects/keep", b""), ("vendor/refs/keep", b"")),
            (("vendor/commondir", b"../elsewhere\n"),),
        ):
            with self.subTest(extra=extra):
                payload = self.payload(head, ("vendor/config", config), *extra)
                self.assert_refused("bare", payload)
        # One that is already committed may not be reconfigured either.
        for name, data in (head, ("fixture/objects/k", b""), ("fixture/refs/k", b"")):
            self.write(name.replace("vendor", "fixture"), data)
        git(self.project, "add", "-A")
        git(self.project, "commit", "-qm", "fixture")
        self.base = git(self.project, "rev-parse", "HEAD")
        self.assert_refused("bare", self.payload(("fixture/config", config)))
        self.assert_refused("bare", self.payload(("fixture/hooks/x", b"x\n")))

    def test_a_git_folder_elsewhere_is_never_followed(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        outside = self.root / "outside"
        real, aside = self.project / ".git", self.project / ".repo"
        shutil.copytree(real, outside, symlinks=True)
        real.rename(aside)
        untouched = snapshot(outside)
        for name in ("file", "link", "worktree"):
            with self.subTest(name=name):
                if name == "file":
                    real.write_text(f"gitdir: {outside}\n")
                elif name == "link":
                    os.symlink(outside, real)
                else:
                    aside.rename(real)
                    (real / "commondir").write_text(f"{outside}\n")
                self.assert_refused("repository", payload)
                with self.assertRaises(checkout.ApplyError):
                    self.recover()
                if name != "worktree":
                    real.unlink()
                self.assertEqual(snapshot(outside), untouched)

    def acl(self, *entries):
        return struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", tag, perm, who) for tag, perm, who in entries
        )

    def test_access_rules_and_attributes_survive_or_apply_refuses(self):
        anyone = 0xFFFFFFFF
        rules = self.acl(
            (1, 6, anyone), (2, 6, 65534), (4, 0, anyone), (16, 6, anyone), (32, 0, 0)
        )
        rules = rules[:-4] + struct.pack("<I", anyone)
        target = self.project / "app.py"
        try:
            os.setxattr(target, "system.posix_acl_access", rules)
            os.setxattr(target, "user.note", b"keep")
        except OSError:
            self.skipTest("this filesystem has no access rules")
        before = (target.stat().st_mode, os.getxattr(target, "system.posix_acl_access"))
        self.apply(self.payload(("app.py", b"value = 2\n")))
        self.assertEqual(
            (target.stat().st_mode, os.getxattr(target, "system.posix_acl_access")),
            before,
        )
        self.assertEqual(os.getxattr(target, "user.note"), b"keep")
        # A new file would not inherit a folder's default rules: refuse.
        (self.project / "private").mkdir()
        os.setxattr(self.project / "private", "system.posix_acl_default", rules)
        self.assert_refused("attributes", self.payload(("private/new", b"x\n")))

    def test_an_unfinished_apply_keeps_the_name_of_its_result(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        with (
            unittest.mock.patch.object(checkout, "_discard", lambda *args: True),
            unittest.mock.patch.object(self.journal, "remove", lambda: None),
        ):
            self.apply(payload, head="a" * 40)
        reply = self.recover()
        self.assertEqual((reply["state"], reply["head"]), ("applied", "a" * 40))

    def unnameable(self, group):
        return unittest.mock.patch.object(
            checkout, "_overflow_group", return_value=group
        )

    def test_a_group_that_cannot_be_named_is_lost_only_if_it_granted_nothing(self):
        target = self.project / "app.py"
        payload = self.payload(("app.py", b"value = 2\n"))
        for mode in (0o664, 0o604, 0o640):
            with self.subTest(mode=oct(mode)), self.unnameable(target.stat().st_gid):
                os.chmod(target, mode)
                self.assert_refused("attributes", payload)
        os.chmod(target, 0o644)
        with self.unnameable(target.stat().st_gid):
            self.apply(payload)
        self.assertEqual(target.stat().st_mode & 0o777, 0o644)

    def test_a_new_file_gets_no_group_rights_the_shared_group_cannot_receive(self):
        shared = self.project / "shared"
        shared.mkdir()
        os.chmod(shared, 0o2775)
        before = os.umask(0o002)
        self.addCleanup(os.umask, before)
        with self.unnameable(shared.stat().st_gid):
            self.apply(self.payload(("shared/new", b"x\n")))
        self.assertEqual((shared / "new").stat().st_mode & 0o777, 0o644)

    def test_a_file_of_an_unmapped_group_applies_in_a_user_namespace(self):
        namespace = ["unshare", "-U", "--map-root-user"]
        try:
            subprocess.run([*namespace, "true"], check=True, capture_output=True)
            os.chown(self.project / "app.py", -1, 12345)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("needs a user namespace and a second group")
        git(self.project, "update-index", "-q", "--refresh")
        payload = self.payload(("app.py", b"value = 2\n"))
        path = str(self.project / "app.py")
        script = (
            self.child(
                f"assert os.stat({path!r}).st_gid == checkout._overflow_group()\n"
            )
            + "print(run())\n"
        )
        done = subprocess.run(
            [*namespace, sys.executable, "-I", "-B", "-c", script],
            input=payload,
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(done.stdout, b"applied\n", done.stderr)

    def test_a_clean_crlf_checkout_is_applied_with_its_line_endings(self):
        self.write("app.py", b"one\ntwo\n")
        git(self.project, "commit", "-qam", "lines")
        self.base = git(self.project, "rev-parse", "HEAD")
        git(self.project, "config", "core.autocrlf", "true")
        (self.project / "app.py").unlink()
        git(self.project, "checkout", "-q", "app.py")
        self.assertEqual((self.project / "app.py").read_bytes(), b"one\r\ntwo\r\n")
        payload = self.payload(("app.py", b"one\n2\n"), ("keep.txt", None))
        before = snapshot(self.project)
        moved = checkout.ApplyError("moved")
        with unittest.mock.patch.object(
            checkout, "_require_base", side_effect=[None, moved]
        ):
            with self.assertRaises(checkout.ApplyError):
                self.apply(payload)
        self.assertEqual(snapshot(self.project), before)
        self.apply(payload)
        self.assertEqual((self.project / "app.py").read_bytes(), b"one\r\n2\r\n")
        self.assertEqual(git(self.project, "diff", "--numstat", "app.py")[:3], "1\t1")
        # Endings Git did not convert are still the user's change.
        git(self.project, "config", "--unset", "core.autocrlf")
        git(self.project, "reset", "-q", "--hard")
        self.write("app.py", b"one\r\ntwo\r\n")
        payload = self.payload(("app.py", b"one\n2\n"), ("keep.txt", None))
        self.assert_refused("dirty", payload, ["app.py"])

    def test_line_endings_are_judged_the_same_read_in_pieces(self):
        # A CR that ends one piece and the LF that starts the next are a pair.
        def hashed(data):
            return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()

        with tempfile.TemporaryDirectory() as folder:
            root = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, root)
            for data, expected in (
                (b"one\r\ntwo\r\n", hashed(b"one\ntwo\n")),
                (b"a\rb\r\n\r\n", hashed(b"a\rb\n\n")),
                (b"no end\r\n\r", hashed(b"no end\n\r")),
                (b"", hashed(b"")),
                (b"one\r\ntwo\n", None),
                (b"\nx\r\n", None),
            ):
                Path(folder, "file").write_bytes(data)
                info = os.stat("file", dir_fd=root)
                for size in (1, 2, 3, 4, 64):
                    with (
                        self.subTest(data=data, size=size),
                        unittest.mock.patch.object(checkout, "_CHUNK", size),
                    ):
                        found = checkout._fingerprint(
                            root, "file", info, "sha1", crlf=True
                        )
                        self.assertEqual(found and found[1], expected)


class HostileWorkspaceTests(CheckoutFixture):
    """What a program in the workspace can do while the host writes."""

    def setUp(self):
        super().setUp()
        self.outside = self.root / "outside"
        (self.outside / "old").mkdir(parents=True)
        (self.outside / "old/name.txt").write_bytes(b"moved\n")

    def before_link(self, name, act):
        """Run ``act`` just before the new file ``name`` is linked in."""
        real = os.link

        def link(source, target, **kwargs):
            if target == name:
                act()
            return real(source, target, **kwargs)

        return unittest.mock.patch.object(os, "link", link)

    def test_nothing_is_written_under_what_the_workspace_has_mounted(self):
        payload = self.payload(("old/new.txt", b"x\n"))
        for mounts in ({"old"}, {"old/new.txt"}):
            with self.subTest(mounts=mounts):
                self.assert_refused(
                    "filesystem", payload, ["old/new.txt"], mounts=mounts
                )
        self.assertEqual(self.apply(payload, mounts={"older"})["state"], "applied")

    def test_a_folder_swapped_for_a_link_leads_nowhere(self):
        payload = self.payload(("old/name.txt", b"changed\n"), ("app.py", b"two\n"))
        outside = snapshot(self.outside)

        def swap():
            (self.project / "old").rename(self.project / "aside")
            os.symlink(self.outside / "old", self.project / "old")

        with self.before_link("name.txt", swap):
            with self.assertRaises(checkout.ApplyError):
                self.apply(payload)
        self.assertEqual(snapshot(self.outside), outside)

    def test_only_bytes_the_host_made_are_ever_published(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        stage = self.project / ".git/oc-box-apply"
        published, real = [], os.link

        def meddle():
            """Whatever is in the staging folder is the workspace's to change."""
            (stage / "new").mkdir(exist_ok=True)
            for path in stage.glob("new/*"):
                path.write_bytes(b"no\n")
            for name in ("0", "1"):
                (stage / "mine").write_bytes(b"no\n")
                os.replace(stage / "mine", stage / "new" / name)

        def link(source, target, **kwargs):
            if target in ("app.py", "keep.txt"):
                meddle()
            result = real(source, target, **kwargs)
            if target in ("app.py", "keep.txt"):
                published.append((self.project / target).read_bytes())
            return result

        with unittest.mock.patch.object(os, "link", link):
            with contextlib.suppress(checkout.ApplyError):
                self.apply(payload)
        self.assertEqual(published, [b"value = 2\n", b"new\n"])
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\n")
        self.assert_no_leftovers()

    def test_a_backup_that_was_changed_is_never_put_back(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        done = self.process(payload, "SIGKILL", 2)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        (self.project / ".git/oc-box-apply/old/0").write_bytes(b"not yours\n")
        with self.assertRaises(checkout.ApplyError) as raised:
            self.recover()
        self.assertEqual(
            (raised.exception.code, raised.exception.paths), ("incomplete", ["app.py"])
        )
        self.assertFalse((self.project / "app.py").exists())
        self.assertEqual((self.project / "keep.txt").read_bytes(), b"keep\n")
        git(self.project, "checkout", "-q", "app.py")
        reply = self.recover()
        ((path, place),) = reply["saved"]
        self.assertEqual((reply["state"], path), ("restored", "app.py"))
        self.assertEqual((self.project / ".git" / place).read_bytes(), b"not yours\n")
        self.assert_no_leftovers()

    def test_restoring_never_replaces_a_file_made_meanwhile(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        done = self.process(payload, "SIGKILL", 2)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        real = os.link

        def refused(source, target, **kwargs):
            if target == "app.py":
                self.write("app.py", b"newer\n")
                raise PermissionError(errno.EPERM, "no links")
            return real(source, target, **kwargs)

        with unittest.mock.patch.object(os, "link", refused):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.recover()
        self.assertEqual(raised.exception.code, "incomplete")
        self.assertEqual((self.project / "app.py").read_bytes(), b"newer\n")

    def test_a_folder_that_was_removed_comes_back_as_an_empty_folder(self):
        before = snapshot(self.project)
        payload = self.payload(("app.py", b"two\n"), ("gone/deep/only.txt", None))
        done = self.process(payload, "SIGKILL", 2)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        self.assertFalse((self.project / "gone").exists())
        # Whatever the checkout holds aside is the workspace's to fill.
        for folder in (self.project / ".git/oc-box-apply").glob("dirs/*"):
            (folder / "planted").write_bytes(b"x\n")
        self.assertEqual(self.recover()["state"], "restored")
        self.assertEqual(list(self.project.glob("gone/**/planted")), [])
        self.assertEqual(snapshot(self.project), before)

    def test_a_checkout_setting_cannot_hide_an_execute_bit(self):
        git(self.project, "config", "core.filemode", "false")
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        app = self.project / "app.py"
        with self.before_link("keep.txt", lambda: os.chmod(app, 0o755)):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(payload)
        self.assertEqual(raised.exception.code, "kept")
        # Nor what counts as uncommitted before anything is written.
        app.unlink()
        git(self.project, "checkout", "-q", "app.py")
        os.chmod(app, 0o755)
        self.assert_refused("dirty", payload, ["app.py"])

    def test_converted_line_endings_are_part_of_what_is_confirmed(self):
        git(self.project, "config", "core.autocrlf", "true")
        (self.project / "app.py").unlink()
        git(self.project, "checkout", "-q", "app.py")
        payload = self.payload(("app.py", b"value = 2\n"))
        writeset = self.writeset(payload)
        endings = checkout.line_endings(str(self.project), writeset)
        self.assertEqual(endings, {"app.py"})
        self.assertNotEqual(writeset.digest(endings), writeset.digest())
        self.assert_refused("dirty", payload, ["app.py"], crlf=frozenset())
        self.apply(payload, crlf=endings)
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\r\n")

    def test_line_endings_are_not_looked_for_in_files_too_large_to_be_them(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        writeset = self.writeset(payload)
        writeset = dataclasses.replace(writeset, crlf=frozenset(writeset.entries))
        with (self.project / "app.py").open("wb") as handle:
            handle.truncate(10_000)  # sparse, and longer than all old content
        read = []
        fingerprint = checkout._fingerprint

        def noted(folder, name, *rest, **options):
            read.append(name)
            return fingerprint(folder, name, *rest, **options)

        with (
            unittest.mock.patch.object(checkout, "_CRLF_BYTES", 1000),
            unittest.mock.patch.object(checkout, "_fingerprint", noted),
        ):
            checkout.line_endings(str(self.project), writeset)
        self.assertEqual(set(read), {"keep.txt"})
        # Nor in one that grew after its size was counted.
        git(self.project, "checkout", "-q", "app.py")
        root = os.open(self.project, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, root)
        oid = git(self.project, "rev-parse", "HEAD:app.py")
        self.assertTrue(checkout._matches(root, "app.py", "100644", oid, "sha1"))
        self.assertFalse(
            checkout._matches(root, "app.py", "100644", oid, "sha1", most=3)
        )

    def test_a_written_file_changed_before_the_end_fails_the_apply(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))

        def replace():
            (self.project / "app.py").unlink()
            self.write("app.py", b"not what was shown\n")

        with self.before_link("keep.txt", replace):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(payload)
        self.assertEqual(raised.exception.code, "kept")
        self.assertIn("app.py", raised.exception.paths)
        self.assertEqual((self.project / "keep.txt").read_bytes(), b"keep\n")

    def test_a_journal_only_the_checkout_holds_is_not_followed_by_the_host(self):
        stage = self.project / ".git/oc-box-apply"
        stage.mkdir()
        (stage / "journal").write_text(
            json.dumps(
                {
                    "state": "applying",
                    "head": None,
                    "filemode": True,
                    "ops": [],
                    "make": [],
                    "remove": ["old"],
                }
            )
        )
        before = snapshot(self.project)
        self.assert_refused("interrupted", self.payload(("app.py", b"two\n")))
        self.assertIsNone(self.recover())
        self.assertEqual(snapshot(self.project), before)
        self.assertTrue((stage / "journal").exists())

    def test_originals_removed_after_a_crash_are_reported_not_assumed_back(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        done = self.process(payload, "SIGKILL", 2)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        shutil.rmtree(self.project / ".git/oc-box-apply")
        with self.assertRaises(checkout.ApplyError) as raised:
            self.recover()
        self.assertEqual(
            (raised.exception.code, raised.exception.paths),
            ("incomplete", ["app.py", "keep.txt"]),
        )
        git(self.project, "checkout", "-q", "app.py", "keep.txt")
        reply = self.recover()
        self.assertEqual((reply["state"], reply["kept"]), ("restored", []))
        self.assertEqual(self.recover()["state"], "clean")

    def test_another_applys_staging_folder_is_not_recovered_by_an_old_record(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        done = self.process(payload, "SIGKILL", 2)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        # As after a downgrade: that one was recovered, and another left behind.
        stage = self.project / ".git/oc-box-apply"
        record = json.loads((stage / "journal").read_text())
        del record["id"]
        (stage / "journal").write_text(json.dumps(record))
        before = snapshot(self.project)
        self.assertIsNone(self.recover())
        self.assertEqual(snapshot(self.project), before)
        self.assertTrue((self.host / "apply-journal.json").exists())
        self.assertEqual(checkout.recover(str(self.project))["state"], "restored")
        reply = self.recover()
        self.assertEqual((reply["state"], reply["kept"]), ("restored", []))

    def arriving(self, name, data):
        """Put another file at ``name`` just before something takes it away."""
        unlink, move, arrived = os.unlink, checkout._move, []

        def arrive(source):
            if source == name and not arrived:
                arrived.append(True)
                unlink(self.project / name)
                self.write(name, data)

        def unlinking(source, *args, **kwargs):
            arrive(source)
            return unlink(source, *args, **kwargs)

        def moving(source_fd, source, *args, **kwargs):
            arrive(source)
            return move(source_fd, source, *args, **kwargs)

        @contextlib.contextmanager
        def both():
            with unittest.mock.patch.object(os, "unlink", unlinking):
                with unittest.mock.patch.object(checkout, "_move", moving):
                    yield

        return both()

    def test_a_file_that_arrives_while_rolling_back_is_not_deleted(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        done = self.process(payload, "SIGKILL", 3)  # app.py has been published
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        with self.arriving("app.py", b"theirs\n"):
            self.recover()
        self.assertEqual((self.project / "app.py").read_bytes(), b"theirs\n")
        self.assertEqual((self.project / "keep.txt").read_bytes(), b"keep\n")
        self.assert_no_leftovers()

    def test_a_file_taken_by_a_rollback_that_was_then_cut_short_is_kept(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        done = self.process(payload, "SIGKILL", 3)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        stop = unittest.mock.patch.object(
            checkout, "_give_back", side_effect=KeyboardInterrupt
        )
        with self.arriving("app.py", b"theirs\n"), stop:
            with self.assertRaises(KeyboardInterrupt):
                self.recover()
        reply = self.recover()
        ((path, place),) = reply["saved"]
        self.assertEqual((reply["state"], path), ("restored", "app.py"))
        self.assertEqual((self.project / ".git" / place).read_bytes(), b"theirs\n")
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 1\n")
        self.assert_no_leftovers()

    def test_a_set_aside_file_is_deleted_only_while_git_holds_it(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        write = checkout._write_journal

        def late(folder, record):
            write(folder, record)
            if record["state"] == "committed":  # saved through an open handle
                (self.project / ".git/oc-box-apply/old/0").write_bytes(b"late\n")

        with unittest.mock.patch.object(checkout, "_write_journal", late):
            self.assertEqual(self.apply(payload)["state"], "applied")
        saved = (self.project / ".git/oc-box-saved").glob("*")
        self.assertEqual([path.read_bytes() for path in saved], [b"late\n"])
        self.assert_no_leftovers()

    def test_a_folder_apply_did_not_make_is_not_removed(self):
        payload = self.payload(("made/new.txt", b"x\n"))
        real = os.mkdir

        def first(name, *args, **kwargs):
            if name == "made":
                real(name, *args, **kwargs)  # someone else, just before
            return real(name, *args, **kwargs)

        with unittest.mock.patch.object(os, "mkdir", first):
            with self.assertRaises(checkout.ApplyError):
                self.apply(payload)
        self.assertTrue((self.project / "made").is_dir())

    def test_a_rollback_cut_short_is_never_taken_for_success(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", None))
        cut = (
            "def killed(*args): os.kill(os.getpid(), signal.SIGKILL)\n"
            "checkout._restore = killed\n"
        )
        failures = {
            "the checkout's journal cannot be updated": (
                "write = checkout._write_journal\n"
                "def failing(folder, record):\n"
                "    if record['state'] == 'committed': raise OSError(5, 'io')\n"
                "    write(folder, record)\n"
                "checkout._write_journal = failing\n"
            ),
            "the host's journal fails after it is written": (
                "write = checkout.Journal.write\n"
                "def failing(self, record):\n"
                "    write(self, record)\n"
                "    if record['state'] == 'committed': raise OSError(5, 'io')\n"
                "checkout.Journal.write = failing\n"
            ),
        }
        for name, failure in failures.items():
            with self.subTest(name):
                git(self.project, "reset", "-q", "--hard")
                before = snapshot(self.project)
                script = self.child(failure + cut) + "print(run())\n"
                done = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", script],
                    input=payload,
                    capture_output=True,
                    timeout=120,
                )
                reply = self.recover()
                if done.returncode == 0:  # nothing was ever undone
                    self.assertEqual(done.stdout, b"applied\n")
                    app = self.project / "app.py"
                    self.assertEqual(app.read_bytes(), b"value = 2\n")
                    self.assertFalse((self.project / "keep.txt").exists())
                else:
                    self.assertEqual(reply["state"], "restored")
                    self.assertEqual(snapshot(self.project), before)

    def test_nothing_is_undone_while_the_record_may_say_it_finished(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        write, states = checkout.Journal.write, []

        def failing(journal, record):
            states.append(record["state"])
            if len(states) == 3:  # it cannot be taken back
                raise OSError(5, "io")
            write(journal, record)
            if record["state"] == "committed":
                raise OSError(5, "io")

        with unittest.mock.patch.object(checkout.Journal, "write", failing):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(payload)
        self.assertEqual(raised.exception.code, "incomplete")
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\n")
        self.assertEqual(self.recover()["state"], "applied")
        self.assert_no_leftovers()

    def stuck(self):
        """The staging folder cannot be cleared away."""
        real = os.rmdir

        def rmdir(name, *args, **kwargs):
            if name == "old" and args == () and self.in_stage(kwargs["dir_fd"]):
                raise OSError(errno.EBUSY, "busy")
            return real(name, *args, **kwargs)

        return unittest.mock.patch.object(os, "rmdir", rmdir)

    def in_stage(self, descriptor):
        folder = os.readlink(f"/proc/self/fd/{descriptor}")
        return folder.endswith("/.git/oc-box-apply")

    def outcome(self, call):
        try:
            return call()["state"]
        except checkout.ApplyError as error:
            return error.code

    def test_the_hosts_record_stays_until_the_staging_folder_is_gone(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        record = self.host / "apply-journal.json"
        real = os.link

        def full(source, target, **kwargs):
            if target == "keep.txt" and source.startswith("/proc/self/fd/"):
                raise OSError(28, "full")
            return real(source, target, **kwargs)

        def killed():
            done = self.process(payload, "SIGKILL", 3)
            self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
            return self.outcome(self.recover)

        def rolled_back():
            failing = unittest.mock.patch.object(os, "link", full)
            with failing:
                return self.outcome(lambda: self.apply(payload))

        def applied():
            return self.outcome(lambda: self.apply(payload))

        for case, run, said, then in (
            ("recovery", killed, "incomplete", "restored"),
            ("an apply's rollback", rolled_back, "incomplete", "restored"),
            ("a finished apply", applied, "applied", "applied"),
        ):
            with self.subTest(case):
                git(self.project, "reset", "-q", "--hard")
                with self.stuck():
                    self.assertEqual(run(), said)
                    self.assertTrue(record.exists())
                    # Neither a later apply may drop it.
                    with self.assertRaises(checkout.ApplyError):
                        self.apply(payload)
                    self.assertTrue(record.exists())
                # Still the host's to recover, not left to the workspace.
                self.assertEqual(self.outcome(self.recover), then)
                self.assertFalse(record.exists())
                self.assert_no_leftovers()

    def test_nothing_but_a_folder_at_the_staging_path_means_it_is_gone(self):
        payload = self.payload(("one.txt", b"1\n"), ("two.txt", b"2\n"))
        done = self.process(payload, "SIGKILL", 3)  # one.txt has been published
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        stage, aside = self.project / ".git/oc-box-apply", self.project / ".git/aside"
        stage.rename(aside)
        record = self.host / "apply-journal.json"
        kept = record.read_bytes()
        before = snapshot(self.project)
        for kind, plant in (
            ("a file", lambda: stage.write_bytes(b"")),
            ("a link to it", lambda: os.symlink(aside, stage)),
            ("a pipe", lambda: os.mkfifo(stage)),
        ):
            with self.subTest(kind):
                record.write_bytes(kept)
                plant()
                self.assertEqual(self.outcome(self.recover), "incomplete")
                self.assertTrue(record.exists())
                self.assertEqual(snapshot(self.project), before)
                # Nor is it clean for the engine, or with no record of the host's.
                engine = functools.partial(checkout.recover, str(self.project))
                self.assertEqual(self.outcome(engine), "incomplete")
                record.unlink()
                self.assertEqual(self.outcome(self.recover), "incomplete")
                stage.unlink()
        record.write_bytes(kept)
        aside.rename(stage)
        self.assertEqual(self.outcome(self.recover), "restored")
        self.assertFalse((self.project / "one.txt").exists())
        self.assert_no_leftovers()

    def test_a_journal_that_cannot_be_looked_for_is_not_a_missing_one(self):
        payload = self.payload(("one.txt", b"1\n"), ("two.txt", b"2\n"))
        done = self.process(payload, "SIGKILL", 3)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        (self.host / "apply-journal.json").unlink()  # only the checkout's is left
        journal = self.project / ".git/oc-box-apply/journal"
        real = os.stat

        def denied(name, *args, **kwargs):
            if name == "journal" and self.in_stage(kwargs.get("dir_fd")):
                raise PermissionError(errno.EACCES, "denied")
            return real(name, *args, **kwargs)

        with unittest.mock.patch.object(os, "stat", denied):
            self.assertEqual(self.outcome(self.recover), "failed")
        self.assertTrue(journal.exists())
        self.assertIsNone(self.recover())  # the engine's to act on

    def test_a_tidy_up_that_failed_is_not_nothing_to_recover(self):
        stage = self.project / ".git/oc-box-apply"
        (stage / "old").mkdir(parents=True)  # leftovers that no record explains
        with self.stuck():
            self.assertEqual(self.outcome(self.recover), "incomplete")
        self.assertEqual(self.outcome(self.recover), "clean")
        self.assert_no_leftovers()

    def test_a_folder_swapped_away_does_not_count_as_a_file_removed(self):
        payload = self.payload(("old/new.txt", b"x\n"), ("zz.txt", b"y\n"))
        before = snapshot(self.project)
        done = self.process(payload, "SIGKILL", 3)  # old/new.txt has been published
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        folder, aside = self.project / "old", self.project / "aside"
        folder.rename(aside)
        os.symlink("aside", folder)
        self.assertEqual(self.outcome(self.recover), "incomplete")
        self.assertTrue((self.host / "apply-journal.json").exists())
        folder.unlink()
        aside.rename(folder)
        self.assertEqual(self.outcome(self.recover), "restored")
        self.assertEqual(snapshot(self.project), before)

        # With the staging folder gone, the new file is at least named.
        done = self.process(payload, "SIGKILL", 3)
        shutil.rmtree(self.project / ".git/oc-box-apply")
        folder.rename(aside)
        os.symlink("aside", folder)
        self.assertEqual(self.recover()["kept"], ["old/new.txt"])

    def test_a_deletion_is_not_done_where_a_link_has_taken_its_folder(self):
        outside = self.root / "outside"
        (outside / "deep").mkdir(parents=True)
        (outside / "deep/only.txt").write_bytes(b"delete me\n")
        payload = self.payload(("gone/deep/only.txt", None), ("zz.txt", b"y\n"))
        swap = functools.partial(os.symlink, outside, self.project / "gone")
        with self.before_link("zz.txt", swap):
            said = self.outcome(lambda: self.apply(payload))
        self.assertNotEqual(said, "applied")
        self.assertTrue((self.host / "apply-journal.json").exists())
        self.assertEqual((outside / "deep/only.txt").read_bytes(), b"delete me\n")

    def test_endless_and_special_files_cannot_hold_the_host(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        (self.project / "app.py").unlink()
        os.mkfifo(self.project / "app.py")
        with self.assertRaises(checkout.ApplyError) as raised:
            self.apply(payload)
        self.assertEqual(raised.exception.code, "dirty")
        (self.project / "app.py").unlink()
        with (self.project / "app.py").open("wb") as handle:
            handle.truncate(2 * checkout.MAX_CONTENT + 1)  # sparse
        with self.assertRaises(checkout.ApplyError) as raised:
            self.apply(payload)
        self.assertEqual(raised.exception.code, "large")

    def test_a_reftable_checkout_is_applied_and_a_split_index_refused(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        git(self.project, "update-index", "--split-index")
        self.assert_refused("index", payload)
        git(self.project, "update-index", "--no-split-index")
        try:
            git(self.project, "refs", "migrate", "--ref-format=reftable")
        except subprocess.CalledProcessError:
            self.skipTest("this Git cannot make a reftable checkout")
        self.assertEqual(self.apply(payload)["state"], "applied")


def no_unnamed_files(code=errno.EOPNOTSUPP):
    """A filesystem that cannot make a file without a name."""
    real = os.open

    def opening(path, flags, *args, **kwargs):
        if flags & os.O_TMPFILE == os.O_TMPFILE:
            raise OSError(code, os.strerror(code))
        return real(path, flags, *args, **kwargs)

    return unittest.mock.patch.object(os, "open", opening)


class WorkspaceApplyTests(CheckoutFixture):
    """The earlier method, for a checkout the host cannot write."""

    def write_here(self, payload, **options):
        writeset = self.writeset(payload)
        options.setdefault("crlf", checkout.line_endings(str(self.project), writeset))
        return checkout.apply_in_workspace(str(self.project), writeset, **options)

    def outcome(self, call):
        try:
            return call()["state"]
        except checkout.ApplyError as error:
            return error.code

    def content(self):
        return {
            name: found[-1] if len(found) == 4 else found[:2]
            for name, found in snapshot(self.project).items()
        }

    def killed(self, payload, number, before=""):
        """Apply from the workspace in a child killed at the given hard link."""
        script = self.child(
            "real, seen = os.link, []\n"
            "def link(*a, **k):\n"
            "    seen.append(1)\n"
            f"    if len(seen) == {number}:\n"
            "        os.kill(os.getpid(), signal.SIGKILL)\n"
            "    return real(*a, **k)\n"
            "os.link = link\n"
        ) + (f"checkout.apply_in_workspace({str(self.project)!r}, writeset)\n")
        done = subprocess.run(
            [sys.executable, "-I", "-B", "-c", before + script],
            input=payload,
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)

    def test_only_a_filesystem_that_cannot_do_it_reads_as_lacking(self):
        project, before = str(self.project), snapshot(self.project)
        listed = sorted(os.listdir(self.project / ".git"))
        self.assertFalse(checkout.lacks_unnamed_files(project))
        for code, lacking in (
            (errno.EOPNOTSUPP, True),
            (errno.EISDIR, True),
            (errno.EACCES, False),
            (errno.EROFS, False),
            (errno.ENOSPC, False),
            (errno.EIO, False),
        ):
            with self.subTest(errno.errorcode[code]), no_unnamed_files(code):
                self.assertIs(checkout.lacks_unnamed_files(project), lacking)
        self.assertFalse(checkout.lacks_unnamed_files(str(self.root / "nowhere")))
        self.assertEqual(snapshot(self.project), before)
        self.assertEqual(sorted(os.listdir(self.project / ".git")), listed)

    def test_the_host_still_refuses_to_write_such_a_checkout(self):
        with no_unnamed_files():
            self.assert_refused("filesystem", self.everything())
        self.assert_no_leftovers()

    def test_it_writes_what_the_host_would(self):
        payload = self.everything()
        self.apply(payload)
        written = self.content()
        git(self.project, "reset", "-q", "--hard")
        git(self.project, "clean", "-qfd")
        with no_unnamed_files():
            reply = self.write_here(payload)
        self.assertEqual(reply["state"], "applied")
        self.assertIn("gone/deep/only.txt", reply["removed"])
        self.assertEqual(self.content(), written)
        self.assert_no_leftovers()

    def test_a_killed_run_is_undone_without_a_record_of_the_hosts(self):
        payload = self.everything()
        before = snapshot(self.project)
        for number in (1, 3, 6):  # the probe's two links, then publications
            with self.subTest(link=number):
                self.killed(payload, number)
                # Nothing of the host's: it is the workspace's to recover.
                if number > 2:
                    self.assertIsNone(self.recover())
                    with self.assertRaises(checkout.ApplyError) as raised:
                        self.apply(payload)
                    self.assertEqual(raised.exception.code, "interrupted")
                    self.assertEqual(
                        self.outcome(lambda: self.write_here(payload)), "interrupted"
                    )
                checkout.recover(str(self.project))
                self.assertEqual(snapshot(self.project), before)
                self.assert_no_leftovers()

    def test_a_failed_write_is_undone(self):
        payload = self.everything()
        before = snapshot(self.project)
        real = os.link

        def full(source, target, **kwargs):
            if target == "tool.sh" and not source.startswith("/proc/"):
                raise OSError(errno.ENOSPC, "full")  # publishing, not restoring
            return real(source, target, **kwargs)

        with unittest.mock.patch.object(os, "link", full):
            self.assertEqual(self.outcome(lambda: self.write_here(payload)), "failed")
        self.assertEqual(snapshot(self.project), before)
        self.assert_no_leftovers()

    def test_it_refuses_what_the_host_refuses(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        self.write("app.py", b"my edit\n")
        before = snapshot(self.project)
        self.assertEqual(self.outcome(lambda: self.write_here(payload)), "dirty")
        git(self.project, "checkout", "-q", "app.py")
        before = snapshot(self.project)
        self.assertEqual(
            self.outcome(lambda: self.write_here(payload, mounts={"app.py"})),
            "filesystem",
        )
        self.assertEqual(snapshot(self.project), before)
        self.assert_no_leftovers()

    def test_modes_are_judged_as_gits_filemode_says(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        (self.project / "app.py").chmod(0o755)  # as on a Windows drive
        self.assertEqual(self.outcome(lambda: self.write_here(payload)), "dirty")
        self.assertEqual(
            self.outcome(lambda: self.write_here(payload, filemode=False)), "applied"
        )
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\n")


def can_bind_mount():
    """Whether a namespace of our own may bind mount, as a real mount needs."""
    with tempfile.TemporaryDirectory() as folder:
        try:
            done = subprocess.run(
                ["unshare", "-Urm", "mount", "--bind", folder, folder],
                capture_output=True,
                timeout=30,
            )
        except OSError:
            return False
    return done.returncode == 0


@unittest.skipUnless(can_bind_mount(), "needs a user namespace that may bind mount")
class MountTests(CheckoutFixture):
    """A bind mount of the same filesystem inside the checkout: no device number
    shows it, and Podman lists only the mounts it made."""

    def setUp(self):
        super().setUp()
        self.outside = self.root / "outside"
        self.outside.mkdir()

    def mounted(self, source, target, payload, call="run()"):
        """What ``call`` gives in a child that alone sees ``source`` mounted over
        ``target``."""
        mount = ["mount", "--bind", str(source), str(target)]
        script = (
            f"import subprocess\nsubprocess.run({mount!r}, check=True)\n"
            + self.child("")
            + f"try:\n    print({call})\n"
            "except checkout.ApplyError as error:\n    print(error.code)\n"
        )
        done = subprocess.run(
            ["unshare", "-Urm", sys.executable, "-I", "-B", "-c", script],
            input=payload,
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.decode().strip()

    def assert_refused_under(
        self, name, change, call="run()", source=None, code="filesystem"
    ):
        """Nothing is written, inside or out, with a copy of ``name`` mounted
        over it."""
        if source is None:
            source = self.outside / "copy"
            shutil.rmtree(source, True)
            shutil.copytree(self.project / name, source, symlinks=True)
        payload = self.payload(change)
        inside, outside = snapshot(self.project), snapshot(self.outside)
        found = self.mounted(source, self.project / name, payload, call)
        self.assertEqual(snapshot(self.outside), outside)
        self.assertEqual(found, code)
        self.assertEqual(snapshot(self.project), inside)
        self.assert_no_leftovers()

    def test_nothing_is_written_into_a_folder_mounted_from_elsewhere(self):
        for change in (
            ("old/new.txt", b"x\n"),
            ("old/sub/new.txt", b"x\n"),
            ("old/name.txt", b"changed\n"),
            ("old/name.txt", None),
        ):
            with self.subTest(change=change[:2]):
                self.assert_refused_under("old", change)

    def test_a_file_mounted_over_one_to_be_replaced_is_refused(self):
        source = self.outside / "app.py"
        source.write_bytes(b"value = 1\n")
        self.assert_refused_under("app.py", ("app.py", b"two\n"), source=source)

    def test_a_git_folder_mounted_from_elsewhere_is_refused(self):
        self.assert_refused_under(".git", ("added.txt", b"x\n"))

    def test_the_workspaces_writer_stays_in_the_checkout_too(self):
        call = f"checkout.apply_in_workspace({str(self.project)!r}, writeset)['state']"
        self.assert_refused_under("old", ("old/new.txt", b"x\n"), call)

    def test_recovery_writes_nothing_through_a_mount(self):
        payload = self.payload(("gone/deep/only.txt", None), ("added.txt", b"x\n"))
        # The probe's link, then the one that would publish the new file.
        done = self.process(payload, "SIGKILL", 2)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        self.assertFalse((self.project / "gone").exists())
        source = self.outside / "empty"
        source.mkdir()
        (self.project / "gone").mkdir()
        call = (
            f"checkout.recover({str(self.project)!r}, "
            "journal=checkout.Journal(folder))['state']"
        )
        found = self.mounted(source, self.project / "gone", payload, call)
        self.assertEqual(os.listdir(source), [])
        self.assertEqual(found, "incomplete")
        # Unmounted, it can be recovered after all.
        self.assertEqual(self.recover()["state"], "restored")
        only = self.project / "gone/deep/only.txt"
        self.assertEqual(only.read_bytes(), b"delete me\n")
        self.assert_no_leftovers()

    def test_where_the_mount_cannot_be_told_nothing_is_written(self):
        unknown = OSError(errno.EXDEV, "unknown")
        with unittest.mock.patch.object(checkout, "_mount", side_effect=unknown):
            self.assert_refused("filesystem", self.payload(("old/new.txt", b"x\n")))
        self.assert_no_leftovers()


def no_exclusive_renames():
    """A filesystem that cannot rename without replacing."""
    refused = OSError(errno.EINVAL, os.strerror(errno.EINVAL))
    return unittest.mock.patch.object(
        checkout, "_rename_noreplace", side_effect=refused
    )


class BackupSlotTests(CheckoutFixture):
    """The workspace can fill a backup slot before an original is moved there."""

    def planted(self, state):
        """Fill the first slot once it is there, before anything moves."""
        real = checkout._write_journal

        def write(stage_fd, journal):
            real(stage_fd, journal)
            if journal["state"] == state:
                (self.project / ".git/oc-box-apply/old/0").write_bytes(b"theirs\n")

        return unittest.mock.patch.object(checkout, "_write_journal", write)

    def assert_both_survive(self, apply):
        with self.assertRaises(checkout.ApplyError):
            apply()
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 1\n")
        files = (p for p in (self.project / ".git").rglob("*") if p.is_file())
        self.assertEqual(sum(p.read_bytes() == b"theirs\n" for p in files), 1)

    def write_here(self):
        writeset = self.writeset(self.payload(("app.py", b"value = 2\n")))
        return checkout.apply_in_workspace(str(self.project), writeset)

    def test_the_host_replaces_nothing_in_a_slot(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        with self.planted("writing"):
            self.assert_both_survive(lambda: self.apply(payload))

    def test_the_workspaces_writer_replaces_nothing_in_a_slot(self):
        with self.planted("applying"):
            self.assert_both_survive(self.write_here)

    def test_without_such_a_rename_the_host_refuses_before_anything_moves(self):
        with no_exclusive_renames():
            self.assert_refused("filesystem", self.payload(("app.py", b"two\n")))
        self.assert_no_leftovers()

    def test_without_such_a_rename_the_workspaces_writer_looks_first(self):
        with no_exclusive_renames(), self.planted("applying"):
            self.assert_both_survive(self.write_here)
        with no_exclusive_renames():
            self.assertEqual(self.write_here()["state"], "applied")
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\n")

    def test_a_libc_without_the_wrapper_still_replaces_nothing(self):
        real = checkout._libc()

        class Bare:
            syscall = real.syscall

        with unittest.mock.patch.object(checkout, "_libc", return_value=Bare()):
            payload = self.payload(("app.py", b"value = 2\n"))
            with self.planted("writing"):
                self.assert_both_survive(lambda: self.apply(payload))
            (self.project / ".git/oc-box-apply").exists() and self.recover()
            self.assertEqual(self.apply(payload)["state"], "applied")


class NoHostMoveReplacesTests(CheckoutFixture):
    """Where a rename that cannot replace is rejected, the host moves nothing."""

    def plain_renames(self):
        """``(patch, names)``: before any rename that could replace, a file
        appears where it is about to go."""
        real, names = os.rename, []

        def rename(source, target, **kwargs):
            folder = kwargs.get("dst_dir_fd")
            if folder is not None and source != "journal.tmp":
                names.append(target)
                with contextlib.suppress(FileExistsError):
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    descriptor = os.open(target, flags, 0o600, dir_fd=folder)
                    os.write(descriptor, b"appeared\n")
                    os.close(descriptor)
            return real(source, target, **kwargs)

        return unittest.mock.patch.object(os, "rename", rename), names

    def originals_are_recoverable(self, *paths):
        """Each is where it was, or set aside, byte for byte."""
        aside = self.project / ".git/oc-box-apply/old"
        kept = [p.read_bytes() for p in aside.iterdir()] if aside.exists() else []
        for path in paths:
            found = self.project / path
            if not found.exists() or found.read_bytes() != self.FILES[path]:
                self.assertIn(self.FILES[path], kept, path)

    def killed(self):
        """An apply killed once ``app.py`` is published."""
        payload = self.payload(
            ("app.py", b"value = 2\n"), ("keep.txt", b"new\n"), ("tool.sh", None)
        )
        done = self.process(payload, "SIGKILL", 3)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)

    def assert_recovery_stops(self):
        renames, used = self.plain_renames()
        with no_exclusive_renames(), renames:
            with self.assertRaises(checkout.ApplyError) as raised:
                self.recover()
        self.assertEqual(used, [], "the host used a rename that replaces")
        self.assertEqual(raised.exception.code, "stuck")
        self.assertTrue((self.host / "apply-journal.json").exists())
        self.originals_are_recoverable("app.py", "keep.txt", "tool.sh")

    def assert_recovers_later(self, before):
        self.assertEqual(self.recover()["state"], "restored")
        self.assertEqual(snapshot(self.project).keys(), before.keys())
        for path in ("app.py", "keep.txt", "tool.sh"):
            self.assertEqual((self.project / path).read_bytes(), self.FILES[path])

    def test_recovery_never_uses_a_rename_that_replaces(self):
        before = snapshot(self.project)
        self.killed()
        self.assert_recovery_stops()
        self.assert_recovers_later(before)
        self.assert_no_leftovers()

    def test_nor_to_keep_what_it_cannot_vouch_for(self):
        before = snapshot(self.project)
        self.killed()
        # Left in the staging folder, as by a rollback that was cut short.
        stage = self.project / ".git/oc-box-apply"
        (stage / "held").mkdir(exist_ok=True)
        (stage / "held/theirs").write_bytes(b"theirs\n")
        self.assert_recovery_stops()
        self.assertEqual((stage / "held/theirs").read_bytes(), b"theirs\n")
        self.assert_recovers_later(before)
        (saved,) = (self.project / ".git/oc-box-saved").iterdir()
        self.assertEqual(saved.read_bytes(), b"theirs\n")

    def test_nor_does_a_failed_apply_as_it_rolls_back(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        real_publish, real_rename = checkout._publish, checkout._rename_noreplace
        published = []

        def publish(*args, **kwargs):
            if published:
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            published.append(True)
            real_publish(*args, **kwargs)

        def rename(*args):  # works until something has been published
            if published:
                raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))
            real_rename(*args)

        renames, used = self.plain_renames()
        with (
            unittest.mock.patch.object(checkout, "_publish", publish),
            unittest.mock.patch.object(checkout, "_rename_noreplace", rename),
            renames,
        ):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(payload)
        self.assertEqual(used, [], "the host used a rename that replaces")
        self.assertEqual(raised.exception.code, "stuck")
        self.originals_are_recoverable("app.py", "keep.txt")
        self.assertEqual(self.recover()["state"], "restored")
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 1\n")
        self.assert_no_leftovers()


def listing(folder):
    with os.scandir(folder) as entries:
        return sorted(
            (entry.name, entry.inode())
            for entry in entries
            if entry.name != "oc-box-apply.lock"
        )


class Syncs:
    """The project's folders that changed since they were last synced."""

    def __init__(self, project):
        self.project, self.seen = str(project), {}
        for folder, _, _ in os.walk(self.project):  # as it is now counts
            self.seen[self.identity(folder)] = listing(folder)

    def identity(self, folder):
        info = os.stat(folder)
        return info.st_dev, info.st_ino

    def unsynced(self):
        return sorted(
            os.path.relpath(folder, self.project)
            for folder, _, _ in os.walk(self.project)
            if self.seen.get(self.identity(folder), []) != listing(folder)
        )

    def watching(self):
        real = os.fsync

        def fsync(descriptor):
            real(descriptor)
            info = os.fstat(descriptor)
            if stat.S_ISDIR(info.st_mode):
                # Reopened: a listing through a used descriptor can miss what
                # was added since it was opened.
                fresh = os.open(f"/proc/self/fd/{descriptor}", os.O_RDONLY)
                try:
                    self.seen[info.st_dev, info.st_ino] = listing(fresh)
                finally:
                    os.close(fresh)

        return unittest.mock.patch.object(os, "fsync", fsync)

    def checked_at(self, owner, name, found, when=lambda *args: True):
        """Note what is unsynced each time ``owner.name`` is about to run."""
        real = getattr(owner, name)

        def call(*args, **kwargs):
            if when(*args):
                found.extend(self.unsynced())
            return real(*args, **kwargs)

        return unittest.mock.patch.object(owner, name, call)


class DurabilityTests(CheckoutFixture):
    """Success is recorded only once what was done would survive a power cut."""

    FILES = {**CheckoutFixture.FILES, "pair/one": b"1\n", "pair/two": b"2\n"}

    def changes(self, *more):
        """A folder that only loses a file, folders that go, and new ones."""
        return self.payload(
            ("pair/one", None),
            ("gone/deep/only.txt", None),
            ("new/nested/file.py", b"print()\n"),
            *more,
        )

    def committed_record(self, journal, record):
        return record["state"] == "committed"

    def test_every_changed_folder_is_synced_before_an_apply_is_recorded(self):
        payload, found, early = self.changes(), [], []
        syncs = Syncs(self.project)
        published = syncs.checked_at(checkout, "_publish", early)
        recorded = syncs.checked_at(
            checkout.Journal, "write", found, self.committed_record
        )
        with syncs.watching(), published, recorded:
            self.assertEqual(self.apply(payload)["state"], "applied")
        self.assertEqual(found, [])
        # The originals were safely aside before anything new was published.
        self.assertNotIn(".git/oc-box-apply/old", early)
        self.assertNotIn("pair", early)

    def test_the_list_of_new_files_is_durable_before_one_is_published(self):
        payload, found = self.payload(("added.txt", b"x\n")), []
        syncs = Syncs(self.host)
        named = syncs.checked_at(
            checkout,
            "_name",
            found,
            lambda pin, folder, name: not name.startswith("probe-"),
        )
        with syncs.watching(), named:
            self.apply(payload)
        self.assertEqual(found, [])

    def test_the_workspaces_writer_syncs_them_too(self):
        writeset, found = self.writeset(self.changes()), []
        syncs = Syncs(self.project)
        recorded = syncs.checked_at(
            checkout,
            "_write_journal",
            found,
            lambda stage_fd, record: record["state"] == "committed",
        )
        with syncs.watching(), recorded:
            checkout.apply_in_workspace(str(self.project), writeset)
        self.assertEqual(found, [])

    def assert_recovery_syncs(self, recover):
        """Before the set-aside files are dropped and before the record is."""
        found, syncs = [], Syncs(self.project)
        dropped = syncs.checked_at(checkout, "_discard", found)
        forgotten = syncs.checked_at(checkout.Journal, "remove", found)
        with syncs.watching(), dropped, forgotten:
            self.assertEqual(recover()["state"], "restored")
        self.assertEqual(found, [])
        self.assertEqual(syncs.unsynced(), [])

    def test_a_recovery_syncs_what_it_put_back(self):
        payload = self.changes(("app.py", b"value = 2\n"))
        # The probe's link and app.py's are made; the next new file's is not.
        done = self.process(payload, "SIGKILL", 3)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        self.assert_recovery_syncs(self.recover)

    def test_the_engines_recovery_syncs_it_too(self):
        payload = self.changes(("app.py", b"value = 2\n"))
        script = (
            self.child(
                "real, seen = os.link, []\n"
                "def link(*a, **k):\n"
                "    seen.append(1)\n"
                "    if len(seen) == 4:\n"  # two probes and app.py
                "        os.kill(os.getpid(), signal.SIGKILL)\n"
                "    return real(*a, **k)\n"
                "os.link = link\n"
            )
            + f"checkout.apply_in_workspace({str(self.project)!r}, writeset)\n"
        )
        done = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script],
            input=payload,
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        self.assert_recovery_syncs(lambda: checkout.recover(str(self.project)))

    def test_a_folder_that_cannot_be_synced_stops_the_apply(self):
        payload, pair = self.changes(), os.stat(self.project / "pair").st_ino
        real = os.fsync

        def fsync(descriptor):
            if os.fstat(descriptor).st_ino == pair:
                raise OSError(errno.EIO, os.strerror(errno.EIO))
            real(descriptor)

        with unittest.mock.patch.object(os, "fsync", fsync):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.apply(payload)
        self.assertEqual(raised.exception.code, "incomplete")
        self.assertEqual(self.recover()["state"], "restored")
        self.assertEqual((self.project / "pair/one").read_bytes(), b"1\n")
        self.assertFalse((self.project / "new").exists())


class AcknowledgedPathTests(CheckoutFixture):
    """Where the user accepted that the workspace writes, everything apply did
    before the host wrote results works: the engine's own stage is driven, with
    only the loading of its stored result stood in."""

    def acknowledged(self, *changes):
        entries = self.entries(*changes)
        writeset = self.writeset(self.payload(*changes))
        endings = checkout.line_endings(str(self.project), writeset, filemode=False)
        args = {
            "base": self.base,
            "head": self.base,
            "mounts": [],
            "write_set": writeset.digest(endings),
        }

        @contextlib.contextmanager
        def derived(*_):
            yield {"head": self.base}, lambda contents=True: iter(entries), None

        engine = SimpleNamespace(project=str(self.project))
        with unittest.mock.patch.object(stages, "_select"):
            with unittest.mock.patch.object(stages, "_derive", derived):
                return stages.HANDLERS["stage-write"](engine, args)

    def recover_there(self):
        engine = SimpleNamespace(project=str(self.project))
        return stages.HANDLERS["stage-recover"](engine, {})

    def mark(self, *folders):
        for folder in folders:  # as every folder on NFSv4 has its access list
            os.setxattr(self.project / folder, "user.nfs4_acl", b"rules")

    def test_a_folder_with_access_rules_is_removed(self):
        self.mark("gone", "gone/deep")
        reply = self.acknowledged(("gone/deep/only.txt", None))
        self.assertEqual(reply, {"state": "applied"})
        self.assertFalse((self.project / "gone").exists())
        self.assert_no_leftovers()

    def test_and_recovery_gives_it_back_with_them(self):
        self.mark("gone", "gone/deep")
        payload = self.payload(("gone/deep/only.txt", None), ("added.txt", b"x\n"))
        script = (
            self.child(
                "real, seen = os.link, []\n"
                "def link(*a, **k):\n"
                "    seen.append(1)\n"
                "    if len(seen) == 3:\n"  # two probes, then the new file
                "        os.kill(os.getpid(), signal.SIGKILL)\n"
                "    return real(*a, **k)\n"
                "os.link = link\n"
            )
            + f"checkout.apply_in_workspace({str(self.project)!r}, writeset)\n"
        )
        done = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script],
            input=payload,
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        self.assertEqual(self.recover_there()["state"], "restored")
        for folder in ("gone", "gone/deep"):
            found = os.getxattr(self.project / folder, "user.nfs4_acl")
            self.assertEqual(found, b"rules")

    def test_a_folder_of_another_user_is_removed(self):
        try:
            os.chown(self.project / "gone/deep", 1000, -1)
        except OSError:
            self.skipTest("cannot give a folder another owner here")
        reply = self.acknowledged(("gone/deep/only.txt", None))
        self.assertEqual(reply, {"state": "applied"})

    def test_a_split_index_is_read_as_git_reads_it(self):
        git(self.project, "update-index", "--split-index")
        reply = self.acknowledged(("app.py", b"value = 2\n"))
        self.assertEqual(reply, {"state": "applied"})
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\n")

    def test_a_git_folder_elsewhere_in_the_project_is_used(self):
        aside = self.project / ".repo"
        (self.project / ".git").rename(aside)
        (self.project / ".git").write_text(f"gitdir: {aside}\n")
        reply = self.acknowledged(("app.py", b"value = 2\n"))
        self.assertEqual(reply, {"state": "applied"})
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 2\n")
        self.assertEqual(list(aside.glob("oc-box-apply*")), [])
        # The host then finds it cannot write there, and leaves recovery alone.
        with no_unnamed_files():
            self.assertTrue(checkout.lacks_unnamed_files(str(self.project)))
        data = {"project": str(self.project)}
        host = factory_orch_host.WorkspaceHost(None, None, data)
        self.assertIsNone(host.recover(self.journal.directory))

    def test_a_recovery_there_names_every_file_in_pages(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        script = (
            self.child(
                "real, seen = os.link, []\n"
                "def link(*a, **k):\n"
                "    seen.append(1)\n"
                "    if len(seen) == 3:\n"  # two probes, then app.py
                "        os.kill(os.getpid(), signal.SIGKILL)\n"
                "    return real(*a, **k)\n"
                "os.link = link\n"
            )
            + f"checkout.apply_in_workspace({str(self.project)!r}, writeset)\n"
        )
        done = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script],
            input=payload,
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        for original in (self.project / ".git/oc-box-apply/old").iterdir():
            original.write_bytes(b"")
        engine = SimpleNamespace(project=str(self.project))
        reply = stages.HANDLERS["stage-recover"](engine, {})
        self.assertEqual((reply["state"], reply["unrestored"]), ("incomplete", 2))
        with unittest.mock.patch.object(stages, "_NAMES_PAGE", 1):
            pages = [
                stages.HANDLERS["stage-unrestored"](engine, {"offset": offset})
                for offset in (0, 1)
            ]
        self.assertEqual(
            pages,
            [{"paths": ["app.py"], "next": 1}, {"paths": ["keep.txt"], "next": None}],
        )

    def written(self, folder):
        """When anything in ``folder`` was last added, removed or renamed."""
        return {
            directory: os.stat(directory).st_mtime_ns
            for directory, _, _ in os.walk(folder)
        }

    def killed_there(self, payload):
        script = (
            self.child(
                "real, seen = os.link, []\n"
                "def link(*a, **k):\n"
                "    seen.append(1)\n"
                "    if len(seen) == 3:\n"  # two probes, then app.py
                "        os.kill(os.getpid(), signal.SIGKILL)\n"
                "    return real(*a, **k)\n"
                "os.link = link\n"
            )
            + f"checkout.apply_in_workspace({str(self.project)!r}, writeset)\n"
        )
        done = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script],
            input=payload,
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)

    def test_a_git_folder_outside_the_project_is_never_written(self):
        outside, dotgit = self.root / "outside", self.project / ".git"
        shutil.copytree(dotgit, outside, symlinks=True)
        dotgit.rename(self.root / "aside")

        def through_a_link():
            os.symlink(outside, self.project / ".repo")
            dotgit.write_text(f"gitdir: {self.project}/.repo\n")

        def its_common_folder():
            (self.root / "aside").rename(dotgit)
            (dotgit / "commondir").write_text(f"{outside}\n")

        for name, arrange in (
            ("file", lambda: dotgit.write_text(f"gitdir: {outside}\n")),
            ("link", lambda: os.symlink(outside, dotgit)),
            ("a link inside that leaves", through_a_link),
            ("common folder", its_common_folder),
        ):
            with self.subTest(name=name):
                arrange()
                before = snapshot(self.project), self.written(outside)
                reply = self.acknowledged(("app.py", b"value = 2\n"))
                found = reply["state"], reply.get("code")
                self.assertEqual(found, ("refused", "repository"))
                self.assertEqual(
                    (snapshot(self.project), self.written(outside)), before
                )
            if name != "common folder":
                dotgit.unlink()

    def test_nor_by_a_recovery(self):
        self.killed_there(
            self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        )
        outside = self.root / "outside"
        (self.project / ".git").rename(outside)
        (self.project / ".git").write_text(f"gitdir: {outside}\n")
        before = snapshot(self.project), self.written(outside)
        reply = self.recover_there()
        self.assertEqual(
            (reply["state"], reply.get("code")), ("incomplete", "repository")
        )
        self.assertEqual((snapshot(self.project), self.written(outside)), before)

    def test_a_git_link_that_stays_inside_is_followed(self):
        (self.project / ".git").rename(self.project / ".repo")
        os.symlink(".repo", self.project / ".git")
        reply = self.acknowledged(("app.py", b"value = 2\n"))
        self.assertEqual(reply, {"state": "applied"})

    def test_long_names_alike_are_named_whole(self):
        alike = "deep/" * 60  # longer than what other lists cut names to
        names = [f"{alike}{number:03d}.txt" for number in range(300)]
        engine = SimpleNamespace(project=str(self.project))
        refused = checkout.ApplyError("incomplete", names)
        with unittest.mock.patch.object(stages, "recover", side_effect=refused):
            reply = stages.HANDLERS["stage-recover"](engine, {})
        found, offset = [], 0
        while offset is not None:
            args = {"offset": offset}
            page = stages.HANDLERS["stage-unrestored"](engine, args)
            found, offset = found + page["paths"], page["next"]
        self.assertEqual((reply["unrestored"], found), (300, names))

    def test_without_hard_links_it_is_refused_as_before(self):
        """vfat: releases before the host's writer refused it too."""
        before = snapshot(self.project)
        refused = OSError(errno.EPERM, os.strerror(errno.EPERM))
        with unittest.mock.patch.object(os, "link", side_effect=refused):
            reply = self.acknowledged(("app.py", b"value = 2\n"))
        self.assertEqual((reply["state"], reply["code"]), ("refused", "filesystem"))
        self.assertEqual(snapshot(self.project), before)


class NamedAfterRecoveryTests(CheckoutFixture):
    """Recovery names every file that does not hold what it held before."""

    FILES = {**CheckoutFixture.FILES, "pair/one": b"1\n", "pair/two": b"2\n"}

    def test_originals_a_power_cut_emptied_are_all_named(self):
        payload = self.payload(
            ("aaa.txt", b"new\n"),
            ("app.py", b"value = 2\n"),
            ("keep.txt", b"new\n"),
            ("pair/one", None),
        )
        # The probe's link and aaa.txt's are made; app.py's is not.
        done = self.process(payload, "SIGKILL", 3)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        for original in (self.project / ".git/oc-box-apply/old").iterdir():
            original.write_bytes(b"")  # set aside before its data reached disk
        (self.project / "aaa.txt").write_bytes(b"neither\n")
        with self.assertRaises(checkout.ApplyError) as raised:
            self.recover()
        self.assertEqual(raised.exception.code, "incomplete")
        self.assertEqual(
            raised.exception.paths, ["aaa.txt", "app.py", "keep.txt", "pair/one"]
        )


class LimitTests(CheckoutFixture):
    """As many files and as much content as a result may hold."""

    MIB = 1024 * 1024

    def test_a_result_at_the_limits_is_verified_applied_and_recovered(self):
        half = factory_writeset.MAX_CONTENT // 2
        files = factory_writeset.MAX_ENTRIES - 2
        old = os.urandom(half)
        self.write("one.bin", old)
        self.write("two.bin", old[::-1])
        git(self.project, "config", "core.compression", "0")
        git(self.project, "add", "-A")
        git(self.project, "commit", "-qm", "large")
        self.base = git(self.project, "rev-parse", "HEAD")
        big = os.urandom(half - 2 * files)
        entries = self.entries(("one.bin", os.urandom(half)), ("two.bin", big))
        for number in range(files):
            path = f"many/{number // 200:03d}/{number:05d}"
            entries.append((path, None, ("100644", None, b"x\n"), None))
        payload = self.exported(entries)  # all new, so Git is not asked of each
        writeset, before = factory_writeset.read_export(io.BytesIO(payload), self.base)
        self.assertEqual(len(writeset.entries), factory_writeset.MAX_ENTRIES)
        written = [data for _, _, data in writeset.entries.values()]
        self.assertEqual(sum(map(len, written)), factory_writeset.MAX_CONTENT)
        shown = factory_writeset.describe(
            writeset, before, reported=[], bare=set(), protect=[]
        )
        self.assertEqual(shown["files_total"], factory_writeset.MAX_ENTRIES)
        self.assertEqual(shown["blocked"], [])

        def stop(*args, **kwargs):
            if len(published) == files:  # all but the last two
                raise OSError(errno.ENOSPC, "full")
            published.append(1)
            return publish(*args, **kwargs)

        publish, published = checkout._publish, []
        with unittest.mock.patch.object(os, "fsync"):  # not what this is about
            with unittest.mock.patch.object(checkout, "_publish", stop):
                with self.assertRaises(checkout.ApplyError):
                    self.apply(payload)
            self.assertEqual((self.project / "one.bin").read_bytes(), old)
            self.assertFalse((self.project / "many").exists())
            self.assert_no_leftovers()
            self.assertEqual(self.apply(payload)["state"], "applied")
        self.assertEqual((self.project / "two.bin").read_bytes(), big)
        self.assertEqual(
            sum(len(os.listdir(folder)) for folder in self.project.glob("many/*")),
            files,
        )
        self.assert_no_leftovers()

    def deep(self, count):
        """``count`` new files, each below 63 folders of its own with names that
        take three bytes in the journal for each of theirs."""
        name = "\u00e9" * 15
        paths = []
        for number in range(count):
            top = f"{number:05d}" + "\u00e9" * 10
            paths.append("/".join([top, *[name] * 62, "f"]))
        return [(path, None, ("100644", None, b"x\n"), None) for path in paths]

    def verified(self, payload):
        writeset, before = factory_writeset.read_export(io.BytesIO(payload), self.base)
        shown = factory_writeset.describe(
            writeset, before, reported=[], bare=set(), protect=[]
        )
        self.assertEqual(shown["blocked"], [])
        return writeset

    def test_a_deep_result_within_the_limits_fits_its_journal(self):
        # By name, the folders of these take 70 MiB in the journal.
        writeset = self.verified(self.exported(self.deep(400)))
        refused = []

        def apply():
            with self.assertRaises(checkout.ApplyError) as raised:
                checkout.apply(str(self.project), writeset, journal=self.journal)
            refused.append(raised.exception.code)

        class Planned(Exception):
            pass

        # Stops before anything is staged: the size was judged just before.
        with unittest.mock.patch.object(checkout, "_stage", side_effect=Planned):
            with unittest.mock.patch.multiple(
                checkout.gitstate, _INDEX_LIMIT=self.MIB, _PACKED_LIMIT=self.MIB
            ):
                peak = self.peak(apply)
        self.assertEqual(refused, ["failed"])  # not "limit"
        self.assertLess(peak, 16)  # the folders' names alone are 25 MiB

    def test_deep_folders_are_made_removed_and_put_back_from_the_journal(self):
        entries = self.deep(8)
        paths = [path for path, *_ in entries]
        before = snapshot(self.project)
        # Killed at the last new file: the first link only tries hard links.
        payload = self.exported(entries)
        done = self.process(payload, "SIGKILL", 9)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        written = json.loads((self.host / "apply-journal.json").read_text())
        self.assertEqual(len(written["make_numbers"]), 8 * 63)
        self.assertNotIn("make", written)
        self.assertEqual(self.recover()["state"], "restored")
        self.assertEqual(snapshot(self.project), before)
        self.assert_no_leftovers()

        self.assertEqual(self.apply(payload)["state"], "applied")
        git(self.project, "add", "-A")
        git(self.project, "commit", "-qm", "deep")
        self.base = git(self.project, "rev-parse", "HEAD")
        odd = self.project / paths[3].rsplit("/", 1)[0]
        odd.chmod(0o750)  # comes back as it was
        before = snapshot(self.project)
        payload = self.payload(*((path, None) for path in paths), ("zz", b"z"))
        done = self.process(payload, "SIGKILL", 2)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        self.assertFalse(odd.exists())
        self.assertEqual(self.recover()["state"], "restored")
        after = snapshot(self.project)
        self.assertEqual(after.keys(), before.keys())
        folders = {k: v for k, v in before.items() if v[0] == "dir"}
        self.assertEqual({k: after[k] for k in folders}, folders)
        self.assert_no_leftovers()

        self.assertEqual(self.apply(payload)["state"], "applied")
        self.assertEqual(
            sorted(os.listdir(self.project)),
            sorted(
                [
                    ".git",
                    ".gitignore",
                    "alias",
                    "app.py",
                    "becomes-file",
                    "becomes-folder",
                    "blob.bin",
                    "gone",
                    "keep.txt",
                    "old",
                    "tool.sh",
                    "zz",
                ]
            ),
        )
        self.assert_no_leftovers()

    def test_the_checkouts_copy_names_folders_while_an_older_release_reads(self):
        payload = self.payload(("new/nested/file", b"x\n"))
        written = []
        real = checkout._write_journal

        def keep(stage_fd, record):
            real(stage_fd, record)
            text = (self.project / ".git/oc-box-apply/journal").read_text()
            # The host reads no further than these, so they stand first.
            self.assertRegex(text, r'^\{"state": "\w+", "id": "[0-9a-f]{32}", ')
            written.append(json.loads(text))

        with unittest.mock.patch.object(checkout, "_write_journal", keep):
            self.assertEqual(self.apply(payload)["state"], "applied")
            self.assertEqual(written[0]["make"], ["new", "new/nested"])
            shutil.rmtree(self.project / "new")
            written.clear()
            with unittest.mock.patch.object(checkout, "_PLAIN_LIMIT", 100):
                self.assertEqual(self.apply(payload)["state"], "applied")
        self.assertNotIn("make", written[0])  # which an older release refuses
        self.assertEqual(written[0]["make_numbers"], [1, 2])

    def peak(self, action):
        """The most memory ``action`` had allocated at once, in MiB."""
        tracemalloc.start()
        try:
            action()
            return tracemalloc.get_traced_memory()[1] / self.MIB
        finally:
            tracemalloc.stop()

    def test_the_export_is_written_and_read_one_entry_at_a_time(self):
        def changes(contents=True):
            for number in range(16):
                data = os.urandom(4 * self.MIB) if contents else None
                new = ("100644", None, data)
                yield f"new/{number}", None, new, None

        with tempfile.TemporaryFile() as stream:
            peak = self.peak(
                lambda: stages._export(str(self.project), self.base, changes, stream)
            )
            self.assertLess(peak, 16)  # of 64: the entry before and this one
            stream.seek(0)
            peak = self.peak(lambda: factory_writeset.read_export(stream, self.base))
            self.assertLess(peak, 64 + 8)  # the content once, and no export

    def test_the_index_is_not_spelled_out_folder_by_folder(self):
        # The workspace writes the index; spelled out, this path takes 256 MiB.
        longest = "a/" * 16000 + "f"
        oid = git(self.project, "rev-parse", "HEAD:keep.txt")
        subprocess.run(
            ["git", "-C", str(self.project), "update-index", "--index-info"],
            input=f"100644 {oid}\t{longest}\n".encode(),
            env=GIT_ENV,
            check=True,
        )
        writeset = self.writeset(self.payload(("new/file", b"x\n")))
        with (
            unittest.mock.patch.multiple(
                checkout.gitstate, _INDEX_LIMIT=self.MIB, _PACKED_LIMIT=self.MIB
            ),
            unittest.mock.patch.object(checkout, "_JOURNAL_LIMIT", self.MIB),
        ):
            peak = self.peak(
                lambda: checkout.apply(
                    str(self.project), writeset, journal=self.journal
                )
            )
        self.assertLess(peak, 8)
        self.assertEqual((self.project / "new/file").read_bytes(), b"x\n")

    def test_crlf_endings_are_compared_in_pieces(self):
        data = b"a line of text\r\n" * (2 * self.MIB)
        self.write("app.py", data)
        root = os.open(self.project, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, root)
        info = os.lstat(self.project / "app.py")
        found = []
        peak = self.peak(
            lambda: found.append(
                checkout._fingerprint(root, "app.py", info, "sha1", crlf=True)
            )
        )
        plain = data.replace(b"\r\n", b"\n")
        blob = hashlib.sha1(b"blob %d\0" % len(plain) + plain).hexdigest()
        self.assertEqual(found, [("100644", blob)])
        self.assertLess(peak, 8)  # of 32

    def test_apply_holds_one_converted_file_at_a_time(self):
        data = b"a line of text\n" * (4 * self.MIB // 15)
        names = [f"win/{number}.txt" for number in range(8)]
        for name in names:
            self.write(name, data)
        git(self.project, "add", "-A")
        git(self.project, "commit", "-qm", "lines")
        self.base = git(self.project, "rev-parse", "HEAD")
        git(self.project, "config", "core.autocrlf", "true")
        shutil.rmtree(self.project / "win")
        git(self.project, "checkout", "-q", "win")
        writeset = self.writeset(
            self.payload(*((name, b"changed\n" + data) for name in names))
        )
        endings = checkout.line_endings(str(self.project), writeset)
        self.assertEqual(endings, set(names))
        # Reading up to a limit sets the whole limit aside, so lower those.
        with (
            unittest.mock.patch.multiple(
                checkout.gitstate, _INDEX_LIMIT=self.MIB, _PACKED_LIMIT=self.MIB
            ),
            unittest.mock.patch.object(checkout, "_JOURNAL_LIMIT", self.MIB),
        ):
            peak = self.peak(
                lambda: checkout.apply(
                    str(self.project), writeset, journal=self.journal, crlf=endings
                )
            )
        self.assertLess(peak, 16)  # of 34 MiB converted
        expected = (b"changed\n" + data).replace(b"\n", b"\r\n")
        self.assertEqual((self.project / names[7]).read_bytes(), expected)
        self.assert_no_leftovers()


class HostileJournalTests(CheckoutFixture):
    """The workspace writes the checkout's journal and staging folder."""

    MIB = 1024 * 1024
    OPENING = '{"state": "applying", "head": null, "filemode": true, '
    OP = {"path": "a/b", "old": None, "new": None, "crlf": False}

    def hostile(self):
        """Journals that would cost much to take apart."""
        path = "a/" * (self.MIB // 2)
        op = json.dumps({**self.OP, "path": path})
        refs = ",".join(["1"] * 10000)  # each counting the slashes of the path
        return {
            "references": self.OPENING + f'"ops": [{op}], "make_numbers": [{refs}]}}',
            "objects": self.OPENING + '"ops": [' + "{}," * self.MIB + "{}]}",
            "nesting": self.OPENING + '"ops": ' + "[" * self.MIB,
            "no opening": "[" + "{}," * self.MIB + "{}]",
        }

    def host_cost(self, action):
        """The most MiB ``action`` had allocated at once. Reading up to a limit
        sets the limit aside, so the Git state's are lowered."""
        with unittest.mock.patch.multiple(
            checkout.gitstate, _INDEX_LIMIT=self.MIB, _PACKED_LIMIT=self.MIB
        ):
            tracemalloc.start()
            try:
                action()
                return tracemalloc.get_traced_memory()[1] / self.MIB
            finally:
                tracemalloc.stop()

    def test_an_apply_takes_no_more_from_the_checkouts_journal_than_its_opening(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        writeset = self.writeset(payload)
        stage = self.project / ".git/oc-box-apply"
        stage.mkdir()
        before = snapshot(self.project)
        for name, text in self.hostile().items():
            with self.subTest(name):
                (stage / "journal").write_text(text)
                codes = []

                def apply():
                    with self.assertRaises(checkout.ApplyError) as raised:
                        checkout.apply(
                            str(self.project), writeset, journal=self.journal
                        )
                    codes.append(raised.exception.code)

                self.assertLess(self.host_cost(apply), 1)
                unread = name == "no opening"
                self.assertEqual(codes, ["incomplete" if unread else "interrupted"])
                self.assertEqual(snapshot(self.project), before)
                self.assertEqual((stage / "journal").read_text(), text)

    def test_a_recovery_takes_no_more_from_the_checkouts_journal_than_its_opening(self):
        before = snapshot(self.project)
        payload = self.everything()
        done = self.process(payload, "SIGKILL", 4)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        stage = self.project / ".git/oc-box-apply"
        originals = sorted(os.listdir(stage / "old"))
        self.assertTrue(originals)
        for name, text in self.hostile().items():
            if name == "no opening":
                continue
            with self.subTest(name):
                # Not the host's: left for the workspace, which can change nothing
                # that the host then follows.
                (stage / "journal").write_text(text)
                found = []
                self.assertLess(self.host_cost(lambda: found.append(self.recover())), 1)
                self.assertEqual(found, [None])
                self.assertEqual(sorted(os.listdir(stage / "old")), originals)
        (stage / "journal").write_text(self.hostile()["no opening"])
        found = []
        self.assertLess(self.host_cost(lambda: found.append(self.recover())), 1)
        self.assertEqual(found[0]["state"], "restored")  # by the host's own record
        self.assertEqual(snapshot(self.project), before)
        self.assert_no_leftovers()

    def parsed(self, **changes):
        """The reader of the workspace's writer, which takes a journal apart."""
        record = {"state": "applying", "head": None, "filemode": True, "id": "x"}
        record.update(ops=[self.OP], make_numbers=[], remove_numbers=[], folders=[])
        record.update(changes)
        record = {k: v for k, v in record.items() if v is not ...}
        return checkout._valid_journal(json.dumps(record).encode())

    def test_every_count_and_size_in_a_journal_is_bounded(self):
        oid = "a" * 40
        plain = {"make_numbers": ..., "remove_numbers": ...}
        with unittest.mock.patch.multiple(checkout, MAX_ENTRIES=2, _MOST_FOLDERS=3):
            self.parsed(ops=[self.OP] * 2, make_numbers=[1] * 3)
            self.parsed(**plain, make=["a"] * 3, remove=[])
            for changes in (
                {"ops": [self.OP] * 3},
                {"ops": {"path": "a"}},
                {"ops": [{**self.OP, "path": "a" * 3000}]},
                {"ops": [{**self.OP, "path": "a/" * 64 + "b"}]},
                {"ops": [{**self.OP, "old": ["100644", oid, "extra"]}]},
                {"ops": [{**self.OP, "new": ["100644"]}]},
                {"make_numbers": [1] * 4},
                {"make_numbers": {"1": 1}},
                {"remove_numbers": [1] * 4, "folders": [0] * 4},
                {"remove_numbers": [1], "folders": [1 << 60]},
                {**plain, "make": ["a"] * 4, "remove": []},
                {**plain, "make": [], "remove": ["a"] * 4, "folders": [0] * 4},
                {**plain, "make": "abc", "remove": []},
            ):
                with self.subTest(changes=str(changes)[:80]):
                    with self.assertRaises(checkout.ApplyError) as raised:
                        self.parsed(**changes)
                    self.assertEqual(raised.exception.code, "incomplete")

    def test_paths_are_checked_before_any_reference_to_them(self):
        path = "a/" * (4 * self.MIB)
        started = time.monotonic()
        with self.assertRaises(checkout.ApplyError):
            self.parsed(ops=[{**self.OP, "path": path}], make_numbers=[1] * 3000)
        self.assertLess(time.monotonic() - started, 5)  # not 3000 scans of 8 MiB

    def test_a_staging_folder_with_more_names_than_an_apply_leaves_is_kept(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        stage = self.project / ".git/oc-box-apply"
        before = snapshot(self.project)
        for part in ("held", "new", "old", "dirs", ""):
            with self.subTest(part=part):
                (stage / part).mkdir(parents=True, exist_ok=True)
                names = [f"planted{number}" for number in range(9)]
                for name in names:
                    if part == "dirs":
                        (stage / part / name).mkdir()
                    else:
                        (stage / part / name).write_bytes(b"mine")
                with unittest.mock.patch.multiple(
                    checkout, _MOST_STAGED=8, _MOST_FOLDERS=8
                ):
                    self.assert_refused("failed", payload)
                self.assertEqual(sorted(os.listdir(stage / part)), names)
                shutil.rmtree(stage)
        self.assertEqual(snapshot(self.project), before)

    def test_a_recovery_keeps_the_originals_beside_too_many_planted_names(self):
        before = snapshot(self.project)
        done = self.process(self.everything(), "SIGKILL", 4)
        self.assertEqual(done.returncode, -signal.SIGKILL, done.stderr)
        stage = self.project / ".git/oc-box-apply"
        originals = sorted(os.listdir(stage / "old"))
        (stage / "held").mkdir(exist_ok=True)
        for number in range(30):
            (stage / f"held/planted{number}").write_bytes(b"mine")
        with unittest.mock.patch.object(checkout, "_MOST_STAGED", 20):
            with self.assertRaises(checkout.ApplyError) as raised:
                self.recover()
        self.assertEqual(raised.exception.code, "incomplete")
        self.assertEqual(sorted(os.listdir(stage / "old")), originals)
        self.assertEqual(len(os.listdir(stage / "held")), 30)
        shutil.rmtree(stage / "held")
        self.assertEqual(self.recover()["state"], "restored")
        self.assertEqual(snapshot(self.project), before)


if __name__ == "__main__":
    unittest.main()
