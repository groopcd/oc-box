import base64
import contextlib
import fcntl
import resource
import hashlib
import io
import json
import os
import shutil
import signal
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

from oc_box import factory_agent, factory_result, factory_sandbox
from oc_box import factory_engine_stages as stages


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
SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(stages.__file__)))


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

    def raw_tree(self, *entries):
        """``(mode, object, name)`` written as they are, which "mktree" will not,
        in Git's order: a folder sorts as its name and a slash."""
        data = b"".join(
            f"{mode} {name}\0".encode() + bytes.fromhex(oid)
            for mode, oid, name in sorted(
                entries, key=lambda e: e[2] + "/" * (int(e[0], 8) >> 12 == 4)
            )
        )
        return self.made(
            "hash-object", "-w", "-t", "tree", "--literally", "--stdin", data=data
        )

    def test_modes_are_read_as_git_reads_them(self):
        # Old histories hold modes that Git no longer writes.
        one, two = self.blob(b"one\n"), self.blob(b"two\n")
        folder = self.raw_tree(("100664", one, "z"))
        modes = ("100664", "100775", "100600", "100744", "100654", "100000")
        odd = ("120777", "150000", "170000", "140000", "010000")
        old = self.raw_tree(
            *[(mode, one, f"kept-{mode}") for mode in modes],
            *[(mode, one, f"odd-{mode}") for mode in odd],
            ("040000", folder, "padded"),
            ("100664", one, "edited"),
        )
        new = self.raw_tree(
            # Rewritten as Git writes them: no change.
            *[
                ("100755" if int(mode, 8) & 0o100 else "100644", one, f"kept-{mode}")
                for mode in modes
            ],
            *[("120000" if mode == "120777" else "160000", one, f"odd-{mode}")
              for mode in odd],
            ("40000", folder, "padded"),
            ("100664", two, "edited"),
        )
        for before, after in ((old, new), (self.tree(), old)):
            said = self.made(
                "diff-tree", "-r", "--no-renames", "--no-abbrev", before, after
            )
            expected = [
                [line.split("\t")[0][1:].split(), line.split("\t")[1]]
                for line in said.split("\n")
            ]
            got = self.script(f"done(differences({before!r}, {after!r}))")
            self.assertEqual(got, expected)

    def chain(self, depth, name="a"):
        """A tree of one file, ``depth`` folders down."""
        tree = self.tree(("100644", "blob", self.blob(b"x"), "f"))
        for _ in range(depth):
            tree = self.tree(("040000", "tree", tree, name))
        return tree

    def test_a_path_too_deep_or_too_long_ends_the_listing_there(self):
        # Every later reader lists a path's folders, which grows with its square.
        over = {"error": "artifact", "limit": "path"}
        empty = self.tree()

        def listed(tree):
            return self.script(f"done(differences({empty!r}, {tree!r}))")

        self.assertEqual(listed(self.chain(256))[0][1], "a/" * 256 + "f")
        self.assertEqual(listed(self.chain(257)), over)
        self.assertEqual(listed(self.chain(15, "n" * 255))[0][0][-1], "A")
        self.assertEqual(listed(self.chain(16, "n" * 255)), over)  # 4,097 bytes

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

    def payload(self, *changes):
        """``(path, data)`` writes, ``(path, None)`` deletes, ``(path, data, mode)``."""
        entries = []
        for path, data, *mode in changes:
            mode = mode[0] if mode else "100644"
            entries.append(
                {
                    "path": path,
                    "old": self.committed(path),
                    "new": None if data is None else [mode, encode(data)],
                }
            )
        return {"version": 1, "base": self.base, "entries": entries}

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

    def apply(self, payload):
        return stages.apply(str(self.project), payload, stages.digest(payload))

    def assert_refused(self, code, payload, paths=None):
        before = snapshot(self.project)
        with self.assertRaises(stages.ApplyError) as raised:
            self.apply(payload)
        self.assertEqual(raised.exception.code, code)
        if paths is not None:
            self.assertEqual(raised.exception.paths, paths)
        self.assertEqual(snapshot(self.project), before)
        return raised.exception

    def process(self, payload, signal_name, number):
        """Apply in a child that signals itself at the given hard link."""
        script = (
            "import json, os, signal, sys\n"
            f"sys.path.insert(0, {SOURCE!r})\n"
            "from oc_box import factory_engine_stages as stages\n"
            "real, seen = os.link, []\n"
            "def link(*a, **k):\n"
            "    seen.append(1)\n"
            f"    if len(seen) == {number}:\n"
            f"        os.kill(os.getpid(), signal.{signal_name})\n"
            "    return real(*a, **k)\n"
            "os.link = link\n"
            "payload = json.load(sys.stdin)\n"
            "try:\n"
            f"    stages.apply({str(self.project)!r}, payload, stages.digest(payload))\n"
            "except KeyboardInterrupt:\n"
            "    print('interrupted')\n"
        )
        return subprocess.run(
            [sys.executable, "-I", "-B", "-c", script],
            input=json.dumps(payload).encode(),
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
        with self.assertRaises(stages.ApplyError) as raised:
            self.apply(self.payload(("app.py", b"value = 3\n")))
        self.assertEqual(raised.exception.code, "dirty")

    def test_only_the_exact_approved_digest_applies(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        approved = stages.digest(payload)
        for change in (
            {"path": "keep.txt", "old": self.committed("keep.txt")},
            {"new": ["100644", encode(b"value = 3\n")]},
            {"new": ["100755", encode(b"value = 2\n")]},
        ):
            with self.subTest(change=change):
                other = json.loads(json.dumps(payload))
                other["entries"][0].update(change)
                with self.assertRaises(stages.ApplyError) as raised:
                    stages.apply(str(self.project), other, approved)
                self.assertEqual(raised.exception.code, "digest")
        for wrong in ("", "0" * 64, None):
            with self.assertRaises(stages.ApplyError):
                stages.apply(str(self.project), payload, wrong)
        self.assertEqual((self.project / "app.py").read_bytes(), b"value = 1\n")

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
        ):
            with self.subTest(path=path):
                payload = {
                    "version": 1,
                    "base": self.base,
                    "entries": [
                        {"path": path, "old": None, "new": ["100644", encode(b"x")]}
                    ],
                }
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
        stages.recover(str(self.project))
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
            with stages._locked(str(self.project)):
                # Held on the file that is there now, so others are kept out.
                self.assertTrue(lock.exists())
                self.assert_refused("busy", payload)
                self.assertTrue(lock.exists())
        self.assert_no_leftovers()

    def test_only_one_of_many_concurrent_holders_at_a_time(self):
        project, holders, worst = str(self.project), [], []

        def take():
            for _ in range(40):
                with contextlib.suppress(stages.ApplyError):
                    with stages._locked(project):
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
        with unittest.mock.patch.object(stages, "MAX_CONTENT", 1 << 20):
            self.assert_refused("large", payload, ["app.py"])

    def test_a_file_that_grows_while_hashed_is_not_read_to_its_end(self):
        handle = io.BytesIO(b"x" * 100)
        self.assertEqual(list(stages._pieces(handle, 10)), [None])
        self.assertEqual(handle.tell(), 11)
        handle = io.BytesIO(b"a\r\n" * 100)
        self.assertFalse(stages._hash_as_lf(handle, hashlib.sha256(), None, 9))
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

    def test_git_over_its_memory_on_the_checkout_is_named(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        # Git loads the whole file to see how its lines end.
        self.write("app.py", b"a line of the user's own\r\n" * (3 << 20))
        with unittest.mock.patch.object(factory_sandbox, "MEMORY_LIMIT", 48 << 20):
            self.assert_refused("memory", payload)

    def test_a_second_apply_on_the_same_checkout_is_busy(self):
        payload = self.payload(("app.py", b"value = 2\n"))
        with stages._locked(str(self.project)):
            self.assert_refused("busy", payload)

    def test_malformed_requests_are_refused(self):
        good = self.payload(("app.py", b"value = 2\n"))
        entry = good["entries"][0]
        for bad in (
            None,
            {},
            {**good, "version": 2},
            {**good, "base": "HEAD"},
            {**good, "entries": []},
            {**good, "entries": [entry, entry]},
            {**good, "entries": [{**entry, "new": ["100600", ""]}]},
            {**good, "entries": [{**entry, "new": ["100644", "!!"]}]},
            {**good, "entries": [{**entry, "old": None, "new": None}]},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(stages.ApplyError) as raised:
                    stages.apply(str(self.project), bad, "0" * 64)
                self.assertEqual(raised.exception.code, "request")
        # A payload that misstates the base commit is refused.
        lie = json.loads(json.dumps(good))
        lie["entries"][0]["old"] = self.committed("keep.txt")
        self.assert_refused("request", lie)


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
            self.assertEqual(stages.recover(str(self.project))["state"], "restored")
        # The very same files, so their labels and access rules are untouched.
        self.assertEqual(snapshot(self.project), before)
        self.assertTrue(path.is_file())


class InterruptionTests(CheckoutFixture):
    def fail_on(self, name, number, error):
        real = getattr(os, name)
        calls = []

        def replacement(*args, **kwargs):
            calls.append(None)
            if len(calls) == number:
                raise error
            return real(*args, **kwargs)

        return unittest.mock.patch.object(os, name, replacement)

    def test_a_failure_at_any_step_leaves_the_checkout_as_it_was(self):
        payload = self.everything()
        before = snapshot(self.project)
        failures = 0
        for name in ("rename", "rmdir", "mkdir", "link", "symlink", "fsync"):
            for number in range(1, 60):
                with self.subTest(name=name, number=number):
                    try:
                        with self.fail_on(name, number, OSError(28, "full")):
                            self.apply(payload)
                    except stages.ApplyError as error:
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
        real = os.rename

        def edit_first(source, target, **kwargs):
            if source == "app.py":
                self.write("app.py", b"saved just now\n")
            return real(source, target, **kwargs)

        with unittest.mock.patch.object(os, "rename", edit_first):
            with self.assertRaises(stages.ApplyError) as raised:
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
            with self.assertRaises(stages.ApplyError) as raised:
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
            with self.assertRaises(stages.ApplyError) as raised:
                self.apply(self.everything())
        self.assertEqual(raised.exception.code, "moved")
        self.assertEqual(snapshot(self.project), before)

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
                    with self.assertRaises(stages.ApplyError) as raised:
                        self.apply(payload)
                    self.assertEqual(raised.exception.code, "interrupted")
                    self.assertEqual(
                        stages.recover(str(self.project))["state"], "restored"
                    )
                else:
                    stages.recover(str(self.project))
                self.assertEqual(snapshot(self.project), before)
                self.assert_no_leftovers()
        self.assertEqual(stages.recover(str(self.project))["state"], "clean")
        self.assertEqual(self.apply(payload)["state"], "applied")

    def test_recovery_keeps_what_the_user_changed_since(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        done = self.process(payload, "SIGKILL", 3)
        self.assertEqual(done.returncode, -signal.SIGKILL)
        self.write("app.py", b"edited after the crash\n")
        reply = stages.recover(str(self.project))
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
        reply = stages.recover(str(self.project))
        ((path, place),) = reply["saved"]
        self.assertEqual((reply["state"], path), ("restored", "app.py"))
        self.assertEqual((self.project / ".git" / place).read_bytes(), b"late write\n")
        self.assertEqual((self.project / "app.py").read_bytes(), b"newer\n")
        self.assert_no_leftovers()

    def test_a_save_during_apply_never_blocks_later_ones(self):
        payload = self.payload(("app.py", b"value = 2\n"), ("keep.txt", b"new\n"))
        real = os.link

        def edit_in_place(source, target, **kwargs):
            if target == "keep.txt" and source.isdigit():
                self.write("app.py", b"value = 2\nmine\n")  # our new file
                self.write("keep.txt", b"also mine\n")
            return real(source, target, **kwargs)

        with unittest.mock.patch.object(os, "link", edit_in_place):
            with self.assertRaises(stages.ApplyError) as raised:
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
        with unittest.mock.patch.object(stages, "_JOURNAL_LIMIT", 200):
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
            with self.assertRaises(stages.ApplyError) as raised:
                self.apply(self.everything())
        self.assertEqual(raised.exception.code, "failed")
        self.assertEqual(snapshot(self.project), before)
        self.assert_no_leftovers()

    def test_a_damaged_journal_is_reported_and_never_guessed_at(self):
        stage = self.project / ".git/oc-box-apply"
        stage.mkdir()
        for text in ("{", "[]", '{"state": "applying", "ops": [{}]}'):
            with self.subTest(text=text):
                (stage / "journal").write_text(text)
                with self.assertRaises(stages.ApplyError) as raised:
                    stages.recover(str(self.project))
                self.assertEqual(raised.exception.code, "incomplete")
                self.assertTrue((stage / "journal").exists())

    def test_paths_too_deep_or_long_to_write_are_refused(self):
        for path in ("d/" * 70 + "f", "zz/" + "n" * 300, "/".join(["n" * 200] * 11)):
            with self.subTest(path=path[:20]):
                payload = {
                    "version": 1,
                    "base": self.base,
                    "entries": [
                        {
                            "path": "app.py",
                            "old": self.committed("app.py"),
                            "new": None,
                        },
                        {"path": path, "old": None, "new": ["100644", encode(b"x")]},
                    ],
                }
                self.assert_refused("unsafe", payload)
        self.assert_no_leftovers()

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

    def test_a_link_through_a_link_spelled_otherwise_is_refused(self):
        self.assert_refused(
            "symlink",
            self.payload(("Sub", b"keep.txt", "120000"), ("x", b"sub/f", "120000")),
        )

    def test_the_git_folder_is_protected_under_any_name(self):
        git(
            self.project,
            "init",
            "-q",
            "--separate-git-dir",
            str(self.project / ".repo"),
        )
        hook = (".repo/hooks/pre-commit", b"#!/bin/sh\n", "100755")
        self.assert_refused("unsafe", self.payload(hook))
        for target in (b".repo/config", b".repo"):  # nor a link leading there
            self.assert_refused("symlink", self.payload(("way", target, "120000")))
        self.assertFalse((self.project / ".repo/hooks/pre-commit").exists())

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
        with unittest.mock.patch.object(stages, "_discard", lambda descriptor: None):
            stages.apply(
                str(self.project), payload, stages.digest(payload), head="a" * 40
            )
        reply = stages.recover(str(self.project))
        self.assertEqual((reply["state"], reply["head"]), ("applied", "a" * 40))

    def unnameable(self, group):
        return unittest.mock.patch.object(stages, "_overflow_group", return_value=group)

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
        script = (
            "import json, os, sys\n"
            f"sys.path.insert(0, {SOURCE!r})\n"
            "from oc_box import factory_engine_stages as stages\n"
            f"path = {str(self.project / 'app.py')!r}\n"
            "assert os.stat(path).st_gid == stages._overflow_group()\n"
            "payload = json.load(sys.stdin)\n"
            f"project = {str(self.project)!r}\n"
            "print(stages.apply(project, payload, stages.digest(payload))['state'])\n"
        )
        done = subprocess.run(
            [*namespace, sys.executable, "-I", "-B", "-c", script],
            input=json.dumps(payload).encode(),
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
        with unittest.mock.patch.object(stages, "_head", side_effect=[self.base, ""]):
            with self.assertRaises(stages.ApplyError):
                self.apply(payload)
        self.assertEqual(snapshot(self.project), before)
        self.apply(payload)
        self.assertEqual((self.project / "app.py").read_bytes(), b"one\r\n2\r\n")
        self.assertEqual(git(self.project, "diff", "--numstat", "app.py")[:3], "1\t1")
        # Endings Git did not convert are still the user's change.
        git(self.project, "config", "--unset", "core.autocrlf")
        git(self.project, "reset", "-q", "--hard")
        self.write("app.py", b"one\r\ntwo\r\n")
        self.assert_refused("dirty", payload, ["app.py"])


    def test_line_endings_are_judged_the_same_read_in_pieces(self):
        # A CR that ends one piece and the LF that starts the next are a pair.
        hashed = lambda data: hashlib.sha1(
            b"blob %d\0" % len(data) + data
        ).hexdigest()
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
                    with self.subTest(data=data, size=size), unittest.mock.patch.object(
                        stages, "_CHUNK", size
                    ):
                        found = stages._fingerprint(
                            root, "file", info, "sha1", crlf=True
                        )
                        self.assertEqual(found and found[1], expected)


if __name__ == "__main__":
    unittest.main()
