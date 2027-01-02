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


if __name__ == "__main__":
    unittest.main()
