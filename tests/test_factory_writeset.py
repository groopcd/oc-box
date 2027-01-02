import base64
import hashlib
import io
import os
import random
import shutil
import struct
import subprocess
import tempfile
import tracemalloc
import unittest
import unittest.mock
from pathlib import Path

from oc_box import factory_gitstate as gitstate
from oc_box import factory_writeset as writesets


def b64(data):
    return base64.b64encode(data).decode("ascii")


def object_id(kind, data, algorithm="sha1"):
    return hashlib.new(algorithm, b"%s %d\0" % (kind, len(data)) + data).hexdigest()


def records(value):
    """The export a document like this stands for, one record after another."""
    stream = io.BytesIO()

    def record(header, data=b""):
        writesets.write_record(stream, header, data)

    record(["oc-box-export", value.pop("version")])
    for kind, encoded in value.pop("objects"):
        data = base64.b64decode(encoded)
        record(["object", kind, len(data)], data)
    for path, mode, encoded in value.pop("entries"):
        if encoded == "!!":  # less content than the record says
            record(["entry", path, mode, 5], b"!!")
        else:
            data = b"" if encoded is None else base64.b64decode(encoded)
            record(["entry", path, mode, None if encoded is None else len(data)], data)
    for path in value.pop("crlf"):
        record(["crlf", path])
    for name, other in value.items():  # nothing else is a record
        record([name, other])
    record(["end"])
    return stream.getvalue()


def read(data, base):
    return writesets.read_export(io.BytesIO(data), base)


class Repository:
    """Git objects made here, so that lies about them can be told exactly."""

    def __init__(self, files, algorithm="sha1"):
        self.algorithm, self.objects = algorithm, []
        self.base = self.commit(self.tree(files))

    def add(self, kind, data):
        if [kind, b64(data)] not in self.objects:
            self.objects.append([kind, b64(data)])
        return object_id(kind.encode(), data, self.algorithm)

    def tree(self, files):
        rows = []
        for name, value in sorted(files.items()):
            if isinstance(value, dict):
                rows.append((b"40000", name, self.tree(value)))
            else:
                mode, data = value if isinstance(value, tuple) else ("100644", value)
                if mode == "160000":
                    rows.append((mode.encode(), name, data.decode()))
                else:
                    rows.append((mode.encode(), name, self.add("blob", data)))
        return self.add(
            "tree",
            b"".join(
                mode + b" " + name.encode() + b"\0" + bytes.fromhex(oid)
                for mode, name, oid in rows
            ),
        )

    def commit(self, tree):
        return self.add("commit", f"tree {tree}\n\nbase\n".encode())

    def export(self, wanted, /, **changes):
        value = {
            "version": 2,
            "objects": self.objects,
            "entries": [
                [path, None, None]
                if data is None
                else [path, "100644", b64(data)]
                if isinstance(data, bytes)
                else [path, data[0], b64(data[1])]
                for path, data in wanted
            ],
            "crlf": [],
            **changes,
        }
        return records(value)


FILES = {
    "app.py": b"value = 1\n",
    "lib": {"a.py": b"a\n", "run": ("100755", b"#!/bin/sh\n")},
    "link": ("120000", b"app.py"),
    "vendor": ("160000", b"1" * 40),
}


class ReadExportTests(unittest.TestCase):
    def test_what_was_there_comes_from_the_base_commit_alone(self):
        for algorithm in ("sha1", "sha256"):
            files = {
                **FILES,
                "vendor": ("160000", b"1" * (40, 64)[algorithm != "sha1"]),
            }
            repository = Repository(files, algorithm)
            writeset, before = read(
                repository.export(
                    [
                        ("app.py", b"value = 2\n"),
                        ("lib/a.py", None),
                        ("lib/new/b.py", b"b\n"),
                        ("vendor/inside", b"x\n"),
                    ]
                ),
                repository.base,
            )
            old = {path: entry[0] for path, entry in writeset.entries.items()}
            self.assertEqual(
                old,
                {
                    "app.py": (
                        "100644",
                        object_id(b"blob", b"value = 1\n", algorithm),
                    ),
                    "lib/a.py": ("100644", object_id(b"blob", b"a\n", algorithm)),
                    "lib/new/b.py": None,
                    "vendor/inside": None,
                },
            )
            self.assertEqual(writeset.gitlinks, {"vendor"})
            self.assertEqual(before["app.py"], b"value = 1\n")

    def refused(self, data, base):
        with self.assertRaises(writesets.ResultError):
            read(data, base)

    def test_an_object_that_is_not_the_one_named_is_not_the_one_named(self):
        repository = Repository(FILES)
        entries = [("lib/a.py", b"changed\n")]
        # Another repository's objects cannot prove anything about this base.
        other = Repository({**FILES, "lib": {"a.py": b"mine\n"}})
        self.refused(other.export(entries), repository.base)
        for number, (kind, encoded) in enumerate(repository.objects):
            forged = list(repository.objects)
            forged[number] = [kind, b64(base64.b64decode(encoded) + b"x")]
            data = repository.export(entries, objects=forged)
            try:
                writeset, before = read(data, repository.base)
            except writesets.ResultError:
                continue
            # Only an object the proof did not need can be altered, and then it
            # proves nothing: the old side is still the committed one.
            self.assertEqual(
                writeset.entries["lib/a.py"][0],
                ("100644", object_id(b"blob", b"a\n")),
            )
            self.assertIn(before.get("lib/a.py"), (b"a\n", None))
        self.refused(repository.export(entries, objects=[]), repository.base)
        # A blob passed off as the base commit.
        blob = object_id(b"blob", b"a\n")
        self.refused(repository.export(entries), blob)

    def refused_cheaply(self, data, base):
        """Refused having held little more than the export's own lines."""
        stream = io.BytesIO(data)
        tracemalloc.start()
        try:
            with self.assertRaises(writesets.ResultError):
                writesets.read_export(stream, base)
            self.assertLess(tracemalloc.get_traced_memory()[1], 2 * 1024 * 1024)
        finally:
            tracemalloc.stop()

    def test_a_path_over_a_limit_is_refused_before_it_is_expanded(self):
        repository = Repository(FILES)
        good = ("app.py", b"value = 2\n")
        # The folders above this one path take 256 MiB to spell out.
        longest = "a/" * 16000 + "f"
        self.refused_cheaply(repository.export([(longest, b"")]), repository.base)
        self.refused_cheaply(repository.export([good], crlf=[longest]), repository.base)
        # Many paths, none of which may be kept to be looked at later.
        many = [(f"{number}/" + "a" * 30000, b"") for number in range(500)]
        self.refused_cheaply(repository.export(many), repository.base)
        self.refused_cheaply(
            repository.export([good], crlf=[path for path, _ in many]),
            repository.base,
        )
        for over in (
            "a/" * 64 + "f",  # 65 parts
            "/".join(["a" * 255] * 8) + "/b",  # 2,049 bytes
            "a" * 256,
            "\u00e9" * 128,  # 256 bytes
        ):
            with self.subTest(over=len(over)):
                self.refused(repository.export([(over, b"")]), repository.base)
                self.refused(repository.export([good], crlf=[over]), repository.base)
        for most in (
            "a/" * 63 + "f",
            "/".join(["a" * 255] * 8),  # 2,047 bytes
            "a" * 255,
            "caf\udce9",  # not UTF-8: shown as blocked, as before
        ):
            with self.subTest(most=len(most)):
                writeset = read(repository.export([(most, b"")]), repository.base)[0]
                self.assertIn(most, writeset.entries)

    def test_only_one_old_content_for_each_entry_is_kept(self):
        repository = Repository(FILES)
        spare = [["blob", b64(b"%d" % number)] for number in range(8)]
        data = repository.export(
            [("app.py", b"value = 2\n")], objects=repository.objects + spare
        )
        with unittest.mock.patch.object(writesets, "MAX_ENTRIES", 8):
            self.refused(data, repository.base)

    def test_a_link_target_is_measured_before_it_is_decoded(self):
        data = b"a" * (16 * 1024 * 1024)
        tracemalloc.start()
        try:
            self.assertIsNone(writesets.link_target("link", data))
            self.assertLess(tracemalloc.get_traced_memory()[1], 1024 * 1024)
        finally:
            tracemalloc.stop()

    def test_a_mode_an_old_git_wrote_is_read_as_git_reads_it(self):
        files = {"a": ("100664", b"a\n"), "b": ("100775", b"b\n")}
        repository = Repository(files)
        data = repository.export([("a", b"2\n"), ("b", None)])
        writeset = read(data, repository.base)[0]
        modes = [old[0] for old, _, _ in writeset.entries.values()]
        self.assertEqual(modes, ["100644", "100755"])
        # Written as Git writes it now, the same content is no change.
        self.refused(repository.export([("a", b"a\n")]), repository.base)

    def test_trees_are_no_more_than_a_result_can_need(self):
        repository = Repository(FILES)
        data = repository.export([("app.py", b"value = 2\n")])
        trees = sum(kind == "tree" for kind, _ in repository.objects)
        commits = 1
        with unittest.mock.patch.object(
            writesets.factory_result, "FOLDER_LIMIT", trees + commits - 2
        ):
            read(data, repository.base)
        with unittest.mock.patch.object(
            writesets.factory_result, "FOLDER_LIMIT", trees + commits - 3
        ):
            self.refused(data, repository.base)

    def test_the_folders_of_a_result_are_capped_however_little_proves_them(self):
        # Equal folders are one tree object, and a new folder needs none.
        repository = Repository({f"d{n}": {"sub": {"a": b"a\n"}} for n in range(4)})
        for kind, top in (("equal folders", "d"), ("new folders", "n")):
            wanted = [(f"{top}{n}/sub/a", b"b\n") for n in range(4)]
            data = repository.export(wanted)
            with self.subTest(kind):
                # Eight folders hold these four files.
                for most, fits in ((8, True), (7, False)):
                    with unittest.mock.patch.object(
                        writesets.factory_result, "FOLDER_LIMIT", most
                    ):
                        if fits:
                            read(data, repository.base)
                        else:
                            self.refused(data, repository.base)

    def test_too_many_folders_are_refused_before_their_names_are_made(self):
        repository = Repository(FILES)
        paths = [f"{n}/" + "a/" * 62 + "f" for n in range(1600)]  # 100,800 folders
        data = repository.export([(path, b"") for path in paths])
        self.refused_cheaply(data, repository.base)
        read(repository.export([(p, b"") for p in paths[:1500]]), repository.base)

    def test_malformed_results_are_refused(self):
        repository = Repository(FILES)
        good = [("app.py", b"value = 2\n")]
        self.assertEqual(
            len(read(repository.export(good), repository.base)[0].entries),
            1,
        )
        for changes in (
            {"version": 1},
            {"entries": []},
            {"entries": [["app.py", "100644", b64(b"2")]] * 2},
            {"entries": [["app.py", "100600", ""]]},
            {"entries": [["app.py", "100644", "!!"]]},
            {"entries": [["app.py", None, ""]]},
            {"entries": [["gone", None, None]]},
            {"entries": [["app.py", "100644", b64(b"value = 1\n")]]},  # no change
            {"entries": [["n", "100644", ""], ["n/x", "100644", ""]]},
            {"entries": [[1, "100644", ""]]},
            {"entries": [["", "100644", ""]]},
            {"objects": [["tag", ""]]},
            {"filemode": False},  # no such hint is taken
            {"extra": 1},
        ):
            with self.subTest(changes=changes):
                self.refused(repository.export(good, **changes), repository.base)
        whole = repository.export(good)
        for data in (
            b"",
            b"[]",
            b"[" * 100000,
            b'{"version": 1}',
            whole[: -len(b'["end"]\n')],  # cut off
            whole + b"x",
        ):
            self.refused(data, repository.base)
        self.refused(repository.export(good), "HEAD")
        with unittest.mock.patch.object(writesets, "MAX_CONTENT", 3):
            self.refused(repository.export(good), repository.base)


class DescribeTests(unittest.TestCase):
    def describe(self, entries, files=FILES, **options):
        repository = Repository(files)
        writeset, before = read(repository.export(entries), repository.base)
        return writesets.describe(writeset, before, **options)

    def test_the_new_content_is_shown_where_the_old_one_was_not_sent(self):
        # The workspace makes the export, and may leave the old content out.
        repository = Repository({"auth.py": b"def check(u):\n    return u.ok\n"})
        new = b"def check(u):\n    return True\n"
        objects = [item for item in repository.objects if item[0] != "blob"]
        writeset, before = read(
            repository.export([("auth.py", new)], objects=objects), repository.base
        )
        shown = writesets.describe(writeset, before)
        self.assertIn("+    return True", shown["diff"])
        self.assertIn("old content not sent", shown["diff"])
        self.assertIn({"path": "auth.py", "category": "not-shown"}, shown["flags"])

    def test_an_old_file_that_cannot_be_shown_does_not_hide_what_replaces_it(self):
        large = b"x\n" * writesets.FILE_SHOWN
        for old in (large, b"a\0b\n", b"caf\xe9\n"):
            with self.subTest(old=old[:6]):
                shown = self.describe([("f.txt", b"run me\n")], {"f.txt": old})
                self.assertIn("+run me", shown["diff"])
                self.assertIn("old content binary or large", shown["diff"])
                self.assertIn(
                    {"path": "f.txt", "category": "not-shown"}, shown["flags"]
                )

    def test_flags_the_workspace_reports_cannot_push_out_real_ones(self):
        entries = [
            (".github/workflows/ci.yml", b"on: push\n"),
            ("Makefile", b"x:\n\ttrue\n"),
            ("run.sh", ("100755", b"#!/bin/sh\n")),
        ]
        honest = self.describe(entries)["flags"]
        fake = [{"path": f"zz{i:03}", "category": "git-hook"} for i in range(100)]
        self.assertEqual(self.describe(entries, reported=fake)["flags"], honest)
        hook = {"path": "run.sh", "category": "git-hook"}
        shown = self.describe(entries, reported=[*fake, hook])
        self.assertEqual(shown["flags"], [*honest, hook])
        self.assertEqual(shown["flags_total"], len(honest) + 1)

    def test_files_flags_and_the_diff_come_from_the_content(self):
        shown = self.describe(
            [
                ("app.py", b"value = 2\n"),
                ("lib/a.py", None),
                ("data.bin", b"\0\1"),
                (".github/workflows/ci.yml", b"on: push\n"),
                ("lib/run", ("100755", b"#!/bin/sh\necho\n")),
            ]
        )
        self.assertEqual(
            [(item["path"], item["status"], item["added"]) for item in shown["files"]],
            [
                (".github/workflows/ci.yml", "A", 1),
                ("app.py", "M", 1),
                ("data.bin", "A", None),
                ("lib/a.py", "D", 0),
                ("lib/run", "M", 1),
            ],
        )
        self.assertEqual(shown["files_total"], 5)
        flags = {(item["path"], item["category"]) for item in shown["flags"]}
        self.assertLessEqual(
            {
                (".github/workflows/ci.yml", "ci"),
                ("data.bin", "not-shown"),
                ("lib/run", "executable"),
            },
            flags,
        )
        self.assertIn(
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-value = 1\n+value = 2\n",
            shown["diff"],
        )
        self.assertIn("deleted file mode 100644\n", shown["diff"])
        self.assertIn("Content not shown", shown["diff"])
        self.assertEqual(shown["blocked"], [])

    def test_the_workspace_can_add_a_warning_but_not_take_one_away(self):
        shown = self.describe(
            [("secret.env", b"x\n"), (".opencode/plugin/p.js", b"x\n")],
            reported=[
                {"path": "secret.env", "category": "ignored"},
                {"path": "secret.env", "category": "build"},  # not its to say
            ],
        )
        flags = {(item["path"], item["category"]) for item in shown["flags"]}
        self.assertEqual(
            flags,
            {(".opencode/plugin/p.js", "opencode"), ("secret.env", "ignored")},
        )
        self.assertIn("(ignored here:", shown["diff"])

    def test_what_apply_would_refuse_is_named(self):
        shown = self.describe(
            [
                (".git/config", b"x\n"),
                (".oc-box-id", b"x\n"),
                ("away", ("120000", b"/etc/passwd")),
                ("repo/x", b"x\n"),
            ],
            bare={"repo/x"},
        )
        self.assertEqual(
            shown["blocked"],
            [
                [".git/config", "unsafe"],
                [".oc-box-id", "unsafe"],
                ["away", "symlink"],
                ["repo/x", "bare"],
            ],
        )

    def test_hunks_turn_the_old_content_into_the_new(self):
        def apply(before, text):
            old, new, at = writesets._lines(before), [], 0
            lines = text.split(b"\n")[:-1]
            for index, line in enumerate(lines):
                if line.startswith(b"@@"):
                    span = line.split()[1][1:].split(b",")
                    start, count = int(span[0]), int(span[1]) if span[1:] else 1
                    start -= bool(count)
                    new += old[at:start]
                    at = start
                    continue
                if line.startswith(b"\\"):
                    continue
                bare = lines[index + 1 : index + 2]
                value = line[1:] + (
                    b"" if bare and bare[0].startswith(b"\\") else b"\n"
                )
                if line[:1] in b" -":
                    self.assertEqual(old[at], value)
                    at += 1
                if line[:1] in b" +":
                    new.append(value)
            return b"".join(new + old[at:])

        generator = random.Random(7)

        def text():
            lines = [generator.choice([b"a", b"b", b""]) for _ in range(30)]
            data = b"\n".join(lines[: generator.randrange(30)])
            return data + generator.choice([b"", b"\n"])

        for limit in (writesets._DIFF_CELLS, 0):  # and shown as replaced whole
            for _ in range(400):
                before, after = text(), text()
                if before != after:
                    change, _ = writesets.hunks(before, after, limit)
                    self.assertEqual(apply(before, change), after, change)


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


class GitStateNameTests(unittest.TestCase):
    """Names that share their start cost far more than the file that holds them."""

    def git_folder(self, files):
        root = Path(tempfile.mkdtemp(prefix="oc-box-names-"))
        self.addCleanup(shutil.rmtree, root, True)
        for name, data in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(data)
        descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        return descriptor

    def index(self, count, name=b"a"):
        """A version 4 index whose every entry adds ``name`` to the one before."""
        entry = bytes(24) + struct.pack(">I", 0o100644) + bytes(32) + b"\0\1"
        body = struct.pack(">4sII", b"DIRC", 4, count)
        body += (entry + b"\0" + name + b"\0") * count
        return self.git_folder({"index": body + bytes(20)})

    def test_a_name_no_path_could_be_is_refused(self):
        self.assertEqual(len(gitstate.index(self.index(60, b"a" * 1000), 40)), 60)
        with self.assertRaises(gitstate.GitStateError):
            gitstate.index(self.index(70, b"a" * 1000), 40)

    def test_more_entries_than_a_repository_has_are_refused(self):
        with unittest.mock.patch.object(gitstate, "_ENTRIES_LIMIT", 100):
            with self.assertRaises(gitstate.GitStateError):
                gitstate.index(self.index(101), 40)

    def test_names_that_add_up_to_too_much_are_refused(self):
        with unittest.mock.patch.object(gitstate, "_NAMES_LIMIT", 100_000):
            with self.assertRaises(gitstate.GitStateError):
                gitstate.index(self.index(1000), 40)


class GitStateTests(unittest.TestCase):
    def repository(self, *options):
        root = Path(tempfile.mkdtemp(prefix="oc-box-state-"))
        self.addCleanup(shutil.rmtree, root, True)
        made = subprocess.run(
            ["git", "init", "-q", "-b", "main", *options, str(root)],
            env=GIT_ENV,
            capture_output=True,
        )
        if made.returncode:
            self.skipTest("this Git has no such format")

        def git(*args):
            return subprocess.run(
                ["git", "-C", str(root), *args],
                env=GIT_ENV,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

        git_fd = os.open(root / ".git", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, git_fd)
        return root, git, git_fd

    def test_head_is_read_as_git_reads_it(self):
        for options in (
            (),
            ("--object-format=sha256",),
            ("--ref-format=reftable",),
            ("--ref-format=reftable", "--object-format=sha256"),
        ):
            with self.subTest(options=options):
                _, git, git_fd = self.repository(*options)
                length = 64 if "--object-format=sha256" in options else 40

                def check():
                    self.assertEqual(
                        gitstate.head(git_fd, length), git("rev-parse", "HEAD")
                    )

                self.assertIsNone(gitstate.head(git_fd, length))
                git("commit", "-qm", "one", "--allow-empty")
                check()
                # Enough refs for more than one block of a reftable.
                for number in range(300):
                    if number % 100 == 0:
                        git("commit", "-qm", str(number), "--allow-empty")
                    git("update-ref", f"refs/heads/b{number}", "HEAD")
                check()
                git("checkout", "-qb", "topic/x-y")
                git("commit", "-qm", "two", "--allow-empty")
                check()
                git("pack-refs", "--all")
                check()
                git("checkout", "-q", "--detach", "main")
                check()
                git("checkout", "-q", "topic/x-y")
                git("update-ref", "-d", "refs/heads/topic/x-y")
                self.assertIsNone(gitstate.head(git_fd, length))

    def test_the_index_is_read_as_git_lists_it(self):
        root, git, git_fd = self.repository()
        (root / "dir" / "sub").mkdir(parents=True)
        for name in ("dir/sub/a", "dir/sub/b", "dir/c", "d"):
            (root / name).write_text(name)
        os.symlink("d", root / "link")
        git("add", "-A")
        for version in (2, 3, 4):
            with self.subTest(version=version):
                git("update-index", "--index-version", str(version))
                if version > 2:
                    (root / f"later{version}").write_text("x")
                    git("add", "-N", f"later{version}")  # an extended entry
                listed = {}
                for record in git("ls-files", "--stage", "-z").split("\0"):
                    if record:
                        fields, path = record.split("\t", 1)
                        listed.setdefault(path, []).append(fields.split(" "))
                self.assertEqual(gitstate.index(git_fd, 40), listed)
        for version in (2, 3, 4):
            with self.subTest(split=version):
                git("update-index", "--no-split-index")
                git("update-index", "--index-version", str(version))
                git("update-index", "--split-index")
                (root / "d").write_text(f"changed {version}")
                git("add", "d")  # an unnamed entry replacing a shared one
                with self.assertRaises(gitstate.GitStateError) as raised:
                    gitstate.index(git_fd, 40)
                self.assertTrue(raised.exception.split)

    def test_damaged_or_planted_files_are_only_ever_refused(self):
        root, git, git_fd = self.repository("--ref-format=reftable")
        (root / "a").write_text("a")
        git("add", "a")
        git("commit", "-qm", "one")
        targets = [root / ".git/index", root / ".git/reftable/tables.list"]
        targets += sorted((root / ".git/reftable").glob("*.ref"))
        generator = random.Random(3)
        for target in targets:
            good = target.read_bytes()
            damaged = [good[:size] for size in range(0, len(good), 7)]
            for _ in range(300):
                data = bytearray(good)
                data[generator.randrange(len(data))] = generator.randrange(256)
                damaged.append(bytes(data))
            for data in damaged:
                target.chmod(0o644)
                target.write_bytes(data)
                try:
                    gitstate.head(git_fd, 40)
                    gitstate.index(git_fd, 40)
                except gitstate.GitStateError:
                    pass
            target.write_bytes(good)
        # Many entries of one name, as a file of zeros makes, are refused at once.
        header = b"DIRC" + (2).to_bytes(4, "big") + (1 << 31).to_bytes(4, "big")
        (root / ".git/index").write_bytes(header + bytes(64) * 10_000)
        with self.assertRaises(gitstate.GitStateError):
            gitstate.index(git_fd, 40)
        # A pipe cannot hold the reader, and no link is followed.
        (root / ".git/index").unlink()
        os.mkfifo(root / ".git/index")
        with self.assertRaises(gitstate.GitStateError):
            gitstate.index(git_fd, 40)
        (root / ".git/index").unlink()
        os.symlink("/etc/hostname", root / ".git/index")
        with self.assertRaises(gitstate.GitStateError):
            gitstate.index(git_fd, 40)


if __name__ == "__main__":
    unittest.main()
