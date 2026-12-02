"""Read-only descriptor and synthetic mountinfo checks; no namespace changes."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from oc_box import file_preview_io as linux
from oc_box import history_overlap_domains as domains
from oc_box import studio_stopped_projection as projection


_GUEST = projection.GuestPaths("/home/synthetic", "/home/synthetic/work")


def _hold(stack, path):
    return linux._keep(stack, os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC))


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        context = tempfile.TemporaryDirectory()
        self.addCleanup(context.cleanup)
        self.root = Path(context.name).resolve()
        self.image = self.root / "image"
        self.home = self.root / "home"
        self.project = self.root / "project"
        for path in (
            self.image / "home/synthetic/work",
            self.image / "proc",
            self.image / "tmp",
            self.home / "work",
            self.project,
        ):
            path.mkdir(mode=0o700, parents=True)

    @contextmanager
    def inputs(self, rootfs=None, home=None, project=None):
        with ExitStack() as stack:
            space = stack.enter_context(domains.pin_current_namespace())
            original = projection.OriginalDirectories(
                _hold(stack, rootfs or self.image),
                _hold(stack, home or self.home),
                _hold(stack, project or self.project),
            )
            yield space, original, projection.inherited_ids(space)

    def test_project_nested_in_home_uses_the_volume_target_not_image_stub(self):
        with self.inputs() as (space, originals, ids):
            with projection.pin_original_targets(
                space, originals, _GUEST, expected_ids=ids
            ) as pins:
                self.assertTrue(
                    os.path.samestat(
                        os.fstat(pins.project), (self.home / "work").stat()
                    )
                )
                self.assertFalse(
                    os.path.samestat(
                        os.fstat(pins.project),
                        (self.image / "home/synthetic/work").stat(),
                    )
                )
                self.assertFalse(os.get_inheritable(pins.project))
                (self.home / "work").rename(self.home / "previous")
                (self.home / "work").mkdir()
                with self.assertRaises(projection.ProjectionRefusal):
                    pins.check(space)
            with self.assertRaises(projection.ProjectionRefusal):
                pins.check(space)

    def test_missing_nested_target_is_never_created_or_taken_from_the_image(self):
        (self.home / "work").rmdir()
        with self.inputs() as (space, originals, ids):
            with self.assertRaises(projection.ProjectionRefusal):
                with projection.pin_original_targets(
                    space, originals, _GUEST, expected_ids=ids
                ):
                    self.fail("missing original target was admitted")
        self.assertFalse((self.home / "work").exists())
        self.assertTrue((self.image / "home/synthetic/work").is_dir())

    def test_disjoint_project_uses_the_image_but_linked_target_refuses(self):
        workspace = self.image / "workspace"
        workspace.mkdir()
        route = replace(_GUEST, project="/workspace")
        with self.inputs() as (space, originals, ids):
            with projection.pin_original_targets(
                space, originals, route, expected_ids=ids
            ) as pins:
                self.assertTrue(
                    os.path.samestat(os.fstat(pins.project), workspace.stat())
                )
            workspace.rmdir()
            workspace.symlink_to(self.project, target_is_directory=True)
            with self.assertRaises(projection.ProjectionRefusal):
                with projection.pin_original_targets(
                    space, originals, route, expected_ids=ids
                ):
                    self.fail("linked target was admitted")

    def test_protected_overlapping_paths_and_different_id_map_refuse(self):
        with self.inputs() as (space, originals, ids):
            for layout, mapping in (
                (replace(_GUEST, project="/opt/runtime"), ids),
                (replace(_GUEST, project="/home"), ids),
                (replace(_GUEST, project="/home/synthetic/.local/share"), ids),
                (replace(_GUEST, scratch="/home/synthetic/temp"), ids),
                (replace(_GUEST, scratch="/dev/temp"), ids),
                (_GUEST, replace(ids, uid_map=ids.uid_map + b"0 1 1\n")),
                (_GUEST, replace(ids, user_namespace=(0, 0))),
            ):
                with self.subTest(layout=layout, mapping=mapping is ids):
                    with self.assertRaises(projection.ProjectionRefusal):
                        with projection.pin_original_targets(
                            space, originals, layout, expected_ids=mapping
                        ):
                            self.fail("unsafe route or map was admitted")

    @contextmanager
    def staged(self):
        # A tree of synthetic directories plus synthetic mountinfo edges.
        # openat2/fstat still resolve actual objects; mount IDs and procfs at
        # the staged targets are emulated. No kernel mount operation occurs.
        self.image.chmod(0o700)
        paths = (
            self.image,
            self.image / "home/synthetic",
            self.image / "home/synthetic/work",
            self.image / "proc",
            self.image / "tmp",
        )
        base_ids = tuple(range(10001, 10006))
        stamps = [path.stat() for path in paths]
        observed_ids = {
            (info.st_dev, info.st_ino, stat.S_IFDIR): mount_id
            for info, mount_id in zip(stamps, base_ids, strict=True)
        }
        # The synthetic ID applies to any FD for this exact directory.
        real_mount_id = linux._mount_id
        real_procfs = linux._procfs

        def mount_id(proc, fd):
            ident = linux._identity(fd)
            return (
                observed_ids[ident]
                if ident in observed_ids
                else real_mount_id(proc, fd)
            )

        def procfs(fd):
            return observed_ids.get(linux._identity(fd)) == base_ids[3] or real_procfs(
                fd
            )

        with self.inputs(paths[0], paths[1], paths[2]) as (space, originals, ids):
            with ExitStack() as stack:
                _, chain = space.walk(
                    stack, os.fsencode(self.image.parent), os.geteuid()
                )
                parent_id = chain[-1].mount
            self.assertTrue(
                set(base_ids).isdisjoint(
                    row[0] for rows in space.mounts.values() for row in rows
                )
            )
            lines = tuple(
                f"{ident} {parent} 0:44 / {path} {opts} - {filesystem} none rw\n".encode()
                for ident, parent, path, opts, filesystem in zip(
                    base_ids,
                    (parent_id, base_ids[0], base_ids[1], base_ids[0], base_ids[0]),
                    paths,
                    (
                        "ro,nosuid,nodev",
                        "rw,nosuid,nodev,noexec",
                        "ro,nosuid,nodev,noexec",
                        "ro,nosuid,nodev,noexec",
                        "rw,nosuid,nodev",
                    ),
                    ("overlay", "ext4", "ext4", "proc", "tmpfs"),
                    strict=True,
                )
            )
            with (
                patch.object(linux, "_mount_id", side_effect=mount_id),
                patch.object(linux, "_procfs", side_effect=procfs),
                projection.pin_original_targets(
                    space, originals, _GUEST, expected_ids=ids
                ) as targets,
            ):
                yield space, targets, base_ids, lines

    def test_mounted_proof_and_absence_are_separate_and_require_same_keeper(self):
        with self.staged() as (space, targets, ids, lines):
            before = space.mounts
            with patch.object(space, "mounts", before | linux._mounts(b"".join(lines))):
                result = projection.verify_mounted(space, targets, str(self.image))
                self.assertEqual(
                    result.mount_ids, (ids[0], ids[1], ids[2], ids[3], ids[4])
                )
                with self.assertRaises(projection.ProjectionRefusal):
                    result.verify_local_absence(space)
            result.verify_local_absence(space)
            replacement = lines[1].replace(str(ids[1]).encode(), b"22222", 1)
            with patch.object(space, "mounts", before | linux._mounts(replacement)):
                with self.assertRaises(projection.ProjectionRefusal):
                    result.verify_local_absence(space)
            moved = lines[1].replace(
                os.fsencode(self.image / "home/synthetic"),
                os.fsencode(self.root / "somewhere-else"),
                1,
            )
            with patch.object(space, "mounts", before | linux._mounts(moved)):
                with self.assertRaises(projection.ProjectionRefusal):
                    result.verify_local_absence(space)
            with self.assertRaises(projection.ProjectionRefusal):
                replace(result, _keeper=()).verify_local_absence(space)

    def test_correct_mount_rows_cannot_substitute_a_different_home_backing(self):
        with self.staged() as (space, targets, _, lines), ExitStack() as stack:
            switched = replace(targets.originals, home=_hold(stack, self.home))
            different = stack.enter_context(
                projection.pin_original_targets(
                    space,
                    switched,
                    _GUEST,
                    expected_ids=projection.inherited_ids(space),
                )
            )
            with patch.object(
                space, "mounts", space.mounts | linux._mounts(b"".join(lines))
            ):
                with self.assertRaises(projection.ProjectionRefusal):
                    projection.verify_mounted(space, different, str(self.image))

    def test_mounted_proof_rejects_propagation_writes_wrong_parent_and_extra_mount(
        self,
    ):
        with self.staged() as (space, targets, ids, lines):
            root, home, project, proc, scratch = lines
            extra = scratch.replace(str(ids[4]).encode(), b"22222", 1).replace(
                b"/tmp ", b"/extra "
            )
            for changed in (
                (root.replace(b" ro,", b" rw,"), home, project, proc, scratch),
                (root, home, project.replace(b" ro,", b" rw,"), proc, scratch),
                (root, home.replace(b"none rw", b"none ro"), project, proc, scratch),
                (root, home, project.replace(b" - ", b" shared:8 - "), proc, scratch),
                (
                    root,
                    home,
                    project.replace(f" {ids[1]} ".encode(), f" {ids[0]} ".encode()),
                    proc,
                    scratch,
                ),
                (root, home, project, proc.replace(b"- proc ", b"- tmpfs "), scratch),
                (
                    root,
                    home,
                    project,
                    proc,
                    scratch.replace(b",nodev ", b",nodev,noexec "),
                ),
                (*lines, extra),
            ):
                with self.subTest(changed=changed):
                    with patch.object(
                        space, "mounts", space.mounts | linux._mounts(b"".join(changed))
                    ):
                        with self.assertRaises(projection.ProjectionRefusal):
                            projection.verify_mounted(space, targets, str(self.image))
