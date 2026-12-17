import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from oc_box import oc_box as box, sync_config


def _read_agents(payload: bytes) -> str:
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        return archive.extractfile("AGENTS.md").read().decode("utf-8")


class ConfigArchiveLaunchNoteTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-launch-note-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.xdg = self.root / "xdg"
        self.host_oc = self.xdg / "opencode"
        self.host_oc.mkdir(parents=True, mode=0o700)
        (self.host_oc / "AGENTS.md").write_text(
            "# Host instructions\n", encoding="utf-8"
        )
        environment = patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.xdg)})
        environment.start()
        self.addCleanup(environment.stop)

    def test_has_kvm_device_matrix(self):
        cases = [
            ("missing_keys", {"home": "/home/example"}, False),
            ("none_collections", {"devices": None, "podman_args": None}, False),
            ("non_dict", None, False),
            ("plain_kvm", {"devices": ["/dev/kvm"]}, True),
            ("kvm_rw", {"devices": ["/dev/kvm:rw"]}, True),
            ("kvm_rwm", {"devices": ["/dev/kvm:rwm"]}, True),
            ("kvm_explicit_dest", {"devices": ["/dev/kvm:/dev/kvm"]}, True),
            ("kvm_explicit_dest_rw", {"devices": ["/dev/kvm:/dev/kvm:rw"]}, True),
            ("host_alias_to_kvm", {"devices": ["/dev/host-kvm:/dev/kvm:rwm"]}, True),
            ("normalized_slashes", {"devices": ["//dev//kvm/"]}, True),
            ("podman_arg_equals", {"podman_args": ["--device=/dev/kvm"]}, True),
            (
                "podman_arg_equals_rw",
                {"podman_args": ["--device=/dev/kvm:/dev/kvm:rw"]},
                True,
            ),
            ("podman_arg_split", {"podman_args": ["--device", "/dev/kvm"]}, True),
            (
                "ro_then_rw",
                {"devices": ["/dev/kvm:r", "/dev/kvm:rw"]},
                True,
            ),
            ("mixed_non_string_and_kvm", {"devices": [123, None, "/dev/kvm"]}, True),
            ("kvm_readonly", {"devices": ["/dev/kvm:r"]}, False),
            ("kvm_mknod_only", {"devices": ["/dev/kvm:m"]}, False),
            ("kvm_explicit_readonly", {"devices": ["/dev/kvm:/dev/kvm:r"]}, False),
            ("kvm_wrong_dest", {"devices": ["/dev/kvm:/dev/other:rw"]}, False),
            ("kvm_prefix_neighbor", {"devices": ["/dev/kvm-extra"]}, False),
            ("unrelated_device", {"devices": ["/dev/dri/renderD128"]}, False),
            ("cdi_device", {"devices": ["nvidia.com/gpu=all"]}, False),
            ("bad_perms", {"devices": ["/dev/kvm:bad"]}, False),
            ("too_many_colons", {"devices": ["/dev/kvm:/dev/kvm:rw:extra"]}, False),
            ("newline_in_mapping", {"devices": ["/dev/kvm\n"]}, False),
            ("dangling_split_flag", {"podman_args": ["--device"]}, False),
            ("split_flag_readonly", {"podman_args": ["--device", "/dev/kvm:r"]}, False),
        ]
        for label, data, expected in cases:
            with self.subTest(label=label):
                self.assertIs(box._has_kvm_device(data), expected)

    def test_config_archive_adds_kvm_vm_note_only_when_kvm_is_mapped(self):
        for release in ("1.19.5", "2.5.1"):
            for standalone in (False, True):
                with self.subTest(release=release, standalone=standalone):
                    plain_data = {
                        "home": "/home/example",
                        "opencode_version": release,
                        "devices": ["/dev/dri/renderD128"],
                    }
                    plain_agents = _read_agents(
                        box.config_archive(plain_data, standalone=standalone)
                    )
                    self.assertIn("# oc-box environment for this launch", plain_agents)
                    self.assertNotIn("/dev/kvm", plain_agents)
                    self.assertNotIn("disposable VM", plain_agents)
                    if standalone:
                        self.assertNotIn("# Host instructions", plain_agents)
                    else:
                        self.assertIn("# Host instructions", plain_agents)

                    kvm_data = {
                        **plain_data,
                        "devices": ["/dev/dri/renderD128", "/dev/kvm:rw"],
                    }
                    kvm_agents = _read_agents(
                        box.config_archive(kvm_data, standalone=standalone)
                    )
                    self.assertIn(
                        "KVM (/dev/kvm) is mapped into this container", kvm_agents
                    )
                    self.assertIn("disposable VM", kvm_agents)
                    self.assertIn(
                        "clean up the VM and its temporary storage", kvm_agents
                    )

    def test_kvm_note_stays_deterministic_and_compatible_with_fast_skip(self):
        base = {
            "id": "a" * 32,
            "home": "/home/example",
            "project": "/work/proj",
            "opencode_version": "2.5.1",
        }
        kvm_data = {**base, "devices": ["/dev/kvm"]}
        first = box.config_archive(kvm_data)
        second = box.config_archive(kvm_data)
        self.assertEqual(first, second)

        container_home = self.root / "container-home"
        container_home.mkdir(mode=0o700)
        sync_config.sync_config(container_home, first, runtime_version="2.5.1")
        agents_path = container_home / ".config/opencode/AGENTS.md"
        self.assertIn(
            "KVM (/dev/kvm) is mapped into this container",
            agents_path.read_text(encoding="utf-8"),
        )
        ino_before = agents_path.stat().st_ino
        mtime_before = agents_path.stat().st_mtime_ns

        # Identical KVM archive hits fast-skip without rewriting AGENTS.md.
        sync_config.sync_config(container_home, second, runtime_version="2.5.1")
        self.assertEqual(agents_path.stat().st_ino, ino_before)
        self.assertEqual(agents_path.stat().st_mtime_ns, mtime_before)

        # Removing /dev/kvm refreshes AGENTS.md cleanly without the KVM note.
        plain_archive = box.config_archive(base)
        self.assertNotEqual(plain_archive, first)
        sync_config.sync_config(container_home, plain_archive, runtime_version="2.5.1")
        self.assertNotIn("/dev/kvm", agents_path.read_text(encoding="utf-8"))
