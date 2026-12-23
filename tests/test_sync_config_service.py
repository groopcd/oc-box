import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from oc_box import oc_box as box, sync_config

V2 = "2.3.0"


class BackgroundServiceSettingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-service-setting-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.home = root / "container-home"
        self.settings = self.home / ".config/opencode/service.json"
        source = root / "host-config/opencode"
        source.mkdir(parents=True)
        self.host_settings = source / "service.json"
        self.host_settings.write_text(
            '{"password":"host-synthetic","env":{"HOST_ONLY":"1"}}'
        )
        environment = patch.dict(os.environ, {"XDG_CONFIG_HOME": str(source.parent)})
        environment.start()
        self.addCleanup(environment.stop)

    def archive(self, *, version=V2, standalone=False):
        data = {"home": str(self.home), "opencode_version": version}
        if standalone:
            data["standalone"] = True
        return box.config_archive(data)

    def sync(self, payload, *, standalone=False):
        sync_config.sync_config(self.home, payload, V2, standalone=standalone)
        return json.loads(self.settings.read_text())

    def test_disables_service_without_copying_host_settings(self):
        original = self.host_settings.read_bytes()
        self.assertEqual(self.sync(self.archive()), {"disabled": True})
        self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)
        self.assertEqual(self.host_settings.read_bytes(), original)

    def test_v1_archive_has_no_service_settings(self):
        payload = self.archive(version="1.19.5")
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            self.assertNotIn("service.json", archive.getnames())

    def test_next_launch_restores_setting_changed_in_container(self):
        payload = self.archive()
        self.sync(payload)
        self.settings.write_text('{"disabled": false}')
        self.assertEqual(self.sync(payload), {"disabled": True})

    def test_standalone_keeps_other_settings(self):
        payload = self.archive(standalone=True)
        self.assertEqual(self.sync(payload, standalone=True), {"disabled": True})
        self.settings.write_text(
            '{"password":"container-synthetic","port":4096,"disabled":false}'
        )
        self.assertEqual(
            self.sync(payload, standalone=True),
            {"password": "container-synthetic", "port": 4096, "disabled": True},
        )

    def test_standalone_replaces_unreadable_settings(self):
        self.settings.parent.mkdir(parents=True, mode=0o700)
        self.settings.write_text("not json")
        self.assertEqual(
            self.sync(self.archive(standalone=True), standalone=True),
            {"disabled": True},
        )

    def test_standalone_refuses_symlinked_settings(self):
        self.settings.parent.mkdir(parents=True, mode=0o700)
        outside = self.home / "outside.json"
        outside.write_text('{"disabled": false}')
        self.settings.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "Unsafe standalone config path"):
            sync_config.sync_config(
                self.home, self.archive(standalone=True), V2, standalone=True
            )
        self.assertEqual(outside.read_text(), '{"disabled": false}')


if __name__ == "__main__":
    unittest.main()
