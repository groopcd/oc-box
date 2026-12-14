import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from oc_box import oc_box as box, sync_config


def _make_archive(entries: dict[str, bytes], *, mtime: int = 1700000000) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as archive:
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o600
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _install_verified_v2_sdk(home: Path, version: str = "2.5.1") -> Path:
    config = home / ".config/opencode"
    modules = config / "node_modules"
    sdk = modules / "@opencode/plugin"
    sdk.mkdir(parents=True, exist_ok=True)
    (sdk / "package.json").write_text(
        json.dumps({"name": "@opencode/plugin", "version": version}) + "\n",
        encoding="utf-8",
    )
    lock = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "node_modules/@opencode/plugin": {"version": version},
            },
        }
    )
    (config / "package-lock.json").write_text(lock, encoding="utf-8")
    (modules / ".package-lock.json").write_text(lock, encoding="utf-8")
    (modules / ".marker").write_text("installed", encoding="utf-8")
    assert sync_config.mark_sdk_installed(home, version)
    return modules


class ConfigSyncCacheTests(unittest.TestCase):
    def test_cold_sync_writes_private_stamp_and_identical_sync_hits_fast_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            archive = _make_archive(
                {
                    "opencode.json": b'{"model":"test/model"}\n',
                    "AGENTS.md": b"# Notes\n\n# oc-box environment for this launch\nHi.\n",
                    "oc-box-profile.json": b'{"shell":"/bin/bash"}\n',
                    "plugins/oc-box-build-permissions/index.js": b"export default {}\n",
                    "plugins/oc-box-ui-state/index.js": b"export default {}\n",
                }
            )

            self.assertFalse(sync_config.sync_config(home, archive, "2.5.1"))

            stamp_path = config / sync_config.SYNC_STAMP_NAME
            st = stamp_path.lstat()
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
            self.assertEqual(st.st_nlink, 1)
            self.assertEqual(st.st_uid, os.geteuid())

            cold_stamp = json.loads(stamp_path.read_text(encoding="utf-8"))
            self.assertEqual(cold_stamp["version"], 1)
            self.assertEqual(
                cold_stamp["archive_sha256"], hashlib.sha256(archive).hexdigest()
            )
            self.assertEqual(cold_stamp["args"]["runtime_version"], "2.5.1")
            self.assertFalse(cold_stamp["args"]["standalone"])
            self.assertIn("opencode.json", cold_stamp["files"])
            self.assertIn("AGENTS.md", cold_stamp["files"])
            self.assertIn("package.json", cold_stamp["files"])
            self.assertIn(
                "plugins/oc-box-build-permissions/index.js", cold_stamp["files"]
            )
            self.assertIn("plugins/oc-box-ui-state/index.js", cold_stamp["files"])

            # Cold identical second sync (before npm runs) still fast-skips tar
            # extraction & rewriting while faithfully returning False.
            tracked_before_cold = {
                rel: (
                    (config / rel).lstat().st_ino,
                    (config / rel).lstat().st_mtime_ns,
                )
                for rel in ("opencode.json", "AGENTS.md", "package.json")
            }
            with patch.object(
                sync_config.tarfile,
                "open",
                side_effect=AssertionError("tarfile.open called on cold fast-skip"),
            ):
                self.assertFalse(sync_config.sync_config(home, archive, "2.5.1"))
            for rel, expected in tracked_before_cold.items():
                info = (config / rel).lstat()
                self.assertEqual((info.st_ino, info.st_mtime_ns), expected)

            # After verified npm SDK install + mark_sdk_installed, stamp records
            # lockfile + SDK package.json and identical sync fast-skips returning True.
            _install_verified_v2_sdk(home, "2.5.1")
            warm_stamp = json.loads(stamp_path.read_text(encoding="utf-8"))
            self.assertTrue(warm_stamp["reused"])
            self.assertIn("package-lock.json", warm_stamp["files"])
            self.assertIn("node_modules/.package-lock.json", warm_stamp["files"])
            self.assertIn(
                "node_modules/@opencode/plugin/package.json", warm_stamp["files"]
            )

            tracked = {
                rel: (
                    (config / rel).lstat().st_ino,
                    (config / rel).lstat().st_mtime_ns,
                )
                for rel in (
                    "opencode.json",
                    "AGENTS.md",
                    "oc-box-profile.json",
                    "package.json",
                    "package-lock.json",
                    "plugins/oc-box-build-permissions/index.js",
                    "node_modules/@opencode/plugin/package.json",
                )
            }
            with patch.object(
                sync_config.tarfile,
                "open",
                side_effect=AssertionError("tarfile.open called on warm fast-skip"),
            ):
                self.assertTrue(sync_config.sync_config(home, archive, "2.5.1"))
            for rel, expected in tracked.items():
                info = (config / rel).lstat()
                self.assertEqual((info.st_ino, info.st_mtime_ns), expected)

            # Verify CLI entrypoint + prepare_runtime does NOT invoke npm on fast-skip.
            unpack = Path(sync_config.__file__).read_text(encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-c", unpack, "2.5.1"],
                input=archive,
                capture_output=True,
                env={**os.environ, "HOME": str(home)},
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                proc.stdout.decode("utf-8").strip(),
                "Reusing container plugin dependencies.",
            )
            for rel, expected in tracked.items():
                info = (config / rel).lstat()
                self.assertEqual((info.st_ino, info.st_mtime_ns), expected)

            # Integration check with oc_box.prepare_runtime: npm must NOT be invoked.
            ws_dir = home / "ws"
            ws_dir.mkdir()
            ws_path = ws_dir / "workspace.json"
            data = {
                "id": "a" * 32,
                "container": "oc-box-" + "a" * 32,
                "home": str(home),
                "project": str(home),
                "opencode_version": "2.5.1",
                "standalone": True,
            }
            # Seed standalone stamp + SDK in a separate home for prepare_runtime.
            s_home = home / "standalone-home"
            data["home"] = str(s_home)
            self.assertFalse(
                sync_config.sync_config(s_home, archive, "2.5.1", standalone=True)
            )
            _install_verified_v2_sdk(s_home, "2.5.1")
            s_cfg = s_home / ".config/opencode"
            s_before = (s_cfg / "oc-box-profile.json").lstat()

            npm_calls = []
            real_subproc_run = subprocess.run

            def fake_run(cmd, **_kw):
                if isinstance(cmd, list) and "npm" in cmd:
                    npm_calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def fake_subproc_run(cmd, **kw):
                return real_subproc_run(
                    [sys.executable, "-c", unpack, "2.5.1", "--standalone"],
                    input=kw["input"],
                    capture_output=True,
                    env={**os.environ, "HOME": str(s_home)},
                    check=False,
                )

            with (
                patch.object(box, "ensure_opencode_version"),
                patch.object(box, "config_archive", return_value=archive),
                patch.object(box, "run", side_effect=fake_run),
                patch.object(box.subprocess, "run", side_effect=fake_subproc_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                box.prepare_runtime(ws_path, data, "2.5.1")

            self.assertEqual(npm_calls, [])
            s_after = (s_cfg / "oc-box-profile.json").lstat()
            self.assertEqual(
                (s_after.st_ino, s_after.st_mtime_ns),
                (s_before.st_ino, s_before.st_mtime_ns),
            )

    def test_archive_version_flag_and_file_mutations_trigger_full_resync(self):
        base_entries = {
            "opencode.json": b'{"model":"v1"}\n',
            "AGENTS.md": b"# oc-box environment for this launch\nNote.\n",
            "plugins/oc-box-build-permissions/index.js": b"export default {}\n",
        }
        base_archive = _make_archive(base_entries)

        def _setup_warm(home: Path, version: str = "2.5.1", standalone: bool = False):
            sync_config.sync_config(home, base_archive, version, standalone=standalone)
            _install_verified_v2_sdk(home, version)
            # Confirm warm fast-skip works before introducing perturbation.
            with patch.object(
                sync_config.tarfile,
                "open",
                side_effect=AssertionError("expected warm fast-skip"),
            ):
                self.assertTrue(
                    sync_config.sync_config(
                        home, base_archive, version, standalone=standalone
                    )
                )

        # 1. Changed archive byte triggers full re-sync and refreshes stamp.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            _setup_warm(home)
            changed = _make_archive(
                {**base_entries, "opencode.json": b'{"model":"v2"}\n'}
            )
            self.assertTrue(sync_config.sync_config(home, changed, "2.5.1"))
            self.assertEqual((config / "opencode.json").read_text(), '{"model":"v2"}\n')
            stamp = json.loads((config / sync_config.SYNC_STAMP_NAME).read_text())
            self.assertEqual(
                stamp["archive_sha256"], hashlib.sha256(changed).hexdigest()
            )

        # 2. Changed opencode_version triggers full re-sync.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            _setup_warm(home, "2.5.1")
            self.assertFalse(sync_config.sync_config(home, base_archive, "2.5.2"))
            stamp = json.loads((config / sync_config.SYNC_STAMP_NAME).read_text())
            self.assertEqual(stamp["args"]["runtime_version"], "2.5.2")

        # 3. Changed standalone flag triggers full re-sync.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            _setup_warm(home, "2.5.1", standalone=False)
            self.assertFalse(
                sync_config.sync_config(home, base_archive, "2.5.1", standalone=True)
            )
            stamp = json.loads((config / sync_config.SYNC_STAMP_NAME).read_text())
            self.assertTrue(stamp["args"]["standalone"])

        # 4. Modified target file (even same length) triggers full re-sync.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            _setup_warm(home)
            target = config / "opencode.json"
            old_stat = target.lstat()
            target.write_bytes(b'{"model":"XX"}\n')
            os.utime(
                target, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns + 1_000_000)
            )
            self.assertTrue(sync_config.sync_config(home, base_archive, "2.5.1"))
            self.assertEqual(target.read_bytes(), b'{"model":"v1"}\n')

        # 5. Deleted target file triggers full re-sync and restores it.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            _setup_warm(home)
            (config / "AGENTS.md").unlink()
            self.assertTrue(sync_config.sync_config(home, base_archive, "2.5.1"))
            self.assertTrue((config / "AGENTS.md").is_file())

        # 6. Symlinked target file triggers full re-sync (replaces in normal mode,
        # refuses in standalone mode).
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            _setup_warm(home)
            outside = home / "outside.json"
            outside.write_text("outside", encoding="utf-8")
            (config / "opencode.json").unlink()
            (config / "opencode.json").symlink_to(outside)
            self.assertTrue(sync_config.sync_config(home, base_archive, "2.5.1"))
            self.assertFalse((config / "opencode.json").is_symlink())
            self.assertEqual(
                (config / "opencode.json").read_bytes(), b'{"model":"v1"}\n'
            )
            self.assertEqual(outside.read_text(), "outside")

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            _setup_warm(home, standalone=True)
            outside = home / "outside.js"
            outside.write_text("outside", encoding="utf-8")
            # Symlinked leaf inside owned dir triggers full re-sync and replaces safely.
            target = config / "plugins/oc-box-build-permissions/index.js"
            target.unlink()
            target.symlink_to(outside)
            self.assertTrue(
                sync_config.sync_config(home, base_archive, "2.5.1", standalone=True)
            )
            self.assertFalse(target.is_symlink())
            self.assertEqual(outside.read_text(), "outside")
            # Symlinked AGENTS.md or owned directory triggers full re-sync and refuses.
            (config / "AGENTS.md").unlink()
            (config / "AGENTS.md").symlink_to(outside)
            with self.assertRaises(ValueError):
                sync_config.sync_config(home, base_archive, "2.5.1", standalone=True)
            self.assertEqual(outside.read_text(), "outside")

        # 7. Hardlinked target file triggers full re-sync.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            _setup_warm(home)
            extra_link = home / "hardlink.json"
            os.link(config / "opencode.json", extra_link)
            self.assertEqual((config / "opencode.json").lstat().st_nlink, 2)
            self.assertTrue(sync_config.sync_config(home, base_archive, "2.5.1"))
            self.assertEqual((config / "opencode.json").lstat().st_nlink, 1)

        # 8. Tampered SDK package.json triggers full re-sync and invalidates cache.
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / ".config/opencode"
            _setup_warm(home)
            (config / "node_modules/@opencode/plugin/package.json").write_text(
                '{"version":"2.4.0"}\n', encoding="utf-8"
            )
            self.assertFalse(sync_config.sync_config(home, base_archive, "2.5.1"))
            self.assertFalse((config / "node_modules").exists())

    def test_corrupt_and_tampered_stamps_fail_closed_and_refresh(self):
        archive = _make_archive({"opencode.json": b'{"ok":true}\n'})

        tamper_cases = (
            "invalid-json",
            "wrong-version",
            "extra-key",
            "bool-size",
            "bad-mode",
            "symlink-stamp",
            "hardlink-stamp",
            "foreign-uid",
            "empty-stamp",
        )
        for case in tamper_cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                config = home / ".config/opencode"
                sync_config.sync_config(home, archive, "2.5.1")
                _install_verified_v2_sdk(home, "2.5.1")
                stamp_path = config / sync_config.SYNC_STAMP_NAME
                orig_stamp = json.loads(stamp_path.read_text(encoding="utf-8"))
                before_ino = (config / "opencode.json").lstat().st_ino

                if case == "invalid-json":
                    stamp_path.write_text("{corrupt", encoding="utf-8")
                    stamp_path.chmod(0o600)
                elif case == "wrong-version":
                    stamp_path.write_text(
                        json.dumps({**orig_stamp, "version": 2}), encoding="utf-8"
                    )
                    stamp_path.chmod(0o600)
                elif case == "extra-key":
                    stamp_path.write_text(
                        json.dumps({**orig_stamp, "unexpected": 1}), encoding="utf-8"
                    )
                    stamp_path.chmod(0o600)
                elif case == "bool-size":
                    bad_files = dict(orig_stamp["files"])
                    bad_files["opencode.json"] = {
                        **bad_files["opencode.json"],
                        "size": True,
                    }
                    stamp_path.write_text(
                        json.dumps({**orig_stamp, "files": bad_files}),
                        encoding="utf-8",
                    )
                    stamp_path.chmod(0o600)
                elif case == "bad-mode":
                    stamp_path.chmod(0o644)
                elif case == "symlink-stamp":
                    outside = home / "outside-stamp.json"
                    outside.write_text(json.dumps(orig_stamp), encoding="utf-8")
                    outside.chmod(0o600)
                    stamp_path.unlink()
                    stamp_path.symlink_to(outside)
                elif case == "hardlink-stamp":
                    os.link(stamp_path, home / "stamp-hardlink.json")
                elif case == "empty-stamp":
                    stamp_path.write_bytes(b"")
                    stamp_path.chmod(0o600)

                tar_called = []
                real_tar_open = sync_config.tarfile.open

                def spy_tar_open(*args, **kwargs):
                    tar_called.append(True)
                    return real_tar_open(*args, **kwargs)

                with (config / "opencode.json").open("rb"):
                    if case == "foreign-uid":
                        real_read = sync_config._read_sync_stamp
                        with (
                            patch.object(
                                sync_config.tarfile, "open", side_effect=spy_tar_open
                            ),
                            patch.object(
                                sync_config,
                                "_read_sync_stamp",
                                side_effect=lambda cfg, _euid: real_read(
                                    cfg, os.geteuid() + 1
                                ),
                            ),
                        ):
                            self.assertTrue(
                                sync_config.sync_config(home, archive, "2.5.1")
                            )
                    else:
                        with patch.object(
                            sync_config.tarfile, "open", side_effect=spy_tar_open
                        ):
                            self.assertTrue(
                                sync_config.sync_config(home, archive, "2.5.1")
                            )

                    self.assertEqual(
                        len(tar_called), 1, f"{case} did not trigger full resync"
                    )
                    st = stamp_path.lstat()
                    self.assertTrue(stat.S_ISREG(st.st_mode))
                    self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
                    self.assertEqual(st.st_nlink, 1)
                    self.assertNotEqual(
                        (config / "opencode.json").lstat().st_ino, before_ino
                    )
                    if case == "symlink-stamp":
                        self.assertFalse(stamp_path.is_symlink())

    def test_archive_cannot_inject_sync_stamp_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            for bad_name in (
                sync_config.SYNC_STAMP_NAME,
                "./" + sync_config.SYNC_STAMP_NAME,
                f".{sync_config.SYNC_STAMP_NAME}.123.tmp",
            ):
                with self.subTest(bad_name=bad_name):
                    bad = _make_archive({bad_name: b"{}"})
                    with self.assertRaisesRegex(
                        ValueError, "Unsafe config archive entry"
                    ):
                        sync_config.sync_config(home, bad, "2.5.1")

    def test_standalone_preserves_agents_and_prunes_stale_ui_state_with_stamp(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = home / ".config/opencode"
            cfg.mkdir(parents=True)
            (cfg / "AGENTS.md").write_text(
                "# User instructions\nKeep me.\n", encoding="utf-8"
            )
            (cfg / "opencode.json").write_text(
                '{"model":"user/custom"}\n', encoding="utf-8"
            )
            user_plugin = cfg / "plugins/user-owned"
            user_plugin.mkdir(parents=True)
            (user_plugin / "index.js").write_text(
                "export default { mine: true }\n", encoding="utf-8"
            )

            archive_with_ui = _make_archive(
                {
                    "AGENTS.md": b"\n\n# oc-box environment for this launch\nContainer note.\n",
                    "oc-box-profile.json": b'{"shell":"/bin/bash"}\n',
                    "plugins/oc-box-build-permissions/index.js": b"export default {}\n",
                    "plugins/oc-box-ui-state/index.js": b"export default { ui: 1 }\n",
                    "opencode.json": b'{"model":"do-not-overwrite"}\n',
                }
            )
            self.assertFalse(
                sync_config.sync_config(home, archive_with_ui, "2.5.1", standalone=True)
            )
            _install_verified_v2_sdk(home, "2.5.1")

            # Identical standalone sync hits fast-skip, preserving user files and AGENTS.md.
            profile_before = (cfg / "oc-box-profile.json").lstat()
            agents_before = (cfg / "AGENTS.md").lstat()
            with patch.object(
                sync_config.tarfile,
                "open",
                side_effect=AssertionError("expected standalone fast-skip"),
            ):
                self.assertTrue(
                    sync_config.sync_config(
                        home, archive_with_ui, "2.5.1", standalone=True
                    )
                )
            self.assertEqual(
                (
                    (cfg / "oc-box-profile.json").lstat().st_ino,
                    (cfg / "oc-box-profile.json").lstat().st_mtime_ns,
                ),
                (profile_before.st_ino, profile_before.st_mtime_ns),
            )
            self.assertEqual(
                (
                    (cfg / "AGENTS.md").lstat().st_ino,
                    (cfg / "AGENTS.md").lstat().st_mtime_ns,
                ),
                (agents_before.st_ino, agents_before.st_mtime_ns),
            )
            agents_text = (cfg / "AGENTS.md").read_text(encoding="utf-8")
            self.assertIn("# User instructions", agents_text)
            self.assertEqual(
                agents_text.count("# oc-box environment for this launch"), 1
            )

            # New archive omitting oc-box-ui-state triggers full standalone sync,
            # removes stale oc-box-ui-state, preserves user files & AGENTS.md, and updates stamp.
            archive_no_ui = _make_archive(
                {
                    "AGENTS.md": b"\n\n# oc-box environment for this launch\nContainer note.\n",
                    "oc-box-profile.json": b'{"shell":"/bin/bash"}\n',
                    "plugins/oc-box-build-permissions/index.js": b"export default {}\n",
                }
            )
            self.assertTrue(
                sync_config.sync_config(home, archive_no_ui, "2.5.1", standalone=True)
            )
            self.assertFalse((cfg / "plugins/oc-box-ui-state").exists())
            self.assertEqual(
                (cfg / "opencode.json").read_text(encoding="utf-8"),
                '{"model":"user/custom"}\n',
            )
            self.assertEqual(
                (user_plugin / "index.js").read_text(encoding="utf-8"),
                "export default { mine: true }\n",
            )
            agents_text = (cfg / "AGENTS.md").read_text(encoding="utf-8")
            self.assertIn("# User instructions", agents_text)
            self.assertEqual(
                agents_text.count("# oc-box environment for this launch"), 1
            )

            # Even with a valid stamp for archive_no_ui, if a stale oc-box-ui-state
            # reappears on disk, fast-skip MUST miss and prune it!
            stale_ui = cfg / "plugins/oc-box-ui-state"
            stale_ui.mkdir(parents=True)
            (stale_ui / "index.js").write_text("stale", encoding="utf-8")
            self.assertTrue(
                sync_config.sync_config(home, archive_no_ui, "2.5.1", standalone=True)
            )
            self.assertFalse(stale_ui.exists())
            self.assertEqual(
                (cfg / "AGENTS.md")
                .read_text(encoding="utf-8")
                .count("# oc-box environment for this launch"),
                1,
            )

            # Now identical archive_no_ui hits fast-skip cleanly.
            with patch.object(
                sync_config.tarfile,
                "open",
                side_effect=AssertionError("expected standalone fast-skip after prune"),
            ):
                self.assertTrue(
                    sync_config.sync_config(
                        home, archive_no_ui, "2.5.1", standalone=True
                    )
                )

            # If user edits AGENTS.md and removes the container note, fast-skip misses
            # and standalone re-appends the note once while preserving new user text.
            (cfg / "AGENTS.md").write_text("# Updated user notes\n", encoding="utf-8")
            self.assertTrue(
                sync_config.sync_config(home, archive_no_ui, "2.5.1", standalone=True)
            )
            updated_agents = (cfg / "AGENTS.md").read_text(encoding="utf-8")
            self.assertIn("# Updated user notes", updated_agents)
            self.assertEqual(
                updated_agents.count("# oc-box environment for this launch"), 1
            )

    def test_v1_warm_sync_uses_fast_skip_and_invalidates_on_node_modules_loss(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg = home / ".config/opencode"
            archive = _make_archive(
                {
                    "opencode.json": b'{"v1":true}\n',
                    "package.json": b'{"dependencies":{"@opencode-ai/plugin":"1.19.5"}}\n',
                }
            )
            self.assertFalse(sync_config.sync_config(home, archive, "1.19.5"))
            (cfg / "node_modules/@opencode-ai/plugin").mkdir(parents=True)
            (cfg / "node_modules/@opencode-ai/plugin/package.json").write_text(
                '{"version":"1.19.5"}\n', encoding="utf-8"
            )
            # First warm sync adopts node_modules and updates stamp to reused=True.
            self.assertTrue(sync_config.sync_config(home, archive, "1.19.5"))
            before = (cfg / "opencode.json").lstat()
            with patch.object(
                sync_config.tarfile,
                "open",
                side_effect=AssertionError("expected V1 warm fast-skip"),
            ):
                self.assertTrue(sync_config.sync_config(home, archive, "1.19.5"))
            after = (cfg / "opencode.json").lstat()
            self.assertEqual(
                (after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns)
            )

            # Removing node_modules invalidates the warm stamp.
            import shutil

            shutil.rmtree(cfg / "node_modules")
            self.assertFalse(sync_config.sync_config(home, archive, "1.19.5"))

    def test_same_size_same_mtime_tamper_extra_file_and_standalone_absent_dep_invalidate(
        self,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Non-standalone: same-size + restored-mtime tamper MUST trigger resync!
            home1 = root / "h1"
            cfg1 = home1 / ".config/opencode"
            archive1 = _make_archive(
                {
                    "opencode.jsonc": b'{"theme":"aaaa"}\n',
                    "AGENTS.md": b"# clean\n",
                }
            )
            sync_config.sync_config(home1, archive1, "2.5.1")
            _install_verified_v2_sdk(home1, "2.5.1")
            target = cfg1 / "opencode.jsonc"
            orig_st = target.lstat()
            target.write_bytes(b'{"theme":"EVIL"}\n')
            os.utime(target, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
            sync_config.sync_config(home1, archive1, "2.5.1")
            self.assertEqual(target.read_bytes(), b'{"theme":"aaaa"}\n')

            # 2. Non-standalone: planting an extra file OR empty dir MUST wipe & resync!
            planted_file = cfg1 / "rogue.js"
            planted_file.write_text("evil", encoding="utf-8")
            sync_config.sync_config(home1, archive1, "2.5.1")
            self.assertFalse(planted_file.exists())

            planted_dir = cfg1 / "rogue-empty-dir"
            planted_dir.mkdir()
            sync_config.sync_config(home1, archive1, "2.5.1")
            self.assertFalse(planted_dir.exists())

            # 3. Standalone: even when bun.lock appeared in the input archive (skipped by
            #    standalone extraction), it MUST still be in absent_managed so planting it
            #    later invalidates fast-skip!
            home2 = root / "h2"
            cfg2 = home2 / ".config/opencode"
            archive2 = _make_archive(
                {
                    "AGENTS.md": b"\n\n# oc-box environment for this launch\nNote.\n",
                    "oc-box-profile.json": b'{"shell":"/bin/bash"}\n',
                    "bun.lock": b"ignored-in-standalone\n",
                }
            )
            sync_config.sync_config(home2, archive2, "2.5.1", standalone=True)
            _install_verified_v2_sdk(home2, "2.5.1")
            self.assertFalse((cfg2 / "bun.lock").exists())
            (cfg2 / "bun.lock").write_text("rogue-lock", encoding="utf-8")
            resynced = {"called": False}
            real_open = sync_config.tarfile.open

            def spy_open(*a, **kw):
                resynced["called"] = True
                return real_open(*a, **kw)

            with patch.object(sync_config.tarfile, "open", side_effect=spy_open):
                sync_config.sync_config(home2, archive2, "2.5.1", standalone=True)
            self.assertTrue(resynced["called"])


if __name__ == "__main__":
    unittest.main()
