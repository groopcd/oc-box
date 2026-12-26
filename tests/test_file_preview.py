"""Launcher admission without a running engine or changing workspace state."""

import json
import os
import re
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from oc_box import (
    file_preview,
    file_preview_host,
    oc_box as box,
    web_studio_file_preview,
    workspace_service,
)

RETIRED_SWITCH = "OC_BOX_EXPERIMENTAL_FILE_OPEN"


class LiveMountTests(unittest.TestCase):
    """The mount table a container really has, against the staging folder."""

    HOST = [("0:57", "/", "/run/user/1000", "tmpfs", "rw")]

    def exposure(self, *entries, host=None):
        tables = {"self": host or self.HOST, 7: list(entries)}
        with (
            patch.object(
                file_preview_host, "_storage_root", return_value="/run/user/1000"
            ),
            patch.object(os, "geteuid", return_value=1000),
            patch.object(
                file_preview_host,
                "_mount_table",
                side_effect=lambda pid="self": tables[pid],
            ),
        ):
            return file_preview_host.staging_exposure(7)

    def test_only_a_mount_covering_the_staging_folder_is_exposure(self):
        for device, source, exposed in (
            ("0:57", "/oc-box-open-v2-1000", True),
            ("0:57", "/oc-box-open-v2-1000/inner", True),
            ("0:57", "/", True),
            ("0:57", "/containers/userdata/hosts", False),
            ("0:57", "/oc-box-open-v2-10001", False),
            ("0:58", "/oc-box-open-v2-1000", False),
            ("0:4", "net:[4026531840]", False),
        ):
            with self.subTest(device=device, source=source):
                entry = (device, source, "/anywhere", "tmpfs", "rw")
                self.assertIs(self.exposure(entry), exposed)

    def test_runtime_folder_inside_a_larger_filesystem(self):
        host = [
            ("8:1", "/", "/", "ext4", "rw"),
            ("8:1", "/srv/runtime", "/run/user/1000", "ext4", "rw"),
        ]
        for source, exposed in (("/srv", True), ("/home", False)):
            entry = ("8:1", source, "/data", "ext4", "rw")
            self.assertIs(self.exposure(entry, host=host), exposed)

    def test_overlay_writing_into_the_staging_folder_is_exposure(self):
        for folder, exposed in (
            ("/run/user/1000/oc-box-open-v2-1000", True),
            ("/run/user/1000", True),
            ("/synthetic/upper", False),
        ):
            for options in (
                f"rw,upperdir={folder},workdir=/synthetic/work",
                f"rw,lowerdir=/synthetic/base:{folder}",
                f"rw,lowerdir+={folder}",
            ):
                entry = ("0:60", "/", "/data", "overlay", options)
                self.assertIs(self.exposure(entry), exposed, options)

    def test_this_process_mount_table_is_readable(self):
        points = [entry[2] for entry in file_preview_host._mount_table()]
        self.assertIn("/", points)


class WindowsPathTests(unittest.TestCase):
    """WSL appends Windows folders to PATH; the mount check must not search them."""

    MOUNTS = [
        ("8:32", "/", "/", "ext4", "rw"),
        ("0:34", "/", "/mnt/c", "9p", "rw"),
        ("0:35", "/", "/drives/d", "virtiofs", "rw"),
        ("0:36", "/", "/usr/lib/wsl/lib", "overlay", "rw"),
    ]
    PATH = (
        "/usr/bin:/mnt/c/Windows/System32:/mnt/cache/bin:relative::"
        "/drives/d/tools/:/usr/lib/wsl/lib"
    )

    def filtered(self, release, mounts=None):
        env = {"PATH": self.PATH, "HOME": "/home/tester"}
        with (
            patch.object(os, "uname", return_value=SimpleNamespace(release=release)),
            patch.object(
                file_preview_host.shutil, "which", return_value="/usr/bin/podman"
            ),
            patch.object(
                file_preview_host,
                "_mount_table",
                side_effect=mounts or (lambda pid="self": self.MOUNTS),
            ),
        ):
            return env, file_preview_host.without_windows_path(env)

    def test_wsl_drops_only_folders_on_windows_drives(self):
        env, result = self.filtered("6.18.0-microsoft-standard-WSL2")
        self.assertEqual(
            result,
            {
                "PATH": "/usr/bin:/mnt/cache/bin:relative::/usr/lib/wsl/lib",
                "HOME": "/home/tester",
            },
        )
        self.assertEqual(env["PATH"], self.PATH)

    def test_other_systems_and_unreadable_mount_tables_keep_the_path(self):
        env, result = self.filtered("7.2.11-300.fc45.x86_64")
        self.assertEqual(result, env)
        env, result = self.filtered(
            "6.18.0-microsoft-standard-WSL2", mounts=OSError("synthetic")
        )
        self.assertEqual(result, env)


    def test_the_path_is_only_filtered_when_the_same_podman_still_runs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            linux, windows = root / "linux", root / "windows"
            linux.mkdir()
            windows.mkdir()
            mounts = [
                ("8:32", "/", "/", "ext4", "rw"),
                ("0:34", "/", str(windows), "9p", "rw"),
            ]
            release = SimpleNamespace(release="6.18.0-microsoft-standard-WSL2")
            for installed, path, expected in (
                ((linux,), f"{windows}:{linux}", str(linux)),
                ((windows,), f"{windows}:{linux}", None),
                ((windows, linux), f"{windows}:{linux}", None),
                ((windows,), str(windows), None),
                ((windows,), f"{windows}:", None),
                ((), f"{windows}:{linux}", None),
            ):
                for folder in (linux, windows):
                    program = folder / "podman"
                    program.unlink(missing_ok=True)
                    if folder in installed:
                        program.write_text("#!/bin/sh\n")
                        program.chmod(0o755)
                with (
                    self.subTest(installed=installed, path=path),
                    patch.object(os, "uname", return_value=release),
                    patch.object(
                        file_preview_host, "_mount_table", return_value=mounts
                    ),
                ):
                    result = file_preview_host.without_windows_path({"PATH": path})
                    # None: left exactly as it was, never emptied.
                    self.assertEqual(result, {"PATH": expected or path})


class TerminalTypeTests(unittest.TestCase):
    def test_terminal_offers_the_text_types_studio_offers(self):
        source = Path(file_preview.__file__).with_name("file_preview_tui.tsx")
        script = source.read_text(encoding="utf-8")
        for name, expected in (
            ("TEXT_EXTENSIONS", web_studio_file_preview._TEXT_EXTS),
            ("TEXT_NAMES", web_studio_file_preview._TEXT_BASENAMES),
        ):
            body = re.search(rf"const {name} = new Set\(\[(.*?)\]\)", script, re.S)
            self.assertEqual(set(re.findall(r'"([^"]+)"', body[1])), set(expected))


class PreviewAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.container_id = "a" * 64
        self.data = {
            "id": "b" * 32,
            "opencode_version": "2.4.1",
            "container": "oc-box-probe",
            "home": "/home/probe",
            "home_volume": "oc-box-home-probe",
            "project": "/synthetic/project",
            "container_project": "/home/probe/project",
            "ready": True,
        }
        self.project = box.container_project(self.data)
        self.connection = {
            "workspace": self.data["id"],
            "password": "synthetic-control-secret",
            "url": "http://127.0.0.1:12345",
        }
        self.info = {
            "Id": self.container_id,
            "Config": {"Labels": {box.LABEL: self.data["id"]}},
            "State": {"Running": True, "Pid": 4242},
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": self.data["project"],
                    "Destination": self.project,
                },
                {
                    "Type": "volume",
                    "Name": self.data["home_volume"],
                    "Source": "/synthetic/volume",
                    "Destination": self.data["home"],
                },
            ],
        }

        self.volume = {
            "Name": self.data["home_volume"],
            "Driver": "local",
            "Scope": "local",
            "Options": {},
            "Mountpoint": "/synthetic/volume",
            "Labels": {box.LABEL: self.data["id"]},
        }

        live = patch.object(file_preview_host, "staging_exposure", return_value=False)
        self.exposure = live.start()
        self.addCleanup(live.stop)

    def command(self, args=None, **kwargs):
        return workspace_service.client_command(
            box,
            self.data,
            self.connection,
            args
            or [
                box.CONTAINER_OPENCODE,
                self.project,
                "--server",
                self.connection["url"],
            ],
            interactive=kwargs.pop("interactive", True),
            file_preview=kwargs.pop("file_preview", True),
            **kwargs,
        )

    def test_cli_flags_are_mutually_exclusive_and_native_launch_only(self):
        for prefix in ([], ["start"], ["reset"], ["--project", "/synthetic", "start"]):
            with self.subTest(prefix=prefix):
                parser = box.parser()
                self.assertIsNone(parser.parse_args(prefix).host_file_open)
                self.assertIs(
                    parser.parse_args([*prefix, "--host-file-open"]).host_file_open,
                    True,
                )
                self.assertIs(
                    parser.parse_args([*prefix, "--no-host-file-open"]).host_file_open,
                    False,
                )
        with patch("sys.stderr"), self.assertRaises(SystemExit) as conflict:
            box.parser().parse_args(["--host-file-open", "--no-host-file-open"])
        self.assertEqual(conflict.exception.code, 2)
        with patch.object(box, "check_backend") as backend:
            for command in (
                "stop",
                "sync",
                "terminal",
                "status",
                "--status",
                "--version",
            ):
                with (
                    self.subTest(command=command),
                    self.assertRaisesRegex(box.BoxError, "only to native start/reset"),
                ):
                    box.main([command, "--host-file-open"])
            backend.assert_not_called()

    def test_explicit_enable_rejects_noninteractive_launch_before_backend(self):
        with (
            patch.object(box.sys.stdin, "isatty", return_value=False),
            patch.object(box, "detect_opencode_release") as native,
            patch.object(box, "check_backend") as backend,
            self.assertRaisesRegex(box.BoxError, "not-interactive"),
        ):
            box.main(["start", "--host-file-open"])
        native.assert_not_called()
        backend.assert_not_called()

    def test_explicit_enable_rejects_non_v2_and_incompatible_arguments(self):
        args = box.parser().parse_args(["reset", "--host-file-open"])
        with (
            patch.object(box.sys.stdin, "isatty", return_value=True),
            patch.object(box.sys.stdout, "isatty", return_value=True),
            patch("oc_box.host_drop.preflight", return_value="konsole"),
        ):
            with self.assertRaisesRegex(box.BoxError, "native-version-unsupported"):
                box.validate_host_file_open(args, "1.19.5")
            # The saved choice, not the flag check, governs custom arguments.
            box.validate_host_file_open(
                args, "2.4.1", {"podman_args": ["synthetic-option"]}
            )

    def test_automatic_installation_default_does_not_authorize_restored_workspace(self):
        with (
            patch("oc_box.host_file_open_policy.enabled", return_value=True) as default,
            patch.dict(os.environ, {RETIRED_SWITCH: "0"}),
        ):
            args = box.parser().parse_args([])
            self.assertTrue(box.effective_host_file_open(args, self.data))
            self.assertFalse(
                box.effective_host_file_open(args, {**self.data, "restored_from": {}})
            )
            self.assertFalse(
                box.effective_host_file_open(
                    box.parser().parse_args(["--no-host-file-open"]), self.data
                )
            )
            self.assertEqual(default.call_count, 1)

    def test_canonical_stable_native_v2_is_eligible_without_a_minor_pin(self):
        for release in ("2.2.6", "2.3.2", "2.4.1", "2.79.42"):
            with self.subTest(release=release):
                self.assertTrue(file_preview.supports(release))
        for release in (
            "1.19.5",
            "3.0.0",
            "2.04.1",
            "2.4.01",
            "2.4.1-beta.1",
            "2.4.1+local",
            "2.4.1\n",
            None,
        ):
            with self.subTest(release=release):
                self.assertFalse(file_preview.supports(release))

    def test_retired_switch_and_private_marker_cannot_activate_off_clients(self):
        with (
            patch.dict(
                os.environ, {RETIRED_SWITCH: "1", file_preview.ROOTS: "synthetic-roots"}
            ),
            patch.object(box, "podman") as engine,
            patch.object(box.sys.stdin, "isatty", return_value=False),
        ):
            for command in (
                self.command(file_preview=False),
                self.command(interactive=False),
                self.command(),
                self.command(["python3", "-I", "-S"]),
            ):
                self.assertNotIn(file_preview.ROOTS, " ".join(command))
                self.assertNotIn(RETIRED_SWITCH, command.environment)
                self.assertNotIn(file_preview.ROOTS, command.environment)
                self.assertFalse(hasattr(command, "preview_host_open"))
            engine.assert_not_called()

    def test_opted_in_client_uses_immutable_id_and_only_supplies_bound_roots(self):
        results = [
            SimpleNamespace(returncode=0, stdout=json.dumps([item]))
            for item in (self.info, self.volume)
        ]
        with (
            patch.dict(os.environ, {RETIRED_SWITCH: "0"}),
            patch.object(box, "podman", side_effect=results) as engine,
            patch.object(
                file_preview, "_mount_identity", side_effect=[("1", "2"), ("3", "4")]
            ),
            patch.object(
                file_preview, "host_export_mounts", return_value=("/initial",)
            ),
            patch.object(file_preview_host, "readiness_reason", return_value=None),
            patch("oc_box.host_drop.preflight", return_value="konsole"),
            patch.object(box.sys.stdin, "isatty", return_value=True),
            patch.object(box.sys.stdout, "isatty", return_value=True),
        ):
            command = self.command()
        self.assertEqual(engine.call_count, 2)
        args, options = engine.call_args_list[0]
        self.assertEqual(args, ("container", "inspect", self.data["container"]))
        self.assertTrue(options["private"])
        self.assertLessEqual(options["timeout"], 5)
        self.assertNotIn(RETIRED_SWITCH, options["env"])
        self.assertIn(self.container_id, command)
        values = json.loads(command[command.index("-c") + 2])
        self.assertEqual(
            json.loads(values[file_preview.ROOTS]),
            {
                "roots": [self.project, self.data["home"]],
                "identities": [["1", "2"], ["3", "4"]],
            },
        )
        self.assertNotIn(self.connection["password"], " ".join(command))

    def test_guarded_preview_worker_rechecks_mounts_on_same_local_engine(self):
        pinned = {"PATH": "/usr/bin", "CONTAINERS_CONF": "/synthetic/approved.conf"}
        self.connection["_runtime_container"] = self.container_id
        self.connection["_runtime_digest"] = "c" * 64
        with (
            patch.object(file_preview, "client_gesture", return_value=("ctrl", None)),
            patch.object(
                file_preview, "client_binding", return_value=(self.container_id, {})
            ),
            patch.object(
                file_preview, "host_export_mounts", return_value=("/initial",)
            ),
            patch.object(file_preview_host, "readiness_reason", return_value=None),
        ):
            command = self.command(engine_env=pinned)
        pinned["CONTAINERS_CONF"] = "/synthetic/wrong.conf"
        with (
            patch.object(
                box, "podman", return_value=SimpleNamespace(returncode=0, stdout="")
            ) as engine,
            patch.object(file_preview_host, "open_artifact") as open_artifact,
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            future = pool.submit(command.preview_host_open, "png", "synthetic")
            with self.assertRaises(file_preview_host.PreviewError):
                future.result(timeout=3)
        engine.assert_called_once_with(
            "--remote=false",
            "ps",
            "--all",
            "--quiet",
            "--no-trunc",
            capture=True,
            check=False,
            private=True,
            timeout=4,
            env={"PATH": "/usr/bin", "CONTAINERS_CONF": "/synthetic/approved.conf"},
        )
        open_artifact.assert_not_called()

    def test_refuses_alias_wrong_type_or_shadowed_mounts_without_failing_tui(self):
        mounts = self.info["Mounts"]
        cases = (
            [{**mounts[0], "Type": "volume"}, mounts[1]],
            [mounts[0], {**mounts[1], "Name": "other-volume"}],
            [*mounts, {**mounts[0], "Source": "/synthetic/other"}],
            [*mounts, {"Type": "bind", "Destination": self.project + "/shadow"}],
            [mounts[1]],
        )
        for entries in cases:
            with (
                self.subTest(entries=entries),
                patch("oc_box.host_drop.preflight", return_value="konsole"),
                patch.object(box.sys.stdin, "isatty", return_value=True),
                patch.object(box.sys.stdout, "isatty", return_value=True),
                patch.object(
                    box,
                    "podman",
                    return_value=SimpleNamespace(
                        returncode=0,
                        stdout=json.dumps([{**self.info, "Mounts": entries}]),
                    ),
                ),
                patch("builtins.print") as notice,
            ):
                command = self.command()
                self.assertNotIn(file_preview.ROOTS, " ".join(command))
                self.assertIn(self.data["container"], command)
                notice.assert_called_once_with(file_preview.NOTICE, flush=True)

    def test_custom_options_wrong_version_and_mismatched_workspace_skip_inspection(
        self,
    ):
        variants = (
            ({**self.data, "podman_args": ["--volume=/synthetic:ro"]}, self.connection),
            ({**self.data, "opencode_version": "2.4.1-beta.1"}, self.connection),
            (self.data, {**self.connection, "workspace": "c" * 32}),
            (self.data, {**self.connection, "version": "2.3.0"}),
        )
        with (
            patch.object(box, "podman") as engine,
            patch("builtins.print"),
        ):
            for data, connection in variants:
                self.assertIsNone(file_preview.client_binding(box, data, connection))
        engine.assert_not_called()

    def test_custom_args_admit_extra_mounts_only_for_podman_args_workspaces(self):
        extra = {"Type": "bind", "Source": "/synthetic/extra", "Destination": "/data"}
        info = {**self.info, "Mounts": [*self.info["Mounts"], extra]}
        custom = {**self.data, "podman_args": ["--volume=/synthetic/extra:/data"]}
        self.assertIsNone(file_preview.verify_roots(box, custom, info))
        self.assertIsNotNone(
            file_preview.verify_roots(box, custom, info, extra_mounts=True)
        )
        # The registered project and home checks are not relaxed.
        swapped = [{**self.info["Mounts"][0], "Source": "/synthetic/other"}]
        self.assertIsNone(
            file_preview.verify_roots(
                box,
                custom,
                {**info, "Mounts": [*swapped, self.info["Mounts"][1], extra]},
                extra_mounts=True,
            )
        )

        ids = self.container_id + "\n"
        replies = (ids, json.dumps([info]), json.dumps([self.volume]), ids)
        for data, custom_args, expected in (
            (custom, False, None),
            (self.data, True, None),
            (
                custom,
                True,
                ("/synthetic/extra", "/synthetic/project", "/synthetic/volume"),
            ),
        ):
            with (
                self.subTest(podman_args="podman_args" in data, opted=custom_args),
                patch.object(box, "workspace_paths", return_value=[]),
                patch.object(
                    box,
                    "podman",
                    side_effect=[
                        SimpleNamespace(returncode=0, stdout=reply) for reply in replies
                    ],
                ),
            ):
                self.assertEqual(
                    file_preview.host_export_mounts(
                        box, data, self.container_id, custom_args=custom_args
                    ),
                    expected,
                )

    def test_running_containers_are_judged_by_what_is_really_mounted(self):
        ids = self.container_id + "\n"
        merge = "/synthetic/storage/userdata/overlay/1/merge"
        managed = "/synthetic/storage/userdata/overlay/1/upper"
        chosen = self.data["project"] + "/upper"
        for binds, exposure, state, expected in (
            ([], False, {}, []),
            ([], True, {}, ["container-mount-exposes-staging"]),
            # Podman's own upper folder is beside the mount source.
            ([f"{merge}:/o:lowerdir=/x,upperdir={managed},workdir=/w"], False, {}, []),
            # A chosen one that a container could redirect proves nothing.
            (
                [f"{merge}:/o:lowerdir=/x,upperdir={chosen},workdir=/w"],
                False,
                {},
                ["overlay-upper-unverified"],
            ),
            (
                [f"{merge}:/o:lowerdir=/x,upperdirx={chosen},workdirx=/w"],
                False,
                {},
                ["overlay-upper-unverified"],
            ),
            # Not every storage driver reports the upper folder in the mount table.
            (
                [f"{merge}:/o:lowerdir=/x,upperdir=/synthetic/spool,workdir=/w"],
                False,
                {},
                ["overlay-upper-unverified"],
            ),
            # fuse-overlayfs reports only Podman's merge folder.
            ([f"{merge}:/o:bind,slave"], False, {}, ["overlay-mount-unverified"]),
            ([], False, {"Pid": 0}, ["container-mounts-unverified"]),
            ([], OSError("gone"), {}, ["container-mounts-unverified"]),
        ):
            info = {
                **self.info,
                "State": {**self.info["State"], **state},
                "HostConfig": {"Binds": binds},
            }
            if binds:
                # The overlay appears in the mounts as a bind of its merge folder.
                info = {
                    **info,
                    "Mounts": [
                        *self.info["Mounts"],
                        {"Type": "bind", "Source": merge, "Destination": "/o"},
                    ],
                }
            replies = (ids, json.dumps([info]), json.dumps([self.volume]), ids)
            with (
                self.subTest(expected=expected, binds=binds),
                patch.object(
                    file_preview_host, "staging_exposure", side_effect=[exposure]
                ),
                patch.object(
                    file_preview_host,
                    "overlaps_staging",
                    side_effect=lambda path: path == "/synthetic/spool",
                ),
                patch.object(box, "workspace_paths", return_value=[]),
                patch.object(
                    box,
                    "podman",
                    side_effect=[
                        SimpleNamespace(returncode=0, stdout=reply) for reply in replies
                    ],
                ),
            ):
                refusals = []
                # A --podman-arg workspace may carry the extra overlay mount.
                sources = file_preview.host_export_mounts(
                    box,
                    {**self.data, "podman_args": ["--volume=synthetic"]},
                    self.container_id,
                    refusals=refusals,
                    custom_args=True,
                )
                self.assertEqual(
                    (sources is None, refusals), (bool(expected), expected)
                )

    def test_strict_check_refuses_any_mount_a_container_could_redirect(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            project = root / "project"
            outside = root / "outside"
            volume = root / "volume"
            for folder in (project / "cache", outside / "data" / "inner", volume):
                folder.mkdir(parents=True)
            (root / "link-into-project").symlink_to(project / "cache")
            # A link a container can rewrite, reached through a harmless name.
            (project / "cache" / "hop").symlink_to(outside / "data")
            data = {**self.data, "project": str(project)}
            own = [
                {**self.info["Mounts"][0], "Source": str(project), "RW": True},
                {**self.info["Mounts"][1], "Source": str(volume)},
            ]
            merge = "/synthetic/storage/overlay/1/merge"
            other = "e" * 64
            ids = self.container_id + "\n" + other + "\n"
            running = {"Status": "running", "Running": True, "Pid": 7}
            stopped = {"Status": "exited", "Running": False, "Paused": False}
            for source, lower, state, refused, *upper in (
                (outside / "data", None, running, False),
                # Writable through a chosen upper folder.
                (outside / "data" / "inner", outside, running, True, outside / "data"),
                (project, None, running, False),
                (project / "cache", None, running, True),
                (root / "link-into-project", None, running, True),
                (project / "cache" / "hop", None, running, True),
                (project / "cache", None, stopped, False),
                (outside / "data", project / "cache", running, True),
                (outside / "data", outside / "data", running, False),
            ):
                binds = (
                    [
                        f"{merge}:/o:lowerdir={lower},upperdir="
                        + str(upper[0] if upper else merge[:-5] + "upper")
                    ]
                    if lower
                    else []
                )
                entries = [
                    {**self.info, "Mounts": own},
                    {
                        "Id": other,
                        "State": state,
                        "HostConfig": {"Binds": binds},
                        "Mounts": [{"Type": "bind", "Source": str(source)}],
                    },
                ]
                for strict in (False, True):
                    replies = (
                        ids,
                        json.dumps(entries),
                        json.dumps([{**self.volume, "Mountpoint": str(volume)}]),
                        ids,
                    )
                    with (
                        patch.object(
                            file_preview_host, "overlaps_staging", return_value=False
                        ),
                        self.subTest(source=source.name, lower=lower, strict=strict),
                        patch.object(box, "workspace_paths", return_value=[]),
                        patch.object(
                            box,
                            "podman",
                            side_effect=[
                                SimpleNamespace(returncode=0, stdout=reply)
                                for reply in replies
                            ],
                        ),
                    ):
                        refusals = []
                        sources = file_preview.host_export_mounts(
                            box,
                            data,
                            self.container_id,
                            refusals=refusals,
                            strict=strict,
                        )
                        expected = (
                            ["mount-could-be-redirected"] if strict and refused else []
                        )
                        self.assertEqual(refusals, expected)
                        self.assertEqual(sources is None, bool(expected))

    def test_refuses_unowned_or_bind_backed_volume_before_stat(self):
        for field, value in (
            ("Driver", "external"),
            ("Labels", {}),
            ("Options", {"type": "none", "o": "bind"}),
            ("Mountpoint", "/other"),
        ):
            with (
                self.subTest(field=field),
                patch.object(file_preview, "_mount_identity") as observe,
            ):
                self.assertIsNone(
                    file_preview._volume_source(
                        box,
                        self.data,
                        {**self.volume, field: value},
                        self.volume["Mountpoint"],
                    )
                )
                observe.assert_not_called()

    def test_host_open_disabled_if_staging_is_in_another_mount(self):
        verified = (self.container_id, {"roots": [self.project, self.data["home"]]})
        with (
            patch.object(file_preview, "client_binding", return_value=verified),
            patch.object(
                file_preview, "host_export_mounts", return_value=("/run/user",)
            ),
            patch.object(
                file_preview_host,
                "readiness_reason",
                side_effect=[None, "runtime-staging-overlaps-mount"],
            ),
            patch("oc_box.host_drop.preflight", return_value="konsole"),
            patch.object(box.sys.stdin, "isatty", return_value=True),
            patch.object(box.sys.stdout, "isatty", return_value=True),
            patch("builtins.print") as notice,
        ):
            command = self.command()
        values = json.loads(command[command.index("-c") + 2])
        self.assertNotIn(file_preview.ROOTS, values)
        self.assertFalse(hasattr(command, "preview_host_open"))
        notice.assert_called_once_with(
            "oc-box: Experimental host opening is off (runtime-staging-overlaps-mount).",
            flush=True,
        )

    def test_requested_host_open_reports_early_refusals_without_mount_inspection(self):
        for release, tty, profile, reason in (
            ("1.19.5", True, "konsole", "native-version-unsupported"),
            (None, True, "konsole", "native-version-unverified"),
            ("2.4.1", False, "konsole", "not-interactive"),
            ("2.4.1", True, "kitty", "terminal-profile-unsupported"),
        ):
            self.data["opencode_version"] = release
            with (
                self.subTest(reason=reason),
                patch.object(file_preview, "client_binding") as binding,
                patch.object(file_preview, "host_export_mounts") as inventory,
                patch.object(file_preview_host, "readiness_reason") as desktop,
                patch("oc_box.host_drop.preflight", return_value=profile),
                patch.object(box.sys.stdin, "isatty", return_value=tty),
                patch.object(box.sys.stdout, "isatty", return_value=tty),
                patch("builtins.print") as notice,
            ):
                command = self.command()
                self.assertNotIn(file_preview.ROOTS, " ".join(command))
                self.assertFalse(hasattr(command, "preview_host_open"))
                binding.assert_not_called()
                inventory.assert_not_called()
                desktop.assert_not_called()
                notice.assert_called_once_with(
                    f"oc-box: Experimental host opening is off ({reason}).", flush=True
                )

    def test_saved_opt_in_warns_on_v1_but_does_not_prevent_native_launch(self):
        args = box.parser().parse_args(["start"])
        args._saved_host_file_open = True
        self.data["distro"] = "synthetic"
        self.data["opencode_version"] = "1.19.5"
        with (
            patch.object(box, "refresh_sessions", return_value={}),
            patch.object(box, "exec_command"),
            patch.object(box, "run_native_tui", return_value=0) as tui,
            patch.object(box, "sync_sessions"),
            patch.object(file_preview, "report_unavailable") as notice,
        ):
            self.assertEqual(
                box.launch_client(None, self.data, args, "1.19.5", None), 0
            )
            tui.assert_called_once()
            notice.assert_called_once_with("native-version-unsupported")

    def test_reports_desktop_and_engine_refusals_without_swallowing_native_tui(self):
        verified = (self.container_id, {"roots": [self.project, self.data["home"]]})

        def missing_inventory(*_args, refusals, **_options):
            refusals.append("container-mount-layout-unsupported")

        for desktop_reason, expected in (
            ("xdg-mime-unavailable-or-untrusted", "xdg-mime-unavailable-or-untrusted"),
            (None, "container-mount-layout-unsupported"),
        ):
            with (
                self.subTest(reason=expected),
                patch.object(file_preview, "client_binding", return_value=verified),
                patch.object(
                    file_preview, "host_export_mounts", side_effect=missing_inventory
                ) as inventory,
                patch.object(
                    file_preview_host, "readiness_reason", return_value=desktop_reason
                ),
                patch("oc_box.host_drop.preflight", return_value="konsole"),
                patch.object(box.sys.stdin, "isatty", return_value=True),
                patch.object(box.sys.stdout, "isatty", return_value=True),
                patch("builtins.print") as notice,
            ):
                command = self.command()
            notice.assert_called_once_with(
                f"oc-box: Experimental host opening is off ({expected}).", flush=True
            )
            self.assertIn(self.data["container"], command)
            self.assertNotIn(file_preview.ROOTS, " ".join(command))
            self.assertEqual(inventory.call_count, int(desktop_reason is None))

    def test_terminal_host_open_with_podman_args_follows_the_saved_choice(self):
        self.data["podman_args"] = ["--volume=/synthetic:/data"]
        verified = (self.container_id, {"roots": [self.project, self.data["home"]]})
        choice = {"host_file_open_podman_args": True}
        with (
            patch.object(
                box, "workspace_ui_preferences", side_effect=lambda *_: dict(choice)
            ),
            patch.object(
                file_preview, "client_binding", return_value=verified
            ) as binding,
            patch.object(
                file_preview, "host_export_mounts", return_value=("/synthetic",)
            ) as inventory,
            patch.object(file_preview_host, "readiness_reason", return_value=None),
            patch.object(file_preview_host, "open_artifact") as opened,
            patch("oc_box.host_drop.preflight", return_value="konsole"),
            patch.object(box.sys.stdin, "isatty", return_value=True),
            patch.object(box.sys.stdout, "isatty", return_value=True),
            patch("builtins.print") as notice,
        ):
            command = self.command()
            self.assertTrue(binding.call_args.kwargs["custom_args"])
            self.assertTrue(inventory.call_args.kwargs["custom_args"])
            self.assertIn("uses --podman-arg", notice.call_args.args[0])
            command.preview_host_open("txt", b"synthetic")
            opened.assert_called_once()
            self.assertFalse(inventory.call_args.kwargs["strict"])
            self.assertIn("--host-file-open-strict", notice.call_args.args[0])

            # Turning strictness on reaches this already-running client.
            choice["host_file_open_strict"] = True
            command.preview_host_open("txt", b"synthetic")
            self.assertTrue(inventory.call_args.kwargs["strict"])
            opened.reset_mock()
            opened("txt")

            choice["host_file_open_podman_args"] = False
            with self.assertRaises(file_preview_host.PreviewError) as refused:
                command.preview_host_open("txt", b"synthetic")
            self.assertEqual(
                file_preview_host.safe_open_failure(refused.exception),
                "custom-args-off",
            )
            opened.assert_called_once()
            self.command()
            self.assertFalse(binding.call_args.kwargs["custom_args"])

    def test_host_opener_rechecks_private_inventory_after_click(self):
        verified = (self.container_id, {"roots": [self.project, self.data["home"]]})
        with (
            patch.object(file_preview, "client_binding", return_value=verified),
            patch.object(
                file_preview,
                "host_export_mounts",
                side_effect=[("/initial",), None, ("/latest",)],
            ) as mounts,
            patch.object(file_preview_host, "readiness_reason", return_value=None),
            patch("oc_box.host_drop.preflight", return_value="konsole"),
            patch.object(file_preview_host, "open_artifact") as open_artifact,
            patch.object(box.sys.stdin, "isatty", return_value=True),
            patch.object(box.sys.stdout, "isatty", return_value=True),
        ):
            command = self.command()
            self.assertIn(file_preview.ROOTS, " ".join(command))
            open_artifact.assert_not_called()
            with self.assertRaisesRegex(ValueError, "host-mounts-unverified"):
                command.preview_host_open("txt", b"synthetic")
            open_artifact.assert_not_called()
            command.preview_host_open("txt", b"synthetic")
            open_artifact.assert_called_once_with(
                "txt", b"synthetic", host_mounts=("/latest",)
            )
            self.assertEqual(mounts.call_count, 3)

    def test_every_mount_check_query_gets_the_filtered_path(self):
        environments = []

        def podman(*args, **kwargs):
            environments.append(kwargs["env"]["PATH"])
            return SimpleNamespace(returncode=1, stdout="")

        with (
            patch.object(
                box, "maintenance_host_env", return_value={"PATH": "/a:/windows"}
            ),
            patch.object(
                file_preview_host,
                "without_windows_path",
                side_effect=lambda env: {**env, "PATH": "/a"},
            ),
            patch.object(box, "podman", side_effect=podman),
        ):
            file_preview._inspect(box, "container", "synthetic")
            file_preview.host_export_mounts(box, self.data, self.container_id)
        self.assertEqual(environments, ["/a", "/a"])

    def test_inventory_lists_stopped_mounts_and_refuses_churn_or_external_volume(self):
        other = "e" * 64
        info2 = {
            "Id": other,
            "Config": {"Labels": {}},
            "State": {"Status": "exited", "Running": False, "Paused": False},
            "Mounts": [{"Type": "bind", "Source": "/other/workspace"}],
        }
        ids = self.container_id + "\n" + other + "\n"
        for replaced, stable, expected, reason in (
            (
                {},
                True,
                (
                    "/synthetic/project",
                    "/synthetic/volume",
                    file_preview_host.InactiveMountSource("/other/workspace"),
                ),
                [],
            ),
            ({}, False, None, ["container-list-changed"]),
            (
                {"Options": {"type": "none", "o": "bind"}},
                True,
                None,
                ["volume-backing-unverified"],
            ),
        ):
            replies = (
                ids,
                json.dumps([info2, self.info]),
                json.dumps([{**self.volume, **replaced}]),
                ids if stable else self.container_id + "\n",
            )
            with (
                self.subTest(replaced=replaced, stable=stable),
                patch.object(box, "workspace_paths", return_value=[]),
                patch.object(
                    box,
                    "podman",
                    side_effect=[
                        SimpleNamespace(returncode=0, stdout=reply) for reply in replies
                    ],
                ) as engine,
            ):
                refusals = []
                self.assertEqual(
                    file_preview.host_export_mounts(
                        box, self.data, self.container_id, refusals=refusals
                    ),
                    expected,
                )
                self.assertEqual(refusals, reason)
                self.assertEqual(
                    engine.call_args_list[0].args,
                    ("--remote=false", "ps", "--all", "--quiet", "--no-trunc"),
                )

    def test_inactive_exception_never_applies_to_paused_unknown_or_shared_sources(self):
        source = "/other/workspace"

        def inventory(state, *, shared=False):
            ids = [self.container_id, "e" * 64]
            entries = [
                self.info,
                {
                    "Id": ids[1],
                    "State": state,
                    "Mounts": [{"Type": "bind", "Source": source}],
                },
            ]
            if shared:
                ids.append("d" * 64)
                entries.append(
                    {
                        "Id": ids[2],
                        "State": {
                            "Status": "running",
                            "Running": True,
                            "Paused": False,
                            "Pid": 8,
                        },
                        "Mounts": [{"Type": "bind", "Source": source}],
                    }
                )
            listing = "\n".join(ids)
            with (
                patch.object(box, "workspace_paths", return_value=[]),
                patch.object(
                    box,
                    "podman",
                    side_effect=[
                        SimpleNamespace(returncode=0, stdout=reply)
                        for reply in (
                            listing,
                            json.dumps(entries),
                            json.dumps([self.volume]),
                            listing,
                        )
                    ],
                ),
            ):
                return file_preview.host_export_mounts(
                    box, self.data, self.container_id
                )

        stopped = {"Status": "exited", "Running": False, "Paused": False}
        self.assertIn(file_preview_host.InactiveMountSource(source), inventory(stopped))
        for state in (
            {"Status": "paused", "Running": True, "Paused": True, "Pid": 7},
            {"Status": "restarting", "Running": False, "Paused": False, "Pid": 7},
            {"Status": "exited", "Running": False, "Pid": 7},
            {**stopped, "Restarting": True, "Pid": 7},
        ):
            with self.subTest(state=state):
                self.assertIn(source, inventory(state))
        self.assertIn(source, inventory(stopped, shared=True))

    def test_verify_roots_allows_ro_slot_mount_without_exposing_it_in_preview_roots(
        self,
    ):
        slot_name = "oc-box-slots-" + self.data["id"]
        slot_mount = {
            "Type": "volume",
            "Name": slot_name,
            "Source": "/synthetic/slots",
            "Destination": "/opt/oc-box/runtime/.oc-box-native-slots",
            "RW": False,
        }
        slotted_info = {**self.info, "Mounts": [*self.info["Mounts"], slot_mount]}
        verified = file_preview.verify_roots(box, self.data, slotted_info)
        self.assertIsNotNone(verified)
        cid, roots, home_source = verified
        self.assertEqual(cid, self.container_id)
        self.assertEqual(roots, (box.container_project(self.data), self.data["home"]))
        self.assertNotIn("/opt/oc-box/runtime/.oc-box-native-slots", roots)
        self.assertEqual(home_source, "/synthetic/volume")

        for bad in (
            {**slot_mount, "RW": True},
            {**slot_mount, "Name": "oc-box-slots-" + "f" * 32},
            {**slot_mount, "SubPath": "sub"},
            {**slot_mount, "Type": "bind"},
        ):
            with self.subTest(bad=bad):
                bad_info = {**self.info, "Mounts": [*self.info["Mounts"], bad]}
                self.assertIsNone(file_preview.verify_roots(box, self.data, bad_info))
