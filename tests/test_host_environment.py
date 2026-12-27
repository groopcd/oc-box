"""Project folders are container-writable: nothing in them may run on the host."""

import contextlib
import io
import json
import os
from pathlib import Path
import pty
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_box import (
    factory_orch_daemon,
    file_preview_host,
    host_environment,
    host_file_open_policy as layout,
)
from oc_box import install, install_ownership as ownership, installation, updater
from oc_box import version_info
from oc_box import oc_box as box

APP = Path(__file__).resolve().parents[1]


FOLDER_VARIABLES = (
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
)


class Terminal(io.StringIO):
    def isatty(self):
        return True


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-host-env-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.home = self.root / "home"
        self.project = self.home / "project"
        self.tools = self.root / "tools"
        self.marker = self.root / "planted-code-ran"
        for folder in (self.project / ".venv/bin", self.tools):
            folder.mkdir(parents=True)

    def plant(self, *names, folder=None):
        folder = folder or self.project / ".venv/bin"
        for name in names:
            path = folder / name
            path.write_text(f"#!/bin/sh\n: > '{self.marker}'\nexit 1\n")
            path.chmod(0o755)
        return folder

    def register(self, project, ident="a" * 32):
        folder = self.home / ".local/state/oc-box/workspaces" / ident
        folder.mkdir(parents=True)
        (folder / "workspace.json").write_text(json.dumps({"project": str(project)}))

    def environment(self, path, **extra):
        keep = {
            name: os.environ[name]
            for name in ("LD_LIBRARY_PATH",)
            if name in os.environ
        }
        return {
            **keep,
            "HOME": str(self.home),
            "PATH": str(path),
            "OC_BOX_CONTAINER": "0",
            "LC_ALL": "C",
            **extra,
        }

    def chdir(self, folder):
        previous = os.getcwd()
        os.chdir(folder)
        self.addCleanup(os.chdir, previous)


class WslWindowsFolderTests(Fixture):
    """WSL appends the Windows folders; checking them all made every command slow."""

    def setUp(self):
        super().setUp()
        self.drive = self.root / "c"
        self.system = self.drive / "Windows" / "System32"
        self.openssh = self.system / "OpenSSH"
        self.apps = self.drive / "Program Files" / "App" / "bin"
        for folder in (self.openssh, self.apps):
            folder.mkdir(parents=True)

    def run_wsl(self, path, podman="/usr/bin/podman"):
        mounts = [
            ("8:1", "/", "/", "ext4", "rw"),
            ("0:34", "/", str(self.drive), "9p", "rw"),
        ]
        checked = []
        real_islink, real_ismount = os.path.islink, os.path.ismount

        def islink(entry):
            checked.append(os.fspath(entry))
            return real_islink(entry)

        def ismount(entry):
            return os.fspath(entry) == str(self.drive) or real_ismount(entry)

        def which(name, path):
            return podman if os.path.dirname(podman) in path.split(os.pathsep) else None

        stream = io.StringIO()
        value = os.pathsep.join(map(str, path))
        release = SimpleNamespace(release="6.18.0-microsoft-standard-WSL2")
        with (
            patch.dict(os.environ, self.environment(value), clear=True),
            patch.object(os, "uname", return_value=release),
            patch.object(file_preview_host, "_mount_table", return_value=mounts),
            patch.object(file_preview_host.shutil, "which", side_effect=which),
            patch.object(os.path, "islink", side_effect=islink),
            patch.object(os.path, "ismount", side_effect=ismount),
            contextlib.redirect_stderr(stream),
        ):
            with host_environment.sanitized([]):
                inside = os.environ["PATH"].split(os.pathsep)
                # What every command checks, before any browser or ssh child.
                on_drive = [i for i in checked if i.startswith(str(self.drive))]
                bridge = host_environment.with_windows_bridge({"PATH": "/x"})
            after = host_environment.with_windows_bridge({"PATH": "/x"})
        self.assertEqual(after, {"PATH": "/x"})
        return inside, bridge["PATH"].split(os.pathsep)[1:], on_drive, stream

    def test_windows_folders_are_not_checked_and_only_a_browser_gets_system_ones(self):
        inside, bridge, checked, stream = self.run_wsl(
            (self.tools, "/usr/bin", self.system, self.openssh, self.apps)
        )
        self.assertEqual(inside, [str(self.tools), "/usr/bin"])
        # Windows' own ssh is among them, for SSH settings that call ssh.exe.
        self.assertEqual(bridge, [str(self.system), str(self.openssh)])
        self.assertEqual(checked, [])
        self.assertEqual(stream.getvalue(), "")

    def test_a_folder_that_only_looks_like_windows_is_never_given_back(self):
        deeper = self.drive / "Users" / "me" / "windows"
        deeper.mkdir(parents=True)
        _, bridge, _, _ = self.run_wsl(("/usr/bin", deeper, self.system))
        self.assertEqual(bridge, [str(self.system)])
        # A tool there that leads into a project is refused like anywhere else.
        (self.project / ".oc-box-id").touch()
        planted = self.plant("xdg-open")
        (self.system / "xdg-open").symlink_to(planted / "xdg-open")
        _, bridge, _, _ = self.run_wsl(("/usr/bin", self.system))
        self.assertEqual(bridge, [])
        (self.system / "xdg-open").unlink()
        # Even at the top of a drive, a project is not Windows' own folder. A
        # registered one counts without its marker, which a container can delete.
        self.register(self.drive / "Windows")
        inside, bridge, _, _ = self.run_wsl(("/usr/bin", self.system))
        self.assertEqual((inside, bridge), (["/usr/bin"], []))

    def test_podman_found_only_on_a_drive_keeps_and_checks_the_whole_path(self):
        inside, bridge, checked, _ = self.run_wsl(
            ("/usr/bin", self.apps), podman=f"{self.apps}/podman"
        )
        self.assertEqual(inside, ["/usr/bin", str(self.apps)])
        self.assertEqual(bridge, [])
        self.assertTrue(checked)


class PathRuleTests(Fixture):
    def run_sanitized(self, path, arguments=(), stream=None, **extra):
        stream = stream or io.StringIO()
        with (
            patch.dict(os.environ, self.environment(path, **extra), clear=True),
            contextlib.redirect_stderr(stream),
        ):
            before = dict(os.environ)
            with host_environment.sanitized(list(arguments)):
                inside = dict(os.environ)
            self.assertEqual(dict(os.environ), before)
        return inside, stream.getvalue()

    def test_relative_and_current_project_entries_are_dropped(self):
        (self.project / ".git").mkdir()
        (self.project / "src").mkdir()
        (self.project / "outward").symlink_to(self.tools)
        inward = self.root / "inward"
        inward.symlink_to(self.project / ".venv/bin")
        self.chdir(self.project / "src")
        kept = [self.tools, "/usr/bin"]
        dropped = [
            "",
            "rel/bin",
            "~/bin",
            self.project / ".venv/bin",
            self.project / "outward",
            self.project / "src",
            inward,
        ]
        inside, _ = self.run_sanitized(":".join(map(str, dropped + kept)))
        self.assertEqual(inside["PATH"], ":".join(map(str, kept)))

    def test_selected_and_registered_projects_apply_from_anywhere(self):
        other = self.root / "selected"
        (other / "bin").mkdir(parents=True)
        self.register(self.project)
        self.chdir(self.home)
        path = f"{self.project}/.venv/bin:{other}/bin:{self.tools}"
        for arguments in (
            ["--project", str(other)],
            [f"--project={other}"],
            ["start", "--proj", str(other)],
            # argparse accepts --p where no other option starts that way.
            ["share", "file", "--p", str(other)],
            [f"--p={other}"],
        ):
            with self.subTest(arguments=arguments):
                inside, _ = self.run_sanitized(path, arguments)
                self.assertEqual(inside["PATH"], str(self.tools))
        inside, _ = self.run_sanitized(path, ["start", "--", "--project", str(other)])
        self.assertEqual(inside["PATH"], f"{other}/bin:{self.tools}")

    def test_every_link_on_the_way_is_checked(self):
        self.register(self.project)
        self.chdir(self.home)
        # outside -> a link inside the project -> a system folder
        (self.project / "through").symlink_to("/usr/bin")
        (self.root / "alias").symlink_to(self.project / "through")
        (self.root / "relative").symlink_to("home/project/through")
        (self.root / "chain").symlink_to(self.root / "alias")
        (self.root / "loop").symlink_to(self.root / "loop")
        refused = [self.root / name for name in ("alias", "relative", "chain", "loop")]
        inside, _ = self.run_sanitized(":".join(map(str, [*refused, self.tools])))
        self.assertEqual(inside["PATH"], str(self.tools))

    def test_folder_whose_tool_leads_into_a_project_is_dropped(self):
        self.register(self.project)
        self.chdir(self.home)
        (self.project / "python3").symlink_to("/usr/bin/python3")
        cases = {
            "python3": self.project / "python3",
            "podman": self.project / "not-there-yet",
            "git": self.project / ".venv/bin/git",
            "age": self.project / "age",
            "xdg-open": self.project / "xdg-open",
            "xdg-settings": self.project / "xdg-settings",
            "firefox": self.project / "firefox",
            "getenforce": self.project / "getenforce",
            "uv": self.project / "uv",
            "kde-open5": self.project / "kde-open5",
            "kreadconfig6": self.project / "kreadconfig6",
        }
        for name, target in cases.items():
            with self.subTest(tool=name):
                folder = self.root / f"with-{name}"
                folder.mkdir()
                (folder / name).symlink_to(target)
                inside, _ = self.run_sanitized(f"{folder}:{self.tools}")
                self.assertEqual(inside["PATH"], str(self.tools))
        (self.tools / "python3").symlink_to("/usr/bin/python3")
        inside, _ = self.run_sanitized(f"{self.tools}:/usr/bin")
        self.assertEqual(inside["PATH"], f"{self.tools}:/usr/bin")

    def test_marked_folder_is_a_project_without_a_registry(self):
        (self.project / ".oc-box-id").write_text("a" * 32)
        self.chdir(self.home)
        inside, _ = self.run_sanitized(f"{self.project}/.venv/bin:{self.tools}")
        self.assertEqual(inside["PATH"], str(self.tools))

    def test_damaged_registry_is_tolerated(self):
        workspaces = self.home / ".local/state/oc-box/workspaces"
        for name, content in (("b", "not json"), ("c", "[]"), ("d", '{"project": 1}')):
            (workspaces / name).mkdir(parents=True)
            (workspaces / name / "workspace.json").write_text(content)
        (workspaces / "e" / "workspace.json").mkdir(parents=True)
        (workspaces / "f").mkdir()
        os.mkfifo(workspaces / "f/workspace.json")
        (workspaces / "stray").write_text("")
        self.register(self.project)
        self.chdir(self.home)
        inside, _ = self.run_sanitized(f"{self.project}/.venv/bin:{self.tools}")
        self.assertEqual(inside["PATH"], str(self.tools))

    def test_home_and_system_folders_are_not_projects(self):
        (self.home / ".git").mkdir()
        (self.home / "bin").mkdir()
        path = f"{self.home}/bin:/usr/bin:/bin"
        for folder in (self.home, self.root, Path("/"), Path("/usr"), Path("/usr/bin")):
            with self.subTest(folder=folder):
                self.chdir(folder)
                inside, message = self.run_sanitized(path, stream=Terminal())
                self.assertEqual((inside["PATH"], message), (path, ""))

    def test_emptied_path_never_means_the_current_folder(self):
        self.chdir(self.project)
        inside, _ = self.run_sanitized(f":.:{self.project}/.venv/bin")
        self.assertEqual(inside["PATH"], "/usr/bin:/bin")

    def test_python_hooks_are_not_inherited_by_children(self):
        names = (
            "PYTHONPATH",
            "PYTHONHOME",
            "PYTHONSTARTUP",
            "PYTHONUSERBASE",
            "PYTHONPYCACHEPREFIX",
            "__PYVENV_LAUNCHER__",
        )
        inside, _ = self.run_sanitized(
            "/usr/bin", **{name: str(self.project) for name in names}
        )
        self.assertFalse(set(names) & set(inside))

    def test_temporary_folders_inside_a_project_are_not_used(self):
        (self.project / "tmp").mkdir()
        outside = str(self.tools)
        inward = self.root / "inward"
        inward.symlink_to(self.project / "tmp")
        self.chdir(self.project)
        for name in ("TMPDIR", "TEMP", "TMP"):
            for folder in (str(self.project / "tmp"), str(inward), "tmp", "."):
                with self.subTest(name=name, folder=folder):
                    inside, _ = self.run_sanitized("/usr/bin", **{name: folder})
                    self.assertNotIn(name, inside)
            inside, _ = self.run_sanitized("/usr/bin", **{name: outside})
            self.assertEqual(inside[name], outside)

    def test_entrypoint_temporary_files_stay_out_of_the_project(self):
        self.chdir(self.project)
        created = []

        def work():
            with tempfile.TemporaryDirectory() as folder:
                created.append(Path(folder).resolve())
            return 0

        environment = self.environment("/usr/bin", TMPDIR=str(self.project))
        with (
            patch.dict(os.environ, environment, clear=True),
            patch.object(tempfile, "tempdir", None),
            patch.object(sys, "argv", ["oc-box", "--version"]),
            patch.object(box, "main", side_effect=work),
        ):
            self.assertEqual(box.entrypoint(), 0)
        self.assertFalse(created[0].is_relative_to(self.project))

    def test_one_line_names_ignored_folders_only_on_a_terminal(self):
        self.chdir(self.project)
        path = f"{self.project}/.venv/bin::{self.tools}"
        _, message = self.run_sanitized(path, stream=Terminal())
        self.assertEqual(
            message,
            "oc-box: ignoring PATH folders that are relative or lead into a project: "
            f"{self.project}/.venv/bin, .\n",
        )
        self.assertEqual(self.run_sanitized(path)[1], "")
        for arguments, extra in (
            (["completion", "bash"], {}),
            ([], {"COMP_LINE": "oc-box "}),
        ):
            _, message = self.run_sanitized(path, arguments, Terminal(), **extra)
            self.assertEqual(message, "")

    def test_folder_settings_outside_the_rules_give_way_to_the_defaults(self):
        (self.project / ".git").mkdir()
        (self.project / "settings").mkdir()
        inward = self.root / "inward"
        inward.symlink_to(self.project / "settings")
        self.chdir(self.project)
        outside = str(self.tools)
        for name in FOLDER_VARIABLES:
            for folder in (
                "",
                ".",
                "settings",
                str(self.project),
                str(self.project / "settings"),
                str(inward),
            ):
                with self.subTest(name=name, folder=folder):
                    inside, _ = self.run_sanitized("/usr/bin", **{name: folder})
                    self.assertNotIn(name, inside)
            inside, _ = self.run_sanitized("/usr/bin", **{name: outside})
            self.assertEqual(inside[name], outside)

    def test_folder_lists_keep_only_entries_within_the_rules(self):
        (self.project / ".git").mkdir()
        self.chdir(self.project)
        for name in ("XDG_CONFIG_DIRS", "XDG_DATA_DIRS", "LD_LIBRARY_PATH"):
            with self.subTest(name=name):
                inside, message = self.run_sanitized(
                    "/usr/bin",
                    stream=Terminal(),
                    **{name: f"{self.tools}:.:rel:{self.project}/share:/usr/share:"},
                )
                self.assertEqual(inside[name], f"{self.tools}:/usr/share")
                self.assertIn(name, message)
                inside, _ = self.run_sanitized("/usr/bin", **{name: ".:rel"})
                self.assertNotIn(name, inside)
                # An extra separator alone is tidied without a note.
                inside, message = self.run_sanitized(
                    "/usr/bin", stream=Terminal(), **{name: f"{self.tools}:"}
                )
                self.assertEqual((inside[name], message), (str(self.tools), ""))

    def test_one_line_names_ignored_settings_only_on_a_terminal(self):
        self.chdir(self.project)
        extra = {"XDG_CONFIG_HOME": "", "XDG_CACHE_HOME": "cache"}
        _, message = self.run_sanitized("/usr/bin", stream=Terminal(), **extra)
        self.assertEqual(
            message,
            "oc-box: using defaults; not absolute or inside a project: "
            "XDG_CONFIG_HOME, XDG_CACHE_HOME\n",
        )
        self.assertEqual(self.run_sanitized("/usr/bin", **extra)[1], "")
        _, message = self.run_sanitized(
            "/usr/bin", ["completion", "bash"], Terminal(), **extra
        )
        self.assertEqual(message, "")

    def test_registered_projects_are_known_without_a_usable_state_setting(self):
        self.register(self.project)
        self.chdir(self.home)
        other = self.root / "selected"
        (other / "state").mkdir(parents=True)
        path = f"{self.project}/.venv/bin:{self.tools}"
        for name, folder in (
            ("XDG_STATE_HOME", ""),
            ("XDG_STATE_HOME", "relative"),
            ("OC_BOX_STATE_HOME", ""),
        ):
            with self.subTest(name=name, folder=folder):
                inside, _ = self.run_sanitized(path, **{name: folder})
                self.assertEqual(inside["PATH"], str(self.tools))
                self.assertNotIn(name, inside)
        inside, _ = self.run_sanitized(
            path,
            ["--project", str(other)],
            XDG_STATE_HOME=str(other / "state"),
        )
        self.assertEqual(inside["PATH"], str(self.tools))
        self.assertNotIn("XDG_STATE_HOME", inside)
        # A registered project is marked, so no registry is needed to know it.
        (self.project / ".oc-box-id").write_text("a" * 32)
        inside, _ = self.run_sanitized(path, XDG_STATE_HOME=str(self.project / "s"))
        self.assertEqual(inside["PATH"], str(self.tools))
        self.assertNotIn("XDG_STATE_HOME", inside)

    def test_file_settings_follow_the_folder_rules(self):
        (self.project / ".oc-box-id").write_text("a" * 32)
        self.chdir(self.project)
        outside = str(self.tools / "file")
        for name in (
            "CONTAINERS_CONF",
            "CONTAINERS_CONF_OVERRIDE",
            "CONTAINERS_REGISTRIES_CONF",
            "CONTAINERS_STORAGE_CONF",
            "CONTAINERS_STORAGE_CONF_OVERRIDE",
            "REGISTRY_AUTH_FILE",
        ):
            for value in ("", "file", str(self.project / "file")):
                with self.subTest(name=name, value=value):
                    inside, _ = self.run_sanitized("/usr/bin", **{name: value})
                    self.assertNotIn(name, inside)
            inside, _ = self.run_sanitized("/usr/bin", **{name: outside})
            self.assertEqual(inside[name], outside)

    def test_a_relative_home_gives_way_to_the_account_home(self):
        (self.project / ".oc-box-id").write_text("a" * 32)
        (self.project / "conf").mkdir()
        self.chdir(self.project)
        account = SimpleNamespace(pw_dir=str(self.home))
        for home in ("", ".", "relative"):
            with (
                self.subTest(home=home),
                patch.object(host_environment.pwd, "getpwuid", return_value=account),
            ):
                inside, _ = self.run_sanitized(
                    "/usr/bin",
                    HOME=home,
                    XDG_CONFIG_HOME=str(self.project / "conf"),
                )
                self.assertEqual(inside["HOME"], str(self.home))
                self.assertNotIn("XDG_CONFIG_HOME", inside)

    def test_an_unreliable_state_location_is_refused(self):
        (self.project / ".oc-box-id").write_text("a" * 32)
        self.chdir(self.project)
        for value in ("state", ".", str(self.project / "state")):
            with self.subTest(value=value), self.assertRaises(SystemExit) as refused:
                self.run_sanitized("/usr/bin", OC_BOX_STATE_HOME=value)
            self.assertIn("OC_BOX_STATE_HOME", str(refused.exception))
        for value in (str(self.tools), "~/state"):
            inside, _ = self.run_sanitized("/usr/bin", OC_BOX_STATE_HOME=value)
            self.assertEqual(inside["OC_BOX_STATE_HOME"], value)

    def test_podman_configuration_stays_outside_projects(self):
        (self.project / ".oc-box-id").write_text("a" * 32)
        (self.project / "podman").mkdir()
        (self.project / "podman/containers.conf").write_text("")
        self.chdir(self.home)
        self.register(self.project)
        chosen = self.root / "chosen"
        (chosen / "containers").mkdir(parents=True)
        link = chosen / "containers/containers.conf"
        link.symlink_to(self.project / "podman/containers.conf")
        inside, message = self.run_sanitized(
            "/usr/bin", stream=Terminal(), XDG_CONFIG_HOME=str(chosen)
        )
        self.assertNotIn("XDG_CONFIG_HOME", inside)
        self.assertIn("XDG_CONFIG_HOME", message)
        (self.home / ".config").mkdir()
        (self.home / ".config/containers").symlink_to(self.project / "podman")
        for extra in ({}, {"XDG_CONFIG_HOME": str(chosen)}):
            with self.subTest(extra=extra), self.assertRaises(SystemExit) as refused:
                self.run_sanitized("/usr/bin", **extra)
            self.assertIn("containers", str(refused.exception))

    def test_home_inside_a_project_is_refused(self):
        self.register(self.project)
        (self.project / "h").mkdir()
        self.chdir(self.home)
        account = SimpleNamespace(pw_dir=str(self.home))
        with patch.object(host_environment.pwd, "getpwuid", return_value=account):
            for command in ((), ("start",)):
                with self.subTest(command=command):
                    with self.assertRaises(SystemExit) as refused:
                        self.run_sanitized(
                            "/usr/bin", command, HOME=str(self.project / "h")
                        )
                    self.assertIn("HOME", str(refused.exception))
            for command in (("list",), ("--version",), ("start", "--help")):
                with self.subTest(command=command):
                    self.run_sanitized(
                        "/usr/bin", command, HOME=str(self.project / "h")
                    )
            # An ordinary other folder is not a project's.
            inside, _ = self.run_sanitized("/usr/bin", HOME=str(self.tools))
            self.assertEqual(inside["HOME"], str(self.tools))

    def test_linked_podman_folders_are_checked_and_looking_around_still_works(self):
        (self.project / "shared").mkdir()
        self.chdir(self.home)
        self.register(self.project)
        base = self.home / ".config/containers"
        for name in ("certs.d/registry.example/ca.crt", "oci/hooks.d/hook.json"):
            link = base / name
            link.parent.mkdir(parents=True)
            link.symlink_to(self.project / "shared")
            with self.subTest(name=name):
                with self.assertRaises(SystemExit) as refused:
                    self.run_sanitized("/usr/bin", ("start",))
                self.assertIn(name, str(refused.exception))
                self.assertIn(str(self.project), str(refused.exception))
                for command in (("list",), ("upgrade",), ("--help",)):
                    self.run_sanitized("/usr/bin", command)
                with self.assertRaises(SystemExit):
                    self.run_sanitized("/usr/bin", ("start", "--", "--help"))
            link.unlink()

    def test_a_broad_current_folder_is_not_taken_for_a_project(self):
        broad = self.root / "broad"
        (broad / "state").mkdir(parents=True)
        self.chdir(broad)
        settings = {
            "XDG_STATE_HOME": str(broad / "state"),
            "XDG_RUNTIME_DIR": str(broad / "run"),
            "OC_BOX_STATE_HOME": str(broad / "state"),
        }
        inside, _ = self.run_sanitized("/usr/bin", **settings)
        self.assertEqual({name: inside.get(name) for name in settings}, settings)
        # The installer's script follows the same rule.
        shown = self.shell_path(
            "/usr/bin",
            '"$XDG_STATE_HOME"',
            cwd=broad,
            XDG_STATE_HOME=str(broad / "state"),
        )
        self.assertEqual(shown, str(broad / "state"))

    def test_host_children_get_only_usable_folder_settings(self):
        self.chdir(self.project)
        seen = {}

        def work(_arguments):
            seen.update(box.maintenance_host_env())
            return 0

        environment = self.environment(
            "/usr/bin", **{name: "" for name in FOLDER_VARIABLES}
        )
        with (
            patch.dict(os.environ, environment, clear=True),
            patch.object(sys, "argv", ["oc-box", "list"]),
            patch.object(box, "_entrypoint", side_effect=work),
        ):
            self.assertEqual(box.entrypoint(), 0)
        self.assertEqual(seen["HOME"], str(self.home))
        self.assertFalse(set(FOLDER_VARIABLES) & set(seen))

    def test_installer_filter_applies_the_same_folder_rules(self):
        (self.project / "settings").mkdir()
        (self.project / ".oc-box-id").write_text("a" * 32)
        # Indented as oc-box writes it, which is what the script reads.
        record = self.home / ".local/state/oc-box/workspaces" / ("a" * 32)
        record.mkdir(parents=True)
        (record / "workspace.json").write_text(
            json.dumps({"project": str(self.project)}, indent=2) + "\n"
        )
        show = '"' + " ".join("${%s-default}" % name for name in FOLDER_VARIABLES) + '"'
        for folder in ("", ".", "settings", str(self.project / "settings")):
            with self.subTest(folder=folder):
                shown = self.shell_path(
                    "/usr/bin",
                    show,
                    **{name: folder for name in FOLDER_VARIABLES},
                )
                self.assertEqual(shown.split(), ["default"] * len(FOLDER_VARIABLES))
        shown = self.shell_path(
            "/usr/bin", show, **{name: str(self.tools) for name in FOLDER_VARIABLES}
        )
        self.assertEqual(shown.split(), [str(self.tools)] * len(FOLDER_VARIABLES))
        # The registry is still found when the state setting cannot be used.
        for folder in ("", "relative", str(self.project / "settings")):
            with self.subTest(state=folder):
                self.assertEqual(
                    self.shell_path(
                        f"{self.project}/.venv/bin:{self.tools}", XDG_STATE_HOME=folder
                    ),
                    str(self.tools),
                )

    def test_entrypoint_never_runs_a_planted_tool(self):
        self.plant("podman", "git")
        self.plant("podman", "git", folder=self.project)
        self.chdir(self.project)
        found = []

        def lookups():
            for name in ("podman", "git"):
                found.append(shutil.which(name))
                with contextlib.suppress(OSError):
                    subprocess.run([name, "--version"], capture_output=True)
            return 0

        path = f"{self.project}/.venv/bin::{os.environ['PATH']}"
        with (
            patch.dict(os.environ, self.environment(path), clear=True),
            patch.object(sys, "argv", ["oc-box", "--version"]),
            patch.object(box, "main", side_effect=lookups),
        ):
            self.assertEqual(box.entrypoint(), 0)
        self.assertFalse(self.marker.exists())
        self.assertFalse(
            [item for item in found if item and item.startswith(str(self.project))]
        )

    def test_shared_folders_cannot_become_new_workspaces(self):
        for folder in ("/tmp", "/var/tmp", "/opt", "/usr/local"):
            with self.subTest(folder=folder):
                self.assertTrue(
                    host_environment.shared_folder(os.path.realpath(folder))
                )
                self.assertFalse(host_environment.shared_folder(f"{folder}/project"))
        state = self.root / "state"
        create = [
            "create",
            "--standalone",
            "--project",
            str(self.project),
            "--distro",
            "debian",
            "--opencode-version",
            "2.5.1",
        ]
        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}),
            patch.object(box, "state_root", return_value=state),
            patch.object(box, "check_backend"),
            patch.object(host_environment, "_SHARED_FOLDERS", {str(self.project)}),
            patch.object(box, "create_workspace") as created,
        ):
            with self.assertRaisesRegex(box.BoxError, "dedicated project directory"):
                box.main(create)
            created.assert_not_called()
            # Workspaces that already exist go through the same validation.
            self.assertEqual(box.validate_project(self.project), self.project)

    def shell_path(self, path, show='"$PATH"', cwd=None, **extra):
        """PATH after install.sh's own filter, run without the rest of it."""
        script = (APP / "install.sh").read_text()
        functions = re.findall(
            r"^(?:add_project|into_project|safe_path)\(\) \{\n.*?^\}\n",
            script,
            re.MULTILINE | re.DOTALL,
        )
        self.assertEqual(len(functions), 3)
        result = subprocess.run(
            [
                "/bin/sh",
                "-c",
                "set -eu\n" + "".join(functions) + f"safe_path\nprintf %s {show}",
            ],
            cwd=cwd or self.home,
            env={**self.environment(path), **extra},
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_installer_filter_reads_a_literal_tilde_state_folder(self):
        workspaces = self.home / "state/workspaces" / ("a" * 32)
        workspaces.mkdir(parents=True)
        (workspaces / "workspace.json").write_text(
            json.dumps({"project": str(self.project)}, indent=2) + "\n"
        )
        path = f"{self.project}/.venv/bin:{self.tools}"
        self.assertEqual(
            self.shell_path(path, OC_BOX_STATE_HOME="~/state"), str(self.tools)
        )

    def test_installer_filter_uses_system_folders_when_it_cannot_read_a_project(self):
        system = {
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
            "/run/current-system/sw/bin",
        }
        for name, content in (
            ("non-ascii", json.dumps({"project": "/x/projét"}, indent=2)),
            ("quoted", json.dumps({"project": '/x/a "b"'}, indent=2)),
            ("compact", '{"project": "/x"}'),
            ("not-a-file", None),
        ):
            with self.subTest(record=name):
                state = self.root / name
                record = state / "workspaces" / ("a" * 32) / "workspace.json"
                record.parent.mkdir(parents=True)
                if content is None:
                    record.mkdir()
                else:
                    record.write_text(content + "\n")
                kept = self.shell_path(
                    f"{self.project}/.venv/bin:{self.tools}",
                    OC_BOX_STATE_HOME=str(state),
                )
                self.assertLessEqual(set(kept.split(":")), system)
                temporary = self.shell_path(
                    "/usr/bin",
                    '"${TMPDIR-none} ${TEMP-none} ${TMP-none}"',
                    OC_BOX_STATE_HOME=str(state),
                    TMPDIR=str(self.project),
                    TEMP=str(self.project),
                    TMP=str(self.project),
                )
                self.assertEqual(temporary, "none none none")


class InstalledLauncherTests(Fixture):
    def setUp(self):
        super().setUp()
        self.launcher = self.home / layout.LAUNCHER
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(
            patch.object(installation.shutil, "which", return_value=None)
        )
        build = {**installation.get_version_info(APP), "commit": "0" * 40}
        stack.enter_context(
            patch.object(installation, "get_version_info", return_value=build)
        )

    def install(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return installation.install(APP, self.home, with_studio=False)

    def run_launcher(self, *arguments, cwd, path, **extra):
        result = subprocess.run(
            [str(self.launcher), *arguments],
            cwd=cwd,
            env=self.environment(path, **extra),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertFalse(self.marker.exists(), "planted project code ran on the host")
        return result

    def test_planted_interpreter_and_tools_never_run(self):
        self.install()
        planted = self.plant("python3", "python", "du", "pasta", "podman", "git")
        self.register(self.project)
        for cwd in (self.project, self.home):
            with self.subTest(cwd=cwd):
                self.marker.unlink(missing_ok=True)
                path = f"{planted}:/usr/bin:/bin"
                version = self.run_launcher("--version", cwd=cwd, path=path)
                self.assertEqual(version.returncode, 0, version.stderr)
                report = self.run_launcher(
                    "doctor", "--feature", "storage", cwd=cwd, path=path
                )
                self.assertIn("Dependencies on", report.stdout, report.stderr)

    def test_python_variables_cannot_add_modules(self):
        self.install()
        plant = self.project / "plant"
        plant.mkdir()
        code = f"open({str(self.marker)!r}, 'w').close()\n"
        for name in ("argparse", "json", "shlex", "contextlib", "sitecustomize"):
            (plant / f"{name}.py").write_text(code)
        site = (
            plant
            / f"lib/python{sys.version_info[0]}.{sys.version_info[1]}/site-packages"
        )
        site.mkdir(parents=True)
        (site / "planted.pth").write_text(
            f"import os; os.mknod({str(self.marker)!r})\n"
        )
        for name in ("PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE"):
            with self.subTest(variable=name):
                self.marker.unlink(missing_ok=True)
                result = self.run_launcher(
                    "--version",
                    cwd=self.home,
                    path="/usr/bin:/bin",
                    **{name: str(plant)},
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_user_site_and_venv_launcher_cannot_add_modules(self):
        self.install()
        version = f"lib/python{sys.version_info[0]}.{sys.version_info[1]}"
        code = f"import os; os.mknod({str(self.marker)!r})\n"
        user = self.home / ".local" / version / "site-packages"
        fake = self.project / "venv"
        for folder in (user, fake / version / "site-packages", fake / "bin"):
            folder.mkdir(parents=True, exist_ok=True)
        (fake / "pyvenv.cfg").write_text("home = /usr/bin\n")
        (fake / "bin/python3").symlink_to(os.path.realpath(sys.executable))
        for name, site, extra in (
            ("user site", user, {}),
            (
                "venv launcher",
                fake / version / "site-packages",
                {"__PYVENV_LAUNCHER__": str(fake / "bin/python3")},
            ),
        ):
            with self.subTest(source=name):
                (site / "planted.pth").write_text(code)
                self.marker.unlink(missing_ok=True)
                result = self.run_launcher(
                    "--version", cwd=self.home, path="/usr/bin:/bin", **extra
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                (site / "planted.pth").unlink()

    def test_interpreter_alias_through_a_project_is_not_recorded(self):
        real = self.tools / "real-python"
        shutil.copy(os.path.realpath(sys.executable), real)
        (self.project / "link").symlink_to(real)
        (self.tools / "alias").symlink_to(self.project / "link")
        self.register(self.project)
        self.chdir(self.home)
        environment = self.environment("/usr/bin:/bin")
        with (
            patch.dict(os.environ, environment, clear=True),
            patch.object(layout.sys, "_base_executable", str(self.tools / "alias")),
        ):
            self.assertEqual(layout.recorded_interpreter(), str(real))

    def run_on_terminal(self):
        primary, secondary = pty.openpty()
        try:
            result = subprocess.run(
                [str(self.launcher), "--version"],
                cwd=self.home,
                env=self.environment("/usr/bin:/bin"),
                stdout=subprocess.DEVNULL,
                stderr=secondary,
                timeout=30,
            )
        finally:
            os.close(secondary)
        output = b""
        with contextlib.suppress(OSError):
            while chunk := os.read(primary, 4096):
                output += chunk
        os.close(primary)
        self.assertEqual(result.returncode, 0, output)
        return output.decode().replace("\r\n", "\n")

    def test_earlier_wrapper_is_reported_with_the_command_that_replaces_it(self):
        release = self.install()
        self.assertEqual(self.run_on_terminal(), "")
        version = f"lib/python{sys.version_info[0]}.{sys.version_info[1]}"
        fake = self.project / "venv"
        (fake / version / "site-packages").mkdir(parents=True)
        (fake / "bin").mkdir()
        (fake / "pyvenv.cfg").write_text("home = /usr/bin\n")
        (fake / "bin/python3").symlink_to(os.path.realpath(sys.executable))
        (fake / version / "site-packages/planted.pth").write_text(
            f"import os; os.mknod({str(self.marker)!r})\n"
        )
        # What an older launcher's rollback writes for this release.
        for options in ("-B ", ""):
            self.launcher.write_bytes(layout.legacy_launcher_bytes(release, options))
            warning = self.run_on_terminal()
            self.assertIn("looks python3 up on PATH", warning)
            command = shlex.split(warning.strip().split("Rewrite it with: ")[1])
            self.assertEqual(command[:3], ["/usr/bin/env", "-u", "__PYVENV_LAUNCHER__"])
            self.assertTrue(os.path.isabs(command[3]), command)
            self.assertEqual(
                command[4:],
                ["-E", "-s", "-B", str(release / "oc_box.py"), "upgrade", "--force"],
            )
        # The same command with a harmless argument, in a poisoned shell.
        repair = subprocess.run(
            [*command[:-2], "--version"],
            env=self.environment(
                "/usr/bin:/bin", __PYVENV_LAUNCHER__=str(fake / "bin/python3")
            ),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(repair.returncode, 0, repair.stderr)
        self.assertFalse(self.marker.exists(), "planted project code ran")
        quiet = self.run_launcher("--version", cwd=self.home, path="/usr/bin:/bin")
        self.assertEqual(quiet.stderr, "")

    def test_installer_tools_do_not_run_from_the_callers_folder(self):
        shims = self.root / "shims"
        shims.mkdir()
        (self.project / ".tool-versions").write_text("git path:./planted\n")
        ran = self.root / "shim-ran"
        for name in ("git", "install-info"):
            (shims / name).write_text(
                "#!/bin/sh\n"
                f": >> '{ran}'\n"
                f"if [ -e .tool-versions ]; then : > '{self.marker}'; fi\n"
                "exit 1\n"
            )
            (shims / name).chmod(0o755)
        self.chdir(self.project)
        which = {"install-info": str(shims / "install-info")}.get
        with (
            patch.dict(os.environ, {"PATH": f"{shims}:/usr/bin:/bin"}),
            patch.object(
                installation.shutil, "which", side_effect=lambda name, **_: which(name)
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            version_info.get_version_info(APP)
            install._verified_bootstrap_checkout("1.0.0", "0" * 40)
            self.assertTrue(ran.exists())
            self.install()
            installation.rollback_release(self.home, active_release=self.install())
        self.assertFalse(self.marker.exists(), "a shim read the project's files")

    def test_running_oc_box_again_keeps_the_wrappers_isolation(self):
        release = self.install()
        stamp = ownership.inspect_active_installation(self.home, release).use_lock
        with patch.object(updater.os, "execve") as execve:
            updater._start_updated(release, ["start"], stamp)
        self.assertEqual(
            execve.call_args.args[1][1:],
            ["-E", "-s", "-B", str(release / "oc_box.py"), "start"],
        )
        self.assertEqual(factory_orch_daemon.command("a" * 32)[1:4], ["-E", "-s", "-B"])

    def test_missing_interpreter_falls_back_to_the_system_one_without_path(self):
        release = self.root / "release with 'quotes'"
        release.mkdir()
        (release / "oc_box.py").write_text(
            "import sys\n"
            "print(sys.executable, sys.flags.ignore_environment,\n"
            "      sys.flags.no_user_site, sys.dont_write_bytecode)\n"
        )
        wrapper = self.root / "wrapper"
        wrapper.write_bytes(layout.launcher_bytes(release, "/nonexistent/python 3"))
        wrapper.chmod(0o755)
        planted = self.plant("python3")
        result = subprocess.run(
            [str(wrapper)],
            cwd=planted,
            env=self.environment(planted),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.stdout, "/usr/bin/python3 1 1 True\n", result.stderr)
        self.assertFalse(self.marker.exists())

    def test_recorded_interpreter_is_a_stable_base_one_outside_projects(self):
        self.chdir(self.home)
        system = Path("/usr/bin/python3")
        linked = self.project / "python3"
        copied = self.project / "copied-python3"
        venv = self.root / "venv"
        (venv / "bin").mkdir(parents=True)
        (venv / "pyvenv.cfg").write_text("")
        for path in (copied, venv / "bin/python3"):
            shutil.copy(os.path.realpath(sys.executable), path)
        linked.symlink_to(os.path.realpath(sys.executable))
        self.register(self.project)
        environment = self.environment("/usr/bin:/bin")
        with patch.dict(os.environ, environment, clear=True):
            with patch.object(layout.sys, "_base_executable", str(linked)):
                chosen = layout.recorded_interpreter()
                self.assertFalse(chosen.startswith(str(self.project)))
                self.assertTrue(os.path.samefile(chosen, linked))
                if system.samefile(linked):
                    self.assertEqual(chosen, str(system))
            for refused in (copied, venv / "bin/python3"):
                with (
                    self.subTest(refused=refused),
                    patch.object(layout.sys, "_base_executable", str(refused)),
                ):
                    with self.assertRaisesRegex(ValueError, "system Python"):
                        self.install()
                    self.assertFalse((self.home / layout.INSTALL_PATH).exists())

    def test_only_exact_current_and_earlier_wrappers_verify(self):
        release = self.install()
        interpreter = layout.recorded_interpreter()
        current = layout.launcher_bytes(release, interpreter)
        self.assertEqual(self.launcher.read_bytes(), current)
        ownership.inspect_active_installation(self.home, release)
        for accepted in (
            current,
            layout.launcher_bytes(release, "/opt/other/bin/python3.11"),
            layout.legacy_launcher_bytes(release),
            layout.legacy_launcher_bytes(release, ""),
        ):
            self.launcher.write_bytes(accepted)
            ownership.verify_active_launcher(self.home, release)
        for refused in (
            current.replace(b" -E -s -B ", b" -E -B "),
            current.replace(b" -E -s -B ", b" -s -B "),
            current.replace(b"unset __PYVENV_LAUNCHER__\n", b""),
            current.replace(b'"$@"', b"$@"),
            current + b"true\n",
            current.replace(b"/usr/bin/python3\n", b"python3\n"),
            layout.launcher_bytes(release, "python3"),
            layout.launcher_bytes(release, "/usr/../usr/bin/python3"),
            layout.launcher_bytes(release, "/tmp/a\nb"),
            layout.launcher_bytes(release.with_name("other"), interpreter),
            layout.legacy_launcher_bytes(release, "-E "),
            current.replace(b"interpreter=", b"interpreter=$(id) ", 1),
            b"#!/bin/sh\n" + b"x" * layout.LAUNCHER_LIMIT,
        ):
            with self.subTest(refused=refused[:80]):
                self.launcher.write_bytes(refused)
                with self.assertRaises(ownership.OwnershipError):
                    ownership.verify_active_launcher(self.home, release)

    def test_uninstall_checks_accept_an_earlier_installers_wrapper_only(self):
        for name, written, recorded in (
            ("earlier", lambda r, _: layout.legacy_launcher_bytes(r), True),
            ("unknown", lambda r, _: b"#!/bin/sh\nexec python3 /elsewhere\n", False),
        ):
            with self.subTest(wrapper=name):
                with patch.object(layout, "launcher_bytes", written):
                    release = self.install()
                self.assertEqual((release / ownership.INVENTORY).exists(), recorded)
                if recorded:
                    ownership.inspect_active_installation(self.home, release)
                    ownership.review_installation(release, home=self.home)
                else:
                    with self.assertRaises(ownership.OwnershipError):
                        ownership.inspect_active_installation(self.home, release)

    def test_rollback_writes_the_wrapper_the_target_release_can_verify(self):
        earlier = self.install()
        policy = earlier / "host_file_open_policy.py"
        source = policy.read_bytes()
        self.assertIn(layout.LAUNCHER_MARK, source)
        policy.write_bytes(source.replace(layout.LAUNCHER_MARK, b"\n"))
        newer = self.install()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            installation.rollback_release(self.home, active_release=newer)
        self.assertEqual(
            self.launcher.read_bytes(), layout.legacy_launcher_bytes(earlier)
        )
        self.assertIn("looks python3 up on PATH", output.getvalue())
        ownership.verify_active_launcher(self.home, earlier)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            installation.rollback_release(self.home, active_release=earlier)
        self.assertEqual(
            self.launcher.read_bytes(),
            layout.launcher_bytes(newer, layout.recorded_interpreter()),
        )
        self.assertNotIn("PATH", output.getvalue())
        ownership.verify_active_launcher(self.home, newer)


if __name__ == "__main__":
    unittest.main()
