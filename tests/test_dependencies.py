import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from oc_box import (
    backup_crypto,
    backups,
    dependencies as deps,
    oc_box as box,
    updater,
    vault,
)


class DependencyTests(unittest.TestCase):
    def test_all_supported_distros_have_deduplicated_correct_package_commands(self):
        expected = {
            "tumbleweed": "sudo zypper refresh && sudo zypper install age shadow",
            "leap": "sudo zypper refresh && sudo zypper install age shadow",
            "ubuntu": "sudo apt update && sudo apt install age uidmap",
            "debian": "sudo apt update && sudo apt install age uidmap",
            "fedora": "sudo dnf install age shadow-utils",
            "arch": "sudo pacman -Syu --needed age shadow",
            "alpine": "sudo apk add age shadow-subids",
        }
        self.assertEqual(set(deps.DISTROS), set(box.DISTROS))
        for distro, command in expected.items():
            with self.subTest(distro=distro):
                keys = ["age", "age-keygen", "newuidmap", "newgidmap"]
                self.assertEqual(deps.install_commands(distro, keys), [command])
                for feature, (_, required) in deps.FEATURES.items():
                    for key in required:
                        if key not in (
                            "linux",
                            "memfd",
                            "opencode",
                            "cryptography",
                            "studio",
                        ):
                            self.assertTrue(
                                deps.package_names(distro, [key]), (feature, key)
                            )
                self.assertEqual(
                    len(deps.package_names(distro, deps.BASELINE)), len(deps.BASELINE)
                )
                self.assertEqual(box.DISTROS[distro][1], deps.baseline_install(distro))

    def run_setup(self, distro, root, **managers):
        """Run the real setup command with stand-in package managers and paths."""
        command = deps.baseline_install(distro)
        for path in ("/run/zypp.pid", "/var/lib/", "/proc/"):
            command = command.replace(path, str(root) + path)
        (root / "bin").mkdir(exist_ok=True)
        for name, body in managers.items():
            script = root / "bin" / name.replace("_", "-")
            script.write_text("#!/bin/sh\n" + body + "\n")
            script.chmod(0o755)
        return subprocess.run(
            ["/bin/sh", "-ec", command],
            cwd=root,
            env={"PATH": f"{root / 'bin'}:/usr/bin:/bin", "STATE": str(root)},
            capture_output=True,
            timeout=60,
        ).returncode

    def test_setup_repairs_a_dpkg_transaction_that_was_killed(self):
        managers = {
            "dpkg": 'case "$*" in\n'
            '*"--configure -a") rm -f "$STATE/interrupted"; [ ! -e "$STATE/half" ];;\n'
            '*" -i "*) rm "$STATE/half";;\n'
            "esac",
            "dpkg_query": '[ ! -e "$STATE/half" ] || echo reinstreq libnode:amd64\n'
            "echo ok libc6:amd64",
            "apt_get": 'echo "$*" >>"$STATE/apt"\n'
            'case "$1" in\n'
            "update) exit 0;;\n"
            'download) : >"$2.deb"; exit 0;;\n'
            "esac\n"
            '[ ! -e "$STATE/interrupted" ] && [ ! -e "$STATE/half" ] || exit 100',
        }
        for distro in ("ubuntu", "debian"):
            with self.subTest(distro=distro), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                (root / "interrupted").touch()
                (root / "half").touch()
                self.assertEqual(self.run_setup(distro, root, **managers), 0)
                calls = (root / "apt").read_text()
                self.assertIn("download libnode:amd64", calls)
                self.assertIn("--no-remove --fix-broken", calls)
                (root / "apt").unlink()
                self.assertEqual(self.run_setup(distro, root, **managers), 0)
                self.assertNotIn("download", (root / "apt").read_text())

    def test_setup_clears_a_zypper_lock_only_when_no_zypper_is_running(self):
        managers = {"zypper": '[ ! -e "$STATE/run/zypp.pid" ] || exit 7'}
        for distro in ("tumbleweed", "leap"):
            with self.subTest(distro=distro), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                (root / "run").mkdir()
                (root / "run/zypp.pid").write_text("3\n")
                running = root / "proc/3/comm"
                running.parent.mkdir(parents=True)
                running.write_text("zypper\n")
                self.assertEqual(self.run_setup(distro, root, **managers), 7)
                running.write_text("sh\n")
                self.assertEqual(self.run_setup(distro, root, **managers), 0)

    def test_setup_reinstalls_what_a_killed_pacman_left_half_written(self):
        pacman = (
            '[ ! -e "$STATE/var/lib/pacman/db.lck" ] || exit 1\n'
            'echo "$*" >"$STATE/pacman"; [ ! -e "$STATE/offline" ]'
        )
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            local = root / "var/lib/pacman/local"
            (local / "bash-5.3-1").mkdir(parents=True)
            for file in ("desc", "files"):
                (local / "bash-5.3-1" / file).write_text("data\n")
            self.assertEqual(self.run_setup("arch", root, pacman=pacman), 0)
            self.assertNotIn("overwrite", (root / "pacman").read_text())
            (local / "python-pip-3.14.1-2").mkdir()
            (root / "var/lib/pacman/db.lck").touch()
            (root / "offline").touch()
            self.assertEqual(self.run_setup("arch", root, pacman=pacman), 1)
            # A repair that fails must not forget what still needs reinstalling.
            (root / "offline").unlink()
            self.assertEqual(self.run_setup("arch", root, pacman=pacman), 0)
            call = (root / "pacman").read_text().split()
            self.assertIn("--overwrite=*", call)
            self.assertEqual(call[-1], "python-pip")
            self.assertFalse((local / "python-pip-3.14.1-2").exists())
            self.assertTrue((local / "bash-5.3-1/desc").exists())
            self.assertFalse((root / "var/lib/oc-box-reinstall").exists())

    def test_os_release_recognition_never_uses_workspace_default_or_shell_eval(self):
        with tempfile.TemporaryDirectory() as temporary:
            release = Path(temporary) / "os-release"
            for ident, expected in (
                ("opensuse-tumbleweed", "tumbleweed"),
                ("opensuse-slowroll", "tumbleweed"),
                ("opensuse-leap", "leap"),
                ("ubuntu", "ubuntu"),
                ("debian", "debian"),
                ("fedora", "fedora"),
                ("arch", "arch"),
                ("alpine", "alpine"),
                ("unknown", None),
                ("$(touch malicious)", None),
            ):
                with self.subTest(ident=ident):
                    release.write_text(f'ID="{ident}"\nID_LIKE="ubuntu debian"\n')
                    self.assertEqual(deps.host_distro(release), expected)
            release.write_text('ID="unterminated\n')
            self.assertIsNone(deps.host_distro(release))
            release.unlink()
            self.assertIsNone(deps.host_distro(release))

    def test_missing_optional_tools_only_disable_their_features(self):
        def probe(key):
            return key not in ("age", "age-keygen", "cryptography"), "probe: " + key

        with (
            patch.object(deps, "probe", side_effect=probe),
            patch.object(deps, "host_distro", return_value="alpine"),
        ):
            data = deps.report(["launch", "backup", "vault"])
            self.assertTrue(data["features"][0]["available"])
            self.assertFalse(data["features"][1]["available"])
            self.assertEqual(
                data["features"][1]["install_commands"], ["sudo apk add age"]
            )
            self.assertFalse(data["features"][2]["available"])
            self.assertIn(
                "uv tool install --force 'oc-box[vault]'",
                " ".join(data["features"][2]["guidance"]),
            )
            self.assertIn(
                "pipx: pipx inject oc-box 'cryptography>=51.0.1'",
                data["features"][2]["guidance"],
            )
            for output_format in ([], ["--json"], ["--table"]):
                with self.subTest(output_format=output_format):
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(deps.cli(output_format), 0)
                        self.assertEqual(
                            deps.cli([*output_format, "--feature", "backup"]), 1
                        )

    def test_unknown_os_reports_missing_names_without_guessing_a_package_manager(self):
        with patch.object(deps, "host_distro", return_value=None):
            message = deps.missing_message("Backup", ["age"])
        self.assertIn("Unrecognized host distro", message)
        self.assertNotIn("sudo", message)

    def test_doctor_is_read_only_without_podman_network_workspaces_or_secret_prompt(
        self,
    ):
        with (
            patch.object(deps, "probe", return_value=(False, "missing")),
            patch.object(deps, "host_distro", return_value="ubuntu"),
            patch.object(box, "check_backend") as backend,
            patch.object(box, "workspace_paths") as workspaces,
            patch.object(vault, "hidden") as prompt,
            patch.object(subprocess, "run") as execute,
        ):
            command = ["doctor", "--feature", "backup-info"]
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(box.main([*command, "--json"]), 1)
            with contextlib.redirect_stdout(io.StringIO()) as table_output:
                self.assertEqual(box.main([*command, "--table"]), 1)
        data = json.loads(output.getvalue())
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["distro"], "ubuntu")
        self.assertEqual(data["features"][0]["packages"], ["age", "python3"])
        table = table_output.getvalue()
        self.assertRegex(table, r"backup-info[^\n]*unavailable[^\n]*age, python3")
        self.assertIn("sudo apt update && sudo apt install age python3", table)
        self.assertNotIn("newuidmap", table)
        for mocked in (backend, workspaces, prompt, execute):
            mocked.assert_not_called()

    def test_table_keeps_missing_providers_and_scope_for_an_unknown_distro(self):
        def probe(key):
            return key != "age-keygen", "missing\x1b[31m provider\nfake row"

        with (
            patch.dict(os.environ, {"OC_BOX_CONTAINER": "1"}, clear=True),
            patch.object(deps, "host_distro", return_value=None),
            patch.object(deps, "probe", side_effect=probe) as inspect,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(
                deps.cli(["--table", "--feature", "backup-info", "--feature", "vault"]),
                1,
            )
        self.assertEqual(
            [call.args[0] for call in inspect.call_args_list],
            ["linux", "python", "age", "age-keygen", "memfd", "cryptography"],
        )
        table = output.getvalue()
        self.assertIn("current-container", table)
        self.assertIn("unrecognized distro", table)
        self.assertRegex(table, r"backup-info[^\n]*unavailable[^\n]*age-keygen")
        self.assertRegex(table, r"\bvault[^\n]*\bavailable")
        self.assertNotIn("sudo ", table)
        self.assertNotIn("\x1b", table)
        self.assertNotIn("\nfake row", table)

    def test_doctor_help_lists_feature_choices_and_formats_conflict_before_reporting(
        self,
    ):
        with (
            patch.object(deps, "report") as report,
            contextlib.redirect_stdout(io.StringIO()) as help_text,
            contextlib.redirect_stderr(io.StringIO()) as error,
        ):
            with self.assertRaises(SystemExit) as help_exit:
                deps.cli(["--help"])
            with self.assertRaises(SystemExit) as conflict:
                deps.cli(["--table", "--json"])
        self.assertEqual(help_exit.exception.code, 0)
        self.assertEqual(conflict.exception.code, 2)
        for token in ("--feature FEATURE", "--table", "--json", *deps.FEATURES):
            self.assertIn(token, help_text.getvalue())
        self.assertIn("not allowed with argument", error.getvalue())
        report.assert_not_called()

    def test_partial_age_install_reports_only_the_missing_command_and_one_package(self):
        with (
            patch.object(
                deps, "probe", side_effect=lambda key: (key != "age-keygen", key)
            ),
            patch.object(deps, "host_distro", return_value="arch"),
        ):
            with self.assertRaisesRegex(deps.DependencyError, "age-keygen") as error:
                deps.require("backup-info")
        self.assertIn("sudo pacman -Syu --needed age", str(error.exception))

    def test_missing_launch_dependencies_abort_before_workspace_creation_or_vault_unlock(
        self,
    ):
        with (
            patch.object(deps, "probe", return_value=(False, "missing")),
            patch.object(box, "create_workspace") as create,
            patch.object(box, "remove_resources") as remove,
            patch.object(vault, "hidden") as prompt,
            self.assertRaisesRegex(box.BoxError, "launch/reset"),
        ):
            box.main(["reset", "--project", "/tmp/synthetic-doctor-project"])
        for mocked in (create, remove, prompt):
            mocked.assert_not_called()

    def test_missing_restore_prerequisites_abort_before_decryption_or_destination_change(
        self,
    ):
        args = backups.parser_for("restore").parse_args(
            ["example.ocbox", "--project", "/tmp/synthetic-new-project"]
        )
        with (
            patch.object(deps, "probe", return_value=(False, "missing")),
            patch.object(backup_crypto, "opened") as opened,
            patch.object(backups, "activate_project") as activate,
            self.assertRaisesRegex(box.BoxError, "restore unavailable"),
        ):
            backups.restore_backup(box, args)
        opened.assert_not_called()
        activate.assert_not_called()

    def test_upgrade_dependency_failure_precedes_fetch_or_install(self):
        with (
            patch.object(updater, "package_managed", return_value=False),
            patch.object(os, "geteuid", return_value=1000),
            patch.object(deps, "probe", side_effect=lambda key: (key != "git", key)),
            patch.object(updater, "git") as fetch,
            self.assertRaisesRegex(updater.UpdateError, "GitHub/source"),
        ):
            updater.upgrade(Path("/tmp/example-installation"))
        fetch.assert_not_called()

    def test_purge_checks_history_tools_before_confirmation_or_stopping(self):
        from types import SimpleNamespace

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        ident = "a" * 32
        path = Path(temporary.name) / "workspaces" / ident / "workspace.json"
        path.parent.mkdir(parents=True, mode=0o700)
        data = {"id": ident, "version": 2}
        box.atomic_json(path, data)
        with (
            patch.object(
                deps, "probe", side_effect=lambda key: (key != "opencode", key)
            ),
            patch.object(box, "stop_container") as stop,
            patch("builtins.input") as confirmation,
            self.assertRaisesRegex(box.BoxError, "History-preserving purge"),
        ):
            box.purge(
                path,
                data,
                SimpleNamespace(all=False, delete_sessions=False),
            )
        stop.assert_not_called()
        confirmation.assert_not_called()

    def test_gnu_du_is_required_instead_of_accepting_busybox(self):
        with (
            patch.object(deps, "executable", return_value="/usr/bin/du"),
            patch.object(
                subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, b"BusyBox", b""),
            ),
        ):
            available, detail = deps.probe("du")
        self.assertFalse(available)
        self.assertIn("GNU du", detail)

    def test_pasta_requires_no_map_gw_and_map_host_loopback_flags(self):
        cases = [
            (
                "supported",
                subprocess.CompletedProcess(
                    [], 0, b"--no-map-gw\n--map-host-loopback ADDR\n", b""
                ),
                True,
                "Command available: pasta",
            ),
            (
                "missing-map-host-loopback",
                subprocess.CompletedProcess([], 0, b"--no-map-gw\n", b""),
                False,
                "--map-host-loopback",
            ),
            (
                "missing-no-map-gw",
                subprocess.CompletedProcess([], 0, b"--map-host-loopback ADDR\n", b""),
                False,
                "--no-map-gw",
            ),
            (
                "nonzero-exit",
                subprocess.CompletedProcess([], 1, b"", b"failed"),
                False,
                "--no-map-gw, --map-host-loopback",
            ),
        ]
        for label, completed, expected, snippet in cases:
            with (
                self.subTest(case=label),
                patch.object(deps, "executable", return_value="/usr/bin/pasta"),
                patch.object(subprocess, "run", return_value=completed),
            ):
                available, detail = deps.probe("pasta")
            self.assertEqual(available, expected)
            self.assertIn(snippet, detail)
        with (
            patch.object(deps, "executable", return_value="/usr/bin/pasta"),
            patch.object(subprocess, "run", side_effect=OSError("exec failed")),
        ):
            available, detail = deps.probe("pasta")
        self.assertFalse(available)
        self.assertIn("Cannot verify pasta", detail)

    def test_hashed_certificate_directory_is_not_mistaken_for_missing_cas(self):
        import ssl
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as temporary:
            Path(temporary, "0123abcd.0").write_text("synthetic trust fixture")
            with (
                patch.object(
                    ssl,
                    "get_default_verify_paths",
                    return_value=SimpleNamespace(capath=temporary),
                ),
                patch.object(ssl, "create_default_context") as context,
            ):
                context.return_value.cert_store_stats.return_value = {"x509_ca": 0}
                self.assertTrue(deps.probe("ca-certificates")[0])

    def test_private_podman_helpers_and_alternative_oci_runtime_are_accepted(self):
        with (
            patch.object(deps.shutil, "which", return_value=None),
            patch.object(os.path, "isfile", return_value=True),
            patch.object(os, "access", return_value=True),
        ):
            self.assertEqual(
                deps.executable("catatonit"), "/usr/libexec/podman/catatonit"
            )
        with patch.object(
            deps.shutil,
            "which",
            side_effect=lambda name: "/usr/bin/runc" if name == "runc" else None,
        ):
            self.assertEqual(deps.executable("oci-runtime"), "/usr/bin/runc")

    def test_storage_scan_explains_optional_coreutils_fix_without_running_du(self):
        from oc_box import status_report

        with (
            patch.object(deps, "probe", return_value=(False, "BusyBox")),
            patch.object(deps, "host_distro", return_value="alpine"),
            patch.object(subprocess, "run") as execute,
        ):
            count, reason = status_report.directory_bytes(Path("/tmp/example"))
        self.assertIsNone(count)
        self.assertIn("sudo apk add coreutils", reason)
        execute.assert_not_called()
