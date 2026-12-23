"""End-to-end simulation of optional Studio, Vault, and TUI install/deinstall."""

import ast
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from oc_box import (
    install,
    install_ownership as ownership,
    install_removal,
    installation,
    oc_box as box,
    updater,
)
from oc_box.version_info import VERSION_SERIES

APP = Path(__file__).resolve().parents[1]
SRC = APP / "src/oc_box"

# Explicit allowlist of lazy core->studio import edges; every edge below is
# strictly inside a Studio-only code path or guarded by studio_installed().
_ALLOWED_LAZY_CORE_TO_STUDIO = {
    ("oc_box", "studio_init_offer"),
    ("oc_box", "web_manager_stock_session"),
    ("oc_box", "web_ssh"),
    ("oc_box", "web_studio_installed"),
    ("session_backups", "web_studio_guest_prepared_wire"),
    ("web_named_transport", "web_named_studio_ui"),
    ("web_studio_guest_owner", "web_studio_guest_resident_producer"),
    ("workspace_service", "web_studio_attach"),
}


def _fake_vault_runtime(release):
    target = release / "vault-deps/cryptography"
    target.mkdir(parents=True)
    (target / "__init__.py").write_text("# synthetic optional vault wheel\n")


def _fake_tui_runtime(release):
    for pkg in ("textual", "pyte"):
        target = release / "tui-deps" / pkg
        target.mkdir(parents=True)
        (target / "__init__.py").write_text("# synthetic optional tui wheel\n")


class StudioBoundaryTests(unittest.TestCase):
    def test_core_and_studio_runtime_files_form_clean_partition(self):
        core = set(installation.CORE_RUNTIME_FILES)
        studio = set(installation.STUDIO_RUNTIME_FILES)
        runtime = set(installation.RUNTIME_FILES)
        self.assertTrue(core)
        self.assertTrue(studio)
        self.assertEqual(len(core), len(installation.CORE_RUNTIME_FILES))
        self.assertEqual(len(studio), len(installation.STUDIO_RUNTIME_FILES))
        self.assertEqual(core & studio, set())
        self.assertEqual(core | studio, runtime)
        # Critical core modules and assets stay in CORE_RUNTIME_FILES.
        for name in ("oc_box.py", "web_ssl.py", "oc-box-mark.png", "dependencies.py"):
            self.assertIn(name, core)
        # Pure Studio entrypoints and browser assets stay in STUDIO_RUNTIME_FILES.
        for name in (
            "web_studio_attach.py",
            "web_studio_commands.py",
            "web_studio_installed.py",
            "web_ssh.py",
            "web_manager_bootstrap.mjs",
            "web_manager_slash.mjs",
            "web_studio_shell.mjs",
            "web_sessions.py",
        ):
            self.assertIn(name, studio)

    def test_core_runtime_never_top_level_imports_studio_runtime_files(self):
        core_py = {
            name[:-3]: SRC / name
            for name in installation.CORE_RUNTIME_FILES
            if name.endswith(".py")
        }
        studio_py = {
            name[:-3]
            for name in installation.STUDIO_RUNTIME_FILES
            if name.endswith(".py")
        }
        top_violations = []
        lazy_edges = set()
        for mod, path in sorted(core_py.items()):
            tree = ast.parse(path.read_text(encoding="utf-8"))

            def visit(node, in_func=False):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    in_func = True
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        dep = alias.name.split(".")[0]
                        if dep in studio_py:
                            if in_func:
                                lazy_edges.add((mod, dep))
                            else:
                                top_violations.append((mod, dep, node.lineno))
                elif isinstance(node, ast.ImportFrom):
                    names = (
                        [node.module.split(".")[0]]
                        if node.module
                        else [alias.name.split(".")[0] for alias in node.names]
                    )
                    for dep in names:
                        if dep in studio_py:
                            if in_func:
                                lazy_edges.add((mod, dep))
                            else:
                                top_violations.append((mod, dep, node.lineno))
                for child in ast.iter_child_nodes(node):
                    visit(child, in_func)

            visit(tree, False)
        self.assertEqual(top_violations, [])
        self.assertLessEqual(
            lazy_edges,
            _ALLOWED_LAZY_CORE_TO_STUDIO,
            f"Unexpected lazy core->studio import(s): {sorted(lazy_edges - _ALLOWED_LAZY_CORE_TO_STUDIO)}",
        )


class OptionalFeatureMatrixTests(unittest.TestCase):
    def _clean_env(self, home):
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_DATA_HOME": str(home / ".local/share"),
            "XDG_STATE_HOME": str(home / ".local/state"),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "LANG": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
            "OC_BOX_CONTAINER": "0",
        }

    def _run_cli(self, home, *args):
        return subprocess.run(
            [str(home / ".local/bin/oc-box"), *args],
            env=self._clean_env(home),
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_all_eight_feature_combinations_stage_verify_and_run_cleanly(self):
        for with_vault in (False, True):
            for with_tui in (False, True):
                for with_studio in (False, True):
                    with (
                        self.subTest(
                            vault=with_vault, tui=with_tui, studio=with_studio
                        ),
                        tempfile.TemporaryDirectory(
                            prefix="oc-box-matrix-"
                        ) as temporary,
                        patch.object(
                            installation,
                            "optional_crypto_runtime",
                            side_effect=_fake_vault_runtime,
                        ),
                        patch.object(
                            installation,
                            "optional_tui_runtime",
                            side_effect=_fake_tui_runtime,
                        ),
                        patch.object(installation.shutil, "which", return_value=None),
                    ):
                        home = Path(temporary) / "home"
                        home.mkdir()
                        with contextlib.redirect_stdout(io.StringIO()):
                            release = installation.install(
                                APP,
                                home,
                                with_vault=with_vault,
                                with_tui=with_tui,
                                with_studio=with_studio,
                                remember_features=True,
                            )
                        target = home / ".local/share/oc-box"
                        self.assertEqual(
                            (release / "vault-support.json").is_file(), with_vault
                        )
                        self.assertEqual(
                            (release / "tui-support.json").is_file(), with_tui
                        )
                        self.assertEqual(
                            (release / "studio-support.json").is_file(), with_studio
                        )
                        for name in (
                            "web_studio_attach.py",
                            "web_studio_installed.py",
                            "web_ssh.py",
                            "web_manager_bootstrap.mjs",
                        ):
                            self.assertEqual((release / name).is_file(), with_studio)
                            self.assertEqual((target / name).is_symlink(), with_studio)
                        # Core files including web_ssl.py and oc-box-mark.png always exist.
                        for name in (
                            "oc_box.py",
                            "web_ssl.py",
                            "oc-box-mark.png",
                            "dependencies.py",
                        ):
                            self.assertTrue((release / name).is_file())
                            self.assertTrue((target / name).is_symlink())

                        # Ownership inventory & active verification must pass for all 8 combos.
                        plan = ownership.review_installation(release, home=home)
                        self.assertEqual(plan.release, release)
                        active = ownership.inspect_active_installation(home, release)
                        self.assertTrue(active.token.startswith(release.name + ":"))

                        # Feature preference recording check.
                        prefs_file = target / "update-features.json"
                        if not (with_vault and with_tui and with_studio):
                            prefs = json.loads(prefs_file.read_text())
                            self.assertTrue(
                                all(type(v) is bool for v in prefs.values())
                            )
                            self.assertEqual(prefs["vault"], with_vault)
                            self.assertEqual(prefs["tui"], with_tui)
                            self.assertEqual(prefs["studio"], with_studio)
                            self.assertEqual(
                                prefs.get("vault_opt_out", False), not with_vault
                            )
                            self.assertEqual(
                                prefs.get("tui_opt_out", False), not with_tui
                            )
                            self.assertEqual(
                                prefs.get("studio_opt_out", False), not with_studio
                            )

                        # Exercise the actual installed launcher in a clean subprocess.
                        ver = self._run_cli(home, "--version")
                        self.assertEqual(ver.returncode, 0, ver.stderr)
                        self.assertTrue(ver.stdout.startswith("oc-box "))
                        web_help = self._run_cli(home, "web", "--help")
                        self.assertEqual(web_help.returncode, 0, web_help.stderr)
                        self.assertIn("--ssl-remove-ca", web_help.stdout)
                        status = self._run_cli(home, "--status", "--json")
                        self.assertEqual(status.returncode, 0, status.stderr)
                        self.assertEqual(json.loads(status.stdout)["workspaces"], [])
                        doc = self._run_cli(
                            home, "doctor", "--feature", "studio", "--json"
                        )
                        self.assertEqual(doc.returncode, 0 if with_studio else 1)
                        report = json.loads(doc.stdout)["features"][0]
                        self.assertEqual(report["available"], with_studio)
                        if not with_studio:
                            self.assertIn(
                                "oc-box upgrade --studio", " ".join(report["guidance"])
                            )
                            # Studio launch / SSH / CA install refuse fail-closed.
                            for web_args in (
                                ("web",),
                                ("web", "--ssl-install-ca"),
                                ("web", "--ssh-host", "user@example.invalid"),
                            ):
                                refused = self._run_cli(home, *web_args)
                                self.assertEqual(refused.returncode, 1)
                                self.assertNotIn("Traceback", refused.stderr)
                                self.assertIn(
                                    "Optional Studio (web interface) is not installed",
                                    refused.stderr,
                                )
                                self.assertIn("oc-box upgrade --studio", refused.stderr)
                            # --ssl-remove-ca MUST bypass the Studio gate and reach web_ssl.
                            remove_ca = self._run_cli(home, "web", "--ssl-remove-ca")
                            self.assertNotIn("Traceback", remove_ca.stderr)
                            self.assertNotIn(
                                "Optional Studio (web interface) is not installed",
                                remove_ca.stderr,
                            )
                            if remove_ca.returncode == 0:
                                self.assertIn(
                                    "No persistent local Studio CA was installed.",
                                    remove_ca.stdout,
                                )
                            else:
                                # Inside root/container test environments, web_ssl's own
                                # host-user guard runs (proving web_ssl imported cleanly).
                                self.assertIn(
                                    "Local Studio CA management must run as the normal host user",
                                    remove_ca.stderr,
                                )

    def test_reinstall_removes_links_for_files_a_release_no_longer_ships(self):
        with (
            tempfile.TemporaryDirectory(prefix="oc-box-retired-") as temporary,
            patch.object(installation.shutil, "which", return_value=None),
        ):
            home = Path(temporary) / "home"
            home.mkdir()
            retired = Path(temporary) / "retired_probe.py"
            retired.write_text("# shipped by an earlier release\n")
            source_file = installation.source_file
            with (
                patch.object(
                    installation,
                    "PROGRAM_FILES",
                    (*installation.PROGRAM_FILES, retired.name),
                ),
                patch.object(
                    installation,
                    "source_file",
                    side_effect=lambda source, name: (
                        retired if name == retired.name else source_file(source, name)
                    ),
                ),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                installation.install(APP, home)
            target = home / ".local/share/oc-box"
            self.assertEqual(
                os.readlink(target / retired.name), "current/" + retired.name
            )
            # Only the installer's own current/<name> links may be removed.
            (target / "notes.txt").write_text("keep\n")
            (target / "other-target").symlink_to("current/another-name")
            (target / "outside").symlink_to(temporary)

            with contextlib.redirect_stdout(io.StringIO()):
                release = installation.install(APP, home)

            self.assertFalse((target / retired.name).is_symlink())
            self.assertEqual((target / "notes.txt").read_text(), "keep\n")
            self.assertEqual(
                os.readlink(target / "other-target"), "current/another-name"
            )
            self.assertEqual(os.readlink(target / "outside"), temporary)
            self.assertTrue((target / "oc_box.py").is_symlink())
            self.assertEqual(
                ownership.review_installation(release, home=home).release, release
            )

    def test_rollback_restores_links_for_files_the_previous_release_has(self):
        # Rollback only accepts a release with a commit, which a source archive
        # does not have.
        build = {**installation.get_version_info(APP), "commit": "0" * 40}
        with (
            tempfile.TemporaryDirectory(prefix="oc-box-restored-") as temporary,
            patch.object(installation.shutil, "which", return_value=None),
            patch.object(installation, "get_version_info", return_value=build),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            home = Path(temporary) / "home"
            home.mkdir()
            sources = Path(temporary) / "earlier"
            sources.mkdir()
            retired = (
                "retired_a.py",
                "retired_b.mjs",
                "taken_file.py",
                "taken_link.py",
            )
            for name in retired:
                (sources / name).write_text("# shipped by an earlier release\n")
            source_file = installation.source_file
            with (
                patch.object(
                    installation,
                    "PROGRAM_FILES",
                    (*installation.PROGRAM_FILES, *retired),
                ),
                patch.object(
                    installation,
                    "source_file",
                    side_effect=lambda source, name: (
                        sources / name if name in retired else source_file(source, name)
                    ),
                ),
            ):
                installation.install(APP, home)
            target = home / ".local/share/oc-box"

            def links():
                return {
                    path.name: os.readlink(path)
                    for path in target.iterdir()
                    if path.is_symlink() and path.name != "current"
                }

            earlier = links()
            upgraded = installation.install(APP, home)
            current = links()
            self.assertEqual(set(earlier) - set(current), set(retired))
            # A user may have put something of their own at a removed name.
            (target / "taken_file.py").write_text("keep\n")
            (target / "taken_link.py").symlink_to("current/oc_box.py")

            installation.rollback_release(home, active_release=upgraded)

            rolled_back = links()
            expected = {**earlier, "taken_link.py": "current/oc_box.py"}
            del expected["taken_file.py"]
            self.assertEqual(rolled_back, expected)
            self.assertEqual((target / "taken_file.py").read_text(), "keep\n")
            self.assertTrue(all((target / name).exists() for name in rolled_back))

            again = installation.install(APP, home)

            self.assertEqual(links(), current | {"taken_link.py": "current/oc_box.py"})
            self.assertEqual((target / "taken_file.py").read_text(), "keep\n")
            self.assertEqual(
                ownership.review_installation(again, home=home).release, again
            )

    def test_no_studio_ssl_remove_ca_actually_removes_existing_persistent_ca(self):
        with (
            tempfile.TemporaryDirectory(prefix="oc-box-ca-remove-") as temporary,
            patch.object(installation.shutil, "which", return_value=None),
        ):
            home = Path(temporary) / "home"
            home.mkdir()
            with contextlib.redirect_stdout(io.StringIO()):
                minimal = installation.install(APP, home, with_studio=False)
            # Create a synthetic local Studio CA directory matching web_ssl layout.
            tls_root = home / ".local/share/oc-box/web-tls"
            tls_root.mkdir(parents=True, mode=0o700)
            ca_dir = tls_root / "studio-ca"
            ca_dir.mkdir(mode=0o700)
            (ca_dir / "ca.pem").write_text("-----BEGIN CERTIFICATE-----\n")
            (ca_dir / "ca-key.pem").write_text(
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
            )
            (ca_dir / ".studio-ca-v2").write_text("v2\n")
            for f in ca_dir.iterdir():
                f.chmod(0o600)
            # Run directly from the staged --no-studio release (isolated sys.path)
            # with host-user check bypassed so this executes inside container CI too.
            probe = (
                "import sys, web_ssl, oc_box; "
                "web_ssl._require_host_user = lambda **kw: None; "
                "assert not oc_box.studio_installed(); "
                "sys.exit(oc_box.main(['web', '--ssl-remove-ca']))"
            )
            env = self._clean_env(home)
            env["PYTHONPATH"] = str(minimal)
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-S",
                    "-c",
                    f"import sys; sys.path.insert(0, {str(minimal)!r}); " + probe,
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Removed private local Studio CA files.", result.stdout)
            self.assertFalse((ca_dir / "ca.pem").exists())
            self.assertFalse((ca_dir / "ca-key.pem").exists())

    def test_tampering_with_no_studio_or_with_studio_inventory_refuses(self):
        with (
            tempfile.TemporaryDirectory(prefix="oc-box-tamper-") as temporary,
            patch.object(installation.shutil, "which", return_value=None),
        ):
            home = Path(temporary) / "home"
            home.mkdir()
            with contextlib.redirect_stdout(io.StringIO()):
                minimal = installation.install(APP, home, with_studio=False)
            # Dropping an unexpected Studio file into a --no-studio release refuses.
            (minimal / "web_studio_attach.py").write_text("# injected\n")
            with self.assertRaises(ownership.OwnershipError):
                ownership.review_installation(minimal, home=home)

            with contextlib.redirect_stdout(io.StringIO()):
                full = installation.install(APP, home, with_studio=True)
            # Deleting studio-support.json from a full release refuses.
            (full / "studio-support.json").unlink()
            with self.assertRaises(ownership.OwnershipError):
                ownership.review_installation(full, home=home)

    def test_verified_uninstall_works_cleanly_on_no_studio_release(self):
        with (
            tempfile.TemporaryDirectory(prefix="oc-box-uninstall-min-") as temporary,
            patch.object(installation.shutil, "which", return_value=None),
        ):
            home = Path(temporary) / "home"
            home.mkdir()
            with contextlib.redirect_stdout(io.StringIO()):
                minimal = installation.install(APP, home, with_studio=False)
            # Seed synthetic user state that uninstall must NEVER delete.
            vault_file = home / ".local/share/oc-box/credentials/vault.json"
            vault_file.parent.mkdir(parents=True)
            vault_file.write_text('{"synthetic":"keep"}\n')
            plan = ownership.review_installation(minimal, home=home)
            with (
                patch.object(install_removal, "_guard_host"),
                patch.object(Path, "home", return_value=home),
            ):
                install_removal.remove_flat_installation(
                    plan, runtime=minimal, home=home
                )
            self.assertFalse((home / ".local/bin/oc-box").exists())
            self.assertFalse(minimal.exists())
            self.assertTrue(vault_file.is_file())

    def test_no_studio_release_supports_interrupted_repair_native_web_helpers_without_web_sessions(
        self,
    ):
        with (
            tempfile.TemporaryDirectory(prefix="oc-box-repair-web-") as temporary,
            patch.object(installation.shutil, "which", return_value=None),
        ):
            home = Path(temporary) / "home"
            home.mkdir()
            with contextlib.redirect_stdout(io.StringIO()):
                minimal = installation.install(APP, home, with_studio=False)
            self.assertFalse((minimal / "web_sessions.py").exists())
            # Execute directly against the staged --no-studio release to prove
            # interrupted_repair's native session helpers never import web_sessions.
            probe = (
                f"import sys; sys.path.insert(0, {str(minimal)!r}); "
                "import workspace_service, oc_box; "
                "route = workspace_service.native_session_route('http://127.0.0.1:4000', 'ses_abc123'); "
                "assert route.endswith('/session/ses_abc123'); "
                "oc_box.workspace_service.web_session_catalog = lambda *a, **k: [{'id': 'ses_abc123', 'title': 'ok', 'location': {'directory': '/tmp/demo'}, 'time': {'created': 1, 'updated': 2}}]; "
                "info = workspace_service.explicit_session(oc_box, {'id': 'a'*32}, {'workspace': 'a'*32}, 'ses_abc123'); "
                "assert info['id'] == 'ses_abc123'; "
                "assert 'web_sessions' not in sys.modules"
            )
            result = subprocess.run(
                [sys.executable, "-B", "-S", "-c", probe],
                env=self._clean_env(home),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)


class EndToEndUpgradeDeinstallSimulationTests(unittest.TestCase):
    """Full local-Git upgrade, deinstall, opt-out preservation, and rollback simulation."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="oc-box-e2e-sim-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.remote = self.root / "remote"
        self.remote.mkdir()
        self._build_remote_repo()

    def _git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.remote), "-c", "core.hooksPath=/dev/null", *args],
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(self.home),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_AUTHOR_NAME": "Sim",
                "GIT_AUTHOR_EMAIL": "sim@example.invalid",
                "GIT_COMMITTER_NAME": "Sim",
                "GIT_COMMITTER_EMAIL": "sim@example.invalid",
            },
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
        ).stdout.strip()

    def _build_remote_repo(self):
        # Copy the real current worktree sources into an offline local git repo
        # with patched optional wheel installers (offline synthetic wheels).
        for rel in (
            "pyproject.toml",
            "install.py",
            "install.sh",
            "README.md",
            "CONTRIBUTING.md",
            "SECURITY.md",
            "LICENSE",
            "NOTICE",
            installation.COMPLETION_FILE,
        ):
            dest = self.remote / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(APP / rel, dest)
        for name in installation.RUNTIME_FILES:
            dest = self.remote / "src/oc_box" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(SRC / name, dest)
        for name in installation.MANUAL_FILES:
            dest = self.remote / "docs" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(APP / "docs" / name, dest)
        # Patch version_info baseline so small fixture commit counts match valid versions.
        vinfo = self.remote / "src/oc_box/version_info.py"
        vinfo.write_text(
            re.sub(
                r"VERSION_BASE_COMMIT_COUNT = \d+",
                "VERSION_BASE_COMMIT_COUNT = 1",
                vinfo.read_text(),
            ).replace('RELEASE_CHANNEL = "devel"', 'RELEASE_CHANNEL = "stable"')
        )
        # Patch optional wheel installers to stage offline synthetic wheels instead of PyPI.
        inst = self.remote / "src/oc_box/installation.py"
        inst.write_text(
            inst.read_text()
            + "\n"
            + "def optional_crypto_runtime(release):\n"
            + "    p = release / 'vault-deps/cryptography'\n"
            + "    p.mkdir(parents=True)\n"
            + "    (p / '__init__.py').write_text('SYNTHETIC_VAULT = True\\n')\n"
            + "def optional_tui_runtime(release):\n"
            + "    for name in ('textual', 'pyte'):\n"
            + "        p = release / 'tui-deps' / name\n"
            + "        p.mkdir(parents=True)\n"
            + "        (p / '__init__.py').write_text('SYNTHETIC_TUI = True\\n')\n"
        )
        self._git("init", "-b", "master")
        self._git("add", ".")
        self._git("commit", "-m", "v1 baseline")
        self.c1 = self._git("rev-parse", "HEAD")
        self._git("tag", f"v{VERSION_SERIES}.0")

        (self.remote / "README.md").write_text(
            (self.remote / "README.md").read_text() + "\nRelease 1.\n"
        )
        self._git("commit", "-am", "v2 release")
        self.c2 = self._git("rev-parse", "HEAD")
        self._git("tag", f"v{VERSION_SERIES}.1")

        (self.remote / "README.md").write_text(
            (self.remote / "README.md").read_text() + "\nRelease 2.\n"
        )
        self._git("commit", "-am", "v3 release")
        self.c3 = self._git("rev-parse", "HEAD")
        self._git("tag", f"v{VERSION_SERIES}.2")

    def _transport(self, arguments, temporary, **kwargs):
        args = [str(self.remote) if a == updater.UPSTREAM else a for a in arguments]
        return subprocess.run(
            ["git", *args],
            cwd=temporary,
            env=updater.public_git_env(temporary),
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        ).stdout.strip()

    def test_full_install_deinstall_preserve_reinstall_and_rollback_lifecycle(self):
        target = self.home / ".local/share/oc-box"
        # 1. Start at c1 with default full install (vault + tui + studio).
        self._git("checkout", "--quiet", self.c1)
        subprocess.run(
            [sys.executable, "-B", str(self.remote / "install.py")],
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(self.home),
                "XDG_CONFIG_HOME": str(self.home / ".config"),
            },
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        self._git("checkout", "--quiet", "master")
        r1 = (target / "current").resolve()
        self.assertTrue((r1 / "vault-support.json").is_file())
        self.assertTrue((r1 / "tui-support.json").is_file())
        self.assertTrue((r1 / "studio-support.json").is_file())
        self.assertTrue((target / "web_studio_attach.py").is_symlink())

        # Seed a synthetic encrypted host vault file to prove --without-vault never deletes it.
        vault_file = target / "credentials/vault.json"
        vault_file.parent.mkdir(parents=True)
        vault_file.write_text('{"encrypted":"untouched"}\n')

        published = {
            "stable": {
                "version": f"{VERSION_SERIES}.0",
                "tag": f"v{VERSION_SERIES}.0",
                "channel": "stable",
            },
            "devel": None,
        }

        with (
            patch.object(Path, "home", return_value=self.home),
            patch.dict(
                os.environ,
                {
                    "XDG_CONFIG_HOME": str(self.home / ".config"),
                    "OC_BOX_CONTAINER": "0",
                },
            ),
            patch.object(updater, "_regular_user", return_value=True),
            patch.object(updater, "package_managed", return_value=False),
            patch.object(updater, "available_releases", side_effect=lambda: published),
            patch.object(updater, "git", side_effect=self._transport),
        ):
            # 2. Preview --without-studio --check: zero mutation.
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(updater.upgrade(r1, check=True, without_studio=True))
            self.assertIn("Optional support removal available: studio", out.getvalue())
            self.assertEqual((target / "current").resolve(), r1)
            self.assertFalse((target / "update-features.json").exists())

            # 3. Same-release deinstall Studio (--without-studio).
            with contextlib.redirect_stdout(io.StringIO()) as out:
                r2 = updater.upgrade(r1, without_studio=True)
            self.assertIsNotNone(r2)
            self.assertNotEqual(r2, r1)
            self.assertFalse((r2 / "studio-support.json").exists())
            self.assertFalse((r2 / "web_studio_attach.py").exists())
            self.assertFalse((target / "web_studio_attach.py").exists())
            self.assertTrue((r2 / "vault-support.json").is_file())
            self.assertTrue((r2 / "tui-support.json").is_file())
            self.assertIn("oc-box web --ssl-remove-ca", out.getvalue())
            # Ownership review must pass on the new --no-studio release!
            self.assertEqual(
                ownership.review_installation(r2, home=self.home).release, r2
            )

            # 4. Repeating --without-studio (both real and --check) is a true no-op
            # without rewriting update-features.json or printing misleading banners.
            prefs_path = target / "update-features.json"
            before_stat = prefs_path.lstat()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(updater.upgrade(r2, check=True, without_studio=True))
            self.assertIn("up to date", out.getvalue())
            self.assertNotIn("Adding optional support", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(updater.upgrade(r2, without_studio=True))
            self.assertIn("up to date", out.getvalue())
            self.assertEqual((target / "current").resolve(), r2)
            after_stat = prefs_path.lstat()
            self.assertEqual(
                (before_stat.st_ino, before_stat.st_mtime_ns),
                (after_stat.st_ino, after_stat.st_mtime_ns),
            )

            # 5. Plain upgrade to c2 MUST preserve studio=False while keeping vault & tui!
            published["stable"] = {
                "version": f"{VERSION_SERIES}.1",
                "tag": f"v{VERSION_SERIES}.1",
                "channel": "stable",
            }
            with contextlib.redirect_stdout(io.StringIO()):
                r3 = updater.upgrade(r2)
            self.assertIsNotNone(r3)
            self.assertFalse((r3 / "studio-support.json").exists())
            self.assertFalse((r3 / "web_studio_attach.py").exists())
            self.assertTrue((r3 / "vault-support.json").is_file())
            self.assertTrue((r3 / "tui-support.json").is_file())

            # 6. Remove vault and tui too in one step; vault file stays untouched.
            with contextlib.redirect_stdout(io.StringIO()) as out:
                r4 = updater.upgrade(r3, without_vault=True, without_tui=True)
            self.assertIsNotNone(r4)
            self.assertFalse((r4 / "vault-support.json").exists())
            self.assertFalse((r4 / "tui-support.json").exists())
            self.assertFalse((r4 / "studio-support.json").exists())
            self.assertEqual(vault_file.read_text(), '{"encrypted":"untouched"}\n')
            self.assertIn(
                "encrypted host vault file was kept untouched", out.getvalue()
            )

            # 7. Plain upgrade to c3 MUST preserve ALL THREE opt-outs!
            published["stable"] = {
                "version": f"{VERSION_SERIES}.2",
                "tag": f"v{VERSION_SERIES}.2",
                "channel": "stable",
            }
            with contextlib.redirect_stdout(io.StringIO()):
                r5 = updater.upgrade(r4)
            self.assertIsNotNone(r5)
            self.assertFalse((r5 / "vault-support.json").exists())
            self.assertFalse((r5 / "tui-support.json").exists())
            self.assertFalse((r5 / "studio-support.json").exists())
            self.assertFalse((r5 / "web_studio_attach.py").exists())

            # 8. Reinstall Studio + Vault while leaving TUI off, then perform
            # simultaneous add+remove (--tui --without-studio) in one atomic step!
            with contextlib.redirect_stdout(io.StringIO()):
                r6 = updater.upgrade(r5, with_studio=True, with_vault=True)
            self.assertIsNotNone(r6)
            self.assertTrue((r6 / "studio-support.json").is_file())
            self.assertTrue((r6 / "web_studio_attach.py").is_file())
            self.assertTrue((target / "web_studio_attach.py").is_symlink())
            self.assertTrue((r6 / "vault-support.json").is_file())
            self.assertFalse((r6 / "tui-support.json").exists())

            with contextlib.redirect_stdout(io.StringIO()) as out:
                r6_mixed = updater.upgrade(r6, with_tui=True, without_studio=True)
            self.assertIsNotNone(r6_mixed)
            self.assertIn("Updating optional support on release", out.getvalue())
            self.assertTrue((r6_mixed / "vault-support.json").is_file())
            self.assertTrue((r6_mixed / "tui-support.json").is_file())
            self.assertFalse((r6_mixed / "studio-support.json").exists())
            self.assertFalse((r6_mixed / "web_studio_attach.py").exists())
            self.assertFalse((target / "web_studio_attach.py").exists())

            # 9. Rollback r6_mixed (no Studio) -> r6 (with Studio) restores top-level
            # Studio symlinks AND reconciles update-features.json so a subsequent
            # --force reinstall preserves the rolled-back feature set!
            with contextlib.redirect_stdout(io.StringIO()):
                rolled_full = updater.rollback(r6_mixed)
            self.assertEqual(rolled_full, r6)
            self.assertTrue((target / "web_studio_attach.py").is_symlink())
            reconciled = json.loads(prefs_path.read_text())
            self.assertTrue(reconciled["studio"])
            self.assertTrue(reconciled["vault"])
            self.assertFalse(reconciled["tui"])
            self.assertTrue(reconciled.get("tui_opt_out"))
            with contextlib.redirect_stdout(io.StringIO()):
                rolled_min = updater.rollback(r6)
            self.assertEqual(rolled_min, r6_mixed)
            self.assertFalse((target / "web_studio_attach.py").exists())
            reconciled_min = json.loads(prefs_path.read_text())
            self.assertFalse(reconciled_min["studio"])
            self.assertTrue(reconciled_min.get("studio_opt_out"))
            self.assertTrue(reconciled_min["tui"])
            with contextlib.redirect_stdout(io.StringIO()):
                reinstalled = updater.upgrade(r6_mixed, force=True)
            self.assertIsNotNone(reinstalled)
            self.assertFalse((reinstalled / "studio-support.json").exists())
            self.assertTrue((reinstalled / "tui-support.json").is_file())
            self.assertTrue((reinstalled / "vault-support.json").is_file())

    def test_symlinked_update_features_json_fails_closed_and_legacy_20_studio_detected(
        self,
    ):
        target = self.home / ".local/share/oc-box"
        current = target / "releases/fake-20"
        current.mkdir(parents=True)
        for name in installation.STUDIO_ENTRY_FILES:
            (current / name).write_text("# legacy 2.0 studio module\n")
        prefs = target / "update-features.json"
        prefs.write_text('{"studio":false,"studio_opt_out":true}\n')
        with patch.object(Path, "home", return_value=self.home):
            self.assertIs(updater.optional_features(current)["studio"], True)
            prefs.unlink()
            prefs.symlink_to("/etc/hostname")
            with self.assertRaisesRegex(
                updater.UpdateError, "optional-feature preferences"
            ):
                updater.optional_features(current)
            with self.assertRaisesRegex(updater.UpdateError, "unsafe"):
                updater._save_feature_preferences(target, {"vault": True})

    def test_automatic_upgrade_preserves_no_studio_opt_out(self):
        target = self.home / ".local/share/oc-box"
        self._git("checkout", "--quiet", self.c1)
        subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.remote / "install.py"),
                "--no-studio",
                "--no-tui",
            ],
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(self.home),
                "XDG_CONFIG_HOME": str(self.home / ".config"),
            },
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        self._git("checkout", "--quiet", "master")
        r1 = (target / "current").resolve()
        cfg = self.home / ".config/oc-box/config.json"
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text('{"auto_update": true}\n')
        published = {
            "stable": {
                "version": f"{VERSION_SERIES}.1",
                "tag": f"v{VERSION_SERIES}.1",
                "channel": "stable",
            },
            "devel": None,
        }
        with (
            patch.object(Path, "home", return_value=self.home),
            patch.dict(
                os.environ,
                {
                    "XDG_CONFIG_HOME": str(self.home / ".config"),
                    "OC_BOX_CONTAINER": "0",
                    "OC_BOX_UPDATE_CHECKED": "0",
                },
            ),
            patch.object(updater, "_regular_user", return_value=True),
            patch.object(updater, "package_managed", return_value=False),
            patch.object(updater, "available_releases", side_effect=lambda: published),
            patch.object(updater, "git", side_effect=self._transport),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            updater.automatic_upgrade(r1)
        r2 = (target / "current").resolve()
        self.assertNotEqual(r2, r1)
        self.assertTrue((r2 / "vault-support.json").is_file())
        self.assertFalse((r2 / "tui-support.json").exists())
        self.assertFalse((r2 / "studio-support.json").exists())
        self.assertFalse((r2 / "web_studio_attach.py").exists())
        self.assertEqual(ownership.review_installation(r2, home=self.home).release, r2)

    def test_legacy_update_features_false_without_opt_out_key_gets_2x_defaults(self):
        target = self.home / ".local/share/oc-box"
        self._git("checkout", "--quiet", self.c1)
        subprocess.run(
            [
                sys.executable,
                "-B",
                str(self.remote / "install.py"),
                "--no-vault",
                "--no-tui",
                "--no-studio",
                "--skip-feature-save",
            ],
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(self.home),
                "XDG_CONFIG_HOME": str(self.home / ".config"),
            },
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        r1 = (target / "current").resolve()
        self._git("checkout", "--quiet", "master")
        # Legacy 1.9 updater wrote {"vault": false, "tui": true} with NO *_opt_out keys.
        (target / "update-features.json").write_text('{"vault":false,"tui":true}\n')
        published = {
            "stable": {
                "version": f"{VERSION_SERIES}.1",
                "tag": f"v{VERSION_SERIES}.1",
                "channel": "stable",
            },
            "devel": None,
        }
        with (
            patch.object(Path, "home", return_value=self.home),
            patch.dict(
                os.environ,
                {
                    "XDG_CONFIG_HOME": str(self.home / ".config"),
                    "OC_BOX_CONTAINER": "0",
                },
            ),
            patch.object(updater, "_regular_user", return_value=True),
            patch.object(updater, "package_managed", return_value=False),
            patch.object(updater, "available_releases", side_effect=lambda: published),
            patch.object(updater, "git", side_effect=self._transport),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            r2 = updater.upgrade(r1)
        # Target 2.x defaults apply for unspecified legacy vault & studio; tui stays True.
        self.assertTrue((r2 / "vault-support.json").is_file())
        self.assertTrue((r2 / "tui-support.json").is_file())
        self.assertTrue((r2 / "studio-support.json").is_file())


if __name__ == "__main__":
    unittest.main()
