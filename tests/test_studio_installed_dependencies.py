"""Offline tests for the installed Studio v2 viewport dependency boundary."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import zipfile

from tools import exercise_studio_installed_podman as exercise
from tools import run_studio_external_acceptance as runner
from tools import studio_external_acceptance_contract as contract


_WHEEL_NAMES = ("pyte-0.8.2-py3-none-any.whl", "wcwidth-0.2.13-py2.py3-none-any.whl")
_RUNTIME_MEMBERS = {
    "pyte/__init__.py": b"from .screens import width\n",
    "pyte/screens.py": b"from wcwidth import width\n",
    "wcwidth/__init__.py": b"from .tables import wide\nwidth = wide\n",
    "wcwidth/tables/__init__.py": b"wide = 2\n",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


class StockNativeSourceImportTests(unittest.TestCase):
    def test_explicit_source_imports_do_not_depend_on_the_test_venv(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, tests = root / "src", root / "tests"
            source.mkdir()
            tests.mkdir()
            module = source / "studio_native_source_probe.py"
            module.write_text("identity = 'approved source'\n")
            (tests / "probe.py").write_text(
                "import studio_native_source_probe as probe\n"
                "assert probe.identity == 'approved source'\n"
                f"assert probe.__file__ == {str(module)!r}\n"
            )
            env = {
                "HOME": str(root),
                "PATH": "/usr/bin:/bin",
                "PYTHONPATH": str(source),
            }
            args = (Path(sys.executable), root, "tests/probe.py", root / "pycache", env)
            with self.assertRaises(runner.Refused):
                runner.run_script(*args)
            runner.run_script(*args, source_imports=True)


def wheel(path, *, requires=None, pure="true", extra=None):
    name, version, tag, _, _ = path.name.split("-")
    release = f"{name}-{version}.dist-info"
    if requires is None:
        requires = (
            "Requires-Dist: wcwidth\n"
            if name == "pyte"
            else 'Requires-Dist: backports.functools-lru-cache >=1.2.1 ; python_version < "3.2"\n'
        )
    with zipfile.ZipFile(path, "w") as archive:
        for member, data in _RUNTIME_MEMBERS.items():
            if member.startswith(name + "/"):
                archive.writestr(member, data)
        archive.writestr(f"{name}/py.typed", b"")
        archive.writestr(f"{release}/RECORD", b"")
        archive.writestr(
            f"{release}/WHEEL",
            f"Wheel-Version: 1.0\nRoot-Is-Purelib: {pure}\n"
            + "".join(f"Tag: {part}-none-any\n" for part in tag.split(".")),
        )
        archive.writestr(
            f"{release}/METADATA",
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n" + requires,
        )
        if extra is not None:
            archive.writestr(extra, b"unapproved member")


_SEALED_IMPORT = """
import importlib
import json
import os
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace

def load(path):
    module = ModuleType(path.stem)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module

runner, exercise = (load(Path(path)) for path in sys.argv[1:3])
batch, site = map(Path, sys.argv[3:5])
receipt = json.loads(sys.argv[5])
handoff = SimpleNamespace(
    runner=runner, site=site, args=SimpleNamespace(batch=batch),
    receipt=receipt, parent=os.getppid(), mount=object(),
    recheck_inputs=lambda: site,
)
exercise.disk_mount = lambda _: handoff.mount
retained = sys.path[:], sys.meta_path[:]

sys.modules["pyte"] = ModuleType("pyte")
try:
    with exercise.fixture_modules(handoff):
        raise AssertionError("ambient cached dependency admitted")
except ValueError:
    pass
del sys.modules["pyte"]

with exercise.fixture_modules(handoff):
    from oc_box import width
    assert width == 2
    for name in ("pyte", "pyte.screens", "wcwidth", "wcwidth.tables"):
        assert Path(sys.modules[name].__file__).is_relative_to(site)
    for name in ("textual", "pyte.unpinned"):
        try:
            importlib.import_module(name)
        except ImportError:
            pass
        else:
            raise AssertionError("unapproved module admitted")
assert (sys.path, sys.meta_path) == retained
assert not ({"oc_box", "pyte", "wcwidth"} & {n.split(".")[0] for n in sys.modules})
"""


class InstalledViewportDependencyTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def stage(
        self, label, *, wcwidth=None, wcwidth_requires=None, omit=None, **pyte_options
    ):
        source = self.root / label / "originals"
        source.mkdir(parents=True)
        wheel(source / _WHEEL_NAMES[0], **pyte_options)
        if wcwidth is None:
            wheel(source / _WHEEL_NAMES[1], requires=wcwidth_requires)
        else:
            (source / wcwidth).write_bytes(b"synthetic platform wheel")
        for name in ("textual", "pillow", "cryptography"):
            (source / f"{name}-1.2.3-py3-none-any.whl").write_bytes(b"source only")
        manifest = {
            entry.name: digest(entry.read_bytes())
            for entry in source.iterdir()
            if entry.name != omit
        }
        raw = json.dumps(manifest, sort_keys=True).encode()
        (source / "wheels.json").write_bytes(raw)
        batch = source.parent / "batch"
        (batch / "inputs").mkdir(parents=True)
        runner.stage_test_wheels(
            contract, batch, source, digest(raw), retain_manifest=True
        )
        return batch, digest(raw)

    def test_exact_closure_installs_into_real_venv_and_loads_in_sealed_scope(self):
        batch, manifest_sha = self.stage("good")
        versions, payloads, pins = runner.viewport_dependencies(
            contract, batch, manifest_sha
        )
        self.assertEqual(versions, {"pyte": "0.8.2", "wcwidth": "0.2.13"})
        self.assertEqual(payloads, _RUNTIME_MEMBERS)
        self.assertEqual(pins, {name: digest(raw) for name, raw in payloads.items()})

        venv = batch / "installation"
        env = {**runner._ENV, "HOME": str(batch)}
        runner.command(
            [sys.executable, "-I", "-B", "-m", "venv", "--without-pip", venv],
            env,
            batch,
        )
        python = venv / "bin/python"
        site = Path(
            runner.command(
                [
                    python,
                    "-I",
                    "-B",
                    "-c",
                    "import sysconfig; print(sysconfig.get_path('purelib'))",
                ],
                env,
                batch,
            )
            .decode()
            .strip()
        )
        product = site / "oc_box"
        product.mkdir()
        code = b"from pyte import width\n"
        (product / "__init__.py").write_bytes(code)
        (product / "__init__.py").chmod(0o600)
        package = {"__init__.py": digest(code)}
        launcher = venv / "bin/oc-box"
        launcher.write_text(f"#!{python}\nprint('oc-box synthetic')\n")
        launcher.chmod(0o700)

        runner.install_viewport_dependencies(
            runner.installed_package_root(python, env, batch, viewport=True).parent,
            payloads,
        )
        self.assertEqual(
            runner.verify_install(
                python,
                launcher,
                package,
                {},
                "synthetic",
                env,
                batch,
                dependencies=pins,
            ),
            digest(launcher.read_bytes()),
        )
        self.assertFalse(any(site.glob("textual*")))
        (site / "textual.py").write_text("raise AssertionError('not pinned')\n")
        (site / "pyte/unpinned.py").write_text("raise AssertionError('not pinned')\n")
        receipt = {
            "profile": contract.WORKSPACE_ONLY_V2_PROFILE,
            "exercise_fixtures_sha256": {},
            "exercise_provider_donors_sha256": dict.fromkeys(
                runner._PROVIDER_DONORS, "a" * 64
            ),
            "installation_package_sha256": package,
            contract.VIEWPORT_DEPENDENCY_PINS: pins,
        }
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                _SEALED_IMPORT,
                runner.__file__,
                exercise.__file__,
                batch,
                site,
                json.dumps(receipt),
            ],
            env=env,
            cwd=batch,
            check=True,
            timeout=20,
        )
        with self.assertRaises(runner.Refused):
            runner.verify_viewport_install(site, pins)
        (site / "pyte/unpinned.py").unlink()
        member = site / "pyte/screens.py"
        member.chmod(0o600)
        member.write_text("width = -1\n")
        with self.assertRaises(runner.Refused):
            runner.verify_viewport_install(site, pins)

    def test_verifies_the_approved_manifest_and_selected_wheel_bytes_again(self):
        batch, manifest_sha = self.stage("substituted")
        manifest = batch / "inputs/test-wheels.json"
        original = manifest.read_bytes()
        manifest.chmod(0o600)
        manifest.write_bytes(original + b"\n")
        with self.assertRaises(runner.Refused):
            runner.viewport_dependencies(contract, batch, manifest_sha)
        manifest.write_bytes(original)
        copy = batch / "test-wheels" / _WHEEL_NAMES[0]
        copy.chmod(0o600)
        wheel(copy, extra="pyte/never.py")
        with self.assertRaises(runner.Refused):
            runner.viewport_dependencies(contract, batch, manifest_sha)

    def test_only_the_standard_relative_venv_alias_is_normalized(self):
        alias = self.root / "lib64"
        origin = alias / "python3.13/site-packages/pyte/__init__.py"
        for target in ("../../other/lib", self.root / "lib"):
            alias.symlink_to(target)
            with self.assertRaises(runner.Refused):
                runner.viewport_import_origin(origin, self.root)
            alias.unlink()
        alias.symlink_to("lib")
        self.assertEqual(
            runner.viewport_import_origin(origin, self.root),
            self.root / "lib/python3.13/site-packages/pyte/__init__.py",
        )

    def test_only_the_expected_pure_wheel_closure_is_admitted(self):
        for label, kwargs in (
            ("missing", {"omit": _WHEEL_NAMES[1]}),
            ("platform", {"wcwidth": "wcwidth-0.9.4-cp310-abi3-linux_x86_64.whl"}),
            ("impure", {"pure": "false"}),
            ("additional-dependency", {"requires": "Requires-Dist: not-approved\n"}),
            (
                "active-backport",
                {
                    "wcwidth_requires": "Requires-Dist: backports.functools-lru-cache >=1.2.1\n"
                },
            ),
            ("pth", {"extra": "activate.pth"}),
            ("native", {"extra": "pyte/native.so"}),
            ("escape", {"extra": "pyte/../other.py"}),
            ("namespace", {"extra": "pyte/namespace/module.py"}),
        ):
            with self.subTest(label=label):
                batch, manifest_sha = self.stage(label, **kwargs)
                with self.assertRaises(runner.Refused):
                    runner.viewport_dependencies(contract, batch, manifest_sha)
