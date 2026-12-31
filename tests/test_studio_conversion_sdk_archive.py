"""Synthetic, read-only checks for conversion SDK inventory admission."""

from hashlib import sha256
import fcntl
import io
import json
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic
from time import monotonic_ns
from unittest import TestCase
from unittest.mock import patch

from tools.studio_installed_fixture import conversion_case_provision as sdk
from tools.studio_installed_fixture import conversion_deployment_inputs as inputs


_PLUGIN = "node_modules/@opencode/plugin"
_NESTED = _PLUGIN + "/node_modules"
_VERSIONS = {
    _PLUGIN: "2.4.1",
    _NESTED + "/cross-spawn": "6.0.8",
    "node_modules/cross-spawn": "7.1.1",
    _NESTED + "/minimatch": "11.0.31",
    _NESTED + "/glob": "15.0.20",
    _NESTED + "/tar": "8.2.3",
}


def _inventory():
    def entry(name, version):
        basename = name.rsplit("/", 1)[-1]
        return {
            "version": version,
            "resolved": f"https://registry.npmjs.org/{name}/-/{basename}-{version}.tgz",
            "integrity": "sha512-" + "A" * 86 + "==",
        }

    packages = {
        location: entry(location.rsplit("node_modules/", 1)[-1], version)
        for location, version in _VERSIONS.items()
    }
    locked = {
        "": {"dependencies": {"@opencode/plugin": "2.4.1"}},
        **packages,
        "node_modules/other-platform": {
            **entry("other-platform", "1.0.0"),
            "optional": True,
        },
    }
    files = {
        "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": locked}),
        "node_modules/.package-lock.json": json.dumps(
            {"lockfileVersion": 3, "packages": packages}
        ),
    }
    for location, version in _VERSIONS.items():
        name = location.rsplit("node_modules/", 1)[-1]
        files[location + "/package.json"] = json.dumps(
            {"name": name, "version": version}
        )
    files[_PLUGIN + "/dist/index.js"] = "export {};"
    return files


def _archive(files, *, extra=None, format=tarfile.USTAR_FORMAT):
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w", format=format) as archive:
        for name, text in files.items():
            raw = text.encode()
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            archive.addfile(member, io.BytesIO(raw))
        if extra is not None:
            archive.addfile(extra, io.BytesIO(b""))
    return result.getvalue()


class WarmSDKArchiveTests(TestCase):
    def test_early_admission_rejects_sealed_vulnerable_inventory_with_matching_digest(
        self,
    ):
        if os.getuid() != 0:
            self.skipTest("root-owned synthetic archive required")
        files = _inventory()
        name = _NESTED + "/minimatch/package.json"
        files[name] = json.dumps({"name": "minimatch", "version": "11.0.25"})
        data = _archive(files)
        fd = os.memfd_create(
            "test-sdk-inventory", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
        try:
            os.fchmod(fd, 0o400)
            os.write(fd, data)
            fcntl.fcntl(fd, inputs.placement._F_ADD_SEALS, inputs.placement._SEALS)
            with open(f"/proc/self/fd/{fd}", "rb") as stream:
                with self.assertRaises(sdk.ProvisionRefused):
                    inputs.warm_sdk(
                        stream.fileno(),
                        sha256(data).hexdigest(),
                        sdk.sdk_policy_sha256(),
                        monotonic_ns() + 2_000_000_000,
                    )
        finally:
            os.close(fd)

    def verify(self, raw):
        # The temporary input represents the supplied archive; validation must
        # produce no files and must not consume its shared descriptor offset.
        with TemporaryDirectory() as directory:
            parent = Path(directory)
            source = parent / "sdk.tar"
            source.write_bytes(raw)
            with source.open("rb") as stream:
                stream.seek(5)
                before = os.fstat(stream.fileno())
                subject = sdk.WarmSDK(stream.fileno(), sha256(raw).hexdigest())
                try:
                    with patch.object(Path, "mkdir", side_effect=AssertionError):
                        sdk.validate_sdk_archive(subject, monotonic() + 2)
                finally:
                    self.assertEqual(stream.tell(), 5)
                    self.assertEqual(
                        os.fstat(stream.fileno()).st_mtime_ns, before.st_mtime_ns
                    )
                    self.assertEqual(os.listdir(parent), ["sdk.tar"])

    def test_qualified_inventory_has_no_extraction_or_descriptor_side_effects(self):
        directory = tarfile.TarInfo("node_modules/@opencode/")
        directory.type = tarfile.DIRTYPE
        self.verify(_archive(_inventory(), extra=directory))

    def test_refuses_stale_policy_versions_and_installed_metadata_mismatch(self):
        for location, stale in (
            (_PLUGIN, "2.4.3"),
            (_NESTED + "/cross-spawn", "6.0.7"),
            ("node_modules/cross-spawn", "7.1.0"),
            (_NESTED + "/minimatch", "11.0.25"),
            (_NESTED + "/glob", "14.0.6"),
            (_NESTED + "/tar", "8.0.1"),
        ):
            for source in (
                "package-lock.json",
                "node_modules/.package-lock.json",
                "package.json",
            ):
                with self.subTest(package=location, source=source):
                    files = _inventory()
                    if source == "package.json":
                        name = location + "/package.json"
                        package = json.loads(files[name])
                        package["version"] = stale
                        files[name] = json.dumps(package)
                    else:
                        lock = json.loads(files[source])
                        lock["packages"][location]["version"] = stale
                        files[source] = json.dumps(lock)
                    with self.assertRaises(sdk.ProvisionRefused):
                        self.verify(_archive(files))

    def test_refuses_hidden_packages_and_unrelated_or_ambiguous_archives(self):
        files = _inventory()
        linked = tarfile.TarInfo(_PLUGIN + "/linked")
        linked.type = tarfile.SYMTYPE
        linked.linkname = "package.json"
        pax = tarfile.TarInfo(_PLUGIN + "/pax")
        pax.pax_headers = {"comment": "extended record"}
        duplicate = tarfile.TarInfo(_PLUGIN + "/package.json")
        directory_conflict = tarfile.TarInfo(_PLUGIN + "/dist")
        normal = _archive(files)
        variants = {
            "traversal": _archive({**files, "node_modules/../escape": ""}),
            "unexpected root": _archive({**files, "image.tar": ""}),
            "hidden package": _archive(
                {**files, _NESTED + "/unlisted/package.json": "{}"}
            ),
            "missing installed inventory": _archive(
                {
                    name: value
                    for name, value in files.items()
                    if name != "node_modules/.package-lock.json"
                }
            ),
            "optional package unexpectedly present": _archive(
                {
                    **files,
                    "node_modules/other-platform/payload": "",
                }
            ),
            "symlink": _archive(files, extra=linked),
            "pax header": _archive(files, extra=pax, format=tarfile.PAX_FORMAT),
            "duplicate member": _archive(files, extra=duplicate),
            "file masks directory": _archive(files, extra=directory_conflict),
            "concatenated archive": normal + normal,
            "missing end marker": normal[:512],
        }
        for name, raw in variants.items():
            with self.subTest(name=name), self.assertRaises(sdk.ProvisionRefused):
                self.verify(raw)

    def test_refuses_unrelated_lock_and_duplicate_json_keys(self):
        files = _inventory()
        installed = json.loads(files["node_modules/.package-lock.json"])
        installed["packages"][_PLUGIN]["resolved"] = "file:unrelated.tgz"
        for replacement in (
            json.dumps(installed),
            files["node_modules/.package-lock.json"].replace(
                '"version": "2.4.1"', '"version": "2.4.3", "version": "2.4.1"'
            ),
        ):
            with self.assertRaises(sdk.ProvisionRefused):
                self.verify(
                    _archive({**files, "node_modules/.package-lock.json": replacement})
                )
        locked = json.loads(files["package-lock.json"])
        locked["packages"][_PLUGIN]["resolved"] = "file:unrelated.tgz"
        with self.assertRaises(sdk.ProvisionRefused):
            self.verify(
                _archive(
                    {
                        **files,
                        "package-lock.json": json.dumps(locked),
                        "node_modules/.package-lock.json": json.dumps(installed),
                    }
                )
            )

    def test_omitted_optional_package_cannot_supply_a_structural_parent(self):
        for parent in ("node_modules/cross-spawn", "node_modules/@example/optional"):
            for explicit_directory in (False, True):
                with self.subTest(parent=parent, explicit_directory=explicit_directory):
                    files = _inventory()
                    locked = json.loads(files["package-lock.json"])
                    installed = json.loads(files["node_modules/.package-lock.json"])
                    if parent in installed["packages"]:
                        del installed["packages"][parent]
                        del files[parent + "/package.json"]
                    else:
                        locked["packages"][parent] = {
                            "version": "1.0.0",
                            "resolved": "https://registry.npmjs.org/@example/optional/-/optional-1.0.0.tgz",
                            "integrity": "sha512-" + "A" * 86 + "==",
                        }
                    locked["packages"][parent]["optional"] = True
                    original = _NESTED + "/minimatch"
                    nested = parent + "/node_modules/minimatch"
                    locked["packages"][nested] = locked["packages"].pop(original)
                    installed["packages"][nested] = installed["packages"].pop(original)
                    files[nested + "/package.json"] = files.pop(
                        original + "/package.json"
                    )
                    files["package-lock.json"] = json.dumps(locked)
                    files["node_modules/.package-lock.json"] = json.dumps(installed)
                    directory = tarfile.TarInfo(parent)
                    directory.type = tarfile.DIRTYPE
                    with self.assertRaises(sdk.ProvisionRefused):
                        self.verify(
                            _archive(
                                files, extra=directory if explicit_directory else None
                            )
                        )

    def test_omitted_managed_package_must_be_absent_from_archive(self):
        files = _inventory()
        locked = json.loads(files["package-lock.json"])
        installed = json.loads(files["node_modules/.package-lock.json"])
        location = "node_modules/cross-spawn"
        locked["packages"][location]["optional"] = True
        del installed["packages"][location]
        del files[location + "/package.json"]
        files["package-lock.json"] = json.dumps(locked)
        files["node_modules/.package-lock.json"] = json.dumps(installed)
        self.verify(_archive(files))
        directory = tarfile.TarInfo(location)
        directory.type = tarfile.DIRTYPE
        with self.assertRaises(sdk.ProvisionRefused):
            self.verify(_archive(files, extra=directory))
