import gzip
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import (
    AbstractBasicAuthHandler,
    AbstractDigestAuthHandler,
    ProxyHandler,
)

from test_studio_external_acceptance_contract import _ADMISSION as studio_admission
from test_studio_external_acceptance_contract import report as studio_live_report
from test_studio_workspace_only_acceptance_contract import (
    admission as workspace_only_admission,
)
from test_studio_workspace_only_acceptance_contract import synthetic_records
from tools import check_published_release as published
from tools import check_release
from tools import check_release_artifacts as artifacts
from tools import check_studio_manager_browser_acceptance as studio_oracle
from tools import run_studio_external_acceptance as studio_runner
from tools import studio_external_acceptance_contract as studio_contract
from tools import studio_release


APP = Path(__file__).resolve().parents[1]


class ReleaseArtifactFixture:
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-artifact-gate-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.root = self.work / "source"
        self.root.mkdir()
        self.dist = self.work / "dist"
        self.dist.mkdir()
        self.env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        self.git("init", "--initial-branch=feature/artifact-build")
        self.source = self.root / check_release.SOURCE
        self.source.parent.mkdir(parents=True)
        self.set_channel("stable")
        for count in range(28):
            self.git("commit", "--allow-empty", "-m", f"History {count}")
        self.identity = check_release.validate(self.root)

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            env=self.env,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()

    def set_channel(self, channel):
        self.source.write_text(
            f'VERSION_SERIES = "1.{"7" if channel == "devel" else "6"}"\n'
            f'RELEASE_CHANNEL = "{channel}"\n'
            "VERSION_BASE_COMMIT_COUNT = 29\n"
            # This must never run during archive inspection.
            'raise RuntimeError("Archive source must not execute")\n'
        )
        self.git("add", check_release.SOURCE)
        self.git("commit", "-m", f"Track {channel}")

    def select_channel(self, channel):
        if channel != self.identity["release_channel"]:
            self.set_channel(channel)
        self.identity = check_release.validate(self.root)
        self.clean_dist()

    def clean_dist(self):
        for path in self.dist.iterdir():
            path.unlink()

    def publication(self, *, draft=False, release_id=42):
        branch = check_release.CHANNEL_BRANCHES[self.identity["release_channel"]]
        self.git("update-ref", f"refs/remotes/origin/{branch}", "HEAD")
        self.git("tag", self.identity["tag"])
        release = {
            "id": release_id,
            "tag_name": self.identity["tag"],
            "draft": draft,
            "prerelease": self.identity["release_channel"] == "devel",
            "published_at": None if draft else "2026-11-13T00:00:00Z",
            "assets": [],
        }
        self.identity = check_release.validate(
            self.root,
            publish=True,
            tag=self.identity["tag"],
            release=release,
            allow_draft=draft,
        )
        return release

    def write_archives(self, *, change=None, extra_wheel=(), extra_sdist=()):
        version = self.identity["distribution_version"]
        build = {
            key: self.identity[key]
            for key in ("version", "commit", "commit_count", "dirty", "release_channel")
        }
        metadata = f"Name: oc-box\nVersion: {version}\n\n".encode()
        wheel = {
            "oc_box/build-info.json": json.dumps(
                {**build, "distribution_version": version}
            ).encode(),
            "oc_box/version_info.py": self.source.read_bytes(),
            "oc_box/distribution.json": json.dumps(
                {"installer": "python-package", "name": "oc-box", "version": version}
            ).encode(),
            f"oc_box-{version}.dist-info/METADATA": metadata,
        }
        root = f"oc_box-{version}"
        sdist = {
            root + "/build-info.json": json.dumps(build).encode(),
            root + "/src/oc_box/version_info.py": self.source.read_bytes(),
            root + "/PKG-INFO": metadata,
        }
        if change is not None:
            change(wheel, sdist)
        wheel_path = self.dist / f"oc_box-{version}-py3-none-any.whl"
        sdist_path = self.dist / f"oc_box-{version}.tar.gz"
        with zipfile.ZipFile(
            wheel_path, "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            for name, value in [*wheel.items(), *extra_wheel]:
                archive.writestr(name, value)
        with tarfile.open(sdist_path, "w:gz") as archive:
            for name, value in [*sdist.items(), *extra_sdist]:
                member = (
                    name if isinstance(name, tarfile.TarInfo) else tarfile.TarInfo(name)
                )
                member.size = len(value)
                archive.addfile(member, io.BytesIO(value))
        return wheel_path, sdist_path

    def check(self, **kwargs):
        return artifacts.check(self.root, self.dist, self.identity, **kwargs)

    def mutate_json(self, target, key, value):
        def mutate(wheel, sdist):
            content = wheel if target == "wheel" else sdist
            name = next(name for name in content if name.endswith("/build-info.json"))
            build = json.loads(content[name])
            build[key] = value
            content[name] = json.dumps(build).encode()

        return mutate

    def asset(self, path, **changes):
        return {
            "name": path.name,
            "size": path.stat().st_size,
            "state": "uploaded",
            "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
            # Never follow these even if supplied by the release API.
            "browser_download_url": "https://untrusted.example.invalid/package",
            "url": "https://untrusted.example.invalid/api",
            **changes,
        }


class ReleaseArtifactTests(ReleaseArtifactFixture, unittest.TestCase):
    def test_feature_branch_build_only_checks_both_channels_without_assets_or_network(
        self,
    ):
        for channel in ("stable", "devel"):
            with self.subTest(channel=channel):
                self.select_channel(channel)
                paths = self.write_archives()
                with patch.object(
                    artifacts, "build_opener", side_effect=AssertionError
                ):
                    digests = self.check()
                self.assertEqual(set(digests), {path.name for path in paths})
                self.assertFalse(self.identity["publish_validated"])
                self.assertIs(self.identity["dirty"], False)
                artifacts.write_bundle(self.dist, self.identity, digests)
                self.assertEqual(
                    json.loads((self.dist / artifacts.IDENTITY_NAME).read_text()),
                    self.identity,
                )
                lines = (self.dist / artifacts.CHECKSUM_NAME).read_text().splitlines()
                self.assertEqual(len(lines), 3)
                for line in lines:
                    digest, name = line.split("  ")
                    self.assertEqual(
                        digest,
                        hashlib.sha256((self.dist / name).read_bytes()).hexdigest(),
                    )

    def test_both_channels_initial_releases_allow_no_assets_and_compare_existing_bytes(
        self,
    ):
        for channel in ("stable", "devel"):
            with self.subTest(channel=channel):
                self.select_channel(channel)
                release = self.publication()
                paths = self.write_archives()
                with patch.object(
                    artifacts, "build_opener", side_effect=AssertionError
                ):
                    self.check(release=release)
                    for subset in (paths[:1], paths[1:], paths):
                        release["assets"] = [self.asset(path) for path in subset]
                        self.check(release=release)

    def test_both_channels_wheel_and_sdist_embedded_identity_negative_matrix(self):
        for channel in ("stable", "devel"):
            self.select_channel(channel)
            changes = (
                ("commit", "f" * 40),
                ("commit", None),
                ("commit_count", self.identity["commit_count"] + 1),
                ("commit_count", True),
                ("release_channel", "devel" if channel == "stable" else "stable"),
                ("version", self.identity["version"] + ".dirty"),
                ("version", self.identity["distribution_version"] + "+gfffffff"),
                ("distribution_version", "1.6.999"),
                ("dirty", True),
                ("dirty", 0),
            )
            for target in ("wheel", "sdist"):
                for key, value in changes:
                    with self.subTest(
                        channel=channel, target=target, key=key, value=value
                    ):
                        self.write_archives(change=self.mutate_json(target, key, value))
                        with self.assertRaisesRegex(ValueError, "Embedded"):
                            self.check()

    def test_both_channels_package_public_version_source_and_ownership_negative_matrix(
        self,
    ):
        for channel in ("stable", "devel"):
            self.select_channel(channel)
            for target in ("wheel", "sdist"):
                for kind in ("public", "duplicate-public", "name", "source", "channel"):
                    with self.subTest(channel=channel, target=target, kind=kind):

                        def mutate(
                            wheel, sdist, target=target, kind=kind, channel=channel
                        ):
                            content = wheel if target == "wheel" else sdist
                            if kind in ("public", "duplicate-public", "name"):
                                name = next(
                                    name
                                    for name in content
                                    if name.endswith(("/METADATA", "/PKG-INFO"))
                                )
                                content[name] = {
                                    "public": b"Name: oc-box\nVersion: 1.6.999\n\n",
                                    "duplicate-public": content[name].rstrip(b"\n")
                                    + b"\nVersion: 1.6.999\n\n",
                                    "name": b"Name: different-project\nVersion: 1.6.0\n\n",
                                }[kind]
                            else:
                                name = next(
                                    name
                                    for name in content
                                    if name.endswith("/version_info.py")
                                )
                                content[name] += b"\n# modified source\n"
                                if kind == "channel":
                                    content[name] = content[name].replace(
                                        f'RELEASE_CHANNEL = "{channel}"'.encode(),
                                        b'RELEASE_CHANNEL = "other"',
                                    )

                        self.write_archives(change=mutate)
                        with self.assertRaisesRegex(ValueError, "metadata|source"):
                            self.check()
            self.write_archives(
                change=lambda wheel, _sdist: wheel.update(
                    {"oc_box/distribution.json": b'{"installer":"github"}'}
                )
            )
            with self.assertRaisesRegex(ValueError, "ownership"):
                self.check()

    def test_postvalidation_dirty_source_staged_and_untracked_changes_refused(self):
        self.write_archives()
        original = self.source.read_bytes()
        self.source.write_bytes(original + b"\n# dirty after build\n")
        with self.assertRaisesRegex(ValueError, "clean"):
            self.check()
        self.git("add", check_release.SOURCE)
        with self.assertRaisesRegex(ValueError, "clean"):
            self.check()
        self.git("commit", "-m", "New source")
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.check()
        self.identity = check_release.validate(self.root)
        self.write_archives()
        (self.root / "unexpected.txt").write_text("untracked after build")
        with self.assertRaisesRegex(ValueError, "clean"):
            self.check()

    def test_postvalidation_clean_head_and_channel_changes_refused(self):
        self.write_archives()
        self.git("commit", "--allow-empty", "-m", "Different clean HEAD")
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.check()
        self.set_channel("devel")
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.check()

    def test_assume_unchanged_version_source_is_not_a_clean_source_substitute(self):
        self.git("update-index", "--assume-unchanged", check_release.SOURCE)
        self.source.write_text(self.source.read_text() + "# hidden dirty source\n")
        self.assertEqual(self.git("status", "--porcelain"), "")
        with self.assertRaisesRegex(ValueError, "committed source"):
            check_release.validate(self.root)

    def test_source_and_archive_mutations_during_asset_checks_are_rechecked(self):
        release = self.publication()
        paths = self.write_archives()
        release["assets"] = [self.asset(paths[0], digest=None)]

        def dirty_source(*_args):
            self.source.write_text(self.source.read_text() + "# late dirty\n")
            return hashlib.sha256(paths[0].read_bytes()).hexdigest()

        with self.assertRaisesRegex(ValueError, "clean"):
            self.check(release=release, downloader=dirty_source)
        # Restore only this fixture's own synthetic change.
        self.source.write_bytes(
            self.git("show", "HEAD:" + check_release.SOURCE).encode() + b"\n"
        )

        def changed_archive(*_args):
            digest = hashlib.sha256(paths[0].read_bytes()).hexdigest()
            paths[1].write_bytes(paths[1].read_bytes() + b"changed")
            return digest

        with self.assertRaisesRegex(ValueError, "archives changed"):
            self.check(release=release, downloader=changed_archive)

    def test_wrong_extra_missing_and_symlink_archive_names_refused(self):
        for target in ("wheel", "sdist"):
            for operation in ("wrong-name", "extra", "missing", "symlink"):
                with self.subTest(target=target, operation=operation):
                    self.clean_dist()
                    paths = self.write_archives()
                    path = paths[0 if target == "wheel" else 1]
                    suffix = ".whl" if target == "wheel" else ".tar.gz"
                    if operation == "wrong-name":
                        path.rename(self.dist / ("oc_box-1.6.999" + suffix))
                    elif operation == "extra":
                        (self.dist / ("unexpected" + suffix)).write_bytes(
                            path.read_bytes()
                        )
                    elif operation == "missing":
                        path.unlink()
                    else:
                        outside = self.work / ("outside" + suffix)
                        outside.write_bytes(path.read_bytes())
                        path.unlink()
                        path.symlink_to(outside)
                    with self.assertRaisesRegex(ValueError, "filenames|regular"):
                        self.check()

    def test_malicious_member_path_duplicate_and_link_matrix(self):
        for target in ("wheel", "sdist"):
            for name in (
                "../escape",
                "/absolute",
                "root/../escape",
                "root\\escape",
                "root//escape",
            ):
                with self.subTest(target=target, name=name):
                    extras = {"extra_" + target: [(name, b"untrusted")]}
                    self.write_archives(**extras)
                    with self.assertRaisesRegex(ValueError, "Unsafe"):
                        self.check()
        version = self.identity["distribution_version"]
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
            with self.subTest(tar_type=kind):
                link = tarfile.TarInfo(f"oc_box-{version}/link")
                link.type = kind
                link.linkname = "/outside"
                self.write_archives(extra_sdist=[(link, b"")])
                with self.assertRaisesRegex(ValueError, "special"):
                    self.check()
        link = zipfile.ZipInfo("oc_box/link")
        link.create_system = 3
        link.external_attr = 0o120777 << 16
        self.write_archives(extra_wheel=[(link, b"/outside")])
        with self.assertRaisesRegex(ValueError, "special"):
            self.check()
        self.write_archives(extra_sdist=[(f"oc_box-{version}/build-info.json", b"{}")])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.check()
        with self.assertWarns(UserWarning):
            self.write_archives(extra_wheel=[("oc_box/build-info.json", b"{}")])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.check()
        self.assertFalse((self.work / "escape").exists())

    def test_metadata_size_duplicate_json_and_archive_inventory_bounds(self):
        for target in ("wheel", "sdist"):
            for content in (
                b"x" * (artifacts.MAX_METADATA + 1),
                b'{"commit":"first","commit":"second"}',
                b'{"dirty":NaN}',
            ):
                with self.subTest(target=target, content_size=len(content)):

                    def mutate(wheel, sdist, target=target, content=content):
                        entries = wheel if target == "wheel" else sdist
                        name = next(
                            name
                            for name in entries
                            if name.endswith("/build-info.json")
                        )
                        entries[name] = content

                    self.write_archives(change=mutate)
                    with self.assertRaises(ValueError):
                        self.check()
        self.write_archives()
        for bound, limit in (
            ("MAX_ARCHIVE", 1),
            ("MAX_MEMBERS", 1),
            ("MAX_EXPANDED", 1),
        ):
            with (
                self.subTest(bound=bound),
                patch.object(artifacts, bound, limit),
                self.assertRaises(ValueError),
            ):
                self.check()
        paths = self.write_archives()
        # Huge declared tar member without allocating/expanding its body.
        member = tarfile.TarInfo(
            "oc_box-" + self.identity["distribution_version"] + "/bomb"
        )
        member.size = artifacts.MAX_EXPANDED + 1
        with gzip.open(paths[1], "wb") as stream:
            stream.write(member.tobuf())
        with self.assertRaisesRegex(ValueError, "size bound"):
            self.check()

    def test_zip64_directory_cannot_override_preflight_bounds(self):
        for comment_size in (0, 65535):
            with self.subTest(comment_size=comment_size):
                paths = self.write_archives()
                raw = paths[0].read_bytes()
                offset = raw.rfind(b"PK\x05\x06")
                locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, 0, 1)
                end = bytearray(raw[offset:])
                struct.pack_into("<H", end, 20, comment_size)
                paths[0].write_bytes(raw[:offset] + locator + end + b"x" * comment_size)
                with (
                    patch.object(
                        artifacts.zipfile, "ZipFile", side_effect=AssertionError
                    ),
                    self.assertRaisesRegex(ValueError, "bounds"),
                ):
                    self.check()

    def test_both_channels_existing_asset_wrong_checksum_name_state_size_and_digest_matrix(
        self,
    ):
        for channel in ("stable", "devel"):
            self.select_channel(channel)
            release = self.publication()
            paths = self.write_archives()
            for path in paths:
                changes = (
                    {"digest": "sha256:" + "0" * 64},
                    {"digest": "sha512:" + "0" * 128},
                    {"digest": "sha256:not-a-hash"},
                    {"digest": 1},
                    {"name": path.name.replace("oc_box-", "oc-box-")},
                    {"name": "../" + path.name},
                    {
                        "name": path.name.replace(
                            self.identity["distribution_version"], "1.6.999"
                        )
                    },
                    {"state": "new"},
                    {"size": path.stat().st_size + 1},
                    {"size": True},
                )
                for change in changes:
                    with self.subTest(channel=channel, name=path.name, change=change):
                        release["assets"] = [self.asset(path, **change)]
                        with self.assertRaises(ValueError):
                            self.check(
                                release=release,
                                downloader=lambda *_: self.fail("unexpected download"),
                            )
                release["assets"] = [self.asset(path), self.asset(path)]
                with self.assertRaisesRegex(ValueError, "duplicate"):
                    self.check(release=release)

    def test_missing_digests_download_only_validated_selectors_and_must_match_exact_bytes(
        self,
    ):
        release = self.publication()
        paths = self.write_archives()
        for missing in (None, ""):
            for path in paths:
                with self.subTest(missing=missing, name=path.name):
                    release["assets"] = [self.asset(path, digest=missing)]
                    observed = []

                    def download(tag, name, size, observed=observed, path=path):
                        observed.append((tag, name, size))
                        return hashlib.sha256(path.read_bytes()).hexdigest()

                    self.check(release=release, downloader=download)
                    self.assertEqual(
                        observed,
                        [(self.identity["tag"], path.name, path.stat().st_size)],
                    )
                    with self.assertRaisesRegex(ValueError, "checksum"):
                        self.check(release=release, downloader=lambda *_: "0" * 64)
        for inventory in (None, {}, [None], [{"name": None}]):
            with self.subTest(inventory=inventory):
                release["assets"] = inventory
                with self.assertRaises(ValueError):
                    self.check(release=release)

    def test_build_only_rejects_release_inventory_and_invalid_saved_identity(self):
        self.write_archives()
        with self.assertRaisesRegex(ValueError, "Build-only"):
            self.check(release={"assets": []})
        with self.assertRaisesRegex(ValueError, "Build-only"):
            self.check(allow_draft=True)
        for identity in (
            None,
            {},
            {**self.identity, "publish_validated": 1},
            {**self.identity, "dirty": True},
        ):
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                artifacts.check(self.root, self.dist, identity)

    def studio_result(self, wheel, sdist):
        source = {
            key: self.identity[key]
            for key in ("commit", "version", "release_channel", "dirty")
        }
        live = studio_live_report()
        for case in live["cases"][:2]:
            manager = case["manager"]
            manager["fixture"]["source"] = source["commit"]
            manager["observation"] = {
                "binding": dict(manager["fixture"]),
                "checks": dict.fromkeys(studio_oracle.CHECKS, "VERIFIED"),
            }
        admission = live["admission_sha256"]
        observations, complete = studio_contract.observations(
            json.dumps(live).encode(),
            {**studio_admission, "source": source},
            admission,
            studio_oracle,
        )
        self.assertTrue(complete)
        return {
            "format": studio_contract.FINAL_FORMAT,
            "verdict": "PASS",
            "external_acceptance_established": True,
            "source": source,
            "runner": {
                "commit": "a" * 40,
                "sha256": {
                    f"tools/{name}": "e" * 64
                    for name in (
                        "run_studio_external_acceptance.py",
                        studio_runner._PREREQUISITE,
                        studio_runner._HISTORY,
                        studio_runner._CONTRACT,
                        studio_runner._SECURITY,
                    )
                },
            },
            "checks": {
                **dict.fromkeys(
                    (
                        "source_channel_identity",
                        "build_only_wheel_and_sdist",
                        "security_evidence_policy",
                        "wheel_matches_source_and_noneditable_install",
                        "manuals_and_completion",
                        *studio_runner._NATIVE_TESTS,
                    ),
                    "passed",
                ),
                "source_regressions": {"ran": 12, "skipped": 1},
            },
            "artifacts": {
                "commit": source["commit"],
                "release_channel": source["release_channel"],
                "wheel_sha256": artifacts.file_digest(wheel)[0],
                "sdist_sha256": artifacts.file_digest(sdist)[0],
            },
            "exercise_exit": 0,
            "exercise_cancelled": False,
            "admission_sha256": admission,
            "security": {
                "manifest_sha256": "b" * 64,
                "policy": dict.fromkeys(studio_runner._SCANS, "passed"),
            },
            "observations": observations,
        }

    def write_studio_result(self, value):
        result = self.work / "private-result.json"
        result.touch(mode=0o600)
        raw = (json.dumps(value, sort_keys=True) + "\n").encode()
        result.write_bytes(raw)
        return result, hashlib.sha256(raw).hexdigest()

    def studio_workspace_only_result(
        self, wheel, sdist, *, profile=studio_contract.WORKSPACE_ONLY_PROFILE
    ):
        result = self.studio_result(wheel, sdist)
        admission = {**workspace_only_admission(profile), "source": result["source"]}
        live = synthetic_records(admission)
        for case in live["cases"]:
            manager = case.get("manager")
            if manager is None:
                continue
            manager["fixture"]["source"] = result["source"]["commit"]
            manager["observation"]["binding"]["source"] = result["source"]["commit"]
        admission_digest = live["admission_sha256"]
        observations, complete = studio_contract.workspace_only_observations(
            json.dumps(live).encode(),
            admission,
            admission_digest,
            studio_oracle,
            profile=profile,
        )
        self.assertTrue(complete)
        return {
            **result,
            "format": studio_contract.WORKSPACE_ONLY_FORMATS[profile]["result"],
            "profile": profile,
            "admission_sha256": admission_digest,
            "observations": observations,
        }

    def select_studio_profile(self, profile):
        policy = self.root / check_release.STUDIO_POLICY
        policy.parent.mkdir(exist_ok=True)
        policy.write_text(profile + "\n")
        self.git("add", check_release.STUDIO_POLICY)
        self.git("commit", "-m", "Select Studio publication")
        self.identity = check_release.validate(self.root)

    def test_studio_handoff_uses_owner_approval_and_rechecks_actual_bytes(self):
        self.check_studio_handoff("studio-v1")

    def test_workspace_only_handoff_binds_profile_and_rechecks_actual_bytes(self):
        self.check_studio_handoff(studio_contract.WORKSPACE_ONLY_PROFILE)

    def test_workspace_only_v2_handoff_binds_profile_and_rechecks_actual_bytes(self):
        self.check_studio_handoff(studio_contract.WORKSPACE_ONLY_V2_PROFILE)

    def test_workspace_only_v2_brave_handoff_binds_profile_and_rechecks_actual_bytes(
        self,
    ):
        self.check_studio_handoff(studio_contract.WORKSPACE_ONLY_V2_BRAVE_PROFILE)

    def check_studio_handoff(self, profile):
        self.select_studio_profile(profile)
        workspace_only = profile in check_release.STUDIO_WORKSPACE_ONLY_PROFILES
        profile_fields = {"profile": profile} if workspace_only else {}
        if workspace_only:
            self.assertEqual(self.identity["studio_profile"], profile)
        else:
            self.assertNotIn("studio_profile", self.identity)
        pair = self.write_archives()
        reports = {
            check_release.STUDIO_V5_PROFILE: self.studio_result(*pair),
            **{
                candidate: self.studio_workspace_only_result(*pair, profile=candidate)
                for candidate in check_release.STUDIO_WORKSPACE_ONLY_PROFILES
            },
        }
        report = reports.pop(profile)
        identity_path = self.work / "identity.json"
        identity_path.write_text(json.dumps(self.identity))
        stage = self.work / "staged"

        def arguments(directory):
            return [
                "--root",
                str(self.root),
                str(directory),
                "--identity",
                str(identity_path),
            ]

        def approve(value):
            path, digest = self.write_studio_result(value)
            with (
                redirect_stdout(output := io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                studio_release.main(
                    [
                        *arguments(self.dist),
                        "approve",
                        "--studio-result",
                        str(path),
                        "--expect-studio-result-sha256",
                        digest,
                        "--expect-studio-runner-commit",
                        value["runner"]["commit"],
                    ]
                )
            return output.getvalue(), digest

        for other_profile, other in reports.items():
            with (
                self.subTest(other=other_profile),
                self.assertRaises(SystemExit) as error,
            ):
                approve(other)
            self.assertEqual(error.exception.code, 1)
        output, digest = approve(report)
        approval = {
            **{
                key: self.identity[key]
                for key in ("tag", "commit", "version", "release_channel")
            },
            "result_sha256": digest,
            "runner_commit": report["runner"]["commit"],
            "wheel_sha256": report["artifacts"]["wheel_sha256"],
            "sdist_sha256": report["artifacts"]["sdist_sha256"],
            **profile_fields,
        }
        canonical = json.dumps(approval, sort_keys=True, separators=(",", ":"))
        self.assertEqual(output, canonical + "\n")

        release = self.publication()
        release.update(immutable=True, assets=[self.asset(p) for p in pair])
        identity_path.write_text(json.dumps(self.identity))
        release_path = self.work / "release.json"
        release_path.write_text(json.dumps(release))
        with self.assertRaisesRegex(ValueError, "requires reviewed acceptance"):
            self.check(release=release)

        def invoke(mode, pins, expected="", directory=stage):
            with (
                patch.dict(
                    os.environ,
                    {
                        "STUDIO_RELEASE_APPROVAL": pins,
                        "VERIFIED_STUDIO_APPROVAL_SHA256": expected,
                    },
                ),
                redirect_stdout(output := io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                studio_release.main(
                    [*arguments(directory), mode, "--release-json", str(release_path)]
                )
            return output.getvalue().strip()

        good = json.dumps(
            approval
        )  # Approval digest is canonical, not input whitespace.
        wrong_profile = {
            **approval,
            "profile": (
                studio_contract.WORKSPACE_ONLY_PROFILE
                if profile == studio_contract.WORKSPACE_ONLY_V2_PROFILE
                else studio_contract.WORKSPACE_ONLY_V2_PROFILE
            ),
        }
        invalid_pins = [
            "",
            json.dumps({**approval, "result_sha256": ""}),
            json.dumps({**approval, "runner_commit": ""}),
            json.dumps({**approval, "tag": "v1.0.0"}),
            json.dumps({**approval, "commit": "f" * 40}),
            json.dumps({**approval, "version": "1.0.0"}),
            json.dumps({**approval, "release_channel": "devel"}),
            json.dumps({**approval, "unexpected": True}),
            json.dumps(wrong_profile),
        ]
        if workspace_only:
            missing_profile = dict(approval)
            del missing_profile["profile"]
            invalid_pins.append(json.dumps(missing_profile))
        for pins in invalid_pins:
            with (
                self.subTest(pins=pins),
                patch.object(artifacts, "download_digest", side_effect=AssertionError),
                self.assertRaises(SystemExit),
            ):
                invoke("stage", pins)
            self.assertFalse(stage.exists())
        for metadata in (
            {**release, "immutable": None},
            {**release, "assets": release["assets"][:1]},
        ):
            release_path.write_text(json.dumps(metadata))
            with self.assertRaises(SystemExit):
                invoke("stage", good)
            self.assertFalse(stage.exists())
        release_path.write_text(json.dumps(release))

        packages = {p.name: p.read_bytes() for p in pair}

        def download(tag, name, size, *, destination):
            self.assertEqual(tag, self.identity["tag"])
            data = packages[name]
            self.assertEqual(size, len(data))
            destination.write(data)
            return hashlib.sha256(data).hexdigest()

        wrong_name = pair[0].name
        accepted = packages[wrong_name]
        packages[wrong_name] = b"x" + accepted[1:]
        with (
            patch.object(artifacts, "download_digest", side_effect=download),
            self.assertRaises(SystemExit),
        ):
            invoke("stage", good, directory=self.work / "bad-stage")
        packages[wrong_name] = accepted
        with patch.object(artifacts, "download_digest", side_effect=download) as fetch:
            invoke("stage", good)
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual({p.name: p.read_bytes() for p in stage.iterdir()}, packages)
        with self.assertRaises(SystemExit):
            invoke("bundle", json.dumps(wrong_profile))
        fingerprint = invoke("bundle", good)
        self.assertEqual(
            fingerprint, hashlib.sha256(canonical.encode("ascii")).hexdigest()
        )
        self.assertEqual(
            (stage / artifacts.IDENTITY_NAME).read_bytes(),
            (json.dumps(self.identity, sort_keys=True, indent=2) + "\n").encode(),
        )
        for field in ("result_sha256", "runner_commit"):
            with self.subTest(field=field), self.assertRaises(SystemExit):
                replacement = "d" * len(approval[field])
                invoke(
                    "recheck", json.dumps({**approval, field: replacement}), fingerprint
                )
        for name in (artifacts.IDENTITY_NAME, artifacts.CHECKSUM_NAME):
            (stage / name).unlink()  # The existing transfer copies only distributions.
        with self.assertRaises(SystemExit):
            invoke("recheck", json.dumps(wrong_profile), fingerprint)
        invoke("recheck", good, fingerprint)
        if workspace_only:
            stripped = dict(self.identity)
            del stripped["studio_profile"]
            identity_path.write_text(json.dumps(stripped))
            with self.assertRaises(SystemExit):
                invoke("recheck", good, fingerprint)
            identity_path.write_text(json.dumps(self.identity))
        release_path.write_text(json.dumps({**release, "immutable": False}))
        with self.assertRaises(SystemExit):
            invoke("recheck", good, fingerprint)
        release_path.write_text(json.dumps(release))
        # A consistent alternative bundle (including fresh checksums) is not approval.
        wrong = stage / pair[0].name
        wrong.write_bytes(wrong.read_bytes() + b"alternate")
        artifacts.write_bundle(
            stage,
            self.identity,
            {p.name: artifacts.file_digest(stage / p.name) for p in pair},
        )
        for name in (artifacts.IDENTITY_NAME, artifacts.CHECKSUM_NAME):
            (stage / name).unlink()
        with self.assertRaises(SystemExit):
            invoke("recheck", good, fingerprint)

    def test_candidate_routes_only_tracked_studio_policy_without_fallback(self):
        workflow = (APP / ".github/workflows/publish.yml").read_text()
        section = workflow.split("name: Pin the release or preflight candidate", 1)[1]
        script = textwrap.dedent(
            section.split("run: |\n", 1)[1].split("\n  publication_status:\n", 1)[0]
        )
        (self.root / "tools").mkdir()
        shutil.copyfile(
            APP / "tools/check_release.py", self.root / "tools/check_release.py"
        )
        policy = self.root / check_release.STUDIO_POLICY
        policy.parent.mkdir()
        policy.write_text(studio_contract.WORKSPACE_ONLY_PROFILE + "\n")
        output = self.work / "outputs"
        for index, profile in enumerate(
            (
                None,
                "studio-v1",
                *check_release.STUDIO_WORKSPACE_ONLY_PROFILES,
                "unknown",
            )
        ):
            if profile is not None:
                policy.write_text(profile + "\n")
                self.git("add", check_release.STUDIO_POLICY)
                self.git("commit", "-m", "Select Studio publication")
            commit = self.git("rev-parse", "HEAD")
            tag = f"v1.6.{index}"
            self.git("tag", tag)
            for event, publish, expected in (
                ("release", True, "hold" if profile else "legacy"),
                ("workflow_dispatch", True, "studio" if profile else "legacy"),
                ("workflow_dispatch", False, "preflight"),
            ):
                output.write_text("")
                run = subprocess.run(
                    ["bash", "-e", "-c", script],
                    cwd=self.root,
                    env={
                        **self.env,
                        "EVENT": event,
                        "EVENT_SHA": commit,
                        "EVENT_REF": "refs/heads/master",
                        "RELEASE_TAG": tag,
                        "PUBLISH_REQUESTED": str(publish).lower(),
                        "GITHUB_OUTPUT": str(output),
                        "GITHUB_STEP_SUMMARY": str(self.work / "summary"),
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if profile == "unknown":
                    self.assertEqual(run.returncode, 1)
                    self.assertEqual(output.read_text(), "")
                else:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertIn(f"route={expected}\n", output.read_text())

    def test_studio_release_binds_exact_pair_to_a_complete_reviewed_v5_result(self):
        wheel, sdist = self.write_archives()
        report = self.studio_result(wheel, sdist)
        runner = report["runner"]["commit"]
        result, digest = self.write_studio_result(report)
        accepted = artifacts.read_reviewed_studio_result(result, digest, runner)
        self.assertEqual(
            self.check(studio_acceptance=accepted).keys(), {wheel.name, sdist.name}
        )
        cases = ("observations", "cases")
        primary = (*cases, 0, "send_attempts", "primary")
        for field, value in (
            (("verdict",), "INCOMPLETE"),
            (("format",), "oc-box-installed-studio-external-result-v4"),
            (("exercise_exit",), False),
            (("boundary",), "live-observations"),
            (("runner", "sha256"), {"fixture.py": "e" * 64}),
            (("security",), {}),
            (("security", "policy", "pip-audit.json"), "blocked"),
            (("checks", "source_regressions"), {"ran": 12, "skipped": 12}),
            (("checks", "native-studio-history"), "failed"),
            (("observations", "admission_sha256"), "d" * 64),
            (cases, [{"name": name} for name in studio_contract.CASES]),
            ((*cases, 0, "provider_requests"), 0),
            ((*cases, 0, "manager", "terminal-exact-detach-reattach"), "NOT_RUN"),
            (
                (*cases, 1, "store_sha256"),
                report["observations"]["cases"][0]["store_sha256"],
            ),
            ((*cases, 2, "owner_exits", "owner"), -2),
            ((*primary, "views", "chat"), False),
            ((*primary, "provider_requests"), True),
            ((*primary, "provider_receipt_fresh"), 1),
            (
                (*primary, "gesture"),
                {
                    "source": "operator-observed",
                    "fallback_reason": "delivery-protocol-unsupported",
                    "fixture_receipt_matches": True,
                },
            ),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                variant = deepcopy(report)
                target = variant
                for key in field[:-1]:
                    target = target[key]
                target[field[-1]] = value
                changed_path, changed_digest = self.write_studio_result(variant)
                artifacts.read_reviewed_studio_result(
                    changed_path, changed_digest, runner
                )
        with self.assertRaises(ValueError):
            artifacts.read_reviewed_studio_result(result, digest, runner)
        self.write_studio_result(report)
        with self.assertRaises(ValueError):
            artifacts.read_reviewed_studio_result(result, digest, "c" * 40)

        for key in ("wheel_sha256", "sdist_sha256"):
            changed = {"artifacts": {**accepted["artifacts"], key: "d" * 64}}
            with (
                self.subTest(artifact=key),
                self.assertRaisesRegex(ValueError, "accepted Studio pair"),
            ):
                self.check(studio_acceptance={**accepted, **changed})
        with self.assertRaisesRegex(ValueError, "source or channel"):
            changed_source = {**accepted["source"], "release_channel": "devel"}
            self.check(studio_acceptance={**accepted, "source": changed_source})

    def test_cli_studio_checks_pair_and_keeps_private_evidence_out_of_outputs(self):
        self.check_cli_studio_result()

    def test_workspace_only_artifact_cli_checks_pair_and_requires_review_for_publish(
        self,
    ):
        self.check_cli_studio_result(profile=studio_contract.WORKSPACE_ONLY_PROFILE)

    def test_workspace_only_v2_artifact_cli_checks_pair_and_requires_review_for_publish(
        self,
    ):
        self.check_cli_studio_result(profile=studio_contract.WORKSPACE_ONLY_V2_PROFILE)

    def test_workspace_only_v2_final_result_requires_exact_deferred_and_later_owner_proof(
        self,
    ):
        profile = studio_contract.WORKSPACE_ONLY_V2_PROFILE
        self.select_studio_profile(profile)
        report = self.studio_workspace_only_result(
            *self.write_archives(), profile=profile
        )
        for path, replacement in (
            (("format",), studio_contract.WORKSPACE_ONLY_FINAL_FORMAT),
            (("observations", "format"), studio_contract.WORKSPACE_ONLY_LIVE_FORMAT),
            (
                (
                    "observations",
                    "cases",
                    0,
                    "deferred_session_merge",
                    "host_mirror_unchanged",
                ),
                1,
            ),
            (("observations", "cases", 0, "repeat_owner", "fresh_owner"), False),
            (
                (
                    "observations",
                    "cases",
                    1,
                    "deferred_session_merge",
                    "forged_proposal_refused_before_dispatch",
                ),
                None,
            ),
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                variant = deepcopy(report)
                target = variant
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = replacement
                result, digest = self.write_studio_result(variant)
                artifacts.read_reviewed_studio_result(
                    result, digest, report["runner"]["commit"], profile=profile
                )

    def check_cli_studio_result(self, *, profile=None):
        if profile is not None:
            self.select_studio_profile(profile)
        wheel, sdist = self.write_archives()
        report = (
            self.studio_result(wheel, sdist)
            if profile is None
            else self.studio_workspace_only_result(wheel, sdist, profile=profile)
        )
        result_path, digest = self.write_studio_result(report)
        raw = result_path.read_bytes()
        runner = report["runner"]["commit"]
        identity_path = self.work / "identity.json"
        release_path = self.work / "release.json"
        command = [
            sys.executable,
            "-B",
            str(APP / "tools/check_release_artifacts.py"),
            str(self.dist),
            "--root",
            str(self.root),
            "--identity",
            str(identity_path),
        ]
        result_args = ("--studio-result", str(result_path))
        digest_flag = "--expect-studio-result-sha256"
        runner_args = ("--expect-studio-runner-commit", runner)
        studio_flags = (result_args, (digest_flag, digest), runner_args)
        studio_args = [arg for option in studio_flags for arg in option]
        package_digests = {
            path.name: artifacts.file_digest(path)[0] for path in (wheel, sdist)
        }
        bundle_identity = self.dist / artifacts.IDENTITY_NAME
        bundle_checksums = self.dist / artifacts.CHECKSUM_NAME

        def invoke(*args):
            invocation = subprocess.run(
                [*command, *args],
                env=self.env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            for value in (str(result_path), digest, runner, report["admission_sha256"]):
                self.assertNotIn(value, invocation.stdout + invocation.stderr)
            return invocation

        def verify_and_clear_bundle():
            self.assertEqual(
                {path.name for path in self.dist.iterdir()},
                {*package_digests, bundle_identity.name, bundle_checksums.name},
            )
            identity = bundle_identity.read_bytes()
            self.assertEqual(json.loads(identity), self.identity)
            checksums = {
                **package_digests,
                bundle_identity.name: hashlib.sha256(identity).hexdigest(),
            }
            self.assertEqual(
                bundle_checksums.read_text(),
                "".join(f"{sha}  {name}\n" for name, sha in sorted(checksums.items())),
            )
            self.assertEqual(result_path.read_bytes(), raw)
            bundle_identity.unlink()
            bundle_checksums.unlink()

        identity_path.write_text(json.dumps(self.identity))
        for missing in studio_flags:
            with self.subTest(missing=missing[0]):
                partial = [
                    arg
                    for option in studio_flags
                    if option != missing
                    for arg in option
                ]
                invocation = invoke(*partial)
                self.assertEqual(invocation.returncode, 2)
                self.assertIn("expected runner commit together", invocation.stderr)
                self.assertFalse(bundle_identity.exists() or bundle_checksums.exists())

        invocation = invoke(*studio_args)
        self.assertEqual(invocation.returncode, 0, invocation.stderr)
        self.assertIn("match the reviewed frozen Studio result", invocation.stdout)
        verify_and_clear_bundle()

        malformed = deepcopy(report)
        private_marker = "synthetic-raw-evidence-not-for-output"
        malformed["observations"]["cases"][0]["raw_evidence"] = private_marker
        _, malformed_digest = self.write_studio_result(malformed)
        invocation = invoke(*result_args, digest_flag, malformed_digest, *runner_args)
        self.assertEqual(invocation.returncode, 1)
        self.assertIn("validation refused", invocation.stderr)
        self.assertNotIn(private_marker, invocation.stdout + invocation.stderr)
        self.assertNotIn(malformed_digest, invocation.stdout + invocation.stderr)
        self.assertFalse(bundle_identity.exists() or bundle_checksums.exists())
        self.write_studio_result(report)

        release = self.publication()
        identity_path.write_text(json.dumps(self.identity))
        release_args = ("--release-json", str(release_path))
        release_path.write_text(json.dumps(release))
        invocation = invoke(*release_args)
        if profile is None:
            # Legacy initial release is asset-free.
            self.assertEqual(invocation.returncode, 0, invocation.stderr)
            verify_and_clear_bundle()
        else:
            self.assertEqual(invocation.returncode, 1)
            self.assertFalse(bundle_identity.exists() or bundle_checksums.exists())
        for paths in ((), (wheel,), (sdist,), (wheel, sdist)):
            with self.subTest(assets=[path.name for path in paths]):
                release["assets"] = [self.asset(path) for path in paths]
                release_path.write_text(json.dumps(release))
                invocation = invoke(*studio_args, *release_args)
                if len(paths) == 2:
                    self.assertEqual(invocation.returncode, 0, invocation.stderr)
                    verify_and_clear_bundle()
                else:
                    self.assertEqual(invocation.returncode, 1)
                    self.assertIn("validation refused", invocation.stderr)
                    self.assertFalse(
                        bundle_identity.exists() or bundle_checksums.exists()
                    )

    def test_draft_release_accepts_empty_or_digest_verified_assets_and_refuses_missing_digests(
        self,
    ):
        for channel in ("stable", "devel"):
            with self.subTest(channel=channel):
                self.select_channel(channel)
                release = self.publication(draft=True, release_id=88)
                paths = self.write_archives()
                # Default allow_draft=False refuses draft releases.
                with self.assertRaisesRegex(ValueError, "tag/draft state"):
                    self.check(release=release)
                # Fresh draft (empty assets) and matching sha256 assets succeed offline.
                with patch.object(
                    artifacts, "build_opener", side_effect=AssertionError
                ):
                    self.check(release=release, allow_draft=True)
                    for subset in (paths[:1], paths[1:], paths):
                        release["assets"] = [self.asset(path) for path in subset]
                        self.check(release=release, allow_draft=True)
                # Missing/empty digest on a draft package asset refuses without attempting download.
                for missing in (None, ""):
                    for path in paths:
                        with self.subTest(missing=missing, name=path.name):
                            release["assets"] = [self.asset(path, digest=missing)]
                            with self.assertRaisesRegex(
                                ValueError,
                                "Draft GitHub package asset requires a sha256 digest",
                            ):
                                self.check(
                                    release=release,
                                    allow_draft=True,
                                    downloader=lambda *_: self.fail(
                                        "unexpected anonymous draft download"
                                    ),
                                )
        # CLI --allow-draft works for valid drafts and refuses missing --release-json or disallowed drafts.
        identity_path = self.work / "draft-identity.json"
        release_path = self.work / "draft-release.json"
        release["assets"] = [self.asset(path) for path in paths]
        identity_path.write_text(json.dumps(self.identity))
        release_path.write_text(json.dumps(release))
        tool = APP / "tools/check_release_artifacts.py"
        base = [
            sys.executable,
            "-B",
            str(tool),
            str(self.dist),
            "--root",
            str(self.root),
            "--identity",
            str(identity_path),
        ]
        ok = subprocess.run(
            [*base, "--release-json", str(release_path), "--allow-draft"],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        no_flag = subprocess.run(
            [*base, "--release-json", str(release_path)],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(no_flag.returncode, 1)
        no_release = subprocess.run(
            [*base, "--allow-draft"],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(no_release.returncode, 2)

    def test_cli_build_and_manual_publication_save_bundles_and_fail_closed_offline(
        self,
    ):
        identity_path = self.work / "identity.json"
        release_path = self.work / "release.json"
        paths = self.write_archives()
        tool = APP / "tools/check_release_artifacts.py"
        command = [
            sys.executable,
            "-B",
            str(tool),
            str(self.dist),
            "--root",
            str(self.root),
            "--identity",
            str(identity_path),
        ]
        for publishing in (False, True):
            with self.subTest(publishing=publishing):
                extra = []
                if publishing:
                    release = self.publication()
                    release["assets"] = [self.asset(path) for path in paths]
                    release_path.write_text(json.dumps(release))
                    extra = ["--release-json", str(release_path)]
                identity_path.write_text(json.dumps(self.identity))
                result = subprocess.run(
                    [*command, *extra],
                    env=self.env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    json.loads((self.dist / artifacts.IDENTITY_NAME).read_text()),
                    self.identity,
                )
        self.source.write_text(self.source.read_text() + "# dirty\n")
        result = subprocess.run(
            [*command, *extra],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("validation refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        # An absent digest never silently passes when anonymous fetching fails.
        self.source.write_bytes(
            self.git("show", "HEAD:" + check_release.SOURCE).encode() + b"\n"
        )
        release["assets"] = [self.asset(paths[0], digest=None)]
        release_path.write_text(json.dumps(release))
        stderr = io.StringIO()
        with (
            patch.object(
                artifacts, "build_opener", side_effect=URLError("private-server-detail")
            ),
            redirect_stderr(stderr),
            self.assertRaises(SystemExit) as exit_context,
        ):
            artifacts.main(command[3:] + extra)
        self.assertEqual(exit_context.exception.code, 1)
        self.assertIn("validation refused", stderr.getvalue())
        self.assertNotIn("private-server-detail", stderr.getvalue())

    def test_bundle_output_refuses_symlinks_and_hardlinks_without_source_writes(self):
        self.write_archives()
        digests = self.check()
        original = self.source.read_bytes()
        for kind in ("symlink", "hardlink", "fifo"):
            with self.subTest(kind=kind):
                destination = self.dist / artifacts.IDENTITY_NAME
                if kind == "symlink":
                    destination.symlink_to(self.source)
                elif kind == "hardlink":
                    os.link(self.source, destination)
                else:
                    os.mkfifo(destination)
                with self.assertRaises((OSError, ValueError)):
                    artifacts.write_bundle(self.dist, self.identity, digests)
                self.assertEqual(self.source.read_bytes(), original)
                destination.unlink()

    def test_actual_publish_job_transfer_copies_only_checksum_verified_distributions(
        self,
    ):
        release = self.publication()
        self.write_archives()
        artifacts.write_bundle(
            self.dist,
            self.identity,
            self.check(release=release),
        )
        workflow = (APP / ".github/workflows/publish.yml").read_text()
        section = workflow.split("name: Verify transferred identity", 1)[1]
        script = textwrap.dedent(
            section.split("python - <<'PY'\n", 1)[1].split("\n          PY", 1)[0]
        )
        for mutation in (
            "none",
            "corrupt-wheel",
            "corrupt-identity",
            "different-candidate",
            "wrong-release-tag",
            "duplicate-checksum",
            "checksum-traversal",
            "extra-file",
            "missing-sdist",
            "symlink-identity",
            "symlink-checksums",
            "symlink-wheel",
            "subdir-entry",
        ):
            with self.subTest(mutation=mutation):
                destination = self.work / mutation
                destination.mkdir()
                bundle = destination / "release-artifacts"
                shutil.copytree(self.dist, bundle)
                wheel = next(bundle.glob("*.whl"))
                if mutation == "corrupt-wheel":
                    wheel.write_bytes(wheel.read_bytes() + b"corrupted")
                elif mutation == "corrupt-identity":
                    (bundle / artifacts.IDENTITY_NAME).write_text("{}")
                elif mutation == "duplicate-checksum":
                    checksums = bundle / artifacts.CHECKSUM_NAME
                    lines = checksums.read_text().splitlines(keepends=True)
                    checksums.write_text(lines[0] * 3)
                elif mutation == "checksum-traversal":
                    checksums = bundle / artifacts.CHECKSUM_NAME
                    checksums.write_text(
                        checksums.read_text().replace(wheel.name, "../" + wheel.name)
                    )
                elif mutation == "extra-file":
                    (bundle / "unexpected.json").write_text("{}")
                elif mutation == "missing-sdist":
                    next(bundle.glob("*.tar.gz")).unlink()
                elif mutation == "symlink-identity":
                    outside = destination / "outside-identity.json"
                    outside.write_bytes((bundle / artifacts.IDENTITY_NAME).read_bytes())
                    (bundle / artifacts.IDENTITY_NAME).unlink()
                    (bundle / artifacts.IDENTITY_NAME).symlink_to(outside)
                elif mutation == "symlink-checksums":
                    outside = destination / "outside-sums"
                    outside.write_bytes((bundle / artifacts.CHECKSUM_NAME).read_bytes())
                    (bundle / artifacts.CHECKSUM_NAME).unlink()
                    (bundle / artifacts.CHECKSUM_NAME).symlink_to(outside)
                elif mutation == "symlink-wheel":
                    outside = destination / "outside.whl"
                    outside.write_bytes(wheel.read_bytes())
                    wheel.unlink()
                    wheel.symlink_to(outside)
                elif mutation == "subdir-entry":
                    (bundle / artifacts.IDENTITY_NAME).unlink()
                    (bundle / artifacts.IDENTITY_NAME).mkdir()
                result = subprocess.run(
                    [sys.executable, "-B", "-c", script],
                    cwd=destination,
                    env={
                        **self.env,
                        "RELEASE_TAG": (
                            "v9.9.9"
                            if mutation == "wrong-release-tag"
                            else self.identity["tag"]
                        ),
                        "VERIFIED_CANDIDATE": (
                            "0" * 40
                            if mutation == "different-candidate"
                            else self.identity["commit"]
                        ),
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if mutation == "none":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        {path.name for path in (destination / "dist").iterdir()},
                        {path.name for path in self.dist.glob("*.whl")}
                        | {path.name for path in self.dist.glob("*.tar.gz")},
                    )
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((destination / "dist").exists())

        # github_release bundle verification also rejects symlinks before reading and tag mismatches.
        gh_section = workflow.split(
            "name: Verify release bundle and live public tag before publishing GitHub release",
            1,
        )[1]
        gh_script = textwrap.dedent(
            gh_section.split("python - <<'PY'\n", 1)[1].split("\n          PY", 1)[0]
        )
        for mutation in ("none", "symlink-identity", "wrong-release-tag"):
            with self.subTest(github_release_mutation=mutation):
                destination = self.work / f"gh-verify-{mutation}"
                destination.mkdir()
                bundle = destination / "release-artifacts"
                shutil.copytree(self.dist, bundle)
                if mutation == "symlink-identity":
                    outside = destination / "outside-identity.json"
                    outside.write_bytes((bundle / artifacts.IDENTITY_NAME).read_bytes())
                    (bundle / artifacts.IDENTITY_NAME).unlink()
                    (bundle / artifacts.IDENTITY_NAME).symlink_to(outside)
                result = subprocess.run(
                    [sys.executable, "-B", "-c", gh_script],
                    cwd=destination,
                    env={
                        **self.env,
                        "RUNNER_TEMP": str(destination),
                        "RELEASE_TAG": (
                            "v9.9.9"
                            if mutation == "wrong-release-tag"
                            else self.identity["tag"]
                        ),
                        "VERIFIED_CANDIDATE": self.identity["commit"],
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(
                    result.returncode == 0, mutation == "none", result.stderr
                )

    def test_workflow_final_gate_is_after_tests_build_and_package_checks_and_before_upload(
        self,
    ):
        workflow = (APP / ".github/workflows/publish.yml").read_text()
        candidate_resolve_job = workflow.split("\n  candidate_resolve:\n", 1)[1].split(
            "\n  publication_status:\n", 1
        )[0]
        publication_status_job = workflow.split("\n  publication_status:\n", 1)[
            1
        ].split("\n  candidate:\n", 1)[0]
        candidate_job = workflow.split("\n  candidate:\n", 1)[1].split(
            "\n  source:\n", 1
        )[0]
        build_job = workflow.split("\n  build:\n", 1)[1].split(
            "\n  github_release:\n", 1
        )[0]
        gate = build_job.index("python tools/check_release_artifacts.py")
        for step in (
            "tools/run_tests.py",
            'python" -m build',
            "tools/check_package.py",
        ):
            self.assertLess(build_job.index(step), gate)
        self.assertLess(build_job.index("tools/audit_release_python.sh"), gate)
        for name in ("ci.yml", "distros.yml", "security-codeql.yml"):
            self.assertIn(f"uses: ./.github/workflows/{name}", workflow)
        self.assertIn("permissions:\n  contents: read\n", workflow)
        # Preflight resolution and candidate relay stay strictly read-only; only
        # publication_status holds contents: write (gated to legacy/studio).
        self.assertNotIn("contents: write", candidate_resolve_job)
        self.assertNotIn("permissions:", candidate_resolve_job)
        self.assertNotIn("contents: write", candidate_job)
        self.assertNotIn("permissions:", candidate_job)
        self.assertIn("name: draft-release-metadata", publication_status_job)
        # build runs strictly read-only (no contents: write, no draft API fetch) with deterministic SOURCE_DATE_EPOCH.
        self.assertNotIn("contents: write", build_job)
        self.assertNotIn("permissions:", build_job)
        self.assertNotIn("releases/$RELEASE_ID", build_job)
        self.assertIn("name: draft-release-metadata", build_job)
        self.assertIn(
            'SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$CANDIDATE")', build_job
        )
        self.assertIn("export SOURCE_DATE_EPOCH", build_job)
        self.assertEqual(
            build_job.count(
                '[[ "$RELEASE_TAG" =~ ^v[0-9]+\\.[0-9]+\\.[0-9]+(\\.dev0)?$ ]]'
            ),
            2,
        )
        self.assertIn(
            "needs: [candidate, source, distros, codeql, sdk_audit, build]", workflow
        )
        github_release_job = workflow.split("\n  github_release:\n", 1)[1].split(
            "\n  publish:\n", 1
        )[0]
        # Skipped validation disables the implicit success(), so every gate is named.
        for requirement in (
            "always() &&\n      !cancelled() &&",
            "needs.candidate.result == 'success' &&",
            "needs.source.result == 'success' &&",
            "needs.distros.result == 'success' &&",
            "needs.codeql.result == 'success'",
            "needs.build.result == 'success' &&",
        ):
            self.assertIn(requirement, github_release_job)
        self.assertIn("needs.candidate.outputs.route == 'legacy'", github_release_job)
        self.assertIn(
            "needs.candidate.outputs.release_draft == 'true'", github_release_job
        )
        self.assertIn("contents: write", github_release_job)
        self.assertNotIn("id-token: write", github_release_job)
        self.assertIn("check_published_release.py --allow-draft", github_release_job)
        self.assertIn("--check-draft-publishable", github_release_job)
        self.assertIn(
            "https://uploads.github.com/repos/groopcd/oc-box/releases/",
            github_release_job,
        )
        self.assertIn('"-F", "draft=false"', github_release_job)
        self.assertIn("--require-listed", github_release_job)
        self.assertIn("sleeps=(2 3 5 5)", github_release_job)
        self.assertIn("for attempt in 1 2 3 4 5; do", github_release_job)
        # Early symlink check must happen before reading validated-identity.json in both jobs.
        self.assertLess(
            github_release_job.index("not path.is_symlink()"),
            github_release_job.index('validated-identity.json").read_text()'),
        )
        publish_job = workflow.split("\n  publish:\n", 1)[1].split(
            "\n  linkedin:\n", 1
        )[0]
        self.assertIn(
            "needs: [candidate, source, distros, codeql, sdk_audit, build, github_release]",
            publish_job,
        )
        self.assertIn("always() &&", publish_job)
        self.assertIn("!cancelled() &&", publish_job)
        self.assertIn("needs.github_release.result == 'success'", publish_job)
        self.assertIn("needs.github_release.result == 'skipped'", publish_job)
        self.assertIn("needs.candidate.outputs.route == 'legacy'", publish_job)
        self.assertIn("needs.candidate.outputs.route == 'studio'", publish_job)
        self.assertIn("github.event_name == 'workflow_dispatch'", publish_job)
        self.assertIn("inputs.publish", publish_job)
        studio_stage = workflow.index("stage --release-json")
        self.assertLess(studio_stage, workflow.index("tools/check_package.py"))
        self.assertIn("if: needs.candidate.outputs.route != 'studio'", workflow)
        self.assertLess(
            publish_job.index("recheck --release-json"),
            publish_job.index("Publish with PyPI"),
        )
        self.assertIn("id-token: write", publish_job)
        self.assertNotIn("contents: write", publish_job)
        self.assertIn(
            'assert identity["tag"] == os.environ["RELEASE_TAG"] == "v" + version',
            publish_job,
        )
        self.assertLess(
            publish_job.index("not path.is_symlink()"),
            publish_job.index('validated-identity.json").read_text()'),
        )
        self.assertIn('refs/tags/$RELEASE_TAG^{commit}")" = "$EVENT_SHA"', workflow)
        self.assertNotIn("ref: ${{ needs.candidate.outputs.commit }}", workflow)
        self.assertLess(gate, build_job.index("echo 'publish_validated=true'"))
        self.assertLess(gate, build_job.index("actions/upload-artifact@"))
        self.assertIn("steps.artifacts.outputs.publish_validated", workflow)
        self.assertEqual(
            workflow.count(
                'gh api --hostname github.com "repos/groopcd/oc-box/releases/tags/$RELEASE_TAG"'
            ),
            4,
        )
        for name in (
            "validated-identity.json",
            "SHA256SUMS",
            "dist/oc_box-*.whl",
            "dist/oc_box-*.tar.gz",
        ):
            self.assertIn(name, workflow)
        self.assertIn("packages-dir: dist/", workflow)
        self.assertIn("for name in sorted(packages):", workflow)
        self.assertNotIn("path: dist/*\n", workflow)
        self.assertIn("id-token: write", workflow)
        self.assertIn("name: pypi", workflow)

    def test_workflow_skips_rebuild_or_transfer_only_for_verified_publication(self):
        workflow = (APP / ".github/workflows/publish.yml").read_text()
        early = workflow.split("name: Verify any existing PyPI publication", 1)[1]
        late = workflow.split(
            "name: Revalidate clean source and bind exact release artifacts", 1
        )[1]
        steps = {
            "candidate": textwrap.dedent(
                early.split("run: |\n", 1)[1].split("\n      - uses:", 1)[0]
            ),
            "artifacts": textwrap.dedent(
                late.split("run: |\n", 1)[1].split("\n      - uses:", 1)[0]
            ),
        }
        fake_bin = self.work / "publication-bin"
        fake_bin.mkdir()
        scripts = {
            "gh": (
                "#!/bin/sh\n"
                'printf "gh %s\\n" "$*" >> "$GH_CALLS"\n'
                'printf "%s\\n" "$RELEASE_PAYLOAD"\n'
            ),
            "python": (
                f"#!/bin/sh\n"
                'if [ "$1" = "-" ]; then\n'
                f'  exec "{sys.executable}" "$@"\n'
                "fi\n"
                'printf "%s\\n" "$1" >> "$CALLS"\n'
                'case "$1" in\n'
                "  tools/check_published_release.py)\n"
                '    printf "%s\\n" "$VERDICT"\n'
                '    test "$VERIFIER_FAIL" = 0 ;;\n'
                "  tools/check_release_artifacts.py) exit 0 ;;\n"
                "  tools/check_release.py)\n"
                '    case " $* " in\n'
                '      *" --select-release "*) printf "%s\\n" "$SELECTED_PAYLOAD" ;;\n'
                '      *) test "$CATALOGUED" = true ;;\n'
                "    esac ;;\n"
                "  *) exit 99 ;;\nesac\n"
            ),
        }
        for name, script in scripts.items():
            path = fake_bin / name
            path.write_text(script)
            path.chmod(0o700)

        published_payload = json.dumps(
            {"id": 101, "draft": False, "body": "## Notes\n"}
        )
        draft_payload = json.dumps(
            {
                "id": 202,
                "tag_name": "v1.7.123.dev0",
                "draft": True,
                "prerelease": True,
                "published_at": None,
                "body": "## Draft\n<!-- linkedin:skip -->\n",
                "url": "https://api.github.com/private/release",
                "assets": [
                    {
                        "name": "SHA256SUMS",
                        "state": "uploaded",
                        "size": 100,
                        "digest": "sha256:" + "a" * 64,
                        "browser_download_url": "https://private.invalid/asset",
                    }
                ],
            }
        )

        for step, script in steps.items():
            if step == "candidate":
                cases = [
                    ("release", published_payload, "false", "true", "0", "true"),
                    ("release", published_payload, "false", "false", "0", "true"),
                    ("release", published_payload, "false", "unexpected", "0", "true"),
                    ("release", published_payload, "false", "true", "1", "true"),
                    ("workflow_dispatch", draft_payload, "true", "false", "0", "true"),
                    (
                        "workflow_dispatch",
                        published_payload,
                        "false",
                        "true",
                        "0",
                        "true",
                    ),
                ]
            else:
                cases = [
                    ("release", published_payload, "false", "true", "0", "true"),
                    ("release", published_payload, "false", "false", "0", "true"),
                    ("release", published_payload, "false", "unexpected", "0", "true"),
                    ("release", published_payload, "false", "true", "1", "true"),
                    ("release", published_payload, "false", "false", "0", "false"),
                    ("workflow_dispatch", draft_payload, "true", "false", "0", "false"),
                    ("workflow_dispatch", draft_payload, "true", "true", "0", "true"),
                ]
            for index, (event, payload, draft, verdict, failure, listed) in enumerate(
                cases
            ):
                with self.subTest(
                    step=step,
                    event=event,
                    draft=draft,
                    verdict=verdict,
                    failure=failure,
                    listed=listed,
                ):
                    work = self.work / f"{step}-{index}"
                    work.mkdir()
                    if step == "artifacts" and draft == "true":
                        meta_dir = work / "draft-release-meta"
                        meta_dir.mkdir()
                        (meta_dir / "release.json").write_text(payload)
                    output, calls, gh_calls = (
                        work / "output",
                        work / "calls",
                        work / "gh-calls",
                    )
                    result = subprocess.run(
                        ["bash", "-e", "-o", "pipefail", "-c", script],
                        cwd=work,
                        env={
                            "PATH": f"{fake_bin}:/usr/bin:/bin",
                            "EVENT": event,
                            "RELEASE_TAG": "v1.7.123.dev0",
                            "RELEASE_ID": "202" if draft == "true" else "101",
                            "RELEASE_DRAFT": draft,
                            "RELEASE_PAYLOAD": payload,
                            "SELECTED_PAYLOAD": payload,
                            "RUNNER_TEMP": str(work),
                            "GITHUB_OUTPUT": str(output),
                            "GITHUB_STEP_SUMMARY": str(work / "summary"),
                            "ROUTE": "legacy",
                            "VERDICT": verdict,
                            "VERIFIER_FAIL": failure,
                            "CATALOGUED": listed,
                            "CALLS": str(calls),
                            "GH_CALLS": str(gh_calls),
                        },
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if step == "candidate":
                        expected = (
                            [
                                "tools/check_release.py",
                                "tools/check_published_release.py",
                            ]
                            if event == "workflow_dispatch"
                            else ["tools/check_published_release.py"]
                        )
                    else:
                        expected = ["tools/check_published_release.py"]
                        if verdict == "false":
                            expected.append("tools/check_release_artifacts.py")
                            if draft != "true":
                                expected.append("tools/check_release.py")
                    should_fail = (
                        verdict == "unexpected"
                        or failure == "1"
                        or (
                            step == "artifacts"
                            and draft != "true"
                            and listed == "false"
                        )
                    )
                    if should_fail:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertFalse(output.exists())
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        if step == "candidate":
                            expected_id = "202" if draft == "true" else "101"
                            expected_skip = "true" if draft == "true" else "false"
                            self.assertEqual(
                                output.read_text(),
                                f"already_published={verdict}\n"
                                f"release_id={expected_id}\n"
                                f"release_draft={draft}\n"
                                f"release_skip_linkedin={expected_skip}\n",
                            )
                            meta_path = work / "draft-release-meta/release.json"
                            if draft == "true" and verdict != "true":
                                meta = json.loads(meta_path.read_text())
                                self.assertNotIn("body", meta)
                                self.assertNotIn("url", meta)
                                self.assertEqual(meta["id"], 202)
                            else:
                                self.assertFalse(meta_path.exists())
                        elif verdict == "false":
                            self.assertEqual(
                                output.read_text(), "publish_validated=true\n"
                            )
                        else:
                            self.assertEqual(
                                output.read_text(), f"already_published={verdict}\n"
                            )
                    if step == "artifacts" and draft == "true":
                        self.assertFalse(gh_calls.exists())
                    self.assertEqual(calls.read_text().splitlines(), expected)

    def test_github_release_asset_upload_and_publish_script_fails_closed(self):
        release = self.publication(draft=True, release_id=91)
        self.write_archives()
        artifacts.write_bundle(
            self.dist,
            self.identity,
            self.check(release=release, allow_draft=True),
        )
        workflow = (APP / ".github/workflows/publish.yml").read_text()
        section = workflow.split(
            "name: Attach validated assets and publish the GitHub release", 1
        )[1]
        script = textwrap.dedent(
            section.split("run: |\n", 1)[1].split("\n  publish:", 1)[0]
        )
        version = self.identity["distribution_version"]
        all_names = [
            f"oc_box-{version}-py3-none-any.whl",
            f"oc_box-{version}.tar.gz",
            "validated-identity.json",
            "SHA256SUMS",
        ]

        def asset_record(path, **changes):
            data = path.read_bytes()
            return {
                "name": path.name,
                "state": "uploaded",
                "size": len(data),
                "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                **changes,
            }

        fake_bin = self.work / "gh-release-bin"
        fake_bin.mkdir()
        fake_gh = fake_bin / "gh"
        fake_gh.write_text(
            f"#!{sys.executable}\n"
            "import hashlib, json, os, sys\n"
            "from pathlib import Path\n"
            "from urllib.parse import parse_qs, urlsplit\n"
            "args = sys.argv[1:]\n"
            "log = Path(os.environ['GH_LOG'])\n"
            "state_path = Path(os.environ['GH_STATE'])\n"
            "state = json.loads(state_path.read_text())\n"
            "method = 'GET'\n"
            "if '-X' in args:\n"
            "    method = args[args.index('-X') + 1]\n"
            "endpoint = next(a for a in args if a.startswith(('repos/', 'https://')))\n"
            "with log.open('a') as f:\n"
            "    f.write(f'{method} {endpoint}\\n')\n"
            "if method == 'GET' and endpoint.endswith('/releases?per_page=100'):\n"
            "    if state['release']['draft'] is False:\n"
            "        state['post_list_calls'] = state.get('post_list_calls', 0) + 1\n"
            "        state_path.write_text(json.dumps(state))\n"
            "        delay = state.get('delay_listing_until', 1)\n"
            "        if state['post_list_calls'] < delay:\n"
            "            print(json.dumps([[]]))\n"
            "        else:\n"
            "            print(json.dumps([[state['release'], *state.get('extra_releases', [])]]))\n"
            "    else:\n"
            "        print(json.dumps([[state['release'], *state.get('extra_releases', [])]]))\n"
            "elif method == 'GET' and endpoint.endswith('/assets?per_page=100'):\n"
            "    assert '--paginate' in args and '--slurp' in args\n"
            "    pages = [state['release']['assets']]\n"
            "    if state['case'] == 'unexpected-asset-on-later-page':\n"
            "        pages.append([{'name': 'unreviewed.txt'}])\n"
            "    print(json.dumps(pages))\n"
            "elif method == 'GET':\n"
            "    print(json.dumps(state['release']))\n"
            "elif method == 'POST':\n"
            "    name = parse_qs(urlsplit(endpoint).query)['name'][0]\n"
            "    data = Path(args[args.index('--input') + 1]).read_bytes()\n"
            "    asset = {\n"
            "        'name': name,\n"
            "        'state': 'uploaded',\n"
            "        'size': len(data),\n"
            "        'digest': 'sha256:' + hashlib.sha256(data).hexdigest(),\n"
            "    }\n"
            "    state['release']['assets'].append(asset)\n"
            "    state_path.write_text(json.dumps(state))\n"
            "    print(json.dumps(asset))\n"
            "elif method == 'PATCH':\n"
            "    state['release']['draft'] = False\n"
            "    state['release']['published_at'] = '2026-11-13T00:00:00Z'\n"
            "    if state.get('drop_asset_on_patch'):\n"
            "        state['release']['assets'] = state['release']['assets'][:-1]\n"
            "    if state['case'] == 'unexpected-asset-after-patch':\n"
            "        state['release']['assets'].append({'name': 'unreviewed.txt'})\n"
            "    state_path.write_text(json.dumps(state))\n"
            "    print(json.dumps(state['release']))\n"
            "else:\n"
            "    raise SystemExit(99)\n"
        )
        fake_gh.chmod(0o700)

        newer_published = {
            "id": 999,
            "tag_name": "v1.6.999",
            "draft": False,
            "prerelease": False,
        }
        cases = (
            ("fresh-draft", [], False, False, False, [], 1, True, all_names, []),
            (
                "partial-matching-draft",
                [asset_record(self.dist / "SHA256SUMS")],
                False,
                False,
                False,
                [],
                1,
                True,
                [name for name in all_names if name != "SHA256SUMS"],
                [],
            ),
            (
                "listing-recovers-fifth-attempt",
                [],
                False,
                False,
                False,
                [],
                5,
                True,
                all_names,
                ["2", "3", "5", "5"],
            ),
            (
                "listing-never-appears",
                [],
                False,
                False,
                False,
                [],
                99,
                False,
                all_names,
                ["2", "3", "5", "5"],
            ),
            (
                "pypi-already-exists",
                [],
                False,
                False,
                True,
                [],
                1,
                False,
                [],
                [],
            ),
            (
                "superseded-channel-head",
                [],
                False,
                False,
                False,
                [newer_published],
                1,
                False,
                [],
                [],
            ),
            (
                "mismatched-existing-digest",
                [asset_record(self.dist / "SHA256SUMS", digest="sha256:" + "0" * 64)],
                False,
                False,
                False,
                [],
                1,
                False,
                [],
                [],
            ),
            (
                "unexpected-existing-wheel",
                [
                    asset_record(
                        self.dist / f"oc_box-{version}-py3-none-any.whl",
                        name="oc_box-9.9.9-py3-none-any.whl",
                    )
                ],
                False,
                False,
                False,
                [],
                1,
                False,
                [],
                [],
            ),
            (
                "already-published-draft-flag",
                [],
                True,
                False,
                False,
                [],
                1,
                False,
                [],
                [],
            ),
            (
                "unexpected-existing-attachment",
                [asset_record(self.dist / "SHA256SUMS", name="unreviewed.txt")],
                False,
                False,
                False,
                [],
                1,
                False,
                [],
                [],
            ),
            (
                "unexpected-asset-on-later-page",
                [],
                False,
                False,
                False,
                [],
                1,
                False,
                all_names,
                [],
            ),
            (
                "unexpected-asset-after-patch",
                [],
                False,
                False,
                False,
                [],
                1,
                False,
                all_names,
                [],
            ),
            (
                "missing-asset-after-patch",
                [],
                False,
                True,
                False,
                [],
                1,
                False,
                all_names,
                [],
            ),
        )
        for (
            label,
            initial_assets,
            already_published,
            drop_on_patch,
            pypi_exists,
            extra_releases,
            delay_listing_until,
            ok,
            expected_uploads,
            expected_sleeps,
        ) in cases:
            with self.subTest(label=label):
                work = self.work / f"gh-release-{label}"
                work.mkdir()
                shutil.copytree(self.dist, work / "release-artifacts")
                rel = {
                    **release,
                    "draft": not already_published,
                    "published_at": "2026-11-13T00:00:00Z"
                    if already_published
                    else None,
                    "assets": list(initial_assets),
                }
                state_file = work / "state.json"
                state_file.write_text(
                    json.dumps(
                        {
                            "case": label,
                            "release": rel,
                            "drop_asset_on_patch": drop_on_patch,
                            "extra_releases": extra_releases,
                            "delay_listing_until": delay_listing_until,
                        }
                    )
                )
                gh_log = work / "gh.log"
                sleep_log = work / "sleep.log"
                # Map tools/check_release.py through a shim so self.root stays clean.
                shim_bin = work / "bin"
                shim_bin.mkdir()
                shutil.copy2(fake_gh, shim_bin / "gh")
                sleep_shim = shim_bin / "sleep"
                sleep_shim.write_text(
                    '#!/bin/sh\nprintf "%s\\n" "$1" >> "$SLEEP_LOG"\n'
                )
                sleep_shim.chmod(0o700)
                py_shim = shim_bin / "python"
                py_shim.write_text(
                    f"#!/bin/sh\n"
                    'if [ "$1" = "tools/check_release.py" ]; then\n'
                    "  shift\n"
                    f'  exec "{sys.executable}" -B "{APP / "tools/check_release.py"}" "$@"\n'
                    "fi\n"
                    'if [ "$1" = "tools/check_published_release.py" ]; then\n'
                    '  if [ "$PYPI_EXISTS" = true ]; then\n'
                    "    exit 1\n"
                    "  fi\n"
                    '  printf "false\\n"\n'
                    "  exit 0\n"
                    "fi\n"
                    f'exec "{sys.executable}" -B "$@"\n'
                )
                py_shim.chmod(0o700)
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", script],
                    cwd=self.root,
                    env={
                        **self.env,
                        "PATH": f"{shim_bin}:/usr/bin:/bin",
                        "PYTHONPATH": str(APP / "src"),
                        "RELEASE_TAG": self.identity["tag"],
                        "RELEASE_ID": "91",
                        "RUNNER_TEMP": str(work),
                        "GITHUB_STEP_SUMMARY": str(work / "summary"),
                        "GH_TOKEN": "synthetic-only",
                        "GH_STATE": str(state_file),
                        "GH_LOG": str(gh_log),
                        "SLEEP_LOG": str(sleep_log),
                        "PYPI_EXISTS": "true" if pypi_exists else "false",
                    },
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, ok, result.stderr)
                calls = gh_log.read_text().splitlines() if gh_log.exists() else []
                uploads = [
                    line.split("name=", 1)[1]
                    for line in calls
                    if line.startswith("POST https://uploads.github.com/")
                ]
                self.assertEqual(uploads, expected_uploads)
                sleeps = (
                    sleep_log.read_text().splitlines() if sleep_log.exists() else []
                )
                self.assertEqual(sleeps, expected_sleeps)
                patch_calls = [
                    index
                    for index, line in enumerate(calls)
                    if line.startswith("PATCH ")
                ]
                patched = bool(patch_calls)
                if patched:
                    self.assertEqual(len(patch_calls), 1)
                    self.assertTrue(
                        calls[patch_calls[0] - 1].endswith("/assets?per_page=100")
                    )
                if ok or label == "unexpected-asset-after-patch":
                    self.assertTrue(patched)
                    self.assertEqual(
                        json.loads(state_file.read_text())["release"]["draft"], False
                    )
                elif not drop_on_patch and delay_listing_until <= 5:
                    self.assertFalse(patched)

    def test_live_tag_recheck_refuses_missing_moved_or_ambiguous_tags(self):
        workflow = (APP / ".github/workflows/publish.yml").read_text()
        section = workflow.split("name: Recheck the live public tag", 1)[1]
        script = textwrap.dedent(
            section.split("run: |\n", 1)[1].split("      - name:", 1)[0]
        )
        fake_bin = self.work / "fake-bin"
        fake_bin.mkdir()
        git = fake_bin / "git"
        git.write_text('#!/bin/sh\nprintf "%s" "$OBSERVED_TAG"\nexit "$REMOTE_EXIT"\n')
        git.chmod(0o700)
        good, bad = "1" * 40, "2" * 40
        ref = "refs/tags/v1.7.123.dev0"
        direct = f"{good}\t{ref}"
        annotated = f"{bad}\t{ref}\n{good}\t{ref}^{{}}"
        for label, observed, status, tag, ok in (
            ("direct", direct, "0", ref.split("/")[-1], True),
            ("annotated", annotated, "0", ref.split("/")[-1], True),
            ("wrong-commit", f"{bad}\t{ref}", "0", ref.split("/")[-1], False),
            (
                "moved-annotated",
                f"{good}\t{ref}\n{bad}\t{ref}^{{}}",
                "0",
                ref.split("/")[-1],
                False,
            ),
            ("missing-direct", f"{good}\t{ref}^{{}}", "0", ref.split("/")[-1], False),
            ("duplicate", f"{direct}\n{direct}", "0", ref.split("/")[-1], False),
            ("network", direct, "2", ref.split("/")[-1], False),
            ("bad-tag", direct, "0", "-invalid", False),
        ):
            with self.subTest(label=label):
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", script],
                    env={
                        **self.env,
                        "PATH": str(fake_bin) + os.pathsep + self.env["PATH"],
                        "RELEASE_TAG": tag,
                        "VERIFIED_CANDIDATE": good,
                        "REMOTE_EXIT": status,
                        "OBSERVED_TAG": observed,
                    },
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, ok, result.stderr)


class AnonymousAssetDownloadTests(unittest.TestCase):
    def response(self, data, *, url=None, length=None, status=200):
        class Response(io.BytesIO):
            def geturl(self):
                return (
                    url
                    or "https://release-assets.githubusercontent.com/github-production-release-asset/fixture"
                )

        response = Response(data)
        response.status = status
        response.headers = {} if length is None else {"Content-Length": length}
        return response

    def download(self, response):
        requests = []

        class Opener:
            def open(self, request, timeout):
                requests.append((request, timeout))
                return response

        with patch.object(artifacts, "build_opener", return_value=Opener()):
            result = artifacts.download_digest("v1.6.0", "oc_box-1.6.0.tar.gz", 3)
        return result, requests

    def test_fixed_canonical_anonymous_download_and_bounded_streaming(self):
        digest, requests = self.download(self.response(b"abc"))
        self.assertEqual(digest, hashlib.sha256(b"abc").hexdigest())
        request, timeout = requests[0]
        self.assertEqual(
            request.full_url,
            "https://github.com/groopcd/oc-box/releases/download/v1.6.0/oc_box-1.6.0.tar.gz",
        )
        self.assertEqual(timeout, 20)
        self.assertIsNone(request.get_header("Authorization"))
        for response in (
            self.response(b"ab"),
            self.response(b"abcd"),
            self.response(b"abc", length="4"),
            self.response(b"abc", length="invalid"),
            self.response(b"abc", status=404),
            self.response(b"abc", url="https://attacker.example.invalid/file"),
            self.response(b"abc", url="http://github.com/file"),
        ):
            with self.subTest(response=response), self.assertRaises(ValueError):
                self.download(response)

    def test_real_opener_ignores_ambient_proxies_and_has_no_auth_handlers(self):
        hostile = {
            "HTTP_PROXY": "http://synthetic-user:synthetic-password@http-proxy.invalid:8080",
            "HTTPS_PROXY": "http://synthetic-user:synthetic-password@https-proxy.invalid:8080",
            "ALL_PROXY": "http://synthetic-user:synthetic-password@all-proxy.invalid:8080",
            "NO_PROXY": "",
        }
        for case in ("upper", "lower"):
            observed = []
            environment = {
                name if case == "upper" else name.lower(): value
                for name, value in hostile.items()
            }

            def offline_open(opener, request, timeout, observed=observed):
                observed.append((opener, request, timeout))
                return self.response(b"abc")

            with (
                self.subTest(case=case),
                patch.dict(os.environ, environment, clear=True),
                patch(
                    "urllib.request.OpenerDirector.open",
                    autospec=True,
                    side_effect=offline_open,
                ),
            ):
                digest = artifacts.download_digest("v1.6.0", "oc_box-1.6.0.tar.gz", 3)
                self.assertEqual(digest, hashlib.sha256(b"abc").hexdigest())
                self.assertEqual(len(observed), 1)
                opener, request, timeout = observed[0]
                self.assertEqual(timeout, 20)
                self.assertIsNone(request.get_header("Authorization"))
                self.assertIsNone(request.get_header("Proxy-authorization"))
                self.assertTrue(
                    any(
                        isinstance(handler, artifacts.CanonicalRedirect)
                        for handler in opener.handlers
                    )
                )
                for handler in opener.handlers:
                    if isinstance(handler, ProxyHandler):
                        self.assertEqual(handler.proxies, {})
                    self.assertNotIsInstance(
                        handler, (AbstractBasicAuthHandler, AbstractDigestAuthHandler)
                    )

    def test_redirect_origin_and_selector_refusal_matrix(self):
        for url in (
            "http://github.com/file",
            "https://attacker.example.invalid/file",
            "https://github.com.attacker.example.invalid/file",
            "https://user:password@github.com/file",
            "https://github.com:443/file",
            "https://github.com/file#fragment",
        ):
            with self.subTest(url=url):
                self.assertFalse(artifacts.allowed_download_url(url))
                with self.assertRaises(ValueError):
                    artifacts.CanonicalRedirect().redirect_request(
                        None, None, 302, "", {}, url
                    )
        with patch.object(artifacts, "build_opener", side_effect=AssertionError):
            for tag, name in (
                ("../v1.6.0", "oc_box-1.6.0.tar.gz"),
                ("v1.6.0", "../oc_box-1.6.0.tar.gz"),
                ("v1.6.0", "https://attacker.example.invalid/archive.tar.gz"),
                ("v1.6.0", "oc_box-1.6.0.tar.gz?token=untrusted"),
                ("v1.6.1", "oc_box-1.6.0.tar.gz"),
            ):
                with self.subTest(tag=tag, name=name), self.assertRaises(ValueError):
                    artifacts.download_digest(tag, name, 3)


class PublishedReleaseTests(ReleaseArtifactFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.select_channel("devel")
        self.release = self.publication()
        self.release["immutable"] = True
        self.paths = self.write_archives()
        self.release["assets"] = [self.asset(path) for path in self.paths]
        self.version = self.identity["distribution_version"]
        self.endpoint = f"https://pypi.org/pypi/oc-box/{self.version}/json"
        self.release_path = self.work / "release.json"
        previous_cwd = Path.cwd()
        self.addCleanup(os.chdir, previous_cwd)
        os.chdir(self.root)

    def metadata(self):
        return {
            "info": {"name": "oc-box", "version": self.version, "yanked": False},
            "urls": [
                {
                    "filename": path.name,
                    "packagetype": kind,
                    "size": path.stat().st_size,
                    "digests": {
                        "sha256": hashlib.sha256(path.read_bytes()).hexdigest()
                    },
                    "url": "https://files.pythonhosted.org/packages/aa/bb/"
                    + "0" * 60
                    + "/"
                    + path.name,
                    "yanked": False,
                }
                for path, kind in zip(self.paths, ("bdist_wheel", "sdist"))
            ],
        }

    def response(self, url, data, *, status=200, **headers):
        class Response(io.BytesIO):
            def geturl(self):
                return url

        response = Response(data)
        response.status = status
        response.headers = Message()
        for key, value in headers.items():
            response.headers[key.replace("_", "-")] = str(value)
        return response

    def routes(self, metadata):
        return {
            self.endpoint: self.response(
                self.endpoint,
                json.dumps(metadata).encode(),
                Content_Type="application/json",
            ),
            **{
                file["url"]: self.response(
                    file["url"], path.read_bytes(), Content_Length=path.stat().st_size
                )
                for path, file in zip(self.paths, metadata["urls"])
            },
        }

    def error(self, url, code):
        return HTTPError(url, code, "private-server-detail", Message(), io.BytesIO())

    def run_cli(self, routes, *, expected, tag=None, allow_draft=False):
        self.release_path.write_text(json.dumps(self.release))
        observed = []
        stdout, stderr = io.StringIO(), io.StringIO()

        def offline_open(opener, request, timeout):
            observed.append((opener, request, timeout))
            result = routes[request.full_url]
            if isinstance(result, Exception):
                raise result
            return result

        with (
            patch(
                "urllib.request.OpenerDirector.open",
                autospec=True,
                side_effect=offline_open,
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            arguments = [
                "--tag",
                tag or self.identity["tag"],
                "--release-json",
                str(self.release_path),
            ]
            if allow_draft:
                arguments.append("--allow-draft")
            if expected is None:
                with self.assertRaises(SystemExit) as exit_context:
                    published.main(arguments)
                self.assertEqual(exit_context.exception.code, 1)
            else:
                self.assertEqual(published.main(arguments), 0)
        self.assertEqual(stdout.getvalue(), "" if expected is None else expected + "\n")
        self.assertEqual(
            stderr.getvalue(),
            "Published release verification refused; verify source, PyPI files and GitHub assets.\n"
            if expected is None
            else "",
        )
        return observed

    def test_exact_published_pair_matches_both_github_assets(self):
        metadata = self.metadata()
        routes = self.routes(metadata)
        with patch.dict(
            os.environ,
            {
                "HTTPS_PROXY": "http://synthetic-user:secret@proxy.invalid",
                "PERSONAL_GITHUB_TOKEN": "synthetic-token",
                "GH_TOKEN": "synthetic-token",
            },
        ):
            observed = self.run_cli(routes, expected="true")
        self.assertEqual([request.full_url for _, request, _ in observed], list(routes))
        for opener, request, timeout in observed:
            self.assertEqual(timeout, 20)
            self.assertEqual(request.get_method(), "GET")
            self.assertIn("no-cache", request.get_header("Cache-control"))
            self.assertEqual(request.get_header("Accept-encoding"), "identity")
            self.assertIsNone(request.get_header("Authorization"))
            self.assertIsNone(request.get_header("Proxy-authorization"))
            self.assertTrue(
                any(
                    isinstance(handler, published.NoRedirect)
                    for handler in opener.handlers
                )
            )
            for handler in opener.handlers:
                if isinstance(handler, ProxyHandler):
                    self.assertEqual(handler.proxies, {})
                self.assertNotIsInstance(
                    handler, (AbstractBasicAuthHandler, AbstractDigestAuthHandler)
                )

    def test_missing_github_assets_refuse_even_when_pypi_has_both_files(self):
        for assets in ([], self.paths[:1], self.paths[1:]):
            with self.subTest(attached=[path.name for path in assets]):
                self.release["assets"] = [self.asset(path) for path in assets]
                observed = self.run_cli(self.routes(self.metadata()), expected=None)
                self.assertEqual(
                    [request.full_url for _, request, _ in observed], [self.endpoint]
                )

    def test_only_direct_exact_version_404_reports_absence(self):
        self.release["assets"] = []
        observed = self.run_cli(
            {self.endpoint: self.error(self.endpoint, 404)}, expected="false"
        )
        self.assertEqual(
            [request.full_url for _, request, _ in observed], [self.endpoint]
        )
        for response in (
            self.error("https://pypi.org/pypi/oc-box/json", 404),
            self.error(self.endpoint, 429),
            self.error(self.endpoint, 503),
            URLError("private-server-detail"),
            self.response(self.endpoint, b"{}", status=203),
        ):
            with self.subTest(response=response):
                observed = self.run_cli({self.endpoint: response}, expected=None)
                self.assertEqual(len(observed), 1)
        # A redirect cannot turn another resource's 404 into a fresh publish.
        with self.assertRaises(ValueError):
            published.NoRedirect().redirect_request(
                None, None, 302, "", {}, "https://pypi.org/pypi/oc-box/json"
            )

    def test_published_release_requires_immutable_true_before_pypi_lookup(self):
        release = self.release.copy()
        del release["immutable"]
        for fields in ({}, {"immutable": False}, {"immutable": 1}):
            self.release = {**release, **fields}
            for allow_draft in (False, True):
                with self.subTest(fields=fields, allow_draft=allow_draft):
                    observed = self.run_cli(
                        {self.endpoint: self.error(self.endpoint, 404)},
                        expected=None,
                        allow_draft=allow_draft,
                    )
                    self.assertEqual(observed, [])

    def test_studio_duplicate_skip_requires_approval_and_both_immutable_assets(self):
        policy = self.root / check_release.STUDIO_POLICY
        policy.parent.mkdir()
        policy.write_text(studio_contract.WORKSPACE_ONLY_V2_PROFILE + "\n")
        self.git("add", check_release.STUDIO_POLICY)
        self.git("commit", "-m", "Select Studio acceptance profile")
        self.select_channel("devel")
        self.release = self.publication()
        self.release["immutable"] = True
        self.paths = self.write_archives()
        self.version = self.identity["distribution_version"]
        self.endpoint = f"https://pypi.org/pypi/oc-box/{self.version}/json"
        approval = {
            **{key: self.identity[key] for key in studio_release.IDENTITY_FIELDS},
            "profile": studio_contract.WORKSPACE_ONLY_V2_PROFILE,
            "runner_commit": "a" * 40,
            "result_sha256": "b" * 64,
            **{
                key: hashlib.sha256(path.read_bytes()).hexdigest()
                for key, path in zip(("wheel_sha256", "sdist_sha256"), self.paths)
            },
        }
        metadata = self.metadata()
        self.release["assets"] = [self.asset(path) for path in self.paths]
        with patch.dict(os.environ, {"STUDIO_RELEASE_APPROVAL": ""}):
            self.assertEqual(self.run_cli({}, expected=None), [])
        with patch.dict(
            os.environ,
            {
                "STUDIO_RELEASE_APPROVAL": studio_release.encode(approval).decode(
                    "ascii"
                )
            },
        ):
            self.run_cli(self.routes(metadata), expected="true")
            self.release["immutable"] = False
            self.assertEqual(self.run_cli({}, expected=None), [])
            self.release["immutable"] = True
            self.release["assets"].pop()
            self.run_cli(self.routes(metadata), expected=None)

    def test_source_and_release_inventory_are_required_before_lookup(self):
        self.assertEqual(self.run_cli({}, expected=None, tag="v1.2.3"), [])
        self.release["assets"] = [{"name": None}]
        self.assertEqual(self.run_cli({}, expected=None), [])
        self.release["assets"] = []
        self.source.write_bytes(self.source.read_bytes() + b"# dirty\n")
        self.assertEqual(self.run_cli({}, expected=None), [])

    def test_refuses_incomplete_or_unexpected_pypi_inventory_before_download(self):
        for body in (b"null", b"{", b'{"urls":[],"urls":[]}'):
            with self.subTest(body=body):
                response = self.response(
                    self.endpoint, body, Content_Type="application/json"
                )
                self.assertEqual(
                    len(self.run_cli({self.endpoint: response}, expected=None)), 1
                )

        mutations = {
            "wrong-project": lambda data: data["info"].update(name="other"),
            "wrong-version": lambda data: data["info"].update(version="1.2.3"),
            "yanked-version": lambda data: data["info"].update(yanked=True),
            "partial": lambda data: data["urls"].pop(),
            "extra": lambda data: data["urls"].append(data["urls"][0]),
            "duplicate": lambda data: data["urls"].__setitem__(1, data["urls"][0]),
            "foreign-file": lambda data: data["urls"][0].update(filename="foreign.whl"),
            "wrong-kind": lambda data: data["urls"][0].update(packagetype="sdist"),
            "yanked-file": lambda data: data["urls"][1].update(yanked=True),
            "oversize-file": lambda data: data["urls"][0].update(
                size=artifacts.MAX_ARCHIVE + 1
            ),
            "unknown-checksum": lambda data: data["urls"][0].update(
                digests={"md5": "0" * 32}
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                metadata = self.metadata()
                mutate(metadata)
                response = self.response(
                    self.endpoint,
                    json.dumps(metadata).encode(),
                    Content_Type="application/json",
                )
                self.assertEqual(
                    len(self.run_cli({self.endpoint: response}, expected=None)), 1
                )

        for change in (
            lambda url: url.replace("https:", "http:"),
            lambda url: url.replace(
                "files.pythonhosted.org", "files.pythonhosted.org.invalid"
            ),
            lambda url: url.replace(
                "files.pythonhosted.org", "user@files.pythonhosted.org"
            ),
            lambda url: url + "?token=private",
            lambda url: url + "#fragment",
            lambda url: url.replace("/aa/", "/../"),
            lambda url: url.replace(self.paths[0].name, self.paths[1].name),
        ):
            metadata = self.metadata()
            file = metadata["urls"][0]
            file["url"] = change(file["url"])
            with self.subTest(url=file["url"]):
                self.assertEqual(
                    len(self.run_cli(self.routes(metadata), expected=None)), 1
                )

    def test_refuses_missing_or_differing_downloads_and_assets(self):
        metadata = self.metadata()
        wheel = self.paths[0].read_bytes()
        url = metadata["urls"][0]["url"]
        for response in (
            self.error(url, 404),
            self.response(url, wheel[:-1]),
            self.response(url, wheel + b"x"),
            self.response(url, b"x" + wheel[1:]),
            self.response(url, wheel, Content_Length=len(wheel) + 1),
            self.response(url, wheel, Content_Encoding="gzip"),
            self.response("https://untrusted.invalid/file", wheel),
        ):
            with self.subTest(response=response):
                routes = self.routes(metadata)
                routes[url] = response
                self.assertEqual(len(self.run_cli(routes, expected=None)), 2)

        for index, path in enumerate(self.paths):
            with self.subTest(mismatched=path.name):
                self.release["assets"] = [self.asset(asset) for asset in self.paths]
                self.release["assets"][index]["digest"] = "sha256:" + "0" * 64
                self.assertEqual(
                    len(self.run_cli(self.routes(metadata), expected=None)), 3
                )
        # Even when both services agree on the hashes, the files must bind to the tag.
        self.write_archives(change=self.mutate_json("wheel", "commit", "0" * 40))
        self.release["assets"] = [self.asset(path) for path in self.paths]
        self.assertEqual(
            len(self.run_cli(self.routes(self.metadata()), expected=None)), 3
        )

    def test_refuses_oversized_or_misframed_pypi_json(self):
        for response in (
            self.response(
                self.endpoint,
                b"x" * (artifacts.MAX_RELEASE_JSON + 1),
                Content_Type="application/json",
            ),
            self.response(
                self.endpoint, b"{}", Content_Type="application/json", Content_Length=32
            ),
            self.response(self.endpoint, b"{}", Content_Type="text/html"),
        ):
            with self.subTest(response=response):
                self.assertEqual(
                    len(self.run_cli({self.endpoint: response}, expected=None)), 1
                )

    def test_draft_release_returns_false_on_404_and_refuses_existing_pypi_version(self):
        # Published releases remain accepted identically when --allow-draft is passed.
        self.assertEqual(
            len(
                self.run_cli(
                    self.routes(self.metadata()), expected="true", allow_draft=True
                )
            ),
            3,
        )
        del self.release["immutable"]
        self.release = {
            **self.release,
            "id": 77,
            "draft": True,
            "published_at": None,
            "assets": [],
        }
        # Without --allow-draft, draft release refuses before any network request.
        self.assertEqual(self.run_cli({}, expected=None, allow_draft=False), [])
        # With --allow-draft and PyPI 404, both sanitized and API drafts are eligible.
        for fields in ({}, {"immutable": False}):
            with self.subTest(fields=fields):
                self.release.update(fields)
                observed = self.run_cli(
                    {self.endpoint: self.error(self.endpoint, 404)},
                    expected="false",
                    allow_draft=True,
                )
                self.assertEqual(
                    [request.full_url for _, request, _ in observed], [self.endpoint]
                )
        # With --allow-draft when version already exists on PyPI, refuses (never returns true).
        metadata = self.metadata()
        self.assertEqual(
            len(
                self.run_cli(
                    {
                        self.endpoint: self.response(
                            self.endpoint,
                            json.dumps(metadata).encode(),
                            Content_Type="application/json",
                        )
                    },
                    expected=None,
                    allow_draft=True,
                )
            ),
            1,
        )
        with (
            patch(
                "urllib.request.OpenerDirector.open",
                autospec=True,
                return_value=self.response(
                    self.endpoint,
                    json.dumps(metadata).encode(),
                    Content_Type="application/json",
                ),
            ),
            self.assertRaisesRegex(
                ValueError, "Draft release version already exists on PyPI"
            ),
        ):
            published.verify(
                self.root, self.identity["tag"], self.release, allow_draft=True
            )
        # Transient PyPI errors on drafts still refuse.
        for code in (429, 503):
            with self.subTest(code=code):
                self.assertEqual(
                    len(
                        self.run_cli(
                            {self.endpoint: self.error(self.endpoint, code)},
                            expected=None,
                            allow_draft=True,
                        )
                    ),
                    1,
                )


if __name__ == "__main__":
    unittest.main()
