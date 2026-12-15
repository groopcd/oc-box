import fnmatch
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

from oc_box import update_channels
from tools import check_release


APP = Path(__file__).resolve().parents[1]


class ReleaseChannelTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-box-release-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "source"
        self.root.mkdir()
        self.env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        self.git("init", "--initial-branch=master")
        self.source = self.root / check_release.SOURCE
        self.source.parent.mkdir(parents=True)
        self.set_channel("stable")
        # Retain the real absolute baseline, rather than weakening the validator.
        for count in range(28):
            self.git("commit", "--allow-empty", "-m", f"History {count}")
        self.git("update-ref", "refs/remotes/origin/master", "HEAD")

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            env=self.env,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()

    def set_channel(self, channel, series="1.6"):
        self.source.write_text(
            f'VERSION_SERIES = "{series}"\n'
            f'RELEASE_CHANNEL = "{channel}"\n'
            "VERSION_BASE_COMMIT_COUNT = 29\n"
        )
        self.git("add", check_release.SOURCE)
        self.git("commit", "-m", f"Track {channel} source")

    def release(self, *, channel="stable", draft=False, release_id=42):
        build = check_release.validate(self.root)
        self.git("tag", build["tag"])
        payload = {
            "tag_name": build["tag"],
            "draft": draft,
            "prerelease": channel == "devel",
            "published_at": None if draft else "2026-11-13T00:00:00Z",
        }
        if draft:
            payload["id"] = release_id
        return build["tag"], payload

    def test_stable_release_uses_exact_tag_commit_and_master_lineage(self):
        tag, release = self.release()
        result = check_release.validate(
            self.root, publish=True, tag=tag, release=release
        )
        self.assertEqual(result["distribution_version"], "1.6.0")
        self.assertEqual(result["release_channel"], "stable")
        self.assertTrue(result["publish_validated"])
        self.assertEqual(result["commit_count"], 29)

    def test_devel_release_uses_dev0_and_devel_lineage(self):
        self.git("checkout", "-b", "devel")
        self.set_channel("devel", series="1.7")
        self.git("update-ref", "refs/remotes/origin/devel", "HEAD")
        tag, release = self.release(channel="devel")
        result = check_release.validate(
            self.root, publish=True, tag=tag, release=release
        )
        self.assertEqual(tag, "v1.7.1.dev0")
        self.assertEqual(result["release_channel"], "devel")
        self.assertTrue(result["publish_validated"])
        with self.assertRaisesRegex(ValueError, "prerelease"):
            check_release.validate(
                self.root,
                publish=True,
                tag=tag,
                release={**release, "prerelease": False},
            )

    def test_publishing_requires_matching_public_updater_selection(self):
        identity = {
            "release_channel": "devel",
            "tag": "v1.9.761.dev0",
            "distribution_version": "1.9.761.dev0",
        }
        selected = {
            "channel": "devel",
            "tag": "v1.9.761.dev0",
            "version": "1.9.761.dev0",
        }
        with patch.object(
            update_channels, "available_releases", return_value={"devel": selected}
        ):
            check_release.require_listed(identity)
        for stale in (
            None,
            {**selected, "version": "1.9.725.dev0", "tag": "v1.9.725.dev0"},
        ):
            with (
                self.subTest(stale=stale),
                patch.object(
                    update_channels, "available_releases", return_value={"devel": stale}
                ),
                self.assertRaisesRegex(ValueError, "PyPI publication is withheld"),
            ):
                check_release.require_listed(identity)
        with (
            patch.object(
                update_channels,
                "available_releases",
                side_effect=update_channels.ChannelError("unavailable"),
            ),
            self.assertRaisesRegex(ValueError, "PyPI publication is withheld"),
        ):
            check_release.require_listed(identity)

    def test_publishing_accepts_paginated_releases_json_with_same_selection_bounds(
        self,
    ):
        identity = {
            "release_channel": "devel",
            "tag": "v1.9.761.dev0",
            "distribution_version": "1.9.761.dev0",
        }
        matching = {
            "tag_name": "v1.9.761.dev0",
            "draft": False,
            "prerelease": True,
        }
        older = {
            "tag_name": "v1.9.725.dev0",
            "draft": False,
            "prerelease": True,
        }
        newer = {
            "tag_name": "v1.9.800.dev0",
            "draft": False,
            "prerelease": True,
        }
        stable = {
            "tag_name": "v1.8.948",
            "draft": False,
            "prerelease": False,
        }
        # Authenticated paginated pages bypass anonymous available_releases().
        with patch.object(
            update_channels,
            "available_releases",
            side_effect=AssertionError("unexpected anonymous network call"),
        ):
            check_release.require_listed(identity, releases=[[older, matching, stable]])
            # Exact multiple of 100 on page 1 (< 10 pages) still succeeds.
            full_page = [matching] + [
                {"tag_name": f"v1.9.{i}.dev0", "draft": False, "prerelease": True}
                for i in range(1, 100)
            ]
            check_release.require_listed(identity, releases=[full_page])
            # Superseded, draft, wrong-prerelease, empty, or >10-page inventories still refuse.
            for bad in (
                [],
                "not-a-list",
                [[matching, newer]],
                [[{**matching, "draft": True}]],
                [[{**matching, "prerelease": False}]],
                [[{"tag_name": "other", "draft": False, "prerelease": True}] * 100]
                * 10,
                [[matching]] + [[]] * 10,
            ):
                with (
                    self.subTest(bad=type(bad).__name__),
                    self.assertRaisesRegex(ValueError, "PyPI publication is withheld"),
                ):
                    check_release.require_listed(identity, releases=bad)

    def test_build_only_allows_feature_branch_without_release_or_lineage(self):
        self.git("checkout", "-b", "feature/package-work")
        self.set_channel("devel")
        result = check_release.validate(self.root)
        self.assertEqual(result["distribution_version"], "1.6.1.dev0")
        self.assertFalse(result["publish_validated"])
        self.assertEqual(result["commit"], self.git("rev-parse", "HEAD"))

    def test_new_release_series_require_minor_parity_without_rewriting_history(self):
        baseline = "VERSION_BASE_COMMIT_COUNT = 29\n"
        for series, channel in (
            ("1.5", "stable"),
            ("1.7", "devel"),
            ("1.8", "stable"),
            ("1.9", "devel"),
            ("2.0", "stable"),
            ("2.1", "devel"),
            ("2.2", "stable"),
        ):
            with self.subTest(series=series, channel=channel):
                source = f"VERSION_SERIES = {series!r}\n"
                self.assertEqual(
                    check_release.source_identity(
                        source + baseline + f"RELEASE_CHANNEL = {channel!r}\n"
                    ),
                    (series, channel, 29),
                )
                if tuple(map(int, series.split("."))) >= (1, 8):
                    wrong = "devel" if channel == "stable" else "stable"
                    with self.assertRaisesRegex(ValueError, "even stable or odd devel"):
                        check_release.source_identity(
                            source + baseline + f"RELEASE_CHANNEL = {wrong!r}\n"
                        )

    def test_new_stable_and_devel_series_keep_absolute_patch_baseline_and_suffix(self):
        self.set_channel("stable", series="1.8")
        self.git("update-ref", "refs/remotes/origin/master", "HEAD")
        tag, release = self.release()
        self.assertEqual(tag, "v1.8.1")
        stable = check_release.validate(
            self.root, publish=True, tag=tag, release=release
        )
        self.assertEqual(
            (stable["commit_count"], stable["release_channel"]), (30, "stable")
        )
        self.git("checkout", "-b", "devel")
        self.set_channel("devel", series="1.9")
        self.git("update-ref", "refs/remotes/origin/devel", "HEAD")
        tag, release = self.release(channel="devel")
        self.assertEqual(tag, "v1.9.2.dev0")
        devel = check_release.validate(
            self.root, publish=True, tag=tag, release=release
        )
        self.assertEqual(
            (devel["commit_count"], devel["release_channel"]), (31, "devel")
        )

    def test_2_0_and_2_1_series_support_patch_zero_baseline(self):
        # 1.x series still require the original 29 baseline.
        with self.assertRaises(ValueError):
            check_release.source_identity(
                'VERSION_SERIES = "1.8"\n'
                'RELEASE_CHANNEL = "stable"\n'
                "VERSION_BASE_COMMIT_COUNT = 30\n"
            )
        # 2.0 stable and 2.1 devel support a >=29 series baseline so v2.0.0 and v2.1.0.dev0 work.
        self.source.write_text(
            'VERSION_SERIES = "2.0"\n'
            'RELEASE_CHANNEL = "stable"\n'
            "VERSION_BASE_COMMIT_COUNT = 30\n"
        )
        self.git("add", check_release.SOURCE)
        self.git("commit", "-m", "Start 2.0.0 stable")
        self.git("update-ref", "refs/remotes/origin/master", "HEAD")
        tag, release = self.release(channel="stable")
        self.assertEqual(tag, "v2.0.0")
        v20 = check_release.validate(self.root, publish=True, tag=tag, release=release)
        self.assertEqual(
            (v20["distribution_version"], v20["commit_count"]), ("2.0.0", 30)
        )

        self.git("checkout", "-b", "devel-21")
        self.source.write_text(
            'VERSION_SERIES = "2.1"\n'
            'RELEASE_CHANNEL = "devel"\n'
            "VERSION_BASE_COMMIT_COUNT = 31\n"
        )
        self.git("add", check_release.SOURCE)
        self.git("commit", "-m", "Start 2.1.0.dev0 devel")
        self.git("update-ref", "refs/remotes/origin/devel", "HEAD")
        tag, release = self.release(channel="devel")
        self.assertEqual(tag, "v2.1.0.dev0")
        v21 = check_release.validate(self.root, publish=True, tag=tag, release=release)
        self.assertEqual(
            (v21["distribution_version"], v21["commit_count"]), ("2.1.0.dev0", 31)
        )

    def test_publishing_existing_release_is_not_implied_by_a_publish_flag(self):
        for release in (None, {}, [], {"draft": False}):
            with self.subTest(release=release):
                with self.assertRaises(ValueError):
                    check_release.validate(
                        self.root,
                        publish=True,
                        tag="v1.6.0",
                        release=release,
                    )

    def test_release_payload_refusal_matrix(self):
        tag, release = self.release()
        changes = (
            {"tag_name": "v1.6.1"},
            {"tag_name": None},
            {"draft": True},
            {"draft": 0},
            {"draft": None},
            {"prerelease": True},
            {"prerelease": 0},
            {"prerelease": None},
            {"published_at": None},
            {"published_at": ""},
            {"published_at": "not-a-date"},
            {"published_at": "2026-11-13T00:00:00"},
        )
        for change in changes:
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    check_release.validate(
                        self.root,
                        publish=True,
                        tag=tag,
                        release={**release, **change},
                    )
        for wrong in (None, "", "1.6.0", "v1.6.0.dev0", "v1.6.1", "v1.6.0+local"):
            with self.subTest(tag=wrong):
                with self.assertRaisesRegex(ValueError, "Release tag must be"):
                    check_release.validate(
                        self.root, publish=True, tag=wrong, release=release
                    )

    def test_build_only_cannot_accept_unvalidated_release_inputs(self):
        tag, release = self.release()
        for inputs in ({"tag": tag}, {"release": release}):
            with self.subTest(inputs=inputs):
                with self.assertRaisesRegex(ValueError, "explicit publication"):
                    check_release.validate(self.root, **inputs)

    def test_tag_pointing_to_another_commit_is_refused(self):
        tag, release = self.release()
        self.git("tag", "--force", tag, "HEAD^")
        with self.assertRaisesRegex(ValueError, "source commit"):
            check_release.validate(self.root, publish=True, tag=tag, release=release)

    def test_published_payload_does_not_replace_an_actual_git_tag(self):
        release = {
            "tag_name": "v1.6.0",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-11-13T00:00:00Z",
        }
        with self.assertRaises(subprocess.CalledProcessError):
            check_release.validate(
                self.root, publish=True, tag="v1.6.0", release=release
            )

    def test_annotated_tag_is_peeled_to_source_commit(self):
        build = check_release.validate(self.root)
        self.git("tag", "-a", build["tag"], "-m", "Fixture release")
        release = {
            "tag_name": build["tag"],
            "draft": False,
            "prerelease": False,
            "published_at": "2026-11-13T00:00:00Z",
        }
        result = check_release.validate(
            self.root, publish=True, tag=build["tag"], release=release
        )
        self.assertTrue(result["publish_validated"])

    def test_stable_source_outside_master_lineage_is_not_publishable(self):
        self.git("checkout", "-b", "feature/not-released")
        self.git("commit", "--allow-empty", "-m", "Unmerged work")
        tag, release = self.release()
        with self.assertRaisesRegex(ValueError, "master lineage"):
            check_release.validate(self.root, publish=True, tag=tag, release=release)

    def test_devel_cannot_use_master_as_a_substitute_lineage(self):
        self.set_channel("devel")
        self.git("update-ref", "refs/remotes/origin/master", "HEAD")
        tag, release = self.release(channel="devel")
        with self.assertRaisesRegex(ValueError, "devel lineage"):
            check_release.validate(self.root, publish=True, tag=tag, release=release)

    def test_dirty_and_untracked_source_is_refused(self):
        self.source.write_text(self.source.read_text() + "# dirty\n")
        with self.assertRaisesRegex(ValueError, "clean"):
            check_release.validate(self.root)
        self.git("add", check_release.SOURCE)
        with self.assertRaisesRegex(ValueError, "clean"):
            check_release.validate(self.root)
        self.git("commit", "-m", "Fixture dirty change")
        (self.root / "unexpected.txt").write_text("untracked")
        with self.assertRaisesRegex(ValueError, "clean"):
            check_release.validate(self.root)

    def test_shallow_history_is_refused(self):
        shallow = self.root.parent / "shallow"
        self.git("clone", "--depth=1", self.root.as_uri(), str(shallow))
        with self.assertRaisesRegex(ValueError, "Full Git history"):
            check_release.validate(shallow)

    def test_tracked_identity_is_not_an_environment_override(self):
        with patch.dict(
            os.environ, {"RELEASE_CHANNEL": "devel", "OC_BOX_RELEASE_CHANNEL": "devel"}
        ):
            result = check_release.validate(self.root)
        self.assertEqual(result["release_channel"], "stable")
        self.assertEqual(result["distribution_version"], "1.6.0")

    def test_committed_identity_is_read_without_executing_source(self):
        self.source.write_text(
            self.source.read_text() + '\nraise RuntimeError("Do not execute source")\n'
        )
        self.git("add", check_release.SOURCE)
        self.git("commit", "-m", "Untrusted-source fixture")
        self.assertEqual(
            check_release.validate(self.root)["distribution_version"], "1.6.1"
        )

    def test_cli_build_and_manual_publication_routes_use_same_validator(self):
        tag, release = self.release()
        release_file = self.root.parent / "release.json"
        release_file.write_text(json.dumps(release))
        tool = APP / "tools/check_release.py"
        base = [sys.executable, "-B", str(tool), "--root", str(self.root)]
        for extra, published in (
            ([], False),
            (["--publish", "--tag", tag, "--release-json", str(release_file)], True),
        ):
            with self.subTest(extra=extra):
                result = subprocess.run(
                    [*base, *extra],
                    env=self.env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    json.loads(result.stdout)["publish_validated"], published
                )
        refused = subprocess.run(
            [*base, "--publish", "--tag", tag],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(refused.returncode, 1)
        self.assertIn("existing published GitHub release", refused.stderr)
        self.assertNotIn("Traceback", refused.stderr)

    def test_allow_draft_validation_accepts_exact_draft_and_refuses_invalid_or_disallowed_drafts(
        self,
    ):
        for channel, series, branch in (
            ("stable", "1.8", "master"),
            ("devel", "1.9", "devel"),
        ):
            with self.subTest(channel=channel):
                if channel == "devel":
                    self.git("checkout", "-B", "devel")
                self.set_channel(channel, series=series)
                self.git("update-ref", f"refs/remotes/origin/{branch}", "HEAD")
                tag, draft = self.release(channel=channel, draft=True, release_id=77)
                # Default allow_draft=False still refuses draft releases.
                with self.assertRaisesRegex(ValueError, "tag/draft state"):
                    check_release.validate(
                        self.root, publish=True, tag=tag, release=draft
                    )
                result = check_release.validate(
                    self.root,
                    publish=True,
                    tag=tag,
                    release=draft,
                    allow_draft=True,
                )
                self.assertTrue(result["publish_validated"])
                self.assertEqual(result["release_channel"], channel)
                self.assertEqual(result["tag"], tag)
                # Published releases also remain valid when allow_draft=True.
                published_release = {
                    "id": 78,
                    "tag_name": tag,
                    "draft": False,
                    "prerelease": channel == "devel",
                    "published_at": "2026-11-13T00:00:00Z",
                }
                self.assertTrue(
                    check_release.validate(
                        self.root,
                        publish=True,
                        tag=tag,
                        release=published_release,
                        allow_draft=True,
                    )["publish_validated"]
                )
                # Draft refusal matrix: missing/invalid id, published_at set, wrong prerelease/draft/tag.
                for change in (
                    {"id": None},
                    {"id": 0},
                    {"id": -5},
                    {"id": True},
                    {"id": "77"},
                    {"published_at": "2026-11-13T00:00:00Z"},
                    {"published_at": ""},
                    {"prerelease": channel != "devel"},
                    {"prerelease": None},
                    {"draft": 1},
                    {"draft": None},
                    {"tag_name": "v9.9.9"},
                ):
                    with self.subTest(change=change), self.assertRaises(ValueError):
                        check_release.validate(
                            self.root,
                            publish=True,
                            tag=tag,
                            release={**draft, **change},
                            allow_draft=True,
                        )
                # Tag pointing to another commit is still refused.
                self.git("tag", "--force", tag, "HEAD^")
                with self.assertRaisesRegex(ValueError, "source commit"):
                    check_release.validate(
                        self.root,
                        publish=True,
                        tag=tag,
                        release=draft,
                        allow_draft=True,
                    )
                self.git("tag", "--force", tag, "HEAD")
        # Build-only refuses allow_draft=True, and non-bool allow_draft refuses.
        with self.assertRaisesRegex(ValueError, "explicit publication"):
            check_release.validate(self.root, allow_draft=True)
        for bad_flag in (1, "true", None):
            with self.subTest(allow_draft=bad_flag), self.assertRaises(ValueError):
                check_release.validate(self.root, allow_draft=bad_flag)

    def test_select_release_for_tag_handles_paginated_flat_draft_and_duplicate_cases(
        self,
    ):
        other = {"id": 10, "tag_name": "v1.6.9", "draft": False}
        published = {"id": 11, "tag_name": "v1.6.0", "draft": False}
        draft = {"id": 12, "tag_name": "v1.6.0", "draft": True}
        # Exact single published match in flat or paginated form.
        for inventory in ([other, published], [[other], [published]]):
            with self.subTest(inventory=inventory):
                self.assertEqual(
                    check_release.select_release_for_tag(inventory, "v1.6.0"),
                    published,
                )
                self.assertEqual(
                    check_release.select_release_for_tag(
                        inventory, "v1.6.0", allow_draft=True
                    ),
                    published,
                )
        # Single draft match requires allow_draft=True.
        for inventory in ([other, draft], [[other], [draft]]):
            with self.subTest(draft_inventory=inventory):
                with self.assertRaisesRegex(ValueError, "tag/draft state"):
                    check_release.select_release_for_tag(inventory, "v1.6.0")
                self.assertEqual(
                    check_release.select_release_for_tag(
                        inventory, "v1.6.0", allow_draft=True
                    ),
                    draft,
                )
        # 999 flat records (below 1000 cap) still succeed.
        self.assertEqual(
            check_release.select_release_for_tag([other] * 998 + [published], "v1.6.0"),
            published,
        )
        # Zero matches or duplicate matches (including draft+published) fail closed.
        for bad_inventory in (
            [],
            [[]],
            [other],
            [[other], []],
            [published, draft],
            [[published], [draft]],
            [draft, {**draft, "id": 13}],
            [published, {**published, "id": 14}],
            [{**published, "id": 0}],
            [{**published, "id": -1}],
            [{**published, "id": True}],
            [{**published, "id": "11"}],
            [{"tag_name": "v1.6.0", "draft": False}],
            [{**published, "draft": 0}],
            [{**published, "draft": None}],
            "not-a-list",
            {"tag_name": "v1.6.0"},
            [other, [published]],
            [[other, "bad"]],
            [[other]] * 11,
            [[other] * 101],
            [[other] * 100] * 10,
            [other] * 1000,
        ):
            for allow_draft in (False, True):
                with (
                    self.subTest(
                        inventory=type(bad_inventory).__name__, allow_draft=allow_draft
                    ),
                    self.assertRaises(ValueError),
                ):
                    check_release.select_release_for_tag(
                        bad_inventory, "v1.6.0", allow_draft=allow_draft
                    )
        for bad_tag in ("", None, 123):
            with self.subTest(tag=bad_tag), self.assertRaises(ValueError):
                check_release.select_release_for_tag([published], bad_tag)

    def test_cli_select_release_and_allow_draft_flags_fail_closed_without_echoing_body(
        self,
    ):
        tag, draft = self.release(draft=True, release_id=55)
        body_marker = "RELEASE_BODY_MARKER_DO_NOT_ECHO"
        draft["body"] = body_marker
        draft_file = self.root.parent / "draft-release.json"
        draft_file.write_text(json.dumps(draft))
        releases_file = self.root.parent / "releases.json"
        releases_file.write_text(json.dumps([[draft]]))
        tool = APP / "tools/check_release.py"
        base = [sys.executable, "-B", str(tool), "--root", str(self.root)]

        selected = subprocess.run(
            [
                *base,
                "--select-release",
                "--allow-draft",
                "--tag",
                tag,
                "--releases-json",
                str(releases_file),
            ],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(selected.returncode, 0, selected.stderr)
        self.assertEqual(json.loads(selected.stdout)["id"], 55)

        validated = subprocess.run(
            [
                *base,
                "--publish",
                "--allow-draft",
                "--tag",
                tag,
                "--release-json",
                str(draft_file),
            ],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(validated.returncode, 0, validated.stderr)
        self.assertTrue(json.loads(validated.stdout)["publish_validated"])

        # Draft selection without --allow-draft and corrupt/duplicate inventories refuse without leaking body.
        for payload in (
            json.dumps([[draft]]),
            json.dumps([[draft, {**draft, "id": 56}]]),
            '{"broken": "' + body_marker,
        ):
            releases_file.write_text(payload)
            refused = subprocess.run(
                [
                    *base,
                    "--select-release",
                    "--tag",
                    tag,
                    "--releases-json",
                    str(releases_file),
                ],
                env=self.env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(refused.returncode, 1)
            self.assertIn("Release validation refused:", refused.stderr)
            self.assertNotIn(body_marker, refused.stderr)
            self.assertNotIn("Traceback", refused.stderr)

        # Illegal CLI flag combinations refuse cleanly.
        for bad_args in (
            ["--allow-draft"],
            ["--check-draft-publishable"],
            [
                "--publish",
                "--check-draft-publishable",
                "--tag",
                tag,
                "--release-json",
                str(draft_file),
                "--releases-json",
                str(releases_file),
            ],
            [
                "--publish",
                "--allow-draft",
                "--check-draft-publishable",
                "--tag",
                tag,
                "--release-json",
                str(draft_file),
            ],
            [
                "--publish",
                "--allow-draft",
                "--require-listed",
                "--tag",
                tag,
                "--release-json",
                str(draft_file),
            ],
            [
                "--publish",
                "--allow-draft",
                "--check-draft-publishable",
                "--require-listed",
                "--tag",
                tag,
                "--release-json",
                str(draft_file),
                "--releases-json",
                str(releases_file),
            ],
            [
                "--select-release",
                "--check-draft-publishable",
                "--tag",
                tag,
                "--releases-json",
                str(releases_file),
            ],
            [
                "--select-release",
                "--publish",
                "--tag",
                tag,
                "--releases-json",
                str(releases_file),
            ],
            [
                "--select-release",
                "--require-listed",
                "--tag",
                tag,
                "--releases-json",
                str(releases_file),
            ],
            [
                "--select-release",
                "--tag",
                tag,
                "--releases-json",
                str(releases_file),
                "--release-json",
                str(draft_file),
            ],
            ["--select-release", "--tag", tag],
            ["--select-release", "--releases-json", str(releases_file)],
        ):
            with self.subTest(bad_args=bad_args):
                result = subprocess.run(
                    [*base, *bad_args],
                    env=self.env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 2)

    def test_check_draft_publishable_enforces_channel_head_and_pagination_bounds(self):
        devel_id = {
            "release_channel": "devel",
            "tag": "v1.9.761.dev0",
            "distribution_version": "1.9.761.dev0",
        }
        matching_draft = {
            "id": 91,
            "tag_name": "v1.9.761.dev0",
            "draft": True,
            "prerelease": True,
        }
        older_devel = {
            "id": 80,
            "tag_name": "v1.9.725.dev0",
            "draft": False,
            "prerelease": True,
        }
        same_devel = {
            "id": 81,
            "tag_name": "v1.9.761.dev0",
            "draft": False,
            "prerelease": True,
        }
        newer_devel = {
            "id": 82,
            "tag_name": "v1.9.800.dev0",
            "draft": False,
            "prerelease": True,
        }
        higher_stable = {
            "id": 83,
            "tag_name": "v2.0.0",
            "draft": False,
            "prerelease": False,
        }
        # Empty repo, first channel release, older same-channel + higher other-channel,
        # and 999 records when the draft itself is already counted all succeed.
        filler = {
            "id": 1,
            "tag_name": "v1.9.1.dev0",
            "draft": False,
            "prerelease": True,
        }
        for good in (
            [[]],
            [[higher_stable]],
            [[older_devel, higher_stable]],
            [[matching_draft, older_devel, higher_stable]],
            [[filler] * 100] * 9 + [[filler] * 98 + [matching_draft]],
        ):
            with self.subTest(good_pages=len(good)):
                check_release.check_draft_publishable(devel_id, releases=good)

        # Equal or newer same-channel release (including on a later page) withholds publication.
        for non_advancing in (
            [[newer_devel]],
            [[matching_draft, newer_devel]],
            [[older_devel], [newer_devel]],
        ):
            with (
                self.subTest(non_advancing=non_advancing),
                self.assertRaisesRegex(
                    ValueError, "Draft release does not advance the public channel"
                ),
            ):
                check_release.check_draft_publishable(devel_id, releases=non_advancing)

        # Non-draft same-tag record, duplicate draft, malformed shape, or pagination overflow refuse.
        for bad in (
            [],
            "not-a-list",
            [older_devel],
            [[same_devel]],
            [[matching_draft, {**matching_draft, "id": 92}]],
            [[matching_draft, "bad"]],
            [[filler] * 101],
            [[filler] * 100] * 10,
            [[filler] * 100] * 9 + [[filler] * 99],
            [[filler]] * 11,
        ):
            with self.subTest(bad=type(bad).__name__), self.assertRaises(ValueError):
                check_release.check_draft_publishable(devel_id, releases=bad)

        # CLI --check-draft-publishable succeeds for advancing draft and refuses non-advancing or non-draft.
        self.git("checkout", "-B", "devel")
        self.set_channel("devel", series="1.9")
        self.git("update-ref", "refs/remotes/origin/devel", "HEAD")
        tag, draft = self.release(channel="devel", draft=True, release_id=95)
        draft_file = self.root.parent / "cli-draft.json"
        draft_file.write_text(json.dumps(draft))
        releases_file = self.root.parent / "cli-prepublish.json"
        tool = APP / "tools/check_release.py"
        base = [
            sys.executable,
            "-B",
            str(tool),
            "--root",
            str(self.root),
            "--publish",
            "--allow-draft",
            "--tag",
            tag,
            "--release-json",
            str(draft_file),
            "--check-draft-publishable",
            "--releases-json",
            str(releases_file),
        ]
        releases_file.write_text(json.dumps([[draft]]))
        ok = subprocess.run(
            base, env=self.env, capture_output=True, text=True, timeout=10
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertTrue(json.loads(ok.stdout)["publish_validated"])

        releases_file.write_text(
            json.dumps(
                [
                    [
                        draft,
                        {
                            "id": 96,
                            "tag_name": "v1.9.999.dev0",
                            "draft": False,
                            "prerelease": True,
                        },
                    ]
                ]
            )
        )
        refused = subprocess.run(
            base, env=self.env, capture_output=True, text=True, timeout=10
        )
        self.assertEqual(refused.returncode, 1)
        self.assertIn("does not advance the public channel", refused.stderr)

        # Non-draft --release-json refuses under --check-draft-publishable.
        published_file = self.root.parent / "cli-published.json"
        published_file.write_text(
            json.dumps(
                {**draft, "draft": False, "published_at": "2026-11-13T00:00:00Z"}
            )
        )
        releases_file.write_text(json.dumps([[]]))
        non_draft = subprocess.run(
            [
                *base[: base.index("--release-json") + 1],
                str(published_file),
                *base[base.index("--check-draft-publishable") :],
            ],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(non_draft.returncode, 1)
        self.assertIn("Expected a draft GitHub release", non_draft.stderr)

    def test_bounded_json_rejects_symlinks_special_files_oversize_duplicates_and_constants(
        self,
    ):
        work = self.root.parent / "bounded-json"
        work.mkdir()
        valid = work / "valid.json"
        valid.write_text('{"ok": true}')
        self.assertEqual(check_release.bounded_json(valid, 64), {"ok": True})

        link = work / "link.json"
        link.symlink_to(valid)
        fifo = work / "pipe.json"
        os.mkfifo(fifo)
        for non_regular in (link, work, fifo):
            with (
                self.subTest(path=non_regular.name),
                self.assertRaisesRegex(ValueError, "bounded regular"),
            ):
                check_release.bounded_json(non_regular, 64)

        oversize = work / "big.json"
        oversize.write_text('{"x": "' + ("a" * 100) + '"}')
        with self.assertRaisesRegex(ValueError, "bounded regular"):
            check_release.bounded_json(oversize, 32)

        for name, payload, pattern in (
            ("dup.json", '{"draft": false, "draft": true}', "Duplicate JSON"),
            ("nan.json", '{"x": NaN}', "Invalid JSON metadata constant"),
            ("inf.json", '{"x": Infinity}', "Invalid JSON metadata constant"),
            ("ninf.json", '{"x": -Infinity}', "Invalid JSON metadata constant"),
        ):
            target = work / name
            target.write_text(payload)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, pattern):
                check_release.bounded_json(target, 128)

        # CLI --release-json and --releases-json use bounded_json and fail closed.
        tag, release = self.release()
        real_release = work / "real-release.json"
        real_release.write_text(json.dumps(release))
        link_release = work / "link-release.json"
        link_release.symlink_to(real_release)
        dup_release = work / "dup-release.json"
        dup_release.write_text(
            '{"tag_name":"v1.6.0","draft":false,"draft":true,"prerelease":false,"published_at":"2026-11-13T00:00:00Z"}'
        )
        tool = APP / "tools/check_release.py"
        for bad_file in (link_release, dup_release):
            with self.subTest(cli_release=bad_file.name):
                res = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(tool),
                        "--root",
                        str(self.root),
                        "--publish",
                        "--tag",
                        tag,
                        "--release-json",
                        str(bad_file),
                    ],
                    env=self.env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(res.returncode, 1)
                self.assertIn("Release validation refused:", res.stderr)
                self.assertNotIn("Traceback", res.stderr)

    def test_workflows_gate_publication_and_enable_devel_checks(self):
        workflow = (APP / ".github/workflows/publish.yml").read_text()
        self.assertIn("release_tag:", workflow)
        self.assertIn("github.event.release.tag_name || inputs.release_tag", workflow)
        self.assertIn("gh api --hostname github.com", workflow)
        self.assertIn("repos/groopcd/oc-box/releases/tags/$RELEASE_TAG", workflow)
        self.assertIn("tools/check_release.py --publish", workflow)
        self.assertIn("needs.build.outputs.publish_validated == 'true'", workflow)
        self.assertIn("name: pypi", workflow)
        self.assertNotIn("skip-existing", workflow)
        for name in ("ci.yml", "distros.yml"):
            with self.subTest(workflow=name):
                source = (APP / ".github/workflows" / name).read_text()
                selected = re.search(
                    r"(?m)^  push:\n    branches: \[([^\]\n]+)\]$", source
                )
                self.assertIsNotNone(selected)
                filters = [item.strip().strip("'\"") for item in selected[1].split(",")]
                branches = [
                    "master",
                    "devel",
                    "feature/history-sync",
                    "fix/web-open-sessions",
                ]
                if name == "ci.yml":
                    branches.append("fix/devel-history-sync-timeout")
                for branch in branches:
                    with self.subTest(branch=branch):
                        self.assertTrue(
                            any(fnmatch.fnmatchcase(branch, item) for item in filters)
                        )
                self.assertFalse(
                    any(
                        fnmatch.fnmatchcase("unrelated-branch", item)
                        for item in filters
                    )
                )
        native = (APP / ".github/workflows/ci.yml").read_text()
        command = 'python3 -B tests/smoke_web_studio_live_v2.py --opencode "$RUNNER_TEMP/opencode-v2/node_modules/.bin/opencode"'
        self.assertEqual(native.count(command), 1)
        self.assertLess(
            native.index("tests/smoke_sharing_v2.py"), native.index(command)
        )
        ui_state = 'python3 -B tests/smoke_ui_state_v2.py --opencode "$RUNNER_TEMP/opencode-v2/node_modules/.bin/opencode"'
        self.assertEqual(native.count(ui_state), 1)
        self.assertLess(native.index(command), native.index(ui_state))
        self.assertIn("@opencode/cli@2.2.6", native)


class BuildBackendChannelTests(unittest.TestCase):
    def test_gitless_backend_preserves_channel_and_rejects_relabelled_metadata(self):
        # Exercise the actual backend and runtime version reader, stubbing only
        # the external setuptools boundary so the unit suite stays stdlib-only.
        original_source = (APP / check_release.SOURCE).read_text()
        series, tracked_channel, baseline = check_release.source_identity(
            original_source
        )
        cases = (
            ("stable", "stable", {}, True),
            ("devel", "devel", {}, True),
            ("stable", "devel", {}, False),
            ("devel", "stable", {}, False),
            ("stable", "stable", {"commit_count": baseline + 24}, False),
            ("devel", "devel", {"version": f"{series}.23.dev1+gabcdef0"}, False),
            ("devel", "devel", {"release_channel": None}, False),
        )
        runner = """import json,runpy,sys,types
from pathlib import Path
setuptools=types.ModuleType('setuptools')
def setup(**kwargs):
    target=Path('rebuilt-source')
    kwargs['cmdclass']['sdist']().make_release_tree(target, [])
    print(json.dumps({'version':kwargs['version'], 'build':json.loads((target/'build-info.json').read_text())}))
setuptools.setup=setup
sys.modules['setuptools']=setuptools
for module, name in (('setuptools.command.build_py','build_py'), ('setuptools.command.sdist','sdist')):
    stub=types.ModuleType(module)
    class Command:
        def make_release_tree(self, base_dir, files):
            Path(base_dir).mkdir()
    setattr(stub, name, Command)
    sys.modules[module]=stub
runpy.run_path('src/_oc_box_build.py', run_name='__main__')
"""
        for source_channel, metadata_channel, changes, accepted in cases:
            with (
                self.subTest(
                    source_channel=source_channel,
                    metadata_channel=metadata_channel,
                    changes=changes,
                ),
                tempfile.TemporaryDirectory(
                    prefix="oc-box-gitless-build-"
                ) as temporary,
            ):
                root = Path(temporary)
                package = root / "src/oc_box"
                package.mkdir(parents=True)
                for name in ("__init__.py", "paths.py", "installation.py"):
                    shutil.copyfile(APP / "src/oc_box" / name, package / name)
                # Channel changes are tracked constants, never env switches.
                source = original_source.replace(
                    f'RELEASE_CHANNEL = "{tracked_channel}"',
                    f'RELEASE_CHANNEL = "{source_channel}"',
                )
                (package / "version_info.py").write_text(source)
                shutil.copyfile(
                    APP / "src/_oc_box_build.py", root / "src/_oc_box_build.py"
                )
                public = f"{series}.23" + (
                    ".dev0" if metadata_channel == "devel" else ""
                )
                build = {
                    "version": public + "+gabcdef0",
                    "commit": "abcdef0" * 5 + "abcde",
                    "commit_count": baseline + 23,
                    "dirty": False,
                    "release_channel": metadata_channel,
                    **changes,
                }
                (root / "build-info.json").write_text(json.dumps(build))
                result = subprocess.run(
                    [sys.executable, "-B", "-c", runner],
                    cwd=root,
                    env={
                        **os.environ,
                        "PYTHONPATH": "",
                        "RELEASE_CHANNEL": "devel"
                        if source_channel == "stable"
                        else "stable",
                        "OC_BOX_RELEASE_CHANNEL": "devel"
                        if source_channel == "stable"
                        else "stable",
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if accepted:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        json.loads(result.stdout), {"version": public, "build": build}
                    )
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(
                        "Build metadata does not match the tracked source",
                        result.stderr,
                    )


if __name__ == "__main__":
    unittest.main()
