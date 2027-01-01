"""Bounded offline evaluation of the actual announcement routing/argv wiring.

This is not a GitHub Actions runner. Evaluate the small boolean expressions used
by these jobs and execute their actual preflight/argv scripts with synthetic
inputs; no GitHub or Buffer credentials, services or mutations are involved.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


APP = Path(__file__).resolve().parents[1]


def job(source, name):
    return re.search(
        r"^  " + re.escape(name) + r":\n(.*?)(?=^  [A-Za-z_]+:|\Z)",
        source,
        re.MULTILINE | re.DOTALL,
    )[1]


def expression(source, name):
    return re.search(
        r"^\s+" + re.escape(name) + r": \$\{\{ (.+) \}\}$",
        source,
        re.MULTILINE,
    )[1]


def condition(source):
    return " ".join(
        re.search(r"^    if: >-\n((?:      .+\n)+)", source, re.MULTILINE)[1].split()
    )


def inline_python(source, step_name=None):
    if step_name is not None:
        source = source.split("      - name: " + step_name + "\n", 1)[1]
    return textwrap.dedent(
        source.split("python -I - <<'PY'\n", 1)[1].split("\n          PY", 1)[0]
    )


def evaluate(value, context):
    value = value.replace("&&", " and ").replace("||", " or ")
    value = re.sub(r"!(?=[A-Za-z_(])", " not ", value).strip()
    for key in sorted(context, key=len, reverse=True):
        value = value.replace(key, repr(context[key]))
    return eval(
        value,
        {
            "__builtins__": {},
            "endsWith": lambda s, suffix: s.endswith(suffix),
            "contains": lambda s, part: part.casefold() in s.casefold(),
        },
    )


class ChangelogWorkflowTests(unittest.TestCase):
    def test_linkedin_only_docs_never_trigger_a_site_deploy(self):
        pages = (APP / ".github/workflows/docs-pages.yml").read_text()
        paths = pages.split("    paths:\n", 1)[1].split("  workflow_dispatch:", 1)[0]
        listed = re.findall(r"^      - '([^']+)'$", paths, re.M)
        for name in ("docs/release-announcements.md", "docs/linkedin-editorial.md"):
            with self.subTest(name=name):
                self.assertTrue((APP / name).is_file())
                self.assertGreater(listed.index("!" + name), listed.index("docs/**"))

    def test_the_site_build_gets_no_token_from_the_release_fetch(self):
        build = job((APP / ".github/workflows/docs-pages.yml").read_text(), "build")
        trusted = [
            step
            for step in build.split("\n      - ")
            if "github.token" in step or "secrets." in step
        ]
        self.assertEqual(len(trusted), 1)
        self.assertIn("node scripts/fetch-release-snapshot.mjs", trusted[0])
        self.assertNotIn("npm ", trusted[0])

    def test_release_routes_share_a_master_dispatch_without_a_release_write_token(self):
        workflows = APP / ".github/workflows"
        refresh = (workflows / "refresh-release-changelog.yml").read_text()
        publish = job((workflows / "publish.yml").read_text(), "changelog")
        pages = (workflows / "docs-pages.yml").read_text()
        self.assertIn("  release:\n    types: [published]\n", refresh)
        self.assertIn("  workflow_call:\n", refresh)
        self.assertIn("needs: github_release", publish)
        self.assertIn(
            "if: ${{ !cancelled() && needs.github_release.result == 'success' }}",
            publish,
        )
        self.assertIn(
            "uses: ./.github/workflows/refresh-release-changelog.yml", publish
        )
        self.assertIn("actions: write", publish)
        self.assertNotIn("contents: write", job(refresh, "dispatch"))
        self.assertIn("github.ref == 'refs/heads/master'", job(pages, "build"))
        self.assertIn("needs: [build, codeql]", job(pages, "deploy"))

        script = textwrap.dedent(
            job(refresh, "dispatch").split("        run: |\n", 1)[1]
        )
        with tempfile.TemporaryDirectory() as temporary:
            gh = Path(temporary) / "gh"
            gh.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            gh.chmod(0o700)
            for tag in ("v2.0.96", "v2.1.68.dev0", "../../master", "v2.1.68.dev0\n"):
                with self.subTest(tag=tag):
                    result = subprocess.run(
                        ["bash", "-c", script],
                        env={"PATH": f"{temporary}:{os.defpath}", "RELEASE_TAG": tag},
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    if tag in ("v2.0.96", "v2.1.68.dev0"):
                        self.assertEqual(result.returncode, 0)
                        self.assertEqual(
                            result.stdout.splitlines(),
                            [
                                "workflow",
                                "run",
                                "docs-pages.yml",
                                "--repo",
                                "groopcd/oc-box",
                                "--ref",
                                "master",
                                "--raw-field",
                                f"release_tag={tag}",
                            ],
                        )
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(result.stdout, "")


class AnnouncementWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.publisher = (APP / ".github/workflows/publish.yml").read_text()
        cls.linkedin = (APP / ".github/workflows/linkedin.yml").read_text()
        cls.hook = job(cls.publisher, "linkedin")

    def context(self, **changes):
        return {
            "github.event.release.tag_name": "",
            "github.event.release.body": "",
            "inputs.release_tag": "",
            "inputs.run_linkedin": False,
            "inputs.skip_linkedin": False,
            "vars.LINKEDIN_ANNOUNCEMENTS": "true",
            "cancelled()": False,
            "needs.candidate.result": "success",
            "needs.build.result": "success",
            "needs.candidate.outputs.route": "legacy",
            "needs.candidate.outputs.reused": "false",
            "needs.candidate.outputs.release_skip_linkedin": "false",
            "needs.publish.result": "success",
            "needs.build.outputs.publish_validated": "true",
            "secrets.BUFFER_API_KEY": "synthetic-only",
            **changes,
        }

    def test_publication_runs_no_social_step_unless_requested(self):
        block = self.publisher.split("      run_linkedin:\n", 1)[1]
        block = block.split("      skip_linkedin:\n", 1)[0]
        # A string input would make "false" truthy in the job condition.
        self.assertIn("type: boolean\n", block)
        self.assertIn("default: false\n", block)
        # A release event has no inputs, so it can never request the step.
        for source in ("github.event.release.tag_name", "inputs.release_tag"):
            for tag in ("v1.6.99", "v1.7.250.dev0"):
                context = self.context(**{source: tag})
                with self.subTest(source=source, tag=tag):
                    self.assertFalse(evaluate(condition(self.hook), context))
        called = self.linkedin.split("      action:\n", 1)[1]
        called = called.split("      release_tag:\n", 1)[0]
        self.assertIn("required: true\n", called)
        self.assertNotIn("default:", called)

    def test_publication_is_the_only_automatic_route_to_linkedin(self):
        workflows = (APP / ".github/workflows").glob("*.yml")
        callers = [
            path.name
            for path in workflows
            for _ in range(
                path.read_text().count("uses: ./.github/workflows/linkedin.yml")
            )
        ]
        self.assertEqual(callers, ["publish.yml"])
        triggers = self.linkedin.split("\non:\n", 1)[1].split("\npermissions:\n", 1)[0]
        self.assertEqual(
            re.findall(r"^  (\w+):$", triggers, re.M),
            ["workflow_call", "workflow_dispatch"],
        )

    def test_requested_devel_publication_only_previews_without_key(self):
        for enabled in ("true", "false", ""):
            context = self.context(
                **{
                    "inputs.release_tag": "v1.7.250.dev0",
                    "inputs.run_linkedin": True,
                    "vars.LINKEDIN_ANNOUNCEMENTS": enabled,
                }
            )
            with self.subTest(enabled=enabled):
                self.assertTrue(evaluate(condition(self.hook), context))
                self.assertEqual(
                    evaluate(expression(self.hook, "action"), context), "preview"
                )
                self.assertEqual(
                    evaluate(expression(self.hook, "BUFFER_API_KEY"), context), ""
                )
                self.assertEqual(
                    evaluate(expression(self.hook, "release_tag"), context),
                    "v1.7.250.dev0",
                )

    def test_requested_publication_still_honours_skips_and_channel_routing(self):
        routes = (
            ("requested", "", False, "false", True),
            ("skip-input", "", True, "false", False),
            ("release-body-skip", "", False, "true", False),
            (
                "unrelated-marker",
                "<!-- linkedin-image:readme-tui -->",
                False,
                "false",
                True,
            ),
            ("linkedin-skip", "<!-- linkedin:skip -->", False, "false", False),
            ("oc-box-skip", "<!-- oc-box: skip-linkedin -->", False, "false", False),
        )
        for tag in ("v1.6.99", "v1.7.250.dev0"):
            for enabled in ("true", "false", ""):
                for route, body, skip, release_skip, allowed in routes:
                    context = self.context(
                        **{
                            "inputs.release_tag": tag,
                            "github.event.release.body": body,
                            "inputs.run_linkedin": True,
                            "inputs.skip_linkedin": skip,
                            "needs.candidate.outputs.release_skip_linkedin": release_skip,
                            "vars.LINKEDIN_ANNOUNCEMENTS": enabled,
                        }
                    )
                    with self.subTest(tag=tag, enabled=enabled, route=route):
                        self.assertEqual(
                            bool(evaluate(condition(self.hook), context)),
                            allowed and (tag.endswith(".dev0") or enabled == "true"),
                        )

    def test_github_release_and_publish_job_routing_matrix(self):
        gh_release_cond = condition(job(self.publisher, "github_release"))
        publish_cond = condition(job(self.publisher, "publish"))

        def route_context(**changes):
            return {
                "success()": True,
                "always()": True,
                "cancelled()": False,
                "github.event_name": "workflow_dispatch",
                "inputs.publish": True,
                "needs.candidate.result": "success",
                "needs.candidate.outputs.route": "legacy",
                "needs.source.result": "success",
                "needs.distros.result": "success",
                "needs.codeql.result": "success",
                "needs.sdk_audit.result": "skipped",
                "needs.candidate.outputs.reused": "false",
                "needs.build.result": "success",
                "needs.github_release.result": "success",
                "needs.candidate.outputs.release_draft": "true",
                "needs.build.outputs.publish_validated": "true",
                **changes,
            }

        # Draft workflow_dispatch runs github_release, then publish only on github_release success.
        self.assertTrue(evaluate(gh_release_cond, route_context()))
        self.assertTrue(evaluate(publish_cond, route_context()))
        for bad_gh in ("failure", "skipped", "cancelled"):
            with self.subTest(draft_github_release=bad_gh):
                self.assertFalse(
                    evaluate(
                        publish_cond,
                        route_context(**{"needs.github_release.result": bad_gh}),
                    )
                )

        # Already-published workflow_dispatch skips github_release and still runs publish.
        pub_dispatch = route_context(
            **{
                "needs.candidate.outputs.release_draft": "false",
                "needs.github_release.result": "skipped",
            }
        )
        self.assertFalse(evaluate(gh_release_cond, pub_dispatch))
        self.assertTrue(evaluate(publish_cond, pub_dispatch))

        # release event skips github_release and still runs publish.
        rel_event = route_context(
            **{
                "github.event_name": "release",
                "inputs.publish": False,
                "needs.candidate.outputs.release_draft": "false",
                "needs.github_release.result": "skipped",
            }
        )
        self.assertFalse(evaluate(gh_release_cond, rel_event))
        self.assertTrue(evaluate(publish_cond, rel_event))

        # Preflight (workflow_dispatch with publish=false) runs neither github_release nor publish.
        preflight = route_context(
            **{
                "inputs.publish": False,
                "needs.candidate.outputs.release_draft": "",
                "needs.github_release.result": "skipped",
                "needs.build.outputs.publish_validated": "",
            }
        )
        self.assertFalse(evaluate(gh_release_cond, preflight))
        self.assertFalse(evaluate(publish_cond, preflight))

        # Studio route never runs github_release, requires workflow_dispatch + publish + non-draft.
        studio_ok = route_context(
            **{
                "needs.candidate.outputs.route": "studio",
                "needs.candidate.outputs.release_draft": "false",
                "needs.github_release.result": "skipped",
            }
        )
        self.assertFalse(evaluate(gh_release_cond, studio_ok))
        self.assertTrue(evaluate(publish_cond, studio_ok))
        self.assertFalse(
            evaluate(
                publish_cond,
                route_context(
                    **{
                        "needs.candidate.outputs.route": "studio",
                        "github.event_name": "release",
                        "inputs.publish": False,
                        "needs.candidate.outputs.release_draft": "false",
                        "needs.github_release.result": "skipped",
                    }
                ),
            )
        )
        self.assertFalse(
            evaluate(
                publish_cond,
                route_context(
                    **{
                        "needs.candidate.outputs.route": "studio",
                        "needs.candidate.outputs.release_draft": "true",
                        "needs.github_release.result": "skipped",
                    }
                ),
            )
        )
        self.assertFalse(
            evaluate(
                gh_release_cond,
                route_context(**{"needs.candidate.outputs.route": "studio"}),
            )
        )

        # Cancelled workflow or any failed/skipped upstream gate blocks publish.
        self.assertFalse(evaluate(publish_cond, route_context(**{"cancelled()": True})))
        for upstream in (
            "needs.candidate.result",
            "needs.source.result",
            "needs.distros.result",
            "needs.codeql.result",
            "needs.build.result",
        ):
            for bad in ("failure", "skipped", "cancelled"):
                with self.subTest(upstream=upstream, state=bad):
                    self.assertFalse(
                        evaluate(publish_cond, route_context(**{upstream: bad}))
                    )
        self.assertFalse(
            evaluate(
                publish_cond,
                route_context(**{"needs.build.outputs.publish_validated": ""}),
            )
        )

    def test_candidate_release_metadata_extractor_detects_skip_markers_case_insensitively(
        self,
    ):
        publication_job = job(self.publisher, "publication_status")
        script = textwrap.dedent(
            publication_job.split("PUBLISHED=\"$published\" python - <<'PY'\n", 1)[
                1
            ].split("\n          PY", 1)[0]
        )
        draft_base = {
            "tag_name": "v1.9.100.dev0",
            "prerelease": True,
            "published_at": None,
            "url": "https://api.github.com/private/release",
            "upload_url": "https://uploads.github.com/private",
            "assets": [
                {
                    "name": "SHA256SUMS",
                    "state": "uploaded",
                    "size": 128,
                    "digest": "sha256:" + "a" * 64,
                    "browser_download_url": "https://private.invalid/asset",
                    "uploader": {"login": "private"},
                }
            ],
        }
        cases = (
            (
                {**draft_base, "id": 10, "draft": True, "body": None},
                True,
                "true",
                "false",
            ),
            ({"id": 11, "draft": False, "body": "## Notes"}, True, "false", "false"),
            (
                {
                    **draft_base,
                    "id": 12,
                    "draft": True,
                    "body": "Notes\n<!-- LINKEDIN:SKIP -->",
                },
                True,
                "true",
                "true",
            ),
            (
                {"id": 13, "draft": False, "body": "<!-- Oc-Box: Skip-LinkedIn -->"},
                True,
                "false",
                "true",
            ),
            ({**draft_base, "id": 0, "draft": True, "body": ""}, False, "", ""),
            ({**draft_base, "id": True, "draft": True, "body": ""}, False, "", ""),
            ({**draft_base, "id": 14, "draft": "true", "body": ""}, False, "", ""),
            ({"id": 15, "draft": False, "body": 123}, False, "", ""),
            ({**draft_base, "id": 16, "draft": True, "tag_name": None}, False, "", ""),
            (
                {**draft_base, "id": 17, "draft": True, "prerelease": "true"},
                False,
                "",
                "",
            ),
            ({**draft_base, "id": 18, "draft": True, "assets": None}, False, "", ""),
            (
                {**draft_base, "id": 19, "draft": True, "assets": [{"name": 42}]},
                False,
                "",
                "",
            ),
        )
        for index, (payload, ok, draft, skip) in enumerate(cases):
            with (
                self.subTest(case=index, payload=payload),
                tempfile.TemporaryDirectory() as work,
            ):
                root = Path(work)
                (root / "oc-box-existing-release.json").write_text(json.dumps(payload))
                output = root / "output"
                result = subprocess.run(
                    [sys.executable, "-c", script],
                    env={
                        "PATH": os.defpath,
                        "RUNNER_TEMP": work,
                        "GITHUB_OUTPUT": str(output),
                        "PUBLISHED": "false",
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode == 0, ok, result.stderr)
                meta_path = root / "draft-release-meta/release.json"
                if ok:
                    self.assertEqual(
                        output.read_text(),
                        f"already_published=false\n"
                        f"release_id={payload['id']}\n"
                        f"release_draft={draft}\n"
                        f"release_skip_linkedin={skip}\n",
                    )
                    if draft == "true":
                        self.assertTrue(meta_path.is_file())
                        meta = json.loads(meta_path.read_text())
                        self.assertEqual(
                            set(meta),
                            {
                                "id",
                                "tag_name",
                                "draft",
                                "prerelease",
                                "published_at",
                                "assets",
                            },
                        )
                        self.assertNotIn("body", meta)
                        self.assertNotIn("url", meta)
                        self.assertNotIn("upload_url", meta)
                        self.assertEqual(
                            meta["assets"],
                            [
                                {
                                    "name": "SHA256SUMS",
                                    "state": "uploaded",
                                    "size": 128,
                                    "digest": "sha256:" + "a" * 64,
                                }
                            ],
                        )
                    else:
                        self.assertFalse(meta_path.exists())
                else:
                    self.assertFalse(output.exists())
                    self.assertFalse(meta_path.exists())

    def test_requested_stable_posting_retains_enable_and_publish_success_gates(self):
        for enabled in ("true", "false", ""):
            context = self.context(
                **{
                    "inputs.release_tag": "v1.6.99",
                    "inputs.run_linkedin": True,
                    "vars.LINKEDIN_ANNOUNCEMENTS": enabled,
                }
            )
            with self.subTest(enabled=enabled):
                self.assertEqual(
                    bool(evaluate(condition(self.hook), context)), enabled == "true"
                )
                self.assertEqual(
                    evaluate(expression(self.hook, "action"), context), "announce"
                )
                self.assertEqual(
                    evaluate(expression(self.hook, "BUFFER_API_KEY"), context),
                    "synthetic-only",
                )
        for tag in ("v1.6.99", "v1.7.250.dev0"):
            for state in ("failure", "skipped", "cancelled"):
                context = self.context(
                    **{
                        "inputs.release_tag": tag,
                        "inputs.run_linkedin": True,
                        "needs.publish.result": state,
                    }
                )
                self.assertFalse(evaluate(condition(self.hook), context))
            for validated in ("", "false"):
                context = self.context(
                    **{
                        "inputs.release_tag": tag,
                        "inputs.run_linkedin": True,
                        "needs.build.outputs.publish_validated": validated,
                    }
                )
                self.assertFalse(evaluate(condition(self.hook), context))

    def test_studio_routes_do_not_preview_or_announce(self):
        for route in ("studio", "hold"):
            for tag in ("v1.6.99", "v1.7.250.dev0"):
                context = self.context(
                    **{
                        "needs.candidate.outputs.route": route,
                        "inputs.release_tag": tag,
                        "inputs.run_linkedin": True,
                    }
                )
                self.assertFalse(evaluate(condition(self.hook), context))

    def test_blank_or_preview_action_never_selects_posting(self):
        for mode in ("", "preview", "channels", "announce", "reconcile", "invalid"):
            for enabled in ("true", "false"):
                for ref in ("refs/heads/master", "refs/heads/devel"):
                    context = {
                        "github.repository": "groopcd/oc-box",
                        "github.event_name": "workflow_dispatch",
                        "github.ref": ref,
                        "inputs.action": mode,
                        "vars.LINKEDIN_ANNOUNCEMENTS": enabled,
                    }
                    with self.subTest(mode=mode, enabled=enabled, ref=ref):
                        self.assertEqual(
                            bool(
                                evaluate(
                                    condition(job(self.linkedin, "announcement")),
                                    context,
                                )
                            ),
                            mode in ("announce", "reconcile") and enabled == "true",
                        )
                        self.assertEqual(
                            condition(job(self.linkedin, "artwork")),
                            condition(job(self.linkedin, "announcement")),
                        )
                        self.assertEqual(
                            bool(
                                evaluate(
                                    condition(job(self.linkedin, "inspect")), context
                                )
                            ),
                            mode == "preview",
                        )
                        self.assertEqual(
                            bool(
                                evaluate(
                                    condition(job(self.linkedin, "channels")), context
                                )
                            ),
                            mode == "channels" and ref == "refs/heads/master",
                        )
        self.assertNotIn("inputs.action ||", self.linkedin)

    def test_actual_preflight_scripts_reject_bad_action_or_tag(self):
        for name, modes in (
            ("channels", ("channels",)),
            ("inspect", ("preview",)),
            ("artwork", ("announce", "reconcile")),
            ("announcement", ("announce", "reconcile")),
        ):
            source = job(self.linkedin, name)
            script = inline_python(source)
            for mode in (*modes, "", "invalid"):
                for tag in ("v1.7.250.dev0", "", "v1.7.250.dev0;false", "main"):
                    environment = {
                        "ACTION": mode,
                        "RELEASE_TAG": tag,
                        "POST_ID": "post_123" if mode == "reconcile" else "",
                        "EXPECTED_TEXT_SHA256": "a" * 64 if mode == "announce" else "",
                        "EXPECTED_IMAGE_SHA256": "b" * 64 if mode == "announce" else "",
                        "PATH": os.defpath,
                    }
                    result = subprocess.run(
                        ["python3", "-c", script],
                        env=environment,
                        capture_output=True,
                        timeout=10,
                    )
                    good = mode in modes and (
                        tag == "" if mode == "channels" else tag == "v1.7.250.dev0"
                    )
                    with self.subTest(job=name, mode=mode, tag=tag):
                        self.assertEqual(result.returncode == 0, good)

    def test_manual_approval_hashes_are_quoted_argv_data_not_shell_interpolation(self):
        source = job(self.linkedin, "announcement")
        script = textwrap.dedent(source.rsplit("        run: |\n", 1)[1])
        for name in ("EXPECTED_TEXT_SHA256", "EXPECTED_IMAGE_SHA256"):
            self.assertIn(name + ": ${{ inputs.", source)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            interpreter = root / "linkedin-tools/bin/python"
            interpreter.parent.mkdir(parents=True)
            interpreter.write_text("#!/bin/sh\nprintf '%s\\0' \"$@\"\n")
            interpreter.chmod(0o700)
            hashes = ("a" * 64, '$(touch SHOULD_NOT_EXIST)"; false; #')
            result = subprocess.run(
                ["bash", "-c", script],
                cwd=root,
                env={
                    "PATH": os.defpath,
                    "RUNNER_TEMP": work,
                    "ACTION": "announce",
                    "RELEASE_TAG": "v1.7.250.dev0",
                    "POST_ID": "",
                    "EXPECTED_TEXT_SHA256": hashes[0],
                    "EXPECTED_IMAGE_SHA256": hashes[1],
                },
                capture_output=True,
                timeout=10,
                check=True,
            )
            self.assertEqual(
                result.stdout.decode().split("\0")[:-1],
                [
                    "-B",
                    "tools/announce_release.py",
                    "announce",
                    "--tag",
                    "v1.7.250.dev0",
                    "--expected-text-sha256",
                    hashes[0],
                    "--expected-image-sha256",
                    hashes[1],
                ],
            )
            self.assertFalse((root / "SHOULD_NOT_EXIST").exists())


class SelectedDevelToolFenceTests(unittest.TestCase):
    """Execute the trusted workflow's checks, never the selected tag's code."""

    @classmethod
    def setUpClass(cls):
        source = (APP / ".github/workflows/linkedin.yml").read_text()
        cls.announcement = job(source, "announcement")
        cls.preflight = inline_python(
            cls.announcement, "Validate tag and approval before selecting source"
        )
        cls.fence = inline_python(
            cls.announcement,
            "Verify selected devel tool approval fence without executing it",
        )
        cls.current_tool = (APP / "tools/announce_release.py").read_bytes()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="devel-tool-fence-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {
            "PATH": os.defpath,
            "HOME": str(self.root),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "ACTION": "announce",
            "RELEASE_TAG": "v1.7.250.dev0",
            "POST_ID": "",
            "EXPECTED_TEXT_SHA256": "a" * 64,
            "EXPECTED_IMAGE_SHA256": "b" * 64,
        }

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            env=self.env,
            check=True,
            capture_output=True,
            timeout=10,
        ).stdout

    def selected_tool(self, data):
        path = self.root / "tools/announce_release.py"
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        self.git("init", "--initial-branch=devel")
        self.git("add", "tools/announce_release.py")
        self.git("commit", "-m", "Synthetic selected release")
        self.git("tag", self.env["RELEASE_TAG"])
        return path

    def run_script(self, script, **environment):
        return subprocess.run(
            [sys.executable, "-I", "-c", script],
            cwd=self.root,
            env={**self.env, **environment},
            capture_output=True,
            timeout=10,
        )

    def test_devel_dispatch_hash_matrix_refuses_before_checkout(self):
        for text, image, accepted in (
            ("", "", False),
            ("a" * 64, "", False),
            ("", "b" * 64, False),
            ("a" * 63, "b" * 64, False),
            ("a" * 65, "b" * 64, False),
            ("A" * 64, "b" * 64, False),
            (" a" * 32, "b" * 64, False),
            ("$(touch SHOULD_NOT_EXIST)", "b" * 64, False),
            ("a" * 64, "b" * 64, True),
        ):
            with self.subTest(text=text, image=image):
                result = self.run_script(
                    self.preflight,
                    EXPECTED_TEXT_SHA256=text,
                    EXPECTED_IMAGE_SHA256=image,
                )
                self.assertEqual(result.returncode == 0, accepted)
                self.assertFalse((self.root / ".git").exists())
                self.assertFalse((self.root / "SHOULD_NOT_EXIST").exists())
                if not accepted:
                    self.assertEqual(
                        result.stderr.strip(),
                        b"Release announcement refused: invalid-input-or-approval",
                    )

    def test_old_tag_tool_cannot_reach_secret_stage_with_blank_or_supplied_hashes(self):
        old = (
            b"# Historical release tool: no approval-policy declaration.\n"
            b"from pathlib import Path\n"
            b"Path('SELECTED_TOOL_EXECUTED').write_text('shareNow')\n"
        )
        self.selected_tool(old)
        for text, image in (("", ""), ("a" * 64, "b" * 64)):
            with self.subTest(supplied=bool(text)):
                stages = []
                first = self.run_script(
                    self.preflight,
                    EXPECTED_TEXT_SHA256=text,
                    EXPECTED_IMAGE_SHA256=image,
                )
                if first.returncode == 0:
                    stages.append("checkout")
                    second = self.run_script(self.fence)
                    if second.returncode == 0:
                        stages.append("Buffer-key-step")
                    else:
                        self.assertEqual(
                            second.stderr.strip(),
                            b"Release announcement refused: unverified-devel-approval-tool",
                        )
                self.assertNotIn("Buffer-key-step", stages)
                self.assertEqual(stages, ["checkout"] if text else [])
                self.assertFalse((self.root / "SELECTED_TOOL_EXECUTED").exists())

    def test_stable_automatic_announce_still_accepts_no_approval_inputs(self):
        result = self.run_script(
            self.preflight,
            RELEASE_TAG="v1.6.99",
            EXPECTED_TEXT_SHA256="",
            EXPECTED_IMAGE_SHA256="",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_marked_release_refused_before_preview_or_announcement_dependencies(self):
        self.selected_tool(self.current_tool)
        marker = self.root / ".github/studio-release-policy"
        marker.parent.mkdir()
        marker.write_text("studio-v1\n")
        for marked in (False, True):
            if marked:
                self.git("add", ".github/studio-release-policy")
                self.git("commit", "-m", "Select Studio publication")
            for job_name in ("inspect", "artwork", "announcement"):
                source = job(
                    APP.joinpath(".github/workflows/linkedin.yml").read_text(), job_name
                )
                guard = source.split("name: Refuse marked Studio releases\n", 1)[1]
                script = textwrap.dedent(
                    guard.split("run: |\n", 1)[1].split("\n      - ", 1)[0]
                )
                self.assertNotIn(
                    "BUFFER_API_KEY",
                    source.split("name: Refuse marked Studio releases", 1)[0],
                )
                result = subprocess.run(
                    ["bash", "-e", "-c", script],
                    cwd=self.root,
                    env=self.env,
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode == 0, not marked)

    def test_current_policy_tool_passes_read_only_canonical_byte_check(self):
        self.selected_tool(self.current_tool)
        self.assertEqual(self.run_script(self.preflight).returncode, 0)
        result = self.run_script(self.fence)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("status", "--porcelain"), b"")
        self.assertFalse((self.root / "SELECTED_TOOL_EXECUTED").exists())

    def test_marker_parser_refuses_comment_string_unknown_computed_or_duplicate_policy(
        self,
    ):
        name = b"DEVEL_ANNOUNCEMENT_APPROVAL_POLICY"
        for index, declaration in enumerate(
            (
                b"# " + name + b" = 1\n",
                b'"' + name + b' = 1"\n',
                name + b" = 2\n",
                name + b" = True\n",
                name + b" = 1 + 0\n",
                name + b": int = 1\n",
                name + b" = 1\n" + name + b" = 1\n",
                b"if True:\n    " + name + b" = 1\n",
            )
        ):
            with self.subTest(declaration=declaration):
                # Each selection has its own synthetic tag and actual Git blob.
                self.env["RELEASE_TAG"] = "v1.7." + str(251 + index) + ".dev0"
                self.selected_tool(
                    declaration
                    + b"raise RuntimeError('selected code must never execute')\n"
                )
                result = self.run_script(self.fence)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"selected code must never execute", result.stderr)

    def test_working_file_hash_or_head_tag_mismatch_refuses_before_secret_stage(self):
        path = self.selected_tool(self.current_tool)
        path.write_bytes(self.current_tool + b"\n# changed after checkout\n")
        self.assertNotEqual(self.run_script(self.fence).returncode, 0)
        self.git("add", "tools/announce_release.py")
        self.git("commit", "-m", "Synthetic HEAD no longer selected tag")
        self.assertNotEqual(self.run_script(self.fence).returncode, 0)

    def test_reconcile_requires_post_id_and_verified_tool_but_no_new_post_approval(
        self,
    ):
        self.selected_tool(b"# Historical pre-fence tool.\n")
        environment = {
            "ACTION": "reconcile",
            "POST_ID": "post_123",
            "EXPECTED_TEXT_SHA256": "",
            "EXPECTED_IMAGE_SHA256": "",
        }
        self.assertEqual(self.run_script(self.preflight, **environment).returncode, 0)
        self.assertNotEqual(self.run_script(self.fence, **environment).returncode, 0)
        for change in (
            {"POST_ID": ""},
            {"POST_ID": "bad post"},
            {"EXPECTED_TEXT_SHA256": "a" * 64},
        ):
            with self.subTest(change=change):
                self.assertNotEqual(
                    self.run_script(
                        self.preflight, **{**environment, **change}
                    ).returncode,
                    0,
                )

    def test_workflow_orders_checks_before_checkout_execution_and_buffer_key_exposure(
        self,
    ):
        source = self.announcement
        before = source.index("name: Validate tag and approval before selecting source")
        checkout = source.index("uses: actions/checkout@")
        verify = source.index("name: Verify selected devel tool approval fence")
        dependencies = source.index("name: Install hash-locked card renderer")
        secret = source.index("BUFFER_API_KEY: ${{ secrets.BUFFER_API_KEY }}")
        execution = source.index('args=("$ACTION")')
        self.assertLess(before, checkout)
        self.assertLess(checkout, verify)
        self.assertLess(verify, dependencies)
        self.assertLess(dependencies, secret)
        self.assertLess(secret, execution)
        self.assertIn("ref: refs/tags/${{ inputs.release_tag }}", source)
        self.assertIn("if: endsWith(inputs.release_tag, '.dev0')", source)
        self.assertNotIn("BUFFER_API_KEY", source[:secret])
        self.assertNotIn("tools/announce_release.py", source[:verify])
        self.assertNotIn("exec(", self.fence)
        self.assertNotIn("eval(", self.fence)


if __name__ == "__main__":
    unittest.main()
