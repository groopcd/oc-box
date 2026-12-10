#!/usr/bin/env python3
"""Fail closed on release identity and channel lineage before PyPI publication.

Without --publish, validate a clean full-history source build on any branch.
Publishing additionally requires a published GitHub release JSON document
retrieved from the canonical repository by the workflow (not an event flag).
With --require-listed, also check the public catalogue used by the GitHub
updater. No Git mutation or publication is performed by this validator.
"""

import argparse
import ast
import hashlib
import json
import re
import subprocess
from datetime import datetime
from pathlib import Path


SOURCE = "src/oc_box/version_info.py"
CHANNEL_BRANCHES = {"stable": "master", "devel": "devel"}
STUDIO_POLICY = ".github/studio-release-policy"
STUDIO_V5_PROFILE = "studio-v1"
STUDIO_WORKSPACE_ONLY_PROFILE = "studio-workspace-only-v1"
STUDIO_WORKSPACE_ONLY_V2_PROFILE = "studio-workspace-only-v2"
STUDIO_WORKSPACE_ONLY_PROFILES = (
    STUDIO_WORKSPACE_ONLY_PROFILE,
    STUDIO_WORKSPACE_ONLY_V2_PROFILE,
)


def studio_profile(root, *, commit="HEAD"):
    """Read the exact tracked Studio profile, independent of working-tree bytes."""

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(root), *args], stderr=subprocess.PIPE, timeout=10
        )

    entry = git("ls-tree", commit, "--", STUDIO_POLICY)
    if not entry:
        return None
    if not entry.startswith(b"100644 blob "):
        raise ValueError("Unsupported tracked Studio release policy")
    blob = entry.split(maxsplit=3)[2].decode("ascii")
    size = git("cat-file", "-s", blob)
    for profile in (STUDIO_V5_PROFILE, *STUDIO_WORKSPACE_ONLY_PROFILES):
        marker = (profile + "\n").encode("ascii")
        if (
            size == f"{len(marker)}\n".encode("ascii")
            and git("cat-file", "blob", blob) == marker
        ):
            return profile
    raise ValueError("Unsupported tracked Studio release policy")


def publication_policy(root):
    """Keep Studio profiles on the same manual publication route."""
    return "studio" if studio_profile(root) is not None else "legacy"


def source_identity(text):
    """Read literal tracked constants without importing or executing source."""
    values = {}
    for node in ast.parse(text).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in (
                    "VERSION_SERIES",
                    "RELEASE_CHANNEL",
                    "VERSION_BASE_COMMIT_COUNT",
                ):
                    if target.id in values:
                        raise ValueError("Duplicate source identity constant")
                    values[target.id] = ast.literal_eval(node.value)
    series = values.get("VERSION_SERIES")
    channel = values.get("RELEASE_CHANNEL")
    if (
        not isinstance(series, str)
        or not re.fullmatch(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)", series)
        or not isinstance(channel, str)
        or channel not in CHANNEL_BRANCHES
        or type(values.get("VERSION_BASE_COMMIT_COUNT")) is not int
        or values["VERSION_BASE_COMMIT_COUNT"] != 29
    ):
        raise ValueError("Invalid tracked source release identity")
    major, minor = map(int, series.split("."))
    if (major, minor) >= (1, 8) and channel != ("devel" if minor % 2 else "stable"):
        raise ValueError("New release series require an even stable or odd devel minor")
    return series, channel, values["VERSION_BASE_COMMIT_COUNT"]


def validate(root, *, publish=False, tag=None, release=None):
    root = Path(root).resolve()

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(root), *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()

    if git("rev-parse", "--show-toplevel") != str(root):
        raise ValueError("Run release validation from the repository root")
    if git("rev-parse", "--is-shallow-repository") != "false":
        raise ValueError("Full Git history is required")
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("A clean source checkout is required")
    if git("hash-object", "--no-filters", SOURCE) != git("rev-parse", "HEAD:" + SOURCE):
        raise ValueError("Version source differs from the committed source")
    # Read the committed blob, not an environment override or generated file.
    series, channel, baseline = source_identity(git("show", "HEAD:" + SOURCE))
    count = int(git("rev-list", "--count", "HEAD"))
    if count < baseline:
        raise ValueError("History predates the version baseline")
    commit = git("rev-parse", "HEAD")
    public = f"{series}.{count - baseline}" + (".dev0" if channel == "devel" else "")
    expected_tag = "v" + public
    if publish:
        if tag != expected_tag:
            raise ValueError("Release tag must be " + expected_tag)
        if not isinstance(release, dict):
            raise ValueError("An existing published GitHub release is required")
        if release.get("tag_name") != expected_tag or release.get("draft") is not False:
            raise ValueError("GitHub release tag/draft state does not match")
        if release.get("prerelease") is not (channel == "devel"):
            raise ValueError(
                "GitHub prerelease state does not match the source channel"
            )
        published = release.get("published_at")
        try:
            if not isinstance(published, str):
                raise ValueError
            timestamp = datetime.fromisoformat(published.replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError
        except ValueError:
            raise ValueError("GitHub release must already be published") from None
        if (
            git("rev-parse", "--verify", "refs/tags/" + expected_tag + "^{commit}")
            != commit
        ):
            raise ValueError("Release tag does not identify this source commit")
        branch = "refs/remotes/origin/" + CHANNEL_BRANCHES[channel]
        try:
            git("merge-base", "--is-ancestor", commit, branch)
        except subprocess.CalledProcessError:
            raise ValueError(
                "Release commit is not on the " + CHANNEL_BRANCHES[channel] + " lineage"
            ) from None
    elif tag is not None or release is not None:
        raise ValueError("Release inputs require explicit publication validation")
    profile = studio_profile(root, commit=commit)
    identity = {
        "version": public + "+g" + commit[:7],
        "distribution_version": public,
        "commit": commit,
        "commit_count": count,
        "release_channel": channel,
        "dirty": False,
        "source_sha256": hashlib.sha256((root / SOURCE).read_bytes()).hexdigest(),
        "tag": expected_tag,
        "publish_validated": publish,
    }
    if profile in STUDIO_WORKSPACE_ONLY_PROFILES:
        # Keep the legacy and v5 identity bytes unchanged.
        identity["studio_profile"] = profile
    return identity


def require_listed(identity, *, releases=None):
    from oc_box import update_channels

    channel = identity["release_channel"]
    try:
        if releases is None:
            catalogue = update_channels.available_releases()
        else:
            if not isinstance(releases, list):
                raise update_channels.ChannelError(
                    "Unexpected GitHub release response."
                )
            catalogue = update_channels.select_release_pages(releases)
        selected = catalogue.get(channel)
    except update_channels.ChannelError:
        selected = None
    expected = {
        "version": identity["distribution_version"],
        "tag": identity["tag"],
        "channel": channel,
    }
    if selected != expected:
        raise ValueError(
            "The public GitHub updater catalogue does not select this release; "
            "PyPI publication is withheld."
        )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--publish", action="store_true")
    parser.add_argument(
        "--policy", action="store_true", help="print the tracked release policy"
    )
    parser.add_argument("--require-listed", action="store_true")
    parser.add_argument("--tag")
    parser.add_argument("--release-json", type=Path)
    parser.add_argument("--releases-json", type=Path)
    args = parser.parse_args(argv)
    if args.require_listed and not args.publish:
        parser.error("--require-listed requires --publish.")
    if args.releases_json is not None and not args.require_listed:
        parser.error("--releases-json requires --require-listed.")
    try:
        if args.policy:
            if args.publish or args.tag is not None or args.release_json is not None:
                raise ValueError("Policy inspection does not accept publication inputs")
            print(publication_policy(args.root))
            return 0
        release = (
            json.loads(args.release_json.read_text())
            if args.release_json is not None
            else None
        )
        result = validate(
            args.root, publish=args.publish, tag=args.tag, release=release
        )
        if args.require_listed:
            releases = (
                json.loads(args.releases_json.read_text())
                if args.releases_json is not None
                else None
            )
            require_listed(result, releases=releases)
    except (OSError, ValueError, SyntaxError, subprocess.SubprocessError) as error:
        # Git output and release bodies are deliberately not echoed.
        parser.exit(
            1,
            "Release validation refused: "
            + (
                str(error)
                if isinstance(error, ValueError)
                and not isinstance(error, json.JSONDecodeError)
                else "invalid release inputs or Git state"
            )
            + "\n",
        )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
