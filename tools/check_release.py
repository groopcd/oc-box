#!/usr/bin/env python3
"""Fail closed on release identity and channel lineage before PyPI publication.

Without --publish, validate a clean full-history source build on any branch.
Publishing additionally requires an existing GitHub release JSON document
retrieved from the canonical repository by the workflow (not an event flag).
Draft releases are accepted only when --allow-draft is explicitly passed and
cannot be combined with --require-listed. With --check-draft-publishable
(requiring --publish, --allow-draft, and --releases-json), verify that
publishing the draft will advance the public channel within updater pagination
bounds. With --require-listed, also check the public catalogue used by the
GitHub updater. With --select-release, select the unique matching release
record from a bounded GitHub releases inventory. No Git mutation or
publication is performed by this validator.
"""

import argparse
import ast
import hashlib
import json
import os
import re
import stat
import subprocess
from datetime import datetime
from pathlib import Path


SOURCE = "src/oc_box/version_info.py"
CHANNEL_BRANCHES = {"stable": "master", "devel": "devel"}
STUDIO_POLICY = ".github/studio-release-policy"
STUDIO_V5_PROFILE = "studio-v1"
STUDIO_WORKSPACE_ONLY_PROFILE = "studio-workspace-only-v1"
STUDIO_WORKSPACE_ONLY_V2_PROFILE = "studio-workspace-only-v2"
STUDIO_WORKSPACE_ONLY_V2_BRAVE_PROFILE = "studio-workspace-only-v2-brave"
STUDIO_WORKSPACE_ONLY_PROFILES = (
    STUDIO_WORKSPACE_ONLY_PROFILE,
    STUDIO_WORKSPACE_ONLY_V2_PROFILE,
    STUDIO_WORKSPACE_ONLY_V2_BRAVE_PROFILE,
)
MAX_RELEASE_JSON = 4 * 1024 * 1024
MAX_RELEASES_JSON = 64 * 1024 * 1024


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


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON metadata key")
        result[key] = value
    return result


def bounded_json(path, limit):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError("Expected a bounded regular JSON input file")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > limit:
            raise ValueError("Expected a bounded regular JSON input file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("JSON input exceeds its size bound")

    def invalid_constant(_value):
        raise ValueError("Invalid JSON metadata constant")

    return json.loads(
        data, object_pairs_hook=_unique_object, parse_constant=invalid_constant
    )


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
    baseline = values.get("VERSION_BASE_COMMIT_COUNT")
    if (
        not isinstance(series, str)
        or not re.fullmatch(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)", series)
        or not isinstance(channel, str)
        or channel not in CHANNEL_BRANCHES
        or type(baseline) is not int
        or baseline < 29
    ):
        raise ValueError("Invalid tracked source release identity")
    major, minor = map(int, series.split("."))
    if (major, minor) < (2, 0) and baseline != 29:
        raise ValueError("Invalid tracked source release identity")
    if (major, minor) >= (1, 8) and channel != ("devel" if minor % 2 else "stable"):
        raise ValueError("New release series require an even stable or odd devel minor")
    return series, channel, baseline


def validate(root, *, publish=False, tag=None, release=None, allow_draft=False):
    if type(allow_draft) is not bool:
        raise ValueError("Invalid allow_draft option")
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
        if release.get("tag_name") != expected_tag:
            raise ValueError("GitHub release tag/draft state does not match")
        draft = release.get("draft")
        if draft is False:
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
        elif allow_draft and draft is True:
            if type(release.get("id")) is not int or release["id"] <= 0:
                raise ValueError("Draft GitHub release requires a positive integer id")
            if release.get("prerelease") is not (channel == "devel"):
                raise ValueError(
                    "GitHub prerelease state does not match the source channel"
                )
            if release.get("published_at") is not None:
                raise ValueError(
                    "Draft GitHub release must not have a published timestamp"
                )
        else:
            raise ValueError("GitHub release tag/draft state does not match")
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
    elif tag is not None or release is not None or allow_draft:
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


def select_release_for_tag(releases, tag, *, allow_draft=False):
    if type(allow_draft) is not bool:
        raise ValueError("Invalid allow_draft option")
    if not isinstance(tag, str) or not tag:
        raise ValueError("Invalid release tag")
    if not isinstance(releases, list):
        raise ValueError("Unexpected GitHub release inventory")
    if not releases:
        raise ValueError("No GitHub release matches the requested tag")
    if all(isinstance(item, list) for item in releases):
        if len(releases) > 10:
            raise ValueError("GitHub release inventory exceeded its pagination limit")
        for page in releases:
            if len(page) > 100:
                raise ValueError("Unexpected GitHub release inventory")
            if not all(isinstance(record, dict) for record in page):
                raise ValueError("Unexpected GitHub release inventory")
        if len(releases) == 10 and len(releases[-1]) == 100:
            raise ValueError("GitHub release inventory exceeded its pagination limit")
        records = [record for page in releases for record in page]
    elif all(isinstance(item, dict) for item in releases):
        if len(releases) >= 1000:
            raise ValueError("GitHub release inventory exceeded its pagination limit")
        records = releases
    else:
        raise ValueError("Unexpected GitHub release inventory")
    matches = [record for record in records if record.get("tag_name") == tag]
    if not matches:
        raise ValueError("No GitHub release matches the requested tag")
    if len(matches) > 1:
        raise ValueError("Multiple GitHub releases match the requested tag")
    match = matches[0]
    if type(match.get("id")) is not int or match["id"] <= 0:
        raise ValueError("GitHub release requires a positive integer id")
    if type(match.get("draft")) is not bool:
        raise ValueError("GitHub release draft state must be boolean")
    if not allow_draft and match["draft"] is not False:
        raise ValueError("GitHub release tag/draft state does not match")
    return match


def check_draft_publishable(identity, *, releases):
    from oc_box import update_channels

    if (
        not isinstance(identity, dict)
        or identity.get("release_channel") not in CHANNEL_BRANCHES
        or not isinstance(identity.get("distribution_version"), str)
        or not isinstance(identity.get("tag"), str)
        or identity["tag"] != "v" + identity["distribution_version"]
    ):
        raise ValueError("Invalid release identity")
    channel = identity["release_channel"]
    candidate_public = identity["distribution_version"]
    try:
        if "+" in candidate_public:
            raise update_channels.ChannelError("Invalid oc-box release version.")
        candidate_version = update_channels.parse_version(candidate_public)
        if update_channels.version_channel(candidate_public) != channel:
            raise update_channels.ChannelError(
                "Release channel does not match version."
            )
    except update_channels.ChannelError:
        raise ValueError("Invalid release identity") from None

    if (
        not isinstance(releases, list)
        or not releases
        or not all(isinstance(page, list) for page in releases)
    ):
        raise ValueError("Unexpected GitHub release inventory")
    if len(releases) > 10:
        raise ValueError("GitHub release inventory exceeded its pagination limit")
    total_records = 0
    published_records = 0
    matching_records = []
    for page in releases:
        if len(page) > 100 or not all(isinstance(record, dict) for record in page):
            raise ValueError("Unexpected GitHub release inventory")
        total_records += len(page)
        for record in page:
            if record.get("draft") is False:
                published_records += 1
            if record.get("tag_name") == identity["tag"]:
                matching_records.append(record)
    contains_draft = any(record.get("draft") is True for record in matching_records)
    if any(record.get("draft") is not True for record in matching_records):
        raise ValueError("A non-draft GitHub release already exists for this tag")
    if len(matching_records) > 1:
        raise ValueError("Multiple GitHub releases match the requested tag")
    if (
        total_records >= 1000
        or published_records >= 999
        or (not contains_draft and total_records >= 999)
    ):
        raise ValueError("GitHub release inventory exceeded its pagination limit")
    try:
        catalogue = update_channels.select_release_pages(releases)
    except update_channels.ChannelError as error:
        raise ValueError(str(error)) from None
    current = catalogue.get(channel)
    highest = (
        update_channels.parse_version(current["version"])
        if current is not None
        else None
    )
    for page in releases:
        if not page:
            continue
        try:
            page_current = update_channels.select_release_pages([page]).get(channel)
        except update_channels.ChannelError as error:
            raise ValueError(str(error)) from None
        if page_current is not None:
            page_version = update_channels.parse_version(page_current["version"])
            if highest is None or page_version > highest:
                highest = page_version
    if highest is not None and candidate_version <= highest:
        raise ValueError(
            "Draft release does not advance the public channel; "
            "GitHub publication is withheld."
        )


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
    parser.add_argument("--allow-draft", action="store_true")
    parser.add_argument("--select-release", action="store_true")
    parser.add_argument("--require-listed", action="store_true")
    parser.add_argument("--check-draft-publishable", action="store_true")
    parser.add_argument("--tag")
    parser.add_argument("--release-json", type=Path)
    parser.add_argument("--releases-json", type=Path)
    args = parser.parse_args(argv)
    if not args.policy:
        if args.select_release:
            if (
                args.publish
                or args.require_listed
                or args.check_draft_publishable
                or args.release_json is not None
            ):
                parser.error(
                    "--select-release cannot be combined with --publish, "
                    "--require-listed, --check-draft-publishable, or --release-json."
                )
            if not args.tag or args.releases_json is None:
                parser.error("--select-release requires --tag and --releases-json.")
        else:
            if args.require_listed and not args.publish:
                parser.error("--require-listed requires --publish.")
            if args.allow_draft and not args.publish:
                parser.error("--allow-draft requires --publish or --select-release.")
            if args.allow_draft and args.require_listed:
                parser.error("--allow-draft cannot be combined with --require-listed.")
            if args.check_draft_publishable:
                if not args.publish or not args.allow_draft:
                    parser.error(
                        "--check-draft-publishable requires --publish and --allow-draft."
                    )
                if args.require_listed:
                    parser.error(
                        "--check-draft-publishable cannot be combined with --require-listed."
                    )
                if args.releases_json is None:
                    parser.error("--check-draft-publishable requires --releases-json.")
            if args.releases_json is not None and not (
                args.require_listed or args.check_draft_publishable
            ):
                parser.error(
                    "--releases-json requires --require-listed or --check-draft-publishable."
                )
    try:
        if args.policy:
            if (
                args.publish
                or args.allow_draft
                or args.select_release
                or args.require_listed
                or args.check_draft_publishable
                or args.tag is not None
                or args.release_json is not None
                or args.releases_json is not None
            ):
                raise ValueError("Policy inspection does not accept publication inputs")
            print(publication_policy(args.root))
            return 0
        if args.select_release:
            releases = bounded_json(args.releases_json, MAX_RELEASES_JSON)
            result = select_release_for_tag(
                releases, args.tag, allow_draft=args.allow_draft
            )
        else:
            release = (
                bounded_json(args.release_json, MAX_RELEASE_JSON)
                if args.release_json is not None
                else None
            )
            result = validate(
                args.root,
                publish=args.publish,
                tag=args.tag,
                release=release,
                allow_draft=args.allow_draft,
            )
            if args.check_draft_publishable:
                if not isinstance(release, dict) or release.get("draft") is not True:
                    raise ValueError("Expected a draft GitHub release")
                releases = bounded_json(args.releases_json, MAX_RELEASES_JSON)
                check_draft_publishable(result, releases=releases)
            if args.require_listed:
                releases = (
                    bounded_json(args.releases_json, MAX_RELEASES_JSON)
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
                and not isinstance(error, (json.JSONDecodeError, UnicodeError))
                else "invalid release inputs or Git state"
            )
            + "\n",
        )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
