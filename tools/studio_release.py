#!/usr/bin/env python3
"""Approve a private Studio result locally, or verify its public package handoff."""

import argparse
import hashlib
import json
import os
from pathlib import Path

if __package__:
    from . import check_release
    from . import check_release_artifacts as artifacts
else:
    import check_release
    import check_release_artifacts as artifacts


IDENTITY_FIELDS = ("tag", "commit", "version", "release_channel")
DIGEST_FIELDS = ("result_sha256", "wheel_sha256", "sdist_sha256")
APPROVAL_FIELDS = {*IDENTITY_FIELDS, *DIGEST_FIELDS, "runner_commit"}
MAX_APPROVAL = 2048


def encode(approval):
    return json.dumps(approval, sort_keys=True, separators=(",", ":")).encode("ascii")


def read_approval(raw, identity):
    if not raw or len(raw) > MAX_APPROVAL:
        artifacts.refuse("A bounded Studio approval is required")
    approval = artifacts.load_json(raw)
    profile = identity.get("studio_profile")
    fields = APPROVAL_FIELDS if profile is None else APPROVAL_FIELDS | {"profile"}
    if (
        type(approval) is not dict
        or (
            profile is not None
            and profile not in check_release.STUDIO_WORKSPACE_ONLY_PROFILES
        )
        or approval.keys() != fields
        or any(type(value) is not str for value in approval.values())
        or any(approval[key] != identity[key] for key in IDENTITY_FIELDS)
        or approval.get("profile") != profile
        or not artifacts._COMMIT.fullmatch(approval["runner_commit"])
        or any(not artifacts._SHA256.fullmatch(approval[key]) for key in DIGEST_FIELDS)
    ):
        artifacts.refuse("Studio approval does not identify this release")
    return approval


def acceptance(approval):
    return {
        "source": {
            key: approval[key] for key in ("commit", "version", "release_channel")
        }
        | {"dirty": False},
        "artifacts": {
            key: approval[key]
            for key in ("commit", "release_channel", "wheel_sha256", "sdist_sha256")
        },
        **({"profile": approval["profile"]} if "profile" in approval else {}),
    }


def require_studio_profile(root, *, commit="HEAD"):
    profile = check_release.studio_profile(root, commit=commit)
    if profile is None:
        artifacts.refuse("A tracked Studio release policy is required")
    return profile


def approve(root, directory, identity, result, result_sha256, runner_commit):
    profile = require_studio_profile(root)
    report = artifacts.read_reviewed_studio_result(
        result, result_sha256, runner_commit, profile=profile
    )
    artifacts.check(root, directory, identity, studio_acceptance=report)
    return {
        **{key: identity[key] for key in IDENTITY_FIELDS},
        "result_sha256": result_sha256,
        "runner_commit": runner_commit,
        **{key: report["artifacts"][key] for key in ("wheel_sha256", "sdist_sha256")},
        **({"profile": report["profile"]} if "profile" in report else {}),
    }


def verify_release(root, identity, release):
    if not isinstance(release, dict) or release.get("immutable") is not True:
        artifacts.refuse("GitHub must confirm an immutable Studio release")
    if (
        check_release.validate(root, publish=True, tag=identity["tag"], release=release)
        != identity
    ):
        artifacts.refuse("Studio release identity changed")
    require_studio_profile(root, commit=identity["commit"])


def package_pins(identity, approval):
    basename = "oc_box-" + identity["distribution_version"]
    return {
        basename + "-py3-none-any.whl": approval["wheel_sha256"],
        basename + ".tar.gz": approval["sdist_sha256"],
    }


def stage(directory, identity, release, approval):
    pins = package_pins(identity, approval)
    assets = artifacts.published_assets(release, pins.keys(), require_pair=True)
    directory.mkdir()
    for name, (size, api_digest) in assets.items():
        expected = pins[name]
        if api_digest is not None and api_digest != expected:
            artifacts.refuse("GitHub asset differs from the Studio approval")
        with (directory / name).open("xb") as destination:
            observed = artifacts.download_digest(
                identity["tag"], name, size, destination=destination
            )
        if observed != expected:
            artifacts.refuse("Downloaded bytes differ from the Studio approval")


def recheck(directory, identity, release, approval, expected_approval):
    if hashlib.sha256(encode(approval)).hexdigest() != expected_approval:
        artifacts.refuse("Studio approval differs from the verified build job")
    pins = package_pins(identity, approval)
    if {path.name for path in directory.iterdir()} != pins.keys():
        artifacts.refuse("Expected only the approved Studio distributions")
    digests = {name: artifacts.file_digest(directory / name) for name in pins}
    if any(digests[name][0] != expected for name, expected in pins.items()):
        artifacts.refuse("Transferred bytes differ from the Studio approval")
    artifacts.check_published_assets(release, identity, digests, require_pair=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--identity", type=Path, required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    local = modes.add_parser("approve")
    local.add_argument("--studio-result", type=Path, required=True)
    local.add_argument("--expect-studio-result-sha256", required=True)
    local.add_argument("--expect-studio-runner-commit", required=True)
    for mode in ("stage", "bundle", "recheck"):
        modes.add_parser(mode).add_argument("--release-json", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        identity = artifacts.load_json(
            artifacts.bounded_file(args.identity, artifacts.MAX_METADATA)
        )
        if args.mode == "approve":
            approval = approve(
                args.root,
                args.directory,
                identity,
                args.studio_result,
                args.expect_studio_result_sha256,
                args.expect_studio_runner_commit,
            )
            print(encode(approval).decode("ascii"))
            return 0
        release = artifacts.load_json(
            artifacts.bounded_file(args.release_json, artifacts.MAX_RELEASE_JSON)
        )
        verify_release(args.root, identity, release)
        approval = read_approval(
            os.environ.get("STUDIO_RELEASE_APPROVAL", ""), identity
        )
        if args.mode == "recheck":
            recheck(
                args.directory,
                identity,
                release,
                approval,
                os.environ.get("VERIFIED_STUDIO_APPROVAL_SHA256", ""),
            )
        else:
            if args.mode == "stage":
                stage(args.directory, identity, release, approval)
            digests = artifacts.check(
                args.root,
                args.directory,
                identity,
                release=release,
                studio_acceptance=acceptance(approval),
            )
            if args.mode == "bundle":
                artifacts.write_bundle(args.directory, identity, digests)
                print(hashlib.sha256(encode(approval)).hexdigest())
    except (*artifacts.VALIDATION_ERRORS, KeyError, TypeError):
        parser.exit(
            1,
            "Studio release refused; verify policy, approval and exact immutable assets.\n",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
