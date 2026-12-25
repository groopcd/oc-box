#!/usr/bin/env python3
"""Verify an exact release already on PyPI, or report its explicit absence."""

import argparse
import hashlib
import os
import re
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

if __package__:
    from . import check_release
    from . import check_release_artifacts as artifacts
    from . import studio_release
else:
    import check_release
    import check_release_artifacts as artifacts
    import studio_release


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        raise ValueError(
            "PyPI release verification requires direct canonical responses"
        )


def open_public(opener, url, *, accept):
    request = Request(
        url,
        headers={
            "Accept": accept,
            "Accept-Encoding": "identity",
            "Cache-Control": "no-cache, no-store, max-age=0",
            "Pragma": "no-cache",
            "User-Agent": "oc-box-published-release-check",
        },
    )
    return opener.open(request, timeout=20)


def response_length(response, url, limit):
    if response.status != 200 or response.geturl() != url:
        raise ValueError("PyPI did not return the exact requested resource")
    if response.headers.get("Content-Encoding", "identity") != "identity":
        raise ValueError("Unexpected PyPI response encoding")
    lengths = response.headers.get_all("Content-Length", [])
    if not lengths:
        return None
    if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
        raise ValueError("Invalid PyPI response length")
    length = int(lengths[0])
    if not 0 < length <= limit:
        raise ValueError("PyPI response exceeds its size bound")
    return length


def fetch_metadata(opener, version):
    url = f"https://pypi.org/pypi/oc-box/{version}/json"
    try:
        response = open_public(opener, url, accept="application/json")
    except HTTPError as error:
        with error:
            if error.code == 404 and error.geturl() == url:
                # This is the only result that can authorize a fresh upload.
                return None
        raise
    with response:
        length = response_length(response, url, artifacts.MAX_RELEASE_JSON)
        if response.headers.get_content_type() != "application/json":
            raise ValueError("Expected PyPI JSON metadata")
        data = response.read(artifacts.MAX_RELEASE_JSON + 1)
        if len(data) > artifacts.MAX_RELEASE_JSON or (
            length is not None and len(data) != length
        ):
            raise ValueError("Incomplete or oversized PyPI JSON metadata")
    metadata = artifacts.load_json(data)
    if not isinstance(metadata, dict):
        raise ValueError("Invalid PyPI release metadata")
    return metadata


def release_files(metadata, version):
    info = metadata.get("info")
    expected = {
        f"oc_box-{version}-py3-none-any.whl": "bdist_wheel",
        f"oc_box-{version}.tar.gz": "sdist",
    }
    files = metadata.get("urls")
    if (
        not isinstance(info, dict)
        or info.get("name") != "oc-box"
        or info.get("version") != version
        or info.get("yanked") is not False
        or not isinstance(files, list)
        or len(files) != len(expected)
    ):
        raise ValueError("Expected the complete, non-yanked PyPI release")

    selected = {}
    for file in files:
        if not isinstance(file, dict):
            raise ValueError("Invalid PyPI file metadata")
        name = file.get("filename")
        if (
            not isinstance(name, str)
            or name not in expected
            or name in selected
            or file.get("packagetype") != expected[name]
            or file.get("yanked") is not False
        ):
            raise ValueError("Unexpected, duplicate or yanked PyPI file")
        size = file.get("size")
        digests = file.get("digests")
        sha256 = digests.get("sha256") if isinstance(digests, dict) else None
        url = file.get("url")
        if (
            type(size) is not int
            or not 0 < size <= artifacts.MAX_ARCHIVE
            or not isinstance(sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", sha256)
            or not isinstance(url, str)
            or not re.fullmatch(
                r"https://files\.pythonhosted\.org/packages/[0-9a-f]{2}/"
                r"[0-9a-f]{2}/[0-9a-f]{60}/" + re.escape(name),
                url,
            )
        ):
            raise ValueError("Invalid PyPI file size, checksum or canonical URL")
        selected[name] = url, sha256, size
    return selected


def download_archive(opener, path, url, sha256, size):
    digest = hashlib.sha256()
    total = 0
    with open_public(opener, url, accept="application/octet-stream") as response:
        length = response_length(response, url, size)
        if length is not None and length != size:
            raise ValueError("PyPI response size differs from its file metadata")
        with path.open("xb") as stream:
            while chunk := response.read(min(artifacts.CHUNK, size + 1 - total)):
                total += len(chunk)
                if total > size:
                    raise ValueError("PyPI file exceeds its size bound")
                digest.update(chunk)
                stream.write(chunk)
    if total != size or digest.hexdigest() != sha256:
        raise ValueError("PyPI file bytes differ from their size or checksum metadata")


def verify(root, tag, release, *, allow_draft=False):
    identity = check_release.validate(
        root, publish=True, tag=tag, release=release, allow_draft=allow_draft
    )
    if release.get("draft") is False and release.get("immutable") is not True:
        raise ValueError("GitHub must confirm an immutable published release")
    artifacts.published_asset_inventory(release)
    studio_acceptance = None
    if check_release.studio_profile(root, commit=identity["commit"]) is not None:
        studio_release.verify_release(root, identity, release)
        approval = studio_release.read_approval(
            os.environ.get("STUDIO_RELEASE_APPROVAL", ""), identity
        )
        studio_acceptance = studio_release.acceptance(approval)
    # No proxies, credentials, cookies or redirects for either PyPI origin.
    opener = build_opener(ProxyHandler({}), NoRedirect())
    version = identity["distribution_version"]
    metadata = fetch_metadata(opener, version)
    if release.get("draft") is True:
        if metadata is not None:
            raise ValueError("Draft release version already exists on PyPI")
        return False
    if metadata is None:
        return False

    files = release_files(metadata, version)
    # PyPI's digests identify its own downloads. Both files also need a record
    # on the independently verified immutable GitHub release.
    if artifacts.published_assets(release, files).keys() != files.keys():
        raise ValueError(
            "Both immutable GitHub package assets are required to verify PyPI"
        )
    with tempfile.TemporaryDirectory(prefix="oc-box-published-release-") as directory:
        directory = Path(directory)
        expected_digests = {}
        for name, (url, sha256, size) in files.items():
            download_archive(opener, directory / name, url, sha256, size)
            expected_digests[name] = sha256, size
        if (
            artifacts.check(
                root,
                directory,
                identity,
                release=release,
                studio_acceptance=studio_acceptance,
            )
            != expected_digests
        ):
            raise ValueError("PyPI file bytes changed during release verification")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--release-json", type=Path, required=True)
    parser.add_argument("--allow-draft", action="store_true")
    args = parser.parse_args(argv)
    try:
        release = artifacts.load_json(
            artifacts.bounded_file(args.release_json, artifacts.MAX_RELEASE_JSON)
        )
        published = verify(Path("."), args.tag, release, allow_draft=args.allow_draft)
    except Exception:
        # Never echo release bodies, private paths, URLs or server diagnostics.
        parser.exit(
            1,
            "Published release verification refused; verify source, PyPI files and GitHub assets.\n",
        )
    print("true" if published else "false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
