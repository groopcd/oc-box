"""Container-only baseline setup, invoked over podman exec stdin."""

import hashlib
import io
import os
from pathlib import Path
import platform
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request

UV_VERSION = "0.13.15"
UV_SHA256 = {
    "uv-x86_64-unknown-linux-gnu.tar.gz": (
        "0bfe1e1319fcf977189b2cae1e39de6525f9412714a580b5c6d209d03e7dceab"
    ),
    "uv-x86_64-unknown-linux-musl.tar.gz": (
        "9312d81a64fc84137f4dadcd7159dbe5d646abb5d1d409a7f3c5a3ba2f6eed3b"
    ),
    "uv-aarch64-unknown-linux-gnu.tar.gz": (
        "9c7ffc5ef480251577f6388ef1c09b5d717a61df5b23bdbd03ebf63ee9102767"
    ),
    "uv-aarch64-unknown-linux-musl.tar.gz": (
        "eab6756903bfbaf27015064efa62cf673666824af90cae099f5ba309005fd133"
    ),
}
ALLOWED_REDIRECT_HOSTS = (
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)
MAX_REDIRECTS = 5
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_BINARY_BYTES = 128 * 1024 * 1024
_COPY_CHUNK = 64 * 1024


def _validate_https_url(url):
    if not isinstance(url, str) or not url or not all(32 < ord(c) < 127 for c in url):
        raise RuntimeError("uv bootstrap refused malformed URL")
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname not in ALLOWED_REDIRECT_HOSTS
        or parsed.netloc.lower() not in ALLOWED_REDIRECT_HOSTS
        or parsed.port is not None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or "#" in url
    ):
        raise RuntimeError("uv bootstrap refused non-HTTPS or unapproved host URL")


class _AllowedHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        super().__init__()
        self._redirects = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._redirects += 1
        if self._redirects > MAX_REDIRECTS:
            raise RuntimeError("uv bootstrap exceeded redirect limit")
        if (
            not isinstance(newurl, str)
            or not newurl
            or not all(32 < ord(c) < 127 for c in newurl)
        ):
            raise RuntimeError("uv bootstrap refused malformed redirect URL")
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_https_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _download_uv_archive(url):
    _validate_https_url(url)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _AllowedHttpsRedirectHandler()
    )
    with opener.open(url, timeout=60) as response:
        _validate_https_url(response.geturl())
        length = response.headers.get("Content-Length") if response.headers else None
        if length is not None:
            if (
                not str(length).strip().isdecimal()
                or int(str(length).strip()) > MAX_ARCHIVE_BYTES
            ):
                raise RuntimeError("uv archive exceeds size limit")
        payload = response.read(MAX_ARCHIVE_BYTES + 1)
    if len(payload) > MAX_ARCHIVE_BYTES:
        raise RuntimeError("uv archive exceeds size limit")
    return payload


def _extract_and_install_uv(payload, expected_sha256, target):
    if hashlib.sha256(payload).hexdigest() != expected_sha256:
        raise RuntimeError("uv archive SHA-256 verification failed")
    staged = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            members = archive.getmembers()
            for name in ("uvx", "uv"):
                matches = [
                    item
                    for item in members
                    if item.name == name or item.name.endswith("/" + name)
                ]
                if len(matches) != 1:
                    raise RuntimeError(f"uv archive missing unique {name} binary")
                member = matches[0]
                parts = member.name.split("/")
                if (
                    member.name.startswith("/")
                    or any(part in ("", ".", "..") for part in parts)
                    or member.issym()
                    or member.islnk()
                    or not member.isfile()
                    or member.size <= 0
                    or member.size > MAX_BINARY_BYTES
                ):
                    raise RuntimeError(f"uv archive contains unsafe {name} member")
                source = archive.extractfile(member)
                if source is None:
                    raise RuntimeError(f"uv archive cannot extract {name} member")
                fd, tmp_name = tempfile.mkstemp(
                    prefix=f".{name}.", suffix=".tmp", dir=target
                )
                staged[name] = Path(tmp_name)
                written = 0
                with source, os.fdopen(fd, "wb") as destination:
                    while True:
                        chunk = source.read(_COPY_CHUNK)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > MAX_BINARY_BYTES:
                            raise RuntimeError(f"uv binary {name} exceeds size limit")
                        destination.write(chunk)
                os.chmod(staged[name], 0o755)
        # Install uvx before uv so (target / "uv").is_file() only becomes true
        # once both binaries are atomically in place.
        for name in ("uvx", "uv"):
            os.replace(staged[name], target / name)
            del staged[name]
    finally:
        for leftover in staged.values():
            try:
                leftover.unlink(missing_ok=True)
            except OSError:
                pass


def bootstrap_uv(target):
    target = Path(target)
    target.mkdir(parents=True, exist_ok=True)
    if (target / "uv").is_file():
        return
    machine = {"x86_64": "x86_64", "aarch64": "aarch64"}.get(platform.machine())
    if not machine:
        raise RuntimeError("uv bootstrap supports x86_64 and aarch64")
    libc = "musl" if Path("/etc/alpine-release").exists() else "gnu"
    asset = f"uv-{machine}-unknown-linux-{libc}.tar.gz"
    expected_sha256 = UV_SHA256.get(asset)
    if not expected_sha256:
        raise RuntimeError(f"uv bootstrap has no pinned digest for {asset}")
    url = f"https://github.com/astral-sh/uv/releases/download/{UV_VERSION}/{asset}"
    payload = _download_uv_archive(url)
    _extract_and_install_uv(payload, expected_sha256, target)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    target = Path("/opt/oc-box/runtime/bin")
    bootstrap_uv(target)
    # The user's existing MCP config refers to /usr/bin/uvx. Keep that path valid.
    for name in ("uv", "uvx"):
        link = Path("/usr/bin") / name
        if not link.exists():
            link.symlink_to(target / name)
    home = Path(os.environ["HOME"])
    for name in (".config", ".cache", ".local/share", ".local/state"):
        (home / name).mkdir(parents=True, exist_ok=True)
    if "--quiet-ready" not in args:
        print(
            "Container baseline ready: Node/npm, Python/uv, Git, ripgrep, and PDF tools."
        )


if __name__ == "__main__":
    main()
