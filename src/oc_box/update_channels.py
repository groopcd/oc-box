"""Bounded anonymous release discovery and private, installation-scoped choices."""

import fcntl
from http.client import HTTPException, IncompleteRead, RemoteDisconnected
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib import error as url_error, request
import zlib

if __package__:
    from .installation import atomic_file
else:
    from installation import atomic_file

CHANNEL_BRANCHES = {"stable": "master", "devel": "devel"}
GITHUB_UPSTREAM = "https://github.com/groopcd/oc-box.git"
GITHUB_RELEASES = "https://api.github.com/repos/groopcd/oc-box/releases"
PUBLIC_VERSION = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\.dev0)?", re.ASCII
)
DISCOVERY_PAGE_SIZE = 30
MAX_DISCOVERY_PAGES = 10
_FETCH_ATTEMPTS = 2
_FETCH_RETRY_DELAY = 0.3
_TRANSIENT_FETCH_ERRORS = (
    IncompleteRead,
    RemoteDisconnected,
    TimeoutError,
    ConnectionResetError,
    BrokenPipeError,
)


class ChannelError(Exception):
    pass


def parse_version(value):
    """Order our deliberately small public-version grammar, without dependencies."""
    if not isinstance(value, str):
        raise ChannelError("Invalid oc-box release version.")
    public, _, local = value.partition("+")
    match = PUBLIC_VERSION.fullmatch(public)
    if not match or (local and not re.fullmatch(r"g[a-zA-Z0-9]+(?:\.dirty)?", local)):
        raise ChannelError("Invalid oc-box release version.")
    return (*map(int, match.group(1, 2, 3)), 0 if match[4] else 1)


def version_channel(version):
    return "devel" if parse_version(version)[3] == 0 else "stable"


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ChannelError("Release discovery refused an unexpected redirect.")


_RESPONSE_LIMIT = 4 * 1024 * 1024


def _read_bounded_body(response, limit=_RESPONSE_LIMIT):
    headers = getattr(response, "headers", None)
    encoding = ""
    if headers is not None:
        if hasattr(headers, "get_all"):
            values = headers.get_all("Content-Encoding") or []
            if len(values) > 1:
                raise ChannelError(
                    "Public release discovery failed; installation retained."
                )
            encoding = (values[0] if values else "").strip().lower()
        elif hasattr(headers, "get"):
            encoding = (headers.get("Content-Encoding") or "").strip().lower()
    if encoding in ("", "identity"):
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ChannelError("Release discovery exceeded its response limit.")
        return data
    if encoding != "gzip":
        raise ChannelError("Public release discovery failed; installation retained.")
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    chunks = []
    wire_bytes = 0
    out_bytes = 0
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        wire_bytes += len(chunk)
        if wire_bytes > limit:
            raise ChannelError("Release discovery exceeded its response limit.")
        buf = chunk
        while buf:
            remaining = (limit + 1) - out_bytes
            piece = decompressor.decompress(buf, remaining)
            out_bytes += len(piece)
            if out_bytes > limit:
                raise ChannelError("Release discovery exceeded its response limit.")
            if piece:
                chunks.append(piece)
            buf = decompressor.unconsumed_tail
            if buf and out_bytes >= limit:
                raise ChannelError("Release discovery exceeded its response limit.")
    tail = decompressor.flush()
    out_bytes += len(tail)
    if out_bytes > limit:
        raise ChannelError("Release discovery exceeded its response limit.")
    if tail:
        chunks.append(tail)
    if not decompressor.eof or decompressor.unused_data:
        raise ChannelError("Public release discovery failed; installation retained.")
    return b"".join(chunks)


def _allowed_release_url(url):
    if not isinstance(url, str):
        return False
    if (
        url == "https://pypi.org/simple/oc-box/"
        or re.fullmatch(
            r"https://pypi\.org/pypi/oc-box/[0-9.]+(?:dev0)?/json", url, re.ASCII
        )
        or url in (GITHUB_RELEASES, GITHUB_RELEASES + "/latest")
        or re.fullmatch(
            re.escape(GITHUB_RELEASES) + r"\?per_page=(?:30|100)&page=[1-9][0-9]*",
            url,
            re.ASCII,
        )
    ):
        return True
    tag_prefix = GITHUB_RELEASES + "/tags/v"
    if url.startswith(tag_prefix):
        version = url[len(tag_prefix) :]
        return PUBLIC_VERSION.fullmatch(version) is not None
    return False


def _is_transient_transport_error(exc):
    if isinstance(exc, url_error.HTTPError):
        return False
    if isinstance(exc, _TRANSIENT_FETCH_ERRORS):
        return True
    if isinstance(exc, url_error.URLError) and isinstance(
        exc.reason, _TRANSIENT_FETCH_ERRORS
    ):
        return True
    return False


def fetch_json(url):
    # No proxy discovery, netrc, ambient tokens, or arbitrary supplied URLs.
    if not _allowed_release_url(url):
        raise ChannelError("Release discovery refused an unexpected endpoint.")
    headers = {
        "User-Agent": "oc-box-update",
        "Accept": (
            "application/vnd.pypi.simple.v1+json"
            if "/simple/" in url
            else "application/json"
        ),
        "Accept-Encoding": "gzip",
    }
    for attempt in range(_FETCH_ATTEMPTS):
        try:
            opener = request.build_opener(request.ProxyHandler({}), _NoRedirect())
            with opener.open(
                request.Request(url, headers=headers), timeout=15
            ) as response:
                data = _read_bounded_body(response)
            return json.loads(data)
        except ChannelError:
            raise
        except (OSError, ValueError, HTTPException, zlib.error) as exc:
            if attempt + 1 < _FETCH_ATTEMPTS and _is_transient_transport_error(exc):
                time.sleep(_FETCH_RETRY_DELAY)
                continue
            raise ChannelError(
                "Public release discovery failed; installation retained."
            ) from exc


def _parse_release_record(record, *, expected_channel=None):
    if not isinstance(record, dict):
        raise ChannelError("Unexpected GitHub release response.")
    if record.get("draft") is not False:
        return None
    tag = record.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v"):
        return None
    version = tag[1:]
    try:
        ordering = parse_version(version)
    except ChannelError:
        return None
    if "+" in version:
        return None
    channel = version_channel(version)
    if expected_channel is not None and channel != expected_channel:
        return None
    if record.get("prerelease") is not (channel == "devel"):
        return None
    return ordering, {"version": version, "tag": tag, "channel": channel}


def _fetch_latest_stable():
    record = fetch_json(GITHUB_RELEASES + "/latest")
    parsed = _parse_release_record(record, expected_channel="stable")
    if parsed is None:
        raise ChannelError("Unexpected GitHub stable release response.")
    return parsed[1]


def _list_remote_channel_tags(channel, *, limit=5):
    """Anonymously list top candidate release tags via isolated git ls-remote (O(1) fallback)."""
    try:
        with tempfile.TemporaryDirectory(prefix="oc-box-tags-") as isolated:
            isolated_path = Path(isolated)
            work = isolated_path / "work"
            work.mkdir(mode=0o700)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(isolated_path),
                "XDG_CONFIG_HOME": str(isolated_path / "config"),
                "GIT_CEILING_DIRECTORIES": str(isolated_path),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_ASKPASS": "/bin/false",
                "LANG": "C.UTF-8",
            }
            result = subprocess.run(
                [
                    "git",
                    "-c",
                    "credential.helper=",
                    "-c",
                    "core.hooksPath=" + os.devnull,
                    "-c",
                    "http.followRedirects=false",
                    "-c",
                    "protocol.allow=never",
                    "-c",
                    "protocol.https.allow=always",
                    "ls-remote",
                    "--tags",
                    "--refs",
                    GITHUB_UPSTREAM,
                ],
                cwd=str(work),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    candidates = []
    prefix = "refs/tags/v"
    for line in result.stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2 or not parts[1].startswith(prefix):
            continue
        version = parts[1][len(prefix) :]
        if "+" in version or PUBLIC_VERSION.fullmatch(version) is None:
            continue
        try:
            ordering = parse_version(version)
        except ChannelError:
            continue
        if version_channel(version) != channel:
            continue
        candidates.append((ordering, "v" + version))
    candidates.sort(key=lambda item: item[0], reverse=True)
    return [tag for _, tag in candidates[:limit]]


def _discover_tag_release(channel):
    """Verify the highest published GitHub release for a channel via O(1) tag lookup."""
    for tag in _list_remote_channel_tags(channel):
        try:
            record = fetch_json(GITHUB_RELEASES + "/tags/" + tag)
        except ChannelError:
            continue
        parsed = _parse_release_record(record, expected_channel=channel)
        if parsed is not None and parsed[1]["tag"] == tag:
            return parsed[1]
    return None


def available_releases():
    try:
        return _release_inventory()
    except ChannelError as inventory_error:
        # A development-catalog failure must not block a verified stable
        # upgrade. /latest is GitHub's separately maintained final-release view.
        try:
            stable = _fetch_latest_stable()
        except ChannelError:
            raise inventory_error
        return {
            "stable": stable,
            "devel": None,
            "devel_check_failed": True,
        }


def select_release_pages(pages):
    """Select the highest published release per channel from paginated API pages."""
    if isinstance(pages, (list, tuple)) and len(pages) > 10:
        raise ChannelError("GitHub release inventory exceeded its pagination limit.")
    selected = {"stable": None, "devel": None}
    seen_pages = 0
    last_len = 0
    for records in pages:
        seen_pages += 1
        if seen_pages > 10:
            raise ChannelError(
                "GitHub release inventory exceeded its pagination limit."
            )
        if not isinstance(records, list) or len(records) > 100:
            raise ChannelError("Unexpected GitHub release response.")
        last_len = len(records)
        for record in records:
            parsed = _parse_release_record(record)
            if parsed is None:
                continue
            ordering, entry = parsed
            channel = entry["channel"]
            previous = selected[channel]
            if previous is None or ordering > parse_version(previous["version"]):
                selected[channel] = entry
        if last_len < 100:
            return selected
    if seen_pages == 0:
        raise ChannelError("Unexpected GitHub release response.")
    if seen_pages == 10 and last_len == 100:
        raise ChannelError("GitHub release inventory exceeded its pagination limit.")
    return selected


def _release_inventory():
    """O(1)-scaling discovery: small recent pages with early stop + /latest & tag fallback."""
    selected = {"stable": None, "devel": None}
    exhausted = False
    for page in range(1, MAX_DISCOVERY_PAGES + 1):
        records = fetch_json(
            GITHUB_RELEASES + f"?per_page={DISCOVERY_PAGE_SIZE}&page={page}"
        )
        if not isinstance(records, list) or len(records) > DISCOVERY_PAGE_SIZE:
            raise ChannelError("Unexpected GitHub release response.")
        for record in records:
            parsed = _parse_release_record(record)
            if parsed is None:
                continue
            ordering, entry = parsed
            channel = entry["channel"]
            previous = selected[channel]
            if previous is None or ordering > parse_version(previous["version"]):
                selected[channel] = entry
        if selected["devel"] is not None:
            if selected["stable"] is not None:
                return selected
            # Once devel is found, resolve stable in O(1) via /releases/latest
            # rather than scanning pages 2..10.
            break
        if len(records) < DISCOVERY_PAGE_SIZE:
            exhausted = True
            break
    if selected["stable"] is None and not exhausted:
        try:
            selected["stable"] = _fetch_latest_stable()
        except ChannelError:
            pass
    if selected["devel"] is None and not exhausted:
        selected["devel"] = _discover_tag_release("devel")
    return selected


def config_path():
    # An empty or relative setting would read a file from the current project.
    raw = os.environ.get("XDG_CONFIG_HOME", "")
    base = Path(raw) if os.path.isabs(raw) else Path.home() / ".config"
    return base / "oc-box/config.json"


def load_settings():
    target = config_path()
    try:
        # Refuse nonregular configuration selectors rather than following a link
        # when subsequently committing a preference.
        if target.is_symlink():
            raise ChannelError("The oc-box config must not be a symlink.")
        settings = json.loads(target.read_text()) if target.exists() else {}
    except (OSError, ValueError) as exc:
        raise ChannelError(
            "Cannot read oc-box config; no update setting was changed."
        ) from exc
    if not isinstance(settings, dict):
        raise ChannelError("oc-box config must be a JSON object.")
    return settings


def save_settings(settings):
    if not isinstance(settings, dict):
        raise ChannelError("oc-box config must be a JSON object.")
    if config_path().is_symlink():
        raise ChannelError("The oc-box config must not be a symlink.")
    try:
        atomic_file(
            config_path(), (json.dumps(settings, indent=2) + "\n").encode(), 0o600
        )
    except OSError as exc:
        raise ChannelError("Cannot save oc-box update preferences.") from exc


def _validate(channel):
    if not isinstance(channel, str) or channel not in CHANNEL_BRANCHES:
        raise ChannelError("The update channel must be 'stable' or 'devel'.")
    return channel


def selected_channel(requested=None, *, owner="github"):
    settings = load_settings()
    packages = settings.get("package_update_channels", {})
    if not isinstance(packages, dict):
        raise ChannelError("Invalid Python-package update preferences.")
    saved = (
        settings.get("update_channel", "stable")
        if owner == "github"
        else packages.get(owner, "stable")
    )
    # Invalid saved settings never become refs or an implicit development opt-in.
    _validate(saved)
    return _validate(requested) if requested is not None else saved


REACTIVATED = (
    "this release was made active again after it was installed, as "
    "'oc-box upgrade --rollback' does, so its install record is out of date"
)


def reinstall_advice(release):
    """The command that restores the install record of a reactivated release.

    That release runs it, so only options its updater has are offered. Naming its
    own channel stops a saved channel that is behind it from leaving it installed,
    and --force reinstalls it when it is already the latest. Returns the command,
    its channel or None, and the saved channel that the command would replace.
    """
    release = Path(release)
    command, channel, replaced, parameters = "oc-box upgrade", None, None, ""
    try:
        source = (release / "updater.py").read_text(encoding="utf-8")
        signature = re.search(r"^def upgrade\((.*?)\):", source, re.M | re.S)
        parameters = signature[1] if signature else ""
        if re.search(r"\bchannel\b", parameters):
            build = json.loads((release / "build-info.json").read_bytes())
            channel = version_channel(build["version"])
            command += " --" + channel
            saved = selected_channel()
            replaced = saved if saved != channel else None
    except (OSError, ValueError, KeyError, TypeError, ChannelError):
        pass
    if re.search(r"\bforce\b", parameters):
        command += " --force"
    return command, channel, replaced


def remember_channel(channel, *, owner="github"):
    _validate(channel)

    def change(settings):
        if owner == "github":
            settings["update_channel"] = channel
        else:
            packages = settings.setdefault("package_update_channels", {})
            if not isinstance(packages, dict):
                raise ChannelError("Invalid Python-package update preferences.")
            packages[owner] = channel

    mutate_settings(change)


def mutate_settings(change):
    """Serialize a read/modify/write without losing unrelated preferences."""
    target = config_path()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(
            target.parent / ".update-settings.lock", "a+", opener=_private_open
        ) as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            settings = load_settings()
            change(settings)
            save_settings(settings)
    except OSError as exc:
        raise ChannelError("Cannot save oc-box update preferences.") from exc


def _private_open(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)
