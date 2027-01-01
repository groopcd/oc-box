"""Capability- and contract-based OpenCode 2.x compatibility checks for Studio.

Prefer capability and structural contract validation over per-patch release
allowlists so new OpenCode 2.4.x / 2.5.x / 2.x releases using the same native
contract work without launcher edits, while failing closed whenever a native
contract check fails.
"""

import re


STUDIO_MIN_VERSION = (2, 0, 0)
CACHE_EXPOSE_HEADER = "access-control-expose-headers"
_CANONICAL_V2 = re.compile(r"2\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")
_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.ASCII,
)
def valid_cache_exposure(headers):
    """Allow the native server to expose only its public cache metadata."""
    return headers.get(CACHE_EXPOSE_HEADER) in (None, ["etag,vary"])


def parse_studio_version(version):
    """Parse canonical stable 2.x.y version strings; reject prereleases/V1."""
    if type(version) is not str:
        return None
    match = _CANONICAL_V2.fullmatch(version)
    if match is None:
        return None
    return (2, int(match.group(1)), int(match.group(2)))


def is_supported_studio_version(version):
    """Return True for any canonical stable OpenCode 2.x release."""
    parsed = parse_studio_version(version)
    return parsed is not None and parsed >= STUDIO_MIN_VERSION


def validate_sse_connected_data(data):
    """Accept 2.4.x empty {} or 2.5.x+ {'stream': '<uuid>'} server.connected data."""
    if type(data) is not dict:
        return False
    if data == {}:
        return True
    if (
        data.keys() == {"stream"}
        and type(data["stream"]) is str
        and _UUID.fullmatch(data["stream"]) is not None
    ):
        return True
    return False
