"""Capability- and contract-based OpenCode 2.x compatibility checks for Studio.

Prefer capability and structural contract validation over per-patch release
allowlists so new OpenCode 2.4.x / 2.5.x / 2.x releases using the same native
contract work without launcher edits, while failing closed with a fixed,
actionable warning whenever a native contract check fails.
"""

import base64
import hashlib
from html.parser import HTMLParser
import mmap
import re
import struct


STUDIO_MIN_VERSION = (2, 0, 0)
PINNED_241_VERSION = "2.4.1"
PINNED_241_SHA256 = "ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152"
PINNED_241_SIZE = 275163312
PINNED_241_DAEMON_OFFSET = 0xD8AF9B7
PINNED_241_DAEMON_SIZE = 3649208
PINNED_241_DAEMON_SHA256 = (
    "3a781ac5ff8bc189d229149f73a9555c82d4bc8a27c7642240859411cc5f0049"
)

# Bounded, non-hardcoded limits for dynamic 2.4.2+ / 2.5.x+ / 2.6.x+ verification.
MAX_DYNAMIC_ENTRY_BYTES = 64 * 1024
MAX_DYNAMIC_ASSET_BYTES = 4 * 1024 * 1024
MAX_DYNAMIC_WASM_ASSET_BYTES = 32 * 1024 * 1024
MAX_DYNAMIC_ENTRY_WIRE_BYTES = MAX_DYNAMIC_ENTRY_BYTES + 64
MIN_COOKIE_MAX_AGE = 3600
MAX_COOKIE_MAX_AGE = 34560000  # 400 days (RFC 6265bis / OpenCode 2.5.0).
CACHE_EXPOSE_HEADER = "access-control-expose-headers"
_CANONICAL_V2 = re.compile(r"2\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")
_MAX_AGE = re.compile(r"max-age=([1-9][0-9]{0,8})")
_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.ASCII,
)
_SHA256_SOURCE = re.compile(r"'sha256-([A-Za-z0-9+/]{43}=)'")
_CANONICAL_ASSET = re.compile(
    rb"^/(?:(?:_assets|assets|icons/prod)/"
    rb"[A-Za-z0-9_-][A-Za-z0-9._-]*\.(?:js|css|ico|png|woff2?|ttf)"
    rb"|site\.webmanifest)$"
)
_RUNE_ASSET = re.compile(
    rb"^/(?:manifest\.webmanifest"
    rb"|favicon\.ico"
    rb"|(?:boot|app|chunk-loader|warm)\.js"
    rb"|split-manifest\.json"
    rb"|app_bg\.wasm"
    rb"|(?:fonts|icons|chunks|locales|snippets)/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/){0,6}"
    rb"[A-Za-z0-9_-][A-Za-z0-9._-]*\.(?:js|css|wasm|json|ico|png|woff2?|ttf|otf|wav|webmanifest)"
    rb")(?:\?v=[0-9a-f]{4,32})?$"
)


class _InlineScriptCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self._capture = False
        self._chunks = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "script":
            has_src = any(name.lower() == "src" for name, _ in attrs)
            script_type = next(
                (
                    (val or "").strip().lower().split(";", 1)[0].strip()
                    for name, val in attrs
                    if name.lower() == "type"
                ),
                "",
            )
            # Non-executable JSON data blocks (e.g. Rune <script id="page" type="application/json">)
            # are never executed by browsers and carry no CSP script hash.
            self._capture = not has_src and script_type != "application/json"
            self._chunks = []

    def handle_data(self, data):
        if self._capture:
            self._chunks.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self._capture:
            self.scripts.append("".join(self._chunks).encode("utf-8"))
            self._capture = False
            self._chunks = []


# Exact safe directive bounds for stock OpenCode Web UI CSP.
_ALLOWED_DIRECTIVES = {
    "default-src": frozenset({"'self'"}),
    "style-src": frozenset({"'self'", "'unsafe-inline'"}),
    "img-src": frozenset({"'self'", "data:", "https:", "blob:"}),
    "font-src": frozenset({"'self'", "data:"}),
    "media-src": frozenset({"'self'", "data:", "blob:"}),
    "connect-src": frozenset({"*", "'self'", "data:", "blob:"}),
    "worker-src": frozenset({"'self'", "blob:"}),
    "frame-src": frozenset({"'self'", "blob:"}),
    "object-src": frozenset({"'self'", "blob:"}),
}

_REQUIRED_INBOX_COLUMNS = {
    "id": ("TEXT", None, True),
    "session_id": ("TEXT", True, False),
    "type": ("TEXT", True, False),
    "payload": ("TEXT", True, False),
    "delivery": ("TEXT", True, False),
    "enqueued_seq": ("INTEGER", True, False),
    "time_created": ("INTEGER", True, False),
}
# Known safe additive columns introduced in newer 2.x releases (e.g. 2.5.0).
_OPTIONAL_INBOX_COLUMNS = {
    "wake_on_restart": ("INTEGER", True, False),
}

COMPAT_WARNINGS = {
    "unsupported-version": (
        "Studio requires a canonical stable OpenCode 2.x release. "
        "Ordinary 'oc-box start' remains available."
    ),
    "native-api-info": (
        "This OpenCode release did not report the expected /api/info or "
        "persistent-PTY capability required by Studio. Ordinary 'oc-box start' "
        "remains available; update oc-box for Studio support on this release."
    ),
    "native-cookie": (
        "This OpenCode release returned unexpected pairing cookie attributes "
        "that failed Studio's security checks. Ordinary 'oc-box start' remains "
        "available; update oc-box for Studio support on this release."
    ),
    "native-sse": (
        "This OpenCode release emitted an unexpected /api/event server.connected "
        "frame. Ordinary 'oc-box start' remains available; update oc-box for "
        "Studio support on this release."
    ),
    "native-entry-csp": (
        "This OpenCode release served a Web UI entry document whose Content-"
        "Security-Policy or inline script hash failed Studio's safety checks. "
        "Ordinary 'oc-box start' remains available; update oc-box for Studio "
        "support on this release."
    ),
    "native-asset-policy": (
        "This OpenCode release requested or served a Web UI asset that failed "
        "Studio's canonical local-asset or CSP checks. Ordinary 'oc-box start' "
        "remains available; update oc-box for Studio support on this release."
    ),
    "native-schema": (
        "This OpenCode release changed the private SQLite session_inbox or "
        "scheduler schema in a way Studio has not verified. Ordinary "
        "'oc-box start' remains available; update oc-box for Studio support on "
        "this release."
    ),
    "native-pty-binary": (
        "Studio Terminal could not locate or verify a unique embedded "
        "opencode-pty Linux x86_64 binary inside this OpenCode executable. "
        "Ordinary 'oc-box start' remains available; update oc-box for Studio "
        "Terminal support on this release."
    ),
}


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


def is_pinned_241(version):
    """Return True only for the 2.4.1 binary-offset fast path."""
    return version == PINNED_241_VERSION


def is_supported_named_native_version(version):
    """Return True for any canonical stable OpenCode 2.x release."""
    return is_supported_studio_version(version)


def compat_warning(category, version=None):
    """Return a fixed, actionable warning explaining why Studio refused a release."""
    detail = COMPAT_WARNINGS.get(
        category,
        "This OpenCode release failed a Studio native compatibility check. "
        "Ordinary 'oc-box start' remains available; update oc-box for support.",
    )
    if isinstance(version, str) and parse_studio_version(version) is not None:
        return f"oc-box: OpenCode {version}: {detail}"
    return f"oc-box: {detail}"


def validate_cookie_attributes(attributes):
    """Verify strict Set-Cookie attributes while allowing valid Max-Age ranges."""
    if not isinstance(attributes, (set, frozenset)):
        return False
    required_fixed = {"path=/", "httponly", "samesite=lax"}
    if not required_fixed < attributes or len(attributes) != 4:
        return False
    (extra,) = attributes - required_fixed
    match = _MAX_AGE.fullmatch(extra)
    if match is None:
        return False
    max_age = int(match.group(1))
    return MIN_COOKIE_MAX_AGE <= max_age <= MAX_COOKIE_MAX_AGE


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


def is_canonical_stock_asset_path(path, *, rune=False):
    """Return True if bytes path matches the closed local stock Web UI grammar."""
    return (
        type(path) is bytes
        and b".." not in path
        and (
            _CANONICAL_ASSET.fullmatch(path) is not None
            or (rune and _RUNE_ASSET.fullmatch(path) is not None)
        )
    )


def stock_asset_suffix(path):
    """Extract lowercase file suffix from a canonical stock asset path (ignoring ?v=...)."""
    if type(path) is not bytes:
        return b""
    bare = path.split(b"?", 1)[0]
    if b"." not in bare:
        return b""
    return bare.rsplit(b".", 1)[1].lower()


def _parse_csp(csp):
    if type(csp) is not str or not 0 < len(csp) <= 2048:
        return None
    directives = {}
    for raw in csp.split(";"):
        part = raw.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        if name in directives or len(tokens) < 2:
            return None
        directives[name] = tokens[1:]
    return directives


def validate_stock_csp(csp, *, allow_inline_script_hash=False, entry_body=None):
    """Verify strict stock OpenCode CSP directives and optional inline script SHA-256."""
    directives = _parse_csp(csp)
    if directives is None:
        return False
    required = set(_ALLOWED_DIRECTIVES) | {"script-src"}
    if directives.keys() != required:
        return False
    for name, allowed in _ALLOWED_DIRECTIVES.items():
        tokens = directives[name]
        if "'self'" not in tokens and name != "connect-src":
            return False
        if not set(tokens) <= allowed:
            return False
    script_tokens = directives["script-src"]
    if "'self'" not in script_tokens:
        return False
    hashes = []
    for token in script_tokens:
        if token in ("'self'", "'wasm-unsafe-eval'"):
            continue
        if allow_inline_script_hash:
            match = _SHA256_SOURCE.fullmatch(token)
            if match is not None:
                hashes.append(match.group(1))
                continue
        return False
    if len(hashes) > 1:
        return False
    if entry_body is not None:
        # Every inline <script> without a src attribute must match the CSP hash.
        try:
            text = entry_body.decode("utf-8")
        except UnicodeDecodeError:
            return False
        collector = _InlineScriptCollector()
        collector.feed(text)
        collector.close()
        if collector._capture:
            return False
        inline_hashes = [
            base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
            for body in collector.scripts
        ]
        if inline_hashes and set(inline_hashes) != set(hashes):
            return False
    return True


def decode_chunked_body(raw, *, max_body=MAX_DYNAMIC_ENTRY_BYTES):
    """Strictly decode HTTP/1.1 chunked framing (no extensions or trailers)."""
    if type(raw) is not bytes or not raw:
        return None
    out = bytearray()
    pos = 0
    total = len(raw)
    while True:
        crlf = raw.find(b"\r\n", pos)
        if crlf < 0 or crlf - pos > 8 or crlf == pos:
            return None
        size_bytes = raw[pos:crlf]
        if not all(c in b"0123456789abcdefABCDEF" for c in size_bytes):
            return None
        size = int(size_bytes, 16)
        pos = crlf + 2
        if size == 0:
            if raw[pos:] != b"\r\n":
                return None
            return bytes(out)
        if len(out) + size > max_body or pos + size + 2 > total:
            return None
        if raw[pos + size : pos + size + 2] != b"\r\n":
            return None
        out.extend(raw[pos : pos + size])
        pos += size + 2


def valid_session_inbox_columns(observed):
    """Check core session_inbox columns while permitting safe additive 2.5.x columns.

    ``observed`` maps column name -> (col_type, notnull_bool, pk_bool).
    Returns True if all core columns match exactly and any extra columns belong
    to the audited safe additive set.
    """
    if type(observed) is not dict:
        return False
    for name, spec in _REQUIRED_INBOX_COLUMNS.items():
        if name not in observed:
            return False
        col_type, notnull, pk = observed[name]
        req_type, req_notnull, req_pk = spec
        if col_type != req_type or pk is not req_pk:
            return False
        if req_notnull is not None and notnull is not req_notnull:
            return False
    for extra in observed.keys() - _REQUIRED_INBOX_COLUMNS.keys():
        if extra not in _OPTIONAL_INBOX_COLUMNS:
            return False
        col_type, notnull, pk = observed[extra]
        req_type, req_notnull, req_pk = _OPTIONAL_INBOX_COLUMNS[extra]
        if col_type != req_type or notnull is not req_notnull or pk is not req_pk:
            return False
    return True


def locate_embedded_pty(fd, *, version=None):
    """Locate the unique embedded Linux x86_64 opencode-pty ELF inside a native fd.

    Returns ``(offset, size, sha256_hex)`` or raises ``ValueError`` if zero or
    multiple candidates match. On 2.4.1, verifies the exact audited offset/size/hash.
    """
    import os

    info = os.fstat(fd)
    file_size = info.st_size
    if file_size < 4096:
        raise ValueError("native-pty-binary")
    mm = mmap.mmap(fd, file_size, access=mmap.ACCESS_READ)
    try:
        if version == PINNED_241_VERSION:
            end = PINNED_241_DAEMON_OFFSET + PINNED_241_DAEMON_SIZE
            if end <= file_size:
                blob = mm[PINNED_241_DAEMON_OFFSET:end]
                if (
                    blob[:7] == b"\x7fELF\x02\x01\x01"
                    and hashlib.sha256(blob).hexdigest() == PINNED_241_DAEMON_SHA256
                ):
                    return (
                        PINNED_241_DAEMON_OFFSET,
                        PINNED_241_DAEMON_SIZE,
                        PINNED_241_DAEMON_SHA256,
                    )
            raise ValueError("native-pty-binary")

        pos = 4096  # Skip outer executable ELF header.
        found = []
        while True:
            idx = mm.find(b"\x7fELF\x02\x01\x01", pos)
            if idx < 0:
                break
            pos = idx + 4
            if idx + 64 > file_size:
                break
            e_type, e_machine = struct.unpack_from("<HH", mm, idx + 16)
            e_shoff = struct.unpack_from("<Q", mm, idx + 40)[0]
            e_shentsize, e_shnum = struct.unpack_from("<HH", mm, idx + 58)
            if (
                e_type not in (2, 3)
                or e_machine != 62
                or e_shentsize != 64
                or not (5 <= e_shnum <= 128)
            ):
                continue
            elf_end = e_shoff + e_shentsize * e_shnum
            if (
                not (512 * 1024 <= elf_end <= 16 * 1024 * 1024)
                or idx + elf_end > file_size
            ):
                continue
            # Also ensure no SHT_PROGBITS/etc. section extends past elf_end.
            valid_sections = True
            for s_idx in range(e_shnum):
                sh_off = idx + e_shoff + s_idx * e_shentsize
                sh_type = struct.unpack_from("<I", mm, sh_off + 4)[0]
                sec_offset, sec_size = struct.unpack_from("<QQ", mm, sh_off + 24)
                if sh_type != 8:  # Ignore SHT_NOBITS (.bss).
                    if sec_offset + sec_size > file_size - idx:
                        valid_sections = False
                        break
                    if sec_offset + sec_size > elf_end:
                        elf_end = sec_offset + sec_size
            if not valid_sections or not (512 * 1024 <= elf_end <= 16 * 1024 * 1024):
                continue
            blob = mm[idx : idx + elf_end]
            if b"opencode-pty" in blob:
                found.append((idx, elf_end, hashlib.sha256(blob).hexdigest()))
                if len(found) > 1:
                    raise ValueError("native-pty-binary")
        if len(found) != 1:
            raise ValueError("native-pty-binary")
        return found[0]
    finally:
        mm.close()
