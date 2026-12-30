"""Pinned resident module carrier, with no installed host exec admission."""

import ast
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tokenize

if __package__:
    from . import studio_registry
    from .web_studio_guest_owner import GuestOwnerError
    from .web_studio_guest_resident_producer import ResidentOwnerProducer
    from .web_studio_guest_resident_supervisor import NATIVE
else:
    import studio_registry
    from web_studio_guest_owner import GuestOwnerError
    from web_studio_guest_resident_producer import ResidentOwnerProducer
    from web_studio_guest_resident_supervisor import NATIVE


_LIMIT = 96 * 1024  # Also bound the single interpreter argv payload.
_PREPARED_ARGV_LIMIT = 127 * 1024  # Leave room below Linux's 128 KiB per argument.
# Bound canonical source separately from its argv encoding.
_PREPARED_SOURCE_LIMIT = 288 * 1024
# The Reader is parsed locally; only its selected storage guards reach argv.
_HISTORY_READER_SOURCE_LIMIT = 160 * 1024
# Likewise parsed locally; elsewhere the whole file is one command-line argument.
_V2_IO_SOURCE_LIMIT = 124 * 1024
_PAYLOAD_SHA256 = "b455965b81297b018bbde123ec351083d69747f0f9db471d13621724a5e1fa69"
_RESIDENT_MODULES = (
    "web_studio_guest_native_retirement",
    "web_studio_guest_native_startup",
    "web_studio_guest_native_control",
    "web_studio_guest_native_entry",
    "web_studio_guest_resident_authority",
    "web_studio_guest_resident_supervisor",
)
_PREPARED_MODULES = (
    "web_studio_guest_prepared_profile",
    "web_studio_guest_terminal_exit",
    "web_studio_guest_prepared_wire",
    "web_studio_guest_live_history",
    "web_studio_guest_restore_delta",
    "web_studio_guest_restore_apply",
    "web_studio_guest_prepared_supervisor",
)
_RESTORE_ROWS = (
    "MAX_PAGES",
    "MAX_SESSIONS",
    "MAX_CURSOR_BYTES",
    "CatalogError",
    "_fail",
    "_session_id",
    "_text",
    "_directory",
    "session_identity",
    "normalize_session",
    "_call",
    "_check_cancelled",
    "_stock_terminal_page",
    "list_sessions",
    "_descendants",
)
_RESTORE_REQUESTS = (
    "VERSION",
    "MAX_HISTORY",
    "MAX_SESSIONS",
    "MAX_MESSAGES",
    "MESSAGE_TYPES",
    "SessionBackupError",
    "_fail",
    "_json",
    "_pairs",
    "_decode",
    "_domain",
    "_directory",
    "_validate_tree",
    "_studio_fresh_id",
    "_require_studio_inline_history",
    "_validate_studio_root_requests",
    "_decode_studio_root_requests",
    "_export_readback",
    "_studio_root_info",
    "_verify_readback",
    "_studio_inventory",
    "_verify_studio_fresh_ids",
    "_verify_studio_root_imports",
)
_HISTORY_NATIVE = (
    "ENDPOINT",
    "NOT_READY",
    "READINESS",
    "INVENTORY",
    "INVENTORY_ENTRY",
    "INVENTORY_INCONSISTENT",
    "INVENTORY_CURSOR",
    "HISTORY",
    "HISTORY_MESSAGE",
    "HISTORY_INCONSISTENT",
    "HISTORY_CURSOR",
    "EXPORT",
    "ACTIVITY",
    "UNSETTLED",
    "CHANGED",
    "INTERRUPTED",
    "PENDING_MESSAGES",
    "_deadline_timeout",
    "_deadline_http",
    "endpoint_request",
    "session_inventory",
    "checked_export",
    "history_source_quiet",
)
_HISTORY_STORE = (
    "SNAPSHOT_24",
    "SNAPSHOT_25",
    "SNAPSHOT_24_PLUS",
    "SUBAGENT_SNAPSHOT_PROFILES",
    "MAX_DONE_AUTOMATIONS",
    "_columns",
    "_table_schema",
    "_check_scheduler",
    "_check_job_tables",
    "_check_24_state",
    "_native_directory_identity",
    "_native_directory",
)
_WIRE = (
    "_MAX_HEAD",
    "_MAX_BODY",
    "NativePairError",
    "_refuse",
    "_remaining",
    "_reply",
    "_exchange",
    "_json_reply",
)
_MEMORY_SEALS = (
    "_F_ADD_SEALS",
    "_F_GET_SEALS",
    "_RESIZE_SEALS",
    "_IMMUTABLE_SEALS",
    "_seal_fcntl",
    "seal",
    "is_sealed",
)
_LOADER = """\
import os
import sys
from time import monotonic
from types import ModuleType

try:
    for name, source in sources.items():
        if name in sys.modules:
            raise ValueError
        module = ModuleType(name)
        sys.modules[name] = module
        exec(compile(source, '<resident:' + name + '>', 'exec', dont_inherit=True),
             module.__dict__)
    entry = sys.modules['web_studio_guest_native_entry']
    if (entry.READY_PROTOCOL != 'oc-box.studio-guest-resident/1'
            or not callable(entry.ResidentGuestEntry.ready)
            or not callable(entry.ResidentGuestEntry.retire)):
        raise ValueError
except (KeyboardInterrupt, Exception):
    raise SystemExit(1) from None

try:
    for fd in (0, 1):
        os.set_inheritable(fd, False)
    held = sys.modules['web_studio_guest_resident_authority'].GuestAuthority(
        os.fdopen(0, 'rb', buffering=0, closefd=False),
        os.fdopen(1, 'wb', buffering=0, closefd=False),
    )
except (KeyboardInterrupt, Exception):
    raise SystemExit(3) from None
supervisor = sys.modules['web_studio_guest_resident_supervisor']
raise SystemExit(supervisor.run(held, deadline=monotonic() + 30))
"""


def _require(ok):
    if not ok:
        raise GuestOwnerError()


def _project(text, names):
    """Keep only fixed wire definitions, not an old worker or its main."""
    selected = {}
    for node in ast.parse(text).body:
        if type(node) in (ast.ClassDef, ast.FunctionDef):
            name = node.name
        elif (
            type(node) is ast.Assign
            and len(node.targets) == 1
            and type(node.targets[0]) is ast.Name
        ):
            name = node.targets[0].id
        else:
            continue
        if name in names:
            decorators = getattr(node, "decorator_list", ())
            _require(
                name not in selected
                and (
                    not decorators
                    or (
                        name == "_native_directory"
                        and len(decorators) == 1
                        and ast.unparse(decorators[0]) == "contextlib.contextmanager"
                    )
                )
            )
            segment = ast.get_source_segment(text, node)
            _require(segment is not None)
            selected[name] = (
                "@contextlib.contextmanager\n" if decorators else ""
            ) + segment
    _require(selected.keys() == set(names))
    return "\n\n".join(selected[name] for name in names) + "\n"


def _strip_trivia_lines(text):
    """Make room in prepared argv without changing executable tokens."""
    lines = text.splitlines(keepends=True)
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        lineno, column = token.start
        if token.type == tokenize.COMMENT:
            code = token.line[:column].rstrip()
            lines[lineno - 1] = code + "\n" if code else ""
        elif token.type == tokenize.NL and not token.line.strip():
            lines[lineno - 1] = ""
    return "".join(lines)


def _prepared_source_literal(text):
    """Keep actual line breaks in argv while reconstructing exact source text."""
    escaped = "\n".join(
        line.encode("unicode_escape").decode("ascii") for line in text.split("\n")
    )
    return '"""' + escaped.replace('"""', r"\"\"\"") + '\\\n"""'


def _trusted_package_owner(info):
    _require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022)


@contextmanager
def _trusted_package_dir(parent, name):
    fd = os.open(name, studio_registry._DIRECTORY, dir_fd=parent)
    try:
        _trusted_package_owner(os.fstat(fd))
        yield fd
    finally:
        os.close(fd)


def _read_package_file(parent, name, limit):
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    _trusted_package_owner(before)
    _require(
        stat.S_ISREG(before.st_mode)
        and before.st_nlink == 1
        and 0 < before.st_size <= limit
    )
    stamp = studio_registry._stamp(before)
    fd = os.open(name, studio_registry._READ, dir_fd=parent)
    try:
        _require(studio_registry._stamp(os.fstat(fd)) == stamp)
        raw = bytearray()
        while len(raw) <= limit:
            part = os.read(fd, limit + 1 - len(raw))
            if not part:
                break
            raw.extend(part)
        _require(
            len(raw) == before.st_size
            and studio_registry._stamp(os.fstat(fd)) == stamp
            and studio_registry._entry(parent, name) == stamp
        )
        return bytes(raw), stamp
    finally:
        os.close(fd)


@contextmanager
def _package_directory():
    package = studio_registry._path(Path(__file__).absolute().parent)
    prefix = Path(sys.prefix)
    python = f"python{sys.version_info.major}.{sys.version_info.minor}"
    suffix = Path(python) / "site-packages" / "oc_box"
    with ExitStack() as stack:
        if sys.prefix != sys.base_prefix and package == prefix / "lib64" / suffix:
            env = stack.enter_context(
                studio_registry._absolute_directory(studio_registry._path(prefix))
            )
            alias = os.stat("lib64", dir_fd=env, follow_symlinks=False)
            if stat.S_ISLNK(alias.st_mode):
                # venv's relative lib64 alias is a package location, not a
                # link to follow. Open the fixed lib tree from the pinned venv.
                _trusted_package_owner(os.fstat(env))
                _require(alias.st_uid in (0, os.geteuid()) and alias.st_nlink == 1)
                alias_stamp = studio_registry._stamp(alias)

                def check_alias():
                    _require(
                        studio_registry._entry(env, "lib64") == alias_stamp
                        and os.readlink("lib64", dir_fd=env) == "lib"
                        and studio_registry._entry(env, "lib64") == alias_stamp
                    )

                check_alias()
                anchors = []
                directory = env
                for part in ("lib", *suffix.parts):
                    child = stack.enter_context(_trusted_package_dir(directory, part))
                    anchors.append(
                        (directory, part, studio_registry._stamp(os.fstat(child)))
                    )
                    directory = child
                raw, marker_stamp = _read_package_file(
                    directory, "distribution.json", 4096
                )
                marker = json.loads(raw, object_pairs_hook=studio_registry._json_object)
                version = marker.get("version") if type(marker) is dict else None
                _require(
                    type(version) is str
                    and bool(version)
                    and marker
                    == {
                        "installer": "python-package",
                        "name": "oc-box",
                        "version": version,
                    }
                )
                yield directory
                with studio_registry._absolute_directory(prefix) as current:
                    _trusted_package_owner(os.fstat(current))
                    _require(
                        studio_registry._inode(os.fstat(current))
                        == studio_registry._inode(os.fstat(env))
                        and all(
                            studio_registry._entry(parent, part) == stamp
                            for parent, part, stamp in anchors
                        )
                        and studio_registry._entry(directory, "distribution.json")
                        == marker_stamp
                    )
                    check_alias()
                return
        directory = stack.enter_context(studio_registry._absolute_directory(package))
        _trusted_package_owner(os.fstat(directory))
        yield directory


def _source_payload(*, prepared=False, fixture=False):
    _require(fixture is False or (fixture is True and prepared is True))
    limit = _PREPARED_ARGV_LIMIT if prepared else _LIMIT
    with _package_directory() as directory:

        def read(name, *, source_limit=limit):
            raw, _ = _read_package_file(directory, name + ".py", source_limit)
            return raw.decode("utf-8")

        sources = {
            # Only the Linux seal operations needed by the fixed native inode.
            "private_memory": (
                "import errno, sys\n" + _project(read("private_memory"), _MEMORY_SEALS)
            ),
            "web_named_native_profile": read("web_named_native_profile"),
            # Only the existing fixed loopback wire helpers; no host-side
            # pairer or executable pairing entrypoint is in the payload.
            "web_native_pair": (
                "import re, socket, time\n"
                "from web_named_native_profile import named_native_json\n"
                + _project(read("web_native_pair"), _WIRE)
            ),
            # Borrow the version constant, not the force-capable worker.
            "opencode_v2_io": _project(
                read("opencode_v2_io", source_limit=_V2_IO_SOURCE_LIMIT),
                ("GUEST_OWNER_VERSION",),
            ),
        }
        if prepared:
            # Keep the fixed native HTTP and restore verifiers. No Reader,
            # CLI dispatch, desktop actions, or alternate-source engine.
            sources["opencode_v2_io"] += (
                "import base64, json, math, time\n"
                "from http.client import HTTPConnection\n"
                "from urllib.parse import quote, urlparse\n"
                "from urllib.error import HTTPError\n"
                "from urllib.request import Request, build_opener, ProxyHandler\n"
                "from web_named_native_profile import named_native_info, named_native_json, named_native_port\n"
                "FixedError = HistorySourceError = ValueError\n"
                + _project(
                    read("opencode_v2_io", source_limit=_V2_IO_SOURCE_LIMIT),
                    _HISTORY_NATIVE,
                )
            )
            sources["history_reader"] = (
                "import contextlib, os, stat, time\n"
                "from pathlib import Path\n"
                "Refusal = ValueError\n"
                # The workspace keeps the strict rule; only the computer's own
                # checks look into who is in a group.
                "def _writable_by_others(info, target):\n"
                "    return bool(info.st_mode & 0o022)\n"
                + _project(
                    read("history_reader", source_limit=_HISTORY_READER_SOURCE_LIMIT),
                    _HISTORY_STORE,
                )
            )
            sources["tui_sessions"] = (
                "from collections import defaultdict\n"
                "import math, re\n"
                "from urllib.parse import quote, urlencode\n"
                + _project(read("tui_sessions"), _RESTORE_ROWS)
            )
            sources["session_backups"] = (
                "import json, re\n"
                "from urllib.parse import quote, urlsplit\n"
                "import opencode_v2_io as bridge\n"
                "import tui_sessions as sessions\n"
                + _project(read("session_backups"), _RESTORE_REQUESTS)
            )
            sources["purge_projection"] = _project(
                read("purge_projection"), ("_LAYOUTS",)
            )
        sources.update((name, read(name)) for name in _RESIDENT_MODULES)
        if prepared:
            sources.update((name, read(name)) for name in _PREPARED_MODULES)
            sources = {
                name: _strip_trivia_lines(text) for name, text in sources.items()
            }
    loader = _LOADER
    if prepared:
        source_map = (
            "{\n"
            + "".join(
                f"{name!r}: {_prepared_source_literal(text)},\n"
                for name, text in sources.items()
            )
            + "}"
        )
        loader = (
            _LOADER.rsplit("supervisor = ", 1)[0]
            + f"""\
entry.READY_PROTOCOL = sys.modules['web_studio_guest_prepared_wire'].READY
supervisor = sys.modules['web_studio_guest_prepared_supervisor']
raise SystemExit(supervisor.run_carrier(held, deadline=monotonic() + 30, fixture={fixture!r}))
"""
        )
    else:
        source_map = ascii(sources)
    payload = "sources = " + source_map + "\n" + loader
    source_limit = _PREPARED_SOURCE_LIMIT if prepared else limit
    _require(0 < len(payload.encode("ascii")) <= source_limit)
    return payload


@dataclass(frozen=True, slots=True, repr=False)
class ResidentCarrierCandidate:
    """A fixed loader plan, deliberately not a producer's ResidentCarrier."""

    argv: tuple[str, ...]
    engine_environment: tuple[tuple[str, str], ...]


def prepare(producer, *, deadline):
    """Prepare only in the original held foreground, with no spawn or arm."""
    try:
        _require(
            type(producer) is ResidentOwnerProducer
            and not producer._attempted
            and not producer._prepared_requested
            and producer._foreground()
        )
        plan = producer._runtime_current(deadline)
        _require(plan.native_binary == NATIVE)
        payload = _source_payload()
        _require(hashlib.sha256(payload.encode("ascii")).hexdigest() == _PAYLOAD_SHA256)
        _require(
            producer._runtime_current(deadline) is plan
            and not producer._attempted
            and not producer._prepared_requested
        )
        owner_data = getattr(producer._owner, "data", None)
        version = (
            owner_data.get("opencode_version", "2.4.1")
            if isinstance(owner_data, dict)
            else "2.4.1"
        )
        version_env = (
            () if version == "2.4.1" else (f"OC_BOX_STUDIO_NATIVE_VERSION={version}",)
        )
        return ResidentCarrierCandidate(
            (
                "podman",
                "exec",
                "-i",
                "--workdir",
                plan.workdir,
                plan.target.container_id,
                "/usr/bin/env",
                "-i",
                "PATH=/usr/bin:/bin",
                *version_env,
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-c",
                payload,
            ),
            plan.engine_environment,
        )
    except Exception:
        raise GuestOwnerError() from None
