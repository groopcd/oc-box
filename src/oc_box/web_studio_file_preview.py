"""Confined workspace file preview and optional host-open bridge for live Web Studio.

Reads files strictly inside the verified workspace project directory using Linux
``openat2`` (``RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS``),
refuses known secret/credential filenames fail-closed, sanitizes PNG and static
HTML copies via ``file_preview_png`` / ``file_open_formats``, and only delegates
to ``file_preview_host.open_artifact`` when the workspace enables ``host_file_open``.
Container PNGs use the active owner's separate mount-confined reader.
"""

import base64
import ctypes
import errno
import os
import posixpath
import stat
from types import SimpleNamespace
import unicodedata

if __package__:
    from . import (
        file_open_formats,
        file_preview,
        file_preview_host,
        file_preview_io,
        file_preview_png,
        workspace_identity,
        workspace_preferences,
    )
else:
    import file_open_formats
    import file_preview
    import file_preview_host
    import file_preview_io
    import file_preview_png
    import workspace_identity
    import workspace_preferences


MAX_TEXT_BYTES = 256 * 1024
MAX_BINARY_BYTES = 4 * 1024 * 1024
MAX_PATH_BYTES = 4096

_CONTROL_CATEGORIES = frozenset({"Cc", "Cf", "Cs"})

_IMAGE_MIMES = {
    ".png": ("image/png", "png"),
    ".jpg": ("image/jpeg", None),
    ".jpeg": ("image/jpeg", None),
    ".webp": ("image/webp", None),
    ".gif": ("image/gif", None),
}

_MARKDOWN_EXTS = frozenset({".md", ".markdown"})
_HTML_EXTS = frozenset({".html", ".htm"})
_PDF_EXTS = frozenset({".pdf"})

# Note: .svg is intentionally treated as plain text source ONLY (never active image).
_TEXT_EXTS = frozenset(
    {
        ".txt",
        ".log",
        ".py",
        ".pyi",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".css",
        ".scss",
        ".less",
        ".json",
        ".jsonc",
        ".toml",
        ".yaml",
        ".yml",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".diff",
        ".patch",
        ".csv",
        ".tsv",
        ".xml",
        ".svg",
        ".sql",
        ".rs",
        ".go",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".lua",
        ".r",
        ".ini",
        ".cfg",
        ".conf",
        ".gitignore",
        ".gitattributes",
        ".dockerignore",
        ".editorconfig",
        ".service",
        ".socket",
        ".timer",
        ".astro",
        ".svelte",
        ".vue",
        ".mdx",
        ".rst",
        ".tex",
        ".texi",
        ".nix",
        ".tf",
        ".hcl",
        ".proto",
        ".graphql",
        ".gql",
        ".makefile",
        ".mk",
        ".cmake",
        ".dockerfile",
    }
)

_TEXT_BASENAMES = frozenset(
    {
        "dockerfile",
        "containerfile",
        "makefile",
        "gnumakefile",
        "license",
        "notice",
        "readme",
        "changelog",
        "procfile",
        "justfile",
        "brewfile",
        "cmakelists.txt",
        "authors",
        "contributors",
        "copying",
    }
)

_CUSTOM_ARGS_CAUTION = (
    "Caution: this workspace was created with --podman-arg. A hostile container can "
    "hide a mount from oc-box unless the strict mount check is on, and access such "
    "as --privileged or --pid=host is not checked, so a program could change what "
    "your desktop opens. Both switches are in Settings."
)
_CUSTOM_ARGS_STRICT_CAUTION = (
    "Caution: this workspace was created with --podman-arg. Only mounts are checked, "
    "so access such as --privileged, --pid=host, a control socket or a desktop "
    "settings folder could still let a program change what your desktop opens. To "
    "turn this off, use Settings, Open on host with --podman-arg."
)

_SENSITIVE_DIRS = frozenset({".ssh", ".gnupg", ".aws", ".kube"})

_SENSITIVE_BASENAMES = frozenset(
    {
        ".env",
        "auth.json",
        "vault.json",
        "mcp-auth.json",
        "credentials.json",
        "secrets.json",
        "secret.json",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        "backup-age-key.txt",
        "identity.txt",
        ".oc-box-id",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "shadow",
        "master.key",
    }
)

_SENSITIVE_SUFFIXES = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
    ".ocbox",
    ".age",
    ".secret",
)

_SENSITIVE_PREFIXES = (
    ".env.",
    "id_rsa.",
    "id_dsa.",
    "id_ecdsa.",
    "id_ed25519.",
)


def _has_control(text):
    return any(unicodedata.category(ch) in _CONTROL_CATEGORIES for ch in text)


def _has_disallowed_text_controls(text):
    return any(
        ch not in "\t\r\n" and unicodedata.category(ch) in _CONTROL_CATEGORIES
        for ch in text
    )


def _is_sensitive_path(parts):
    """Fail-closed check refusing credential/secret filenames and directories."""
    if not parts:
        return True
    low = [p.lower() for p in parts]
    for seg in low[:-1]:
        if seg in _SENSITIVE_DIRS:
            return True
    if ".git" in low[:-1] and low[-1] in ("config", "credentials", "netrc"):
        return True
    base = low[-1]
    if base in _SENSITIVE_BASENAMES:
        return True
    if any(base.startswith(pref) for pref in _SENSITIVE_PREFIXES):
        return True
    if any(base.endswith(suf) for suf in _SENSITIVE_SUFFIXES):
        return True
    return False


def _workspace_roots(owner):
    """Return canonical (host_project, container_project) strings or (None, None)."""
    data = getattr(owner, "data", None)
    host_raw = (
        data.get("project")
        if isinstance(data, dict) and isinstance(data.get("project"), str)
        else None
    )
    container_raw = getattr(owner, "workdir", None)
    if not isinstance(container_raw, str) or not container_raw.startswith("/"):
        container_raw = (
            data.get("container_project")
            if isinstance(data, dict) and isinstance(data.get("container_project"), str)
            else host_raw
        )
    if not isinstance(host_raw, str) or not host_raw.startswith("/"):
        host_raw = container_raw
    if not isinstance(host_raw, str) or not host_raw.startswith("/"):
        return None, None
    host_clean = posixpath.normpath(host_raw)
    cont_clean = (
        posixpath.normpath(container_raw)
        if isinstance(container_raw, str) and container_raw.startswith("/")
        else host_clean
    )
    if host_clean == "/" or _has_control(host_clean) or _has_control(cont_clean):
        return None, None
    return host_clean, cont_clean


def _normalize_rel_path(raw_path, host_root, container_root):
    """Resolve user-clicked path strictly to a safe relative POSIX path under workspace."""
    if (
        not isinstance(raw_path, str)
        or not raw_path
        or len(raw_path.encode("utf-8")) > MAX_PATH_BYTES
        or _has_control(raw_path)
        or "\\" in raw_path
    ):
        return None
    candidate = raw_path.strip()
    if not candidate:
        return None
    if candidate.startswith("/"):
        if candidate.startswith("//"):
            return None
        # Reject unnormalized traversal tokens before prefix comparison.
        if any(part in ("..", ".") for part in candidate.split("/") if part):
            return None
        norm = posixpath.normpath(candidate)
        rel = None
        for root in (host_root, container_root):
            if root and norm.startswith(root + "/"):
                rel = norm[len(root) + 1 :]
                break
        if rel is None:
            return None
    else:
        rel = candidate
        while rel.startswith("./"):
            rel = rel[2:]
    parts = [p for p in rel.split("/") if p != ""]
    if not parts or any(p in (".", "..") for p in parts):
        return None
    return "/".join(parts), parts


def _classify_file(basename):
    """Classify supported file extension into (kind, mime, host_kind, max_bytes)."""
    low = basename.lower()
    _, ext = posixpath.splitext(low)
    if ext in _IMAGE_MIMES:
        mime, host_kind = _IMAGE_MIMES[ext]
        return "image", mime, host_kind, MAX_BINARY_BYTES
    if ext in _MARKDOWN_EXTS:
        return "markdown", "text/markdown", "md", MAX_TEXT_BYTES
    if ext in _HTML_EXTS:
        return "html", "text/html", "html", MAX_TEXT_BYTES
    if ext in _PDF_EXTS:
        return "pdf", "application/pdf", None, MAX_BINARY_BYTES
    if ext in _TEXT_EXTS or low in _TEXT_BASENAMES:
        return "text", "text/plain", "txt", MAX_TEXT_BYTES
    return None, None, None, 0


def _openat2_confined(root_fd, rel_bytes):
    """Confined Linux openat2 preserving only ENOENT vs uniform refusal."""
    how = file_preview_io._OpenHow(
        os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK,
        0,
        file_preview_io.CONFINED | file_preview_io.NO_XDEV,
    )
    libc = ctypes.CDLL(None, use_errno=True)
    ctypes.set_errno(0)
    fd = libc.syscall(
        ctypes.c_long(437),
        ctypes.c_int(root_fd),
        ctypes.c_char_p(rel_bytes),
        ctypes.byref(how),
        ctypes.sizeof(how),
    )
    if fd < 0:
        err = ctypes.get_errno()
        if err == errno.ENOENT:
            return (
                None,
                "not-found",
                "File not found in this workspace (browser-uploaded attachments are not stored in your project folder).",
            )
        return None, "refused", "File cannot be opened inside the workspace."
    return fd, None, None


def _read_confined_file(data, host_root, rel_path, max_bytes):
    """Read a regular file strictly beneath host_root without following symlinks."""
    refusal = (None, "refused", "Workspace folder identity could not be verified.")
    try:
        anchor = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            # No component of the recorded folder may be a symlink.
            root_fd = file_preview_io._openat2(
                anchor,
                os.fsencode(host_root.lstrip("/")),
                os.O_RDONLY | os.O_DIRECTORY,
                cross=True,
            )
        finally:
            os.close(anchor)
    except (OSError, file_preview_io.Refused):
        return refusal
    try:
        if not workspace_identity.matches(
            data, *workspace_identity.snapshot_fd(root_fd)
        ):
            return refusal
        rel_bytes = rel_path.encode("utf-8")
        fd, open_reason, open_msg = _openat2_confined(root_fd, rel_bytes)
        if open_reason is not None or fd is None:
            return None, open_reason, open_msg
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return (
                    None,
                    "not-regular",
                    "Only regular workspace files can be previewed.",
                )
            if info.st_size > max_bytes:
                return (
                    None,
                    "too-large",
                    f"File exceeds the {max_bytes // 1024} KiB preview limit.",
                )
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, min(65536, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return (
                        None,
                        "too-large",
                        f"File exceeds the {max_bytes // 1024} KiB preview limit.",
                    )
                chunks.append(chunk)
            return b"".join(chunks), None, None
        finally:
            os.close(fd)
    except OSError:
        return None, "not-found", "Workspace file was not found or is unreadable."
    finally:
        os.close(root_fd)


def host_open_choice(owner):
    """Whether the saved choice, else the terminal's inherited policy, allows it."""
    try:
        handle = owner.owner
        saved = workspace_preferences.read(handle.path, owner.data["id"])
        launch = SimpleNamespace(
            host_file_open=None, _saved_host_file_open=saved.get("host_file_open")
        )
        return handle.box.effective_host_file_open(launch, owner.data) is True
    except Exception:
        return False


def _host_open_enabled(owner):
    # Turning it on waits for the next Studio start; turning it off applies at once.
    started = getattr(owner, "host_file_open_at_start", False) is True
    return started and host_open_choice(owner)


def custom_args_choice(owner):
    """Whether the saved choice allows host open with custom Podman arguments."""
    try:
        saved = workspace_preferences.read(owner.owner.path, owner.data["id"])
        return (
            saved.get(
                "host_file_open_podman_args",
                workspace_preferences.DEFAULT_HOST_FILE_OPEN_PODMAN_ARGS,
            )
            is True
        )
    except Exception:
        return False


def custom_args_allowed(owner):
    # Like host_file_open: enabling waits for a restart, disabling applies at once.
    started = getattr(owner, "host_open_custom_args_at_start", False) is True
    return started and custom_args_choice(owner)


def strict_choice(owner):
    """Whether the strict mount check is saved; an unreadable choice counts as yes."""
    try:
        saved = workspace_preferences.read(owner.owner.path, owner.data["id"])
        return (
            saved.get(
                "host_file_open_strict",
                workspace_preferences.DEFAULT_HOST_FILE_OPEN_STRICT,
            )
            is not False
        )
    except Exception:
        return True


def strict_required(owner):
    # Turning it on applies at once; turning it off waits for the next Studio start.
    started = getattr(owner, "host_open_strict_at_start", True) is not False
    return started or strict_choice(owner)


def _unavailable(reason):
    """A plain sentence for a fixed host-opener readiness code."""
    if reason == "desktop-session-unavailable":
        return "Open on host needs a desktop session where oc-box web is running."
    if reason.startswith(("xdg-open-", "xdg-mime-")):
        return "Open on host needs a trusted xdg-open and xdg-mime on this computer."
    return (
        f"Open on host cannot use a private staging folder on this computer ({reason})."
    )


def host_open_blocker(owner):
    """Why host open cannot work here, judged without asking Podman, or ""."""
    data = owner.data
    if data.get("restore_incomplete"):
        return "Open on host is unavailable until the unfinished restore of this workspace is completed."
    if data.get("ready") is not True:
        return "Open on host is unavailable until workspace setup is finished."
    if not file_preview.supports(data.get("opencode_version")):
        return "Open on host is unavailable with this OpenCode version."
    if data.get("podman_args") and not custom_args_allowed(owner):
        return (
            "Open on host is off for this workspace, which was created with --podman-arg. "
            'To allow it, turn on "Open on host with --podman-arg" in Settings and '
            "restart oc-box web."
        )
    reason = file_preview_host.readiness_reason()
    return _unavailable(reason) if reason else ""


def _validate_image(mime, raw):
    if mime == "image/png":
        try:
            canonical, _ = file_preview_png.normalize(raw)
            return canonical
        except (file_preview_png.InvalidPNG, ValueError):
            return None
    if mime == "image/jpeg":
        return raw if raw.startswith(b"\xff\xd8\xff") else None
    if mime == "image/webp":
        return (
            raw
            if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
            else None
        )
    if mime == "image/gif":
        return raw if raw[:6] in (b"GIF87a", b"GIF89a") else None
    return None


def _preview_container_png(owner, raw_path, *, deadline, check):
    try:
        path = file_preview_io.studio_png_path(raw_path).decode("utf-8")
    except file_preview_io.Refused:
        return None
    if _is_sensitive_path(path.split("/")[1:]):
        return None

    raw = owner.read_container_png(path, deadline=deadline, check=check)
    if raw is None:
        return {
            "ok": False,
            "reason": "unavailable",
            "message": "File could not be read inside the active workspace container.",
        }
    checked = _validate_image("image/png", raw)
    if checked is None or len(checked) > MAX_BINARY_BYTES:
        return {
            "ok": False,
            "reason": "invalid-format",
            "message": "PNG is invalid or exceeds the preview limit.",
        }
    return {
        "ok": True,
        "kind": "image",
        "name": posixpath.basename(path),
        "relPath": path,
        "mime": "image/png",
        "size": len(checked),
        "dataB64": base64.b64encode(checked).decode("ascii"),
        "hostOpenAllowed": False,
    }


def live_file_preview(owner, payload, *, deadline=None, check=None):
    """Handle signed opcode 15: confined workspace file preview or host open."""
    if not isinstance(payload, dict):
        return {
            "ok": False,
            "reason": "invalid",
            "message": "Invalid file preview request.",
        }
    action = payload.get("action", "preview")
    if action not in ("preview", "open_host"):
        return {"ok": False, "reason": "invalid", "message": "Unsupported file action."}
    raw_path = payload.get("path")
    line = payload.get("line")
    if line is not None:
        if type(line) is not int or not (1 <= line <= 1_000_000):
            line = None

    host_root, container_root = _workspace_roots(owner)
    if host_root is None:
        return {
            "ok": False,
            "reason": "unavailable",
            "message": "Workspace root is unavailable.",
        }

    resolved = _normalize_rel_path(raw_path, host_root, container_root)
    if resolved is None:
        if action == "preview":
            artifact = _preview_container_png(
                owner, raw_path, deadline=deadline, check=check
            )
            if artifact is not None:
                return artifact
        return {
            "ok": False,
            "reason": "outside-workspace",
            "message": "Only files inside the active workspace can be previewed.",
        }
    rel_path, parts = resolved
    if _is_sensitive_path(parts):
        return {
            "ok": False,
            "reason": "sensitive",
            "message": "Sensitive or credential files cannot be previewed in Web Studio.",
        }

    basename = parts[-1]
    kind, mime, host_kind, max_bytes = _classify_file(basename)
    if kind is None:
        return {
            "ok": False,
            "reason": "unsupported",
            "message": "This file format is not supported for preview.",
        }

    data = getattr(owner, "data", None)
    raw, err_reason, err_msg = _read_confined_file(
        data if isinstance(data, dict) else {}, host_root, rel_path, max_bytes
    )
    if err_reason is not None or raw is None:
        return {
            "ok": False,
            "reason": err_reason or "unavailable",
            "message": err_msg or "File unavailable.",
        }

    host_enabled = _host_open_enabled(owner)
    blocked = host_open_blocker(owner) if host_enabled else ""
    host_enabled = host_enabled and not blocked
    caution = ""
    if host_enabled and owner.data.get("podman_args"):
        caution = (
            _CUSTOM_ARGS_STRICT_CAUTION
            if strict_required(owner)
            else _CUSTOM_ARGS_CAUTION
        )

    def with_note(reply):
        # A blocker explains a missing button; a caution accompanies a shown one.
        note = blocked if host_kind else ""
        if reply["hostOpenAllowed"]:
            note = caution
        if note:
            reply["hostOpenNote"] = note
        return reply

    if kind == "image":
        checked = _validate_image(mime, raw)
        if checked is None:
            return {
                "ok": False,
                "reason": "invalid-format",
                "message": "Image file is invalid or unsupported.",
            }
        can_host_open = host_enabled and host_kind == "png"
        if action == "open_host":
            return _dispatch_host_open(
                can_host_open,
                host_kind,
                checked,
                owner,
                basename,
                blocked=blocked,
                deadline=deadline,
                check=check,
            )
        return with_note(
            {
                "ok": True,
                "kind": "image",
                "name": basename,
                "relPath": rel_path,
                "mime": mime,
                "size": len(checked),
                "dataB64": base64.b64encode(checked).decode("ascii"),
                "hostOpenAllowed": can_host_open,
            }
        )

    if kind == "pdf":
        if not raw.startswith(b"%PDF-"):
            return {
                "ok": False,
                "reason": "invalid-format",
                "message": "Invalid PDF file.",
            }
        if action == "open_host":
            return {
                "ok": False,
                "reason": "unsupported",
                "message": "Host file open only supports PNG, text, Markdown, and static HTML.",
            }
        return {
            "ok": True,
            "kind": "pdf",
            "name": basename,
            "relPath": rel_path,
            "mime": mime,
            "size": len(raw),
            "dataB64": base64.b64encode(raw).decode("ascii"),
            "hostOpenAllowed": False,
        }

    # Text, Markdown, or HTML
    if b"\x00" in raw:
        return {
            "ok": False,
            "reason": "binary",
            "message": "Binary files cannot be previewed as text.",
        }
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {
            "ok": False,
            "reason": "invalid-utf8",
            "message": "File is not valid UTF-8 text.",
        }
    if _has_disallowed_text_controls(text):
        return {
            "ok": False,
            "reason": "invalid-format",
            "message": "File contains disallowed control characters.",
        }

    sanitized_html = None
    can_host_open = False
    if host_enabled and host_kind in ("txt", "md", "html"):
        try:
            prepared = file_open_formats.prepare(host_kind, raw)
            can_host_open = True
            if kind == "html":
                sanitized_html = prepared.decode("utf-8")
        except (file_open_formats.InvalidFormat, ValueError):
            can_host_open = False
    elif kind == "html":
        try:
            sanitized_html = file_open_formats.prepare("html", raw).decode("utf-8")
        except (file_open_formats.InvalidFormat, ValueError):
            sanitized_html = None

    if action == "open_host":
        return _dispatch_host_open(
            can_host_open,
            host_kind,
            raw,
            owner,
            basename,
            blocked=blocked,
            deadline=deadline,
            check=check,
        )

    reply = {
        "ok": True,
        "kind": kind,
        "name": basename,
        "relPath": rel_path,
        "mime": mime,
        "size": len(raw),
        "text": text,
        "hostOpenAllowed": can_host_open,
    }
    if line is not None:
        reply["line"] = line
    if sanitized_html is not None:
        reply["sanitizedHtml"] = sanitized_html
    return with_note(reply)


def _dispatch_host_open(
    allowed,
    host_kind,
    raw_bytes,
    owner,
    basename,
    *,
    blocked="",
    deadline=None,
    check=None,
):
    if not allowed or host_kind not in ("png", "txt", "md", "html"):
        return {
            "ok": False,
            "reason": "host-open-disabled",
            "message": blocked
            or "Host file open is disabled or unsupported for this file.",
        }
    try:
        # The staged copy must stay outside every host path a container can reach.
        mounts = owner.host_mount_sources(deadline=deadline, check=check)
        if mounts is None:
            raise file_preview_host.PreviewError(
                "Host mounts are unverified.", reason="mount-recheck-unverified"
            )
        confirmed = file_preview_host.open_artifact(
            host_kind, raw_bytes, host_mounts=mounts
        )
        if confirmed is False:
            return {
                "ok": True,
                "message": f"Sent {basename} to your desktop, which has not "
                "reported back. Check that it opened.",
            }
        return {"ok": True, "message": f"Opened {basename} on host."}
    except file_preview_host.PreviewError as err:
        reason = file_preview_host.safe_open_failure(err)
        explanation = {
            "mount-recheck-unverified": "oc-box could not verify which folders the containers can reach",
            "runtime-staging-overlaps-mount": "a container mounts the folder oc-box uses to stage files",
            "container-mount-exposes-staging": "a running container has the folder oc-box stages files in mounted",
            "overlay-upper-unverified": "an overlay upperdir used by a container cannot be checked",
            "overlay-mount-unverified": "an overlay (:O) mount whose folders Podman does not report",
            "mount-could-be-redirected": "strict mount check: a container mounts a folder from inside a folder a container can write",
        }.get(reason)
        return {
            "ok": False,
            "reason": reason,
            "message": f"Host open refused: {explanation} ({reason})."
            if explanation
            else f"Host open refused ({reason}).",
        }
    except Exception:
        return {
            "ok": False,
            "reason": "opener-failed",
            "message": "Host file open failed.",
        }
