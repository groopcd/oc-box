"""Transient per-run TLS contexts and opt-in encrypted local Studio CA for 'oc-box web --ssl'.

Stdlib-only: invokes system 'openssl' to mint ephemeral ECDSA P-256 leaf
certificates covering both Studio loopback origins for a single invocation,
either signed by an opt-in passphrase-encrypted, .localhost-constrained local
Studio CA (zero browser warnings) or self-signed (automatic same-tab browser
bounce). All temporary leaf files live in a private 0700 directory and are
unlinked immediately before serving begins. No plaintext CA private key is
ever written to disk.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
from hmac import compare_digest
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import ssl
import stat
import subprocess
import tempfile

if __package__:
    from . import dependencies as box_deps
    from . import host_file_open_policy
    from . import paths as box_paths
    from . import secret_prompt
else:
    import dependencies as box_deps
    import host_file_open_policy
    import paths as box_paths
    import secret_prompt


_HELPER_PATH = "/usr/local/bin:/usr/bin:/bin"
_MANAGER_HOST = re.compile(r"^manager\.([0-9a-f]{32})\.localhost$")
_NATIVE_HOST = re.compile(r"^native\.([0-9a-f]{32})\.localhost$")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_CA_CERT_NAME = "ca.pem"
_CA_KEY_NAME = "ca-key.pem"
_CA_RECORD_NAME = ".studio-ca-v2"
_LEGACY_CA_RECORD_NAME = ".studio-ca-v1"
_CA_FILES = frozenset((_CA_CERT_NAME, _CA_KEY_NAME, _CA_RECORD_NAME))
_CERT_LIMIT = 96 * 1024
_KEY_LIMIT = 32 * 1024
_NSS_REQUIRED = frozenset(("cert9.db", "key4.db", "pkcs11.txt"))
_ENCRYPTED_KEY_HEADER = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
_CA_DAYS = "365"
_CA_NAME_CONSTRAINTS = (
    "critical,permitted;DNS:.localhost,"
    "excluded;IP:0.0.0.0/0.0.0.0,"
    "excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0"
)
_SESSION_CA_PREFIX = "oc-box Studio Session CA "
_SESSION_CA_NICK_RE = re.compile(r"^oc-box Studio Session CA [0-9a-f]{16}$")
_SESSION_CA_FILE_RE = re.compile(r"^oc-box-session-ca-([0-9a-f]{16})\.lock$")
_DISTRO_SSL_PACKAGES = {
    "fedora": ("sudo dnf install", {"openssl": "openssl", "certutil": "nss-tools"}),
    "ubuntu": (
        "sudo apt update && sudo apt install",
        {"openssl": "openssl", "certutil": "libnss3-tools"},
    ),
    "debian": (
        "sudo apt update && sudo apt install",
        {"openssl": "openssl", "certutil": "libnss3-tools"},
    ),
    "tumbleweed": (
        "sudo zypper refresh && sudo zypper install",
        {"openssl": "openssl", "certutil": "mozilla-nss-tools"},
    ),
    "leap": (
        "sudo zypper refresh && sudo zypper install",
        {"openssl": "openssl", "certutil": "mozilla-nss-tools"},
    ),
    "arch": ("sudo pacman -S --needed", {"openssl": "openssl", "certutil": "nss"}),
    "alpine": ("sudo apk add", {"openssl": "openssl", "certutil": "nss-tools"}),
    "void": ("sudo xbps-install -S", {"openssl": "openssl", "certutil": "nss"}),
}
_DISTRO_ALIASES = {
    "rhel": "fedora",
    "centos": "fedora",
    "rocky": "fedora",
    "almalinux": "fedora",
    "nobara": "fedora",
    "bazzite": "fedora",
    "linuxmint": "ubuntu",
    "pop": "ubuntu",
    "elementary": "ubuntu",
    "zorin": "ubuntu",
    "kali": "debian",
    "raspbian": "debian",
    "manjaro": "arch",
    "endeavouros": "arch",
    "cachyos": "arch",
    "garuda": "arch",
    "suse": "tumbleweed",
    "opensuse": "tumbleweed",
    "void": "void",
}


class WebSSLError(RuntimeError):
    """Fixed user-facing error for Studio TLS setup and local CA management."""


@dataclass(frozen=True)
class StudioTLSBundle:
    """Loaded SNI-isolated server contexts and active Studio TLS mode metadata."""

    manager_ctx: ssl.SSLContext
    native_ctx: ssl.SSLContext
    ca_signed: bool
    mode: str = "self-signed"
    nss_database_count: int = 0
    warning: str | None = None


@dataclass(frozen=True)
class LocalCAInstallResult:
    """Result summary from opt-in 'oc-box web --ssl-install-ca'."""

    ca_cert_path: Path
    created: bool
    trusted_stores: tuple[Path, ...]
    certutil_available: bool
    nss_found: int


@dataclass(frozen=True)
class LocalCARemoveResult:
    """Result summary from 'oc-box web --ssl-remove-ca'."""

    removed_ca: bool
    untrusted_stores: tuple[Path, ...]
    certutil_available: bool


def studio_ca_dir():
    """Return the private host directory storing the opt-in persistent Studio CA."""
    return box_paths.web_tls_home() / "studio-ca"


def session_ca_leases_dir():
    """Return the private host directory holding flock leases for active session CAs."""
    return box_paths.web_tls_home() / "session-ca-leases"


def detect_distro_family(os_release=Path("/etc/os-release")):
    """Map /etc/os-release to a closed package-manager family without shell eval."""
    exact = box_deps.host_distro(os_release)
    if exact in _DISTRO_SSL_PACKAGES:
        return exact
    try:
        tokens = []
        for line in (
            Path(os_release).read_text(encoding="utf-8", errors="ignore").splitlines()
        ):
            if line.startswith(("ID=", "ID_LIKE=")):
                _, raw = line.split("=", 1)
                for word in shlex.split(raw):
                    low = word.lower()
                    if re.fullmatch(r"[a-z0-9._-]+", low):
                        tokens.append(low)
    except (OSError, ValueError):
        return None
    for token in tokens:
        if token in _DISTRO_SSL_PACKAGES:
            return token
        mapped = _DISTRO_ALIASES.get(token)
        if mapped in _DISTRO_SSL_PACKAGES:
            return mapped
    return None


def install_command_for_tools(tools, *, os_release=Path("/etc/os-release")):
    """Return an exact distro install command for missing SSL tools, or None if unknown."""
    ordered = [tool for tool in ("openssl", "certutil") if tool in tools]
    if not ordered:
        return None
    family = detect_distro_family(os_release)
    if family is None:
        return None
    prefix, pkg_map = _DISTRO_SSL_PACKAGES[family]
    pkgs = []
    for tool in ordered:
        pkg = pkg_map.get(tool)
        if pkg and pkg not in pkgs:
            pkgs.append(pkg)
    if not pkgs:
        return None
    return f"{prefix} {' '.join(pkgs)}"


def missing_tools_hint(tools, *, os_release=Path("/etc/os-release")):
    """Format a clear, distro-aware installation instruction for missing SSL tools."""
    cmd = install_command_for_tools(tools, os_release=os_release)
    if cmd is not None:
        return f"Install with: {cmd}"
    parts = []
    if "openssl" in tools:
        parts.append("openssl")
    if "certutil" in tools:
        parts.append("certutil (nss-tools / libnss3-tools / mozilla-nss-tools / nss)")
    return (
        "Install " + " and ".join(parts) + " using your distribution's package manager."
    )


def ensure_not_registered_project(box, directory):
    """Refuse CA setup inside a registered workspace project or bind mount."""
    try:
        target = Path(directory).resolve()
        for path in box.workspace_paths():
            record = box.read_json(path)
            project = Path(record["project"])
            if not project.is_absolute():
                raise ValueError
            project = project.resolve()
            if target.is_relative_to(project) or project.is_relative_to(target):
                raise WebSSLError(
                    "A registered project overlaps the private web TLS directory."
                )
            if not record.get("podman_args"):
                continue
            container = box.inspect_owned(record)
            if container is None:
                continue
            mounts = container.get("Mounts")
            if not isinstance(mounts, list):
                raise TypeError
            for mount in mounts:
                if not isinstance(mount, dict) or not isinstance(
                    mount.get("Type"), str
                ):
                    raise TypeError
                if mount["Type"] != "bind":
                    continue
                source = Path(mount["Source"])
                if not source.is_absolute():
                    raise ValueError
                source = source.resolve()
                if target.is_relative_to(source) or source.is_relative_to(target):
                    raise WebSSLError(
                        "A registered workspace bind overlaps the private web TLS directory."
                    )
    except WebSSLError:
        raise
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        raise WebSSLError(
            "Cannot verify registered projects for safe TLS setup."
        ) from None


def _find_system_helper(name):
    """Locate a root-owned, non-writable system helper binary under _HELPER_PATH."""
    if name not in ("openssl", "certutil"):
        return None
    found = shutil.which(name, path=_HELPER_PATH)
    if not found:
        return None
    try:
        allowed = tuple(Path(part) for part in _HELPER_PATH.split(":"))
        raw = Path(found)
        if raw.name != name or raw.parent not in allowed:
            return None
        parent = (
            raw.parent.resolve(strict=True)
            if raw.parent == Path("/bin")
            else raw.parent
        )
        if parent not in allowed:
            return None
        with _open_dir(parent, root_only=True) as directory:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if (
                info.st_uid != 0
                or not stat.S_ISREG(info.st_mode)
                or info.st_mode & 0o7022
                or not (info.st_mode & stat.S_IXOTH)
            ):
                return None
        return str(parent / name)
    except (OSError, ValueError, RuntimeError, WebSSLError):
        return None


def require_openssl(*, also_check_certutil=False, os_release=Path("/etc/os-release")):
    """Return the system openssl binary path or raise a fixed distro-aware WebSSLError."""
    openssl_bin = _find_system_helper("openssl")
    if not openssl_bin:
        missing = ["openssl"]
        if also_check_certutil and _find_certutil() is None:
            missing.append("certutil")
        hint = missing_tools_hint(missing, os_release=os_release)
        if len(missing) == 2:
            raise WebSSLError(
                f"OpenSSL ('openssl') is required for 'oc-box web --ssl' and 'certutil' "
                f"(for zero-warning ephemeral CA trust) is also missing on system PATH. {hint}"
            )
        raise WebSSLError(
            f"OpenSSL ('openssl') is required for 'oc-box web --ssl' and was not found on system PATH. {hint}"
        )
    return openssl_bin


def _validate_hosts(manager_host, native_host):
    if type(manager_host) is not str or type(native_host) is not str:
        raise WebSSLError("Invalid Studio hostnames for transient TLS certificate.")
    mgr = _MANAGER_HOST.fullmatch(manager_host)
    nat = _NATIVE_HOST.fullmatch(native_host)
    if mgr is None or nat is None or mgr.group(1) != nat.group(1):
        raise WebSSLError(
            "Studio manager and native hostnames do not share one session label."
        )
    return manager_host, native_host


def _wipe_bytes(buf):
    for idx in range(len(buf)):
        buf[idx] = 0


def _encode_passphrase(raw):
    if type(raw) is not str or not raw or any(ch in raw for ch in ("\0", "\r", "\n")):
        raise WebSSLError(
            "Studio CA passphrase must be non-empty single-line text without control characters."
        )
    encoded = bytearray(raw.encode("utf-8"))
    if len(encoded) > secret_prompt.MAX_PASSPHRASE_BYTES:
        _wipe_bytes(encoded)
        raise WebSSLError("Studio CA passphrase exceeds the 1024-byte maximum length.")
    return encoded


@contextmanager
def _passphrase_pipe(passphrase_buf):
    """Provide an anonymous read-only pipe FD carrying passphrase + newline for openssl."""
    r_fd, w_fd = os.pipe()
    os.set_inheritable(r_fd, False)
    os.set_inheritable(w_fd, False)
    payload = bytearray(passphrase_buf)
    payload.append(10)  # '\n' line terminator expected by openssl -passin/-passout fd:
    try:
        try:
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                count = os.write(w_fd, view[written:])
                if count <= 0:
                    raise OSError("short pipe write")
                written += count
        finally:
            _wipe_bytes(payload)
            os.close(w_fd)
        yield r_fd
    finally:
        os.close(r_fd)


def _temp_parent_dir():
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and os.path.isabs(xdg):
        try:
            st = os.lstat(xdg)
            if (
                stat.S_ISDIR(st.st_mode)
                and st.st_uid == os.geteuid()
                and not (st.st_mode & 0o077)
            ):
                return xdg
        except OSError:
            pass
    return None


def _abs_path(value):
    raw = os.fspath(value)
    path = Path(raw)
    if (
        path.anchor != "/"
        or not 2 <= len(path.parts) <= 64
        or ".." in path.parts
        or "\0" in raw
        or len(os.fsencode(raw)) > 4096
    ):
        raise WebSSLError("Unsafe local TLS directory path.")
    return path


def _check_dir_stat(info, target, *, root_only=False, private=False):
    uid = os.getuid()
    mode = stat.S_IMODE(info.st_mode)
    trusted_owner = info.st_uid == 0 if root_only else info.st_uid in (0, uid)
    sticky = not root_only and info.st_uid == 0 and bool(mode & stat.S_ISVTX)
    if (
        not stat.S_ISDIR(info.st_mode)
        or not trusted_owner
        or (host_file_open_policy.writable_by_others(info, target) and not sticky)
        or (private and (info.st_uid != uid or mode != 0o700))
    ):
        raise WebSSLError(
            "Local Studio TLS directory has unsafe ownership or permissions."
        )
    return info


@contextmanager
def _open_dir(path, *, create=False, root_only=False, private_leaf=False):
    target = _abs_path(path)
    ancestor = (
        getattr(os, "O_PATH", os.O_RDONLY)
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )
    parts = target.parts[1:]
    current = os.open("/", ancestor if parts else _DIR_FLAGS)
    try:
        _check_dir_stat(os.fstat(current), current, root_only=root_only)
        for idx, part in enumerate(parts, 2):
            is_leaf = idx == len(target.parts)
            flags = _DIR_FLAGS if is_leaf else ancestor
            try:
                child = os.open(part, flags, dir_fd=current)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=current)
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = child
            _check_dir_stat(
                os.fstat(current),
                current,
                root_only=root_only,
                private=(private_leaf and is_leaf),
            )
        yield current
    finally:
        os.close(current)


def _is_owner_regular(info, fd, *, limit=None, strict_mode=True):
    mode = stat.S_IMODE(info.st_mode)
    mode_ok = (
        mode in (0o400, 0o600)
        if strict_mode
        else not host_file_open_policy.writable_by_others(info, fd)
    )
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_nlink == 1
        and mode_ok
        and (limit is None or 0 < info.st_size <= limit)
    )


def _open_and_read_owner_file(dir_fd, name, limit, *, strict_mode=True):
    fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not _is_owner_regular(info, fd, limit=limit, strict_mode=strict_mode):
            raise WebSSLError("Local Studio TLS file has unsafe permissions or type.")
        data = os.pread(fd, limit + 1, 0)
        after = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if (
            not os.path.samestat(info, after)
            or info.st_ctime_ns != after.st_ctime_ns
            or len(data) != info.st_size
        ):
            raise WebSSLError("Local Studio TLS file changed unexpectedly during read.")
        return fd, data
    except BaseException:
        os.close(fd)
        raise


def _ca_provenance(cert_bytes, key_bytes):
    return (
        hashlib.sha256(cert_bytes).hexdigest().encode("ascii")
        + b"\n"
        + hashlib.sha256(key_bytes).hexdigest().encode("ascii")
        + b"\n"
    )


def _ca_nickname(cert_bytes):
    return "oc-box Studio Local CA " + hashlib.sha256(cert_bytes).hexdigest()[:16]


def _verify_ca_constraints(openssl_bin, cert_fd):
    """Require critical X.509 Name Constraints limiting the CA strictly to .localhost."""
    os.lseek(cert_fd, 0, os.SEEK_SET)
    try:
        res = subprocess.run(
            [
                openssl_bin,
                "x509",
                "-in",
                f"/proc/self/fd/{cert_fd}",
                "-noout",
                "-ext",
                "nameConstraints",
            ],
            cwd="/",
            env={"PATH": _HELPER_PATH, "LANG": "C.UTF-8"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            pass_fds=(cert_fd,),
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise WebSSLError(
            "Could not inspect local Studio CA Name Constraints."
        ) from None
    out = res.stdout.decode("utf-8", errors="replace") if res.stdout else ""
    if (
        res.returncode != 0
        or "X509v3 Name Constraints: critical" not in out
        or "DNS:.localhost" not in out
    ):
        raise WebSSLError(
            "Local Studio CA certificate lacks critical .localhost Name Constraints; "
            "run 'oc-box web --ssl-remove-ca' and re-run 'oc-box web --ssl-install-ca'."
        )


def _verify_encrypted_ca_pair_fds(cert_fd, key_fd, passphrase_str):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(
            certfile=f"/proc/self/fd/{cert_fd}",
            keyfile=f"/proc/self/fd/{key_fd}",
            password=lambda: passphrase_str,
        )
    except (OSError, ssl.SSLError, ValueError):
        raise WebSSLError(
            "Could not unlock the local Studio CA private key; check the Studio CA passphrase."
        ) from None


@contextmanager
def _open_verified_local_ca(openssl_bin, *, ca_dir=None):
    """Yield (cert_fd, key_fd, cert_bytes) for a verified encrypted local Studio CA, or None."""
    target = Path(ca_dir) if ca_dir is not None else studio_ca_dir()
    with ExitStack() as stack:
        try:
            dir_fd = stack.enter_context(_open_dir(target, private_leaf=True))
        except FileNotFoundError:
            yield None
            return
        cursor = os.open(".", _DIR_FLAGS, dir_fd=dir_fd)
        try:
            with os.scandir(cursor) as entries:
                names = {entry.name for entry in entries}
        finally:
            os.close(cursor)
        if _LEGACY_CA_RECORD_NAME in names and _CA_RECORD_NAME not in names:
            raise WebSSLError(
                "Legacy unencrypted local Studio CA found; run 'oc-box web --ssl-remove-ca' "
                "and re-run 'oc-box web --ssl-install-ca' to create an encrypted, .localhost-constrained CA."
            )
        if names != _CA_FILES:
            raise WebSSLError(
                "Local Studio CA directory has incomplete or unrecognized state; "
                "run 'oc-box web --ssl-remove-ca' and re-run 'oc-box web --ssl-install-ca'."
            )
        try:
            cert_fd, cert_bytes = _open_and_read_owner_file(
                dir_fd, _CA_CERT_NAME, _CERT_LIMIT
            )
            stack.callback(os.close, cert_fd)
            key_fd, key_bytes = _open_and_read_owner_file(
                dir_fd, _CA_KEY_NAME, _KEY_LIMIT
            )
            stack.callback(os.close, key_fd)
            rec_fd, rec_bytes = _open_and_read_owner_file(dir_fd, _CA_RECORD_NAME, 256)
            os.close(rec_fd)
        except OSError:
            raise WebSSLError(
                "Could not read local Studio CA files; verify permissions or run 'oc-box web --ssl-remove-ca'."
            ) from None
        if not key_bytes.lstrip().startswith(_ENCRYPTED_KEY_HEADER):
            raise WebSSLError(
                "Local Studio CA private key is not an encrypted PKCS#8 key; "
                "run 'oc-box web --ssl-remove-ca' and re-run 'oc-box web --ssl-install-ca'."
            )
        if rec_bytes != _ca_provenance(cert_bytes, key_bytes):
            raise WebSSLError(
                "Local Studio CA provenance check failed; run 'oc-box web --ssl-remove-ca' to reset."
            )
        _verify_ca_constraints(openssl_bin, cert_fd)
        yield cert_fd, key_fd, cert_bytes


def _write_private_file(path, data):
    fd = os.open(
        str(path),
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        handle = os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        raise
    with handle:
        handle.write(data)


def _isolate_sni(context, hostname):
    # HTTP Host and Origin must still be checked separately. Reject absent or
    # wrong SNI rather than allowing the peer to select another TLS context.
    def admit(_stream, server_name, _context):
        if type(server_name) is not str or not compare_digest(server_name, hostname):
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        return None

    context.sni_callback = admit


def _build_server_context(cert_path, key_path, hostname):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_COMPRESSION
    if hasattr(ssl, "OP_SINGLE_ECDH_USE"):
        context.options |= ssl.OP_SINGLE_ECDH_USE
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        context.options |= ssl.OP_NO_RENEGOTIATION
    try:
        context.set_alpn_protocols(["http/1.1"])
    except (NotImplementedError, ssl.SSLError):
        pass
    try:
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    except (OSError, ssl.SSLError):
        raise WebSSLError(
            "Could not load the Studio TLS certificate into Python ssl."
        ) from None
    _isolate_sni(context, hostname)
    return context


def _run_openssl(args, *, pass_fds=(), input_bytes=None, error_message):
    try:
        result = subprocess.run(
            args,
            cwd="/",
            env={"PATH": _HELPER_PATH, "LANG": "C.UTF-8"},
            input=input_bytes,
            stdin=(subprocess.DEVNULL if input_bytes is None else None),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            umask=0o077,
            pass_fds=pass_fds,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise WebSSLError(error_message) from None
    if result.returncode != 0:
        raise WebSSLError(error_message)


def _mint_self_signed(openssl_bin, root, manager_host, native_host):
    cnf_path = root / "openssl.cnf"
    key_path = root / "key.pem"
    cert_path = root / "cert.pem"
    config_text = (
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ext\n"
        "prompt = no\n"
        "\n"
        "[dn]\n"
        f"CN = {manager_host}\n"
        "\n"
        "[v3_ext]\n"
        "basicConstraints = critical,CA:FALSE\n"
        "keyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = serverAuth\n"
        f"subjectAltName = DNS:{manager_host},DNS:{native_host}\n"
    )
    try:
        _write_private_file(cnf_path, config_text.encode("ascii"))
    except OSError:
        raise WebSSLError("Could not prepare transient TLS configuration.") from None

    _run_openssl(
        [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-sha256",
            "-days",
            "1",
            "-config",
            str(cnf_path),
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
        ],
        error_message="Could not generate a transient self-signed TLS certificate with openssl.",
    )
    if not cert_path.is_file() or not key_path.is_file():
        raise WebSSLError(
            "Could not generate a transient self-signed TLS certificate with openssl."
        )
    return cert_path, key_path


def _mint_ca_signed(
    openssl_bin,
    root,
    manager_host,
    native_host,
    ca_cert_fd,
    ca_key_fd,
    passphrase_buf,
):
    csr_cnf = root / "leaf.cnf"
    ext_cnf = root / "ext.cnf"
    csr_path = root / "leaf.csr"
    key_path = root / "key.pem"
    cert_path = root / "cert.pem"

    csr_text = (
        f"[req]\ndistinguished_name = dn\nprompt = no\n\n[dn]\nCN = {manager_host}\n"
    )
    ext_text = (
        "basicConstraints = critical,CA:FALSE\n"
        "keyUsage = critical,digitalSignature\n"
        "extendedKeyUsage = serverAuth\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid,issuer\n"
        f"subjectAltName = DNS:{manager_host},DNS:{native_host}\n"
    )
    try:
        _write_private_file(csr_cnf, csr_text.encode("ascii"))
        _write_private_file(ext_cnf, ext_text.encode("ascii"))
    except OSError:
        raise WebSSLError("Could not prepare Studio leaf TLS configuration.") from None

    _run_openssl(
        [
            openssl_bin,
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-sha256",
            "-config",
            str(csr_cnf),
            "-keyout",
            str(key_path),
            "-out",
            str(csr_path),
        ],
        error_message="Could not generate a Studio leaf TLS key and CSR with openssl.",
    )
    os.lseek(ca_cert_fd, 0, os.SEEK_SET)
    os.lseek(ca_key_fd, 0, os.SEEK_SET)
    serial = "0x" + secrets.token_hex(16)
    with _passphrase_pipe(passphrase_buf) as pw_fd:
        _run_openssl(
            [
                openssl_bin,
                "x509",
                "-req",
                "-in",
                str(csr_path),
                "-CA",
                f"/proc/self/fd/{ca_cert_fd}",
                "-CAkey",
                f"/proc/self/fd/{ca_key_fd}",
                "-passin",
                f"fd:{pw_fd}",
                "-set_serial",
                serial,
                "-days",
                "1",
                "-sha256",
                "-extfile",
                str(ext_cnf),
                "-out",
                str(cert_path),
            ],
            pass_fds=(ca_cert_fd, ca_key_fd, pw_fd),
            error_message=(
                "Could not unlock or sign with the local Studio CA private key; "
                "check the Studio CA passphrase."
            ),
        )
    os.lseek(ca_cert_fd, 0, os.SEEK_SET)
    _run_openssl(
        [
            openssl_bin,
            "verify",
            "-CAfile",
            f"/proc/self/fd/{ca_cert_fd}",
            str(cert_path),
        ],
        pass_fds=(ca_cert_fd,),
        error_message="Signed Studio TLS certificate failed local CA verification.",
    )
    if not cert_path.is_file() or not key_path.is_file():
        raise WebSSLError(
            "Could not sign the ephemeral Studio TLS certificate with the local CA."
        )
    return cert_path, key_path


def _prompt_ca_unlock(passphrase_reader=None):
    try:
        if passphrase_reader is not None:
            raw = passphrase_reader("Studio CA passphrase: ")
        else:
            raw = secret_prompt.read_secret("Studio CA passphrase: ")
    except (OSError, ValueError, EOFError, KeyboardInterrupt):
        raise WebSSLError(
            "Studio CA passphrase prompt was cancelled or no controlling TTY is available."
        ) from None
    return _encode_passphrase(raw)


def create_studio_tls(
    manager_host,
    native_host,
    *,
    allow_local_ca=True,
    require_local_ca=False,
    ca_dir=None,
    passphrase_reader=None,
    _verified_ca=None,
    _openssl_bin=None,
):
    """Mint one ephemeral ECDSA P-256 leaf cert and return StudioTLSBundle.

    When ``allow_local_ca`` is True and a verified encrypted local Studio CA
    exists, prompts independently for the Studio CA passphrase on /dev/tty and
    signs the ephemeral leaf cert via /proc/self/fd + pipe FD (never writing a
    plaintext CA key to disk). Otherwise mints a transient self-signed cert
    unless ``require_local_ca`` is True (in which case missing CA fails closed).
    """
    manager_host, native_host = _validate_hosts(manager_host, native_host)
    openssl_bin = _openssl_bin if _openssl_bin is not None else require_openssl()

    try:
        tmp_cm = tempfile.TemporaryDirectory(
            prefix="ocbox-ssl-", dir=_temp_parent_dir()
        )
    except OSError:
        raise WebSSLError(
            "Could not create a private temporary directory for transient TLS setup."
        ) from None

    with tmp_cm as tmp:
        try:
            os.chmod(tmp, 0o700)
        except OSError:
            raise WebSSLError(
                "Could not prepare transient TLS configuration."
            ) from None
        root = Path(tmp)
        ca_signed = False
        if _verified_ca is not None:
            ca_cert_fd, ca_key_fd, _ = _verified_ca
            passphrase_buf = _prompt_ca_unlock(passphrase_reader=passphrase_reader)
            try:
                cert_path, key_path = _mint_ca_signed(
                    openssl_bin,
                    root,
                    manager_host,
                    native_host,
                    ca_cert_fd,
                    ca_key_fd,
                    passphrase_buf,
                )
            finally:
                _wipe_bytes(passphrase_buf)
            ca_signed = True
        elif allow_local_ca or require_local_ca:
            with _open_verified_local_ca(openssl_bin, ca_dir=ca_dir) as verified_ca:
                if verified_ca is not None:
                    ca_cert_fd, ca_key_fd, _ = verified_ca
                    passphrase_buf = _prompt_ca_unlock(
                        passphrase_reader=passphrase_reader
                    )
                    try:
                        cert_path, key_path = _mint_ca_signed(
                            openssl_bin,
                            root,
                            manager_host,
                            native_host,
                            ca_cert_fd,
                            ca_key_fd,
                            passphrase_buf,
                        )
                    finally:
                        _wipe_bytes(passphrase_buf)
                    ca_signed = True
                elif require_local_ca:
                    raise WebSSLError(
                        "No persistent local Studio CA is installed; run 'oc-box web --ssl-install-ca' "
                        "first, or omit '--ssl-persistent-ca' to use the default ephemeral session CA."
                    )
                else:
                    cert_path, key_path = _mint_self_signed(
                        openssl_bin, root, manager_host, native_host
                    )
        else:
            cert_path, key_path = _mint_self_signed(
                openssl_bin, root, manager_host, native_host
            )

        manager_ctx = _build_server_context(cert_path, key_path, manager_host)
        native_ctx = _build_server_context(cert_path, key_path, native_host)
        return StudioTLSBundle(
            manager_ctx=manager_ctx,
            native_ctx=native_ctx,
            ca_signed=ca_signed,
        )


def _is_normal_host_user():
    return (
        os.environ.get("OC_BOX_CONTAINER") != "1"
        and os.getuid() == os.geteuid()
        and os.getuid() != 0
    )


def _mint_ephemeral_ca_and_leaf(openssl_bin, manager_host, native_host):
    """Mint a burn-after-signing ephemeral CA + leaf, load SSLContexts, destroy all keys.

    The ephemeral CA private key AND leaf private key live only inside a private
    0700 temp directory (XDG_RUNTIME_DIR tmpfs preferred) for ~50 ms and are
    unlinked immediately when this function returns — before certutil or serving.
    Returns ``(manager_ctx, native_ctx, public_ca_pem_bytes, session_hex)``.
    """
    session_hex = secrets.token_hex(8)
    try:
        tmp_cm = tempfile.TemporaryDirectory(
            prefix="ocbox-ssl-eph-", dir=_temp_parent_dir()
        )
    except OSError:
        raise WebSSLError(
            "Could not create a private temporary directory for ephemeral Studio TLS setup."
        ) from None

    with tmp_cm as tmp:
        try:
            os.chmod(tmp, 0o700)
            root = Path(tmp)
            ca_cnf = root / "ca.cnf"
            ca_key = root / "ca-key.pem"
            ca_cert = root / "ca.pem"
            leaf_cnf = root / "leaf.cnf"
            ext_cnf = root / "ext.cnf"
            leaf_key = root / "leaf-key.pem"
            leaf_csr = root / "leaf.csr"
            leaf_cert = root / "leaf.pem"

            _write_private_file(
                ca_cnf,
                (
                    "[req]\n"
                    "distinguished_name = dn\n"
                    "x509_extensions = v3_ca\n"
                    "prompt = no\n"
                    "\n"
                    "[dn]\n"
                    f"CN = {_SESSION_CA_PREFIX}{session_hex}\n"
                    "\n"
                    "[v3_ca]\n"
                    "basicConstraints = critical,CA:TRUE,pathlen:0\n"
                    "keyUsage = critical,keyCertSign,cRLSign\n"
                    "subjectKeyIdentifier = hash\n"
                    f"nameConstraints = {_CA_NAME_CONSTRAINTS}\n"
                ).encode("ascii"),
            )
            _write_private_file(
                leaf_cnf,
                (
                    "[req]\n"
                    "distinguished_name = dn\n"
                    "prompt = no\n"
                    "\n"
                    "[dn]\n"
                    f"CN = {manager_host}\n"
                ).encode("ascii"),
            )
            _write_private_file(
                ext_cnf,
                (
                    "basicConstraints = critical,CA:FALSE\n"
                    "keyUsage = critical,digitalSignature\n"
                    "extendedKeyUsage = serverAuth\n"
                    "subjectKeyIdentifier = hash\n"
                    "authorityKeyIdentifier = keyid,issuer\n"
                    f"subjectAltName = DNS:{manager_host},DNS:{native_host}\n"
                ).encode("ascii"),
            )
        except OSError:
            raise WebSSLError(
                "Could not prepare ephemeral Studio TLS configuration."
            ) from None

        _run_openssl(
            [
                openssl_bin,
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-sha256",
                "-days",
                "1",
                "-config",
                str(ca_cnf),
                "-keyout",
                str(ca_key),
                "-out",
                str(ca_cert),
            ],
            error_message="Could not generate ephemeral Studio session CA with openssl.",
        )
        _run_openssl(
            [
                openssl_bin,
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-sha256",
                "-config",
                str(leaf_cnf),
                "-keyout",
                str(leaf_key),
                "-out",
                str(leaf_csr),
            ],
            error_message="Could not generate ephemeral Studio leaf key with openssl.",
        )
        serial = "0x" + secrets.token_hex(16)
        _run_openssl(
            [
                openssl_bin,
                "x509",
                "-req",
                "-in",
                str(leaf_csr),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-set_serial",
                serial,
                "-days",
                "1",
                "-sha256",
                "-extfile",
                str(ext_cnf),
                "-out",
                str(leaf_cert),
            ],
            error_message="Could not sign ephemeral Studio leaf certificate with session CA.",
        )
        # Immediately destroy the ephemeral CA private key as soon as the single
        # leaf cert is signed — before verifying, loading contexts, or certutil.
        try:
            os.unlink(ca_key)
        except OSError:
            raise WebSSLError(
                "Could not unlink ephemeral Studio CA private key."
            ) from None

        _run_openssl(
            [openssl_bin, "verify", "-CAfile", str(ca_cert), str(leaf_cert)],
            error_message="Ephemeral Studio leaf certificate failed session CA verification.",
        )
        public_ca_pem = ca_cert.read_bytes()
        manager_ctx = _build_server_context(leaf_cert, leaf_key, manager_host)
        native_ctx = _build_server_context(leaf_cert, leaf_key, native_host)
        return manager_ctx, native_ctx, public_ca_pem, session_hex


def _certutil_delete_nickname(certutil, nss_dbs, nickname):
    removed = 0
    for _nss_path, nss_fd, _expected_ids in nss_dbs:
        try:
            res = subprocess.run(
                [
                    certutil,
                    "-D",
                    "-d",
                    f"sql:/proc/self/fd/{nss_fd}",
                    "-h",
                    "internal",
                    "-n",
                    nickname,
                ],
                cwd="/",
                env={"PATH": _HELPER_PATH, "LC_ALL": "C"},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                umask=0o077,
                pass_fds=(nss_fd,),
                timeout=30,
                check=False,
            )
            if res.returncode == 0:
                removed += 1
        except (OSError, subprocess.SubprocessError):
            pass
    return removed


def _sweep_stale_session_cas(leases_fd, certutil, nss_dbs):
    """Remove public NSS entries for prior crashed/SIGKILL'd sessions only.

    Active concurrent Studio sessions hold an exclusive kernel flock on their
    lease file; BlockingIOError skips them untouched.
    """
    cursor = os.open(".", _DIR_FLAGS, dir_fd=leases_fd)
    try:
        with os.scandir(cursor) as entries:
            names = [entry.name for entry in entries]
    finally:
        os.close(cursor)

    for name in names:
        match = _SESSION_CA_FILE_RE.fullmatch(name)
        if match is None:
            continue
        fd = None
        try:
            fd = os.open(
                name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=leases_fd
            )
            info = os.fstat(fd)
            if not _is_owner_regular(info, fd, limit=256):
                continue
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue  # Live concurrent Studio session — never touch.
            raw = os.pread(fd, 256, 0).decode("ascii", errors="ignore").strip()
            expected_nick = f"{_SESSION_CA_PREFIX}{match.group(1)}"
            nick = raw if _SESSION_CA_NICK_RE.fullmatch(raw) else expected_nick
            if certutil and nss_dbs:
                _certutil_delete_nickname(certutil, nss_dbs, nick)
            try:
                os.unlink(name, dir_fd=leases_fd)
            except FileNotFoundError:
                pass
        except OSError:
            continue
        finally:
            if fd is not None:
                os.close(fd)


@contextmanager
def _nss_op_lock(leases_fd):
    lock_fd = os.open(
        ".nss.lock",
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
        dir_fd=leases_fd,
    )
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


@contextmanager
def open_studio_tls(
    manager_host,
    native_host,
    *,
    mode="ephemeral-ca",
    ca_dir=None,
    leases_dir=None,
    nss_roots=None,
    certutil_bin=None,
    passphrase_reader=None,
    os_release=Path("/etc/os-release"),
):
    """Context manager yielding StudioTLSBundle and cleaning up any ephemeral session CA on exit.

    Supported ``mode`` values:
    - ``"ephemeral-ca"`` (Choice A default): burn-after-signing ephemeral .localhost CA
      temporarily imported into verified Brave/Chromium/Firefox NSS DBs and automatically
      removed on exit (with flock lease crash-sweep). Never fails silently: warns with
      distro install commands if certutil/NSS DBs are unavailable and falls back to
      transient self-signed + same-tab bounce.
    - ``"persistent-ca"``: uses the passphrase-encrypted .localhost CA from --ssl-install-ca.
    - ``"self-signed"``: pure transient self-signed cert (zero NSS interaction).
    """
    if mode not in ("ephemeral-ca", "persistent-ca", "self-signed"):
        raise WebSSLError("Unsupported Studio TLS mode.")
    manager_host, native_host = _validate_hosts(manager_host, native_host)

    if mode == "self-signed":
        require_openssl(also_check_certutil=False, os_release=os_release)
        mgr_ctx, nat_ctx = create_transient_studio_tls(manager_host, native_host)
        yield StudioTLSBundle(
            manager_ctx=mgr_ctx,
            native_ctx=nat_ctx,
            ca_signed=False,
            mode="self-signed",
        )
        return

    if mode == "persistent-ca":
        openssl_bin = require_openssl(also_check_certutil=False, os_release=os_release)
        with _open_verified_local_ca(openssl_bin, ca_dir=ca_dir) as verified_ca:
            if verified_ca is None:
                raise WebSSLError(
                    "No persistent local Studio CA is installed; run 'oc-box web --ssl-install-ca' "
                    "first, or omit '--ssl-persistent-ca' to use the default ephemeral session CA."
                )
            bundle = create_studio_tls(
                manager_host,
                native_host,
                allow_local_ca=True,
                require_local_ca=True,
                ca_dir=ca_dir,
                passphrase_reader=passphrase_reader,
                _verified_ca=verified_ca,
                _openssl_bin=openssl_bin,
            )
        if not bundle.ca_signed:
            raise WebSSLError(
                "Studio TLS leaf certificate was not signed by the persistent local CA."
            )
        yield StudioTLSBundle(
            manager_ctx=bundle.manager_ctx,
            native_ctx=bundle.native_ctx,
            ca_signed=True,
            mode="persistent-ca",
        )
        return

    # mode == "ephemeral-ca" (Choice A default for local 'oc-box web --ssl')
    openssl_bin = require_openssl(also_check_certutil=True, os_release=os_release)

    def _fallback_self_signed(warning_text):
        mgr_ctx, nat_ctx = create_transient_studio_tls(manager_host, native_host)
        return StudioTLSBundle(
            manager_ctx=mgr_ctx,
            native_ctx=nat_ctx,
            ca_signed=False,
            mode="self-signed",
            warning=warning_text,
        )

    if not _is_normal_host_user():
        yield _fallback_self_signed(
            "WARNING: Ephemeral session CA NSS trust requires running as a normal host user; "
            "falling back to transient self-signed HTTPS (expect two browser prompts in the same tab)."
        )
        return

    certutil = certutil_bin if certutil_bin is not None else _find_certutil()
    if not certutil:
        hint = missing_tools_hint(["certutil"], os_release=os_release)
        yield _fallback_self_signed(
            "WARNING: 'certutil' was not found on system PATH; falling back to transient self-signed "
            "HTTPS (expect two browser certificate prompts in the same tab). "
            f"For zero-warning HTTPS in Brave/Chromium/Firefox, {hint[0].lower()}{hint[1:]}"
        )
        return

    leases_target = (
        Path(leases_dir) if leases_dir is not None else session_ca_leases_dir()
    )
    with ExitStack() as stack:
        nss_dbs = _open_verified_nss_dbs(stack, nss_roots=nss_roots)
        if not nss_dbs:
            yield _fallback_self_signed(
                "WARNING: No initialized Brave/Chromium/Firefox NSS databases were found under your "
                "home directory; falling back to transient self-signed HTTPS (open your browser once "
                "for zero-warning ephemeral CA support)."
            )
            return

        try:
            leases_fd = stack.enter_context(
                _open_dir(leases_target, create=True, private_leaf=True)
            )
        except (OSError, WebSSLError):
            yield _fallback_self_signed(
                "WARNING: Could not open private session-CA lease directory; falling back to "
                "transient self-signed HTTPS."
            )
            return

        # Burn-after-signing: CA private key is destroyed inside this call BEFORE
        # certutil or server startup ever runs!
        mgr_ctx, nat_ctx, public_ca_pem, session_hex = _mint_ephemeral_ca_and_leaf(
            openssl_bin, manager_host, native_host
        )
        nickname = f"{_SESSION_CA_PREFIX}{session_hex}"
        lease_name = f"oc-box-session-ca-{session_hex}.lock"

        lease_fd = None
        added_dbs = []
        try:
            with _nss_op_lock(leases_fd):
                _sweep_stale_session_cas(leases_fd, certutil, nss_dbs)
                lease_fd = os.open(
                    lease_name,
                    os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=leases_fd,
                )
                fcntl.flock(lease_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.write(lease_fd, (nickname + "\n").encode("ascii"))

                for nss_path, nss_fd, expected_ids in nss_dbs:
                    try:
                        _validate_nss_pkcs11(nss_path, nss_fd)
                        current_ids = (
                            _verify_sqlite_file(nss_fd, "cert9.db"),
                            _verify_sqlite_file(nss_fd, "key4.db"),
                        )
                        if current_ids != expected_ids:
                            continue
                    except WebSSLError:
                        continue
                    with tempfile.TemporaryFile(
                        dir=f"/proc/self/fd/{leases_fd}"
                    ) as public:
                        public.write(public_ca_pem)
                        public.seek(0)
                        try:
                            res = subprocess.run(
                                [
                                    certutil,
                                    "-A",
                                    "-a",
                                    "-d",
                                    f"sql:/proc/self/fd/{nss_fd}",
                                    "-h",
                                    "internal",
                                    "-t",
                                    "C,,",
                                    "-n",
                                    nickname,
                                ],
                                cwd="/",
                                env={"PATH": _HELPER_PATH, "LC_ALL": "C"},
                                stdin=public,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                umask=0o077,
                                pass_fds=(nss_fd,),
                                timeout=30,
                                check=False,
                            )
                        except (OSError, subprocess.SubprocessError):
                            continue
                        if res.returncode == 0:
                            added_dbs.append((nss_path, nss_fd, expected_ids))

            if not added_dbs:
                yield _fallback_self_signed(
                    "WARNING: Could not import ephemeral Studio session CA into browser NSS "
                    "databases via certutil; falling back to transient self-signed HTTPS."
                )
                return

            yield StudioTLSBundle(
                manager_ctx=mgr_ctx,
                native_ctx=nat_ctx,
                ca_signed=True,
                mode="ephemeral-ca",
                nss_database_count=len(added_dbs),
            )
        finally:
            try:
                if added_dbs:
                    with _nss_op_lock(leases_fd):
                        _certutil_delete_nickname(certutil, added_dbs, nickname)
            finally:
                if lease_fd is not None:
                    try:
                        os.unlink(lease_name, dir_fd=leases_fd)
                    except OSError:
                        pass
                    os.close(lease_fd)


def create_transient_studio_tls(manager_host, native_host):
    """Mint one ephemeral self-signed ECDSA P-256 cert and return (manager_ctx, native_ctx)."""
    bundle = create_studio_tls(manager_host, native_host, allow_local_ca=False)
    return bundle.manager_ctx, bundle.native_ctx


def _require_host_user(*, allow_root=False):
    if (
        os.environ.get("OC_BOX_CONTAINER") == "1"
        or os.getuid() != os.geteuid()
        or (not allow_root and os.getuid() == 0)
    ):
        raise WebSSLError(
            "Local Studio CA management must run as the normal host user outside containers."
        )


def _find_certutil():
    return _find_system_helper("certutil")


_NSS_PARAM_KEYS = frozenset(
    (
        b"configdir",
        b"certprefix",
        b"keyprefix",
        b"secmod",
        b"flags",
        b"updatedir",
        b"updatecertprefix",
        b"updatekeyprefix",
        b"updateid",
        b"updatetokendescription",
        b"tokendescription",
        b"certdescription",
        b"keydescription",
        b"slotdescription",
        b"manufacturerid",
        b"librarydescription",
    )
)
_NSS_NAME_VALUE = re.compile(rb"^[A-Za-z0-9 #._()/-]{1,128}$")
_NSS_LIBRARY_EMBEDDED = re.compile(rb"(?i)(?:^|[^a-z0-9_])library\s*=")
_NSS_PARAM_KEY = re.compile(rb"^[A-Za-z][A-Za-z0-9_]{0,47}$")
_NSS_PARAM_UNQUOTED = re.compile(rb"^[A-Za-z0-9_,.-]{0,128}$")
_NSS_FLAGS_VALUE = re.compile(rb"^[A-Za-z0-9_]+(?:,[A-Za-z0-9_]+)*$")
_NSS_SLOT_PARAMS = re.compile(rb"^\([A-Za-z0-9_={}, \[\]-]{1,1024}\)$")
_NSS_SAFE_PREFIX = re.compile(rb"^[A-Za-z0-9_.-]{0,64}$")


def _parse_nss_parameters(raw):
    """Strictly parse NSS internal-module parameters= into {key_lower: unquoted_value}."""
    tokens = {}
    idx = 0
    length = len(raw)
    while idx < length:
        while idx < length and raw[idx] == 0x20:
            idx += 1
        if idx >= length:
            break
        eq = raw.find(b"=", idx)
        if eq <= idx:
            raise WebSSLError("Invalid browser NSS pkcs11.txt parameters syntax.")
        key_raw = raw[idx:eq]
        if _NSS_PARAM_KEY.fullmatch(key_raw) is None:
            raise WebSSLError("Invalid browser NSS pkcs11.txt parameter key.")
        key = key_raw.lower()
        if key == b"library":
            raise WebSSLError(
                "Browser NSS database references an external PKCS#11 module; refusing automated modification."
            )
        if key not in _NSS_PARAM_KEYS or key in tokens:
            raise WebSSLError(
                "Browser NSS pkcs11.txt contains an unrecognized or duplicate parameter."
            )
        val_start = eq + 1
        if val_start < length and raw[val_start] in (0x27, 0x22):
            quote = raw[val_start]
            val_end = raw.find(bytes((quote,)), val_start + 1)
            if val_end < 0:
                raise WebSSLError("Unterminated quote in browser NSS pkcs11.txt.")
            value = raw[val_start + 1 : val_end]
            if b"\\" in value or b"'" in value or b'"' in value:
                raise WebSSLError(
                    "Unsafe quote or escape character in browser NSS pkcs11.txt."
                )
            idx = val_end + 1
            if idx < length and raw[idx] != 0x20:
                raise WebSSLError("Malformed token boundary in browser NSS pkcs11.txt.")
        else:
            space = raw.find(b" ", val_start)
            val_end = length if space < 0 else space
            value = raw[val_start:val_end]
            if _NSS_PARAM_UNQUOTED.fullmatch(value) is None:
                raise WebSSLError(
                    "Unsafe unquoted parameter value in browser NSS pkcs11.txt."
                )
            idx = val_end
        tokens[key] = value
    if not tokens:
        raise WebSSLError("Empty parameters line in browser NSS pkcs11.txt.")
    return tokens


def _validate_nss_flags_line(raw):
    """Strictly validate NSS= stanza value (must declare internal, no unknown keys)."""
    if b"'" in raw or b'"' in raw or b"\\" in raw:
        raise WebSSLError("Unsafe quote or escape in browser NSS pkcs11.txt NSS= line.")
    seen = set()
    has_internal = False
    idx = 0
    length = len(raw)
    while idx < length:
        while idx < length and raw[idx] == 0x20:
            idx += 1
        if idx >= length:
            break
        eq = raw.find(b"=", idx)
        if eq <= idx:
            raise WebSSLError("Invalid browser NSS pkcs11.txt NSS= line.")
        key = raw[idx:eq].lower()
        if key == b"library":
            raise WebSSLError(
                "Browser NSS database references an external PKCS#11 module; refusing automated modification."
            )
        if key in seen:
            raise WebSSLError("Duplicate key in browser NSS pkcs11.txt NSS= line.")
        seen.add(key)
        val_start = eq + 1
        if key == b"slotparams":
            if val_start >= length or raw[val_start] != ord("("):
                raise WebSSLError("Invalid slotParams in browser NSS pkcs11.txt.")
            depth = 0
            pos = val_start
            while pos < length:
                ch = raw[pos]
                if ch == ord("("):
                    depth += 1
                elif ch == ord(")"):
                    depth -= 1
                    if depth == 0:
                        pos += 1
                        break
                pos += 1
            if depth != 0 or (pos < length and raw[pos] != 0x20):
                raise WebSSLError("Unbalanced slotParams in browser NSS pkcs11.txt.")
            val = raw[val_start:pos]
            if _NSS_SLOT_PARAMS.fullmatch(val) is None:
                raise WebSSLError("Invalid slotParams value in browser NSS pkcs11.txt.")
            idx = pos
        elif key in (b"flags", b"trustorder", b"cipherorder"):
            space = raw.find(b" ", val_start)
            val_end = length if space < 0 else space
            val = raw[val_start:val_end]
            if key == b"flags":
                if _NSS_FLAGS_VALUE.fullmatch(val) is None:
                    raise WebSSLError("Invalid Flags in browser NSS pkcs11.txt.")
                if b"internal" in {part.lower() for part in val.split(b",")}:
                    has_internal = True
            else:
                if not val or len(val) > 5 or not val.isdigit():
                    raise WebSSLError("Invalid order value in browser NSS pkcs11.txt.")
            idx = val_end
        else:
            raise WebSSLError("Unrecognized key in browser NSS pkcs11.txt NSS= line.")
    if not has_internal:
        raise WebSSLError(
            "Browser NSS pkcs11.txt lacks an internal PKCS#11 Flags entry."
        )


def _validate_nss_pkcs11(path, dir_fd):
    """Refuse external PKCS#11 modules or redirected configdir before invoking certutil."""
    fd, data = _open_and_read_owner_file(dir_fd, "pkcs11.txt", 16384, strict_mode=False)
    os.close(fd)
    target = os.fsencode(path)
    if any(byte < 0x20 or byte == 0x7F or byte in b"'\"\\" for byte in target):
        raise WebSSLError("Unsafe browser NSS database path.")
    normalized = data.replace(b"\r\n", b"\n")
    if any((byte < 0x20 and byte != 0x0A) or byte == 0x7F for byte in normalized):
        raise WebSSLError("Control characters in browser NSS pkcs11.txt.")
    lines = [line.strip(b" ") for line in normalized.split(b"\n") if line.strip(b" ")]
    if not lines:
        raise WebSSLError("Invalid browser NSS pkcs11.txt configuration.")

    stanza = {}
    for line in lines:
        low = line.lower()
        if (
            b"library=" in low or _NSS_LIBRARY_EMBEDDED.search(line) is not None
        ) and low != b"library=":
            raise WebSSLError(
                "Browser NSS database references an external PKCS#11 module; refusing automated modification."
            )
        key_raw, sep, value = line.partition(b"=")
        if not sep or not key_raw or any(ch == 0x20 for ch in key_raw):
            raise WebSSLError("Invalid browser NSS pkcs11.txt line.")
        key = key_raw.lower()
        if key not in (b"library", b"name", b"parameters", b"nss"):
            raise WebSSLError("Unrecognized key in browser NSS pkcs11.txt.")
        if key in stanza:
            if key == b"library":
                raise WebSSLError(
                    "Browser NSS database contains multiple PKCS#11 stanzas; refusing automated modification."
                )
            raise WebSSLError("Duplicate stanza key in browser NSS pkcs11.txt.")
        stanza[key] = value

    if b"library" not in stanza or stanza[b"library"] != b"":
        raise WebSSLError("Browser NSS pkcs11.txt lacks an internal PKCS#11 entry.")
    if b"name" not in stanza or b"nss" not in stanza:
        raise WebSSLError(
            "Incomplete internal PKCS#11 stanza in browser NSS pkcs11.txt."
        )

    name_val = stanza[b"name"]
    if (
        len(name_val) >= 2
        and name_val[0] == name_val[-1]
        and name_val[0] in (0x27, 0x22)
    ):
        name_val = name_val[1:-1]
    if _NSS_NAME_VALUE.fullmatch(name_val) is None:
        raise WebSSLError("Invalid module name in browser NSS pkcs11.txt.")

    _validate_nss_flags_line(stanza[b"nss"])

    if b"parameters" in stanza:
        params = _parse_nss_parameters(stanza[b"parameters"])
        if b"configdir" not in params:
            raise WebSSLError("Browser NSS pkcs11.txt parameters line lacks configdir.")
        if params[b"configdir"] not in (target, b"sql:" + target):
            raise WebSSLError(
                "Browser NSS pkcs11.txt redirects configdir outside the profile directory."
            )
        if b"updatedir" in params and params[b"updatedir"] != b"":
            raise WebSSLError(
                "Browser NSS pkcs11.txt sets a non-empty updatedir; refusing automated modification."
            )
        if b"secmod" in params and params[b"secmod"] not in (b"", b"secmod.db"):
            raise WebSSLError(
                "Browser NSS pkcs11.txt redirects secmod outside the profile directory."
            )
        for prefix_key in (
            b"certprefix",
            b"keyprefix",
            b"updatecertprefix",
            b"updatekeyprefix",
        ):
            if prefix_key in params and (
                b".." in params[prefix_key]
                or _NSS_SAFE_PREFIX.fullmatch(params[prefix_key]) is None
            ):
                raise WebSSLError(
                    "Browser NSS pkcs11.txt contains an unsafe database prefix."
                )
        if b"flags" in params and params[b"flags"] != b"":
            if _NSS_FLAGS_VALUE.fullmatch(params[b"flags"]) is None:
                raise WebSSLError(
                    "Browser NSS pkcs11.txt contains invalid parameter flags."
                )


def _verify_sqlite_file(dir_fd, name):
    fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not _is_owner_regular(info, fd, strict_mode=False) or info.st_size < 100:
            raise WebSSLError("Invalid browser NSS SQLite database file.")
        if os.pread(fd, 16, 0) != b"SQLite format 3\0":
            raise WebSSLError("Invalid browser NSS SQLite header.")
        return info.st_dev, info.st_ino
    finally:
        os.close(fd)


def _candidate_nss_dirs(nss_roots=None):
    if nss_roots is not None:
        return [Path(p) for p in nss_roots]
    try:
        home = _abs_path(Path.home())
        with _open_dir(home) as user_home:
            if os.fstat(user_home).st_uid != os.getuid():
                return []
    except (OSError, RuntimeError, WebSSLError):
        return []
    candidates = [
        home / ".pki/nssdb",
        home / ".local/share/pki/nssdb",
        home / ".var/app/org.chromium.Chromium/.pki/nssdb",
        home / ".var/app/com.brave.Browser/.pki/nssdb",
        home / ".var/app/com.google.Chrome/.pki/nssdb",
    ]
    firefox_roots = (
        home / ".mozilla/firefox",
        home / ".var/app/org.mozilla.firefox/.mozilla/firefox",
        home / "snap/firefox/common/.mozilla/firefox",
    )
    for base in firefox_roots:
        try:
            with _open_dir(base) as base_fd:
                cursor = os.open(".", _DIR_FLAGS, dir_fd=base_fd)
                try:
                    with os.scandir(cursor) as entries:
                        for entry in sorted(entries, key=lambda e: e.name):
                            if entry.is_dir(follow_symlinks=False):
                                candidates.append(base / entry.name)
                finally:
                    os.close(cursor)
        except (FileNotFoundError, OSError, WebSSLError):
            continue
    return candidates


def _open_verified_nss_dbs(stack, nss_roots=None):
    verified = []
    seen_ids = set()
    for path in _candidate_nss_dirs(nss_roots=nss_roots):
        try:
            dir_fd = stack.enter_context(_open_dir(path))
            _check_dir_stat(os.fstat(dir_fd), dir_fd)
            info = os.fstat(dir_fd)
            if info.st_uid != os.getuid() or host_file_open_policy.writable_by_others(
                info, dir_fd
            ):
                continue
            cursor = os.open(".", _DIR_FLAGS, dir_fd=dir_fd)
            try:
                with os.scandir(cursor) as entries:
                    names = {entry.name for entry in entries}
            finally:
                os.close(cursor)
            if not _NSS_REQUIRED <= names:
                continue
            _validate_nss_pkcs11(path, dir_fd)
            c_id = _verify_sqlite_file(dir_fd, "cert9.db")
            k_id = _verify_sqlite_file(dir_fd, "key4.db")
            key = (info.st_dev, info.st_ino, c_id, k_id)
            if key in seen_ids:
                continue
            seen_ids.add(key)
            verified.append((path, dir_fd, (c_id, k_id)))
        except (FileNotFoundError, OSError, WebSSLError):
            continue
    return verified


def _approve_tty_trust():
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC)
        try:
            os.write(
                fd,
                b"Trusting the local oc-box Studio CA lets host browsers accept oc-box Studio HTTPS\n"
                b"certificates for *.localhost without warnings (critical Name Constraints block\n"
                b"all non-.localhost domains and IP addresses). The CA private key is stored\n"
                b"passphrase-encrypted (PKCS#8 Scrypt+AES-256) and never written in plaintext.\n"
                b"This modifies your user browser NSS trust stores. Never share ca-key.pem.\n"
                b"Type TRUST LOCAL CA to continue: ",
            )
            return os.read(fd, 128) in (b"TRUST LOCAL CA\n", b"TRUST LOCAL CA\r\n")
        finally:
            os.close(fd)
    except OSError:
        return False


def _prompt_new_ca_passphrase(passphrase_reader=None):
    try:
        minimum = secret_prompt.passphrase_minimum("studio_ca")
        raw = secret_prompt.new_passphrase(
            "Studio CA", minimum, reader=passphrase_reader
        )
    except (OSError, ValueError, EOFError, KeyboardInterrupt) as exc:
        if isinstance(exc, ValueError):
            raise WebSSLError(str(exc)) from None
        raise WebSSLError(
            "Studio CA passphrase creation was cancelled or no controlling TTY is available."
        ) from None
    return raw, _encode_passphrase(raw)


def _generate_studio_ca(openssl_bin, dir_fd, passphrase_str, passphrase_buf):
    """Create .localhost-constrained ca.pem, encrypted PKCS#8 ca-key.pem, and .studio-ca-v2.

    The raw CA private key is generated in memory and piped directly into
    'openssl pkcs8 -topk8 -v2 aes-256-cbc -scrypt' so no plaintext CA private
    key is ever written to disk.
    """
    tag = secrets.token_hex(4)
    ca_cnf_text = (
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ca\n"
        "prompt = no\n"
        "\n"
        "[dn]\n"
        f"CN = oc-box Studio Local CA ({tag})\n"
        "\n"
        "[v3_ca]\n"
        "basicConstraints = critical,CA:TRUE,pathlen:0\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier = hash\n"
        f"nameConstraints = {_CA_NAME_CONSTRAINTS}\n"
    )
    with tempfile.TemporaryDirectory(
        prefix=".ca-stage-", dir=f"/proc/self/fd/{dir_fd}"
    ) as tmp:
        os.chmod(tmp, 0o700)
        stage = Path(tmp)
        cnf_path = stage / "ca.cnf"
        key_path = stage / _CA_KEY_NAME
        cert_path = stage / _CA_CERT_NAME
        rec_path = stage / _CA_RECORD_NAME
        _write_private_file(cnf_path, ca_cnf_text.encode("ascii"))

        # Pipe raw EC key directly from 'openssl genpkey' into 'openssl pkcs8'
        # through a kernel pipe so no plaintext CA private key ever touches
        # disk or Python heap memory.
        r_key, w_key = os.pipe()
        os.set_inheritable(r_key, False)
        os.set_inheritable(w_key, False)
        gen_proc = None
        enc_proc = None
        try:
            with _passphrase_pipe(passphrase_buf) as pw_fd:
                gen_proc = subprocess.Popen(
                    [
                        openssl_bin,
                        "genpkey",
                        "-algorithm",
                        "EC",
                        "-pkeyopt",
                        "ec_paramgen_curve:prime256v1",
                    ],
                    cwd="/",
                    env={"PATH": _HELPER_PATH, "LANG": "C.UTF-8"},
                    stdin=subprocess.DEVNULL,
                    stdout=w_key,
                    stderr=subprocess.DEVNULL,
                    umask=0o077,
                )
                os.close(w_key)
                w_key = -1
                enc_proc = subprocess.Popen(
                    [
                        openssl_bin,
                        "pkcs8",
                        "-topk8",
                        "-v2",
                        "aes-256-cbc",
                        "-scrypt",
                        "-passout",
                        f"fd:{pw_fd}",
                        "-out",
                        str(key_path),
                    ],
                    cwd="/",
                    env={"PATH": _HELPER_PATH, "LANG": "C.UTF-8"},
                    stdin=r_key,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    umask=0o077,
                    pass_fds=(dir_fd, pw_fd),
                )
                os.close(r_key)
                r_key = -1
                enc_rc = enc_proc.wait(timeout=30)
                gen_rc = gen_proc.wait(timeout=30)
        except (OSError, subprocess.SubprocessError):
            raise WebSSLError(
                "Could not generate and encrypt the local Studio CA private key with openssl."
            ) from None
        finally:
            if w_key >= 0:
                os.close(w_key)
            if r_key >= 0:
                os.close(r_key)
            for proc in (gen_proc, enc_proc):
                if proc is not None and proc.poll() is None:
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.SubprocessError:
                        pass
        if gen_rc != 0 or enc_rc != 0:
            raise WebSSLError(
                "Could not generate and encrypt the local Studio CA private key with openssl."
            )

        with _passphrase_pipe(passphrase_buf) as pw_fd:
            _run_openssl(
                [
                    openssl_bin,
                    "req",
                    "-x509",
                    "-new",
                    "-key",
                    str(key_path),
                    "-passin",
                    f"fd:{pw_fd}",
                    "-sha256",
                    "-days",
                    _CA_DAYS,
                    "-config",
                    str(cnf_path),
                    "-out",
                    str(cert_path),
                ],
                pass_fds=(dir_fd, pw_fd),
                error_message="Could not generate the local Studio CA certificate with openssl.",
            )

        os.chmod(cert_path, 0o600)
        os.chmod(key_path, 0o600)
        cert_bytes = cert_path.read_bytes()
        key_bytes = key_path.read_bytes()
        if not key_bytes.lstrip().startswith(_ENCRYPTED_KEY_HEADER):
            raise WebSSLError(
                "Generated Studio CA key was not encrypted as PKCS#8; refusing to store it."
            )
        _write_private_file(rec_path, _ca_provenance(cert_bytes, key_bytes))
        with (
            open(cert_path, "rb") as c_h,
            open(key_path, "rb") as k_h,
        ):
            _verify_ca_constraints(openssl_bin, c_h.fileno())
            _verify_encrypted_ca_pair_fds(c_h.fileno(), k_h.fileno(), passphrase_str)
        os.unlink(cnf_path)
        stage_dir_fd = os.open(stage.name, _DIR_FLAGS, dir_fd=dir_fd)
        try:
            for name in (_CA_CERT_NAME, _CA_KEY_NAME, _CA_RECORD_NAME):
                os.replace(name, name, src_dir_fd=stage_dir_fd, dst_dir_fd=dir_fd)
        finally:
            os.close(stage_dir_fd)
    return cert_bytes


def install_local_ca(
    *,
    ca_dir=None,
    install_trust=True,
    approve=None,
    passphrase_reader=None,
    nss_roots=None,
    certutil_bin=None,
):
    """Create (or reuse) the encrypted local Studio CA and optionally install NSS trust.

    When ``install_trust`` is True, requires explicit typed approval on /dev/tty
    (or an injected ``approve`` callable returning True) before touching any
    browser NSS database. When creating a new CA, prompts twice for a dedicated
    Studio CA passphrase (strictly separate from the container vault).
    """
    _require_host_user(allow_root=not install_trust)
    openssl_bin = require_openssl(also_check_certutil=install_trust)
    target = Path(ca_dir) if ca_dir is not None else studio_ca_dir()

    certutil = certutil_bin if certutil_bin is not None else _find_certutil()
    with ExitStack() as stack:
        nss_dbs = (
            _open_verified_nss_dbs(stack, nss_roots=nss_roots) if install_trust else []
        )
        if install_trust and certutil and nss_dbs:
            check_approve = approve if approve is not None else _approve_tty_trust
            try:
                approved = check_approve() is True
            except (OSError, UnicodeError):
                approved = False
            if not approved:
                raise WebSSLError(
                    "Local Studio CA browser trust approval was not given; nothing was modified."
                )
            # Re-verify NSS DBs immediately after interactive approval before
            # creating CA material or invoking certutil.
            for nss_path, nss_fd, expected_ids in nss_dbs:
                _validate_nss_pkcs11(nss_path, nss_fd)
                current_ids = (
                    _verify_sqlite_file(nss_fd, "cert9.db"),
                    _verify_sqlite_file(nss_fd, "key4.db"),
                )
                if current_ids != expected_ids:
                    raise WebSSLError(
                        "Browser NSS database changed after approval; refusing trust update."
                    )

        existed_before = target.exists()
        try:
            dir_fd = stack.enter_context(
                _open_dir(target, create=True, private_leaf=True)
            )
        except OSError:
            raise WebSSLError(
                "Could not open or create the private local Studio CA directory."
            ) from None
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WebSSLError(
                "Another local Studio CA operation is currently in progress."
            ) from None

        cursor = os.open(".", _DIR_FLAGS, dir_fd=dir_fd)
        try:
            with os.scandir(cursor) as entries:
                names = {entry.name for entry in entries}
        finally:
            os.close(cursor)

        created = False
        if not names:
            try:
                passphrase_str, passphrase_buf = _prompt_new_ca_passphrase(
                    passphrase_reader=passphrase_reader
                )
                try:
                    cert_bytes = _generate_studio_ca(
                        openssl_bin, dir_fd, passphrase_str, passphrase_buf
                    )
                finally:
                    _wipe_bytes(passphrase_buf)
                    passphrase_str = ""
            except BaseException:
                if not existed_before:
                    try:
                        os.rmdir(target)
                    except OSError:
                        pass
                raise
            created = True
        elif names == _CA_FILES:
            with _open_verified_local_ca(openssl_bin, ca_dir=target) as verified:
                if verified is None:
                    raise WebSSLError("Could not verify existing local Studio CA.")
                _, _, cert_bytes = verified
        elif _LEGACY_CA_RECORD_NAME in names:
            raise WebSSLError(
                "Legacy unencrypted local Studio CA found; run 'oc-box web --ssl-remove-ca' "
                "and re-run 'oc-box web --ssl-install-ca'."
            )
        else:
            raise WebSSLError(
                "Local Studio CA directory has unrecognized state; run 'oc-box web --ssl-remove-ca' first."
            )

        trusted = []
        if install_trust and certutil and nss_dbs:
            nickname = _ca_nickname(cert_bytes)
            for nss_path, nss_fd, expected_ids in nss_dbs:
                # Re-verify pkcs11.txt and SQLite DB identities after interactive
                # approval to close any TOCTOU window before invoking certutil.
                _validate_nss_pkcs11(nss_path, nss_fd)
                current_ids = (
                    _verify_sqlite_file(nss_fd, "cert9.db"),
                    _verify_sqlite_file(nss_fd, "key4.db"),
                )
                if current_ids != expected_ids:
                    raise WebSSLError(
                        "Browser NSS database changed after approval; refusing trust update."
                    )
                with tempfile.TemporaryFile(dir=f"/proc/self/fd/{dir_fd}") as public:
                    public.write(cert_bytes)
                    public.seek(0)
                    try:
                        res = subprocess.run(
                            [
                                certutil,
                                "-A",
                                "-a",
                                "-d",
                                f"sql:/proc/self/fd/{nss_fd}",
                                "-h",
                                "internal",
                                "-t",
                                "C,,",
                                "-n",
                                nickname,
                            ],
                            cwd="/",
                            env={"PATH": _HELPER_PATH, "LC_ALL": "C"},
                            stdin=public,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            umask=0o077,
                            pass_fds=(nss_fd,),
                            timeout=30,
                            check=False,
                        )
                    except (OSError, subprocess.SubprocessError):
                        raise WebSSLError(
                            "Could not install the local Studio CA into browser NSS trust."
                        ) from None
                    if res.returncode != 0:
                        raise WebSSLError(
                            "Browser NSS trust installation failed; inspect your browser certificates."
                        )
                trusted.append(nss_path)

        return LocalCAInstallResult(
            ca_cert_path=target / _CA_CERT_NAME,
            created=created,
            trusted_stores=tuple(trusted),
            certutil_available=bool(certutil),
            nss_found=len(nss_dbs),
        )


def _sweep_orphaned_session_leases(certutil, *, nss_roots=None):
    try:
        with ExitStack() as sweep_stack:
            leases_fd = sweep_stack.enter_context(
                _open_dir(session_ca_leases_dir(), private_leaf=True)
            )
            nss_dbs = _open_verified_nss_dbs(sweep_stack, nss_roots=nss_roots)
            with _nss_op_lock(leases_fd):
                _sweep_stale_session_cas(leases_fd, certutil, nss_dbs)
    except (FileNotFoundError, OSError, WebSSLError):
        pass


def remove_local_ca(*, ca_dir=None, nss_roots=None, certutil_bin=None):
    """Remove the local Studio CA from browser NSS trust databases and delete its files."""
    _require_host_user(allow_root=False)
    target = Path(ca_dir) if ca_dir is not None else studio_ca_dir()
    certutil = certutil_bin if certutil_bin is not None else _find_certutil()

    with ExitStack() as stack:
        try:
            dir_fd = stack.enter_context(_open_dir(target, private_leaf=False))
            if os.fstat(dir_fd).st_uid != os.getuid():
                raise WebSSLError(
                    "Local Studio CA directory is not owned by this user."
                )
        except FileNotFoundError:
            _sweep_orphaned_session_leases(certutil, nss_roots=nss_roots)
            return LocalCARemoveResult(
                removed_ca=False,
                untrusted_stores=(),
                certutil_available=bool(certutil),
            )
        except OSError:
            raise WebSSLError(
                "Could not open local Studio CA directory for removal."
            ) from None

        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WebSSLError(
                "Another local Studio CA operation is currently in progress."
            ) from None

        nickname = None
        try:
            cert_fd, cert_bytes = _open_and_read_owner_file(
                dir_fd, _CA_CERT_NAME, _CERT_LIMIT, strict_mode=False
            )
            os.close(cert_fd)
            nickname = _ca_nickname(cert_bytes)
        except (FileNotFoundError, OSError, WebSSLError):
            nickname = None

        untrusted = []
        if certutil and nickname:
            nss_dbs = _open_verified_nss_dbs(stack, nss_roots=nss_roots)
            for nss_path, nss_fd, _expected_ids in nss_dbs:
                try:
                    res = subprocess.run(
                        [
                            certutil,
                            "-D",
                            "-d",
                            f"sql:/proc/self/fd/{nss_fd}",
                            "-h",
                            "internal",
                            "-n",
                            nickname,
                        ],
                        cwd="/",
                        env={"PATH": _HELPER_PATH, "LC_ALL": "C"},
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        umask=0o077,
                        pass_fds=(nss_fd,),
                        timeout=30,
                        check=False,
                    )
                    if res.returncode == 0:
                        untrusted.append(nss_path)
                except (OSError, subprocess.SubprocessError):
                    pass

        for name in (
            _CA_KEY_NAME,
            _CA_CERT_NAME,
            _CA_RECORD_NAME,
            _LEGACY_CA_RECORD_NAME,
        ):
            try:
                os.unlink(name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            except OSError:
                raise WebSSLError(
                    "Could not delete all files inside the local Studio CA directory."
                ) from None

    try:
        os.rmdir(target)
    except OSError:
        pass

    _sweep_orphaned_session_leases(certutil, nss_roots=nss_roots)

    return LocalCARemoveResult(
        removed_ca=True,
        untrusted_stores=tuple(untrusted),
        certutil_available=bool(certutil),
    )
