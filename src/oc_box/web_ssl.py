"""Transient per-run self-signed TLS contexts for 'oc-box web --ssl'.

Stdlib-only: invokes system 'openssl' to mint an ephemeral ECDSA P-256
self-signed certificate covering both Studio loopback origins for a single
invocation, loads it into hardened SNI-isolated ssl.SSLContext objects, and
immediately removes all temporary files before serving begins.
"""

import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import subprocess
import tempfile

if __package__:
    from . import web_local_origins
else:
    import web_local_origins


_HELPER_PATH = "/usr/local/bin:/usr/bin:/bin"
_MANAGER_HOST = re.compile(r"^manager\.([0-9a-f]{32})\.localhost$")
_NATIVE_HOST = re.compile(r"^native\.([0-9a-f]{32})\.localhost$")


class WebSSLError(RuntimeError):
    """Fixed user-facing error for transient self-signed Studio TLS setup."""


def require_openssl():
    """Return the system openssl binary path or raise a fixed WebSSLError."""
    openssl_bin = shutil.which("openssl", path=_HELPER_PATH)
    if not openssl_bin:
        raise WebSSLError(
            "OpenSSL ('openssl') was not found on system PATH; install openssl to use 'oc-box web --ssl'."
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
            "Could not load the transient self-signed TLS certificate into Python ssl."
        ) from None
    web_local_origins._isolate_sni(context, hostname)
    return context


def create_transient_studio_tls(manager_host, native_host):
    """Mint one ephemeral self-signed ECDSA P-256 cert and return (manager_ctx, native_ctx).

    All temporary key/cert files live inside a private 0700 directory (preferring
    a verified 0700 XDG_RUNTIME_DIR tmpfs) and are unlinked immediately before
    this function returns.
    """
    manager_host, native_host = _validate_hosts(manager_host, native_host)
    openssl_bin = require_openssl()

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
            root = Path(tmp)
            cnf_path = root / "openssl.cnf"
            key_path = root / "key.pem"
            cert_path = root / "cert.pem"

            fd = os.open(str(cnf_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                handle = os.fdopen(fd, "wb")
            except BaseException:
                os.close(fd)
                raise
            with handle:
                handle.write(config_text.encode("ascii"))
        except OSError:
            raise WebSSLError(
                "Could not prepare transient TLS configuration."
            ) from None

        try:
            result = subprocess.run(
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
                cwd="/",
                env={"PATH": _HELPER_PATH, "LANG": "C.UTF-8"},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                umask=0o077,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            raise WebSSLError(
                "Could not generate a transient self-signed TLS certificate with openssl."
            ) from None

        if result.returncode != 0 or not cert_path.is_file() or not key_path.is_file():
            raise WebSSLError(
                "Could not generate a transient self-signed TLS certificate with openssl."
            )

        manager_ctx = _build_server_context(cert_path, key_path, manager_host)
        native_ctx = _build_server_context(cert_path, key_path, native_host)
        return manager_ctx, native_ctx
