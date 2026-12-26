"""Established age encryption around streaming components; no plaintext spool.

A .ocbox file is a strict, versioned tar envelope of fixed-name age ciphertext
components. A fresh per-backup age identity stays in anonymous memory. Its key
envelope is age-passphrase- or recipient-encrypted; the encrypted manifest binds
all ciphertext checksums. No custom encryption format/primitives are used.
"""

import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import termios
import time

if __package__:
    from . import dependencies, private_memory, secret_prompt
    from .backup_archive import BoundedTarInfo
else:
    import secret_prompt
    import dependencies
    import private_memory
    from backup_archive import BoundedTarInfo

COMPONENTS = {
    "key.age",
    "manifest.age",
    "project.age",
    "home.age",
    "registry.age",
    "image.age",
    "host.age",
    "host-auth.age",
}
MAX_SMALL = 4 * 1024 * 1024
# One bounded host payload, with room for the outer age header and frame tags.
MAX_HOST_CIPHERTEXT = MAX_SMALL + 64 * 1024
MAX_BACKUP = 16 * 1024**4
PROGRESS_INTERVAL = 1.0
CLASSIC_RECIPIENT_RE = re.compile(r"age1[0-9a-z]{58}")
CLASSIC_SECRET_RE = re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{58}")


class BackupError(Exception):
    pass


def tools():
    try:
        dependencies.require("backup-info")
    except dependencies.DependencyError as exc:
        raise BackupError(str(exc)) from exc


_LARGE_TEMPORARY = "/var/tmp"


def scratch_directory():
    """Where to unpack a backup's encrypted parts, which can be many gigabytes.

    The default temporary directory is often held in memory (Fedora's /tmp, for
    one), so prefer /var/tmp unless the user chose a directory. None leaves the
    choice to tempfile.
    """
    if any(os.environ.get(name) for name in ("TMPDIR", "TEMP", "TMP")):
        return None
    if os.path.isdir(_LARGE_TEMPORARY) and os.access(
        _LARGE_TEMPORARY, os.W_OK | os.X_OK
    ):
        return _LARGE_TEMPORARY
    return None


def environment():
    # Do not forward provider tokens, pass_env, shell hooks, proxy credentials,
    # agent sockets or any existing AGE_* passphrase/plugin settings.
    result = {
        key: os.environ[key]
        for key in (
            "PATH",
            "HOME",
            "XDG_RUNTIME_DIR",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "TMPDIR",
            "DBUS_SESSION_BUS_ADDRESS",
        )
        if key in os.environ
    }
    result["LANG"] = "C.UTF-8"
    return result


@contextlib.contextmanager
def memory_file(content=b""):
    try:
        fd = private_memory.create("oc-box-backup-memory")
    except OSError as exc:
        raise BackupError(private_memory.error_message()) from exc
    with os.fdopen(fd, "w+b") as stream:
        stream.write(content)
        stream.seek(0)
        yield stream


class _EnvelopeTarInfo(BoundedTarInfo):
    """Outer .ocbox envelopes only contain fixed short ASCII component names."""

    def _proc_pax(self, archive):
        raise ValueError(
            "Extended archive metadata is not accepted in backup envelopes"
        )

    def _proc_gnulong(self, archive):
        raise ValueError("Extended archive names are not accepted in backup envelopes")

    def _proc_sparse(self, archive):
        raise ValueError("Sparse archive extensions are not accepted")


def small(command, *, data=None, timeout=30, tty_errors=False, pass_fds=()):
    if tty_errors and secret_prompt.operation_active():
        raise BackupError(
            "Private dashboard operation refused an unmanaged terminal prompt."
        )
    terminal = None
    attributes = None
    if tty_errors:
        try:
            terminal = os.open("/dev/tty", os.O_RDWR | os.O_CLOEXEC | os.O_NOCTTY)
            if not os.isatty(terminal):
                raise OSError("not a controlling terminal")
            attributes = termios.tcgetattr(terminal)
            termios.tcflush(terminal, termios.TCIFLUSH)
        except OSError as exc:
            if terminal is not None:
                os.close(terminal)
            raise BackupError(
                "Passphrase-encrypted backup requires a controlling host terminal; use --identity for unattended restores."
            ) from exc
    try:
        return small_capture(
            command,
            data=data,
            timeout=timeout,
            tty_errors=tty_errors,
            pass_fds=pass_fds,
        )
    finally:
        if terminal is not None:
            try:
                if attributes is not None:
                    termios.tcsetattr(terminal, termios.TCSAFLUSH, attributes)
            finally:
                os.close(terminal)


def small_capture(command, *, data=None, timeout=30, tty_errors=False, pass_fds=()):
    with memory_file() as output, memory_file() as errors:
        try:
            result = subprocess.run(
                command,
                **(
                    {"input": data}
                    if data is not None
                    else {"stdin": subprocess.DEVNULL}
                ),
                stdout=output,
                stderr=None if tty_errors else errors,
                env=environment(),
                timeout=timeout,
                pass_fds=pass_fds,
                **(
                    {"start_new_session": True}
                    if secret_prompt.operation_active()
                    else {}
                ),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BackupError(
                "Backup tool failed or timed out; no credentials or private tool output were logged."
            ) from exc
        if result.returncode:
            raise BackupError(
                "Backup encryption/tool operation failed. Check the passphrase/identity, host permissions, and installed tools; no existing workspace was overwritten."
            )
        output.seek(0)
        value = output.read(MAX_SMALL + 1)
        if len(value) > MAX_SMALL:
            raise BackupError("Unexpected oversized backup metadata/tool response.")
        return value


class _ByteProgress:
    """Best-effort, absolute bytes for one stage, never a success signal."""

    def __init__(self, callback):
        self.callback = callback
        self.count = self.reported = 0
        self.next_sample = time.monotonic() + PROGRESS_INTERVAL

    def due(self, now):
        if self.callback is None or now < self.next_sample:
            return False
        self.next_sample = now + PROGRESS_INTERVAL
        return True

    def report(self):
        if self.callback is None or self.count <= self.reported:
            return
        try:
            self.callback(self.count)
        except Exception:
            # Missing telemetry changes no backup result. An intentional
            # KeyboardInterrupt (cancel/parent loss) still takes the cleanup path.
            self.callback = None
        else:
            self.reported = self.count

    def add(self, count):
        if self.callback is not None:
            self.count += count
            if self.due(time.monotonic()):
                self.report()

    def sample(self, output):
        if self.callback is None:
            return
        try:
            self.count = os.fstat(output.fileno()).st_size
        except OSError:
            return
        self.report()


def digest(path, *, progress=None):
    checksum = hashlib.sha256()
    meter = _ByteProgress(progress) if progress is not None else None
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
            if meter is not None:
                meter.add(len(chunk))
    result = {"sha256": checksum.hexdigest(), "bytes": Path(path).stat().st_size}
    if meter is not None:
        meter.report()
    return result


def _secret_lines(content):
    return [
        line.strip()
        for line in content.decode("ascii", errors="replace").splitlines()
        if line.strip() and not line.startswith("#")
    ]


def validate_recipients(recipients):
    if len(recipients) > 16 or any(
        not isinstance(value, str) or not CLASSIC_RECIPIENT_RE.fullmatch(value)
        for value in recipients
    ):
        raise BackupError(
            "Backup recipients must be at most 16 native classic age X25519 public keys (age1...). Post-quantum (age1pq1...), plugin, and SSH recipients are not accepted in format v1/v2; generate a classic key with 'age-keygen -pq=false' on age 1.4+."
        )


def passphrase_minimum(recipients, override=None):
    if recipients:
        if override is not None:
            raise BackupError(
                "--min-passphrase-length cannot be combined with --recipient."
            )
        return None
    try:
        return secret_prompt.passphrase_minimum("backup", override)
    except ValueError as exc:
        raise BackupError(str(exc)) from exc


def encrypt_passphrase(private, output, minimum, *, protect=None):
    def guarded_reader(prompt):
        protect()
        value = secret_prompt.read_secret(prompt, before_accept=protect)
        protect()
        return value

    try:
        if protect is None:
            phrase = secret_prompt.new_passphrase("backup", minimum)
        else:
            phrase = secret_prompt.new_passphrase(
                "backup", minimum, reader=guarded_reader
            )
    except (OSError, EOFError) as exc:
        raise BackupError(
            "Passphrase-encrypted backup requires a controlling host terminal; use --recipient for unattended backups."
        ) from exc
    except ValueError as exc:
        raise BackupError(str(exc)) from exc
    with memory_file(private) as source:
        _passphrase_tool(
            [
                "age",
                "--encrypt",
                "--passphrase",
                "--output",
                str(Path(output).absolute()),
            ],
            phrase,
            source=source,
            prompts=(b"Enter passphrase", b"Confirm passphrase"),
            **({"protect": protect} if protect is not None else {}),
        )


def _absolutize_command(command):
    """Resolve relative executable/file path arguments before pinning cwd='/'."""
    items = list(command)
    if not items:
        return []
    cmd0 = os.fspath(items[0])
    if os.sep in cmd0 and not os.path.isabs(cmd0):
        cmd0 = str(Path(cmd0).absolute())
    is_age = os.path.basename(cmd0) == "age"
    resolved = [cmd0]
    expect_path = False
    expect_non_path = False
    after_double_dash = False
    path_flags = {"-o", "--output", "-i", "--identity", "-R", "--recipients-file"}
    path_prefixes = ("--output=", "--identity=", "--recipients-file=")
    non_path_flags = {"-r", "--recipient"}
    for raw in items[1:]:
        arg = os.fspath(raw)
        if expect_path:
            expect_path = False
            resolved.append(
                arg if arg == "-" or os.path.isabs(arg) else str(Path(arg).absolute())
            )
            continue
        if expect_non_path:
            expect_non_path = False
            resolved.append(arg)
            continue
        if isinstance(raw, os.PathLike):
            resolved.append(arg if os.path.isabs(arg) else str(Path(arg).absolute()))
            continue
        if not after_double_dash:
            if arg == "--":
                after_double_dash = True
                resolved.append(arg)
                continue
            if arg in path_flags:
                expect_path = True
                resolved.append(arg)
                continue
            if is_age and arg in non_path_flags:
                expect_non_path = True
                resolved.append(arg)
                continue
            matched_prefix = next(
                (prefix for prefix in path_prefixes if arg.startswith(prefix)), None
            )
            if matched_prefix is not None:
                val = arg[len(matched_prefix) :]
                if val and val != "-" and not os.path.isabs(val):
                    val = str(Path(val).absolute())
                resolved.append(matched_prefix + val)
                continue
            if arg.startswith("-"):
                resolved.append(arg)
                continue
        if is_age and arg != "-" and not os.path.isabs(arg):
            resolved.append(str(Path(arg).absolute()))
        else:
            resolved.append(arg)
    return resolved


def _passphrase_tool(
    command, phrase, *, source=None, prompts=(b"Enter passphrase",), protect=None
):
    """Bounded native age prompt adapter, never a dashboard output parser.

    Only age's fixed passphrase protocol is recognized. Its private terminal
    output is bounded and discarded, never relayed to UI, logs or diagnostics.
    """
    # age has no passphrase-fd option. Give it a private controlling PTY, with
    # echo disabled before exec, and answer its standard prompts there. Only
    # validated user input crosses this PTY; no secret enters argv/env or disk.
    resolved_command = _absolutize_command(command)
    master, slave = pty.openpty()
    process = None
    try:
        attributes = termios.tcgetattr(slave)
        attributes[3] &= ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(slave, termios.TCSANOW, attributes)
        child = (
            "import fcntl,os,sys,termios; "
            "fcntl.ioctl(2,termios.TIOCSCTTY,0); os.execvp(sys.argv[1],sys.argv[1:])"
        )
        with memory_file() as output:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    child,
                    *resolved_command,
                ],
                stdin=source if source is not None else subprocess.DEVNULL,
                stdout=output,
                stderr=slave,
                env=environment(),
                cwd="/",
                start_new_session=True,
            )
            os.close(slave)
            slave = None
            pending = bytearray()
            step = 0
            deadline = time.monotonic() + 30
            while process.poll() is None:
                if os.fstat(output.fileno()).st_size > MAX_SMALL:
                    raise BackupError("Unexpected oversized backup key response.")
                if time.monotonic() >= deadline:
                    raise BackupError("Backup passphrase encryption timed out.")
                if not select.select([master], [], [], 0.1)[0]:
                    continue
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break  # Linux PTY returns EIO after its slave exits.
                if not chunk:
                    break
                pending.extend(chunk)
                if len(pending) > 65536:
                    raise BackupError("Unexpected backup passphrase tool response.")
                if step < len(prompts) and prompts[step] in pending:
                    remaining = memoryview(phrase.encode() + b"\n")
                    while remaining:
                        if protect is not None:
                            protect()
                        written = os.write(master, remaining)
                        if not written:
                            raise BackupError("Backup passphrase terminal closed.")
                        remaining = remaining[written:]
                    pending.clear()
                    step += 1
            if process.wait(timeout=3) or step != len(prompts):
                raise BackupError(
                    "Backup passphrase encryption failed; private tool output was not logged."
                )
            output.seek(0)
            result = output.read(MAX_SMALL + 1)
            if len(result) > MAX_SMALL:
                raise BackupError("Unexpected oversized backup key response.")
            return result
    except (OSError, subprocess.SubprocessError) as exc:
        raise BackupError(
            "Backup passphrase tool failed; private tool output was not logged."
        ) from exc
    finally:
        if slave is not None:
            os.close(slave)
        os.close(master)
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()


def generate_identity():
    try:
        private = small(["age-keygen", "-pq=false"])
    except BackupError as exc:
        if isinstance(exc.__cause__, (OSError, subprocess.TimeoutExpired)):
            raise
        private = small(["age-keygen"])
    lines = _secret_lines(private)
    if (
        len(private) > 16384
        or len(lines) != 1
        or not CLASSIC_SECRET_RE.fullmatch(lines[0])
    ):
        raise BackupError(
            "Unexpected age-keygen identity output; classic age X25519 keys are required in format v1/v2 (use 'age-keygen -pq=false' on age 1.4+)."
        )
    recipient = (
        small(["age-keygen", "-y"], data=private)
        .decode("ascii", errors="replace")
        .strip()
    )
    if not CLASSIC_RECIPIENT_RE.fullmatch(recipient):
        raise BackupError(
            "Unexpected age-keygen recipient output; classic age X25519 keys are required in format v1/v2 (use 'age-keygen -pq=false' on age 1.4+)."
        )
    return private, recipient


def generate_key(recipients, output, *, minimum=None, protect=None):
    if protect is not None:
        protect()
    tools()
    validate_recipients(recipients)
    minimum = passphrase_minimum(recipients, minimum)
    private, recipient = generate_identity()
    command = ["age", "--encrypt", "--output", str(output)]
    if recipients:
        for value in recipients:
            command.extend(["--recipient", value])
        small(command, data=private)
    else:
        encrypt_passphrase(
            private,
            output,
            minimum,
            **({"protect": protect} if protect is not None else {}),
        )
    output.chmod(0o600)
    return private, recipient


def encrypt_bytes(value, recipient, path):
    small(
        ["age", "--encrypt", "--recipient", recipient, "--output", str(path)],
        data=value,
    )
    path.chmod(0o600)


def load_key(path, identities):
    if len(identities) > 16:
        raise BackupError("At most 16 age identity files can be selected.")
    with contextlib.ExitStack() as stack:
        command = ["age", "--decrypt"]
        descriptors = []
        for identity in identities:
            location = Path(identity).expanduser().absolute()
            try:
                fd = os.open(
                    location, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
                )
            except OSError as exc:
                raise BackupError(
                    "Backup identity must be a readable regular, non-symlink host file."
                ) from exc
            with os.fdopen(fd, "rb") as source:
                metadata = os.fstat(source.fileno())
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_uid != os.getuid()
                    or metadata.st_mode & 0o077
                    or metadata.st_nlink != 1
                    or metadata.st_size >= 65536
                ):
                    raise BackupError(
                        "Backup identity must be owned by your user, private (0600), bounded, and have no extra hard links."
                    )
                prefix = source.read(65536)
            # Validate the exact bytes that age will read, not a pathname that
            # could be swapped into a plugin/SSH identity after the check.
            lines = _secret_lines(prefix)
            if (
                not lines
                or any(not CLASSIC_SECRET_RE.fullmatch(line) for line in lines)
                or len(prefix) >= 65536
            ):
                raise BackupError(
                    "Use a native unencrypted classic age X25519 identity file (0600), not a post-quantum (AGE-SECRET-KEY-PQ-1...), plugin, or SSH identity; generate one with 'age-keygen -pq=false' on age 1.4+. Passphrase-protected backups instead prompt through age directly."
                )
            memory = stack.enter_context(memory_file(prefix))
            descriptors.append(memory.fileno())
            command.extend(["--identity", f"/proc/self/fd/{memory.fileno()}"])
        command.append(str(Path(path).absolute()))
        if not identities and secret_prompt.operation_active():
            # Embedded mode still reads through the original controlling-TTY
            # editor. No new-password minimum applies to an existing archive.
            phrase = secret_prompt.read_secret(
                "Backup passphrase: ", purpose="backup-unlock"
            )
            private = _passphrase_tool(command, phrase)
        else:
            private = small(
                command,
                timeout=300,
                tty_errors=not identities and not secret_prompt.operation_active(),
                pass_fds=tuple(descriptors),
            )
    # The decrypted key envelope is untrusted archive input too. Do not feed
    # arbitrary identity/plugin lines from it to a subsequent age invocation.
    lines = _secret_lines(private)
    if (
        len(private) > 16384
        or len(lines) != 1
        or not CLASSIC_SECRET_RE.fullmatch(lines[0])
    ):
        raise BackupError(
            "Invalid backup key envelope. Classic age X25519 keys are required in format v1/v2 (use 'age-keygen -pq=false' on age 1.4+)."
        )
    return private


def decrypt_bytes(path, private):
    with memory_file(private) as identity:
        return small(
            [
                "age",
                "--decrypt",
                "--identity",
                f"/proc/self/fd/{identity.fileno()}",
                str(path),
            ],
            pass_fds=(identity.fileno(),),
        )


def pipeline_error(processes, errors):
    """Report only exit codes and fixed diagnostic categories, never tool text."""
    stages = []
    for index, (process, stream) in enumerate(zip(processes, errors)):
        code = process.poll()
        if code in (None, 0):
            continue
        name = (
            "producer"
            if index == 0
            else "consumer"
            if index == len(processes) - 1
            else "filter"
        )
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(max(0, size - 65536))
        text = stream.read().lower()
        category = next(
            (
                description
                for patterns, description in (
                    (
                        (b"no space left on device", b"enospc"),
                        "storage or temporary-image space exhausted; check free bytes and inodes",
                    ),
                    (
                        (b"disk quota exceeded", b"edquot"),
                        "storage or temporary-image quota exceeded; filesystem free space does not establish quota headroom; check user/project quotas and temporary storage placement",
                    ),
                    (
                        (b"read-only file system", b"erofs"),
                        "destination filesystem is read-only",
                    ),
                    (
                        (
                            b"permission denied",
                            b"operation not permitted",
                            b"eacces",
                            b"eperm",
                        ),
                        "filesystem or user-namespace permission denied; check storage ownership and rootless mappings",
                    ),
                    (
                        (
                            b"failed to decrypt",
                            b"authentication failed",
                            b"incorrect identity",
                            b"no identity matched",
                            b"failed to read header",
                        ),
                        "decryption/authentication failed; check backup integrity and identity",
                    ),
                    (
                        (
                            b"image archive",
                            b"image blob",
                            b"image layer",
                            b"oci image",
                            b"docker image",
                            b"nested archive metadata",
                            b"unsupported compressed image",
                            b"container image archive",
                            b"symlinks, hardlinks",
                        ),
                        "image archive validation rejected untrusted or oversized container image data",
                    ),
                    (
                        (
                            b"payload does not match",
                            b"unsupported image format",
                            b"invalid tar header",
                            b"invalid checksum",
                            b"unexpected eof",
                        ),
                        "archive/image loading was rejected; check integrity and Podman compatibility",
                    ),
                    (
                        (
                            b"database configuration mismatch",
                            b"database static dir",
                            b"database graph root",
                            b"database run root",
                        ),
                        "Podman storage/database configuration mismatch",
                    ),
                    (
                        (b"broken pipe", b"epipe"),
                        "output pipe closed after the other stage failed",
                    ),
                )
                if any(pattern in text for pattern in patterns)
            ),
            "tool failed; private output was not logged",
        )
        stages.append(f"{name} exit {code}: {category}")
    return BackupError(
        "Backup pipeline failed; partial data was not activated. " + "; ".join(stages)
    )


def stream_pipeline(
    first,
    second,
    *,
    middle=None,
    source=None,
    destination=None,
    first_fds=(),
    timeout=3600.0,
    ciphertext_progress=None,
    temporary=None,
):
    """Pipe bytes directly; optionally insert a filter stage or measure stdout.

    ``temporary`` is a folder the stages use for their temporary files.
    """
    meter = (
        _ByteProgress(ciphertext_progress)
        if ciphertext_progress is not None and destination is not None
        else None
    )
    commands = [first, middle, second] if middle is not None else [first, second]
    processes = []
    stage_environment = environment()
    if temporary is not None:
        stage_environment["TMPDIR"] = temporary
    with contextlib.ExitStack() as stack:
        errors = tuple(stack.enter_context(memory_file()) for _ in commands)
        try:
            upstream = subprocess.DEVNULL if source is None else source
            for index, (command, error_stream) in enumerate(zip(commands, errors)):
                is_last = index == len(commands) - 1
                process = subprocess.Popen(
                    command,
                    stdin=upstream,
                    stdout=(
                        (destination or subprocess.DEVNULL)
                        if is_last
                        else subprocess.PIPE
                    ),
                    stderr=error_stream,
                    env=stage_environment,
                    pass_fds=first_fds if index == 0 else (),
                    start_new_session=True,
                )
                processes.append(process)
                if index > 0 and processes[index - 1].stdout is not None:
                    processes[index - 1].stdout.close()
                upstream = process.stdout
            until = time.monotonic() + timeout
            while True:
                codes = [process.poll() for process in processes]
                if all(code is not None for code in codes):
                    break
                now = time.monotonic()
                if now >= until:
                    raise BackupError(
                        "Backup streaming operation timed out; partial data was not activated."
                    )
                if any(code not in (None, 0) for code in codes):
                    raise pipeline_error(processes, errors)
                if meter is not None and meter.due(now):
                    meter.sample(destination)
                time.sleep(0.02)
            if any(process.returncode for process in processes):
                raise pipeline_error(processes, errors)
            if meter is not None:
                meter.sample(destination)
        except OSError as exc:
            raise BackupError(
                "Cannot run backup tool; check age, Python, and Podman on the host."
            ) from exc
        finally:
            for process in processes:
                if process.stdout is not None and not process.stdout.closed:
                    process.stdout.close()
            for process in processes:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
            for process in processes:
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()


def encrypt_stream(producer, recipient, path, *, progress=None, temporary=None):
    with path.open("xb") as output:
        path.chmod(0o600)
        stream_pipeline(
            producer,
            ["age", "--encrypt", "--recipient", recipient],
            destination=output,
            ciphertext_progress=progress,
            temporary=temporary,
        )


def decrypt_stream(path, private, consumer, *, filter_command=None, temporary=None):
    with memory_file(private) as identity:
        stream_pipeline(
            [
                "age",
                "--decrypt",
                "--identity",
                f"/proc/self/fd/{identity.fileno()}",
                str(path),
            ],
            consumer,
            middle=filter_command,
            first_fds=(identity.fileno(),),
            temporary=temporary,
        )


class _ProgressWriter:
    def __init__(self, output, meter):
        self.output = output
        self.meter = meter

    def write(self, data):
        count = self.output.write(data)
        if count:
            self.meter.add(count)
        return count


def pack(directory, output, *, progress=None):
    meter = _ByteProgress(progress) if progress is not None else None
    if meter is not None:
        output = _ProgressWriter(output, meter)
    with tarfile.open(fileobj=output, mode="w|") as archive:
        for path in sorted(directory.iterdir()):
            if path.name not in COMPONENTS or not path.is_file():
                raise BackupError("Unexpected backup staging entry.")
            info = tarfile.TarInfo(path.name)
            info.mode, info.size = 0o600, path.stat().st_size
            with path.open("rb") as stream:
                archive.addfile(info, stream)
    if meter is not None:
        meter.report()


@contextlib.contextmanager
def reviewed_directory(path, expected=None):
    """Pin a reviewed output/input directory without following its final link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise BackupError("Reviewed backup directory is no longer available.") from None
    try:
        if expected is not None:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != tuple(expected):
                raise BackupError(
                    "Reviewed backup directory changed; open a new review."
                )
        yield fd
    finally:
        os.close(fd)


def _file_stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextlib.contextmanager
def opened(archive_path, identities, *, reviewed_parent=None, reviewed_file=None):
    tools()
    archive_path = Path(archive_path).expanduser().absolute()
    with contextlib.ExitStack() as stack:
        try:
            parent = None
            if reviewed_parent is not None:
                parent = stack.enter_context(
                    reviewed_directory(archive_path.parent, reviewed_parent)
                )
            descriptor = os.open(
                archive_path if parent is None else archive_path.name,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=parent,
            )
        except OSError as exc:
            raise BackupError(
                "Backup input must be a readable regular, non-symlink file."
            ) from exc
        source_file = stack.enter_context(os.fdopen(descriptor, "rb"))
        source_info = os.fstat(descriptor)
        if not stat.S_ISREG(source_info.st_mode):
            raise BackupError("Backup input must be a regular, non-symlink file.")
        if reviewed_file is not None and (
            source_info.st_nlink != 1
            or _file_stamp(source_info) != tuple(reviewed_file)
        ):
            raise BackupError("Reviewed backup file changed; open a new review.")
        temporary = stack.enter_context(
            tempfile.TemporaryDirectory(
                prefix="oc-box-encrypted-backup-", dir=scratch_directory()
            )
        )
        directory = Path(temporary)
        seen = set()
        total = 0
        try:
            with tarfile.open(
                fileobj=source_file, mode="r|", tarinfo=_EnvelopeTarInfo
            ) as archive:
                for member in archive:
                    if (
                        not member.isfile()
                        or member.sparse is not None
                        or member.name not in COMPONENTS
                        or member.name in seen
                        or member.size < 0
                    ):
                        raise BackupError(
                            "Invalid backup envelope entry (duplicates, links, or unexpected names are not accepted)."
                        )
                    total += member.size
                    small_limit = {
                        "key.age": MAX_SMALL,
                        "manifest.age": MAX_SMALL,
                        "host.age": MAX_HOST_CIPHERTEXT,
                        "host-auth.age": MAX_HOST_CIPHERTEXT,
                    }.get(member.name)
                    if total > MAX_BACKUP or (
                        small_limit is not None and member.size > small_limit
                    ):
                        raise BackupError("Backup envelope exceeds its format bounds.")
                    source = archive.extractfile(member)
                    if source is None:
                        raise BackupError("Missing backup envelope data.")
                    destination = directory / member.name
                    with destination.open("xb") as output:
                        destination.chmod(0o600)
                        shutil.copyfileobj(source, output, length=1024 * 1024)
                    seen.add(member.name)
        except (tarfile.TarError, EOFError, ValueError, RecursionError) as exc:
            raise BackupError("Invalid or truncated backup envelope.") from exc
        except OSError as exc:
            if exc.errno not in (errno.ENOSPC, errno.EDQUOT):
                raise
            raise BackupError(
                f"Not enough room to unpack this backup in {directory.parent}: it "
                f"needs about {source_info.st_size // 10**6 + 1} MB. Set TMPDIR to a "
                "directory with that much free space and try again."
            ) from None
        if reviewed_file is not None and _file_stamp(os.fstat(descriptor)) != tuple(
            reviewed_file
        ):
            raise BackupError("Reviewed backup file changed; open a new review.")
        if not {"key.age", "manifest.age"} <= seen:
            raise BackupError("Incomplete backup envelope.")
        private = load_key(directory / "key.age", identities)
        try:
            manifest = json.loads(decrypt_bytes(directory / "manifest.age", private))
        except (ValueError, UnicodeError) as exc:
            raise BackupError("Invalid encrypted backup manifest.") from exc
        if (
            not isinstance(manifest, dict)
            or manifest.get("format") != "oc-box-backup"
            or type(manifest.get("format_version")) is not int
        ):
            raise BackupError("Unsupported backup format/version.")
        version, kind = manifest["format_version"], manifest.get("kind")
        if kind in ("full", "portable") and version in (1, 2):
            expected = {"project.age", "home.age", "registry.age"}
            if kind == "full":
                expected.add("image.age")
            if version == 2:
                expected.add("host.age")
        elif kind == "host" and version == 2:
            expected = {"host.age"}
        else:
            raise BackupError("Unsupported backup format/version.")
        if version == 2 and "host-auth.age" in seen:
            expected.add("host-auth.age")
        if (
            not isinstance(manifest.get("components"), dict)
            or set(manifest["components"]) != expected
            or seen
            != expected
            | {
                "key.age",
                "manifest.age",
            }
        ):
            raise BackupError("Backup manifest/components disagree.")
        for name in expected:
            if manifest["components"][name] != digest(directory / name):
                raise BackupError(
                    "Backup ciphertext checksum/size mismatch; no restoration was performed."
                )
        yield manifest, directory, private
