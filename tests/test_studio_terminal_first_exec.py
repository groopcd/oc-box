"""Offline tests of the unserved Terminal ELF custody prerequisite."""

from contextlib import ExitStack, contextmanager
import errno
from hashlib import sha256
import os
import sys
import tempfile
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import private_memory
from oc_box import studio_terminal_first_exec as first_exec


_FIXTURE = (b"bash", b"loader", b"tinfo", b"libc")
_MODES = (0o500, 0o500, 0o400, 0o400)


@unittest.skipUnless(
    sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 seals"
)
class FirstExecTests(unittest.TestCase):
    @staticmethod
    def _sealed_source(held, content, mode, *, seal=private_memory.seal):
        rw = private_memory.create("oc-box-terminal-elf-test", allow_sealing=True)
        held.callback(os.close, rw)
        os.write(rw, content)
        os.fchmod(rw, mode)
        seal(rw)
        ro = os.open(f"/proc/self/fd/{rw}", os.O_RDONLY | os.O_CLOEXEC)
        held.callback(os.close, ro)
        return rw, ro

    @contextmanager
    def fixture(self):
        # Exercise real seals and descriptor lifetimes with inert bytes.
        # Production still authenticates only the four archive members.
        profile = tuple(
            (len(raw), mode, sha256(raw).hexdigest())
            for raw, mode in zip(_FIXTURE, _MODES, strict=True)
        )
        with ExitStack() as held, patch.object(first_exec, "_REVIEWED", profile):
            sources = [
                self._sealed_source(held, raw, mode)
                for raw, mode in zip(_FIXTURE, _MODES, strict=True)
            ]
            yield (
                held,
                tuple(rw for rw, _ in sources),
                first_exec.BashELFFds(*(ro for _, ro in sources)),
            )

    def test_byte_seals_and_private_lifetime(self):
        with self.fixture() as (_, writers, sources):
            # The caller's offset is not used or consumed.
            os.lseek(sources.bash, 1, os.SEEK_SET)
            with first_exec.pin_bash_elfs(sources, deadline=monotonic() + 5) as proof:
                pins = proof.recheck(deadline=monotonic() + 5)
                self.assertEqual(os.lseek(sources.bash, 0, os.SEEK_CUR), 1)
                for pin, source, writer, raw in zip(
                    pins, sources, writers, _FIXTURE, strict=True
                ):
                    self.assertNotEqual(pin, source)
                    self.assertTrue(os.path.samestat(os.fstat(pin), os.fstat(source)))
                    self.assertFalse(os.get_inheritable(pin))
                    with self.assertRaises(OSError) as exc:
                        os.pwrite(writer, b"x", 0)
                    self.assertEqual(exc.exception.errno, errno.EPERM)
                    self.assertEqual(os.pread(pin, len(raw), 0), raw)
            with self.assertRaises(first_exec.FirstExecArtifactError):
                proof.recheck(deadline=monotonic() + 5)
            for pin, source in zip(pins, sources, strict=True):
                with self.assertRaises(OSError):
                    os.fstat(pin)
                os.fstat(source)

    def test_rejects_changes_to_every_role(self):
        with self.fixture() as (held, _, sources):
            for role, raw, mode in zip(sources._fields, _FIXTURE, _MODES, strict=True):
                with self.subTest(role=role):
                    _, other = self._sealed_source(held, raw.upper(), mode)
                    substitute = sources._replace(**{role: other})
                    with self.assertRaises(first_exec.FirstExecArtifactError):
                        with first_exec.pin_bash_elfs(
                            substitute, deadline=monotonic() + 5
                        ):
                            self.fail("accepted unreviewed bytes")

    def test_refuses_unsealed_or_writable_sources(self):
        with self.fixture() as (held, writers, sources):
            _, size_sealed = self._sealed_source(
                held, _FIXTURE[0], _MODES[0], seal=private_memory.seal_size
            )
            path = held.enter_context(tempfile.NamedTemporaryFile())
            path.write(_FIXTURE[0])
            path.flush()
            os.fchmod(path.fileno(), _MODES[0])
            regular = os.open(path.name, os.O_RDONLY | os.O_CLOEXEC)
            held.callback(os.close, regular)
            for label, fd in (
                ("size seals only", size_sealed),
                ("read-only regular file", regular),
                ("writable sealed handle", writers[0]),
            ):
                with (
                    self.subTest(label=label),
                    self.assertRaises(first_exec.FirstExecArtifactError),
                ):
                    with first_exec.pin_bash_elfs(
                        sources._replace(bash=fd), deadline=monotonic() + 5
                    ):
                        self.fail("accepted unsupported custody")

    def test_stamp_change_revokes_the_proof(self):
        with self.fixture() as (_, writers, sources):
            with first_exec.pin_bash_elfs(sources, deadline=monotonic() + 5) as proof:
                os.fchmod(writers[1], 0o400)
                with self.assertRaises(first_exec.FirstExecArtifactError):
                    proof.recheck(deadline=monotonic() + 5)
                os.fchmod(writers[1], _MODES[1])
                with self.assertRaises(first_exec.FirstExecArtifactError):
                    proof.recheck(deadline=monotonic() + 5)

    def test_recheck_refuses_replaced_pin_even_with_same_bytes(self):
        with self.fixture() as (held, _, sources):
            _, replacement = self._sealed_source(held, _FIXTURE[1], _MODES[1])
            with first_exec.pin_bash_elfs(sources, deadline=monotonic() + 5) as proof:
                pins = proof.recheck(deadline=monotonic() + 5)
                os.dup2(replacement, pins.loader, inheritable=False)
                with self.assertRaises(first_exec.FirstExecArtifactError):
                    proof.recheck(deadline=monotonic() + 5)

    def test_requires_an_exact_complete_inventory_and_live_deadline(self):
        with self.fixture() as (_, _, sources):
            cases = (
                (sources[:-1], monotonic() + 5),
                ((*sources, sources.loader), monotonic() + 5),
                (sources._replace(loader=True), monotonic() + 5),
                (sources, monotonic() - 1),
                (sources, float("inf")),
            )
            for candidate, deadline in cases:
                with (
                    self.subTest(candidate=candidate, deadline=deadline),
                    self.assertRaises(first_exec.FirstExecArtifactError),
                ):
                    with first_exec.pin_bash_elfs(candidate, deadline=deadline):
                        self.fail("accepted an unbounded or incomplete review")

    def test_shared_inventory_authenticates_each_added_library_and_program(self):
        extra = (b"pthread", b"dl", b"math", b"rt", b"util", b"native", b"daemon")
        modes = (0o400,) * 5 + (0o500,) * 2
        inventory = tuple(
            (len(raw), mode, sha256(raw).hexdigest())
            for raw, mode in zip(extra, modes, strict=True)
        )
        with (
            self.fixture() as (held, _, common),
            patch.object(first_exec, "_SHARED_LIBRARIES", inventory[:5]),
            patch.object(first_exec, "_SHARED_PROGRAMS", inventory[5:]),
        ):
            descriptors = [
                self._sealed_source(held, raw, mode)[1]
                for raw, mode in zip(extra, modes, strict=True)
            ]
            sources = first_exec.SharedELFFds(*common, *descriptors)
            deadline = monotonic() + 5
            with first_exec.pin_shared_elfs(sources, deadline=deadline) as proof:
                pins = proof.recheck(deadline=deadline)
                self.assertTrue(
                    os.path.samestat(os.fstat(sources.daemon), os.fstat(pins.daemon))
                )
            for role, raw, mode in zip(sources._fields[4:], extra, modes, strict=True):
                with self.subTest(role=role):
                    other = self._sealed_source(held, raw.upper(), mode)[1]
                    with self.assertRaises(first_exec.FirstExecArtifactError):
                        with first_exec.pin_shared_elfs(
                            sources._replace(**{role: other}), deadline=deadline
                        ):
                            self.fail("accepted substituted shared ELF")


if __name__ == "__main__":
    unittest.main()
