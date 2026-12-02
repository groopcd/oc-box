"""Provider-free qualification checks with local subprocess/socket evidence."""

from contextlib import ExitStack
from dataclasses import replace
import errno
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, PropertyMock, patch

from tools.studio_installed_fixture import provider_bootstrap as bootstrap
from tools.studio_installed_fixture import provider_exec_qualification as qual
from tools.studio_installed_fixture.provider_receipts import ProviderEvidenceRefused


@unittest.skipUnless(
    sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86_64 required"
)
class AttachedProbeCases(unittest.TestCase):
    def run_probe(self, role, actual, expected, *, surplus=False):
        try:
            channel = qual.CredentialHandoff(role)
        except OSError as error:
            if error.errno in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
                self.skipTest("kernel does not support SO_PASSPIDFD")
            raise
        deadline = monotonic() + 3
        with channel, ExitStack() as stack:
            guest = qual._argv(channel, actual)[1:]
            if surplus:
                # Inject an extra byte immediately before the tested program
                # exits. The genuine exit status and FINISH stay unchanged.
                guest = (
                    *guest[:-1],
                    guest[-1].replace(
                        "sys.exit(status)", "os.write(1, b'X')\nsys.exit(status)"
                    ),
                )
            child = subprocess.Popen(
                (sys.executable, *guest),
                cwd="/",
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                pass_fds=(channel.launch_fd(),),
            )
            pipes = qual._Streams(child)
            self.addCleanup(pipes.cancel, monotonic() + 10)
            channel.launched()
            with channel.claim(deadline) as (pid, pidfd):
                self.assertEqual(pid, child.pid)
                held_handle = os.dup(pidfd)
                stack.callback(os.close, held_handle)
            channel.release(deadline)
            pipes.expect(qual._READY, deadline)
            if actual != expected or surplus:
                with self.assertRaises(ProviderEvidenceRefused):
                    pipes.finish(expected, deadline)
                pipes.cancel(deadline)
            else:
                pipes.finish(expected, deadline)
            self.assertEqual(child.returncode, actual)
            with self.assertRaises(ChildProcessError):
                os.waitpid(child.pid, os.WNOHANG)
            with open(f"/proc/self/fdinfo/{held_handle}", encoding="ascii") as info:
                self.assertIn("Pid:\t-1\n", info.read())

    def test_exact_zero_and_distinct_nonzero_after_original_pipe_eof(self):
        for role, status in qual._CASES:
            with self.subTest(role=role):
                self.run_probe(role, status, status)

    def test_false_zero_or_surplus_output_refuses_even_after_exact_wait(self):
        self.run_probe(qual.QUALIFICATION_ROLES[0], 0, 47)
        self.run_probe(qual.QUALIFICATION_ROLES[0], 0, 0, surplus=True)


class ArtifactCases(unittest.TestCase):
    def test_known_local_elf_hash_must_match_independent_review(self):
        path = Path(sys.executable).resolve()
        if not path.is_relative_to("/usr") or path.stat().st_uid != 0:
            self.skipTest("requires a system-owned test interpreter")
        observed = sha256(path.read_bytes()).hexdigest()
        with ExitStack() as resources:
            pin = qual._artifact(resources, (str(path), observed), monotonic() + 3)
            self.assertTrue(os.path.samestat(os.fstat(pin.fd), path.stat()))
        with ExitStack() as resources, self.assertRaises(ProviderEvidenceRefused):
            qual._artifact(resources, (str(path), "0" * 64), monotonic() + 3)

    def test_monitor_argv_binds_effective_runtime_session_and_original_runroot(self):
        ident, session = "1" * 64, "2" * 64
        runroot = Path("/run/user/1000/containers")
        runtime = "/usr/bin/crun"
        bundle = runroot / "overlay-containers" / ident / "userdata" / session
        args = (
            "/usr/bin/conmon",
            "--api-version",
            "1",
            "-c",
            ident,
            "-u",
            session,
            "-r",
            runtime,
            "-b",
            str(bundle),
            "-p",
            str(bundle / "exec_pid"),
            "-i",
            "-e",
            "--exec-attach",
        )

        def verify(command):
            raw = b"\0".join(map(os.fsencode, command)) + b"\0"
            return qual._monitor_args(raw, ident, runtime, runroot)

        self.assertEqual(verify(args), session.encode("ascii"))
        for command in (
            (*args[:4], "3" * 64, *args[5:]),
            (*args[:8], "/usr/bin/runc", *args[9:]),
            (*args[:10], "/another/store/exec", *args[11:]),
            (*args, "-t"),
        ):
            with (
                self.subTest(command=command),
                self.assertRaises(ProviderEvidenceRefused),
            ):
                verify(command)


class QualificationCases(unittest.TestCase):
    def qualification(self):
        value = qual.PreservedFDQualification(
            None, None, image_id=None, observe_profile=None
        )
        value.identity = object()
        value.generation = SimpleNamespace(prefix=object())
        return value

    def test_terminal_binding_is_latched_and_pin_only_foreground_cannot_retry(self):
        prefix = object.__new__(qual._EnginePin)
        command = (f"/proc/{os.getpid()}/fd/44", "--remote=false")
        reservation = object.__new__(qual._StartupReservation)
        identity = SimpleNamespace(
            workspace_id="1" * 32,
            container_id="2" * 64,
            started_at="synthetic-start",
            native_pid=42,
        )
        root, cwd = "ses_qualification_root", "/synthetic"
        review = bootstrap.NativeSendReview(root, "fixture", "model")
        generation = qual.PassiveGeneration(
            Path(cwd),
            identity.workspace_id,
            identity.container_id,
            identity.started_at,
            (),
            (),
            prefix,
            "",
            reservation=reservation,
            init=qual.CatatonitInit((), "7" * 64),
            native_send_review=review,
        )
        source = SimpleNamespace(_passive_generation=generation)
        producer = SimpleNamespace(
            _owner=SimpleNamespace(_retained_studio=source),
            _proof=SimpleNamespace(_engine=prefix),
            _plan=SimpleNamespace(engine_environment=()),
            _startup=reservation,
            _engine=prefix,
            _path=Path(cwd),
            _baseline="3" * 64,
        )
        artifacts = qual.ReviewedArtifacts(("a", ""), ("b", ""), ("c", ""))
        with (
            patch.object(qual._EnginePin, "__call__", return_value=command),
            patch.object(
                qual.HeldResidentOwner, "_control_withheld", return_value=True
            ),
            patch.object(
                qual.HeldResidentOwner,
                "native_send_review",
                new_callable=PropertyMock,
                return_value=review,
            ),
            patch.object(qual.workspace_control, "unchanged", return_value=True),
            patch.object(
                qual,
                "_artifact",
                side_effect=lambda _, item, __: SimpleNamespace(stamp=item),
            ) as artifact,
        ):
            for bound in (False, True):
                with self.subTest(bound=bound):
                    custody = object.__new__(qual.Custody)
                    custody._held = SimpleNamespace(_scope=SimpleNamespace(cwd=cwd))
                    custody._fixture = None
                    custody._terminal_uncertain = False
                    owner = qual.HeldResidentOwner(
                        SimpleNamespace(identity=identity), None, custody, producer
                    )
                    run = qual._ForegroundLaunch(
                        owner, identity, (), workspace_only=True, send_only_chat=True
                    )
                    source._original_resident_launch = lambda: run
                    pin = bootstrap._TerminalPin(run, root)
                    original = bootstrap._TerminalBinding(
                        pin,
                        bootstrap.terminal.NativeTerminal(
                            identity, root, "pty_original", cwd, 43
                        ),
                    )
                    custody._first_terminal = pin
                    observation = Mock(
                        return_value=qual.CheckedFixtureProvider(
                            identity, review, original, qual._ENDPOINT, True, True
                        )
                    )
                    options = dict(image_id="4" * 64, observe_profile=observation)
                    value = qual.PreservedFDQualification(run, artifacts, **options)
                    deadline = monotonic() + 5
                    if not bound:
                        with self.assertRaises(ProviderEvidenceRefused):
                            value._capture(deadline)
                        observation.assert_not_called()
                        artifact.assert_not_called()

                    run._terminal_binding = custody._first_terminal = original
                    if bound:
                        with patch.object(value, "_current"):
                            value._capture(deadline)
                        self.assertIs(value.terminal, original)
                        value._local()
                        run._terminal_binding = custody._first_terminal = replace(
                            original
                        )
                        with self.assertRaises(ProviderEvidenceRefused):
                            value._local()
                    else:
                        with self.assertRaises(ProviderEvidenceRefused):
                            qual.PreservedFDQualification(
                                run, artifacts, **options
                            )._capture(deadline)
                        artifact.assert_not_called()

    def test_capability_is_issued_only_after_two_distinct_custody_results(self):
        for sessions in ((b"first", b"second"), (b"same", b"same"), (b"only",)):
            with self.subTest(sessions=sessions):
                qualification = self.qualification()
                with (
                    patch.object(qualification, "_capture"),
                    patch.object(
                        qualification, "_probe", side_effect=sessions
                    ) as probe,
                    patch.object(qualification, "_current") as current,
                ):
                    if len(set(sessions)) == 2:
                        with qualification.open(deadline=monotonic() + 10) as checked:
                            self.assertIs(type(checked), qual.CheckedPreservedFD)
                            self.assertIs(checked.current(monotonic() + 2), checked)
                            current.side_effect = ValueError()
                            self.assertIsNone(checked.current(monotonic() + 2))
                            current.side_effect = None
                            self.assertIsNone(checked.current(monotonic() + 2))
                        self.assertIsNone(checked.current(monotonic() + 2))
                    else:
                        with self.assertRaises(ProviderEvidenceRefused):
                            with qualification.open(deadline=monotonic() + 10):
                                self.fail("unverified probes qualified")
                    self.assertEqual(
                        [call.args[:2] for call in probe.call_args_list],
                        list(qual._CASES),
                    )

    def test_uncertain_first_attempt_never_starts_second_or_replays(self):
        qualification = self.qualification()

        def uncertain(*_):
            qualification._started = True
            raise ProviderEvidenceRefused(qual._REFUSED)

        with (
            patch.object(qualification, "_capture"),
            patch.object(qualification, "_probe", side_effect=uncertain) as probe,
        ):
            with self.assertRaisesRegex(ProviderEvidenceRefused, "cleanup-unverified"):
                with qualification.open(deadline=monotonic() + 10):
                    self.fail("uncertain probe qualified")
            with self.assertRaises(ProviderEvidenceRefused):
                with qualification.open(deadline=monotonic() + 10):
                    self.fail("uncertain probe retried")
            self.assertEqual(probe.call_count, 1)
