"""Fixture bootstrap coverage with real local pipes and no network/engine."""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
import errno
import os
from pathlib import Path
import select
import subprocess
import sys
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, PropertyMock, patch

from studio_guest_provider_driver import _COMPLETE, _READY
from tools.studio_installed_fixture import native_send_witness as native
from tools.studio_installed_fixture import provider_bootstrap as bootstrap
from tools.studio_installed_fixture import provider_exec_fd as fdwire
from tools.studio_installed_fixture import provider_guest_process as process
from tools.studio_installed_fixture import provider_receipts as receipts
from tools.studio_installed_fixture import provider_role_wire as wire


_FIXTURES = Path(__file__).resolve().parents[1] / "tools/studio_installed_fixture"
_SOURCES = bootstrap.ProviderSources(
    Path(__file__).with_name("studio_fixture_provider.py").read_bytes(),
    (_FIXTURES / "provider_role_wire.py").read_bytes(),
    (_FIXTURES / "provider_role_child.py").read_bytes(),
)
_ROOT = wire.legacy.GUEST_SESSION
_CHAT = native._attempt(
    "primary", "chat", (wire.legacy.SEND_TEXT, wire.legacy.REPLY_TEXT)
)
_ORIGINAL_SCOPE = wire.profile("primary_original_open_code")
_ORIGINAL = native._attempt(
    _ORIGINAL_SCOPE.role,
    "original_open_code",
    (_ORIGINAL_SCOPE.transcript[-1][1], _ORIGINAL_SCOPE.reply),
)
_IMAGE = "5" * 64


class SourceCases(unittest.TestCase):
    def test_command_is_fixed_to_each_role_and_independently_pinned_bytes(self):
        for role in ("primary", _ORIGINAL.role, "repeat"):
            with self.subTest(role=role):
                command = _SOURCES.command(role)
                self.assertEqual(
                    command[:-1], ("/usr/bin/python3", "-I", "-S", "-B", "-c")
                )
                self.assertNotEqual(command, _SOURCES.command(role))
                compile(command[-1], "<bootstrap>", "exec")
        for name in ("legacy", "wire", "child"):
            with (
                self.subTest(donor=name),
                self.assertRaisesRegex(
                    receipts.ProviderEvidenceRefused, "bootstrap-unverified"
                ),
            ):
                replace(_SOURCES, **{name: getattr(_SOURCES, name) + b"\n"}).command(
                    _ORIGINAL.role
                )
        with self.assertRaises(wire.RoleWireRefused):
            _SOURCES.command("other")

    def test_guest_loader_refuses_changed_bytes_or_environment_without_output(self):
        command = _SOURCES.command(_ORIGINAL.role)
        changed = command[-1].replace(
            repr(_SOURCES.legacy), repr(_SOURCES.legacy + b"\n"), 1
        )
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
        for argv, environment in (
            (command[:-1] + (changed,), env),
            (command, env | {"SYNTHETIC_UNEXPECTED": "1"}),
        ):
            result = subprocess.run(
                (sys.executable, *argv[1:]),
                cwd="/",
                env=environment,
                input=b"",
                capture_output=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(
                (result.returncode, result.stdout, result.stderr), (1, b"", b"")
            )


class SerialCases(unittest.TestCase):
    def setUp(self):
        self.identity = receipts.GuestOwnerIdentity(
            "1" * 32,
            "2" * 32,
            "3" * 64,
            "synthetic-start",
            "http://127.0.0.1:42",
            32,
            "2.4.1",
        )
        self.review = bootstrap.NativeSendReview(_ROOT, "fixture", wire.legacy.MODEL)
        self.info = {
            "Id": self.identity.container_id,
            "Image": "sha256:" + _IMAGE,
            "State": {
                "StartedAt": self.identity.started_at,
                "Status": "running",
                "Running": True,
                "Paused": False,
                "Restarting": False,
                "Pid": 37,
            },
            "HostConfig": {
                "NetworkMode": "none",
                "PublishAllPorts": False,
                "PortBindings": {},
                "Privileged": False,
            },
            "NetworkSettings": {"Ports": {}},
            "OCIRuntime": "crun",
        }
        cwd = Path("/synthetic")
        self.engine = (f"/proc/{os.getpid()}/fd/44", "--remote=false")
        producer = SimpleNamespace(
            _path=cwd,
            _box=object(),
            _baseline="c" * 64,
            _engine=object.__new__(bootstrap._EnginePin),
            _plan=SimpleNamespace(engine_environment=(("PATH", "/synthetic"),)),
            _active=Mock(return_value=self.identity),
        )
        self.custody = object.__new__(bootstrap.Custody)
        self.custody._fixture = None
        self.custody._terminal_uncertain = False
        self.custody._held = SimpleNamespace(
            _scope=SimpleNamespace(cwd=str(cwd)),
            _approved_init=bootstrap.passive.CatatonitInit((), "7" * 64),
        )
        owner = bootstrap.HeldResidentOwner(
            SimpleNamespace(identity=self.identity),
            SimpleNamespace(check_live_borrow=Mock()),
            self.custody,
            producer,
        )
        self.run = bootstrap._ForegroundLaunch(
            owner,
            self.identity,
            (),
            workspace_only=True,
            send_only_chat=True,
        )
        self.terminal = self.run._terminal_binding = self.custody._first_terminal = (
            bootstrap._TerminalBinding(
                bootstrap._TerminalPin(self.run, _ROOT),
                bootstrap.terminal.NativeTerminal(
                    self.identity, _ROOT, "pty_original", str(cwd), 38
                ),
            )
        )
        self.witness = object.__new__(native.PreparedSendWitness)
        self.witness._root, self.witness._plan = _ROOT, (_CHAT, _ORIGINAL)
        self.witness._live = lambda: True
        self.witness._run = self.run
        self.witness._lease = SimpleNamespace(identity=self.identity)
        self.witness.verify_send = Mock(return_value=True)
        self.witness._busy = False
        self.witness._receipts = {}
        self.series = receipts.ProviderSequence(
            self.witness, browser="brave", admission_sha256="a" * 64
        )
        self.profile = Mock(
            return_value=bootstrap.CheckedFixtureProvider(
                self.identity,
                self.review,
                self.terminal,
                bootstrap._ENDPOINT,
                True,
                True,
            )
        )
        self.resolver = Mock(return_value=91)
        self.guest = Mock()
        self.guest.reaped.return_value = (91, (2, 31))
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(
            patch.object(bootstrap._EnginePin, "__call__", return_value=self.engine)
        )
        stack.enter_context(
            patch.object(
                bootstrap.HeldResidentOwner,
                "_control_withheld",
                return_value=True,
            )
        )
        stack.enter_context(
            patch.object(
                bootstrap.HeldResidentOwner,
                "native_send_review",
                new_callable=PropertyMock,
                return_value=self.review,
            )
        )
        stack.enter_context(
            patch.object(
                bootstrap.web_named_protocol, "_inspect_one", return_value=self.info
            )
        )
        stack.enter_context(
            patch.object(
                bootstrap.passive,
                "_Init",
                return_value=SimpleNamespace(_pid=37, current=Mock()),
            )
        )
        stack.enter_context(
            patch.object(
                bootstrap.workspace_control,
                "admission",
                side_effect=lambda *a, **k: nullcontext(),
            )
        )
        stack.enter_context(
            patch.object(bootstrap.workspace_control, "unchanged", return_value=True)
        )

    def attempt(self, role, **overrides):
        options = {
            "sources": _SOURCES,
            "image_id": _IMAGE,
            "deadline": monotonic() + 10,
            "observe_profile": self.profile,
            "resolve_guest_pid": self.resolver,
        }
        return bootstrap.ProviderBootstrap(
            self.series.reserve(role), **(options | overrides)
        )

    def mark_native_completed(self, attempt):
        # Native witness is deliberately a double; the pipe and wait are real.
        plan = attempt._slot.plan
        turn = native._Turn(
            receipts._digest_text(plan.root),
            "e" * 64,
            "f" * 64,
            receipts._digest_text(plan.transcript[-1][1]),
            receipts._digest_text(plan.reply),
        )
        self.witness._receipts[plan.role] = (
            native.NativeReceipt(plan.role, "e" * 64, turn),
            None,
            None,
        )

    def pipe_child(self, attempt):
        plan = attempt._slot.plan
        ready, result = _READY, _COMPLETE
        if not plan._v1_matches():
            scope = wire.profile(plan.role)
            ready = wire.ready_frame(scope)
            result = wire.result_frame(
                scope,
                plan._request_digest(plan.transcript),
                receipts._digest_text(plan.reply),
            )
        code = (
            "import os, sys\n"
            f"os.write(1, {ready!r})\n"
            "if sys.stdin.buffer.read(8) != b'FINISH\\n': raise SystemExit(1)\n"
            f"os.write(1, {result!r})\n"
        )
        child = subprocess.Popen(
            (sys.executable, "-I", "-S", "-B", "-c", code),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )
        self.addCleanup(child.wait, timeout=3)
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.stdin.close)
        return child

    def test_missing_guest_pid_capability_refuses_before_spawn_and_cannot_retry(self):
        attempt = self.attempt("primary", resolve_guest_pid=None)
        with (
            patch.object(bootstrap, "Popen") as spawn,
            self.assertRaisesRegex(
                receipts.ProviderEvidenceRefused, "guest-pid-binding-unavailable"
            ),
        ):
            with attempt.open():
                self.fail("missing guest PID must refuse")
        spawn.assert_not_called()
        self.assertFalse(attempt.cleanup_confirmed)
        with self.assertRaisesRegex(
            receipts.ProviderEvidenceRefused, "order-unverified"
        ):
            self.series.reserve("primary")

    def assert_refuses_before_spawn(self, category):
        attempt = self.attempt("primary")
        with (
            patch.object(bootstrap, "Popen") as spawn,
            self.assertRaisesRegex(receipts.ProviderEvidenceRefused, category),
        ):
            with attempt.open():
                self.fail("an unverified run must refuse")
        spawn.assert_not_called()

    def preserved_fd(self):
        current = Mock()
        approval = fdwire.CheckedPreservedFD(
            self.identity, self.run.owner._producer._engine, current
        )
        current.return_value = approval
        return approval

    def test_preserved_fd_requires_exact_admitted_capability_and_crun(self):
        self.info["OCIRuntime"] = "runc"
        attempt = self.attempt(
            "primary", resolve_guest_pid=None, preserved_fd=self.preserved_fd()
        )
        with (
            patch.object(bootstrap, "Popen") as spawn,
            self.assertRaisesRegex(
                receipts.ProviderEvidenceRefused, "guest-pid-binding-unavailable"
            ),
        ):
            with attempt.open():
                self.fail("unreviewed OCI runtime was admitted")
        spawn.assert_not_called()
        self.resolver.assert_not_called()

    def test_expired_preservation_qualification_does_not_fall_back(self):
        approval = self.preserved_fd()
        approval.current.return_value = None
        attempt = self.attempt("primary", resolve_guest_pid=None, preserved_fd=approval)
        with (
            patch.object(bootstrap, "Popen") as spawn,
            self.assertRaisesRegex(
                receipts.ProviderEvidenceRefused, "guest-pid-binding-unavailable"
            ),
        ):
            with attempt.open():
                self.fail("expired qualification was admitted")
        spawn.assert_not_called()
        self.resolver.assert_not_called()

    def test_unsupported_kernel_socket_capability_refuses_before_spawn(self):
        attempt = self.attempt(
            "primary", resolve_guest_pid=None, preserved_fd=self.preserved_fd()
        )
        with (
            patch.object(bootstrap, "Popen") as spawn,
            patch.object(
                bootstrap, "CredentialHandoff", side_effect=OSError(errno.ENOPROTOOPT)
            ),
            self.assertRaisesRegex(
                receipts.ProviderEvidenceRefused, "guest-pid-binding-unavailable"
            ),
        ):
            with attempt.open():
                self.fail("unsupported credential mechanism was admitted")
        spawn.assert_not_called()
        self.resolver.assert_not_called()

    def test_preserved_fd_launch_passes_only_the_original_private_endpoint(self):
        try:
            with fdwire.CredentialHandoff("primary"):
                pass
        except OSError as error:
            if error.errno in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
                self.skipTest("kernel does not support SO_PASSPIDFD")
            raise
        attempt = self.attempt(
            "primary", resolve_guest_pid=None, preserved_fd=self.preserved_fd()
        )
        child = self.pipe_child(attempt)
        opened = []

        def direct_spawn(argv, **kwargs):
            (fd,) = kwargs["pass_fds"]
            self.assertFalse(os.get_inheritable(fd))
            self.assertEqual(
                argv[:10],
                (
                    *self.engine,
                    "exec",
                    "-i",
                    "--detach-keys=",
                    "--privileged=false",
                    f"--preserve-fd={fd}",
                    "--workdir",
                    "/",
                    self.identity.container_id,
                ),
            )
            opened.append(fd)
            return child  # A local pipe child; no Podman process is launched.

        def missing_binding(argv, handoff, until):
            self.assertEqual(opened, [handoff.fd])
            self.assertEqual(handoff._guest.fileno(), -1)
            self.assertIn(f"startup = ({handoff.fd}, {handoff.hello!r})", argv[-1])
            raise receipts.ProviderEvidenceRefused(bootstrap._UNBOUND)

        with (
            patch.object(bootstrap, "Popen", side_effect=direct_spawn) as spawn,
            patch.object(attempt, "_bind_guest", side_effect=missing_binding),
            self.assertRaisesRegex(
                receipts.ProviderEvidenceRefused, "guest-pid-binding-unavailable"
            ),
        ):
            with attempt.open():
                self.fail("missing launch binding granted readiness")
        spawn.assert_called_once()
        self.resolver.assert_not_called()
        self.assertTrue(attempt._driver.cleanup_confirmed)
        self.assertFalse(attempt.cleanup_confirmed)
        self.assertEqual(self.series._receipts, [])

    def test_old_fixture_arm_refuses_before_spawn(self):
        self.custody._fixture = object()
        self.assert_refuses_before_spawn("bootstrap-unverified")

    def test_pin_only_refuses_before_profile_read_or_spawn(self):
        self.run._terminal_binding = None
        self.custody._first_terminal = self.terminal.pin
        self.assert_refuses_before_spawn("bootstrap-unverified")
        self.profile.assert_not_called()

    def test_reconstructed_terminal_binding_refuses_before_spawn(self):
        self.run._terminal_binding = replace(self.terminal)
        self.assert_refuses_before_spawn("bootstrap-unverified")

    def test_exact_terminal_types_root_and_pid_are_required(self):
        created = self.terminal.created
        for label, bound in (
            (
                "different foreground",
                replace(
                    self.terminal, pin=replace(self.terminal.pin, foreground=object())
                ),
            ),
            (
                "wrong root",
                replace(
                    self.terminal, created=replace(created, session_id="ses_other")
                ),
            ),
            (
                "wrong directory",
                replace(self.terminal, created=replace(created, directory="/another")),
            ),
            (
                "wrong owner",
                replace(self.terminal, created=replace(created, identity=object())),
            ),
            (
                "unknown id",
                replace(self.terminal, created=replace(created, pty_id="unknown")),
            ),
            (
                "unknown pid",
                replace(self.terminal, created=replace(created, pty_pid=None)),
            ),
            (
                "non-integer pid",
                replace(self.terminal, created=replace(created, pty_pid=True)),
            ),
            (
                "native server pid",
                replace(
                    self.terminal,
                    created=replace(created, pty_pid=self.identity.native_pid),
                ),
            ),
            ("not a NativeTerminal", replace(self.terminal, created=object())),
        ):
            with self.subTest(label=label):
                self.run._terminal_binding = self.custody._first_terminal = bound
                self.assertIsNone(
                    bootstrap._bound_terminal(
                        self.run, self.custody, self.identity, _ROOT
                    )
                )

    def test_terminal_replaced_during_profile_check_cannot_start(self):
        def changed(identity, deadline):
            replacement = replace(self.terminal, created=replace(self.terminal.created))
            self.run._terminal_binding = self.custody._first_terminal = replacement
            return self.profile.return_value

        self.profile.side_effect = changed
        self.assert_refuses_before_spawn("effective-profile-unverified")
        with self.assertRaisesRegex(
            receipts.ProviderEvidenceRefused, "order-unverified"
        ):
            self.series.reserve("primary")

    def test_profile_receipt_must_carry_the_original_bound_terminal(self):
        self.profile.return_value = replace(
            self.profile.return_value, terminal=replace(self.terminal)
        )
        self.assert_refuses_before_spawn("effective-profile-unverified")

    def test_published_port_refuses_before_spawn(self):
        self.info["HostConfig"]["PortBindings"] = {"synthetic": [{}]}
        self.assert_refuses_before_spawn("bootstrap-unverified")

    def test_effective_profile_mismatch_refuses_before_spawn(self):
        self.profile.return_value = replace(
            self.profile.return_value, endpoint="http://127.0.0.1:42"
        )
        self.assert_refuses_before_spawn("effective-profile-unverified")

    def test_original_bootstrap_rejects_the_local_transport_as_the_guest_pid(self):
        attempt = self.attempt("primary")
        child = self.pipe_child(attempt)
        self.resolver.return_value = child.pid
        with (
            patch.object(bootstrap, "Popen", return_value=child) as spawn,
            self.assertRaisesRegex(
                receipts.ProviderEvidenceRefused, "guest-pid-binding-unavailable"
            ),
        ):
            with attempt.open():
                self.fail("local Podman transport would not be the guest PID")
        spawn.assert_called_once()
        self.assertTrue(attempt._driver.cleanup_confirmed)
        self.assertFalse(attempt.cleanup_confirmed)
        self.assertEqual(child.returncode, 1)
        self.assertEqual(self.series._receipts, [])

    def test_two_slots_advance_only_after_exact_local_wait_and_guest_reap(self):
        for role in ("primary", _ORIGINAL.role):
            with self.subTest(role=role):
                attempt = self.attempt(role)
                child = self.pipe_child(attempt)
                with (
                    patch.object(bootstrap, "Popen", return_value=child) as spawn,
                    patch.object(bootstrap, "GuestProcess", return_value=self.guest),
                ):
                    with attempt.open() as running:
                        self.mark_native_completed(attempt)
                        previous = list(self.series._receipts)
                        result = running.finish()
                        self.assertEqual(result.role, role)
                        self.assertEqual(self.series._receipts, previous)
                        self.assertTrue(attempt.cleanup_confirmed)
                    self.assertIs(self.series._receipts[-1], result)
                (argv,), kwargs = spawn.call_args
                self.assertEqual(
                    argv[:8],
                    (
                        *self.engine,
                        "exec",
                        "-i",
                        "--workdir",
                        "/",
                        self.identity.container_id,
                        "/usr/bin/env",
                    ),
                )
                self.assertEqual(
                    argv[8:11], ("-i", "PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8")
                )
                self.assertEqual(kwargs["env"], {"PATH": "/synthetic"})
                self.assertIs(kwargs["shell"], False)
                self.assertEqual(child.returncode, 0)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(child.pid, os.WNOHANG)
        self.assertEqual(self.guest.reaped.call_count, 2)
        self.assertNotEqual(*(row.digest for row in self.series._receipts))

    def test_local_exit_without_verified_guest_reap_cannot_commit_or_retry(self):
        attempt = self.attempt("primary")
        child = self.pipe_child(attempt)
        self.guest.reaped.side_effect = receipts.ProviderEvidenceRefused(
            process._UNREAPED
        )
        with (
            patch.object(bootstrap, "Popen", return_value=child),
            patch.object(bootstrap, "GuestProcess", return_value=self.guest),
            self.assertRaisesRegex(
                receipts.ProviderEvidenceRefused, "guest-reap-unverified"
            ),
        ):
            with attempt.open() as running:
                self.mark_native_completed(attempt)
                running.finish()
        self.assertTrue(attempt._driver.cleanup_confirmed)
        self.assertFalse(attempt.cleanup_confirmed)
        self.guest.reaped.assert_called_once()
        self.assertEqual(self.series._receipts, [])
        with self.assertRaises(receipts.ProviderEvidenceRefused):
            self.series.reserve(_ORIGINAL.role)


@unittest.skipUnless(hasattr(os, "pidfd_open"), "Linux pidfd required")
class KernelReapCases(unittest.TestCase):
    def test_pidfd_exit_is_not_positive_reap_until_exact_child_is_waited(self):
        with (
            subprocess.Popen(
                (sys.executable, "-I", "-S", "-B", "-c", "import os; os.read(0, 1)"),
                stdin=subprocess.PIPE,
            ) as child,
            ExitStack() as stack,
        ):
            hold = object.__new__(process.GuestProcess)
            hold._pid = child.pid
            hold._proc = os.open("/proc", process._PROC_DIR)
            stack.callback(os.close, hold._proc)
            hold._fd = os.pidfd_open(child.pid)
            stack.callback(os.close, hold._fd)
            hold._stamp = process._stamp(os.fstat(hold._fd))
            hold._poller = select.poll()
            hold._poller.register(hold._fd, select.POLLIN)
            hold.live()
            child.stdin.close()
            self.assertTrue(hold._poller.poll(3000))
            self.assertEqual(hold._seen_pid(), child.pid)
            with self.assertRaisesRegex(
                receipts.ProviderEvidenceRefused, "guest-reap-unverified"
            ):
                hold.reaped(monotonic() + 0.05)
            self.assertEqual(child.wait(timeout=3), 0)
            self.assertEqual(hold.reaped(monotonic() + 1), (child.pid, hold._stamp))

    def test_stat_in_root_resolves_absolute_and_relative_symlinks_inside_root(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            fake_proc = Path(tmp)
            root = fake_proc / "root"
            (root / "usr/bin").mkdir(parents=True)
            (root / "usr/local/bin").mkdir(parents=True)
            real = root / "usr/local/bin/python3.13"
            real.write_bytes(b"\x7fELF")
            (root / "usr/local/bin/python3").symlink_to("python3.13")
            (root / "usr/bin/python3").symlink_to("/usr/local/bin/python3")
            (root / "usr/bin/loop").symlink_to("/usr/bin/loop")
            fd = os.open(fake_proc, process._PROC_DIR)
            try:
                resolved = process._stat_in_root(fd, "/usr/bin/python3")
                self.assertTrue(os.path.samestat(resolved, os.stat(real)))
                with self.assertRaises(receipts.ProviderEvidenceRefused):
                    process._stat_in_root(fd, "/usr/bin/loop")
            finally:
                os.close(fd)


class SiblingProviderCases(unittest.TestCase):
    def test_sibling_command_compiles_for_all_roles_and_verifies_pins(self):
        for role in ("primary", _ORIGINAL.role, "repeat"):
            with self.subTest(role=role):
                command = _SOURCES.sibling_command(
                    role, sibling_pid=4242, native_guest_pid=2
                )
                self.assertEqual(
                    command[:-1], ("/usr/bin/python3", "-I", "-S", "-B", "-c")
                )
                compile(command[-1], "<sibling-provider>", "exec")
        with self.assertRaises(receipts.ProviderEvidenceRefused):
            _SOURCES.sibling_command("primary", sibling_pid=1, native_guest_pid=2)

    def test_verify_native_tcp_peer_admits_owner_pid_and_refuses_non_owner_pid(self):
        import socket as sockmod

        with sockmod.socket(sockmod.AF_INET, sockmod.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            listen_port = srv.getsockname()[1]
            srv.listen(2)
            with sockmod.socket(sockmod.AF_INET, sockmod.SOCK_STREAM) as cli:
                cli.connect(("127.0.0.1", listen_port))
                peer, addr = srv.accept()
                with peer:
                    self.assertTrue(
                        bootstrap.verify_native_tcp_peer(
                            os.getpid(), addr[1], listen_port
                        )
                    )
                    # A forked child that does NOT own cli's socket must be refused.
                    r_fd, w_fd = os.pipe2(os.O_CLOEXEC)
                    ready_r, ready_w = os.pipe2(os.O_CLOEXEC)
                    other = os.fork()
                    if other == 0:
                        os.close(w_fd)
                        os.close(ready_r)
                        cli.close()
                        srv.close()
                        peer.close()
                        os.write(ready_w, b"1")
                        os.close(ready_w)
                        os.read(r_fd, 1)
                        os._exit(0)
                    os.close(r_fd)
                    os.close(ready_w)
                    try:
                        self.assertEqual(os.read(ready_r, 1), b"1")
                        with self.assertRaises(receipts.ProviderEvidenceRefused):
                            bootstrap.verify_native_tcp_peer(
                                other, addr[1], listen_port
                            )
                    finally:
                        os.close(ready_r)
                        os.write(w_fd, b"x")
                        os.close(w_fd)
                        os.waitpid(other, 0)
