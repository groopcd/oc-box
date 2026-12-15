from contextlib import ExitStack, nullcontext
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from oc_box import native_preflight, studio_approval as protocol
from tools.studio_installed_fixture import conversion_approval as supervisor
from tools.studio_installed_fixture import conversion_registry_fence as registry
from tools.studio_installed_fixture import conversion_stage_egress as egress


@skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "Linux pidfds")
class WireTests(TestCase):
    def test_startup_validates_both_addresses_before_first_review(self):
        current = (os.getpid(), os.getuid(), os.getgid())
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right, ThreadPoolExecutor(max_workers=1) as worker:
            right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            sender = protocol.Wire(
                left, peer=current, pidfd=self.pidfd, ready_sender=True
            )
            boot = b"b" * 16
            with self.assertRaises(protocol.Unverified):
                protocol.Wire(left, peer=current, pidfd=self.pidfd)
            future = worker.submit(sender.server_start, boot, self.until)
            owner = protocol.Wire(
                right, peer=current, pidfd=self.pidfd, starting_owner=True
            )
            self.assertEqual(owner.client_start(boot, self.until), self.until)
            self.assertEqual(future.result(timeout=2), self.until)
            owner.send(b"B", self.until)
            self.assertEqual(sender.receive(1, self.until), b"B")

    def setUp(self):
        files = ExitStack()
        self.addCleanup(files.close)
        self.left, self.right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        files.enter_context(self.left)
        files.enter_context(self.right)
        self.left.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        self.pidfd = os.pidfd_open(os.getpid())
        files.callback(os.close, self.pidfd)
        self.wire = protocol.Wire(
            self.left, peer=(os.getpid(), os.getuid(), os.getgid()), pidfd=self.pidfd
        )
        self.until = protocol.monotonic_ns() + 3 * protocol.SECOND

    def test_borrowed_socket_cannot_speak_for_the_pinned_process(self):
        child = subprocess.run(
            [
                sys.executable,
                "-c",
                "import os, sys; os.write(int(sys.argv[1]), b'K')",
                str(self.right.fileno()),
            ],
            pass_fds=(self.right.fileno(),),
            capture_output=True,
            timeout=2,
            check=True,
        )
        self.assertEqual(child.returncode, 0)
        with self.assertRaises(protocol.Unverified):
            self.wire.receive(1, self.until)
        self.right.send(b"K")
        self.assertEqual(self.wire.receive(1, self.until), b"K")

    def test_extra_rights_and_oversize_frames_are_refused_without_fd_leaks(self):
        before = set(os.listdir("/proc/self/fd"))
        self.right.sendmsg(
            [b"K"],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, protocol._FD.pack(self.pidfd))],
        )
        with self.assertRaises(protocol.Unverified):
            self.wire.receive(1, self.until)
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)
        self.right.send(b"KK")
        with self.assertRaises(protocol.Unverified):
            self.wire.receive(1, self.until)

    def test_eof_is_not_an_empty_frame_or_a_late_confirmation(self):
        self.right.send(b"")
        with self.assertRaises(protocol.Unverified):
            self.wire.receive(0, self.until)
        self.right.shutdown(socket.SHUT_WR)
        with self.assertRaises(protocol.Unverified):
            self.wire.receive(0, protocol.monotonic_ns())
        self.assertEqual(self.wire.receive(0, self.until), b"")


class FixtureExchangeTests(TestCase):
    def test_live_entry_refuses_before_opening_the_unqualified_channel(self):
        endpoint = Mock()
        with self.assertRaisesRegex(
            registry.FenceUnverified, "^conversion-registry-egress-proof-unavailable$"
        ):
            supervisor.serve(
                endpoint,
                owner=None,
                uid=1,
                gid=1,
                target=None,
                boot=None,
                deadline_ns=0,
                podman_elf=None,
                pasta_elf=None,
                store=(),
                storage=None,
                recheck_review=None,
                arm_stage=None,
            )
        self.assertFalse(endpoint.mock_calls)

    def test_review_requires_original_subject_boot_and_earliest_cutoff(self):
        boot = bytes(range(16))
        owner = object()
        target = supervisor.StoppedLegacy(
            ("a" * 32, "/fixture/project", "container", "home", "volume"),
            "b" * 64,
            "c" * 64,
            (),
            (),
            "started",
            "finished",
        )
        elf, storage, store = (1, 2), ("storage", (3, 4)), (("/fixture/store", 1, 2),)
        digest = protocol.review_digest(
            target.identity[0],
            target.project,
            target.original_id,
            target.image,
            target.started_at,
            target.finished_at,
            elf,
            store,
            storage,
        )
        outer = protocol.monotonic_ns() + 5 * protocol.SECOND
        offered = outer - protocol.SECOND
        for claim, observed_boot, accepted in (
            (digest, boot, target),
            (bytes(32), boot, target),
            (digest, bytes(16), target),
            (digest, boot, replace(target, finished_at="changed")),
        ):
            with self.subTest(
                digest=claim == digest,
                boot=observed_boot == boot,
                accepted=accepted == target,
            ):
                request = Mock()
                request.receive.return_value = b"B" + protocol._REVIEW.pack(
                    observed_boot, claim, offered
                )
                arguments = dict(
                    owner=owner,
                    target=target,
                    boot=boot,
                    outer_cutoff=outer,
                    elf=elf,
                    store=store,
                    storage=storage,
                    recheck=lambda *a, **kw: accepted,
                )
                with patch.object(protocol, "boot_identity", return_value=boot):
                    if (claim, observed_boot, accepted) == (digest, boot, target):
                        self.assertEqual(
                            supervisor._review(request, **arguments), offered
                        )
                        request.send.assert_called_once_with(
                            b"S" + protocol._REVIEW.pack(boot, digest, offered), offered
                        )
                    else:
                        with self.assertRaises(protocol.Unverified):
                            supervisor._review(request, **arguments)
                        request.send.assert_not_called()

    def test_stage_requires_exact_image_command_cutoff_and_both_denial_observations(
        self,
    ):
        architecture = os.uname().machine
        if architecture not in native_preflight.STAGE_IMAGES:
            self.skipTest("dedicated native preflight architecture unavailable")
        for refusal in (
            None,
            "wrong command",
            "established",
            "new",
            "reap",
            "probe",
            "cleanup",
            "arm lifecycle",
        ):
            with self.subTest(refusal=refusal):
                boot = b"b" * 16
                until = protocol.monotonic_ns() + 4 * protocol.SECOND
                store = [
                    (Path("/fixture") / root, 1, 2)
                    for root in ("graph", "run", "volume")
                ]
                roots = tuple(
                    "--" + flag + "=" + str(row[0])
                    for flag, row in zip(("root", "runroot", "volumepath"), store)
                )
                scope = egress.Stage(
                    "c" * 64,
                    10,
                    Path("/tmp/oc-box-native-preflight-abcdefgh"),
                    Path("/fixture/run"),
                    Path(
                        "/fixture/run/netns/netns-01234567-89ab-cdef-0123-456789abcdef"
                    ),
                    hashlib.sha256(b"production-script").hexdigest(),
                    Path("/usr/bin/podman"),
                    Path("/usr/bin/pasta"),
                    egress._DebianPastaProfile(()),
                    ("/proc/5/fd/7", "--remote=false", *roots),
                )
                attach = tuple(map(os.fsdecode, scope._commands()[0]))
                create = (*attach[:5], "create", "production-script", "2.4.1")
                reference = native_preflight.STAGE_IMAGES[architecture]
                image = "d" * 64
                request = protocol.StageRequest(
                    "e" * 32,
                    scope.container_id,
                    protocol.stage_digest(reference, image, create, attach),
                    until,
                )
                with ExitStack() as files:
                    socket_wire = Mock()
                    frame = request.pack()
                    probe = b"P" + frame + b"p" * 32
                    socket_wire.receive.side_effect = [
                        b"A" + frame,
                        b"R" + frame,
                        b"Q" + frame,
                        probe,
                        b"",
                    ]
                    fd = files.enter_context(open(__file__, "rb")).fileno()
                    owner = egress.HeldProcess(5, fd)
                    fence = registry._Fence(
                        files,
                        "ocbox-studio-pasta-" + "f" * 32,
                        fd,
                        0,
                        0,
                        0,
                        until,
                        None,
                        None,
                    )
                    binding = egress._Binding(
                        scope, owner, owner, owner, owner, fd, fd, fd, fd, fd
                    )
                    events = Mock()
                    events.reap.return_value = SimpleNamespace(
                        si_code=os.CLD_EXITED, si_status=int(refusal == "reap")
                    )
                    events.removed.return_value = True
                    events.established.return_value = refusal != "established"
                    events.new.return_value = refusal != "new"
                    events.probe_removed.return_value = refusal != "probe"
                    if refusal == "cleanup":
                        events.finish.side_effect = protocol.Unverified()
                    if refusal == "arm lifecycle":
                        events.arm_lifecycle.side_effect = protocol.Unverified()
                    fence.verify_denied = events.verify_denied
                    fence.close = events.close
                    fence.reap_guardian = events.reap
                    fence.withdraw_live = events.withdraw
                    fence._guardian = Mock()
                    fence._active_binding = binding
                    files.enter_context(
                        patch.object(egress._Binding, "require_stage_exit", events.exit)
                    )
                    files.enter_context(
                        patch.object(egress._Binding, "recheck", events.live)
                    )
                    files.enter_context(
                        patch.object(
                            supervisor.select,
                            "select",
                            return_value=([socket_wire.endpoint], [], []),
                        )
                    )
                    files.enter_context(
                        patch.object(protocol, "boot_identity", return_value=boot)
                    )
                    armed = supervisor.ArmedStage(
                        reference,
                        image,
                        (*create[:-2], "different", "2.4.1")
                        if refusal == "wrong command"
                        else create,
                        attach,
                        fence,
                        lambda **_: nullcontext(binding),
                        events.removed,
                        events.established,
                        events.new,
                        events.release,
                        events.probe_removed,
                        events.finish,
                    )
                    args = dict(
                        boot=boot,
                        owner=owner,
                        cutoff=until,
                        debian=scope._debian_pasta,
                        store=store,
                        arm_stage=lambda *a, **kw: nullcontext(armed),
                        before_continue=events.arm_lifecycle,
                    )
                    if refusal is None:
                        supervisor._stage(socket_wire, **args)
                        self.assertEqual(
                            [
                                call.args[0][:1]
                                for call in socket_wire.send.call_args_list
                            ],
                            [b"T", b"K", b"G", b"q", b"F"],
                        )
                        self.assertEqual(
                            [call[0] for call in events.mock_calls][:19],
                            [
                                "verify_denied",
                                "live",
                                "withdraw",
                                "established",
                                "new",
                                "live",
                                "close",
                                "reap",
                                "verify_denied",
                                "release",
                                "exit",
                                "removed",
                                "verify_denied",
                                "verify_denied",
                                "verify_denied",
                                "probe_removed",
                                "verify_denied",
                                "finish",
                                "arm_lifecycle",
                            ],
                        )
                    else:
                        with self.assertRaises(protocol.Unverified):
                            supervisor._stage(socket_wire, **args)
                        self.assertEqual(
                            socket_wire.send.call_count,
                            {
                                "wrong command": 0,
                                "probe": 4,
                                "cleanup": 4,
                                "arm lifecycle": 4,
                            }.get(refusal, 1),
                        )
                        events.close.assert_called()
                        events.reap.assert_called()
