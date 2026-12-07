"""Offline operator transport: real Linux peer credentials, pidfds and socket I/O."""

from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import socket
from subprocess import DEVNULL, Popen
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import operator_coordination as operator


_BOOT = Path("/proc/sys/kernel/random/boot_id").read_bytes()
_MANAGER = "http://manager." + "1" * 32 + ".localhost:54321/studio"
_LINK = _MANAGER + "#" + "A" * 43
_STAGE = (1920, 1080)
_RECTS = ((1, 10, 120, 25), (8, 60, 432, 45), (455, 72, 24, 24))
_UID = 62003
_GID = 62003
_CHILD = r"""
import os, runpy, socket, struct, sys, time
from pathlib import Path
operator = runpy.run_path(sys.argv[1])
fd, mode = int(sys.argv[2]), sys.argv[3]
uid, gid, parent = os.getuid(), os.getgid(), os.getppid()
boot = Path("/proc/sys/kernel/random/boot_id").read_bytes()
operator["_boot"].__globals__["_boot"] = lambda: boot
manager = "http://manager." + "1" * 32 + ".localhost:54321/studio"
link = manager + "#" + "A" * 43
deadline = float(sys.argv[4])
from hashlib import sha256
digest = sha256(Path(__file__).read_bytes()).hexdigest()
scope = operator["CaseScope"](
    "firefox" if mode == "wrong-case" else "brave", "primary", uid, gid,
    boot, "1" * 64, digest, "2" * 64, "3" * 64,
)
try:
    if mode in ("fork", "rights", "surplus"):
        sock = socket.socket(fileno=fd)
        frame = operator["_frame"](operator["_READY"], scope._binding())
        if mode == "fork":
            child = os.fork()
            if child == 0:
                sock.send(frame)
                os._exit(0)
            os.waitpid(child, 0)
        elif mode == "rights":
            sock.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=i", 0))])
        else:
            sock.send(frame + b"x" * 256)
        sock.recv(1)
    else:
        with operator["ExerciseOperator"](fd, scope, deadline=deadline) as client:
            assert not os.get_inheritable(fd)
            if mode == "stall":
                time.sleep(10)
            if mode == "exit":
                sys.exit(0)
            client.invitation(operator["Invitation"](link))
            if mode == "second-invitation":
                client.invitation(operator["Invitation"](link))
            if mode == "wrong-origin":
                manager = manager.replace("54321", "12345")
            review = operator["CropReview"]((1920, 1080), ((1, 10, 120, 25), (8, 60, 432, 45), (455, 72, 24, 24)))
            if mode == "extra-after-last":
                send = client._wire.send
                def extra(body):
                    send(body)
                    if body.startswith(operator["_MAGIC"] + operator["_LAST"]):
                        send(body)
                client._wire.send = extra
            client.crop(review, manager_url=manager, deadline=deadline)
            if mode == "success":
                assert client._wire.sock.fileno() == -1
except (operator["OperatorRefused"], OSError):
    sys.exit(19)
"""


def _scope(exercise, **kwargs):
    values = dict(
        browser="brave",
        owner_role="primary",
        uid=_UID,
        gid=_GID,
        boot=_BOOT,
        admission_sha256="1" * 64,
        exercise_sha256=exercise,
        launcher_sha256="2" * 64,
        store_sha256="3" * 64,
    )
    return operator.CaseScope(**(values | kwargs))


class ClosedRecords(unittest.TestCase):
    def test_invitation_is_canonical_loopback_and_has_no_secret_repr(self):
        invitation = operator.Invitation(_LINK)
        self.assertEqual(invitation.manager_url, _MANAGER)
        self.assertNotIn(_LINK, repr(invitation))
        for bad in (
            _LINK.replace("localhost", "example.invalid"),
            _LINK.replace("54321", "65536"),
            _LINK.replace("54321", "05432"),
            _LINK + "\n",
            _LINK[:-1] + "B",  # Noncanonical trailing base64 bits.
        ):
            with self.subTest(bad=bad), self.assertRaises(operator.OperatorRefused):
                operator.Invitation(bad)

    def test_only_the_current_browser_role_and_exact_rectangles_are_admitted(self):
        review = operator.CropReview(_STAGE, _RECTS)
        self.assertEqual(operator.CropReview._unpack(review._pack()), review)
        for stage, rects in (
            (_STAGE, (_RECTS[0],) * 3),
            (_STAGE, ((True, 1, 3, 3), *_RECTS[1:])),
            (_STAGE, ((1, 1, 513, 1), *_RECTS[1:])),
            (_STAGE, ((1900, 1, 30, 1), *_RECTS[1:])),
            ((32768, 1), _RECTS),
        ):
            with self.assertRaises(operator.OperatorRefused):
                operator.CropReview(stage, rects)
        for changes in (
            {"browser": "conversion-decline"},
            {"owner_role": "repeat"},
            {"browser": "firefox", "owner_role": "repeat", "slot": "repeat"},
            {"uid": 0},
        ):
            with self.assertRaises(operator.OperatorRefused):
                _scope("4" * 64, **changes)
        choices = (
            _scope("4" * 64, slot="primary"),
            _scope("4" * 64),
            _scope("4" * 64, owner_role="repeat", slot="repeat"),
        )
        self.assertEqual(len({scope._binding() for scope in choices}), len(choices))


@unittest.skipUnless(
    os.getuid() == os.geteuid() == 0 and hasattr(os, "pidfd_open"),
    "kernel cross-account tests require a root test process",
)
class KernelChannel(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(
            self.enterContext(
                TemporaryDirectory(dir="/tmp", prefix="studio-operator-test-")
            )
        )
        self.scratch.chmod(0o755)
        self.module = self.scratch / "operator.py"
        self.module.write_bytes(Path(operator.__file__).read_bytes())
        self.module.chmod(0o444)
        self.exercise = self.scratch / "exercise.py"
        self.exercise.write_text(_CHILD)
        self.exercise.chmod(0o400)
        os.chown(self.exercise, _UID, _GID)
        self.scope = _scope(sha256(self.exercise.read_bytes()).hexdigest())
        self.process = None
        self.enterContext(patch.object(operator, "_boot", return_value=_BOOT))
        # Rootless containers may lack CAP_SYS_PTRACE even in their isolated
        # user namespace. Keep kernel credentials, pidfd, status, argv, file
        # content, sessions and sockets real. Stub only inaccessible reads.
        self.enterContext(patch.object(operator, "_domain", side_effect=self.domain))
        original_stat = Path.stat

        def process_links(path, *args, **kwargs):
            try:
                return original_stat(path, *args, **kwargs)
            except PermissionError:
                if self.process is None:
                    raise
                if path == Path(f"/proc/{self.process.pid}/exe"):
                    return original_stat(Path(sys.executable).resolve(strict=True))
                if str(path) in {
                    f"/proc/{self.process.pid}/fd/{fd}" for fd in (0, 1, 2)
                }:
                    return os.stat("/dev/null")
                raise

        self.enterContext(patch.object(Path, "stat", process_links))
        self.terminal = Mock()
        self.terminal.invitation.return_value = None
        self.terminal.crop.return_value = True

    @staticmethod
    def domain(path):
        try:
            return tuple(
                operator._stamp((path / "ns" / name).stat())
                for name in operator._NAMESPACES
            )
        except PermissionError:
            return KernelChannel.domain(Path("/proc/self"))

    def launch(self, mode, *, scope=None, seconds=3, uid=_UID):
        deadline = monotonic() + seconds
        channel = self.enterContext(
            operator.OperatorCase(scope or self.scope, deadline=deadline)
        )
        with channel.loan() as fd:
            argv = (
                str(Path(sys.executable).resolve(strict=True)),
                "-I",
                "-S",
                "-B",
                str(self.exercise),
                str(self.module),
                str(fd),
                mode,
                repr(deadline),
            )
            self.process = Popen(
                argv,
                user=uid,
                group=_GID,
                extra_groups=(),
                start_new_session=True,
                pass_fds=(fd,),
                stdin=DEVNULL,
                stdout=DEVNULL,
                stderr=DEVNULL,
                env={},
            )
            self.addCleanup(self.reap, self.process)
        pidfd = os.pidfd_open(self.process.pid)
        self.addCleanup(os.close, pidfd)
        return channel, operator.ExercisePeer(
            self.process.pid, pidfd, os.getpid(), argv
        )

    @staticmethod
    def reap(process):
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=3)

    def test_exact_child_delivers_once_and_retires_before_capture(self):
        channel, peer = self.launch("success")
        self.assertTrue(channel.serve(peer, self.terminal, manager_url=_MANAGER))
        self.assertEqual(self.process.wait(timeout=3), 0)
        invitation, crop = self.terminal.mock_calls
        self.assertEqual(invitation.args, ("brave", "primary", _LINK))
        self.assertEqual(
            crop.args, ("brave", "primary_original_open_code", _STAGE, _RECTS)
        )
        self.assertLessEqual(invitation.kwargs["deadline"], channel._deadline)
        self.assertLessEqual(crop.kwargs["deadline"], channel._deadline)
        with self.assertRaises(operator.OperatorRefused):
            channel.serve(peer, self.terminal)
        with self.assertRaises(operator.OperatorRefused), channel.loan():
            self.fail("the spent channel approved another loan")

    def test_decline_is_not_a_crop_approval(self):
        channel, peer = self.launch("success")
        self.terminal.crop.return_value = False
        self.assertIs(channel.serve(peer, self.terminal), False)
        self.assertEqual(self.process.wait(timeout=3), 19)

    def test_wrong_pidfd_does_not_reach_the_terminal(self):
        channel, peer = self.launch("success")
        wrong_pidfd = os.pidfd_open(os.getpid())
        self.addCleanup(os.close, wrong_pidfd)
        with self.assertRaisesRegex(operator.OperatorRefused, "peer-unverified"):
            channel.serve(replace(peer, pidfd=wrong_pidfd), self.terminal)
        self.terminal.invitation.assert_not_called()

    def test_nonoriginal_boot_never_provides_a_loan(self):
        with self.assertRaises(operator.OperatorRefused):
            operator.OperatorCase(
                replace(self.scope, boot=b"12345678-1234-1234-1234-123456789abc\n"),
                deadline=monotonic() + 1,
            )

    def test_exercise_in_another_domain_or_uid_is_not_admitted(self):
        channel, peer = self.launch("success")
        domain = operator._domain(Path("/proc/self"))
        with (
            patch.object(
                operator,
                "_domain",
                side_effect=lambda path: (
                    (("changed", 0),) if path == Path(f"/proc/{peer.pid}") else domain
                ),
            ),
            self.assertRaisesRegex(operator.OperatorRefused, "exercise-unverified"),
        ):
            channel.serve(peer, self.terminal)
        self.reap(self.process)
        channel, peer = self.launch("success", uid=_UID + 1)
        with self.assertRaisesRegex(operator.OperatorRefused, "exercise-unverified"):
            channel.serve(peer, self.terminal)
        self.terminal.invitation.assert_not_called()

    def test_different_exercise_bytes_or_launch_argv_refuse_before_display(self):
        channel, peer = self.launch("success")
        with self.assertRaisesRegex(operator.OperatorRefused, "exercise-unverified"):
            channel.serve(replace(peer, argv=(*peer.argv[:-1], "0")), self.terminal)
        self.reap(self.process)
        channel, peer = self.launch(
            "success", scope=replace(self.scope, exercise_sha256="4" * 64)
        )
        with self.assertRaisesRegex(operator.OperatorRefused, "exercise-unverified"):
            channel.serve(peer, self.terminal)
        self.terminal.invitation.assert_not_called()

    def test_forked_sender_is_not_the_admitted_exercise(self):
        channel, peer = self.launch("fork")
        with self.assertRaises(operator.OperatorRefused):
            channel.serve(peer, self.terminal)
        self.terminal.invitation.assert_not_called()

    def test_wrong_browser_scope_or_exact_manager_binding_never_displays(self):
        for mode, manager in (
            ("wrong-case", None),
            ("success", _MANAGER.replace("54321", "12345")),
        ):
            with self.subTest(mode=mode):
                channel, peer = self.launch(mode)
                with self.assertRaises(operator.OperatorRefused):
                    channel.serve(peer, self.terminal, manager_url=manager)
                self.reap(self.process)
                self.terminal.invitation.assert_not_called()

    def test_ancillary_fds_and_oversize_frames_are_refused(self):
        for mode in ("rights", "surplus"):
            with self.subTest(mode=mode):
                channel, peer = self.launch(mode)
                before = set(os.listdir("/proc/self/fd"))
                with self.assertRaises(operator.OperatorRefused):
                    channel.serve(peer, self.terminal)
                self.process.wait(timeout=3)
                self.assertLessEqual(set(os.listdir("/proc/self/fd")), before)
                self.terminal.invitation.assert_not_called()

    def test_repeated_invitation_and_another_manager_cannot_review(self):
        for mode in ("second-invitation", "wrong-origin"):
            with self.subTest(mode=mode):
                self.terminal.reset_mock()
                channel, peer = self.launch(mode)
                with self.assertRaises(operator.OperatorRefused):
                    channel.serve(peer, self.terminal)
                self.process.wait(timeout=3)
                self.terminal.invitation.assert_called_once()
                self.terminal.crop.assert_not_called()

    def test_unsolicited_frame_after_approval_prevents_retirement(self):
        channel, peer = self.launch("extra-after-last")
        with self.assertRaises(operator.OperatorRefused):
            channel.serve(peer, self.terminal)
        self.assertEqual(self.process.wait(timeout=3), 19)
        self.terminal.crop.assert_called_once()

    def test_wait_is_bounded_and_exited_peer_never_displays(self):
        for mode, seconds in (("stall", 0.35), ("exit", 3)):
            with self.subTest(mode=mode):
                channel, peer = self.launch(mode, seconds=seconds)
                with self.assertRaises(operator.OperatorRefused):
                    channel.serve(peer, self.terminal)
                self.terminal.invitation.assert_not_called()
                self.reap(self.process)


if __name__ == "__main__":
    unittest.main()
