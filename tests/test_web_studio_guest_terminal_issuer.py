"""Unit tests for the protected Studio Terminal issuer and carrier wiring."""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
import os
from pathlib import Path
import pickle
import socket
import subprocess
import tempfile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import web_studio_guest_durable_fence as fence
from oc_box import web_studio_guest_native_host as host
from oc_box import web_studio_guest_passive_stop as passive_stop
from oc_box import web_studio_guest_prepared_carrier as prepared_carrier
from oc_box import web_studio_guest_prepared_profile as prepared
from oc_box import web_studio_guest_prepared_terminal as placed_terminal
from oc_box import web_studio_guest_prepared_wire as prepared_wire
from oc_box import web_studio_guest_resident_producer as producer
from oc_box import web_studio_guest_terminal_issuer as issuer
from oc_box import web_studio_guest_terminal_loan as terminal_loan
from oc_box import web_studio_guest_terminal_oci as oci
from oc_box import web_studio_guest_terminal_oci_load as oci_load


def _sample_measured():
    obs = oci_load.ObservedCrunSeccompInstall(
        container_id="a" * 64,
        boot_id=b"b" * 16,
        task_pid=4321,
        task_start_ticks=98765,
        crun_sha256=oci_load._NATIVE_DIGESTS[1],
        kernel_image_sha256=oci_load._KERNEL_IMAGE_SHA256,
        filter_sha256="d" * 64,
        successful=oci_load.CrunSeccompCall(1, 4, 0),
    )
    return oci_load.MeasuredCrunRuntime(
        container_id="a" * 64,
        boot_id=b"b" * 16,
        init_pid=4321,
        init_start_ticks=98765,
        bundle="/run/user/1000/containers/bundle",
        cgroup="/user.slice/libpod-" + "a" * 64 + ".scope",
        profile_sha256="c" * 64,
        installed_filter=obs,
        native_digests=oci_load._NATIVE_DIGESTS,
        active_lsms=("capability", "yama", "apparmor"),
        privileged=False,
        runtime_overrides=(),
    )


class TerminalIssuerTests(unittest.TestCase):
    def test_confirmed_oci_state_is_single_use_and_non_serializable(self):
        token = oci_load._ConfirmedOCIState(("capability",), (9, 3))
        with self.assertRaises(oci.TerminalOCIError):
            pickle.dumps(token)
        self.assertEqual(token.consume(), (("capability",), (9, 3)))
        with self.assertRaises(oci.TerminalOCIError):
            token.consume()

    def test_placed_prepared_rejects_missing_or_forged_oci_token(self):
        with self.assertRaises(oci.TerminalOCIError):
            placed_terminal._PlacedPrepared(
                object(), object(), object(), object(), deadline=monotonic() + 3
            )
        with self.assertRaises(oci.TerminalOCIError):
            placed_terminal._PlacedPrepared(
                object(),
                object(),
                object(),
                object(),
                deadline=monotonic() + 3,
                confirmed_oci=("capability", (9, 3)),
            )

    def test_handoff_serialization_round_trip_and_tamper_refusal(self):
        measured = _sample_measured()
        approved = passive_stop.CatatonitInit(
            (1, 2, 0o100755, 0, 1234, 100, 200), oci_load._NATIVE_DIGESTS[3]
        )
        seal = b"\x55" * 16
        raw = issuer._serialize_measured(
            measured,
            approved,
            cwd="/work/project",
            home="/work/home",
            seal=seal,
            crun_root="/run/user/1000/crun",
        )
        out_m, out_a, cwd, home, out_seal, crun_root = issuer._deserialize_handoff(raw)
        self.assertEqual(out_m, measured)
        self.assertEqual(
            (out_a.identity, out_a.digest), (approved.identity, approved.digest)
        )
        self.assertEqual(
            (cwd, home, out_seal, crun_root),
            ("/work/project", "/work/home", seal, "/run/user/1000/crun"),
        )
        tampered = raw.replace(b'"apparmor"', b'"selinux"')
        with self.assertRaises(oci.TerminalOCIError):
            issuer._deserialize_handoff(tampered)

    def test_proc_mount_flags_extracts_exact_flags_and_submounts(self):
        raw = (
            b"20 1 0:10 / / rw - overlay overlay rw\n"
            b"21 20 0:11 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
            b"22 21 0:11 /bus /proc/bus ro,nosuid,nodev,noexec - proc proc rw\n"
            b"23 21 0:11 /sys /proc/sys ro,nosuid,nodev,noexec - proc proc rw\n"
            b"24 21 0:12 /null /proc/kcore rw,nosuid - devtmpfs devtmpfs rw\n"
        )
        mounts = issuer.linux._mounts(raw)
        flags, subtrees, masks = issuer._proc_mount_flags(mounts)
        self.assertEqual(
            flags, issuer._MS_NOSUID | issuer._MS_NODEV | issuer._MS_NOEXEC
        )
        self.assertEqual(subtrees, (b"/proc/bus", b"/proc/sys"))
        self.assertEqual(masks, (b"/proc/kcore",))

    def test_exclusive_original_cgroup_allows_only_passive_sleeper_and_rejects_peers(
        self,
    ):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            procs = tmp / "cgroup.procs"
            cgroup_fd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            stack.callback(os.close, cgroup_fd)
            ns_fd = os.open("/proc/self/ns/pid", os.O_RDONLY | os.O_CLOEXEC)
            stack.callback(os.close, ns_fd)
            engine = SimpleNamespace(
                _cgroup=cgroup_fd,
                _init=SimpleNamespace(_pid=100),
                _namespaces={"pid": ns_fd},
            )
            procs.write_bytes(b"100\n")
            self.assertEqual(issuer._check_exclusive_original_cgroup(engine), set())

            procs.write_bytes(b"100\n200\n")
            with (
                patch.object(issuer.authority, "_open", return_value=99),
                patch.object(
                    issuer.passive,
                    "_read_proc",
                    side_effect=[b"/bin/sleep\0infinity\0", b"PPid:\t100\n"],
                ),
                patch.object(os, "stat", return_value=os.fstat(ns_fd)),
            ):
                self.assertEqual(issuer._check_exclusive_original_cgroup(engine), {200})

            # A third task (competing peer) must refuse.
            procs.write_bytes(b"100\n200\n300\n")
            with self.assertRaises(issuer.TerminalIssuerError) as err:
                issuer._check_exclusive_original_cgroup(engine)
            self.assertEqual(err.exception.reason, "competing_peer_in_original_cgroup")

    def test_seqpacket_descriptor_handoff_authenticates_credentials_and_pidfd(self):
        if not hasattr(os, "pidfd_open"):
            self.skipTest("pidfd_open unavailable")
        with ExitStack() as stack:
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack.enter_context(left)
            stack.enter_context(right)
            right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            right.setsockopt(socket.SOL_SOCKET, issuer._SO_PASSPIDFD, 1)
            r_fd, w_fd = os.pipe2(os.O_CLOEXEC)
            stack.callback(os.close, r_fd)
            stack.callback(os.close, w_fd)
            issuer._send_packet(left, b"hello", fds=(r_fd,))
            body, fds, creds, peer_pidfd = issuer._recv_packet(
                right, max_bytes=32, expected_fds=1, deadline=monotonic() + 3
            )
            stack.callback(os.close, peer_pidfd)
            for fd in fds:
                stack.callback(os.close, fd)
            self.assertEqual(body, b"hello")
            self.assertEqual(creds, (os.getpid(), os.getuid(), os.getgid()))
            self.assertTrue(os.path.samestat(os.fstat(fds[0]), os.fstat(r_fd)))

    def test_relay_pipes_forwards_exact_bytes_and_reaps_child_exit(self):
        with ExitStack() as stack:
            host_r, host_w_in = os.pipe2(os.O_CLOEXEC)
            host_r_out, host_w = os.pipe2(os.O_CLOEXEC)
            child_r, child_w_in = os.pipe2(os.O_CLOEXEC)
            child_r_out, child_w = os.pipe2(os.O_CLOEXEC)
            for fd in (
                host_r,
                host_w_in,
                host_r_out,
                host_w,
                child_r,
                child_r_out,
                child_w,
            ):
                stack.callback(os.close, fd)
            pid = os.fork()
            if pid == 0:
                os.close(host_r)
                os.close(host_w_in)
                os.close(host_r_out)
                os.close(host_w)
                os.close(child_w_in)
                os.close(child_r_out)
                data = os.read(child_r, 64)
                os.write(child_w, b"ECHO:" + data)
                os.close(child_w)
                os._exit(0)
            os.close(child_r)
            os.close(child_w)
            pidfd = os.pidfd_open(pid)
            stack.callback(os.close, pidfd)
            os.write(host_w_in, b"ping")
            os.close(host_w_in)
            # host_w_in already closed; avoid double close in stack by replacing callback:
            stack.pop_all()
            for fd in (host_r, host_r_out, host_w, child_r_out, pidfd):
                stack.callback(os.close, fd)

            observed = {"code": None}

            def obs_exit(*, deadline):
                info = os.waitid(
                    os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT
                )
                if info is not None:
                    observed["code"] = info.si_status
                return observed["code"]

            def reap_eof(*, deadline):
                info = os.waitid(os.P_PIDFD, pidfd, os.WEXITED)
                return info.si_status

            parked = SimpleNamespace(
                _pidfd=pidfd,
                _observed=None,
                observe_exit=obs_exit,
                reap_after_eof=reap_eof,
            )
            code = issuer._relay_pipes(host_r, host_w, child_w_in, child_r_out, parked)
            self.assertEqual(code, 0)
            self.assertEqual(os.read(host_r_out, 64), b"ECHO:ping")

    def test_start_prepared_routes_approved_terminal_intent_through_protected_issuer(
        self,
    ):
        state = object.__new__(producer.ResidentOwnerProducer)
        state._attempted = state._prepared_requested = False
        engine = producer._EnginePin((), lambda: ("/pinned/podman", "--remote=false"))
        state._proof = SimpleNamespace(
            _engine=engine, _floor=None, _claim_resident=Mock()
        )
        state._owner = SimpleNamespace(_guest_control_withheld=Mock(return_value=True))
        state._path = Path("/synthetic/workspace.json")
        state._baseline = "c" * 64
        target = fence.RunningGuest(
            "1" * 32, "a" * 64, "2026-12-09T00:00:00Z", "2" * 32
        )
        review = prepared.NativeSendReview(
            "ses_root", "fixture", "gpt-studio-browser-fixture"
        )
        state._plan = producer.ResidentExecPlan(
            target,
            "/work/project",
            "/opt/oc-box/runtime/bin/opencode",
            (),
            b"\x11" * 16,
        )
        state._foreground = Mock(return_value=True)
        state._open_prepared = Mock()
        state._child = None
        state._managed_gateway = state._reviewed_gateway = None
        state._gateway_connection = state._prepared_owner = None
        held = state._open_prepared.return_value
        base_scope = prepared.PreparedScope(
            (
                target.workspace_id,
                target.container_id,
                target.started_at,
                target.generation,
            ),
            state._plan.seal,
            "/work/project",
            "/work/home",
            prepared.PreparedEvidence((), (), (), None, None, b""),
            review,
        )
        approved_scope = replace(
            base_scope, terminal_intent=prepared.TerminalIntent("ses_root")
        )
        held._scope = base_scope
        held._owner = state
        held.runtime.side_effect = lambda _d: state._plan
        init = object.__new__(passive_stop._Init)
        startup = object.__new__(fence._StartupReservation)
        home = object.__new__(producer._PreparedHomeBinding)
        helper = passive_stop.CatatonitInit((), "d" * 64)
        measured = _sample_measured()
        deadline = monotonic() + 5

        fake_child = SimpleNamespace(args=("protected",), pid=9999)
        fake_candidate = issuer.ProtectedCandidate(
            argv=("protected",),
            environment=(),
            frame=b"frame",
            sibling_pid=8888,
            sibling_pidfd=77,
            host_loan=Mock(),
        )
        fake_ready = host.Ready(
            SimpleNamespace(endpoint="http://127.0.0.1:43210"), "A" * 43
        )
        fake_custody = Mock()
        fake_custody.ready.return_value = fake_ready

        def spawn_protected(**kwargs):
            kwargs["on_spawn"](fake_child)
            return fake_child, fake_candidate

        with (
            patch.object(
                producer.workspace_service,
                "_original_lifecycle_context",
                return_value=True,
            ),
            patch.object(
                producer.workspace_control, "admission", return_value=nullcontext()
            ),
            patch.object(passive_stop, "require_graceful_init"),
            patch.object(init, "current"),
            patch.object(
                prepared_carrier, "_review_terminal_intent", return_value=approved_scope
            ),
            patch.object(prepared_carrier.work, "prove"),
            patch.object(
                prepared_carrier,
                "build",
                side_effect=AssertionError("ordinary carrier must not build"),
            ),
            patch.object(
                prepared_carrier, "Custody", return_value=fake_custody
            ) as make_custody,
            patch.object(
                issuer, "start_protected_issuer", side_effect=spawn_protected
            ) as start_protected,
            patch.object(terminal_loan, "OwnerSocketClient") as make_loan_client,
            patch.object(fence, "arm") as arm,
        ):
            owner = state.start_prepared(
                deadline=deadline,
                require_graceful_stop=True,
                approved_init=helper,
                startup=startup,
                boot_mounts=("/p", "/work/project", "/v", "/work/home"),
                boot_home=home,
                boot_init=init,
                boot_measured=measured,
                boot_crun_root=Path("/run/user/1000/crun"),
                native_send_review=review,
                terminal_root="ses_root",
            )
            self.assertIsNotNone(owner)
            start_protected.assert_called_once()
            self.assertIs(held._scope, approved_scope)
            make_custody.assert_called_once_with(state, held, fake_candidate)
            make_loan_client.assert_called_once()
            fake_custody.hold_terminal_socket_client.assert_called_once_with(
                make_loan_client.return_value
            )
            arm.return_value.review_active.assert_called_once()
            self.assertEqual(
                arm.return_value.review_active.call_args.args, (fake_ready.identity,)
            )
            self.assertGreater(
                arm.return_value.review_active.call_args.kwargs["deadline"],
                monotonic(),
            )

    def test_start_prepared_refuses_approved_terminal_intent_without_measured_oci(self):
        state = object.__new__(producer.ResidentOwnerProducer)
        state._attempted = state._prepared_requested = False
        engine = producer._EnginePin((), lambda: ("/pinned/podman", "--remote=false"))
        state._proof = SimpleNamespace(
            _engine=engine, _floor=None, _claim_resident=Mock()
        )
        state._owner = SimpleNamespace(_guest_control_withheld=Mock(return_value=True))
        state._path = Path("/synthetic/workspace.json")
        state._baseline = "c" * 64
        target = fence.RunningGuest(
            "1" * 32, "a" * 64, "2026-12-09T00:00:00Z", "2" * 32
        )
        review = prepared.NativeSendReview(
            "ses_root", "fixture", "gpt-studio-browser-fixture"
        )
        state._plan = producer.ResidentExecPlan(
            target,
            "/work/project",
            "/opt/oc-box/runtime/bin/opencode",
            (),
            b"\x11" * 16,
        )
        state._foreground = Mock(return_value=True)
        state._open_prepared = Mock()
        state._child = None
        held = state._open_prepared.return_value
        base_scope = prepared.PreparedScope(
            (
                target.workspace_id,
                target.container_id,
                target.started_at,
                target.generation,
            ),
            state._plan.seal,
            "/work/project",
            "/work/home",
            prepared.PreparedEvidence((), (), (), None, None, b""),
            review,
        )
        approved_scope = replace(
            base_scope, terminal_intent=prepared.TerminalIntent("ses_root")
        )
        held._scope = base_scope
        init = object.__new__(passive_stop._Init)
        startup = object.__new__(fence._StartupReservation)
        home = object.__new__(producer._PreparedHomeBinding)
        helper = passive_stop.CatatonitInit((), "d" * 64)
        with (
            patch.object(
                producer.workspace_service,
                "_original_lifecycle_context",
                return_value=True,
            ),
            patch.object(passive_stop, "require_graceful_init"),
            patch.object(
                prepared_carrier, "_review_terminal_intent", return_value=approved_scope
            ),
            patch.object(fence, "arm") as arm,
        ):
            result = state.start_prepared(
                deadline=monotonic() + 5,
                require_graceful_stop=True,
                approved_init=helper,
                startup=startup,
                boot_mounts=("/p", "/work/project", "/v", "/work/home"),
                boot_home=home,
                boot_init=init,
                native_send_review=review,
                terminal_root="ses_root",
            )
            self.assertIsNone(result)
            arm.assert_not_called()


if __name__ == "__main__":
    unittest.main()
