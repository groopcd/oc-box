"""Offline installed-case framing and order checks; no guest deployment."""

from contextlib import ExitStack, suppress
from dataclasses import fields, replace
from hashlib import sha256
import os
from pathlib import Path
import signal
import socket
from subprocess import DEVNULL, Popen
import sys
import tempfile
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from tools.studio_installed_fixture import case_worker_coordination as workers
from tools.studio_installed_fixture.stock_store import StockStoreProof


_FILE = Path(__file__).resolve()
_BOOT = workers._read_boot_id()
_OTHER_BOOT = b"44443322-2211-4400-6600-ddccbbaa9988\n"
_SNAPSHOT = b'{"closed":"observation bytes"}\n'
_ADMISSION_BYTES = b'{"scope":"admission-only"}\n'
_CASES = ("brave", "firefox", "conversion-decline", "conversion-approve")
_ACCOUNTS = ((61001, 61001), (61002, 61002))
_REFUSED = workers.CaseWorkerRefused
_PYTHON = """
import runpy, sys
from pathlib import Path
test = Path(sys.argv[1])
root = test.parents[1]
sys.path[:0] = [str(root), str(root / "src")]
raise SystemExit(runpy.run_path(str(test))["_worker"](*sys.argv[2:]))
"""


def _digest(value):
    return sha256(value.encode("ascii")).hexdigest()


def _inputs():
    return workers.BatchInputs(
        *(
            _digest(field.name)[: 40 if field.name.endswith("_commit") else 64]
            for field in fields(workers.BatchInputs)
        )
    )


def _case(name, account):
    return workers.CaseBinding(
        name, *account, _digest(name + " admission"), _digest(name + " launcher")
    )


def _plan():
    return tuple(_case(name, _ACCOUNTS[index % 2]) for index, name in enumerate(_CASES))


def _directories(name, *, alias=False):
    start = 10 if name == "brave" or alias else 100
    return tuple((1, inode) for inode in range(start, start + 6))


def _worker_result(name, *, boot=_BOOT, alias=False):
    stock = None
    if name in _CASES[:2]:
        stock = workers._StockIdentity(boot, _directories(name, alias=alias))
    return workers._Observation(
        _digest(name + " complete observation"),
        _digest(name + " store"),
        "6.2.0",
        0,
        0,
        False,
        stock,
    )


def _worker(fd, name, uid, gid, parent_uid, parent_gid, deadline, mode):
    fd, uid, gid, parent_uid, parent_gid = map(
        int, (fd, uid, gid, parent_uid, parent_gid)
    )
    deadline = float(deadline)
    case = _case(name, (uid, gid))
    inputs = _inputs()
    result = _worker_result(name, alias=mode == "aliased-store")
    if mode in (
        "snapshot",
        "altered-snapshot",
        "snapshot-absent",
        "conversion-snapshot",
    ):
        case = replace(
            case,
            admission_sha256=sha256(_ADMISSION_BYTES).hexdigest(),
            store_sha256=result.store_sha256,
        )
    if mode == "conversion-snapshot":
        snapshot = _SNAPSHOT + name.encode()
        result = replace(
            result,
            stock=_worker_result("brave").stock,
            observation_sha256=sha256(snapshot).hexdigest(),
        )
        with workers._WorkerChannel(
            fd,
            inputs,
            case,
            _BOOT,
            supervisor_uid=parent_uid,
            supervisor_gid=parent_gid,
            deadline=deadline,
        ) as channel:
            channel._forward(inputs, case, result, snapshot)
        return 0
    if mode == "wait":
        signal.pause()
        return 2
    if mode == "missing":
        return 0
    if mode in {
        "extra",
        "old-nonce",
        "descendant",
        "oversize",
        "raw",
        "rights",
        "old-peer-boot",
        "altered-snapshot",
    }:
        # Deliberately send from below the worker API so the *receiver* has to
        # enforce message boundaries and kernel credentials.
        with socket.socket(fileno=fd) as sock:
            challenge = sock.recv(workers._LIMIT)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
            packet = (
                workers._RESULT
                + challenge[len(workers._CHALLENGE) :]
                + result._bytes(name, _BOOT)
            )
            if mode == "old-nonce":
                packet = packet[:4] + bytes([packet[4] ^ 1]) + packet[5:]
            if mode == "old-peer-boot":
                boot_at = workers._BIND_SIZE + workers._BODY.size
                packet = packet[:boot_at] + _OTHER_BOOT + packet[boot_at + len(_BOOT) :]
            if mode == "oversize":
                packet += b"x" * workers._LIMIT
            if mode == "altered-snapshot":
                packet += _SNAPSHOT
            if mode == "descendant":
                pid = os.fork()
                if pid == 0:
                    sock.send(packet)
                    os._exit(0)
                return os.waitpid(pid, 0)[1]
            if mode == "rights":
                sock.sendmsg(
                    [packet],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, workers._FD.pack(0))],
                )
                return 0
            sock.send(packet)
            if mode == "extra":
                sock.send(packet)
        return 0
    if mode == "wrong-launcher":
        case = replace(case, launcher_sha256=_digest("alternate launcher"))
    if mode == "wrong-admission":
        case = replace(case, admission_sha256=_digest("alternate admission"))
    if mode == "wrong-wheel":
        inputs = replace(inputs, wheel_sha256=_digest("alternate wheel"))
    if mode == "wrong-parent":
        parent_gid += 1
    if mode == "snapshot":
        snapshot = _SNAPSHOT if name == "brave" else _SNAPSHOT + name.encode()
        result = replace(result, observation_sha256=sha256(snapshot).hexdigest())
    if mode == "relay-snapshot":
        snapshot = _SNAPSHOT
        result = replace(result, observation_sha256=sha256(snapshot).hexdigest())
    checked_inputs, checked_case = inputs, case
    if mode == "final-native-drift":
        checked_inputs = replace(inputs, native_sha256=_digest("alternate native"))
    if mode == "final-launcher-drift":
        checked_case = replace(case, launcher_sha256=_digest("changed launcher"))
    proof = None
    if result.stock is not None:
        proof = StockStoreProof(
            name,
            result.podman_version,
            result.store_sha256,
            _OTHER_BOOT if mode == "old-boot" else _BOOT,
            uid,
            frozenset(result.stock.directories),
        )
    publish = dict(
        checked_inputs=checked_inputs,
        checked_case=checked_case,
        observation_sha256=result.observation_sha256,
        store_sha256=result.store_sha256,
        podman_version=result.podman_version,
        runner_exit=1 if mode == "runner-error" else 0,
        exercise_exit=2 if mode == "exercise-error" else 0,
        cancelled=mode == "cancelled",
        stock_proof=proof,
        operator_original_receipt_sha256=(
            _digest("separate Original gesture") if mode == "operator" else None
        ),
        snapshot=snapshot if mode in ("snapshot", "relay-snapshot") else None,
    )
    try:
        with workers._WorkerChannel(
            fd,
            inputs,
            case,
            _BOOT,
            supervisor_uid=parent_uid,
            supervisor_gid=parent_gid,
            deadline=deadline,
        ) as channel:
            assert not os.get_inheritable(fd)
            if mode in ("relay-worker", "relay-runner", "relay-missing"):
                child_mode = {
                    "relay-worker": "relay-runner",
                    "relay-runner": "relay-snapshot",
                    "relay-missing": "missing",
                }[mode]

                def child_argv(_case, loan, cutoff):
                    return [
                        sys.executable,
                        "-I",
                        "-S",
                        "-B",
                        "-c",
                        _PYTHON,
                        str(_FILE),
                        *map(str, (loan, name, uid, gid, uid, gid, cutoff, child_mode)),
                    ]

                with (
                    workers._fixed_errors(),
                    workers.DirectCaseChild(child_argv, cwd="/", env={}) as child,
                ):
                    nested, data = workers._exchange(
                        inputs,
                        case,
                        _BOOT,
                        deadline,
                        child.spawn,
                        snapshot_required=True,
                    )
                channel._forward(inputs, case, nested, data)
                return 0
            channel._publish(**publish)
            try:
                channel._publish(**publish)
            except _REFUSED:
                pass
            else:
                raise AssertionError("case result channel allowed a second export")
    except _REFUSED:
        # An orderly worker exit without a result must still refuse.
        return 0
    if mode == "signal":
        os.kill(os.getpid(), signal.SIGTERM)
    return 17 if mode == "nonzero" else 0


class OrderTests(unittest.TestCase):
    def batch(self, plan=None):
        return workers.OrderedCaseWorkers(
            _inputs(),
            _plan() if plan is None else plan,
            boot=_BOOT,
            deadline=monotonic() + 10,
        )

    def test_requires_exact_order_distinct_browser_uids_and_assigned_conversion(self):
        brave, firefox, decline, approve = _plan()
        for plan in (
            (firefox, brave, decline, approve),
            (brave, replace(firefox, uid=brave.uid), decline, approve),
            (brave, firefox, replace(decline, gid=brave.gid + 22), approve),
        ):
            with self.subTest(plan=tuple(row.name for row in plan)):
                with self.assertRaisesRegex(_REFUSED, "case-worker-plan-unverified"):
                    self.batch(plan)

    def test_four_case_order_and_per_case_pins(self):
        batch, spawn = self.batch(), Mock()
        with self.assertRaises(_REFUSED):
            batch.complete_receipts()

        def result(inputs, case, boot, deadline, received_spawn, *, snapshot_required):
            self.assertEqual(inputs, _inputs())
            self.assertEqual(boot, _BOOT)
            self.assertGreater(deadline, monotonic())
            self.assertIs(received_spawn, spawn)
            self.assertFalse(snapshot_required)
            return _worker_result(case.name)

        with patch.object(workers, "_exchange", side_effect=result) as exchange:
            for _ in _CASES:
                batch.accept_next(spawn)
            with self.assertRaises(_REFUSED):
                batch.accept_next(spawn)
        self.assertEqual(
            [call.args[1] for call in exchange.call_args_list], list(_plan())
        )
        receipts = batch.complete_receipts()
        for case, receipt in zip(_plan(), receipts, strict=True):
            self.assertEqual(receipt.name, case.name)
            self.assertEqual(receipt.launcher_sha256, case.launcher_sha256)
            self.assertEqual(receipt.admission_sha256, case.admission_sha256)
            self.assertEqual(
                (receipt.worker_exit, receipt.runner_exit, receipt.exercise_exit),
                (0, 0, 0),
            )

    def test_stale_boot_refuses_before_dispatch_and_fences_after_exchange(self):
        for before, after, calls in (
            (_OTHER_BOOT, _OTHER_BOOT, 0),
            (_BOOT, _OTHER_BOOT, 1),
        ):
            with self.subTest(calls=calls):
                batch = self.batch()
                with (
                    patch.object(workers, "_read_boot_id", side_effect=(before, after)),
                    patch.object(
                        workers, "_exchange", return_value=_worker_result("brave")
                    ) as exchange,
                    self.assertRaisesRegex(_REFUSED, "case-worker-boot-unverified"),
                ):
                    batch.accept_next(None)
                self.assertEqual(exchange.call_count, calls)
                with self.assertRaises(_REFUSED):
                    batch.accept_next(None)

    def test_operator_gesture_field_is_canonical_and_browser_only(self):
        digest = _digest("separate Original gesture")
        for case in ("brave", "conversion-approve"):
            result = replace(
                _worker_result(case), operator_original_receipt_sha256=digest
            )
            if case == "brave":
                challenge = workers._CHALLENGE + b"p" * (workers._BIND_SIZE - 4)
                response = workers._RESULT + challenge[4:]
                body = result._bytes(case, _BOOT)
                self.assertEqual(
                    workers._observation(response + body, challenge, case, _BOOT),
                    result,
                )
                present = workers._BODY.size - 33
                for invalid in (0, 2):
                    mutated = body[:present] + bytes([invalid]) + body[present + 1 :]
                    with self.assertRaises(_REFUSED):
                        workers._observation(response + mutated, challenge, case, _BOOT)
            else:
                with self.assertRaises(_REFUSED):
                    result._bytes(case, _BOOT)

    def test_store_alias_or_incomplete_decline_closes_batch_permanently(self):
        brave, firefox, *_ = _CASES
        for results, category in (
            (
                [_worker_result(brave), _worker_result(firefox, alias=True)],
                "case-worker-distinct-stock-stores-unverified",
            ),
            (
                [
                    _worker_result(brave),
                    _worker_result(firefox),
                    _REFUSED("incomplete"),
                ],
                "incomplete",
            ),
        ):
            with self.subTest(category=category):
                batch, spawn = self.batch(), Mock()
                with patch.object(
                    workers, "_exchange", side_effect=results
                ) as exchange:
                    for _ in results[:-1]:
                        batch.accept_next(spawn)
                    with self.assertRaisesRegex(_REFUSED, category):
                        batch.accept_next(spawn)
                    with self.assertRaises(_REFUSED):
                        batch.accept_next(spawn)
                    with self.assertRaises(_REFUSED):
                        batch.complete_receipts()
                self.assertEqual(
                    [call.args[1].name for call in exchange.call_args_list],
                    list(_CASES[: len(results)]),
                )


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "pidfd_open"), "Linux pidfd"
)
class WorkerProcessTests(unittest.TestCase):
    def setUp(self):
        self.account = _ACCOUNTS[0] if os.getuid() == 0 else (os.getuid(), os.getgid())
        if os.getuid() == 0 and not all(
            path.stat().st_mode & 0o001 for path in _FILE.parents
        ):
            self.skipTest("offline subprocess cannot traverse private test checkout")
        self.processes = []
        self.addCleanup(self.reap_workers)

    def reap_workers(self):
        for process in self.processes:
            if process.returncode is None:
                with suppress(ProcessLookupError):
                    process.terminate()
                process.wait(timeout=3)

    def spawn(self, case, fd, deadline, *, mode="good", account=None):
        if account is None:
            account = (case.uid, case.gid)
        credentials = {}
        if os.getuid() == 0:
            credentials = dict(user=account[0], group=account[1], extra_groups=())
        args = (
            fd,
            case.name,
            case.uid,
            case.gid,
            os.getuid(),
            os.getgid(),
            deadline,
            mode,
        )
        process = Popen(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                _PYTHON,
                str(_FILE),
                *map(str, args),
            ],
            pass_fds=(fd,),
            stdin=DEVNULL,
            stdout=DEVNULL,
            stderr=DEVNULL,
            **credentials,
        )
        self.processes.append(process)
        return process

    def exchange(self, mode, *, account=None, seconds=4):
        def spawn(case, fd, deadline):
            return self.spawn(case, fd, deadline, mode=mode, account=account)

        with workers._fixed_errors():
            return workers._exchange(
                _inputs(),
                _case("brave", self.account),
                _BOOT,
                monotonic() + seconds,
                spawn,
            )

    def test_verified_direct_worker_packet_eof_and_reap(self):
        self.assertEqual(self.exchange("good"), _worker_result("brave"))
        self.assertEqual(
            self.exchange("operator").operator_original_receipt_sha256,
            _digest("separate Original gesture"),
        )
        self.assertEqual(self.processes[-1].returncode, 0)

    def test_live_exchange_requires_the_same_in_packet_snapshot(self):
        result = _worker_result("brave")
        case = replace(
            _case("brave", self.account),
            admission_sha256=sha256(_ADMISSION_BYTES).hexdigest(),
            store_sha256=result.store_sha256,
        )
        for mode in ("snapshot", "snapshot-absent", "altered-snapshot"):

            def spawn(binding, fd, deadline):
                return self.spawn(binding, fd, deadline, mode=mode)

            with self.subTest(mode=mode):
                batch = workers.OrderedCaseWorkers(
                    _inputs(),
                    (
                        case,
                        _plan()[1],
                        _case("conversion-decline", self.account),
                        _plan()[3],
                    ),
                    boot=_BOOT,
                    deadline=monotonic() + 5,
                )
                pins = {
                    "snapshot_required": True,
                    "expected_stock": result.stock,
                    "expected_store_sha256": result.store_sha256,
                    "admission_bytes": _ADMISSION_BYTES,
                }
                if mode == "snapshot":
                    receipt, snapshot = batch.accept_next(spawn, **pins)
                    self.assertEqual(
                        receipt.observation_sha256, sha256(_SNAPSHOT).hexdigest()
                    )
                    self.assertEqual(snapshot, _SNAPSHOT)
                    self.assertEqual(
                        batch.observed_prefix()[1],
                        ((receipt, _ADMISSION_BYTES, _SNAPSHOT),),
                    )
                else:
                    with self.assertRaises(_REFUSED):
                        batch.accept_next(spawn, **pins)
                self.assertEqual(self.processes[-1].returncode, 0)

    def test_nested_runner_and_exercise_must_each_close_and_reap(self):
        for mode in ("relay-worker", "relay-missing"):

            def spawn(case, fd, deadline):
                return self.spawn(case, fd, deadline, mode=mode)

            with self.subTest(mode=mode):

                def exchange():
                    with workers._fixed_errors():
                        return workers._exchange(
                            _inputs(),
                            _case("brave", self.account),
                            _BOOT,
                            monotonic() + 6,
                            spawn,
                            snapshot_required=True,
                        )

                if mode == "relay-worker":
                    receipt, data = exchange()
                    self.assertEqual(
                        receipt.observation_sha256, sha256(data).hexdigest()
                    )
                    self.assertEqual(data, _SNAPSHOT)
                else:
                    with self.assertRaises(_REFUSED):
                        exchange()
                self.assertEqual(self.processes[-1].returncode, 0)

    @unittest.skipUnless(
        os.getuid() == 0, "offline distinct kernel UID/GID subprocesses"
    )
    def test_alias_conversion_store_cannot_pass_with_a_distinct_bound_digest(self):
        stock = _worker_result("brave").stock
        plan = tuple(
            replace(
                case,
                admission_sha256=sha256(_ADMISSION_BYTES).hexdigest(),
                store_sha256=_worker_result(case.name).store_sha256,
            )
            for case in _plan()
        )
        batch = workers.OrderedCaseWorkers(
            _inputs(), plan, boot=_BOOT, deadline=monotonic() + 10
        )
        for case in plan[:2]:
            batch.accept_next(
                lambda case, fd, deadline: self.spawn(
                    case, fd, deadline, mode="snapshot"
                ),
                snapshot_required=True,
                expected_stock=_worker_result(case.name).stock,
                expected_store_sha256=case.store_sha256,
                admission_bytes=_ADMISSION_BYTES,
            )
        with self.assertRaisesRegex(
            _REFUSED, "case-worker-distinct-store-binding-unverified"
        ):
            batch.accept_next(
                lambda case, fd, deadline: self.spawn(
                    case, fd, deadline, mode="conversion-snapshot"
                ),
                snapshot_required=True,
                expected_stock=stock,
                expected_store_sha256=plan[2].store_sha256,
                admission_bytes=_ADMISSION_BYTES,
            )
        self.assertEqual([child.returncode for child in self.processes], [0, 0, 0])

    @unittest.skipUnless(os.getuid() == 0, "offline privileged supervisor process")
    def test_exact_worker_executable_refuses_a_changed_runner_pin(self):
        case = _case("brave", self.account)
        result = _worker_result("brave")
        inputs = tuple(
            getattr(_inputs(), field.name) for field in fields(workers.BatchInputs)
        )
        runner_code = f"""
def _workspace_only_v2_child(coordination, role, fd, argv, *, capture_fd, capture_supervisor):
    assert role == "worker"
    inputs = coordination.BatchInputs(*{inputs!r})
    case = coordination.CaseBinding(*{(case.name, case.uid, case.gid, case.admission_sha256, case.launcher_sha256)!r})
    boot = {_BOOT!r}
    stock = coordination._StockIdentity(boot, {result.stock.directories!r})
    result = coordination._Observation(
        {sha256(_SNAPSHOT).hexdigest()!r}, {result.store_sha256!r},
        {result.podman_version!r}, 0, 0, False, stock,
    )
    with coordination._WorkerChannel(
        fd, inputs, case, boot, supervisor_uid={os.getuid()}, supervisor_gid={os.getgid()},
        deadline=float(argv[1]), already_cloexec=True,
    ) as channel:
        with coordination.OriginalCaptureLoan(capture_fd, "brave", capture_supervisor) as capture:
            with __import__("socket").socket(fileno=capture._take("brave")) as wire:
                assert wire.recv(32) == b"test capture"
                assert wire.recv(1) == b""
        channel._forward(inputs, case, result, {_SNAPSHOT!r})
    return 0
""".encode()
        credentials = {"user": case.uid, "group": case.gid, "extra_groups": ()}
        with tempfile.TemporaryDirectory(
            dir="/tmp", prefix="studio-worker-exec-"
        ) as scratch:
            root = Path(scratch)
            root.chmod(0o755)
            runner_path = root / "runner.py"
            runner_path.write_bytes(runner_code)
            runner_path.chmod(0o444)
            for correct in (True, False):
                with self.subTest(correct=correct):
                    pin = sha256(runner_code).hexdigest() if correct else "0" * 64

                    def argv(_case, fd, cutoff):
                        return [
                            sys.executable,
                            "-I",
                            "-S",
                            "-B",
                            workers.__file__,
                            str(fd),
                            runner_path,
                            pin,
                            "brave",
                            str(cutoff),
                            *(["x"] * 11),
                        ]

                    with ExitStack() as files:
                        sender, receiver = socket.socketpair(
                            socket.AF_UNIX, socket.SOCK_SEQPACKET
                        )
                        files.enter_context(receiver)
                        with sender:
                            receiver.setsockopt(
                                socket.SOL_SOCKET, socket.SO_PASSCRED, 1
                            )
                            sender.send(b"test capture")
                        capture = files.enter_context(
                            workers.OriginalCaptureLoan(
                                receiver.fileno(), "brave", os.getpid()
                            )
                        )
                        receiver.detach()
                        child = files.enter_context(
                            workers.DirectCaseChild(
                                argv,
                                cwd="/",
                                env={},
                                credentials=credentials,
                                original_capture=capture,
                            )
                        )

                        def exchange():
                            return workers._exchange(
                                _inputs(),
                                case,
                                _BOOT,
                                monotonic() + 5,
                                child.spawn,
                                snapshot_required=True,
                            )

                        if correct:
                            self.assertEqual(exchange()[1], _SNAPSHOT)
                        else:
                            with self.assertRaises(_REFUSED):
                                exchange()
                    self.assertEqual(child._child.returncode, 0 if correct else 1)

    def test_managed_timeout_interrupts_and_reaps_the_exact_child(self):
        case = _case("brave", self.account)
        credentials = (
            {"user": case.uid, "group": case.gid, "extra_groups": ()}
            if os.getuid() == 0
            else None
        )

        def argv(_case, _fd, _deadline):
            return [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                "import signal; signal.pause()",
            ]

        child = workers.DirectCaseChild(argv, cwd="/", env={}, credentials=credentials)
        with self.assertRaisesRegex(_REFUSED, "case-worker-timeout"), child:
            workers._exchange(_inputs(), case, _BOOT, monotonic() + 0.25, child.spawn)
        self.assertEqual(child._child.returncode, -signal.SIGINT)

    def test_refuses_missing_extra_replayed_unbound_or_incomplete_result(self):
        for mode in (
            "missing",
            "extra",
            "old-nonce",
            "descendant",
            "oversize",
            "rights",
            "wrong-launcher",
            "wrong-admission",
            "wrong-wheel",
            "wrong-parent",
            "final-native-drift",
            "final-launcher-drift",
            "runner-error",
            "exercise-error",
            "cancelled",
            "old-boot",
            "old-peer-boot",
            "nonzero",
            "signal",
        ):
            with self.subTest(mode=mode):
                with self.assertRaises(_REFUSED):
                    self.exchange(mode)
                self.assertEqual(
                    self.processes[-1].returncode,
                    {"nonzero": 17, "signal": -signal.SIGTERM}.get(mode, 0),
                )

    def test_retained_fd_and_timeout_are_not_success(self):
        retained = []

        def spawn(case, fd, deadline):
            retained.append(os.dup(fd))
            return self.spawn(case, fd, deadline)

        try:
            with self.assertRaises(_REFUSED), workers._fixed_errors():
                workers._exchange(
                    _inputs(),
                    _case("brave", self.account),
                    _BOOT,
                    monotonic() + 4,
                    spawn,
                )
            self.assertEqual(self.processes[-1].returncode, 0)
        finally:
            for fd in retained:
                os.close(fd)
        with self.assertRaisesRegex(_REFUSED, "case-worker-timeout"):
            self.exchange("wait", seconds=0.4)
        self.assertIsNone(self.processes[-1].returncode)

    def test_receipt_without_exclusive_direct_wait_is_refused(self):
        def reaped(case, fd, deadline):
            process = self.spawn(case, fd, deadline)
            self.assertEqual(process.wait(timeout=4), 0)
            return process

        with self.assertRaises(_REFUSED), workers._fixed_errors():
            workers._exchange(
                _inputs(),
                _case("brave", self.account),
                _BOOT,
                monotonic() + 5,
                reaped,
            )

    @unittest.skipUnless(
        os.getuid() == 0, "offline distinct kernel UID/GID subprocesses"
    )
    def test_two_numeric_accounts_complete_one_ordered_batch(self):
        batch = workers.OrderedCaseWorkers(
            _inputs(),
            _plan(),
            boot=_BOOT,
            deadline=monotonic() + 12,
        )
        for _ in _CASES:
            batch.accept_next(self.spawn)
        self.assertEqual(tuple(row.name for row in batch.complete_receipts()), _CASES)
        self.assertEqual([process.returncode for process in self.processes], [0] * 4)

    @unittest.skipUnless(
        os.getuid() == 0, "offline distinct kernel UID/GID subprocesses"
    )
    def test_different_stock_digest_does_not_hide_aliased_directories(self):
        batch = workers.OrderedCaseWorkers(
            _inputs(),
            _plan(),
            boot=_BOOT,
            deadline=monotonic() + 10,
        )
        batch.accept_next(self.spawn)

        def alias(case, fd, deadline):
            return self.spawn(case, fd, deadline, mode="aliased-store")

        with self.assertRaisesRegex(
            _REFUSED, "case-worker-distinct-stock-stores-unverified"
        ):
            batch.accept_next(alias)
        with self.assertRaises(_REFUSED):
            batch.accept_next(self.spawn)
        self.assertEqual([process.returncode for process in self.processes], [0, 0])

    @unittest.skipUnless(
        os.getuid() == 0, "offline distinct kernel UID/GID subprocesses"
    )
    def test_wrong_numeric_uid_or_gid_cannot_attest_with_a_valid_frame(self):
        for account in (_ACCOUNTS[1], (self.account[0], _ACCOUNTS[1][1])):
            with self.subTest(account=account):
                with self.assertRaises(_REFUSED):
                    self.exchange("raw", account=account)
                self.assertEqual(self.processes[-1].returncode, 0)
