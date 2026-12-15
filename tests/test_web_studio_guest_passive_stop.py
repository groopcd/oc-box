"""Verify exact stopped-runtime admission inputs without invoking Podman."""

from contextlib import ExitStack, nullcontext
import os
from pathlib import Path
import signal
import stat
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_box import entrypoint_migration as migration
from oc_box import web_studio_guest_passive_stop as passive


class PassiveInitTests(unittest.TestCase):
    def test_catatonit_accepts_the_fixed_libexec_file_or_package_directory(self):
        libexec = Path("/usr/libexec/catatonit")
        nested = libexec / "catatonit"
        bin_alias = Path("/usr/bin/catatonit")

        def entry(mode, inode):
            return os.stat_result((mode, inode, 1, 1, 0, 0, 64, 0, 0, 0))

        directory = entry(stat.S_IFDIR | 0o755, 10)
        helper = entry(stat.S_IFREG | 0o755, 11)
        alias = entry(stat.S_IFLNK | 0o777, 12)
        separate_helper = entry(stat.S_IFREG | 0o755, 13)
        writable_directory = entry(stat.S_IFDIR | 0o775, 14)

        for label, files, expected, error in (
            ("flat", {libexec: helper}, libexec, None),
            ("directory", {libexec: directory, nested: helper}, nested, None),
            (
                "alias of nested helper",
                {bin_alias: alias, libexec: directory, nested: helper},
                nested,
                None,
            ),
            ("missing nested helper", {libexec: directory}, None, FileNotFoundError),
            (
                "writable package directory",
                {libexec: writable_directory, nested: helper},
                None,
                passive.host.CustodyError,
            ),
            (
                "unexpected directory",
                {bin_alias: directory, libexec: helper},
                None,
                passive.host.CustodyError,
            ),
            (
                "different installed helpers",
                {bin_alias: separate_helper, libexec: directory, nested: helper},
                None,
                passive.host.CustodyError,
            ),
        ):

            def lstat(path):
                if path in files:
                    return files[path]
                if path in nested.parents or path == bin_alias.parent:
                    if path != libexec:
                        return directory
                raise FileNotFoundError(path)

            def resolve(path, *, strict):
                self.assertTrue(strict)
                lstat(path)
                if path == bin_alias and files[path] is alias:
                    return nested
                return path

            with (
                self.subTest(layout=label),
                patch.object(Path, "lstat", lstat),
                patch.object(Path, "resolve", resolve),
            ):
                if error is None:
                    self.assertEqual(passive._system_catatonit(), expected)
                else:
                    with self.assertRaises(error):
                        passive._system_catatonit()

    def test_interrupt_during_term_dispatch_preserves_the_original_child_handle(self):
        pass_ = object.__new__(passive._Pass)
        prefix = ("/pinned/podman", "--remote=false")
        target = "a" * 64
        pass_.run = SimpleNamespace(
            _stop_authority=lambda *_, **__: nullcontext(nullcontext)
        )
        pass_.ticket = object()
        pass_.producer = SimpleNamespace(_engine=lambda: prefix)
        pass_.check = Mock()
        pass_.attempted = False
        pass_.child = None
        plan = SimpleNamespace(
            target=SimpleNamespace(container_id=target), engine_environment=()
        )
        child = Mock()
        handler = signal.getsignal(signal.SIGINT)

        def spawn(*_, **__):
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
            return child

        with patch.object(passive.subprocess, "Popen", side_effect=spawn) as popen:
            with self.assertRaises(KeyboardInterrupt):
                pass_.request(prefix, plan, Mock(), Mock(), monotonic() + 2)
        self.assertIs(signal.getsignal(signal.SIGINT), handler)
        self.assertTrue(pass_.attempted)
        self.assertIs(pass_.child, child)
        self.assertEqual(popen.call_count, 1)
        self.assertEqual(
            popen.call_args.args,
            ((*prefix, "container", "kill", "--signal=TERM", target),),
        )
        child.wait.assert_not_called()

    def test_catatonit_requires_one_term_chld_subscription_and_no_pending_term(self):
        mask = f"{passive._TERM_CHLD:016x}".encode()
        status = (
            b"Threads:\t1\nSigBlk:\t"
            + mask
            + b"\nSigCgt:\t0\nSigIgn:\t0\nSigPnd:\t0\nShdPnd:\t0\n"
        )
        subscribed = b"sigmask:\t" + mask + b"\n"
        with ExitStack() as stack:
            root = Path(stack.enter_context(TemporaryDirectory()))
            fds, tables = root / "fd", root / "fdinfo"
            fds.mkdir()
            tables.mkdir()
            (fds / "3").symlink_to("anon_inode:[signalfd]")
            (fds / "9").symlink_to("anon_inode:[eventpoll]")
            (tables / "3").write_bytes(subscribed)
            directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, directory)
            fdinfo = passive._catatonit_signalfd(directory)
            self.assertTrue(passive._catatonit_mask(status, fdinfo))
            for changed_status, changed_mask in (
                (status.replace(b"Threads:\t1", b"Threads:\t2"), fdinfo),
                (status, b"sigmask:\t0\n"),
                (status.replace(b"ShdPnd:\t0", b"ShdPnd:\t" + mask), fdinfo),
                (status.replace(b"SigCgt:\t0", b"SigCgt:\t" + mask), fdinfo),
                (status.replace(b"SigBlk:\t" + mask, b"SigBlk:\t0"), fdinfo),
            ):
                with self.subTest(status=changed_status, mask=changed_mask):
                    self.assertFalse(
                        passive._catatonit_mask(changed_status, changed_mask)
                    )
            with self.assertRaises(passive.host.CustodyError):
                passive._catatonit_mask(status, fdinfo + fdinfo)
            (fds / "5").symlink_to("anon_inode:[signalfd]")
            with self.assertRaises(passive.host.CustodyError):
                passive._catatonit_signalfd(directory)

    def test_exact_staged_generation_and_mounts_are_required_before_pid_custody(self):
        revision = "2026-03-04T05:06:07Z"
        target = "a" * 64
        signature = ("/synthetic/project", "/workspace", "/volume", "/home")
        observed = {
            "Id": target,
            "State": {
                "StartedAt": revision,
                "Status": "running",
                "Running": True,
                "Paused": False,
                "Restarting": False,
                "Pid": 42,
            },
            "HostConfig": {"Privileged": False},
            "Mounts": [{"RW": True}, {"RW": True}],
        }
        name = object()
        env, prefix = {"PATH": "/usr/bin"}, ("/pinned/podman", "--remote=false")

        with (
            ExitStack() as stack,
            patch.object(
                passive.engine, "_inspect_one", return_value=observed
            ) as inspect,
            patch.object(
                passive, "passive_workspace_mounts", return_value=signature
            ) as mounts,
            patch.object(passive, "_Init", return_value=name) as pin,
        ):
            deadline = monotonic() + 2
            box, data = object(), {}

            def hold(*, approved_init=None):
                return passive.hold_running_init(
                    stack,
                    box,
                    data,
                    container_id=target,
                    started_at=revision,
                    expected_mounts=signature,
                    prefix=prefix,
                    env=env,
                    deadline=deadline,
                    approved_init=approved_init,
                )

            self.assertIs(hold(), name)
            inspect.assert_called_once_with(
                box, "container", target, env=env, deadline=deadline, engine=prefix
            )
            pin.assert_called_once_with(stack, 42)
            pin.reset_mock()
            approved = passive.CatatonitInit((1, 2), "c" * 64)
            self.assertIs(hold(approved_init=approved), name)
            pin.assert_called_once_with(stack, 42, approved_init=approved)
            pin.reset_mock()
            mounts.return_value = (*signature[:-1], "/different-home")
            with self.assertRaises(passive.host.CustodyError):
                hold()
            pin.assert_not_called()
            mounts.return_value = signature
            observed["State"]["StartedAt"] = "2026-03-04T05:06:08Z"
            with self.assertRaises(passive.host.CustodyError):
                hold()
            pin.assert_not_called()

    def test_held_init_recheck_does_not_reopen_or_adopt_a_replacement_pid(self):
        approved = passive.CatatonitInit((), "a" * 64)
        revision = "2026-03-04T05:06:07Z"
        target = "b" * 64
        signature = ("/project", "/workspace", "/volume", "/home")
        with (
            subprocess.Popen(("/bin/cat",), stdin=subprocess.PIPE) as child,
            ExitStack() as resources,
            patch.object(passive._Init, "current", autospec=True) as current,
        ):
            try:
                init = passive._Init(resources, child.pid, approved_init=approved)
                record = {
                    "Id": target,
                    "State": {
                        "StartedAt": revision,
                        "Status": "running",
                        "Running": True,
                        "Paused": False,
                        "Restarting": False,
                        "Pid": child.pid,
                    },
                    "HostConfig": {"Privileged": False},
                    "Mounts": [{"RW": True}, {"RW": True}],
                }

                def recheck(helper=approved):
                    return passive.hold_running_init(
                        None,
                        object(),
                        {},
                        container_id=target,
                        started_at=revision,
                        expected_mounts=signature,
                        prefix=("/pinned/podman",),
                        env={},
                        deadline=monotonic() + 5,
                        approved_init=helper,
                        held_init=init,
                    )

                with (
                    patch.object(passive.engine, "_inspect_one", return_value=record),
                    patch.object(
                        passive, "passive_workspace_mounts", return_value=signature
                    ),
                    patch.object(
                        passive.os,
                        "pidfd_open",
                        side_effect=AssertionError("reopened init"),
                    ),
                ):
                    current.reset_mock()
                    self.assertIs(recheck(), init)
                    current.assert_called_once_with(init)
                    current.reset_mock()
                    record["State"]["Pid"] += 1
                    with self.assertRaises(passive.host.CustodyError):
                        recheck()
                    record["State"]["Pid"] = child.pid
                    with self.assertRaises(passive.host.CustodyError):
                        recheck(
                            passive.CatatonitInit(approved.identity, approved.digest)
                        )
                    current.assert_not_called()
            finally:
                child.stdin.close()
        # Once the owning resources close, a reused descriptor number is not
        # an init pin, even if its process and executable could still match.
        with patch.object(init, "_poller") as poller:
            with self.assertRaises(passive.host.CustodyError):
                init.current()
            poller.poll.assert_not_called()

    def test_candidate_gets_one_term_only_after_its_own_mount_checks(self):
        source, target = "a" * 64, "b" * 64
        started = "2026-03-04T05:06:07Z"
        finished = "2026-03-04T05:06:08Z"
        mounts = ("/synthetic/project", "/workspace", "/volume", "/home")
        observed = {
            "Id": target,
            "State": {
                "Running": False,
                "Paused": False,
                "Restarting": False,
                "Pid": 0,
                "Status": "exited",
                "StartedAt": started,
                "FinishedAt": finished,
                "OOMKilled": False,
                "ExitCode": 143,
            },
        }
        workspace = Path("/synthetic/workspace.json")
        token = "c" * 64
        ident = "f" * 32
        running = {"Pid": 42, "StartedAt": started}
        init = Mock(_pid=42)
        run = Mock(side_effect=lambda *argv, **_: subprocess.CompletedProcess(argv, 0))
        recheck = Mock(
            side_effect=lambda phase, **_: running if phase == "running" else {}
        )
        pending = migration.PendingGracefulInit(
            workspace, token, ident, source, "old", target, "stage", mounts, recheck
        )
        with (
            TemporaryFile() as helper,
            patch.object(passive.workspace_service, "LIFECYCLE_LOCK", Mock()) as lock,
            patch.object(
                passive.workspace_service,
                "_original_lifecycle_context",
                return_value=True,
            ),
            patch.object(passive.workspace_control, "unchanged", return_value=True),
            patch.object(
                passive.workspace_control,
                "admission",
                side_effect=lambda *_, **__: nullcontext(),
            ),
            patch.object(passive, "hold_running_init", return_value=init) as pin,
            patch.object(passive.engine, "_inspect_one", return_value=observed),
            patch.object(passive, "passive_workspace_mounts", return_value=mounts),
        ):
            lock.get.return_value = (workspace, object())
            box, env = object(), {}
            result = passive.prove_staged_init(
                pending,
                box=box,
                data={"id": ident},
                prefix=("/pinned/podman",),
                env=env,
                run=run,
                init_fd=helper.fileno(),
                deadline=monotonic() + 60,
            )
        self.assertIs(result.pending, pending)
        self.assertEqual((result.started_at, result.finished_at), (started, finished))
        self.assertEqual(pin.call_args.kwargs["container_id"], target)
        self.assertEqual(
            [call.args for call in run.call_args_list],
            [
                ("--remote=false", "start", target),
                (
                    "--remote=false",
                    "exec",
                    "--workdir",
                    "/",
                    target,
                    "/bin/sh",
                    "-ec",
                    passive._ACCESS,
                    "oc-box",
                    "/workspace",
                ),
                (
                    "--remote=false",
                    "exec",
                    "--workdir",
                    "/",
                    target,
                    "/bin/sh",
                    "-ec",
                    passive._ACCESS,
                    "oc-box",
                    "/home",
                ),
                ("--remote=false", "container", "kill", "--signal=TERM", target),
            ],
        )
        init.current.assert_called_once()
        init.wait.assert_called_once()
