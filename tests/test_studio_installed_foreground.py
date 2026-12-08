"""Offline process/PTY checks for installed Studio console custody."""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import exercise_studio_installed_podman as exercise
from tools import run_studio_external_acceptance as runner


_EXERCISE = """
from contextlib import ExitStack, nullcontext
import hashlib
import json
import os
from pathlib import Path
import pty
import runpy
import signal
import socket
import struct
import subprocess
import sys
from time import monotonic, monotonic_ns
from types import SimpleNamespace

batch = Path.cwd()
launch = batch / "installation/bin/oc-box"
python = launch.with_name("python")
site = batch / "site"
commit, admission = "b" * 40, "a" * 64
workspace, root = "a" * 32, "sesSynthetic"

def archive_operation_for(mode):
    if mode.startswith("archive-stock-restore"):
        return "workspace-restore"
    if mode.startswith("archive-stock-session"):
        return "session-backup"
    return "workspace-backup"

def fixture(name):
    return SimpleNamespace(**runpy.run_path(str(batch / name)))

def stock_environment(runner, directory, *, browser=None):
    assert directory == batch and browser in ("brave", "firefox")
    return {**runner._ENV, "HOME": str(batch / browser),
            "OC_BOX_STATE_HOME": str(batch / "send-workspace/registry")}

def synthetic_scope(entry, parent):
    runner = fixture("runner.py")
    mount = object()
    # This is a synthetic process test of import lifetime and console custody,
    # not an admission or an alternate live exercise entry.
    entry.fixture_modules.__wrapped__.__globals__["disk_mount"] = lambda _: mount
    member_sha, _ = (batch / "pins").read_text().split()
    return SimpleNamespace(
        runner=runner, site=site, fixture_dir=batch / "fixtures",
        profile="studio-workspace-only-v2",
        args=SimpleNamespace(
            batch=batch, fixture_dir=batch / "fixtures", oc_box=launch, expect_commit=commit,
        ),
        receipt={
            "exercise_fixtures_sha256": json.loads((batch / "fixture-pins").read_text()),
            "exercise_provider_donors_sha256": dict.fromkeys(runner._PROVIDER_DONORS, "a" * 64),
         "installation_package_sha256": {
             "__init__.py": hashlib.sha256(b"# pinned package\\n").hexdigest(),
             "oc_box.py": member_sha,
             **json.loads((batch / "archive-pins").read_text()),
            },
        },
        parent=parent, mount=mount, recheck_inputs=lambda: site, receipt_sha=admission,
    )

def _installed_child(parent, command, exercise_sha, runner_sha, receipt_sha,
                      *, frame=None, loans=None, case_plan=b"", archive_browser=None,
                      archive_wire=None, archive_operation=None):
    entry = fixture("exercise_code.py")
    handoff = synthetic_scope(entry, parent)
    _, launcher_sha = (batch / "pins").read_text().split()
    assert not os.path.exists(f"/proc/self/fd/{sys.argv[1]}")
    arguments = entry.studio_arguments(workspace, root)
    mode = command[5]
    if mode in ("controls-case", "controls-case-empty") or mode.startswith(("archive-", "result-")):
        (batch / "checks-started").touch()
        scope = entry._installed_child.__globals__
        scope["host_identity"] = lambda: None
        scope["exercise_parser"] = lambda: SimpleNamespace(
            parse_args=lambda _: handoff.args,
        )
        def admit(*args, stock_send, archive_browser, **kwargs):
            assert stock_send is (frame is not None)
            wanted = ("firefox" if mode == "archive-stock-firefox" else "brave"
                      if mode.startswith("archive-stock-") else None)
            assert archive_browser == wanted
            if wanted is not None:
                assert not stock_send and not case_plan and loans is None
                assert os.environ == stock_environment(handoff.runner, batch, browser=wanted)
                assert not os.get_inheritable(archive_wire.fileno())
                assert archive_operation == archive_operation_for(mode)
            return handoff, None
        scope["admit_exercise"] = admit
        scope["__file__"] = str(batch / "inputs/exercise.py")
        handoff.runner_parent = entry.process_parent(parent)
        handoff.receipt["launcher_sha256"] = launcher_sha
        # Substitute the unavailable disposable admission only.
        if archive_wire is not None:
            archive_wire = ArchiveWire(archive_wire, mode)
        try:
            return entry._installed_child(
                parent, command, exercise_sha, runner_sha, receipt_sha,
                frame=frame, loans=loans, case_plan=case_plan,
                archive_browser=archive_browser, archive_wire=archive_wire,
                archive_operation=archive_operation,
            )
        except SystemExit as status:
            if mode == "archive-stock-nonzero" and status.code == 0:
                raise SystemExit(7)
            raise
    with entry.fixture_modules(handoff) as load:
        if frame is not None:
            (batch / "checks-started").touch(exist_ok=False)
            mod = load(entry._FOREGROUND_CONTROLS)
            fds = tuple(loans)
            assert all(not os.get_inheritable(fd) for fd in fds)
            assert not case_plan
            with mod.child_controls(
                frame, loans, parent=parent, commit=commit, admission=admission,
                workspace=workspace, root=root, case_plan=case_plan,
            ) as (role, result):
                modes = {
                    "primary": (("primary", "primary_original_open_code"),
                                mod.release.PrimaryReleaseChild),
                    "repeat": (("repeat",), mod.release.RepeatReleaseChild),
                }
                sends, release_type = modes[role.role]
                assert tuple(role.sends) == sends
                assert type(role.release) is release_type
                assert type(result) is mod._ChildResult
                assert role.scope == mod.release_scope(
                    commit, admission, workspace, root, "c" * 64
                )
                assert not loans and all(not os.get_inheritable(fd) for fd in fds)
            assert all(not os.path.exists(f"/proc/self/fd/{fd}") for fd in fds)
            raise SystemExit(19)  # Synthetic FD adoption only; no installed result.
        entry._console(launch, handoff.runner, launcher_sha, arguments)

class ArchiveWire:
    def __init__(self, wire, mode):
        self.wire, self.mode = wire, mode

    def __getattr__(self, name):
        return getattr(self.wire, name)

    def send(self, packet):
        if not self.mode.startswith("archive-stock-wire-") or not packet.endswith(b"C"):
            return self.wire.send(packet)
        reason = self.mode.removeprefix("archive-stock-wire-")
        if reason == "other-sender":
            child = os.fork()
            if child == 0:
                self.wire.send(packet)
                os._exit(0)
            assert os.waitpid(child, 0) == (child, 0)
        elif reason == "rights":
            self.wire.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                         struct.pack("=i", 0))])
        else:
            self.wire.send(packet + b"x" if reason == "oversized" else packet)
            if reason in ("trailing", "empty"):
                self.wire.send(packet if reason == "trailing" else b"")
        return len(packet)

def control_parent(entry, mode, original):
    handoff = synthetic_scope(entry, os.getppid())
    handoff.receipt.update(
        exercise_sha256=original, runner={"sha256": {entry._RUNNER: "a" * 64}},
    )
    scope = entry.InstalledForeground.__init__.__globals__
    scope["_admitted_handoff"] = handoff
    scope["require_live_drivers"] = lambda _: None  # The test process only.
    with entry.fixture_modules(handoff) as load:
        mod = load(entry._FOREGROUND_CONTROLS)
        if mode.startswith("result-"):
            result_parent(entry, handoff, mod, mode)
            return
        if mode == "controls-case":
            with entry.InstalledSendCase(
                handoff, SimpleNamespace(_workspace=workspace),
                browser="brave", container_id="d" * 64, artifacts=None,
                deadline=monotonic() + 8,
            ) as case:
                try:
                    case.spawn_repeat()
                except ValueError:
                    pass
                else:
                    raise AssertionError("repeat without primary release")
                held = case.spawn_primary()
                try:
                    held.authorize()
                    plan = held._controls
                    assert plan.held._process is held.process
                    try:
                        case.collect_primary()
                    except mod.ForegroundResultRefused:
                        pass
                    else:
                        raise AssertionError("accepted a primary without retired Send slots")
                    for launch in (case.spawn_primary, case.spawn_repeat):
                        try:
                            launch()
                        except ValueError:
                            pass
                        else:
                            raise AssertionError("a refused case launched another owner")
                    assert case.primary is held and case.repeat is None
                    print(plan.held.reap(deadline=monotonic() + 5))
                finally:
                    os.close(held.master)
            return
        binding = mod.release_scope(commit, admission, workspace, root, "c" * 64)
        deadline = monotonic() + 8
        role = "repeat" if mode == "controls-repeat" else "primary"
        with mod.release.WorkspaceReleaseRelay(binding, deadline=deadline) as relay:
            plan = mod.ParentForegroundControls(role, relay, browser="brave", deadline=deadline)
            try:
                if role == "repeat":
                    try:
                        entry.InstalledForeground(handoff, workspace, root, controls=plan)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("repeat without collected primary")
                    # The release coordination end-to-end tests supply the full
                    # primary proof; exercising the repeat FD shape here is synthetic.
                    relay._phase = "collected"
                held = entry.InstalledForeground(handoff, workspace, root, controls=plan)
                try:
                    try:
                        entry.InstalledForeground(handoff, workspace, root, controls=plan)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("role plan rebound to another launch")
                    held.authorize()
                    assert plan.held._process is held.process
                    assert all(attempt._inherit.fileno() < 0 for attempt in plan.attempts)
                    assert relay._loan.fileno() < 0
                    assert plan._result_loan.fileno() < 0
                    print(plan.held.reap(deadline=deadline))
                finally:
                    held.refuse()
                    os.close(held.master)
            finally:
                plan.close()

def result_parent(entry, handoff, mod, mode):
    browser = "brave" if mode in (
        "result-brave", "result-history-only", "result-no-history", "result-mismatch",
    ) else "firefox"
    (batch / "result-enabled").touch()
    with entry.InstalledSendCase(
        handoff, SimpleNamespace(_workspace=workspace, mode=mode),
        browser=browser, container_id="d" * 64, artifacts=None, deadline=monotonic() + 8,
    ) as case:
        def authorize(foreground, stack):
            stack.callback(os.close, foreground.master)
            foreground.authorize()
            controls = foreground._controls
            for attempt in controls.attempts:
                # Substitute only Send retirement, not the result or release transport.
                attempt.bind(controls.held, deadline=monotonic() + 5)
                attempt._phase = mod.send.SendPhase.RETIRED
                attempt._wire.sock.close()
            return controls.held

        with ExitStack() as stack:
            primary = case.spawn_primary()
            held = authorize(primary, stack)
            os.write(primary.master, b"\\n")
            if mode == "result-already-reaped":
                assert primary.process.wait(timeout=5) == 0
            if mode not in ("result-brave", "result-firefox"):
                try:
                    case.collect_primary()
                except mod.ForegroundResultRefused as refusal:
                    assert str(refusal) == "installed-foreground-result-unverified"
                else:
                    raise AssertionError("unverified result accepted")
                try:
                    case.spawn_repeat()
                except ValueError:
                    pass
                else:
                    raise AssertionError("repeat launched after refused result")
                if mode != "result-already-reaped":
                    assert held.reap(deadline=monotonic() + 5) == (7 if mode == "result-nonzero" else 0)
                print("refused")
                return
            evidence = case.collect_primary()
            assert set(evidence) == {"primary", "primary_original_open_code"}
            assert evidence["primary"]["provider_receipt_sha256"] == "3" * 64
            assert evidence["primary_original_open_code"]["queue_id_sha256"] == "4" * 64
            assert held.exit_code == primary.process.returncode == 0
            if mode == "result-firefox":
                try:
                    case.spawn_repeat()
                except ValueError:
                    pass
                else:
                    raise AssertionError("Firefox repeat launched")
            else:
                repeat = case.spawn_repeat()
                repeat_held = authorize(repeat, stack)
                try:
                    case.collect_repeat()
                except ValueError:
                    pass
                else:
                    raise AssertionError("repeat collection without history delivery")
                try:
                    case.deliver_repeat()
                except ValueError:
                    pass
                else:
                    raise AssertionError("repeat history loan blocked the invitation")
                # Synthetic browser-enrollment success. The fixture PTY tests
                # exercise the independent reviews and original invitation.
                case._reviewed_panels.add("repeat")
                case.deliver_repeat()
                os.write(repeat.master, b"\\n")
                evidence = case.collect_repeat()
                assert set(evidence) == {"repeat"}
                assert evidence["repeat"]["provider_receipt_sha256"] == "9" * 64
                assert repeat_held.exit_code == repeat.process.returncode == 0
                try:
                    case.collect_repeat()
                except ValueError:
                    pass
                else:
                    raise AssertionError("repeat collection replayed")
            print("collected")

def invalid_control(out, permit, mode, slave):
    with ExitStack() as stack:
        endpoints = []
        for _ in range(4):
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack.enter_context(left)
            stack.enter_context(right)
            right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            endpoints.append(right.fileno())
        if mode == "controls-duplicate":
            endpoints[2] = endpoints[1]
        elif mode == "controls-tty":
            endpoints[2] = slave
        elif mode == "controls-short":
            endpoints.pop()
        role = 3 if mode == "controls-unknown-role" else 1
        expires = monotonic_ns() + 8_000_000_000
        if mode == "controls-expired":
            expires = 1
        magic = b"OSF2" if mode == "controls-legacy-resultless" else b"OSF3"
        frame = magic + permit[4:] + struct.pack(
            "!BQ32s", role, expires, bytes.fromhex("c" * 64)
        )
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                      struct.pack(f"={len(endpoints)}i", *endpoints))]
        out.sendmsg([frame], ancillary)
        if mode == "controls-trailing":
            out.send(b"extra")

def parent():
    mode, original = sys.argv[1:]
    entry = fixture("exercise_code.py")
    if mode in ("controls-primary", "controls-repeat", "controls-case", "controls-case-empty") or mode.startswith("result-"):
        control_parent(entry, mode, original)
        return
    if mode in ("exact", "changed-child-command", "archive-case", "interrupted-before-handback") or mode.startswith("archive-stock-"):
        # Exercise the real Popen custody and permit with the synthetic
        # contents above. The real live-driver guard is separately tested.
        handoff = synthetic_scope(entry, os.getppid())
        handoff.receipt.update(
            exercise_sha256=original, runner={"sha256": {entry._RUNNER: "a" * 64}},
        )
        scope = entry.InstalledForeground.__init__.__globals__
        scope["_admitted_handoff"] = handoff
        scope["require_live_drivers"] = lambda _: None
        scope["disk_mount"] = lambda _: handoff.mount
        scope["stock_send_environment"] = stock_environment
        if mode == "interrupted-before-handback":
            held = entry.InstalledForeground.__new__(entry.InstalledForeground)
            launch_process = subprocess.Popen
            def interrupt_after_exec(*args, **kwargs):
                child = launch_process(*args, **kwargs)
                signal.raise_signal(signal.SIGINT)
                return child
            subprocess.Popen = interrupt_after_exec
            try:
                held.__init__(handoff, workspace, root)
            except KeyboardInterrupt:
                assert type(held.process) is launch_process
                assert held._spawn_uncertain is False
                assert held._permission.fileno() == -1
                assert os.isatty(held.master)
                assert held.process.wait(timeout=5) != 0
                os.close(held.master)
                print("retained")
                return
            finally:
                subprocess.Popen = launch_process
            raise AssertionError("interrupted foreground returned successfully")
        browser = ("firefox" if mode == "archive-stock-firefox" else "brave"
                   if mode.startswith("archive-stock-") else None)
        if browser is not None:
            environment = stock_environment(
                handoff.runner, batch, browser=browser
            )
            if mode == "archive-stock-wrong-registry":
                environment["OC_BOX_STATE_HOME"] += "-changed"
            os.environ.clear()
            os.environ.update(environment)
            (batch / "archive-mode").write_text(mode)
        with entry.fixture_modules(handoff) if browser is not None else nullcontext() as load:
            try:
                held = entry.InstalledForeground(
                    handoff, workspace, root, archive_browser=browser,
                    archive_operation=archive_operation_for(mode),
                )
            except ValueError:
                assert mode == "archive-stock-wrong-registry"
                print(1)
                return
            try:
                process = held.process
                assert type(process) is subprocess.Popen
                if mode == "changed-child-command":
                    held._command += ("extra",)
                    try:
                        held.authorize()
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("altered child admitted")
                else:
                    held.authorize()
                try:
                    held.authorize()
                except ValueError:
                    pass
                else:
                    raise AssertionError("permit replay accepted")
                assert held.process is process
                if browser is None:
                    print(process.wait(timeout=8))
                else:
                    archive_parent(held, load(entry._ARCHIVE_FOREGROUND), mode)
            finally:
                held.refuse()
                os.close(held.master)
        return
    permit = b"OSF1" + original.encode() + b"a" * 128
    kind = socket.SOCK_STREAM if mode == "stream" else socket.SOCK_SEQPACKET
    out, held = socket.socketpair(socket.AF_UNIX, kind)
    with out, held:
        held.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        if mode == "wrong-interpreter":
            python.unlink()
            python.symlink_to("/usr/bin/false")
        master, slave = pty.openpty()
        try:
            argv = [
                str(python), "-I", "-S", "-B", "-c",
                entry._FOREGROUND_BOOTSTRAP, str(held.fileno()),
            ]
            process = subprocess.Popen(
                argv, executable="/proc/self/exe", start_new_session=True,
                stdin=slave, stdout=slave, stderr=slave,
                pass_fds=(held.fileno(),) if mode != "missing-fd" else (),
            )
            held.close()
            if mode not in ("missing-fd", "no-permit", "wrong-interpreter", "stream"):
                if mode == "other-sender":
                    sender = os.fork()
                    if sender == 0:
                        out.send(permit)
                        os._exit(0)
                    assert os.waitpid(sender, 0) == (sender, 0)
                elif mode == "rights":
                    out.sendmsg([permit], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                            struct.pack("=i", slave))])
                elif mode.startswith("controls-"):
                    invalid_control(out, permit, mode, slave)
                elif mode.startswith("archive-invalid-"):
                    suffix = {
                        "code": b"X", "extra": b"BB", "loan": b"B", "replay": b"B",
                        "operation": b"BD",
                    }[mode.rsplit("-", 1)[1]]
                    packet = b"OSFA" + permit[4:] + suffix
                    if mode == "archive-invalid-loan":
                        out.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                struct.pack("=i", slave))])
                    else:
                        out.send(packet)
                        if mode == "archive-invalid-replay":
                            out.send(packet)
                else:
                    out.send(permit + (b"x" if mode == "oversized" else b""))
                    if mode == "replay":
                        out.send(permit)
            out.shutdown(socket.SHUT_WR)
            print(process.wait(timeout=8))
        finally:
            os.close(slave)
            os.close(master)

def archive_parent(foreground, archive, mode):
    deadline = monotonic() + 5
    result = foreground._archive_result
    try:
        # The controlling PTY remains the independent foreground input path.
        result.wait_ready(deadline=deadline)
        assert os.write(foreground.master, b"APPROVE ARCHIVE HANDOFF\\n") == 24
        if mode == "archive-stock-reaped":
            assert foreground.process.wait(timeout=5) == 0
        current = result.collect(deadline=deadline)
        if mode == "archive-stock-session":
            from _installed_studio_fixture import archive_session_scope
            assert current == archive_session_scope.sha256_payload(
                {"source": {"origin": "workspace", "store": workspace,
                            "id": archive_session_scope.ROOT}, "sessions": [{"A": 1}, {"B": 2}]}
            )
        else:
            assert current is True
    except archive.ArchiveForegroundUnverified as refusal:
        assert str(refusal) == "installed-archive-foreground-unverified"
        assert mode not in ("archive-stock-brave", "archive-stock-firefox", "archive-stock-restore", "archive-stock-session")
        if mode != "archive-stock-reaped":
            code = foreground.reap_archive(deadline=deadline)
            assert code == (7 if mode == "archive-stock-nonzero" else 0)
        print("refused")
    else:
        assert mode in ("archive-stock-brave", "archive-stock-firefox", "archive-stock-restore", "archive-stock-session")
        assert foreground.process.returncode == result.held.exit_code == 0
        print("verified")
    try:
        result.collect(deadline=deadline)
    except archive.ArchiveForegroundUnverified:
        pass
    else:
        raise AssertionError("archive result replayed")

if __name__ == "__main__":
    parent()
"""

_PRODUCT = b"""\
import os
from pathlib import Path
import sys

def state_root():
    return Path(os.environ["OC_BOX_STATE_HOME"])

def find_workspace(*, workspace_id):
    return (
        state_root() / "workspaces" / workspace_id / "workspace.json",
        {"id": workspace_id, "ready": True, "opencode_version": "2.4.1"},
    )

def entrypoint():
    batch = Path.cwd()
    assert Path(sys.executable) == batch / "installation/bin/python"
    assert os.path.samefile(sys.executable, "/proc/self/exe")
    assert sys.argv == [
        str(batch / "installation/bin/oc-box"), "web", "--studio", "--workspace",
        "a" * 32, "--session", "sesSynthetic",
    ]
    assert sys.modules["__main__"].__file__ == sys.argv[0]
    assert os.getpid() == os.getsid(0) == os.getpgrp() == os.tcgetpgrp(0)
    assert all(os.path.samestat(os.fstat(0), os.fstat(fd)) for fd in (1, 2))
    assert "/site/" in __file__
    (batch / "entered").touch()
    if (batch / "archive-mode").exists():
        from . import web_studio_installed
        return web_studio_installed.exercise_console()
    return 0 if (batch / "result-enabled").exists() else 17
"""

_ARCHIVE_RUNTIME = b"""\
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace as S
from time import monotonic
import os

from .web_manager_archive_receiver import Receiver
from .web_studio_guest_prepared_carrier import _SessionTreeResult

class Result(S): pass
class Release(S): pass
class WorkspaceHistoryReceipt: pass
class Status(S): pass
class Handoff(S): pass
class Audience(S): pass
class LocalResult(S):
    def status(self):
        return self.outcome

retained = S(Release=Release)
Step = S(WORKSPACE_COMPLETE=object())
DrainReview = S(VERIFIED=object())
ArchiveReceiverRetirement = S(VERIFIED=object(), UNCONFIRMED=object())
browser = S(Outcome=S(CLOSED=object()))
operations = S(
    Status=Status, State=S(COMPLETED=object(), FAILED=object()),
    Operation=S(WORKSPACE_BACKUP=object(), WORKSPACE_RESTORE=object(), SESSION_BACKUP=object()),
    LocalResult=LocalResult,
)
actions = S(_ResidentArchiveHandoff=Handoff, _ArchiveResultAudience=Audience)
observation = None

@contextmanager
def _observe_installed_workspace(launcher, path, root, *, deadline, service):
    assert os.getpid() == os.getsid(0) == os.getpgrp() == os.tcgetpgrp(0)
    assert launcher == Path.cwd() / "installation/bin/oc-box"
    assert path == Path(os.environ["OC_BOX_STATE_HOME"]) / "workspaces" / ("a" * 32) / "workspace.json"
    assert root == "sesSynthetic" and monotonic() < deadline
    global observation
    observation = S(result=None, service=service)
    yield observation

def exercise_console():
    mode = (Path.cwd() / "archive-mode").read_text()
    op = operations.Operation
    action = op.SESSION_BACKUP if mode == "archive-stock-other-operation" else op.WORKSPACE_BACKUP
    if mode in ("archive-stock-restore", "archive-stock-backup-with-restore-result"):
        action = op.WORKSPACE_RESTORE
    if mode.startswith("archive-stock-session") and mode != "archive-stock-session-with-backup-result":
        action = op.SESSION_BACKUP
    workspace_action = Status(
        state=operations.State.FAILED if mode == "archive-stock-writer" else operations.State.COMPLETED,
    )
    launch = S(_workspace_only=True, _archive_receiver=Receiver(), _terminal_binding=None)
    launch.state = S(_reads=S(_session_backup_proposals=object()))
    launch._workspace_handoff = Handoff(
        audience=Audience(operation=action),
        result=LocalResult(outcome=workspace_action, _entry=S(operation=action)),
    )
    assert observation.service(launch, deadline=monotonic() + 5) is True
    assert os.read(0, 64) == b"APPROVE ARCHIVE HANDOFF\\n"
    history = WorkspaceHistoryReceipt()
    if action is op.SESSION_BACKUP:
        from _installed_studio_fixture import archive_session_scope as scope
        launch._identity = object()
        launch._history = history.source = S(identity=launch._identity)
        launch.transport = S(_selected_project="a", _selected=S(directory="/synthetic/project", session="sesSynthetic"))
        handoff = launch._workspace_handoff
        handoff.session_backup = S(root=scope.ROOT, members=(
            (scope.ROOT, None, "a", "/synthetic/project", None, None),
            (scope.CHILD, scope.ROOT, "a", "/synthetic/project", None, None),
        ))
        handoff.actions = S(_checked_backup_exports=lambda *_: [{"A": 1}, {"B": 2}])
        launch.owner = S(custody=S(_checked=history.source, _tree_result=_SessionTreeResult(
            source=history.source, handoff=handoff, path_kind=None,
            matched=mode != "archive-stock-session-unmatched",
        )))
    if mode != "archive-stock-exit-only":
        observation.result = Result(
            launch=S() if mode == "archive-stock-other-launch" else launch,
            step=Step.WORKSPACE_COMPLETE, browser=browser.Outcome.CLOSED,
            retained=False, interrupted=False,
            history=history, release=Release(verdict=DrainReview.VERIFIED),
            workspace_action=workspace_action,
            archive_receiver_retirement=(
                ArchiveReceiverRetirement.UNCONFIRMED
                if mode == "archive-stock-receiver" else ArchiveReceiverRetirement.VERIFIED
            ),
        )
    return False if mode == "archive-stock-bool-exit" else 0
"""

_CASE = b"""\
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import struct
import sys

from . import foreground_controls as wire

ROOT = "sesSynthetic"

def claim_stage(handoff, staged, *, browser, artifacts):
    assert staged._workspace == "a" * 32
    return getattr(staged, "mode", "pinned-case-plan").encode(), b"pinned-stage"

def verify_stage(staged, binding, *, deadline):
    assert binding == b"pinned-stage"

@contextmanager
def observe_console(handoff, controls, plan, *, workspace, root, result):
    assert workspace == "a" * 32 and root == "sesSynthetic"
    assert os.getpid() == os.getsid(0) == os.getpgrp() == os.tcgetpgrp(0)
    assert sys.modules["__main__"].__file__ == sys.argv[0] == str(handoff.args.oc_box)
    assert "/fixtures/" in __file__
    (Path.cwd() / "case-bound").touch()
    if not plan.startswith(b"result-"):
        assert plan == b"pinned-case-plan"
        assert controls.role == "primary"
        assert tuple(controls.sends) == ("primary", "primary_original_open_code")
        yield
        return
    mode = plan.decode()
    browser = "brave" if mode in (
        "result-brave", "result-history-only", "result-no-history", "result-mismatch",
    ) else "firefox"
    child, scope = controls.release, controls.scope
    # This synthetic process supplies no actual browser/native/provider
    # evidence. It proves transport, custody and the join with the real relay.
    repeat = None
    if controls.role == "repeat":
        from hashlib import sha256
        epoch = ["c" * 64, "d" * 64]
        with child._use():
            request = wire.release._encode(
                wire.release._REQUEST, {"binding": scope._wire(), "epoch": epoch},
            )
            wire.release._write_one(child._sock, request, child._current)
            packet = wire.release._read_one(
                child._sock, child._parent, child._current, child._deadline,
            )
            assert wire.release._projection(packet, scope).provider_receipt_sha256s == (
                "3" * 64, "6" * 64,
            )
        repeat = dict.fromkeys(wire._REPEAT_PROOF_FIELDS, "a" * 64)
        repeat["repeat_verified_prior_stop_receipt_sha256"] = sha256(packet).hexdigest()
        repeat["repeat_reaped_owner_sha256"] = wire.release.owner_digest(epoch)
    assert os.read(0, 1) == b"\\n"
    try:
        yield
    except SystemExit as status:
        assert type(status.code) is int and status.code == 0
        emit_result(mode, browser, controls, result, repeat)
        if mode == "result-nonzero":
            raise SystemExit(7)
        raise

def emit_result(mode, browser, controls, result, repeat):
    role, scope, child = controls.role, controls.scope, controls.release
    evidence = {}
    for label, (user, assistant, provider) in zip(
        controls.sends, ("123", "456") if role == "primary" else ("789",), strict=True,
    ):
        evidence[label] = {
            "queue_id_sha256": user * 64,
            "native": {
                "root_sha256": scope.root_sha256,
                "user_id_sha256": user * 64,
                "assistant_id_sha256": assistant * 64,
                "prompt_sha256": "a" * 64,
                "reply_sha256": "b" * 64,
            },
            "checks": dict.fromkeys(wire._CHECKS, True),
            "provider_requests": 1,
            "provider_receipt_sha256": provider * 64,
        }
    if browser == "brave" and role == "primary" and mode != "result-no-history":
        projection = {
            "workspace_sha256": scope.workspace_sha256,
            "container_sha256": scope.container_sha256,
            "root_sha256": scope.root_sha256,
            "generation_sha256": "a" * 64,
            "started_at_sha256": "b" * 64,
            "scope_sha256": "c" * 64,
            "history_sha256": "d" * 64,
            "history_count": 7,
            "event_id_sha256s": [str(i) * 64 for i in range(6)],
            "event_sequence": 7,
            "receipts": {
                label: {key: row["native"][key] for key in wire.release._RECEIPT}
                for label, row in evidence.items()
            },
        }
        providers = ["3" * 64, ("7" if mode == "result-mismatch" else "6") * 64]
        packet = wire.release._encode(
            wire.release._RELEASE,
            {"binding": scope._wire(), "release": projection, "providers": providers},
        )
        with child._use():
            wire.release._write_one(child._sock, packet, child._current)
    if mode == "result-history-only":
        return
    if mode in (
        "result-brave", "result-firefox", "result-no-history", "result-mismatch",
        "result-already-reaped", "result-nonzero",
    ):
        result.publish(browser=browser, evidence=evidence, repeat=repeat)
        return

    record = wire._result_record(scope, role, browser, result._case_sha256, evidence)
    if mode == "result-wrong-role":
        record["role"] = "repeat"
    elif mode == "result-wrong-browser":
        record["browser"] = "brave"
    elif mode == "result-wrong-case":
        record["case_sha256"] = "d" * 64
    elif mode == "result-wrong-source":
        record["binding"][0] = "d" * 64
    elif mode == "result-wrong-root":
        evidence["primary"]["native"]["root_sha256"] = "d" * 64
    elif mode == "result-absent-field":
        del evidence["primary"]["checks"]["native_inbox_empty"]
    elif mode == "result-extra-field":
        evidence["primary"]["views"] = "unexpected"
    elif mode == "result-boolean-count":
        evidence["primary"]["provider_requests"] = True
    packet = wire.release._encode(wire._RESULT, record)
    sock = result._sock
    if mode == "result-foreign-pid":
        sender = os.fork()
        if sender == 0:
            sock.send(packet)
            os._exit(0)
        assert os.waitpid(sender, 0) == (sender, 0)
    elif mode == "result-rights":
        sock.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=i", 0))])
    else:
        sock.send(packet.ljust(wire.release._LIMIT + 1, b"x") if mode == "result-oversize" else packet)
        if mode == "result-trailing":
            sock.send(packet)
        elif mode == "result-empty-packet":
            sock.send(b"")
    sock.shutdown(socket.SHUT_WR)
"""


def sha(code):
    return hashlib.sha256(code).hexdigest()


class InstalledForegroundTests(unittest.TestCase):
    def test_interrupt_before_handback_retains_the_original_spawn_and_pty(self):
        self.assertEqual(
            self.run_process("interrupted-before-handback"), (b"retained\n", False)
        )

    def run_process(self, mode):
        with TemporaryDirectory() as root:
            batch = Path(root).resolve()
            staged = batch / "inputs/exercise.py"
            staged.parent.mkdir()
            staged.write_text(_EXERCISE)
            original = sha(staged.read_bytes())
            if mode == "changed-exercise":
                staged.write_text(_EXERCISE + "\n")
            staged.chmod(0o400)
            (batch / "exercise_code.py").write_bytes(
                Path(exercise.__file__).read_bytes()
            )
            (batch / "runner.py").write_bytes(Path(runner.__file__).read_bytes())
            launcher = batch / "installation/bin/oc-box"
            launcher.parent.mkdir(parents=True)
            python = launcher.with_name("python")
            python.symlink_to(Path(sys.executable).resolve(strict=True))
            code = (
                f"#!{python}\nfrom oc_box.oc_box import entrypoint\n"
                "if __name__ == '__main__':\n    raise SystemExit(entrypoint())\n"
            ).encode()
            launcher.write_bytes(code + (b"# changed\n" if mode == "launcher" else b""))
            launcher.chmod(0o700)
            (batch / "pins").write_text(f"{sha(_PRODUCT)} {sha(code)}")
            product = batch / "site/oc_box"
            product.mkdir(parents=True)
            (product / "__init__.py").write_bytes(b"# pinned package\n")
            (product / "oc_box.py").write_bytes(
                _PRODUCT + (b"# changed\n" if mode == "package" else b"")
            )
            members = {
                "web_studio_installed.py": _ARCHIVE_RUNTIME,
                "web_manager_archive_receiver.py": b"class Receiver: pass\n",
                "web_studio_guest_prepared_carrier.py": (
                    b"from types import SimpleNamespace\nclass _SessionTreeResult(SimpleNamespace): pass\n"
                ),
                "web_studio_guest_prepared_wire.py": b"class TreePathKind:\n    NULL = 1\n    EMPTY = 2\n",
                "session_backups.py": (
                    b"import json\n"
                    b"def _json(value): return json.dumps(value, sort_keys=True).encode('ascii')\n"
                    b"def _review(value): assert len(value['sessions']) == 2\n"
                ),
            }
            for name, code in members.items():
                (product / name).write_bytes(code)
            (batch / "archive-pins").write_text(
                json.dumps({name: sha(code) for name, code in members.items()})
            )
            for path in product.iterdir():
                path.chmod(0o600)
            staged_fixtures = batch / "fixtures"
            staged_fixtures.mkdir()
            pins = {}
            for name in (
                "archive_foreground.py",
                "archive_session_scope.py",
                "foreground_case.py",
                "foreground_controls.py",
                "send_coordination.py",
                "session_tree_target.py",
                "workspace_release_coordination.py",
            ):
                code = (
                    _CASE
                    if name == "foreground_case.py"
                    else (
                        Path(exercise.__file__).parent
                        / "studio_installed_fixture"
                        / name
                    ).read_bytes()
                )
                member = staged_fixtures / name
                pins[name] = sha(code)
                if mode == "controls-changed-pins" and name == "foreground_controls.py":
                    code += b"\n"
                member.write_bytes(code)
                member.chmod(0o400)
            (batch / "fixture-pins").write_text(json.dumps(pins))
            output = subprocess.run(
                [sys.executable, "-I", "-S", "-B", staged, mode, original],
                cwd=batch,
                env=runner._ENV,
                capture_output=True,
                check=True,
                timeout=12,
            )
            self.assertEqual(output.stderr, b"")
            if mode.startswith("controls-case"):
                return (
                    output.stdout,
                    (batch / "case-bound").exists(),
                    (batch / "entered").exists(),
                )
            if mode.startswith(("controls-", "archive-invalid-")):
                self.assertFalse((batch / "entered").exists())
                return output.stdout, (batch / "checks-started").exists()
            return output.stdout, (batch / "entered").exists()

    def test_exact_script_runs_as_main_in_pinned_interpreter_and_controlling_pty(self):
        self.assertEqual(self.run_process("exact"), (b"17\n", True))

    def test_refusals_do_not_enter_the_installed_console(self):
        for mode in (
            "no-permit",
            "stream",
            "missing-fd",
            "other-sender",
            "rights",
            "oversized",
            "replay",
            "changed-child-command",
            "changed-exercise",
            "wrong-interpreter",
            "launcher",
            "package",
        ):
            with self.subTest(mode=mode):
                self.assertEqual(self.run_process(mode), (b"1\n", False))

    def test_exact_primary_and_repeat_loan_shapes(self):
        for role in ("primary", "repeat"):
            with self.subTest(role=role):
                self.assertEqual(self.run_process(f"controls-{role}"), (b"19\n", True))

    def test_authenticated_case_plan_wraps_exact_installed_console(self):
        self.assertEqual(self.run_process("controls-case"), (b"17\n", True, True))
        self.assertEqual(
            self.run_process("controls-case-empty"), (b"1\n", False, False)
        )

    def test_exact_owner_results_arrive_for_brave_primary_repeat_and_firefox(self):
        for browser in ("brave", "firefox"):
            with self.subTest(browser=browser):
                self.assertEqual(
                    self.run_process(f"result-{browser}"), (b"collected\n", True)
                )

    def test_owner_result_and_independent_history_are_required(self):
        for reason in ("history-only", "no-history", "mismatch"):
            with self.subTest(reason=reason):
                self.assertEqual(
                    self.run_process(f"result-{reason}"), (b"refused\n", True)
                )

    def test_owner_result_refuses_unbound_incomplete_or_unclean_evidence(self):
        for reason in (
            "wrong-role",
            "wrong-browser",
            "wrong-case",
            "wrong-source",
            "wrong-root",
            "absent-field",
            "extra-field",
            "boolean-count",
            "foreign-pid",
            "rights",
            "oversize",
            "trailing",
            "empty-packet",
            "already-reaped",
            "nonzero",
        ):
            with self.subTest(reason=reason):
                self.assertEqual(
                    self.run_process(f"result-{reason}"), (b"refused\n", True)
                )

    def test_build_home_console_has_no_archive_observation(self):
        self.assertEqual(self.run_process("archive-case"), (b"17\n", True))

    def test_stock_archive_console_requires_no_send_loan_and_yields_exact_result(self):
        for browser in ("brave", "firefox"):
            with self.subTest(browser=browser):
                self.assertEqual(
                    self.run_process(f"archive-stock-{browser}"), (b"verified\n", True)
                )
        self.assertEqual(
            self.run_process("archive-stock-wrong-registry"), (b"1\n", False)
        )

    def test_archive_result_requires_exact_writer_and_receiver_then_clean_wire_and_reap(
        self,
    ):
        for reason in (
            "exit-only",
            "bool-exit",
            "other-launch",
            "other-operation",
            "writer",
            "receiver",
            "wire-other-sender",
            "wire-rights",
            "wire-oversized",
            "wire-trailing",
            "wire-empty",
            "reaped",
            "nonzero",
        ):
            with self.subTest(reason=reason):
                self.assertEqual(
                    self.run_process(f"archive-stock-{reason}"), (b"refused\n", True)
                )

    def test_invalid_archive_permit_never_loads_the_child(self):
        for reason in ("code", "extra", "loan", "replay", "operation"):
            with self.subTest(reason=reason):
                self.assertEqual(
                    self.run_process(f"archive-invalid-{reason}"), (b"1\n", False)
                )

    def test_restore_foreground_rejects_backup_or_unrequested_restore_result(self):
        self.assertEqual(
            self.run_process("archive-stock-restore"), (b"verified\n", True)
        )
        for reason in ("restore-with-backup-result", "backup-with-restore-result"):
            with self.subTest(reason=reason):
                self.assertEqual(
                    self.run_process(f"archive-stock-{reason}"), (b"refused\n", True)
                )

    def test_session_backup_requires_a_checked_tree_from_the_original_release(self):
        self.assertEqual(
            self.run_process("archive-stock-session"), (b"verified\n", True)
        )
        for reason in ("unmatched", "with-backup-result"):
            with self.subTest(reason=reason):
                self.assertEqual(
                    self.run_process(f"archive-stock-session-{reason}"),
                    (b"refused\n", True),
                )

    def test_bad_role_descriptors_refuse_before_loading_child_code(self):
        for reason in (
            "duplicate",
            "tty",
            "short",
            "unknown-role",
            "expired",
            "trailing",
            "legacy-resultless",
        ):
            with self.subTest(reason=reason):
                self.assertEqual(
                    self.run_process(f"controls-{reason}"), (b"1\n", False)
                )

    def test_role_adoption_requires_pinned_fixture_code(self):
        self.assertEqual(self.run_process("controls-changed-pins"), (b"1\n", True))

    def test_fabricated_handoff_cannot_reach_the_process_spawn(self):
        with patch.object(exercise.subprocess, "Popen") as spawn:
            with self.assertRaises(ValueError):
                exercise.InstalledForeground(object(), "a" * 32, "sesSynthetic")
        spawn.assert_not_called()

    def test_custody_still_requires_the_live_driver_gate(self):
        handoff = object()
        with (
            patch.object(exercise, "_admitted_handoff", handoff),
            patch.object(exercise.subprocess, "Popen") as spawn,
        ):
            with self.assertRaises(exercise.LiveDriversUnavailable):
                exercise.InstalledForeground(handoff, "a" * 32, "sesSynthetic")
            with self.assertRaises(exercise.LiveDriversUnavailable):
                exercise.InstalledSendCase(
                    handoff,
                    None,
                    browser="brave",
                    container_id="c" * 64,
                    artifacts=None,
                    deadline=None,
                )
        spawn.assert_not_called()

    def test_setup_still_requires_the_live_driver_gate(self):
        handoff = SimpleNamespace(
            profile="studio-workspace-only-v2", parent=os.getppid()
        )
        with patch.object(exercise, "_admitted_handoff", handoff):
            with self.assertRaises(exercise.LiveDriversUnavailable):
                with exercise.prepare_installed_send_case(
                    handoff, "brave", artifacts=None, deadline=None
                ):
                    self.fail("prepared an installed case without a live driver")

    def test_stock_foreground_does_not_inherit_build_home_or_redirect_engine(self):
        batch = Path("/synthetic-batches/studio-external-12345678")
        runtime = Path("/run/user/1500")
        home = exercise._STOCK_HOMES / "studio-brave"
        account = SimpleNamespace(
            pw_uid=1500, pw_gid=1600, pw_name=home.name, pw_dir=str(home)
        )
        nodes = {
            exercise._STOCK_HOMES: SimpleNamespace(
                st_uid=0, st_mode=stat.S_IFDIR | 0o755
            ),
            runtime / "bus": SimpleNamespace(st_uid=1500, st_mode=stat.S_IFSOCK),
        }
        with (
            patch.object(exercise.os, "getuid", return_value=1500),
            patch.object(exercise.os, "geteuid", return_value=1500),
            patch.object(exercise.os, "getgid", return_value=1600),
            patch.object(exercise.os, "getegid", return_value=1600),
            patch.object(exercise.pwd, "getpwuid", return_value=account),
            patch.object(exercise, "canonical", side_effect=lambda path: path),
            patch.object(exercise, "private") as private,
            patch.object(Path, "lstat", autospec=True, side_effect=nodes.__getitem__),
        ):
            expected = {
                **runner._ENV,
                "PATH": "/usr/bin",
                "HOME": str(home),
                "USER": home.name,
                "LOGNAME": home.name,
                "XDG_RUNTIME_DIR": str(runtime),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
                "OC_BOX_STATE_HOME": str(batch / "send-workspace/registry"),
            }
            self.assertEqual(
                exercise.stock_send_environment(runner, batch, browser="brave"),
                expected,
            )
            private.assert_any_call(home, directory=True)
            private.assert_any_call(runtime, directory=True)
            with self.assertRaises(ValueError):
                exercise.stock_send_environment(runner, batch, browser="firefox")

            inputs = batch / "inputs"
            args = SimpleNamespace(
                batch=batch,
                source=Path("/synthetic-source"),
                runner=Path("/synthetic-runner"),
                admission=batch / "admission.json",
                fixture_dir=inputs / "live-fixtures",
                oc_box=batch / "installation/bin/oc-box",
                opencode_v2=inputs / "opencode",
                image_archive=inputs / "image.archive",
            )
            prerequisite = SimpleNamespace(
                _host_guard=lambda: None, _private_parent=lambda *_: batch.parent
            )
            with (
                patch.object(Path, "cwd", return_value=batch),
                patch.object(exercise, "__file__", str(inputs / "exercise.py")),
                patch.object(exercise, "disk_mount", return_value=b"42"),
                patch.object(
                    exercise.subprocess,
                    "run",
                    side_effect=lambda argv, **_: SimpleNamespace(
                        returncode=int(argv[1] == "--container")
                    ),
                ),
                patch.dict(os.environ, expected, clear=True),
            ):
                placement = (
                    args,
                    runner,
                    prerequisite,
                    None,
                    {"--work-dir": batch.parent},
                )
                self.assertEqual(
                    exercise.admit_placement(*placement, archive_browser="brave"), b"42"
                )
                for browser in (None, "firefox"):
                    with (
                        self.subTest(archive_browser=browser),
                        self.assertRaises(ValueError),
                    ):
                        exercise.admit_placement(*placement, archive_browser=browser)
                os.environ["OC_BOX_STATE_HOME"] += "-changed"
                with self.assertRaises(ValueError):
                    exercise.admit_placement(*placement, archive_browser="brave")

            nodes[runtime / "bus"].st_mode = stat.S_IFLNK
            with self.assertRaises(ValueError):
                exercise.stock_send_environment(runner, batch)

    def test_mismatched_source_refuses_before_loading_runner_code(self):
        args = SimpleNamespace(
            source=Path("/another-source"),
            runner=Path("/synthetic-runner"),
            expect_commit="a" * 40,
        )
        opts = {"--source": "/admitted-source", "--expect-commit": args.expect_commit}
        with (
            patch.object(exercise, "canonical", side_effect=lambda path: path),
            patch.object(exercise, "parent_options", return_value=(os.getppid(), opts)),
            patch.object(exercise, "bootstrap_runner") as load,
        ):
            with self.assertRaises(ValueError):
                exercise.admit_exercise(
                    args, exercise=os.getppid(), expected=("b" * 64,) * 3
                )
        load.assert_not_called()
