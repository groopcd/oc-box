"""Direct-child tests with synthetic files; no Podman mount/admission proof."""

from contextlib import closing, contextmanager, nullcontext
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from time import monotonic
import unittest
from unittest.mock import patch

from oc_box import private_memory
from oc_box import studio_stopped_restore as restore
from oc_box import studio_stopped_writer as carrier
from oc_box import web_studio_guest_prepared_profile as prepared


_FRESH = "ses_" + "a" * 32
_CAPABILITY = {
    "version": 1,
    "status": "capabilities",
    "atomic": True,
    "limits": {"bytes": 65536, "sessions": 2, "messages": 3},
}
_CHILD = """
import json
import os
from pathlib import Path
import sys
import time

assert sys.argv[1] == "import-existing"
assert "OPENAI_API_KEY" not in os.environ
assert "OPENCODE_CONFIG_CONTENT" not in os.environ
assert "OPENCODE_PASSWORD" not in os.environ
assert "HTTP_PROXY" not in os.environ
assert os.getcwd() == os.environ["PWD"]
assert os.environ["HOME"] == os.environ["XDG_CONFIG_HOME"]
assert os.environ["HOME"] != str(Path(os.environ["XDG_DATA_HOME"]).parents[1])
temp = Path(os.environ["TMPDIR"])
assert temp.parent == Path(os.environ["HOME"])
assert temp.name == {"--capabilities": "probe", "--stdio": "writer"}[sys.argv[2]]
assert not list(temp.iterdir())
(temp / "fixture-extraction").write_bytes(b"fixture")
with open("invocations", "a") as stream:
    stream.write(sys.argv[2] + "\\n")
if sys.argv[2] == "--capabilities":
    assert sys.stdin.buffer.read() == b""
    print(CAPABILITY)
    raise SystemExit(0)
assert sys.argv[2] == "--stdio"
payload = sys.stdin.buffer.read()
Path("received").write_bytes(payload)
if not payload:
    raise SystemExit(2)
mode = Path("mode").read_text()
if mode == "slow":
    time.sleep(2)
if mode == "stderr":
    sys.stderr.write("x")
if mode == "refused":
    print('{"version":1,"status":"refused","reason":"key-conflict","ids":[]}')
    raise SystemExit(1)
request = json.loads(payload)
print(json.dumps({
    "version": 1, "status": "ok",
    "ids": [member["info"]["id"] for member in request["sessions"]],
}))
"""


@unittest.skipUnless(
    hasattr(os, "P_PIDFD") and os.uname().machine == "x86_64", "Linux x86_64 pidfd"
)
class StoppedWriterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # A Python ELF executes the synthetic `session` script under the pinned
        # cwd, so the real subprocess/pidfd/procfs/stdio checks still run.
        with open(sys.executable, "rb") as binary:
            src = binary.read()
        cls.digest = hashlib.sha256(src).hexdigest()
        cls.native = private_memory.create("studio-writer-test", allow_sealing=True)
        cls.addClassCleanup(os.close, cls.native)
        carrier.resident._write_all(cls.native, src)
        os.fchmod(cls.native, 0o500)
        private_memory.seal(cls.native)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.cwd, self.home, self.scratch = (
            root / name for name in ("project", "home", "scratch")
        )
        store = self.home / ".local/share/opencode"
        profile = self.home / ".config/opencode/oc-box-profile.json"
        for path in (
            self.cwd,
            self.scratch,
            store,
            profile.parent,
            self.home / ".local/state",
            self.home / ".cache",
        ):
            path.mkdir(mode=0o700, parents=True)
        self.file = store / prepared._DB
        with closing(sqlite3.connect(self.file)) as db:
            db.execute("CREATE TABLE synthetic (id INTEGER PRIMARY KEY)")
        self.file.chmod(0o600)
        profile.write_text("{}\n")
        (self.cwd / "session").write_text(
            _CHILD.replace("CAPABILITY", repr(json.dumps(_CAPABILITY)))
        )
        (self.cwd / "mode").write_text("ok")
        self.calls = []
        self.writer = carrier.Writer()

    def request(self, pins, view, change, capability_exit, capability_reply, deadline):
        self.assertEqual(
            restore._native_limits(capability_exit, capability_reply),
            _CAPABILITY["limits"],
        )
        self.assertGreater(deadline, monotonic())
        device, inode = pins.evidence.database[:2]
        payload = {
            "version": 1,
            "database": {
                "path": str(self.file),
                "device": str(device),
                "inode": str(inode),
            },
            "scope": {"directory": view.cwd, "projectID": view.project, "subpath": ""},
            "sessions": [{"info": {"id": _FRESH}, "messages": []}],
        }
        change(payload)
        self.payload = json.dumps(payload).encode()
        return restore._NativeRequest(self.payload, (_FRESH,))

    def run_writer(
        self,
        *,
        change=lambda _: None,
        refuse=None,
        refuse_spawn=None,
        on_gate=lambda _phase: None,
        guest_fixture=True,
        seconds=15,
        **options,
    ):
        deadline = monotonic() + seconds
        with (
            prepared.pin(str(self.cwd), str(self.home), deadline=deadline) as pins,
            # Only the prior stopped guest mount/exclusion proof is synthetic.
            patch.object(carrier, "_guest_view", return_value=True)
            if guest_fixture
            else nullcontext(),
        ):
            view = carrier.OriginalView(
                str(self.cwd), str(self.home), "test-project", pins.evidence
            )
            spawn_closed = False

            def gate(phase, seen, ids, pid, until):
                self.assertIs(seen, pins)
                self.assertEqual(until, deadline)
                self.calls.append(phase)
                if phase is carrier.Phase.PROBE:
                    self.assertEqual((ids, pid), ((), None))
                else:
                    self.assertEqual(ids, (_FRESH,))
                    if phase is carrier.Phase.ARM:
                        self.assertIsNone(pid)
                    else:
                        self.assertTrue(spawn_closed)
                        self.assertEqual(os.getsid(pid), pid)
                on_gate(phase)
                return None if phase is refuse else pins

            @contextmanager
            def admit_spawn(seen, ids, until):
                nonlocal spawn_closed
                self.assertIs(seen, pins)
                self.assertEqual((ids, until), ((_FRESH,), deadline))
                self.assertFalse(self.writer._writer_started)
                yield None if refuse_spawn == "enter" else pins
                self.assertTrue(self.writer._writer_started)
                self.assertFalse(self.writer._input)
                if refuse_spawn == "exit":
                    raise carrier.WriterRefusal()
                spawn_closed = True

            def build_request(**capabilities):
                return self.request(pins, view, change, **capabilities)

            return self.writer.run(
                pins,
                options.pop("view", view),
                **{
                    "native_fd": self.native,
                    "sha256": self.digest,
                    "scratch": tempfile.mkdtemp(dir=self.scratch),
                    "gate": gate,
                    "admit_spawn": admit_spawn,
                    "build_request": build_request,
                    "deadline": deadline,
                    **options,
                },
            )

    def test_sends_one_exact_payload_through_eof_and_no_ambient_config(self):
        with patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": "synthetic",
                "OPENCODE_CONFIG_CONTENT": "{}",
                "OPENCODE_PASSWORD": "synthetic",
                "HTTP_PROXY": "http://synthetic.invalid",
            },
        ):
            result = self.run_writer()
        self.assertEqual(
            result,
            carrier.Observation(
                restore.NativeAcknowledgment.ACCEPTED, True, True, True, False
            ),
        )
        self.assertEqual(
            self.calls,
            [
                carrier.Phase.PROBE,
                carrier.Phase.PROBE,
                carrier.Phase.ARM,
                carrier.Phase.DISPATCH,
            ],
        )
        self.assertEqual((self.cwd / "received").read_bytes(), self.payload)
        self.assertEqual(
            (self.cwd / "invocations").read_text(), "--capabilities\n--stdio\n"
        )
        with self.assertRaises(carrier.WriterRefusal):
            self.run_writer()
        self.assertEqual((self.cwd / "received").read_bytes(), self.payload)

    def test_host_pins_and_unreviewed_elf_cannot_probe(self):
        for options in ({"guest_fixture": False}, {"sha256": "0" * 64}):
            with self.subTest(options=options):
                self.writer = carrier.Writer()
                result = self.run_writer(**options)
                self.assertEqual(self.calls, [])
                self.assertFalse(result.writer_started or result.child_pending)
                self.assertFalse((self.cwd / "invocations").exists())

    def test_wire_binding_and_limits_refuse_before_attempt_arm(self):
        for field, key, value in (
            ("database", "path", "/other/oc-box-v2.db"),
            ("database", "device", "11111111111111111111"),
            ("database", "inode", "11111111111111111111"),
            ("scope", "directory", "/other/project"),
            ("scope", "projectID", "other"),
            ("scope", "subpath", "other"),
            ("sessions", 0, {"info": {"id": _FRESH}, "messages": [None] * 4}),
        ):
            with self.subTest(field=field, key=key):
                self.writer = carrier.Writer()
                self.calls.clear()
                result = self.run_writer(
                    change=lambda row: row[field].__setitem__(key, value)
                )
                self.assertEqual(self.calls, [carrier.Phase.PROBE] * 2)
                self.assertFalse(result.writer_started or result.child_pending)
                self.assertFalse((self.cwd / "received").exists())

    def test_durable_arm_refusal_never_starts_writer(self):
        result = self.run_writer(refuse=carrier.Phase.ARM)
        self.assertFalse(result.writer_started or result.child_pending)
        self.assertEqual((self.cwd / "invocations").read_text(), "--capabilities\n")

    def test_pre_spawn_gate_refusal_never_delivers_input(self):
        for boundary, started in (("enter", False), ("exit", True)):
            with self.subTest(boundary=boundary):
                self.writer = carrier.Writer()
                self.calls.clear()
                result = self.run_writer(refuse_spawn=boundary)
                self.assertEqual(
                    result,
                    carrier.Observation(
                        restore.NativeAcknowledgment.UNCONFIRMED,
                        started,
                        False,
                        started,
                        False,
                    ),
                )
                self.assertNotIn(carrier.Phase.DISPATCH, self.calls)
                received = self.cwd / "received"
                if started:
                    self.assertEqual(received.read_bytes(), b"")
                else:
                    self.assertFalse(received.exists())

    def test_dispatch_refusal_only_closes_empty_input_and_reaps(self):
        result = self.run_writer(refuse=carrier.Phase.DISPATCH)
        self.assertEqual(
            result,
            carrier.Observation(
                restore.NativeAcknowledgment.UNCONFIRMED, True, False, True, False
            ),
        )
        self.assertEqual((self.cwd / "received").read_bytes(), b"")

    def test_store_replacement_between_arm_and_exec_refuses(self):
        def replace_store(phase):
            if phase is carrier.Phase.ARM:
                body = self.file.read_bytes()
                self.file.rename(self.scratch.parent / "old.db")
                self.file.write_bytes(body)
                self.file.chmod(0o600)

        result = self.run_writer(on_gate=replace_store)
        self.assertEqual(self.calls[-1], carrier.Phase.ARM)
        self.assertFalse(result.writer_started or result.child_pending)
        self.assertEqual((self.cwd / "invocations").read_text(), "--capabilities\n")

    def test_sidecar_appearance_between_dispatch_gate_and_stdin_refuses(self):
        def create_journal(phase):
            if phase is carrier.Phase.DISPATCH:
                self.file.with_name(self.file.name + "-journal").touch(mode=0o600)

        result = self.run_writer(on_gate=create_journal)
        self.assertEqual(self.calls[-1], carrier.Phase.DISPATCH)
        self.assertEqual(
            result,
            carrier.Observation(
                restore.NativeAcknowledgment.UNCONFIRMED, True, False, True, False
            ),
        )
        self.assertEqual((self.cwd / "received").read_bytes(), b"")

    def test_in_flight_execve_proc_visibility_settles_before_dispatch_only(self):
        real_read_proc = carrier.prepared._read_proc
        transient = {"cmdline": 1, "environ": 1}

        def pre_dispatch_transient(pid, name):
            if transient.get(name, 0) > 0:
                transient[name] -= 1
                return b""
            return real_read_proc(pid, name)

        with patch.object(
            carrier.prepared, "_read_proc", side_effect=pre_dispatch_transient
        ):
            result = self.run_writer()
        self.assertEqual(
            result,
            carrier.Observation(
                restore.NativeAcknowledgment.ACCEPTED, True, True, True, False
            ),
        )
        self.assertEqual(transient, {"cmdline": 0, "environ": 0})

        # Post-DISPATCH _child_current must never retry an empty/changed /proc view.
        self.writer = carrier.Writer()
        self.calls.clear()
        dispatched = False

        def mark_dispatched(phase):
            nonlocal dispatched
            if phase is carrier.Phase.DISPATCH:
                dispatched = True

        def post_dispatch_empty(pid, name):
            if dispatched and name == "cmdline":
                return b""
            return real_read_proc(pid, name)

        with patch.object(
            carrier.prepared, "_read_proc", side_effect=post_dispatch_empty
        ):
            refused = self.run_writer(on_gate=mark_dispatched)
        self.assertEqual(self.calls[-1], carrier.Phase.DISPATCH)
        self.assertEqual(
            refused,
            carrier.Observation(
                restore.NativeAcknowledgment.UNCONFIRMED, True, False, True, False
            ),
        )
        self.assertEqual((self.cwd / "received").read_bytes(), b"")

    def test_exact_reap_does_not_infer_an_acknowledgment(self):
        for mode, acknowledgment in (
            ("stderr", restore.NativeAcknowledgment.UNCONFIRMED),
            ("refused", restore.NativeAcknowledgment.REFUSED),
        ):
            with self.subTest(mode=mode):
                self.writer = carrier.Writer()
                (self.cwd / "mode").write_text(mode)
                result = self.run_writer()
                self.assertEqual(
                    result, carrier.Observation(acknowledgment, True, True, True, False)
                )

    def test_timed_out_child_keeps_exact_custody_and_can_be_reaped_without_replay(self):
        (self.cwd / "mode").write_text("slow")
        with patch.object(carrier.signal, "pidfd_send_signal") as send:
            timed_out = self.run_writer(seconds=1)
            observed = self.writer.observe_cleanup(deadline=monotonic() + 5)
        send.assert_not_called()
        pending = carrier.Observation(
            restore.NativeAcknowledgment.UNCONFIRMED, True, True, False, True
        )
        self.assertEqual(timed_out, pending)
        self.assertEqual(
            observed, replace(pending, writer_reaped=True, child_pending=False)
        )
        self.assertEqual(
            (self.cwd / "invocations").read_text(), "--capabilities\n--stdio\n"
        )
