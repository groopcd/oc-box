"""``purge`` keeps what Factory has not applied, or has not finished applying."""

import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

from oc_box import factory_checkout as checkout
from oc_box import factory_orch_daemon
from oc_box import factory_service
from oc_box import oc_box as box
from oc_box.factory_client import FactoryError
from oc_box import tui_storage

try:
    from test_factory_checkout import SOURCE, CheckoutFixture, git
except ImportError:
    from tests.test_factory_checkout import SOURCE, CheckoutFixture, git

READY, KEPT, UNFINISHED = ("F-" + letter * 16 for letter in "abc")


def run_facts(run_id, state, **changes):
    """One saved run, as a coordinator writes it."""
    return {
        "id": run_id,
        "state": state,
        "reason": None,
        "source": "textual",
        "created_at": 1_700_000_000,
        "base": "a" * 40,
        "head": "b" * 40,
        "approval": "ask",
        "permissions": "ask",
        "max_agents": 3,
        "models": dict.fromkeys(("planner", "builder", "reviewer"), "example/model"),
        "paused": False,
        "checks_passed": True,
        "reviews": [],
        "agents": [],
        "removed": False,
        **changes,
    }


class PurgeTests(CheckoutFixture):
    def setUp(self):
        super().setUp()
        patches = (
            patch.dict(
                os.environ,
                {
                    "OC_BOX_STATE_HOME": str(self.root / "state"),
                    "XDG_CONFIG_HOME": str(self.root / "config"),
                },
            ),
            patch.object(box.dependencies, "require"),
            patch.object(box, "detect_opencode_release", return_value="1.19.5"),
            patch.object(box.os, "geteuid", return_value=os.getuid()),
        )
        for each in patches:
            each.start()
            self.addCleanup(each.stop)
        self.path, self.data = box.create_workspace(self.project, "tumbleweed")
        self.ident = self.data["id"]
        self.state = self.path.parent / "factory" / "orch-v1.json"

    def save(self, *runs):
        self.state.parent.mkdir(mode=0o700, exist_ok=True)
        self.state.write_text(json.dumps({"version": 1, "runs": list(runs)}))
        self.state.chmod(0o600)

    def waiting(self):
        """One run ready, one kept after failed checks, two with nothing left."""
        self.save(
            run_facts(READY, "ready"),
            run_facts(KEPT, "ready", checks_passed=False),
            run_facts("F-" + "d" * 16, "applied"),
            run_facts("F-" + "e" * 16, "discarded"),
        )

    @contextlib.contextmanager
    def engine(self, on_stop=None):
        """The parts of purge that reach Podman or host history."""
        missing = subprocess.CompletedProcess([], 1, "", "")
        with (
            patch.object(box, "inspect_owned", return_value=None),
            patch.object(box, "podman", return_value=missing) as self.podman,
            patch.object(box, "stop_container", side_effect=on_stop) as self.stop,
            patch.object(box, "remove_resources") as self.remove,
            patch.object(box.history_sync_engine, "delete_host_copies") as self.copies,
            patch.object(box, "retain_archive_provenance") as self.retain,
        ):
            yield

    def purge(self, on_stop=None, **options):
        args = argparse.Namespace(
            **{"yes": True, "all": False, "delete_sessions": False, **options}
        )
        output = io.StringIO()
        with self.engine(on_stop), contextlib.redirect_stdout(output):
            box.purge(self.path, self.data, args)
        return output.getvalue()

    def kept(self):
        return {
            str(path): path.read_bytes()
            for root in (self.path.parent, self.project)
            for path in sorted(root.rglob("*"))
            if path.is_file()
            and not path.is_symlink()
            and path.suffix != ".lock"  # purge's own locks
            and path.name != "lock"
        }

    def refused(self, **options):
        """The refusal of a purge that removed and changed nothing."""
        before = self.kept()
        with (
            patch("builtins.input", side_effect=AssertionError("asked to confirm")),
            self.assertRaisesRegex(box.BoxError, "^Nothing was deleted") as raised,
        ):
            self.purge(**options)
        self.assertEqual(self.kept(), before)
        for called in (self.stop, self.remove, self.copies, self.retain, self.podman):
            called.assert_not_called()
        return str(raised.exception)

    def gone(self, on_stop=None, **options):
        output = self.purge(on_stop, **options)
        self.assertFalse(self.path.parent.exists())
        self.remove.assert_called_once()
        return output

    # ---- results that wait --------------------------------------------------------
    def test_results_not_applied_are_named_and_kept_whatever_else_is_asked(self):
        self.waiting()
        for options in (
            {},
            {"yes": False},
            {"all": True},
            {"delete_sessions": True},
            {"discard_unsynced": True},
        ):
            with self.subTest(options=options):
                message = self.refused(**options)
        self.assertIn(f"{READY}  waiting to be applied", message)
        self.assertIn(f"{KEPT}  checks failed, kept", message)
        self.assertNotIn("F-" + "d" * 16, message)
        self.assertNotIn("F-" + "e" * 16, message)
        self.assertIn(f"oc-box start --workspace {self.ident}", message)
        self.assertIn(f"oc-box factory show RUN_ID --workspace {self.ident}", message)
        self.assertIn("--discard-factory-results", message)

    def test_the_option_gives_the_results_up(self):
        for options in ({}, {"delete_sessions": True}, {"all": True}):
            with self.subTest(options=options):
                if not self.path.exists():
                    self.path, self.data = box.create_workspace(
                        self.project, "tumbleweed"
                    )
                    self.ident = self.data["id"]
                    self.state = self.path.parent / "factory" / "orch-v1.json"
                self.waiting()
                self.gone(discard_factory_results=True, **options)

    def test_the_confirmation_says_results_are_lost(self):
        self.waiting()
        with patch("builtins.input", return_value=self.ident[:8]) as asked:
            self.gone(yes=False, discard_factory_results=True)
        self.assertIn("FACTORY RESULTS NOT YET APPLIED", asked.call_args.args[0])

    def test_finished_runs_and_no_factory_do_not_hold_purge(self):
        self.save(
            run_facts("F-" + "d" * 16, "applied"),
            run_facts("F-" + "e" * 16, "discarded"),
            run_facts(READY, "failed", reason="checks"),  # nothing was kept
            run_facts(KEPT, "building"),  # no result yet
        )
        self.gone()

    def test_results_that_appear_while_purge_runs_are_kept(self):
        with self.assertRaisesRegex(box.BoxError, READY):
            self.purge(on_stop=lambda _data: self.waiting())
        self.stop.assert_called_once()
        self.remove.assert_not_called()
        self.retain.assert_not_called()
        self.assertTrue(self.path.exists())

    # ---- a coordinator, which could change them --------------------------------
    def coordinator(self, path):
        """The lock a coordinator holds for as long as it serves."""
        return factory_service._state_directory(path, path.parent.name)

    def cannot_serve(self, path):
        with self.assertRaises(FactoryError) as raised, self.coordinator(path):
            pass
        self.assertEqual(raised.exception.code, "already-serving")

    def test_a_running_coordinator_holds_purge_before_it_does_anything(self):
        self.save(run_facts(KEPT, "building"))
        with self.coordinator(self.path):
            for options in ({}, {"discard_factory_results": True}, {"all": True}):
                with self.subTest(options=options):
                    message = self.refused(**options)
        self.assertIn("coordinator", message)
        self.assertIn(f"oc-box stop --workspace {self.ident}", message)
        self.gone()

    def test_no_coordinator_can_serve_while_purge_works(self):
        self.save(run_facts("F-" + "d" * 16, "applied"))
        self.gone(on_stop=lambda _data: self.cannot_serve(self.path))
        self.stop.assert_called_once()

    def test_a_first_coordinator_cannot_start_while_purge_works(self):
        self.assertFalse(self.state.parent.exists())
        self.gone(on_stop=lambda _data: self.cannot_serve(self.path))
        self.stop.assert_called_once()

    def stuck_coordinator(self, path=None, argv=("factory", "serve")):
        """A process of its own that holds the coordinator's lock and hangs."""
        code = (
            "import signal, sys, time\n"
            f"sys.path.insert(0, {SOURCE!r})\n"
            "from pathlib import Path\n"
            "from oc_box import factory_service\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "path = Path(sys.argv[1])\n"
            "with factory_service._state_directory(path, path.parent.name):\n"
            "    print('held', flush=True)\n"
            "    time.sleep(600)\n"
        )
        process = subprocess.Popen(
            [sys.executable, "-B", "-c", code, str(path or self.path), *argv],
            stdout=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        self.assertEqual(process.stdout.readline(), "held\n")
        return process

    def end(self, process):
        process.kill()
        process.wait()

    def test_a_stuck_coordinator_has_a_way_out_without_naming_anything_to_end(self):
        self.save(run_facts(KEPT, "building"))
        process = self.stuck_coordinator()
        message = self.refused()
        self.assertNotIn("kill", message)
        self.assertNotIn(str(process.pid), message)
        self.assertIn("restarting this computer", message)
        self.end(process)
        self.gone()

    def test_ending_a_stuck_coordinator_loses_no_unfinished_work(self):
        for facts, why in (
            (run_facts(UNFINISHED, "applying"), "has not finished"),
            (run_facts(READY, "ready"), "are not applied"),
        ):
            with self.subTest(why):
                self.save(facts)
                process = self.stuck_coordinator()
                message = self.refused()
                self.assertIn(why, message)
                self.assertNotIn("kill", message)
                self.assertNotIn(str(process.pid), message)
                self.assertIn(f"oc-box stop --workspace {self.ident}", message)
                self.assertIn("restarting this computer", message)
                self.end(process)
                message = self.refused()
                self.assertIn(why, message)
                self.assertNotIn("kill", message)

    def test_another_purge_holding_the_lock_is_never_named_to_end(self):
        self.save(run_facts(KEPT, "building"))
        process = self.stuck_coordinator(argv=("purge",))
        message = self.refused()
        self.assertNotIn("kill", message)
        self.assertNotIn(str(process.pid), message)
        self.assertIn("another command such as a purge", message)

    def test_all_names_the_waiting_results_inside_beside_its_own(self):
        self.save(run_facts(KEPT, "ready"))
        _, data = self.nested(run_facts(READY, "ready"))
        message = self.refused(all=True)
        self.assertIn(KEPT, message)
        self.assertIn(READY, message)
        self.assertIn(data["id"], message)

    def test_waiting_results_are_named_beside_an_unfinished_apply(self):
        self.save(run_facts(UNFINISHED, "uncertain"), run_facts(READY, "ready"))
        message = self.refused()
        self.assertIn("has not finished", message)
        self.assertIn(READY, message)
        _, data = self.nested(run_facts(KEPT, "uncertain"), run_facts(READY, "ready"))
        message = self.refused(all=True)
        self.assertIn(data["id"], message)
        self.assertEqual(message.count(READY), 2)

    def test_the_command_to_discard_keeps_what_the_user_asked_for(self):
        self.save(run_facts(READY, "ready"))
        self.assertIn(
            f"'oc-box purge --workspace {self.ident} --discard-unsynced'",
            self.refused(discard_unsynced=True),
        )

    # ---- what --all deletes besides this workspace --------------------------------
    def repository(self, folder):
        folder.mkdir(parents=True)
        git(folder, "init", "-q")
        return folder

    def nested(self, *runs):
        project = self.repository(self.project / "sub" / "nested")
        path, data = box.create_workspace(project, "tumbleweed")
        if runs:
            state = path.parent / "factory" / "orch-v1.json"
            state.parent.mkdir(mode=0o700)
            state.write_text(json.dumps({"version": 1, "runs": list(runs)}))
            state.chmod(0o600)
        return path, data

    def unfinished(self, git_dir):
        staging = git_dir / "oc-box-apply"
        staging.mkdir(parents=True)
        (staging / "journal").write_text("{")
        return staging

    def test_all_names_a_stuck_coordinator_inside_beside_another_reason(self):
        path, _ = self.nested(run_facts(READY, "ready"))
        self.stuck_coordinator(path)
        message = self.refused(all=True)
        self.assertNotIn("kill", message)
        self.assertIn("restarting this computer", message)

    def test_all_keeps_the_results_of_a_workspace_inside_the_project(self):
        path, data = self.nested(run_facts(READY, "ready"))
        message = self.refused(all=True)
        self.assertIn(READY, message)
        self.assertIn(f"--workspace {data['id']}", message)
        self.assertIn("inside", message)
        self.gone(all=True, discard_factory_results=True)

    def test_all_keeps_an_unfinished_apply_of_a_workspace_inside_the_project(self):
        path, data = self.nested(run_facts(UNFINISHED, "uncertain"))
        message = self.refused(all=True, discard_factory_results=True)
        self.assertIn(
            f"oc-box factory recover {UNFINISHED} --workspace {data['id']}", message
        )
        self.gone()  # plain purge keeps the project, and what is inside it

    def test_all_waits_for_the_coordinator_of_a_workspace_inside_the_project(self):
        path, data = self.nested(run_facts("F-" + "d" * 16, "applied"))
        with self.coordinator(path):
            self.assertIn(data["id"], self.refused(all=True))
        self.gone(all=True, on_stop=lambda _data: self.cannot_serve(path))

    def test_all_keeps_a_first_coordinator_inside_the_project_from_starting(self):
        path, _data = self.nested()
        self.assertFalse((path.parent / "factory").exists())
        self.gone(all=True, on_stop=lambda _data: self.cannot_serve(path))
        self.stop.assert_called_once()

    def test_all_keeps_the_unfinished_apply_of_a_repository_inside_the_project(self):
        def nested():
            return self.unfinished(self.repository(self.project / "a" / "b") / ".git")

        def bare():
            return self.unfinished(self.project / "mirror.git")

        def submodule():
            return self.unfinished(self.project / ".git" / "modules" / "lib")

        def linked():
            git_dir = self.root / "outside.git"
            folder = self.project / "linked"
            folder.mkdir()
            (folder / ".git").write_text(f"gitdir: {git_dir}\n")
            return self.unfinished(git_dir)

        for make in (nested, bare, submodule, linked):
            with self.subTest(make.__name__):
                staging = make()
                message = self.refused(all=True, discard_factory_results=True)
                self.assertIn(str(staging), message)
                self.assertIn("without --all", message)
                shutil.rmtree(staging)
        self.gone(all=True)

    def test_all_refuses_a_folder_it_cannot_look_into(self):
        closed = self.project / "closed"
        closed.mkdir()
        scandir = os.scandir

        def denied(folder="."):  # permissions do not bind root, so stand in
            if folder == str(closed):
                raise PermissionError(13, "Permission denied", folder)
            return scandir(folder)

        with patch.object(os, "scandir", denied):
            message = self.refused(all=True, discard_factory_results=True)
        self.assertIn(str(closed), message)
        self.gone(all=True)

    # ---- an unfinished apply ------------------------------------------------------
    def test_an_unfinished_apply_cannot_be_discarded(self):
        for state in ("uncertain", "applying"):
            with self.subTest(state=state):
                self.save(run_facts(UNFINISHED, state), run_facts(READY, "ready"))
                message = self.refused(discard_factory_results=True)
                self.assertEqual(self.refused(), message)
        self.assertIn(
            f"oc-box factory recover {UNFINISHED} --workspace {self.ident}", message
        )
        self.assertIn("does not override this", message)
        self.assertIn("If recovery cannot run", message)
        self.assertIn(str(self.state.parent), message)
        self.assertIn(f"also wait, not applied:\n  {READY}", message)

    def killed_apply(self):
        done = self.process(self.everything(), "SIGKILL", 4)
        self.assertLess(done.returncode, 0, done.stderr)
        return self.project / ".git" / "oc-box-apply"

    def test_a_journal_with_no_saved_run_holds_purge_until_recovered(self):
        # Written from the workspace: the host keeps no record of its own.
        script = (
            self.child(
                "real, seen = os.link, []\n"
                "def link(*a, **k):\n"
                "    seen.append(1)\n"
                "    if len(seen) == 4:\n"
                "        os.kill(os.getpid(), signal.SIGKILL)\n"
                "    return real(*a, **k)\n"
                "os.link = link\n"
            )
            + f"checkout.apply_in_workspace({str(self.project)!r}, writeset)\n"
        )
        done = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script],
            input=self.everything(),
            capture_output=True,
            timeout=120,
        )
        self.assertLess(done.returncode, 0, done.stderr)
        staging = self.project / ".git" / "oc-box-apply"
        for options in ({}, {"discard_factory_results": True}, {"all": True}):
            with self.subTest(options=options):
                message = self.refused(**options)
        self.assertIn("no saved Factory run", message)
        self.assertIn(f"{staging}/old", message)
        self.assertIn(
            f"oc-box factory recover RUN_ID --workspace {self.ident}", message
        )
        self.assertEqual(checkout.recover(str(self.project))["state"], "restored")
        self.gone()

    def test_a_journal_beside_finished_runs_holds_purge(self):
        self.save(run_facts("F-" + "d" * 16, "applied"))
        self.killed_apply()
        self.assertIn("no saved Factory run", self.refused())

    def test_the_journal_of_a_linked_worktree_is_found(self):
        elsewhere = self.root / "main-checkout"
        self.project.rename(elsewhere)
        git(elsewhere, "worktree", "add", "-q", "--detach", str(self.project))
        shutil.copy(elsewhere / box.MARKER, self.project / box.MARKER)
        box.workspace_identity.record(
            self.data, *box.workspace_identity.snapshot(self.project)
        )
        box.atomic_json(self.path, self.data)
        staging = elsewhere / ".git" / "worktrees" / "project" / "oc-box-apply"
        staging.mkdir()
        (staging / "journal").write_text("{")
        self.assertIn(str(staging), self.refused())

    def test_a_finished_apply_left_to_tidy_does_not_hold_purge(self):
        staging = self.killed_apply()
        journal = json.loads((staging / "journal").read_text())
        (staging / "journal").write_text(json.dumps({**journal, "state": "committed"}))
        self.gone()

    # ---- the host's own record ----------------------------------------------------
    def host_apply_killed(self):
        """An apply by this workspace's coordinator, killed part way: its record
        is beside the registration, which purge deletes."""
        self.host = self.path.parent / "factory"
        self.host.mkdir(mode=0o700, exist_ok=True)
        descriptor = os.open(self.host, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        self.journal = checkout.Journal(descriptor)
        return self.killed_apply(), self.host / "apply-journal.json"

    def test_the_hosts_record_of_an_unfinished_apply_cannot_be_discarded(self):
        staging, record = self.host_apply_killed()
        # The workspace can remove everything in the checkout, not this record.
        shutil.rmtree(staging)
        for saved in ((), (run_facts("F-" + "d" * 16, "applied"),)):
            self.save(*saved)  # no saved run names it
            for options in (
                {},
                {"discard_factory_results": True},
                {"all": True},
                {"delete_sessions": True},
                {"discard_unsynced": True},
                {"yes": False},
            ):
                with self.subTest(saved=len(saved), options=options):
                    message = self.refused(**options)
        self.assertIn(str(record), message)
        self.assertIn("does not override this", message)
        self.assertIn(
            f"oc-box factory recover RUN_ID --workspace {self.ident}", message
        )

    def test_the_hosts_record_names_what_waits_beside_it(self):
        _, record = self.host_apply_killed()
        self.save(run_facts(READY, "ready"))
        message = self.refused(discard_factory_results=True)
        self.assertIn(str(record), message)
        self.assertIn(f"also wait, not applied:\n  {READY}", message)

    def test_the_hosts_record_holds_purge_without_the_project(self):
        _, record = self.host_apply_killed()
        self.project.rename(self.root / "moved")
        message = factory_orch_daemon.purge_refusal(self.path, self.data, discard=True)
        self.assertIn(str(record), message)
        self.assertIn("put the project folder back", message)

    def test_a_record_of_the_hosts_that_cannot_be_read_holds_purge(self):
        record = self.path.parent / "factory" / "apply-journal.json"
        record.parent.mkdir(mode=0o700)
        for name, plant, remove in (
            ("damaged", lambda: record.write_text("{"), record.unlink),
            ("a link", lambda: os.symlink("/dev/null", record), record.unlink),
            ("a pipe", lambda: os.mkfifo(record), record.unlink),
            ("a folder", record.mkdir, record.rmdir),
        ):
            with self.subTest(name):
                plant()
                message = self.refused(discard_factory_results=True)
                self.assertIn(str(record), message)
                self.assertIn("cannot be read", message)
                remove()

    def test_a_recovered_apply_of_the_hosts_does_not_hold_purge(self):
        self.host_apply_killed()
        self.assertEqual(self.recover()["state"], "restored")
        self.gone()

    def test_a_finished_apply_of_the_hosts_does_not_hold_purge(self):
        staging, record = self.host_apply_killed()
        written = json.loads(record.read_text())
        record.write_text(json.dumps({**written, "state": "committed"}))
        shutil.rmtree(staging)
        self.gone()

    def test_the_checkouts_journal_is_only_glanced_at(self):
        # The workspace writes it, and purge runs on the host.
        staging = self.killed_apply()
        with patch.object(
            checkout, "_valid_journal", side_effect=AssertionError("parsed")
        ):
            self.assertIn("no saved Factory run", self.refused())

    def test_a_journal_says_finished_only_as_a_whole_record(self):
        # Where it does, purge --all deletes the originals beside it.
        journal = self.killed_apply() / "journal"
        finished = json.dumps({**json.loads(journal.read_text()), "state": "committed"})
        for name, content in (
            ("cut off", '{"state": "committed", "ops": ['),
            ("too long to check", finished + " " * (8 * 1024 * 1024)),
        ):
            with self.subTest(name):
                journal.write_text(content)
                self.assertIn("did not finish", self.refused(all=True))
        # Its opening says one thing and the record it parses as another.
        journal.write_text(finished[:-1] + ', "state": "applying"}')
        self.assertIn("did not finish", self.refused(all=True))
        journal.write_text(finished)
        with patch.object(
            checkout, "_checkout_journal", wraps=checkout._checkout_journal
        ) as opened:
            self.assertIsNone(
                checkout.unfinished_staging(str(self.project / ".git"))
            )
        self.assertEqual(opened.call_count, 1)  # judged by what was read once
        self.gone()

    def test_a_journal_that_grows_while_read_is_not_judged_by_its_start(self):
        journal = self.killed_apply() / "journal"
        finished = json.dumps({**json.loads(journal.read_text()), "state": "committed"})
        journal.write_text(finished + " " * (8 * 1024 * 1024 + 200) + "more")
        real = checkout._checkout_journal

        @contextlib.contextmanager
        def smaller_when_looked_at(git_fd):
            with real(git_fd) as (handle, _):
                yield handle, len(finished)

        with patch.object(checkout, "_checkout_journal", smaller_when_looked_at):
            self.assertIsNotNone(checkout.unfinished_staging(str(self.project / ".git")))

    # ---- what cannot be told ------------------------------------------------------
    def test_unreadable_factory_records_hold_purge(self):
        def damaged():
            self.state.write_bytes(b"{")

        def exposed():
            self.state.chmod(0o644)

        def unknown():
            self.save(run_facts(READY, "ready", later="key"))

        def linked():
            self.state.parent.rename(self.root / "moved-records")
            self.state.parent.symlink_to(self.root / "moved-records")

        for spoil in (damaged, exposed, unknown, linked):
            with self.subTest(spoil.__name__):
                self.waiting()
                spoil()
                message = self.refused(discard_factory_results=True)
                self.assertIn("cannot be read", message)
                self.assertIn(str(self.state.parent), message)
        self.state.parent.unlink()
        self.gone()

    def test_a_git_folder_that_cannot_be_read_holds_purge(self):
        staging = self.project / ".git" / "oc-box-apply"

        def not_a_folder():
            staging.write_text("")

        def a_folder_for_a_journal():
            (staging / "journal").mkdir(parents=True)

        def a_link():
            (self.root / "staging").mkdir(exist_ok=True)
            staging.symlink_to(self.root / "staging")

        for spoil in (not_a_folder, a_folder_for_a_journal, a_link):
            with self.subTest(spoil.__name__):
                spoil()
                message = self.refused(discard_factory_results=True)
                self.assertIn("cannot tell whether an apply", message)
                if staging.is_symlink() or staging.is_file():
                    staging.unlink()
                else:
                    shutil.rmtree(staging)
        self.gone()

    def test_a_project_folder_that_is_gone_has_no_journal_to_lose(self):
        shutil.rmtree(self.project)
        self.gone(discard_unsynced=True)

    # ---- the command line and the dashboard ---------------------------------------
    def main(self, *arguments):
        errors = io.StringIO()
        with (
            self.engine(),
            patch.object(box, "check_backend"),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(errors),
        ):
            try:
                return box.main(list(arguments)), errors.getvalue()
            except (box.BoxError, SystemExit) as exc:
                return 2, str(exc) + errors.getvalue()

    def test_the_command_line_and_the_dashboard_refuse_alike(self):
        self.waiting()
        plan = tui_storage.prepare_workspace_purge(box, self.ident)
        argv = tui_storage.confirm_workspace_purge(box, plan, plan.phrase)
        for arguments in (argv, (*argv, "--delete-sessions"), (*argv, "--all")):
            with self.subTest(arguments=arguments):
                code, message = self.main(*arguments)
                self.assertNotEqual(code, 0)
                self.assertIn(READY, message)
                self.remove.assert_not_called()
        code, message = self.main(*argv, "--discard-factory-results")
        self.assertEqual(code, 0, message)
        self.assertFalse(self.path.parent.exists())

    def test_the_option_belongs_to_purge(self):
        for arguments in (
            ["sync", "--discard-factory-results"],
            ["reset", "--discard-factory-results"],
            ["purge", "--cleanup", "--discard-factory-results"],
            ["status", "--discard-factory-results"],
        ):
            with self.subTest(arguments=arguments):
                code, message = self.main("--project", str(self.project), *arguments)
                self.assertNotEqual(code, 0)
                self.assertRegex(
                    message, "apply only|no other options|Status accepts only"
                )
                self.remove.assert_not_called()


if __name__ == "__main__":
    unittest.main()
