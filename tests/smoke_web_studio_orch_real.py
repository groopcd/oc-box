"""The Studio orchestrator view against the real Factory coordinator.

Real: the detached coordinator that Studio starts, its socket and engine,
sandboxed stock OpenCode agents, the model relay and a Git checkout. Stand-ins
are those of smoke_factory_orch.py: the model, the workspace owner, its container
identity and ``podman exec``. Runs where the agent sandbox works, normally inside
a workspace container, with a HOME outside /tmp.

Usage:
  uv run --no-project --with playwright python -B \\
    tests/smoke_web_studio_orch_real.py --browser chromium|firefox [--shots DIR]
"""

import argparse
import json
import os
from pathlib import Path
import re
import sys
import time

from smoke_web_studio_orch_browser import Studio, launch
from oc_box import factory_orch_protocol as protocol

OPENCODE = "/opt/oc-box/runtime/bin/opencode"
GOAL = "Add a greet(name) function and a unit test for it."
NOTE = "greet(name) returns Hello, <name>!"
# The commands of the child's SCENARIO-LONG script.
SHOWN, LONGER, HIDDEN = [
    "printf '%s' " + "long " * words + "end" for words in (170, 900, 6600)
]
ENDED = ("Ready to apply", "Applied", "Failed", "Stopped", "Unconfirmed")
QUESTIONS = """() => Array.from(
  document.querySelectorAll("[data-orch-requests] section"),
  card => [card.getAttribute("aria-labelledby"), card.querySelector("pre")?.textContent ?? "",
    card.querySelector("h3").textContent])"""


def processes(folder):
    """Processes still naming the run's work folder."""
    found = []
    for name in os.listdir("/proc"):
        if name.isdigit() and int(name) != os.getpid():
            try:
                if folder.encode() in Path(f"/proc/{name}/cmdline").read_bytes():
                    found.append(int(name))
            except OSError:
                pass
    return found


def run_and_check_cleanup(browser_name, executable, shots):
    studio = Studio(OPENCODE, "real")
    folder = studio("workdir")["path"]
    try:
        summary = run(studio, browser_name, executable, shots)
    finally:
        studio.close()
        # The engine and its agents end once the coordinator's pipe closes.
        deadline = time.monotonic() + 30
        while processes(folder) and time.monotonic() < deadline:
            time.sleep(0.5)
        left = processes(folder)
        for pid in left:
            os.kill(pid, 9)
    assert not left and not Path(folder).exists(), (left, folder)
    return {**summary, "left_behind": []}


class Flow:
    def __init__(self, page, studio, browser_name, shots):
        from playwright.sync_api import expect

        self.page, self.studio, self.expect = page, studio, expect
        self.browser_name, self.shots = browser_name, shots
        self.panel = page.locator("#studio-factory")
        self.checked = []
        self.asked = []

    def at(self, selector):
        return self.panel.locator(selector)

    def button(self, name, within=None):
        root = self.panel if within is None else within
        return root.get_by_role("button", name=name, exact=True)

    def read(self, box):
        """Scroll through a card the way a reader would, so all of it is seen."""
        box.evaluate(
            """async node => {
              const frame = () => new Promise(done => requestAnimationFrame(() => setTimeout(done, 30)));
              const panel = document.getElementById("studio-factory");
              const below = () => node.getBoundingClientRect().bottom >
                Math.min(innerHeight, panel.getBoundingClientRect().bottom);
              node.scrollIntoView({block: "start"});
              await frame();
              for (let step = 0; step < 400 && below(); step++) {
                panel.scrollTop += 120;
                await frame();
              }
            }"""
        )

    def allow(self, control):
        """Use a control once it has been still long enough to be armed."""
        control.scroll_into_view_if_needed()
        self.page.wait_for_timeout(200)  # for the view to notice any movement
        self.expect(control).to_have_attribute("aria-disabled", "false", timeout=10_000)
        # A plain mouse click: Playwright's would scroll first, which disarms.
        box = control.bounding_box()
        self.page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)

    def field(self, name):
        return self.at(f'[data-orch-goal] [name="{name}"]')

    def shot(self, name):
        if self.shots:
            self.page.screenshot(
                path=str(self.shots / f"{self.browser_name}-real-{name}.png")
            )

    def state(self, text, seconds=60):
        self.expect(self.at("[data-orch-run]")).to_be_visible(timeout=seconds * 1000)
        self.expect(self.at("[data-orch-eyebrow]")).to_contain_text(
            text, timeout=seconds * 1000
        )

    def select_agent(self, name):
        self.at("[data-orch-agent-rows] tr").filter(has_text=name).click()
        self.expect(self.at("[data-orch-agent-name]")).to_have_text(name)

    def start(self, goal, approval, permissions):
        self.field("model").select_option("fake/m")
        self.field("max_agents").select_option("2")
        self.field("approval").select_option(approval)
        self.field("permissions").select_option(permissions)
        self.field("goal").fill(goal)
        start = self.button("Start agents")
        self.expect(start).to_be_enabled(timeout=60_000)
        start.click()
        self.expect(self.field("goal")).to_have_value("", timeout=60_000)
        feedback = self.at("[data-orch-feedback]")
        self.expect(feedback).to_contain_text("Started run")
        return re.search(r"F-[0-9a-f]{16}", feedback.text_content())[0]

    def question(self, seconds=120, answered=()):
        """The next unanswered question, or None once the run has ended."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            for ident, subject, title in self.page.evaluate(QUESTIONS):
                if ident not in answered:
                    card = self.at(f'section[aria-labelledby="{ident}"]')
                    return ident, subject, title, card
            # A hidden card still holds the previous run's text.
            state = self.at("[data-orch-eyebrow]").text_content()
            if self.at("[data-orch-run]").is_visible() and any(
                name in state for name in ENDED
            ):
                return None
            self.page.wait_for_timeout(300)
        raise AssertionError("No question arrived and the run did not end")

    # ---- behaviors ------------------------------------------------------------
    def connect(self):
        expect = self.expect
        connection = self.at("[data-orch-connection]")
        expect(connection).to_have_text("Not running", timeout=15_000)
        self.allow(self.button("Start Factory"))
        expect(connection).to_have_text("● Connected", timeout=60_000)
        options = self.field("model").locator("option")
        self.page.wait_for_timeout(3000)
        expect(options).to_have_count(1)  # no engine just for looking
        self.field("goal").click()
        expect(self.field("model").locator('option[value="fake/m"]')).to_have_count(
            1, timeout=60_000
        )
        self.at("[data-orch-goal] summary").click()
        self.field("reviewer_model").select_option(self.studio("reviewer")["model"])
        self.checked.append("started_the_coordinator_and_listed_models")

    def plan(self):
        self.start(GOAL, "ask", "ask")
        approve = self.button("Approve plan")
        self.expect(approve).to_be_visible(timeout=180_000)
        self.expect(self.at("[data-orch-run-title]")).to_have_text("Add a greeting")
        self.expect(self.at("[data-orch-plan-tasks] > li")).to_have_count(2)
        self.expect(self.at("[data-orch-plan-checks]")).to_contain_text("Unit tests")
        self.shot("plan")
        self.read(self.at("[data-orch-plan]"))
        self.allow(approve)
        self.checked.append("approved_the_plan")

    def answers(self):
        expect = self.expect
        answered = set()
        deadline = time.monotonic() + 420
        while time.monotonic() < deadline:
            question = self.question(answered=answered)
            if question is None:
                break
            ident, subject, title, card = question
            if not answered:
                self.shot("question")
            if "website" in title:
                expect(card).to_contain_text("The agent can send data to this site.")
                self.allow(self.button("Deny", card))
            elif subject == "sleep 6":
                self.select_agent("Tests")
                self.button("Message…").click()
                self.panel.get_by_role("textbox", name="Message to this agent").fill(
                    "Keep the test short."
                )
                self.button("Send message").click()
                expect(self.at("[data-orch-feedback]")).to_have_text("Message sent.")
                self.read(card)
                self.allow(self.button("Allow for this run", card))
            elif subject == "rm -rf build":
                self.button("Reply…", card).click()
                card.get_by_role("textbox", name="Reply to the agent").fill(
                    "Leave the build folder alone."
                )
                self.allow(self.button("Send reply and deny", card))
            else:
                self.read(card)
                self.allow(self.button("Allow once", card))
            expect(card).to_have_count(0, timeout=30_000)
            answered.add(ident)
            self.asked.append((subject, title))
        self.state("Ready to apply", 240)
        subjects = [subject for subject, _ in self.asked]
        assert "docs.example.test" in subjects, self.asked
        assert "rm -rf build" in subjects and "sleep 6" in subjects, self.asked
        # "For this run" covered the next matching command without asking.
        assert "sleep 1" not in subjects, self.asked
        self.checked.append("answered_permission_and_network_questions")

    def results(self):
        expect = self.expect
        # A finished stage does not keep its last progress text.
        expect(self.at("[data-orch-stages] li")).to_have_text(
            [
                "Plan✓ Done",
                "Build in parallel✓ Done · 2 done",
                "Combine✓ Done",
                "Verify✓ Done",
                "ApplyYour decision",
            ]
        )
        notes = self.at("[data-orch-note-list]")
        expect(notes).to_contain_text("Module → Tests")
        expect(notes).to_contain_text(NOTE)
        expect(notes).to_contain_text("You → Tests")
        files = self.at("[data-orch-files]")
        expect(files).to_contain_text("greet.py")
        expect(files).to_contain_text("test_greet.py")
        expect(self.at("[data-orch-checks]")).to_contain_text("Passed")
        expect(self.at("[data-orch-reviews]").get_by_text("Approves")).to_have_count(2)
        self.button("Review diff").click()
        expect(self.at("[data-orch-viewer-body]")).to_contain_text(
            "+def greet(name):", timeout=30_000
        )
        self.button("Show output").click()
        expect(self.at("[data-orch-viewer-body]")).to_contain_text(
            "Ran 1 test", timeout=30_000
        )
        self.select_agent("Tests")
        self.button("Open transcript").click()
        expect(self.at("[data-orch-viewer-body] li").first).to_be_visible(
            timeout=30_000
        )
        expect(self.at("[data-orch-viewer-body]")).to_contain_text("Your task (t2,")
        self.button("Close").click()
        self.shot("ready")
        self.checked.append("notes_checks_reviews_diff_output_transcript")

    def apply(self):
        expect = self.expect
        before = self.studio("checkout")
        assert "greet.py" not in before["files"], before
        self.read(self.at("[data-orch-results]"))
        for box in self.at("[data-orch-apply] input[type=checkbox]:visible").all():
            self.allow(box)
        apply = self.button("Apply to my checkout")
        expect(apply).to_be_enabled(timeout=10_000)
        self.allow(apply)
        self.state("Applied", 120)
        expect(self.at("[data-orch-feedback]")).to_have_text("", timeout=10_000)
        after = self.studio("checkout")
        assert {"greet.py", "test_greet.py"} <= set(after["files"]), after
        assert after["head"] == before["head"], after
        assert "?? greet.py" in after["status"], after
        self.shot("applied")
        self.checked.append("applied_uncommitted_to_the_checkout")

    def reopen(self):
        expect = self.expect
        run_id = self.start("SCENARIO-REOPEN: add two files.", "start", "auto")
        self.state("Ready to apply", 240)
        self.studio("kill")
        connection = self.at("[data-orch-connection]")
        expect(connection).to_have_text("Not running", timeout=15_000)
        saved = self.at("[data-orch-run-list] button").filter(has_text=run_id)
        expect(saved).to_contain_text("Changes saved; not opened yet", timeout=15_000)
        saved.click()
        expect(self.at("[data-orch-notice-text]")).to_contain_text(
            f"Start Factory to open {run_id}"
        )
        self.page.wait_for_timeout(2500)
        assert self.studio("coordinators")["count"] == 0  # listing started none
        self.shot("saved")
        self.allow(self.button("Start Factory"))
        expect(connection).to_have_text("● Connected", timeout=60_000)
        self.state("Ready to apply", 60)
        files = self.at("[data-orch-files]")
        expect(files).to_contain_text("t1.txt", timeout=90_000)
        expect(files).to_contain_text("t2.txt")
        # Only the verdicts were kept across the restart, and Studio says so.
        expect(self.at("[data-orch-details-lost]")).to_have_text(
            protocol.DETAILS_LOST_TEXT
        )
        expect(self.button("Show output")).to_be_hidden()
        self.read(self.at("[data-orch-results]"))
        for box in self.at("[data-orch-apply] input[type=checkbox]:visible").all():
            self.allow(box)
        self.allow(self.button("Apply to my checkout"))
        self.state("Applied", 120)
        assert {"t1.txt", "t2.txt"} <= set(self.studio("checkout")["files"])
        self.checked.append("listed_reopened_and_applied_a_saved_run")

    def stop(self):
        self.start("SCENARIO-STOP wait here", "start", "auto")
        self.state("Building", 180)
        working = self.at("[data-orch-agent-rows] tr").filter(has_text="Working")
        self.expect(working.first).to_be_visible(timeout=60_000)
        self.button("Pause").click()
        self.state("Paused")
        self.button("Resume").click()
        self.expect(self.button("Pause")).to_be_visible(timeout=30_000)
        self.button("Stop run").click()
        self.allow(self.button("Stop run", self.at("[data-orch-run-confirm]")))
        self.state("Stopped")
        self.checked.append("paused_resumed_and_stopped")

    def long_commands(self):
        expect = self.expect
        self.start("SCENARIO-LONG run three commands", "start", "ask")
        answered = set()
        for wanted in (SHOWN, LONGER):
            ident, subject, _, card = self.question(180, answered=answered)
            assert subject == wanted, len(subject)
            once = self.button("Allow once", card)
            expect(once).to_be_visible()
            every = self.button("Allow for this run", card)
            if wanted == LONGER:  # too long for the screen: not before it is read
                expect(once).to_have_attribute("aria-disabled", "true")
                expect(every).to_be_hidden()  # and never for the whole run
            else:
                expect(every).to_be_visible()
            expect(self.button("Deny", card)).to_be_enabled()
            self.read(card)
            self.allow(once)
            expect(card).to_have_count(0, timeout=30_000)
            answered.add(ident)
        _, subject, _, card = self.question(120, answered=answered)
        assert subject != HIDDEN and len(subject) < len(HIDDEN), len(subject)
        expect(card).to_contain_text("it can only be denied")
        expect(self.button("Allow once", card)).to_be_hidden()
        expect(self.button("Allow for this run", card)).to_be_hidden()
        self.shot("hidden")
        self.allow(self.button("Deny", card))
        expect(card).to_have_count(0, timeout=30_000)
        self.state("Failed", 180)
        self.checked.append("showed_a_long_command_whole_and_only_denied_a_longer_one")


def run(studio, browser_name, executable, shots):
    from playwright.sync_api import expect, sync_playwright

    errors = []
    with sync_playwright() as playwright:
        browser = launch(playwright, browser_name, executable)
        try:
            page = browser.new_context(
                viewport={"width": 1600, "height": 900}
            ).new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))

            def console(message):
                # Studio serves no favicon.
                if message.type == "error" and "favicon" not in str(message.location):
                    errors.append(message.text)

            page.on("console", console)
            page.goto(studio.url, wait_until="domcontentloaded", timeout=30_000)
            # Studio ignores the tab while it is still opening the chat.
            expect(page.locator("#workspace-studio-transcript")).to_contain_text(
                "No text messages yet", timeout=60_000
            )
            page.locator("#studio-factory-tabs").get_by_role(
                "button", name="Factory"
            ).click()
            flow = Flow(page, studio, browser_name, shots)
            for step in (
                flow.connect,
                flow.plan,
                flow.answers,
                flow.results,
                flow.apply,
                flow.reopen,
                flow.stop,
                flow.long_commands,
            ):
                print(f"step {step.__name__}", file=sys.stderr, flush=True)
                step()
            assert not errors, errors
            return {
                "browser": browser_name,
                "version": browser.version,
                "checked": flow.checked,
                "questions": len(flow.asked),
                "page_errors": errors,
            }
        except BaseException:
            if shots:
                page.screenshot(path=str(shots / f"{browser_name}-real-failure.png"))
            print(studio.text(), file=sys.stderr)
            print(errors, file=sys.stderr)
            raise
        finally:
            browser.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", choices=("chromium", "firefox"), required=True)
    parser.add_argument("--executable", type=Path)
    parser.add_argument("--shots", type=Path, help="Save screenshots here.")
    args = parser.parse_args()
    if args.shots:
        args.shots.mkdir(parents=True, exist_ok=True)
    summary = run_and_check_cleanup(
        args.browser,
        args.executable.resolve(strict=True) if args.executable else None,
        args.shots,
    )
    print("PASS:", json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
