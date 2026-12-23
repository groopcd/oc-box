"""Fixed, unserved manager and pre-native sibling bootstrap documents."""

import base64
from dataclasses import dataclass
from pathlib import Path
import re
from types import MappingProxyType

if __package__:
    from .web_manager_stock_session import SelectedSession, valid_session
else:
    from web_manager_stock_session import SelectedSession, valid_session


SCRIPT_PATH = b"/oc-box/studio/manager-bootstrap.mjs"
PANELS_PATH = b"/oc-box/studio/web_manager_read_panels.mjs"
LOGS_COPY_PATH = b"/oc-box/studio/web_manager_logs_copy.mjs"
SESSION_PANEL_PATH = b"/oc-box/studio/web_manager_session_panel.mjs"
WORKSPACE_ACTION_PANEL_PATH = b"/oc-box/studio/web_manager_operation_panels.mjs"
SETTINGS_PANEL_PATH = b"/oc-box/studio/web_manager_settings_panel.mjs"
FRAME_PATH = b"/oc-box/studio/frame-bootstrap.mjs"
ORIGINAL_PATH = b"/oc-box/studio/original-frame"
ORIGINAL_SCRIPT_PATH = b"/oc-box/studio/original-bootstrap.mjs"
CHAT_TRANSCRIPT_PATH = b"/oc-box/studio/web_studio_transcript.mjs"
CHAT_COMPOSER_PATH = b"/oc-box/studio/web_studio_composer.mjs"
STUDIO_STYLE_PATH = b"/oc-box/studio/web_manager_studio.css"
CHAT_TRANSCRIPT_STYLE_PATH = b"/oc-box/studio/web_studio_transcript.css"
CHAT_COMPOSER_STYLE_PATH = b"/oc-box/studio/web_studio_composer.css"
LIVE_PANELS_PATH = b"/oc-box/studio/web_manager_live_panels.mjs"
SLASH_PATH = b"/oc-box/studio/web_manager_slash.mjs"
ORCH_PANEL_PATH = b"/oc-box/studio/web_manager_orch_panels.mjs"
TERMINAL_ASSETS = (
    "web_manager_terminal_panel.mjs",
    "web_manager_terminal_window.mjs",
    "web_manager_terminal_handoff.mjs",
    "web_manager_terminal_viewport.mjs",
)
TERMINAL_PATHS = tuple(
    b"/oc-box/studio/" + name.encode("ascii") for name in TERMINAL_ASSETS
)
_LIMIT = 32 * 1024
_READ_PANELS_LIMIT = 128 * 1024
_ORIGIN = re.compile(
    rb"(https?)://(manager|native)\.([0-9a-f]{32})\.localhost:([1-9][0-9]{0,4})"
)
_RESULT_ORIGIN = re.compile(
    rb"(wss?)://result\.([0-9a-f]{32})\.localhost:([1-9][0-9]{0,4})"
)
_CSP = b"Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; "
_REFERRER = b"\r\nReferrer-Policy: origin\r\n"
_HTML = (
    b"<!doctype html>\n"
    b'<html lang="en"><meta charset="utf-8"><title>Studio manager</title>\n'
    b'<meta name="viewport" content="width=device-width, initial-scale=1">\n'
    b'<link rel="stylesheet" href="/oc-box/studio/web_manager_studio.css">\n'
    b'<link rel="stylesheet" href="/oc-box/studio/web_studio_transcript.css">\n'
    b'<link rel="stylesheet" href="/oc-box/studio/web_studio_composer.css">\n'
    b"<main><h1>Studio manager</h1>:mode:\n"
    b'<p id="studio-launch" role="status":tls-bounce:>Starting the Studio launch.</p>\n'
    b':chat::factory:<div id="studio-frame" data-native-origin=":native:"></div>\n'
    b'<button id="studio-approval-check" type="button" hidden>Show approved panels</button>\n'
    b'<nav id="studio-approved-panels" aria-label="Approved workspace panels" hidden></nav>\n'
    b'<div id="studio-status" hidden></div>'
    b":workspace-actions::settings::terminal:</main>\n"
    b'<script type="module" src="/oc-box/studio/manager-bootstrap.mjs"></script>\n'
    b"</html>\n"
)
_FRAME = (
    b'<!doctype html><html lang="en"><meta charset="utf-8"><title>Studio launch</title>\n'
    b'<p id="studio-opening" role="status" data-manager-origin=":manager:" '
    b'data-slot=":slot:" data-mount-path=":mount:">'
    b"Linking the original workspace.</p>\n"
    b'<script type="module" src="/oc-box/studio/frame-bootstrap.mjs"></script></html>\n'
)
_FACTORY = b"""\
<nav id="studio-factory-tabs" aria-label="Workspace views" hidden>
  <button type="button" aria-pressed="true" aria-controls="studio-chat">Chat</button>
  <button type="button" aria-pressed="false" aria-controls="studio-factory">Factory</button>
</nav>
<section id="studio-factory" aria-labelledby="studio-factory-title" hidden>
  <header class="studio-orch-top">
    <h2 id="studio-factory-title">Factory</h2>
    <p data-orch-connection role="status"></p>
    <p data-orch-slots hidden></p>
  </header>
  <div class="studio-orch">
    <button type="button" class="studio-orch-jump" data-orch-jump hidden></button>
    <nav class="studio-orch-card studio-orch-runs" aria-labelledby="studio-orch-runs-title">
      <p class="studio-orch-eyebrow">Factory</p>
      <h3 id="studio-orch-runs-title">Runs</h3>
      <div data-orch-run-list></div>
    </nav>
    <div class="studio-orch-alerts">
      <div class="studio-orch-requests" data-orch-requests aria-live="polite"></div>
      <section class="studio-orch-card studio-orch-request" data-orch-attention hidden>
        <p class="studio-orch-eyebrow">Needs you</p>
        <h3 data-orch-attention-title></h3>
        <p data-orch-attention-text></p>
        <button type="button" class="studio-orch-primary" data-orch-attention-open></button>
      </section>
      <section class="studio-orch-card" data-orch-others hidden>
        <p class="studio-orch-eyebrow">Also waiting for you</p>
        <ul></ul>
      </section>
    </div>
    <div class="studio-orch-main">
      <form class="studio-orch-card" data-orch-goal method="post" autocomplete="off" aria-label="New run">
        <div class="studio-orch-goal-row">
          <textarea name="goal" rows="1" maxlength="4000" aria-label="Goal" placeholder="Describe what you want done\xe2\x80\xa6"></textarea>
          <button type="submit" class="studio-orch-primary" disabled>Start agents</button>
        </div>
        <div class="studio-orch-choices">
          <label>Model <select name="model"><option value="">Choose a model</option></select></label>
          <label>Agents <select name="max_agents">
            <option value="1">Up to 1</option><option value="2">Up to 2</option>
            <option value="3" selected>Up to 3</option><option value="4">Up to 4</option>
          </select></label>
          <label>Permissions <select name="permissions">
            <option value="ask">Ask each time</option><option value="auto">Auto</option>
          </select></label>
          <label>Plan <select name="approval">
            <option value="ask">Approve first</option><option value="start">Start right away</option>
          </select></label>
          <details>
            <summary>Models per role</summary>
            <label>Planner <select name="planner_model"><option value="">Same as Model</option></select></label>
            <label>Builders <select name="builder_model"><option value="">Same as Model</option></select></label>
            <label>Reviewers <select name="reviewer_model"><option value="">Same as Model</option></select></label>
          </details>
        </div>
        <p class="studio-orch-muted">Permission prompts are not a security boundary; the agent sandbox is. New websites always ask.</p>
        <p data-orch-goal-status role="status"></p>
        <button type="button" data-orch-ack hidden>I checked the run list</button>
      </form>
      <p data-orch-feedback role="status"></p>
      <section class="studio-orch-card" data-orch-notice hidden>
        <p data-orch-notice-text></p>
        <button type="button" data-orch-connect data-orch-guard aria-disabled="true" hidden>Start Factory</button>
      </section>
      <section class="studio-orch-card" data-orch-run aria-labelledby="studio-orch-run-title" hidden>
        <div class="studio-orch-head">
          <p class="studio-orch-eyebrow" data-orch-eyebrow></p>
          <div class="studio-orch-buttons">
            <button type="button" data-orch-act="pause">Pause</button>
            <button type="button" data-orch-act="resume">Resume</button>
            <button type="button" class="studio-orch-danger" data-orch-act="stop">Stop run</button>
            <button type="button" class="studio-orch-primary" data-orch-act="recover" hidden>Recover unfinished apply</button>
            <button type="button" class="studio-orch-danger" data-orch-act="discard">Discard results</button>
          </div>
        </div>
        <h3 id="studio-orch-run-title" data-orch-run-title tabindex="-1"></h3>
        <p class="studio-orch-muted" data-orch-run-summary></p>
        <div class="studio-orch-confirm" data-orch-run-confirm hidden></div>
        <ul class="studio-orch-warnings" data-orch-warnings></ul>
        <ol class="studio-orch-stages" data-orch-stages aria-label="Stages"></ol>
      </section>
      <section class="studio-orch-card" data-orch-plan aria-label="Plan" hidden>
        <details data-orch-plan-details>
          <summary data-orch-plan-title>Plan</summary>
          <p data-orch-plan-summary></p>
          <ol class="studio-orch-tasks" data-orch-plan-tasks></ol>
          <h4>Checks</h4>
          <ul class="studio-orch-tasks" data-orch-plan-checks></ul>
          <ul class="studio-orch-tasks" data-orch-plan-prepare></ul>
          <button type="button" class="studio-orch-primary" data-orch-approve data-orch-guard aria-disabled="true">Approve plan</button>
          <p class="studio-orch-read-hint" data-orch-plan-hint>Scroll through the whole plan to approve it.</p>
        </details>
      </section>
      <section class="studio-orch-card studio-orch-flush" data-orch-agents aria-labelledby="studio-orch-agents-title" hidden>
        <div class="studio-orch-head">
          <h3 id="studio-orch-agents-title">Agents</h3>
          <p class="studio-orch-muted">Each builder works in its own private copy</p>
        </div>
        <div class="studio-orch-scroll">
          <table>
            <thead><tr><th scope="col">Agent</th><th scope="col">Model</th><th scope="col">State</th><th scope="col">Latest</th></tr></thead>
            <tbody data-orch-agent-rows></tbody>
          </table>
        </div>
      </section>
      <section class="studio-orch-card" data-orch-notes aria-labelledby="studio-orch-notes-title" hidden>
        <div class="studio-orch-head">
          <h3 id="studio-orch-notes-title">Notes between agents</h3>
          <p class="studio-orch-muted">Delivered by the coordinator \xc2\xb7 reviewers get none</p>
        </div>
        <ol class="studio-orch-notes" data-orch-note-list></ol>
      </section>
      <section class="studio-orch-card" data-orch-viewer aria-labelledby="studio-orch-viewer-title" hidden>
        <div class="studio-orch-head">
          <h3 id="studio-orch-viewer-title" data-orch-viewer-title tabindex="-1"></h3>
          <button type="button" data-orch-viewer-close>Close</button>
        </div>
        <p data-orch-viewer-status role="status"></p>
        <div class="studio-orch-viewer-body" data-orch-viewer-body tabindex="0"></div>
        <button type="button" data-orch-viewer-more hidden>Load more</button>
      </section>
    </div>
    <div class="studio-orch-side">
      <section class="studio-orch-card" data-orch-agent aria-labelledby="studio-orch-agent-name" hidden>
        <p class="studio-orch-eyebrow">Selected agent</p>
        <h3 id="studio-orch-agent-name" data-orch-agent-name></h3>
        <p class="studio-orch-muted" data-orch-agent-meta></p>
        <p class="studio-orch-task" data-orch-agent-task></p>
        <div class="studio-orch-changes">
          <div class="studio-orch-head">
            <h4>Changes so far</h4>
            <span class="studio-orch-pill" data-orch-agent-changes-count></span>
          </div>
          <ul class="studio-orch-files" data-orch-agent-changes></ul>
        </div>
        <div class="studio-orch-buttons">
          <button type="button" data-orch-agent-transcript>Open transcript</button>
          <button type="button" data-orch-agent-message aria-expanded="false">Message\xe2\x80\xa6</button>
          <button type="button" class="studio-orch-danger" data-orch-agent-stop>Stop</button>
        </div>
        <form data-orch-message method="post" autocomplete="off" hidden>
          <textarea name="text" rows="3" maxlength="2000" aria-label="Message to this agent"></textarea>
          <button type="submit">Send message</button>
        </form>
        <div class="studio-orch-confirm" data-orch-agent-confirm hidden></div>
      </section>
      <section class="studio-orch-card" data-orch-results aria-labelledby="studio-orch-results-title" hidden>
        <h3 id="studio-orch-results-title" tabindex="-1">Results</h3>
        <ul class="studio-orch-rows" data-orch-results-rows></ul>
        <p class="studio-orch-muted" data-orch-apply-detail role="status"></p>
        <div data-orch-files-box hidden>
          <div class="studio-orch-head"><h4>Changed files</h4><span class="studio-orch-pill" data-orch-files-count></span></div>
          <ul class="studio-orch-files" data-orch-files></ul>
        </div>
        <div data-orch-conflicts-box hidden>
          <h4>Conflicts</h4>
          <ul class="studio-orch-files" data-orch-conflicts></ul>
        </div>
        <div data-orch-flags-box hidden>
          <div class="studio-orch-head"><h4>Flagged files</h4><span class="studio-orch-pill" data-orch-flags-count></span></div>
          <p class="studio-orch-muted">Review these first: they can run code or change how tools behave.</p>
          <ul class="studio-orch-files" data-orch-flags></ul>
        </div>
        <div data-orch-checks-box hidden>
          <h4>Checks</h4>
          <ul class="studio-orch-report" data-orch-checks></ul>
        </div>
        <div data-orch-reviews-box hidden>
          <h4>Reviews</h4>
          <ul class="studio-orch-report" data-orch-reviews></ul>
        </div>
        <p class="studio-orch-warning" data-orch-details-lost hidden></p>
        <form data-orch-apply method="post" autocomplete="off" hidden>
          <label data-orch-ack-flags><input type="checkbox" name="ack_flags" data-orch-guard aria-disabled="true"> I checked the flagged files</label>
          <label data-orch-ack-findings><input type="checkbox" name="ack_findings" data-orch-guard aria-disabled="true"> Apply despite the reviewers' objections</label>
          <ul class="studio-orch-warnings" data-orch-blockers></ul>
          <div class="studio-orch-buttons">
            <button type="button" data-orch-diff>Review diff</button>
            <button type="submit" class="studio-orch-primary" data-orch-apply-button data-orch-guard aria-disabled="true">Apply to my checkout</button>
          </div>
          <p class="studio-orch-read-hint" data-orch-apply-hint>Read the flagged files and objections to apply.</p>
        </form>
      </section>
    </div>
  </div>
  <details class="studio-orch-card" data-factory-classic>
    <summary>Reviews, proposals and other workflows</summary>
  <header>
    <p data-factory-queue role="status"></p>
    <button type="button" data-factory-pause hidden disabled>Pause queue</button>
  </header>
  <ul data-factory-workflows aria-label="Workflows and models"></ul>
  <p data-factory-model-status role="status" hidden></p>
  <form data-factory-configure hidden>
    <label>Coder model <input name="coder" maxlength="256" autocomplete="off"></label>
    <label>Reviewer model <input name="reviewer" maxlength="256" autocomplete="off"></label>
    <button type="submit" disabled>Save review models</button>
  </form>
  <form data-factory-start aria-labelledby="studio-factory-review-title" hidden>
    <h3 id="studio-factory-review-title">Diff review</h3>
    <label>Base ref <input name="base" required maxlength="256" autocomplete="off"></label>
    <label>Head ref <input name="head" required maxlength="256" autocomplete="off"></label>
    <fieldset data-factory-model-picks hidden disabled>
      <legend>Review models</legend>
      <label>Default model <select required></select></label>
      <details>
        <summary>Override models by role</summary>
        <label>Implementation reviewer model <select data-factory-model-role="coder"></select></label>
        <label>Independent reviewer model <select data-factory-model-role="reviewer"></select></label>
      </details>
    </fieldset>
    <button type="submit" disabled>Queue review</button>
  </form>
  <form data-factory-implementation aria-labelledby="studio-factory-implementation-title" method="post" autocomplete="off" hidden>
    <h3 id="studio-factory-implementation-title">Python implementation</h3>
    <label>Full commit ID <input name="base" required maxlength="64" pattern="[0-9a-f]{40}|[0-9a-f]{64}"></label>
    <label>Relative Python path <input name="path" required maxlength="200" placeholder="src/example.py"></label>
    <label>Trusted local image ID <input name="image" required maxlength="71" pattern="sha256:[0-9a-f]{64}" placeholder="sha256:..."></label>
    <label data-factory-legacy-model>Implementer model <input name="implementer" required maxlength="256" placeholder="provider/model"></label>
    <label data-factory-legacy-model>Correctness reviewer model <input name="reviewer" required maxlength="256" placeholder="provider/model"></label>
    <label data-factory-legacy-model>Independent regression reviewer model <input name="independent_reviewer" required maxlength="256" placeholder="provider/model"></label>
    <fieldset data-factory-model-picks hidden disabled>
      <legend>Implementation models</legend>
      <label>Default model <select required></select></label>
      <details>
        <summary>Override models by role</summary>
        <label>Implementer model <select data-factory-model-role="implementer"></select></label>
        <label>Correctness reviewer model <select data-factory-model-role="reviewer"></select></label>
        <label>Independent regression reviewer model <select data-factory-model-role="independent_reviewer"></select></label>
      </details>
    </fieldset>
    <label>Goal (up to 1,024 UTF-8 bytes) <textarea name="goal" required maxlength="1024" rows="3" spellcheck="false"></textarea></label>
    <button type="submit" disabled>Start Python implementation</button>
  </form>
  <p data-factory-implementation-status role="status"></p>
  <button type="button" data-factory-implementation-ack hidden>I checked the run list</button>
  <p data-factory-feedback role="status"></p>
  <div data-factory-start-receipt hidden>
    <p data-factory-start-inputs></p>
    <button type="button" disabled>Verify review start</button>
  </div>
  <h3 data-factory-runs-title hidden>Runs</h3>
  <div data-factory-runs></div>
  <section data-factory-finding aria-labelledby="studio-factory-finding-title" hidden>
    <h3 id="studio-factory-finding-title" tabindex="-1"></h3>
    <p data-factory-finding-status role="status"></p>
    <pre data-factory-finding-text dir="auto" hidden></pre>
    <button type="button" data-factory-finding-open hidden>Open in OpenCode terminal</button>
    <p data-factory-finding-open-status role="status"></p>
  </section>
  </details>
</section>
"""


def reply(body, mime, *, policy=b""):
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: " + mime + b"\r\n"
        b"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        + policy
        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
        + body
    )


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _Page:
    html: bytes
    bootstrap: bytes
    panels: bytes
    logs_copy: bytes
    session_panel: bytes
    frame_script: bytes
    frame_template: bytes
    frame_policy: bytes
    settings_panel: bytes | None
    chat_transcript: bytes | None = None
    chat_composer: bytes | None = None
    workspace_action_panel: bytes | None = None
    read_only_chat: bool = False
    send_only_chat: bool = False
    workspace_only: bool = False
    terminal_assets: MappingProxyType | None = None
    live_terminal: bool = False
    studio_style: bytes | None = None
    chat_transcript_style: bytes | None = None
    chat_composer_style: bytes | None = None
    live_panels: bytes | None = None
    slash_panel: bytes | None = None
    factory: bool = False
    orch_panel: bytes | None = None

    def frame(self, slot):
        body = self.frame_template.replace(
            b":slot:", base64.urlsafe_b64encode(slot).rstrip(b"=")
        )
        return reply(body, b"text/html; charset=utf-8", policy=self.frame_policy)

    def original(self, nonce):
        body = self.frame_template.replace(
            b'data-slot=":slot:"',
            b'data-original="' + base64.urlsafe_b64encode(nonce).rstrip(b"=") + b'"',
        ).replace(FRAME_PATH, ORIGINAL_SCRIPT_PATH)
        return reply(body, b"text/html; charset=utf-8", policy=self.frame_policy)


def load(
    pair,
    *,
    settings=False,
    selected=None,
    chat=False,
    read_only_chat=False,
    send_only_chat=False,
    workspace_only=False,
    archive_result=None,
    terminal=False,
    auto_panels=False,
    single_lifetime_terminal=True,
    live_operations=False,
    tls_bounce=False,
    factory=False,
):
    """Read only fixed trusted installation assets, before accepting requests.

    The initial module graph loads Sessions and Logs assets before enrollment.
    Lazy imports use the original document's module map, not a late asset route.
    """

    manager, native = (
        pair.manager.origin.encode("ascii"),
        pair.native.origin.encode("ascii"),
    )
    left, right = _ORIGIN.fullmatch(manager), _ORIGIN.fullmatch(native)
    if (
        type(settings) is not bool
        or type(chat) is not bool
        or type(read_only_chat) is not bool
        or type(send_only_chat) is not bool
        or type(workspace_only) is not bool
        or type(terminal) is not bool
        or type(auto_panels) is not bool
        or type(single_lifetime_terminal) is not bool
        or type(live_operations) is not bool
        or type(tls_bounce) is not bool
        or type(factory) is not bool
        or (
            factory
            and (
                not auto_panels
                or not chat
                or read_only_chat
                or send_only_chat
                or workspace_only
            )
        )
        or (terminal and not (workspace_only or auto_panels))
        or (read_only_chat and send_only_chat)
        or ((read_only_chat or send_only_chat) and not chat)
        or (read_only_chat and settings)
        or (not auto_panels and workspace_only != (send_only_chat and settings))
        or (chat and selected is None)
        or left is None
        or right is None
        or left[1] != right[1]
        or (tls_bounce and left[1] != b"https")
        or left[2] != b"manager"
        or right[2] != b"native"
        or left[3] != right[3]
        or left[4] == right[4]
        or not all(0 < int(match[4]) <= 65535 for match in (left, right))
    ):
        raise ValueError("The fixed Studio browser origins are unavailable.")
    ws_scheme = b"wss" if left[1] == b"https" else b"ws"
    connections = [b"'self'"]
    result_attribute = b""
    if archive_result is not None:
        result = archive_result.encode("ascii") if type(archive_result) is str else b""
        match = _RESULT_ORIGIN.fullmatch(result)
        if (
            not settings
            or match is None
            or match[1] != ws_scheme
            or match[2] != left[3]
            or match[3] in (left[4], right[4])
            or int(match[3]) > 65535
        ):
            raise ValueError("The fixed Studio archive result origin is unavailable.")
        connections.append(result)
        result_attribute = b' data-archive-result="' + result + b'"'
    if terminal:
        connections.append(ws_scheme + b"://" + manager.split(b"://", 1)[1])
    live_img_csp = (
        b"script-src 'self'; style-src 'self'; img-src 'self' blob:;"
        if (auto_panels and not read_only_chat and not send_only_chat)
        else b"script-src 'self'; style-src 'self';"
    )
    manager_csp = _CSP.replace(b"script-src 'self';", live_img_csp).replace(
        b"connect-src 'self';", b"connect-src " + b" ".join(connections) + b";"
    )
    mount = b"/"
    if selected is not None:
        if type(selected) is not SelectedSession or not valid_session(selected.session):
            raise ValueError("The fixed Studio native route is unavailable.")
        server = base64.urlsafe_b64encode(native).rstrip(b"=")
        mount = b"/server/" + server + b"/session/" + selected.session.encode("ascii")
        if mount != selected.mount:
            raise ValueError("The fixed Studio native route is unavailable.")
    manager_policy = (
        manager_csp
        + b"form-action 'none'; frame-ancestors 'none'; frame-src "
        + native
        + _REFERRER
    )
    frame_policy = _CSP + b"form-action 'self'; frame-ancestors " + manager + _REFERRER

    def script(name, *, limit=_LIMIT, mime=b"text/javascript; charset=utf-8"):
        with Path(__file__).with_name(name).open("rb") as stream:
            data = stream.read(limit + 1)
        if not 0 < len(data) <= limit:
            raise ValueError("The fixed Studio manager assets are unavailable.")
        return reply(data, mime)

    def style(name, *, limit=_LIMIT):
        return script(name, limit=limit, mime=b"text/css; charset=utf-8")

    draft = (
        b'<p id="studio-draft-note">This draft stays in Chat. '
        b"Original OpenCode keeps a separate draft.</p>"
        b'<label for="studio-chat-draft">Local Chat draft</label>'
        b'<textarea id="studio-chat-draft" autocomplete="off" maxlength="4096" '
        b'aria-describedby="studio-draft-note"></textarea>'
        if read_only_chat
        else b'<div id="workspace-studio-composer"></div>'
    )
    turn_check = (
        b'<button type="button" id="studio-check-turn" hidden disabled>Check turn</button>'
        b'<p id="studio-original-turn-status" role="status" hidden></p>'
        if send_only_chat
        else b""
    )
    view_switcher = (
        b""
        if auto_panels
        else b'<button type="button" id="studio-open-chat" aria-pressed="true">Chat</button> '
        b'<button type="button" id="studio-open-stock" aria-pressed="false">Original OpenCode</button>'
        + turn_check
        + b'<p id="studio-view-status" role="status"></p>'
    )
    chat_html = (
        b'<div id="studio-chat-choice" data-session="'
        + selected.session.encode("ascii")
        + b'"'
        + (b' data-read-only="true"' if read_only_chat else b"")
        + (b' data-send-only="true"' if send_only_chat else b"")
        + b" hidden>"
        + view_switcher
        + b"</div>"
        b'<section id="studio-chat" aria-label="Chat" hidden>'
        b'<button type="button" id="studio-refresh-chat">Refresh transcript</button>'
        b'<p id="studio-chat-status" role="status"></p>'
        b'<div id="workspace-studio-transcript"></div>' + draft + b"</section>"
        if chat
        else b""
    )
    live_ops_attr = b' data-live-operations="true"' if live_operations else b""
    workspace_actions = (
        b""
        if read_only_chat or (send_only_chat and not workspace_only)
        else b'<div id="studio-workspace-actions" hidden'
        + result_attribute
        + live_ops_attr
        + b"></div>"
    )
    mode_label = b""
    if read_only_chat:
        mode_label = (
            b"<p>Studio browser: read-only. Sending and changing the native session "
            b"are unavailable here.</p>"
        )
    elif workspace_only:
        mode_label = (
            b"<p>Studio browser: reviewed workspace. Chat and Original OpenCode "
            b"keep separate drafts and can send text to the same reviewed session. "
            b"Manager writes require separate host approval.</p>"
        )
    elif send_only_chat:
        mode_label = (
            b"<p>Studio browser: Send-only milestone. Chat and Original OpenCode "
            b"can send text to this session using its reviewed provider and model. "
            b"Agent/model changes, Settings, Terminal, and session or workspace "
            b"actions are unavailable here.</p>"
        )
    approval_tag = (
        b'<button id="studio-approval-check" type="button" data-auto-panels="true" hidden>'
        b"Show approved panels</button>"
        if auto_panels
        else b'<button id="studio-approval-check" type="button" hidden>'
        b"Show approved panels</button>"
    )
    terminal_tag = (
        b'<div id="studio-terminal" hidden'
        + (b' data-reattach="true"' if not single_lifetime_terminal else b"")
        + b"></div>"
        if terminal
        else b""
    )
    return _Page(
        reply(
            _HTML.replace(b":native:", native)
            .replace(b":mode:", mode_label)
            .replace(b":tls-bounce:", b' data-tls-bounce="true"' if tls_bounce else b"")
            .replace(b":chat:", chat_html)
            .replace(b":factory:", _FACTORY if factory else b"")
            .replace(
                b'<button id="studio-approval-check" type="button" hidden>Show approved panels</button>',
                approval_tag,
            )
            .replace(b":workspace-actions:", workspace_actions)
            .replace(
                b":settings:",
                b'<div id="studio-settings" hidden></div>' if settings else b"",
            )
            .replace(
                b":terminal:",
                terminal_tag,
            ),
            b"text/html; charset=utf-8",
            policy=manager_policy,
        ),
        script("web_manager_bootstrap.mjs", limit=_READ_PANELS_LIMIT),
        script("web_manager_read_panels.mjs", limit=_READ_PANELS_LIMIT),
        script("web_manager_logs_copy.mjs"),
        script("web_manager_session_panel.mjs"),
        script("web_manager_frame_bootstrap.mjs"),
        _FRAME.replace(b":manager:", manager).replace(b":mount:", mount),
        frame_policy,
        script("web_manager_settings_panel.mjs", limit=_READ_PANELS_LIMIT)
        if settings
        else None,
        script("web_studio_transcript.mjs") if chat else None,
        script("web_studio_composer.mjs") if chat and not read_only_chat else None,
        # The read panels import this module even without a writer mount.
        script("web_manager_operation_panels.mjs"),
        read_only_chat,
        send_only_chat,
        workspace_only,
        MappingProxyType(
            {
                path: script(name, limit=_READ_PANELS_LIMIT)
                for path, name in zip(TERMINAL_PATHS, TERMINAL_ASSETS)
            }
        )
        if terminal
        else None,
        terminal and auto_panels,
        style("web_manager_studio.css", limit=_READ_PANELS_LIMIT),
        style("web_studio_transcript.css"),
        style("web_studio_composer.css"),
        script("web_manager_live_panels.mjs", limit=208 * 1024)
        if auto_panels
        else None,
        script("web_manager_slash.mjs", limit=_READ_PANELS_LIMIT)
        if auto_panels and chat and not read_only_chat and not send_only_chat
        else None,
        factory=factory,
        # The bootstrap module imports it even where Factory is not offered.
        orch_panel=script("web_manager_orch_panels.mjs", limit=_READ_PANELS_LIMIT),
    )
