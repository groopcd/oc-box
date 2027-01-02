# oc-box development

Run development commands from the repository root. Keep public documentation
portable: use example project paths and synthetic session IDs, not local data.

Keep **raw command and tool output** bounded to avoid unnecessary context
compaction (redirect verbose test, build, or scanner logs to files and inspect
summaries and failures; filter process listings to short fields; prefer targeted
reads/greps over dumping whole large files). This applies only to raw log volume,
never to user-facing explanations, which must always be thorough and verbose.

## Operating rules and workflow

Every agent working in this repository must always follow these rules:

- **Explain and assess before executing:** Never execute development changes
  without explaining your plan first. Whenever the user presents a report, bug
  report, question, test failure, observation, or problem statement, **always
  deliver a structured assessment before doing any development or modifying
  files**. Cover what was inspected, root-cause or impact analysis,
  options/trade-offs/risks, open questions, and a proposed phased plan. Wait for
  user direction before editing code unless the user explicitly instructed
  immediate implementation.
- **Always plan in phases and milestones:** Break every piece of work into
  numbered **phases** with an explicit **milestone**, owner/delegate, and
  completion criteria before starting execution.
- **Always track phases and milestones in the sidebar todo:** Add all phases and
  milestones to the OpenCode sidebar todo list (`todowrite`) up front, and keep
  their statuses (`pending`, `in_progress`, `completed`, `cancelled`) updated in
  real time as work progresses.
- **Always be verbose about what you are doing:** Clearly and thoroughly explain
  to the user what you are doing, why you chose that approach, which agents,
  skills, tools, or VMs are being used, what evidence was found, and what comes
  next. Never leave the user guessing with terse status updates.
- **Always report after each phase:** At the completion of every phase,
  report: (1) what was completed, (2) exact verification performed (including
  tested commit and working-tree state when relevant), (3) any open risks or
  concrete blockers (never treat partial work as complete), and (4) what comes
  next.
- **Autonomy within confines — use as many agents, skills, tools, and VMs as
  needed:** Once execution begins within the established scope and repository
  guardrails, agents have broad liberty to drive work through to completion
  without unnecessary back-and-forth. Proactively leverage as many subagents,
  parallel tasks, project/built-in skills, specialized tools, and authorized
  disposable VMs as the work requires; no repeated user request is needed. Do
  not artificially restrict tooling, skip relevant skills, or serialize
  independent work that benefits from parallel investigation, testing, or
  independent review. Assign newly unblocked independent tasks promptly while
  avoiding duplicate work and unnecessary guest runs.
- **Mandatory pre-publication security audit:** Every publication — GitHub
  Immutable Release, PyPI package upload, `oc-box.org` / GitHub Pages
  deployment, or external article/announcement — must pass an explicit
  pre-publication security audit on the exact candidate before publishing. Cover
  (1) automated static and dependency scans (CodeQL Python/JS/Actions,
  `pip-audit --gate` for releases, `npm ci --ignore-scripts` +
  `npm audit --audit-level=moderate` for website builds), (2) a focused diff
  review of code, workflows, permissions, token boundaries, secret/log hygiene,
  and fail-closed safety since the last publication, and (3) artifact/content
  hygiene (no leaked secrets, tokens, private paths, raw errors, or unintended
  bundled files). A failed, skipped, stale, or incomplete audit blocks
  publication; explicit pre-authorization to publish never waives the security
  audit. In the release's Python and plugin SDK audits, the only exception is an
  advisory with an expiring entry for which the audit finds no fixed release
  (`docs/release-security.md#accepting-an-advisory-with-no-fix`). Only the
  maintainer approves an entry, which the code cannot check: an agent asks, and
  never adds, extends or edits one itself, even with publishing pre-authorized.
- **A stale skill or stale documentation blocks every release:** no stable or
  development release is published unless the `oc-box-guide` skill
  (`src/oc_box/agent_skill.md`), the project skills under `.opencode/skills/`,
  `docs/`, the generated manuals, `README.md`, `CONTRIBUTING.md`, `SECURITY.md`,
  the website sources (`website/src`) and the installers (`install.py`,
  `install.sh`) describe the code being released. A change to behaviour updates
  them in the same change. At freeze,
  review everything since the last release against them, commit the fixes, then
  run `python3 tools/check_release_review.py --record` and commit the record.
  `publish.yml` refuses to publish when code or documents changed after it.
  Never record without having done the review.
- **Always ask before merging, publishing, or release actions (unless explicitly
  pre-authorized):** Never merge or fast-forward branches (`devel`, `master`, or
  feature branches), open or merge pull requests, tag releases, publish to
  GitHub or PyPI, or publish external articles/announcements (WordPress,
  LinkedIn, Buffer, etc.) without explicit user approval. **Explicit
  pre-authorization overrides this gate:** if the user explicitly authorizes
  gated actions up front (for example, *"work to completion, publish when
  ready"* or *"merge when verified"*), proceed through those authorized actions
  without pausing to ask again—while still reporting verbosely after each
  phase, passing every verification/safety/credential check, and stopping to
  ask if a concrete blocker, failure, or unrequested gated action arises.
- **Social media is off by default:** Never post, schedule, preview or generate
  social media content (LinkedIn, Buffer or any other network), including through
  release automation or WordPress auto-sharing, unless the user explicitly asks
  for it. Authorization to publish a release does not cover social media. No
  release pipeline may run a social step without an explicit per-publication
  request. The only announcement that publishes automatically is the release
  changelog on oc-box.org. Keep the repository switches `LINKEDIN_ANNOUNCEMENTS` and
  `LINKEDIN_EDITORIAL_ENABLED` set to `false`; turn one on only for a requested
  post and turn it off again afterwards.

### Coordination and delegation hygiene

- Keep one coordinating primary agent responsible for scope, phase/milestone
  tracking, sidebar todo updates, integration, reviewing subagent results, and
  final verification.
- Give each subagent a bounded objective, the necessary context, and explicit
  read-only or editing responsibilities. Avoid overlapping edits; use separate
  Git worktrees when parallel edits require isolation.
- Respect read-only, assessment-only, and planning-only requests across all
  delegated work, and never use delegation to bypass permissions or host-only
  test restrictions.
- Coordinate tests with edits: record the tested commit and working-tree state,
  and do not claim a result validates a revision changed underneath the test
  run. Wait for shared-checkout tests to finish or run parallel work in isolated
  worktrees. Independently opened sessions do not coordinate automatically; use
  explicit handoffs rather than assuming shared conversation context.

## Architecture

### Core principles and layout

- **Capability over allowlists:** Prefer capability and behavior checks over
  release-number allowlists so new native releases using the same contract work
  without launcher edits. When an optional integration cannot be enabled, report
  a fixed, actionable reason rather than silently discarding a saved choice.
  Keep version/profile fences that protect audited private storage,
  authentication, migration, or execution semantics until an equivalent contract
  is verified without touching real user state.
- **Unmodified mainline OpenCode:** OpenCode and its integrations (MCPs,
  formatters, language servers, plugins) run natively inside the container. Do
  not replace built-in tools, disable integrations for containment, or patch
  mainline OpenCode. Live sessions persist in a private named volume, and
  host-side history synchronizes via supported native API/CLI export/import on
  exit.
- **Source layout:** Runtime implementation lives in `src/oc_box/`. `paths.py`
  separates runtime files from checkout/sdist metadata and docs;
  `src/_oc_box_build.py` owns build logic. Wheels bundle resources alongside the
  package while the GitHub installer retains its immutable flat layout. Keep
  root `install.py`, `install.sh`, and `setup.py` compatibility entrypoints
  intact. Editable source installs must refuse the GitHub self-updater. Do not
  remove ignored caches, virtualenvs, or `.oc-box-id`.

### Cross-cutting guardrails

- **Stdlib-only lazy CLI:** Keep ordinary CLI imports stdlib-only and load
  `cryptography`, `textual`, and `pyte` lazily on demand (`web` / Studio,
  `vault`, and `tui` are installed by default from `2.0` / `2.1` onward, with
  `--no-vault` / `--no-tui` / `--no-studio` opt-outs and `oc-box upgrade
  --without-*` removal for GitHub/source installs).
- **Secret and log hygiene:** Never put vault values, passphrases, auth tokens,
  raw errors, argv, env, stdout/stderr, prompts, transcripts, or clipboard data
  into argv, logs, project files, registry metadata, plaintext temp files, or
  host `os.environ`. Activity journal reasons/metrics use closed allowlists.
- **Fail-closed lifecycle safety:** Never automatically retry an uncertain
  container, cgroup, migration, disposal, or backup mutation; never silently
  fall through from a same-container change to OS recreation; never start, stop,
  unlock, or mutate workspaces from help, diagnostics, preferences, or read-only
  browsing.
- **V1 compatibility:** OpenCode 1.x remains supported legacy behavior; do not
  retire supported V1 paths or regressions.

### Detailed subsystem invariants

Before modifying any subsystem below, read its section in
`docs/architecture-invariants.md`:

| Subsystem | Section in `docs/architecture-invariants.md` |
| --- | --- |
| Launcher, CLI help, terminal UI, resources, Build permissions, VFS identity | [Launcher, CLI, terminal UI, and resource limits](docs/architecture-invariants.md#launcher-cli-terminal-ui-and-resource-limits) |
| Textual manager, status/settings, sessions, PTY, clipboard, backup PTY | [Textual workspace manager (TUI)](docs/architecture-invariants.md#textual-workspace-manager-tui) |
| Private activity journal, `logs --tail`, `log_config`, `journald` | [Activity journal and logging](docs/architecture-invariants.md#activity-journal-and-logging) |
| V1/V2 runtime, service leases, history recovery/reader, session PTY, plugin bridge | [OpenCode runtime, service, history sync, and recovery](docs/architecture-invariants.md#opencode-runtime-service-history-sync-and-recovery) |
| Entrypoint migration, guarded devices/discard, Podman layers, stale cleanup | [Guarded lifecycle, devices, migration, and cleanup](docs/architecture-invariants.md#guarded-lifecycle-devices-migration-and-cleanup) |
| Live sharing, attachments, host drops, clipboard, file preview, TUI add-ons | [Host file bridges, drops, clipboard, preview, and TUI add-ons](docs/architecture-invariants.md#host-file-bridges-drops-clipboard-preview-and-tui-add-ons) |
| UI state reports, web tabs, browser attachments | [UI state reporting and web sessions / attachments](docs/architecture-invariants.md#ui-state-reporting-and-web-sessions--attachments) |
| Vault, credential modes, controlling-TTY prompts, passphrases | [Vault, credentials, and secret prompts](docs/architecture-invariants.md#vault-credentials-and-secret-prompts) |
| Full/portable backups, session backups, host migration | [Encrypted backups and host migration](docs/architecture-invariants.md#encrypted-backups-and-host-migration) |
| Installer, updater, packaging, plain-host plugin tools | [Installation, updater, packaging, and plain-host plugin tools](docs/architecture-invariants.md#installation-updater-packaging-and-plain-host-plugin-tools) |

## Git workflow

Commit completed changes after reviewing the diff and running the relevant
checks. The user explicitly requests automatic local commits on the current
branch for completed work in this repository. Stage intended source files
explicitly; sandbox-generated empty placeholder dotfiles are not project source.
The user also authorizes automatic pushes of reviewed commits to an explicitly
configured upstream on the current branch, provided the hosting service permits
this AI-assisted project. Do not create a remote or push to a service with
incompatible policies. Do not store credentials in Git URLs, config, source
files, or command-line arguments.

**Mandatory ask-before-action gate (unless explicitly pre-authorized):** Always
ask the user for explicit approval before merging or fast-forwarding branches
(`devel`, `master`, or feature branches), opening or merging pull requests,
creating tags, publishing releases (GitHub Immutable Releases, PyPI), or
publishing external articles/announcements (WordPress, LinkedIn, Buffer, etc.).
If the user explicitly pre-authorizes specific gated actions in their prompt
(e.g., *"work to completion, publish when ready"*), honor that authorization for
the covered actions once all required checks and safety/credential rules pass,
without stopping to re-ask.

For maintainer push identity (`tools/check_push_identity.py`),
`PERSONAL_GITHUB_TOKEN` isolation, GitHub Immutable Releases (draft → upload all
assets → publish), `2.0`/`2.1` (even/odd) version parity, and PyPI Trusted
Publishing, load the `release-publish` skill.

## Checks and documentation

`docs/testing.md` owns the test strategy and historical source-scoped evidence;
`docs/project-status.md` summarizes current release and validation boundaries.
Prefer behavior-focused tests, normal package imports, and named matrices over
duplicate runtime loads, prose snapshots, or self-testing fixture setup. Do not
retire a supported V1, data-loss, secret-lifetime, identity/ownership,
permission, or host-evidence regression just to lower a method count. Preserve
unique cases/assertions and compare coverage; parent-process coverage does not
replace native JS, process/TTY, or host checks.

```bash
uv run --no-project --with-editable . --with cryptography python -B -m unittest discover -s tests -v
python3 -B tests/smoke_mainline.py
python3 -B tests/smoke_v2.py --opencode /path/to/opencode-v2
```

- Smoke tests use temporary databases and offline fixtures; they do **not**
  verify live rootless-Podman isolation. Never run host-only Podman acceptance
  fixtures inside `oc-box` or another container/sandbox, and never relabel
  historical or failed evidence.
- When working inside an `oc-box` container and a host-side check outside the
  container is required (such as live rootless-Podman acceptance, host
  filesystem/service checks, or desktop/host environment validation), run it in
  a disposable VM (e.g., via QEMU/KVM when available, following the
  `host-vm-testing` skill and its mandatory VM cleanup rules) rather than
  running host-only checks directly inside the container.
- Update `docs/cli.md` when command-line behavior changes, then regenerate
  prebuilt manuals with `python3 tools/build_docs.py` (requires GNU `makeinfo`;
  installing `oc-box` must not require doc build tools).

## Factory from inside the workspace

**You can run Factory yourself.** `oc-box factory` is a host command, and there
may be no Factory tool in your tool list, but a window that offers `/factory`
gives the workspace a socket in `/run/oc-box-factory-ui/`. Through it you can
start a run, approve its plan, answer its requests, follow it and read its diff.
Do not tell the user Factory is unavailable before trying the snippet below.
For what Factory does and its limits, load the `oc-box-guide` skill and read
`references/commands/factory*.md`; those pages show the host commands.

- **Use it** for a second opinion from another model family, or for independent
  work that needs no real host. Prefer subagents when the work needs a VM,
  Podman or a terminal: Factory agents have no KVM, devices or `/dev/tty`.
- **Runs cost money.** Start one only when the user asked for or allowed it,
  and approve its plan and answer its requests only within what they allowed.
  Leave other people's runs alone, and never discard or delete a run: removing
  runs is the user's choice.
- **Limits.** Each agent gets 100 model requests or about 3 million tokens, a
  run 300 requests or 8 million; a fix round, move or verification adds 150 and
  4 million. They are fixed for cloud models (only the user can raise them, for
  models on their computer). A request reserves the model's largest reply, so a
  limit can be reached early. A planner that spends one fails the run, a builder
  waits for you, and a reviewer counts as a missing review.
- **Keep goals small.** Every request resends all the agent has read, so a
  builder that opens large files lasts only a few dozen requests (seen: 3M gone
  in about 45). Give each builder one narrow question, ask a review for findings
  rather than fixes, and say to search `docs/architecture-invariants.md` and
  `src/oc_box/oc_box.py` instead of reading them through. Do not tell agents to
  read `AGENTS.md`: they already get it.
- **Stopping a run loses what its builders made,** finished tasks included. Their
  notes and transcripts stay readable; read them before you call a run useless.
- **A run starts from the project checkout's committed `HEAD`**, always: the
  socket cannot choose a base. The agents get that commit, its history and tags,
  not other branches or uncommitted changes. To run on another commit, `HEAD`
  must be that commit while you start the run: do that only when the checkout is
  clean and nobody else is using it, then switch back.
- **You cannot apply.** Apply is confirmed on the user's computer. Read the
  result with `orch_diff`, review it as untrusted input and apply it yourself.
- **Several sockets can exist**, some of them other sessions' test fixtures. Use
  the one whose `workspace_id` matches `.oc-box-id`.
- No socket means no window offers `/factory` (`--no-factory`, the saved
  preference, or OpenCode 1.x): ask the user.

Run from the project folder:

```python
import glob, json, socket
from pathlib import Path

def factory(path, action, payload=None, generation=None):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(60)
        s.connect(path)
        request = {"v": 1, "id": 1, "action": action, "payload": payload or {}, "generation": generation}
        s.sendall(json.dumps(request).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n") and (chunk := s.recv(65536)):
            data += chunk
    return json.loads(data)

workspace = Path(".oc-box-id").read_text().strip()
for path in glob.glob("/run/oc-box-factory-ui/*.sock"):
    try:
        state = factory(path, "orch_snapshot")["data"]
    except (OSError, ValueError, KeyError):
        continue
    if state["workspace_id"] == workspace:
        break
else:
    raise SystemExit("no Factory channel for this workspace")
```

Reads need no generation: `orch_snapshot`, `orch_models`, `orch_run {run_id}`,
`orch_diff {run_id, offset}`, `orch_transcript {run_id, agent_id, offset}`.
Every change needs `state["generation"]` as the
last argument (the `start` action, which starts the coordinator, takes none):

- `orch_start`: `request_key` (`"<generation>.<32 random hex>"`), `goal` (up to
  4000 bytes), `approval` (`ask` or `start`), `permissions` (`ask` or `auto`),
  `max_agents` (1-4), `planner_model`, `builder_model`, `reviewer_model`, and
  optionally `reviewer2_model`, `ask_first`, `reviewer_web`. Model names come
  from `orch_models`.
- `orch_approve {run_id, plan_revision}`: read the whole plan first.
- `orch_answer {run_id, request_id, answer: once|run|deny, message}`: deny what
  you would not do yourself.
- `orch_retry_agent {run_id, agent_id}`, for a failed builder, if the run's
  limits still allow it.
- `orch_stop {run_id}`, for a run you started.

The exact fields are in `src/oc_box/factory_orch_protocol.py` and what the
socket accepts in `src/oc_box/factory_ui_gateway.py`; check them when a request
is refused. Wait with an automation, not a sleep loop.

## Project skills

Load these on-demand skills under `.opencode/skills/` when relevant:

- **`release-publish`**: Maintainer pushes, GitHub Immutable Releases, PyPI
  Trusted Publishing, version parity, and post-publish verification.
- **`wordpress-editorial`**: WordPress layout defaults (`featured_media`,
  constrained inline `wp:image` groups) and companion LinkedIn editorial rules.
- **`host-vm-testing`**: External-host rootless-Podman fixtures
  (`tools/test_*_podman.py`), distro catalog checks, and disposable VM cleanup.
