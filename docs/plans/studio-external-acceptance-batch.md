# External installed Studio batch

> **Removed:** the installed Studio path and its acceptance harness were deleted.
> This page is kept as a design record. The batch runner, exercise and contract
> modules remain only until the Studio release route is decided; they cannot run
> a batch.

This is preparation, not acceptance. Do not start a batch until the exact
runtime, installed exercise, and reviewed browser oracle are frozen together.
The existing paired resident wrapper is a runtime entry, not by itself a live
driver or evidence that all the routes required below are implemented.

## Revised initial release profile

The approved `studio-workspace-only-v2` profile retains the four ordered
cases and exact stock Send observations below. The workspace keeps its own
native history across a genuine later owner; Studio does not access or modify
the host history mirror. Verify the approved manager actions, the single
terminal attachment through exact owner shutdown, encrypted workspace backup
and restore to a fresh destination, and encrypted session-tree backup. The
restored workspace must contain the archived private native history. The
original workspace resources and host history mirror remain unchanged.

For each archive writer, bind the original document's operation status card
before the independent host confirmation. The fixture's passive archive
result witness requires the same card to show the matching verified completion
afterward. The installed writer result and receiver retirement still need
separate proof. The witness has source tests; stock browser support is unverified.

On each browser's primary owner, verify that stock OpenCode reports no
terminal for the selected session, the host approves creating the first one,
and the original prepared owner's pre-pair boundary excludes a competing
creator before spawning. Require the exact one-PTY and shell readback before
browser pairing or invitation. Stock 2.4.1's empty readbacks and non-takeover
attach do not establish creator exclusion. The original browser document
requests attachment only, with separate host approval. Verify the same PTY,
shell and attachment across dock, pop-out, resize, and redock. Normal owner
shutdown has its separate proof.

Individual session-tree restore joins the deferred actions. The initial
profile has no session-restore writer case. Require the paired manager to
withhold that capability and refuse unsupported proposals before dispatch,
with the original workspace and host mirror unchanged. Leave the v5 and
earlier workspace-only-v1 requirements and receipts intact; a refusal in
this profile does not satisfy their positive restore cases.

Brave and Firefox remain loopback-only for the entire browser case. The
disposable conversion approval may use verified DNS and HTTPS only to the
official npm registry during the genuine production CLI/SDK preflight.
Require independently verified scope and revocation when preflight ends;
the decline case must perform no external egress. Staged packages, a
substituted registry, or a previous preflight result do not establish this
case. No other workspace, provider, or browser traffic is admitted.
Qualify kernel exit-status support in the conversion guest before starting
either case. An installer or distribution label does not establish this
capability. If necessary, provision a signed distribution kernel with the
verified interface before isolating the guest; rerun the capability check on
the booted conversion guest. A kernel-only probe is not a conversion pass.
The fixture pins the authenticated native server and its
original lease parent before the stock Quit action. Both pidfds must show
reap and retained kernel wait status zero while the exact container init is
still alive. The same launcher's later EOF and exit, container stop, and
lock release remain separate observations.

For each browser's primary owner, verify four separate results: voluntary
exit on the exact native attachment and original shell reap; reap of the
original terminal daemon after the same OpenCode owner's normal EOF; stop of
the same container without force; and durable workspace release. A terminal
client disconnect, an exit code for a different child, or an unlocked
workspace alone cannot satisfy these observations.

## One invocation per frozen release channel

Use a disposable non-root x86-64 Linux guest with working loopback as its sole
network interface outside the reviewed v2 conversion preflight, a local
rootless-overlay Podman installation, Python 3.11+
with offline `venv`/`ensurepip`, and the repository's normal offline test tools
(including Node, GNU makeinfo and age). Use a fresh, private disk-backed work
parent outside both checkouts and the account's normal home. Both checkouts
must be clean, separate, and full-history; build the artifacts outside them.
The workspace-only-v2 runner allows up to 40 minutes for full source test
discovery. Its offline unit and native probes use short private scratch
directories under `/tmp` so their synthetic Unix sockets can bind. Live case
deadlines and disk-backed placement are unchanged.

Require vendor-provenance Brave and Firefox installs (canonical, root-owned
ELF executables below `/opt` or `/usr`). Use an approved unattended graphical
input fixture in the disposable guest. It must observe and drive the normal
browser UI and genuine trusted input events. No lab browser, debugger attach,
headless substitute, injected DOM/event/JS driver, rewritten browser network
traffic, weakened policies, or personal profile; the stock browser owns
normal initialization in its private fixture home. Ordinary browser policy
applies in a guest just as on a physical host. Unattended input remains the
default. Only the single Send click in the assigned composer per attempt has the
[opt-in operator exception](#operator-observed-send-fallback-source-only).
No operator-filled report satisfies this batch.

Stage the separately reviewed offline inputs before isolating the guest:

- The exact build-only wheel and sdist for **one** clean candidate. Its source
  identity, package metadata and embedded identity must agree. `devel` means
  the development `.dev0` version and `stable` means the stable final; a pass
  for one never verifies the other.
- The exact vendor OpenCode 2.4.1 ELF and reviewed offline Podman image archive.
  Include the tools required for the frozen fixture. Do not provision by
  pulling, fetching a plugin, using a host profile, or enabling a network
  adapter as a fallback.
- For the v2 conversion-approval case, also preload the stock preflight image
  selected by `STAGE_IMAGES` in `src/oc_box/native_preflight.py`. Verify its
  platform manifest, config and layers before transfer, and recheck its
  identity in the exact disposable store used by native preflight. Loading
  this image is preparation; the approval must still run the real package
  preflight within its scoped npm egress window. Supply the reviewed archive
  and its separate SHA-256 through the v2-only options below. The runner
  stages a private byte-verified copy and binds it to admission; this check
  does not load the image or substitute for native store readback.
- In `test-deps-dir`, a reviewed `wheels.json` mapping exact wheel basenames to
  their SHA-256 digests, and those resolved local wheels. Include the
  cryptography, Textual, pyte and Pillow test dependencies and their needed
  dependencies. No requirements expressions, index configuration, or direct
  URLs. Install into a separate test environment. For v2, install the exact
  reviewed oc-box wheel there so clean test subprocesses can import it;
  discovery itself still imports checkout sources. Stage only the independently
  audited and hash-checked Python members of the pyte and wcwidth wheels in
  the live test installation so the real viewport can run.
- In `security-dir`, the exact separately retained CodeQL outputs for Actions,
  JavaScript, and Python, and the pip-audit report for the reviewed resolved
  release build/test dependencies. `security.json` has format
  `oc-box-studio-security-inputs-v1`, a `candidate` object with `commit`,
  `release_channel`, `wheel_sha256`, and `sdist_sha256`, a `reports` object
  mapping `actions.sarif`, `javascript.sarif`, `python.sarif` and `pip-audit.json`
  to their digests, and an integer `pip_audit_exit`. Independently verify the
  producing scan's actual checkout, language, tool, dependency scope, and scan
  completion before approving the manifest digest. A self-described commit in
  JSON, advisory-only success, or hash of a report is not scanner provenance.
  The batch reuses the repository policy: high/unknown CodeQL, any unresolved
  dependency advisory or missing/invalid evidence blocks. It does not run a
  scanner against a guest with networking or initiate any CI, release or upload.

```sh
python3 -I -S -B /path/to/runner/tools/run_studio_external_acceptance.py \
  --confirm-disposable-host --confirm-frozen-candidate \
  --source /path/to/frozen-candidate --expect-commit FULL_CANDIDATE_COMMIT \
  --expect-channel devel --expect-runner-commit FULL_RUNNER_COMMIT \
  --work-dir /srv/studio \
  --wheel /path/to/artifacts/oc_box-VERSION-py3-none-any.whl \
  --expect-wheel-sha256 WHEEL_SHA256 \
  --sdist /path/to/artifacts/oc_box-VERSION.tar.gz \
  --expect-sdist-sha256 SDIST_SHA256 \
  --expect-exercise-sha256 REVIEWED_EXERCISE_SHA256 \
  --expect-manager-oracle-sha256 REVIEWED_ORACLE_SHA256 \
  --opencode-v2 /path/to/reviewed/opencode-2.4.1 \
  --image-archive /path/to/reviewed/offline-image.tar \
  --expect-image-sha256 IMAGE_SHA256 \
  --preflight-image-archive /path/to/reviewed/native-preflight.oci.tar \
  --expect-preflight-image-sha256 PREFLIGHT_IMAGE_SHA256 \
  --test-deps-dir /path/to/reviewed/test-deps --expect-test-deps-sha256 WHEELS_JSON_SHA256 \
  --security-dir /path/to/reviewed/security --expect-security-sha256 SECURITY_JSON_SHA256 \
  --brave /opt/brave.com/brave/brave --expect-brave-sha256 BRAVE_SHA256 \
  --firefox /usr/lib64/firefox/firefox --expect-firefox-sha256 FIREFOX_SHA256
```

### Ordered v2 guest entry

For `studio-workspace-only-v2`, run the command above **as root inside the
original disposable VM** with a canonical system Python executable. Add these
options to that same invocation:

```sh
--ordered-disposable-guest \
--expect-worker-sha256 CASE_WORKER_COORDINATION_SHA256 \
--expect-guest-python-sha256 SYSTEM_PYTHON_ELF_SHA256 \
--expect-guest-podman-sha256 SYSTEM_PODMAN_ELF_SHA256 \
--expect-guest-boot-id ORIGINAL_GUEST_BOOT_ID \
--expect-guest-disk-uuid DISPOSABLE_FIXTURE_FILESYSTEM_UUID
```

Use separate clean full-history candidate and runner clones, with root-owned
non-writable-by-others paths readable by both fixture accounts. Pin the worker
from `tools/studio_installed_fixture/case_worker_coordination.py` in the same
runner commit. The approved files, including the original wheel, sdist, image
archives, test dependencies and security inputs, must remain at the exact
absolute paths supplied to the command. Use a short canonical absolute
`--work-dir` such as `/srv/studio` or `/s`: it must be root-owned, empty,
mode `0711`, and on the reviewed writable block filesystem. Both conversion
controller socket paths must fit within 107 filesystem-encoded bytes, including
the actual account UID and socket filename. The supervisor checks this before
staging and refuses overlong paths; it does not relocate the runtime or store.
The UUID identifies the filesystem in `/dev/disk/by-uuid`; the boot pin is the
ID captured from the original boot of the provisioned guest. Do not reuse a
retained work directory or resume a previous batch. Do not provide a prewritten
admission.

The fixed `studio-brave` and `studio-firefox` accounts require separate UID,
GID, genuine local logins and current-boot stock rootless stores. Each
unprivileged child gets a new private case batch and offline non-editable
installation. The `so-<8>` run directory contains case parents `b`, `f`, `d`,
and `a`, each with a `studio-external-<8>` batch. The controller runtime is
`d/r` inside the decline batch and `a/r` inside the approval batch. The two
conversion children use independently reserved
`conversion-store` trees under their case batches, isolated from both
stock stores. The root entry opens no Podman store itself. The single
sanitized result is kept under `so-*/result/result.json`; the
root-owned output directory also retains the matching admission bytes for
review. Its input is the live ordered coordinator. The entry never reads a
previous acceptance verdict.

The installed exercise connects its staged `--ordered-case-exercise-fd`
entry to the hash-checked runner's
`workspace_only_v2_exercise_entry(argv, run_workspace_only_v2_case)`.
The runner verifies the local runner's full command and private trailer
before calling `run_workspace_only_v2_case(name, *, argv, deadline, context)`.
Use `context.runner_options` and `context.parent_pid` for this ordered
handoff; the legacy parent-option parser is for the earlier profiles.
The callback returns `(observation_bytes, store_sha256, podman_version,
stock_proof, operator_original_receipt_sha256)` only after its observed
operations and cleanup are complete. The conversion callback must use
`context.store_root`, verify its own empty-store/selected-engine startup and
current-boot marker, and preserve those admitted directories for readback;
it returns `None` for the browser stock proof. A callback does not supply
runner or exercise exits.

### Gate order and verdict

1. Prove host eligibility, exact runner and candidate, inputs, and a reviewed
   candidate-tracked installed exercise and Phase 3 browser oracle. A
   missing exercise refuses before installation or store creation.
2. Run build-only source/channel and wheel/sdist checks, the offline default
   package smoke, and evaluate the exact pinned security evidence. Install the
   same wheel in a separate non-editable venv. Compare its package files with
   both Git and the actual installation; verify the absolute installed console
   script and embedded `--version`.
3. Run checked-out unit regressions in the isolated test environment (record
   runs and skips), check the committed manuals and Bash completion, and run
   the source-pinned stock 2.4.1 resident, transcript, live and stopped-history
   regressions. A source success is not an installed success. This focused
   batch does not replace the repository's cross-version CI, package-extras,
   distro, or publication gates.
4. Hand off once to the installed exercise. Verify its measured exit and
   closed observations from **Brave, Firefox, conversion decline, conversion
   approval**, in that order. Recheck the frozen source, installed package and
   browser inputs before writing `result.json`. A normal exit without evidence,
   a replay, a skipped feature, cleanup uncertainty, or a stale binding is
   `INCOMPLETE`, not partial acceptance. `admission.json` always states that
   acceptance has **not** been established.

## Live exercise interface

The frozen candidate must track `tools/exercise_studio_installed_podman.py`.
The runner copies it and any flat supporting files under
`tools/studio_installed_fixture/` to a new private input directory from
Git-verified bytes. The v3 handoff separately inventories the four exact
provider Python donors from `tests/` in `inputs/provider-fixtures`; no other
files from `tests/` are staged for live imports. The exercise rechecks each
copy and its candidate Git blob. The exercise accepts `--source`, `--expect-commit`,
`--runner`, `--batch`, `--admission`, `--fixture-dir`, `--oc-box`,
`--opencode-v2`, `--image-archive`, `--podman`, `--brave` and `--firefox`.
V2 also requires the private staged `--preflight-image-archive`; earlier
profiles do not accept it.
Only the earlier profiles can adjudicate the single exercise's private
observation file. For v2 the ordered supervisor requires the live worker
coordinator, its current-boot receipts and the exact same-invocation snapshots
retained by that coordinator. It adjudicates the full observed prefix before
launching the next case. The production case integration remains a live gate;
the current callback-free exercise refuses before dispatch.
Do not import checkout runtime code to exercise the installed owner. Use the
absolute admitted launcher and the approved retained wrapper from **that
installation** (`web_studio_installed.run_workspace` via its reviewed
production foreground caller), with no mocks, alternate owner, or bypass
of the real foreground reviews. At use, recheck the launcher/package origin,
installed package and retained wrapper digests, browser and image/native/engine
inputs against the admission. The current composition's pre-activation
`_production_input_verified` refusal is a blocker, not a way to exercise
or approve a fixture by overriding the verifier.

### First driver handoff: guard only, do not run

The exercise entry is now present, but this revision is not a runnable batch
candidate. At the `f3be7b3` inspection baseline the installed wrapper and the
Phase 3 oracle were not candidate-tracked. Integrate and review the original
oracle from `fdc11bc` in the finished candidate; do not copy in an operator
record or use its standalone verdict as a browser driver.

The entry accepts only the live runner's direct child, with the documented
absolute runner invocation, isolated Python, `/dev/null` streams, a loopback-only
VM, and the runner's positive environment allowlist. It requires the fresh
owned batch on a canonical local block-backed ext4, XFS, or Btrfs mount. Use
canonical absolute arguments, separate clean full-history checkouts, and a
batch parent without spaces or Podman selector delimiters. It checks the
admission against the live parent invocation and the two Git trees, then
revalidates the wheel, installed package, console script and wrapper, and
the exact engine, native and browser artifacts. This verifies stock **inputs**,
not a graphical adapter or browser behavior. The guard assumes the trusted
disposable account, OS and runner; it is not isolation from hostile code
already running as that UID.

The empty-store helper reuses the original fixture and empty-store preflight
against the installed package, without importing checkout runtime code. It
allocates a new fixture root, checks the private selectors, native local
rootless overlay store and current boot, and checks container, image and
volume emptiness. It makes no image load, workspace launch, removal, or
cleanup claim. It is gated off before even creating a store until the
candidate integrates a reviewed stock graphical adapter and the production
case drivers. Keep the empty-store and boot recheck immediately before a
future offline image load; it does not authorize an arbitrary image or
starting a legacy container.

Open blockers include the installed foreground caller, the wrapper's
production provider/input admission, Terminal's counted host lease release
and exact native retirement, and a verified Storage removal executor.
No ordinary CLI route, direct donor, DOM fixture, manual record, or certificate
of adapter capability is a substitute. When the evidence boundary is reached
with a valid handoff but no live drivers, the exercise writes a private
`exercise-incomplete.json` with fixed categories and a closed
`live-observations.json` with no cases and no observed Podman version. The
latter's browser-control field is a schema label, not evidence of input.
An earlier refusal may leave no exercise report. All such outcomes are
`INCOMPLETE`, not partial acceptance.

The runner launches a direct child with no inherited TTY or
console streams. The exercise creates and exclusively owns its private
controlling PTYs and browser windows. Only emit typed answers to positively
matched current production prompts on the exact synthetic fixture. Read
pairing and review output in bounded memory; no browser link in argv, files,
logs, screenshots, or reports. Treat a prompt receipt as admission, not
completion. The installed Send case verifies the workspace, project and native
root of the separate Send and Terminal prompts on the original controlling PTY
before typing their fixture decisions. Once the original tab is bound, the
fixture confirms the exact read scope, makes a separate decision on workspace
proposals, and declines the separate Settings proposal scope. Browser panel
activation and each archive operation still need their own gestures and checks.
Enroll the repeat tab and redeem its
approval before waiting for its prior-history loan; the repeat foreground
requests that loan only after paired Chat is ready. Use case-bounded deadlines.
On timeout or cancellation the runner
requests one interrupt of the exact exercise child and waits for its real
cleanup/exit; it does not kill a foreground owner or process group. If cleanup
cannot be confirmed, stop and retain custody. The outer guest supervisor
reports disposal separately, never counts it as successful owner completion.

The v2 exercise identifies its exact root-owned runner before loading the
runner's private callback dispatcher. That dispatcher authenticates the
complete parent command, case and store binding; the positional worker
trailer is never an ordinary exercise option. The decline callback returns
only a closed one-case envelope after positive original-owner and store
readbacks. An unreaped owner remains held for the outer guest supervisor.
The shared live-driver gate still refuses before case effects.

For each independent case verify the fresh private store and boot, including
the empty-store helper immediately before local image load. Retain the same
engine and canonical immutable resource IDs; except for the scoped v2
conversion preflight described above, use only loopback. No pulls, real
credentials/projects, host services/mounts, or published ports. Use the existing
installed foreground entry for the original selected root, not the demo,
ordinary `web`, a named login, or a second owner that substitutes for it.

The browser checklist below describes the complete-feature profile. Select
the tracked profile's exact cases, roles and verdict rules for initial
release acceptance.

- Use the full [Phase 3 browser observations](studio-manager-browser-acceptance.md)
  for each browser. Populate the expected workspace/container/root from the
  private fixture **before** observing them through the actual installed run.
  Check all chat transitions, separate native and first-party draft
  continuity, and actual effects of all seven tabs. No manual result label
  stands in for evidence. In particular, a recent Sessions slice, unserved
  tree delete, refresh instead of Logs follow, and local-only Terminal detach
  cannot pass. Use separate reviewed original-owner launches for workspace
  backup, workspace restore, session backup, and Storage if their finalization
  disconnects the primary view. Record a separate `session_backup` owner exit
  and the [session-tree backup observations](studio-manager-browser-acceptance.md#session-tree-backup)
  before Storage removal. These are roles in the same batch. Preserve an
  unrelated Storage control; verify positive exact home and container absence
  without name replacement, preserved project and host
  archive, and a confirmed browser/host result. A nondestructive refusal is
  not Storage acceptance.
- For each browser's primary owner, send one distinct fixture prompt from
  first-party **Chat**, then a second distinct prompt from the real stock
  **Original OpenCode** composer in its approved iframe. Use the same
  approved tab, owner/grant and original selected native root for both.
  Complete and correlate the first attempt before starting the second. For
  each attempt verify unchanged pre-Send inbox, claim and history; obtain
  its own native queue ID, completed assistant turn, empty native inbox,
  measured provider request, and exact provider reap. Use only the scoped
  offline synthetic provider in the exact original guest.
  After each native completion, independently observe its prompt and assistant
  reply as separately rendered rows in **Chat** (use **Refresh transcript**)
  and **Original OpenCode**. Bind each read to the original root and pre-seeded
  marker. Rendering a Chat-origin turn in the Original view does not prove a
  Send there. An acknowledgement, native history alone, frame load, hidden
  view, draft or aggregate count does not establish either render. Verify
  archival of both primary turns with original provenance, native attachment
  retirement and host lease release, exact relay/worker drain, original
  native reap, the same stopped container and eventual lock release.
- In Brave, repeat using the frozen supported retained-history route on the
  same original resources and a new legitimate owner. Send one distinct
  prompt from **Chat**; separately bind the repeat queue ID and new completed
  assistant turn to that prompt in both views. Verify the archive **changed**,
  both primary turns and the new turn remain with the same source provenance, and
  only the one new request was observed. An unchanged export, repeated receipt,
  or refusal is not changed repeat archival. No replay of a possibly admitted
  Send or mutation.
- Verify the actual installed one-time staged conversion offer on separately
  seeded stopped baselines. Decline with no conversion changes or resource
  retirement. Keep custody of the exact foreground child that showed the
  matched offer and received the explicit decline. Whether it returns
  directly or continues along the ordinary path, verify ordinary completion
  and reap that same child. Record its measured code without requiring a
  particular one, and independently prove preservation and custody. A signal,
  fallback kill, interrupted trial, or a different process's exit is not
  ordinary completion of that attempt. On approval prove the original stayed
  parked through passive start, both mount access checks and verified graceful
  stop with the approved init.
  Prove only exact original retirement after the checks, canonical
  replacement, unchanged project/private home and retained OS/history.
  Verify real resident readiness and final shutdown under the original
  foreground owner. The direct converter donor is provisioning/reference
  material, not proof of actual offer, consent, resident or browser.

Write `live-observations.json` in the private batch, using the closed field
sets and order in `tools/studio_external_acceptance_contract.py`:

- Top-level `format` (`oc-box-installed-studio-observations-v5`),
   `admission_sha256` (SHA-256 of exactly `admission.json`),
   `browser_control` (`stock-graphical-trusted-input`), `podman_version`
   (observed version from the selected engine), and ordered `cases`. The
   top-level browser control label does not override per-Send provenance.
- Each case contains `name`, `store_sha256` (hash of the positively verified
  primary store identity), the exact named `checks` (`true` verified, `false`
  failed, `null` unobserved), measured `owner_exits` by listed role, and measured
  `provider_requests`. Omit an unmeasured exit; a conversion decline requires
  both the observed nonnegative `owner` code and
  `exact_declining_owner_ordinary_exit_observed`. Total expected requests are
  3 for Brave (two primary Sends and the changed repeat), 2 for Firefox
  (two primary Sends), and 0 for each conversion
  case. No boolean or exit is inferred from absence. Close and prove custody
  for *all* stores used in a case before its successful transition. Filesystem
  cleanup is distinct from service/process/lifecycle cleanup.
- Brave and Firefox each add `manager`, with `fixture` (the expected binding)
  and `observation` (`binding` plus the donor's full `checks`), or `null` on an
  incomplete case. Bind each to the exact candidate, installed launcher SHA,
  stock native SHA, browser and actual numeric version token, and distinct
  workspace and container. The runner invokes the candidate-tracked donor's
  `gaps()` on the two records and keeps only sanitized check states. The
  donor also supports manual review separately; a manually entered record or
  the donor's standalone “REVIEW READY” is never an automated verdict.
- `send_attempts` requires `primary` (origin `chat`), then
  `primary_original_open_code` (origin `original_open_code`) for both browsers,
  and `repeat` (origin `chat`) only for Brave. Use `null` for an unobserved
  attempt. In a recorded attempt:
  - `origin_view` must match its slot. `gesture` is `null` before positive
    observation. Otherwise record `source: unattended-stock`, the
    `owner_tab_sha256` of the checked original owner/grant/browser window/tab
    and approved document, and `target_sha256` of its independently checked
    origin composer/control on the selected root. The two primary gestures
    must share the exact owner/tab binding; the Brave repeat must have a
    distinct owner/tab binding with the new owner. Hash stable checked
    identities for the shared binding, not a phase label or per-attempt
    nonce. For the opt-in fallback use `source: operator-observed` and add a
    `fallback_reason` of `delivery-protocol-unsupported` or
    `delivery-witness-unavailable` established before any Send. The matching
    live runner receipt is separate from this report.
  - `checks` separately records unchanged pre-Send inbox/claim/history, one
    exact gesture in the bound origin composer (`explicit_origin_send`),
    actual native assistant completion, empty native
    inbox, and the provider receipt and exact reap (`true`, `false`, or `null`).
    Derive completion from the checked native post-Send history delta (the only
    new user/assistant turn, in order, and a completed non-error response), not
    from a provider write or text that happened to appear during streaming.
  - `expected` contains `prompt_sha256` and `reply_sha256` from the exact
    single-line synthetic fixture strings prepared **before** Send. `native`
    independently records those two digests from the actual turn, plus
    `root_sha256`, `user_id_sha256`, and `assistant_id_sha256`.
    Leave either record `null` if it is unavailable or unverified.
    `queue_id_sha256` comes from the independently subscribed stock
    `session.inbox.enqueued` event on the same owner, not from re-labeling the
    later user message ID. The browser's status intentionally does not expose a
    queue ID. If the driver cannot obtain the event with the checked scope and
    exact fixture item, leave it `null`; do not intercept browser traffic or
    send again.
  - `views` contains `chat` and `original_open_code`. Each independently
    contains `owner_tab_sha256`, `root_sha256`, `prompt_sha256`, and
    `reply_sha256` from the checked tab and its identified, visible
    conversation and ordered user/assistant text,
    `false` on a verified mismatch, or `null` if unobserved or uncertain. Use
    the pre-seeded unique root marker and the checked original owner/session
    binding, not assumed navigation or typed composer text. The runner
    compares both views to the gesture's exact owner/tab, the selected root,
    pre-bound fixture text, and validated native turn. It does not derive
    one view from the other.
  - Prompt, reply and native ID digests are lowercase SHA-256 of the exact
    UTF-8 strings, with no role salting or transformation. Every attempt
    must use a distinct prompt and fresh native IDs, with its queue ID
    matching its native user ID. A subsequent turn cannot count as a fresh
    delta without verified prior turns. Report one measured `provider_requests`
    and a distinct `provider_receipt_sha256` from the exact counted provider
    attempt and its confirmed reap. A missing measurement is `null`. A
    case-wide total or a receipt re-labeled for the other composer is not
    per-attempt evidence. The final result retains only closed check states,
    counts, origin and gesture provenance. It omits target, provider and Send
    digests and raw values.

The v5 result (`oc-box-installed-studio-external-result-v5`) requires
separate provenance and native correlation for both composers, plus both
independently observed views of each completed turn. It also requires a
measured session-backup owner exit and separate per-browser evidence for
handoff, checked tree, release, host writer, tab delivery, and receiver
retirement. Neither the schema nor the native witness below activates a
graphical adapter or fills any of the candidate oracle's rows. Keep missing
observations incomplete.

### Operator-observed Send fallback (source only)

The runner may pre-admit this exception for one frozen invocation in the
isolated guest by setting `allow_operator_send_fallback` to the literal
boolean `true` in its hash-pinned admission receipt. A future runner must
derive this only from an explicit launch opt-in and its pinned exercise must
recheck the receipt and the live parent invocation. This revision supplies
the contract only: the runner has no such launch option or receipt channel,
and the exercise still refuses before live effects. An edited receipt,
environment setting, standalone oracle, manual output file, or runtime driver
refusal cannot enable it.

The workspace-only-v2 observation contract uses
`allow_operator_original_send` instead. The runner records it only with
`--allow-operator-original-send` on a v2 candidate, and the installed child
checks it against the original runner invocation. It restricts the separate runner
receipt to the single Original Send slot in each browser; both Chat slots
and Brave's later Chat repeat still require the unattended stock route.
An independent Original transcript read remains mandatory even when the
gesture receipt matches. The ordered worker transport can carry the
independent gesture digest separately from the closed browser observation.
The installed runner still needs the live same-invocation gesture witness
and the complete coordinator handoff.

1. Establish fallback eligibility for every assigned origin before the
   batch's first Send, including the separate Brave repeat slot. Use the
   reviewed unattended route when it can establish stock delivery. Choose the
   operator route only after a bounded, read-only check shows the delivery
   protocol unsupported or the witness unavailable. Never switch modes
   after a press, a Send attempt or an uncertain result. Before each attempt,
   verify the admitted isolated guest, actual owned browser process, active
   window, exact approved tab/document, original owner/grant, pre-selected
   root and the visible enabled Send control in the assigned composer.
   The Original OpenCode target must be inside the actual admitted native
   iframe in that tab and bound to the reviewed original native root. Never
   navigate to the native service outside the iframe, substitute a composer,
   repurpose a read observer's access or use a debugger or injected code.
   An unverified target or native-root binding blocks both input routes.
2. Before asking the operator, check unchanged native inbox, execution claim and
   history and arm the original owner's counted native subscription and the
   prepared provider for the exact synthetic prompt. Recheck the target before
   enabling one bounded operator attempt. Use a private, fixed-metadata
   coordination channel owned by the pinned runner/exercise; retain the
   existing `/dev/null` child streams and do not move focus in the guest
   to request confirmation. Bind the coordination to a fresh, one-use
   attempt and the existing owner, native-witness and case deadlines.
   While the witness is ready and the verified origin composer is visible,
   the operator presses and releases **Send once** there
   through the normal stock UI, with no keyboard shortcut, forced click or
   automation. The operator may attest only to this observed click.
   Recheck the same owned tab/document and root after the click. Abort on
   ambiguity, target change, timeout or cancellation; never click again. The
   operator confirmation does not assert compositor or DOM `isTrusted` proof,
   native enqueue, or transcript observations.
3. Keep the independent same-owner enqueue and completion witness for that
   attempt, exact provider observation/reap and all cleanup checks. After
   completion, the operator sees the resulting conversation in the real
   first-party **Chat** and stock **Original OpenCode** views. The fixture still verifies
   the exact owned tab and root, pre-seeded marker and separate visible prompt
   and reply rows in each view; it must derive both view records from its
   own observations. No manual digest, draft value, frame-load check or
   native transcript alone satisfies this. All other trusted stock browser
   gestures and acceptance rows, including drafts and conversion, keep the
   ordinary requirements.
4. The verified exercise sends a per-attempt digest over a separate private,
   bounded live channel to the pinned runner. Compute it from the in-memory
   joined observations using `operator_send_digest()` with admission SHA,
   browser, role, store SHA, root SHA, and the exact attempt record, including
   `origin_view`, `owner_tab_sha256`, the exact `target_sha256`, the separately
   correlated native/visual measurements, and the per-attempt provider receipt.
   This is record binding, not authentication: the runner must
   verify the channel and exact sender, own its deadlines, and never read
   this digest from `live-observations.json`, a file supplied by the operator
   or a console response. Pass the ephemeral digests separately as
   `operator_send_receipts` keyed by `(browser, role)` to `observations()`.
   There are at most five slots. Missing or unverified receipts, mismatches,
   unknown slots and any missing native, rendering or lifecycle observation
   prevent completion. Store no prompt, credentials, location or raw
   operator input in the handoff or result.

### Stock window binding handoff (source only)

`tools/studio_installed_fixture/stock_window.py` is a read-only Linux desktop
seam, not the unattended input fixture. Load only the runner's hash-verified
fixture copy. The future driver supplies its direct, unreaped stock browser
child (`subprocess.Popen`), the exact already hash-verified executable from
admission, and the original owner's pre-bound fragment-free manager URL
(`http://manager.<generation>.localhost:<port>/studio`). Nothing is inferred
from a release name, a page title, or operator-supplied evidence. The driver
retains all browser launch and exit custody.

For the reviewed Debian Mozilla package, the driver may start the exact
stock `firefox` launcher as its direct child. The driver owns the launch
evidence. The reader pins both launcher and runtime files and binds that
same live PID to the exact `firefox-bin` image. A launcher that starts a
different process does not meet this exception.

The narrow English desktop profile requires an already-running, unambiguous
path-based AT-SPI session bus at `/run/user/<uid>/at-spi/bus` or `bus_0` and a
system `/usr/bin/busctl`. The reader uses only the local bus, with automatic
service activation disabled. It doesn't start accessibility, change desktop
or browser settings, or read the browser profile. The public D-Bus
`GetConnectionUnixProcessID`/`GetConnectionUnixUser` readbacks must bind the
registered application to the live pidfd and exact `/proc/<pid>/exe`. The
AT-SPI `Accessible` tree must expose one active, visible browser frame, one
visible selected browser tab with the exact manager label, and one visible
outer web document whose `Document.GetAttributeValue` matches the original
URL. The admitted browser fixes the single attribute name: `URI` for Brave
1.99.57 ([Chromium 157.0.8103.79 ATK][stock-brave-uri]) or `DocURL` for
[Firefox 161 ATK][stock-firefox-docurl]. An absent or mismatching value
fails closed without querying the other attribute. The window-binding walk
stops at the outer document. Missing or unfamiliar roles, labels or state,
pop-outs, extra tabs and unsupported buses also fail closed.

Qualify the normal desktop's read-only accessibility channel before
provisioning a live batch. A disabled or missing registry cannot prove
selected-tab identity. A tree obtained only after activating a different
desktop accessibility setup does not qualify the unchanged seat. Even a
visible outer document is insufficient if the reader cannot distinguish
one selected tab.

[stock-brave-uri]: https://github.com/chromium/chromium/blob/157.0.8103.79/ui/accessibility/platform/ax_platform_node_auralinux.cc#L4629-L4644
[stock-firefox-docurl]: https://github.com/mozilla-firefox/firefox/blob/FIREFOX_161_0_RELEASE/accessible/atk/nsMaiInterfaceDocument.cpp#L83-L101

`bind_window(browser, process, admitted_elf, expected_url=...)` returns a
scoped binding, and `binding.recheck()` requires another fresh observation of
the same accessibility bus, application, frame, tab and outer document.
`WindowUnverified` carries only fixed refusal categories; a failed recheck
invalidates the binding.
AT-SPI `ACTIVE`/`SELECTED` states are application accessibility readbacks,
not compositor attestation, proof of continuous focus, or a browser's
`Event.isTrusted` result. In particular these reads cannot exclude an
away-and-back transition between observations, prove the same tab before
enrollment, certify surface unobscuredness, or confirm any input or Send.
The installed exercise does not call this source-only seam or open its live
gate. Stock Brave/Firefox compatibility and trusted input remain unverified;
leave the batch `INCOMPLETE`.

The same binding offers `binding.acquire_send_control()` for a separate
read-only target lookup. It starts at the reverified outer document and
requires the first-party `<main>` and the visible named `Chat` section with
`id=studio-chat`. Inside that section it follows only the known composer divs
in source order (allowing stock AX trees to flatten layout divs). It requires
one shown first-party HTML `button.send` exposed as an exact `Send` push button,
with AT-SPI `VISIBLE`, `SHOWING`, `ENABLED`, and `SENSITIVE` states. It repeats
the scoped lookup and rechecks the same owned window, tab and document before
returning a transient `SendControl` reference; uncertainty invalidates the
binding. Hidden, disabled, ambiguous or unfamiliar surfaces do not produce a
target. The lookup never descends into the native iframe, transcript, or
editor. Only structural markup tokens, roles, fixed control labels and
states are used; no draft/prompt values, text-interface reads, activation or
input injection. This detects a control as reported by accessibility, not
hit-testing, compositor focus, a trusted gesture, or rendered conversation
content. It cannot identify the Original OpenCode Send target or its root.
It populates no oracle field and does not change `INCOMPLETE`.

The separate `binding.qualify_original_send()` check binds the shown native
iframe and exact session URL in the original tab. It uses two samples at the
same reviewed screen point. The ready stock composer must expose a unique
shown, enabled Send control and its normal-mode alternate-delivery sibling.
The installed fixture's `route_original_send()` uses this target only
after the primary Chat window has retired, on the same owner and tab.
It repeats the exact hit check before the single XTEST click, checks the
same visible iframe and selected root afterward, and requires both the
Xorg trace and the native Send window to retire. It does not switch to
the operator route on a refusal. The target and routing checks have
synthetic coverage. Both unchanged stock browsers still need to demonstrate
the required accessibility shape and independently rendered transcript, and
a live Xorg supervisor loan is still required.

The scoped return to Chat starts on the exact visible native session URL in
that same tab. It requires stock XI2 delivery to the first-party Chat toggle
and verifies afterward that Chat is visible and the Original frame is hidden.
The gesture does not read either draft or verify the rendered transcript.
The Show approved panels gesture similarly requires the original document's
exact verified status and hit on the first-party button. Its routing check can
observe that the button has already been replaced by the approved controls;
the case still reads back the settled panel before using it.

The installed draft witness checks Chat, Original, Chat, and Original in
order. It matches only the two predeclared unsent fixture lines, on the same
editors and native frame before and after the switches. Chat's expected root
title and Original's exact session URL are checked independently. The witness
does not type, transfer, or return draft content.

The installed Send case keeps each slot's routing and two visible reads
separate until the exact foreground returns its finalized native and provider
result. Each role must match that result and its own seeded text, including
Brave's repeat on its new owner. A capture from a different slot or an absent
Original view cannot provide a completed Send record.

### Rendered conversation observation (source only)

`binding.observe_rendered_turn(view, ...)` reuses that exact outer window
binding. For each attempt the pinned driver supplies the same admitted
owner/tab digest and exact root, a **unique pre-seeded synthetic session
title** tied to that root, the planned adjacent prompt/reply row positions
(zero-based prompt position), and the two exact planned synthetic lines.
These expectations come from fixture provisioning, before sending or reading
the browser. The driver also owns showing the requested view and the
separate Chat refresh gesture. The observer never moves focus, switches
views, scrolls, refreshes or invokes a control.

Chat requires the shown first-party section and the scoped transcript heading
and conversation list. The original owner bound this document's Chat to one
root; its unique seed title is the independent rendered check of that binding.
Original OpenCode separately requires a shown `Original OpenCode` iframe
under the first-party frame host, with one shown web document on the same
bound accessibility application. The same browser-specific attribute on
that document must exactly match the pre-bound sibling origin and its
canonical native route for the original root. A source-reviewed
`TranscriptLayout` from the pinned driver must identify the native seed
heading and ordered conversation rows, including distinguishable user and
assistant markup. This revision supplies no reviewed native row layout for
Brave or Firefox. Do not build one from page output, an operator result, or a
runtime guess. An opaque, unsupported, or inaccessible frame or layout is
unavailable, including correct-looking iframe titles without the child
document and its URL.

Each view requires two stable samples of the same view, heading, list and
distinct shown rows in the same bound tab. The observer reads only fixed
structure, the seed heading and the two planned non-editable text leaves.
It returns the four v4 digests on exact text equality, `false` on a stable
in-scope text mismatch, and `null` (`None`) if the view cannot be verified.
A failed top-level recheck still invalidates the window binding. No raw
transcript text, browser object path, draft or input value is returned or
retained as evidence. This is accessibility readback at observation time;
it does not establish unobscured pixels or rule out an intervening transient
change. The exercise does not wire the observer into the live driver.

Authored review cases, without stock execution:

| Case | Expected observation |
| --- | --- |
| Current Chat with the pre-seeded heading and both exact rows; another prompt exists elsewhere | The four digests; only the planned text leaves are queried |
| Both branches shown, hidden Chat, wrong seed, or duplicated row role markers | Unavailable |
| Draft, inaccessible text leaf, single combined row, reversed roles, or no assistant row | Unavailable |
| Two qualified stable rows, with a different nonempty text in one | `false`; no mismatching text or digest |
| Native iframe merely loaded, wrong role/origin/document/root, opaque tree, or no reviewed layout | Original unavailable |
| Bound native document with the reviewed layout, exact root and seed, and stable selected rows | Original digests independently of Chat |
| View, document, row or bindings change between checked observations | Unavailable, or binding invalidated by the top-level recheck |

### X11 delivery receipt and Chat click (source only)

`tools/studio_installed_fixture/x11_delivery.py` verifies raw replies for one
core button pair. `x11_collect.py` owns the local disposable Xorg connections
and supplies complete wire replies from the same server with the exact request
sequences. It binds the preselected XID and point to the existing live pidfd
and AT-SPI window/tab/document check.

Feed the exact `RecordEnableContext` `StartOfData` reply, then check live
`XResQueryClients`, `LocalClientPid`, viewable `GetWindowAttributes`, and
enabled `RecordGetContext` responses. The context must select the one client
resource base and its delivered events, scoped `CreateWindow` requests and
client death, with device ranges disabled. The resulting pair requires the
same resource base, exact event XID, root and point, and one ordered core
primary button press/release without the X11 `SendEvent` bit. Recheck the
control replies while the context is still enabled and drain through the
matched `EndOfData` before taking a receipt. A client death, same-XID creation,
or delivered destroy/unmap/reparent of the target invalidates the attempt.
This does not establish uninterrupted mapping or focus between observations.

`x11_input.py` can dispatch one reviewed press and release for the first-party
Chat Send button. It requires the pointer to be over the verified button and
rechecks the same live target. Arm the independent collector for the same
scope before dispatch. XTEST completion and RECORD delivery are separate
observations; neither qualifies the Original composer.

Use the raw RECORD framing; a library callback that splits XGE into 32-byte
elements cannot be used. `GenericEvent` (including XI2) explicitly refuses;
an absent core pair is incomplete. This does not establish which events
stock Brave or Firefox use. The receipt covers what Xorg sent to an exact
X connection/XID, not which input source caused it, physical hit-testing,
DOM targeting or `isTrusted`, native enqueue, or visible Chat/Original
OpenCode content. The collector and actor have synthetic tests. The installed
exercise does not qualify or call them, and no stock-browser result fills an
acceptance row.

The separate XI2 path in `xorg_click_trace.py` matches one ordered primary
button pair at the signed stock Xorg recipient-output callsite. It checks
the exact XRes recipient, event and root points, and the enabled XI2
master/XTEST attachment. `x11_input.py` joins this witness to the same
one-shot Chat Send and first-party view actions; choosing XI2 never retries
using RECORD. The callsite receipt establishes Xorg routing; it cannot
identify the issuer of an otherwise identical XTEST action. Native Send and
the visible transcript are checked separately.

`xorg_click_supervisor.py` supplies the guest-only supervisor and actor
adapter. An independently admitted disposable guest controller must provide:

- The exact guest boot from VM custody and reviewed source and executable
  pins. `GuestClickSupervisor` verifies the live boot and initial namespaces,
  including genuine procfs and sysfs on the original mounts. It runs the
  loader as a direct child from the pinned system Python descriptor with a
  clean environment, in a fresh isolated interpreter. The reviewed worker
  sources and exact BPF object are sealed before launch. Supply the BPF
  artifact matching the existing `_OBJECT_SHA256` pin; merely rebuilding the
  source or compiling with a different toolchain establishes no match.
- The exact installed actor, its bound browser tab, and the reviewed action,
  seat and already placed pointer. In the stock desktop account,
  `xorg_click_scope.bind_click_scope()` measures the focused recipient, window
  geometry, and XI2 route, and returns the exact `ClickScope` and original
  Xorg and browser pidfd loans. It requires matching idle core and XI2
  point samples and the existing accessibility check for the fixed control.
  The controller owns one initially unnamed `AF_UNIX/SOCK_SEQPACKET` pair,
  with `SO_PASSCRED` enabled on both ends, and loans just its actor endpoint
  to that process. Hold the placement through the assigned action. The
  action calls `approved_actor(…, placement=placement, deadline=…)`; the root
  endpoint calls `serve()` with `placement.scope` and the original pidfds
  through the controller's authenticated handoff. These deadlines use
  `monotonic_ns()`. The actor rechecks the placement before it requests
  arming and still verifies the accessible hit before dispatch and the same
  tab and geometry afterward. The root side rechecks the selected login1
  session, signed GDM/Xorg task and original stock browser image.

The loader gets the root supervisor's original Xorg pidfd and the fixed plan
via its separate PLAN/READY/STOP/RESULT exchange. The adapter releases the
fixed snapshot only after detachment, strict EOF and verified exit-zero
reap of that exact loader. Wrong scopes, expired or repeated requests,
unexpected senders, extra records and uncertain retirement cannot supply a
receipt. Ordinary startup has no trace hook; the installed exercise still
refuses when the admitted guest controller and its private actor loan are
absent. An inert socket, ELF or classifier fixture does not qualify the
deployed kernel or either stock browser. The integrated guest still needs
both live stock-seat checks before claiming acceptance.

For the reviewed GDM Xorg profile, the local Xauthority record is unnumbered.
Admit it only for the exact signed launcher and signed Xorg, the original
local seat, the pinned server's `-auth` path and the byte-identical redundant
record generated by that GDM launch. The redundant wildcard entry is not
selected for authentication.

### Exact Original crop lifecycle

`mutter_record_area.c` requires a dedicated verified session-bus sender and
the pinned Mutter ScreenCast owner. It calls `RecordArea` with exactly the
approved rectangle and the cursor hidden, then takes the one announced
PipeWire node. It checks `Stop` and `Session.Closed` on that same sender;
a fallback disconnect leaves retirement unverified. The actual crop origin
comes from the reviewed request, exact Mutter behavior and independently
verified 1× geometry. Stock `Stream.Parameters` cannot attest the origin.
`pipewire_area_consumer.c` checks the fresh compositor node and actual link,
validates the packed plane before reading it, and reports source and consumer
retirement separately. `studio_area_snapshot.c` joins the exact request and
both retirement results.

`InstalledSendCase.observe_original_pair()` is the fixture entry point for
the already-shown primary Original tab. The independently admitted desktop
supervisor supplies the active session and reviewed browser XID, original
compositor pidfd, verified native socket listener identities and held worker
executable. The signed Debian source profile is Mutter 48.7 and PipeWire
1.4.2. Build the worker from the four candidate-pinned C units
`original_area_worker.c`, `studio_area_snapshot.c`, `mutter_record_area.c` and
`pipewire_area_consumer.c` with the guest's reviewed toolchain and
`pkg-config --cflags --libs libsystemd libpipewire-0.3`. The supervisor
retains the independently derived worker digest and rechecks the live desktop
and graph policy. It supplies `DesktopAdmission.pipewire_server` as
`PipeWireAdmission(pid, pidfd, boot)`: the held original PipeWire user-unit
main process and the exact admitted boot bytes from the ordered case worker.
The adapter matches the signed server executable, exact stock user-service
cgroup and argv, same login credentials and kernel namespaces, and live
pidfd. The active logind seat is checked separately because the user service
belongs to the user manager rather than the graphical session scope.

For each crop, the Unix socket listener's `SO_PEERCRED` may identify the user
systemd manager. A single-socket `UNIX_DIAG_PEER` lookup joins the held client
inode and kernel cookie to the accepted peer inode. The reverse exact lookup
must point back to the client; the bounded fd check is confined to the one
pinned PipeWire process. The parent holds an inode-only `O_PATH` pin on the
matching accepted fd and retains its own client fd while passing the same
connection to the worker. After native retirement and exact reap it rechecks
both kernel socket cookies, the original server fd, seat and graph admission
before using the crop. There is no socket dump or fallback to listener trust.
Missing `unix_diag`, denied procfs fd access, a different activation owner or
broken connection all leave the visual result unavailable.

The adapter checks logind, the stock Xorg connection and authority, root
dimensions, XRes owner, browser focus and stage containment, and refuses
overlapping viewable X11 windows stacked above the target. The dedicated
D-Bus sender matches ScreenCast and DisplayConfig ownership to the admitted
compositor and checks the origin-zero, untransformed single 1× stage against
the Xorg root. The operator uses a separate foreground control tty that does
not take focus from the browser. Its review shows the three ordered
rectangles and permits exactly two samples of them. Every crop uses
one direct worker with one exact request and no wider source. The parent
takes the sealed loan only after Mutter `Stop`/`Session.Closed`, independent
PipeWire source/port and consumer/link retirement, matching stage readback,
strict worker EOF and exact reaping. Only the checked text digests survive the
observer; neither pixels nor coordinates enter a report. The scoped AX leaves
supply text equality; separate pixels must positively show the sent bubble,
painted assistant body and the native Copy response glyph. A native history
read or a click trace supplies none of those observations.

These are sampled compositor-scene checks. They do not attest continuous
visibility or physical scanout and cannot exclude every transient compositor
actor between checks. The privileged desktop supervisor handoff, its stock
service/graph isolation, tty approval and an exact live seated Brave/Firefox
run remain gates. The installed exercise still refuses live provisioning
without the independently admitted driver; the v2 result does not alone
populate the report's ordered native transcript rows.

### Native Send witness handoff (source only)

`tools/studio_installed_fixture/native_send_witness.py` is a fixture-only
observer to load from the runner's pinned fixture copy, with imports resolving
to the checked non-editable installation. The live guard does not call it.
Construct `PreparedSendWitness(run, root, chat=(prompt, reply),
original=(prompt, reply))` in the exact original live `_ForegroundLaunch`'s
owner thread, with the reviewed root and both distinct synthetic prompts
prepared before the first Send. The fixed slots are `primary` (Chat), then
`primary_original_open_code`. The paired Chat admission and prepared
provider must be live. The second slot also requires the existing stock
entry and native event worker for the approved Original mount; the observer
never mounts it or attests its visibility.

For Brave's separate retained-history run, use
`PreparedSendWitness(new_run, root, chat=(prompt, reply), retained_primary=old)`
with the completed primary observer. The old foreground launch must have
closed normally with verified drain, the workspace/container/root must
match, and the new owner generation and start identity must differ. The
repeat has one `repeat` (Chat) slot and checks the exact retained transcript.
The host still verifies both owners' lifecycle, resource and archive evidence.

The observer uses a separately counted read-only foreground borrow for
reviewed workspace-only Send. The original Send gate can admit the Send while
this observer holds its subscription; both borrows must retire before the
owner can drain. Every relay uses the existing same-socket authenticated
`/api/info` PID/version proof against the **same** prepared native process.
The fixed GETs cover identity/location, selected detail, active state, selected
inbox, one complete bounded history page, and the filtered native event
subscription. This is separate from the browser's stock event stream.

The stock 2.4.1 build source (`698800f59cf3808e3a670b91e35ba1eb14d92411`)
has `session.inbox.enqueued` in the authenticated `event.subscribe` contract
(`packages/protocol/src/groups/event.ts`, `packages/schema/src/session-event.ts`).
`packages/server/src/handlers/event.ts` acquires the subscription before
emitting `server.connected`; the event feed filters `types` and is live and
volatile, not a cursor or replay API. `SessionInbox.admit` publishes the
durable event with `sessionID`, `inboxID` and `item`, and `Bus` projects and
commits it before notifying the feed. `Session.prompt` admits it before
waking execution. The native inbox row may therefore already be gone by the
time a GET can see it, but promotion does not remove a frame from an already
registered, healthy subscriber.

The checked 2.4.1 ELF (`ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152`)
embeds the manifest-pinned `dropzone-B3eq3GUn.js` and `route-C828EcrQ.js`.
Static readback of those assets shows that an ordinary, non-alternate
Send in an existing idle session uses `steer`, a browser-minted message
ID, and `displayText`, comments, attachments, agent and model metadata.
In the pinned native source, `packages/server/src/handlers/session.ts`
passes those fields to `Session.prompt`; `packages/core/src/session/prompt.ts`
preserves empty `files` and `agents`, omits empty prepared `skills`, and
preserves delivery and metadata for admission. The projector preserves
the inbox ID and user metadata in the promoted history row. For this
fixture the observer requires the exact `build` agent and unvarianted
`fixture/gpt-studio-browser-fixture` model both in stock metadata and in
the independently read selected detail. Missing or unfamiliar choices,
attachments, variants, alternate delivery or a Chat-shaped event in the
stock slot refuse. Chat accepts only `queue` with its exact text-only payload
and a fresh native-format message ID.
These are source-derived shapes, not a live browser observation.

1. Prepare the stock graphical driver and the fixture provider independently.
   Call `observe(role, ...)` for the next exact slot, on its original
   foreground, before the trusted gesture. Supply four fresh initially unset
   `ready`, `gesture_started`, `gesture_finished` and `cancelled` events
   each time. They are local coordination only.
   `ready` means the checked native scope has the seeded root/history and
   empty API active/inbox readbacks and the same authenticated peer has
   received the stock subscription greeting. It does **not** witness browser
   state or durable execution claims. In the default path the independent
   graphical driver dispatches the one explicit Send in the assigned composer.
   In the admitted operator path the exercise sets the flags around the bounded
   operator window and checks the independent receipt before reporting the
   gesture. Have the verified graphical control ready before waiting and
   honor the live `ready` flag, deadline and cancellation. Do not send if the
   independent graphical gates are missing. The flags do not make observation
   and GUI dispatch atomic.
2. The fixture accepts one live `session.inbox.enqueued` with the exact native
   root and directory, matching durable aggregate, fresh inbox ID and the
   exact item's shape for that slot. It keeps reading the same stream
   until the root's later `session.execution.succeeded` and gesture completion.
   Success is a readback scheduling signal, not assistant evidence. Only
   after exact stream retirement, a separately counted fixed GET sequence on
   the same service checks the unchanged transcript prefix, one new user with
   the enqueued ID, one completed text-only assistant response, native idle
   and empty active/inbox state. Inbox reads are baselines and final
   verification, not admission polls. The next fresh baseline must match the
   prior verified history row for row and the same project/root identity;
   the next subscription rejects prior event IDs and non-increasing durable
   sequence. Disconnects, late/missing, duplicate or mismatched events and
   unconfirmed readback/retirement terminate the sequence. A known first
   receipt alone leaves the primary pair `INCOMPLETE`. Never fill an absent
   event ID from later history, provider counts, a state label or a prior lab
   POST hook. Do not reconnect, replay,
   delay native scheduling or send again.
3. Use a returned `NativeReceipt.report_fields()` only to populate the native
   and queue fields and merge its two native check states into `send_attempts`.
   Keep the earlier pre-Send inbox/**claim**/history comparison, explicit
   gesture, both rendered views, and provider receipt and reap independent.
   The provider may use `verify_send(role, identity, deadline)` bound to its
   exact slot, not a callback that silently moves to the newest result.
   It refuses verification without that slot's settled receipt. The provider
   still owns its protocol, exact EOF/reap and cancellation. The read witness makes no
   retirement, archive, or whole-case cleanup claim. On an uncertain native
   relay close the existing count/fence retains custody; no evidence or retry
   is admitted.

The original transport is spent by a single fixed sequence. Do not clear its
fence, feed either expected prompt directly to native, or swap owners between
primary attempts. The observer has only static source/contract review. The
existing provider donor expects the initial seed plus one fixed prompt and
claims one provider attempt per prepared producer. It has no separately
admitted provider path for the second primary attempt or the retained-history
repeat. The live stock driver, independent iframe/visible-view observations
and per-attempt provider handoff remain required. Live framing, timing and
installed integration remain unverified; leave the batch `INCOMPLETE`.

### Per-attempt provider receipt handoff (source only)

`tools/studio_installed_fixture/provider_receipts.py` joins the already
admitted provider child to the exact held `PreparedSendWitness`. Load the
adapter and native witness together from the pinned fixture copy, and load
`studio_fixture_provider`, `studio_guest_provider_driver`,
`studio_guest_provider_producer` and `studio_prepared_provider_policy` from
independently Git-verified donor bytes. A future admitted driver can use
the exercise's `fixture_modules()` scope before any provider or `oc_box`
module is loaded. It supplies the four donor names and the sealed
`_installed_studio_fixture` package; `oc_box` resolves only to verified Python
bytes from the non-editable installation. Neither private copy, checkout,
nor installation site-packages is put on the import search path. The current
unwired exercise verifies the pins without entering the import scope.
The adapter has no admission, staging, spawn, signal or retry authority.

- A `ProviderSequence` takes the exact witness, browser, and pinned admission
  SHA. `reserve(role)` binds one slot before its native observation starts
  and exposes the exact `slot.verify_send` callback for the independent
  producer. Chat requires the selected root's seed and its fixed prompt.
  The Original slot requires the prior Chat user and assistant messages in order, and
  Brave repeat requires both prior turns with the new, independently verified
  owner. The request-projection checker compares the exact text roles/content
  after the approved parser and does not change the provider's HTTP policy.
  Until the first slot has completed and its direct child has been reaped,
  the second slot cannot proceed.
- Check `slot.require_v1()` **before** independent admission. Only the exact
  v1 primary Chat root, prompt and reply are supported. After admission's
  `GuestProviderAttempt.bind()` hands over its original driver, use
  `with slot.use_v1(attempt, driver)` to verify readiness and surround the
  external Send and native observation. The adapter checks the same prepared
  owner's existing claim, driver/child and bound callback. `slot.finish()`
  uses the original driver and its single `FINISH`: the matching
  `verify_send(role, identity, deadline)` must attest the settled native
  receipt before the driver accepts the exact `1/1` result, strict EOF and
  exact exit-zero direct-child reap. A wrong scope, reused child or uncertain
  close does not yield a receipt or enable another slot. A refusal before
  adoption leaves custody with the independent producer.
- `ProviderReceipt.report_fields()` supplies only the count and an opaque
  digest bound to the exact admission, role, owner, child/pipe identity and
  native turn. The installed fixture must still verify any guest-side
  process custody required by the case before asserting
  `provider_receipt_and_exact_reap`; a direct exec receipt is not a guest
  process-tree or workspace-cleanup proof.
- The legacy Chat script and wire are unchanged. The separate
  `provider_role_wire.py` fixes only `primary_original_open_code` and `repeat`
  for the synthetic root. Original requires the seed, exact Chat user and
  assistant rows, then the Original prompt. Repeat also requires the exact
  Original user and assistant rows before its new prompt. The reserved
  native witness's text and reply must match this fixed profile before any
  parent pipe adoption.
- A future independently admitted guest bootstrap can call
  `provider_role_child.serve_admitted(listener, role=..., deadline=...)` on
  its original private control/report pipes and **already bound** loopback
  listener. Load its exact tracked bytes, the shared role wire module and
  the independently pinned Chat parser in that private bootstrap. The donor
  creates no listener and has no standalone entry point. It makes one
  text-only reply and hashes
  the ordered user/assistant projection from the request it actually parsed
  and the UTF-8 reply content represented in the fully written SSE response.
  The distinct role protocol reports only role, root, closed counts and
  digests. It emits a result only after one `FINISH` followed by control EOF
  and closure of the admitted listener. Control observed before request
  completion, an unexpected transcript, failed write, a second connection
  already accepted or queued, pipe replacement, or uncertain completion
  cannot yield a result. The request digest excludes
  system/tool declarations and HTTP metadata; the reply digest is not a
  claim that the native peer consumed or retained the turn.
- The parent donor `provider_role_pipe.RoleProviderPipe` requires a reserved
  slot and `AdmittedRoleChild` binding for the original direct child, exact
  owner, admission SHA, root and role. Its deadline-bound `current` callback
  must return that same binding through the original child's completion.
  The pipe uses the slot's native `verify_send` before `FINISH`, reads one
  exact role result from the original pipe, and requires strict EOF, exit-zero
  exact direct-child reap and current scope before returning `RoleRequestWitness`.
  The parent does not manufacture evidence from its expected plan.
- These donors are unwired. No installed producer stages this child, binds
  and hands over its listener, or issues the exact `AdmittedRoleChild`.
  The one-provider claim still prevents a second same-owner admission, and
  the fresh Brave owner's admission remains separately required. The pipe
  does not commit a provider receipt, advance the sequence, or attest
  guest-side reap. Keep both new slots `INCOMPLETE` until those independent
  admissions, host custody and installed integration are reviewed.

### Evidence custody

Persist bounded private checkpoints before crossing cases, and produce the
closed report even on a reviewed refusal if safe. A report may stop with an
incomplete final case; do not start a later case after an incomplete case or
unconfirmed cleanup, retry a mutation, or erase uncertainty without proof.
Never retain raw errors, terminal bytes, pairing links, browser screenshots,
provider data, transcripts or credentials as evidence. Keep the report, and
any uncertain resources, private.

### Verify the accepted package pair

After independent review of a complete frozen batch, retain the exact
private `result.json` SHA-256 and reviewed runner commit separately from
the candidate files. Run the existing package verifier on the actual wheel
and sdist with all three Studio arguments:

```sh
python3 tools/check_release_artifacts.py /path/to/distributions \
  --identity /path/to/validated-identity.json \
  --studio-result /path/to/private/result.json \
  --expect-studio-result-sha256 "$REVIEWED_RESULT_SHA256" \
  --expect-studio-runner-commit "$REVIEWED_RUNNER_COMMIT"
```

The verifier requires a completed result for the exact clean commit,
version, release channel and package bytes. Publication validation with a
fresh release inventory additionally requires both checked assets. The
report digest binds the reviewed bytes; independent runner and evidence
review establishes their provenance. The verifier retains the existing
sanitized package identity and checksum outputs and never copies the
private report into them. Wiring the exact accepted bytes into Trusted
Publishing and comparing the resulting public downloads remain separate
release steps.

## VM prerequisite is a separate lane

The KVM guest, a validated signed cloud image/firmware, and rootless
`podman info` are prerequisites, not acceptance. Run only on a disposable
guest with verified read-only backing/transfer media, fresh writable disk,
no NIC or host filesystem share, and a bounded supervisor. The guest lane
owns exact process reap and exact per-run media cleanup; retain sanitized
results and earlier failed evidence separately. A scripted guest result is
not a manual or physical-host pass, a security certification, or authorization
to merge, tag, dispatch a publishing workflow, push, or release anything.
