# Paired Studio manager: Phase 5 browser operator handoff

> **Removed:** the installed Studio path and its acceptance harness were deleted.
> This page is kept as a design record. Only the record checker,
> `tools/check_studio_manager_browser_acceptance.py`, remains, until the Studio
> release route is decided.

This is a manual acceptance oracle, **not an execution record**. Its inspection
baseline is `c17edf4503e7646b9a9a0f6b557179ab97ac1b58`. No browser, profile,
VM, Podman, or installed-host run was made for this handoff. Run it only on
the separately frozen Phase 5 installation and disposable synthetic fixture.
The [combined plan](studio-browser-manager.md#3-phase-1-acceptance) still owns
the broader lifecycle and release gates.

The [revised initial release profile](studio-external-acceptance-batch.md#revised-initial-release-profile)
defers individual session-tree restore. The complete-feature cases below
remain separate from the initial acceptance verdict.

## Bind the exercise before opening the browser

1. Phase 5 supplies the clean source commit and installed-launcher artifact
   digest, exact audited native artifact/version, local fixture engine, and
   **one reviewed registered workspace and explicit native root session**. It
   also supplies the private expected readbacks for that workspace: project,
   immutable container/volume, owner generation, root and transcript marker,
   session inventory/tree, scoped log markers, and prepared synthetic archives.
   Review that binding on the host. Populate the fixture record from those
   expected identities **before** the run; populate the observation binding
   independently from the reviewed installed run. Do not copy the displayed
   browser session back into the expectation or choose the latest/first root.
   Refuse a missing or mismatched workspace, project, root, source, or owner.
2. Use the existing paired prepared-resident path that calls
   `web_studio_installed.run_prepared` with that explicit root and retained
   owner. At the inspection baseline it is an internal callable; the optional
   `start` conversion says it does **not** open Studio. The ordinary `oc-box
   web`, a named login, the published layout demo, or an import that mocks the
   owner is not a launch substitute. If Phase 5 cannot offer the exact paired
   launch on the installed fixture, record `NOT_RUN` and report `INCOMPLETE`.
3. Use an ordinary stock Brave or Firefox window, one private one-use link,
   and normal trusted user gestures in a single tab. The only approved second
   window is a terminal explicitly popped out by the operator. Do not seed,
   patch, inspect, or create a profile, use private mode, enable debugger
   attachment, alter browser security policy, or inspect network bodies.
   Exercise and report each browser independently. Rehearse this checklist
   before launch: the paired resident grants 30 seconds for enrollment, 60
   seconds for read review and five minutes for the approved read grant; never
   extend its deadline. Prepare the real host and browser views side-by-side.
4. For `one-use-same-tab`, open the link once. Confirm it leaves the original
   tab on the manager document with no link fragment visible and no
   automatically opened tab/window. For `signed-document`, require **“Manager document verified.
   Separate host approval is required.”** from the original page and the
   matching foreground read review of that exact document, not a loaded iframe,
   native login, or a redirect. A trusted early **Show approved panels** click
   must expose no panels; only after comparing the workspace, project and
   capability list on the controlling host TTY, type `APPROVE` at its prompt.
   Also explicitly approve `ENABLE WORKSPACE` and `ENABLE SETTINGS` at their
   separate prompts when checking those workflows. For `positive-host-approval`,
   require the host's **“Read approval recorded”** and a successful post-approval
   **Show approved panels** gesture in the same document. Typing a phrase alone
   is not evidence that the approval was recorded. Do not paste the link in a
   report. At the end of the flow, check spent-link refusal in the same tab
   while the host can distinguish explicit refusal on the original listener
   from the listener already being down. If necessary use a separate reviewed
   read-only trial; do not interrupt a writer handoff or open another tab. It
   must not produce another grant or native mount. Connection refused after
   listener shutdown is not replay evidence.

## Primary run: both chat transitions and all seven tabs

Do these before any approved archive writer that disconnects the page. A
missing tab is a blocker for its rows, not permission to inspect a substitute
implementation. Observe a real result or record `FAILED`, `BLOCKED`, or
`NOT_RUN`. Pause destructive work on any target/lease uncertainty; use the
existing foreground closing path and record cleanup separately.

| Oracle row(s) | Positive evidence to observe |
|---|---|
| `chat-to-original` | Initial **Chat** uses no mounted native iframe after bootstrap. Refresh the actual transcript and confirm the fixed root's synthetic marker against host evidence. Type an unsent fixture draft. Click **Original OpenCode**: require one checked native mount, a functioning stock conversation/composer with the same root and marker, and no new login, tab, or service. A frame load or view label alone is insufficient. |
| `original-to-chat`, `same-root-separate-drafts` | Type a *different* unsent draft in the stock composer. Click **Chat**, verify its original draft and same refreshed root; return to **Original OpenCode**, verify its own draft and the same running frame, not a reload or transfer of either draft. Change manager tabs in both views without losing the manager approval, changing the pinned root, remounting the frame, or sending either draft. |
| **Status** — `status-refresh` | **Refresh status** returns a fresh reading for the original selected workspace/owner. Compare to current scoped host evidence; unknown/unsupported data is not zero or proof of readiness. |
| **Settings** — `settings-reviewed-save` | Use **Request host review** for one harmless future-client boolean on the disposable fixture, leaving all others unchanged. Compare the exact host diff and type `SAVE SETTINGS` at its prompt. Require **Check save status** and the host's verified-save result/readback, with no change to the running owner. Proposal acknowledgement is insufficient. |
| **Sessions** — `sessions-recent`, `sessions-complete-browse` | Compare the explicit recent read with the approved workspace catalog. For complete browsing, pre-seed beyond the 16-row recent limit, including an older root, an archived root, an in-scope child, and an unrelated sentinel. Verify TUI membership separately from workspace History/Archived navigation, older-page reachability, search, child/parent and page-local favorites. Catalog browsing must not change the pinned Chat selection or include the unrelated scope. “Earlier sessions may not be shown” without a way to reach them is `BLOCKED`, not a pass. |
| **Sessions** — `sessions-archive-unarchive`, `sessions-safe-tree-delete` | Use a separate synthetic row, never the pinned Chat root. Verify exact typed host archive and unarchive reviews, **Check archive status**, and fresh original-source readbacks in both directions. For deletion require complete native inventory, one deliberately disposable in-scope tree, exact typed full-tree review (including children, project and directory), and verified native readback of that tree's absence with unrelated rows and the Chat root intact. Include refusal for an out-of-scope descendant on a distinct negative tree; no native delete should be dispatched for it. If the route cannot prove safe scope or is unserved, mark `BLOCKED` and do not call native DELETE or use a CLI/desktop substitute. |
| **Terminals** — `terminal-attach-input`, `terminal-dock-drag`, `terminal-dock-keyboard` | Require an already existing persistent terminal for the exact selected root, independent host control review, a live viewport and harmless synthetic input visible in the original PTY. Resize using both the dock grip drag and keyboard arrows, observing native acknowledged dimensions and matching projection after each action. Never create a replacement shell. |
| **Terminals** — `terminal-explicit-popout`, `terminal-blocked-popup-dock`, `terminal-browser-close-redock`, `terminal-same-controller` | With a single reviewed controller, deliberately click **Open in new window**, resize it, and verify one usable input surface. Try the approved blocked-popup case: no new surface, no retry and dock input still works. Use only a normally blocked open or a separately approved fixed fixture configuration that reliably exercises the real browser refusal; if unobtainable, mark `NOT_RUN`, not pass. Also return to dock via the terminal control and close an explicitly reopened popup using the browser's own close control: the original dock must resume from the same PTY/checkpoint and original attachment/controller, with no new pairing, attach, controller, or duplicate input. Compare authenticated host/native identity through every move; DOM continuity proves only viewport continuity. |
| **Terminals** — `terminal-exact-detach-reattach` | Explicit detach must produce independently verified retirement of the exact native attachment/lease for that same daemon, root and PTY. Then request a separate, newly reviewed attachment and verify that the same persistent PTY and checkpoint replay, with no late use of the retired lease. Browser close, local client reap, another controller, PTY disappearance, or an unconfirmed retirement warning is not evidence. Do not attempt live terminal admission if exact retirement is unsupported. |
| **Logs** — `logs-sources-filter`, `logs-follow-pause` | Verify explicit **Refresh logs** from both current-workspace sources (activity and preparation), severity and literal filtering against their separate synthetic markers. A true follow/pause/reconnect must receive a newly produced scoped fixture event while following, not update during pause, and resume without broadening sources or overlapping reads. Repeated manual refresh is not follow. |
| **Storage** — `storage-inventory-measure`, `storage-removal` | Read the exact project, private home and layer inventory, then choose **Measure usage** separately. If eligible, request **Purge workspace resources** from Storage on the disposable registered workspace. Require independent typed host approval of exact immutable original resources, verified finalization/history, no-force removal and exact absence (including no name replacement), with project and retained archives still present. On the baseline a Storage proposal shows review/refusal only, without asking for a destructive phrase: check the project/history/resources remain unchanged and mark removal `BLOCKED`. Do not substitute `purge`, guarded discard, or a stopped check. If a later candidate serves removal, schedule it last on the same bound workspace after the archive trials, under a fresh review if needed. |
| **Backup/Restore** — `archive-inspection`, `archive-host-only-input` | On the paired page use **Inspect workspace archive**. Enter the absolute synthetic archive path and `INSPECT ARCHIVE` only at the controlling host TTY; enter the synthetic passphrase only at its **masked** prompt. Require the authenticated host-only summary and separately signed browser completion after **Check host status**. For all archive actions the browser offers operation/status only, never archive/destination paths, password fields, secrets, or the host summary. A browser prompt asking for any of these fails the host-only row. |

## Archive writers: verified host result and original-tab delivery

Choose **Back up workspace** last on the original paired document. Select the
new fixture archive destination and `FULL` or `PORTABLE` on the host only.
Compare the displayed original workspace/project, archive and archive kind.
Only after that exact review, type `APPROVE ARCHIVE HANDOFF`. Use a separate
fresh, explicitly reviewed one-use invocation for **Restore workspace**, bound
to the same intended workspace/root (do not substitute a different owner because
one refuses). Supply a verified synthetic archive and a fresh unused project
destination on the host. If Phase 5 cannot set up that second bounded trial
safely, or the known [successive-archive limitation](web-studio-managed-gateway.md#unserved-foreground-coordinator)
prevents verified finalization, leave the affected restore rows incomplete.

For **each** writer, retain separate observations:

1. `backup-reviewed-handoff` / `restore-reviewed-handoff`: signed browser
   proposal, original controlling-TTY review of the exact operation and
   target, and host admission. A proposal acknowledgement or browser handoff
   status is not a writer receipt.
2. `backup-drain-and-finalization` / `restore-drain-and-finalization`:
   positively verified drain of the original browser/relay workers, settled
   and archived original history, exact native retirement, verified stop and
   release of the original scope. Page loss, socket close, file existence,
   or launcher exit alone verifies none of these.
3. `backup-verified-writer-result` / `restore-verified-writer-result`: only
   **after** finalization, the pinned child uses the normal masked host
   passphrase reader. Require the matching fixed
   host result **“The encrypted workspace backup was saved and verified.”**
   or **“The workspace was restored to the reviewed fresh destination and
   verified stopped.”** and the observed fixture outcome: authenticated
   encrypted archive at the reviewed new path, or registered and verified
   stopped restored fixture at its reviewed fresh path. No retry or restart on
    unconfirmed evidence. A review-only result, missing positive host result,
    or dispatch refusal leaves this row incomplete even if a file or directory
    appeared.
4. `backup-original-tab-result` / `restore-original-tab-result`: the original
   signed manager document must display the matching authenticated final
   outcome on the pre-proved receiver after the workspace release. The host
   result cannot substitute for browser delivery. Disconnect, expiry or a
   handoff acknowledgment leaves this row incomplete; keep the independently
   observed host outcome separate.
5. `backup-result-receiver-retirement` / `restore-result-receiver-retirement`:
   require the positive host retirement verdict for the exact result-only
   listener, accepted peer and joined worker from that same invocation.
   The original browser and native owner workers drain independently of this
   receiver. A displayed result, launcher exit, or absence of a warning does
   not prove receiver retirement. Leave this row incomplete if its own verdict
   is missing or unconfirmed, even when original-tab delivery was observed.

### Session-tree backup

Use a fresh reviewed one-use invocation of the same installed candidate and
registered workspace after the prior owner is verified released. Keep the
same explicit Chat root and choose a different, quiet synthetic tree with
known parent/child membership. Use **Select for backup** in Sessions. This
trial needs neither conversion nor another Send. Keep all evidence from this
invocation distinct from the workspace archive trials.

| Oracle row | Positive evidence to observe |
|---|---|
| `session-backup-reviewed-handoff` | Bind the signed selection to the exact displayed row and original owner/document. Confirm the result receiver proof before host review. On the controlling TTY, type `REVIEW SESSION BACKUP`, compare the complete ordered tree and its scope against the fixture, and choose a new absent `.ocsession` name. Confirm `APPROVE SESSION BACKUP` and the sealed handoff for that same receiver. An Inspect Tree approval or request acknowledgment is not a backup handoff. |
| `session-backup-checked-tree` | Independently confirm the matching whole-tree result on the original retained database and checked exports, after browser drain and the required checked history transfer and before finalization. A successful pre-drain inspection or a later archive listing cannot prove this step. |
| `session-backup-drain-and-finalization` | Verify the original workers drained, the checked history was archived, and the original native owner was reaped and the same container stopped and released without force. The session writer may start only after that release. |
| `session-backup-host-only-input` | Choose the output on the controlling host TTY and submit the password only at its masked prompts. The original tab can select a row and receive status; paths, passwords, and the reviewed tree summary remain on the host. |
| `session-backup-verified-writer-result` | Require **“The encrypted session tree was saved and verified.”** after release, and independently authenticate and inspect the new encrypted `.ocsession` for the expected ordered tree and exact source scope. Require a verified no-overwrite publication and ciphertext readback. File existence or a browser status alone is insufficient. |
| `session-backup-original-tab-result` | After the handoff is committed, switch manager panels without reloading or replacing the document. Require the original tab to display the matching authenticated post-release outcome, without reconnecting or retrying. Host success alone cannot fill this row. |
| `session-backup-result-receiver-retirement` | Require the positive retirement verdict for that invocation's exact result-only listener, peer and worker. Browser delivery does not establish this fact. |

## Report and reuse

Use the [read-only completeness checker](../../tools/check_studio_manager_browser_acceptance.py)
with an independently reviewed private fixture JSON (the `binding` object
alone) and a private observation JSON for the same browser and run:

```sh
umask 077
python3 -B tools/check_studio_manager_browser_acceptance.py --template > observation.json
# Fill binding and all check results after comparisons with the fixture evidence.
python3 -B tools/check_studio_manager_browser_acceptance.py \
  --fixture /path/to/private/fixture.json --observation observation.json
```

`launcher_sha256` identifies the installed release/wheel or reviewed exact
source-install artifact. `VERIFIED` means all observations in a row were
positively witnessed. `FAILED` means a tried check failed; `BLOCKED` means
the required route or proof is unavailable; `NOT_RUN` means no observation.
At the pinned baseline the checker also refuses a claimed verification of
complete Sessions browsing, safe tree deletion, live terminal control and
exact detach, log follow, and Storage removal. On a successor, do not mark
any of them verified merely because the source hash changed.
Exit 1 is **INCOMPLETE**; exit 2 is invalid or mismatched evidence. Exit 0
means structurally **REVIEW READY**, not accepted: a reviewer must still
check the independently retained host and browser observations, fixture
cleanup, exact identity and final exits. Keep any private comparison notes
outside the repo. Store no live invitation, credential, archive paths or
passphrases, terminal output, screenshots, HAR/console logs, or transcript
bodies in this oracle.

Exact existing harnesses are useful scope references, not ways to fill missing
rows. The [fixed paired browser case](../../tests/test_web_manager_native_pair.py)
(`test_fixed_browser_pair_releases_only_foreground_approved_panels`) covers a
signed document plus separately approved read panels over counted framing,
but uses synthetic native/engine inputs. The
[same-tab stock browser harness](../../tests/smoke_web_manager_same_tab_native.py)
and [published layout smoke](../../tests/smoke_web_layout_browser.py) cover
native frame/draft behavior on their own fixture, not both paired-chat
transitions. The [Chromium terminal window harness](../../tests/smoke_web_manager_terminal_window.py)
and [Firefox terminal harness](../../tests/smoke_web_manager_terminal_firefox.py)
cover drag/keyboard, explicit pop-out, blocked popup and browser-close redock
with a synthetic worker, never the same live native controller or exact
detach retirement. The
[external Podman preflight](../../tools/preflight_web_studio_guest_podman.py)
only verifies an empty private store; Phase 5 owns reviewed source install,
fixture provisioning, live owner and final cleanup. Do not run any of the
profile-creating lab harnesses against the acceptance browser.
