---
name: Host Podman and Disposable VM Testing
description: Plan, run, diagnose, clean up, and review external-host rootless-Podman acceptance fixtures, distro catalog checks, and disposable test VMs for oc-box.
---

# Host Podman and disposable VM testing

Use this skill when designing, executing, diagnosing, cleaning up, or reviewing
external-host rootless-Podman acceptance fixtures (`tools/test_*_podman.py`),
distro dependency checks, or disposable test VMs.

## 1. Environment and evidence boundaries

- **Never run live Podman acceptance fixtures inside `oc-box`**, nested
  containers, or sandboxes, and never point them at real workspaces, host
  services, or real credentials.
- Require private synthetic state, verified isolated graphroot/runroot, and
  label-checked cleanup.
- Offline unit, process, native JS/PTY, and `smoke_*.py` tests **never**
  establish live rootless-Podman isolation, interactive TUI/browser acceptance,
  real-provider inference, hardware device acceptance, or security
  certification.
- **Evidence integrity:** Record exact tested commit, working-tree state, native
  OpenCode version, and scope. Historical source-scoped acceptance records and
  retained failures live in `docs/testing.md` and `docs/project-status.md`.
  Never relabel failed attempts, old-source passes, or `NOT_AUTOMATICALLY_PASSED`
  manual observations as automatic or current-HEAD passes. Keep raw failure
  evidence intact.

## 2. Disposable VM cleanup

- Use a private per-run directory and a fresh writable disk for every disposable
  test VM.
- On success, failure, timeout, or cancellation:
  1. Stop and reap the guest process **before** deleting storage.
  2. Remove that run's disks, overlays, seed/transfer media, and other VM
     storage.
  3. Verify both that the guest process is gone and that the exact temporary
     storage is absent; report any cleanup that could not be verified.
- Retain sanitized reports separately.
- Never delete shared base images, existing VMs, or unrelated workspaces and
  storage.

## 3. Host acceptance fixture rules

### Storage, retries, and diagnostics

- `--work-dir` creates fresh disk-backed fixture storage; `--temp-dir` redirects
  only private temporary files through honored `TMPDIR`.
- Never move a retained graphroot/runroot or overwrite encrypted evidence to
  retry. Leave encrypted evidence intact on failure.
- **`--diagnose`:** Validated read-only checkpoints only. Never print raw
  errors/env or treat inspection as replay/acceptance. Store refusals retain
  fixed-category selector/native version/info diagnostics with both private
  config selectors on direct native queries; never inspect resources after an
  initial refusal or use probe success to bypass validation (no raw
  stdout/stderr, config rewrite, engine reset, or workspace launch). Compare
  cached vs current boot IDs from files before any engine command (booleans
  only). Refuse stale/absent/invalid retained markers for diagnose/retry/cleanup
  without deleting, rewriting markers, or moving stores. Disk-backed fixture
  runtime state is original-boot-only; a fresh synthetic fixture is separate
  acceptance, never a replay. (`podman info` can initialize/refresh runtime
  metadata and does not guarantee byte-level immutability.)
- **`--retry-source`:** Limited to a stopped, baseline-ready, already-imported
  source with verified private store/identity and no later backup/restore
  evidence. Use new companion synthetic vault/config/report files; never
  overwrite original ciphertext/seed/config, reimport, reset, purge, or claim
  the full fixture reran. Keep first-failure diagnostics separate from
  shutdown/journal failures and report fixed substep/category/exit data only.
  Recorded secondary fixture roots may be selected by normal resume after
  validating their actual root/project metadata and retaining their messages
  while explicitly checking the verified seed; never accept
  unrecorded/foreign/child selection or rewrite the last-used pointer.

### Fixture catalog

- **`tools/test_global_vault_podman.py`** (V2-only): First global-vault import,
  new-owner credential delivery, scoped Build approvals/reload, `--no-vault`,
  and full encrypted backup/restore. First-owner host-clean checks must run
  after synthetic ambient controls are removed and check vault/cache retention
  before restoring them so fixture restoration cannot hide an inserted vault
  entry. Native API CLI HTTP 204 returns `None` (matching HTTP); exercise CLI
  transport as well as HTTP, and ensure repropagated exception identity does not
  create false failures after completed shutdown.
- **`tools/test_v2_podman.py`**: Isolated synthetic vault/provider/MCP, native
  V1/V2 executables, real rootless full/portable backup/restore, reset, and
  downgrade/return.
  - Native V2 fixture `run` calls require explicit stdin EOF (Podman exec
    supplies a FIFO that upstream otherwise waits on before inference).
  - Native V1 reads update project/access metadata: after V1 reopens its DB,
    verify exact retained messages/parts (not physical DB-byte equality) while
    requiring the inactive major's DB bytes unchanged.
  - Source-only retry must validate its private registry/graphroot/runroot and
    refuse backup evidence.
  - Full-restore diagnostic retry preserves encrypted evidence, authenticates
    the image component to a discard stream, refuses an existing destination,
    and reports pipeline errors by fixed category/exit code only.
  - Late-stage downgrade retry validates all three stopped fixture workspaces,
    encrypted archives, and original import evidence without claiming earlier
    restore/reset stages reran.
- **`tools/test_session_sync_podman.py`**: Focused history/readiness and
  post-stop recovery gates (baseline 42 checks with ordered exits
  `[0,0,0,1,0,0,0,0]`, plus separate focused recovery gates). It requires
  `--source`, `--expect-commit`, `--work-dir` and `--opencode-v2`; run it from a
  separate harness checkout when validating a frozen candidate.
- **`tools/test_sharing_podman.py`**: Separate source-pinned host harness for
  experimental host-file sharing (`docs/sharing-host-acceptance.md`), which
  requires `--source` and `--expect-commit`. Keep host
  guards, verified fresh private stores, controlling-PTY consent, unmodified
  production sharing/native transport, strict PASS/INCOMPLETE scopes, streaming
  encrypted-backup inspection, and original failure evidence.
- **`tools/test_backup_podman.py`**: Isolated rootless-Podman full and portable
  encrypted backup/restore acceptance.
- **`tools/test_v2_lifecycle_podman.py`** (V2-only): Synthetic history, vault,
  provider/MCP and storage through production full and portable restores and
  reset, from a clean candidate. No resume or retry.
- **`tools/test_global_vault_edges_podman.py`**: Fresh-only global-vault edge
  acceptance without provider inference.
- **`tools/test_home_ownership_podman.py`**: Image-free probe of the shared
  encrypted home component only; no container or image lifecycle.
- **`tools/test_entrypoint_migration_podman.py`**: Entrypoint migration, only
  inside a fresh disposable VM (`--fresh-isolated-guest`).
- **`tools/test_interactive_podman.py`**: Manual observation of the dashboard,
  TUI, web and persistent shell on a fresh synthetic owner; never automatic UI
  acceptance.
- **`tools/test_dependency_distro.py`**: Package/dependency mapping verification
  across all seven catalog images in `.github/workflows/distros.yml` (does not
  test nested/rootless Podman lifecycle).

## 4. Factory sandbox checks

- Run them from inside an `oc-box` workspace, with a `HOME` that is not below
  `/tmp` (`docs/testing.md`, Factory orchestrator and agent sandbox).
- Where new namespaces may not be used, the real-sandbox tests **skip instead of
  failing**. Ubuntu's AppArmor rule does that to programs outside a container,
  on a guest or a hosted runner: run them inside a workspace there, and read the
  skip count before calling a run a pass.
- The orchestrator smokes replace `podman exec`, the workspace owner and
  container identity with local stand-ins. None of them is rootless-Podman
  acceptance.

## References

- `docs/testing.md`
- `docs/project-status.md`
- `docs/sharing-host-acceptance.md`
- `CONTRIBUTING.md`
