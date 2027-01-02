# Project status and validation boundaries

[Documentation](README.md) / Project status

oc-box is under active development. This page separates current feature
availability from historical acceptance; it is not a new test-execution report.
The primary user guides target OpenCode 2.x; [1.x operating instructions are
legacy](legacy/README.md). Historical V1/V2 evidence remains intact. Numbers such
as oc-box 1.6/1.7 below identify launcher releases, not the OpenCode major.

## Choose the right source of information

| Question | Read |
| --- | --- |
| Which release/channel should I install? | [Update channels](update-channels.md) |
| What changed for stable and development users? | [Stable 2.0 / development 2.1 release guide](releases/2.0-2.1.md) · [Earlier 1.8/1.9 guide](releases/1.8-1.9.md) |
| Which dashboard observations are current or historical? | [2.0/2.1 validation scope](releases/2.0-2.1.md#validation-scope) · [1.8/1.9 validation scope](releases/1.8-1.9.md#validation-scope) · [Earlier manager record](releases/tui-v1.md) |
| Which source/native version passed a test? | [Testing evidence](testing.md) |
| How do I reproduce checks safely? | [Contributing](../CONTRIBUTING.md) and [test strategy](testing.md) |

## Current release boundaries

Stable `2.0.0` (`master`) and development `2.1.x` (`devel`) start from the same
codebase and install **`web`, `vault`, and `tui` by default** across GitHub and
PyPI installations, shipping the live 3-pane browser Studio (`oc-box web`, with
`--ssl`, `--ssh`, and `--ssh-host`), `oc-box create --standalone`, live resource
pressure monitoring in `oc-box tui`, and fast cryptographic `db_hashes` history
sync. See [the 2.0/2.1 release guide](releases/2.0-2.1.md) for current scope and
[the 1.8/1.9 guide](releases/1.8-1.9.md) for earlier stable promotion records.
Stable remains the default channel. Changes on branch HEAD do not update a
published package.

Experimental publication does **not** complete unfinished validation. In the
retained 1.7 manager observations, full restore returned zero but its later
integrity verifier refused `manifest`. Portable UI/storage and combined
browser-attachment gaps remain part of that earlier evidence record. The
current pairing/layout checks are a different scope, not a retroactive pass.
See [the earlier limitations](releases/1.7.md#known-acceptance-limitations).

The retained native 2.3.0 recovery host attempt on `631d317` remains **FAILED,
20/29 checks**. Later informational observations do not retroactively complete
that gate. Keep it separate from earlier accepted 2.2.6 recovery evidence; see
the [formal evidence boundary](testing.md#focused-external-host-evidence-formal-gate-remains-incomplete).

Offline unit/native/process tests do not establish live rootless-Podman
isolation, real-provider behavior, every distro/runtime/device combination or
security certification. Each release must meet the applicable
[publication gates](../CONTRIBUTING.md#release-gate-and-publication-checklist).

## Factory orchestrator (development channel)

The orchestrator and its agent sandbox are published in 2.1 development builds
since `v2.1.338.dev0`, not in a stable release. See the
[command reference](cli.md#factory) for requirements and limits, and the
[testing record](testing.md#factory-orchestrator-and-agent-sandbox) for what was
checked on which source.

Known limits: providers and endpoint or key overrides that only a project's
OpenCode configuration defines do not work in Factory, and a normal exit of the
workspace ends the coordinator, with the plans, findings and check output it
held; only saved run reports, where on, show findings and check output again.
Fix rounds, moves and verifications of a result are offered only while the
coordinator that holds it runs.

Open network access for agents and their parity with OpenCode subagents,
including MCP servers, passed disposable virtual machine checks on openSUSE
Tumbleweed and Fedora 45 with SELinux enforcing and rootless Podman, using a
scripted model. The later security fixes were then rechecked on both, on
package code that matches `v2.1.770.dev0` apart from the oc-box guide text.
This is not a release host acceptance; the
[design record](plans/factory-subagent-parity.md) says what was checked.

Factory alerts and Factory in Studio over SSH were checked in a disposable
Tumbleweed virtual machine with a scripted model; the [testing
record](testing.md#factory-orchestrator-and-agent-sandbox) says what was seen.

Not checked with a real model: your
required checks, a second reviewer model and its web access, saved run reports
and what they bring back after a restart, questions before a plan, and comments
on plans and diffs. Check verdicts are what
the workspace container reports, a
[known, accepted limit](cli.md#factory--checks-reviews-and-apply). Required
checks, the second reviewer, saved reports, planner questions and comments passed
a disposable openSUSE Tumbleweed virtual machine check with SELinux enforcing and
a scripted model at `af82b1de`; this is not a release host acceptance.
Answering a planner's question over SSH came later and passed a virtual machine
check at `348713f8`, also not a release host acceptance.

Apply written by your computer passed a Tumbleweed virtual machine check at
`f7280994`, with SELinux enforcing: an ordinary apply, eleven power cuts, mounts
made during an apply, the host confirmation screen, and the [accepted
fallback](cli.md#factory--checks-reviews-and-apply) on NFSv4. It found that the
fallback refused a result that removes a folder there, and that recovery did not
name files a power cut had emptied. Both are fixed. Later Tumbleweed checks
confirmed those fixes and a result at the size limits at `e1badff65`, and deep
folder trees at `fa13196e9`, with power cuts during apply; what changed after
`fa13196e9` is not covered by them. None of this is a release host acceptance.

Factory on Linux 6.12 to 7.0 and on arm64 was checked in Debian 13 and Ubuntu
26.04 virtual machines and on an emulated arm64 machine, not on arm64 hardware;
see the [testing record](testing.md#factory-orchestrator-and-agent-sandbox).

A Tumbleweed virtual machine check of screenshot checks at `8ca80247` found one
defect: with no font installed, a check passed with blank pictures. Such a check
is refused now. At `be74dcfc`, disposable openSUSE Tumbleweed (SELinux
enforcing) and Debian 13 (Linux 6.12) virtual machines with OpenCode 2.6.7 and a
scripted model confirmed that refusal and readable pictures once fonts were
installed, and on Debian 13 that a headless shell works while the full Chromium
is not started as a browser. The later change, which also stops asking that
Chromium for its version there, has not been checked in a virtual machine. None
of this is a release host acceptance. No real model has been shown the pictures.
Agents get no browser tool, and Studio and the other screens do not show the
pictures.

Not established: any real API-key provider, GitHub Copilot Enterprise, release
acceptance on hosts other than openSUSE Tumbleweed, logout survival, and large
real tasks, and Factory alerts and Factory in Studio over SSH on a real phone or
desktop. Real-model runs used a small synthetic project with local stand-ins for
Podman and the workspace owner; rootless Podman virtual machines used a fake
Copilot.

## Historical observations retained from the project overview

These are deliberately source-scoped records, not blanket claims for current
development HEAD:

- Tumbleweed host/container launch, warm resume, host-session import, MCP
  connection and mapped NPU access have been exercised. Mainline automation
  uses temporary databases and local model/MCP/LSP/formatter fixtures.
- Earlier selected-vault probes and the full scripted global-vault run on
  `1.5.38+g0611104` retain their documented accepted scope.
- New-layout reports passed global-vault/Build/full restore on clean
  `1.6.42+ge66fb39`, and selected-vault V1/V2 full/portable restore, reset and
  downgrade/return on `1.6.43+ge06896f`. Only delegation instructions changed
  between those sources; execution identities remain distinct. These are
  scripted synthetic host tests, not new interactive UI acceptance,
  real-provider inference or real-project backups.
- Operator-observed clean `1.6.44+ga043049` covers bounded native Build TUI/resize,
  browser/persistent-shell coexistence, detach/reattach, independent web closure
  and owner lease drain. Synthetic credentials and `--no-vault` do not establish
  interactive vault/Plan/reload, real-provider or real-project acceptance.
- Clean `1.6.46+gacddbd8` passed ten provider-free vault-edge reports:
  live/new-owner entry removal, initialized-empty/absent vaults, and
  wrong-password/corrupt/missing-crypto start/reset refusals with state retained.
  This adds no inference, backup, OAuth-refresh or interactive-UI claim.
- Image-free clean `1.6.48+g7df5074` passed six shared-home component checks and
  30 audited hashes: rootless UID/GID 0/1, modes/content, source preservation and
  matching destination fingerprints through the encrypted stream. This is not
  a new per-kind container lifecycle or first-mount pass.
- Clean `2e0e8ef` passed the opt-in `windows-2025` WSL2 acceptance workflow
  (`wsl2-acceptance.yml` run `49835080951`, Ubuntu `26.04.1` LTS, kernel
  `6.18.58.1-microsoft-standard-WSL2`, rootless Podman `5.7.0`, `systemd` PID 1)
  covering default installs, `doctor` (`pasta --no-map-gw --map-host-loopback`),
  PTY vault `0700`/`0600`, V1/V2 native smokes, `test_home_ownership_podman.py`,
  `test_backup_podman.py`, ext4 cgroup limits, Windows DrvFs (`v9fs`) vault
  fail-closed refusal + bind-mount R/W, and Windows→WSL2 `127.0.0.1` Studio
  loopback forwarding, alongside 7/7 passing distros in `distros.yml`
  (`49835081186`). This does not cover WSL2 `networkingMode=mirrored`,
  interactive Windows Terminal/browser UI sessions, or real-provider inference;
  see [WSL2 acceptance workflow](testing.md#wsl2-acceptance-workflow-windows-2025).

Stable [v1.6.58](https://github.com/groopcd/oc-box/releases/tag/v1.6.58) records
reviewed external history/readiness, global-vault and V1/V2 lifecycle reports,
including the migrated superseded-assistant correction. That reconciliation
does not re-review raw reports or accept the later manager/recovery changes.
The [testing record](testing.md#published-v1658-evidence-reconciliation)
preserves the historical qualifications and later evidence.

## Development identity and source layout

Runtime code lives in `src/oc_box/`; tests/tools/docs remain in their conventional
top-level directories. Root installer/build entrypoints remain for compatibility.
See [source development](../CONTRIBUTING.md#source-layout) for commands.

Current development source uses `2.1.N.dev0+gHASH`; stable `2.0.N+gHASH`
has no `.dev0`. Starting at `2.0.0` / `2.1.0.dev0`, `VERSION_BASE_COMMIT_COUNT`
starts cleanly at patch `0` for the new series while preserving the full
monotonic Git `commit_count` in metadata so existing `1.x` installations upgrade
seamlessly. Installed copies retain their original source identity until
upgraded or reinstalled. A new series number alone does not require a workspace
reset or history migration.
