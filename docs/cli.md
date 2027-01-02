# oc-box command reference

## Name

oc-box - persistent rootless Podman environments for mainline OpenCode.

## Synopsis

```text
oc-box create [--project PATH] [--standalone] [--opencode-version VERSION] [--verify-runtime] [--seed-config] [--no-start] [CREATE-OPTIONS] [LIFECYCLE-LOG-OPTIONS] [--capture-preparation]
oc-box [start] [--project PATH | --workspace ID] [START-OPTIONS] [--factory | --no-factory] [LIFECYCLE-LOG-OPTIONS] [--capture-preparation]
oc-box stop [--project PATH | --workspace ID] [LIFECYCLE-LOG-OPTIONS]
oc-box sync [--project PATH | --workspace ID] [--persisted | [--cpus N] [--memory SIZE] [--pids-limit N]] [LIFECYCLE-LOG-OPTIONS] [--capture-preparation]
oc-box sync --repair-interrupted [--project PATH | --workspace ID]
oc-box reset [--project PATH | --workspace ID] [--plan] [--recreate] [RESET-OPTIONS] [LIFECYCLE-LOG-OPTIONS] [--capture-preparation]
oc-box repair [--project PATH | --workspace ID]
oc-box repair --workspace ID --private-home
oc-box terminal [--project PATH | --workspace ID] [--session ID | --maintenance] [LIFECYCLE-LOG-OPTIONS]
oc-box factory ACTION [--project PATH | --workspace ID] [ACTION-OPTIONS]
oc-box share PATH [--project PATH | --workspace ID] [--acknowledge-risk]
oc-box attach PATH --session ID [--project PATH | --workspace ID] [--text TEXT] [--send] [--acknowledge-risk]
oc-box attach --broker --session ID [--project PATH | --workspace ID]
oc-box preferences [--project PATH | --workspace ID] [--host-drop on|off] [--host-clipboard on|off] [--host-clipboard-symlinks on|off] [--host-file-open on|off] [--host-file-open-podman-args on|off] [--host-file-open-strict on|off] [--image-preview on|off] [--live-history-sync on|off] [--live-history-sync-sidebar on|off] [--features-sidebar on|off] [--factory on|off] [--factory-alerts on|off] [--factory-local-limits N|off] [--startup-logo ascii|graphics] [--json | --table]
oc-box purge [--project PATH | --workspace ID] [--delete-sessions | --all | --discard-unsynced] [--discard-factory-results] [-y]
oc-box purge --workspace ID --discard-guarded [--discard-factory-results]
oc-box purge --cleanup
oc-box list
oc-box distros
oc-box doctor [--json | --table] [--feature FEATURE]...
oc-box runtime-check VERSION
oc-box completion bash
oc-box addon [NAME [on|off]] [--project PATH | --workspace ID]
oc-box web [--project PATH | --workspace ID] [--session ID] [--read-only | --send-only] [--port N] [--no-open] [--ssl [--ssl-persistent-ca | --ssl-self-signed]] [--ssh | --ssh-host DEST [--remote-oc-box PATH]] [--no-vault] [--live-history-sync | --no-live-history-sync] [--live-history-sync-sidebar | --no-live-history-sync-sidebar] [LIFECYCLE-LOG-OPTIONS] [--capture-preparation]
oc-box web --ssl-install-ca | --ssl-remove-ca
oc-box --status [--project PATH | --workspace ID] [--json | --table]
oc-box status [--project PATH | --workspace ID] [--json | --table]
oc-box logs [--log-dir PATH] [--project PATH | --workspace ID] [--level LEVEL | --verbose[=LEVEL]] [--limit N] [--tail [--details]] [-f | --follow] [--json | --table]
oc-box logs --journald [--project PATH | --workspace ID] [--level LEVEL | --verbose[=LEVEL]] [--limit N] [-f | --follow] [--json | --table]
oc-box logs [--log-dir PATH] --path
oc-box tui [--project PATH | --workspace ID] [--read-only] [--demo]
oc-box upgrade [--check | --force] [--stable | --devel] [--vault | --without-vault] [--tui | --without-tui] [--studio | --without-studio]
oc-box upgrade --rollback [--check]
oc-box upgrade --prune [--check]
oc-box upgrade --auto-update on|off
oc-box --uninstall [--dry-run]
oc-box --uninstall --full [--dry-run]  # reports incomplete cleanup
oc-box secrets init|passwd [--min-passphrase-length N]
oc-box secrets list
oc-box secrets set|get|remove NAME
oc-box credentials [--project PATH | --workspace ID] [CREDENTIAL-OPTIONS]
oc-box backup [--project PATH | --workspace ID] --output FILE [--portable] [--host [--opencode-auth-export FILE|-]] [--recipient AGE_KEY]...
oc-box backup [--project PATH | --workspace ID] --output FILE [--portable] [--host [--opencode-auth-export FILE|-]] [--min-passphrase-length N]
oc-box backup-info FILE [--identity FILE]... [--json | --table]
oc-box restore FILE --project NEW_PATH [--host [--include-opencode]] [--identity FILE]...
oc-box restore FILE --host [--include-opencode] [--identity FILE]...
oc-box --about
oc-box --version
oc-box -h | --help
oc-box COMMAND --help
```

The command defaults to `start`. For the shared launcher commands, such as
`create`, `start`, `reset`, `stop`, `sync` and `terminal`, options may appear before or
after the command. Put dedicated commands (`addon`, `attach`, `backup`, `backup-info`,
`completion`, `doctor`, `factory`, `logs`, `preferences`, `restore`, `runtime-check`,
`secrets`, `share`, `tui` and `web`) first. Run the launcher on the host as your
regular user, without sudo. It manages rootless Podman; container root is mapped
to the unprivileged host user.

`CREATE-OPTIONS` cover container setup, initial model, native TUI features, and
vault/history choices for a brand-new workspace. `START-OPTIONS` cover session
selection, model, container setup, native TUI features and credential delivery.
`RESET-OPTIONS` use the corresponding reset options (plus `--opencode-version`
and `--verify-runtime`/`--no-verify-runtime` for standalone workspaces) but do
not import a host session. See
[create](#create), [start](#start) and [reset](#reset) for their effects, or
`oc-box create --help`, `oc-box start --help` and `oc-box reset --help` for the
scoped flags. `CREDENTIAL-OPTIONS` are `--credential-mode`, `--env-secret`,
`--vault-secret` and `--clear-credentials`; see [credentials](#credentials).

`LIFECYCLE-LOG-OPTIONS` are `[--journald | --no-journald] [--log-dir PATH]
[--lifecycle-diagnostics] [--verbose[=LEVEL]]`. They apply only to the current
invocation and are not accepted with `sync --repair-interrupted` or
`reset --plan`.
See the [activity journal settings](#dashboard-state-and-activity-journal).

## Description

oc-box starts unmodified OpenCode and its local MCP servers, plugins,
formatters, shell, and file tools together inside a persistent
development container. It associates one environment with one canonical project
directory. The entire project, including hidden files, Git history, untracked
files, and unfinished edits, is mounted writable at the same absolute path.

The container HOME has the host user's home pathname but uses a private named
volume. It is not a mount of the host home. The live OpenCode database, session
IDs, snapshots, caches, and home-installed dependencies persist in this volume.
Packages installed elsewhere in the OS persist in the container's writable
layer until that container is reset or removed.

On normal exit, oc-box exports conversation history to separate archive
sessions in the normal host OpenCode database, then stops the container
([standalone](#create) workspaces skip the export and keep conversations only in
their private volume).
Launching oc-box again restores the native terminal's saved open-session set
when supported; closing a tab does not delete its synchronized history. Running
processes do not survive a stop. Host OpenCode and its configuration are
unchanged. On V2, ordinary tool permission asks for the actual container Build
agent are auto-allowed; explicit session/mandatory-policy denials remain denied,
and Plan/subagents retain their own rules. Copied ordinary global/Build-agent
rules are overridden by the existing final Build wildcard, as before. V1's
existing Build permission behavior is unchanged.

The default resource limits are 4 CPU cores, 8 GiB RAM, and 2048 processes.
These are ceilings, not reservations: resources are consumed dynamically up to
those limits, and OpenCode itself has no fixed 4/8 GiB minimum requirement.
There is no disk quota. Containers share the host kernel and can reach network
services, including configured host services at `host.containers.internal`.
The project is intentionally writable and can be deleted by container commands.
Additional Podman options and devices explicitly extend these defaults.

### Lifecycle output

Startup and shutdown are quiet by default. On an interactive terminal, oc-box
shows transient stage progress on one line and clears it instead of leaving a
transcript of each step. Noninteractive output, including pipes and `TERM=dumb`,
does not get routine stage start/done lines. Actionable warnings, errors and
confirmation or credential prompts remain visible. Native OpenCode output and
the native terminal and browser UIs are not changed. During a cold start or
reset, image fetching and package installation show one short line for each
task instead of printing the installers' output. Use `oc-box logs --tail`
to see which tasks started, their results, and how long they took, or use
`oc-box logs --tail -f` to watch from another terminal. To save extra structured
preparation diagnostics on a specific launch, use `--capture-preparation` and
read them with `oc-box logs --tail --details`. If you used a one-time
`--log-dir`, use that same directory when reading the log. Native host drops and
clipboard importing print one short line each when enabled. Use
`oc-box start --verbose` for the full behavior, limits and clipboard symlink policy.

After a history sync or recovery attempt, oc-box reports one final history
result: saved normally, recovered after stop, partial, failed, empty, or cleanup
unverified. The recovery result itself carries the interruption and
unconfirmed-background-completion caution; archived history does not prove
work finished. Incomplete results retain guidance for retrying
`oc-box sync` when appropriate. The presentation does not change lifecycle steps,
recovery eligibility, history verification or exit codes.

Use `oc-box logs --verbose=ALL` to inspect all retained activity, or
`oc-box start --verbose` to show live installer output and launcher diagnostics
for one launch. See [Launcher diagnostics](#launcher-diagnostics) for
`--lifecycle-diagnostics`.

### OpenCode versions

**OpenCode 2.x is the primary documentation path.** OpenCode 1.x remains supported
as a **legacy** line, with [separate operating guidance](legacy/README.md).
The [documentation hub](README.md) and task guides focus on 2.x. This complete
reference retains both versions' conditional rules so legacy behavior, history
preservation and downgrade constraints remain discoverable.

oc-box retains OpenCode 1.x and 2.x support, tested with 1.19.5 and
2.2.6. The host release selects the exact container package: `opencode-ai` for
1.x, `@opencode/cli` for 2.x. V2 uses a workspace-owned private stdio server with
native `--server` clients and current credentials at each new owning startup.
Without an explicit workspace policy, V2 defaults to all current global vault
entries when the host vault is present; V1 retains legacy env-file forwarding.
Standalone workspaces instead default to mode `none`.
Isolated setup/history probes use native OpenCode `--standalone`, which is
unrelated to oc-box's `create --standalone`. The host shared service is never
restarted or exposed inside the container. Its service settings are not copied.
V2 uses a separate container database/resume
state seeded from a consistent V1 snapshot
and migrated by upstream; V1 history is retained for downgrade.

Native V2 plugins use the new API; copied V1 local plugins get bounded adapters
for shell environment, tool execution/output/definition, text custom tools and
provider discovery. Unsupported hooks still require native ports. Supported
legacy config and V2 fields are retained; the Build plugin is version-aware.
MCP Code Mode and native formatting are preserved. Upstream 2.2.6 does not run language servers
or expose LSP diagnostics; native LSP remains on 1.x. See `docs/opencode-2.md`
for environment strategy, migration limits, and accepted host validation.

## Commands

### completion

Print the bundled shell completion script to stdout. Bash is currently the only
supported shell: `oc-box completion bash`. This informational command needs no
Podman, OpenCode, network connection, host credential access, or workspace and
can run inside the container. `oc-box completion --help` describes the syntax.
See Bash completion under Installation and manuals for activation and install
paths. It never edits shell startup files automatically.

```bash
source <(oc-box completion bash)
```

### addon

List the bundled native TUI add-ons, each with its saved workspace setting
and default. By default the command selects the current directory's registered
workspace. Without a registered workspace it can list defaults, but saving a
switch requires an existing workspace. `--project PATH` and `--workspace ID`
select a different workspace. Both Activity Timeline and Inline timestamps are
disabled by default and can be enabled independently.

```sh
oc-box addon
oc-box addon activity-timeline on
oc-box addon activity-timeline off
oc-box addon inline-timestamps on
oc-box addon inline-timestamps off
```

The switch persists in host-only workspace preferences. It does not start
Podman, unlock credentials, or change OpenCode configuration. It applies to the
next owning native TUI launch, not to an already open client or an attach-only
client. `off` disables the add-on; no uninstall or config edit is needed. When
enabled, oc-box prints a one-line startup request, not a confirmation that the
native TUI loaded it. There is no exact-version requirement for the add-on. If
the native TUI cannot load it or lacks the required TUI APIs, the ordinary
launch continues and the saved switch is unchanged.

In an open session, use `Ctrl+P` and select `Open activity timeline`, or use
`/activity-timeline`. The timeline opens in a dialog like the session switcher;
press `Esc` to close it. It shows full local dates, times to the second, and
UTC offsets for prompt and assistant message creation and tool invocations.
A tool invocation timestamp is the native recorded call time, not an
independently observed execution start. If only creation was recorded, the
timeline labels the invocation time unknown rather than using the completion time.

This is a recent-activity view, not an audit log: it shows up to 200 events
from the newest 200 loaded messages in the current session, considering the
last 128 parts of each assistant message. It does not fetch older messages,
traverse child sessions, or display prompt text, tool arguments, or tool results.
It reads the TUI's existing message metadata without changing messages or
making any requests to a model, so it adds no model tokens. It uses the public
V2 dialog API when available and does not affect OpenCode 1.x, the browser
UI, or the oc-box manager.

The `inline-timestamps` add-on adds a separate date and time line below matched
rows in the main transcript. It uses stock OpenCode without a binary patch or
an exact-version allowlist. It can label prompt rows, tool rows with explicit
native tool-call IDs, and `finished` notices that OpenCode maps to their exact
transcript rows. A finished notice shows when it was recorded in the
conversation, which can differ from when the work ended. Completed assistant
replies show their recorded completion time below their last nonblank text row
when its exact native anchor is available.

The add-on skips streaming replies, pending notices, grouped summaries,
ambiguous rows, and layouts it cannot recognize; it never matches displayed
text or guesses by row order. Native verbosity and grouping affect which tool
rows are identifiable. If a tool's invocation was not recorded, a displayed
creation time is labeled. It does not alter saved messages or add model tokens.
The separate Activity Timeline dialog remains available.

### doctor

Report prerequisites by feature, missing commands, and installation commands for
the OS running doctor. It is read-only: no packages installed, network requests,
Podman operations, workspace/config changes, or secret prompts. Run on the host
for host advice. Inside oc-box it explicitly reports `current-container`; this
cannot inspect host packages. A workspace's selected distro does not determine
host package guidance. Unknown hosts list required providers without guessing a
package manager from the default workspace image or executing os-release text.

```sh
oc-box doctor
oc-box doctor --feature private-output
oc-box doctor --feature backup --feature vault
oc-box doctor --feature backup-info --json
oc-box doctor --feature backup-info --table
```

Feature selectors: `launch`, `launch-standalone`, `private-output`, `maintenance`, `history`, `backup`, `backup-info`, `restore`,
`vault`, `studio`, `github-upgrade`, `bootstrap`, `storage`, `overlay`, `manuals`, and
`docs-build`. Without selectors all are reported, but exit status checks only
core `launch` prerequisites. With selectors, exit 0 means every selected
feature's prerequisites are present; exit 1 means at least one is missing or
incompatible. JSON schema version 1 includes scope, detected distro, feature
availability, dependency details, missing providers, package names, installation
commands, and notes. Missing optional features never disable unrelated commands.
`--table` shows feature readiness, missing prerequisites and package guidance
in columns, without changing the checks or exit status.
Feature commands check their prerequisites before secret prompts or destructive
workspace changes and include OS-specific fixes.

`launch-standalone` checks the rootless Podman workspace creation prerequisites
(`linux`, `python`, `podman`, `newuidmap`, `newgidmap`, `pasta`, `catatonit`,
`conmon`, and `oci-runtime`) without requiring a host OpenCode binary. Use
`oc-box doctor --feature launch-standalone` on hosts where OpenCode runs only
inside standalone workspaces created with `oc-box create --standalone`.

This checks installed prerequisites, not full runtime certification. Podman
still checks rootless mode, subordinate IDs, controller delegation, and mounts;
interactive commands check terminal requirements. Command presence does not
establish a compatible version or validate every backend/driver configuration.
Normal OpenCode launch verifies its host/container versions separately.

For OpenCode 2.x, workspace launches and attachments require version `2.2.6`
or newer because of the upstream server security advisory `GHSA-6rrh-crf8-pfvx`.
Update the host OpenCode for a host-linked workspace. For an older standalone
pin, explicitly select a patched release with
`oc-box reset --opencode-version X.Y.Z`. OpenCode 1.x uses its existing legacy path.

`private-output` probes actual Linux anonymous-memory file creation using the
same native-Python/libc path as credential capture and backup/restore. V2 owning
launches require it even with `--no-vault`; ordinary V1 launches without vault
values and attach-only clients do not. It is separate from the version-neutral
`launch` prerequisites: doctor does not start OpenCode to infer its version.

### runtime-check

Test an exact stable OpenCode 2.x release before installing it on the host:

```sh
oc-box runtime-check 2.4.0
```

The check uses disposable local rootless Podman containers and public package
downloads. It requires a pinned official tool image in the local rootless
store; if it is missing, the check prints the exact one-time pull command.
It prepares the exact official primary `opencode` executable and matching SDK
with oc-box's generated Build permissions plugin, then checks required plugin
activation in an offline synthetic project. It does not validate installation
of secondary CLI aliases. It does not open a real project, private home,
host OpenCode store or vault, or run the user's plugins or providers. It does
not enroll or change any workspace. A pass does not certify every workspace,
credential backend, platform, or future OpenCode integration. The console
prints one result line; `oc-box logs --tail` shows the staging, offline probe,
and cleanup outcomes and timings. Raw native and installer output is not saved.

### create

Create and register a new workspace for an unregistered project directory
(defaulting to the current directory unless `--project PATH` is given), then
launch OpenCode unless `--no-start` is passed. `create` refuses an already
registered workspace and rejects `--workspace`, `--resume`, and
`--import-session`.

Without `--standalone`, `create` prepares a standard host-linked workspace
matching the installed host OpenCode version. Pass `--standalone` to create a
self-contained workspace that does **not** require OpenCode to be installed on
the host:

* OpenCode is installed inside the container at the pinned canonical 1.x or 2.x
  release specified by `--opencode-version VERSION` (for example `2.5.1`). When
  `--opencode-version` is omitted, oc-box queries npm anonymously for the latest
  stable OpenCode 2.x release and pins that version in the workspace metadata.
* Conversations, OpenCode configuration, and provider authentication stay
  strictly inside the container's private home volume. Host OpenCode config and
  auth are not copied automatically, and conversation history is never mirrored
  to the host OpenCode database (so `sync` and `--import-session` do not apply,
  and the right-sidebar live sync indicator reports `Local only`).
* Credential forwarding defaults to mode `none`: no host environment tokens or
  vault entries are forwarded (only non-secret `COLORTERM`/`LANG` and container
  runtime settings pass through), and the host vault is not unlocked unless you
  explicitly change the policy later with `oc-box credentials`.
* Pass `--verify-runtime` with `--standalone` on OpenCode 2.x to verify the
  installed container OpenCode ELF SHA-256 against the official npm tarball
  (using stdlib HTTPS and `--ignore-scripts`, with zero host OpenCode required)
  and pin that digest in workspace metadata for offline tamper detection on
  subsequent launches and full restores. Toggle later on a stopped standalone
  workspace with `oc-box reset --verify-runtime` / `--no-verify-runtime`.
* Pass `--seed-config` with `--standalone` to make a one-time initial copy of
  host `~/.config/opencode` into the private container home during creation;
  later launches do not re-sync host configuration automatically.
* Pass `--no-start` to create and prepare the container and leave it stopped
  without opening the OpenCode TUI.
* To change a standalone workspace's pinned OpenCode release later, stop it and
  run `oc-box reset --project PATH --opencode-version VERSION`.
* Because standalone conversations, config, and auth are not mirrored to host
  OpenCode, `oc-box purge` permanently removes them along with the container's
  private volume (while retaining host project files unless `--all` is given).
  Create an encrypted archive with `oc-box backup` first if you need to keep
  them.

```sh
mkdir -p ~/devel/demo
oc-box create --project ~/devel/demo --standalone
oc-box create --project ~/devel/demo --standalone --opencode-version 2.5.1 --seed-config
oc-box create --project ~/devel/demo --standalone --no-start
```

### start

Create or resume an environment. This is the default when no command is given.
The project directory must already exist and be dedicated to the project.
Without a selector, use the current directory. With `--workspace`, use the
registered directory; a workspace ID takes precedence if both selectors are
provided. Do not combine selectors when a single selector will do.

On first launch, detect the host distro, create a labeled container and private
home volume, install baseline tools, install the exact host OpenCode release,
copy configuration, resolve plugin dependencies, and start a conversation.
Afterward, start the existing environment. V2 startup waits for the required
Build permissions plugin to actually activate, not just for the server to
answer. If it cannot activate, oc-box refuses to start the client.

Native V2 terminal clients preserve their open-tab membership independently of
history synchronization: a closed tab stays closed, while its transcript and
child sessions remain in the history
inventory. If every tab was closed, the next default terminal launch opens native
home without creating or reopening a conversation. Use native
Ctrl+P → Switch session to reopen one. OpenCode records tab membership/order, not
the exact focused tab; oc-box chooses only a verified open, unarchived root.

This behavior uses the audited native 2.2.6, 2.2.7, 2.3.0, 2.6.1, and 2.6.3
through 2.6.6 storage contracts. OpenCode 2.6 saves tabs per server URL; oc-box
keeps the normal workspace's private URL stable. After upgrading from a build
that changed the URL on every launch, use **Switch session** to reopen the tabs
you want.
Without saved native state for the current scope, V1 and legacy/first V2 launches
retain latest-root selection. Explicit owning-launch `--resume`, import and model
selections retain their deliberate selection behavior; `--new` starts another
conversation in the same environment. On other stable OpenCode 2.x releases,
additional clients can also select an open root when the workspace's running
terminal reports verified tabs. For OpenCode 2.6.7 and 2.7.0 attachment, if that report is
unavailable, the running service verifies a replacement from the saved tabs in
tab order when the original session is no longer an eligible open root.
Without a verified open default, the terminal offers native Home or the session
picker. Historical sessions aren't chosen for an attached client just because
they were used recently.
Archived roots remain synchronized but are never chosen automatically.

```sh
mkdir -p ~/devel/demo
oc-box --project ~/devel/demo
oc-box start --project ~/devel/demo --new
oc-box --project ~/devel/demo --image-preview
oc-box --project ~/devel/demo --host-drop
```

For V2, initialize and populate the host vault **before the first project launch**
to use the global default immediately; see secrets below for installation and
masked input. No per-project credential registration is needed. Each new owner
unlocks once and delivers all current entries unless an explicit env/selected
policy overrides it. Changes to vault values/names apply on the next new owner,
not to attached clients. With no vault, env-file fallback remains available with
concise setup guidance. Native OpenCode saved/OAuth credential refresh/copy
remains independent in every mode, except that a workspace restored under the
[current rules](#restore) receives none in mode `none`. `--no-vault` opts
out for one owning V2 launch without saving policy. Configured vault failures
abort before setup; they do not silently fall back to the environment.

Cold startup includes image/package/plugin downloads; warm launches retain
compatible caches. See [Lifecycle output](#lifecycle-output) for transient
progress and the final history result. The progress display distinguishes
waiting for live activity to settle from copying history archives. A separate
loading line covers blank TUI startup frames and disappears when OpenCode draws
text. In interactive native launches, launcher progress and status lines carry
an inline badge: a one-cell cube PNG on supported terminals, or the `[/]` ASCII
mark elsewhere. Save `oc-box preferences --startup-logo ascii` for a registered
workspace to always use the ASCII mark. Completed launcher lines are not erased
at handoff. No badge is added to native UI or subprocess streams, credential
prompts, or other commands such as `status`, `logs`, `web`, and `terminal`.
Pipes and `TERM=dumb` receive neither badge nor padding.
The container OpenCode version is verified against the host on every launch;
there is no automatic switch to another release. Routine OpenCode upgrades do
not enroll a workspace into the runtime safeguard or require the disposable
probe. Use `oc-box runtime-check VERSION` to check the primary executable
independently, or `oc-box start --runtime-guard` to require the probe with the
owning install's alias checks when enrolling or advancing a protected workspace.

On an already enrolled workspace, plain owning `start` warns on a forward
stable OpenCode change and continues without the disposable probe. It still
verifies the existing workspace, pins the selected host executable, requires
the public npm artifact to match before recording the new version floor, and
verifies the matching container executable and actual private service and
required Build plugin. The artifact check does not need a separate Podman
image or run any npm scripts. Unchanged launches reuse the recorded runtime
checks without
repeating the synthetic check. An in-progress legacy replacement still
requires the isolated proof and its own review.

A confirmed required-plugin failure from guarded preflight is remembered for
that exact release, host artifact, and probe code. It leaves the existing
runtime in place and prints a GitHub issue link. A different candidate, such as
`2.4.1` after a refusal of `2.4.0`, gets its own check. An explicit
`--runtime-guard` reruns the isolated check for a new runtime instead of
reusing a remembered refusal. A remembered result is not used to block a
routine upgrade.
Unavailable downloads, timeouts, uncertain cleanup and artifact mismatches are
not recorded as proof that an upstream version is unsupported. Report the
versions and fixed refusal category, not private output.

Guarded admission currently requires the native host executable with
the same bytes as the official container artifact and a standard stopped
container/home pair on a glibc-based catalog distribution. Alpine, script shims
and custom Podman arguments are not supported. Only owning `start`
admits a changed version. Guarded `web`,
`sync` and plain history-preserving `purge` use the already verified runtime;
`reset`, maintenance and `start --import-session` are unavailable on guarded
workspaces. An existing private owner still serves additional clients without
starting a preflight or refreshing its credentials.

An optional, opt-in read-only runtime-slot layout (`digest-slot`, schema 2) is
available for new OpenCode 2.x workspaces via `oc-box start --runtime-slots`.
It runs natively on stock rootless Podman and stock `crun` without a custom OCI
runtime, and never modifies or converts existing schema-1 `npm-global`
workspaces. Host-side stopped slot staging requires an audited local Podman
6.2.0 or 6.2.1 overlay/SQLite store profile (matching `purge --discard-guarded`)
and fails closed before creating any workspace or Podman resources on unsupported
stores. Slot-capable containers run with
`--security-opt=no-new-privileges`, `--ulimit=core=0:0`, and a dedicated
private local volume (`oc-box-slots-<id>`) mounted read-only
(`:ro,Z,nocopy,nosuid,nodev`, returning `EROFS` to container root) at
`/opt/oc-box/runtime/.oc-box-native-slots`, without running `npm install` for
OpenCode inside the container. Initial setup and stopped-container upgrades
copy the verified official host executable into that volume using `openat2` and
directory-level `renameat2(RENAME_NOREPLACE)`, verify independent readback and
cleanup, recheck stopped container and mount state under `oc-box`'s host
workspace locks and local Podman engine checks, and publish the monotonic
schema-2 floor under the short retirement gate without starting the container
or mounting its rootfs. Container startup verifies `ST_RDONLY` along an
`O_NOFOLLOW` root-to-leaf walk of the slot mount and re-verifies `ST_RDONLY`,
device identity, link count, ELF header, and SHA-256 before executing OpenCode.
This layout does not provide cryptographic runtime attestation or isolation
from a malicious same-user host process bypassing `oc-box`'s locks. Full
backups approve the read-only slot mount while excluding slot binary bytes;
`purge --discard-guarded` and uninstall dispose the slot volume alongside the
container and private home. Guarded plain `purge` remains restricted to
verified schema-1 `npm-global` workspaces.

Guarded startup preserves the selected local Podman environment. A forwarded
setting may reuse an identical engine value, such as `USER`, but may not
override engine selectors or replace a different engine value. Those conflicts
are reported before starting the workspace or advancing its runtime floor.

Guarded startup checks the stopped container within 20 seconds, then gives the
`start` 15 seconds and the check that it is running another 30. A slow check
before the `start` only refuses the launch. A `start` or later check that fails
or runs over leaves the transition uncertain: later guarded launches refuse, and
the `start` is not repeated.

A guarded launch can keep already registered plain accelerator and render
character devices (`/dev/accel/accelN` and `/dev/dri/renderDN`) and the exact
`/dev/kvm:rw` binding when local rootless Podman can verify both the saved and
effective bindings. It requires an overlay store and `podman generate spec`
support. The paths must be direct nodes, not aliases, directory expansions,
remaps, other permission overrides, or CDI names. The isolated native preflight
does not receive these devices. No device or host policy is changed.
Reconnect any missing mapped device
and retry with the saved settings; `oc-box status --table` lists those settings.
Guarded purge and `sync --persisted` do not admit these device-backed workspaces.
On a verified stopped container, Podman's own hostname, hosts, resolver, and
container-environment runtime files may already have been cleaned up. Missing
files are tolerated only at that exact container's known runtime paths; a
missing project mount, unknown bind source, or device node still refuses.
Once the existing container and its core mounts are usable and the mapped
character nodes are visible, limited read/write permission warns instead of
blocking startup. A missing or unverified binding still refuses. A staged
replacement must verify access before retiring the original.

New containers use an absolute `/bin/sleep` path for their passive entrypoint.
The safeguard refuses older containers whose stored entrypoint would look up
`sleep` on the workspace `PATH`. On an eligible stopped V2 workspace, owning
`start` detects the exact legacy command and offers a one-time replacement.
Use `oc-box start --convert-legacy-container` to approve it noninteractively.
The replacement snapshots the installed container OS locally and retains the
same workspace ID, project path, settings and private home volume (including
conversations never synchronized to the host). Neither container starts
during staging. The original stays stopped under a reserved name until the
replacement's guarded passive boot and project mount access are verified.
Only then does oc-box remove the old container, without removing the private
volume. A failed or uncertain startup before that proof preserves both
containers; it never falls back to running the old entrypoint. This is not
automatic in-place repair of an already-fenced workspace.
For eligible device-backed replacements, the same saved paths are verified
against the stopped source and the replacement; ambient default devices are not
replayed. The exact device-node identities are bound through cutover. If a
device is re-enumerated during that process, a retry does not silently substitute
it. An additional in-container check verifies character-node visibility and
basic access before retiring the original; it does not exercise the driver.
An existing `CONTAINERS_CONF_OVERRIDE` prevents this scoped
replacement when oc-box cannot preserve the configured policy.
The replacement keeps the saved cgroup limits and inherits Podman's current
process limits rather than replaying values observed after the old container
booted. An explicit Podman `--ulimit` on the source makes it ineligible.
Containers changed outside oc-box (for example with `podman update --ulimit`)
are not supported migration sources; those changes are not always detectable.

If a container has no init, `oc-box reset` rebuilds the container with one.
The rebuild keeps the project and private home and discards changes to the
container OS.

A release that offered a Web Studio conversion during `oc-box start` may have
left it unconfirmed. oc-box then refuses to start, reset or purge that
workspace, and neither replacement flag adopts it. Keep the existing containers
and private volume and inspect them from the host.

If Podman confirms that the OS snapshot failed before the name switch and
oc-box can still verify the original resources, you may separately approve
`oc-box start --rebuild-legacy-container`. This takes the original local base
image, discards changes made in the old container's writable OS layer, and
reinstalls baseline tools. It keeps the same project and private home; it does
not run `oc-box purge`. A timed-out, interrupted, or otherwise unverified
switch never offers an OS rebuild just because the state is uncertain. Retry a
pending replacement only with an explicit replacement flag; oc-box continues
only from a verified intermediate state. Do not reset, purge, or downgrade to
bypass a refusal. Back up important data first.

In-place replacement does not rebind containers already enrolled in a
runtime floor or allow nonstandard resources, unsupported device mappings,
or custom Podman arguments.
Preserve those through a full backup if replacement is unavailable. Ordinary
unguarded startup of existing containers is unchanged. A verified,
already-running guarded owner can still accept clients; attaching does not
authorize a replacement or a new start.

Before normal preparation can write state, oc-box durably records the admitted
version. An interruption, late startup failure or missing readiness does not
permit an older version to reopen that state. The guard is not a rollback and
does not govern independent host OpenCode processes, raw Podman operations,
or older oc-box launchers. Retaining the old container runtime does not make
the normal host database safe for an older helper; automatic fallback is
deferred. Ordinary unguarded V1/V2 migration paths remain separate.
With a V2 release supporting image previews, `--image-preview` enables prompt
and transcript image previews through an ephemeral native-CLI overlay for this
owning TUI generation, without replacing saved private preferences. See the
option below for compatibility and lifetime.

Native V2 terminal preferences are container-local. Host `cli.json` seeds an
absent private file, but later config refreshes preserve the container's existing
file, including explicit permission, notification, theme and tab-scope choices.
Use Ctrl+P → Open settings inside that container to change them. Normal server
configuration, authentication and plugin refreshes remain separate. oc-box does
not force autoaccept or copy the container's preferences back to the host.

An owner may be ready at native home without a default conversation. Additional
terminal TUIs preserve that state instead of forcing a historical root. Default
session shells need an eligible native session. The browser can still pair, or
select an existing session with `web --session ID`.
The browser image-drop adapter has its own target checks; pairing alone does not
authorize a file upload. Location-scoped sharing and metadata browsing do not
invent a session.

Experimental outside-host image/PDF drops into the native TUI are enabled by
default for supported clients. Save `--no-host-drop` to disable importing for
this workspace, or `--host-drop` to enable it again. A new additional
`start` TUI client reads the preference without restarting the existing owner;
existing clients do not live-toggle. This is separate from
the `attach` confirmation broker and from browser uploads; see the option below
for the host-input authorization boundary and terminal requirements.

Host clipboard imports are separately **off by default**. Save `--host-clipboard`
to enable the Ctrl+Y import shortcut for this and future workspace TUI clients,
or `--no-host-clipboard` to disable it. Only that shortcut reads the clipboard;
enabling the preference or starting a client does not read it.

### preferences

Read or change host-only UI preferences for an **existing registered workspace**
without opening a client, starting/stopping a container, refreshing native
configuration or unlocking credentials:

```sh
oc-box preferences --project ~/devel/demo
oc-box preferences --project ~/devel/demo --host-drop off
oc-box preferences --workspace WORKSPACE_ID --host-drop on
oc-box preferences --project ~/devel/demo --host-clipboard on
oc-box preferences --project ~/devel/demo --host-clipboard-symlinks off
oc-box preferences --project ~/devel/demo --host-clipboard off
oc-box preferences --project ~/devel/demo --host-file-open on
oc-box preferences --project ~/devel/demo --host-file-open-podman-args off
oc-box preferences --project ~/devel/demo --host-file-open-strict on
oc-box preferences --project ~/devel/demo --image-preview on
oc-box preferences --project ~/devel/demo --live-history-sync off
oc-box preferences --project ~/devel/demo --live-history-sync-sidebar off
oc-box preferences --project ~/devel/demo --features-sidebar off
oc-box preferences --project ~/devel/demo --factory off
oc-box preferences --project ~/devel/demo --factory-alerts off
oc-box preferences --project ~/devel/demo --factory-local-limits 5
oc-box preferences --project ~/devel/demo --startup-logo graphics
oc-box preferences --project ~/devel/demo --json
oc-box preferences --project ~/devel/demo --table
```

Web Studio Settings and the TUI Settings tab show every setting listed here,
together with the [`addon`](#addon) switches. They read the list when they start,
load the saved values when Settings is opened, and save only the values you
changed. Choosing **Inherit** for host file opening there removes the saved
choice.

Web Studio file previews offer **Open on host** when this setting, or the
inherited installation policy, allows it as `oc-box web` starts. Turning it off
applies at once. Turning it on applies the next time `oc-box web` starts, unless
it was already allowed when this one started. A terminal client's
`--no-host-file-open` does not apply to Studio. Files open on the machine that
runs `oc-box web`.

**Workspaces created with `--podman-arg`.** oc-box cannot fully check what custom
Podman arguments give a workspace. Studio and the terminal still offer host file
opening there, with a caution. For the strict behaviour, save
`--host-file-open-podman-args off`; it applies at once to a running client.
Turning it back on applies the next time the client or `oc-box web` starts.

**What is checked before every host open.** A staged copy must not be reachable
from any container. oc-box checks the configured mounts and also asks what each
running container really has mounted, so a bind mount that was redirected after
a restart is found. Opening is refused if the staging folder is mounted, if a
container was given its own overlay `upperdir` inside a folder a container can
write, or if a container has an overlay (`:O`) mount whose folders Podman does
not report, as happens with `fuse-overlayfs`. By default, an overlay whose lower
folder was redirected and then put back is not found. Access granted other than by a mount, such as `--privileged`,
`--pid=host`, a control socket or a desktop settings folder, can still let a
program in a workspace change what your desktop opens.

**The strict mount check** (`--host-file-open-strict on`, off by default). What a
running container reports is its own view, and a deliberately hostile container
can narrow it (for example with `chroot`) to hide a redirected mount. With the
strict check, oc-box also refuses while any running container mounts a folder
from inside a folder that a container can write, such as database data kept in a
project or a project subfolder mounted a second time. It also covers overlay
lower folders. It judges by the containers that exist at that moment, so it
cannot account for one that redirected a folder and was then removed. Turning it
on applies to a running client at once; turning it off applies the next time the client or
`oc-box web` starts.

`--project` and `--workspace` are mutually exclusive. With no change option this
is read-only. The independent settings accept `on`/`off` except `--startup-logo`:

| Setting | Default when no choice is saved |
| --- | --- |
| `--host-drop` | `on`: pathname/file-drop imports on supported clients |
| `--host-clipboard` | `off`: no clipboard shortcut |
| `--host-clipboard-symlinks` | `on`: follow ordinary links for clipboard file imports |
| `--host-file-open` | Follow the verified installation policy for host file opening |
| `--host-file-open-podman-args` | `on`: offer host file opening in workspaces created with `--podman-arg` |
| `--host-file-open-strict` | `off`: do not refuse mounts only because a container could have redirected them |
| `--image-preview` | `off`: no launcher image-preview override; keep native settings |
| `--live-history-sync` | `on`: run paced background history sync during owning V2 launches |
| `--live-history-sync-sidebar` | `on`: show live history sync status in the right sidebar when live sync is enabled |
| `--features-sidebar` | `on`: show active oc-box features in the right sidebar on native V2 TUI clients |
| `--factory` | `on`: offer `/factory` on launches that start the workspace |
| `--factory-alerts` | `on`: [alert](#factory--alerts) when a Factory run needs you; applies at once |
| `--factory-local-limits N\|off` | `1`: usual [Factory limits](#--factory-local-limits-noff) also for models on this computer |
| `--startup-logo ascii\|graphics` | `graphics`: cube PNG where supported; otherwise `[/]` |

The symlink preference can be saved independently, even while clipboard
importing is off; it takes effect on a later enabled client. The strict symlink
choice remains saved when clipboard importing is later disabled, so re-enabling
does not silently restore link following.
This command also works without a TTY. It does not discover desktop helpers or
read the clipboard, even when saving an enable choice. Host opening resolves
the current launch flag first, then the saved workspace choice, then the
installation policy. The preference reports the requested policy, not whether
the current TUI supports it. An image-preview preference applies only on the next
owning native V2 start/reset; additional clients inherit their running owner's
setting, not a preference changed after that owner started. A live history sync
preference applies on the next owning native V2 `start`, `reset`, or `web`
launch; setting it to `off` disables paced background syncing while the session
is open, without disabling authoritative Quit history synchronization. The
`--live-history-sync-sidebar` preference can be saved independently, even while
live history sync is off; it stays saved if live history sync is toggled off and
back on, and activates only when live history sync is enabled on an owning
native V2 TUI launch.
JSON output includes the effective `host_clipboard` and
`host_clipboard_symlinks` booleans. It includes `host_file_open`,
`image_preview`, `live_history_sync`, `live_history_sync_sidebar`,
`features_sidebar` and `startup_logo` only when explicitly saved; absence means use their default
rules. `source` still describes the preference file, not each field. Use
`--table` to see the choices and which are saved, default, or inherited.
These are requests for future clients, not a live availability check. The
presentation does not save a preference by itself.

Corrupt, unsafe or mismatched preferences refuse rather than silently granting
access. Changes apply to future clients only. Preferences survive ordinary
stop/start and reset in a private host `ui-preferences.json` beside workspace metadata,
with an independent lock so an active owning launcher need not exit.
Only policy booleans, the startup logo choice and Studio display choices are
saved, never clipboard contents or a helper path.
They are not native CLI settings, credential policy or archived authority:
backup/restore into a fresh workspace does not reactivate these host preferences.
The new workspace uses the defaults above until explicitly changed.

### stop

Stop a registered container without deleting the project, container OS, private
home, session IDs, or metadata. Already stopped or missing containers need no
start. This command can run from a second host terminal while OpenCode is active.
Its processes stop, and the active client may disconnect or report tool errors.
Exit that launcher before starting another instance or resetting the workspace.
Use `sync` afterward if a final history export was missed.

Podman can be left unable to use a container whose start or removal was cut off.
oc-box therefore lets that one step finish before Ctrl-C or a closed terminal
takes effect, for up to a minute if Podman hangs. It prints one line saying so,
and pressing Ctrl-C again does not cut the step off sooner. Should a start be cut off
anyway, Podman reports the container as `initialized`: `stop`, `sync`, `purge`,
`terminal` and the next start stop it and carry on, keeping the container. A
removal cut off anyway leaves it `removing`; oc-box does not repeat the removal
itself but prints the `podman rm --force` command that finishes it.

A runtime-guarded workspace holds Ctrl-C and a closed terminal from just before
its `start` until that start has been verified, including the start made by
`sync --persisted`, recovery and guarded purge. Cut off there, the transition
would stay uncertain and the workspace could not be started again. This does not
repair a transition that is already uncertain. On a guarded workspace only
`stop` clears an `initialized` container, because guarded startup requires a
stopped one, and oc-box never prints `podman rm --force` for it. The removal
steps of guarded `purge` and `purge --discard-guarded` are not yet protected:
do not interrupt them.

Package installation inside a new or recreated container can be interrupted
with Ctrl-C. The next start or `sync` repairs what that usually leaves in the
package manager and finishes installing. This covers Ubuntu, Debian, openSUSE
and Arch; interrupted installations on Fedora and Alpine have not been tested.
Run that first; `reset` is still needed in two cases. On openSUSE and Arch a
package's own setup script that was cut off may not run again: if the container
misbehaves after the repair, `reset` rebuilds it. On Arch, a kill while core
libraries are being upgraded can leave the container unable to run any command,
which only `reset` fixes. Until the installation has finished, plain `purge` of a
host-linked workspace refuses and says to run `sync`. A standalone workspace has
no such check: `purge` removes it, conversations included.

For V2, this command records stop intent before waiting for a private transition
lock (up to 45 seconds). On a very slow machine, a start that `sync --persisted`,
recovery or guarded startup is still making can hold the lock longer; `stop` then
returns nonzero, so run it again after that command ends. A same-version owning
launcher suppresses automatic post-stop history recovery rather than undoing the
successful stop. A start whose
engine outcome could not be verified leaves a private uncertainty fence: stop is
still attempted, but no successful-stop message is printed and the command returns
nonzero. Do not delete control files to bypass that refusal; verify the host state
before repairing the control condition. Older launchers or direct Podman commands
do not participate in this coordination protocol. V1 stop behavior is unchanged.

Stopping the container also fails Factory runs that are working or waiting for
your approval or answer. Factory changes already waiting to be applied, and those
of runs whose checks failed, are kept, as is the earlier result of a fix round,
move or verification that was running. The Factory coordinator ends, and with it
the plans, notes, findings and check output it held, and the offer of another
round.

```sh
oc-box stop --project ~/devel/demo
```

### share

**Experimental, V2 only:** temporarily give a running workspace live read access
to a specific host file or folder through native OpenCode tools. Run this from
a second **host** terminal. No container recreation, filesystem mount, host
listener, project staging copy, or saved MCP/configuration entry is needed.
It does not start a workspace, unlock the vault, or refresh credentials.
Put `share` first, then its path and workspace selector.

```sh
oc-box share ~/Pictures/Screenshots --project ~/devel/demo
oc-box share ~/Pictures/example.png --workspace 0123456789abcdef0123456789abcdef
```

The host prints the selected path and a security warning. Type `share` to
confirm. For explicitly authorized noninteractive use, `--acknowledge-risk`
replaces that confirmation, **not** the warning. There is no blanket `--yes`.
Choose the narrowest folder or single file needed; hidden files and newly added
files in a shared folder are included. Sharing the whole home, broad system
directories, kernel/device/runtime paths, oc-box application/state/vault paths,
host OpenCode config/data, SSH keys, or GnuPG directories is refused.

Keep the command open while using the share. It prints a unique MCP server name
such as `oc_box_share_<random-id>`. Ask OpenCode to use that server's
`list_directory`, `read_file`, or `read_image` tools. Paths are relative to the
selected root; `.` means the root, including a single shared file. Text reads
require UTF-8 and are limited to 1 MiB. Image reads return PNG/JPEG/GIF/WebP image
content, limited to 8 MiB. Directory listings include at most 1000 entries;
larger directories require a narrower selection. Symlinks, hard-linked files,
special files, parent traversal and nested mounts are not followed. Directory
sharing requires Linux `openat2` support (kernel 5.6 or newer, subject to host
policy); unsupported resolution fails closed.

Reads see current file contents and additions/deletions in the selected folder,
including atomic replacement of its children. Replacing, moving, or removing
the **selected root itself** requires sharing it again explicitly. Reads are not
an atomic folder snapshot; a changing file can be refused for retry. This is
tool access, **not** a normal container path: shell commands and native file
tools cannot use it as a mount. No write, command-execution or clipboard tool is
provided, and existing native permissions are not changed.

Ctrl-C closes sharing and removes its native client-MCP tools. A workspace stop,
service disconnect or reload ends the connection; no automatic reconnect or
regrant occurs. The command holds an explicit client lease, so the owner waits
for it before normal synchronization/stop. Close the sharing command when done
or use the normal explicit `oc-box stop`. Separate shares can run in separate
host terminals. Existing containers need no preparation or reset.

**Disclosure warning:** read-only does not mean confidential. OpenCode can send
shared contents to a model provider and retain them in transcripts, logs,
backups or other copies. Closing sharing prevents further broker reads; it
cannot recall already-read data or erase copies. Other sessions at the same
workspace location can use the tools; this is not a per-session boundary.
Treat shared filenames, text and images as untrusted input, including possible
prompt injection. The host command warns even when native Build permissions
would otherwise auto-allow a tool call. Never share credentials or private data
on the assumption that an additional native prompt will appear.

This uses OpenCode's experimental client-MCP WebSocket API. An unsupported
native version refuses sharing without editing configuration. It is not a
promise of compatibility with every V2 version or an accepted live host pass;
see the focused validation requirements in `docs/testing.md`.

### attach

**Experimental, host-only, OpenCode V2:** disclose one host image
to an explicitly selected native session in an already running workspace.
`--session` is required in both modes. The session must belong to the workspace's
exact native project directory; observed archived targets or staged native
reverts are refused. This command never starts a workspace, refreshes auth/config,
unlocks the vault, or selects a session automatically. Put `attach` first.
The native API has no atomic precondition for this check: a revert staged between
the final target check and prompt admission can still be committed by native
OpenCode. Do not stage/revise a revert concurrently with direct attachment.

The ordinary native TUI runs inside the container and cannot directly resolve an
outside host path. This `attach` command is not a transparent interceptor: choose
the broker workflow below, or issue a direct host command. The separate
`--host-drop` TUI launch option has a different host-input authorization model;
it does not weaken this broker's per-file confirmation. Neither workflow modifies
mainline OpenCode or relocates its container plugins.

For repeated screenshots, start a foreground broker once in a second **host
terminal**, using the ID of the intended native conversation:

```sh
oc-box attach --broker --session ses_example --project ~/devel/demo
```

Keep that terminal open. In the OpenCode conversation, drop/paste the screenshot
**path** and explicitly ask it to use the printed MCP server's `request_image`
tool, followed by `read_attachment(id)`. For example, ask: “Use request_image for
/tmp/Spectacle.example/Screenshot.png, then read_attachment with the returned ID
and examine the screenshot.” The host terminal shows each proposed file and its
disclosure warning. Independently type `attach` there to authorize **each file**;
an agent's request, native permission approval, earlier approval or pasted path
is never host consent.
Stable V2 broker clients are eligible without a patch list. The launcher
verifies the existing private owner's identity and a native ClientMCP
initialization and tool catalog before it enables the broker. Failed
verification or an unexpected disconnect returns a fixed error.

`request_image` captures an approved image and returns only an opaque expiring
ID. `read_attachment(id)` returns that captured image at most once, to the same
native caller session verified through native `_meta` context. It does not reopen
the host path. Wrong-session, missing-context, expired and reused requests refuse.
The broker exposes no `list_directory`, text-read, live-read or clipboard tool.
Unlike `share`, it grants no continuing access to a folder or file. Broker mode
forbids a positional PATH, `--text`, `--send` and `--acknowledge-risk`; it always
requires independent typed host approval.

Alternatively, append one native image **user message** directly from a host
terminal:

```sh
oc-box attach /tmp/Spectacle.example/Screenshot.png \
  --session ses_example --project ~/devel/demo
oc-box attach /tmp/Spectacle.example/Screenshot.png \
  --session ses_example --project ~/devel/demo \
  --text 'Explain this screenshot.' --send
```

Read the warning and type `attach`, or use `--acknowledge-risk` for explicitly
authorized noninteractive direct use. Without `--text`, the message text is
`Please examine this host image.` This is a queued native user message, **not a
draft attachment chip**. Without `--send`, oc-box requests native `resume: false`;
with `--send`, it requests queueing plus `resume: true`. An already active native
execution may consume queued input even without `--send`: neither mode promises
that inference stays stopped. Direct mode requires PATH.
Direct mode is restricted to releases with verified queue behavior:
2.2.6, 2.2.7, 2.3.0, 2.3.2, 2.4.0, and 2.4.1 are accepted directly. On another
stable 2.x release it first tests that behavior with a temporary isolated server
inside the container; if the test fails, it refuses before selecting a file and
recommends broker mode. If native admission
cannot be confirmed, inspect the target session before retrying; oc-box
does not retry the operation.

Both modes capture a single regular, single-link PNG/JPEG/GIF/WebP image of at
most 8 MiB using the sharing path/content guards. Folders, symlinks, special
files, protected host/application/credential paths and unsafe source changes are
refused. No project staging file, mount, host listener, saved MCP configuration
or container recreation is introduced. oc-box does not forward the host path or
image bytes in native argv, or record them in its activity journal or project
files. A path you paste into OpenCode or submit as a tool argument is itself
disclosed to native history/provider processing.

The foreground broker holds an explicit existing-workspace client lease. Ctrl-C,
workspace stop, disconnect or native reload ends that connection and further
retrieval; no reconnect or regrant is automatic. Exit the broker when done so
normal owner synchronization/stop can proceed. A new broker needs fresh consent.

**Disclosure persists:** native OpenCode may normalize/store the image and send
it to a model provider; transcripts, logs, backups and agent-created copies can
retain it. Grant expiry, one-use delivery and broker shutdown cannot recall data
already disclosed. Images and pasted paths are untrusted input, not a guarantee
against prompt injection. These experimental workflows have separate validation
requirements in `docs/testing.md`; earlier `share` host acceptance does not accept
this attachment feature.

### sync

Ordinary `sync` refreshes host conversation archives without opening the TUI.
It requires an existing workspace and an intact project directory. It starts or
recreates the container if needed, prepares its runtime/configuration,
discovers saved sessions, exports them, and imports separate namespaced
archive copies into the host database. It stops the container afterward, even
if it had been running.

On OpenCode 2.x, `sync` copies everything that finished, even when the workspace
was cut off by `oc-box stop`, a crash or a host restart. No other `oc-box` can be
using the workspace at that point, so a container still left running is stopped
before it is read rather than after. A reply, tool call, `!` command or
compaction that was still in progress can then never finish: it is left out of
the host copy, counted in the result, and stays in the workspace. Messages still
waiting to be sent are not part of the conversation and also stay there. Once you
continue the conversation, the next sync updates the host copy.

When recreating a missing container for a registered workspace, `sync` can save
and apply `--cpus`, `--memory`, and `--pids-limit` overrides. It refuses explicit
limit changes if an owned container already exists, even when stopped; use
`reset` for that case.

Session data read from a container is held in host memory and limited: at most
512 MiB per session export, less on hosts short of free memory, and 16 MiB per
session listing. oc-box copies nothing from a reply past these limits. A session
whose export is too large is skipped and named by ID: its last host copy is
kept, every other session still synchronizes, and the command reports a
failure. It stays in the workspace, so a plain `purge` refuses while it cannot
be copied. Freeing host memory can raise a lowered limit for the next sync; an
encrypted `oc-box backup` keeps the conversation at any size. A session listing
past its limit stops the whole sync.

Ordinary manual `sync` retains runtime preparation and native service startup,
including configured integrations and native scheduling behavior. It is not the
isolated, non-executing post-stop reader used by automatic timeout recovery.
Both use the same checked `sync_sessions` archival implementation; automatic
recovery does not recursively launch this command or repeat its preparation.

Use `oc-box sync --persisted` for one guarded archival attempt on an existing,
verified stopped workspace. This uses the isolated Reader and the same
source/destination checks as post-stop recovery. It temporarily starts only
the original safe passive container by immutable ID and verifies it stopped
again. It never recreates resources, prepares runtime/configuration, refreshes
credentials, replays a normal launch, or starts an owner. Matching supported
native versions, the verified passive entrypoint, standard mounts and clear
stop/transition state are required; a legacy PATH-relative entrypoint cannot
be restarted by this mode. A refusal does not fall back to ordinary `sync`.
This mode does not finish earlier interrupted work. It leaves unfinished entries
out in the same way as ordinary `sync`. Use encrypted workspace backup to
preserve pending private state.

On V2, sync copies the project's main conversations, including archived and
forked ones. Conversations that subagents ran are not copied: what a subagent
reported back is part of the main conversation. When the project folder is a git
repository, a main conversation is copied from any folder of that repository, so
one that moved to a subfolder or a worktree stays covered, even after the
worktree is removed. Otherwise only conversations in the project folder itself
are found. If OpenCode's project list cannot be read, sync stops with an error
rather than leave moved conversations out. Separate conversations are never merged. Automatic resume still
selects a top-level conversation in the project folder. A successful complete
inventory removes missing/deleted or moved-away sources from active export
tracking while retaining their last private and host archives. An unavailable or
invalid inventory is an error, never evidence of deletion. Subagent copies made
by earlier versions stay on the host and are no longer updated. Guarded
`purge --discard-guarded` still copies every conversation, subagents included,
and refuses while one is outside the project folder.

V2 archives remain independent top-level host conversations. Parent and fork
provenance is retained in versioned `info.metadata["oc-box.archive"]` annotations,
with workspace-namespaced session and fork-boundary message IDs. These annotations
are informational, not authority to restore permissions, select projects, or
delete conversations. Other metadata is preserved; an existing value at this
reserved key is retained under the annotation's `sourceMetadata` field. Native
parent links, fork state, permissions, and revert controls are not reactivated.
Replacing an archive refuses observed native host child links, because native
deletion would recursively remove those conversations. Only that archive is left
as it was; the other sessions still synchronize, and the command names it, so you
can remove those child conversations on the host and sync again. Successful V2 imports are
re-exported to verify transcript and metadata before marking them synchronized.

A host conversation that `oc-box` has no verified record of, because the record
was lost or a write was cut off, is replaced only if nothing in it would be lost:
its title starts with `[oc-box ` and every message in it is also in the workspace
copy. Otherwise, for example when it was continued on the host, it is left as it
is, the other sessions still synchronize and the command names it. To keep its
messages, first save them on the host with
`opencode session export ID > ID.json` (OpenCode 1.x: `opencode export ID >
ID.json`), then delete it with `opencode session delete ID` and sync again. A
conversation that
cannot be checked is left the same way: sync again, and if it keeps failing, look
at it on the host and delete it there if you do not need it. While `oc-box` is
recovering after a disconnect, a copy that cannot be checked stops that pass.
Background sync never replaces such a
copy; the sync at exit decides. On OpenCode 1.x, if the host copy could not
be read, new messages may already have been added to it; its old title and text
are kept.

A conversation `oc-box` did record is left alone too once its host copy holds a
message written on the host, for example because you continued it there. Sync
and background sync keep the copy, sync names it, and it stops following the
workspace until you save it if you need it, delete it and sync again. Until then
`purge` without `--delete-sessions`, `--all` or `--discard-unsynced` refuses,
since it would discard what the workspace added. Messages
you remove in the workspace are still removed from the copy. Other changes made
on the host, such as a new title, are overwritten. `purge --delete-sessions` and `--all` keep a continued copy too.

Treat generated host conversations as archive mirrors, not bidirectional working
copies. Do not edit them or create native children while sync runs: the child
preflight and replacement are not an atomic transaction with unrelated host clients.

An active oc-box launcher holds a workspace lock, so exit it before ordinary `sync`.
Use this after an OpenCode crash, missed exit-time sync, or host restart.
Sync failure preserves container data; retry after resolving the error.

At exit, an OpenCode 2.x window first waits for OpenCode to settle, using a
read-only helper. When oc-box cannot confirm that this helper closed cleanly,
for example after `oc-box stop` from another terminal, Ctrl-C on a slow host or
a very slow exit, the window may say `History not synced: oc-box could not
confirm that the read-only helper waiting for OpenCode closed cleanly.` The sync
at exit did not run, so it wrote nothing to the host: run `oc-box sync`. Background history sync may have copied some messages earlier. `History
sync cleanup could not be verified` is different: other cleanup is in doubt, so
inspect the workspace on the host before retrying.

For a quiet native 2.3.0 source, manual sync can reuse one private, unregistered
source runtime for the pass instead of starting one for every export. Read-only
preflight excludes durable jobs of every status, schedules, queued input and
execution claims; execution-denial configuration and fresh discovery roots
prevent integrations from being used by this optimization. Known pre-start
incompatibilities keep the existing slower per-session path. Unsafe stores,
unexpected startup/activity or unverified cleanup remain failures, not permission
to replay an uncertain pass. The optimized source has a ten-minute active-lease
budget with separate bounded startup/cleanup; verified per-session progress is
retained if a later operation fails.

On canonical stable OpenCode 2.x (`>= 2.4.0`), the reusable source requires a
previously ready workspace whose original container was positively observed
stopped before this invocation started it. The launcher binds the same immutable
container ID and local engine before startup and keeps that binding through
preparation, every source read and final stop verification. The lease checks the
exact native process and verifies the closed-world SQLite schema and startup
capabilities (audited table inventory, virtual/shadow table rejection, migration
journal structure, `space` epoch and `blob_v2` safety, audited `artifact`,
`codemode_repl_*` and `tool_state`/`tool_blob` schemas, `blobs/` integrity, and
absence of persisted push,
workspace, video, machine, scheduler, job, inbox, or active execution state).
Every active non-global project's canonical checkout must be the existing
verified project bind, so native startup cannot sweep an unrelated checkout.

A store that does not pass those checks, for example because it holds queued or
scheduled work, is read from a private copy instead. A native server is never
started on it. The copy is made inside the container, with queued, scheduled and
background work, push, video, remote workspace and machine records, execution
claims and stored credentials removed. The same denying policy applies to it, and
it is deleted afterward. If the process reading it is killed, the next history
read in that workspace deletes what it left. The workspace's own database is only
read. `sync` says
when it does this and why. It needs free space for a copy of the database. If the
space is missing, or native OpenCode cannot open the copy either, the command
fails and reports the reason. Some refusals are not about what the database
holds and are never answered with a copy: files in the workspace's
`/etc/opencode` (remove them and sync again), a database file with unsafe
ownership or permissions, and an OpenCode runtime that does not match the
workspace. A missing database keeps the previous ordinary
path. Runtime-guarded workspaces do not use this source. This does not bypass
ordinary preparation for `sync` without `--persisted`. The separate in-volume
scratch and bound-overlap paths remain restricted to verified stock 2.4.0 and
2.4.1.

This optimization does not apply to existing owners or post-stop recovery
readers, and does not change their readiness/stop guarantees. Destination
replacement, child guards and fresh-native verification remain serialized and
unchanged. No metadata timestamp shortcut or parallel database mutation is used.
Overall success is announced only after the private source lease closes cleanly.

The [final history result](#lifecycle-output) distinguishes partial or
unverified work from success. Detailed sync diagnostics use aggregate session,
exported, unchanged, updated and pending counts, elapsed time, phase timings and a fixed source
mode (`post-stop-reader`, `private-endpoint` or `standalone`), not session IDs,
titles, commands/argv, environment values, native errors or model values.
Repeated passes still check every source transcript. A matching checkpoint
avoids destination work and does not rewrite a byte-identical verified private
copy; a missing or corrupted private copy is repaired. A pending manual sync
reports newly verified, already checkpointed and pending counts separately.
To inspect previously recorded aggregate results without starting another pass,
use `oc-box logs --project ~/devel/demo --level debug --limit 40`.

V2 exports are checked against the paginated projected transcript. While the
workspace is still running, for example during an exit-time or live sync, an
unfinished tail assistant, running user shell/compaction, or changing transcript
leaves that session pending, while other sessions can still synchronize. Once
`sync` has verified that the workspace is stopped, such entries are omitted
instead, and the omitted count is annotated on the archive. `oc-box sync
--repair-interrupted` remains available for finishing interrupted subagent runs.

In an inactive session, an unfinished assistant followed by settled messages is
superseded: sync mirrors native's export and annotates the omitted count. The
exception is refused while that session is active. See the Sessions and recovery section.
Automatic recovery after an exit that went wrong reports unfinished work as
pending; run `sync` yourself to copy what did finish.
History archives are not full backups of pending input, execution state, or
persistent shell terminals; use encrypted workspace backup for full private state.

```sh
oc-box sync --project ~/devel/demo
oc-box sync --workspace WORKSPACE_ID
oc-box sync --persisted --project ~/devel/demo
```

### Guided repair of an interrupted subagent

Run `oc-box sync --repair-interrupted` from an interactive host terminal for a
registered OpenCode **2.x** workspace on local Podman, including existing
workspaces with saved `--device` mappings (such as `/dev/kvm:rw`) or custom
`--podman-arg` options (runtime-guarded and legacy-conversion workspaces remain
excluded). The guide checks database and API capabilities rather than pinning a
single patch release, and accepts only the usual workspace selectors. It never
starts or prepares the workspace, refreshes configuration or credentials,
unlocks the vault, scans full history, or touches host archives.

```sh
oc-box sync --repair-interrupted --project ~/devel/demo
```

While the workspace has a verified private owner running, the guide attaches to
that owner to review interrupted subagent sessions:

* The guide uses capability-checked job and session metadata and a targeted
  checked export to verify eligible candidates with exactly one saved subagent
  job still marked running. Each child session must have an unfinished assistant
  tail and be a direct leaf child of an editable root at the exact internal
  workspace directory. The guide refuses activity in the child or parent, queued
  input, further descendants, revert state, shell work or compaction.
* Other conversations may keep working while the guide checks. Each step on a
  listed session requires only that session to stay unchanged while it is read,
  and a refused check gives the reason. Sessions that OpenCode still counts as
  running are skipped, even when they are only waiting for a model reply. The
  guide lists the top-level conversations of skipped subagents with a
  half-written reply by ID and title, and only counts running ones without one
  (waiting for a reply, or between steps). Let them finish or interrupt them,
  then run the command again.
* If the read-only snapshot also sees running `shell` job rows, or `subagent`
  job rows whose session is not running and has no half-written reply, the guide
  prints a note. If they remain after you quit, stop the workspace and run
  `oc-box sync --repair-interrupted --workspace ID` to clear them safely.
* All eligible candidates are listed in a numbered summary table showing the
  child session ID, immediate parent ID, agent name and age. From the
  interactive review prompt, choose how to handle remaining candidates:
  * `guide <N>` (or enter a child session ID directly, or `guide` when only one
    candidate is present): confirm the exact child in the terminal to open its
    parent conversation through the local native browser flow while preserving
    the child transcript. In the parent, run the scoped native Full Code Mode
    interrupt shown by the guide, then use native `subagent` with the exact
    child session ID and agent shown so the request goes to the same child.
    Review and submit these actions yourself; the guide does not change
    configuration, schedule actions, or submit prompts. If Full Code Mode is
    unavailable, enable it for this workspace yourself only with explicit
    approval and restore the previous setting afterward. After your actions,
    the guide checks that the original assistant reply is present and complete,
    that the child is idle with no remaining jobs, execution claims or inbox
    items, and that a fresh checked export succeeds.
  * `discard <all|N|N,M,...>`: select all remaining candidates, one candidate
    number, or a comma-separated list of candidate numbers to permanently delete
    those stalled leaf child subagent sessions and their orphaned running jobs
    through OpenCode's native API while leaving all parent conversations
    intact. The guide lists every selected child session ID, explains the
    deletion, and requires a fresh typed confirmation (`discard N`). Before
    deleting each confirmed child, the guide rechecks the owner lease, idle
    state, leaf status (zero descendant sessions), unfinished assistant tail
    and exact running job; after native deletion, it verifies HTTP 404 and
    confirms the session and its job are absent from the database. Any refusal
    or uncertainty stops the pass without continuing to remaining sessions.
  * `quit` or Enter: exit the review without modifying remaining candidates.

While the workspace container is positively verified **stopped** (with its
registered mounts, private home volume ownership and stop state verified, and no
controller running), the guide inspects the workspace SQLite database read-only
inside `podman unshare` for orphaned background `job` rows still marked
`running`:

* Older OpenCode 2.x databases without a `job` table report that no persistent
  job table is used and make no changes. Incompatible schemas or symlinked
  database paths fail closed.
* Eligible orphaned rows are running `shell` rows (no shell process can survive
  container stop) and running `subagent` rows whose child session is missing or
  has no half-written reply. The table shows the latter as `no partial reply`:
  the subagent finished, or was cut off before or between replies. Clearing
  removes only the job row, not the conversation. Running `subagent` rows whose
  child still has an unfinished assistant tail are counted separately and left
  for the live `guide`/`discard` review after starting the workspace.
* Eligible rows are shown in a numbered table (`#`, `Kind`, `Job ID`,
  `Session`, `State`, `Age`). Choose `clear <all|N|N,M,...>` or `quit` (or
  Enter). Clearing requires a fresh typed confirmation (`clear N`), re-verifies
  the stopped container, mounts, volume, registration and stop state under the
  workspace lock, and removes only the confirmed `running` rows from `job`.
  User conversations, messages and parts remain intact.

* Changed or uncertain state leaves the repair pending; the guide never replays
  actions automatically. It exits `0` when no eligible candidates remain (or
  none exist) and `1` when any candidate remains pending, cancelled or
  unverified.

After a live repair, wait for the guide to close its browser relay and release
its client lease before using normal Quit in the owner. The normal owner exit
handles archival. The guide shows a command for one ordinary `oc-box sync` if
exit-time sync does not finish. Run it only after the owner has exited.

### web — Studio browser interface

`oc-box web` opens **oc-box Studio** for a workspace. If the workspace's
OpenCode 2.x owner is already running (for example from `oc-box` in another
terminal), `oc-box web` attaches directly to that running workspace session
using a counted client lease without acquiring the lifecycle lock, unlocking
the vault, refreshing credentials, or stopping the owner. Otherwise it performs
a normal V2 startup (creating a new workspace if unregistered, unlocking the
vault unless `--no-vault` is given, and starting a foreground V2 owner) and
serves Studio against it. Requires OpenCode 2.x (the host's, or a standalone
workspace's pinned release); 1.x has no web command through this launcher.

```sh
oc-box --project ~/devel/demo
# While it runs, attach Studio from another host terminal:
oc-box web --project ~/devel/demo
oc-box web --project ~/devel/demo --session SESSION_ID
oc-box terminal --project ~/devel/demo
```

Studio binds two isolated host-loopback `.localhost` origins
(`http://manager.<id>.localhost:<port>` and
`http://native.<id>.localhost:<port>`) with a one-use URL-fragment invitation,
non-extractable HMAC-SHA256 subkeys, commit-and-reveal cross-origin iframe
pairing, and strict Content-Security-Policy and Origin checks. No container port
is published, no LAN listener is opened, and native credentials never leave the
host process to browser JavaScript or storage.
Studio refuses to send text or an attached file that contains the workspace's
OpenCode password, token or sign-in cookie; the check does not cover the
**Terminals** view, which is a shell.

In default interactive mode, Studio automatically activates all workspace views
and panels after cryptographic enrollment completes:

- **Chat** for the active session, with full agent/model composer switching.
  When attaching, Studio checks verified open terminal tabs before using a
  remembered session and shows the Sessions rail loading while it checks. Use
  `--session ID` to open a specific active root session. Later tab refreshes
  leave the selected conversation and unsent draft in place. On OpenCode
  releases with native question forms, **Questions** appear above the composer.
  Recent history starts collapsed. Studio can preview PNG links from the active
  container's filesystem and verified private home.
  Choose or type answers, or dismiss the question. Questions answered in the TUI
  also clear from Studio.
  Completed questions and their answers stay visible in the conversation timeline.
  The composer accepts up to 4 attachments per message (PNG, JPEG, GIF or WebP
  images, PDF, or text files), at most 20 MiB each and 25 MiB in total.
  Attachments need the default full mode, not `--read-only` or `--send-only`.
- **Status**, **Sessions** (paginated workspace catalog, favorites, archive,
  unarchive, tree inspection, and session-tree delete with host-TTY
  confirmation; a delete that fails after its request was sent is reported as
  unconfirmed, so check the session list before trying again), **Logs** (private
  activity and preparation rings), and **Storage** (with explicit measurement).
- **Terminals** (persistent native session shell PTY with resize, pop-out,
  docking, detach, and reconnect).
- **Settings** (saves of Studio display choices and future-client workspace
  preferences in `ui-preferences.json`, host logging settings and automatic
  resource ceilings).
- **Factory** (a view next to Chat, with a session open): orchestrator runs.
  With `--ssh` and `--ssh-host` it follows and steers them only. See
  [factory](#factory) and
  [over SSH and from a phone](#factory--over-ssh-and-from-a-phone).

In the **Terminals** view, type as in a terminal: dead keys, input methods and
Alt, Control and Shift combinations work. Paste with `Shift+Insert`,
`Ctrl+Shift+V`, `Ctrl+V` or a middle click, up to 64 KiB. Select with the
mouse (double click a word, triple click a line) and copy with `Ctrl+Shift+C`
or `Ctrl+Insert`; on macOS use `Command+C` and `Command+V`. `Ctrl+C` always
interrupts. A program that has not asked for bracketed paste, as the
container's shell has not, runs each pasted line as it arrives. A very large
paste into a program that stops reading may arrive only in part and close the
terminal: open it again and press `Ctrl+C` before pasting again. The browser
keeps some shortcuts, such as `Ctrl+W`, `Ctrl+T` and `Ctrl+N`, for itself.
While a terminal is attached, closing or reloading the Studio tab asks first:
the one-use link cannot open Studio again. If you do close it, `oc-box
terminal` on the host reaches the same shell while Studio or an `oc-box`
window is still running. The terminal closes after 30 minutes without typing
or pasting; output does not count. Request a terminal attachment to reopen it:
the shell and what it was running are still there. It also closes when Studio
ends or the workspace stops, and Studio itself ends after 12 hours.

Studio does not back up, restore, or remove workspaces; use `oc-box backup`,
`oc-box restore`, and `oc-box purge` on the host. Destructive confirmations stay
on the host controlling terminal and never cross browser DOM or HTTP/WebSocket
payloads.

Optional restriction flags `--read-only` and `--send-only` (mutually exclusive)
limit Studio to read-only browsing or text-Send-only access without composer
setters, terminals, or manager writes. These modes show **Chat** for the
selected session, or only the approved panels when there is no conversation.
They do not embed the OpenCode web app. In these modes Chat shows
only recent messages as plain text, up to 4 KiB each, without files, tool
activity, questions or earlier history, and it does not mark undone messages.
With `--send-only`, Chat refuses to send while an undo is pending in the session,
because sending would permanently discard the undone messages; finish or clear
the undo in OpenCode first, and the draft stays in the box.
`--no-open` prints the
one-use Studio link without launching a host browser, and `--port N` selects the manager
loopback port (`0` by default; with `--ssh`, port N+1 is used too). Press `Ctrl-C` (or `Enter` on an interactive
terminal) to disconnect Studio cleanly.

The one-use link waits about 30 seconds for a browser to connect, or 5 minutes
with `--ssl`, `--ssh` or `--ssh-host`. If none finishes connecting, `oc-box web`
says so on the same terminal and ends with exit status 0; run it again for a new
link.

It also says why if it closes for another reason you did not choose: the
workspace it serves stops, its local web server stops, a `--read-only` or
`--send-only` read review is not approved, Studio has been open for 12 hours, or
it hits an error.

On a slow or busy computer, setting up the link can take too long, and
`oc-box web` says that Podman or the workspace answered too slowly. A browser
may also fail to connect before a 30-second link expires, and the message names
slowness as one possible cause. Run the command again when the computer is less
busy; if it keeps happening on an idle one, the workspace itself may not be
responding.

**Accessing Studio over SSH**

Because Studio binds two loopback origins on `127.0.0.1` (`manager` and
`native`) with exact `Host`/`Origin` port checks, both ports must be forwarded
1:1. Two workflows are supported.

From your local machine (one command, automatic forwarding -- no local Podman
or OpenCode needed):

```sh
# Open or attach to a remote project's Studio in your local browser:
oc-box web --ssh-host user@devbox --project /work/demo

# Attach read-only using an existing remote workspace ID (or ~/.ssh/config alias):
oc-box web --ssh-host devbox --workspace aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --read-only

# Forward both ports automatically without opening a browser, using a custom remote binary:
oc-box web --ssh-host user@devbox --project /work/demo --no-open --remote-oc-box /opt/oc-box/bin/oc-box
```

Local `oc-box` opens one multiplexed SSH session, forwards both exact remote
loopback ports to local `127.0.0.1`, and opens Studio locally once both tunnels
are active. Remote vault unlocks and confirmations remain on that interactive
SSH terminal.

From inside an existing SSH session on the remote host:

```sh
# On the remote host:
oc-box web --ssh --project ~/devel/demo
```

This implies `--no-open`, extends the initial one-use pairing window to 5
minutes, and prints step-by-step local instructions with the exact two-port
`ssh -N -L` command and Studio URL:

```text
SSH ports: manager=41234 native=41235
http://manager.<32-hex>.localhost:41234/studio#<one-use-token>

To open Studio from your local machine:
  1. Run this tunnel in a local terminal (replace <remote-host> with user@host
     or an ~/.ssh/config alias; ssh -N stays silent with no prompt -- leave it open):
       ssh -N -L 127.0.0.1:41234:127.0.0.1:41234 -L 127.0.0.1:41235:127.0.0.1:41235 <remote-host>
  2. Within 5 minutes, paste the full URL above (including #...) into Chromium
     or Brave on that local machine.
  3. When finished, press Enter or Ctrl-C here (and Ctrl-C on the local ssh tunnel).
```

The owner keeps the lifecycle lock and waits for attached terminal/web/TUI
clients before final history sync and container stop. Closing one attached
client does not stop the others. `oc-box stop` from another host terminal stops
the whole workspace and disconnects all clients. Run normal
`oc-box start --project PATH` to join a running web-owned session with the full
TUI. Additional clients accept selectors (and start's `--resume`) only; change
model/session/configuration when no owner is active. The owning foreground
command is needed for web access; closing the browser tab alone does not close
Studio or terminate the owner.

The retired single-origin `/auth/oc-box-sessions` iframe wrapper and `--studio`,
`--attachments`, and `--workspace-layout` flags have been removed. The automated
Studio browser tests run in both Chromium and Firefox.

When the OpenCode 2.x UI of `oc-box start`, `reset` or `web` ends while
conversation turns, background commands or subagents are still running, the
launcher says what is running and asks whether to wait or stop. Pressing Enter
waits until that work has finished; typing `s`, at the question or at any later
point, stops it and syncs history. Work that needs an answer in the closed UI
cannot finish, so stop it. Nothing is asked when nothing is running, and without
a terminal to ask on the launcher stops the work. Closing the terminal window
skips the exit steps, including this question and history synchronization.

`oc-box stop` from another terminal also ends the wait, but it is not the same
as typing `s`: it stops the container at once, as it does while the UI is open.
History is then not synced, and `oc-box sync` alone does not settle work that was
interrupted this way. The conversations stay in the workspace.

Stopping interrupts running turns and cancels background jobs. Their remaining
output is not produced, and `oc-box` does not resume them at the next start.

After the last client exits and any wait or stop above, V2 final sync waits up
to 30 seconds for the same private server's foreground sessions and unconsumed
background jobs to settle.
An idle persistent shell terminal does not block this wait. Timeout or an invalid
activity response refuses live history export. Unless the guarded post-stop path
below completes in full, history remains pending and the command returns nonzero.
Normal cleanup still stops the container, so running work is not promised to
continue. This is bounded checking, not an atomic freeze of every possible
history producer.
With [`--lifecycle-diagnostics`](#launcher-diagnostics), the
`History wait timeout:` diagnostic reports the wait phase (`foreground-query`,
`background-query` or `poll-delay`) and counts from the last complete, validated
activity/job observation. Job counts distinguish
running, completed, error and cancelled entries, with separate allowlisted
shell/subagent/image kind counts; counts above 9999 appear as `9999+`. If no
complete pair was validated, the observation is `unavailable`, not zero. These
are previous observations, not proof of the current state or that a native
request succeeded: a request failure at the deadline also retains the
`activity-timeout` category.
In this diagnostic mode the existing line keeps its format. A separate
`History wait timing:` line is emitted only for `activity-timeout`, not on
normal success:

* `complete-pairs=N` counts all fully validated foreground/background pairs,
  not just quiet or recovery-eligible pairs.
* `foreground-queries=N,total=X.XXXs,max=X.XXXs` and
  `background-queries=N,total=X.XXXs,max=X.XXXs` count and time API attempts,
  including failed and timed-out attempts.
* `last-query=foreground-query` or `background-query` identifies the last API
  attempt. `remaining-at-start=X.XXXs` is the remaining whole live-readiness grace
  when that attempt began, not that query's individual timeout cap.
* `outcome=returned`, `subprocess-timeout` or `failed` describes that attempt.
  `returned` means the transport/API helper returned, not that its inventory
  passed validation.
* `last-complete-age=X.XXXs` is the age of the last fully validated pair.
  Missing last-attempt fields or observation age are `unavailable`; with zero
  query budget, query counts are zero and those fields remain `unavailable`.

Counts are capped at `9999+` and durations at `9999+s`. Query times are wall-clock
measurements around the existing native API helper, including Podman, Python and
native CLI startup and JSON decoding; they are not pure server latency. Late or
partial responses do not manufacture a complete pair. Neither diagnostic emits
session/job identifiers, paths, commands, payloads, native errors, environment
values or credentials. Timing does not track job identity, distinguish live from
durable jobs, or prove that a job is stuck or orphaned. Timing itself adds no
probes or job cleanup and changes neither validation, the 30-second grace,
polling interval, 60-second request cap, recovery guards nor exit policy.

If automatic post-stop recovery is not attempted, diagnostics can explain its
routing guards with fixed categories. For example, `custom-podman-options` means
the container baseline is outside this conservative path; `non-shell-jobs` is the
legacy fixed label for jobs outside that native version's audited snapshot
profile, including image jobs on 2.3.x. `insufficient-shell-observations` or the
2.3.x counterpart `insufficient-job-observations` means fewer than two qualifying
pairs were retained. Stable native 2.3.x uses the guarded retained-subagent
storage profile; unsupported job kinds still refuse automatic recovery. Control-state,
attached-client and
unverified-owner-close refusals are also distinguished. These labels do not waive
any guard or establish that a job completed. Do not clear control markers, remove
job rows or reset a workspace merely to bypass a refusal.

The 30 seconds are oc-box's live-readiness grace, not a native export/import
timeout or a duration limit for the entire synchronization. This grace remains
unchanged. The two paths differ:

* Automatic owner exit waits up to 30 seconds before live export. An eligible
  timeout, or a qualifying live-sync failure on stable 2.3.x or 2.4 and later
  2.x, can then use one guarded post-stop reader attempt. Checked exports, host
  imports and native verification take additional time.
* Explicit `oc-box sync` has no original owner's live-readiness wait. It uses
  the same checked archival implementation, with ordinary manual-sync
  preparation and cleanup.

A later successful manual sync does not prove that earlier running work was safe
to ignore.

Native OpenCode 2.2.6/2.2.7 can retain a cancelled background-shell job after a
location reload, even with no foreground activity. Such a row still blocks the
wait; it is not safe to ignore terminal-status jobs generally because their
completion notices can restart foreground work. A successful later `oc-box sync`
checks native exports without the original owner's activity wait and does not
prove that its retained job disappeared. The native job-cleanup issue is not
repaired by the diagnostic or by the persisted-history snapshot described below.
Native 2.3.0 drains the reload case, but can retain a running shell after its
producer terminates. It can also retain durable running subagent jobs after the
old producer closes, while a new unregistered process reports no foreground
activity. Foreground activity describes that process, not proof that durable
jobs finished. Retained work still blocks the ordinary live wait.

For supported native owners, an eligible live-sync failure can trigger **one
post-stop persisted-history snapshot** automatically:

* Native **2.2.6/2.2.7** retains the original shell-only profile.
* Stable native **2.3.x** also permits retained subagent jobs, including mixtures
  of shell and subagent jobs. Image jobs remain outside this guarded profile.
  Canonical releases such as `2.3.0`, `2.3.1` and `2.3.2` share this contract;
  prereleases, build suffixes, malformed versions and other minor series do not
  inherit it.
  Series membership selects the metadata checks, never bypasses them or certifies
  untested future native behavior. Incompatible schemas and recovery forms refuse.
* Stable native **2.4.x** selects the same shell/subagent recovery, with additional
  checks before native history processing on either store. It requires the
  audited empty `automation` layout and refuses paired-machine, durable video,
  persisted `push:`, or remote `workspace`/`workspace.idle:` state, even if the
  native job list is empty. It also refuses an unverifiable blob store or any
  blob close enough to expiry that the native startup sweep could remove it
  during recovery. Video, image, Code Mode and unknown job kinds remain
  unsupported for this path. The profile is not a per-patch allowlist, but a
  later patch must still pass every live, storage and archive check.
* Stable native **2.5.x** selects the same shell/subagent recovery and 2.4.x
  startup guards, plus closed-world SQLite table/virtual-table/schema checks
  (requiring `blob_v2` with completed cleanup migration and validating `space`,
  `artifact`, and the `codemode_repl_*` tables when present) and exact 2.5
  `session_inbox` schema validation (including valid integer `wake_on_restart`
  flags without resuming or clearing queued rows on unregistered `serve
  --stdio`).
* Stable native **2.6 and later 2.x** releases share one `2.x` profile with the
  same shell/subagent recovery and the 2.5.x checks. This selects the checks; it
  does not certify untested releases. Prereleases, build suffixes and `3.x` do
  not inherit these contracts. OpenCode 2.7.0 adds the `tool_state` and
  `tool_blob` tables, which record the tool definitions a model was offered.
  They are accepted when both have their audited columns, and are not part of
  conversation history. Until `oc-box` knows the tables of a newer release,
  `sync --persisted`, recovery after a disconnect and guarded purge refuse its
  store with `database-schema`, while plain `sync` reads a private copy instead.
  The workspace keeps its history.

Other native integrations retain their independently documented version limits.

The 2.3.x contract recognizes exactly one known scheduler column layout:
2.3.0's `schedule` table or the `automation` replacement in 2.3.1/2.3.2.
Missing, ambiguous, extended or incompatible column layouts refuse; **any** scheduler
row refuses, including paused/terminal/unknown statuses and committed WAL rows.
Native 2.3.0 cannot read an automation-layout store through this path.
Subagent recovery may include a bounded `outstanding` list of known shell or
subagent metadata. Image, Code Mode, nested/unknown forms and invalid bindings
remain unsupported; these references are not completed, acknowledged or resumed.

The original timeout route requires two consecutive complete validated
foreground/background pairs with no foreground activity and at least one job,
all allowed by that storage profile. Native 2.2.6/2.2.7 keeps this rule: foreground
activity still refuses its automatic snapshot route.

On supported 2.3.x and later stable 2.x releases, two consecutive complete
validated pairs with nonempty foreground activity and only supported
shell/subagent jobs can instead request
post-stop archival, including when there are no jobs. A later empty foreground
response resets this foreground-interruption hint; malformed responses or
unsupported job kinds invalidate it. Known non-timeout API errors invalidate
the observation hints; an actual query timeout may retain prior qualifying
pairs, but cannot manufacture another pair. **Neither hint permits live export
or establishes that work finished.**

Supported 2.3.x can also route positively classified transport or unsettled-history
failures during live wait/sync through this same one-shot reader when a safe source
was captured. Stable 2.4 and later releases also retain their unsettled-history route. On
ordinary workspaces with an audited stock Linux x64 OpenCode 2.4.3 or 2.5.0
executable, a confirmed live connection loss during inventory or export after
the quiet check can request the same one-attempt recovery. This does not include
timeouts during host archive writes or verification. Unclassified failures,
including an outer Podman command timeout, do not enable this retry. Explicit
compatibility or Reader refusals and failed/uncertain source cleanup are not
retried automatically; unexpected programming/data-shape errors do not enable
this route. It does not broaden legacy or unsupported-version recovery.

After the owner closes normally and all clients detach, oc-box verifies and stops
the same existing, ready container. If stop intent is unchanged, it starts that
exact container once for an isolated history reader, never a replacement or a
normal owning launch. There is no runtime/configuration/auth refresh, vault unlock,
credential forwarding, controller publication or requested model/tool execution.
This uses the normal checked archival implementation through the fenced reader;
it does **not** recursively invoke ordinary `oc-box sync`, prepare the workspace
again or refresh credentials. The 2.4.3 and 2.5.0 connection-loss routes require the
matching verified executable on both sides, fully initialized databases, and
verified native startup state. Pending migrations, push records, idle workspace
suspension state, an unsafe or missing epoch, an unknown canonical project
directory, or a detected host service can prevent recovery. On the host, other
active oc-box workspaces' private `controller` directories are recognized only
through their verified registrations. These checks are snapshots of native state,
not exclusive locks against other native host processes. Archive operations use a
fresh, verified private host server for each native command, including
independent readback, against the normal host archive database.
On the supported subagent profiles, job metadata is checked before source
or destination native history processing: image/unknown jobs, unknown recovery
forms, legacy background state and incompatible schemas refuse rather than
starting managed job recovery. Retained jobs, execution claims and queued input
are not acknowledged, cleared or replayed.
The transition budget is 35 seconds. It covers the checks before the `start`
and, after a disconnect, the stop before it. The `start` and the check that the
container is running then get up to 20 seconds each of their own, so checks that
used most of the 35 seconds on a slow machine do not cut them off and leave the
[uncertainty fence](#stop) behind a start that worked. A `start` or check that
fails or runs over its own 20 seconds still leaves the fence, and the `start` is
not repeated. The snapshot budget is 180 seconds, except
for automatic recovery on ordinary 2.4 and later 2.x workspaces, which can take
up to 600 seconds for large histories. Each Reader export request, including its
response transfer, has a separate 180-second cap. Cleanup has its own budget.
The container is stopped again before exit. An unresolved host archive write
blocks recovery before it stops or restarts the container for a snapshot.
This is **one automatic attempt only**, not a fast reader followed by a second,
unrestricted manual sync. If the reader refuses or cannot finish, oc-box does
not perform ordinary manual preparation, restart native work or replay requests
to try again. Manual `oc-box sync` guidance remains for incomplete or unsafe
automatic recovery, after resolving its refusal.

The guarded post-stop copy reuses one private, pass-local Python export helper
against the Reader's existing endpoint instead of starting a container/Python
command for each session. It still reads the complete inventory and performs
the same serial projected-history/native-export comparisons for every session,
including unchanged ones. Each request is admitted separately against stop
intent and the remaining snapshot deadline; session IDs are not sent as a bulk
work queue. Pending sessions do not prevent verified progress on their neighbors.
The helper handles one response at a time (at most 512 MiB per session export,
less on hosts short of free memory), never starts a native service, and is reaped before overall sync success. Malformed or
failed transport is not automatically restarted or replayed; data and retry
guidance remain. Destination imports and independent native verification remain
unchanged. Ordinary live/manual sync and V1 retain their existing transports.
Guarded manual sync uses the admitted executable and skips the ordinary
unbound quiet-source optimization for native 2.3.0.

This conservative path requires a passive container entrypoint, no custom Podman
arguments or automatic health/restart/shell-loader hooks, and validated identity/home mounts.
An older entrypoint that looks up `sleep` on `PATH` cannot be used for automatic
post-stop recovery. oc-box does not attempt a restart for that snapshot or
replace the container to change its entrypoint.
It also refuses native scheduler rows (including paused/completed rows), unknown
scheduler schemas, unsafe stores and nonempty system OpenCode configuration.
Read-only executable-version probes must match the captured supported release
on both sides. On runtime-guarded workspaces, the post-stop reader also checks
the captured executable digest and uses the verified descriptor for startup
and each later native helper. Different bytes that still report the same
patch version are refused. Launcher-private guarded checks and helpers use
the system interpreter, not a `python3` from the workspace runtime's `PATH`;
native session tool lookup is unchanged.
The host and container must match the captured exact patch version, not merely
belong to the same minor series. Unsupported versions are warned about before the
owning client opens; they retain normal live sync and manual-sync retry guidance,
not an unsafe recovery fallback.
The existing runtime checks validate the selected contract on each attempt:
recognizing a future stable 2.3 patch does not waive its database or API checks.
Recognized schema/metadata or activity-response incompatibilities also print an
actionable compatibility warning when detected. Check for an oc-box update
first; upgrade OpenCode too if it is older than a supported release. If both are
current, report the fixed refusal category. Do not reset or downgrade workspace
data to bypass a compatibility refusal. A matching schema alone cannot certify
unknown native startup behavior; unrecognized series remain refused.
Column-layout checks cover names, types, non-primary-column requiredness,
primary-key membership and generated-column flags, but do not fingerprint
defaults, triggers, indexes or foreign keys. They cannot detect every
schema-preserving behavioral change.
Source and destination helpers use isolated configuration, execution denials and
disabled scheduling/warming. On stable 2.4 and later 2.x they also disable
machines, background FTS indexing, experimental flag catch-alls
(`experimental.all_flags`), Code Mode REPL, artifacts, console watches, home
memory, and project overlays. Flags alone are insufficient: native automation
rewake and the video/push/workspace/blob startup paths can still act on stored
data. Other failures retain the normal pending-history/manual-sync behavior.
The workspace lock does not coordinate independent OpenCode processes on the
host. The profiles for 2.4 and later refuse a host service registration (even a stale
marker) or an indeterminate registration check before each standalone archive
operation.
It does not read the registration, join or stop a host service. Keep other
OpenCode processes stopped during recovery; the bounded metadata checks cannot
exclude an unmanaged process, another state root, or a later concurrent launch.

Snapshots retain the existing complete-inventory, checked-export, pending-session
and verified-host-import safeguards. Pending sessions do not prevent checked
progress on other sessions; their prior archives/checkpoints remain intact.
If any remain unsettled, `snapshot-incomplete` reports the partial result with
an interruption warning, never an all-history success. Native startup/projection
can maintain its database; this is not a byte-read-only database backup. No native
job is deleted, rewritten or declared completed, and no queued input is
acknowledged.

**A raw client exit of `0` can return CLI status `0` after an eligible live-sync
failure only when the existing guarded reader completes every checked export,
import and native verification, recovery cleanup succeeds, the final stop is
verified, and the foreground-interruption hint was not used.** Saving history
after a foreground-interruption timeout still returns nonzero, even if all
archives were saved and the raw client exited `0`. Archive-sync success is
reported only after clean stops; it is not work-completion success.
The recovery result still states that execution was interrupted and background
completion is unconfirmed: completion notices or final results may be missing.
This policy is the same for owning native TUI and web launches. Actual raw client
failures, including exit `7` or cancellation, are never converted to success.
Unknown raw client status, pending/partial history, any sync/recovery failure or
failed/uncertain cleanup remains nonzero. Guidance to retry `oc-box sync` remains
when automatic archival cannot safely finish, not as the first response to an
eligible live failure. Resolve the refusal before retrying, without resetting
or purging the workspace.

Historical job rows can remain running-looking on the next owner; the same
bounded post-stop path may save another snapshot, but does not make the underlying
native owner healthy. Neither job age nor a terminal-looking status is a recovery
exemption. Recovery evidence and release-validation requirements are documented in the
[test strategy](testing.md#reviewed-focused-recovery-host-acceptance).

`--no-vault` is accepted only when web becomes a new V2 owner; an attached web
client rejects it and never changes the owner's credential snapshot.

### tui — workspace manager dashboard

Open the Textual workspace dashboard, separate from the native OpenCode
conversation TUI launched by `start`. Starting with stable `2.0` and
development `2.1`, dashboard (`tui`) and `vault` dependencies are installed by
default across GitHub (`install.sh` / `install.py`) and PyPI (`pipx` / `uv` /
`pip`) installations; earlier `1.8`/`1.9` releases required explicit opt-in and
older `1.6` has no dashboard. Check `oc-box tui --help` for your installed
build. It requires a regular unprivileged Linux host user and real TTY
input/output. Ordinary CLI commands keep imports lazy and stdlib-only until
needed.

For an existing installation with a launcher release supporting upgrade extras,
request the dependencies through the verified existing owner:

```sh
oc-box upgrade --tui
# Or add both independent extras:
oc-box upgrade --vault --tui
```

This also fixes “Optional TUI dependencies are missing” without rerunning curl.
GitHub installs dependencies privately in an immutable release; verified uv/pipx
owners use their own manager. Omitted extras are not removed, the same release
can gain dependencies, and a repeated satisfied request is a no-op. No workspace
reset, history deletion, credential-policy change, vault initialization/unlock
or dashboard launch occurs. Older launchers must upgrade normally to a supporting
published release first; genuinely pre-channel builds retain the exceptional
[bootstrap route](update-channels.md#bootstrap-and-older-installations).

```sh
oc-box tui
oc-box tui --project ~/devel/demo
oc-box tui --workspace WORKSPACE_ID --read-only
oc-box tui --demo
```

When testing the manager against the **oc-box checkout itself**, run a normal
isolated package, not an editable launcher inside that workspace:

```sh
uv run --no-project --with '.[tui]' python -I -m oc_box tui --project ~/src/oc-box
```

`--with-editable` makes the checkout trusted launcher code. Existing attachment
validation then correctly refuses exposing that launcher through its own project
mount (`trusted-path-exposure`). The isolated package avoids this overlap without
changing the workspace, its owner or the validation guard. `--demo` and isolated
unit tests can still use editable source because they do not attach to that mount.

Initially select one existing project/workspace, or omit selectors for the registered
workspace overview. The header workspace picker permits switching registrations
from every section without connecting to a native source.
Browsing does not create/start a workspace, take lifecycle
ownership, reset, sync, refresh credentials or unlock the vault. `--read-only`
disables native session mutation, backup creation/restore, workspace
removal, live CPU/memory updates and terminal control/input. Explicit backup
inspection remains available.
`--demo` is a
synthetic-only preview with fixed CPU/RAM/storage readings that also permits
execution inside a container: no host services, actual registry/log access or
host/workspace actions. Refreshing demo data does not animate those sample values;
use normal host mode (optionally `--read-only`) for live measurements.

The eight sections are Status, Settings, Sessions, Terminals, Logs, Storage,
Backup/restore and [Factory](#factory). `1`–`8` select
them; `r` refreshes and `q` quits outside a focused embedded terminal. A left
navigation rail is used on wide terminals; below 118 columns or 32 rows it becomes a header
section picker. The header keeps case-insensitive literal
log search available from every section, including while follow is paused; `Ctrl+L`
opens Logs and focuses search. `s` or `F2` navigates to the Settings tab outside
focused text inputs or the native shell. A focused terminal keeps its keys,
including `s`, `F2` and `Ctrl+L`; use `Ctrl-]` to detach its client without ending
the native shell before using dashboard shortcuts.

Nonempty editable search and form inputs have a double-width red `❌` inside the
field's reserved right padding. Both icon cells are clickable.
Click it to clear that field and retain editing focus, without submitting,
connecting or accessing the clipboard. Password and disabled fields are excluded.
Session/log filtering waits for a 120 ms typing pause rather than rebuilding
tables on every key. Input editing remains immediate. Unchanged views skip
rebuilds, and favorites I/O is asynchronous; native discovery remains explicit
and monitoring keeps the selected refresh interval.

The header count says **N log entries** with no search and **N log matches** with
a search, scoped to the selected Logs source. Clearing the search restores the
unfiltered count; it does not delete retained logs. Hover the count for details.
The count follows the current filter even while selected log output is frozen
for copying.

Drag-select visible text throughout the dashboard, including logs, graphs,
terminal output and control labels. Releasing the mouse copies immediately;
dragging a label never activates its control. Graph bars use copyable `█`/`░`
glyphs. Completed text double/triple-clicks and keyboard selection in text fields
also copy (`Ctrl+A`/`Ctrl+Shift+A` select all field text). Refresh, focus,
programmatic selection and container output never
trigger copying. Forwarded `Ctrl+Shift+C` can repeat a copy;
`Ctrl+Shift+Y` copies the whole visible screen. The same shortcuts work in ordinary
dialogs and successful copies show a confirmation. `F1` explains clipboard
shortcuts and terminal paste behavior. Mouse selections copy the visible
viewport, not offscreen history. The Logs RAW view has a separate **Copy all**
action for matching retained entries, within the same clipboard limit.
**Paste copied** (`Ctrl+Shift+Insert`, shortcut only) uses only the last text copied inside the
dashboard and targets the focused text field or connected shell. For the desktop
clipboard, use the host terminal's paste command, commonly `Ctrl+Shift+V` or
`Shift+Insert`. Ordinary shell `Ctrl+C` and `Ctrl+V` remain unchanged. Clipboard
actions cannot weaken read-only mode or start a connection. The dashboard never
journals clipboard text or creates terminal recordings; copies are
bounded to 1 MiB. Terminal pastes retain the 64 KiB UTF-8/framing/queue limit:
size/capacity refusal queues no prefix; transport errors warn that delivery may
be partial and must be inspected before retrying.
Host copying requires terminal OSC 52 support/permission; container-originated
OSC clipboard requests remain blocked. See `docs/tui.md` for clipboard limits.

Status is a card-based Overview: host CPU, RAM, OS-reported Home FS capacity and
running/registered workspace counts, followed by a workspace inventory and
selected-workspace inspector. Wide host cards collapse to a compact resource
panel at narrow widths. The inspector folds below the table on compact layouts
and remains explicitly expandable. Native source context stays distinct from the
selected workspace. Short CPU/RAM histories use fixed 0–100% scales, not
auto-scaled sparklines. Workspace CPU
numbers retain 100% = one core; the meter uses observed CPU quota when known.
Unknown/unlimited capacity and unavailable readings are not shown as fake zeros.
Raw report data and totals are unchanged. **Resource pressure** and full
**Workspace details and mounts** appear in collapsible sections that are open by
default on wide layouts and auto-collapsed on compact layouts. Host readings and
monitoring settings remain available with no current workspace.

For a selected running workspace, **−** / **+** by the CPU, RAM, and PIDs readings
stage changes in half-core, 1 GiB, and 512-task steps, respectively. A bracketed
value shows the staged limit. The CPU, RAM, and PIDs bars use the observed limits;
staged values do not change the bars. An unavailable or unlimited PIDs cap shows
`limit n/a` in the bar.
Select **Apply** next to **Scan sizes** to clear the draft and apply the staged
changes together in the background, without leaving the dashboard.
It is disabled with no changes, in demo or read-only mode, or for an ineligible
workspace. Unknown and unlimited values cannot be adjusted. Changing workspace
or observing a different baseline discards the draft.

Apply uses local rootless Podman and verifies the same running container on
cgroup v2. When the runtime places the process in a verified subgroup of the
Podman scope, monitoring accounts for both levels and live updates require
matching resource limits. A tighter independent subgroup limit can reduce
headroom and make live edits unavailable. Apply does not restart the container
or update saved oc-box settings.
Podman may retain the new limit if that same container is stopped and started;
recreating it uses the saved settings. Lowering memory can interrupt workloads.
A lower PIDs limit must stay above the verified current task count.
If a competing operation or container exit prevents verification after
submission, check the actual limits before trying again. An independent Podman
stop can race with Apply, leaving the same container's settings changed on its
next start even if live verification failed. There is no automatic retry or
rollback.

The workspace table uses only supplied project/state/CPU/RAM data and explicit
private-home scan results. Stopped/unknown readings are not fabricated zeros.
The top **Workspaces** card summarizes pressure for every running workspace,
including unavailable observations. The inventory **Monitor** column and
**Pressure details** cover the same running workspaces. **Resource pressure**
(open by default on wide layouts) shows live and saved limits, headroom,
peaks, denials, policy ceilings, and the last update outcome. Pausing the
dashboard does not pause monitoring. Usage at or above 75% of the applicable
limit is a warning and at or above 90% is critical. Kernel denials, sustained
throttling, and pressure on shared parent limits can also raise the severity.
These display thresholds do not change the triggers for opt-in automatic limit
increases. Disk size scans are still explicit.

**Fix** sits next to **Apply** and is greyed out unless the selected workspace
has a warning or critical pressure reading. Select it to review one proposed
limit increase at a time. Edit the target within the stated bounds to preview the
matching `podman update` or `oc-box reset` command. The displayed command is
for manual use; the dashboard does not execute it through a shell. **Apply**
changes only the chosen limit after rechecking the exact workspace and
container; **Cancel** closes the review. A live
increase needs verified host and parent cgroup headroom and does not change
the saved setting. A permanent increase applies and saves a fixed limit only
on the verified stopped container. Stop the workspace normally first, then
select it and use **Fix** on its retained warning. The review does not start,
stop, or rebuild the workspace. Demo and read-only mode show proposals with
Apply disabled.

The retained-activity card shows existing oc-box journal categories only; it does
not load external logs, inspect agent calls or add GPU/token/cost telemetry.
Storage/Backup use scoped cards while retaining all explicit action reviews.

Status and followed logs share an adjustable **whole-number 1–60 second**
refresh interval, default **1 second**, and an auto-refresh control. Cheap metrics
are batched; slow queries never overlap or queue refreshes, so cadence is
best-effort rather than an exact timing guarantee. Expensive allocated storage
scans remain a separate manual action for the selected workspace. In Status and
Storage, **Scan sizes** shows **Running…** while a scan is in progress. Both
buttons are disabled until it finishes; live metrics and log search remain
available. Native session inventories still require manual Connect/refresh.
An animated indicator and source/stage label remain visible while connecting or
loading an inventory. Connect is disabled until the bounded request finishes;
Cancel or a source change visibly cancels its result without automatically
connecting a replacement. Existing rows remain available during refresh.
Their rows, selection and scroll position are not rebuilt by background status,
log or storage refreshes. Use Connect / refresh (or `r` on an already-connected
Sessions tab) to fetch a new snapshot. Explicit filters/project selection and
session actions can update the displayed rows.

All dashboard settings appear directly in the Settings tab, without an extra window
or duplicate monitoring controls. The categorized inline form covers
Monitoring (auto-refresh/interval), Display
(built-in Textual theme/details), Sessions (scope/text filter only, no automatic
connection), Logs (follow/source/severity/search),
and read-only Safety/terminals (CLI-selected mode). **Reset to defaults** fills
the form with factory dashboard preferences; click Apply to activate them, or
Revert/Escape to discard the reset. Defaults include one-second automatic refresh,
the `oc-box-navy` theme, expanded details, global session scope, followed logs from all
loaded sources, and empty search filters. It never resets containers, history,
favorites, retained logs or the CLI-selected safety mode. Revert/Escape discards edits;
Apply changes only allowlisted dashboard preferences **for this session**, with
no persistence or logging. Search text is never persisted. These preferences cannot
weaken `--read-only`, modify OpenCode `cli.json` or host settings, or change
workspace resources or credentials.

Settings → **Workspace preferences** shows every
[`preferences`](#preferences) setting and [`addon`](#addon) switch for the
workspace selected in the header. **Save preferences** writes only the values you
changed; they apply to future client launches. Unsaved edits stay when you leave
and reopen Settings, and are discarded when you select another workspace. Demo
and read-only views cannot save.

In Settings → **Workspace limits**, select a stopped workspace in the header,
enter any fixed CPU (cores), RAM, task count, or swap-only limit, then choose
**Review limits** and confirm. Blank fields keep their settings; `0` disables
swap. RAM and swap sizes accept units such as `8g` and `512m`. The dashboard
verifies the exact stopped container before saving changes in place. The saved
limits also apply to future recreations. The container stays stopped, and demo
and read-only views cannot save. Temporary live CPU/RAM updates are available
in Status. Storage quotas, resizes, and graphroot/runroot moves remain outside
these controls.

The Monitoring refresh field accepts any whole number from 1 to 60 seconds,
default 1. Invalid or blank entries show inline feedback and apply none of the
pending edits. Reset fills 1; Apply activates it, and Revert discards the draft.
Unapplied monitoring edits do not change the running refresh cadence. Drafts
survive tab switches and background refreshes; resource context updates without
overwriting them. Narrow rounded switches show their ON/OFF state as text and
align with their labels and visible keyboard focus.

The separate **Host logging** card can save the private log directory and the
optional journald mirror without changing session preferences. Demo and
read-only modes cannot save host logging settings. The private file remains
primary, prior data is not moved, and systemd configuration is unchanged. For
rotation, retention and one-off CLI overrides, see
[Dashboard state and activity journal](#dashboard-state-and-activity-journal).

**Logs** offers sortable columns, optional column visibility, row details and
RAW copy of the matching retained snapshot without table formatting. RAW
preserves the safely retained representation, not unvalidated or unredacted input.
An explicit system journal mirror read uses the bounded same-user reader; it
does not enable journald mirroring, merge duplicate private events, or fall back
to a different source. Loading external Podman logs remains separately explicit.

The Sessions tab uses manual Connect/refresh. Host global discovery consumes the
complete paginated native V2 API across projects, children and archived sessions. Host
project views include controller archive associations only where provenance is
verified. Explicit host Connect reuses an already-running host OpenCode service
when `service*.json` is present, and otherwise runs an ephemeral local
`serve --stdio` server with isolated `XDG_STATE_HOME` that is closed and reaped
on Disconnect or dashboard exit (without leaving a persistent host service
running), even when session actions are read-only; visiting the
tab alone does not. Workspace connections lease only an existing ready private
V2 owner, never the host service. The lease is held until Disconnect or dashboard
exit and visibly keeps owner shutdown waiting. Favorites live in private UI
state, not native pins.

Disconnect is adjacent to Connect / refresh in the source toolbar. Moving the
control does not change loading cancellation, native service ownership or lease
release semantics.

Non-destructive dashboard reviews use the Confirm button alone; they do not
require typing `CONFIRM` or `RESTORE`. Typed operation-specific phrases remain
for destructive actions such as deleting a session/archive or removing workspace
storage. Button-only approval still consumes a single-use review and rechecks
the target identity and permissions before dispatch.

Archive/unarchive uses native V2 archive state. Archived V2 roots remain in history
and synchronization inventories but are not selected by automatic workspace resume;
when no unarchived root remains, the next normal start creates a new conversation.
Native deletion is recursive,
requires a selected verified source/store, descendant review and typed `DELETE`,
with a 50-entry cascade review limit in this initial dashboard,
and refuses unknown activity/ownership, active/unconsumed work, and running
persistent terminals anywhere in that cascade (including idle shells).
Exit those shells before deletion; archiving and history-readiness semantics
are unchanged. Host activity
checks are process-local and warn about races with other native clients; this is
not an atomic cross-process transaction. There is no bulk delete or permanent
mirror suppression. Source and host archive copies are independent, and later
normal sync may replace or recreate a managed host copy. Existing V1 launcher
commands remain supported; these new live manager APIs are V2-only.

Failed or refused deletion shows a reason-specific notification and a persistent
notice. These distinguish active work, running shells, managed copies with native
children, stale reviews, unknown ownership, incomplete inventories and read-only
mode. A failure before the delete request is sent is a refusal: nothing was
deleted. Transport/protocol failures after submission leave the outcome
unverified: inspect the source before retrying. A completed deletion followed by
a failed inventory refresh is not reported as though the deletion itself was
refused.

Storage and Backup/restore offer three **separate scopes**: host OpenCode,
selected workspace, and all registered workspaces. Host actions operate only on
individual native session trees; there is no whole-host database wipe or
replacement. All-workspaces is an inventory for choosing one explicit target,
not an unreviewed bulk-delete authority. Size scans are manual and informational.
Removing workspace storage requires a workspace-specific typed review and uses
the normal `purge` validators/lock. It retains host project files, host history
and verified recovery provenance; it never adds `--all` or `--delete-sessions`.
Exit owning clients first. Purge can briefly start the container for final
history synchronization; no forced stop or lock bypass is offered.
A purge refused before anything was removed is reported as refused, with the
workspace kept, and the command's reason is printed in the terminal before you return to
the dashboard. A failure once removal was requested, or an interrupt, is reported
as unverified: inspect the workspace before retrying.

Backup creation, inspection and restore run **inside the dashboard**, using the
same pinned runtime in a separate private child. Enter the archive path; restore
offers an editable, absent destination suggestion. Optional age recipients and
existing identity-file paths are under Advanced. Default password-encrypted
archives already contain an encrypted per-archive identity: no key file needs
copying. The password is not saved and cannot be recovered by oc-box.

Passwords use a custom masked, nonselectable editor feeding the existing child
controlling-TTY reader, not an ordinary Input field. The manager now temporarily
holds secret input in memory; guaranteed erasure, same-user debugger, swap or
recording protection is not promised. Secrets never enter clipboard actions,
widget values/messages, protocol metadata, argv, environment, plaintext files
or journals. Private operations refuse Textual debug, developer tools and
event-file logging. Clipboard/navigation shortcuts are fenced until child exit.
Dashboard backup, inspection and restore also require a verifiable file-based
Linux core-dump policy and a zero soft core-file size limit. Piped, socket
or unverified policies are refused before password input. oc-box does not
change the host's crash policy or fall back to a different prompt.
For password confirmation, click its box or Shift+Tab before typing; queued
first-password text is discarded.

The operation modal shows the actual stage and elapsed time. Full and portable
backup creation shows measured encrypted bytes during streaming, checksumming,
and archive packing. Stages without a measurable total show activity, not an
invented percentage or finish time. Cancel or Ctrl+C requests
normal cleanup and waits for real child exit; no automatic retry runs. A backup
can stop an unowned source before requesting its password, so cancellation can
leave that source stopped. Workspace full/portable `.ocbox` archives retain the
normal CLI contracts below: fresh IDs, no overwrite and stopped restores.
Whole-workspace archives may contain copied config/auth. Ordinary CLI password
prompts remain unchanged; Storage removal retains its separate reviewed
foreground handoff.

Native V2 session-tree history instead uses encrypted `.ocsession` files:
versioned, authenticated age components, at most 50 sessions, 100,000 messages
and 64 MiB encoded history. Select the corresponding verified source in Sessions
before backing up or restoring history. No private workspace is started for this
connection. Workspace and session restores show authenticated **metadata only**
for an additional in-dashboard review. Click the reviewed restore action or
focus it and press Space; Enter cannot approve this next review after password
submission. Session restore assigns fresh session/message IDs, clears
permissions/privileged configuration, and restores native parent links only
within that new tree. It never executes restored work or overwrites old IDs.
Partial failures and cancellation retain observed/attempted IDs for explicit recovery; they
are not atomic restores and trigger no automatic rollback/delete or retry.

The dashboard cannot delete backup files: it cannot guarantee that a path
still names the reviewed file at deletion. To remove an archive, verify it in
your host file manager and delete it there. No tab prunes shared images,
arbitrary caches, global vaults, retired provenance or host databases. Session
search text, backup paths and transcript content are not added to the activity
journal.

The Terminals tab embeds the existing native persistent-session terminal client
through a local PTY and optional `pyte` emulator, not a new container shell. Attachment
validates the selected source's membership; a foreign session/host archive is not
authority for a workspace shell. Create/takeover requires explicit confirmation.
If the running owner has no open session selected, `Connect owner session…`
opens `Choose session…` for that workspace. Select an existing session and
confirm before a terminal attaches.
Closing the dashboard closes its clients/leases only, not the workspace owner or
native persistent PTY. This is not a complete xterm implementation: no mouse,
images, complex-grapheme or extended-keyboard support is promised. Actual embedded
rendering/input/resize/detach acceptance still needs a new clean-host interactive
run. Immediate attachment refusals include fixed categories such as
`workspace-not-running`, `workspace-identity`, `owner-unavailable`,
`session-unavailable` or `client-launch`. They identify the failed stage without
printing native output, credentials or control replies. Compare the ordinary
`oc-box terminal --project PATH` attach-only path for the same running workspace;
do not reset, repair or start a replacement merely to bypass a refusal.

The Logs tab defaults to `log/activity.jsonl` under the configured state root,
with rotations `.1` through `.3`: four files capped at 256 KiB each, private files
0600/log directory 0700. An existing owned, non-group/world-writable state root
can retain its legacy permissions; it is not automatically chmodded.
Readers do not create files. The dashboard shares validated severity and
message formatting with `oc-box logs`, but displays all retained levels,
including `debug`. Generated entries include only fixed categories and
allowlisted metadata. The ordinary log buffer retains up to 2,000 entries,
with up to 1,000 private-journal entries read per refresh. **Load mirror**
explicitly reads a separate snapshot of up to 1,000 current-user system-journal
entries; the mirror does not participate in ordinary follow or the ordinary
buffer's cap. There is no native OpenCode logfile reader.
Podman logs are a separate explicit opt-in for a selected verified owned
container: tail 500 lines, 1 MiB byte cap, 10-second timeout, memory only. Common
credential redaction is best-effort, not proof that arbitrary secrets are absent.
Source filters/follow controls do not disable search. See `docs/tui.md` for
design, installation and safety boundaries. Demo/headless/native offline checks
are not host acceptance.

### factory

Factory runs additional agents for an existing private OpenCode 2.x workspace.
It is opt-in: nothing runs until you ask for it. It is an orchestrator: you state
a goal, a planner splits it into one to six tasks, builder agents work in
parallel, each on its own sandboxed copy of your committed files, and the
combined changes are checked and reviewed. Nothing reaches your project until you
apply it. You can give a result another round: to fix failed checks or
objections, to move it onto a newer commit or to verify it again. None starts
by itself, but while `/factory` is open a program in the workspace can start one
too; see `factory — the `/factory` screens`, `factory — fix rounds` and
`factory — moving and verifying again`.

The syntax is `oc-box factory ACTION`. Each action accepts `--project PATH` or
`--workspace ID` after the action name, and otherwise selects the registered
current directory. Run the commands in a host terminal, not inside the
workspace. You can follow and steer runs from these commands, the Factory tab in
Studio, the Factory tab in the dashboard (`oc-box tui`) and the `/factory`
screens inside OpenCode.

### factory — requirements

The orchestrator needs:

* An OpenCode 2.x workspace, opened with `oc-box start` or `oc-box web`.
* A project folder that is the top folder of a Git repository with at least one
  commit.
* On the host, Linux 6.12 or later on x86_64 or arm64, with Landlock enabled.
  The container uses the host kernel; check with `uname -r`. Before Linux 7.1
  agents cannot listen or connect on Unix sockets; see
  `factory — Linux 6.12 to 7.0`.
* A rootless Podman workspace container that allows its user to create
  unprivileged user namespaces, private mounts and networks, and a system call
  filter.
* A model agents can use; see `factory — models, sign-ins and spending`.

There is no weaker fallback. If any part of the sandbox cannot be set up, the run
fails with a fixed reason, for example that the agent sandbox needs Linux 6.12 or
later, and no agent runs. `auto` permissions and starting right away change
nothing about this. Whole runs have been exercised with rootless Podman on
openSUSE Tumbleweed and Fedora. The agent sandbox was also checked inside
workspaces on Debian 13 and Ubuntu 26.04 hosts, and on arm64 only on an emulated
machine, not on real hardware. Other systems may restrict user namespaces.

Ubuntu restricts them for ordinary programs through AppArmor. On 26.04 that does
not stop a rootless Podman workspace, whose runtime `crun` is allowed to use
them. Where such a restriction does apply to the workspace, the run fails saying
that the sandbox needs unprivileged user namespaces.

### factory — Linux 6.12 to 7.0

Before Linux 7.1 the kernel cannot keep an agent away from a socket file in a
system folder, such as the socket of a database or another service. So on these
kernels agents and checks cannot create a Unix socket to listen or connect with:
`socket(AF_UNIX)` fails with "Operation not permitted". Pipes, TCP on the
sandbox's own loopback and stream or sequenced-packet socket pairs still work,
which covers ordinary subprocesses.

These do not work there:

* Python's `multiprocessing` with `forkserver`, which is the default on Linux
  from Python 3.14, also for `ProcessPoolExecutor`; and
  `multiprocessing.Manager`.
* A server that listens on a socket path, and a client that connects to one,
  such as a local database reached that way.
* Other tools that need such a socket, for example some test daemons and
  headless browsers.

A check that needs one fails there even when the code is right, and a failed
check blocks apply. The run shows a warning before you approve its plan, its
agents are told not to work around the limit, and the output of a check that did
not pass says that sockets may be why. On Linux 7.1 or later nothing is limited.

### factory — starting a run

Open the workspace first. The orchestrator commands start a background
coordinator when needed, so `oc-box factory serve` is not required.

```sh
oc-box factory agent-models
printf '%s\n' 'Add a summary command with tests' |
  oc-box factory goal --model provider-a/coding-model
oc-box factory runs
oc-box factory show RUN_ID
oc-box factory approve-plan RUN_ID
oc-box factory answer RUN_ID q1 once
oc-box factory diff RUN_ID
oc-box factory fix RUN_ID --confirm
oc-box factory move RUN_ID --confirm    # after apply found HEAD moved
oc-box factory apply RUN_ID --head HEAD_COMMIT --write-set DIGEST
```

Options of `goal`:

* `--model` sets the model for all roles. `--planner`, `--builder` and
  `--reviewer` override one role. Without `--model`, give all three. A model is
  `provider/model` or `provider/model#variant`.
* `--reviewer2 MODEL` gives the second reviewer another model; by default both
  use the first one's. Its provider receives the changes and the project files it
  reads. If it cannot be used, its review is missing, which blocks apply; the
  first model is never used instead.
* `--reviewer-web` lets the second reviewer, and no other, fetch web pages to
  check facts; see `factory — checks, reviews and apply`. With OpenCode 2.7 it
  gets no web access, and the run warns you.
* `--ask-first` lets the planner ask you up to four questions, once, before its
  plan. Answer each with `answer RUN_ID REQUEST_ID once --reply`, or skip it with
  `answer RUN_ID REQUEST_ID deny`. The planner holds no agent slot and no time
  counts while it waits; `stop-run` ends a waiting run, and a restart of Factory
  interrupts it. Your answers go to the planner and, as part of the goal, to the
  builders and reviewers. Any program in the workspace can answer, as it can
  approve. With `--approval start` the run still starts after the plan.
* `--approval ask` (default) waits for you to approve the plan; `start` does not.
* `--permissions ask` (default) or `auto`; see
  `factory — plan approval and permissions`.
* `--agents 1` to `4` sets how many of the run's agents work at once (default 3).
* `--supervisor-installs` lets the run's supervisor approve system packages; by
  default you decide each one. See `factory — package and service requests`. The
  screens do not offer this option.
* `--base` takes `HEAD` (default) or a full commit ID.

The goal, up to 4000 UTF-8 bytes, is read from stdin and never from arguments; at
a terminal, finish it with Ctrl-D. The text of `message` (2000 bytes) and of
`answer --reply` (1000 bytes) is read the same way.

In Studio, open the Factory tab, describe the goal, choose a model and press
**Start agents**. In the dashboard, open Factory (key `8`) and press `n`. In the
OpenCode 2.x terminal of the `oc-box start` that started the workspace, use
`/factory` (see `--factory`) and press `n`: write the goal, choose a model for
each role, then read the last screen and press `s`.

A workspace keeps at most four unfinished runs, including runs whose changes wait
to be applied, and at most 12 runs in total; a finished run is dropped to make
room, but never one that still needs recovery or whose checks failed and still
keeps its work. Such a run does not count against the four. At most four agents work at once
across all runs. A run shows the stages plan, build, combine, verify and apply.

### factory — plan approval and permissions

Both are chosen for each run.

With plan approval `ask`, the run waits after planning. The plan lists the tasks,
the paths each expects to change, the checks that will run, the commands that
install dependencies and the MCP servers builders get (see
`factory — MCP servers and their keys`). Start the agents with `approve-plan` or
with the approve action in the screens. To change a waiting plan, comment on it
with `revise-plan RUN_ID` (read from stdin) or **Ask for changes** in the
screens; the planner sends a new revision, and the old one can no longer be
approved. A plan can be revised five times. A revision may remove the planner's
own checks, and the plan lists each command removed; your required checks stay.
Where the planner cannot revise it (an unreadable reply twice, a spent budget, a
time limit or a lost planner), the plan stays as it was. With `start`, agents
start as soon as the plan is made. From the command
line, approving a revised plan needs its number: `approve-plan RUN_ID --revision N`,
as `show` prints it, so that nothing you have not read is started.

The planner is told that a check copy holds only the system's tools and what the
dependency files in the project's top folder install. Before the plan is offered,
or before agents start with `start`, its checks run once on your committed code,
unchanged, in such a copy. When one does not pass, the planner sees its name,
exit status and the end of its output, and may revise the checks once. It can
give a failing check a new command under the same name, and add checks while
there is room for four; it may keep one that should fail until the work is done.
It cannot drop a check: one it leaves out is kept. The plan says for each check
whether it passes or fails on the unchanged code now, shows the original command
of each one the planner replaced, and says which it tried to drop.

A new command can run less than the one it replaces, for example only the tests
that passed. So a replacement stays marked: the results show the command that ran
and the one the planner replaced, reviewers are given both, and applying needs
your acknowledgement (`--ack-replaced`). A replaced check that fails still blocks
apply.

The planner uses one task for a small or tightly coupled change. Builders are
told not to work around a bug they find that their task does not cover, but to
report it in a note and in their final answer.

Permissions decide what builders, and the agent that resolves conflicts, may do
and ask you while they work. They follow the permission rules of your
workspace's `general` subagent, so they can use what it can: file and shell
tools, web search and fetch, Code Mode, subagents, skills, and MCP and plugin
tools.

* `ask` (default): every shell command needs your approval, also those of
  subagents, besides whatever your rules already ask about. So does an edit that
  names OpenCode or git configuration (such as `opencode.json`, `.opencode` or
  `.git`) or a file of the agent outside its copy, its own settings among them.
  When an agent starts, Factory also looks at the symbolic links in its copy,
  whether committed, made by installing the dependencies or brought in from other
  agents' work, and asks for edits through those that give configuration another
  name or lead out of the copy. Everything else your rules allow runs without
  asking.
* `auto`: what your rules ask about is allowed without asking.

With `ask`, links made after an agent starts are **not** looked at. A command you
approved, a test, or a script of a plugin or MCP server can make one, and writes
through it are then not asked about, even into the agent's own settings. Where
Factory cannot read the links of a copy, cannot judge them in time, or would have
to confirm too many of them, every edit of that agent needs your approval, and
each is covered by a `run` answer only under its exact name.

In both modes what your rules deny stays denied, and agents cannot put free-form
questions to you or use image generation or classification tools. Requests for
packages and services are decided separately; see
`factory — package and service requests`.

Your OpenCode `policies` apply in agents as in your workspace: where one of
yours matches, it wins over the project's, and the project's apply where yours
say nothing.

`ask` also changes what agents can do:

* Formatters and language servers are off, because they load a project's own
  settings and run them.
* Agents cannot create or move sessions, which would change how their edits are
  named to the rules.
* When your rules allow edits of only some paths, every edit they allow needs
  your approval.

`ask` has known, accepted limits. Besides the links made after an agent starts,
an agent can edit a script that the project's own plugin or MCP server runs. The
script then runs without asking you, with the keys of your listed servers
available to it.

The planner, also as the run's supervisor, reads, uses skills and searches the
web, and fetches pages with OpenCode's `webfetch` tool, as far as your rules
allow that without asking. It cannot edit, run commands, start subagents or use
Code Mode, MCP or plugin tools. OpenCode 2.7 has no `webfetch` tool: it fetches
pages only inside Code Mode, which can also send data, so there the planner
searches but cannot fetch a page. Reviewers only read. Neither asks you
anything.

If Factory cannot read your `general` subagent's rules, the run warns you and
stricter rules of its own apply: agents cannot start subagents or use web search,
web fetch, Code Mode, automation or browser tools. With `ask`, reading and
editing files in the agent's copy then need no approval, and other tools do.

Answer with `answer RUN_ID REQUEST_ID once`, `run` or `deny`, using the request
ID that `show` prints. `once` allows this request. `run` also allows later
requests from any agent of the run that match the patterns shown; an edit of
configuration, or through a link as above, is covered only by its exact name.
`deny` refuses and tells the agent. `--reply` adds your own message to an answer.

Nothing is allowed that cannot be shown to you in full. A long command is shown
whole: `show` prints it and the screens page through it. A request with more than
64 commands or 32 KiB of them, or containing control or format characters, such
as zero-width or direction override characters, offers only `deny`; denying it
tells the agent to split it.

A long request, with more than 8 commands or a command over 1000 bytes, offers
only `once` and `deny`. An earlier `run` answer never covers a request that would
offer only `deny`, nor long commands: a request with more than 16 commands, or a command over 1000 characters,
is asked each time, even when it matches. `run` also needs what it would allow to
fit, at most 8 patterns of 1000 bytes each; otherwise the request offers `once`
and `deny`. Up to four questions are shown at once, fewer when they are long;
others wait their turn.

In Studio, the dashboard and the `/factory` screens you allow, approve and apply
only what has first been shown to you; what apply then writes has a limit, under
`factory — checks, reviews and apply`. Allowing and approving a plan need the whole request
or plan to have been on screen. Applying needs the flagged files, replaced checks
and reviewers' objections on screen, and in the dashboard the whole results
window. Buttons in
Studio and the dashboard also stay inactive for 0.8 seconds after they appear or
change, so a repeated key or a double click cannot act on unread text.

These prompts are not a security boundary: an agent with a shell could change its
own permission rules. The sandbox is the boundary, and neither `auto` nor
`start` widens it. Plan approvals and answers given in the `/factory` screens can
also be forged by other programs in the workspace; see
`factory — the /factory screens`.

### factory — network and notes

The planner, builders, the conflict resolver and the fixer can reach every
public website and server, on any port, over HTTPS or plain HTTP, without asking
you, in both permission modes. Reviewers and checks have no network, except the
second reviewer with `--reviewer-web`.

* Each agent keeps a private network of its own. Name lookups work inside it,
  and traffic leaves through a proxy set in the `HTTP_PROXY` and `HTTPS_PROXY`
  variables. SSH, other raw TCP or UDP clients and programs that ignore these
  variables have no network.
* Local and private addresses are refused: the workspace container, your
  computer (also as `host.containers.internal`) and your local network,
  including directly connected networks and gateways that use public addresses,
  on any of your computer's interfaces. The run checks them again every few
  seconds; if it cannot, agents reach nothing public.
  A machine that your network reaches through a further router by a public
  address counts as public. So a model server or database that runs locally is
  not reachable until an agent asks for its exact host and port and that is
  approved; see `factory — package and service requests`. A remote MCP server
  that your configuration puts there is reached through its relay; see
  `factory — MCP servers and their keys`.
* Web search uses the provider your OpenCode configuration names, and Exa when
  it names none; that provider receives the agents' queries. Agents get only the
  provider's name, so one that needs your key or sign-in does not work for them.
* An agent that reads a hostile web page, package or tool result can send
  anything it can read to any public server: your committed files and their
  history, the parts of your OpenCode setup it reads and, for builders, the keys
  of the local servers you listed. Use Factory only on projects for which you
  accept that.

Agents can install Python and npm packages for themselves, which reach the check
copy only when requested and approved. Dependencies are installed before a
builder or a check copy
starts working, from the public Python and npm registries, by fixed rules for
files in the project's top folder: `uv.lock` uses
`uv sync --frozen --all-extras`, so checks can import optional extras, and
`uv sync --frozen` if that fails (for example when extras conflict). Otherwise
`requirements.txt` is installed into a virtual environment. `package-lock.json`
uses `npm ci --ignore-scripts`. Private registries and other package managers are
not set up. If installation fails, the run continues with a warning.

Installing runs the packages' own code, so a builder's copy is then made anew from
your commit. It keeps the virtual environment and the uv cache, not other files
that installing wrote into the project, such as generated version files; `uv run`
or `uv sync` builds them again. npm runs no package code and installs into the
new copy. Only the agent's shell commands use the virtual environment. An MCP
server does not: it does not find programs installed there, and `uv run` in it
does not use your project, so a server that needs your project's Python
dependencies does not start.

Builders can send short notes through the coordinator: a finding, a changed
interface, a blocker or a question, to one task, all builders or the coordinator.
An agent sends at most 10 notes of up to 500 bytes, and a run at most 40. A
received note is labelled as information from another agent, not from you. The
planner and reviewers get none. `message RUN_ID AGENT_ID` sends a builder your
own message. `show` lists notes and whether they were delivered.

### factory — MCP servers and their keys

Builders get the MCP servers of the workspace's OpenCode configuration and of
your project's committed configuration. The conflict resolver and the fixer get
only your remote ones. The planner and reviewers are given none; the planner is
also refused every MCP and plugin tool. What happens to a server depends on what
it is:

* A local server needs its name listed with `tool-keys`: it runs the program it
  names, and its environment and command line can hold keys. One you have not
  listed is not copied from your workspace's configuration into an agent, and a
  policy refuses one that your project's configuration declares. Factory also
  loads a block into the planner, builders, resolver and fixer that removes
  unlisted local servers added while plugins are set up, by a configuration
  change or through OpenCode's API. The resolver and the fixer are given no
  local server, listed or not.
* A remote server of the workspace's configuration is used through a relay. Its
  address and headers, which can hold keys anywhere, stay outside the sandbox.
* A remote server of the workspace with a stored sign-in (OAuth) or an `identity`
  is left out.
* A remote server of the project's configuration is connected to from the agent's
  sandbox, with what the committed files say, over the network agents have.

The plan you approve lists each server those two configurations define: each one
builders get, for a local one with its program and the names of its environment
variables, never their values or its arguments, and each one left out with its
reason. That list is fixed for the run. It does not apply `policies`: a server one
refuses is listed, and agents do not get it. An agent's timeline names each server
of your workspace's configuration that it lacks, also one that did not start.

A server that a plugin adds is in neither list, and no timeline names it: it
appears only once an agent's OpenCode runs the plugin. A local one meets the
block above, with its limits; a remote one is connected to from the agent's
sandbox, as the plugin sets it up.

Their tools run without asking wherever your rules allow them, in `ask` too,
including tools that post, change or delete things elsewhere. A `deny` rule
blocks them.

`tool-keys` decides which of your servers and keys agents are given. It is not a
boundary inside an agent's sandbox:

* The block acts in the order OpenCode loads plugins. A plugin that adds a server
  after its own setup, from a timer or an event, gets it started, listed or not,
  whether it is yours, your project's or one an agent writes.
* Plugins and agents' commands can start programs themselves, and the block and
  its policy are files in the agent's own folder.
* If OpenCode cannot load the block, the agent is stopped, but only after its
  OpenCode started, so a server that a plugin adds may have run.

Through the relay, the agent gets only a loopback address and a token of its own.
The relay, inside the workspace and outside the sandbox, adds your headers (and
`Authorization: Basic` for a user name and password in the address) and connects
to the address you configured:

* The address must be HTTPS, or HTTP to the workspace or host (`127.0.0.1`,
  `[::1]`, `localhost`, `host.containers.internal`). A private address you
  configured is
  allowed. Redirects are not followed, so configure the final address.
* The agent chooses neither the address nor your headers. Of its own request
  headers only those of the MCP protocol are passed on.
* A key that the server sends back is replaced with `[key removed by oc-box]`,
  and error pages are not passed on at all. Counted as keys, when 8 characters
  or longer: each header value (not `Accept`, `Content-Type` or `User-Agent`),
  what a `Basic` header encodes, the user name and password, every query value
  except the tool lists `tools` and `toolsets`, and each part of the path that
  does not read as words. So an ordinary value there, such as a project name, is
  removed from results too. A server whose tools return a key in another form,
  such as encoded or in pieces, can still disclose it.
* A request is limited to 4 MiB, a reply or one event of a stream to 8 MiB and
  400,000 JSON commas and brackets, ten minutes of silence and one hour in all.
  Four large requests and four large replies are handled at once for each agent.
* The relay does not apply your permission rules. A shell command in the sandbox
  can call it directly, and so use everything the server allows your key to do.

An allowed local server's command line and environment are copied as they are,
so a key written there is inside the sandbox. So is anything in the
configuration's `agents`, `plugins`, `skills` and `tools` folders.

`oc-box factory tool-keys [--allow SERVER] [--remove SERVER]` lists, or changes,
the local servers agents get. Both options can be repeated; `SERVER` is the name
in the configuration, yours or the project's, and at most 32 are kept; one more
is refused.

```sh
oc-box factory tool-keys
oc-box factory tool-keys --allow github
oc-box factory tool-keys --remove github
```

The list is private state on your computer, one per workspace. Changing it starts
nothing and applies to runs started from then on. Agents can read the
`environment` values of a server you allow and, with open network access, could
send them to any public server. Allow only keys with the least rights that do
the job.

Of the rest of your setup, what could hold a key is left out: of the web search
setting only the provider is copied, formatter and language server settings only
when they are just on or off, and a subagent's definition without its `request`
headers and body. Of plugin options agents get switches, numbers, `baseURL`,
`url` and `endpoint` addresses without a user name or query and with a plain path,
and `model`, `provider` and `package` names. Everything else is left out and named
in the agent's timeline, since a key can be called anything. Instruction, skill
and plugin addresses with a user name or a query are not used at all. Of the
experimental settings only `todo` and `subagent_depth` are copied. An instruction
file or a local server's script is not copied when it is, or links to, a file of
keys or sign-ins or a file in OpenCode's data folder; other links, as a dotfile
manager makes them, are followed. Only known key and sign-in files are
recognized, so a link to a secret you keep elsewhere is followed.

A skill folder your settings name is shared only when it is one of the `.claude`,
`.agents` or `.opencode` skill folders, or when it is in no hidden folder of your
home and is named `skill` or `skills`, holds a `SKILL.md` or holds only folders
with one each. Outside those `.claude`, `.agents` and `.opencode` folders, agents
read only the folders that hold a `SKILL.md`, not other files beside them.

Agents get each shared skill folder whole, with everything in it, and the plugin
settings they get are passed to them as written. Beyond what is left out above,
nothing filters either, so a secret you put in one of them reaches agents. This
is a known, accepted limit.

Agents never get what oc-box adds to your workspace for its own session: its
plugins, its `oc-box-guide` skill and the launch note about the container that it
appends to your global instructions. Your own instructions are kept.

### factory — package and service requests

Builders, the conflict resolver and the fixer can ask for what their copy lacks
with the `factory_request` tool: a Python or npm package the project does not
install (a test tool too), a system package or a local service, with a one-line
reason. The planner's session stays open as the run's supervisor. It only reads,
holds no agent slot and spends the same model budgets. Reviewers take no part;
they are told which packages were added, to see that the changes declare what
they need. An agent gets the answer as a message, its turn is not over while it
waits, and it may ask again. The supervisor is there only until the first
combined changes are reviewed. A fix round or a move has none, so its requests
come to you, also on a run started with `--supervisor-installs`.

| Request | When approved | Who decides |
| --- | --- | --- |
| Python or npm package | Installed into the check copies and into agents started later; the agent that asked installs it in its own copy | The supervisor |
| System package | Installed into the workspace container, which your OpenCode session shares, and kept until `oc-box reset` | You; the supervisor with `--supervisor-installs` |
| Local service, `HOST:PORT` | Opened to every agent of the run | The supervisor for services on your list; otherwise you |

The supervisor decides Python and npm packages without asking you. An agent
started later with a listed Node MCP server could load such an npm package while
holding that server's key. This is a known, accepted limit.

The supervisor approves, refuses with a reason or suggests something else. When it
cannot decide, because it stopped, ran out of its budget, took over five minutes
or twice gave a reply that could not be read, the request comes to you. Nothing is
approved without a decision, and `ask` or `auto` permissions change nothing about
who decides. Answer yours with `answer RUN_ID REQUEST_ID once` or `deny`;
`--reply` adds your message, such as what to use instead. The screens offer
**Approve** and **Deny**. Every request and decision is among the run's notes.

The checks install only what your project declared before the change, plus what
was approved. So a change that adds a dependency has to request it as well, or
its new tests cannot run: the planner is told to name such a package in the
plan's summary, which you see before approving, and builders to request it.
Approving a package does not add it to your project: the change has to declare
it, for example in `requirements.txt` or `package.json`.

Whatever a model says, these limits hold:

* Only plain names from the public Python and npm registries or the
  distribution's configured repositories: no addresses, paths, files, options,
  version ranges or extras. A Python or npm name may carry an exact version,
  `name==1.2.3` or `name@1.2.3`; a system package may not.
* At most 8 names in a request, 5 requests of an agent and 12 of a run.
* The check copies take Python packages as prebuilt wheels only, and run no npm
  install scripts.
* System packages need `zypper`, `dnf` or `apt-get` in the workspace container.
  Their scripts run as root there, outside the agents' sandbox. An installation
  whose outcome could not be confirmed is not tried again.

`oc-box factory services [--allow HOST:PORT] [--remove HOST:PORT]` lists, or
changes, the local services the supervisor may open. Both options can be
repeated, an IPv6 address is written `[ADDRESS]:PORT`, and at most 32 are kept;
one more is refused.

```sh
oc-box factory services
oc-box factory services --allow host.containers.internal:11434
oc-box factory services --remove host.containers.internal:11434
```

The list is private state on your computer, one per workspace, and applies to runs
started from then on. Agents reach an opened service through the proxy variables,
as websites; for a loopback name such as `localhost` they have to clear
`NO_PROXY`, which skips it. A service that runs commands, such as a remote shell,
a container engine or another agent server, is a way out of the sandbox: do not
list or approve one.

### factory — following and steering a run

`show` lists the plan, agents, open questions, notes, changed and flagged files,
checks and reviews; `runs`, `show` and `agent-models` accept `--json`.
`transcript RUN_ID AGENT_ID` prints an agent's activity. `status` says whether
Factory is running and lists its runs, without starting anything; it accepts
`--json` too.

Commands, patterns, paths, hosts, names, diffs and check output are shown with
control, invisible and right-to-left characters written out, for example as
`⟦U+3164⟧`, so nothing can hide in what you read or change its order. A `⟦`
that is really there is written out too, so the two never look alike. Goals, notes
and review text keep right-to-left letters. Tabs show as spaces. A diff shown
this way is for reading; apply writes the real content.

An agent's turn ends when it and its subagents are idle. A command it left
running in the background is waited for, for two minutes, and then stopped with
the agent.

`stop-agent RUN_ID AGENT_ID` stops one builder and skips its task. `pause-run`
starts nothing new while running turns finish, and `resume-run` continues.
`stop-run` ends every agent and removes the results. While a fix round, move or
verification runs, it ends only that round and keeps the result it started from.

A builder that fails, reaches a limit, or reports a blocker without changing
anything does not end the run. Its attempt is stopped, the other builders go on,
and before anything is combined the run waits for you, without a time limit and
with the workspace kept running. `show` says why and what you can do:

* `retry RUN_ID AGENT_ID` starts the task again with a new session in a fresh
  copy of the code the run began with. The new attempt gets the same task, the
  notes sent to it and why the last one failed; add `-m` to also send a message
  read from stdin. A task gets at most three attempts, each with its own agent
  limits and all from the run's shared limits.
* `stop-agent RUN_ID AGENT_ID` drops the task. The result, the reviewers and the
  apply screen name the tasks that are missing. With every task dropped, the run
  ends without changes.
* `stop-run` ends the run, which also loses the finished tasks' work.

A retry is offered only once the last attempt is confirmed stopped and its copy
removed, and while the run's own limit is not used up; `show` says when it is
not. Nothing is ever retried by itself. What an attempt did outside its copy,
such as posts through MCP tools, installed system packages or calls to services,
is not undone. The resolver waits in the same way when it fails or leaves a
conflict, and can be retried but not dropped. In a fix round or a move there is
no waiting: a resolver or fixer that fails, reaches a limit or leaves a conflict
ends that round, and the result it started from is kept. A failing planner, a
lost workspace container or engine, and `oc-box stop` still end the run, and so
does a restart of Factory while it waits. Where the combined changes were
already described, the run keeps them. They can be verified again only while the
same Factory process still holds them, so not after `oc-box stop`, a lost
workspace container or a restart of Factory (see
`factory — moving and verifying again`).

`delete-run RUN_ID --confirm` removes an applied, discarded, failed or stopped run
from the list (a saved run report stays), and `clear-finished --confirm` removes all of those at once. A run
whose checks failed or whose verification did not finish loses the work it keeps.
Without `--confirm` they only say
what would go. A run that is unfinished, waits
to be applied or still needs recovery is never removed: discard a waiting one
first. A run you just stopped can be removed once it has closed. Neither command
changes your checkout. `clear-finished` also removes the
program folders that earlier releases left in the workspace home (and under
`/root`, where `v2.1.338.dev0` kept them), where no process can still be using
them. With no finished run to remove, a running coordinator does that once.

On a screen, delete one such run with **Delete run** in Studio, `Del` in the
dashboard or `X` in `/factory`. Each asks first and says what goes. Studio
offers it only on the computer that runs oc-box. Neither Studio nor the
dashboard clears all finished runs at once.

A plan or review that cannot be read is asked for once more, saying what was
wrong, within the same limits. Asking again never takes an objection back: if
the first reply asked for changes or listed findings, the review requests
changes, and a second reply can approve only if the first one already plainly
did. A reviewer whose reply still cannot be read, or that fails or reaches a
limit, counts as a missing review, which blocks apply; a review is not repeated
unless you verify again. Time limits count while an agent works, not while it
waits for your answer: 15 minutes for the planner and each reviewer, 45 for a
builder, the resolver or the fixer, and 15 for each installation or check
command.

### factory — the `/factory` screens

`/factory`, or **Open Factory** in the command palette, shows Factory as screens
of the running OpenCode terminal. `esc` goes back.

| Screen | Keys |
| --- | --- |
| Runs, grouped by what they need | arrows and `enter` open a run; `n` new goal; `o` models; `c` clear finished runs; `s` start Factory when it is not running |
| New goal, several lines of text | `ctrl+s`, then a model and variant for the planner, builders and reviewers, agents at once, plan approval, permissions and more options: a second reviewer model, web access for reviewer 2 and questions first |
| One run | read `p` plan, `r` results, `d` changes, `w` waiting questions, `t` transcripts, `o` check output, `n` notes; `z` pause or resume; `g` message an agent; `e` retry a failed agent; `s` stop an agent, the run or a round, or drop a failed task; `f` start a fix round, ticking reviewer findings and adding line comments as `path:12: text`; `m` move onto your newer commit; `v` verify again; `y` apply; `x` discard; `X` remove |
| A question | `o` allow once (approve a package or service), `R` allow for this run, `d` deny, with an optional reply; a planner's question takes `a` to answer and `d` to skip |
| A waiting plan | `c` ask for changes, `a` approve |

A plan or a question is approved or allowed only after all of it has been on
screen, a second after the last row. Jumping to the end does not count, nor do
rows under a dialog or a toast. Stop, discard and remove use a list that starts
on keeping what there is. A finished run that keeps no results is only removed.

**Apply** is confirmed on your computer, not inside the workspace: `y` pauses
OpenCode, and the host's own screen shows the results, the changes to flagged
files, the replaced checks and the reviewers' objections, then asks for a random
code. Nothing is
applied without it. That screen lists every file apply writes, as your computer
checked it; type `d` instead of the code to read the whole diff first. That screen appears only shortly after a key or click in that
terminal, not for 30 seconds after you leave it without applying, and not at all
in that window after three times. It closes after ten minutes without input, or
when the workspace or OpenCode is stopping, and then says why and waits for an
Enter on an empty line, discarding what is typed meanwhile. After a Factory
restart the reviewers' notes and check output are gone, unless saved run reports
are on (see `factory — saved run reports`); where they are gone, it says so and
offers the whole diff there.

An apply that did not finish is recovered on your computer. The run's screen
shows the command, `oc-box factory recover RUN_ID`, to run in the project folder.

**This is on by default, even if you never use Factory.** While a window that
offers `/factory` is open, any program in the workspace, outside the agents'
sandboxes, can use what these screens use. It can start Factory and paid runs on
your host, also with a second reviewer model or web access for reviewer 2, read
runs, **approve plans and answer permission questions and
package and service requests, those for system packages included**, ask for plan
changes, answer planner questions, message,
stop, retry, start fix rounds, moves and verifications, discard and remove
finished runs.
Its runs keep the
workspace running until they end; one that waits for you or is paused does not
end by itself, and `oc-box stop` ends it. It can also draw a look-alike over your
terminal. It cannot confirm an apply, or start a run with
`--supervisor-installs`.

To turn this off, save `oc-box preferences --factory off` for the workspace, or
start once with `--no-factory`; there is then no `/factory`. To turn off only the
channel, set `OC_BOX_FACTORY_CHANNEL` to any value but `1`, such as `0`, before
`oc-box start`; `/factory` then says that its screens are off, and you use the
dashboard or the host commands.

`/factory` also says so, and what to use instead, when the installed OpenCode
cannot show the screens, when Factory cannot be reached, or when the running
Factory is from an older release.

### factory — alerts

A run that needs you raises an alert, titled `oc-box Factory`, with one of four
fixed sentences:

| When | Alert |
| --- | --- |
| A plan waits for approval, or a question or a failed task waits for you | A run is waiting for you. |
| A result is ready | A run is ready to apply. |
| A run failed | A run failed. |
| An apply did not finish | An apply did not finish. |

No goal, title, run ID, agent, path or command is in an alert. There is none for
what you did yourself (stop, discard, apply), for a run that `oc-box stop`
ended, for a request the planner is still deciding, or for runs a restarted
coordinator reads back, also one whose results then turn out to be unreadable.

* **Desktop notification.** The coordinator sends it on your computer, also
  after the window that started the runs has closed. It needs `notify-send` at
  `/usr/bin/notify-send` (package `libnotify`, or `libnotify-bin` on Debian and
  Ubuntu) and your desktop's D-Bus session, taken from the environment that
  started the coordinator. At most one of each kind is sent in 10 seconds, and 30
  in an hour. Where it cannot be shown, nothing else changes.
* **Toast.** A window that offers `/factory` checks every 5 seconds and shows
  it, except over the Factory screens.
* **Terminal notification.** The same window asks OpenCode to notify you while
  the terminal is not focused. OpenCode does so only with its
  `attention.notifications` setting on (it is off by default), and only for a
  terminal it recognises from the terminal's own reply. With simulated replies,
  kitty, foot, WezTerm, Ghostty, iTerm2 and VTE got one; XTerm, Konsole and
  Alacritty did not. In a virtual machine kitty and WezTerm showed it, and
  xfce4-terminal, which uses VTE 0.84, showed nothing, even for the sequence
  sent by hand. This one also reaches you over SSH.

Turn all of them off with `oc-box preferences --factory-alerts off`, which
applies at once, or in Settings in Studio or the dashboard. Studio sends no
notification of its own, and nothing reaches a locked phone.

### factory — over SSH and from a phone

`oc-box web --ssh`, and `--ssh-host`, which runs it for you, serve Studio with a
reduced Factory view:

| Over SSH you can | Only on the computer that runs oc-box |
| --- | --- |
| Read runs, plans, transcripts, diffs and check output | Start Factory or a run |
| Approve a plan | Apply or recover |
| Allow a command once; approve a Python or npm package; deny anything | Discard or delete a run |
| Message or stop an agent, drop a failed task | Allow for the whole run; approve a system package, local service or website |
| Pause, resume or stop a run | Retry a failed task, fix, move or verify |
| Answer or skip a planner's question | Ask for changes to a plan |

The host checks this for every request, not only the page, and never starts
Factory for one. An approved Python or npm package is for the rest of the run,
as everywhere. For a run's apply, recovery, discarding and further agent work,
and a change to its plan, the page shows the command to run on the computer.

**Whoever can use this view can steer planning.** An answer to a planner's
question becomes part of the goal: the planner writes its plan from it, the
agents that build and review are given it with the question, and the same view
can approve that plan. An answer holds up to 1,000 bytes and reaches only the
question it was written for. Sent again, after that question was answered or
skipped or after Factory restarted, it is refused.

Such an answer is marked: the run, its timeline and the apply confirmation say
that the SSH view answered, and show the question with the answer. After Factory
restarts they say only that a question was answered there.

**This limits Factory's view, not the phone.** Full Studio also has Chat and a
terminal in the workspace, where your project is writable. While a window
offers `/factory`, a program in that terminal can also use the window's channel
to start runs and rounds, approve plans, answer, retry, stop, discard and remove
runs (not apply). Whoever holds an
unlocked phone with Studio open can change your checkout. And a tunnel you set
up by hand to a Studio started without `--ssh` gets no limits at all: the option
chooses what Studio offers, it is not access control.

**From a phone.** You need an SSH app that forwards local ports; Android with
Termux is the intended setup, and iOS is not tested.

1. On the computer, keep a session that survives the SSH connection, such as
   `tmux`. Start the workspace with `oc-box start` in one window, and
   `oc-box web --ssh --port 18080` in another. A Studio that attaches to a running
   workspace leaves it running when it ends.
2. On the phone, forward both ports, to the same numbers:

   ```sh
   ssh -N -o ExitOnForwardFailure=yes \
     -L 127.0.0.1:18080:127.0.0.1:18080 -L 127.0.0.1:18081:127.0.0.1:18081 user@computer
   ```
3. Within 5 minutes, open the printed link in the phone's browser. The link is a
   secret until it is used: do not send it through chat or mail.
4. Leave `--ssl` off. SSH already encrypts, and the certificate would be
   self-signed.

Reloading or closing the tab loses access, as the link works once: run the
command again. Other apps on the phone can reach the forwarded ports, which the
one-use link and signed requests cover; if one takes a port first, the tunnel
fails to start.

**A key that can only forward.** The SSH key is the larger risk: it usually
gives a shell. To limit the phone's key, put this before it in the computer's
`~/.ssh/authorized_keys`, and start Studio on the computer yourself:

```text
restrict,port-forwarding,permitopen="127.0.0.1:18080",permitopen="127.0.0.1:18081",permitlisten="127.0.0.1:1",command="/bin/false" ssh-ed25519 AAAA... phone
```

With OpenSSH 10.6 that line gives no shell and no sftp, and `ssh -L` reaches only
those two ports: no other TCP port and no Unix socket. It does not stop all
listening on the computer. `ssh -R` may still ask for port 1 on `127.0.0.1`,
which root can open, as can any account on a system that lets it use ports that
low; and `ssh -R /path:...` may create a new Unix socket wherever your account
may write. Only the server can refuse those. An administrator adds this to
`sshd_config`, where it applies to every login of that account:

```text
Match User NAME
    AllowTcpForwarding local
    AllowStreamLocalForwarding no
```

`AllowTcpForwarding local` refuses every TCP `-R`, and
`AllowStreamLocalForwarding no` refuses Unix sockets in both directions. The
phone's tunnel still works.

### factory — checks, reviews and apply

When the builders finish, their commits are merged in task order; work they left
uncommitted is committed for them. Text conflicts go to a resolver agent. Binary
conflicts fail the run. A resolver that fails or leaves a conflict waits for you
to retry it or stop the run. The results list the files that collided and say
whether they were resolved.

The resolver's copy holds the builders' work, so its OpenCode takes no
configuration from it: no project `opencode.json`, plugins, skills or agents. It
keeps your own setup without local MCP servers, formatters, language servers and
relative skill folders, gets your committed `AGENTS.md`, and sees nested
`AGENTS.md` files the builders changed as they were before the run. When a nested
`AGENTS.md` collided, it settles it in `AGENTS.md.factory-collided` beside it, so
that neither side's text instructs it, and the result goes back to `AGENTS.md`.

The checks in the plan, at most four, run offline on a fresh copy: dependencies
are installed at the base commit, then the combined changes are checked out. The
results also say how each check did on the base commit, from the try before the
plan. Checks run the combined code, including tests the agents changed, so a
pass is only as good as those tests. A plan may have no check at all; the run
list, the results and the apply confirmation then say `Not tested: no check ran on
these changes.` and only the reviewers have read them.

Check verdicts have a known, accepted limit. Factory inside the workspace
container runs the checks and reports how each did; your computer does not run
them. A hostile program in that container, such as one the workspace's own
OpenCode session runs, which is not sandboxed, could report a pass for a check
that failed or never ran, required checks included, and apply would accept it.

A failed check fails the run, which names it, and those changes can never be
applied; a fix round can make new ones (see `factory — fix rounds`). The run
keeps its work until you discard it: `diff` and `show` still
give the diff, the changed and flagged files and the reviews, and
`output RUN_ID CHECK` what the checks printed. As for changes waiting to be
applied, review findings and check output last only while the coordinator runs,
unless saved run reports are on.
An earlier release shows such a run as waiting to be applied, with apply blocked
by the failed check.

A result also lists what agents were given as yours: the comments on the plan and
the answers to the planner's questions, and what builders were sent with a
message, with an answer to a request or with a retry. Each is listed whole: the
newest 32 of those, fewer where they are very long, and the rest are counted.
Some can have come from inside the workspace, or from Studio over SSH, which is
listed as from the SSH view. Check that they are yours before you apply. The list
is gone after a Factory restart.

Two reviewer agents then read the project as it was before the changes, together
with the diff. They get no notes and do not load the project's OpenCode
configuration. They decide nothing about claims the repository cannot settle,
such as a latest version or how an outside service behaves, do not take a
builder's word for them, and list them in their notes after `Not checked:`; this
needs no confirmation, and a model may not follow it.

Reviewers have no network. With `--reviewer-web`, the second one alone may fetch
web pages (`webfetch`), with open network access, or a question per website where
Factory asks about each; it gets no web search, shell, setup, MCP server or local
service, and your rules that refuse pages stay. A page can mislead it, and it can
send out what it reads, which includes the changes and project files. The first
reviewer stays without network, and any reviewer's requested changes need your
confirmation, so the second one cannot lift the first one's objection. The run
says that reviewer 2 has web access, and its notes start `Had web access.`

This needs OpenCode's `webfetch` tool, which Factory looks for when it starts
planning. OpenCode 2.7 has none, and the second reviewer is not given Code Mode in
its place, because Code Mode can send data. There, and where your rules refuse
`webfetch` altogether, the run warns that reviewer 2 has no web access, and it
reviews like the first one, without network; nothing then says that it had web
access. The run is not refused.

Results also show the final replies of the builders, the resolver and fixers,
where bugs they found and did not fix are said first. They are the agents' own
claims, not checked, and are kept only while the coordinator runs.

When a review requests changes, applying needs `--ack-findings`.
When the planner replaced a check, applying needs `--ack-replaced`.
A missing or unreadable review blocks apply.

Files that could run or instruct later are flagged: for example OpenCode settings
and plugins, Git hooks, CI, build files, scripts, executables, symbolic links,
ignore rules, files your ignore rules hide, and content that is binary or too
large to show. Read them; applying then needs `--ack-flags`. At most 100 flagged
entries are listed, most pressing first, with folders of many files summed up.
You can still apply when there are more, and the diff shows every changed file,
binary and very large ones by size and hash.

Names are compared as a filesystem that ignores case reads them, for these flags
and refusals alike. A submodule change, an unsafe path such as one into `.git`
however it is spelled, a folder that Git would treat as a repository or a link
leaving the project fails the run. So does a result over one of these limits, and
the run says which:

* more than 20,000 changed files, or 100,000 changed folders;
* a changed path more than 256 folders deep or over 4,096 bytes long. `apply`
  takes 64 folders and 2,048 bytes, and shows what is between as blocked;
* more than 128 MiB of content in the changed files, counted before the changes
  and apart from that after them;
* a diff over 8 MiB. Text files up to 1 MiB are shown in full, so a large change
  of ordinary source reaches this first;
* builders' commits over 256 MiB as Git data;
* agents' commits that hold more than 512 MiB unpacked, more than 400,000 Git
  objects or more than 400,000 changes across their history, or any version of a
  file over 128 MiB. Versions they replaced count, and so do files an agent left
  uncommitted, whose names may take 64 MiB in `git status`. A builder over a
  limit waits for you like any failed one.

Each Git and helper process that reads what agents wrote, in their sandboxes or on
your checkout, may also use 2 GiB of memory and as long as its step allows. One
that needs more fails, and the run says which it was.

Reading back and applying the largest results takes a few minutes, up to about
650 MiB of the workspace's memory and 400 MiB of your computer's. While Factory
runs, your computer also keeps the new content of each result you can still
apply, up to 128 MiB for one.

Your computer writes the result, not the workspace, on any filesystem that lets
it do so safely (see below for one that does not). The workspace only hands
over the changed files as data; your computer checks them against the commit the
run started from, makes the file list, flags and diff itself, keeps that exact
set and writes it when you confirm. What `diff`, the screens and Studio show is
what is written. `apply` names that set as well as the commit, with the command
`show` prints:

```sh
oc-box factory apply RUN_ID --head HEAD_COMMIT --write-set DIGEST
```

A Factory still running from before an upgrade cannot do this, and apply says to
stop the workspace and start it again.

Your computer's writer needs a filesystem that lets a file be written before it
has a name (`O_TMPFILE`). Many network shares cannot, and Windows drives in WSL
likely cannot. There, apply is offered the way earlier releases made it: the
workspace writes the files. You then lose this protection. Your computer no
longer ensures that only the changes shown are written: a program in the
workspace can write other content or other files, or report an apply it did not
make. `show`, the screens and Studio say so and ask you to accept it, apart from
the other confirmations; on the command line it is `--ack-unprotected`, which
the command `show` prints then includes. Without it apply is refused and nothing
is written. It is asked for each apply and never remembered. Nothing else leads
there: any other refusal, and any failure of either writer, is final for that
attempt, and the other writer is not tried. The diff shown is still derived and
checked on your computer, so compare `git diff` with it afterwards.

That way applies wherever earlier releases could: a folder with access rules, as
every folder has on NFSv4, can be removed, and a split index or a Git folder
kept elsewhere in the project is read as Git reads it. A filesystem without hard
links, such as vfat, is refused, as earlier releases refused it. A Git folder
outside the project, or a common folder there, is never written, by apply or by
`recover`; an apply an earlier release left unfinished in one keeps your
originals in `oc-box-apply` inside it.

The check results and reviewers' verdicts are what the workspace reports: a
program in the workspace could forge them, so judge the diff. The workspace can
also still change your project folder and its `.git` before and after an apply,
as it always could; review with `git diff` before you commit.

Apply writes the reviewed changes into your working tree. Nothing is staged or
committed; new files appear as untracked. The workspace must be open. Apply
refuses and leaves your files unchanged when:

* `HEAD` is no longer the commit the run started from; move the result first
  (see `factory — moving and verifying again`).
* A merge, rebase, cherry-pick or revert is in progress.
* A file it would change has staged or unstaged edits. An executable bit that
  differs from the commit counts, also where Git ignores it
  (`core.filemode=false`).
* An untracked or ignored file is in the way.
* A file it would change is over 256 MiB in your checkout.
* A file cannot be replaced safely, for example because of its access rules,
  because the workspace has a volume mounted over it, or because the filesystem
  takes no hard links, which neither writer can do without. Your computer's
  writer also needs a filesystem that can rename without replacing. It never
  replaces a file to undo an apply either: where such a rename stops working,
  apply and `recover` leave things as they are and say that your originals are
  in `.git/oc-box-apply`.
* Something is mounted inside the project on the way to a changed file, or over
  the file or `.git`. A bind mount counts, also of the same filesystem, so that
  nothing is written outside your checkout; so does a mount that cannot be told
  apart.
* Where your computer writes: a folder the changes would empty has access rules
  or other attributes of its own; `.git` is not a folder in the project, as in a
  linked worktree or a submodule; or the index is split
  (`git update-index --no-split-index` joins it).

Where your checkout holds a file with CRLF line endings, the new content is
written with CRLF, although the diff shows LF. The confirmation and `show` list
those files, and apply asks you to confirm again if that changes.

Edits to other files are fine. A replaced file keeps its access control lists
and ordinary extended attributes, and apply refuses rather than lose access
rules. It gets the system's default security label: a custom SELinux label, or
an IMA or EVM signature, on it is not kept. Apply refuses a file with any other
`security.` attribute, such as Samba or Smack access rules or file capabilities.

If an apply was interrupted, `show` offers `recover RUN_ID`. It puts your
original files back, or confirms that the apply had finished. Your computer keeps
its own record of the apply, out of the workspace's reach, and follows only that.
An apply the workspace made, or one an earlier release left unfinished, is
recovered in the workspace. Files you changed since are kept and named, and an original that cannot
return to its place is saved in `oc-box-saved` inside the Git folder. A file
that apply or recovery cannot show to be its own, one saved over a set-aside
original for example, is moved there too rather than deleted. One narrow race
remains: a program that writes into Factory's `oc-box-apply` folder inside the
Git folder while it is being cleaned up can have what it put there deleted. The files
set aside for recovery are inside the checkout, so one is put back only while it
still has the committed content. Where originals are missing or were altered, as
after a power cut that struck before their content reached the disk, recovery
stops and names every file that does not hold what it held before the apply:
`recover` and `show` list them all, each by its whole name; the dashboard and
Studio show a first page of them.
Restore each with `git checkout HEAD -- FILE`, then recover again, and the
altered copy is saved in `oc-box-saved`. Git does not bring back access rules,
other attributes or narrower permissions. Do not delete the `oc-box-apply` files
there by hand. Apply and `recover` also stop, removing nothing more, where a
folder in `oc-box-apply` holds more files than an apply leaves; move out what was
added to it and try again. An apply whose outcome could not be confirmed leaves the run
`uncertain`: check your checkout, then recover. `discard` removes the results of
a finished run or of one waiting to be applied; a run that still needs recovery
cannot be discarded until it is recovered.

`v2.1.338.dev0` could discard such a run, which took away its `recover`. Your
original files are still in `oc-box-apply` inside the Git folder: take another run
as far as `apply`, which then reports the unfinished apply and offers `recover`.

### factory — required checks

You can require your own checks of every run of a workspace. Only this host
command changes them; nothing in the workspace, the screens or a run can.

```sh
oc-box factory checks
oc-box factory checks --add unit --protect 'tests/*' -- python -m unittest
oc-box factory checks --remove unit
```

`--add NAME` requires the command after `--`, run without a shell, and replaces a
check of that name. A workspace requires at most four checks, and they share the
limit of four with the checks the planner proposes: the planner is told yours and
how many it may add, and it cannot change or drop them. Screens and results mark
them `yours`. They run first in every check copy, so that a check the planner
wrote cannot rewrite what yours runs.

Required checks are also tried on the unchanged code. Where one fails there, the
plan says so and the result can only be applied if the agents make it pass; a run
started with `--approval start` then waits for your approval instead. Builders are
given the commands, and reviewers are told to look for changes that make such a
check pass without doing the work.

This fixes which command runs, not what the project's code does when it runs: a
`Makefile`, `conftest.py` or a module the agents wrote, which shadows the tool,
can make a check pass. `--protect GLOB` helps: a change to a matching path, added,
changed, deleted or renamed, is flagged `required-check`, listed first and needs
`--ack-flags` before apply. `*` also matches `/`, case does not matter, and each
check takes at most eight globs. The reviewers and the other flags help too.

Applying reads your checks again. Every check required now, with the command and
globs it has now, must be among those the run passed on the result being applied,
or apply refuses with a message naming the change. Removing a check does not
block. A list that cannot be read refuses to start and to apply.

That a run passed them is what Factory inside the workspace container reported.
Requiring a check keeps agents from changing it, not a hostile workspace from
reporting a pass; see the limit under `factory — checks, reviews and apply`.

`--add` refuses while a coordinator of an earlier release runs, which would not
enforce it; run `oc-box factory shutdown` or `oc-box stop` first. An earlier
oc-box release ignores the required checks, so they do not protect a workspace
after a downgrade. A restored workspace keeps them.

### factory — saved run reports

Off by default. Only this host command turns reports on, reads and removes them:

```sh
oc-box factory reports                  # the setting and the saved reports
oc-box factory reports --on             # or --off
oc-box factory reports --show RUN_ID
oc-box factory reports --remove RUN_ID  # or --clear
```

While they are on for a workspace, the coordinator writes one report per run in
the private `factory/reports/` folder of the workspace's state, when a plan is
offered, when a run becomes ready, failed or stopped, and on apply and discard.
A run that ends before it has a plan gets no report, since it would hold little
beyond the goal.
A report holds the run's ID, times, base and head, models and options, goal,
plan, check results with the last 16 KiB of each output, reviews, changed and
flagged paths, conflicts, outcome, the confirmations given at apply, your plan
and fix comments, and what the result says of its rounds and warnings. Factory does not copy the diff, transcripts, final replies,
agent notes, permission questions or commands, package or service requests,
grants or its model and tool keys into a report. It saves free text as written,
without looking for secrets in it: your goal and comments, the planner's text,
check commands and output, and review notes and findings. A key or other secret
that any of those quotes is in the report.

Turning reports off keeps what exists. The newest 50 are kept. `delete-run`,
`clear-finished` and making room for new runs keep them; `purge` and uninstall
remove them. Workspace backups, `--portable` ones too, include them, encrypted,
and a restore does not bring them back. Nothing inside the workspace can turn reports on, read them or remove
them. A report that cannot be written adds a line to the run's notes and stops
nothing.

While reports are on, a result that was ready, or kept work, when Factory
restarted shows its review notes, findings, earlier objections and check output
again, from its report: in `show` and `output`, in the screens (those inside the
workspace too, as before the restart) and in the apply confirmation, which all
say that they come from the report. What fix rounds were asked, adopted or not,
the files they changed, the commit a move started from, why the latest round kept
the previous result and the run's warnings are shown again too; the agents' final
replies are not kept.
A report is used only for that very result,
and only where its verdicts agree with those Factory saved; otherwise the details
stay lost, as without reports. It is read to be shown and never to decide: what
applying needs and what blocks it come from the saved verdicts, and no fix, move
or verification is offered after a restart. Check output is then its last 16 KiB.
A file on your computer is all a report is, so treat what it shows as you treat
the rest of an agent's text.

### factory — screenshot checks

A check can load a web page your project serves in a headless browser and take
pictures of it. It is one of the plan's checks, so you approve it with the plan
and see the exact command:

```text
oc-box-screenshot http://127.0.0.1:8000/ --size=390x844 --wait=#app -- python3 -m http.server 8000
```

`oc-box-screenshot` is a name Factory understands in a check, not a program you
can run. What follows `--` serves the page. Only the check's own loopback
address can be loaded: `http://127.0.0.1:PORT/...` or `http://localhost:PORT/...`.

* `--size=WIDTHxHEIGHT`, up to three, each side from 200 to 4096 pixels and at
  most 4,194,304 pixels in all. Without one, 1280x800 and 390x844.
* `--wait=SELECTOR`: a CSS selector that must appear on the page.
* `--timeout=SECONDS` for the whole check, from 5 to 600; 120 by default.

The planner is told it may propose such a check when the workspace has a browser
that can run it. The check runs like any other: offline, on a fresh copy, and
tried on the unchanged code first. It passes only when the page itself answered
with a status from 200 to 399 and finished loading. It fails when nothing listens
on the port, the page does not load, gives no answer or another status, a script
throws an uncaught error, or the selector never appears, and a failed check
blocks apply.
Console errors, failed requests (nothing from the internet loads) and a page
wider than the window are listed in its output and do not fail it.

A pass is evidence, not proof, and no security check: code the agents wrote
serves the page, can tell that it is checked and can draw anything. Reviewers
get at most six pictures, 3 MiB in all, to look at; only a model that reads
images sees them. Save them
with:

```sh
oc-box factory screenshots RUN_ID CHECK
oc-box factory screenshots RUN_ID CHECK --output FOLDER
```

The command writes PNG files that only you can read into `FOLDER`, or into a new
temporary folder, prints their paths and never replaces a file. `FOLDER` is made
if its parent exists. It must be reached through no symbolic link, except one the
system made above your home folder, such as `/home` on Fedora Atomic. Open them with
your image viewer. Agent code drew them: a picture can show anything, including
fake oc-box messages, and whatever your pages show, secrets too. The coordinator
holds them in memory only, at most 1 MiB each and 4 MiB per run. Like check
output, they are gone when it restarts and once the run is applied or discarded.
Studio, the dashboard and the `/factory` screens show the check and its output,
not the pictures.

The browser is Chromium from a package of the workspace's distribution, installed
in the workspace like any system package; `oc-box reset` removes it. A browser in
your home folder, such as one Playwright downloaded, is hidden from checks, and a
package that only points to a snap does not count. Without a browser the planner
is not offered screenshot checks, and one in a plan fails saying so. Before Linux
7.1 the full Chromium cannot start in the agent sandbox, so it is not started
there; a headless shell build works, where your distribution has a package for it.

The workspace needs a font as well. A Chromium package may bring none, and then
pages show no words; install a font package, such as your distribution's DejaVu
fonts (`dejavu-fonts` on openSUSE). oc-box looks for no package by name: before
your server command runs, the browser draws two different words on a blank page
of its own, and they must not look alike. Where they do, this counts as a missing
browser does: no screenshot check is offered, and one in a plan fails saying so.

Chromium runs here with its own sandbox off (`--no-sandbox`), as the agent
sandbox denies what that sandbox needs. The agent sandbox is unchanged and holds
the browser like any other agent command, but nothing then separates a page from
the check's own code. oc-box uses the browser this way for these offline checks
only, never to open websites.

### factory — fix rounds

For any result not yet applied, you can have Factory try to fix it: `f` in the
dashboard and on the `/factory` screens, **Fix** in Studio, or:

```sh
oc-box factory fix RUN_ID            # says what a round does and costs
oc-box factory fix RUN_ID --confirm
printf '%s\n' 'Greet by name.' | oc-box factory fix RUN_ID -m --confirm
```

To say what to change on particular lines, comment on the diff, or pick the
reviewer findings the fixer settles, as `show` numbers them:

```sh
printf '%s\n' 'app.py:12: Keep the old name.' 'app.py:old:30: This was needed.' \
  'docs/usage.md: Say how to run it.' |
  oc-box factory fix RUN_ID --comments --head HEAD_COMMIT --confirm
oc-box factory fix RUN_ID --finding r1:2 --finding r2:1 --confirm
```

`--comments` reads one comment per line: `path:12:` for a line of the new file,
`path:old:12:` for a removed or unchanged line of the old one and `path:` for a
whole file, at most 12 of 500 bytes each, on the result named by `--head`. A line
or file that is not in the result's diff is refused. The fixer gets your comments
as instructions, each with the diff line it is about as data, and with comments
or `--finding` (at most 10) it is given only the findings you picked, not every
requested change. The reviewers get your comments as part of the goal. In the
screens, tick the findings; in Studio, select a line of the diff to comment on
it, and in the dashboard and `/factory` screens type comments as above. Drafts
stay in the screen until the round starts.

`-m` sends a message read from stdin. It is optional when a check failed or a
reviewer asked for changes. Otherwise it is required: reviewers can approve a
result that is still wrong, and then only you can say what to change. The fixer
gets your message, and so do the reviewers of this and later rounds, as your
instruction, so that they do not object to what you asked for. Every result and
apply screen lists those messages, since a program in the workspace can start
rounds too; after a Factory restart only with saved run reports on. A message and
comments that would take over 16 KiB once their unusual characters are written
out are refused, as they could not be listed whole. A run can have two fix rounds, and each has an allowance of its own:
150 model requests and 4 million tokens. Nothing starts a round by itself: you
start it, or a program in the workspace does through the `/factory` channel.

A run can have at most six rounds in all: fix rounds, moves and verifications
together, however they are started, also when they fail or are stopped. Of the
six, at most two can be fix rounds. Once a limit is reached no such round is
offered any more, and the run says so.

A fixer works on the combined changes in a fresh copy, given the failed checks
with their output, the requested changes, the goal and the tasks. Like the
resolver, its OpenCode takes no configuration from the copy. The checks,
unchanged, and both reviewers then run again; the reviewers are told what the
fix was meant to pass and to look for weakened tests. The new result replaces
the previous one only if every check has a result, both reviews can be read and
no check that passed before fails. Otherwise the previous result stays, `show`
says why, also when the fix left no change at all, and the fixer's transcript
holds what the round's failed checks printed. A round counts even when it fails
or you stop it, and stopping it keeps the previous result. The message of a round
that was not adopted stays on the result and is offered for the next one: the
screens fill it in, and `oc-box factory fix RUN_ID --again --confirm` sends it. What the fixer does outside its copy, such as posts through
MCP tools or installed system packages, is not undone.

A reviewer's requested changes still need `--ack-findings` after a fix, even
when the new review approves. `show` lists the files the fix changed and the
earlier objections, and after a round its apply command carries `--round N`, also
after Factory restarts: an apply naming another number of rounds is refused and says so, so what you apply
is what you read. Rounds are offered only while the run's results are in memory, so not
after Factory restarts, and not while an apply is unfinished.

### factory — moving and verifying again

When an apply was refused because `HEAD` moved, or for work a run keeps, you can
move the result onto your newer commit: `M` in the dashboard, `m` on the
`/factory` screens, **Move onto current commit** in Studio, or:

```sh
oc-box factory move RUN_ID --confirm
```

The result is merged onto `HEAD` with the commit the agents started from as the
common ancestor, so amended or rebased history works too while that commit still
exists. A resolver settles text conflicts, as after the builders. Dependencies are
installed as the new commit asks, and all checks and both reviewers run again.
The moved result replaces the previous one once every check has a result and both
reviews can be read, even if a check now fails; a fix round can follow. Otherwise
the previous result stays and `show` says why: conflicts it could not settle, a
commit that already holds these changes, or a base that is gone. Applying a moved
result needs your confirmation again, with the new head that `show` prints. If
`HEAD` moves again, move again. Uncommitted changes to the same files still stop
apply; commit or stash them.

A result whose review cannot be read, or whose verification did not finish
(a lost engine, a limit), is not thrown away. While the same Factory process
still holds it, verify it again with `V` in the dashboard, `v` on the `/factory`
screens, **Verify again** in Studio, or:

```sh
oc-box factory verify RUN_ID --confirm
```

Only the checks without a result and the reviewers without a readable verdict run
again, so neither a check nor a reviewer can be asked for another answer. No
round is offered while a check might still be running: Factory has to confirm
first that its process has ended. Where the engine or container was lost before
it could, the work stays readable, and `show` says why nothing more is offered.
`oc-box stop`, a lost or replaced workspace container and a restart of Factory
end the process that held the result. Work that still needed verifying can then
only be read and discarded.

Each move and each verification has an allowance of its own, 150 model requests
and 4 million tokens, and none starts by itself; a program in the workspace can
start one through the `/factory` channel. They count toward the
run's six rounds (see `factory — fix rounds`). Like fix rounds, they are offered
only while the run's results are in memory, so not after Factory restarts.

### factory — closing, quitting and stopping

A background coordinator on the host drives the runs, not the window you started
them from. If you run `oc-box factory serve` yourself and start runs through it,
that terminal is the coordinator: closing it or pressing Ctrl+C interrupts them.
`factory serve --detached` is what `goal` and the other commands start by
themselves: the same coordinator in a session of its own, without a terminal or
output, which ends as described below. You do not need to run it.

* Closing the terminal window, or losing an SSH connection, does not stop working
  runs. The container keeps running, and you can follow and answer from another
  terminal. That launch's normal exit steps, such as history synchronization, do
  not happen.
* Quitting OpenCode normally waits while a run is working or waiting for your
  plan approval, answer or decision on a failed task, and says that Factory is working. Answer from another
  terminal, Studio or the dashboard, or use `oc-box stop`. Runs whose changes
  wait to be applied, and runs that keep work after failed checks, do not keep
  the workspace open: it quits and stops the container.
* `oc-box stop`, and anything else that stops or replaces the container, such as
  `reset` or restarting the computer, fails every run that is working or waiting
  for your plan approval, answer or decision on a failed task. Changes already waiting to be applied, and
  those of runs whose checks failed, are kept. A fix round, move or
  verification that is running ends, and the result it started from is kept. An
  apply in progress finishes first.
* Starting a run, applying and recovering need the workspace open.

Logging out of the host may end the coordinator or the container; this depends on
the system and has not been tested.

The coordinator saves only run facts, such as state, models, commits and check
and review verdicts, in `orch-v1.json`, which runs had a check replaced, in
`replaced-v1.json`, which had a planner's question answered over SSH, in
`ssh-answered-v1.json`, which required checks each result passed, in
`required-verified.json`, and how many rounds each run had and how the latest
ended, in `rounds-v1.json`. An earlier release reads a run with a replaced check as
one whose checks failed, so it cannot apply it. Goals, titles, plans, notes,
questions, transcripts, check output and review findings are held in memory only,
except in a saved run report that you turned on (see
`factory — saved run reports`). Changes waiting to be applied, and those of runs
whose checks failed, are kept in the workspace's private home. A backup holds
that home, but [restore](#restore) does not bring the list of runs, so they
cannot be applied in a restored workspace.

While the container keeps running, the coordinator stays as long as a run is
unfinished or keeps work after failed checks, including one whose changes wait
for you, so that its plan, findings and check output are there when you come
back. It holds up neither quitting nor
starting, `reset` or `backup`. It exits:

* When the workspace container stops or is replaced. A normal exit of the
  workspace does this, and so do `oc-box stop` and `reset`.
* On `factory shutdown`, which is refused while a run is unfinished or keeps
  work after failed checks.
* While its window is open, after 30 idle minutes with no such run.
* Once its window is closed, when no such run is left and no command or screen
  has asked it anything for a minute.

So read the plan, findings and check output you care about before you quit
OpenCode. The changes are kept, but those details end with the coordinator,
unless saved run reports are on for the workspace.

If it ends while the apply confirmation waits for you to read or type, as one
from before an upgrade can, nothing is sent: the confirmation says that Factory
restarted. Check the run and try again.

If the window closed without a normal quit, a coordinator that still holds runs
keeps serving them, and `factory serve` is unavailable until it ends. `oc-box
factory status` says so, lists the runs it holds and how to finish them, and
starts nothing. Applying and recovering need the workspace open again with
`oc-box start`: recover any unfinished apply with the command shown under it,
apply or discard each ready run, discard each run whose checks failed once read,
let the others finish or end one with `stop-run`, or end everything with `oc-box
stop`. An unfinished apply keeps no coordinator running; `status` and `factory
runs` still list it then, with its `recover` command.

Upgrading does not restart a running coordinator, which keeps running the old
code until it ends. Before relying on the new version, run `oc-box stop`: it
interrupts working runs, and runs waiting to be applied or keeping work carry
over. With no run unfinished or keeping work, `oc-box factory shutdown` is
enough. A coordinator from a build that had the
[removed workflows](#factory--removed-workflows) no longer shows their runs, and
ending it interrupts them. One from before the orchestrator is refused with a
message to stop it; `oc-box stop` ends it.

Once the coordinator has ended, `runs` lists the saved runs, by ID, without
starting anything. With the workspace open, `show RUN_ID` starts a coordinator
again, which first rereads the saved changes. You can still read the diff and
apply, or for a run whose checks failed only read and discard. The file list, flagged files and the verdicts of checks and reviews are
kept, and so are the number of rounds and how the latest ended, so apply still
takes `--round N`. The plan, notes, check commands and output, review findings and
what fix rounds were asked are not, and the result says so. With saved run reports on, the
checks, their output, the reviewers' notes and findings and what was asked of fix
rounds are shown again from the report (see `factory — saved run reports`). That the planner replaced a check is kept too,
without its commands where there is no report, and apply still needs
`--ack-replaced`. Runs that were working are marked interrupted, and nothing
resumes by itself.

The screens list saved runs while Factory is stopped, and start it only when you
ask: `g` or a new goal in the dashboard, `n` or `s` on the `/factory` screens, or
**Start Factory** in Studio.

### factory — models, sign-ins and spending

`agent-models` lists the workspace's chat models and marks those agents cannot
use. Agents can use:

* API-key providers, when the workspace's model list gives the model an endpoint
  address and it uses the Anthropic Messages, OpenAI Responses or
  OpenAI-compatible chat format. The key may be stored by OpenCode in the
  workspace, configured for the model, or set in the environment of the
  workspace's OpenCode server. The endpoint must use HTTPS, or HTTP to the
  workspace itself or the host, such as a local model server with a configured
  key.
* GitHub Copilot, with the sign-in made in OpenCode inside the workspace, or
  `COPILOT_GITHUB_TOKEN` in the environment of the workspace's OpenCode server.
  A stored sign-in is used first. Choose a specific model, not Auto.

The project's own OpenCode configuration cannot choose where a key goes. A model
must be reachable the same way without it. So a provider or model that only the
project defines, such as a gateway or a local model server set up there, and a
project override of a model's endpoint, package, key or model ID, do not work
in Factory.
Define them in your own OpenCode configuration instead.

GitHub's token variables, `COPILOT_GITHUB_TOKEN`, `GITHUB_TOKEN` and `GH_TOKEN`,
sign no other provider in. Copilot uses only the first of them, and only at a
GitHub Copilot address.

Other OAuth sign-ins cannot be used. Keys stay in the workspace container and are
never sent to the host coordinator or placed in an agent sandbox. An agent
reaches its model only through a relay, outside the sandbox, that adds the key.
Your goal and code go to the providers you choose.

A subagent spends its agent's limits and uses the run's model, the only one an
agent is given.

Each agent may make at most 100 model requests or use about 3 million tokens, and
each run 300 requests or 8 million tokens. Every request reserves at least the
model's largest reply before it is sent, so a limit can be reached before that
much is used. A limit a planner spends fails the run; a builder or the resolver
that spends one waits for you, and a reviewer that does counts as a missing
review. The run or agent says whose limit it was, an agent's or the run's, and
whether requests or tokens ran out; after the coordinator restarts a failed run
says only that a limit was reached.

While a run goes on, `show`, Studio, the dashboard and the `/factory` screens say
what each agent and the whole run used so far, for example
`111 of 300 requests · about 713k of 8M tokens`, and the apply screen says it for
the run. The run's numbers include every attempt. Tokens are "about", because a
request whose size the provider did not report counts as what was reserved for
it. They are not prices. They are kept only while the coordinator runs; after a
restart nothing is shown. Builders, the resolver and
reviewers are told these numbers. Each fix round, move or verification you
start adds its own 150 requests and 4 million tokens to the run's limit. The limits
are fixed, except that you can raise or remove them for
[models on this computer](#--factory-local-limits-noff), and are
not a money limit: there is no daily or per-workspace cap, several runs can be
unfinished at once, and your provider bills or counts every request. Watch your
provider's usage page.

### factory — sandbox limits and what is not protected

Inside an agent's sandbox:

* `/proc` numbers processes as the workspace does, not as the sandbox does.
  `pgrep` and `pidof` work and list the workspace's processes, but `pkill`, or
  `kill` with an ID read there, does not end the process meant. `ps` may fail,
  and `psutil` fails for the sandbox's own processes, so tests that rely on these
  can fail. A shell's `$!` and a program's handle on its own child work.
* There are no new pseudo-terminals, no `/dev/tty` and no GPU, KVM or other
  special devices, and no mounting, new namespaces or containers.
* There is no `io_uring`, so software that requires it fails.
* Before Linux 7.1 nothing can listen or connect on a Unix socket; see
  `factory — Linux 6.12 to 7.0`.
* System folders are read-only, so an agent cannot install system packages
  itself; it can ask for them.
* Of your workspace home, agents see language toolchain folders such as
  `~/.nvm/versions` or `~/.rustup` and, read only, what they use of your OpenCode
  setup: the `agents`, `commands`, `plugins`, `skills`, `tools` and
  `node_modules` folders of its configuration folder, `~/.claude/skills`,
  `~/.agents/skills` and the skill folders your settings name. Your `AGENTS.md`
  and instruction files are copied in. Git, SSH, npm and cargo settings and
  credentials stay hidden. Reviewers get none of your OpenCode setup.
* Services listening in the workspace or on the host are not reachable, except
  one approved for the run and a remote MCP server that you configured there,
  through its relay.
* Only committed files are there. Uncommitted changes and untracked or ignored
  files such as `.env` are not copied, and submodules and Git LFS content are not
  fetched.
* A symbolic link that points back into your checkout with an absolute path finds
  nothing: the checkout is hidden, shown as an empty folder or not at all.
* Commands run as a user named `agent`, not as you, and cannot become root.
* CPU, memory and disk are shared with the workspace, not limited per agent.

Not protected:

* Anything an agent can read can reach its model provider: your committed files
  and their history, the parts of your OpenCode setup above with any key written
  in them, and, for builders, the command lines and environment variables of the
  local servers you listed. The planner, builders, the conflict resolver and the
  fixer can also send it to any public server, and with `--reviewer-web` so can
  the second reviewer.
* `ask` does not ask about every change. Writes by MCP or plugin tools your
  rules allow, edits of scripts that the project's existing configuration runs,
  and writes through links made after an agent started need no approval.
* A plugin, or an agent that writes one, can start a local MCP server you have
  not listed; see `factory — MCP servers and their keys`.
* Apply writes exactly the confirmed files from your computer, except on a
  filesystem where you accepted that the workspace writes them. The workspace
  can change your project folder and its `.git` before and after, as it always
  could, and check results and reviews are what it reports. Review with
  `git diff` before you commit.
* Your own plugins run inside agents and can answer their permission questions.
* In `auto`, an agent that edits configuration can get around your `deny` rules.
* A Code Mode script can send requests to the agent's own OpenCode server without
  asking; they need the server's password.
* The sandbox relies on the host kernel. It is not a virtual machine.
* Agents can read the command lines of other processes in the workspace. Do not
  put passwords or tokens in command arguments while agents run.
* System files are checked when an agent starts. A file under `/etc`, `/opt` or
  `/usr/local` that is made private by changing it in place stays readable to
  agents that are already running; replaced and new files do not.
* Factory protects your project from its own agents, not from the rest of the
  workspace: the ordinary OpenCode session runs outside the sandbox. It can read
  the same keys, edit your OpenCode configuration and change Factory's files.
* The planner and builders load the project's OpenCode configuration, including
  its plugins, inside their sandbox.
* Applied changes are ordinary code in your project. Read the diff and the
  flagged files; checks and reviewers can miss problems or be misled.

### factory — removed workflows

Development builds of 2.1 also had a two-reviewer review of a committed diff, a
workflow that proposed, tested and approved a change to one Python file, a Python
implementation workflow, and a temporary Client MCP bridge for them. No stable
release had any of them. They are removed, with their actions: `models`,
`configure`, `start-review`, `findings`, `cancel`, `reconcile`, `pause`,
`resume`, `implement`, `propose-edit`, `inspect-edit`, `test-edit`,
`approve-edit`, `retire-edit` and `bridge`. Use `agent-models` to list models and
`goal` to start a run.

Their saved history is not deleted. `runs-v2.json`, and `runs.json` from earlier
builds, stay in the `factory` folder of the workspace's private records until you
purge the workspace. oc-box no longer reads or changes them, so a build you roll
back to finds them as it left them. Review replies stay in the workspace's
OpenCode sessions.

### terminal

On V2, the default uses an eligible open workspace session. If automatic
selection does not find one, open a conversation in OpenCode or select an
existing session explicitly with `oc-box terminal --session ses_example`.
In the dashboard's Terminals tab, **Choose session…** selects one explicitly.
The native persistent shell can run concurrently with OpenCode's TUI/web
terminal panel. The currently controlled running PTY is reused (otherwise
the last running PTY), or a new session terminal is created when none exists.
It uses the session project and the running server's environment. `Ctrl-]`
detaches without ending the shell; reattach to retain shell variables and state.
Typing `exit` ends the shell. Connection takes interactive control and propagates
terminal dimensions; TUI/web clients can regain control in their terminal panel.
It does not forward new host credentials, refresh config/auth, or take the
exclusive lifecycle lock. A ready active V2 owner is required; start `oc-box`
or `oc-box web` first. Exit the attached client to release its lease without
stopping other clients. Use `--maintenance` for the shell described below.
On V1 the existing maintenance-shell default is retained.

Open an interactive maintenance shell in an existing workspace container
instead of starting OpenCode. Select the current project, `--project PATH`, or
`--workspace ID`. The [logging options](#launcher-diagnostics) also apply to
`terminal`. Run from a real host terminal with TTY input/output; piped or
redirected input/output is refused.

```sh
oc-box terminal --maintenance
oc-box terminal --maintenance --project ~/devel/demo
oc-box terminal --maintenance --workspace WORKSPACE_ID
```

Exit the active OpenCode launcher first: maintenance holds the same exclusive
workspace lock as other lifecycle operations. This prevents a concurrent reset,
purge, or normal launch. It verifies the original project identity, matching
marker, container ownership, and project mount. It never creates a new workspace
or container, reinstalls tools, refreshes configuration/auth, calls OpenCode,
or synchronizes history. If the container is missing, use a normal launch to
recreate it explicitly. A partially initialized but existing container can be
entered for debugging without rerunning baseline downloads.

If the container is stopped, terminal starts it and stops it again on shell
exit (including error/interrupt cleanup). If already running without an active
launcher, it is left running. A paused container must be unpaused by the host
operator first. Type `exit` or press Ctrl-D to leave. Ctrl-C interrupts shell
commands; terminal sizing, input, and resize events are relayed normally.
The command returns the maintenance shell/Podman exit code. The session IDs,
source files, and private home are not changed by the launcher; your own shell
commands can change them. Packages installed in the OS layer survive stop/start
but not reset, just as when the AI installs them.

The shell runs with the container's existing user, devices, resource limits,
mounts, and privileges; terminal adds no mounts or capabilities. Container root
is still rootless on the host. It opens Bash with `--noprofile --norc -i`, or
`/bin/sh -i` when Bash is unavailable. Shell startup files are not loaded, and
history persistence is disabled (`HISTFILE=/dev/null`, history sizes zero).

Unlike a normal OpenCode launch, terminal does not forward API keys, tokens,
custom `pass_env`, proxy variables, agent sockets, or shell/loader hooks. The
Podman client receives only allowlisted host runtime/storage discovery settings;
its child shell starts with `env -i` and a small fixed environment: the private
HOME, project PWD, container PATH, validated TERM, Bash SHELL, `C.UTF-8` locale,
container marker, and history controls. Credentials are not put in arguments,
printed, or copied into the container by this command.

This is maintenance access to the existing environment, not a second security
boundary inside it. Previously copied auth/config files, secrets deliberately
written to disk, and environments of other processes already in the container
remain accessible under normal container permissions. To inspect environment
variables, avoid posting unredacted output from unrelated running processes.
Starting an existing container also resumes its configured entrypoint unchanged;
terminal does not change create-time environment or undo earlier exposure.

For example, after mapping an NPU in an earlier reset:

```sh
oc-box terminal --maintenance --project ~/devel/npu
ls -l /dev/accel/accel0
prlimit --pid $$ --memlock
xrt-smi examine
exit
```

### reset

Use `reset --plan` with the intended options to see which action is needed.
The preview validates the registration and options without inspecting Podman,
unlocking credentials, or writing state. `reset --help` groups options by
effect and does not resolve a workspace.

| Action | Options and effect |
|---|---|
| **Save only** | `--auto-pids-max`, `--auto-cpus-max`, `--auto-memory-max`, and `--auto-swap-max` set host-only automatic ceilings. Host drop and clipboard switches used on their own set future-client preferences. These operations do not start a client or change the container. |
| **Open a client using the existing container** | `--new`, `--resume`, `--model`, `--no-vault`, live history sync switches, and features-sidebar, host file-open and image-preview switches use the corresponding `start` semantics. Start-only changes may require the existing owner and its clients to exit. A client-scoped switch is never applied to a running client. |
| **Apply fixed limits in place** | `--cpus`, `--memory`, `--swap`, and `--pids-limit` apply supported settings to the verified **stopped** container and save them for future recreation. No automatic start, rebuild, or vault unlock. If the engine cannot prove the stopped settings, the command refuses. After an interrupted update, the same options verify the exact stopped container and complete a pending registry write only if all limits match the intended result. They do not dispatch the update again. |
| **Update standalone OpenCode version** | For a standalone workspace only, `--opencode-version VERSION` verifies that the container is **stopped** and updates the pinned canonical 1.x or 2.x release in workspace metadata without rebuilding the container OS. The next launch installs and activates that release inside the container. `--verify-runtime` / `--no-verify-runtime` save runtime verification the same way. Change these separately from other reset options unless `--recreate` is also passed. Refused on ordinary host-linked workspaces. |
| **Recreate and launch** | Plain `reset` (including selector-only reset) keeps its rebuild behavior. Changed distro, device, and additional Podman create options require `--recreate`. Use that flag when you deliberately want to rebuild while changing other settings. |

Save automatic ceilings separately from other reset changes. Apply fixed limits
separately from client or preference switches unless deliberately rebuilding.
A refused or uncertain in-place update never falls back to recreation.

Recreation removes the owned container and networks after the owning launcher
exits. It retains the project, private home/session volume, other workspace
volumes, and session IDs. It discards system packages and other files in the
container OS layer; baseline tools and OpenCode are reinstalled when it
launches. Native binaries cached in the home may need reinstalling when
switching distributions. A V2 rebuilding launch verifies its credential
policy before removal. `--no-vault` changes delivery for that launch only.
Guarded workspaces retain their existing reset refusals.

```sh
oc-box reset --project ~/devel/demo --cpus 8 --memory 16g
oc-box reset --project ~/devel/demo --opencode-version 2.5.1
oc-box reset --project ~/devel/demo --plan --distro ubuntu
oc-box reset --project ~/devel/demo --recreate --distro ubuntu
oc-box reset --project ~/devel/demo --recreate --device /dev/accel/accel0
```

**Automatic resource increases**

The host monitor measures task count (including threads), CPU quota and
throttling, memory and swap on supported local Linux cgroup v2 workspaces.
It checks visible parent limits and tracks pressure independently of the
dashboard. In compatible native OpenCode V2 terminals, warnings and the
**Resource status** command use the workspace's private advisory snapshot.
The plugin has no authority to make host changes.

Automatic increases are off until a finite ceiling is saved for that resource.
Use task counts, fractional cores, and binary RAM or swap sizes:

```sh
oc-box reset --project ~/devel/demo --auto-pids-max 4096 \
  --auto-cpus-max 8 --auto-memory-max 16g --auto-swap-max 4g
oc-box reset --project ~/devel/demo --auto-swap-max off
```

Increases are bounded to 512 tasks, half a core, or 1 GiB per step, with a
30-second cooldown per resource. They require a verified ordinary running
workspace and sufficient host and ancestor headroom. There is no automatic
decrease, host swap configuration, or disk change. An unverified update
pauses further automatic changes for that container run. Live changes do not
change the saved workspace baseline. Podman may retain a live change across a
stop/start of the same container; recreation uses the saved limits.

### repair

Explicitly accept the current directory identity for an existing workspace at
its original canonical path. Use this after a filesystem identity change or a
deliberate project restore when you want to retain the existing environment.
Only run it after checking that the directory is the project you intend to use.
The host registry must still exist. A matching regular `.oc-box-id` is retained;
if the marker is missing, repair can restore it from that registry. Symlink,
invalid, or another workspace's markers are never overwritten. Repair cannot
relocate a workspace or reconstruct missing registry/session data.

Ordinary device-number reassignment after reboot does not need repair
once a stable filesystem/handle baseline has been recorded. Old registrations
that already mismatch and lack that baseline still need one explicit repair;
matching legacy registrations are upgraded by the next normal launch.

Exit the active launcher and stop its container first. Repair takes the workspace
lock, checks container ownership, and refuses a running container. It updates
the registry's directory device/inode and supported filesystem-handle baseline,
and restores a missing marker; project
files, container OS,
private home, sessions, and saved settings are retained. It does not start or
reset the container. An already matching identity needs no change.
An unresolved Studio lifetime also refuses repair; retain the registration
and marker evidence until that lifetime can be verified.

```sh
oc-box repair --project ~/devel/demo
oc-box --project ~/devel/demo --resume
```

For project repair, use `--project` or `--workspace`. With neither,
use the current directory. If a missing marker has exactly one registered
workspace for this path, `--project` selects it. If several records reference
the path, repair refuses to choose: inspect `--status` and supply `--workspace
ID` explicitly. With `--workspace`, check the registered path and restore its
missing marker rather than using the current directory.

`oc-box repair --workspace ID --private-home` is a separate, one-time repair
for older converted-home receipts that predate persistent filesystem identity.
It requires the full workspace ID, a completed guarded conversion, the exact
stopped container and its own private home, a matching directory inode number,
and kernel support for persistent filesystem identity. The inode number alone
does not prove this is the original volume. Review the resources on the
controlling terminal and type `REPAIR HOME ID` only if you know it is the
original private home. The command records the filesystem ID and handle for
future verification after
checking the same resources again; it does not start Podman resources, renew
credentials, change the runtime floor, or move any conversations. A mismatching
previously recorded persistent identity or an unfinished transition cannot be
repaired this way. When already recorded, a matching persistent identity allows
ordinary device renumbering without another repair.

### purge

Remove this workspace's labeled containers, owned volumes, owned networks,
resume metadata, private recovery exports, and matching project marker.
Exit its active launcher first. Shared base-image caches and unrelated Podman
resources are retained; cleanup does not use a global prune.

Default purge retains project files and host archive conversations. Host
archives hold main conversations only, so subagent transcripts are deleted with
the private volume. It attempts a final history sync while the project and
container exist. If that sync fails, the private volume is retained for recovery.

Plain purge never deletes a private volume whose conversations it could not copy
to the host, unless you pass `--discard-unsynced`. It refuses, deletes nothing
and names the remedy when:

* the container is missing, for example after `podman system prune`: run
  `oc-box sync`, which recreates it, then purge again;
* the container's package installation has not finished: run `oc-box sync`,
  which finishes it, then purge again;
* the container is missing and `oc-box` no longer recognises the directory as
  this workspace's, because its `.oc-box-id` is gone or unreadable or its
  identity changed: run `oc-box repair`, then `oc-box sync`, then purge again;
* the project directory is not there (deleted, moved or on a drive that is not
  mounted): put it back first;
* the container is missing and the directory now belongs to another workspace:
  it cannot be recreated;
* a `--runtime-slots` workspace is recorded as never having finished its setup,
  but its private home volume holds OpenCode data or cannot be checked. To keep
  the history, run `oc-box start`, which finishes the setup and copies it to the
  host on exit, then remove the workspace with `purge --discard-guarded`, because
  plain purge does not support that layout;
* the final sync fails.

Sync covers the project folder and, on 2.x, its git repository. After the final
sync, plain purge also looks in the workspace for main conversations sync did
not cover: from any other folder, or left in the database of the other OpenCode
major after a version change. If it finds some, or cannot look, it deletes
nothing and lists them. `oc-box backup` keeps all of them. Those from other
folders can also be saved as files in `oc-box terminal`: with the workspace open,
run `opencode session export ID > FILE`; on 1.x, with the workspace closed, run
`opencode export ID > FILE`. Export cannot see the other major's database. Then purge with
`--discard-unsynced`. Empty conversations and subagents' do not count.

A workspace whose first setup never created a container holds no conversations
and is removed without the option. So is an unfinished restore: it can never be
started, nothing is synced from it, and the backup you restored from remains the
source of its conversations.

Every `purge` deletes the private home, where Factory keeps its results, and the
workspace's record of its runs. So `purge`, with any of these options and from
the dashboard too, refuses and deletes nothing while:

* **results are not applied:** runs ready to apply, and runs kept after failed
  checks. It names them. With the workspace open (`oc-box start`),
  `oc-box factory show RUN_ID` says how to apply or discard each. To purge anyway
  and lose them, pass `--discard-factory-results`;
* **an apply to your checkout has not finished.** Run
  `oc-box factory recover RUN_ID` first, with the workspace open. Where no saved
  run names the unfinished apply, start a run, take it as far as `apply` and
  recover that one. `--discard-factory-results` does not override this;
* **it cannot tell,** because Factory's saved runs or the project's Git folder
  cannot be read. `--discard-factory-results` does not override this either;
* **Factory's coordinator is still running,** so its results could change. It
  ends by itself soon after the workspace closes. If it does not, run
  `oc-box stop`, wait a minute, then purge again. `purge` never asks you to end a
  process: it may be applying, or be another purge. Restarting the computer ends
  one that is stuck and loses no work; `purge` then checks everything again.
  While `purge` works, no coordinator can start.

`--all` deletes the project folder, so it applies the same to every other
workspace whose project is inside that folder, naming the workspace. It also
refuses, whatever `--discard-factory-results` says, while a repository inside the
folder (a nested repository, submodule or worktree) has an unfinished apply, or a
folder there cannot be read. Plain `purge` keeps all of those files.

If recovery cannot run at all, your original files are in `old` inside the
`oc-box-apply` folder of the project's Git folder, as `journal` there lists them.
Put your files right yourself and move `oc-box-apply` out of the Git folder. If
`purge` still names the run, also move the `factory` folder out of
`workspaces/ID/` below `~/.local/state/oc-box/` (or the configured state root),
which forgets all of the workspace's Factory runs. A run that is still working
has no result yet and is not listed: it ends with the workspace.
`purge --cleanup` skips a workspace that any of this applies to, and names why.
A runtime-guarded workspace whose project folder was deleted and that holds
results not applied cannot be removed yet: guarded purge needs the original
folder, and `--discard-factory-results` does not work with `--cleanup`.

For a **standalone** workspace, conversations, configuration, and authentication
live only in the container's private home volume and are not mirrored to host
OpenCode: purge skips host history sync and permanently deletes that
container-local state while retaining host project files (unless `--all` is
given). Back up a standalone workspace with `oc-box backup` before purging it if
you want to preserve its conversations, configuration, or auth.

Before removing the active registry, plain purge also retains its verified
archive JSON files and minimal workspace/project provenance privately under
`~/.local/state/oc-box/retired/ID/` (or the configured state root). These are not
active workspaces and do not appear in list/status. They allow a host archive
that still names the old controller directory to be imported later. They may
contain private conversation content, just like host archives. The explicit
`--delete-sessions` and `--all` variants do not create this recovery copy.

For a runtime-guarded workspace, plain purge is history-preserving only and
rejects `--all` and `--delete-sessions`. It requires the original stopped
container and private home on a verified local rootless Podman 6.2.0 or 6.2.1
overlay/SQLite profile. The native runtime must be ready, use the canonical CLI
layout, and be a canonical stable OpenCode 2.x (`>= 2.4.0`) release that passes
the audited closed-world SQLite schema, startup-work, wire, and projection
capability checks (unrecognized tables, virtual/shadow tables, unsafe
`space`/`blob_v2`/`blobs` state, pending migrations, or unsupported layouts fail
closed before removal). Device mappings, extra Podman options, and uncertain
transitions are not admitted. No runtime is
installed and no vault or provider credentials are refreshed.

Every stored conversation entry must be finished and of a recognized kind:
messages, tool calls that completed or failed, attachments and tool files held
inside their entry, `!` commands, compaction results, and OpenCode's notices such
as agent or model changes. Each must be identical in the workspace, in
OpenCode's export and in the host copy. An unfinished turn, a `skill` entry, a
file held outside its entry or anything unrecognized refuses, and nothing is
removed. OpenCode's file snapshots, used by undo and revert, live in the private
home and are not kept; history synchronization does not copy them either. One
entry may be up to 32 MiB and all conversations together up to 64 MiB.

The guarded path uses one verified Podman store throughout the final history
sync and stopped-state check. Only then can it remove the exact container
and private home, one at a time, without force. It verifies both absences
before retiring the registration intact, including its runtime fence and
recovery archives. It removes the matching project marker only after
retirement succeeds. A refused sync or stop
does not authorize removal; an unverified removal stops the sequence and
leaves the active registration and private evidence for inspection. There
is no automatic fallback to `--discard-guarded`.

Before replacing a host archive, the guarded sync checks that the current
native copy still matches its last verified private archive. An edited, moved
or unverified copy is not authorized for replacement. JSON booleans and numbers
are distinct in that comparison and in native readback after import. Guarded
purge also refuses a destination where opening OpenCode could import legacy
credentials.
Do not edit the selected host archive or its native store during the operation.

The guarded history check compares native session metadata and ordered
transcripts against the stored SQLite rows. It verifies text-only user messages,
settled assistant text and reasoning, and completed tool calls with text-only
output. Attachments, unsettled or unsupported entries, omitted stored data, and
over-limit histories refuse before removal.

The whole-home check refuses alternate or unaccounted native stores,
out-of-project sessions, and staged native reverts. Ordinary in-home
symlinks are accepted only when their targets are covered by the same
verified inventory; a link outside the audited home is not followed.
If the retained project is mounted inside the private home, purge checks the
exact project bind without opening its contents. It separately verifies that
the covered location on the original bare home volume stays absent or empty
through startup, inventory, and removal. Links into the retained bind and
mounts over native data, configuration, or state are refused.

Do not change the workspace or its storage with direct Podman or filesystem
commands during guarded purge. Launcher locks serialize oc-box operations;
Podman does not offer an atomic compare-and-remove for a volume's filesystem
identity.

`--delete-sessions` additionally deletes the recorded host archive copies, not
an original host conversation imported into oc-box. A copy whose last write
`oc-box` did not verify is kept, not deleted, and so is one written on the host
or with child conversations there. A copy sync held back because it holds messages written on the host is kept too,
without being listed; one held back for child conversations or because it could
not be checked is checked again. `--all` additionally deletes
the entire project directory. Project deletion requires the original directory
identity and matching marker; if either belongs to another workspace, `--all`
is rejected before deleting any history or resources. Extra externally supplied
mounts/volumes are not owned resources unless they bear this workspace's
ownership label.

Because `--all` recursively deletes project files, it first verifies the
selected registry as a whole (up to 128 workspace entries). An unverifiable
registry or any retained managed Studio guest record in it refuses the entire
operation before backend work, even if the entry appears to be unrelated.
`--yes` does not bypass this check.

For a host-wide review of stale registrations, use:

```sh
oc-box purge --cleanup
```

Only a missing project directory qualifies. A missing marker, a missing
container, or an unknown project size does not. Cleanup verifies that the
recorded project pathname is absent under an accessible parent with the
recorded filesystem identity. A moved project or a disconnected bind mount on
the same filesystem can also make that pathname absent. Verify the list, then
type `CLEANUP` on the controlling host terminal to confirm the batch.
No other selectors or purge options, including `--yes`, are accepted.

Cleanup never starts or stops a container, opens OpenCode history, or performs
a final sync. It removes only verified stopped containers and their unused
private homes without force. **Unsynced conversations in a removed private home
are lost.** Existing host sessions and recovery exports are retained. The whole
registration moves intact to private `retired/ID/` metadata after verification.
If neither resource exists in the selected store, the review shows a
metadata-only retirement; this does not prove absence in another store.

Podman verification uses a local rootless Podman 6.2.0 or 6.2.1 overlay/SQLite
profile and host Python 3.11 or later with SQLite support. Standard configuration
layers and drop-ins are supported when the native store and effective options
can be verified; cleanup does not change those files. The store must already
be initialized for the current host boot. Cleanup skips workspaces that are
active or ambiguous, have unresolved Studio custody or an incomplete restore
or conversion, or are guarded with surviving resources. Additional labeled
volumes and networks require individual inspection; images, shared caches and
unrelated resources are never pruned. An unconfirmed removal stops the pass
and keeps the remaining registration and resources for inspection. Do not
change the reviewed resources with other Podman or filesystem commands during
cleanup.

To deliberately discard a guarded or fenced workspace without attempting
startup or final history sync, use:

```sh
oc-box purge --workspace WORKSPACE_ID --discard-guarded
```

Use the full workspace ID from `oc-box status --table`. Read the review on
the controlling host terminal, then type `DISCARD WORKSPACE_ID` with that same
full ID. `--yes`, `--all`, `--delete-sessions`, path selectors, and other
options are not accepted in this mode.

This removes only the positively verified, stopped owned container and
original private home volume, without force. **Unsynced conversations in that
volume are lost.** Project files and their marker, host OpenCode archives,
images, networks, and unrelated workspaces stay intact. The original workspace
registration and fence stay in place; this command neither resumes the workspace
nor makes its project eligible for automatic re-creation.

This recovery mode requires host Python 3.11 or later with SQLite support and
a checked Podman 6.2.0 or 6.2.1 rootless overlay/SQLite profile. It uses sealed copies of the engine and
storage configuration and verifies the existing database and boot marker
before opening the store. Standard layered configuration uses the audited
Podman lookup order and verifies the sealed store and options. Module and
environment overrides, pre-exec hooks, custom event-log paths and unsupported
merge forms still refuse. The original
container or a matching private home with a verified conversion receipt must
identify the local store. An empty
store alone cannot establish that the resources were removed.

Active, mounted, shared, or changed resources, pending conversions or restores,
unresolved Studio custody, and unverified replies stop the operation without
retries. If removal is interrupted or only partly verified, inspect the remaining
resources; a surviving
home without an original volume receipt may not be verifiable on a new invocation.

Do not run other Podman or storage-changing commands against this workspace
during review or disposal. Launcher locks exclude competing oc-box lifecycle
operations, not direct Podman commands. Prefix matches are refused when observed,
but Podman has no atomic compare-and-remove operation for a volume's reviewed
filesystem identity. Never change the reviewed workspace with direct Podman or
filesystem commands while this operation is in progress.

By default, enter the first eight characters of the workspace ID to confirm.
`-y` or `--yes` skips this confirmation. These deletion flags apply only to purge.

```sh
oc-box purge --project ~/devel/demo
oc-box purge --project ~/devel/demo --delete-sessions
oc-box purge --project ~/devel/disposable --all
oc-box purge --workspace WORKSPACE_ID --all --yes
```

### list

List all registered workspaces with aligned headers: WORKSPACE ID, DISTRO,
PROJECT, STATUS, and SESSION ID. No Podman invocation or container start is
needed. Missing project directories remain listed so they can be purged by ID.
STATUS describes directory identity/marker health, not container running state:
`present`, `identity changed`, `marker missing`, `marker mismatch`,
`invalid marker`, `missing directory`, `replaced directory` (not a regular
directory), or `inaccessible`. Standalone workspaces add `(standalone)` after
the status. Device-only changes with a matching recorded
filesystem ID, persistent handle, and inode remain `present`; status does not
rewrite the registry. Unverified identity changes are not assumed to mean
replacement: legacy records may lack a stable baseline. A marker mismatch
means another workspace is selected for that path. Recovery/cleanup hints go to
stderr and never delete or repair records automatically.

A workspace whose record cannot be read, for example one left empty by a crash,
is listed as `damaged record`, and stderr names the record's path. Other
workspaces keep working and new ones can be created; `status` without a selector
leaves it out. Commands for the damaged workspace itself fail and say that its
record is damaged, because `oc-box` cannot rebuild one; its container and volumes
are not touched. Opening files
on the host and installing the web certificate authority are also refused until
that workspace's folder under `~/.local/state/oc-box/workspaces/` is moved
elsewhere, since they cannot tell which folders it uses. Keep the moved folder
and the volume if you want the history.

SESSION ID is the original container session used for resume, or `none`.
Local metadata is refreshed at startup/sync; a new conversation in a running
client may not be reflected until the next sync or launch. With no workspaces,
the headers are still printed. The list is global, not filtered by selectors;
use `--status` for a selected environment and machine-readable output.

```sh
oc-box list
```

### distros

List supported distro names, image references, and the detected host default.
No Podman invocation is required. This is a fixed supported image catalog;
there is no custom-image option. Selection is stored per workspace.

```sh
oc-box distros
oc-box --project ~/devel/demo --distro fedora
```

### status

Alias of `--status`. Report all registered environments unless `--project` or
`--workspace` selects one. A selector must refer to an existing workspace.
Status is read-only and can run while OpenCode is active; it does not start,
stop, or execute commands inside managed containers. Use `--json` for numeric,
machine-readable output, or `--table` for a bounded field/value view that omits
saved Podman option values. Status output can contain private paths and
metadata; the default and JSON reports also retain raw saved Podman options.
Review the output before sharing it. The default remains the resource summary.
See Resource reports for metric interpretation.

```sh
oc-box status
oc-box --status --project ~/devel/demo
oc-box --status --json
oc-box status --project ~/devel/demo --table
```

### logs

Read the [oc-box activity journal](#dashboard-state-and-activity-journal)
on the host. The default private-file reader uses only the Python standard
library; no systemd, dashboard extras, Podman, native OpenCode, vault unlock or
running workspace is needed. The command does not create, trim or rotate logs,
start a container, or modify the workspace registry, project files or session
history. It does not read Podman output or native OpenCode logfiles.

When a Factory sandbox, engine or agent server fails, the journal gets a `factory.failed`
line that names only the step and an errno, signal or fixed word, such as
`step=server-start cause=SIGABRT`. Include these lines when you report a problem.
They are kept beside the activity files and are not sent to journald. A failure
that keeps repeating is written only a few times an hour, and these lines take at
most a quarter of what `oc-box logs` shows while there is other activity.

Use `oc-box logs --tail` for the preparation view: container creation and
image pulls, baseline packages, runtime tools, the matching OpenCode CLI, and
plugin dependencies. It shows task starts and results, with elapsed time and
exit status on failure, then exits. These records are written while preparation
runs, so you can keep watching with `--tail -f` (or `--tail --follow`). The view
defaults to all preparation levels; explicit severity, workspace, limit, and
output-format options still apply.
Raw installer output is not saved: package managers, registries and plugin
scripts can emit sensitive data. Preparation records are stored separately
in `preparation/activity.jsonl` under the selected private log directory,
with the same retention settings applied to that ring independently. This
keeps the ordinary activity log compatible with older launchers. Preparation
records are not mirrored to the system journal. `--tail` cannot be combined
with `--journald` or `--path`.

Add `--details` to `--tail` to include retained records written by invocations
that used `--capture-preparation`. These records use their own bounded private
ring at `preparation-details/activity.jsonl` under the selected log directory
and are never mirrored. npm codes and omission counts are published when the
installer exits; native check outcomes appear when they can be verified.
Detail JSON lines use the `preparation.detail` event and add fixed `step`,
`source`, and `code` fields, with numerical counts, duration, or exit status
where available. Severity and workspace filters apply to both rings, and
`--limit` caps the combined initial output. With `-f`, newly observed entries
are ordered by timestamp within each poll. A record written late can appear
after a previously displayed record with a later timestamp.

By default, show the latest 100 retained entries at `info` or above.
`--level debug` includes lower-severity stage detail; `--level warn` or
`--level error` narrows the output. Alternatively use `--verbose=LEVEL`. Bare
`--verbose` or `--verbose=ALL` displays all validated retained levels, up to
10,000 matching entries unless you supply `--limit`. It never reveals unlogged
data or reads a different source. `--project PATH` and `--workspace ID` are
mutually exclusive filters and require a valid workspace registration. With
neither, show entries across workspaces, including entries with no workspace.
Severity and workspace filters apply before the limit. Use `-f` (or `--follow`)
to keep watching after the initial output, and Ctrl-C to stop. Use `--json` for
one validated event per line (JSON Lines), including when following. With no
matches, JSON Lines output is empty, not `[]` or a placeholder. The default
reader treats missing or unsafe private journal data as empty.
Use `--table` for timestamp, severity and activity columns; when following,
the heading appears once on the first match. No matches still produce no output.
Lifecycle detail can appear after the invocation finishes: history and shutdown
diagnostics are queued so journal writes do not run inside verification deadlines
or while a client lease is held.

Use `--log-dir PATH` to read a different private journal for this invocation.
It works with the private event filters or with `--path` to print the resulting
pathname without opening the journal. It does not create the directory or
change the saved policy.

Use `--journald` to explicitly read this user's mirrored oc-box activity events
through local `journalctl` with `--output-fields` support (systemd 236+).
The same workspace selectors, severity thresholds,
limit, follow and JSON Lines settings still apply; the system journal reader
uses native journal priorities for severity. An unavailable reader reports
fixed guidance to run `oc-box logs` without `--journald`; it never falls back
automatically. Do not combine `--journald` with `--log-dir` or `--path`. The
writer opt-in and system retention limits are described
under [Dashboard state and activity journal](#dashboard-state-and-activity-journal).

```sh
oc-box logs
oc-box logs --verbose=ALL
oc-box logs --tail
oc-box logs --tail -f
oc-box logs --tail --details -f --project ~/devel/demo --table
oc-box logs --path
oc-box logs --log-dir ~/.local/state/oc-box-diagnostics --path
oc-box logs --project ~/devel/demo --level debug --limit 50
oc-box logs --workspace WORKSPACE_ID --level warn --follow --json
oc-box logs --journald --level warn --follow --json
oc-box logs --table --level warn --follow
```

### upgrade

Update the installed launcher/modules and prebuilt manuals from a verified
published release. Run on the host as your regular user; no sudo or GitHub
token is needed. No Podman or registered workspace is required. This does not
update host OpenCode, modify a source checkout, reset a container or migrate
project/session data.

Release channels are independent of installation method: **stable** comes from
`master` as a final release; **devel** comes from `devel` as a GitHub prerelease
and Python `.dev0` package. Both GitHub/curl and PyPI are supported. Upgrades
select immutable published releases, never moving branch HEAD.

Without a saved choice, the channel is stable. A successful explicit `--devel`
or `--stable` selection is remembered by the verified installation owner.
GitHub installations and individual package-manager installations have separate
preferences. A preview or failed upgrade does not save a new preference.

For GitHub (curl) installations, upgrading and uninstalling refuse when someone
other than you can write to the installation folders; a personal group, Ubuntu's
default, is fine. `oc-box` then prints the `chmod` command and asks you to rerun
the public installer, since the installed program may have been changed. An
installation made by an older release under a
`002` umask may not be able to upgrade itself at all: run the public installer
again, which also restores `--uninstall`.

```sh
oc-box upgrade --check
oc-box upgrade --devel --check
oc-box upgrade --devel
oc-box upgrade --devel --vault          # Add vault dependencies independently
oc-box upgrade --devel --tui            # Add dashboard dependencies independently
oc-box upgrade --devel --studio         # Install Studio web interface files independently
oc-box upgrade --devel --without-studio # Remove Studio web interface files (GitHub install)
oc-box upgrade --devel --without-tui    # Remove dashboard dependencies (GitHub install)
oc-box upgrade --devel --without-vault  # Remove vault dependencies (GitHub install)
oc-box upgrade --devel --vault --tui --studio
oc-box upgrade                          # Follow the saved channel and feature preferences
oc-box upgrade --force                  # Reinstall from the owning channel
oc-box upgrade --rollback --check
oc-box upgrade --rollback               # Switch back to the retained previous local release (GitHub install)
oc-box upgrade --prune --check          # Preview unused old local releases to delete (GitHub install)
oc-box upgrade --prune                  # Delete all unused old local releases (GitHub install)
oc-box upgrade --stable
oc-box upgrade --auto-update on
oc-box upgrade --auto-update off
```

GitHub upgrades verify tag/commit identity and selected branch membership before
running the staged immutable installer. Python-package upgrades delegate only
to a verified owning pipx, uv tool or dedicated virtual-environment manager.
An ambiguous owner or editable checkout receives manual guidance rather than
a guessed installation target. Verified uv/pipx owners can receive additive
package-extra requests. Plain pip cannot prove prior requested extras, so
ambiguous extras still refuse rather than guessing what to preserve. The
environment must not be writable by anyone else; group write from your personal
group, as with Ubuntu's `002` umask, is fine.

`--force` reinstalls the selected published release even when already current.
It stages a new GitHub release directory, or reinstalls the exact PyPI version
through the verified owning package manager. It does not change installation
method, permit an implicit downgrade, or bypass ownership verification.
It cannot be combined with `--check`, `--rollback`, `--prune`, or `--auto-update`.

`--vault`, `--tui`, and `--studio` independently request optional features, while
`--without-vault`, `--without-tui`, and `--without-studio` remove them on GitHub
installations by staging a fresh immutable release without that support.
They work from stable or development installations and can be combined with
either channel selection or `--check`. With no selector, the saved channel is
used: `oc-box upgrade --without-studio` removes Studio web interface files on
the saved channel without deleting workspaces, history, or any local Studio CA
(`oc-box web --ssl-remove-ca` remains available even when Studio is removed).
Similarly, `--without-vault` omits the cryptography runtime without deleting any
existing encrypted host vault file. Channel selection alone does not change
explicitly saved feature preferences. These flags do not change workspace
credential policy, initialize or unlock a vault, launch the dashboard, or start
a workspace.

Omitted feature flags preserve prior explicit choices across subsequent GitHub
upgrades (including `--no-vault`, `--no-tui`, and `--no-studio` chosen at
initial installation). Starting with stable `2.0` and development `2.1`,
Studio (`web`), `vault`, and `tui` are installed by default when no opt-out is
recorded (`--vault`, `--tui`, and `--studio` remain explicit opt-in flags).
Python-package (`pipx` / `uv tool` / `pip`) installations bundle `web`, `vault`,
and `tui` as core dependencies and refuse `--without-*` with guidance to use a
GitHub installation for minimal CLI setups. Older stable `1.6` has no dashboard;
`1.8`, `1.9`, `2.0`, and `2.1` support it, and `--no-studio` / `--without-studio`
requires a release supporting optional Studio exclusion. Explicitly requesting
an unavailable feature add or removal refuses rather than ignoring it.

The same selected release can add or remove optional features even when no newer
release is available. Repeating a satisfied request is a no-op. `--check`
validates requested support without installing dependencies or persisting
channel/feature preferences. The installed launcher must support these flags,
and a supporting target must be published; a branch merge alone supplies neither
an installed parser nor a published release. Older channel-aware launchers
should upgrade normally first.

Normal updates do not silently downgrade. An explicit channel switch may select
an older release and warns first. **Replacing launcher files does not roll back
workspace/session state.** Stop active clients, keep encrypted backups and check
compatibility before returning from development to stable.

Exact v1.6.60 needs one plain `oc-box upgrade` before channel-selection flags.
Genuinely pre-channel 1.7 GitHub installations need the channel-aware bootstrap
with an explicit channel; their old ahead-of-master check can retain the
development build.
Older package installations can first update with their owning manager. See
[update channels](update-channels.md) for the bootstrap and package examples.

The installer stages a complete release under `~/.local/share/oc-box/releases/`,
including license and manuals, before switching the launcher. New processes use
the new version; active launchers keep their original release path and lazy-load
its original modules. After activation, unused older release directories beyond
the active release and the single most recent previous release are automatically
pruned (any release still held open by a running launcher's `.install-use.lock`
is preserved until a later upgrade after it exits). `oc-box upgrade --rollback`
switches an active GitHub installation back to that retained previous local
release offline (leaving the deactivated release as the new rollback target;
workspace data is not rolled back). To immediately reclaim disk space from all
unused old releases — including the single retained rollback copy (for example,
after `oc-box upgrade --without-studio`, `--without-tui`, or `--without-vault`)
— run `oc-box upgrade --prune` (or preview with `oc-box upgrade --prune --check`).
Any release still held open by a running launcher's `.install-use.lock` is
preserved; offline `--rollback` becomes unavailable until another release is
installed. `current` and compatible top-level installed
paths point to the activated release. An older flat installation is migrated;
its old manuals are preserved as `legacy-docs`. No workspaces or credentials are
migrated/deleted.

GitHub automatic updates are off by default and follow the saved release channel.
On supported filesystems, new installer receipts retain persistent filesystem
identity so a device-number change alone does not interrupt verified handoff.
An older receipt that already mismatches cannot prove that identity; use
`oc-box upgrade --force` from the active GitHub launcher, or rerun the verified
installer once. This does not change workspace registrations.
`--auto-update on` saves `auto_update: true` in the existing host oc-box
configuration, retaining settings such as `pass_env`.
The verified active launcher checks before Podman/workspace setup. The installer
rechecks the active source, and only a compatible, verified target continues
with the same arguments, holding its use lock across the restart. Use explicit
upgrade for a target without the automatic handoff protocol. A retained copy
using this protocol does not update or recreate a missing installation.
No background daemon, active-session update, or automatic check for
list/status/terminal/reset/purge is introduced.
Direct source-checkout launches skip automatic updates. A concurrent check does
not block another normal launcher. Network/download failures are reported and
the normal launch continues with the installed version; explicit upgrade failures
return nonzero. Package automatic updates remain disabled:
`--auto-update on` refuses package ownership, while `off` prints package-manager
guidance without changing the GitHub installation's setting. Automatic-update
settings cannot be combined with channel selectors, `--check`, `--force`,
`--rollback`, `--prune`, `--vault`/`--without-vault`, `--tui`/`--without-tui`,
or `--studio`/`--without-studio`.

Fetch/checkout/install subprocesses have a clean, positive-allowlisted
environment. Global/system Git config, helpers, hooks, external protocols,
provider tokens, SSH agents, and user proxy variables are not used by the public
download. HTTPS is required; shell commands or a custom upstream URL are not
accepted. Use manual source installation for a reviewed alternate deployment.
Updates inside a container are refused because its private HOME is not the host
installation. Git is required for public updates; build tools are not.

### uninstall

Run `oc-box --uninstall` as the regular host user from the verified active
GitHub-installed launcher. Review the selected release and installed files on
the controlling terminal, then type `UNINSTALL OC-BOX`. `--dry-run` prints
the launcher-only review without prompting or deleting anything. Use
`oc-box --uninstall --help` for the dedicated help.

This removes only the reviewed launcher, selected installed release, and its
verified links, manuals and completion. It keeps older releases and all
workspace containers, home volumes, project files and markers, registry,
vault, settings, logs, backups and host OpenCode history. It does not contact
Podman or OpenCode. A missing or changed [installation receipt](installation.md#installation-ownership-receipt),
an in-use launcher or an unverified installation refuses. Use the owning
package manager for a Python-package installation; oc-box will not invoke
that manager or delete its environment.

Full cleanup is not enabled. Both `oc-box --uninstall --full` and
`oc-box --uninstall --full --dry-run` return `1`: Podman cleanup and removal of
oc-box state were not verified. Nothing is removed, not even the launcher.
There is no confirmation, automatic engine query, stop, history sync or prune.
Project files, `.oc-box-id` markers, external backups and host OpenCode history
are outside uninstall scope.

Keep the launcher installed while reviewing the workspaces you intend to clean
up. Use `oc-box list` to see the registrations without querying Podman. If you
can identify the original rootless Podman store for your user, manually inspect
the intended containers and home volumes there and compare them with those
registrations. Names and labels alone do not verify ownership. Leave any
ambiguous, shared or unrelated resources untouched; do not use a prune or
engine reset as a substitute for review.

If you only intend to remove the launcher, run `oc-box --uninstall --dry-run`
separately, without `--full`, from the verified active GitHub installation, then
run `oc-box --uninstall` when ready. The usual ownership checks and typed
confirmation still apply. For a Python-package installation, use the package
manager that owns it instead. Neither option completes Podman cleanup.

### secrets

Manage an optional encrypted credential vault on the host. This command never
starts Podman or copies secrets into the development environment. V1's legacy
env-file default is unchanged. V2 workspaces without an explicit credential
policy use this global vault first: all current entries are delivered on each
normal owning start/reset/import/web, including the first project launch.
Use the literal `secrets` command first, followed by one action and, for `set`,
`get`, or `remove`, an uppercase environment name. Values and passphrases are
accepted only through masked controlling-terminal prompts, never argv, stdin, or
environment password settings. Host-only; do not run it inside a development
container.

```sh
oc-box secrets init
oc-box secrets set PERSONAL_GITHUB_TOKEN
oc-box secrets set BRAVE_API_KEY
oc-box secrets get BRAVE_API_KEY
oc-box secrets list
oc-box secrets remove OLD_TOKEN
oc-box secrets passwd
# Override the saved minimum for a new/changed passphrase:
oc-box secrets passwd --min-passphrase-length 8
```

Actions: `init` creates an empty vault after entering/confirming a passphrase;
it never overwrites an existing vault. `set NAME` unlocks, then enters/confirms
the secret value and creates or replaces that entry. `get NAME` unlocks and
opens a read-only controlling-terminal viewer for that entry starting masked;
press Ctrl+R to reveal or re-hide it, Left/Right/Home/End (or Ctrl+A/Ctrl+E)
to scroll long values, and Enter, Esc, or q to erase the line and exit without
writing to stdout, stderr, pipes, or files. `list` unlocks and prints only sorted names, never values. `remove NAME`
unlocks and deletes the named entry; a missing entry causes a clear error
without changes. `passwd` unlocks with the old passphrase and asks for a new
confirmed passphrase. No plaintext stdout dump, clipboard export, insecure batch
password option, or automated env-file import is provided.
`oc-box secrets --help` describes the action syntax.

Input feedback shows a mask and character count for typing and pasting. Secret
value and confirmation prompts start masked and offer **Ctrl+R** to toggle
visible/masked input on the fly. Passphrase creation, confirmation, and unlock
prompts always stay masked: Ctrl+R does not reveal or modify passphrases. Reveal
state never carries to the next prompt. There is no flag or setting that makes
credentials visible by default.

Editing keys: Left/Right move, Home/End (or Ctrl+A/Ctrl+E) select the ends,
Backspace/Delete remove a character, Ctrl+U clears the entire value, Ctrl+W
removes the preceding word, and Ctrl+K clears from the cursor to the end. Enter
accepts; Ctrl+C, Ctrl+D, or Ctrl+Z cancels without changing the vault. Ctrl+Z
cancels rather than suspending a process that is holding sensitive input. The
normal terminal settings and bracketed-paste mode are restored on exit/errors.

Long values use a width-bounded horizontal viewport with a count, so they do not
normally wrap; only the current field is displayed, never prior vault values.
UTF-8 input is preserved exactly, with byte limits applied before insertion.
Terminal control/bidi/combining characters are never executed/rendered as active
terminal sequences when revealed. Bracketed paste treats its contents as data,
not toggle/edit/submit keystrokes: multiline, control-character, invalid UTF-8,
or oversized bracketed pastes are rejected as a whole. Correct/reenter rejected
input before submission (Ctrl+U clears it); it is not silently truncated. A
terminal without bracketed-paste support cannot distinguish a pasted newline
from Enter, so paste only a single-line token with no trailing newline.

The field is erased on completion/cancellation, including when revealed. This
does not undo exposure to terminal recordings, screen capture/sharing, or
scrollback/reflow. A visible value is an intentional display of a secret on your
host terminal, not a way to export or log it; mask/count feedback also discloses
length. No prompt input is written to stdout/stderr, shell history, registry,
or plaintext temporary files, and the encrypted vault format is unchanged.

Optional cryptography support is required only when using vault operations:

```sh
# Existing installation, with a launcher supporting upgrade extras:
oc-box upgrade --vault
# New isolated Python-tool installation:
pipx install 'oc-box[vault]'
# Or: uv tool install 'oc-box[vault]'
# In a package installation's activated virtual environment:
python -m pip install 'oc-box[vault]'
```

For an existing installation, the upgrade request follows the saved channel and
verified owner, adds dependencies only and does not initialize/unlock the vault
or change credential policy. Use `--devel --vault` when development is wanted.
Older channel-aware launchers should upgrade normally to a supporting published
release first; ambiguous plain-pip extras require manual owner guidance.

For a fresh V2 installation, choose the `oc-box[vault]` extra (or the installer
option below), then run `oc-box secrets init` and `oc-box secrets set NAME`
**before your first** `oc-box --project ~/devel/demo`. Global use needs no per-project
registration or selection. Values are entered only in masked prompts; do not
put secret values in OpenCode or oc-box JSON. Configuration can reference their
names using the published V2 shapes under Configuration and environment.

For GitHub/source installations, `install.sh` and `python3 install.py` install
`studio` (`oc-box web`), `vault` (`cryptography`), and `tui` (`textual`, `pyte`)
privately in that immutable release by default (using a temporary venv for
optional wheels), not in system/user-site Python; pass `--no-vault`,
`--no-tui`, or `--no-studio` to opt out, or `--with-vault` / `--with-tui` /
`--with-studio` for explicit opt-in. Future GitHub upgrades preserve explicit
opt-outs (and can later add or remove features with `oc-box upgrade --vault` /
`--without-vault`, `--tui` / `--without-tui`, `--studio` / `--without-studio`). The source
can also use a host Python with a distro-provided cryptography package. A
missing dependency yields guidance, not a fallback to weak/custom encryption.
No desktop keyring, external password manager, cloud service, or daemon is used.
With no host vault, normal default V2 launches retain the env-file fallback and
suggest setup; they never install crypto, initialize
a vault, edit config, or import JSON secrets automatically. An initialized empty
vault still unlocks but supplies no vault entries; guidance suggests
`oc-box secrets set NAME`. A present corrupt vault, wrong passphrase, or missing
crypto support aborts before container setup/reset deletion, with no silent
fallback. Native OpenCode saved/OAuth credential refresh and copying remain
independent in every credential mode (except mode `none` in a workspace restored
under the [current rules](#restore)), including global vault mode: env entries
do not replace structured OAuth refresh-token records. A vault containing only
`BRAVE_API_KEY` does not disable existing Copilot OAuth. Configured global mode
suppresses legacy ambient token/env overrides, including `OPENCODE_AUTH_CONTENT`,
but keeps ordinary supported native auth integration. No plaintext OpenCode JSON
secrets are imported or rewritten into the vault.

AES-256-GCM authenticates the ciphertext and format/KDF metadata; Scrypt uses a
random 16-byte salt with n=131072, r=8, p=1 (approximately 128 MiB memory) and a
32-byte key. Each write generates a fresh salt and 12-byte nonce. Crypto is
implemented by the maintained cryptography library, not handwritten primitives.
Format version 1 accepts only those bounded parameters; tampered costs cannot
trigger arbitrary memory allocation. New/changed passphrases default to a minimum
of 8 characters, configurable with `vault_min_passphrase_length` in the host
oc-box config or `--min-passphrase-length` on `init`/`passwd`. Integers from 8 to
1024 are accepted; longer passwords are allowed up to 1024 UTF-8 bytes. Existing
passphrases unlock regardless of the current creation minimum. Entries are limited
to 128, each nonempty UTF-8 value at most 64 KiB with no NUL, and the complete
encrypted file to 2 MiB. Names, unlike workspace selections, are encrypted too.

The host vault normally resides at
`~/.local/share/oc-box/credentials/vault.json`, or its XDG_DATA_HOME equivalent.
Its directory must be owned by your user with 0700 and the regular vault file
with private 0600 permissions. Symlink paths, extra hard links, wrong ownership,
insecure permissions, invalid formats, and nonregular vault/lock files are
rejected. Files are locked during read-modify-write. Ciphertext is written to a
0600 temporary file, fsynced, and atomically replaced; no plaintext temp file
or key file is created. Do not locate the vault inside a mounted project.

There is no passphrase recovery or permanent unlock/cache agent. Forgotten
passphrases make the encrypted data unrecoverable. Back up ciphertext and store
the passphrase separately. Removing an entry or changing a passphrase does not
erase older backups/snapshots or revoke the provider token. WSL requires a host
terminal and filesystem permissions such as its Linux home filesystem; this is
not a promise that an arbitrary Windows/shared mount enforces Unix permissions.
Python memory is not guaranteed zeroized; core dumps are disabled on secret
prompt entry where permitted, but host debugging/swap/hardware compromise and
secrets delivered to container processes are outside at-rest encryption.
During vault-enabled launches and explicit private captures (including V2 native
saved/OAuth credential transfer with `--no-vault`), host captured subprocess
output uses anonymous Linux memfd storage rather than disk-backed temporary files.
Launcher-generated
failure messages redact exact active vault values. This is not a general
redaction filter for OpenCode, provider logs, tool output, or session archives:
an agent can still print, save, or transmit a credential it has received.

### credentials

View or change **names-only** forwarding policy for an existing workspace.
Accepted modes are `none`, `env`, `selected`, and `vault`. Without an explicit
saved policy, standalone workspaces default to `none`, V1 defaults to legacy
`env`, and host-linked V2 defaults to global vault-first, including existing
workspaces that have no policy. Existing explicit policies remain intentional
overrides; an upgrade does not replace them.
With no selection options, print mode and selected names without unlocking the
vault, revealing values, starting a container, or refreshing config/auth.

```sh
oc-box credentials --project ~/devel/demo
oc-box credentials --project ~/devel/demo --credential-mode none --clear-credentials
oc-box credentials --workspace WORKSPACE_ID --credential-mode selected \
  --env-secret GITHUB_TOKEN --vault-secret PERSONAL_GITHUB_TOKEN
```

Requires the registered project/marker and exclusive workspace lock. Exit its
launcher before configuration; changes take effect on the next launch without
reset or session import. Selectors default to the current directory; no new
workspace is created here. Start a new environment normally once to register
it, exit, then configure **overrides** if needed. Default global vault use already
works on that first V2 launch without this command. Use only selectors and
credential options; session, device, resource, deletion, or update options are
refused.

In `none` mode (the default for standalone workspaces), oc-box forwards no host
environment credentials or vault entries and never unlocks the host vault; only
non-secret terminal display preferences (`COLORTERM`, `LANG`) and fixed
container runtime settings pass through. Like `vault` mode, `none` mode refuses
nonempty per-name `--env-secret` or `--vault-secret` selections; pass
`--clear-credentials` when switching from named selections. Secrets typed into
the host OpenCode configuration are
[not copied](#configuration-and-environment) either.

In `vault` mode on V2, all current global encrypted entries are selected
dynamically each time a new owner starts. No automatic list of names is frozen
or saved in the registry. Adding/removing entries affects the next new owner,
not a running service or attached clients. When a host vault is present, global
mode replaces ambient automatic `_TOKEN`/`_API_KEY` and custom `pass_env`
forwarding; fixed runtime and noncredential routing preferences remain.
Global delivery is limited to 1 MiB of combined UTF-8 environment names/values
including separators. Larger valid vaults remain stored unchanged, but a global
launch fails before setup/reset deletion; use selected mode with fewer entries.
Nonempty per-name env/vault selections are refused in this mode. To switch an
existing selection to global use, clear it explicitly:

```sh
oc-box credentials --project ~/devel/demo --credential-mode vault --clear-credentials
oc-box --project ~/devel/demo
```

In `selected` mode, only the explicitly selected env/vault names are delivered,
plus the launcher's fixed runtime settings and noncredential language/color/
model-routing preferences. This replaces automatic suffix forwarding and global
`pass_env`, not just supplements them. Vault and env names cannot overlap.
Uppercase credential names cannot override loader/shell/host runtime settings
such as PATH, BASH_ENV, LD_PRELOAD, OPENCODE_AUTH_CONTENT, or OC_BOX variables.
Names append/deduplicate; `--clear-credentials` clears both lists before adding.

```sh
oc-box credentials --project ~/devel/demo --credential-mode selected \
  --clear-credentials --vault-secret PERSONAL_GITHUB_TOKEN --vault-secret BRAVE_API_KEY
oc-box --project ~/devel/demo
oc-box credentials --project ~/devel/demo --credential-mode env --clear-credentials
```

Explicit `env` mode retains legacy automatic suffix/pass_env forwarding. It may
also supplement inherited variables with selected vault names; a vault value
then wins over an inherited same-named env value. Saved `vault` mode with runtime
V1 uses legacy env forwarding without unlocking all-global entries; explicit
old env/selected vault selections continue to work as before.

A normal owning start/reset/import/web unlocks once when using a present vault
in global mode or when selected vault names exist. The decrypted values stay
only in the launcher's memory/context and private container process environments. They
are not written to the workspace metadata, host os.environ, command arguments,
config files, or a cache. Values reach the container through Podman's inherited
env names; the vault and passphrase are never mounted. Wrong passphrase, corrupt
configured vault, missing crypto support, or missing selection aborts before
container setup/reset deletion. No vault present permits the default/global V2
env-file fallback; an initialized empty vault
unlocks and delivers no vault entries, with `secrets set NAME` guidance.

V2-only `--no-vault` on owning start/reset/web skips vault entries once without
saving policy: global mode uses legacy env forwarding for that invocation;
explicit env/selected modes retain their env constraints. It is rejected on
attached clients and all unrelated commands. Attach uses the already-running
service and never unlocks or refreshes credentials.

Informational commands, maintenance terminal, explicit history sync, stop,
repair, and upgrade never unlock. The maintenance shell's clean environment
rules remain unchanged. Configuration/auth copying is an independent feature:
these selections do not remove embedded credentials in copied config, provider
or MCP auth files, project files, raw Podman create-time Env settings, previous
processes, or previously saved container data. Selection is reduced forwarding,
not an isolation boundary from secrets already inside the container. Delivered
keys remain readable by the agent/tools with normal container permissions.

### backup

Create one encrypted `.ocbox` file for an existing workspace (available since
1.0.0). Requires host age/age-keygen, Python, rootless Podman, and Linux memfd
support; it does not require the vault
crypto extra or unlock the credential vault. The command must be first, with
its own options after it. Use --project/--workspace or the current directory.

```sh
oc-box backup --project ~/devel/demo --output /backup/demo.ocbox
oc-box backup --workspace WORKSPACE_ID --portable --output /backup/demo-portable.ocbox
```

The workspace lock requires its active OpenCode launcher or maintenance shell
to exit. The command verifies marker/physical identity and resource ownership,
then stops the container if needed; it remains stopped afterward. Host editors,
builds, and other processes must not change project files during capture. The
launcher lock cannot quiesce unrelated host writers. Project and container
configuration must be intact; missing containers and unknown extra bind mounts/
volumes are refused rather than silently omit outside data.

Full backup (default) captures the complete project including `.git`, untracked
files and unfinished edits; the private home with the live OpenCode SQLite DB,
subagent transcripts, snapshots, copied config/auth, and caches; registry/resume
evidence; and a committed OCI image of the modified container OS. Mounted project
and home are backed up separately, not folded into the image. Portable mode
omits that OS image; system packages/SDKs must be recreated after restore.
Neither mode captures running processes, kernel state, devices, host drivers,
the host global database, or arbitrary paths outside those components.
Without `--host`, neither mode captures the host-wide vault or host config.
Env files inside the selected project are project data and are
included; host env files outside it are not read.
Workspace credential modes/policies are recorded; see
[restore](#restore) for when they are applied again. A full workspace
backup can include config/auth values already persisted inside the workspace,
even though normal vault forwarding itself does not write them to config.

Default encryption asks for a new/confirmed masked backup passphrase (default
minimum 8 characters), separate from the vault password. Set
`backup_min_passphrase_length` in host oc-box config or use
`--min-passphrase-length N` for this backup. Both accept integers from 8 to 1024;
longer passwords are allowed up to 1024 UTF-8 bytes. Blank/short/mismatched input
is rejected, rather than asking age to generate a password. oc-box passes the
validated password to standard age through a private, echo-disabled terminal;
no password enters argv, environment variables, or plaintext files. Age still
provides the cipher/KDF and prompts directly when unlocking existing backups,
which are not restricted by the current creation minimum.
For unattended encryption use a classic native age X25519 public recipient (`age1...`; on `age 1.4+` pass `-pq=false` so `age-keygen` emits a classic X25519 key instead of a post-quantum `age1pq1...` recipient), repeatable:

```sh
age-keygen -pq=false -o ~/.config/backup-age-key.txt
age-keygen -y ~/.config/backup-age-key.txt
oc-box backup --project ~/devel/demo --recipient age1PUBLIC_KEY \
  --output /backup/demo.ocbox
```

The generated private key file is sensitive and should remain 0600 outside
project/container access. The public recipient may be stored in a scheduler.
Keep the private identity/backup passphrase separately; losing it makes the
backup unrecoverable. Age plugins/SSH identities are not accepted in format v1.

The envelope contains fixed-name age-encrypted components plus an encrypted
manifest and age-protected per-backup private key. The manifest authenticates
component SHA-256 digests/sizes; all components use age authenticated streaming
encryption. Plaintext streams through pipes, and secret keys/captured stderr use
anonymous memory. Temporary backup staging contains ciphertext only. At most
16 TiB ciphertext/expanded archive bytes per component and 2 million entries
are accepted in format v1. The output parent must exist outside the project,
registry, and private home, on a Linux filesystem that supports unnamed
temporary files (`O_TMPFILE`) and linking them via procfs. New output is
published atomically without replacing an existing file and has 0600 permissions.
The launcher opens the unnamed output before stopping a running workspace.
Expect enough free space for staged ciphertext, final output, and a temporary
committed image. If publication cannot be confirmed after linking, a complete
ciphertext file may remain: inspect it with `backup-info` before retrying. The
source remains stopped, not reset/deleted. The temporary capture image is
removed by its unique tag; shared base images remain.

### Include host settings for migration

On supporting stable and development releases, `backup --host --output FILE`
creates a host-only encrypted
archive, without a workspace or Podman. Add `--project PATH` or `--workspace ID`
to include these settings in a full workspace backup; `--portable` selects
a workspace plus host settings without the container OS image.

The host component includes exact file bytes for oc-box's host `config.json`,
the existing encrypted vault, the native OpenCode user configuration tree, and
native legacy `auth.json` and `mcp-auth.json` when present. It uses the current
XDG configuration and data roots. Keep host settings and credentials idle
while capturing them; the files are not snapshotted as one transaction.
Files outside those roots, symlinks, special
files, nested mounts, runtime state and the native host database are not
captured. `.git`, `.cache` and `node_modules` directories in the profile are
skipped; other unsupported entries are refused instead of silently omitted.
Folders and files that someone other than you can write to are refused; group
write from your personal group, as with Ubuntu's `002` umask, is fine.
Limits are 128 files, 64 directories, 800 KiB for configuration and legacy auth
combined, and 2 MiB for the encrypted vault.

Add `--opencode-auth-export FILE` for native V2 provider and MCP login records.
Supply the native `opencode auth export --standalone` output in a private
regular file (0600) outside every archived directory, or pass `-` to read it
directly from a pipe without a plaintext export file. This is explicit: the backup does not start OpenCode or
open the native database itself. Only run the export with a trusted native
configuration and keep other writers idle.

```sh
oc-box backup --host --output /backup/host.ocbox
set -o pipefail
opencode auth export --standalone | oc-box backup --host --project ~/devel/demo \
  --opencode-auth-export - --output /backup/demo-and-host.ocbox
```

Treat this archive and its age identity/passphrase as sensitive. The vault
remains separately encrypted with its original passphrase. This is neither a
whole-machine backup nor a credential revocation mechanism.

### backup-info

Decrypt/verify a backup's manifest and ciphertext checksums without starting
Podman or extracting workspace contents. Requires `age`, `age-keygen` and
Linux anonymous-memory file support. Use a controlling terminal for passphrase
backups or a native private `--identity` file for recipient backups.
Default output (or explicit `--json`) is JSON metadata including kind, source
path/ID, architecture, component
sizes/checksums, saved session IDs, settings, and documented limitations. Raw
additional Podman option values are omitted to avoid printing saved secrets.
It never prints archived file contents or the host vault and does not execute
container image code. Metadata itself may contain private paths/session names.
Host-only inspection reports the archive type and version, not filenames from
the host profile, setting values, or credential records.
Use `--table` for a bounded field/value view of supported archive metadata.
It omits raw Podman values and unknown manifest fields. For a standalone
workspace archive, JSON includes `configuration.standalone: true` and the
pinned `configuration.opencode_version`, and `--table` prints
`Mode: standalone (OpenCode VERSION)` above the metadata table.

```sh
oc-box backup-info /backup/demo.ocbox
oc-box backup-info /backup/demo.ocbox --table
oc-box backup-info /backup/demo.ocbox --identity ~/.config/backup-age-key.txt
```

Inspection stages only encrypted envelope components while checking them.
Opening any backup unpacks those components first, which needs about as much
free space as the backup file. They go to `/var/tmp`, because the default
temporary directory is often held in memory, or to `TMPDIR` if you set it.
It authenticates the manifest and binds component ciphertext to it; restore
also verifies every age data stream through its final authentication chunk.
Wrong keys, corruption, missing/extra components, unsupported versions, or unsafe
outer envelope paths are rejected before restore activation.

### restore

Streaming failures identify the producer/consumer exit code and a fixed category
(for example exhausted storage, permission denial or archive rejection); private
tool stderr is never printed. Full image load also needs Podman's host temporary
image space (normally `/var/tmp`), in addition to destination image/private-home
storage. Backup/restore subprocesses honor an explicit `TMPDIR` so host temporary
image files and encrypted-component staging can use a suitable filesystem when
`/var/tmp` is too small. The image is saved and loaded through a private
`oc-box-image-*` folder there (or in Podman's configured image temporary
directory), which is removed afterwards, also after an interruption:

```sh
TMPDIR=/mnt/scratch oc-box restore /backup/demo.ocbox --project ~/devel/demo-restored \
  --identity ~/.config/backup-age-key.txt
```

The directory must exist and be usable by your regular user. This changes
temporary placement, not Podman's image-store location or its storage quotas.
Filesystem-wide free bytes do not establish user/project quota headroom.
Keep the encrypted source archive after failure and use a new absent
destination after incomplete-restore cleanup; no failed staging is activated.

Restore into a **new, nonexistent** host project destination. Never overwrites
an existing directory or workspace; there is no --force/--replace mode. Run on
the host as your regular user after installing age. The active source workspace
does not need to be removed: this is a fresh independent environment.

```sh
oc-box restore /backup/demo.ocbox --project ~/devel/demo-restored
oc-box restore /backup/demo.ocbox --project ~/devel/demo-restored \
  --identity ~/.config/backup-age-key.txt
```

It decrypts/verifies the manifest, checks architecture/settings, stages project
files in a private sibling directory, creates a fresh labeled home volume, and
streams its extraction under podman unshare for container UID/GID mappings.
Registry content is retained as `recovered-registry/` evidence, not activated as
arbitrary create commands or old host-archive paths. Then a full backup loads
the captured OCI image; portable mode selects the original distro catalog image.
Only after component restoration succeeds does atomic no-replace rename publish
the project and record its actual destination identity with fresh IDs.

Of [Factory](#factory)'s state, only the
[required checks](#factory--required-checks) are activated. The restored
workspace has no list of runs, so a result that was not applied before the
backup cannot be applied there. Saved run reports do not come back and saving
them is off again, and the MCP servers and local services you allowed are set
again with `factory tool-keys` and `factory services`. Apply the results you
want before you back up.

The new environment is **created but not started**. Its resume selection keeps
the original conversation IDs and complete container DB. Original private home
and in-container project paths remain the same; `container_project` in metadata
can differ from the new host project. Existing session snapshots/tool paths need
no database rewrite. Status reports both paths when different. Host archive
sync from a restored workspace uses fresh namespaced archive IDs and the new
host project. Old host archive associations are not reused/deleted.

Normal startup still copies the current host config/auth and checks the exact
host OpenCode version for standard workspaces. Standalone workspace archives
preserve `standalone: true` and their pinned `opencode_version` on restore
without requiring host OpenCode: on a full standalone restore the container OS
and private home are restored directly; on a portable standalone restore the
first normal start installs the pinned OpenCode release inside the container
without needing host OpenCode. The archive's device/extra Podman settings are recorded
as requirements but **not automatically activated**. The restored image's
environment and declared volumes are cleared, image healthchecks are disabled,
and a fixed entrypoint is used;
backup image hooks, startup commands, external mounts, and host device settings
are not trusted as new host launch privileges. Full restores retain OS files,
which are executable code when you later start/use that environment: restore
only trusted backups. Portable restores recreate baseline tools on first normal
launch and need custom system dependencies reinstalled. Host drivers and CPU
architecture are not portable; this initial format requires a matching CPU
architecture even for portable mode because cached home binaries may be native.

Extraction refuses traversal, duplicate/excessive entries, special devices/
FIFOs/sockets, sparse extensions, oversized metadata, hardlinks outside earlier
regular entries, and any write through a symlink ancestor. Project files become
owned by the current host user; private-home ownership is mapped in the rootless
namespace. Regular modes/timestamps/symlinks/hardlinks are kept, but setuid/setgid/
sticky bits, ACLs, xattrs, and source SELinux labels are not restored. New project
mounts use Podman's normal :z relabeling. Symlink targets may name outside paths
but are never followed during extraction; check them before later host use.
Restored project and staging roots are kept private (0700), even if the original
root had broader permissions; permissions of ordinary files/subdirectories remain.

The workspace restore does not unlock a vault or by itself install archived
host settings. A restored workspace starts with credential mode `none`, on 1.x
and 2.x alike, so no host environment variables or vault entries reach it until
you choose with `oc-box credentials`. Restore archived host settings explicitly
as described below. Outside env files are excluded.

**Archived credential policy.** A backup stores the workspace's credential mode
and selected names (never values). The restored container's files come from the
archive, so restore does not install a policy that could hand them host
credentials unless you approve it. It shows the mode and names on your terminal;
type `keep-credentials` to keep them. Anything else, or no controlling terminal,
leaves mode `none`. The dashboard's restore review shows the same names and has a
field for the same phrase. For a host-linked workspace, approving also copies your
saved OpenCode logins and any secrets typed into your OpenCode configuration.

**Current restore rules.** Restore records, in the workspace registration, the
two rules below about `vault` fallback and saved logins. A workspace restored by
a release that did not record them keeps its previous behaviour: `vault` falls
back to `env` forwarding, and saved logins are copied in mode `none`. An earlier
release run after a rollback ignores the record and behaves that way too. Restore
the archive again to apply the rules to an older restore.

A workspace restored under the current rules never widens a `vault` policy to environment forwarding.
Where no vault can serve it (OpenCode 1.x, `--no-vault`, or no initialized
vault), it forwards no host variables. Choose `env` or `selected` to forward
some. Saved logins and the secrets typed into your OpenCode configuration are
still copied there, as the approval prompt says.

To enable credentials later, for example:

```sh
oc-box credentials --workspace WORKSPACE_ID --credential-mode vault
oc-box credentials --workspace WORKSPACE_ID --credential-mode selected --env-secret NAME
```

Use `env` for automatic `_API_KEY`/`_TOKEN` and `pass_env` forwarding. While
such a restored workspace's mode is `none`, it also receives no saved OpenCode login
(provider or MCP) from this host, although other `none` workspaces do. Approving
the archived policy, or saving another mode, copies them on the next launch of a
host-linked workspace; `--credential-mode selected` without names copies only
those logins. Logins already stored inside the archive come back with it. Restore
only archives you trust.

Copied auth/config and secrets stored in project/home/OS are part of
the encrypted payload and remain present after restore. A failed operation
cleans only its verified new project/volume/container/registry and preserves
original environments. If cleanup cannot verify staging or resource ownership,
it retains a blocked incomplete registration for host inspection instead of
deleting unverified data. Loaded OCI images
may remain in shared Podman image cache after failure; no global prune is used.
The host registry journals fresh resource IDs and `restore_staging_project`
before payload extraction. An interrupted or failed-cleanup entry has
`restore_incomplete: true`; list/status can expose its ID without launching it.
Inspect the staging location, use plain `purge --workspace ID` for its managed
resources (which skips history sync for incomplete restores), and retry to a new
destination. Orphan staging directories may need manual host removal after
inspection; the launcher never deletes a caller-supplied tree on marker alone.

### Restore host settings on a new machine

Install oc-box, age and the required OpenCode version on the destination host;
install rootless Podman for a workspace restore. Stop OpenCode and other writers,
and use fresh destination paths. Host restore never replaces an existing target,
even if it is empty or appears identical. In particular, do not launch OpenCode
on the destination before restoring a native profile and its fresh V2 store.

```sh
oc-box restore /backup/host.ocbox --host
oc-box restore /backup/demo-and-host.ocbox --host --include-opencode \
  --project ~/devel/demo-restored
```

`--host` restores oc-box settings and the encrypted vault, without unlocking
it. `--include-opencode` additionally requires typed consent on the controlling
terminal before restoring native files and any supplied native V2 export.
Restored settings can enable forwarding, updates or system-journal mirroring.
Restored OpenCode configuration and plugins can execute code or change
permissions on the next launch. Only restore trusted archives. Native V2 import
tries any stable OpenCode 2.x release. It requires a Linux `/dev/shm` tmpfs,
no active managed OpenCode config, and a fresh credential destination. Before
publishing, it verifies the native import/export round trip and that the new
database contains no unexpected saved work. An incompatible native release
fails without installing a database; an existing database is never merged.
Credential validity on a new host is not guaranteed.

Host files are published without overwrite, privately, one file at a time.
This requires a Linux filesystem supporting anonymous temporary files and
no-overwrite links. Workspace and host publication are not one transaction: if
host activation fails after the workspace restore, the restored workspace
remains stopped and successful host changes are reported rather than rolled back.
Host XDG location references, external plugin dependencies, shell environment
files, hardware/device mappings and installer-specific state are not remapped
or activated. A full archive with the host component preserves the supported
settings without re-entering them, not every external dependency.
Host registries, activity journals, dashboard favorites and per-workspace UI
preferences are not activated from the archive.

## Options

### -h, --help

Use `oc-box --help` for a short index of commands grouped by purpose. Use
`oc-box COMMAND --help` to see the syntax and options for one command.
Launcher commands group only the options that apply to that command; commands
with dedicated help pages keep their existing layouts. `-h` is the short form
in both cases. Startup still defaults to `start` when no command is given;
use `oc-box start --help` for startup options.

For example, `oc-box start --help` shows `--journald` and `--no-journald`,
which control whether that launch mirrors activity events to the system
journal. `oc-box logs --help` shows the reader's `--journald`, which selects
existing mirrored entries instead of the private journal. It does not enable
mirroring.

Help does not require or look up a workspace, take locks, access the vault,
call Podman, or read or write launcher state, including the activity journal.
For full option semantics, defaults, and examples, use this command reference
or the installed `man oc-box` and `info oc-box` manuals.

### --min-passphrase-length N

Set the minimum character count for a new vault or backup passphrase for this
operation. Accepted only with `oc-box secrets init`, `oc-box secrets passwd`,
and `oc-box backup`; it is incompatible with backup `--recipient`. N must be an
integer from 8 to 1024. The default is 8 unless the corresponding host config
key `vault_min_passphrase_length` or `backup_min_passphrase_length` is set; this
flag overrides that key without saving it. Passwords may exceed the minimum,
subject to the 1024 UTF-8-byte limit. These saved keys are refused when someone
other than you can write to `config.json` or its folders; your personal group, as
with Ubuntu's `002` umask, is fine. Unlock/restore never enforces a new creation
policy against an existing password. The number is public policy, not a way to
pass a password in argv. For example:

```sh
oc-box secrets init --min-passphrase-length 8
oc-box secrets passwd --min-passphrase-length 16
oc-box backup --project ~/devel/demo --output /backup/demo.ocbox \
  --min-passphrase-length 12
```

### --feature FEATURE

Doctor-only, repeatable. Limit the dependency report and exit-status evaluation
to named features. `oc-box doctor --feature backup-info` checks age and memory
support without requiring Podman or host OpenCode. With no selector, report all
features and evaluate launch prerequisites for the exit status. Use
`oc-box doctor --help` for the complete accepted names.

### --maintenance

Terminal-only. Open the restricted maintenance shell instead of a live V2
session client. This retains the existing allowlisted environment, no host
credential forwarding/unlock, no config/auth refresh, no startup profiles and
no persistent shell history. Maintenance holds the exclusive workspace lock;
exit the active owner first. Without this flag, terminal joins an active V2
session's actual persistent shell PTY; 1.x continues to use
the existing maintenance shell.

### --read-only

With `tui`, disable session changes, terminal attachment/control, backup
creation/restore, workspace removal and host logging saves. The dashboard
does not delete archive files in any mode. Inspection
and refresh remain available. Explicit native host Connect reuses an existing
host service or runs a temporary local server closed on Disconnect; this flag
is not an offline/service-free mode. Opening
the dashboard itself does not start a workspace or unlock credentials.

With `web`, open Studio in read-only mode without Send, composer setters,
terminals, or browser-initiated manager mutations. Mutually exclusive with
`--send-only`.

### --demo

Tui-only. Use synthetic data, force read-only mode and ignore workspace selectors.
No host service, real registry, journal or workspace action is used. A demo may
run inside a container but still requires optional TUI dependencies and an
interactive terminal. It is not live host acceptance.

### --port N

Web only. Select the host-loopback Studio manager port: 0 (default) chooses a
free port; explicit ports are 1..65535. Binding failure is reported without
replacing an existing listener. A port that only the connections of an ended
Studio still hold can be used again at once, so Studio can be restarted on the
same port. The sibling native origin and container service
loopback ports stay ephemeral and private, except that `--ssh --port N` puts the
native origin on `N+1`, so that a saved tunnel keeps working; Studio refuses to
start unless both are free. `--ssh-host` forwards whatever ports the two ends
agreed on.

### --no-open

Web only. Print the one-use Studio browser link instead of invoking the host
browser. Studio still runs until Ctrl-C or workspace stop.

### --ssl

Web only. Serve Studio over HTTPS/WSS using a fresh per-run ECDSA P-256 leaf
certificate generated via system `openssl` and loaded directly into SNI-isolated
in-memory `ssl.SSLContext` objects (all temporary key files are unlinked before
serving begins). Works identically with both host-linked and `--standalone`
workspaces because Studio HTTPS always terminates on the host loopback.

- **Default local mode (burn-after-signing ephemeral session CA):** Mints an
  ephemeral `.localhost`-constrained ECDSA P-256 root CA (`nameConstraints =
  critical,permitted;DNS:.localhost,excluded;IP:...`, 1-day validity), signs the
  single per-run dual-origin leaf certificate, and **immediately destroys the CA
  private key before serving or touching browser trust**. Imports only the
  public CA certificate into verified Brave/Chromium (`~/.pki/nssdb`, Flatpak)
  and Firefox NSS databases via `certutil` under an `flock`-backed session lease
  (zero password prompts, zero browser warnings in already-open Brave and
  Firefox), automatically removes it on exit, and sweeps stale entries from any
  previously killed sessions without disturbing live concurrent Studio sessions.
- **Explicit warnings & automatic fallback (never silent):** If `openssl` is
  missing, fails closed with the exact install command for your Linux
  distribution. If `certutil` or initialized browser NSS databases are missing
  locally, prints an explicit warning with your distribution's `certutil`
  install command and falls back to transient self-signed HTTPS with an
  automatic **same-tab redirect bounce** (`manager` → `native
  /oc-box/studio/tls-bounce` `303` → `manager`, 5-minute pairing window).
- **Over `--ssh` / `--ssh-host`:** Uses transient self-signed HTTPS with
  automatic same-tab bounce (refusing any plain `http://` downgrade).

```sh
# Local HTTPS Studio (default burn-after-signing ephemeral session CA; 0 prompts, 0 warnings):
oc-box web --project ~/devel/demo --ssl

# Local HTTPS Studio using your persistent encrypted CA (--ssl-install-ca):
oc-box web --project ~/devel/demo --ssl --ssl-persistent-ca

# Local HTTPS Studio skipping browser NSS completely (transient self-signed + same-tab bounce):
oc-box web --project ~/devel/demo --ssl --ssl-self-signed

# Remote SSH-forwarded transient HTTPS Studio in one command:
oc-box web --ssh-host user@devbox --project /work/demo --ssl

# Inside an existing remote SSH session:
oc-box web --ssh --ssl --project ~/devel/demo
```

### --ssl-persistent-ca

Web only (requires `--ssl`; mutually exclusive with `--ssl-self-signed`; local
launches only). Signs the ephemeral per-run leaf certificate using the
persistent passphrase-encrypted `.localhost`-constrained CA previously created
with `oc-box web --ssl-install-ca` (prompts independently on `/dev/tty` for the
Studio CA passphrase, strictly separate from `credentials/vault.json`).

### --ssl-self-signed

Web only (requires `--ssl`; mutually exclusive with `--ssl-persistent-ca`).
Skips browser NSS trust databases completely and serves a transient self-signed
certificate with an automatic same-tab redirect bounce (`manager` → `native
/oc-box/studio/tls-bounce` `303` → `manager`).

### --ssl-install-ca

Web host-only standalone command (cannot be combined with Studio launch or SSH
options; never starts, unlocks, or mutates workspaces). Creates a persistent
private local ECDSA P-256 root CA under `~/.local/share/oc-box/web-tls/studio-ca/`
(mode `0700`, excluded from container mounts) for use with
`oc-box web --ssl --ssl-persistent-ca`:

- **Critical X.509 `nameConstraints`** (`permitted;DNS:.localhost` and excluded
  IPv4/IPv6 ranges) and 1-year validity, so browsers cryptographically refuse
  any certificate signed by this CA for public internet domains or IP addresses.
- **Passphrase-encrypted PKCS#8 private key (`ca-key.pem`):** Key generation is
  piped directly from `openssl genpkey` into `openssl pkcs8 -topk8 -v2
  aes-256-cbc -scrypt` via a kernel pipe using a dedicated Studio CA passphrase
  prompted on `/dev/tty` (strictly independent from `credentials/vault.json`; no
  plaintext CA private key is ever written to disk, and no `cryptography`
  package is required).

After explicit typed controlling-TTY confirmation (`TRUST LOCAL CA`), installs
only the public CA certificate into verified Chromium/Brave/Chrome (including
Flatpak) and Firefox user NSS trust stores via system `certutil` (with
post-approval TOCTOU and `pkcs11.txt` checks). If `certutil` is unavailable,
warns with your distribution's install command and prints the `ca.pem` path for
manual browser import.

```sh
oc-box web --ssl-install-ca
```

### --ssl-remove-ca

Web host-only standalone command (mutually exclusive with `--ssl-install-ca`;
cannot be combined with Studio launch or SSH options). Removes the persistent
local Studio CA (and any orphaned ephemeral session CA entries) from verified
user Chromium/Brave/Firefox NSS trust stores via system `certutil` and deletes
`~/.local/share/oc-box/web-tls/studio-ca/`. Remains available even on GitHub
installations where Studio was omitted or removed (`--no-studio` /
`--without-studio`).

```sh
oc-box web --ssl-remove-ca
```

### --ssh

Web only (mutually exclusive with `--ssh-host`). Run on a remote host inside an
SSH session to prepare Studio for SSH port forwarding: implies `--no-open`,
keeps both Studio origins bound strictly to `127.0.0.1`, extends the initial
one-use pairing window to 5 minutes, and prints step-by-step instructions with
both bound browser loopback ports (`manager` and `native`), a ready-to-copy
two-port `ssh -N -L` command, the one-use Studio URL, and a one-command
`--ssh-host` tip while keeping the internal container service port private.

```sh
# On the remote host:
oc-box web --ssh --project ~/devel/demo

# Fix both ports, 18080 and 18081, for a tunnel you save:
oc-box web --ssh --project ~/devel/demo --port 18080
```

Over SSH the Factory view follows and steers runs, which includes answering a
planner's question. Starting, applying, recovering and discarding stay on this
computer. See
[over SSH and from a phone](#factory--over-ssh-and-from-a-phone).

### --ssh-host DEST

Web only (mutually exclusive with `--ssh`). Run on your local machine to open a
remote host's Studio in your local browser in one command without needing local
Podman or local OpenCode. Requires an explicit `--project REMOTE_PATH` or
`--workspace ID` so remote `$HOME` is not selected implicitly. Uses OpenSSH
multiplexing with a private `0700` `ControlPath`, `ForwardAgent=no`,
`ForwardX11=no`, `ClearAllForwardings=yes`, `GatewayPorts=no`, and
`ExitOnForwardFailure=yes`, locates remote `oc-box` on remote `PATH` or standard
user install directories (`~/.local/bin/oc-box`,
`~/.local/share/oc-box/bin/oc-box`, `/usr/local/bin/oc-box`), forwards both
remote Studio loopback ports 1:1 on `127.0.0.1`, and opens the Studio link
locally once both tunnels are active (unless `--no-open` is passed). Remote
vault, backup, and confirmation prompts remain on the interactive SSH terminal.

```sh
# Standard remote project launch (opens local Chromium/Brave automatically):
oc-box web --ssh-host user@devbox --project /work/demo

# Using an ~/.ssh/config host alias and an existing remote workspace ID:
oc-box web --ssh-host devbox --workspace aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

# Read-only inspection without auto-opening a browser window:
oc-box web --ssh-host user@devbox --project /work/demo --read-only --no-open
```

### --remote-oc-box PATH

Web only (requires `--ssh-host`). Override the remote `oc-box` executable name
or path (`/...`, `~/...`, or command name) instead of searching remote `PATH`
and standard user install locations.

```sh
oc-box web --ssh-host user@devbox --project /work/demo --remote-oc-box '~/.local/bin/oc-box'
oc-box web --ssh-host user@devbox --project /work/demo --remote-oc-box /opt/oc-box/bin/oc-box
```

### --session ID

With `terminal`, select an existing session in the running OpenCode V2 workspace.
The session must be verified at the workspace's native project directory.
This option cannot be combined with `--maintenance` and does not create a conversation.

With `web`, explicitly open an active native root session at the workspace's
registered project directory. When attaching in default interactive mode
without `--session`, Studio tries the owner's remembered session, then open
terminal tabs or recent root sessions. It skips sessions that cannot be
verified as active roots at that directory. If none qualify, Studio opens
the workspace views without selecting a session.

With `attach`, required in both direct and broker modes. Select the exact native
target session, for example `--session ses_example`, at the running workspace's
native project directory. A workspace ID, host archive association or session at
a different/nested directory is not sufficient. Observed archived sessions and
staged native reverts refuse; no default session is inferred.

### --broker

Attach-only. Keep a foreground host-terminal client-MCP broker open for explicit
`request_image` proposals and one-use `read_attachment(id)` image retrieval.
Every file requires independently typing `attach` in the host terminal.
Incompatible with positional PATH, `--text`, `--send` and `--acknowledge-risk`.
It does not intercept native paste/drop, browse folders or grant live file access.

### --text TEXT

Direct attach-only. Set the text of the native image user message. The default
is `Please examine this host image.` This is not a draft prompt or an instruction
for the host broker. Forbidden with `--broker`.

### --send

Direct attach-only. Request native queueing and `resume: true` for the image user
message; omission requests `resume: false`. Active native execution can still
consume queued input without this flag. Neither setting guarantees stopped
inference or creates a draft attachment chip. Forbidden with `--broker`.

### --acknowledge-risk

Share and direct attach-only. Replace typed host disclosure confirmation for
explicitly authorized noninteractive use, without suppressing the warning.
This is not blanket native permission approval. Forbidden with `attach --broker`,
where every file always needs independent typed host approval.

### --project PATH

Select a project directory; for `restore`, this instead names a new, nonexistent
destination. Relative paths resolve from the host working directory. Quote paths
containing spaces. For lifecycle commands and `preferences`, the default is the
current directory. For status, omission means all workspaces.
For `tui`, it initially selects a registered project; omit both selectors
for the registered workspace overview. `tui` accepts only one selector.
For `logs`, it filters journal entries by a registered project path, cannot be
combined with `--workspace`, and does not default to the current directory.
The project must not be the host home, `/`, `/home`, the oc-box registry, or a
directory containing trusted launcher/state files, and must not overlap `/etc`,
`/proc`, `/sys`, `/dev` or `/run`. Colons, commas, and line
breaks in the project path are unsupported because of Podman mount syntax.

```sh
oc-box --project "$HOME/devel/my project"
```

### --workspace ID

Select an existing workspace by its full 32-character ID from `oc-box list`.
This works from another directory and allows cleanup after the project is
deleted. Starting, syncing, or resetting still needs its original project
directory. The identity marker and registry are not interchangeable with
OpenCode session IDs. Example: `oc-box --status --workspace WORKSPACE_ID`.
For `logs`, this is an exact workspace ID filter and cannot be combined with
`--project`.

### --private-home

With `repair --workspace ID`, record the persistent filesystem identity of an
existing converted private home after typed confirmation. The workspace must
be stopped, and an older receipt must not already have a persistent baseline.
Matching the old inode number does not prove past identity; confirm only if you
independently know this is the original volume. This does not start the
container, change its runtime floor, or move conversations.

### --status

Report CPU, RAM, storage, state, limits, and sessions without opening OpenCode.
Equivalent to `status`. Only selectors and `--json` or `--table` apply. It cannot be combined
with another command, session mode, resource change, or deletion action.

### --json

Emit status as one JSON object with `sampled_at` and `workspaces`. Sizes are
numeric bytes and unavailable values are `null`; notes explain partial results.
Progress goes to stderr, not the JSON stream. Doctor uses its own versioned
feature/dependency schema. `logs` instead emits JSON Lines, one event per line,
not a single JSON object or array.
`preferences` reports one object with the effective workspace UI settings on a
read or a save; `--json` does not stop explicit preference changes from saving.
`backup-info` already defaults to JSON. `--json` and `--table` are mutually exclusive.

```sh
oc-box --status --json > status.json
```

### --table

Select human-readable tables instead of JSON or the usual text. Available with
`status` (including `--status`), `logs`, `preferences`, `doctor` and
`backup-info`. It uses the same source, filters and exit status as the
corresponding report. Status and backup inspection tables show bounded
metadata and omit saved Podman option values. It is mutually exclusive with
`--json` and does not apply to `logs --path`.

```sh
oc-box backup-info /backup/demo.ocbox --table
oc-box logs --follow --table
```

### --level debug|info|warn|error

For `logs`, set the minimum severity displayed, from `debug` (all levels) to
`error` (errors only). Default: `info`, or all levels with `--tail`. This is a read filter; it does not change
what gets journaled or what an owning launcher prints.

### --limit N

For `logs`, set the maximum number of matching retained entries in the initial
output, from 1 to 10,000. Default: 100, or 10,000 with `--verbose=ALL`.
Rotation may leave fewer entries available.

### -f, --follow

For `logs`, keep displaying newly retained matching entries after the initial
output. Follow is best-effort: entries rotated out before they are read cannot
be recovered. Stop following with Ctrl-C.

### --tail

Show recent environment preparation tasks and their results instead of general
activity, then exit. Add `-f` (or `--follow`) to watch new preparation records
live. This is read-only, uses a separate ring under the same private log directory
(including any `--log-dir` override), and does not show raw installer streams.
It cannot be combined with `--journald` or `--path`.

### --details

For private `logs --tail`, include fixed-category records saved with
`--capture-preparation` alongside the task summaries. It supports the same
selectors, severity filters, output formats, and follow mode as `--tail`.
It requires `--tail` and cannot be combined with `--journald` or `--path`.

### --journald

For `create`, `start` (including when the command is omitted), `reset`, `stop`,
`sync`, `terminal` and ordinary `web`, enable best-effort system journal
mirroring for this invocation, overriding the saved `logs.journald` choice. The
private journal remains primary. Do not combine with `--no-journald`.

For `logs`, read this user's mirrored activity events from the local system
journal instead of the private file. Requires a usable local `journalctl` and
access to those records. It does not enable mirroring, change journal settings
or fall back to the private file.

### --no-journald

For the same launcher commands as `--journald`, disable mirroring for this
invocation even if saved `logs.journald` is `true`. This does not disable
private journaling or change the saved choice. It does not apply to `logs`.

### --log-dir PATH

Override the saved `logs.directory` for this invocation of `create`, `start`
(including when the command is omitted), `reset`, `stop`, `sync`, `terminal`,
ordinary `web` or private `logs`. `PATH` is a directory, not a logfile. It must be absolute
after `~` expansion and cannot be `/` or include a `..` path component. An
append may create the directory privately; a read, including `logs --path`,
never does. Old logs are not moved or deleted. Do not combine with
`logs --journald`.

### --lifecycle-diagnostics

Show expanded launcher stage messages and fixed-category diagnostics for this
invocation of `create`, `start` (including when the command is omitted),
`reset`, `stop`, `sync`, `terminal` or ordinary `web`. Quiet output is the default and
there is no saved diagnostic setting. This option does not change native
OpenCode output, journaling or lifecycle results. See
[Launcher diagnostics](#launcher-diagnostics).

### --capture-preparation

For `create`, `start` (including when omitted), `reset`, `sync` and ordinary
`web`, save extra structured diagnostics from the preparation tasks that run during this
invocation. `sync --repair-interrupted` does not accept this option. Capture is
off by default. It records allowlisted npm error codes from selected quiet npm
installers and explicit results from instrumented native preparation checks.
Unrecognized npm lines can contribute to aggregate omission counts. The detail
journal stores structured fields rather than raw output or redacted copies of
installer lines.

Bare `--verbose` and `--verbose=ALL` keep the original live installer streams
on the console. With `--capture-preparation`, the launcher skips npm stream
classification in this mode and warns when that preparation runs; structured
check records can still be saved. If capture is unavailable, the launcher
warns and continues the original preparation. Read retained details with
`oc-box logs --tail --details`.

### --verbose[=LEVEL]

For `create`, `start` (including when omitted), `reset`, `stop`, `sync`,
`terminal` and ordinary `web`, emit validated activity diagnostics on stderr at the selected
minimum severity: `debug`, `info`, `warn`, or `error`. Levels are case-insensitive.
Activity diagnostics are buffered and may appear at command exit.
Bare `--verbose` means `--verbose=ALL`; both include every severity. With
`info`, `debug`, or `ALL`, the native TUI startup
notices also explain the enabled host-import features. Bare `--verbose` and
`--verbose=ALL` additionally restore the selected preparation tools' live
stdout and stderr for that invocation. Named severity levels alone keep those
streams quiet. Live installer output can contain sensitive details; avoid
recording or sharing it. Raw tool output still never goes to the activity
journal. The option does not suppress launcher warnings, refusals or prompts,
alter the interactive native OpenCode output, or change what gets journaled.

For `logs`, this is a read filter rather than a launcher setting. Use it instead
of `--level`; `ALL` includes all validated retained records within the read
bounds. It works with `--follow`, `--json` and the same explicit source choices.
It never changes the verbosity of an owning launcher; put `--verbose` on
`start` or `reset` to display live installer output.

### --path

For `logs`, display the effective private `activity.jsonl` pathname without
reading or creating the journal. Use `oc-box logs --path` alone or with
`--log-dir PATH`, not with `--journald`, workspace filters, `-f`/`--follow`,
`--tail`, `--details`, `--verbose`, `--json`, or `--table`. `--level` and `--limit` have no effect
when showing a path.

### --about

Print oc-box version, author Paulo Dias and email, OpenAI coding-assistant
contribution, GPL-3.0-or-later licensing, and source commit. No Podman or
workspace is required. Use alone, without lifecycle selectors/options.

### --version

Print oc-box's commit-derived version and exit without Podman. Stable releases
use `2.0.N+gHASH` (even minor on `master`); development builds use
`2.1.N.dev0+gHASH` (odd minor on `devel`). N is the full-history commit count
minus `VERSION_BASE_COMMIT_COUNT` (reset cleanly at the `2.0.0` / `2.1.0.dev0`
launch commits; earlier `1.x` series used baseline `29`). Each later commit
advances N; shallow history cannot supply a release identity. Tracked
uncommitted changes add `.dirty`. Untracked files do not. Installed copies
retain their installation-time identity in `build-info.json`; reinstall to
update it. This is separate from the host OpenCode version matched inside
containers. Use alone, for example: `oc-box --version`.

Earlier `0.1`/`1.0`/`1.5`/`1.6`/`1.7`/`1.8`/`1.9` installations retain their
original embedded identity until upgraded.
PyPI distribution metadata uses `2.0.N` for stable releases and `2.1.N.dev0`
for development releases, because public PyPI versions
cannot contain the local `+gHASH` suffix. Its packaged build-info still includes
the full source identity displayed by this command, so the exact Git commit is
retained even in a wheel/source distribution installed without Git.
Existing `1.x` installations retain their original embedded identity until
upgraded through their usual channel. The full monotonic Git `commit_count`
remains in metadata for upgrade ordering; no workspace reset or database
migration is required for the `2.0`/`2.1` transition.

### --distro NAME

Choose a supported distro for a new environment. The default matches the host
ID when supported; openSUSE Tumbleweed/Slowroll use Tumbleweed, other openSUSE
variants use Leap, and unknown hosts fall back to Tumbleweed. The image is a
distribution userland, not an exact clone of host packages or snapshot date.
Changing an existing workspace requires `reset --recreate --distro NAME`.

```sh
oc-box --project ~/devel/demo --distro tumbleweed
oc-box reset --project ~/devel/demo --recreate --distro debian
```

### --standalone

With `create` only, create an isolated standalone workspace whose OpenCode
binary, configuration, provider authentication, and session database stay
strictly inside the container's private home volume. No host OpenCode
installation is required, host history mirroring is disabled, and credential
forwarding defaults to mode `none`. Incompatible with `--runtime-guard`,
`--runtime-slots`, `--convert-legacy-container`, `--rebuild-legacy-container`,
and the live history sync and sync-sidebar switches.
See [create](#create).

### --opencode-version VERSION

With `create --standalone`, pin an exact canonical OpenCode 1.x or 2.x release
(such as `2.5.1` or `1.19.5`) instead of resolving the latest stable 2.x
release from npm. With `reset` on a **stopped standalone workspace**, update
the saved pinned OpenCode release without rebuilding the container OS; the next
launch installs and activates that release inside the container. Refused on
non-standalone workspaces.

```sh
oc-box create --project ~/devel/demo --standalone --opencode-version 2.5.1
oc-box reset --project ~/devel/demo --opencode-version 2.5.1
```

### --verify-runtime, --no-verify-runtime

With `create --standalone` (OpenCode 2.x only), `--verify-runtime` verifies the
container's installed OpenCode ELF binary SHA-256 against the official
`@opencode/cli` npm platform tarball (checking npm `dist.integrity` SHA-512 over
anonymous stdlib HTTPS, installing with `--ignore-scripts`, and materializing the
verified ELF) without needing host OpenCode or host `npm`. The verified SHA-256
is pinned in workspace metadata so subsequent launches and full-backup restores
detect binary tampering offline. Use `oc-box reset --verify-runtime` or
`--no-verify-runtime` on a **stopped standalone workspace** to enable or disable
verification later. Refused on non-standalone workspaces and OpenCode 1.x.

```sh
oc-box create --project ~/devel/demo --standalone --opencode-version 2.5.1 --verify-runtime
oc-box reset --project ~/devel/demo --no-verify-runtime
```

### --seed-config

With `create --standalone` only, make a one-time initial copy of host
`~/.config/opencode` into the new standalone container's private home during
creation. Secrets typed into that configuration are left out, as described under
[secrets in copied configuration](#configuration-and-environment). Later
launches do not re-sync host configuration automatically.

### --no-start

With `create` only, register and initialize the workspace and container, then
leave the container stopped instead of launching OpenCode.

### --check

With `upgrade`, preview the saved or explicitly selected published channel,
validate support for requested `--vault`/`--without-vault`,
`--tui`/`--without-tui`, and `--studio`/`--without-studio` options, or preview
`--rollback` / `--prune` targets without installing, deleting, or persisting
channel/feature preferences. Returns success when a version is available or the
installation is current; it is not an update-available exit code. Network errors
or unsupported requested feature changes return nonzero. Cannot be combined with
`--auto-update`, `--force`, workspace selectors or other commands.
Example: `oc-box upgrade --devel --tui --check`.

### --force

With `upgrade`, reinstall the selected published release even when already
current. This uses the verified GitHub installation or the verified Python
package manager and preserves supported extras and saved feature preferences. It
does not permit an implicit downgrade or change workspace state. Cannot be
combined with `--check`, `--rollback`, `--prune`, or `--auto-update`.
Example: `oc-box upgrade --force`.

### --rollback

With `upgrade` (active GitHub installations only), switch the launcher, manuals,
and Bash completion back to the retained previous local release under
`~/.local/share/oc-box/releases/` without contacting GitHub, and reconcile saved
optional-feature preferences with that release. With `--check`, preview the
rollback target without modifying the installation. Leaves the just-deactivated
release intact as the new rollback target so running `--rollback` again toggles
back. Does not roll back workspace or session state. A release from before the
wrapper recorded its Python interpreter gets its earlier wrapper back, which
looks `python3` up on `PATH`; upgrade again, and until then keep project folders
off `PATH`. If that release then rolls forward again, the newer one prints the
command that replaces the wrapper.

A rollback does not update the restored release's install record, so automatic
updates and automated `--uninstall` pause; both refuse rather than act on it.
`--rollback` (and `--check`) prints the command that restores them, usually
`oc-box upgrade --devel --force` for a development release and
`oc-box upgrade --stable --force` for a stable one. It installs the latest
published release of that kind, not necessarily the restored one, and saves that
channel. The channel option matters when the saved channel is stable and the
restored release is a development one: there `oc-box upgrade` and `--force`
alone leave it installed and still paused. `--force` is also needed when the
restored release is already the latest, as after rolling back twice, so
`--devel` without it can leave that case paused too. A release too old to have
`upgrade --force` is printed without it. A build installed from a checkout that
is newer than every published release can be left installed, or replaced by an
older published one; run that checkout's `python3 install.py` instead. Releases that
include this explanation also repeat the cause and command when `--uninstall`
or an automatic update refuses; older restored releases show their own shorter
messages.

Mutually exclusive with `--force`, `--prune`, `--stable`, `--devel`, `--vault`,
`--without-vault`, `--tui`, `--without-tui`, `--studio`, `--without-studio`, and
`--auto-update`. Python-package installations should pin or reinstall an earlier
version through `pipx`, `uv tool`, or `pip` instead.
Example: `oc-box upgrade --rollback --check` or `oc-box upgrade --rollback`.
If the restored release is too old for your group-writable installation folders
(a `002` umask), `oc-box` says so: rerun the public installer to move forward.

### --prune

With `upgrade` (active GitHub installations only), delete all unused old
immutable release directories under `~/.local/share/oc-box/releases/`
(`keep_previous=0`) while keeping the active release and any old release still
held open by a running launcher's `.install-use.lock`. Useful for immediately
reclaiming disk space from the retained previous release after removing optional
features (`--without-studio`, `--without-tui`, or `--without-vault`). With
`--check`, report removable and in-use releases without modifying disk. Does not
touch workspaces, history, vault files, configuration, or local Studio CAs.
Pruning all old releases makes offline `oc-box upgrade --rollback` unavailable
until another release is installed. Mutually exclusive with `--force`,
`--rollback`, `--stable`, `--devel`, `--vault`, `--without-vault`, `--tui`,
`--without-tui`, `--studio`, `--without-studio`, and `--auto-update`. Refuses on
Python-package installations, source checkouts, containers, and root.
Example: `oc-box upgrade --prune --check` or `oc-box upgrade --prune`.

### --stable

With `upgrade`, select and remember the stable channel after a successful
verified upgrade. With `--check`, preview only. Mutually exclusive with `--devel`;
cannot be combined with `--rollback`, `--prune`, `--auto-update` or workspace
actions. An explicit downgrade replaces launcher files, not workspace/session
state.
Example: `oc-box upgrade --stable`.

### --devel

With `upgrade`, select and remember published development prereleases after a
successful verified upgrade. With `--check`, preview only. Mutually exclusive
with `--stable`; cannot be combined with `--rollback`, `--prune`,
`--auto-update` or workspace actions. Development features remain experimental;
selection is not stable acceptance.
Example: `oc-box upgrade --devel`.

### --vault

With `upgrade` only, add optional vault/cryptography dependencies through the
verified installation owner. Mutually exclusive with `--without-vault`,
independent of `--tui` and `--studio`, and compatible with `--stable`,
`--devel` or nonmutating `--check`. Without a selector, use the saved channel.
The same release can gain support; repeating a satisfied request is a no-op.
Does not select a workspace credential policy, initialize/unlock a vault, or
deliver credentials. Requires a launcher release supporting this flag and a
published target supporting the extra. Cannot be combined with `--auto-update`,
`--rollback`, `--prune`, or workspace actions.
Example: `oc-box upgrade --devel --vault`.

### --without-vault

With `upgrade` on a GitHub installation only, omit optional vault/cryptography
dependencies when staging the selected immutable release and remember that
opt-out for future GitHub upgrades. Mutually exclusive with `--vault`. Does not
delete or modify any existing encrypted host vault file or workspace credential
policy. Refuses on Python-package installations (which bundle core dependencies)
and on target releases that do not support `--no-vault`. Cannot be combined
with `--auto-update`, `--rollback`, `--prune`, or workspace actions.
Example: `oc-box upgrade --without-vault`.

### --tui

With `upgrade` only, add optional dashboard dependencies through the verified
installation owner. Mutually exclusive with `--without-tui`, independent of
`--vault` and `--studio`, and compatible with either channel selector and
nonmutating `--check`. An explicit request against a target without the
dashboard, including older stable 1.6, refuses. An inherited TUI preference
survives for later releases that include it. The same release can gain
dependencies; repeating a satisfied request is a no-op. Does not launch the
dashboard or a workspace. Requires a launcher release supporting this flag and a
published supporting target. Cannot be combined with `--auto-update`,
`--rollback`, `--prune`, or workspace actions.
Example: `oc-box upgrade --devel --vault --tui`.

### --without-tui

With `upgrade` on a GitHub installation only, omit optional Textual dashboard
dependencies when staging the selected immutable release and remember that
opt-out for future GitHub upgrades. Mutually exclusive with `--tui`. Refuses on
Python-package installations and on target releases that do not support
`--no-tui`. Cannot be combined with `--auto-update`, `--rollback`, `--prune`,
or workspace actions.
Example: `oc-box upgrade --without-tui`.

### --studio

With `upgrade` only, install optional Studio (`oc-box web`) interface files
into the selected immutable release (on Python-package installations, Studio is
already included in supporting releases). Mutually exclusive with
`--without-studio`, independent of `--vault` and `--tui`, and compatible with
`--stable`, `--devel`, or nonmutating `--check`. The same release can gain
Studio support; repeating a satisfied request is a no-op. Does not launch
Studio or start a workspace. Cannot be combined with `--auto-update`,
`--rollback`, `--prune`, or workspace actions.
Example: `oc-box upgrade --studio`.

### --without-studio

With `upgrade` on a GitHub installation only, omit optional Studio
(`oc-box web`) server and browser interface files when staging the selected
immutable release and remember that opt-out for future GitHub upgrades.
Mutually exclusive with `--studio`. Leaves workspaces, history, and any local
Studio CA untouched; `oc-box web --ssl-remove-ca` remains available to remove a
persistent local CA even while Studio is not installed, while other `oc-box web`
commands refuse fail-closed with upgrade guidance. Refuses on Python-package
installations and on target releases that do not support `--no-studio`. Cannot
be combined with `--auto-update`, `--rollback`, `--prune`, or workspace actions.
Example: `oc-box upgrade --without-studio`.

### --auto-update on|off

With `upgrade`, persistently enable or disable automatic updates before normal
installed launches. The default is off. This setting itself performs no download
or installation and preserves other keys in `~/.config/oc-box/config.json` (or
its XDG equivalent). GitHub updates follow the saved channel; package automatic
updates remain disabled. Cannot be combined with `--check`, `--force`,
`--rollback`, `--prune`, `--stable`, `--devel`, `--vault`, `--without-vault`,
`--tui`, `--without-tui`, `--studio`, `--without-studio` or workspace actions.
Example: `oc-box upgrade --auto-update on`.

### --new

Select a new root conversation. `start` keeps the existing environment, and so
does `reset` unless `--recreate` is also passed to rebuild the container OS
first. An additional client cannot
use this option against an existing V2 owner. Mutually exclusive with `--resume` and
`--import-session`. Example: `oc-box --project ~/devel/demo --new`.

### --resume

Require a registered workspace and select its recorded eligible root rather than
the default saved-tab selection on supported V2 launches. If no eligible root
exists, OpenCode can start a new conversation. Use with start/reset. Mutually exclusive with `--new` and
`--import-session`. Example: `oc-box --project ~/devel/demo --resume`.

### --import-session SESSION_ID

Copy a host conversation from the selected project into the private container
database, verify the transcript, select the exact ID, and launch it. Start-only;
mutually exclusive with `--new` and `--resume`, and refused for standalone
workspaces. Quit the source host client first
to include its final saved turn. A subagent session cannot be imported as a root.
The original host conversation is retained. See Sessions and recovery.
An oc-box host archive can also be imported into a fresh environment for that
same project; the original registry and saved archive verify its project.

```sh
oc-box --project ~/devel/demo --import-session ses_HOST_SESSION_ID
```

### --model PROVIDER/MODEL

Select a model for the native launch. On V2 this can set the model on the chosen
native session, but it does not save an oc-box workspace-wide default. Use with
start/reset; an additional client cannot set a model on an existing V2 owner.

```sh
oc-box --project ~/devel/demo --model github-copilot/gpt-6.1-sol
```

### --image-preview

V2-only, for an **owning** start (the default command) or reset TUI launch.
Set both `prompt.image_preview` and `session.image_preview` to `true` through
`OPENCODE_CLI_CONFIG_CONTENT` for interactive full native TUI clients belonging to
that owner. This overlay contains only those two image booleans: it does not set
permissions, notifications or other preferences. These are terminal preferences,
not `opencode.json` server settings. The current native V2 settings reference is
at <https://opencode.ai/docs/cli/config>. Image pixels still require native
renderer and terminal graphics support; enabling the overlay is not proof
that a particular terminal can draw them.
This option does not install another OpenCode version or change permissions.

The persistent container `cli.json` remains the base. Existing container-local
preferences and their original image values survive refreshes; a missing file is
seeded from the validated host snapshot, without forced image values. JSONC
comments, CRLF and trailing commas are retained in that base snapshot. The host
file and host OpenCode configuration are never edited.
Malformed/non-object input or non-object prompt/session sections are refused,
not replaced. Symlinked paths, nonregular/hard-linked CLI files, foreign-owned
config directories/files, and directories/files that someone other than you can
write to are refused; your personal group, as with Ubuntu's `002` umask, is fine.
Validation runs before initial workspace registration or reset resource removal.
The validated CLI bytes stay in launcher memory through credential prompts and
the owning launch/reset. That exact snapshot supplies any needed first-use seed:
edits to host `cli.json` while a credential prompt is waiting are not reread after
reset has removed resources. They can apply to a later first-use seed, not
overwrite an already saved container preference file.

Use `oc-box preferences --image-preview on|off` to retain the workspace choice
for future owning native V2 start/reset launches. It is off when not saved.
`--image-preview` and `--no-image-preview` override the saved choice for one
owning launch without changing it. Saving unrelated native UI settings during
an enabled generation does not persist the forced image values. Additional
full TUI clients inherit the actual running owner's override and cannot supply
either flag while it is running. If the saved enable is not active on the
running owner, an additional native TUI explains the deferral. API/history
clients and session-shell terminals receive no overlay. An owning V1 launch
reports that a saved enable cannot apply and leaves the preference unchanged. Web,
terminal/maintenance, informational commands and history sync ignore the
saved choice and reject the flags. Only the boolean request is saved in host
workspace preferences; no CLI snapshot is kept there.

```sh
oc-box preferences --project ~/devel/demo --image-preview on
oc-box --project ~/devel/demo --image-preview
oc-box reset --project ~/devel/demo --image-preview
```

### --no-image-preview

Skip the launcher image-preview override for this owning TUI start/reset, even
when the workspace preference requests it. It does not force image previews
off in native OpenCode's own `cli.json` or change the workspace preference.

### --host-file-open

Request host file opening for this native `start` (including the
implicit command) or `reset` TUI client. Applies to an owning client or an
additional `start` client; it does not change a running owner's settings. A
positive request requires interactive, stable native OpenCode 2.x under
direct Konsole, Yakuake, or Windows Terminal on WSL 2. In a workspace created
with `--podman-arg` it also follows
[`--host-file-open-podman-args`](#--host-file-open-podman-args).
If actual mount or desktop admission later fails, host opening stays off.

### --no-host-file-open

Disable host file opening for this native `start` or `reset` TUI
client, even if the workspace preference or installation default is on. Neither
flag is saved or changes another client.

### --startup-logo ascii|graphics

For `preferences` only. Save the inline badge for launcher progress and status
lines in future native `start` and `reset` clients of a registered workspace.
`ascii` uses `[/]`; `graphics` (the default) requests a one-cell PNG in direct
Kitty or Konsole 22.04+ (including Yakuake using that Konsole part).
Unsupported or ambiguous terminals, SSH and multiplexers use ASCII; pipes
and `TERM=dumb` receive neither badge nor padding. Detection uses compatibility
hints, not proof of the emulator. Completed launcher lines keep their badge;
temporary progress clears at handoff. Badges are not added to native OpenCode's
UI or output, passthrough subprocess output, masked input prompts, or raw relay
teardown diagnostics. This is native-launch presentation only: help, preferences,
status and other informational commands, web, the manager, and terminal shell
clients are not decorated.

### --host-file-open-podman-args

With `on|off` under [`preferences`](#preferences): whether Studio and the
terminal offer host file opening in a workspace created with `--podman-arg`,
when host file opening is enabled for it. The default is `on`. oc-box cannot fully check what
custom Podman arguments give a workspace, so `off` keeps the strict behaviour.
See [preferences](#preferences) for the risk and when a change takes effect.

### --host-file-open-strict

With `on|off` under [`preferences`](#preferences): whether host file opening also
refuses while any container has a mount that a container could have redirected.
The default is `off`. See [preferences](#preferences) for what this protects
against and what it refuses.

### Experimental Ctrl-click host file opening

With no saved workspace choice, the current development-channel GitHub
bootstrap defaults this feature on
only when it verifies a fresh installation. Existing installs, upgrades and
older bootstrap scripts do not acquire a new default;
later upgrades can retain a previously established default. Without verified
install evidence, including ordinary PyPI `pipx`/`uv`/`pip` installs and source
checkouts, the default is off. Automatic mode skips unsupported clients and
does not opt a restored workspace in. Neither ordinary launch nor a host
settings restore creates a fresh-install default. The former environment
switch is no longer used.

Set it for future native TUI clients, or override it for one client:

```sh
oc-box preferences --project ~/devel/demo --host-file-open on
oc-box start --project ~/devel/demo --host-file-open
oc-box start --project ~/devel/demo --no-host-file-open
```

**Ctrl-left-click** a file link in an assistant reply to open a private local
snapshot in the host's associated application. In Windows Terminal on WSL 2,
use **Alt-left-click**; Windows Terminal handles Ctrl-click on terminal links
itself. The viewer is the associated Linux application, displayed through WSLg.
The target must be an actual link, for example
`[Notes](/tmp/notes.md)`; unlinked paths and paths shown as inline code are not
clickable. Absolute paths and local `file://` URIs resolve inside the container.
Relative paths resolve against the active session's directory, not the host
shell's directory. Hold the modifier until after releasing the mouse button. Each
successful click reads a fresh file; there is no panel or confirmation step.
If the native TUI reports a drag on a verified link instead of a complete
click, oc-box refuses the open and asks you to clear the selection and retry.

- PNG: opens a normalized static image, retaining the resolution and alpha but
  not embedded metadata. Input is limited to 4 MiB and 4,194,304 pixels
  (up to 4,096 per side). The normalized image must also fit within 5 MiB.
  Animation and interlacing are refused.
- TXT and Markdown: opens the UTF-8 snapshot, up to 256 KiB, in the host's
  associated application. Markdown opens as a `.txt` copy with its text
  unchanged, so it shows as written, not formatted: links stay plain text and
  images are not loaded.
- Source, data and configuration files that Studio shows as text, such as
  `.py`, `.json`, `.yaml`, `Makefile` or `README`: open the same way as a `.txt`
  copy, which is not run. From the terminal they open only inside the project
  folder, because such files elsewhere often hold sign-ins.
- A project that is itself inside `.ssh`, `.gnupg`, `.aws` or `.kube` can open
  no file from the terminal, although Studio can.
- A text file that starts with `#!`, such as a shell script, opens too. Its copy
  gets an empty line at the top, so nothing takes it for a program from its
  first bytes. Where the desktop judges a file's type by its content, as on
  WSL 2 or without a desktop environment, a copy that still looks like a
  program or data format is refused (`mime-type-rejected`). Shell scripts
  mostly open there; most Python and Perl scripts, and some JavaScript and
  Ruby ones, do not. A text file that starts with a byte order mark is refused,
  from Studio too. The same content check applies to Markdown, so a Markdown
  file that starts with `<html>`, for example, is refused there.
- HTML: opens a safe static copy of the article structure and text in the
  browser. Scripts, styles, links and remote resources do not carry over.
  This is not a test of the original page's appearance or behavior.

Other formats, special files, filesystem links, unsafe paths, changing files
and unexpected mounts are refused. So are names that usually hold secrets, from
the terminal and Studio alike: anything under `.ssh`, `.gnupg`, `.aws` or
`.kube`, files such as `.env`, `auth.json` or `credentials.json`, and keys or
certificates such as `id_ed25519` or `*.pem`. This guards against a link to a
secret; it is not a boundary against a program that already runs in the
container. Workspaces created with `--podman-arg`
follow [`--host-file-open-podman-args`](#--host-file-open-podman-args). Use direct Konsole, Yakuake, or Windows Terminal on WSL 2 with mouse
reporting enabled.
Kitty is not supported by this experiment: its optional terminal remote control
can inject raw input. The host must have trusted `/usr/bin/xdg-open` and
`/usr/bin/xdg-mime`, a desktop session (WSLg on Windows), and a private
`XDG_RUNTIME_DIR`. Without a desktop environment, as on WSL 2, `xdg-mime` also
needs `file` or `mimetype`, and `xdg-open` may return only when the viewer
closes. oc-box then leaves the viewer open, and Studio says the file was sent
but has not been confirmed. Incomplete mount inspection
disables host opening. The check covers the current local Podman store and
registered projects; it is not a census of other engines or atomic with
container starts. If a stopped container references a missing mount source,
oc-box checks the path and its nearest existing parent for overlap. Missing
active sources, dangling links, and inaccessible sources still block host
opening. Do not mount workspace data onto the host runtime or staging
directory; this check does not prove isolation for arbitrary host bind layouts.

The host relay grants at most one bounded transfer per matched modified click.
OpenCode chooses the link target; opt in only for a workspace whose programs
you trust to honor that click. A rendered link or container output alone does
not mint a grant. No new listener or share is created, no file is written
back, and no clipboard or model access is granted. The host copy survives the
asynchronous viewer handoff. The launcher keeps up to 128 copies and 64 MiB
in total. It clears copies older than 24 hours on a later open rather than
evicting recent copies to make space. The desktop runtime-directory policy can
remove them sooner. Copies rejected before calling the opener
are removed immediately. Older experimental staging directories are not
adopted or cleaned by the new launcher.

Neither switch changes host OpenCode or terminal settings.
If the existing owner was started before upgrading oc-box, exit it normally and
start it again so the container gets the updated plugin. Stable 2.x releases
are eligible without a minor-version allowlist, but the client must still
provide a compatible native renderer. If a requested feature fails launcher
admission, startup reports that host opening is off, with a reason; the native
plugin warns during initialization if it cannot set up its renderer hook.
Opening stays off unless the hook confirms startup. If no confirmation or TUI
warning arrives, oc-box reports the missing hook after restoring the terminal,
without interrupting the native client.
Terminals that do not pass the required press and release to OpenCode cannot
use the feature.
Leave terminal hyperlink handlers at their normal settings; this feature does
not use them. It is not available in web, V1, plain host OpenCode, or the
maintenance/session terminals.

### --host-drop

Experimental and **enabled by default per workspace** for supported native
OpenCode V2 clients. Any valid 2.x minor/patch release is eligible; there is no
exact patch allowlist. V1, malformed versions and other major series refuse.
Plain `start` (including the default command)
or `reset` reads the saved host preference. `--host-drop` saves enabled and
requires a supported client; `--no-host-drop` saves disabled. The flags are
mutually exclusive. An additional `start` client may attach to an existing owner
without restarting it, refreshing credentials or changing native configuration.
It reads the preference for its own relay; **existing clients keep their setting**.
Running another `oc-box` opens another TUI, not a live toggle.
A `reset` that carries only host drop or clipboard switches just saves them: it
opens no client and does not check terminal support. See [reset](#reset).

Automatic/default mode skips importing on unsupported terminals, native versions
or noninteractive clients rather than preventing ordinary startup. Explicit
`--host-drop` remains strict and refuses V1; `--no-host-drop` may save an opt-out
for V1 without activating any bridge. Importing never activates for `web`,
`terminal`/maintenance, the `tui` dashboard, sync or informational commands;
those commands reject both startup flags.

Use a direct interactive host TTY, without SSH, tmux, screen or Zellij.
Exactly one host compatibility marker (`KONSOLE_VERSION`, `KITTY_WINDOW_ID`,
or `WT_SESSION`) must identify the profile. The Windows Terminal profile also
requires the standard WSL 2 kernel. Unknown or inherited ambiguous setups
refuse. These markers are an operator-trusted compatibility selection.
The pathname bridge accepts a complete qualifying paste. Konsole uses that bridge
only. Windows Terminal also uses only pathname pastes. The Kitty profile
enables structured OSC 72 drops only after an affirmative capability reply.
If the reply is missing, oc-box reports after restoring the terminal that
structured drops were not confirmed; pathname pastes remain available.
Kitty graphics support, including Konsole's graphics support, is not proof of
drag-and-drop capability. This is not a guarantee about every emulator/version.

Compatibility is checked through the existing private V2 client connection,
bounded transfer-helper handshake/replies and terminal framing, rather than
rejecting a new 2.x version number. These checks fail closed when their observed
contracts break. Native image composition has no public capability negotiation:
oc-box cannot automatically prove that every future TUI still converts pathname
pastes into attachments. A native refusal or literal staged path instead of an
attachment should be reported, not bypassed by sending automatically. This policy
does not govern history, recovery, mirrored web tabs or other attachment modes.

Konsole's default direct URL-drop setting produces the required bracketed paste
while native OpenCode enables mode 2004. Keep **Disable drag & drop menu for files
& URLs** enabled in the Konsole profile. The optional menu's **Paste Location**
action sends raw, unframed input and is intentionally not intercepted. Bare
absolute names, quoting for spaces and the normal trailing space are accepted.
No timing or pathname-shaped keystroke guessing is used.

In Windows Terminal, use a local WSL profile with **Path translation** set to
**WSL** (`"pathTranslationStyle": "wsl"` in the profile's `settings.json`
entry). Drop a supported Windows drive file from Explorer while native OpenCode
has bracketed paste enabled. The relay accepts paths translated to the default
WSL automount location, such as `/mnt/c/Users/Example/Pictures/example.png`.
Raw Windows paths, Linux paths outside `/mnt/<drive>/`, custom mount roots and
unframed input pass through as terminal input.

**A qualifying pathname paste anywhere in an importing-enabled TUI authorizes capture,
without a per-file confirmation prompt.** The bridge cannot prove a real desktop
drag gesture or composer focus. Do not paste a sensitive path merely to discuss
it. Model output, an MCP request or a proposed host path is never capture
authority. For separate host approval of every image, use the unchanged
`attach --broker` workflow instead.

The pathname bridge accepts only a whole paste containing one to four absolute
Linux paths, with supported quoting/escaping for spaces. Mixed prose, newlines,
traversal components, control characters and `file://` text expansion are
not imported; this is not shell evaluation. Only regular, single-link
PNG/JPEG/GIF/WebP/PDF files with matching extensions and signatures qualify.
Protected host/application/credential paths, links, special files and unsafe
source changes refuse through the sharing descriptor-pinning guards. Limits
are 8 MiB per file, 16 MiB per batch, and lifetime totals of 32 files/64 MiB per
client. Signature checks are not decoding, sanitization or a malware scan.
DOCX is unsupported; no verified reader or converter is supplied.

Captured bytes cross a private non-PTY stdin channel, not argv, environment,
shell commands or project staging files. They are staged in a private container
`/tmp/oc-box-drop-<token>` directory (0700), with generated files (0600).
The native TUI, server, plugins and tools still execute inside the container.
The host bridge feeds rewritten container paths back as native paste input:
it never appends Enter or submits a native prompt API request. Native composition,
attachment previews and sending remain native UI behavior. Optional
`--image-preview` can enable inline image visuals on a qualifying owning launch;
it is not required for this bridge and does not add host-read authority. A
selected model/provider may not support PDF or a particular attachment format.

Normal client exit attempts bounded cleanup of only this client's recorded files.
There is no background or restart cleanup scan. Crashes, interrupted cleanup,
open references, copies, native history and backups can retain disclosed bytes.
Container root and agents/tools using the same container user can read staged
files; this is not per-session isolation. Host input parsing excludes opaque
terminal responses. In the Kitty profile only, the output relay reserves its
C0 OSC 72 wire commands and fails closed on unsupported framing limits; valid
native graphics APC_G and keyboard CSI remain unchanged. This is not generic
C1-output reservation or a blanket terminal/security guarantee, nor a
new live-host acceptance result. See `SECURITY.md` and `docs/testing.md`.

```sh
oc-box --project ~/devel/demo --host-drop
oc-box start --project ~/devel/demo --host-drop
# Saves the choice only; no client opens:
oc-box reset --project ~/devel/demo --host-drop
oc-box --project ~/devel/demo --no-host-drop
oc-box preferences --project ~/devel/demo --host-drop off
```

### --no-host-drop

Save host importing disabled for future workspace TUI clients and open this
client without the bridge. Mutually exclusive with `--host-drop`; neither flag
live-toggles existing clients. To change only the preference without opening a
TUI, use `oc-box preferences --host-drop off`.

### --host-clipboard

Experimental, **off by default, with a saved per-workspace host preference**.
On a direct Konsole or Kitty terminal or Windows Terminal with WSLg, enable with `start` (the
default command) or `reset`, then press **Ctrl+Y** to import a PNG clipboard image
or copied local PNG/JPEG/GIF/WebP/PDF files. Ordinary Ctrl+V, terminal text paste,
clipboard contents and host OpenCode settings are unchanged. The native TUI still
runs inside the container; there is no Wayland/X11 socket mount or host clipboard
MCP endpoint.

`--host-clipboard` saves enabled for future native TUI clients;
`--no-host-clipboard` saves disabled. Omit both to use the saved choice, or off
when none exists. Existing clients retain their original setting. To save policy
without opening a client, use `oc-box preferences --host-clipboard on|off`.
The private host preferences survive stop/start and reset, but are not restore
authority for a fresh workspace. They store only booleans, not clipboard data
or a desktop helper path.

The host relay recognizes the legacy Ctrl+Y byte (0x19) and distinct ASCII CSI-u
or ModifyOtherKeys reports only at top-level host input, not inside bracketed
pastes or terminal replies. Printable `y`/`Y` text never grants a read. A
terminal/global shortcut that consumes the chord will not import content.
Ctrl+Y is unassigned in the documented OpenCode 2.x defaults checked on
2026-11-18; custom bindings and desktop shortcuts may still conflict. It replaces
the earlier experimental Ctrl+Alt+Shift+V binding, without editing native
keybindings or intercepting normal Ctrl+V. **Ctrl+Y is reserved throughout an
opted-in client, including shell panes, so its usual shell-yank action is not
available there.** Clients without effective clipboard importing retain their
native Ctrl+Y.
It shares the terminal and native-version requirements of `--host-drop`.
SSH, multiplexers, unknown/ambiguous profiles and unsupported clients refuse
explicit enable. If a saved enable cannot apply
because of a terminal, native version or desktop helper, startup explains why
clipboard importing is off without clearing the preference. Explicit enable
still requires strict preflight; it does not read the clipboard.
CSI-u repeat/release reports do not request another import; legacy
control-byte/ModifyOtherKeys repeats cannot be distinguished from new presses.

Clipboard access occurs only in response to the opted-in host input shortcut,
never from model output, a plugin/MCP request or background polling. The keyboard
report is host input authority, not cryptographic proof of a physical keypress
or composer focus. The shortcut authorizes import anywhere in that connection;
focus the native prompt before using it. Other workspace tools can read imported
bytes, and history, provider systems, backups, copies or crashes may retain them.
Read-only import is not confidentiality or recall.

Wayland requires `wl-paste` from `wl-clipboard` on the host. X11 requires `xclip`.
If Wayland is selected, a missing helper does not fall back to another clipboard.
Preflight only locates the helper; it reads no clipboard data. On the shortcut,
one bounded content-type query selects `text/uri-list`,
`x-special/gnome-copied-files`, or `image/png`, in that order. There is one payload
read under the same helper deadline and desktop-only environment. On Windows
Terminal/WSL 2, `image/bmp` from WSLg is accepted after those types and converted
to PNG in memory. Only bounded 24- or 32-bit RGB bitmaps with standard channel
layout are accepted; the PNG contains opaque pixels and no BMP metadata.
Windows Explorer file copies are importable only if the desktop bridge exposes
supported local file URIs. Use Host drop for other Explorer file copies. File lists
take precedence over an optional PNG thumbnail; refused/invalid file lists do
not fall back to another format. Type lists and file-list payloads are limited
to 16 KiB, with at most 128 offered targets.

Only local `file:` references are accepted. **Clipboard file imports follow
ordinary symlinks by default**, including links in parent folders. No folder
approval or extra prompt is required. Add `--no-host-clipboard-symlinks` to reject
linked sources for this and future workspace TUI clients instead. That strict
choice persists until `--host-clipboard-symlinks` saves link following again.
Both require an effective enabled clipboard preference. This changes clipboard
imports only: normal pathname/file drops and live sharing still refuse symlinks.

The selected alias and its actual target are checked against protected-path
rules. Kernel magic links, runtime/device paths, hard links, special/protected
files, directories and unsupported extensions remain refused. Both the selected
and target filename extensions must match the captured content. The target is
pinned without reading source bytes, then matched by identity to the existing
strict host-drop capture before any file bytes are read. Unsupported kernel
resolution contracts refuse rather than fall back to ordinary link following.

**A link may change between file-manager Copy and Ctrl+Y, so the file imported
may be the new target.** There is no folder allowlist or remembered target.
Once pinned, retargeting the symlink cannot redirect that read, but the file's
contents remain mutable; existing capture-time mutation checks still apply.
Up to four files may be imported, at most 8 MiB each and 16 MiB per batch, within
existing per-client quotas. A batch is validated before staging. Import always
snapshots copies, even for a cut selection: it never moves/deletes the source,
clears the clipboard or acknowledges a file-manager move. No remote URL fetch is
performed.

These MIME targets describe data, not proof it came from a file manager. The
shortcut authorizes their local file references without a per-file confirmation;
do not use it to discuss untrusted copied file URLs. Clipboard selection may
change between type discovery and payload retrieval; no atomic desktop snapshot
is promised. For independent per-image host confirmation, use `attach --broker`.

Arbitrary `text/plain`, bare text paths and raw PDF clipboard payloads are not
requested or reinterpreted. Copy a PDF **file** in a file manager; selected text
inside a PDF viewer remains ordinary text paste. PNG pixel data is still accepted
when no supported copied-file list is offered. Unsupported/missing content
produces a refusal placeholder with a fixed stage/category, without clipboard
data, source paths, raw exceptions or helper stderr. Source-guard failures remain
uniform for missing, inaccessible or protected sources and links refused by
strict mode.

An ordinary paste above the 16 KiB pathname-capture limit passes through
unchanged. While it is still framed as paste, it cannot trigger clipboard
reads or pathname imports. Only an exact, valid paste end lets interception
resume for later input. A recognized paste or ASCII CSI sequence with certain
embedded control bytes also passes unchanged without granting an import. The
relay resumes only after an unambiguous closing delimiter or final byte, and
a later Ctrl+Y press is required for a clipboard read. Repeated top-level
Escapes and common control keys after a pending Escape (including Enter, Tab,
and Ctrl+Y) pass through without disabling imports or reading the clipboard.
If Ctrl+Y does nothing after Escape, press an arrow key, then press Ctrl+Y
again in the same client. A complete recognized key or terminal report can
restore framing, but grants no import or host open itself. Recognized control
strings and canonical pastes reached this way stay opaque until their own end.
An overlapping OSC introducer in Kitty's reserved file-drop mode still stops
interception to protect OSC 72 packets. Ambiguous encoding, possible nested
frames and other untrusted boundaries still stop interception for that client.
An unfinished terminal reply or paste never grants a read.
On exit, `input-framing-recovered` reports that interception resumed;
`input-framing` or `input-incomplete` means it did not recover from a framing
problem. If needed, open a fresh native TUI client; the relay does not restart
OpenCode or the workspace. A framing refusal also names the parser category
without reporting raw input.

After an unexpected clipboard-read error, one later qualifying Ctrl+Y key
event may try again only if desktop helper reaping was verified. There is no
automatic retry or replay of the failed shortcut or paste, and a success does
not refill the per-client allowance.
Encodings without an event type cannot distinguish repeat from a new press.
A second unexpected read failure or unverified helper cleanup or staging
disables clipboard imports for that client. Unverified staging also stops
pathname and Kitty file imports in the same client and cancels pending Kitty
requests. Refusals use fixed categories; input and clipboard contents are not
logged.

No packages are installed automatically.
Missing helpers name the selected utility and its host package explicitly:
`wl-paste` is provided by `wl-clipboard`, and X11 uses `xclip`. These package
names are the same across the supported distro catalog; see the host test guide
for package-manager commands and a feature-branch checkout recipe.

Captured bytes use the existing private drop transfer and staging/cleanup
limits. The relay supplies a container pathname as native paste input; it never
synthesizes Enter or submits a prompt. Native attachment composition and sending
remain native behavior. `--image-preview` separately controls image visuals for
a qualifying owning launch.

An additional `start --host-clipboard` may attach to an existing private V2 owner
without restart, credential/configuration refresh or unlock. It saves the choice
for future clients and enables that new TUI client; existing clients are unchanged.
`--no-host-drop --host-clipboard` can
enable clipboard imports (including copied files) while retaining the explicit
drag/pathname-paste file-drop opt-out.
Explicit enable refuses V1. Web, terminal/maintenance, the manager/embedded
terminal, sync and informational commands ignore saved clipboard policy and
reject explicit clipboard startup flags. Do not reset a workspace just to enable
this feature.

```sh
oc-box --project ~/devel/demo --host-clipboard
# Later clients inherit that choice:
oc-box --project ~/devel/demo
# Save disabled without opening a client:
oc-box preferences --project ~/devel/demo --host-clipboard off
# For a new owning launch when image previews are also wanted:
oc-box --project ~/devel/demo --host-clipboard --image-preview
```

See the short [host test guide](host-clipboard-testing.md). Focused mocked tests
are not acceptance of KDE/Wayland/X11 behavior or native image composition.

### --no-host-clipboard

Save clipboard importing disabled for future workspace TUI clients and open
this client without the clipboard shortcut. Mutually exclusive with
`--host-clipboard`; neither flag live-toggles existing clients or changes the
independent host-drop preference. A saved strict symlink choice is retained.
To change only policy, use `oc-box preferences --host-clipboard off`.

### --host-clipboard-symlinks

Save ordinary symlink following for clipboard file imports for this and future
workspace native TUI clients. This is also the default when no symlink choice
is saved. When it opens a client, it requires an effective enabled clipboard
preference: a saved enable is enough, or combine with `--host-clipboard`.
Accepted only on `start` or `reset`, and mutually exclusive with
`--no-host-clipboard-symlinks`.

### --no-host-clipboard-symlinks

Save strict no-symlink clipboard sources for this and future workspace native
TUI clients. Requires effective clipboard enable (saved or explicit) when
`start` or `reset` opens a client. A symlink in the selected file or any parent folder produces the
same fixed source refusal as other denied sources. PNG pixel imports are
unchanged. An additional client can save/use the
choice without restarting the workspace owner; existing clients are not
live-toggled. Neither choice changes file-drop preferences or live sharing.
Use `preferences --host-clipboard-symlinks on|off` to save without opening a client,
even while clipboard importing is off.

```sh
oc-box --project ~/devel/demo --host-clipboard --no-host-clipboard-symlinks
# Saved clipboard enable and strict capture now apply without flags:
oc-box --project ~/devel/demo
oc-box preferences --project ~/devel/demo --host-clipboard-symlinks on
```

### --credential-mode none|env|selected|vault

With `credentials`, save an explicit forwarding mode for that workspace. `none`
is the default for standalone workspaces and forwards no host environment
credentials or vault entries (keeping only non-secret `COLORTERM`/`LANG` and
container runtime settings) without unlocking the vault; nonempty per-name
selections are refused. `env`
retains legacy suffix/pass_env forwarding, optionally supplemented with selected
vault names. `selected` forwards only configured credential names, plus fixed
runtime/nonsecret routing settings. `vault` uses all current global entries on
each new V2 owner, not a frozen name list; nonempty per-name selections are
refused. Without a saved policy, standalone workspaces default to `none`, V1
defaults to `env`, and host-linked V2 defaults to global vault-first.
Explicit policies remain overrides. V1 with saved vault mode uses
legacy env forwarding without all-global unlock. Changes apply on the next
owner, not to an active client. To replace an existing selection:

```sh
oc-box credentials --project ~/devel/demo --credential-mode none --clear-credentials
oc-box credentials --project ~/devel/demo --credential-mode vault --clear-credentials
```

### --send-only

Web only. Open Studio with text Send enabled while keeping composer setters,
terminals, and manager write panels disabled. Mutually exclusive with
`--read-only`.

### --runtime-guard

Enroll an existing stopped standard OpenCode 2.x workspace on an owning
`start`, even without a version change, or require isolated preflight when
advancing an already enrolled workspace. Rechecks an isolated refusal rather
than overriding it. The guard persists after runtime admission; there is no
switch to delete the version fence. This option is not a request for rollback,
and does not apply to attach-only clients or `reset`.

Because the guard cannot be switched off, enrolling a workspace needs a computer
where `oc-box` could later purge it: a local rootless Podman 6.2.0 or 6.2.1
overlay/SQLite store, and host Python 3.11 or later. Elsewhere the start is
refused, names the reason (with your version, if Podman is the reason) and leaves
the guard off. A workspace enrolled by an earlier release keeps starting.
Replacing a legacy container switches the guard on too; that still runs
elsewhere, with a note, because the workspace could not start without it.

### --runtime-slots

Owning `start` only. Create or launch a read-only `digest-slot` (schema 2)
OpenCode 2.x workspace on stock rootless Podman and stock `crun`. Host-side
stopped slot staging requires an audited local Podman 6.2.0 or 6.2.1
overlay/SQLite store profile (matching `purge --discard-guarded`) and fails closed before
workspace creation on unsupported stores. Mounts the
verified host OpenCode binary read-only (`:ro,Z,nocopy,nosuid,nodev`, `EROFS`
to container root) from a dedicated local volume (`oc-box-slots-<id>`), stages
binaries on the host while stopped via `openat2` and
`renameat2(RENAME_NOREPLACE)` under `oc-box`'s workspace locks, local engine
checks, and retirement gate, and never runs in-container `npm install` for
OpenCode. Does not provide cryptographic runtime attestation or isolation from
a malicious same-user host process bypassing `oc-box`'s locks. Refused on
attach to an active V2 workspace, on `web`/`sync`/`reset`/`terminal`/`purge`,
on Alpine, with `--import-session`, `--device`/`--clear-devices`,
`--podman-arg`/`--clear-podman-args`, or
`--convert-legacy-container`/`--rebuild-legacy-container`, and on existing
standard workspaces without a slot volume.

```sh
oc-box start --project ~/devel/demo --runtime-slots
```

### --convert-legacy-container

Owning `start` only. Explicitly approve the one-time stopped legacy container
replacement, including continuation of a previously approved interrupted
replacement. Preserve the existing project, private home and installed OS.
Normal guarded runtime checks still apply. The flag is not an environment or
workspace preference.

### --rebuild-legacy-container

Owning `start` only. After a confirmed OS snapshot failure, approve replacing
just the old container OS, keeping the project and private conversation volume.
This discards changes to the old writable OS layer and reinstalls baseline
tools. It is mutually exclusive with `--convert-legacy-container`.

### --no-vault

V2-only, for one **owning** start (including `--import-session`), reset, or web
invocation. Skip vault use without changing the saved workspace policy. Global
mode temporarily uses legacy env-file forwarding (a workspace restored under the
[current rules](#restore) forwards nothing instead); explicit env/selected modes
skip vault entries but retain their env constraints. The next normal owner uses
the saved/default policy again. Attached TUI/web clients reject this flag and
never unlock or refresh an existing service. V1, info/status/list/doctor,
credentials/secrets, terminal/maintenance, sync, stop, repair, purge, backup/info/
restore, upgrade, and other non-owning commands reject it. It does not erase
already persisted config/auth or hide secrets from existing container processes.

```sh
oc-box start --project ~/devel/demo --no-vault
oc-box reset --project ~/devel/demo --no-vault
oc-box web --project ~/devel/demo --no-vault --no-open
```

### --live-history-sync

V2-only, for an **owning** `start` (the default command), `reset`, or `web`
launch, or with `on|off` under `preferences`. Enables paced background history
synchronization during the active session and saves `live_history_sync: true` in
the workspace's host-only `ui-preferences.json` for future owning V2 launches.
Background syncing is **on by default** when no choice is saved.

Host-linked V2 launches warn when they find a host OpenCode service
registration. Background writes can be deferred
and automatic history recovery can be unavailable while this condition holds.
The warning does not prevent launch or change the host service.

Live history sync and history recovery stop when someone other than you can
write to the computer's OpenCode folders or database; the sync when you quit
still runs. Write access for your own group counts only if
that group could hold someone else, so the personal group and `002` umask that
Ubuntu gives each user are fine. It still counts when the group has another
member, when accounts come from a directory service such as LDAP or SSSD, or
when the item has an access list or is on a filesystem that cannot report one.
In that case `oc-box` prints the `chmod -R go-w` command for the folders
concerned; it never changes permissions itself.

Mutually exclusive with `--no-live-history-sync`. Attached TUI and web clients
reject both flags; a running owner is never live-toggled. V1 workspaces ignore
any saved preference and refuse explicit `--live-history-sync` or
`--no-live-history-sync` flags. Non-owning and informational commands (`stop`,
`sync`, `terminal`, `tui`, `status`, `list`, etc.) reject both flags. Like other
host-only `ui-preferences.json` settings, this preference never modifies
`workspace.json` and is not transported as archive authority on backup/restore.

```sh
oc-box preferences --project ~/devel/demo --live-history-sync on
oc-box start --project ~/devel/demo --live-history-sync
oc-box web --project ~/devel/demo --live-history-sync --no-open
```

### --no-live-history-sync

V2-only, for an **owning** `start` (the default command), `reset`, or `web`
launch. Disables the paced background history sync thread while the session is
active and saves `live_history_sync: false` in the workspace's host-only
`ui-preferences.json` for future owning V2 launches. Mutually exclusive with
`--live-history-sync`.

This disables **only** background on-the-fly syncing during the active session.
Authoritative Quit history synchronization (waiting for activity to settle and
running the fast serial Quit export/archive pass on exit) remains enabled either
way. To save the choice without launching a workspace, use
`oc-box preferences --live-history-sync off`.

```sh
oc-box preferences --project ~/devel/demo --live-history-sync off
oc-box start --project ~/devel/demo --no-live-history-sync
oc-box reset --project ~/devel/demo --no-live-history-sync
oc-box web --project ~/devel/demo --no-live-history-sync --no-open
```

### --live-history-sync-sidebar

V2-only, for an **owning** `start` (the default command), `reset`, or `web`
launch, or with `on|off` under `preferences`. Enables the right-sidebar live
history sync status indicator on owning native V2 TUI launches when live history
sync is enabled, and saves `live_history_sync_sidebar: true` in host-only
`ui-preferences.json` for future owning V2 launches. Enabled **by default** when
live history sync is enabled.

Mutually exclusive with `--no-live-history-sync-sidebar`. On `start`, `reset`,
and `web`, requires effective live history sync to be enabled (via
`--live-history-sync` or a saved/default enabled preference); combining with
`--no-live-history-sync` or a saved disabled `live_history_sync` preference is
refused without modifying preferences. In `oc-box preferences`,
`--live-history-sync-sidebar on|off` can be saved independently even while live
history sync is off, and the saved choice is preserved if live history sync is
later disabled and re-enabled. Attached TUI and web clients, V1 workspaces, and
non-owning or informational commands reject both startup flags.

```sh
oc-box preferences --project ~/devel/demo --live-history-sync-sidebar on
oc-box start --project ~/devel/demo --live-history-sync-sidebar
```

### --no-live-history-sync-sidebar

V2-only, for an **owning** `start` (the default command), `reset`, or `web`
launch. Keeps paced background history sync running while hiding the
right-sidebar live history sync status indicator, and saves
`live_history_sync_sidebar: false` in host-only `ui-preferences.json` for future
owning V2 launches. Mutually exclusive with `--live-history-sync-sidebar`, and
requires effective live history sync to be enabled on startup launches. To save
the preference without launching a workspace (even while live history sync is
off), use `oc-box preferences --live-history-sync-sidebar off`.

```sh
oc-box preferences --project ~/devel/demo --live-history-sync-sidebar off
oc-box start --project ~/devel/demo --no-live-history-sync-sidebar
oc-box reset --project ~/devel/demo --no-live-history-sync-sidebar
```

### --factory

Offer `/factory` in the OpenCode terminal, also as **Open Factory** in its
command palette. It is **on by default** for every launch that can offer it: an
owning, foreground `oc-box start` with a stable OpenCode 2.x TUI, run on the host
and not supervised by Studio. Elsewhere the launch goes on without it, and a
problem with it never stops a default launch.

`--factory` asks for it explicitly: it overrides a saved choice and refuses to
launch where `/factory` cannot be offered, for example on a workspace that is
already running. It applies to this launch only and saves nothing. To keep it off
(or on) without a flag, save the choice for the workspace:

```sh
oc-box preferences --project ~/devel/demo --factory off
```

No coordinator starts at launch, and opening the screens starts nothing: only a
new goal or `s` does. See `factory — the /factory screens` for what they need and
what programs in the workspace can do through them.

### --no-factory

Start without `/factory` this time, whatever the saved choice. Only `start`
accepts it. Use `oc-box preferences --factory off` to save the choice.

### --factory-alerts on|off

`preferences` only. Save whether a Factory run that needs you raises a desktop
notification, a toast and a terminal notification for the workspace. It is **on**
by default and applies at once, also to runs already going. See
[factory alerts](#factory--alerts).

```sh
oc-box preferences --project ~/devel/demo --factory-alerts off
```

### --factory-local-limits N|off

`preferences` only. A Factory run has [fixed limits](#factory--models-sign-ins-and-spending) on
model requests and tokens, set low because providers bill by use. For models on
this computer you can save `N`, a whole number from 1 to 100, to multiply every
one of them (each agent's, the run's, and those of fix rounds, moves and
verifications), or `off` to remove them. The default is `1`. Studio's Settings
tab and the dashboard's session settings offer it too.

It applies only while every model in use is addressed as `localhost`,
`127.0.0.1`, `::1`, `host.containers.internal` or its address `169.254.1.2`.
The run, and each fix round, move or verification, count only the models they
load themselves, so a fix round, which needs no planner, can get the raised
limits although the planner is elsewhere. One loaded model elsewhere, including
any GitHub Copilot model, keeps the usual limits. A local address can still
forward to a paid service, for example through a proxy, so turn this on only
when you know what answers there. The time limits do not change. Agents, and the
confirmations before a fix round, move or verification, still name the usual
numbers. A change applies from the next engine Factory starts, such as that of a
new run or fix round.

```sh
oc-box preferences --project ~/devel/demo --factory-local-limits 5
oc-box preferences --project ~/devel/demo --factory-local-limits off
oc-box preferences --project ~/devel/demo --factory-local-limits 1
```

### --features-sidebar

V2-only, for an **owning** `start` (the default command) or `reset` launch, or
with `on|off` under `preferences`. Enables the right-sidebar `oc-box` features
section on native V2 TUI clients (showing active, skipped, unavailable, and
disabled host/TUI preferences using the MCP sidebar layout with off items at
the end), and saves `features_sidebar: true` in host-only `ui-preferences.json`
for future native V2 TUI clients. Enabled **by default**.

Mutually exclusive with `--no-features-sidebar`. Attached TUI clients inherit
the saved workspace preference and reject startup flags; V1 workspaces, `web`,
and non-launch or informational commands reject both startup flags.

```sh
oc-box preferences --project ~/devel/demo --features-sidebar on
oc-box start --project ~/devel/demo --features-sidebar
```

### --no-features-sidebar

V2-only, for an **owning** `start` (the default command) or `reset` launch.
Hides the right-sidebar `oc-box` features section on native V2 TUI clients and
saves `features_sidebar: false` in host-only `ui-preferences.json` for future
native V2 TUI clients. Mutually exclusive with `--features-sidebar`. To save
the preference without launching a workspace, use
`oc-box preferences --features-sidebar off`.

```sh
oc-box preferences --project ~/devel/demo --features-sidebar off
oc-box start --project ~/devel/demo --no-features-sidebar
oc-box reset --project ~/devel/demo --no-features-sidebar
```

### --env-secret NAME

With `credentials`, append an uppercase environment credential name to the
workspace's explicit env selection, repeatable and deduplicated. In selected
mode it must be present/nonempty in the sourced host environment before launch;
a missing value aborts before unlock/setup. Env mode already forwards legacy
variables, so this list becomes restrictive only in selected mode. No value is
accepted here. Nonempty per-name selections are refused in vault mode; choose an
explicit env/selected mode to use them. Example:
`oc-box credentials --credential-mode selected --env-secret PERSONAL_GITHUB_TOKEN`.

### --vault-secret NAME

With `credentials`, select an existing encrypted vault entry name to unlock and
forward on normal owning start/reset/import/web launches. Repeat for multiple
names. The name is saved in workspace metadata, never its secret value. Vault presence is
checked when unlocking, not by this names-only configuration command. A name
cannot also be selected with --env-secret. Example:
`oc-box credentials --credential-mode selected --vault-secret BRAVE_API_KEY`.
Vault mode instead uses every current entry and refuses nonempty per-name lists.

### --clear-credentials

With `credentials`, clear both saved env-name and vault-name lists before adding
new selections on this invocation. It does not erase the vault, remove provider
auth/config, revoke credentials, or change mode unless --credential-mode is also
specified. Example: `oc-box credentials --credential-mode env --clear-credentials`
returns to the original env workflow without deleting encrypted vault entries.
Use `--credential-mode vault --clear-credentials` to replace selections with
dynamic global V2 use. Clearing alone does not change the mode.

### --output FILE

Backup-only. Required new encrypted backup output pathname. Its parent must
already exist outside the project/registry/private volume. Existing files or
symlinks are never overwritten, including a destination created during capture.
Example: `oc-box backup --project ~/devel/demo --output /backup/demo.ocbox`.
The archive suffix is conventional; the versioned format is checked on restore.

### --portable

Backup-only. Omit the container OS image while retaining project, complete
private home, sessions, registry evidence, and limits/credential-name settings.
The first normal launch after restore rebuilds the selected distro OS and
baseline tools. Custom system packages and native-cache compatibility are the
user's responsibility. Example:
`oc-box backup --project ~/devel/demo --portable --output /backup/demo.ocbox`.

### --recipient AGE_KEY

Backup-only, repeatable (up to 16). Encrypt the backup key envelope to a native
age X25519 public key, allowing backup without a password prompt. Any matching
private identity can decrypt it. Without this option age requests a backup
passphrase interactively. Public recipients are not secret; private identities
must be stored independently of the archive and project. Example:
`oc-box backup --recipient age1PUBLIC_KEY --output /backup/demo.ocbox`.

### --host

For `backup`, include the [host migration component](#include-host-settings-for-migration).
Without a workspace selector or `--portable`, back up only the host. For `restore`,
explicitly install the archived oc-box host settings and encrypted vault; omit
`--project` for a host-only restore from either type of host-containing archive.
A host-only archive cannot be used with `--project`.

### --opencode-auth-export FILE

For `backup --host`, include a native V2 credential export from a private file,
or use `-` for a binary stdin stream. The export is encrypted separately and is
never printed by `oc-box backup-info`.

### --include-opencode

For `restore --host`, additionally install the native OpenCode profile and saved
credentials when present. Requires separate typed confirmation and fresh
destination paths. It does not activate or start OpenCode.

### --identity FILE

Restore/backup-info only, repeatable. Read a native age X25519 private identity
file owned by the host user with private permissions, no symlink or extra hard
links. Plugins, SSH identities, and encrypted identity files are refused in the
initial format; passphrase-encrypted backups instead use age's terminal prompt.
No identity text or passphrase is accepted through argv/environment. Example:
`oc-box backup-info /backup/demo.ocbox --identity ~/.config/backup-age-key.txt`.

### --persisted

With `sync` only, attempt a guarded snapshot from an existing, verified stopped
workspace. The Reader uses the original container and checks final stop;
ordinary preparation, resource changes and native execution are not admitted.
This option does not fall back to ordinary `sync` if the snapshot is refused.
It cannot declare earlier unfinished work complete.

### --repair-interrupted

With `sync` only, review eligible interrupted subagent sessions through an
already-running verified private OpenCode 2.x owner on local Podman (including
existing workspaces with saved `--device` mappings or `--podman-arg` options),
with browser-guided settling (`guide`) or explicitly confirmed native
leaf-session deletion (`discard`), or—when the workspace container is
positively verified stopped—inspect and explicitly `clear` orphaned running
`shell` rows and `subagent` rows with no half-written reply from the workspace `job`
table without touching conversations. Requires an interactive host terminal.
Only `--project PATH` or `--workspace ID` may accompany the option; it cannot
be combined with `--persisted` or other sync options. See
[Guided repair of an interrupted subagent](#guided-repair-of-an-interrupted-subagent).

### --plan

With `reset` only, preview the action for the registered workspace and the
requested options, including `--recreate` if supplied. The preview validates
the registration and options without inspecting Podman, unlocking credentials,
or writing state.

### --recreate

With `reset` only, explicitly rebuild the container OS and launch OpenCode.
Use it to change the distribution, device mappings, or additional Podman
create options, or to apply fixed limits as part of a rebuild. The project,
private home, and session history are retained; OS-layer changes are discarded.

### --cpus NUMBER

Set the CPU quota in core units; fractions such as `2.5` are accepted by Podman.
Default: `4`. On a supported stopped container, `reset --cpus` applies a
finite quota in place and saves it. `0` requests no CPU quota at creation or
with explicit `reset --recreate`, where supported.
`sync` can save a new value when recreating a missing container for a registered workspace.

```sh
oc-box reset --project ~/devel/demo --cpus 8
```

### --memory SIZE

Set the memory limit using Podman size syntax, such as `512m`, `8g`, or `16g`.
Default: `8g`. On a supported stopped container, `reset --memory` applies a
finite page-aligned limit in place and saves it. `0` requests no memory
limit at creation or with explicit `reset --recreate`, where supported.
Limits require delegated cgroup controllers. There is no automatic
project/volume disk quota.
`sync` can save a new value when recreating a missing container for a registered workspace.

```sh
oc-box reset --project ~/devel/demo --memory 16g
```

### --pids-limit NUMBER

Set the container's task limit (threads included); default `2048`. oc-box
requires at least `32`. On a supported stopped container, `reset --pids-limit`
sets the limit in place and saves it.
`sync` can save a new value when recreating a missing container for a registered workspace.
Example: `oc-box reset --project ~/devel/demo --pids-limit 4096`.

### --swap SIZE

Reset-only. Set the swap allowance independently of RAM. Use a page-aligned
binary size such as `2g`; `0` disables workspace swap. The workspace needs a
finite RAM limit, and the host must already support swap accounting. Use
`--auto-swap-max SIZE|off` to control automatic increases separately.

### --auto-pids-max N|off

With `reset` only, save a host-side ceiling for automatic task increases.
Use a whole task count from 1 to 2147483647 (including threads), or `off` to
disable automatic task increases. Automatic ceilings can be saved together,
separately from other reset changes, without starting a client or changing
the container.

### --auto-cpus-max N|off

With `reset` only, save a host-side ceiling for automatic CPU quota increases.
Use a positive number of cores up to 1024, with up to three decimal places,
or `off` to disable automatic CPU increases.

### --auto-memory-max SIZE|off

With `reset` only, save a host-side ceiling for automatic RAM increases.
Use a positive binary size such as `16g` that resolves to whole bytes, up
to 1 PiB, or `off` to disable automatic RAM increases.

### --auto-swap-max SIZE|off

With `reset` only, save a host-side ceiling for automatic swap increases
independently of RAM. Use a positive binary size such as `4g` that resolves
to whole bytes, up to 1 PiB, or `off` to disable automatic swap increases.

### --device MAPPING

Add a persistent Podman mapping, repeatable. Supports
`/host/device[:/container/device][:rwm]` and CDI `vendor/class=name`.
New settings append to saved mappings; identical strings are deduplicated.
Changing existing mappings requires `reset --recreate`. Use `--clear-devices` to replace or
remove them. Host permissions, SELinux, and installed driver userland still
apply; device mapping alone does not install an NPU/GPU SDK.

```sh
oc-box reset --project ~/devel/demo --recreate --device /dev/accel/accel0
oc-box --project ~/devel/gpu --device /dev/dri/renderD128:rw
```

### --podman-arg=--OPTION[=VALUE]

Append one literal long-option token to the Podman create command before the
image. Repeat the flag for multiple options. Use `=` both after `--podman-arg`
and within valued Podman options; this is not a shell command string or a
space-split list. Values containing spaces remain one argument when quoted.
Saved options persist across launches/resets; identical strings are deduplicated.
Remove old/conflicting options with `--clear-podman-args` when replacing them.

The following are reserved by oc-box: `--name`, `--label`, `--label-file`,
`--cidfile`, `--replace`, `--rm`, `--entrypoint`, `--workdir`, `--user`,
`--rootfs`, `--pod`, `--pod-id-file`, `--env-host`, `--env-file`,
`--volumes-from`, `--secret`, `--hosts-file`, `--chrootdirs`,
`--device-cgroup-rule`, `--init`, `--init-path`, `--cgroup-conf`,
`--conmon-pidfile`, `--pidfile`, `--unsetenv`, `--unsetenv-all`, and
`--hooks-dir`. Only the boolean flags `--read-only`, `--read-only-tmpfs`,
`--no-hosts`, `--no-healthcheck`, `--http-proxy`, `--oom-kill-disable`,
`--privileged`, `--tty`, and `--interactive` may omit `=VALUE`. `--volume` and
`--mount` values that would expose protected host paths, oc-box's own volumes or
Podman secrets are refused. Use oc-box's dedicated CPU, memory, swap, task and
device flags instead of forwarding their Podman equivalents. Options are
for `podman create`, not global Podman flags or arguments after the image.

```sh
oc-box reset --project ~/devel/demo --recreate \
  --podman-arg=--shm-size=1g \
  --podman-arg=--ulimit=memlock=-1:-1
```

Extra devices, mounts, capabilities, host networking, and security options
extend the default boundary as requested by the host operator. Podman and the
host's rootless permissions determine which settings are available.

### --clear-devices

Clear all saved `--device` mappings before adding any new ones on this command.
Use with `reset --recreate` for an existing container. It does not remove a device passed
as a raw Podman option; use `--clear-podman-args` for that list.

```sh
oc-box reset --project ~/devel/demo --recreate --clear-devices
oc-box reset --project ~/devel/demo --recreate --clear-devices --device /dev/accel/accel1
```

### --clear-podman-args

Clear saved additional Podman options before appending replacements. Use with
`reset --recreate` for an existing container. It leaves the dedicated device list unchanged.

```sh
oc-box reset --project ~/devel/demo --recreate --clear-podman-args \
  --podman-arg=--shm-size=2g
```

### --delete-sessions

Purge-only. Delete recorded host archive session copies as well as environment
resources. Project files remain unless `--all` is used. It never deletes an
original host source conversation merely because that conversation was imported
into this workspace. Refused for standalone workspaces, which have no host
archives, and for runtime-guarded workspaces.
A host copy whose last write
`oc-box` did not verify is kept. So is one holding messages written on the host,
or with child conversations there; they are named. Each copy is checked just
before it is deleted, and if one cannot be checked, purge stops there and keeps
the workspace. On OpenCode 1.x, a copy the host reports as missing is left and
named, and purge continues.
Example: `oc-box purge --workspace WORKSPACE_ID --delete-sessions`.

### --all

Purge-only. Remove environment resources, host session copies that hold only
what `oc-box` wrote (others are kept, as with `--delete-sessions`), metadata, and
the entire original project directory,
including untracked files.
The directory identity and marker must still match. Refused for runtime-guarded
workspaces. Example:
`oc-box purge --project ~/devel/disposable --all`.

### -y, --yes

Skip purge's ID-prefix confirmation. Purge-only; it does not answer OpenCode
questions or bypass permissions on other commands. Example:
`oc-box purge --workspace WORKSPACE_ID --all --yes`.

### --discard-unsynced

Purge-only, without `--delete-sessions` or `--all`. Remove the workspace even
though conversations may be missing from the host: they cannot be copied first
(the container or project directory is missing or unrecognised, host OpenCode is
missing or a different major version, or the final sync fails), sync does not
cover some of them, or purge cannot check which it covered. A final sync is still
attempted when one is possible. What is not already on the host is permanently
lost; host copies and project files are kept. It does not apply to
runtime-guarded workspaces. See [purge](#purge).

### --discard-factory-results

Purge-only. Remove the workspace although Factory results in it are not applied:
runs ready to apply and runs kept after failed checks are lost with it. It is
separate from `--discard-unsynced`, which concerns conversations. It does not
override an unfinished apply, which `oc-box factory recover RUN_ID` settles, or
records that cannot be read. It works with plain, `--all`, `--delete-sessions`,
guarded and `--discard-guarded` purges, not with `--cleanup`. See
[purge](#purge). Example:
`oc-box purge --workspace WORKSPACE_ID --discard-factory-results`.

### --discard-guarded

Purge-only. With `--workspace WORKSPACE_ID` and no other option except
`--discard-factory-results`, remove the
verified stopped guarded container and its private home without startup or final
history sync. Type `DISCARD WORKSPACE_ID` on the controlling terminal after
reviewing the targets. The private home may contain unsynced conversations; the
project, host archives, registration and original fence are preserved. See
[purge](#purge) for the supported host profile and refusal conditions.

### --cleanup

Purge-only. Review all registered workspaces with missing project directories
and clean up the verified stopped Podman remnants after typing `CLEANUP`. Do not
combine this with a workspace selector or other options. Keeps existing host
history and retires the registration intact without final sync. See
[purge](#purge) for scope, supported hosts and exclusions.

## Lifecycle and persistence

```text
Operation              Project   Private home/sessions   Container OS
Exit OpenCode          kept      kept; archive sync     kept; stopped
stop                   kept      kept                   kept; stopped
sync                   kept      kept; archive sync     kept; stopped
terminal (V1/maintenance) kept     kept; no archive sync  kept; prior run state
terminal (V2 attach)    kept      shared current session kept; owner controls stop
web (V2)               kept      shared current session kept; sync/stop on last client
attach (V2 direct)     kept      image message retained kept; existing owner only
attach (V2 broker)     kept      disclosed data retained kept; lease until broker exits
reset (settings only)  kept      kept                   kept
reset (rebuild)        kept      kept, same session ID  rebuilt
purge                  kept      deleted                deleted
purge --delete-sessions kept      deleted                deleted
purge --all            deleted   deleted                deleted
```

Default purge retains host archive copies. `--delete-sessions` and `--all` also
remove the recorded copies that hold only what `oc-box` wrote; they keep those
whose last write was not verified, that were written on the host or that have
child conversations there. Host copies hold main conversations only, so any purge
deletes subagent transcripts. Imported source host conversations remain.
Shared base images are retained by all operations. Stop/reset do not checkpoint
running processes. Packages installed in the private home survive reset;
system-wide packages do not. No command currently manages Btrfs snapshots.
Standalone workspaces have no host archives: exit does not export, `sync` is
refused, and `purge` removes their conversations with the private volume.

CPU, RAM, swap and task limit changes can be saved on a verified stopped
container in place. Distro and mapping changes require `reset --recreate`.
A stop/start alone reuses the container's current settings; a Podman-only
change does not update the saved workspace baseline.
An active launcher holds a nonblocking workspace lock; sync, reset (other than
`--plan` or only saving preferences or automatic ceilings), repair, maintenance
terminals, and purge require that launcher to exit. V1
start also requires that launcher to exit. V2
TUI/terminal/web attach clients use same-user leases and can coexist without
refreshing credentials or taking the exclusive lock. Read-only list/status and
explicit stop can run from a second terminal. A crash releases the lock when
its process exits; an orphan still running can retain it.

In a 2.x workspace, closing the terminal window of the `oc-box` command that
started a session, or of `oc-box web`, is not the same as leaving it, on purpose:
the container keeps running. A window is often opened only to maintain or test a
workspace, so closing one does not decide whether the workspace runs. The
OpenCode server that command started does exit with it, so a reply in progress
does not continue, while
[Factory runs keep working](#factory--closing-quitting-and-stopping). Stop the
container with `oc-box stop`, which fails working runs. The exit steps are
skipped, so the host copy of the
history can be behind; run `sync` after stopping if it matters. Closing a further
window attached to the same workspace leaves the first one working as before.

## Distribution images

### Host dependency installation

Host requirements and workspace baseline packages are separate. These commands
cover core rootless tools and optional age backup tools; doctor prints only
packages missing for each feature. Run OS package commands manually with the
privileges appropriate to your machine (`sudo` on a configured regular host, or
as root without sudo in an administrative shell).

| Host distro | Core rootless prerequisites plus optional backup tools |
| --- | --- |
| Tumbleweed | `sudo zypper refresh && sudo zypper install python3 podman passt shadow catatonit conmon crun age` |
| Leap | `sudo zypper refresh && sudo zypper install python3 podman passt shadow catatonit conmon runc age` |
| Ubuntu / Debian | `sudo apt update && sudo apt install python3 podman passt uidmap catatonit conmon crun age` |
| Fedora | `sudo dnf install python3 podman passt shadow-utils catatonit conmon crun age` |
| Arch | `sudo pacman -Syu --needed python podman passt shadow catatonit conmon crun age` |
| Alpine | `sudo apk add python3 podman passt shadow-subids catatonit conmon crun age` |

Installing packages alone does not configure subordinate IDs, cgroups, or make
rootful Podman rootless. Alpine requires its release's community repository for
some providers; Ubuntu may require its official universe repository. Use a
current supported OS with Python 3.10+ and pasta-capable Podman whose `pasta`
binary supports `--no-map-gw` and `--map-host-loopback` (verified by
`oc-box doctor`; e.g., Ubuntu 26.04+, Debian 13+, or a newer `passt` package —
stock Ubuntu 24.04 LTS ships an older `passt` without `--map-host-loopback`);
an older OS/Python combination may need an upgrade rather than a package
reinstall.

| Feature | Host dependencies |
| --- | --- |
| Launch/reset/sync (`launch`) | Linux, running Python 3.10+, Podman, pasta (`passt` with `--no-map-gw` and `--map-host-loopback`), newuidmap/newgidmap, catatonit, conmon, crun or runc, host OpenCode 1.x or 2.x |
| Standalone launch/reset (`launch-standalone`) | Linux, running Python 3.10+, Podman, pasta (`passt` with `--no-map-gw` and `--map-host-loopback`), newuidmap/newgidmap, catatonit, conmon, crun or runc (no host OpenCode required) |
| Maintenance/stop/repair/purge | Linux, Python, Podman and UID helpers; history preservation/deletion additionally uses host OpenCode |
| Full/portable backup | Linux, Python, rootless Podman/UID helpers, age/age-keygen (both from `age`), memfd support |
| Backup inspection | Linux, Python, age/age-keygen, memfd; no Podman/OpenCode/vault extra |
| Host-only restore | `age`, `age-keygen` and Linux anonymous-memory file support; no Podman |
| Workspace restore | Backup prerequisites plus pasta, init/helper/runtime providers for container creation |
| Optional vault | `cryptography` in the same Python environment as oc-box; no age requirement |
| GitHub installation/upgrade | Git and Python; one-line download also needs curl, mktemp and trusted CA certificates |
| Storage reports | GNU `du` from `coreutils`; BusyBox du is insufficient; other metrics still work if absent |
| FUSE overlay driver | `fuse-overlayfs` only if selected/needed; kernel overlay does not require it |
| Read manuals | man (`man`, `man-db`, or Alpine `mandoc`) and info (`info` or `texinfo`) |
| Regenerate manuals | GNU makeinfo (`texinfo`); contributor-only, never required to install/use oc-box |

Host OpenCode is not supplied by these mappings; see
https://opencode.ai/docs/#install. On a supporting launcher release, use
`oc-box upgrade --vault` for vault dependencies through the verified existing
owner; upgrade older channel-aware launchers normally first. First installations
include it by default; `--no-vault` opts a GitHub/source installation out.
Do not install Python dependencies into system Python to fix an isolated tool's
missing dependency.

Inside each workspace, oc-box automatically installs Bash, CA certificates,
curl, Git, Python, ripgrep, tar/gzip, Node/npm, and PDF tools (`poppler-tools` on
openSUSE, `poppler-utils` on Debian/Ubuntu/Fedora/Alpine, `poppler` on Arch).
uv/uvx and matching OpenCode are bootstrapped inside private storage. MCPs,
formatters, language servers, plugins and project libraries may have their own
requirements; doctor does not infer those from project configuration.

Distro CI installs mapped packages in disposable instances of all seven catalog
images, checks actual command providers, tests standard age, and verifies scoped
guidance. It does not run nested rootless Podman or replace host lifecycle tests.

```text
Name         Image
tumbleweed   registry.opensuse.org/opensuse/tumbleweed:latest
leap         registry.opensuse.org/opensuse/leap:latest
ubuntu       docker.io/library/ubuntu:24.04
debian       docker.io/library/debian:stable
fedora       registry.fedoraproject.org/fedora:latest
arch         docker.io/library/archlinux:base
alpine       docker.io/library/alpine:latest
```

Aliases: `opensuse` and `opensuse-tumbleweed` select `tumbleweed`;
`opensuse-leap` selects `leap`; `archlinux` selects `arch`. `oc-box distros`
reports the actual compiled catalog. Images are pulled when missing, not
automatically refreshed to a newer remote tag on every launch.

## Sessions and recovery

The live database is private container storage. The normal host database is
not mounted. For host-linked workspaces, normal exit and `sync` export
conversations using supported mainline commands, then import namespaced host
archive IDs with titles prefixed `[oc-box project-name]`. Both versions copy
main conversations, not the conversations subagents ran. 2.x includes archived
and forked ones, each as a separate archive, and finds those moved to other
folders of the project's git repository. Repeated sync refreshes the archive
copy. Resume uses the original container session, not that archive ID.

This is conversation-history sync, not live replication or a backup against
disk loss. Host archives omit snapshot stores, running processes, installed
packages, files outside the exported transcript, and subagent transcripts.
New work in a host archive is not merged back automatically. Container/home
storage normally survives a client crash or reboot; the last uncommitted turn
can still be lost. Retry missed archival with `oc-box sync`.

A host archive is a copy of what the workspace reports, not a tamper-proof
record. Anything running in the workspace can change its conversations before
the next sync, and reusing a conversation's ID replaces that workspace's host
copy of it. On OpenCode 1.x, reusing a message ID can also add text to the host
copy of another conversation from the same workspace. Each workspace gets its
own archive IDs, so it cannot reach another workspace's copies this way. Keep
this in mind when reading archives from a workspace that ran untrusted code.

OpenCode 2.x history exports are checked for unsettled messages. A running direct
shell or compaction and an unfinished assistant message at the end of a session
are refused; that session keeps its last good archives, every other session is
still synchronized, and `sync` returns nonzero with the number of pending
sessions. `sync --lifecycle-diagnostics` reports counts by fixed pending reason
when the bridge can provide one, with no titles, IDs, or content. Sync does not
settle unfinished work. Resolve it in OpenCode before syncing again. An
unfinished assistant message that the session has already moved past
(settled messages follow it in an idle session) never settles on its own, and
native OpenCode omits it from its export. This is typical of history migrated
from OpenCode 1.x after an interrupted or killed turn; 2.x itself settles an
older unfinished assistant when the next turn starts. The superseded-assistant
exception also refuses a session that is currently active. An inactive session
is archived as that native export; the archive annotation records the omitted
count and `sync` prints a notice with the number of affected sessions, never
their titles, IDs or content. Other failures show a fixed explanation when
the private history bridge can name one, otherwise only `podman failed (exit N)`,
which for exit 137 adds that the process was killed, for example because the
container stopped or ran out of memory. Native error text and private data are
never printed.

For `--import-session`, quit the source client first. Its project must match
the selected directory. A private source export is saved in
`imports/SESSION_ID.json` (`imports-v2/` for OpenCode 2.x exports) under the
workspace registry. oc-box imports into the
container, verifies every message/part, then launches that exact ID. Mainline's
removal of obsolete nonpending tool `state.raw` buffers is accepted, but tool
inputs/outputs, pending raw buffers, text, IDs, and metadata remain checked.

Do not routinely repeat the import flag. An already verified ID is not merged
or overwritten. If verification was interrupted/rejected, retry the same import
after updating the launcher: an existing session may be recovered by comparison
with the original saved export, without reimporting over container work.
Differences outside the known normalization stop launch and retain both copies.

```sh
oc-box --project ~/devel/demo --import-session ses_HOST_SESSION_ID
oc-box --project ~/devel/demo
oc-box sync --project ~/devel/demo
```

The source-tree diagnostic prints counts and differing field names, not text:

```sh
python3 tools/diagnose_import.py --workspace WORKSPACE_ID --session SESSION_ID
```

### Recover history after replacing a workspace marker

Older launchers allowed removing `.oc-box-id` and starting again to create a
fresh environment. Current launchers detect the registered path and refuse to
create a duplicate; run `repair` to reconnect the existing environment instead.
Removing the marker does not delete the old private volume, registry, or host
archives. If an older launcher already created a replacement, to continue a
previously synced conversation in the new environment, exit its active client,
find the host archive title prefixed `[oc-box project-name]`, and import its ID:

```sh
opencode session list    # OpenCode 1.x: opencode --pure session list
oc-box --project ~/devel/demo --import-session ses_ARCHIVE_ID
```

Mainline records host archive imports against oc-box's private `controller`
directory. oc-box verifies the archive's namespaced ID against that workspace,
its original host registry, and its saved `history/SESSION_ID.json` before
restoring the project directory for transfer. Both saved records must identify
the selected project. The current host transcript is copied, retaining any
later host archive work; the host session and saved archive are not changed.
The archive title alone cannot authorize a different project.

After a plain purge with a current launcher, the same checks use its private
`retired/ID/` recovery records if the original active registry is gone. Older
purges that removed those records cannot be reconstructed automatically: use a
retained backup or a newer archive from the live workspace. Existing container
sessions remain usable without the retired registry; that registry is needed
only for verifying a host archive's old controller-directory origin.

Use the import flag once, then resume normally. If the original registry or
saved export is missing, restore it before retrying. Host history contains only
successfully synced turns; the old private volume may contain newer work. Keep
the original workspace resources until recovery is complete. Importing history
does not copy installed packages, snapshots, or other private-home files.

### Retire a stale duplicate without deleting the current project

Inspect the marker association and recorded sessions before cleanup:

```sh
oc-box list
oc-box --status
oc-box purge --workspace STALE_WORKSPACE_ID
```

Keep the workspace selected by the current project marker. Plain purge final-syncs
the stale workspace's history and removes only its owned container/volume/network
and active registry. It leaves the replacement workspace, project files, current
marker, and host conversation archives intact. If the final sync or recovery-copy
write fails, cleanup stops before removing resources. Do not use `--all` or
`--delete-sessions` for this history-preserving duplicate cleanup. oc-box never
chooses and deletes duplicates automatically. If the old workspace has newer
unsynced work, recover it before retiring its private home.

## Devices and host permissions

The host user must be able to access the device. Host supplementary groups are
not automatically preserved; where group access is required, use installed
crun and `--group-add=keep-groups`. A same-named group inside the container is
not the host group. Newly acquired groups require a fresh host login/process
with those groups. Driver-specific SDKs must be installed inside the container.

Before creating/recreating device-enabled containers, oc-box checks requested
host read/write access and SELinux's device boolean, including `/usr/sbin`
utilities that may be absent from PATH. Warnings are advisory; oc-box does not
run sudo or change host policy. The policy warning is skipped when device access
is already allowed, SELinux is not enforcing, or the container explicitly
bypasses labeling. CDI devices receive the SELinux check, not a host-path check.

```sh
oc-box reset --project ~/devel/npu --recreate \
  --device /dev/accel/accel0 \
  --podman-arg=--runtime=crun \
  --podman-arg=--group-add=keep-groups
```

SELinux can deny access even when a mapped device name is visible with
`-?????????` attributes. From the host, inspect policy and permissions:

```sh
ls -ldZ /dev/accel
ls -lZ /dev/accel/accel0
id
/usr/sbin/getenforce
/usr/sbin/getsebool container_use_devices
test -r /dev/accel/accel0 && test -w /dev/accel/accel0
```

If the user has access and enforcing SELinux has the device boolean off,
Podman's documented host-wide policy setting is:

```sh
sudo /usr/sbin/setsebool -P container_use_devices on
```

It permits device labels subject to mappings and Unix permissions; it does not
map extra devices or disable SELinux. It persists and applies immediately,
including to running containers, without reset/reboot. A memlock problem does
not explain failure to read device attributes. Once access works, inspect the
driver and limits independently inside the container:

```sh
ls -l /dev/accel/accel0
prlimit --pid $$ --memlock
xrt-smi examine
```

Requested memlock limits are still subject to the host user's hard limit and
kernel/runtime rules; passing a ulimit does not grant host privileges.

## Resource reports

Status collects running state, CPU, RAM/limit, PIDs, uptime, configured limits,
image, storage driver, restart/exit/OOM/health information when available, and
the latest saved session and archive IDs. Device mappings and saved Podman
option names (values are omitted) are included. No container commands run during
collection.

For a stopped container, `limits` and `effective_limits` are what its next start
will use, read from Podman's stored container configuration
(`podman generate spec`). They therefore include `oc-box reset` changes, as well
as live or external changes that Podman kept, which can differ from the saved
`configured_limits`. If that configuration cannot be read, a note says so,
`effective_limits` values are `null`, and `limits` shows the saved values.
An open dashboard or web view reuses this reading, so a change made outside
`oc-box` can take up to 30 seconds to appear there.

It also checks the project's regular marker and recorded filesystem identity,
identifies
multiple registered workspaces for the same project in an all-workspace report,
and includes specific repair or history-preserving cleanup instructions.
JSON fields `project_marker_workspace` and `related_workspace_ids` expose those
associations. Suspicious/missing projects are not scanned for storage usage.
`Host archive: not recorded` means this workspace has not recorded a successful
sync of its selected session yet; the live volume/session remains intact. Exit
normally or, after the launcher exits, run `sync` to create the host archive.
Standalone workspaces instead display `Mode: standalone (OpenCode VERSION)` and
`History: local container volume only` (with `standalone` and
`opencode_version` fields included in JSON and `--table` output).

Storage is split into writable OS layer, private home volume, and project.
The rootfs size including shared image layers is separate. Filesystem used/free
space and block-I/O counters are shown. CPU is a short sample where 100% is one
core; stopped containers have no live sample. Missing/unavailable values are
not reported as zero. Rootless pasta network counters are omitted as unreliable.

Directory scans count allocated blocks without following symlinks or crossing
filesystems, with a 15-second timeout per directory. Private-volume scans use
`podman unshare` on the host, not container exec. Very large caches may take time
or report unavailable size. Shared image layers must not be summed as unique
storage. Btrfs compression, reflinks, snapshots, and shared extents make these
estimates different from exclusive physical usage. There is no disk quota.

```sh
oc-box --status
oc-box --status --workspace WORKSPACE_ID --json > workspace-status.json
```

## Configuration and environment

On launch, global OpenCode configuration, agents, skills, local plugins, and
MCP settings are copied into private storage; they are not host mounts.
Project configuration runs natively inside the container. Removed host plugins
are removed from the copy. Container dependency caches and generated SDK locks
are reused when host dependency inputs and runtime version are unchanged.
Cold plugin resolution has its own timed setup stage before the TUI opens.
Standalone workspaces copy no host configuration or auth, except the one-time
[`create --standalone --seed-config`](#--seed-config) copy.

**Secrets in copied configuration.** With a saved credential mode of `none`, and
always for `--seed-config`, secrets typed into the host configuration are not
copied. The saved mode decides: a `vault` workspace with no vault to use still
receives the configuration as written. These are left out:

* API keys, tokens, passwords, client secrets and similar settings in
  `opencode.json(c)` and `config.json`, and every value inside a `secrets`,
  `tokens`, `credentials` or `apiKeys` block;
* HTTP header values;
* MCP, LSP and formatter environment variables with secret-looking names or a
  password in a URL;
* files whose names look like auth, credential, token, secret, env or
  private-key files.

`{env:NAME}` and `{file:PATH}` references are kept, as are permission rules.
Everything else is copied as written, so a key inside a command argument, a URL
or another file still reaches the container. A host-linked workspace is updated
on its next launch. A standalone workspace keeps what it was seeded with. Saved
OpenCode logins are copied as before.

The generated profile selects Bash and enables native formatting when not
configured, plus native LSP on 1.x only. The V2 container-only Build helper
auto-allows final tool permission asks, preserving denies passed to the hook.
The existing final Build wildcard still overrides copied ordinary global/Build
tool permission rules, including their configured denies, as before.
Plan/subagent and plain host permissions are unchanged. V1 behavior is unchanged. Other copied
plugins may have independent checks. Changes to host config are copied at the
next owning launch; native V2 reload inside the container does not fetch new host
config or vault values. Host-only executables must be installed inside the
container. Native OpenCode saved/OAuth credential refresh and copying remain
independent in every credential mode (except mode `none` in a workspace restored
under the [current rules](#restore)), including global vault mode; refreshed
container auth is not written back to host auth. Global vault entries are
environment variables, not replacements for structured OAuth refresh-token
records. Existing copied/container config/auth secrets remain independent;
changing credential mode does not revoke them.

On OpenCode 2.x, oc-box also sets `"disabled": true` in `service.json` in the
container's OpenCode config. An `opencode` command typed inside the container,
such as `opencode api`, then uses its own temporary private server, which stops
when the command exits, instead of starting OpenCode's background service. That
service resumes every unfinished session in the database, including sessions an
open window is still running, so they run twice. Such a command reads the same
stored sessions but cannot see the window's live activity. Host `service*.json`
files are neither copied nor changed, a standalone workspace keeps its other
service settings, and existing workspaces get the setting at their next owning
launch. `opencode service start` and `opencode service restart` still start the
service despite this setting; do not run them inside the container.

The new V2 helper makes only a **final `ask` to `allow`** conversion for the
resolved actual Build agent; it never overwrites a deny passed to it. An explicit
permission event agent wins; when omitted, resolve the current session's agent,
then the native configured
default, never the parent's agent. Explicit session and mandatory policy denials
remain denied, as do denials from managed rules that apply after the private
overlay. Unknown-agent requests retain native ask/deny outcomes and are never
treated as Build. This does not preserve ordinary copied Build/global denies
overridden by the existing Build wildcard. All non-Build rules remain intact.
A Build parent does not grant Build permission treatment to Plan/child requests.
Session permission arrays are
not overwritten, so Build allowances do not leak into Plan or child rules.
Question and MCP elicitation prompts are separate from permission asks and may
still need user input.

The final private `OPENCODE_CONFIG_CONTENT` overlay reenables only the generated
Build helper against lower-priority project plugin removal entries; managed
policy still wins. Helper activation relies on this overlay, not on an external
agent transform running after every config source. No `--auto` or client-wide
autoaccept flag is added to oc-box clients. The new native evaluator/import/reload
fixture targets these boundaries offline, not live host acceptance.

The container Build-only allow-all default is not native V2 client-wide
autoaccept: Plan/subagent configured rules and plain host permissions remain
unchanged. As an optional one-off **host OpenCode** choice,
`opencode --auto --standalone` auto-approves permission asks, not explicit
denials, and uses normal host env/auth rather than the oc-box vault. In a running
native TUI, Ctrl+P → Open settings → Sessions → Permissions → autoaccept is the
corresponding user setting (`cli.json` `session.permissions`). That broader
preference can persist in the client's global CLI settings; oc-box does not
enable it or edit normal host `cli.json`. It is not a blanket replacement for
the Build-only default. Inside oc-box, the saved CLI file belongs to that private
container home and is retained across V2 config refreshes. The separate scripted
global-vault host fixture has passed native tool/permission and reload checks.
A new interactive TUI permission-prompt/reload pass is still pending; the scripted result is not
interactive UI acceptance or security certification.

HTTP endpoint keys in global config using localhost, 127.0.0.1, or ::1 are
rewritten to `host.containers.internal`. OAuth redirect URIs and shell commands
are not rewritten. Container localhost remains local to the container.

### Environment variables

`OC_BOX_FACTORY_CHANNEL`, set to any value but `1` (such as `0`), turns off the
channel behind the `/factory` screens for a launch; see
`factory — the /factory screens`.

`OC_BOX_STATE_HOME` overrides the host workspace registry root. Otherwise it is
`$XDG_STATE_HOME/oc-box`, defaulting to `~/.local/state/oc-box`. Use the same
registry when looking up existing workspace IDs; changing it does not migrate
old resources automatically.

`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME` and
`XDG_RUNTIME_DIR` are used only when they name an absolute folder outside your
projects, and so are `CONTAINERS_CONF`, `CONTAINERS_CONF_OVERRIDE`,
`CONTAINERS_REGISTRIES_CONF`, `CONTAINERS_STORAGE_CONF`,
`CONTAINERS_STORAGE_CONF_OVERRIDE` and `REGISTRY_AUTH_FILE`. A project here is a
registered one, one named with `--project`, or a folder holding `.oc-box-id` or
`.git`. Otherwise `oc-box`, the installer and the programs they run use their
defaults, and `oc-box` names the ignored settings on a terminal. Such entries are
also left out of `XDG_CONFIG_DIRS`, `XDG_DATA_DIRS` and `LD_LIBRARY_PATH`. A
relative or empty `HOME` is replaced by your account's home folder. `oc-box`
refuses to run with a relative or in-project `OC_BOX_STATE_HOME`, with a `HOME`
inside a workspace, or when the Podman configuration under
`~/.config/containers` (including `certs.d` and `oci/hooks.d`) is inside a
project; the message names the file and the project. `--help`, `--version`,
`list`, `completion` and `upgrade` start no Podman and keep working.

If workspaces seem to be missing, an earlier release may have kept their records
in a folder that is no longer used: `$XDG_STATE_HOME/oc-box/workspaces` with
`XDG_STATE_HOME` inside a project, or `workspaces` in the folder you ran `oc-box`
from with an empty `OC_BOX_STATE_HOME`. Such a folder was writable from a
container, so look at each `workspace.json` (project path, `podman_args`,
devices) before you move its directory to `~/.local/state/oc-box/workspaces/`,
or remove it and create the workspace again.

`XDG_CONFIG_HOME` selects the source global OpenCode/oc-box configuration;
default `~/.config`. `XDG_DATA_HOME` selects the normal host OpenCode data root;
default `~/.local/share`. The installer itself uses fixed `~/.local` paths.
Container XDG paths use the private home, not host XDG directories.

Without an explicit workspace policy, normal V2 owning launches use all current
host vault entries. A present vault replaces ambient automatic `_API_KEY`/
`_TOKEN` and `pass_env` forwarding, including legacy `OPENCODE_AUTH_CONTENT`
overrides; no vault present retains env-file fallback with setup guidance.
Ordinary native OpenCode saved/OAuth credential refresh/copy remains independent
in every mode, except mode `none` in a workspace restored under the
[current rules](#restore). V1 and explicit `env` policy
retain the legacy rules below; `selected` policy instead uses only selected
credential names. `--no-vault` is a one-owning-invocation V2 compatibility opt-out,
not a saved default or a way to refresh an attached service.

Under legacy env forwarding, variables ending `_API_KEY` or `_TOKEN`, plus
`GH_TOKEN` and `GITHUB_TOKEN`, are passed when set. Terminal color/language
settings and `LEMONADE_BASE_URL` remain noncredential runtime preferences. These
forwarding rules apply to normal OpenCode launches, not maintenance terminals.
For an intentional legacy env override, add other uppercase names (not values)
in host oc-box configuration:

```json
{
  "pass_env": ["MY_MCP_SETTING", "MY_PROVIDER_SECRET"]
}
```

Save that as `~/.config/oc-box/config.json` (or its XDG equivalent). Only values
present in the host environment are copied. Forwarded HTTP localhost URLs are
mapped to the host-service name. The default `LEMONADE_BASE_URL` is
`http://host.containers.internal:13305/api/v1` (not set for standalone
workspaces or credential mode `none`). `TERM` defaults to
`xterm-256color`. Host PATH, shell startup scripts, proxy variables, engine
sockets, and SSH agents are not forwarded by default.

**Proxies.** Containers are created with `--http-proxy=false`, so Podman does not
copy your proxy variables into them. If the container needs your proxy, list the
names in `pass_env`, for example `["HTTPS_PROXY", "http_proxy", "NO_PROXY"]`.
The lowercase proxy names are accepted as well, because `apt` and `curl` read
`http_proxy` only in lowercase. Listed proxies also reach the package downloads
made while a new container is set up. `pass_env` is ignored with a global vault,
`selected` or `none` credentials, and vault entries and `--env` cannot name proxy
variables. In those cases `--podman-arg=--http-proxy` restores Podman's own
forwarding: every host proxy variable, including any password in it, is stored in
the container configuration. Podman copies the values unchanged, so a proxy on
`127.0.0.1` or `localhost` cannot be reached this way. A container created by an earlier release keeps the
proxy variables it received until it is recreated.

Separate password creation minimums can be saved in the same JSON object:

```json
{
  "vault_min_passphrase_length": 12,
  "backup_min_passphrase_length": 16
}
```

Each defaults to 8 and accepts an integer from 8 to 1024. They set a minimum
character count, not an exact size; all passphrases remain bounded to 1024 UTF-8
bytes. `--min-passphrase-length N` overrides the relevant setting for one
creation/change. Invalid policy fails before vault unlock or backup lifecycle
changes. Existing passwords and recipient-encrypted backups do not consult
these creation settings. Preserve your other keys when editing this file.

The same JSON object can include `"auto_update": true` to opt in to anonymous
GitHub checks/installation before normal installed launches, or use `oc-box
upgrade --auto-update on`. The setting is off by default and is not forwarded
into the container. `OC_BOX_UPDATE_CHECKED=1` is an internal one-launch guard
used when restarting the host launcher after automatic installation; it prevents
recursion, not authentication or a workspace identity override.

Forwarded credential/custom environment values are passed through the Podman
client's environment, not embedded in its process arguments. They are still
accessible to container processes and same-user environment inspection. Copied
configuration and auth can also contain secrets; only supply credentials the
agent should use. See SECURITY.md for the documented trust boundary.

### Native V2 provider and MCP environment references

Store values with `oc-box secrets set ANTHROPIC_API_KEY` and
`oc-box secrets set MCP_API_KEY` before the first V2 owning launch. OpenCode
configuration contains **references only**, not secret values. Merge the fields
you need into global `~/.config/opencode/opencode.json(c)` or project
`opencode.json(c)`, preserving unrelated settings. The published V2 shapes use
`providers.PROVIDER.settings` and `mcp.servers.NAME.environment`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "providers": {
    "anthropic": {
      "settings": {
        "apiKey": "{env:ANTHROPIC_API_KEY}"
      }
    }
  },
  "mcp": {
    "servers": {
      "example-tools": {
        "type": "local",
        "command": ["example-mcp-server"],
        "environment": {
          "MCP_API_KEY": "{env:MCP_API_KEY}"
        }
      }
    }
  }
}
```

Replace the placeholder MCP executable with one installed in the container.
Remote API-key-only MCP servers can use `mcp.servers.NAME.headers` with
`"Authorization": "Bearer {env:MCP_API_KEY}"` and `"oauth": false`; prefer native
OAuth sign-in when supported. JSON shell expressions such as `$MCP_API_KEY` are
not environment references. Providers/MCPs resolve the owning service's
environment, and session shells/tools inherit delivered entries. New vault
values or names require a new owner; attach and native config reload do not
replace its environment. See the published V2 config and MCP guides at
https://opencode.ai/docs/config and https://opencode.ai/docs/mcp-servers.

Plain `opencode --standalone` is a one-off **host OpenCode** command using normal
host environment/auth, not an oc-box command and not an oc-box vault consumer.
For one-off env-file compatibility only:

```sh
. ~/.config/provider-credentials.env
opencode --standalone
# Or one owning V2 oc-box launch without vault delivery:
oc-box --project ~/devel/demo --no-vault
```

The recommended primary V2 oc-box workflow is global vault-first, without
sourcing a file or registering project selections. Native OpenCode saved/OAuth
credential refresh and copying remain independent in every mode, including
global vault mode; only mode `none` in a workspace restored under the
[current rules](#restore) receives none. oc-box
never imports or rewrites plaintext OpenCode JSON
secrets into its vault.

Legacy env forwarding can use `OPENCODE_AUTH_CONTENT` as a provider-auth
override. Only `env` credential mode forwards it: `none`, `selected` and global
vault modes ignore the host variable, without disabling ordinary native OpenCode
saved/OAuth credential refresh and copying, so your saved logins are still copied.
On OpenCode 2.x, a launch in `none` or `selected` mode also removes a credential an
earlier launch created from the variable, listed as `oc-box auth override` by
`opencode auth list` inside the container; logins made any other way are kept. In
vault mode, or for one you no longer want elsewhere, remove it with
`opencode auth logout`. On 1.x, log out of that provider inside the container.
The launcher sets `OC_BOX_CONTAINER=1`, `OPENCODE_DISABLE_SANDBOX=1`, and
`OPENCODE_DISABLE_AUTOUPDATE=1` inside it, plus its private profile/config.
OpenCode's existing Bubblewrap plugin is disabled only for this launch;
Podman is the environment boundary. No OpenCode fork is installed.

### The oc-box agent skill

Every launch also adds an OpenCode skill named `oc-box-guide` to the container's
global configuration, so an agent can answer questions about using oc-box
without reading its source. The skill is a short guide plus this manual and the
other user guides, split by command, option and topic from the files installed
with the running version. A line in the launch note tells the agent to load it.

`oc-box` commands run on the host and are not available inside the container; the
skill says which command to run and what it keeps or destroys. The name is
reserved for oc-box: skills of your own, including one named `oc-box`, are left as
they are. It is not added when your host configuration already uses that name.

### Host programs and project folders

A project folder is writable from inside its container, so oc-box does not run
programs found there on the host.

- The wrapper of a GitHub installation starts the Python interpreter recorded at
  installation by its absolute path, or `/usr/bin/python3` if that one is gone.
  It does not search `PATH`, and it ignores `PYTHONPATH`, the other Python
  variables and your user site-packages. The installer refuses an interpreter
  from a virtual environment or a project folder; run it again with a system
  Python.
- Before looking up any program, `oc-box` removes `PATH` entries that are
  relative or empty, that lead into a project at any link on the way, or where a
  tool it runs (`python3`, `podman`, `git`, `age`, `xdg-open` and similar) does.
  Projects are the current folder's project, the `--project` folder, registered
  workspaces and folders holding `.oc-box-id`. `/`, your home folder, its
  parents and system folders are not treated as projects. When standard error is
  a terminal, one line names the ignored folders.
- On WSL 2, `oc-box` also does not search the folders on Windows drives that WSL
  adds to `PATH`, unless its `podman` is found only there. Checking them took
  over ten seconds per command. The Windows system folders at the top of a
  drive stay available to the program that opens a browser and to `ssh`, after
  the same check as other `PATH` folders.
- `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE`,
  `PYTHONPYCACHEPREFIX` and `__PYVENV_LAUNCHER__` are not passed on to host
  programs.
- `TMPDIR`, `TEMP` and `TMP` are ignored when relative or inside a project, so
  temporary files go to the system's temporary folder instead.
- `install.sh` applies the `PATH` rules with the current folder's project and the
  registered ones. It never uses `TMPDIR`, `TEMP` or `TMP`, and works from a
  private folder under `~/.cache` or `/tmp`. If it cannot read a registration, such as a project path with
  non-ASCII characters, it searches only system folders.
- A new workspace cannot be `/tmp`, `/var/tmp`, `/opt` or another system folder
  itself; choose a folder inside one, or elsewhere. Existing workspaces are
  unaffected.

These rules cannot protect the names your own shell looks up. With a project
folder first on `PATH` (an activated in-project `.venv`, `direnv`), a file
planted there as `oc-box`, `sh`, `curl` or `git` runs on the host when you type
that name. Keep project folders off your host `PATH`, and never use
`~/.local/bin` as a project. A `pipx`, `uv` or `pip` installation also starts
through that tool's own launcher, which honors the shell's Python variables. Do
not make a workspace around the Python installation that installed oc-box. The
security notes list what else stays open.

## Files

### Host installation

`~/.local/bin/oc-box` is the launcher. `~/.local/share/oc-box/` contains installed
Python sources, documentation, LICENSE, NOTICE, and embedded `build-info.json`.
New installations stage complete versioned copies under `releases/` and use a
`current` symlink plus compatibility pointers for the documented top-level files.
The launcher pins a release path so other active launchers keep their code
unchanged. Installing a release keeps one previous release for rollback and
removes older unused copies; copies held by running launchers stay. When first
switching from an older flat installation, exit old active launchers before
reinstalling; only launchers installed with release-path pinning have this
concurrent-update guarantee. The source checkout and installation are
independent; use `upgrade` or reinstall after updates.
`~/.local/share/man/man1/oc-box.1` and `~/.local/share/info/oc-box.info` are the
installed manuals. Installation requires no man/Info build tools.

Optional GitHub TUI dependencies are private to each immutable release; they do
not replace system Python packages. See Installation and manuals for opt-out
flags and the Python-package dependencies.

### Host registry and archives

`~/.local/state/oc-box/workspaces/ID/workspace.json` holds directory identity,
container/volume names, distro, limits, and saved Podman/device settings. Explicit
credential policy contains mode and selected names only, never values. Global
vault mode does not save an automatic entry-name list.
`project_identity` retains the last verified device/inode for diagnostics;
`project_filesystem_identity`, when supported, records `linux-file-handle-v1`
filesystem ID and opaque persistent directory handle. Driver-provided handles
can include generation, dataset/subvolume, or other identifying information;
oc-box neither decodes them nor selects a format by filesystem name. The
transient mount ID is not recorded. The registry need not share the project's
filesystem: no hard links or filesystem-specific utilities are used.
`sessions.json` (1.x) and `sessions-v2.json` (2.x) hold separate session IDs and
archive associations. `imports/` and `imports-v2/` hold
private source exports; `history/` holds private host archive JSON files.
V2 resume state also records missing source IDs without removing their saved
archive associations. Archive relationship annotations remain in `history/` and
host transcript metadata, including private provenance retained by plain purge.
`lock` serializes mutating commands. These files are outside the project and
not mounted into the container. Transcript files may contain private content.

`.oc-box-id` in the project associates the directory with its registry. Do not
edit or copy it to authorize a different mount. Identity checks include the
canonical path, inode, and supported filesystem ID/persistent handle; older or
unsupported filesystems use the conservative device/inode pair. A verified
device-only change does not by itself invalidate a stable directory baseline.
Deleting/recreating the same path or losing its marker does not silently select the old environment or create a
duplicate while an active registration remains. An explicitly requested
`repair` can accept the current identity at the same path and restore a missing
marker, retaining the existing environment. With several registrations, select
the intended workspace by ID; never copy markers between unrelated directories.

Plain purge retains verified archive recovery evidence under
`~/.local/state/oc-box/retired/ID/`, outside the active workspace registry. It
contains only minimal ID/project provenance and private `history/` JSON files,
not container storage, auth, installed dependencies, or the full live database.
Keep it while those host archives may need importing; it is private saved data,
not a project file or active environment. It has no automatic expiry.

The normal host OpenCode database, usually under `~/.local/share/opencode/`,
contains archive copies. Old installations may retain one-time relocation
backups under `~/.local/state/oc-box/migrations/`; these are private data, not
workspace resources or release artifacts, and later workspace purge leaves
them intact. The original development-only relocation helper is retired.

### Dashboard state and activity journal

The experimental dashboard keeps favorites as private UI state, not native
OpenCode pins. The oc-box activity journal is `log/activity.jsonl` under
`OC_BOX_STATE_HOME`, or `$XDG_STATE_HOME/oc-box` (default
`~/.local/state/oc-box/log/activity.jsonl`). By default it rotates to
`activity.jsonl.1` through `.3`, with four 256 KiB files. Files use mode 0600
and log directories mode 0700. Readers do not create files. `oc-box logs --path`
shows the active private pathname. `oc-box logs` and the dashboard's oc-box
source share the same validated severity and message formatting. Only the CLI
defaults to `info` or higher; the dashboard includes `debug`. Retained valid
older entries without a severity remain readable with a derived level.

Generated entries use fixed categories and allowlisted metadata, such as a
workspace ID, stage, duration, or aggregate count. Reason codes and metric
names come from fixed lists, and metric values are bounded integers. Entries
do not record raw arguments, environment values, errors, stdout/stderr,
prompts, transcripts, pairing links, authentication or clipboard data, or
other free-form text.
This is bounded activity metadata, not a terminal recording or a permanent
audit archive. The dashboard's separate opt-in Podman log view stays in memory
and never adds content to the journal; its best-effort credential redaction
cannot guarantee that arbitrary secrets are absent.

**Private log location and rotation.** Add a `logs` object to the existing host
configuration, `~/.config/oc-box/config.json` or `$XDG_CONFIG_HOME/oc-box/config.json`.
Keep the other keys. For example:

```json
{
  "logs": {
    "directory": "~/.local/state/oc-box-logs",
    "journald": false,
    "SystemMaxFileSize": "512K",
    "SystemMaxFiles": 4,
    "SystemMaxUse": "2M",
    "SystemKeepFree": "1G",
    "MaxFileSec": "1d",
    "MaxRetentionSec": "14d"
  }
}
```

Use `--log-dir PATH` to override only `logs.directory` for one lifecycle
invocation or private `oc-box logs` read. A custom directory must be absolute
after `~` expansion. oc-box can create it privately on append; it won't fix
unsafe permissions or follow symlinks. Use a dedicated directory: oc-box
refuses to append to an unrecognized active file or rotate or prune an
unrecognized archive. Don't precreate `activity.jsonl`. Custom rotations
never overwrite an occupied destination. An interrupted or unverified prune
can leave a reserved `.activity.prune` file that blocks later custom writes;
it is retained for inspection, not automatically deleted. These checks do not
isolate files from other processes running as your user. A dashboard save
checks an existing custom directory without creating it. Changing the directory
does not move or delete the previous journal, alter rotation settings, or
change which workspace registry is used.

| Private setting | Meaning | Default |
| --- | --- | --- |
| `SystemMaxFileSize` | Size that triggers rotation, 1 KiB–4 MiB | `256K` |
| `SystemMaxFiles` | Active file plus rotations, 1–16 | `4` |
| `SystemMaxUse` | Total retained journal bytes, up to 16 MiB | File size × count, capped at 16 MiB |
| `SystemKeepFree` | Filesystem free-space reserve, in bytes; zero disables it | `0` |
| `MaxFileSec` | Age limit for the active file; zero disables it | `0` |
| `MaxRetentionSec` | Age limit for retained journal files; zero disables it | `0` |

Size settings accept bytes or a single binary `K`, `M`, or `G` suffix. Age
settings accept seconds or a single `s`, `m`, `h`, `d`, or `w` suffix, up to one
year. Rotation and expiry are checked on append; there is no timer, and a
reader never prunes files. Age cleanup applies to whole files, not individual
entries. Only the private journal's own validated files are eligible. If the
requested free-space reserve cannot be met, an append may be skipped. Explicit
flags override only valid saved policy, without changing host configuration or
the environment. Invalid saved `logs` policy fails closed even when a flag is
present: private logging does not silently select a different journal, and a
failed append does not change lifecycle results.
These settings borrow journald's names; **they do not edit `journald.conf` or
change the system journal**.

**Optional system journal mirror.** The host `logs.journald` setting is a
JSON boolean and defaults to `false`. Set it to `true` to enable mirroring by
default, or use `--journald` or `--no-journald` on a lifecycle command to choose
for one invocation. oc-box mirrors only validated activity events after they
have been successfully appended to the private file. The file remains the
primary journal. Mirroring uses native journal priorities and never includes
raw output, authentication data or secrets. A missing sink or delivery error
cannot change lifecycle results. No daemon is started, installed or
reconfigured; an ordinary installation does not require systemd.

The system journal can be visible to administrators and other authorized
journal viewers. It follows system retention and priority policy, which may
discard `debug` entries, so it need not contain the same history as the file.
`oc-box logs` still defaults to the private file regardless of the writer
setting. On the host, read the mirror explicitly with `oc-box logs --journald`,
or query the matching records directly:

```sh
oc-box start --project ~/devel/demo --journald
oc-box logs --journald
journalctl SYSLOG_IDENTIFIER=oc-box "_UID=$(id -u)" OC_BOX_FORMAT=oc-box-activity-v1
```

### Container data

The home volume is `oc-box-home-ID`, mounted at the host user's home pathname.
OpenCode data lives under its `.local/share/opencode/`. Copied configuration and
generated `oc-box-profile.json` live under `.config/opencode/`. The matching
OpenCode executable is `/opt/oc-box/runtime/bin/opencode`; Node/npm, Python/uv,
Bash, Git, ripgrep, curl, archive tools, and PDF tools are provided by baseline
setup. Additional system tools belong to the container OS layer.

## Exit status

`0` means successful informational/lifecycle work or normal dashboard exit.
A native OpenCode conversation TUI launch normally returns OpenCode/Podman's
exit code. oc-box validation, backend, setup, and sync failures return `1`;
a successful native TUI followed by failed history
sync also returns `1` and retains container data. Argument syntax errors return
`2`. A Python KeyboardInterrupt handled by the launcher returns `130`.
An exception during final cleanup can also cause a nonzero result.
For owning V2 TUI/web launches, a live-readiness timeout alone does not force
failure if the raw client exited `0` and guarded post-stop archival, native
verification, recovery cleanup and final stop all complete. The interruption and
unconfirmed-background-completion warning remains. Raw client failures and
cancellation remain nonzero even if archives were saved; unknown client status,
pending/partial history or failed/uncertain cleanup cannot become success.
Failed sync, recovery or cleanup retains the guidance to retry `oc-box sync`.

Warnings about host devices/SELinux do not themselves make creation fail.
Podman/driver errors still propagate. A nonzero status is not permission to
purge data; recover or inspect the existing environment first.

## Examples

### Everyday start and resume

```sh
mkdir -p ~/devel/demo
oc-box --project ~/devel/demo
oc-box --project ~/devel/demo
oc-box --project ~/devel/demo --new
```

The second launch resumes work. A new conversation does not reset files or
installed tools. Exit OpenCode normally to synchronize history and stop it.

### Inspect from a second terminal

```sh
oc-box list
oc-box --status
oc-box logs --project ~/devel/demo --level warn
oc-box --status --project ~/devel/demo --json > status.json
podman ps -a --filter label=io.oc-box.managed=true
```

### Grow an existing environment without losing progress

Exit its client and verify the container is stopped. Supported in-place limit
changes preserve the container, including project-specific system packages:

```sh
oc-box reset --project ~/devel/demo --cpus 8 --memory 16g --pids-limit 4096
```

### Continue a host session and recover after a crash

```sh
oc-box --project ~/devel/demo --import-session ses_HOST_SESSION_ID
oc-box --project ~/devel/demo
oc-box sync --project ~/devel/demo
```

Import once; normal launches use the saved container session afterward.

### Replace persistent hardware settings

```sh
oc-box reset --project ~/devel/npu --recreate --clear-devices --device /dev/accel/accel0 \
  --clear-podman-args --podman-arg=--runtime=crun \
  --podman-arg=--group-add=keep-groups
```

### Remove a disposable project completely

```sh
oc-box purge --project ~/devel/disposable --all
oc-box list
```

If the directory was deleted manually, use its workspace ID instead:

```sh
oc-box list
oc-box purge --workspace WORKSPACE_ID --all
```

The last command deletes its remaining managed resources and recorded host
archives; an unrelated replacement directory will not be deleted.

## Troubleshooting

### Launcher diagnostics

Use `oc-box logs --verbose=ALL` to inspect retained activity without restarting
a workspace. For diagnostics from the current invocation:

```sh
oc-box start --project ~/devel/demo --verbose=ALL
oc-box sync --project ~/devel/demo --verbose=warn
```

Use `oc-box logs --tail -f` in a second terminal to watch preparation
tasks and their outcomes. The launch form `--verbose=ALL` also shows live
installer streams; the `logs` form does not change a running launcher.
For retained, structured preparation diagnostics:

```sh
oc-box start --project ~/devel/demo --capture-preparation
oc-box logs --tail --details -f --project ~/devel/demo
```

Scripts that consume older verbose lifecycle messages should continue using
`--lifecycle-diagnostics` for routine start/done lines in a pipe. Neither flag
enables native debug logging, adds raw child output to the journal or changes
lifecycle behavior. Native output and interactive prompts remain separate.

### Private output capture and uv Python

V2 startup copies native OpenCode saved/OAuth credentials independently of the
oc-box vault (not in mode `none` of a workspace restored under the
[current rules](#restore)). `--no-vault` skips vault entries, not native authentication or the
private output capture that protects it. The final error after cleanup
explains a failed startup stage. Use the launcher diagnostic settings above
for additional safe stage details; they do not expose captured private output.

Some older uv-managed Python builds omit `os.memfd_create` even on capable Linux
hosts. oc-box first uses the Python binding, or, when it is absent, lazily calls
libc's `memfd_create` with close-on-exec enabled. Both paths use the same kernel
facility, never disk-backed temporary files or architecture-specific raw syscalls.
A denied/failed native call is not retried through libc. Capability checks happen
before container startup or reset deletion; preflight failures leave the existing
container and workspace intact.

```sh
oc-box doctor --feature private-output
```

If the capability is still unavailable, the error identifies the Python running
oc-box. For a `uv tool install` installation, compare it with system Python:

```sh
"$(uv tool dir)/oc-box/bin/python" -c 'import os,sys; print(sys.executable); print(sys.version); print("memfd_create:", hasattr(os, "memfd_create"))'
/usr/bin/python3 -c 'import os,sys; print(sys.version); print("memfd_create:", hasattr(os, "memfd_create"))'
```

An absent Python attribute alone is no longer a failure if the libc path works.
If system Python is 3.10+ and supports private capture, recreate only uv's tool
environment with it, retaining any extras originally installed:

```sh
uv tool install --force --python /usr/bin/python3 oc-box
```

This does not install into system Python's site-packages. Retry the original
launch; no reset, purge, vault setup, or workspace-image change is needed. A kernel
or security-policy denial still fails closed; switching interpreters cannot
bypass such restrictions. Backup/restore uses the same capability helper.

For a disposable host validation of V2 global-vault first-launch delivery,
Build approvals/reload and full backup/restore, use the source-checkout fixture:

```sh
uv run --isolated --no-project --with cryptography python -I -B tools/test_global_vault_podman.py \
  --opencode-v2 "$(command -v opencode)" \
  --distro tumbleweed --work-dir /var/tmp --temp-dir /var/tmp
```

Run from the repository root in a regular host terminal, outside oc-box and
other shell sandboxes, without sudo. This creates fresh private synthetic
vault/history/projects and verified separate Podman graphroot/runroot state;
it does not install a launcher or use normal host credentials/services. Choose
existing disk-backed work/temp parents with enough space/quota. TUI/prompt input
is scripted; this is not interactive TUI or comprehensive security proof. The
fixture retains its report, resources and encrypted evidence. Use only its
printed label/store-validated cleanup command, never global prune or manual
marker deletion. See `docs/opencode-2.md` for exact scope. No new live result is
accepted merely by preparing the fixture or passing its offline unit tests.

### Reboot, remount, and directory identity changes

Clearing `~/.cache` does not erase the oc-box registry (normally under
`~/.local/state/oc-box`) or private Podman volumes, and it does not change a
directory's identity. Linux device numbers can change across reboot/remount;
Btrfs commonly assigns a different `st_dev` while the directory inode stays
the same. Those mount-local numbers are not persistent disk identifiers.

The algorithm is capability-based through Linux's common VFS interfaces, not
Btrfs-specific. It uses no ext4, XFS, Btrfs, bcachefs, or ZFS-specific parser,
ioctl, tool, or device path. On filesystems exposing `name_to_handle_at`, oc-box
combines the directory's opaque persistent handle with the `statvfs` filesystem
ID and inode. Drivers supply their own handle encoding; different formats and
bounded variable sizes are accepted without a filesystem allowlist. If this stored identity
matches and only the device number changed, launch/list/status accept the same
directory automatically. No cache deletion, repair, reset, or session import is
needed. Normal lifecycle launch updates the last verified device/inode while
holding the workspace lock; read-only listings do not write metadata. No extra
command-line tools, mount operations, or elevated capability are required for
the handle lookup. The private registry and project may be on different
filesystems, and a project's bind-mount location need not be the filesystem root.

New workspaces record that baseline at creation. Matching old registrations
are upgraded during the next normal start/sync/reset/terminal/web, or by explicit
repair. If an old registry already differs after reboot and lacks the stored
baseline, run one explicit repair after checking the directory; the launcher
cannot safely infer the original filesystem from an old device number and
matching inode. Keeping the same inode on a different filesystem is not enough.

If persistent handles are unsupported (including some overlay/network mounts),
or the filesystem ID is unavailable/zero, the existing strict device/inode
check remains. Driver/kernel support, not the filesystem's name, determines
this behavior. oc-box does not claim zero-repair reboot compatibility with every
possible filesystem driver. Once a strong baseline is
recorded, an unavailable or different handle does not downgrade to a weaker
check: it requires explicit repair. Filesystem/subvolume/snapshot restoration,
inode/generation changes, copied markers, and mount replacements remain
recovery decisions for the host operator. Older diagnostics incorrectly treated
any changed device number as a replaced directory; do not remove the marker.

A filesystem-independent logical ID would be just the canonical path plus a
marker checked against the host registry. That works for selecting a workspace,
but it cannot distinguish an exact copy/restore of that path and marker from the
original directory. A signed marker has the same limitation because copies carry
the signature too. oc-box deliberately keeps physical replacement checks and
explicit repair when the OS cannot provide enough evidence, rather than silently
weakening the trust boundary on an unsupported driver. Clone/migration/restore
operations are explicit repair cases, not ordinary reboot cases.

Keep the marker to retain the association with the existing environment.
Update/reinstall the launcher, check that the project at the registered path
is correct, and exit its active client. Then run from a host terminal:

```sh
oc-box repair --project ~/devel/demo
oc-box --project ~/devel/demo --resume
```

If the container is still running, use `oc-box stop --workspace WORKSPACE_ID`
and retry repair. Repair preserves the container, private volume, and session
IDs. It does not recover storage that was deleted separately.

If the marker was already deleted, current launchers search the registry by
canonical project path and print existing IDs/session information instead of
creating a fresh environment. To restore a selected association:

```sh
oc-box --status
oc-box repair --workspace WORKSPACE_ID
oc-box --workspace WORKSPACE_ID --resume
```

If multiple records share the path, a path-only repair does not guess. Choose
the intended workspace by ID; another workspace's existing marker is not
overwritten. If a replacement is already in use, retain it and remove the
stale record with plain ID-selected purge as described in Sessions and recovery.

If the marker has no matching host registry, check `OC_BOX_STATE_HOME` and
`XDG_STATE_HOME` and restore the original registry before resuming. The default
registry is `~/.local/state/oc-box`, separate from `~/.cache`.

### An unreadable workspace record

A workspace listed as `damaged record`, or a command that says its record is
damaged, has a `workspace.json` that cannot be read. Before this release a power
cut or crash could leave it empty; `oc-box` now writes it to disk before
replacing it, but cannot rebuild one that is already damaged. Other workspaces
keep working.

The affected project cannot be used with that record. Move its folder, the one
holding the path `oc-box` names, out of the `workspaces` folder. Its conversations
and home folder stay in the Podman volume `oc-box-home-ID`, where `ID` is the
folder's name: keep the volume and the folder you moved, and delete neither.

### Missing delegated CPU or memory controllers

On some openSUSE hosts a vendor user-manager drop-in clears delegation.
Startup then fails on `memory.swap.max` or missing cgroup controllers despite
kernel support. The launcher reports this before starting the container.
From a host terminal, substitute your numeric UID for 1000:

```sh
sudo systemctl edit user@1000.service --drop-in=90-oc-box-delegate.conf
```

Save the override:

```ini
[Service]
Delegate=cpu cpuset io memory pids
```

Run `sudo systemctl daemon-reload`. If the current user manager still lacks the
controllers, fully end/restart it through a fresh login or reboot. A reboot is
not a blanket Podman installation requirement. Check effective delegation in
`/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/cgroup.controllers`.
Retry the existing workspace without reset or purge. Do not edit vendor files.

### Project mount denied by SELinux

New mounts use Podman's shared `:z` project relabeling. Older mounts can exist
but deny file access. Relabel only the project from the host:

```sh
chcon -R -t container_file_t /path/to/project
```

Resume normally; no session reimport/reset is needed. Device-node labeling is
separate: use the device-policy diagnostics in Devices and host permissions.

### Slow first launch or blank terminal

Cold creation performs package and plugin downloads. Timed stage output and
the temporary TUI loading line indicate progress. Warm starts retain compatible
dependency state. Host SDK manifests older than runtime are normalized inside
the copied config, not by modifying host configuration. Preserve the environment
when diagnosing a wait; reset discards the OS cache and can repeat cold setup.

### Plugin dependencies need the network

Each OpenCode 2.x workspace installs its plugin dependencies from the npm
registry: on first use, and again when an oc-box release raises a security floor
for them, when the OpenCode version changes, or when you change them in your
OpenCode configuration.

Before installing, oc-box runs `npm ping` with your npm registry, proxy and
certificate settings. The answer never cancels an install; npm decides whether it
succeeds. If the registry's host cannot be resolved or connected to, and no
scoped registry is configured, npm uses what it has cached first and waits less
between attempts, so an install that needs more fails within a few minutes
instead of running to the time limit. A registry that is slow, or only fails to
answer the check, gets npm's usual waiting times. When an install fails after the
check got no reply, the message says that network access is needed. Conversations
and files are not affected. Connect, or correct the proxy or registry settings,
then start again.

A reinstall runs in the configuration folder, with the installed `node_modules`
kept in `.oc-box-previous-sdk` there until the new set passes the safety check, so
both take space for a moment. If the install or the check fails, or you press
Ctrl+C, the installed `node_modules`, `package.json` and lock are put back. The
workspace still does not start with a set that fails the check. If an oc-box
upgrade caused the reinstall and you have no network, `oc-box upgrade --rollback`
(GitHub installations) goes back to the previous release, which can use the
restored set. Once the new set is in place, an older release may have to install
its own again.

If a start is killed during the install (a closed terminal, a crash, a power
cut), the next start restores the set. Let one start do that before rolling back,
because an older release does not know where the set is. What install scripts
changed elsewhere, and the `node_modules` of local path plugins, are not put back.
Where `node_modules` is a link or a mount, nothing is kept aside.

### Active workspace lock or failed import

Exit the active launcher before sync/reset/repair/maintenance/purge. Ordinary V2
TUI, session shell terminals and web clients can join the live owner. Status and
stop remain available in another terminal. Do not delete the lock file to bypass a live
process. For a failed import, retry the same flag with an updated launcher;
recovery uses the saved export without overwriting existing container work.
For a failed archive sync, use `sync`; the original live DB remains in its
volume. A deleted private volume cannot be recovered from session metadata alone.

### Maintenance shell environment

Use `oc-box terminal --maintenance` to debug an existing container without launching OpenCode
or supplying host tokens. A missing command may need installing in that
container; terminal does not install baseline tools automatically. Its shell
deliberately skips user profiles, shell history, and normal credential forwarding.
A missing project marker or changed identity still requires explicit `repair`;
terminal cannot bypass those checks. If it reports an active launcher, exit
OpenCode and wait for its history sync/stop before retrying. Do not remove the
workspace lock file to bypass the running process.

## Installation and manuals

Requires Linux, Python 3.10 or later, rootless Podman with pasta networking,
delegated cgroup CPU/memory/PIDs controllers, and host OpenCode 1.x or 2.x (not
needed for [standalone](#create) workspaces). Session
import/export compatibility was checked with OpenCode 1.19.5 and 2.2.6. Other major
OpenCode versions are rejected rather than assuming database/CLI compatibility.
Podman must work from the regular host user, not through sudo. Network access
is needed for initial distribution, runtime, and dependency downloads.

### Bash completion

Enable command/option completion in the current Bash session, for any
installation channel (including uv and pipx):

```bash
source <(oc-box completion bash)
```

Add that line to `~/.bashrc` after the PATH setup for oc-box to enable it in new
interactive Bash shells. The installer never edits your shell startup files.
Alternatively, with the optional bash-completion framework enabled, save the
script in its per-user autoload directory:

```sh
mkdir -p "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
oc-box completion bash > "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions/oc-box"
```

The framework's OS package is normally `bash-completion` on all seven supported
distros. It must itself be enabled by your distro's Bash startup setup for
autoloading; directly sourcing the script works without that framework. Reload
with the `source` command after an upgrade in an already-open shell. If you saved
a copy manually from a uv/pipx install, regenerate that copy after upgrading.

GitHub/source installs place it in
`~/.local/share/bash-completion/completions/oc-box` and refresh it on upgrades.
They also retain a release-local copy at `completions/oc-box`. Wheels contain the
same package resource and install another copy under their Python environment's
`share/bash-completion/completions/oc-box`; uv/pipx private environments may not
be on Bash's autoload search path, so use either activation method above.
From a source checkout, `source completions/oc-box` works directly in Bash.

Completion suggests commands, context-appropriate options, vault actions,
distros/aliases, doctor features, auto-update and credential-mode choices.
Credential modes include `none`, `env`, `selected`, and `vault`; `--no-vault` is
offered for default/create/start/reset and `web` only. Completion does not
inspect the OpenCode major version or whether a service is already active; the
command itself rejects V1 or attached-client use of `--no-vault`.
For `web`, completion offers workspace selectors, `--session`, `--read-only`,
`--send-only`, `--port`, `--no-open`, the `--ssl` and `--ssh` flags,
`--remote-oc-box`, `--no-vault`, live history sync flags, preparation capture,
and lifecycle logging options.
`--host-drop` and `--no-host-drop` startup flags are offered only for
default/create/start/reset TUI clients, not web, terminal or the separate
dashboard.
The clipboard enable/disable and symlink startup flags use the same command
scope. The separate `preferences --host-drop`, `--host-clipboard` and
`--host-clipboard-symlinks` settings complete `on`/`off`.
Direct-TTY, native-version and
host-input requirements are checked by the command, not during completion.
`--project` and `--log-dir` complete directories; backup archive inputs,
`--output`, and `--identity` complete paths, including spaces. Both
`--option VALUE` and `--option=VALUE` are supported. Press Tab after `oc-box `
or `oc-box backup --` to see candidates. Completion uses only Bash builtins and
local pathname expansion: it does not run oc-box on each Tab, query Podman,
contact providers, read vault contents, or guess passwords, credential names,
session/workspace IDs, or model identifiers.

### Python package installations

Selected releases are available at https://pypi.org/project/oc-box/. Choose one
package-managed CLI installation, not system pip:

```sh
pipx install oc-box
pipx ensurepath
# Or:
uv tool install oc-box
uv tool update-shell
```

Open a new terminal if those commands add the tool-manager bin directory to
PATH. For standard pip, create and activate a dedicated virtual environment:

```sh
python3 -m venv ~/.venvs/oc-box
. ~/.venvs/oc-box/bin/activate
python -m pip install oc-box
oc-box --version
```

On later visits, activate it again or call `~/.venvs/oc-box/bin/oc-box` directly.

Podman, OpenCode, Linux/cgroup configuration, and device drivers are external
host requirements, not Python dependencies. Package installation never creates
the curl installer's `~/.local/share/oc-box` release tree or a competing global
wrapper. pipx/uv expose the package's console entrypoint in their normal bin
directory. `python -m oc_box` is also available inside the package environment.

From stable `2.0` and development `2.1`, the bare package includes the
experimental Textual manager (`tui`), the vault and the `web` interface by
default, so no extra is needed; `'oc-box[tui,vault]'` is still accepted. The
dashboard ranges are `textual>=8.2.8,<9` and `pyte>=0.8.2,<0.9`; normal non-TUI
commands do not import them. The `--no-tui`, `--no-vault` and `--no-studio`
opt-outs apply to [GitHub/curl and source installations](#githubcurl-installations),
not Python packages. Keep dependencies in the tool's isolated environment, not
system/user-site Python.

Upgrade through the owner of the installation:

```sh
pipx upgrade oc-box
uv tool upgrade oc-box
# Inside the installed virtual environment:
python -m pip install --upgrade oc-box
```

The regular GitHub/curl installer and updater remain supported. Both channels
read the same workspace registry, projects, and private containers. If several
launchers exist, use `command -v oc-box` to check which PATH entry is selected;
avoid keeping conflicting launchers in the same bin location. Source commits
continue to publish on GitHub independently of selected PyPI releases.

Wheels include runtime scripts, prebuilt manuals, license/notice, and source
metadata in the isolated `oc_box` namespace. Manuals also install under the
Python environment's `share/man/man1` and `share/info` directories; tool-manager
environments are not necessarily in the host readers' default search path.
For example, after activating the relevant environment:

```sh
man "$VIRTUAL_ENV/share/man/man1/oc-box.1"
info --file "$VIRTUAL_ENV/share/info/oc-box.info"
```

No source checkout, setuptools, documentation build tools, or third-party Python
runtime dependency is required for the default CLI in an installed wheel.
Vault/TUI dependencies are imported only by those features. For building or
publishing, see CONTRIBUTING.md: GitHub's `publish.yml` workflow uses the `pypi`
environment and PyPI Trusted Publishing without long-lived upload tokens.

### GitHub/curl installations

One-line installation from the public GitHub branch requires curl, Git, and
Python 3.10+ already available on the host. It installs oc-box, not Podman or
host OpenCode, and executes the downloaded installer as your user:

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/groopcd/oc-box/master/install.sh | sh
```

To inspect before execution instead of piping to a shell:

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/groopcd/oc-box/master/install.sh -o install-oc-box.sh
# Review install-oc-box.sh, then:
sh install-oc-box.sh
```

Starting with stable `2.0` and development `2.1`, `install.sh` and `install.py`
install `studio` (`oc-box web`), `vault`, and `tui` by default privately in the
immutable release (no system/user-site pip is used). Pass `--devel` for the
`2.1.x` development channel, or `--no-vault` / `--no-tui` / `--no-studio` to
opt out (`--with-vault`, `--with-tui`, and `--with-studio` remain accepted as
explicit opt-in flags). Use the actual downloaded filename (`install-oc-box.sh`
above); a piped bootstrap accepts `sh -s -- --devel`, `sh -s -- --no-tui`, or
`sh -s -- --no-studio`. Python-package installations (`pipx` / `uv tool` /
`pip`) also install `web`, `vault`, and `tui` by default.

These are first-install/bootstrap options, not a requirement to rerun curl when
enabling or removing optional features later. On a launcher release supporting
upgrade feature flags, use `oc-box upgrade --vault` / `--without-vault`,
`--tui` / `--without-tui`, or `--studio` / `--without-studio` through the
existing owner. Older channel-aware launchers should upgrade normally to a
supporting published release first. The update-channel guide documents
pre-channel exceptions.

The bootstrap clones full history anonymously into a private temporary directory
and removes that temporary checkout when finished. It does not configure Git
authentication, download credentials, or keep a source checkout in your project.
When moving from an older flat installation, exit its active oc-box launchers
first; future versioned installations can coexist with already running versions.

Alternatively install from the source checkout as your host user:

```sh
python3 install.py
oc-box --version
man oc-box
info oc-box
```

The installer copies prebuilt manual files and does not require makeinfo,
groff, man, or info. Reading them needs the host reader; on openSUSE those are
the `man` and `info` packages. It updates only the user's Info index when an
`install-info` utility is available, not any system index. Ensure
`~/.local/bin` is on PATH. If local documentation directories are not searched:

```sh
MANPATH="$HOME/.local/share/man:" man oc-box
INFOPATH="$HOME/.local/share/info:" info oc-box
man "$HOME/.local/share/man/man1/oc-box.1"
info --file "$HOME/.local/share/info/oc-box.info"
```

The full CLI reference is `docs/cli.md`; the source tree includes generated
`docs/oc-box.1`, `docs/oc-box.texi`, and `docs/oc-box.info`. Maintainers regenerate
them with `python3 tools/build_docs.py`; that build requires GNU makeinfo.
`python3 tools/build_docs.py --check` checks the generated man/Texinfo source.
End users do not need to rebuild documentation to install it.

## Authors and license

Author: Paulo Dias <paulo.miguel.dias@gmail.com>. AI-assisted implementation,
debugging, tests, and documentation: OpenAI coding assistant via OpenCode.
Copyright (C) 2026 Paulo Dias. Original oc-box source and documentation are
licensed GPL-3.0-or-later, without warranty; retain LICENSE and NOTICE.
OpenCode, Podman, distribution images, MCPs, and other installed programs
retain their own licenses. Documentation does not alter their behavior.

## See also

`podman(1)`, `podman-create(1)`, `podman-stats(1)`, `podman-update(1)`,
`containers.conf(5)`, `containers-storage.conf(5)`, `info(1)`, `man(1)`.
The project README provides setup context and development verification commands.
Use `oc-box --help` to discover the installed launcher's commands and
`oc-box COMMAND --help` for a command's options.
