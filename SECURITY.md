# Security and trust boundary

**Report a security issue privately:** see [Reporting issues](#reporting-issues)
for the contact and redaction requirements. Do not post live credentials or an
entire conversation database in a public issue.

[Documentation hub](docs/README.md) · [Getting started](docs/getting-started.md)

**Version scope:** the trust boundary applies to both supported native lines.
Use [OpenCode 2.x guidance](docs/README.md) for the primary workflow and
[legacy 1.x guidance](docs/legacy/README.md) for its different defaults.
Version-specific V1/V2 rules below remain authoritative; “legacy” does not
weaken the boundary or remove compatibility protections.

**On this page**

| Review | Sections |
| --- | --- |
| Default exposure and host-file access | [What is exposed](#what-is-exposed) · [Temporary sharing](#explicit-temporary-host-file-sharing) · [Image attachments](#explicit-host-image-attachments) · [Native TUI host drops](#opt-in-native-tui-host-drops) |
| Credential delivery and overrides | [Global V2 host credential vault and policy overrides](#global-v2-host-credential-vault-and-policy-overrides) |
| Host-side actions and saved data | [Host-side operations](#host-side-operations) · [Backup and restore](#backup-and-restore) |
| Installation and publication trust | [Installation and updates](#installation-and-updates) |
| Private disclosure | [Reporting issues](#reporting-issues) |

---

oc-box runs the entire OpenCode process and its integrations inside a rootless
Podman container. It aims to contain routine destructive development commands
and environment changes. It is not a VM, a hardened hostile-code service, or a
guarantee against kernel/runtime vulnerabilities.

## What is exposed

- The selected project is writable, including its Git metadata and untracked
  files. Agent commands can delete or alter all of it. Keep independent backups.
- The private home contains the live session database, snapshots, copied config,
  credentials, and caches. These are writable by container processes.
- Global OpenCode config, plugins, MCP definitions, and auth are copied at
  startup. All execute inside the container, where they may use supplied
  credentials and the network. Audit copied integrations as executable software.
- Default host-linked V2 workspaces without an explicit credential policy receive
  **all current host vault entries** on each new owner when the vault is present.
  This replaces ambient suffix/pass_env forwarding. Every default V2 project
  can therefore read every stored entry; select a narrower workspace policy when
  needed. V1, explicit env mode and no-vault compatibility retain legacy
  `_API_KEY`/`_TOKEN` and configured `pass_env` forwarding; selected mode limits
  credential names. Values pass through the Podman client's environment, not its
  command line; this is not protection from same-user process inspection.
- Host services and LAN endpoints are reachable over the network. An API with
  powerful operations remains powerful even without a host filesystem mount.
- `--device` and `--podman-arg` are explicit host-operator extensions to the
  boundary. Extra mounts, engine sockets, privileged options, and capabilities
  can materially change isolation. Device-driver bugs remain a host-kernel risk.

Factory's agents run in sandboxes of their own, not in your OpenCode session.
Each gets a private copy of your committed files and their history. The planner,
builders and the conflict resolver can also read your OpenCode instructions,
skills, agents, commands, plugins and tools, with any key written in them, and
builders the command lines and environment variables of the local MCP servers you
list. They can reach any public website or server, so anything they can read can be sent there as well as
to the model provider, and web searches go to Exa unless you name another
provider. Model keys, uncommitted and ignored files and the rest of your home,
except language toolchains, stay outside. An optional second reviewer can be let
fetch web pages, and can then send out what it reads. Saved run reports, off
unless you turn them on from the host, keep goals, plans, your comments, check
output and review results unencrypted in oc-box's private state on your
computer. That text is saved as written, so a report holds any secret it quotes.
While reports are on, one also brings a result's review notes, check output and
fix instructions back to the screens after a restart, to be read only: it never changes what may
be applied.
Check verdicts, those of your required checks too, are reported by Factory inside
the workspace container: a hostile program there could report a pass, a known,
accepted limit. Known gaps are listed in the
[CLI reference](docs/cli.md#factory--sandbox-limits-and-what-is-not-protected).

A Factory result is checked and written by your computer, which takes the
changed files from the workspace as data, derives the file list, flags and diff
itself and writes the set you confirmed. On a filesystem without `O_TMPFILE`,
such as many network shares, apply is offered only with the workspace writing the
files, after you accept that for that apply; the protection is then lost. The
workspace can still change your project and its `.git` before and after, so
review with `git diff` before you commit
([details](docs/cli.md#factory--checks-reviews-and-apply)).

A Factory alert is one of four fixed sentences, with nothing from a run. In
Studio over SSH the host refuses to start, apply, recover, discard or remove a
Factory run, to retry a failed task, to fix, move or verify, and to take plan
changes. It does approve a plan and resume a run, which let agents start. It also
takes an answer to a planner's question, which becomes part of the goal, and
messages and answers to builders' requests, so whoever can use that view can
steer planning and building; the run and the apply confirmation mark such
answers, and a result lists what was sent. The refusals limit this view only:
full Studio still has a terminal in the workspace, and a tunnel set up by hand to
a Studio started without `--ssh` gets no limits
([details](docs/cli.md#factory--over-ssh-and-from-a-phone)).

By default the host home, host OpenCode DB, private oc-box registry, engine
socket, SSH agent, desktop sockets, host PID/network namespaces, and host devices
are not mounted/exposed. The default container has resource ceilings but no disk
quota, so project, image, and volume growth can exhaust host disk space.

The existing final Build-agent wildcard overrides copied ordinary global/Build
tool permission rules, including configured denies, as before. The new V2
helper changes only final `ask` to `allow` for **actual container Build asks**;
it never overwrites a deny passed to it. Explicit session/mandatory-policy
denials and managed-rule denials applying after the private overlay remain denied.
Unknown-agent requests retain native ask/deny outcomes and are never treated as
Build. All non-Build/Plan/child rules remain intact.
An explicit event agent wins; otherwise resolve the current session, then native
configured default, never the parent's agent. Plan/child requests retain their
own rules, and session permission arrays are not overwritten. Question and MCP
elicitation prompts are not permission asks. V1 behavior and plain host
permissions remain unchanged.

The final private `OPENCODE_CONFIG_CONTENT` overlay reenables only the generated
Build helper against lower-priority project plugin removals; managed policy
still wins. This does not rely on external agent transforms running after all
config. No `--auto` or client-wide autoaccept is added to oc-box clients. The new
native evaluator/import/reload fixture is offline, not live host acceptance.
Native V2 `--auto` / TUI `session.permissions: autoaccept` are broader optional
user choices that approve asks, not explicit denials (including configured denies
on the plain host). oc-box does not enable
client-wide autoaccept or modify normal host `cli.json`. A one-off host
`opencode --auto --standalone` still runs against normal host env/auth, never the
oc-box vault; treat its host authority separately. The separate scripted
global-vault host fixture has passed native tool/permission/reload checks, not
interactive TUI permission-prompt/reload acceptance or security certification.

## Explicit temporary host-file sharing

Experimental `oc-box share PATH` deliberately extends read access beyond the
project for a running V2 workspace. It is an explicit host action with a printed
disclosure warning and typed confirmation (or `--acknowledge-risk`). No share is
created automatically by a tool call, startup, configuration refresh or dashboard
browsing. There is no write, command-execution or clipboard operation.

The host broker keeps a pinned source root and handles bounded MCP requests over
the existing private authenticated workspace transport. It opens no host TCP
listener, adds no mount/capability, stages no plaintext files and writes no
permanent MCP configuration or source-path registry. The selected path is printed
only in the requesting host terminal, escaped with Python `repr`; filesystem and
native errors are not forwarded verbatim. Source paths and read results are not
written to the oc-box activity journal. Native OpenCode history/logging, tool
results, provider submissions and agent-created copies are separate retention.

Only regular single-link files and directories are readable. Kernel-confined
directory lookup uses Linux `openat2` with beneath/no-symlink/no-magic-link/no-mount
crossing constraints, with no weaker fallback. Special files are classified
through `O_PATH` before opening for I/O. Source ancestors cannot be symlinks.
Broad roots, kernel/device/runtime trees, application/registry/vault state, host
OpenCode directories and SSH/GnuPG directories are refused, including their
parents and descendants. This is not a scanner for arbitrary credentials:
`.env`, hidden files or sensitive images inside an otherwise selected folder
remain disclosed. Host root and malicious same-user host processes are not an
isolation boundary; source files can change while shared. Use narrow roots on
trusted local filesystems, not potentially unresponsive remote filesystems.

Native client-MCP tools exist while the sharing connection is open. They are
location/workspace-scoped, not a per-session permission boundary. Closing the
foreground command, stopping the workspace or losing the connection ends further
broker reads; no reconnect/regrant is automatic. Explicit client leases prevent
normal owner stop/sync from racing a connected broker. Replacing the selected
root requires fresh host consent. Already-read data, completed results or copies
cannot be recalled or erased by disconnect. Shared text/images may contain prompt
injection; neither read-only annotations nor the instructions to treat content as
untrusted guarantee that a model will ignore it. Existing native permission rules
and Build behavior remain unchanged; host confirmation is the disclosure fence.

Unit/process/native tests are not rootless-Podman or interactive host acceptance.
The earlier exact `5573965` candidate has 37 reviewed scripted external-host
sharing checks with native 2.2.6, including nested mounts and enforcing SELinux
with source labels unchanged. That scope is not a security certification or
acceptance of every later source/native version. That earlier experimental
publication was not a stable manager pass. Current stable and development evidence is recorded separately in the
[2.0/2.1 release guide](docs/releases/2.0-2.1.md#validation-scope) and the
earlier [1.8/1.9 release guide](docs/releases/1.8-1.9.md#validation-scope).
See the [earlier source-qualified evidence](docs/testing.md#reviewed-5573965-candidate-evidence)
and [historical limitations](docs/releases/1.7.md#known-acceptance-limitations).

## Explicit host-image attachments

Experimental `oc-box attach` is separate from continuing `share` access. It
requires an existing ready private V2 workspace and an explicit native
`--session` at that workspace's exact native project directory.
The broker verifies an authenticated ClientMCP handshake on an eligible
stable OpenCode V2 owner. Direct queue admission is limited to tested
releases (2.2.6, 2.2.7, 2.3.0, 2.3.2, 2.4.0, and 2.4.1) and other stable
releases that first pass an isolated, container-side probe of queuing without
resume. Observed archived or staged-revert targets refuse.
Native prompt admission has no atomic compare-and-swap precondition: a revert
staged after the final check can still be committed by OpenCode. Do not edit a
staged revert concurrently with direct attachment.
It never starts a workspace, refreshes credentials/configuration, unlocks the
vault, installs/relocates native plugins or modifies mainline OpenCode.

Direct `attach PATH` prints a disclosure warning and requires typed host
`attach` consent, or explicit `--acknowledge-risk` for noninteractive use. It
queues an image user message, not a draft attachment chip. Default native
`resume: false` is not a stopped-inference fence: an already active execution
can consume queued input. `--send` explicitly requests queueing and resume.

`attach --broker` runs in a foreground host terminal using the existing native
client-MCP transport and an explicit existing-workspace lease. Every
`request_image` path proposal requires independent typed `attach` approval on
the host; remote permission approval, prompt text or earlier consent is never
authority to disclose another file. Broker mode forbids PATH, `--text`,
`--send` and `--acknowledge-risk`. It returns an opaque expiring ID for the
approved captured image, not a path capability. `read_attachment(id)` delivers
that snapshot at most once to the same native caller session, checked through
native `_meta` context. Missing context, wrong-session, expired and reused
retrievals refuse. The exposed native tool catalog is location-visible; native
caller-session checks, not catalog visibility or a supplied session argument,
enforce this delivery restriction.

There is no directory listing, arbitrary text read, live reread, mount, host
listener, project staging file, persistent MCP configuration or automatic
reconnect/regrant. The sharing source guards apply to one regular single-link
PNG/JPEG/GIF/WebP file up to 8 MiB, including protected-path, link, special-file
and source-change refusals. oc-box does not put the host path/image content in
native argv, its activity journal or project files. This is not a scanner for
sensitive screenshot content or a security boundary against host root or a
malicious same-user process.

Without the host-input bridge described below, the ordinary container
TUI has no direct host path access. This confirmation-broker feature does not
install a transparent drop/paste interceptor. Users start the broker
in a second host terminal and explicitly ask OpenCode to propose a pasted
screenshot path with `request_image`, then use `read_attachment`. A pasted path
or tool argument can itself enter native history/logging/provider processing.
Only the separate host confirmation authorizes the image capture.

Ctrl-C, stop, disconnect or native reload ends further broker retrieval; expiry
and one-use delivery limit future access, not retention. Native OpenCode may
normalize/store image content, send it to providers and retain it in transcripts,
logs, backups or agent-created copies. No operation recalls disclosed bytes.
Treat image contents and path text as untrusted input, including prompt injection.
Earlier sharing or dashboard host evidence does not accept this feature; its
unit/native and external-host requirements are documented separately in
[the test strategy](docs/testing.md#experimental-host-image-attachments).

## Opt-in native TUI host drops

Experimental host-drop importing is a separate, default-on per-workspace host-input authorization
surface, not a change to `attach --broker` consent. It is limited to full native
OpenCode 2.x TUI start/reset clients, including an additional `start`
client on an existing owner without an owner restart or credential refresh.
It requires a direct interactive host TTY and refuses SSH, tmux, screen and
Zellij.
It is not enabled for web, the session-shell terminal, the manager/dashboard,
sync or informational/other commands.

Save `--no-host-drop` to disable it for future workspace TUI clients, or use
`oc-box preferences --host-drop off` without opening a client. `--host-drop`
saves enabled and strictly requires compatibility; ordinary automatic launches
skip unsupported clients. Existing clients retain their original setting.
Private host preferences survive stop/reset but do not grant archive-restore
authority to a new workspace ID. Missing preferences mean enabled by default;
unsafe/corrupt preferences refuse. This is a broader default disclosure policy
than the earlier per-client opt-in; it does not change the independent broker.

**A qualifying complete pathname paste anywhere in an importing-enabled TUI authorizes
capture without per-file host confirmation.** The relay cannot prove a desktop
drag gesture, composer focus or the user's intention to attach rather than
discuss a path. Model output, MCP calls and remote path proposals are not
authorization. Save importing disabled when that input policy is inappropriate;
use the independent per-image confirmation broker instead.

The experimental profiles are direct Konsole, Kitty, and Windows Terminal on
the standard WSL 2 kernel. Exactly one host compatibility marker
(`KONSOLE_VERSION`, `KITTY_WINDOW_ID`, or `WT_SESSION`) must identify the profile;
unknown or ambiguous inherited markers refuse. This is operator-trusted
compatibility selection, not authentication. Konsole and Windows Terminal use
only complete pathname pastes, with no OSC 72 query/registration. Windows
Terminal pathname drops only capture translated drive paths under `/mnt/<drive>/`.
Clipboard reads and file opening require their own policy and host gestures.
Kitty's structured drops require actual advertised drop capability; graphics
support alone does not establish it.

The host-input parser excludes opaque OSC/DCS and other terminal responses from
pathname authorization, including UTF-8/C1 boundaries. Only Kitty output is
mediated for its audited C0 OSC 72 wire protocol; no generic C1-output or universal
terminal sandbox is claimed. Unsupported output framing limits fail closed.
Ordinary valid native graphics APC_G and keyboard CSI remain unchanged.

The pathname bridge admits only one complete frame of one to four absolute
Linux paths with supported quoting/escaping, never mixed prose, newlines,
traversal, control characters or `file://` text expansion. The existing sharing
descriptor-pinning, protected-path, link, special-file and source-change guards
apply before snapshotting. PNG/JPEG/GIF/WebP/PDF extension/signature matching
limits types, not malicious content: there is no image/PDF decoder, malware scan
or verified DOCX reader/converter. Selected models/providers may reject a format.
Bounds are 8 MiB per file, 16 MiB per batch, and 32 files/64 MiB per client.
Treat captured images/PDFs as untrusted input, including prompt injection.

Only captured bytes cross the private non-PTY stdin channel; host source paths
and content are not transported through argv, environment, shell commands or
project staging files. A pinned private container `/tmp/oc-box-drop-<token>`
directory has mode 0700 and generated files have mode 0600. The relay pastes
rewritten container paths into the unmodified native TUI; it never appends Enter
or calls a native prompt-submission API. It does not prove which native UI input
has focus or replace native attachment/model handling. The TUI, server, plugins
and tools remain container processes.

Normal exit attempts bounded cleanup of recorded file identities only, never
recursive crawling or restart scavenging. Root replacement/ownership/mode
changes refuse mutation and can retain data; namespace checks are not atomic
against same-user rename/unlink races. Crashes, open descriptors, native
references, history, copies and backups may retain disclosed bytes. Container
root and same-user agents/tools can read staged files; no per-session isolation
or recall is promised. Existing host evidence does not accept this feature.
See the separate [required checks](docs/testing.md#experimental-transparent-native-tui-host-drops);
unit/native fixtures are not new desktop/rootless-Podman acceptance or a blanket
security certification.

## Native TUI Ctrl-click host opening

Only a verified fresh development-channel GitHub bootstrap installation gets an
automatic host-opening default. Existing installs and markerless package/source copies remain off
unless the caller requests `--host-file-open` or explicitly saves a workspace
choice with `oc-box preferences --host-file-open on`. Such a choice applies
to future clients only. The owner-bound installation record is not workspace,
backup, or restore data; a saved workspace choice also cannot be restored as
authority. `--no-host-file-open` opts out for the current client, and neither
launch flag affects other clients.

An eligible client still needs direct Konsole, Yakuake, or Windows Terminal on
WSL 2, stable native
OpenCode 2.x with a compatible renderer, verified project/home mounts, and a
private staging directory. Seeing an
assistant link or starting a client with host opening enabled does not authorize
a transfer. The hook's startup acknowledgement also carries no authority.
The host relay requires a fresh matched Ctrl-click (Alt-click on Windows Terminal)
and bounds the
one-use transfer. The result is a private copy, not a share or a write-back.
Use this feature only with a workspace you trust to honor the click. See the
[format, mount and lifetime limits](docs/cli.md#experimental-ctrl-click-host-file-opening).

Before each open, oc-box checks that no container can reach the staging folder:
the mounts Podman reports for every container, and what each container that is
not stopped says it has mounted, so a bind mount redirected across a restart is
found. Web Studio's **Open on host** applies the same checks. Workspaces created
with `--podman-arg` are admitted with a caution unless
`host_file_open_podman_args` is off.

Three limits remain by default. A deliberately hostile container can narrow the
view it reports (for example with `chroot`) and hide a redirected mount. An
overlay (`:O`) lower folder that was redirected and put back is not visible in
that view either. Turn on `host_file_open_strict` to also refuse any mount that
the existing containers could have redirected, without relying on the view; it
cannot account for a container that redirected a folder and was then removed.
And only mounts are checked: arguments or mounts that grant other access, such
as `--privileged`, `--pid=host`, a control socket or a desktop settings folder,
can still let a program in a workspace change what your desktop opens.

The checks run when a file is opened. Staged copies are kept for about a day, so
a container that redirects a mount afterwards could reach earlier copies.

## Opt-in native TUI host clipboard

`--host-clipboard` separately enables a host clipboard reader for this and future
supported native TUI clients of the workspace. With no saved choice it is off;
`--no-host-clipboard` saves disabled. Existing clients do not live-toggle.
`oc-box preferences --host-clipboard on|off` changes only host policy without a
TTY, client launch, unlock, configuration refresh or helper discovery. Private
host `ui-preferences.json` stores only booleans, never clipboard contents or a
helper path. Choices survive stop/start and reset, but are not restore authority
for a fresh workspace.

Only the top-level host Ctrl+Y shortcut authorizes a bounded read; startup
discovers a helper without reading the clipboard. There is no
background polling, model/output/MCP trigger or desktop socket mount. Ctrl+Y is
reserved throughout the opted-in client, including shell panes; ordinary Ctrl+V
and clients without effective clipboard importing retain their native behavior.
Explicit enable requires strict preflight. A saved enable skips unsupported
terminals, native V1 or missing desktop helpers without clearing the preference.
Web, terminal, manager, sync and informational commands ignore saved policy and
reject explicit clipboard startup flags.

Imports accept PNG pixels or typed local URI lists selecting supported image/PDF
files, not arbitrary clipboard text or remote URLs. When Windows Terminal/WSL 2
uses the WSLg clipboard, bounded RGB bitmap pixels can also be converted to PNG
in memory without passing bitmap metadata to the container. File-list MIME types are
data, not proof of file-manager provenance. Clipboard selection may change
between type discovery and retrieval. Source copies use the private staging
channel, limits and manual Send boundary described above; imported bytes remain
readable by workspace tools and can be retained after cleanup.

Clipboard file sources follow ordinary symlinks by default, including linked
parent folders. **Changing a link between Copy and Ctrl+Y can change which file
is imported.** No folder approval, allowlist or remembered target is implied.
Selected aliases and actual targets retain protected-path checks. Kernel magic
links, special files and hard links remain refused. The strict export must match
the still-pinned kernel-selected descriptor before reading; later link retargeting
cannot redirect that read, but this does not freeze file contents or prevent all
same-user filesystem races. `--no-host-clipboard-symlinks` saves strict
no-symlink clipboard sources for this and future workspace TUI clients;
`--host-clipboard-symlinks` saves link following again. Either requires effective
clipboard enable on native start/reset.
`preferences --host-clipboard-symlinks on|off` can instead save that policy
independently while clipboard is off, for a later enabled client.
Disabling clipboard importing retains a saved strict choice, so later re-enable
does not silently follow links. Normal host drops and live sharing
remain strict. Fixed refusal markers never include paths, raw errors or clipboard
contents. The owner has reported a successful PDF import through a linked folder
with Ctrl+Y on the merged devel source. That scoped manual observation is not
verification of every refusal, platform or filesystem race, or a security
certification; see [the clipboard test scope](docs/testing.md#experimental-host-clipboard-attachment-shortcut).

## Global V2 host credential vault and policy overrides

With OpenCode 2.x, workspace clients use native private
workspace-owned stdio servers with per-launch environment snapshots; clients
connect using native `--server`. The host shared
service is never exposed or restarted. Vault values are not saved in service
config; copied OpenCode auth still belongs to the private container DB. Credential
export/refresh uses private memfd/pipe transport and supported CLI/API operations.
Original V1 container DB bytes are retained separately from the migrated V2
snapshot. See `docs/opencode-2.md` for scope, limitations and accepted validation.

Concurrent clients obtain ephemeral control credentials through a private
same-user host runtime socket, without copying provider/vault values or storing
service passwords in workspace metadata. Browser access is limited to host
loopback and native one-use pairing/cookies; the URL grants workspace access.
The relay forwards HTTP/streams/WebSocket bytes over Podman exec, never publishes
a container port or exposes a shared host service. Browser launch receives a
sanitized environment. In default full Studio, that access includes controlling
the session's persistent shell without a further host confirmation. The owner
retains the exclusive lifecycle lock until all attached clients finish; backup/reset/purge cannot race their writes.
Default V2 terminal access connects to the session's native persistent shell PTY
with authenticated WebSocket framing. Ctrl-] releases the attachment without
terminating the shell; its environment/state belong to the running service.
The connecting host's provider/vault values are not forwarded. Maintenance
shells retain their separate allowlisted environment and exclusive lock.

V1's original env-file default is unchanged. Host-linked V2 without an explicit
credential policy is global vault-first, including existing workspaces with no
policy; `create --standalone` workspaces default to `none`.
Existing explicit env/selected policies remain intentional overrides. When the
host vault is present, every normal owning start/reset/import/web unlocks once
and supplies all current entries, including the first project launch. Selection
is dynamic; names are not frozen into an automatic registry list. New values,
additions and removals apply on the next new owner, never an attached client.

Without a vault, V2 keeps env-file fallback and concise setup
guidance; no crypto installation, vault creation, config edits or JSON-secret
imports happen automatically. An initialized empty vault unlocks but supplies no
entries and suggests `oc-box secrets set NAME`. A present corrupt vault, wrong
passphrase, or missing crypto support aborts before setup/reset deletion, never
silently falling back. Vault support is installed by default since `2.0`/`2.1`;
use `secrets init/set` before the first V2 project launch for global delivery;
no per-project registration is needed. Native OpenCode saved/OAuth credential
refresh and copying remain independent in every credential mode, including
global vault mode; only mode `none` in a newly restored workspace (below) receives
no saved login. Global vault delivery concerns env-variable entries, not
structured OAuth refresh-token records. Configured global mode suppresses legacy
ambient token/env overrides, including `OPENCODE_AUTH_CONTENT`, but retains
ordinary supported native auth copying. No plaintext OpenCode JSON secrets are
imported or rewritten; existing copied/container auth/config secrets remain
independent and no revocation is implied. Configuration should contain
published V2 provider/MCP `{env:NAME}` references, not secret values.

The encrypted vault uses cryptography's Scrypt KDF and AES-256-GCM; it does not
implement cryptographic primitives itself. Credentials are entered only on a
controlling host terminal with kernel echo disabled; a custom masked editor
provides a character count. There is no passphrase argument,
environment variable, plaintext export, key file, daemon, or permanent unlock.

At secret-value and confirmation prompts, the user may deliberately press Ctrl+R
to show/hide the current input. Every prompt starts masked; passphrases have no
reveal mode. The visible field is single-line/width-bounded and erased on return,
cancel, and handled signals, but terminal recordings, screenshots, observers,
scrollback, or resize reflow can retain revealed values. Do not reveal in a
recorded/shared terminal. Mask/count feedback discloses length. Kernel input
echo remains disabled even in reveal mode; the renderer never executes secret
text as terminal control sequences, and bracketed control/multiline pastes are
rejected. No values are displayed on stdout/stderr or exported as command-line
arguments. This changes interactive display only, not at-rest encryption.
`secrets get NAME` also unlocks and opens a read-only controlling-terminal viewer
for that stored entry, starting masked, where Ctrl+R can reveal it.

Vault and backup passphrase creation default to a minimum of 8 characters.
`vault_min_passphrase_length` and `backup_min_passphrase_length` in host oc-box
config, or the per-operation `--min-passphrase-length` override, can require
8..1024 characters (maximum 1024 UTF-8 bytes). These are creation policies:
changing them does not invalidate existing passwords or rewrite encrypted data.

The encrypted vault is outside the project/container at
`$XDG_DATA_HOME/oc-box/credentials/vault.json` (default
`~/.local/share/oc-box/credentials/vault.json`). Its directory/file must be
private and owned by the host user. Operations reject symlinks, extra hard
links, nonregular files, unknown/modified formats, unbounded KDF parameters, and
insecure permissions. Read-modify-write uses a file lock, fresh random salt and
nonce, authenticated format metadata, and fsynced atomic ciphertext replacement.
No plaintext file is created; names are encrypted along with values. Scrypt's
fixed n=131072/r=8/p=1 parameters require approximately 128 MiB memory per KDF.

Explicit workspace policy stores mode (`none`, `env`, `selected`, or `vault`) and
selected env/vault names only in the private host registry. Global vault mode saves no
automatic entry-name list and refuses nonempty per-name selections; switch an
existing selection with `--credential-mode vault --clear-credentials`.
Selected mode replaces auto suffix/pass_env
forwarding with explicit names. Runtime/loader/shell control names cannot be
credentials, including global vault entries. Missing selected names or failed
unlock prevent setup or reset destruction. No vault prompt is made for attached
clients, terminal, information, explicit sync, backup/info/restore or upgrade
operations. The passphrase/vault file never enter or mount into the container.
Decrypted values stay in launcher memory and private container process
environments, never host os.environ, Podman argv or saved registry/config data.

V2-only `--no-vault` is an ephemeral opt-out for one owning start/reset/web
invocation; it does not save policy. Global mode uses legacy env forwarding for
that invocation, while explicit env/selected modes skip vault entries but retain
their env constraints. It is refused on attached clients, V1 and all unrelated
info/maintenance/sync/backup/credential commands. Attach never unlocks/refreshes.
Runtime V1 with saved vault mode uses legacy env forwarding without all-global
unlock; explicit old env/selected vault selections work as before.

Plain host `opencode --standalone` uses normal host environment/auth and does not
read the oc-box vault. That is OpenCode's own flag, unrelated to
`oc-box create --standalone`, and not a replacement for oc-box's private
foreground V2 owner service. Env-file sourcing is a one-off compatibility
option, not the primary V2 vault workflow.

This is **at-rest protection and reduced forwarding, not credential hiding
from an unrestricted agent**. Delivered secrets remain readable inside the
container. Previously copied config/auth, Podman create-time Env values, files,
session exports, other processes, and old backups are independent and are not
purged merely by switching forwarding mode. Env mode deliberately retains its
original broad automatic forwarding and can optionally supplement it with vault
entries. Python cannot guarantee zeroization of secret/key strings. Normal
launcher core dumps are disabled on secret prompts where permitted, but host
root/same-user debugging, swap, malicious binaries, terminal compromise, and
unusual crash collection remain outside the protection.

Dashboard backup, inspection and restore have an additional admission check:
verify file-based Linux core-dump policy and a zero soft core-file limit
before accepting private input. Piped, socket-based or unverified crash
policies fail closed. oc-box does not change host settings, and this relies
on the trusted kernel policy not changing during the operation. Ordinary CLI
prompt behavior is unchanged.

Use a strong passphrase and keep encrypted backups. A forgotten passphrase has
no recovery path. Changing it or removing a secret does not revoke a provider
credential or erase old ciphertext snapshots. WSL must provide private Unix
permissions and a controlling terminal; do not place the vault in an exposed
project or assume Windows-shared mounts have the same permission behavior.
GitHub installs stage private crypto and dashboard wheels by default
(`--no-vault`/`--no-tui` opt out), downloaded from PyPI by version range without
hash pinning, before launcher activation and without modifying system/user
site-packages. Python tool installs include them as core dependencies.
Selected-vault, global-default and `--no-vault` host evidence retain the exact
source/native identities and limits recorded in the
[test strategy](docs/testing.md). The reviewed `5573965` evidence includes a
13-stage global-vault fixture and a separate completed six-stage V1/V2 CLI
lifecycle fixture. These do not accept the unfinished dashboard restore/storage
block or become a new-source host pass merely because a channel port preserves
core workspace behavior.

## Project folders and host programs

Everything in a project folder is writable from inside its container, so a file
there must not run on the host. A shell that puts such a folder first on `PATH`
(an activated in-project `.venv`, `direnv`) would otherwise run whatever the
container planted under a familiar name.

- The GitHub-installed launcher wrapper starts the base Python interpreter
  recorded at installation by its absolute path, falling back only to
  `/usr/bin/python3`. It never searches `PATH`. It unsets
  `__PYVENV_LAUNCHER__` and runs with `-E -s`, so the shell's Python variables
  and your user site-packages add no modules. The installer refuses an
  interpreter from a virtual environment or a project.
- Before looking up any program, `oc-box` drops `PATH` entries that are
  relative or empty, that lead into a project at any link on the way, or where a
  tool it runs (`python3`, `podman`, `git`, `age`, `xdg-open` and similar) does.
  Projects are the current folder's project, the `--project` folder, registered
  workspaces and folders holding `.oc-box-id`. Host children do not inherit
  `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE`,
  `PYTHONPYCACHEPREFIX` or `__PYVENV_LAUNCHER__`.
- `TMPDIR`, `TEMP` and `TMP` are dropped when relative or inside a project, so
  downloads and other temporary work stay out of container-writable folders.
- oc-box and OpenCode configuration is never read through an empty or relative
  `XDG_CONFIG_HOME`, which would resolve inside the current project.
- `install.sh` applies the same `PATH` rules with the current folder's project
  and the registered ones. It never uses `TMPDIR`, `TEMP` or `TMP`, and runs
  programs from `/` or a private folder it creates, so that a version manager's
  shim cannot choose one from a project's files. If it cannot read a
  registration, such as a project path with non-ASCII characters, it searches
  only system folders.
- A new workspace cannot be `/tmp`, `/var/tmp`, `/opt` or another system folder
  itself. A folder inside one of those is fine, and existing workspaces are
  unaffected.

**Keep these out of workspace mounts:** `~/.local/bin`, the Python installation
that oc-box recorded, and shared system or temporary folders.

What stays open:

- Your shell looks commands up before `oc-box` starts. With a project folder
  first on `PATH`, a planted `oc-box`, `sh`, `curl`, `git` or any other name you
  type runs on the host. Keep project folders off your host `PATH`.
- A project that holds the launcher is full compromise. oc-box refuses one that
  contains the installation or `~/.local`, but not `~/.local/bin` itself; never
  use that folder as a project.
- `pipx`, `uv` and `pip` installations start through that tool's own launcher,
  which honors the shell's Python variables and user site-packages.
- Other variables set by a project's shell hooks (`LD_*`, `GIT_*`, `XDG_*`,
  `CONTAINERS_CONF`) still apply, as does code you source from a project, such
  as a virtual environment's `activate` script.
- Writable `--podman-arg` mounts are not treated as projects. Neither is another
  folder that only has `.git`, which oc-box never mounted.
- The wrapper keeps starting the interpreter recorded at installation. If its
  folder later becomes a workspace, or part of one, that container can replace
  it, so do not make a project around a Python installation such as `~/.pyenv`
  or a conda folder.
- An existing workspace at `/opt` or another system folder keeps working, but
  the `PATH` rules do not treat that folder as a project. Move the project.

GitHub installations of releases without these rules keep the earlier wrapper
until upgraded. Run that upgrade from your home folder with no activated
environment. Rolling back to such a release restores its wrapper. If that
release then rolls forward again, the newer one prints the command that replaces
the wrapper.

## Host-side operations

V1 `oc-box terminal` and V2 `oc-box terminal --maintenance` open a maintenance
shell without copying auth/config or
forwarding host tokens, API keys, custom `pass_env`, proxies, or agent sockets.
Only allowlisted Podman runtime/storage environment names reach the host client.
The shell uses `env -i`, skips startup profiles, and disables history persistence;
it receives no additional mounts or capabilities. It holds the workspace lock,
requires a real TTY and valid ownership/identity, and never creates a replacement
container. Terminal restores the stopped/running state it observed on entry.
This does not hide credentials previously stored in container files or held by
other processes, and starting its existing entrypoint can retain create-time
secrets. Treat that shell as the same trust domain as the container itself.

Lifecycle commands run as the host user and manage only resources with the
workspace's ownership label. Registry metadata and directory identities are
stored outside the project. Directory replacement or marker copying must not
authorize another mount or project deletion. This does not defend against an
attacker who already controls the host user's registry or launcher installation.
Identity probes are filesystem-agnostic: standard Linux VFS interfaces, without
filesystem-type allowlists, filesystem tools, or reading raw storage. Where
supported, identity combines the canonical path/marker and inode with an opaque
persistent file handle and filesystem ID. Driver-specific generation/subvolume
data stays opaque; transient device/mount numbers are not treated as durable
identity. A matching strong baseline permits device-number changes after reboot
without user repair. Changed or unavailable strong identity fails closed, not
back to an inode-only match. Unsupported filesystems retain device/inode checks.
Old records are upgraded only after their original identity matches or the host
operator explicitly repairs; matching inode alone cannot establish a baseline
for a filesystem whose device already changed. Cloned filesystems/snapshots can
still require explicit repair; this does not authenticate content against a
privileged host attacker.

No universal filesystem-independent physical-directory identity exists. Marker
IDs alone (even signed ones) cannot distinguish an exact copy at the same path.
On drivers that lack persistent identity capabilities, oc-box retains the strict
legacy check and explicit repair; it does not claim every filesystem/kernel has
the same reboot behavior. Support is detected by capability, never guessed from
ext4/XFS/Btrfs/bcachefs/ZFS names. Physical identity evidence is distinct from
authenticating the file contents or protection against a host-level clone.
The host operator can explicitly accept a changed identity with `oc-box repair`;
this requires the original canonical path, private registry, workspace lock,
and a stopped container. An existing regular marker must match; a missing
marker can be restored by that explicit repair. Ambiguous registrations require
a selected workspace ID, and other markers are never overwritten. Normal launch
checks both marker and identity; stale `purge --all` is refused before deletion.

Session exports are treated as container data. Host archives use namespaced IDs
and mainline import/export, without running project plugins in the host archive
controller. Transcript files may contain commands, source, paths, or secrets;
they are private, not release artifacts. Synchronization is not live replication
or an independent backup. Version compatibility is tested against specific
mainline versions; accepting 1.x/2.x does not prove every future release compatible.
Plain purge retains private archive JSON and minimal origin metadata under the
state root's `retired/` directory, without retaining an active workspace or
container storage. Those files may contain sensitive history, have no automatic
expiry, and should be handled like the host session archives they help recover.

Images, OS repositories, npm packages, uv release artifacts, provider APIs,
plugins, and MCPs are upstream dependencies. Baseline downloads use HTTPS where
the launcher fetches them directly; distribution tools follow their configured
repositories and signature policies. Keep the host kernel and Podman patched.

## Backup and restore

Backup/restore uses established age authenticated encryption
for streaming components and an age-protected fresh per-backup key. Only
ciphertext is staged on disk; keys and captured tool errors use anonymous memfd
storage. No provider credentials are forwarded, vault unlocked, container code
executed, or OpenCode config/auth refreshed for backup/info/restore. The complete
project, private home, OS, and registry may contain credentials, so backups and their
decryption keys must be handled as sensitive data. Without `--host`, the separate
host vault is not included; its encrypted file needs an independent backup.
`backup --host` adds the host oc-box config, the encrypted vault, the native
OpenCode config and any native `auth.json`/`mcp-auth.json`, so protect such an
archive as a credential store. Outside host env files are excluded, while env
files inside the project are project data.
Workspace credential modes/policies are recorded, with selections as names
only. Because the restored files come from the archive, a restored workspace
starts with credential mode `none`: no host variables, vault entries or saved
OpenCode logins reach it unless you approve the archived mode and names on your
terminal or in the dashboard review, or choose later with `oc-box credentials`.
Its `vault` policy also never falls back to host environment forwarding. A
workspace restored by an earlier release keeps its previous fallback and login
copying, and an earlier release run after a rollback ignores the newer rules.
Restore only archives you trust. A full workspace backup may contain config/auth
values already persisted inside it; forwarded credentials are readable by the
agent/tools and may have been saved independently of the vault transport.

New backup passwords use the masked controlling-host-terminal editor, followed
by standard age encryption. The validated password is supplied through a private
echo-disabled PTY; it is never placed in argv, environment variables, or a
plaintext file. age's private prompt output is captured only in memory. Unlock
continues to use age's own terminal prompt for backward compatibility. Recipient
encryption avoids a password prompt and ignores password creation policy.

A stopped container and exclusive workspace lock protect database capture, not
against host editors changing source during backup. Nested mounts and external
bind/volume data are not silently included. Restore stages into new directories
and owned volumes; it rejects existing destinations and archive traversal,
duplicate paths, device/special entries, excessive metadata, sparse extensions,
hardlink escapes, and symlink-ancestor writes. Source ACLs/xattrs and setuid/gid
bits are not restored. Ordinary source symlink targets remain symlinks, never
followed during extraction; later host tools can follow them normally.

An encrypted backup is confidential and tamper-detectable, not proof of trusted
origin: anyone knowing a public recipient can create a new archive for it.
Only restore trusted backups. Container OS files and private home tools/config
are code when later used. Restore never starts an image automatically, does not
reactivate archived device/extra host settings, clears image Env/declared volumes,
disables image healthchecks, and sets the normal fixed entrypoint. Podman remains responsible for OCI layer
validation. No claim is made that arbitrary malicious OCI images are safe.
Partial image imports may remain in Podman's shared cache; cleanup never prunes
unrelated images. Initial backup format is same-architecture, complete/manual,
not an incremental store or running-process checkpoint.

## Installation and updates

Stable/devel are release choices in both GitHub/curl and PyPI, not alternative
containment boundaries. New installations default to stable; development is
explicitly selected and a successful choice is saved per verified installation
owner. GitHub selects published final releases from `master` or prereleases from
`devel`, verifying tag/commit/version/branch membership instead of treating moving
HEAD as a release. The bootstrap entrypoint itself is public code fetched from
`https://github.com/groopcd/oc-box` over HTTPS. These checks are not a signed
release or reproducible-build scheme. Review the installer or use a reviewed
source checkout if you need to inspect code before execution.

GitHub upgrades use an anonymous HTTPS Git fetch in a temporary HOME with global/system
Git config, credential helpers, hooks, and non-HTTPS Git transports disabled.
Provider/publishing tokens, shell/loader hooks, and arbitrary host environment
variables are not inherited. The fetched commit is pinned and checked, with full
history for the version count. Its installer then runs as the host user with a
clean environment to stage the new program and prebuilt manuals in `~/.local`.
No sudo, GitHub token, project script, or submodule is needed. A compromise of
the upstream account/source is still a software-supply-chain risk.

GitHub automatic updates are explicit opt-in, follow the saved channel and run
only before normal installed launches, never while an agent is working.
Package automatic updating remains disabled. Failed network checks fall back to
the installed version. Installation validates its source files and stages a
complete versioned copy before switching the launcher. Old running launchers
use their existing release path, which is not overwritten or removed. Updates
from an old flat installation require its active launchers to exit first; they
do not yet have pinned-release imports. New versioned installations can be
upgraded while other versioned launchers remain active. Updates
do not modify project source checkouts, workspace registries, private container
volumes, or OpenCode credentials. A host-container boundary is not bypassed to
update the host: use the host terminal.

`upgrade --check`, including an explicit channel preview, makes no installation
or preference changes. Normal upgrades do not silently downgrade. An explicit
channel switch can install an older launcher and warns: this changes program
files, **not workspace/session state**, and is not a data rollback. Keep backups,
stop active clients and assess compatibility before switching back. Only extras
supported by the target are retained; stable 1.6.94 has no dashboard. See
[update channels](docs/update-channels.md), including the older-launcher bootstrap.

Python-package installs use a separate `oc_box` namespace and packaged resource
marker. They do not execute the GitHub self-updater or write the source
installer's global wrapper/release tree. Channel-aware `oc-box upgrade` delegates
only to the verified pipx, uv tool or dedicated virtual environment owning the
running CLI, retaining supported extras. Unknown/custom ownership refuses with
manual guidance; editable source copies must update their checkout separately.
Direct manager commands remain available. No system/user-site pip install is
recommended. The build workflow and PyPI publishing job are separate;
only the latter receives GitHub OIDC permissions and exchanges them for PyPI's
short-lived upload credential. No permanent PyPI token is required. Publishing
is limited to selected reviewed releases/manual dispatches, not pull requests.
This provides authenticated publishing, not a guarantee of harmless package
contents; maintain package/account ownership and review upstream changes.
The guarded workflow binds the clean source/tag/channel/version to its exact
wheel and sdist and rechecks the artifact identities. Development publication
requires a `devel` GitHub prerelease and public `.dev0` version; neither a preview
label nor manual dispatch may publish an unaccepted final version.
Compare public GitHub/PyPI assets with that workflow's checksums and validated
identity, not older local artifacts.

## Reporting issues

Report security-sensitive issues privately to Paulo Dias at
<paulo.miguel.dias@gmail.com>. Include affected oc-box/OpenCode/Podman versions,
host distro, reproduction steps, and the relevant boundary. Redact access
tokens, auth files, session exports, and unrelated private paths. Do not post
live credentials in a public issue or attach an entire conversation database.

There is no formal support window or security-response SLA. Security fixes are
made in the current source; reinstall and restart to apply launcher/config fixes.
