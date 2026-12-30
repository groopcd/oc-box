# oc-box

[![Stable release](https://img.shields.io/github/v/release/groopcd/oc-box?label=stable)](https://github.com/groopcd/oc-box/releases/latest)
[![Development pre-release](https://img.shields.io/github/v/release/groopcd/oc-box?include_prereleases&sort=date&filter=*.dev0&label=devel)](https://github.com/groopcd/oc-box/releases?q=prerelease%3Atrue)
[![Documentation Hub](https://img.shields.io/badge/docs-oc--box.org-0ea5e9)](https://oc-box.org/)

**Persistent rootless Podman development environments for unmodified OpenCode.**

Give OpenCode its own Linux environment for tools, packages and services while
mounting only your selected project by default. Keep the environment and
conversations between visits, without patching OpenCode or replacing its tools.

**The main documentation targets OpenCode 2.x.** OpenCode 1.x remains supported
as [legacy, with its own guide](docs/legacy/README.md).

[Get started](#quick-start) · [OpenCode 2.x docs](docs/README.md) ·
[Legacy 1.x](docs/legacy/README.md) ·
[Command reference](docs/cli.md) · [Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

> **Release channels:** stable is the default. Stable `2.0` (`master`) and
> development `2.1` (`devel`) start from the same codebase and install **`web`,
> `vault`, and `tui` by default** across both GitHub and PyPI installations.
> Use a published release that supports the feature; branch HEAD is not an update.
> [What changed in 2.0 and 2.1](docs/releases/2.0-2.1.md) ·
> [Choose a channel](docs/update-channels.md)

<!-- readme-hero -->
![oc-box OpenCode 2.x Textual dashboard showing host resource cards, workspace inventory, resource pressure monitor, and selected-workspace inspector with synthetic data](docs/assets/readme-hero.png)

*The real OpenCode 2.x Textual dashboard (`oc-box tui`), captured from the live
compositor with synthetic read-only data. [Read the TUI guide](docs/tui.md#tui-guide).*

<!-- /readme-hero -->

![Live oc-box web Studio interface showing open TUI session tabs, collapsible recent history, Markdown chat with attachments, session sidebar, and live workspace resource cards with synthetic data](docs/assets/readme-web-studio.png)

*The live 3-pane browser Studio (`oc-box web`, included in stable `2.0` and
development `2.1`), captured from the real interface with unmodified OpenCode
2.5.1 and synthetic `orbit-web` data — no host data, credentials, or live
provider inference. [Web interface reference](docs/cli.md#web--studio-browser-interface).*

![Unmodified OpenCode 2.5.1 TUI inside oc-box showing all 7 oc-box features active, live History sync progress in the right sidebar, and inline timestamps with synthetic orbit-web data](docs/assets/readme-opencode-tui.png)

*Unmodified OpenCode 2.5.1 running inside `oc-box` with all bundled TUI features
and add-ons active (`Host drop`, `Clipboard`, `Host file open`, `Image preview`,
`Live sync`, `Activity timeline`, `Inline timestamps`) plus the live **History sync**
sidebar status, captured with synthetic `orbit-web` data.
[Preferences reference](docs/cli.md#preferences) ·
[TUI add-ons](docs/cli.md#addon).*

## Why oc-box?

- **A persistent development machine per project.** Install compilers, SDKs,
  databases and distro packages inside the container.
- **Native OpenCode integrations.** MCP servers, formatters and plugins run
  alongside OpenCode. See the [2.x capability reference](docs/opencode-2.md) for
  version-specific limits.
- **Standalone mode — no host OpenCode required.** Create self-contained
  workspaces (`oc-box create --standalone`) with OpenCode installed and
  optionally version-pinned (`--opencode-version`) and SHA-256 verified
  (`--verify-runtime`) inside the container, keeping config, auth, and
  conversations completely isolated from your host. See
  [`create --standalone`](docs/cli.md#create).
- **Your choice of Linux.** Tumbleweed, Leap, Ubuntu, Debian, Fedora, Arch or Alpine.
- **Works out of the box on Windows WSL2.** Runs natively on the same Linux
  codepath with `systemd=true` and rootless Podman — no separate Windows build
  or module required, with `oc-box web` Studio reachable from Windows browsers
  over `127.0.0.1`. See the [WSL2 setup guide](docs/installation.md#windows-subsystem-for-linux-wsl2).
- **Continuity without starting over.** Resume conversations, import host history
  and rebuild the container OS while keeping the project and private home.
- **Explicit resource and hardware choices.** Set CPU/RAM/process ceilings and
  opt in to device access.

Rootless containers are **not virtual machines**: they share the host kernel,
and your mounted project is writable. Read the [trust boundary](SECURITY.md)
before using oc-box with sensitive projects.

<a id="requirements-and-installation"></a>
<a id="install-from-pypi"></a>
<a id="install-from-github-or-source"></a>
<a id="github-installation-layout"></a>

## Quick start

Run these commands on your **Linux host (or WSL2 Linux distro) as your regular
user**, not inside oc-box and not with sudo.

### 1. Install

You need Python 3.10+ (on Debian and Ubuntu also `python3-venv`), Git, curl,
rootless Podman with pasta networking and delegated CPU/memory/process cgroup
controllers. Standard workspaces match your
host OpenCode **2.x** binary; or use `--standalone` below to run without a host
OpenCode installation. Initial setup needs network access. See
[installation and prerequisites](docs/installation.md) for all methods.

**First installation — GitHub path (installs `web`, `vault`, and `tui` by default):**

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/groopcd/oc-box/master/install.sh | sh
oc-box --version
oc-box doctor
```

Stable `2.0` (`master`) and development `2.1` (`devel`) install **`web` (Studio),
`vault`, and `tui` by default** on both GitHub (`install.sh` / `install.py`) and
PyPI (`pipx install oc-box` / `uv tool install oc-box`). Dependencies stay
private to the installation and load lazily on demand; pass `--no-vault`,
`--no-tui`, or `--no-studio` to `install.sh` / `install.py` (or later use
`oc-box upgrade --without-vault` / `--without-tui` / `--without-studio` on a
GitHub installation) if you want a minimal CLI install without them.
Installing does not initialize or unlock a vault, change credential policy,
launch the dashboard, or start a workspace. The command downloads and runs the
public installer; review it first if preferred.

**Already installed?** Upgrade in place through your existing installation owner
(upgrading to `2.0`+ also includes `web`, `vault`, and `tui` by default):

```sh
oc-box upgrade                # Update on the saved channel (stable by default)
oc-box upgrade --devel        # Switch to the 2.1.x development channel
oc-box upgrade --rollback     # Roll back a GitHub install to the previous release
```

Prefer a Python tool manager (`pipx` / `uv tool` / `pip`) or minimal install?
See [installation alternatives](docs/installation.md). Do not install a second
copy just to enable features. Genuinely pre-channel launchers have a separate
[bootstrap compatibility route](docs/update-channels.md#bootstrap-and-older-installations).

### 2. Choose how to supply credentials

Existing native OpenCode saved/OAuth authentication remains supported. If your
provider or MCP needs environment-variable credentials, initialize the encrypted
host vault **before the first project launch**:

```sh
oc-box secrets init
oc-box secrets set ANTHROPIC_API_KEY
```

Values are entered in masked host-terminal prompts, not command-line arguments.
Default host-linked V2 workspaces receive **all current vault entries** on each
new owning start (standalone workspaces receive none by default); use an
[explicit credential policy](docs/guides/credentials.md) when a project should
receive less. Native saved/OAuth auth is independent of the vault.

### 3. Open a project

```sh
mkdir -p ~/devel/demo
oc-box --project ~/devel/demo
```

Initial setup installs the exact host OpenCode version and baseline development
tools. Later launches reuse the container, private home, caches and conversation
history. Your project stays at the same absolute path; the container home is a
private volume, **not your host home**.

Exit OpenCode normally to synchronize history and stop the environment. Run the
same command to return. Processes do not survive a stop.

[Complete first-workspace walkthrough →](docs/getting-started.md)

<a id="common-commands"></a>
<a id="persistence-and-deletion"></a>
<a id="maintenance-and-debugging"></a>
<a id="directory-recovery-and-duplicate-detection"></a>
<a id="continue-an-existing-host-session"></a>
<a id="select-a-distro-or-map-hardware"></a>
<a id="v2-conversation-archives"></a>

## Everyday use

Use `oc-box --help` for a grouped command index and `oc-box COMMAND --help`
for a command's options. For example, `oc-box start --help` covers startup
options even when you normally omit `start`, while `oc-box logs --help` covers
reading activity logs. Help does not need or change a workspace.

| I want to… | Command or guide |
| --- | --- |
| Resume the current project | `oc-box` |
| Start another conversation in the same environment | `oc-box --new` |
| Create a standalone workspace (no host OpenCode needed) | `oc-box create --project ~/devel/demo --standalone` |
| List workspaces | `oc-box list` |
| Read resource and workspace status | `oc-box --status` |
| Stop a workspace | `oc-box stop --project ~/devel/demo` |
| Open the existing V2 session shell | `oc-box terminal --project ~/devel/demo` |
| Open the live browser workspace in Studio | `oc-box web --project ~/devel/demo` |
| Open Studio over local HTTPS (`--ssl`) | `oc-box web --project ~/devel/demo --ssl` |
| Install an optional persistent encrypted Studio CA | `oc-box web --ssl-install-ca` |
| Open a remote host's Studio locally over SSH | `oc-box web --ssh-host user@devbox --project /work/demo` |
| Prepare a remote Studio for manual SSH port forwarding | `oc-box web --ssh --project ~/devel/demo` |
| Inspect workspaces in the Textual dashboard | `oc-box tui --read-only` |
| Configure workspace UI preferences & live sync | `oc-box preferences --project ~/devel/demo --table` |
| Enable bundled OpenCode TUI add-ons | `oc-box addon activity-timeline on` / `inline-timestamps on` |
| Read fixed startup/preparation metadata | `oc-box logs --tail` |
| Import history, repair identity or rebuild the OS | [Manage workspaces](docs/guides/workspaces.md) |
| Protect a workspace before changing it | [Back up and restore](docs/guides/backups.md) |

### New 2.0 modes: Studio HTTPS (`--ssl`), Remote SSH (`--ssh` / `--ssh-host`), and Standalone (`--standalone`)

**Browser Studio over HTTPS (`--ssl`):**

```sh
# Default local HTTPS (burn-after-signing ephemeral .localhost CA; zero prompts, zero browser warnings):
oc-box web --project ~/devel/demo --ssl

# Optional persistent passphrase-encrypted local Studio CA:
oc-box web --ssl-install-ca
oc-box web --project ~/devel/demo --ssl --ssl-persistent-ca
oc-box web --ssl-remove-ca

# Transient self-signed HTTPS without touching browser NSS trust stores (automatic same-tab redirect bounce):
oc-box web --project ~/devel/demo --ssl --ssl-self-signed
```

**Remote Studio over SSH (`--ssh-host` and `--ssh`):**

```sh
# One-command remote Studio from your local machine (no local Podman or OpenCode needed):
oc-box web --ssh-host user@devbox --project /work/demo
oc-box web --ssh-host user@devbox --project /work/demo --ssl

# Manual two-step workflow inside an existing remote SSH session (prints the exact ssh -N -L tunnel command):
oc-box web --ssh --project ~/devel/demo
oc-box web --ssh --ssl --project ~/devel/demo
```

**Standalone workspaces (`--standalone` — no host OpenCode required):**

```sh
# Verify host prerequisites for standalone workspaces (no host OpenCode binary needed):
oc-box doctor --feature launch-standalone

# Create a self-contained workspace with OpenCode installed directly inside the container:
oc-box create --project ~/devel/demo --standalone
oc-box create --project ~/devel/demo --standalone --opencode-version 2.5.1 --seed-config
oc-box create --project ~/devel/demo --standalone --verify-runtime --no-start
```

### Workspace preferences, TUI add-ons, and web settings

Per-workspace UI preferences and bundled native OpenCode V2 TUI add-ons persist
on the host in `ui-preferences.json` without modifying OpenCode or starting the
container:

```sh
# Inspect saved and default preferences for a workspace:
oc-box preferences --project ~/devel/demo --table

# Enable or tune workspace UI features (host drop, clipboard, file open, image preview, live history sync, sidebars):
oc-box preferences --project ~/devel/demo --host-clipboard on --host-file-open on --image-preview on
oc-box preferences --project ~/devel/demo --live-history-sync on --live-history-sync-sidebar on --features-sidebar on
oc-box preferences --project ~/devel/demo --startup-logo graphics

# List or toggle bundled native OpenCode V2 TUI add-ons (off by default):
oc-box addon
oc-box addon activity-timeline on     # Adds /activity-timeline and Ctrl+P panel
oc-box addon inline-timestamps on     # Shows date/time below matched transcript rows

# Save live history sync choices on an owning web Studio launch (or use Studio's Settings tab):
oc-box web --project ~/devel/demo --live-history-sync --live-history-sync-sidebar
```

`--status` does not start or stop containers. Normal 2.x terminal attachment
requires an existing owner; `--maintenance` opens a restricted maintenance shell.
For 1.x behavior, use the [legacy terminal guide](docs/legacy/README.md#workspaces-and-terminal).
Reset/purge have different preservation rules—read the
[operation table](docs/guides/workspaces.md) before using destructive commands.

<a id="experimental-workspace-dashboard"></a>
<a id="opencode-2x-shared-clients"></a>
<a id="temporary-live-host-file-access-experimental"></a>
<a id="native-tui-host-imagepdf-drops-experimental"></a>
<a id="host-screenshots-for-one-session-experimental"></a>

<a id="explore-the-development-features"></a>

## Explore workspace features

Stable `2.0` and development `2.1` include these features out of the box (`web`,
`vault`, and `tui` are installed by default), with explicit consent rules and
validation scopes. Older `1.x` releases do not necessarily include all of them.

| Feature | Start here |
| --- | --- |
| Card-based workspace dashboard, sessions, logs and encrypted backups | [Dashboard and concurrent clients](docs/guides/clients.md) |
| Native TUI, browser and persistent session shell together | [Client workflows](docs/guides/clients.md) |
| Native TUI image/PDF imports, explicit image broker or live host-file tools | [Choose a host-file workflow](docs/guides/host-files.md) |
| Shared web tabs and browser chat attachments | [Web interface reference](docs/cli.md#web--studio-browser-interface) |
| Guarded history synchronization and recovery | [Workspace history](docs/guides/workspaces.md) |

> **Disclosure matters:** on supported native V2 TUI clients, host importing is
> enabled by default. A qualifying path paste authorizes an image/PDF copy
> without per-file confirmation; disable it with the saved host-drop preference
> if that is not wanted. Clipboard imports are separately off by default:
> `--host-clipboard` saves the Ctrl+Y shortcut enabled for future workspace TUI
> clients; `--no-host-clipboard` or `preferences --host-clipboard off` saves disabled.
> Existing clients do not live-toggle, and only the shortcut reads the clipboard.
> Sharing, importing and attachments can disclose data to
> model providers or history. [Compare the workflows and consent rules](docs/guides/host-files.md).

**Factory orchestrator (development `2.1` pre-releases, from `2.1.338.dev0`; not
in stable `2.0`):** state a goal, and a planner and several sandboxed agents
build it in private copies of your committed files. Nothing touches your project
until you apply the combined changes. With a Chromium and a font installed in the workspace (before Linux 7.1, a
headless shell), a check can also take screenshots of a page your project
serves. If
a check fails or a reviewer objects,
you can start up to two fix rounds, and a result can be moved onto a newer
commit or verified again, six such rounds per run at most. You can require your
own checks of every run, answer the planner's questions and comment on its plan
and diff. It needs a Git repository and Linux 6.12 or later on x86_64 or arm64
(before 7.1, agents and checks cannot listen or connect on Unix sockets), and it
spends model usage on every agent and every round or retry you start. Its
commands are under `oc-box factory`;
[read the requirements and limits](docs/cli.md#factory) before the first run.
A run that needs you raises a [desktop and terminal alert](docs/cli.md#factory--alerts),
and Studio over SSH, also from a phone, can
[follow and steer runs](docs/cli.md#factory--over-ssh-and-from-a-phone),
including answering a planner's questions, where the Factory view leaves starting
runs and rounds, and applying, to your computer.
While `/factory` is open, on by default, any program in the workspace can also
[start paid runs and rounds](docs/cli.md#factory--the-factory-screens).

**What Factory agents can read and send:** your committed files with their
history, your OpenCode instructions, skills and plugins, and, for builders, the
command lines and environment variables of the local MCP servers you list. The
planner, builders, the conflict resolver and the fixer of a fix round can reach
public websites, and the second reviewer too if you let it, so anything they can
read can be sent there as well as to your model provider, and web searches go to
Exa unless you name another provider. Check results are what Factory inside the
workspace container reports, so a hostile workspace could report a pass. See
[the limits and risks](docs/cli.md#factory--sandbox-limits-and-what-is-not-protected).

<a id="integrations-and-permissions"></a>
<a id="global-v2-vault-and-explicit-workspace-credential-overrides"></a>
<a id="backup-and-restore"></a>

## Understand the boundaries

- The agent can modify or delete the mounted project. Rootless isolation does
  not remove network access or impose a disk quota.
- The container Build agent has broad tool permissions. Plan/child and explicit
  mandatory-policy boundaries are distinct; see [configuration and permissions](docs/concepts.md).
- Factory's agent sandbox covers Factory's own agents only. It does not sandbox
  your ordinary OpenCode session.
- Delivered credentials are readable by the agent and its tools. The vault
  protects storage before delivery, not against the recipient.
- The global host vault and outside env files are **not** included in ordinary
  workspace backups; `backup --host` adds the encrypted vault, not outside env
  files. Preserve the vault passphrase separately.
- Reset, purge and restore are not interchangeable. Restoring a launcher or
  selecting an older release does not roll back workspace/session state.

[Security and reporting](SECURITY.md) ·
[Credentials](docs/guides/credentials.md) · [Backup boundaries](docs/guides/backups.md)

<a id="upgrade-pypi-installations"></a>
<a id="upgrade-from-github"></a>
<a id="bash-completion"></a>

## Documentation

The [documentation hub](docs/README.md) organizes the project by what you need
to do, rather than by development chronology.

| Learn or do | Read |
| --- | --- |
| Install, upgrade, enable extras or set up completion | [Installation](docs/installation.md) |
| Launch and return to your first workspace | [Getting started](docs/getting-started.md) |
| Manage environments, sessions, resources and recovery | [Workspace guide](docs/guides/workspaces.md) |
| Supply credentials and choose policies | [Credential guide](docs/guides/credentials.md) |
| Create, inspect and restore encrypted backups | [Backup guide](docs/guides/backups.md) |
| Find every command, option or troubleshooting entry | [CLI reference](docs/cli.md) |
| Understand storage, configuration and permissions | [Concepts](docs/concepts.md) |
| Check OpenCode version compatibility | [OpenCode 2.x guide](docs/opencode-2.md) |
| Operate an existing OpenCode 1.x installation | [Legacy 1.x documentation](docs/legacy/README.md) |
| Evaluate release readiness and historical evidence | [Project status](docs/project-status.md) |

Prebuilt `man oc-box` and `info oc-box` manuals are included in installations.
See [manual locations](docs/installation.md#read-the-manuals) if your reader does
not find them.

## Development status

Development is active. The experimental manager's full restore returned zero
but its later integrity verifier refused `manifest`; portable UI/storage and
final preservation checks remain unaccepted. Publication does not declare those
gates passed. See [current limitations and source-scoped evidence](docs/project-status.md).

Want to contribute? Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the
[test strategy](docs/testing.md). Ordinary offline tests are not live Podman
isolation or security acceptance.

## License

Copyright (C) 2026 Paulo Dias <paulo.miguel.dias@gmail.com>.
Licensed [GPL-3.0-or-later](LICENSE), without warranty. See [NOTICE](NOTICE) for
attribution and acknowledgment of OpenAI coding-assistant contributions through
OpenCode. Other invoked programs retain their own licenses.
