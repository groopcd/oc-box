# Install and update oc-box

[Documentation](README.md) / Installation

> **Primary path: OpenCode 2.x.** The same oc-box installer retains legacy 1.x
> support; follow the [legacy setup guide](legacy/README.md) for its different
> credential, integration and terminal behavior.

Install on the **host as your regular user**, without sudo. Choose one
installation owner; installing a second copy is not a repair for a missing
optional feature.

**On this page:** [Prerequisites](#prerequisites) ·
[Recommended install](#recommended-first-install) ·
[Installation methods](#choose-an-installation-method) ·
[Python tools](#install-from-pypi) · [GitHub/source](#install-from-github-or-source) ·
[Updates](#update-an-existing-installation) · [Completion](#bash-completion) ·
[Manuals](#read-the-manuals)

## Prerequisites

- Linux, Python 3.10+ and rootless Podman with pasta networking. On Debian and
  Ubuntu, also install `python3-venv`, which the installer needs for the default
  features.
- Delegated CPU, memory and process cgroup controllers.
- A host OpenCode **2.x** installation for these guides. V2 support requires
  oc-box 1.5+; [the compatibility guide](opencode-2.md) records tested versions
  and feature-specific limits. Existing 1.x installations use the
  [legacy documentation](legacy/README.md).
- Git for GitHub/source installation and self-updates; curl for the one-line
  installer.
- Network access for initial image, package and plugin downloads.

After installation, check tools and get feature-specific host commands:

```sh
oc-box doctor
oc-box doctor --feature private-output
oc-box doctor --feature backup --feature vault
oc-box doctor --feature backup-info --json
```

Doctor identifies the affected feature without disabling unrelated commands.
It does not install packages, unlock secrets, start Podman or change workspaces.
Run it on the host for host advice; inside oc-box it reports container
prerequisites only.

A configured V2 vault requires crypto support and fails closed if it is missing.
Without a vault, env-file compatibility remains available. Native OpenCode
saved/OAuth credential refresh/copy is independent of every vault mode.
Missing age on Tumbleweed suggests `sudo zypper refresh && sudo zypper install age`;
other supported hosts use apt, dnf, pacman or apk. See the complete
[seven-distro dependency table](cli.md#host-dependency-installation). These are
host commands, not packages automatically installed in the workspace image.

V2 needs Linux anonymous-memory file support even with `--no-vault`. Older
uv-managed Python builds without `os.memfd_create` use a compatible libc fallback;
see [private-output troubleshooting](cli.md#private-output-capture-and-uv-python).

### Windows Subsystem for Linux (WSL2)

oc-box runs on WSL2 using the exact same Linux installation and codepath — no
separate Windows or WSL2 module is required:

- **Enable `systemd` in `/etc/wsl.conf`:** add `[boot]` / `systemd=true` and run
  `wsl --shutdown` from Windows so rootless Podman gets delegated cgroup v2
  controllers (`cpu`, `memory`, `pids`).
- **Use a distro with modern `passt` (`pasta --no-map-gw --map-host-loopback`):**
  for example **Ubuntu 26.04+**, **Debian 13+**, **Fedora**, or **openSUSE
  Tumbleweed**. Stock Ubuntu 24.04 LTS ships an older `passt` build without
  `--map-host-loopback`, which `oc-box doctor` flags fail-closed.
- **Keep private state and vaults on WSL2 Linux ext4:** store `~/.local/share/oc-box`,
  `~/.config/oc-box`, and encrypted vaults inside your WSL2 Linux `$HOME`
  (ext4), never on Windows-mounted `/mnt/c/...` (DrvFs/9p), which cannot enforce
  private `0700`/`0600` Unix permissions and is refused fail-closed by vault
  commands.
- **Browser access to `oc-box web` Studio:** WSL2’s automatic `localhostForwarding`
  exposes Studio’s `127.0.0.1` loopback ports to Windows browsers (Chromium,
  Edge, and Firefox resolve Studio’s `*.localhost` dual-origin authorities
  internally per RFC 6761).

## Recommended first install

**First installation — GitHub path (installs `web`, `vault`, and `tui` by default):**

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/groopcd/oc-box/master/install.sh | sh
oc-box --version
oc-box doctor
```

Stable `2.0` (`master`) and development `2.1` (`devel`) install **`web` (Studio),
`vault`, and `tui` by default** on both GitHub (`install.sh` / `install.py`) and
PyPI (`pipx install oc-box` / `uv tool install oc-box`). Pass `--no-vault`,
`--no-tui`, or `--no-studio` to `install.sh` / `install.py` if you prefer a
minimal CLI install without them (`--with-vault`, `--with-tui`, and
`--with-studio` remain accepted for explicit selection). Dependencies stay
private to the installation and load lazily on demand. Installing does not
initialize or unlock a vault, change credential policy, launch the dashboard, or
start a workspace. The command downloads and runs the public installer; review
it first if preferred.

**Already installed?** Upgrade in place through your existing installation owner
(upgrading to `2.0`+ installs `web`, `vault`, and `tui` by default, while GitHub
installs preserve explicit opt-outs and can add or remove optional features in
place):

```sh
oc-box upgrade                     # Update on the saved channel (stable by default)
oc-box upgrade --devel             # Switch to the 2.1.x development channel
oc-box upgrade --without-studio    # Remove Studio web files on a GitHub install
oc-box upgrade --prune             # Reclaim disk space from unused old local releases
oc-box upgrade --studio            # Reinstall Studio web files on a GitHub install
oc-box upgrade --vault --tui       # Explicit optional feature requests
```

These upgrade flags require a launcher release that supports them and a
published target supporting the requested options. On an older channel-aware
launcher, upgrade normally first, then request feature changes. A source merge
does not make that release available. Omitted feature flags keep previously
selected choices, the same release can add or remove optional features (on
GitHub installs), and repeating a satisfied request is a no-op. Removing a
feature never deletes user state (vault files, workspaces, history, or a local
Studio CA). The command uses the verified existing installation owner; it does
not create a second copy.

Continue with [credentials and first launch](getting-started.md). Genuinely
pre-channel launchers have a separate
[bootstrap compatibility route](update-channels.md#bootstrap-and-older-installations).

## Choose an installation method

| Method | Install | Ordinary update |
| --- | --- | --- |
| **GitHub — recommended for newcomers** | One-line installer above, including Studio (`web`), vault, and TUI | `oc-box upgrade` |
| pipx: isolated CLI from [PyPI](https://pypi.org/project/oc-box/) | `pipx install oc-box` | `pipx upgrade oc-box` |
| uv: isolated CLI from PyPI | `uv tool install oc-box` | `uv tool upgrade oc-box` |
| pip: activated dedicated virtual environment | `python -m pip install oc-box` | `python -m pip install --upgrade oc-box` |

**Installation method and release channel are separate choices.** New installs
default to stable; development is an explicit opt-in to a published release,
not moving branch HEAD. The recommended command above explicitly selects stable.
Bootstrap without a selector retains an existing saved channel.
Read [update channels](update-channels.md) for selections, nonmutating previews
and older-launcher bootstrap.
The oc-box release number/channel is also separate from the host OpenCode major
version: selecting stable/development does not switch OpenCode 1.x to 2.x.

## Install from PyPI

### pipx

```sh
pipx install oc-box
pipx ensurepath
oc-box --version
```

Starting with `2.0`/`2.1`, `pipx install oc-box` includes `web` (Studio),
`vault`, and `tui` by default (`pipx install 'oc-box[vault]'` remains accepted
as a backwards-compatible alias). Initialize the vault before opening your first
project if you need environment-variable credentials; see
[getting started](getting-started.md).

### uv

```sh
uv tool install oc-box
uv tool update-shell
oc-box --version
```

`uv tool install oc-box` also includes `web` (Studio), `vault`, and `tui` by
default (`'oc-box[vault]'` and `'oc-box[tui]'` remain accepted aliases). For a
minimal CLI installation without Studio, vault, or TUI, use the GitHub installer
with `--no-studio`, `--no-vault`, or `--no-tui`.

Open a new terminal if the tool manager just added its bin directory to PATH.
Both methods install published releases from
[pypi.org/project/oc-box](https://pypi.org/project/oc-box/).

### pip in a dedicated environment

```sh
python3 -m venv ~/.venvs/oc-box
. ~/.venvs/oc-box/bin/activate
python -m pip install oc-box
oc-box --version
```

Use the activated environment or `~/.venvs/oc-box/bin/oc-box` later. Podman,
host OpenCode and Linux setup remain external requirements. There is no need
for sudo pip or a system/user-site pip installation.

## Install from GitHub or source

### Published GitHub release

The one-line installer selects stable by default (or reuses the saved GitHub
channel) and installs Studio (`web`), `vault`, and `tui` privately by default:

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/groopcd/oc-box/master/install.sh | sh
```

This downloads and runs the public installer, trusting the published GitHub
source. To inspect it first, download `install.sh`, review it, then run
`sh install.sh`. Pass `--no-vault`, `--no-tui`, or `--no-studio` to opt out of
individual features (piped form: `sh -s -- --no-studio --no-tui`).

The bootstrap resolves the published release and verifies its tag/commit against
the selected channel branch. It fetches full Git history anonymously into a
temporary directory for the accurate commit count; it does not use or save
GitHub/provider tokens.

### Reviewed source checkout

This installs the reviewed source, not necessarily a published release:

```sh
git clone https://github.com/groopcd/oc-box.git
cd oc-box
python3 install.py
oc-box --version
```

### GitHub installation layout

The installer copies the launcher to `~/.local/share/oc-box` and creates
`~/.local/bin/oc-box`. Add the bin directory to PATH if needed. The wrapper
records the absolute path of the Python interpreter that installed it, so it does
not look `python3` up on `PATH`; `/usr/bin/python3` is used if that interpreter
is later removed. Install with a system Python, not one from a virtual
environment or a project folder. See
[host programs and project folders](../SECURITY.md#project-folders-and-host-programs).
The ordinary CLI loads only Python's standard library at startup and needs no
documentation build tools; `vault`, `tui`, and Studio (`web`) are installed by
default and can be omitted or removed with `--no-*` / `oc-box upgrade --without-*`.

A complete versioned copy is staged under `~/.local/share/oc-box/releases/`,
then the launcher is switched atomically. Active sessions keep their original
code until exit; earlier copies are retained, not removed while in use. For the
first migration from an old flat installation, exit active oc-box launchers
before reinstalling. The pinned-release guarantee applies afterward.

#### Installation ownership receipt

The v2 receipt (`.install-inventory-v2.json` inside a release) records the
staged files **before** the installer activates the launcher. Publication
rechecks them and the exact installed wrapper, links and auxiliary files. It
does not adopt files added during activation, retained releases, or oc-box
data. The receipt is local filesystem evidence, not a signature. A missing or
stale receipt cannot authorize verified removal. A failed removal may restore
the original launcher names while changing their filesystem metadata; if the
receipt no longer verifies, reinstall with the verified installer before
retrying. Do not edit the receipt or remove retained staging blindly.

Verified removal and automatic handoff require local Linux filesystem
semantics, including cooperating `flock` locks on the same inodes and atomic
no-replacement moves for removal. A matched path, a successful advisory lock,
or a same-device check does not establish those semantics on NFS, SMB, or
another non-local mount. These paths are not supported for verified removal or
handoff.

## Update an existing installation

### Python-package installations

```sh
pipx upgrade oc-box
uv tool upgrade oc-box
# Inside the installation's virtual environment:
python -m pip install --upgrade oc-box
```

Channel-aware `oc-box upgrade` delegates to the verified pipx, uv tool or
dedicated environment owning the running CLI. Unrecognized/custom installations
receive manual guidance. It never uses the GitHub installer for a package-owned
CLI or creates a competing launcher. Editable source installations must update
their checkout separately. Package auto-update stays disabled.

If more than one method is installed, check `command -v oc-box`.
The current public versions are stable `2.0.N` and development `2.1.N.dev0`;
`oc-box --version` also records
`+gHASH` for provenance. Ordinary package installs select stable unless
prereleases are explicitly requested, and include `web`, `vault`, and `tui` by
default. PyPI releases are separate from ordinary GitHub commits.

### GitHub installations

```sh
oc-box upgrade --check       # Preview the saved channel without changing it
oc-box upgrade               # Install a published release from that channel
oc-box upgrade --devel       # Explicitly opt in and remember development
oc-box upgrade --stable      # Return to stable; warns if this downgrades code
oc-box upgrade --auto-update on
oc-box upgrade --auto-update off
```

An installation whose wrapper still runs plain `python3` looks it up on `PATH`.
Upgrade it from your home folder with no activated environment. If that upgrade
runs automatically, the older launcher may report that it could not verify the
update; the new version is installed and starts on the next launch.

Automatic updates are **opt-in**. The active launcher can check the saved
GitHub channel and continue in a verified target with the same arguments.
The installer rechecks the source under its lock, and the launcher holds
the target's use lock across the restart. Use an explicit upgrade when an
older target does not support this protocol. A retained release using the
new protocol cannot update or recreate an inactive installation; scripts
from releases predating it retain their old behavior and should not be run
directly.
Network/update failures print a message and continue with the installed version.
There is no background daemon or update during an active session. Informational
commands, maintenance terminals, reset/purge and direct source-checkout launches
do not check automatically.

Upgrades replace installed program files/manuals, not source checkouts,
containers, workspace/session state, provider credentials or the host OpenCode
version. A locally newer version is retained unless an explicit channel switch
selects an older release. **A launcher downgrade is not a workspace rollback.**
`--check` saves nothing. Downloads use the fixed public HTTPS upstream without
global Git configuration, helpers, hooks or forwarded environment secrets.
These identity checks are not a signed-release or reproducible-build scheme;
see [Security](../SECURITY.md).

#### Upgrade refused on Ubuntu

Stable releases before the tenth maintenance update, installed under Ubuntu's
default `002` umask, leave the installed folders writable by your group and then
refuse them. `oc-box upgrade` stops with "This is not the active launcher", and
uninstall can refuse too. Such a release cannot upgrade itself, so run the
public installer once, from your home folder:

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/groopcd/oc-box/master/install.sh | sh
```

The installer keeps your saved channel. The current stable release accepts write
access by your own group when nobody else is in it, so no `chmod` is needed.
`oc-box upgrade --rollback` to one of the earlier releases brings its refusal
back; run the installer again to leave it.

`oc-box` still refuses when someone else could write: your group has another
member, accounts come from a directory service such as LDAP or SSSD, or a
folder has an access list. It then prints the `chmod` command. If you do not
intend that access, run it and then run the public installer again: others may
have changed the installed program.

#### Other commands refused on Ubuntu

Earlier releases also refused Ubuntu's group write elsewhere: "Cannot read
passphrase policy", "Host backup source is unsafe", "TLS directory has unsafe
ownership", a refused `--image-preview` or `restore --include-opencode`,
`reset --cpus` or `--memory` called unsupported, or a `pipx` or `uv` environment
called shared or not privately owned. Upgrading fixes it: `oc-box upgrade` for an
installer copy, `pipx upgrade oc-box` or `uv tool upgrade oc-box` otherwise.

Old pre-channel 1.7 launchers need the channel-aware bootstrap, not unsupported
new flags; exact v1.6.60 needs one plain upgrade first. See
[bootstrap compatibility](update-channels.md#bootstrap-and-older-installations).

<a id="enable-optional-development-features"></a>

## Enable or remove optional features

On a launcher release supporting the feature flags, add optional features to
the existing GitHub, verified uv tool, or verified pipx installation — or remove
them on a GitHub installation:

```sh
oc-box upgrade --devel --vault --check     # Validate/preview; change nothing
oc-box upgrade --devel --vault             # Vault dependencies only
oc-box upgrade --devel --tui               # Dashboard dependencies only
oc-box upgrade --devel --studio            # Studio web interface files
oc-box upgrade --devel --without-studio    # Remove Studio web files (GitHub install)
oc-box upgrade --devel --without-tui       # Remove dashboard dependencies (GitHub install)
oc-box upgrade --devel --without-vault     # Remove vault dependencies (GitHub install)
oc-box upgrade --devel --vault --tui --studio
```

These work from stable or development installations without switching owners.
Use `oc-box upgrade --vault`, `--tui`, `--studio`, or `--without-*` to follow
the saved channel. Starting with `2.0` (`master`) and `2.1` (`devel`), Studio
(`web`), `vault`, and `tui` are installed by default when no opt-out is saved;
earlier `1.8`/`1.9` required opt-in, and older stable `1.6` targets refuse an
explicit `--tui` request. Selecting a channel alone does not clear saved feature
preferences or opt-outs. On Python-package (`pipx`/`uv`/`pip`) installs, `web`,
`vault`, and `tui` are core wheel dependencies, so `--without-*` refuses with
guidance to use a GitHub installation if a minimal CLI setup is desired.

No newer release is required to add or remove a feature on the selected GitHub
release. A repeated satisfied request is a no-op; `--check` validates support
without installing dependencies or saving requests. GitHub dependencies remain
in immutable private releases; removing Studio omits Studio server/UI files from
the newly staged release while keeping `oc-box web --ssl-remove-ca` available to
clean up any persistent local Studio CA. Verified uv/pipx owners receive
package-extra requests through their own manager. Plain pip installations with
ambiguous extras receive manual guidance rather than a guessed update. No flags
change credentials, delete vault files/workspaces/history, initialize/unlock the
vault, or launch the dashboard or Studio.

If the installed parser does not recognize these flags, upgrade normally to a
supporting published release first. Do not install a second copy or assume
branch HEAD is already published. See [extras and channel-switch guidance](update-channels.md#enable-the-dashboard-after-a-github-channel-switch).

## Bash completion

```bash
source <(oc-box completion bash)
```

Add the line to `~/.bashrc` after PATH setup for future shells. This works with
uv, pipx and GitHub installations. GitHub/source installs also add an autoload
file under `~/.local/share/bash-completion/completions/oc-box`; Python packages
ship the same script in their private environment.

Completion handles command-specific options, distros, doctor features and
file/directory paths locally. It never queries Podman or unlocks credentials.
See the [completion reference](cli.md#bash-completion) for reader paths and setup.

## Read the manuals

Prebuilt man and GNU Info manuals are included; installation needs no
documentation build tools:

```sh
man oc-box
info oc-box
```

If local documentation directories are not searched automatically:

```sh
man "$HOME/.local/share/man/man1/oc-box.1"
info --file "$HOME/.local/share/info/oc-box.info"
```

Packaged manuals are in the package's `docs/` and the tool environment's
`share/man`/`share/info`; reader paths may need to be explicit. The readers are
host packages (`man` and `info` on openSUSE). See
[Contributing](../CONTRIBUTING.md#manuals) to regenerate them from `docs/cli.md`.

## Next steps

- [Create a first workspace](getting-started.md).
- [Choose stable/development and understand upgrade ownership](update-channels.md).
- [Manage credentials](guides/credentials.md).
- [Use the dashboard and concurrent clients](guides/clients.md).
