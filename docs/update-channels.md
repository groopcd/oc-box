# Update channels

> **Two different version choices:** stable/development select the **oc-box**
> release channel, not the native OpenCode major. The workspace follows the
> host's installed OpenCode version. Current guides target [OpenCode 2.x](README.md);
> existing 1.x installations use the [legacy documentation](legacy/README.md).

[Documentation hub](README.md) · [Getting started](getting-started.md) ·
[Installation](installation.md)

**On this page**

- [Select or preview a channel](#select-or-preview-a-channel)
- [Enable the dashboard after a GitHub channel switch](#enable-the-dashboard-after-a-github-channel-switch)
- [Automatic updates](#automatic-updates)
- [Bootstrap and older installations](#bootstrap-and-older-installations)
- [Publication policy](#publication-policy)

For a first installation, start with the [installation guide](installation.md).
This page covers release-channel selection and its compatibility limits.

---

Stable/devel are **release choices**, not installation methods. GitHub/curl and
PyPI both remain supported.

| Channel | Publication branch | GitHub publication | PyPI version |
| --- | --- | --- | --- |
| `stable` (default) | `master` | Final Release, for example `v2.0.N` | `2.0.N` |
| `devel` (explicit opt-in) | `devel` | Prerelease, for example `v2.1.N.dev0` | `2.1.N.dev0`, in the same `oc-box` project |

Starting with 1.8, **even minor numbers** are stable (`1.8`, `2.0`, `2.2`) and
**odd minor numbers** are development (`1.9`, `2.1`, `2.3`). Stable uses final
versions such as `2.0.0`, `2.0.1`, ...; development uses prereleases such as
`2.1.0.dev0`, `2.1.1.dev0`, ... Historical releases and tags keep their original
identities. Starting at `2.0.0` / `2.1.0.dev0`, `VERSION_BASE_COMMIT_COUNT`
starts cleanly at patch `0` for the new series while preserving the full
monotonic Git `commit_count` in embedded metadata for seamless upgrades from
`1.x`. Unpublished branch commits are not channel updates. Both distributions
retain the full source hash and absolute commit count, even though PyPI versions
cannot contain `+gHASH`.

**Stable `2.0` and development `2.1` start from the same codebase and install
`web`, `vault`, and `tui` by default** across both GitHub and PyPI
installations (including the live 3-pane browser Studio, `--ssl`, `--ssh` /
`--ssh-host`, and `create --standalone`). See [the 2.0/2.1 release guide](releases/2.0-2.1.md)
(and the historical [1.8/1.9 record](releases/1.8-1.9.md)) for feature and
validation boundaries. The native OpenCode **2.3.0**
persisted-history recovery extension and later guarded **stable 2.3.x**
compatibility amendment have focused native/offline coverage, not new integrated
external-host or dashboard acceptance. The shell/subagent storage profile still
requires exact captured-patch agreement and compatible contracts; it does not
certify untested future native behavior or waive refusals. Other integrations
retain their independently documented version limits. See the
[workspace history guide](guides/workspaces.md).

The shared update also includes the card dashboard, saved
per-workspace native host importing (enabled by default on supported clients),
the shared web tabstrip/current-conversation reports and optional browser File
attachments. Existing clients do not live-toggle; save `--no-host-drop` or use
`oc-box preferences --host-drop off` to disable importing for future clients.
The [historical combined-browser attachment gap](releases/1.7.md#attachment-and-web-validation-limitations)
is separate from current one-use pairing and layout evidence. Feature availability
does not extend any native, browser, or terminal support profile.

## Select or preview a channel

Run on the host, as your regular user:

```sh
oc-box upgrade --check          # Preview saved choice, stable if none
oc-box upgrade --devel --check  # Preview development; save nothing
oc-box upgrade --devel          # Install and remember development
oc-box upgrade                 # Follow that saved choice
oc-box upgrade --stable         # Return to stable
```

`--stable` and `--devel` are mutually exclusive and apply only to `upgrade`,
never a workspace start. A successful explicit selection is saved per owner.
The GitHub installation's preference and individual package-owner preferences
are separate; one does not change the other's choice. `--check` makes no
installation or preference changes. A failure is not a successful switch.

GitHub installations verify the release tag/commit against the selected branch
and use the staged immutable installer. Package installations delegate to the
verified pipx, uv tool, or dedicated virtual environment that owns the running
CLI. They never invoke the GitHub installer. If ownership cannot be established
safely, the command refuses and gives manager guidance. Editable source copies
must update their checkout separately.

Normal updates do not silently downgrade. An **explicit channel switch** can
select an older release and warns before doing so. This changes program files,
not workspace/session schemas, private volumes, project files or credentials:
it is not a data rollback. Stop active clients, keep appropriate encrypted
backups, and check compatibility before returning from development to stable.
Only extras supported by the target are installed. Older stable `1.6` has no
dashboard; selecting a target without the dashboard does not carry it into that release.
An inherited TUI preference is retained so it can apply on a later return to
a supporting release. An explicit `--tui` request against an unsupported target refuses.

## Enable the dashboard after a GitHub channel switch

On a launcher release supporting upgrade extras, add dependencies through your
existing installation owner, whether starting from stable or development:

```sh
oc-box upgrade --tui --check         # Validate the saved channel; change nothing
oc-box upgrade --tui                 # Add dashboard dependencies
oc-box upgrade --vault               # Add vault dependencies independently
oc-box upgrade --studio              # Add Studio web interface files
oc-box upgrade --without-studio      # Remove Studio web interface files (GitHub install)
oc-box upgrade --without-tui         # Remove dashboard dependencies (GitHub install)
oc-box upgrade --without-vault       # Remove vault dependencies (GitHub install)
oc-box upgrade --prune --check       # Preview unused old local releases to delete
oc-box upgrade --prune               # Remove all unused old local releases (GitHub install)
oc-box upgrade --vault --tui --studio
```

`--vault`, `--tui`, and `--studio` independently request optional features, and
`--without-vault`, `--without-tui`, and `--without-studio` remove them on GitHub
installations — they are not workspace credential settings. `upgrade` accepts
these canonical names only; the bootstrap keeps its separate `--with-vault`/
`--no-vault`, `--with-tui`/`--no-tui`, and `--with-studio`/`--no-studio`
options. Without a feature flag, channel selection alone preserves saved
preferences and opt-outs. Use a published target that supports the requested
feature change.

The selected release can add or remove optional features on GitHub installs even
when it is already installed. Repeating a satisfied request is a no-op. Omitted
flags keep prior choices; inherited requests are installed where supported,
explicit opt-outs are preserved across upgrades, and a TUI preference survives a
switch to an older target without the dashboard. Explicitly requesting an
unavailable add or removal refuses instead of silently ignoring it. `--check`
validates requested support but changes neither installation nor saved
channel/feature preferences.

GitHub installations stage optional dependencies and Studio files in private
immutable releases, not system or user-site Python. Verified uv tool and pipx
installations delegate additive extra requests to their owning manager and
refuse `--without-*` because PyPI wheels bundle `web`, `vault`, and `tui` as
core dependencies. Plain pip cannot prove prior requested extras; ambiguous
installations refuse with manual guidance rather than guessing. Do not create a
second installation to supply missing dependencies. None of these flags changes
credential policy, deletes vault files or local Studio CAs, initializes/unlocks
a vault, launches the dashboard or Studio, starts a workspace, resets it or
deletes history.

If `oc-box tui` reports “Optional TUI dependencies are missing”, use
`oc-box upgrade --tui` on a supporting launcher/channel; curl is not needed.
If the parser lacks these upgrade flags, upgrade normally to a supporting
published release first. A merge to a branch is not publication. Genuinely
pre-channel launchers retain the exceptional
[bootstrap route](#bootstrap-and-older-installations) below.

## Automatic updates

GitHub automatic updates remain off by default:

```sh
oc-box upgrade --auto-update on
# Later:
oc-box upgrade --auto-update off
```

They follow the saved GitHub channel and run only before normal installed
launches, never during an active session. Use separate commands:
`--auto-update on|off` cannot be combined with a selector, `--check`, `--force`,
`--rollback`, `--prune`, `--vault`, `--without-vault`, `--tui`, `--without-tui`,
`--studio` or `--without-studio`.
Network failure leaves the installed version available for the normal launch.

Package automatic updating remains disabled. Package `--auto-update on`
refuses; `off` gives package guidance without changing GitHub settings. Direct
package-manager commands are still supported, but their prerelease/downgrade
behavior belongs to that manager; they are not a substitute for channel
selection and verified ownership checks in `oc-box upgrade`.

## Bootstrap and older installations

The channel-aware bootstrap reuses the saved GitHub channel. A first installation
without a preference defaults to a published stable release:

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/groopcd/oc-box/master/install.sh | sh -s -- --stable --with-vault
```

For development, explicitly select `--devel`. Current releases install the
manager and vault by default; the `--with-*` flags remain accepted:

```sh
curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/groopcd/oc-box/devel/install.sh | sh -s -- --devel --with-tui --with-vault
```

Review the downloaded installer before running it if appropriate. Its source URL
is not the target release: neither bootstrap installs moving branch HEAD. The
development bootstrap can establish the Ctrl-click default on a verified fresh
installation; an older bootstrap still installs the release but leaves that
default off. Repeating the bootstrap without a selector does
not reset a saved development choice. Selecting an older launcher warns that
workspace/session state is not rolled back.

New isolated package installations default to stable unless prereleases are
explicitly requested. After a development package has been published:

```sh
pipx install --pip-args='--pre' 'oc-box[tui,vault]'
# Or:
uv tool install --prerelease allow 'oc-box[tui,vault]'
# Or, only inside an activated dedicated virtual environment:
python -m pip install --pre 'oc-box[tui,vault]'
```

`2.0`/`2.1` packages include the dashboard and vault dependencies without these
extras, which remain accepted as aliases. For an existing channel-aware
installation, use `oc-box upgrade --devel --vault --tui` once its launcher
supports these extras flags, or request either extra independently. Upgrade
normally first if necessary; do not create another owner.
These commands do not claim a particular development version is already public;
check the [release page](https://github.com/groopcd/oc-box/releases).

Package-manager delegation requires recognized receipts and options. Unsupported
versions or custom options receive manual guidance; uv receipt parsing requires
Python 3.11+. Plain pip does not record requested extras, so an installation
advertising extras cannot be updated automatically without guessing what to
preserve. Automatic targets require a compatible, unyanked universal wheel.

- **Exact `v1.6.60`:** run one plain `oc-box upgrade` first. That published
  launcher's old parser does not accept `--stable`/`--devel`; its existing GitHub
  path provides the bridge to channel support.
- **Pre-feature 1.7 builds, including `5573965`:** rerun the channel-aware
  bootstrap for the desired channel. Their old ahead-of-master check can retain
  the development build, so a plain upgrade is not a reliable bridge. For the
  manager, request `--with-tui` with a supporting stable or development target.
- **Older package copies:** update once with the package manager that owns the
  installation, explicitly allowing prereleases for development, then use the
  new channel-aware command.
- **Channel-aware launchers without `upgrade --vault`/`--tui`:** upgrade normally
  to a published release supporting the flags, then request extras through that
  release. Do not send unknown flags to the old parser or assume an unpublished
  branch commit is available through `upgrade`.

Do not reset, purge, reimport history, or change credentials merely to acquire
channel support. Check `command -v oc-box` if multiple installation methods
are present.

## Publication policy

Publish stable `2.0` from `master` and development `2.1` from `devel`.
Keep the stable lineage separate and use the exact validated candidate for
each release; do not move earlier tags. A new source commit derives a new N
from full history minus the branch's `VERSION_BASE_COMMIT_COUNT`. The approval for the
earlier `1.7` development release was not stable manager acceptance; see
the [historical record](releases/1.7.md).

Run relevant source/package/native CI and guarded build-only distribution checks
on the new source, concentrating new coverage on channel/install/version/upgrade
behavior. Earlier accepted host reports remain bound to their exact source and
scope. Document unchanged core workspace behavior separately from changed CLI
upgrade paths; neither matching component hashes nor an approved experimental
release is a new full-source host pass. Do not resume retained fixtures or
replay the completed separate CLI lifecycle gate for publication paperwork.
No protected-data, secret-lifetime or supported-version regression is retired.

Stable promotion still requires complete manager acceptance and the applicable
final-source host gates. Runtime/history/lifecycle/credential changes need their
relevant evidence; a prerelease label does not turn offline tests into host
acceptance. Preserve previous accepted reports and failed evidence.

Development requires **all three**: the `devel` publication branch, a GitHub
prerelease, and a public `.dev0` version. A GitHub prerelease must never upload a
regular final version; manual dispatch is not a guard bypass. Tag, public version,
source metadata and branch membership must agree. Publish only the validated
commit, not an arbitrary later branch HEAD.

The workflow retains its validated clean identity through testing and rechecks
the final wheel and sdist. Attach its exact distributions,
`validated-identity.json` and `SHA256SUMS` to the GitHub release. Compare the public
PyPI hashes with those assets. Earlier local/build-only artifacts are not
substitutes, and existing assets must match by checksum before reuse.

See the [publication checklist](../CONTRIBUTING.md#release-gate-and-publication-checklist),
[test strategy](testing.md), [CLI reference](cli.md#upgrade), and
[security model](../SECURITY.md#installation-and-updates). Retain GPL-3.0-or-later
LICENSE and NOTICE in both distributions.
