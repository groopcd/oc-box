# Contributing

[Documentation hub](docs/README.md) · [Getting started](docs/getting-started.md) ·
[Test strategy](docs/testing.md)

**Documentation focus:** OpenCode 2.x is the primary reader path; 1.x has a
[separate legacy guide](docs/legacy/README.md). Legacy compatibility, data-loss,
permission and secret-lifetime regressions remain supported and required.
Do not remove 1.x checks merely because the user documentation is separated.

**Quick developer start**

Run from the repository root. These commands use an ephemeral editable
environment; see [Checks](#checks) for dependencies and additional smoke tests.
Offline checks do not replace host acceptance. Never run host lifecycle
fixtures inside oc-box or against real workspaces or credentials.

```sh
uv run --no-project --with-editable . oc-box --version
uv run --no-project --with-editable . --with cryptography python -B -m unittest discover -s tests -v
```

**On this page**

| Task | Start here |
| --- | --- |
| Find code and choose a development environment | [Source layout](#source-layout) |
| Choose checks and understand host-only safety requirements | [Checks](#checks) · [Live backup/restore validation](#live-backuprestore-validation) |
| Work on host plugins, completion or dependency catalogs | [Plain host plugin migration](#plain-host-plugin-migration) · [Bash completion](#bash-completion) · [Distro dependency checks](#distro-dependency-checks) |
| Update generated documentation | [Manuals](#manuals) |
| Review packaging and release requirements | [Source and release hygiene](#source-and-release-hygiene) · [Python packages and PyPI releases](#python-packages-and-pypi-releases) · [Release gate](#release-gate-and-publication-checklist) |

---

Use the full Git history: development uses `2.1.N.dev0+gHASH`, and stable
uses `2.0.N+gHASH`, with N the commit count minus `VERSION_BASE_COMMIT_COUNT`
(reset cleanly at `2.0.0` / `2.1.0.dev0`; earlier `1.x` series keep baseline 29).
Keep the full monotonic `commit_count` in metadata for seamless upgrades from
earlier `0.1`/`1.x` releases. Changes should keep mainline OpenCode unmodified
and preserve MCPs, formatters, language servers, plugins, and the
host/container storage boundary.

## Source layout

Application Python modules and the plugin bridge live in `src/oc_box/`.
`src/_oc_box_build.py` contains the build integration. Tests, developer/host
fixtures, documentation and completions remain in `tests/`, `tools/`, `docs/`
and `completions/`. Root `install.py`, `install.sh` and `setup.py` remain small
compatibility/build entrypoints: older GitHub/curl callers must still work.
Canonical docs/licenses stay at the root and are bundled into wheels/releases
by the build/installer, not duplicated in the source package.

Use an ephemeral editable environment to run the source CLI without creating a
project or home venv:

```sh
uv run --no-project --with-editable . oc-box --version
uv run --no-project --with-editable . python -B -m oc_box --help
```

The stdlib-only alternative is `PYTHONPATH=src python3 -B -m oc_box`. Native
fixture scripts add the source package path themselves. Existing installed
launchers keep their immutable flat GitHub-release/package-resource layouts.
Editable source installs are package-managed and cannot invoke the GitHub
self-updater; update the checkout and rerun the development command instead.
Ignored `.venv`, bytecode and egg-info directories are not source files and
must not be deleted or moved merely to make this refactor's tree look cleaner.
Offline src-layout checks do not establish a new live Podman lifecycle pass.

For the optional dashboard, use `--with-editable '.[tui]'` for isolated tests or
synthetic demo development. To manage **this checkout's own workspace**, build
and run an isolated non-editable copy instead:

```sh
uv run --no-project --with '.[tui]' python -I -m oc_box tui
```

An editable launcher in the project mount is correctly refused by trusted-path
exposure validation. Do not bypass that guard, replace the marker or reset the
workspace to make it attach. A normal installed package is appropriate for
unrelated projects; see the [manager guide](docs/tui.md#launch-and-navigation).

## Checks

Use focused checks for ordinary changes; full release checks and scheduled
security reporting are described in [release security](docs/release-security.md).

See [the test strategy and audit](docs/testing.md) before adding/removing tests.
Keep distinct data-loss/security regressions; consolidate repeated cases and
fixture/prose checks, not an arbitrary number of test methods.

Python 3.10+ and stdlib run the base tests. Full vault coverage needs the optional
cryptography library; backup integration tests need host age/age-keygen. CI
installs age explicitly. The mainline smoke test also needs Git and OpenCode
(integration checked with 1.19.5):

```sh
uv run --no-project --with-editable . --with cryptography python -B -m unittest discover -s tests -v
python3 -B tests/smoke_mainline.py
python3 -B tools/build_docs.py --check
git diff --check
```

Tests use isolated temporary app data. Mainline model/MCP/LSP/formatter fixtures
are local and bounded. These checks do not replace live host-side Podman tests.
Do not run host lifecycle tests from inside the project's running container.

For OpenCode 2.x compatibility, keep a separate native binary and run
`python3 -B tests/smoke_v2.py --opencode /path/to/opencode-v2`. The 1.5 release
retains 1.x support and has accepted disposable host-terminal lifecycle,
selected-vault credentials, backup/restore, reset and downgrade validation.
See `docs/opencode-2.md` for upstream differences and the private-service env
strategy. Never test against real host service/config/data from this container.
`plugin_bridge.js` adapts only its enumerated V1 hooks. The offline Node fixture
checks refusal and attachment/structured-output preservation; the native V2
smoke exercises synthetic hooks and the sandbox package's container opt-out.
To inspect installed local plugins without changing them, optionally add
`--legacy-plugin-dir /path/to/copied-v1-plugins` to the V2 smoke. It copies source
files into temporary storage and never uses host provider credentials.
V2 shared-client tests use real temporary native servers and local Podman-transport
substitutes for authenticated browser pairing/cookies, same-session/API process
identity, event streaming and binary upgrades. Unit tests cover same-user leases,
concurrent attach without unlock, owner wait ordering, maintenance exclusion and
port failure. Native session-shell PTY tests verify persistent identity, viewport,
detach/reattach and shell state alongside web access. Host-terminal web/TUI/shell
coexistence is accepted. Copied plugin tests cover Unicode byte
budgets, primary-request JSON schemas, configured sources outside autoload
directories, PDF/history transforms and model-variant request rewriting.
Native V1/V2 integration runs continuously on master, feature branches and pull
requests; package checks assert the compatibility guide, V2 runtime resources and
offline JS fixtures ship through their intended distribution channels. Accepted
host TUI/web/shell, plugin and selected-vault/backup/reset/downgrade tests are recorded in
`docs/opencode-2.md`. Repeat relevant host checks before releasing lifecycle or
credential changes. Use `tools/test_v2_podman.py` for host acceptance; setup and
precise scope are in `docs/opencode-2.md`. It uses isolated synthetic resources,
scripted prompt/TUI actions and real rootless lifecycle/native inference fixtures.
Never run it under sudo, inside oc-box, or against real workspaces.
Use `--work-dir` for a new fixture's isolated image store and `--temp-dir` for
private temporary-image/encrypted staging placement when system temp is limited.
Neither option moves retained Podman storage; retry preserves encrypted evidence.
`--retry-downgrade` completes a retained three-workspace fixture's V1/V2
transition after restore/reset. Native V1 may update project/access metadata on
read; compare exact messages/parts after reopening while keeping the inactive
major's database bytes unchanged. Earlier restore/reset evidence is not rerun
or relabeled by that targeted retry.

### V2 global-vault acceptance and additional host checks

Use the focused V2-only host fixture before important project imports:

```sh
uv run --isolated --no-project --with cryptography python -I -B tools/test_global_vault_podman.py \
  --opencode-v2 "$(command -v opencode)" \
  --distro tumbleweed --work-dir /var/tmp --temp-dir /var/tmp
```

It creates fresh private project/history/vault and Podman graphroot/runroot
state, validates store isolation before resources, and uses a synthetic local
provider/MCP. No installation, real credentials or normal host OpenCode service
is used. TUI and password input are scripted; the owning launcher, decryption,
native tools, full backup/restore and resource lifecycle use production code.
Run only on the regular host, never inside this container or another shell
sandbox. Existing disk-backed work/temp parents must have sufficient free space
and quota. Keep reports/evidence until reviewed; the printed cleanup command
only removes validated fixture-owned resources, retaining its files/archives.
See `docs/opencode-2.md` for precise scope. Preparing this fixture is not a live
host pass and does not repeat the older V1/selected-vault acceptance stages.

V1 keeps legacy env-file defaults. V2 without an explicit policy is global
vault-first; saved env/selected policies remain intentional overrides. Unit and
native offline checks for the new global default and `--no-vault` must be
distinguished from the **earlier accepted selected-vault host probes**. No new
result should be inferred from those older probes. A separate full scripted
global-vault host run passed on clean `1.5.38+g0611104`, using OpenCode 2.2.6 and
reported Podman 6.1.4/Tumbleweed. Its reviewed report covers first launch/import,
new-owner rotation/additions, native Build tools and scoped denials, reload/attach,
`--no-vault`, and full encrypted backup/restore. It is not interactive TUI
acceptance or a real-project backup; see `docs/opencode-2.md` for exact limits.
For relevant changes, repeat isolated host validation. Additional host edge
cases below are not all covered by that accepted fixture; never use real
vault/workspaces:

- Initialize/populate a vault before the first project launch using the
  `oc-box[vault]` extra or curl `--with-vault`; no project registration/selection
  should be required for all current entries to reach provider/MCP/shell.
- Verify dynamic values/additions/removals on the next new owner, with no frozen
  automatic name lists. Configured global mode replaces ambient suffix/pass_env
  forwarding, including legacy `OPENCODE_AUTH_CONTENT` overrides. Native
  OpenCode saved/OAuth credential refresh and copying must remain independent
  in every mode, including global vault mode: env entries do not replace
  structured OAuth refresh-token records. Verify a vault with only a synthetic
  search key does not disable saved provider auth. Never import or rewrite
  plaintext OpenCode JSON secrets. Use published V2
  `providers.PROVIDER.settings` / `mcp.servers.NAME.environment` references,
  never literal secret values in JSON.
- Check absent-vault env-file fallback and guidance, empty-vault unlock
  with no entries, and fail-closed wrong-passphrase/corrupt/missing-crypto errors
  before setup/reset deletion. Never install crypto, edit config or import JSON
  secrets automatically.
- Check explicit env/selected overrides, vault-mode refusal of nonempty name
  lists and `--credential-mode vault --clear-credentials` conversion. Runtime V1
  with saved vault mode must use legacy env without global unlock; old explicit
  selections must still work.
- Check one-owning-start/reset/web `--no-vault` without policy persistence,
  retaining explicit env constraints. Attach rejects it and never unlocks or
  refreshes; info/maintenance/sync/backup and other unrelated commands reject it.
- Verify values remain only in host memory/private container environments,
  never argv, host os.environ, service config, registry, or mounted vault files.
  Backups retain policy but exclude global host vault/outside env files;
  restored default/global V2 uses the restoring host vault, not old privileges.
  Persisted workspace auth/config and agent-written credentials remain sensitive.

Plain host `opencode --standalone` uses native host env/auth, not the oc-box
vault; do not add an oc-box standalone command or replace its private foreground
V2 owner service. Source env files only for one-off compatibility, not the primary
V2 workflow. Report unit/native offline and live host results separately.

Keep the existing final Build-agent wildcard override of copied ordinary
global/Build tool rules, including their configured denies, as before. Native
smoke deliberately checks inherited ordinary Build/global denies becoming allow.
The new V2 hook must change only final Build asks (`ask` to `allow`), never
overwrite a deny passed to it, and preserve explicit session/mandatory-policy
denials, native unknown-agent ask/deny outcomes, managed rules after the private overlay
and all non-Build/Plan/child rules. Explicit event agent wins; omitted agent
resolves current session then native configured default, never parent.
Keep Plan/child rules and session
permission arrays intact: overwriting those arrays leaks Build allowances into
other requests. Question and MCP elicitation prompts are not permission asks.
V1 behavior remains unchanged. The final private `OPENCODE_CONFIG_CONTENT`
overlay reenables only the generated Build helper against lower-priority project
plugin removals; managed policy still wins. Do not assume an external agent
transform runs after all config sources. Cover native evaluator, import and
reload boundaries in offline fixtures; they are not a new live host pass.

Use no host `cli.json` changes, `--auto` on oc-box clients or blanket all-agent
client autoaccept. Native V2 `--auto` and TUI
`session.permissions: autoaccept` approve asks, not explicit denials (plain-host
`--auto` still respects configured denies); an optional
one-off host `opencode --auto --standalone` is a user choice, not the oc-box
default. The scripted host fixture covers native permission/tool/reload checks;
new interactive TUI permission-prompt/reload validation has not been accepted.

## Plain host plugin migration

`tools/migrate_host_plugins.py` creates an opt-in independent native V2 host
profile; it never edits the source profile, host databases, or installed CLI.
`tools/host_sandbox.js` is a separate host shell-tool port using the maintained
sandbox runtime, not the container opt-out bridge. Native profile tests use a
mocked runtime; real host filesystem/network enforcement remains a manual
acceptance check. Foreground native host project/outside-project write and
allowed/disallowed network probes are accepted before and after reload; background
behavior remains a separate host check. The first host reload failed closed
because SDK reset retains its config object; native same-process reload fixtures cover idle lease
ownership and reset/init serialization, and the corrected host reload passed. See
`docs/host-plugins.md`. Keep defaults fail-closed, avoid
Build permission overrides, preserve source-relative supporting files, and
reject unsupported migration paths instead of silently disabling protection.
`tools/port_host_plugins.py` is the V2-only path: reviewed known-source replacements,
an inactive private safety snapshot, direct V2 implementations under
`tools/native_plugins/`, and no V1 SDK/bridge. Retirement decisions require source
analysis and behavioral proof, not plugin status alone. Never remove unknown
plugins, actual audit overrides, auth files, databases or the unused alternate
profile automatically. Native smoke tests mock the sandbox engine, not host isolation.

## Bash completion

Bash completion lives in `completions/oc-box`, ships in both distribution
channels, and can be emitted with `oc-box completion bash`. Keep its static
commands/options/choices aligned with the parsers. `tests/test_completion.py`
checks that coverage and exercises real Bash with no external commands on PATH,
including context, equals syntax, paths with spaces, and installation. Lint with
`bash -n completions/oc-box` and `shellcheck --shell=bash completions/oc-box`.
Completion must never invoke lifecycle commands, a secret prompt, or provider
queries; open-ended identifiers are left for the user to enter.
Include `vault` as a credential-mode choice and `--no-vault` only in owning
start/reset/web contexts (including implicit start). Static completion does not
probe the OpenCode major or active service; runtime validation rejects V1/attach.

## Distro dependency checks

`.github/workflows/distros.yml` tests all seven catalog images in disposable
containers. It installs mapped packages from `dependencies.py` using actual
package managers, checks command providers (including private Podman helper
paths and GNU du), tests an age recipient round-trip, and checks doctor output.
This is package/dependency validation, not nested rootless Podman validation.
Run only in a disposable root container with a read-only checkout:
`python3 -B tools/test_dependency_distro.py --distro NAME --install`.
The fixture intentionally needs no Python packages. Package-map changes must
pass the distro matrix before release; keep host guidance separate from the
workspace baseline and Python-tool extras.

## Live backup/restore validation

Full and portable backup/restore passed the host fixture and were accepted for
the 1.0.0 release. This exercises real rootless Podman and age with a synthetic
SQLite database, rather than a restored project's live model inference. Repeat
it for changes to backup transport, restore lifecycle, or host ownership.
Do not reset/purge real projects to validate it.
From an ordinary Linux **host** terminal, without sudo, install the age package
and ensure rootless Podman works. Then run the fixture from the repository root:

```sh
python3 tools/test_backup_podman.py
```

It uses a fresh temporary directory and isolated `OC_BOX_STATE_HOME`, creates
only random workspace labels, uses a small Alpine container, and supplies no
OpenCode/provider credentials or vault access. It seeds a synthetic SQLite DB,
private-home auth sentinel, project/Git/untracked edits, and modified system
files. Both full and portable backups use real age recipient encryption,
Podman commit/save/load, rootless home ownership, and stopped container restores.
It verifies checksums, session IDs, internal-path binding, expected OS-file
preservation/omission, and that original project/container data remains intact.
It never invokes normal OpenCode setup or uses real project sessions.

On success/failure it prints its retained fixture directory. Keep that output
for review. Remove only its owned test containers/volumes using the exact path
printed by the test:

```sh
python3 tools/test_backup_podman.py --cleanup /tmp/oc-box-live-backup-EXAMPLE
```

The test-owned backup archives/key and host files remain for manual inspection;
they are synthetic, private, and not release artifacts. Cleanup does not run
global prune or touch registered real projects. CI/offline fixtures exercise
actual age/archive pipelines and substitute only Podman transport; they cannot
certify kernel isolation, SELinux, image loading, or UID mapping on your host.
If the live check fails, stop and retain the test environment for diagnosis.

The accepted host validation covers project/Git edits, private-home/database
bytes, rootless ownership, saved session selection, retained internal paths,
source preservation, stopped restores, and the expected full/portable OS-state
differences. Fixture paths, keys, IDs, and archives are private test data, not
public documentation or release assets. Pushing a branch does not publish to PyPI.

## Manuals

Edit `docs/cli.md` when command-line behavior changes. Generate committed man,
Texinfo, and Info files with GNU makeinfo installed:

```sh
python3 -B tools/build_docs.py
```

End-user installation copies prebuilt manuals and must not require build tools.
Optional man/Info rendering checks run when groff and GNU info are available.
Info output is byte-reproducible with the same makeinfo version. Different
Texinfo releases may change their banner, wrapping, typography, and tag offsets;
tests verify matching navigation across versions rather than requiring identical
binary output from every distribution's documentation toolchain.

## Source and release hygiene

- Stage intended files explicitly. Never commit auth files, tokens, private keys,
  session databases/exports, registry metadata, caches, or sandbox placeholders.
- Review Git history as well as the working tree before a first public push.
  With Gitleaks installed, run `gitleaks git --log-opts=--all --redact .` and
  `gitleaks dir --redact .`. Scan reports belong outside the repository.
- Shell calls should use argument arrays. Forward credentials through the
  process environment, never command-line arguments or credential-bearing URLs.
- Add regression tests for boundary changes, import compatibility, lifecycle
  preservation, and actual command behavior rather than implementation mirrors.
- Keep examples portable and use synthetic session IDs.
- Disclose AI assistance honestly. Check each hosting service's policy before
  publication; a GPL license does not override a service's content rules.

Original contributions are licensed GPL-3.0-or-later. Retain LICENSE and NOTICE.

## Python packages and PyPI releases

The wheel contains a namespaced `oc_box` package, runtime helper scripts,
prebuilt manuals, license/notice, and immutable source metadata. V1 legacy env
and V2 absent-vault env-file compatibility need no third-party runtime Python
dependencies. Native OpenCode saved/OAuth credential refresh/copy remains
independent in every mode, whether a vault exists or not. The optional `tui`
extra adds Textual/pyte for the dashboard; `oc-box[tui,vault]` enables both
independent extras. Neither extra is a default CLI dependency. The optional
`vault` extra adds maintained cryptography for Scrypt/AES-GCM; full CI/security
tests install that extra in an isolated environment, while plain installs still
test absent-vault compatibility without crypto. A configured vault must fail
closed when crypto is missing. GitHub source/curl installations stay
supported in parallel. Do not make a pip-managed launcher install through the
GitHub self-updater or write a global wrapper as an installation side effect.

Build in isolation (uv uses an ephemeral environment; no project/system pip
install is needed):

```sh
uv run --no-project --with build --with twine python -m build
uv run --no-project --with twine python -m twine check dist/*
python3 tools/check_package.py dist --with-vault --with-tui
```

The last check installs only the wheel into a temporary virtual environment,
tests CLI commands/resources plus the requested vault/TUI extras, and ensures
package upgrades do not invoke the GitHub installer. Plain CLI behavior must
remain covered without optional dependencies. Standard build produces the wheel
from the sdist to verify that it works without Git. Do not publish a dirty
working tree.

PyPI rejects local `+gHASH` version suffixes: the development distribution version
is `2.1.N.dev0` from full-history commit count minus `VERSION_BASE_COMMIT_COUNT`.
Stable uses `2.0.N`. Packaged `build-info.json` keeps the corresponding local
`+gHASH` identity plus the full commit and
absolute commit count. Earlier `1.x` series used baseline `29`; starting at
`2.0.0` / `2.1.0.dev0`, `VERSION_BASE_COMMIT_COUNT` resets cleanly at the series
launch commit while preserving the full monotonic Git `commit_count` for upgrade
ordering. Every subsequent commit advances the patch automatically. Version
calculation rejects shallow history. Embedded older series retain their identity
until upgrade.
Fast-forward the validated development release into `devel`, not `master`, so
merging does not add an extra version increment. Stable final releases remain on
`master`; an approved development publication is not stable approval.
Each selected release needs a unique version; ordinary commits remain on GitHub
without requiring a PyPI upload.

Trusted Publisher configuration in PyPI must match:

- Project: `oc-box`.
- GitHub owner/repository: `groopcd/oc-box`.
- Workflow filename: `publish.yml`.
- GitHub environment: `pypi`.

No long-lived PyPI upload token belongs in GitHub or this repository. Only the
publish job receives `id-token: write`, and it downloads already-tested artifacts
rather than executing package build code with publishing credentials. GitHub
Actions are pinned by commit. The user must create/own the PyPI account and
configure the matching publisher; pending publishers do not reserve names.

First run the guarded workflow with its `publish` input false to verify a
build-only run, including isolated checks with `--with-vault --with-tui`.
Development publication requires a matching `v2.1.N.dev0` GitHub **prerelease**,
public `.dev0` package and validated source on `devel`. Stable final releases
(`v2.0.N`) require final versions and the stable `master` branch. The workflow
must bind/recheck the
clean source, version, tag, branch and exact wheel/sdist identities, including
existing release-asset checksums. A GitHub prerelease must not upload a regular
final package; manual `publish=true` is not a bypass of those guards or approval.
Only one upload is authorized for the chosen release, not competing manual and
release-triggered uploads. Environment protection rules may require owner
approval. Do not publish from untrusted pull requests.
The repository's CI builds/verifies packages on Python 3.10 and 3.13; the full
mainline smoke fixture remains part of local verification with OpenCode.

Ubuntu CI prerequisite installation uses a temporary configuration generated by
`tools/ci_ubuntu_apt.py`, not changes to normal host DNS or oc-box package
providers. It retains HTTPS verification, Ubuntu archive signatures and strict
update errors for both hosted runners and the Ubuntu distro container; see
[the bootstrap scope and tests](docs/testing.md#ubuntu-ci-package-bootstrap).

### Release gate and publication checklist

**Mandatory pre-publication security audit:** Every publication (GitHub
Immutable Release, PyPI package upload, `oc-box.org` / GitHub Pages site
deployment, or external announcement) must pass a security audit on the exact
candidate before publishing — covering automated static/dependency gates
([release security](docs/release-security.md), CodeQL, `pip-audit --gate`, and
`npm ci --ignore-scripts` + `npm audit --audit-level=moderate` for website
builds), a focused diff review of code/workflows/permissions/secret hygiene,
and artifact/content inspection. A failed, skipped, stale, or incomplete audit
blocks publication.

A `publish=true` run may take the source, distro and CodeQL results from a run of
the same commit made in the last six hours, so preview, fast-forward, tag and
publish one commit. Dependency audits run again. See
[reusing validation](docs/release-security.md#reusing-validation-when-publishing).

**A stale skill or stale documentation blocks every release.** At freeze, review
everything since the last release against the `oc-box-guide` skill
(`src/oc_box/agent_skill.md`, on branches that have it), the project skills, `docs/`, `README.md`, this
file, `SECURITY.md`, `install.py`, `install.sh` and the website's own pages, and
commit the fixes. Then record the review with
`python3 tools/check_release_review.py --record` and commit the record.
Publishing fails if there is no record or if code or documents changed after it.

Optional LinkedIn feature announcements are configured separately through
[Buffer](docs/release-announcements.md). They are disabled by default and run
only after successful package publication, never as publication approval or a
substitute for the acceptance/checksum checklist below.

Stable/devel are release channels; GitHub/curl and PyPI are installation methods.
The channel-aware bootstrap/updater selects immutable published releases and
verifies their tag/source/version/branch, not arbitrary moving HEAD. See
[update channels](docs/update-channels.md) for user-facing behavior.

#### Studio exact-byte publication

The tracked `.github/studio-release-policy` marks the candidate before it is
frozen. A marked release's `published` event cannot upload to PyPI. Use one
explicit `publish=true` dispatch with the matching release tag from the channel
branch still at that exact commit. The Studio lane does not trigger a social
preview or announcement. Keep separate editorial workflows out of this release.

After independent acceptance and runner review, use the same frozen source,
build-only identity and exact package pair to generate the closed approval:

```sh
python3 -B tools/studio_release.py /path/to/distributions \
  --identity /path/to/build-identity.json approve \
  --studio-result /path/to/private/result.json \
  --expect-studio-result-sha256 "$REVIEWED_RESULT_SHA256" \
  --expect-studio-runner-commit "$REVIEWED_RUNNER_COMMIT"
```

Only the release owner should set the resulting nonsensitive JSON as the
**repository** Actions variable `STUDIO_RELEASE_APPROVAL`. The workflow uses
the approval snapshot for its run; the owner reviews it before approving the
protected `pypi` deployment. Do not copy the report, observations or private
paths to GitHub. Missing approval or a mismatch blocks Studio publication.
A matching approval does not itself establish that acceptance or the
environment protections were reviewed.

Attach the approved wheel and sdist to the matching draft **before** publishing
it as an immutable GitHub release. GitHub must report `immutable: true` both
before staging and immediately before upload. Enable and confirm that contract
before publishing the draft; the workflow has no mutable-release fallback.
The host workflow downloads and hashes the two assets before installing
anything from them for package checks, reruns the release gates, and transfers
those bytes to the existing Trusted Publisher. After the one successful upload,
compare anonymous GitHub and PyPI downloads against both approved digests.

#### Approved experimental development publication

The owner approved a channel-integrated successor of the separately tested
`5573965` candidate, **not stable manager acceptance**. Stable v1.6.94,
`master`, its tag and its PyPI files remain unchanged. Preserve unrelated source
worktrees, private evidence and prior unfinished integrations.

The channel-only boundary in step 1 records the original port. The owner later
approved the combined card-dashboard, retained-subagent recovery and native/web
attachment updates documented in `docs/releases/1.7.md`. Keep those runtime
changes explicit and source-qualified; this does not authorize unrelated stable
changes or remove any validation, disclosure or publication safeguards below.

1. Keep the successor limited to channel/install/update/version/publication
   paths and documentation, without importing unrelated stable workspace,
   credential, history, sharing or dashboard changes. Review unchanged core
   functions/modules against the original candidate separately from changed
   CLI entrypoint handling; a new source hash is not an old full-map pass.
2. Finish documentation/manual generation and independent review, then freeze
   a clean full-history successor. Record its full commit, absolute count and
   derived `1.7.N.dev0+gHASH` identity; never hardcode the old patch count or reset
   baseline 29. Check untracked files and dirty metadata without deleting private
   evidence to make an old checkout clean.
3. Require relevant source/package/native CI and channel/install/version/upgrade
   tests on that source. Review distro CI; package-map changes require all seven
   images. Run guarded `publish.yml` with `publish=false`, including wheel/sdist,
   Twine and `--with-vault --with-tui` package checks. Keep default no-extra
   behavior and all V1/data-loss/secret/ownership/permission regressions.
   The workflow does not itself review all other CI or private host reports;
   the release owner must do so explicitly.
4. Preserve [the exact earlier-source evidence](docs/testing.md#reviewed-5573965-candidate-evidence):
   42 history/readiness checks, 12/six recovery checks, 13 vault stages, 37 sharing
   checks and the **completed separate six-stage CLI V1/V2 lifecycle gate**, with
   native 1.19.5/2.2.6. These are not new-source exact passes. Do not replay
   completed gates, resume stopped UI fixtures, decrypt retained evidence or
   probe old stores merely for this channel-only publication.
5. Disclose [all UI limitations](docs/releases/1.7.md#known-acceptance-limitations)
   in the release notes: UI full restore returned 0 but the later verifier
   refused `manifest`; intentional root-mode tightening is not all-entry equality
   or the sole proven cause. Portable UI was unarmed; remaining three-scope
   Storage, reviewed ciphertext deletion, source-removal preservation,
   final journal/attestation and manager Quit checks are unaccepted/unperformed.
   Retain `NOT_AUTOMATICALLY_PASSED` for human observations. Development approval
   is not a waiver/pass, native 2.3 acceptance or a security certification.
6. After review and approval, fast-forward the exact validated successor into
   `devel`, never `master`, and tag that source `v1.7.N.dev0`. Do not add a
   merge/evidence commit between validation and tagging. Publish one matching
   GitHub **prerelease** and same-project PyPI `.dev0` release. The workflow
   must verify/recheck source/tag/channel/version and exact wheel/sdist identity;
   neither prerelease labeling nor manual dispatch may upload a regular final
   `1.7.N` package. Do not start a second upload.
7. Retain the successful workflow's exact distribution artifact. Attach its wheel,
   sdist, `validated-identity.json` and `SHA256SUMS` to the GitHub prerelease;
   verify existing assets by checksum before reuse. Earlier local/build-only
   artifacts are not substitutes.
8. Anonymously download public GitHub/PyPI files and compare their hashes against
   those exact assets/checksums. Re-run
   `tools/check_package.py DISTDIR --with-vault --with-tui`, verify the isolated
   installed CLI's full `.dev0+gHASH` identity and wheel/sdist commit/count, and
   check tag, prerelease and `devel` membership. Verify stable refs/files were
   not changed.

A later branch/evidence commit advances its own derived identity but is not
silently a channel update. Retain immutable release tags/artifacts and do not
describe independently built GitHub/PyPI files as byte-identical without hash
verification.

#### Separate stable-promotion gate

Stable UI promotion still requires complete manager acceptance and applicable
final-source host validation. This is a future gate, not a request to resume
retained fixtures or repeat the completed CLI gate for paperwork. For relevant
runtime changes, use fresh private synthetic external-host state and never run
host-only probes from inside oc-box.

Retain all 42 history/readiness checks and ordered exits
`[0,0,0,1,0,0,0,0]`, plus both recovery cases: `snapshot` (12 checks) and
`stop-cancel` (six), owner exits `[0,1]` each and explicit-stop exit `0`.
Require applicable global-vault and full V1/V2 lifecycle evidence, manager
navigation/settings/clipboard/scrolling/native PTY and lease cleanup, private
journal/rotation and opt-in logs, complete Storage/backup/restore/removal
preservation, and source-qualified sharing confinement/consent/lease/reload/
backup checks. Keep original failures; old component passes do not accept a
later integrated source.

See the [stable gate table](docs/releases/1.7.md#stable-promotion-remains-separate),
[manager host plan](docs/testing.md#experimental-workspace-manager) and
[sharing host plan](docs/testing.md#experimental-temporary-host-file-tools).
Review the actual reports, refusals, recovery, native/source identities and
secondary failures. A successful build is not host acceptance. Future stable
publication requires separate owner approval and reviewed integration with
then-current `master`; the historical fast-forward plan does not resolve its
divergence. No master advancement or final-version publication follows from
the approved development release.

Use only the repository owner's explicit publication credential, isolated
subprocess-local GitHub authentication and a verified owner identity for GitHub
management and pushes. Never use provider/inherited Copilot credentials for
publication, or reuse publication credentials for public source downloads.
