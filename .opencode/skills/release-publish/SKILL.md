---
name: Release and Publish
description: Prepare, tag, build, and publish oc-box stable or development releases to GitHub Immutable Releases and PyPI, configure maintainer push identity, and verify published artifacts.
---

# Release and publication workflow

**Mandatory pre-publication security audit:** Every publication (GitHub
Immutable Release, PyPI upload, website/Pages deployment, or external
announcement) must pass an explicit pre-publication security audit on the exact
candidate before publishing — including automated static/dependency gates
(`docs/release-security.md`, CodeQL, `pip-audit --gate`, and `npm audit` for
site builds), a focused code/workflow/permission/secret-hygiene review of the
candidate diff, and artifact/content inspection. A failed, skipped, or
incomplete audit blocks publication; pre-authorization to publish never waives
this audit. **Never add, extend or edit an advisory acceptance yourself:** only
the maintainer approves one, so report the blocking advisory and ask, even when
publishing is pre-authorized. The code checks the entry's form and dates (14
days counting both ends), the exact match, public data for a fix and the IDs in
the release notes. It cannot check who approved an entry
(`docs/release-security.md#accepting-an-advisory-with-no-fix`).

**Mandatory approval gate (unless explicitly pre-authorized):** Always ask the
user and receive explicit approval before merging or fast-forwarding
`devel`/`master`, tagging, creating or publishing GitHub releases, or publishing
to PyPI. If the user explicitly authorizes those actions up front (for example,
*"work to completion, publish when ready"*), proceed without re-asking once all
pre-freeze checks, draft-first immutable upload rules, identity hooks, and token
boundaries are satisfied. (Automatic pushes of reviewed commits on an active
working branch to an explicitly configured upstream remain authorized per
`AGENTS.md`.)

**Social media is off by default:** Publishing a release does not include social
media. Leave `run_linkedin` unselected in `publish.yml` and keep
`LINKEDIN_ANNOUNCEMENTS` and `LINKEDIN_EDITORIAL_ENABLED` set to `false` unless
the user explicitly asks for a post.

Use this skill when pushing maintainer releases, tagging `devel` or `master`,
running `.github/workflows/publish.yml`, or verifying published GitHub/PyPI
artifacts. Read
`CONTRIBUTING.md#release-gate-and-publication-checklist` and
`docs/update-channels.md` alongside this checklist.

## 1. Maintainer identity and GitHub credentials

- **Pre-push identity hook:** Install `tools/check_push_identity.py` in the
  clone's shared Git hooks directory. It compares raw author and committer
  emails on outgoing commits against the clone-local `ocbox.pushIdentityEmail`
  allowlist, independently of `user.email` or per-command identity overrides:

  ```bash
  git config --local --add ocbox.pushIdentityEmail 'maintainer@example.invalid'
  install -m 755 tools/check_push_identity.py "$(git rev-parse --git-path hooks/pre-push)"
  ```

  Replace the example with the approved GitHub-linked address. Preserve and
  integrate any existing hook instead of overwriting it. Never bypass identity
  refusals; approve legitimate contributor addresses explicitly before pushing.

- **Public upstream and token boundary:**
  - Upstream is `https://github.com/groopcd/oc-box.git`.
  - Use **only** the explicit `PERSONAL_GITHUB_TOKEN` for publication and
    repository management. Inherited `GITHUB_TOKEN` and `GH_TOKEN` belong to a
    separate Microsoft/Copilot account and must never be used for pushes or
    releases.
  - Give publishing subprocesses an isolated GitHub CLI config directory
    (`GH_CONFIG_DIR`) and set their subprocess-local `GH_TOKEN` from
    `PERSONAL_GITHUB_TOKEN` without modifying the parent environment.
  - Verify `gh api user` reports `groopcd` before publishing.
  - Pass Git credential helpers per command rather than storing tokens in Git
    URLs, config, source files, or command-line arguments.

## 2. Version parity, channels, and branches

- **Even/odd minor series (starting with 1.8):**
  - Stable finals use an **even** minor (`1.8`, `2.0`, `2.2`) on `master`.
  - Development prereleases use an **odd** minor (`1.9`, `2.1`, `2.3`) on
    `devel`.
  - Current series are `2.0.N+gHASH` (stable `master`, starting at `v2.0.0`) and
    `2.1.N.dev0+gHASH` (development `devel`, starting at `v2.1.0.dev0`), where
    `N = commit_count - VERSION_BASE_COMMIT_COUNT` (earlier `1.x` series keep
    baseline `29`; never rewrite historical embedded identities). Parity does
    not retroactively reclassify previously published versions.
  - Keep the absolute `commit_count` for old updater compatibility and require
    full Git history.
  - Fast-forward tested development releases into `devel`, never `master`.
    Stable final releases remain on `master`.
- **Stable promotion and backports:**
  - Fix bugs and security issues on `devel` first. Backport the reviewed fix and
    its regression tests to the stable series with source-commit attribution,
    resolving and testing any stable-specific differences. New features stay on
    `devel`. Apply the release gates to each tested backport; do not move old
    tags.
  - When a new stable series is promoted from development, merge with the stable
    branch as the first parent and the reviewed common source as the second
    parent. Compare the frozen trees; only the tracked release series and
    channel should differ.
- **Distribution packaging:**
  - The installer embeds the source identity in its private `build-info.json`.
  - Original project code and documentation are GPL-3.0-or-later; retain
    `LICENSE` and `NOTICE` in every distribution and installation.
  - PyPI publishes the public version (e.g., `2.0.0` or `2.1.N.dev0`); retain the
    full `+gHASH` identity inside package resources. Starting at `2.0` / `2.1`,
    `web`, `vault`, and `tui` are installed by default while keeping lazy CLI
    imports and backwards-compatible `[vault]`/`[tui]` extras.
  - Python-package installations upgrade through `pipx`/`uv`/`pip`, never the
    GitHub self-updater. Preserve the curl/GitHub update path in parallel.
- **Channel semantics:**
  - Development is a release channel, not an installation method.
  - Select immutable published releases and verify source/tag/version/branch
    membership. Persist successful explicit selections per verified installation
    owner; previews never mutate preferences.
  - Keep updater downloads anonymous, sanitized, and stdlib-only; package
    upgrades delegated only to verified owners; GitHub auto-update opt-in and
    package auto-update disabled. Preserve optional TUI/vault extras only when
    supported by the target. A launcher downgrade never rolls back workspace or
    session state.

## 3. GitHub Immutable Releases and PyPI Trusted Publishing

- **Pre-freeze checks:**
  - **Mandatory pre-publication security audit:** Audit the exact release
    candidate before tagging or publishing — confirm CodeQL (Python, JS/TS,
    Actions), `pip-audit --gate` and the plugin SDK `npm audit` pass with zero
    blocking findings (see
    `docs/release-security.md`; while a maintainer-approved advisory acceptance
    is unexpired, the release notes must name its IDs), review the diff since the
    last release for
    auth/token boundaries, least-privilege permissions, secret/log hygiene, and
    fail-closed lifecycle safety, verify `website/` builds pass
    `npm ci --ignore-scripts` and `npm audit --audit-level=moderate` when
    site files are included, and inspect release artifacts and notes for leaked
    secrets, private paths, or unintended files. Never waive or bypass a
    failed, skipped, or incomplete security audit.
  - **Skill and documentation review (release blocker):** read the changes since
    the last release against `src/oc_box/agent_skill.md` (the `oc-box-guide`
    skill), `.opencode/skills/`, `docs/`, `README.md`, `CONTRIBUTING.md`,
    `SECURITY.md`, `website/src`, `install.py` and `install.sh`, and fix what is
    stale or missing. Then run `python3 tools/check_release_review.py --record`,
    commit the record and check it with `python3 tools/check_release_review.py`
    before tagging. Any later change to code or documents needs a new review;
    never record one that was not done.
  - If CLI behavior changed, update `docs/cli.md` and regenerate committed
    manuals with `python3 tools/build_docs.py` (requires GNU `makeinfo`).
  - Run required source, package, native, and distro checks on the exact clean
    candidate. Do not add a merge or evidence commit between validation and
    tagging.
- **Preview, then publish within six hours:**
  - Dispatch `publish.yml` with `publish=false` on the exact commit, from any
    branch of `groopcd/oc-box`. Fast-forward and tag that same commit, then
    dispatch `publish=true`. A merge commit is a new commit and runs everything.
  - The publish run then skips `source`, `distros` and `codeql`; build,
    `pip-audit` and the plugin SDK audit still run. Its `prior_validation`
    summary must link the run it reused. Jobs skipped without that link, outside
    an already published release, are a release blocker.
  - Let the preview finish first: an unfinished run of the commit, or a rerun of
    the publish run, runs everything.
  - If `github_release` or `publish` reports an expired reuse, use **Re-run all
    jobs**, not **Re-run failed jobs**. Rules:
    `docs/release-security.md#reusing-validation-when-publishing`.
- **Draft-first immutable upload (mandatory):**
  - GitHub Immutable Releases are enabled on `groopcd/oc-box` and required by
    `.github/workflows/publish.yml`.
  - Always create the GitHub release as a **draft** first.
  - Upload exactly the four release assets (`wheel`, `sdist`, `SHA256SUMS`,
    `validated-identity.json`) to the draft before publishing. `publish.yml`
    refuses a draft with any other attachment.
  - **Then** publish the draft. Once published, GitHub locks the tag and assets;
    post-publish asset uploads or tag moves fail.
  - `publish.yml` run with `publish=true` on the release branch does both steps
    itself: create the draft with its notes, then start the workflow. Do not
    upload or publish by hand.
- **Trusted Publishing and verification:**
  - The Trusted Publishing workflow must bind and recheck source and exact
    artifacts, verify existing release assets by checksum before reuse, and
    transfer only validated wheel/sdist bytes. Never start a second upload.
  - After publication, anonymously download the public GitHub and PyPI files and
    compare SHA-256 digests against the approved assets.
  - Run `tools/check_package.py DISTDIR --with-vault --with-tui`, verify the
    isolated installed CLI's full identity and commit/count, and confirm tag,
    prerelease/final flag, and branch membership.
  - State provenance boundaries and any unfinished validation limitations
    honestly in release notes; never publish raw private evidence or credential
    material.

## References

- `CONTRIBUTING.md#release-gate-and-publication-checklist`
- `docs/update-channels.md`
- `docs/release-announcements.md`
