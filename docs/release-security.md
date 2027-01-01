# Security checks for stable and development releases

**Standing policy — mandatory pre-publication security audit:** Every
publication — GitHub Immutable Releases, PyPI packages, `oc-box.org` / GitHub
Pages site deployments, and external announcements — must pass a security audit
on the exact candidate before publishing (automated static/dependency gates,
focused diff/permission/secret-hygiene review, and artifact/content inspection).
A failed, skipped, stale, or incomplete audit blocks publication. The release's
Python and plugin SDK audits have one exception,
[an accepted advisory with no fix](#accepting-an-advisory-with-no-fix).

Both `master` (stable) and `devel` (prerelease) use the same policy:

| When | Checks and effect |
| --- | --- |
| Ordinary changes | Run focused local tests for the changed behavior. Existing GitHub push/PR CI remains available as feedback. Security scans and the full matrix are not required merge checks. GitHub secret scanning and push protection remain separate. |
| Weekly or on demand | Run **Scheduled security reports** from `master`. It snapshots both branch tips, records their exact commits, uploads CodeQL results to GitHub Code Scanning and summarizes Python dependency advisories. Findings are advisory. A failed or missing scan is unknown, not clean. Dependabot security alerts track the default branch; weekly Actions, Python (root and release tools), and website npm version-update PRs target both branches. Neither auto-merges. |
| Release candidate | From any branch of `groopcd/oc-box`, run **Build and publish Python package** with `publish=false` and no tag for the selected commit. Review the candidate SHA and all jobs before creating/publishing a GitHub release. If the branch advanced, publish only the reviewed commit, not the moving tip. With GitHub Immutable Releases, create the GitHub release as a **draft** targeting the reviewed tag and dispatch **Build and publish Python package** with `publish=true` and `release_tag=<tag>` from the matching channel branch: `build` produces deterministic wheel and sdist archives using `SOURCE_DATE_EPOCH` from the candidate commit timestamp while running strictly read-only (`contents: read`), and after all gates pass, `github_release` re-fetches the live draft, rechecks PyPI absence and channel-head/pagination eligibility, attaches the exact verified wheel, sdist, `validated-identity.json`, and `SHA256SUMS` to the draft, publishes it atomically, and checks the public updater catalogue before the OIDC-only `publish` job uploads to PyPI. Already-published releases (`on: release: types: [published]` or manual `publish=true` retries) skip `github_release` and run the published-release verification path unchanged. |

The [website changelog](https://oc-box.org/changelog/) refreshes after a stable
or development GitHub release is published. A release published directly on
GitHub triggers the changelog workflow; the package workflow also dispatches
it after verifying a release it published with `GITHUB_TOKEN`, since that
publication does not start a second release-event workflow. Both paths build
Pages from `master` and verify the triggering tag in the public immutable
release catalogue. A step of its own reads that catalogue with the run's
read-only token, because shared runners exhaust GitHub's anonymous rate limit,
and hands the notes to the site build as a file; the build, which runs the
site's dependencies, is given no token. The build embeds notes for both channels
and passes CodeQL and npm audit before deployment. An unavailable or unverified release fails
the refresh without replacing the current site; re-run the failed Pages build
once the release is public. Changelog refresh does not block the PyPI upload.

The release workflow runs the full per-branch source and package CI matrix
(including native smoke tests), the seven distro dependency checks, CodeQL
(Python, JavaScript/TypeScript and GitHub Actions), and `pip-audit` on the resolved
Python 3.13 release build and test environment. A publish run may take the
source, distro and CodeQL results from an earlier run of the same commit; see
[reusing validation](#reusing-validation-when-publishing).

The `pip-audit` gate includes build backend
requirements, publishing validation tools and the extras present in that branch's
`pyproject.toml`. Build uses that environment without resolving a second set of
build dependencies and exports `SOURCE_DATE_EPOCH` from the pinned candidate
commit timestamp so `src/_oc_box_build.py` emits deterministic `.whl` and
`.tar.gz` archives (normalized timestamps, permissions, ownership, sorted
members, and zeroed gzip header metadata). Package installation checks may
resolve independently; this
is not a lockfile for end-user installs. The regular source matrix still checks
Python 3.10. The scanner itself is installed into a separate environment from
`tools/release-audit-requirements.txt`, with pinned wheel hashes and no dependency
resolution. Review changes to this tooling lock before using it in a gate.
Optional card rendering uses a separate hash-pinned environment in
the LinkedIn workflow. Its dependency audit must pass before any rendering tests
or artwork generation run. Pillow is absent from both the package build and
the ordinary oc-box installation. Workflow top-level permissions stay
`contents: read` so scanners, test matrices, and the package build (`source`,
`distros`, `codeql`, and `build`) all run strictly read-only — no third-party
PyPI installation or `sudo` ever runs with `contents: write`. Because GitHub's
REST API hides draft releases from `contents: read` tokens, only the stdlib-only
`publication_status` job and the `github_release` job use `contents: write`
without PyPI OIDC (`id-token: write`); `publication_status` passes a minimal,
body-stripped `draft-release-metadata` artifact to `build`, while
`github_release` re-fetches
the live draft, re-verifies PyPI absence and channel-head/pagination eligibility
before attaching assets or flipping `draft=false`. It refuses draft attachments
outside the checked bundle, confirms the complete live inventory and every
attachment's digest just before publication, and polls the public updater
catalogue (up to five attempts) after publication. `publish` receives `contents: read` and `id-token: write` (no `contents: write`). It checks out no repository content and runs no repository code; its checks are inline in the workflow. The upload job rechecks bundle entry
types, candidate identity, release tag, and checksums and receives only the
validated distributions. Both `github_release` and `publish`
anonymously recheck the live public tag immediately before mutating GitHub or
uploading to PyPI, including annotated tag peeling. GitHub Immutable Releases
lock the tag and assets once published; pre-publication tag checks narrow but
cannot eliminate races with an administrator moving a mutable tag before
publication. GitHub also does not make publication conditional on the asset
inventory observed before the request.

**Release policy:** CodeQL high and critical findings (security score at least
7.0), findings without a trusted score, and any unresolved Python or plugin SDK
advisory block the release workflow. Dependency advisories are not filtered by
severity. Failed, skipped, or invalid scans also block. Lower scored source
findings remain visible for review. There is no flag to bypass a failed gate.
Fix or upgrade and rerun on the new commit; only
[an advisory with no fix](#accepting-an-advisory-with-no-fix) can be accepted
instead. For source finding details use the
scheduled Code Scanning results; the release jobs themselves do not upload SARIF
under a tag. In the draft-first immutable release flow, creating the draft tag
and notes is a maintainer action, while asset attachment, draft publication, and
PyPI upload are all technically gated; for already-published releases, GitHub
publication remains procedural while PyPI upload is gated.
For a manual `publish=true` dispatch (draft or published retry), select the
matching channel branch and the existing release tag. Exactly one release must
match the tag (duplicate draft/published records fail closed), and a draft whose
version already exists on PyPI is refused. The tag must identify the commit that
triggered the run, not select different code to execute. If the channel has moved
on, rerun the original release event instead of dispatching from a different
commit. These gates apply to candidates containing this policy, not to historical
tags.

An existing PyPI publication only bypasses rebuilding if both files match the
immutable GitHub release's wheel and sdist by size and SHA-256. For historical
releases lacking either attachment, compare the packages against independent
release evidence manually; the automatic verifier cannot confirm them.

Scheduled CodeQL analysis treats the branch snapshot as data; a separate
read-only job parses the SARIF using the event checkout. The Python audit
reads the snapshotted manifest without running the other branch's scripts.
A separate upload job handles the SARIF with `security-events: write`; it uses
the matching source only for file fingerprints and does not execute it.

## Accepting an advisory with no fix

The Python package gate (`pip-audit`) and the plugin SDK audit (`npm audit`)
block every advisory they report. The one exception is an expiring entry in the
`"release"` list of `ACCEPTED_ADVISORIES` in `tools/check_security_scan.py`,
which is normally empty.

**Only the maintainer approves an entry.** An agent that meets a blocking
advisory reports it and asks. It never adds, extends or edits an entry on its
own, even when publishing is pre-authorized. This is a rule for people and
agents: the code cannot tell who wrote an entry. No tool or workflow adds one.

```python
"release": (
    {
        "ecosystem": "npm",  # or "python"
        "package": "example-package",
        "version": "1.2.3",  # the installed version
        "ids": frozenset(("GHSA-xxxx-xxxx-xxxx",)),
        "approved": date(2027, 1, 4),  # the maintainer's approval, UTC
        "until": date(2027, 1, 17),  # last day; 14 days counting both ends
        "reason": "Why shipping with it is acceptable, on one line.",
    },
),
```

An entry applies only when all of this holds:

- The ecosystem, package, installed version and advisory ID match exactly. For
  Python, `ids` lists the ID and every alias that `pip-audit` reports with it.
  For npm it is the GHSA ID from the advisory URL. A second installed version
  needs its own entry.
- Today (UTC) is not before `approved` or after `until`.
- For Python, all of these find no fix:
  - `pip-audit` lists no `fix_versions`. This alone proves nothing: when it
    merges aliases it can keep a record without them.
  - PyPI's advisory records for the installed release that share an ID or alias,
    directly or through another record, list no `fixed_in`.
  - OSV's records for the package that are linked the same way have no `fixed`
    event, fix commits included.
  - Those records have no field that may bound the affected range. GitHub writes
    `last_known_affected_version_range` for "below X" when it lists no patched
    release, and leaves the range open. Any field not known to be harmless
    refuses.
  - PyPI lists files for the installed release. Each of those OSV records lists
    that release as affected, and also every newer release that has files on
    PyPI, pre-releases and yanked ones included. There is at least one such
    record.
- For npm, the registry gives the advisory's ranges across every published
  version of the package, and no published version outside all of them is newer
  than an affected one. That includes pre-releases and backports in older lines.
  npm's `fixAvailable` is not used.

A failed lookup, an unreadable version, an unexpected range or an incomplete
report leaves the advisory blocking. These checks read public advisory data: a
fix that no record mentions, in a release the records still call affected, is
not detected.

Every entry needs all seven fields. One malformed entry, including more than 14
days, an approval date in the future or an empty reason, fails the `candidate`
job and the Python gate, and no npm finding is accepted while it is there. Every
other advisory blocks as before. Applied entries are printed in the build job
summary and in the plugin SDK audit log.

Committing an entry changes the candidate commit, so no earlier validation is
reused for it. **The release notes must name every ID of every unexpired
entry**, outside HTML comments. The `candidate` job lists those IDs and the
earliest `until` once, before any audit. Before `github_release` attaches assets
and publishes a draft, and again before `publish` uploads to PyPI, an inline step
refuses if the list is missing, if that `until` has passed, or if the live notes
do not name every ID. A release published by hand on GitHub is checked only
before the PyPI upload. Remove an entry once a fix is released.

**Publish before `until`.** Once the entry has expired, **Re-run all jobs** audits
again without it and fails while the advisory is still reported. The entry cannot
be changed for the same candidate, so a release that is already public then
cannot reach PyPI: cut a new version.

This does not cover CodeQL, the website's `npm audit` or the scheduled reports,
which list accepted advisories like any other. The card renderer's own
acceptance is separate and still relies on `pip-audit`'s `fix_versions`.

## Reusing validation when publishing

The `publish=false` run and the `publish=true` run after it normally cover the
same commit. The publish run therefore skips `source`, `distros` and `codeql`
when its `prior_validation` job (`tools/check_prior_validation.py`, `contents`
and `actions` read only) finds that they already passed. It reads the runs of
`publish.yml` in `groopcd/oc-box` for exactly the candidate commit, the most
recently started attempt first, leaving out itself and runs where all three were
skipped (they reused a result or stopped earlier). The first one left decides,
and is reused only if:

- it is a `workflow_dispatch` run whose source is this repository, not a fork.
  Any branch counts, because the commit fixes both the workflow and the source;
- it completed successfully, all three job groups are there, and every one of
  their jobs succeeded in its latest attempt;
- it was created at most six hours ago. Rerunning it does not move that time.

Everything else runs every job: no such run, a run or rerun started later whose
validation failed, any other unfinished `publish.yml` run of the commit (so let
the preview finish before publishing), an incomplete listing or any API error.
Neither `release` events nor reruns of the publish run look for one. To validate
again, run `publish=false` again. This is the only skipped job that does not
block publication: the same checks of the same commit passed, and the publish
run verified it.

The publish run still builds and checks the artifacts and runs the `pip-audit`
gate. When it reuses, `sdk_audit` also repeats the plugin SDK `npm audit` from
the skipped source jobs, because advisories appear over time; a new audit in
`ci.yml`, `distros.yml` or `security-codeql.yml` must be repeated the same way.
The website's `npm audit` stays in the Pages build.

A reuse expires six hours after the earlier run was created. `github_release` and
`publish` check this before anything else, since **Re-run failed jobs** keeps the
earlier decision. After it expires use **Re-run all jobs**, which never reuses
and runs every job, including for a release already published on GitHub but not
yet on PyPI.

## Reading OWASP coverage

Review the job summaries by commit, tool, language/environment and result. Track
new vs. existing open findings and their age in GitHub's security views. Use
advisory aliases to reconcile duplicate Dependabot and `pip-audit` reports for the
same package. The summary maps a small set of CodeQL CWEs to relevant **OWASP
Top 10:2025** categories and places Python advisories under **A03: Software
Supply Chain Failures**. Unmapped findings are still counted and enforced by
severity. These categories describe findings, not an OWASP compliance score
or ASVS attestation.

For control verification, use [the security boundary](../SECURITY.md) and the
[test layers](testing.md#layers): browser and workspace authorization, guarded
host-file access, vault/backup crypto, and release integrity each need their own
behavioral evidence. Keep external host acceptance separate from offline CI.
The seven-distro job tests installation, **not** OS/image CVEs. Website builds
in `.github/workflows/docs-pages.yml` separately enforce
`npm ci --ignore-scripts` and `npm audit --audit-level=moderate` before
deploying to `https://oc-box.org/`. Actual container image/OS CVE scanning,
SBOMs, and dependency-license policing are outside this initial package gate.
Dependabot does not infer arbitrary install commands in workflows.

To reproduce the Python scan locally with Python 3.13:

```sh
work=$(mktemp -d)
python3.13 -m venv "$work/build"
python3.13 tools/release_python_deps.py > "$work/requirements.txt"
"$work/build/bin/python" -m pip install --only-binary=:all: --upgrade -r "$work/requirements.txt"
bash tools/audit_release_python.sh "$work/build" "$(git rev-parse HEAD)"
```

Add `--gate` to enforce the release policy. Use a clean checkout for an
exact-commit result; this command does not start any container or publish.
