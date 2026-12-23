# Optional LinkedIn release announcements

The release publisher can send public release copy and a locally rendered
1200×630 PNG to a **personal LinkedIn profile**, through Buffer. The same
integration supports stable final releases and experimental devel `.dev0`
prereleases, without merging devel product code into stable.

**Publishing a release runs no LinkedIn step by default.** It runs only when the
release owner selects `run_linkedin` for that publication. Stable publication then
posts, but only if posting is also enabled. **Devel publication only generates a
preview, never a post**, even then. Publish software first, show the complete
preview text and card to the release owner, and obtain explicit approval before
dispatching a devel announcement with the reviewed content hashes.

**Disabled by default.** Storing a key alone does not enable posting. This is
release-owner automation, not an installed oc-box feature, and needs no provider
key, LinkedIn developer app, paid image service or additional runtime dependency.
Buffer Free currently includes one API key and API access within its quotas;
service plans and limits can change.

## One-time setup

1. Connect the intended **personal LinkedIn profile** in Buffer.
2. In [Buffer Settings → API](https://publish.buffer.com/settings/api), choose
   **Personal Access → New Key**. Grant only `accountRead`, `postsRead` and
   `postsWrite`. A one-year expiry reduces renewal work; renew before expiry.
3. Store the key as repository **Actions secret** `BUFFER_API_KEY`.
   Never commit it, put it in a command argument, paste it into an issue/chat or
   include it in a screenshot. There is no need to create a Buffer App Client.
4. Once this workflow is integrated, open **Actions → LinkedIn release
   announcement → Run workflow**, select `master`, choose **channels**, and leave
   the release tag/post ID blank. This action is skipped on other branches.
   This action only queries Buffer. It prints LinkedIn **profile** IDs, public
   names and connection/queue availability; it creates no posts or GitHub assets.
   Repository Actions logs are visible to readers of this public repository.
5. In **Settings → Secrets and variables → Actions → Variables**, add:

   | Repository variable | Value |
   | --- | --- |
   | `BUFFER_LINKEDIN_CHANNEL_ID` | The exact profile `id` from step 4, not a LinkedIn URL or Buffer organization ID |
   | `LINKEDIN_ANNOUNCEMENTS` | Keep `false`. Set to `true` only while making a requested post, then set it back; devel publication still only previews |

   Check the display name and that the profile is connected, unlocked and its
   queue unpaused. A different profile or Page is never selected automatically.
   The channel ID is not a credential; the API key must remain a secret.

Manual Actions workflows generally need to exist on the repository's default
branch before they are available for dispatch. Installing this feature on a
feature branch alone does not activate either release channel. Apply the narrow
workflow/tool/documentation change to both channel lines as approved, preserving
their different build extras and runtime source. Do not rewrite published tags
or merge devel runtime into master just to enable announcements.

Buffer keys expire, and LinkedIn connections can occasionally need reconnecting.
The Free plan's single-key limit means replacing a key can invalidate its old
value; update the GitHub secret immediately. To disable posting, remove or set
`LINKEDIN_ANNOUNCEMENTS` to `false`; revoke the key in Buffer if compromised.

## Feature summary and image

The card uses at most three short bullets, preferring these release-note headings:

1. `## LinkedIn highlights` — optional announcement-specific wording.
2. `## Highlights`
3. `## What's new`

For example:

```markdown
## Highlights
- Faster workspace startup with retained dependency caches.
- Clearer session-history recovery notices.
- Safer encrypted backup inspection.
```

Continuation lines are folded, Markdown formatting is removed, and each card
highlight is bounded to 350 characters. Code fences are ignored. Missing
highlights refuse the announcement rather than inventing features or summarizing
unrelated commits. Without a full-copy block, the post retains the existing
three-bullet template and 2,800-character bound.

### Complete first-post copy

For an introduction and a comprehensive feature list, put the **complete public
post** between these exact, standalone release-body markers. Keep the three card
highlights in their own section. For example, with a synthetic release identity:

```markdown
## LinkedIn highlights
- Manage private workspaces from the terminal.
- Browse sessions and inspect workspace state.
- Review encrypted backup operations.

## LinkedIn post
<!-- linkedin-post:start -->
oc-box 1.7.250.dev0 · development preview — experimental

oc-box runs OpenCode in private rootless-Podman workspaces on Linux.

New in this development preview:
• First feature, with its precise experimental scope.
• Second feature.
• Third feature.
• Fourth feature: full-copy bullets are not dropped or truncated.

This is a development prerelease, not a stable recommendation.

Release notes: https://github.com/groopcd/oc-box/releases/tag/v1.7.250.dev0

#OpenSource #Linux #DeveloperTools
<!-- linkedin-post:end -->
```

Replace the example features and version with verified release information.
The first line must be exactly `oc-box VERSION · development preview — experimental`
for devel, or `oc-box VERSION · stable release` for stable. The canonical
`Release notes: https://github.com/groopcd/oc-box/releases/tag/TAG` line is required;
devel also requires the exact warning line shown above.

Full copy is plain text, not Markdown to render: punctuation, paragraphs and
every bullet are retained. Nothing is appended after approval. Only marker
framing line breaks are removed and CRLF becomes LF. Empty, duplicate or malformed
blocks and hidden/control characters (including tabs and zero-width/bidi
controls) are refused. Full copy is limited to **3,000 UTF-16 code units**,
including heading, whitespace, URL and hashtags; supplementary characters such
as many emoji count as two. It is never silently shortened. The fallback
template must also fit that UTF-16 bound.

The branded card contains the release version, selected channel, key features
and drawn workspace/pipeline artwork. Devel text and cards explicitly say
experimental; they do not present incomplete acceptance as a stable recommendation.
No generative AI service is involved. Rendering uses the separate
`tools/release-artwork-requirements.lock` in a throwaway Actions virtual
environment. Both preview and announcement require the artwork dependency audit
and rendering tests to pass. Package publication has its own independent build
environment and audit.

To use the existing README TUI screenshot **unchanged** instead of the generic
card, add this exact standalone line to the release body:

```markdown
<!-- linkedin-image:readme-tui -->
```

Preview and announcement then copy the tagged source's
`docs/assets/readme-hero.png` to the image artifact. The image is the real
Textual compositor with synthetic read-only data, not a live-host screenshot
or acceptance result; keep that visible caption. The selected file must be a
bounded regular PNG, not a symlink. Unknown, malformed or repeated selectors
refuse; arbitrary file paths and remote image URLs are not accepted. The same
exact-image approval hashes and durable claim/receipt checks still apply.
Without a selector, generic card behavior is unchanged.

The text includes the immutable release URL. The PNG is committed to the
dedicated orphan `linkedin-announcements` branch (under `announcements/<tag>/`)
and passed to Buffer as its commit-pinned public `raw.githubusercontent.com` URL
because Buffer fetches images from a public URL and GitHub Immutable Releases do
not allow post-publication asset uploads. Keep that branch intact while Buffer
delivers the post and permanently for duplicate protection. Public release
text/artwork and posting metadata go to GitHub, Buffer and LinkedIn; no private
host reports or credentials belong in the highlights.

Choose **preview** with a published release tag to download a `linkedin-preview`
artifact containing exact UTF-8/LF `linkedin-post.txt` (no extra trailing newline),
`linkedin-card.png`, and public `linkedin-approval.json`. The manifest identifies
the release/tag/commit and contains `text_sha256`, `image_sha256`, and the UTF-16
length. The hashes cover the actual post text and PNG bytes. Preview does not
call Buffer, write to the `linkedin-announcements` branch, upload release assets
or create a post. The chosen tag must contain the integration; old tags
are not modified to add it. Preview needs a published GitHub release but not a
published PyPI version; it is not acceptance or permission to publish software.

## Publication hook and verification

The `linkedin` job runs only after the actual PyPI `publish` job succeeds
**and** the build's existing `publish_validated` output is true, **and** the
publication was dispatched with `run_linkedin` selected. That input is off by
default. A `release` event has no inputs, so publishing a release from the GitHub
website never runs the job. A selected job passes action **preview** for validated
`.dev0` tags. This needs no Buffer key and works even when the posting enable
variable is false. Stable releases pass **announce**, and only when
`LINKEDIN_ANNOUNCEMENTS` is exactly `true`. Build-only dispatches, push/PR checks
and failed/skipped publication do not post. Both paths use the validated
immutable release tag, not moving branch HEAD.

To force the LinkedIn job off for one release (including its devel preview) even
when `run_linkedin` is selected, put the exact standalone line `<!-- linkedin:skip -->` in the release body
**before publishing**. The earlier stable marker `<!-- oc-box: skip-linkedin -->`
is also honored. Manual existing-release `publish=true` `workflow_dispatch` runs
honor these release-body markers and also accept the explicit **skip_linkedin**
input (default `false`); `release` events never run the job at all. Neither
opt-out changes PyPI publication or the separate manual announcement approval
requirements. Do not repeat a PyPI upload to change announcement behavior.

The job is also skipped, even with `run_linkedin` selected, when the GitHub
release was already published before the dispatch, for example when retrying a
failed PyPI upload: GitHub skips jobs that depend on a skipped `github_release`
job. Use the manual **preview** and **announce** steps below instead.

The reusable workflow's `workflow_call` interface requires `action`, which has no
default, and `release_tag`. It does not interpret a blank action as permission to
announce. Stable publication calls do not need hashes.

Announce and reconcile first run a read-only `artwork` job. It checks out the
release tag and runs that tag's card renderer and rendering tests, with no Buffer
key and before any approval check. Only then does the `announcement` job, which
can write to the repository and receives the key, start. For **every devel
announce dispatch**, that job requires both lowercase 64-hex approval digests
**before its checkout**, not merely when the selected tool eventually runs.

Before exposing the Buffer key or executing selected devel release code in the
`announcement` job, an isolated inline Python preflight checks the exact tag
commit and its
`tools/announce_release.py` Git blob. The checked-out tool must match that blob
byte-for-byte and declare the single literal
`DEVEL_ANNOUNCEMENT_APPROVAL_POLICY = 1`, parsed with AST without importing or
executing the tool. Missing, duplicate, computed, unknown-version or nonliteral
markers refuse both devel announcement and reconciliation. This uses the
checkout's canonical Git objects, not another Buffer request. A historical
pre-fence tool is refused **even when valid-looking hashes are supplied**.

This is a supported-tool capability/provenance check, not a defense against a
malicious repository owner falsifying the policy declaration. **Old workflow
versions are not retroactively secured**: use the reviewed fenced workflow ref
and freeze that workflow together with the new release/tool. Do not select an
old workflow ref to bypass a refusal. Historical devel tags without this policy
marker cannot be announced or reconciled through the new workflow; do not
rewrite those tags or delete their claims to work around that boundary.

### Approval and manual announcement

1. Finish software publication and the separate package-asset/public-download
   audit. Do not retry PyPI upload just to obtain a social preview.
2. Download `linkedin-preview`, or manually dispatch **preview** with the
   published release tag. Show the **entire text and actual PNG** to the owner.
   Also verify the intended personal profile separately using **channels** and
   the configured `BUFFER_LINKEDIN_CHANNEL_ID`; preview never contacts Buffer.
3. After explicit approval, set `LINKEDIN_ANNOUNCEMENTS` to `true`, dispatch
   **announce** with the same tag and both digests from the reviewed
   `linkedin-approval.json`, and set the variable back to `false` when done:

   ```sh
   gh workflow run linkedin.yml --repo groopcd/oc-box --ref devel \
     -f action=announce -f release_tag="$TAG" \
     -f expected_text_sha256="$REVIEWED_TEXT_SHA256" \
     -f expected_image_sha256="$REVIEWED_IMAGE_SHA256"
   ```

   Use the release owner's authorized GitHub authentication. These are public
   lowercase 64-hex SHA-256 digests, not tokens. Never put the Buffer key in argv.

Every devel **announce dispatch** requires both hashes; the CLI independently
requires them before a new devel post. Stable announcements may supply both for
the same protection but retain backward-compatible no-hash automation.
The CLI equivalents are `--expected-text-sha256` and
`--expected-image-sha256`. Regenerated content must match **before any card,
claim, receipt or Buffer post is created**. Mutable release-note changes, card
highlight changes, and renderer/font differences that change image bytes refuse
the announcement. Generate a new preview and obtain new approval; do not simply
copy new hashes into the dispatch without showing the changed preview.

The digests are a content-consistency fence, not proof of human consent: the
release operator is responsible for obtaining approval and confirming the target.
Digest fields are for **announce** only, not discovery, preview or reconciliation.

Before creating a post, the bridge:

- Reuses the existing clean/full-history tag, channel and lineage validator.
- Fetches the canonical published release and checks its metadata.
- Downloads the public PyPI wheel/sdist anonymously, verifies sizes/digests and
  their embedded exact source identity without importing downloaded code.
- Validates the selected connected LinkedIn profile.
- Records the generated card on the `linkedin-announcements` branch (reusing an
  existing matching card when already present) and checks its public bytes via
  its commit-pinned `raw.githubusercontent.com` URL before asking Buffer to
  fetch it.

This hook is **after PyPI upload**, not a claim that the separate release-owner
checklist's package-asset attachment and final public-download audit have been
completed. It does not relax software acceptance or publication approval.
An announcement failure is a separate job failure; it cannot roll back a
published package. Retry the announcement workflow, **not the PyPI upload**.

The requested Buffer mode is automatic `shareNow`, not a manual notification or
queue slot. A successful response means **submitted to Buffer**, not necessarily
already visible on LinkedIn. The output records the observed Buffer status.
Check delivery/errors in Buffer; disconnected profiles or later network failures
can prevent delivery after submission.

## Durable duplicate protection and recovery

Each release/profile/channel records `linkedin-…-claim.json`,
`linkedin-…-receipt.json`, and the card PNG on the dedicated orphan branch
`linkedin-announcements` under `announcements/<tag>/`. Because nothing is
uploaded to the GitHub Release itself, GitHub Immutable Releases remain
untouched. Writes use GitHub's create-only Contents API without a `sha` field,
so duplicate paths fail atomically with HTTP 422 and existing records are never
overwritten.

Reads remain backwards-compatible with historical mutable releases that stored
`linkedin-…-claim.json`, `linkedin-…-receipt.json`, or card PNGs as GitHub
Release assets: both locations are checked for claims and receipts, and if both
exist for the same name they must match or the bridge fails closed
(`conflicting-record`), preventing double-posts on older releases.

Record bindings include the repository, release ID, tag, commit, channel and
SHA-256 of the Buffer profile ID. Records contain text/image hashes and, after
success, the Buffer post ID/status—not the API key or full account ID. They are
public metadata and deliberately survive Actions artifact/cache expiry. **Do not
delete or rewrite the `linkedin-announcements` branch or historical release
assets during housekeeping.**

The claim is recorded **before** the only `createPost` request. Duplicate record
paths fail atomically. A receipt makes later attempts skip; an existing claim
without a receipt stops with `pending-claim-reconcile-in-buffer`. Network errors,
GraphQL errors, uncertain acknowledgements and lost receipts never trigger an
automatic second post.

If Buffer contains the matching post but the receipt was lost:

1. Inspect Buffer yourself and find its post ID; do not confuse it with the
   LinkedIn URL or release ID.
2. Set `LINKEDIN_ANNOUNCEMENTS` to `true`, dispatch **reconcile** with the same
   release tag and that Buffer post ID, and set the variable back to `false` when
   the run finishes. While it is `false` the run skips every job without an error.
3. The bridge only **reads** the existing Buffer post, verifies its ID, profile,
   exact text hash and scheduled/sending/sent status, then writes the missing
   GitHub receipt. It never creates or republishes a Buffer post.

If no matching post is found, the claim remains blocked. Do not delete the claim
or blindly rerun publication; investigate the uncertain outcome explicitly.
This intentionally favors avoiding duplicates over automatic retries. Changing
release notes after a submission does not edit the existing post, and changing
the selected profile creates a different destination binding.

An announcement that failed before any claim may be retried with **announce**
and the same published release tag and approved digests. The enable variable,
public PyPI identity verification and profile checks still apply; a manual action
cannot bypass them. Existing receipts still skip without creating anything.
**Reconcile** needs no new approval hashes: it validates the existing claim/post,
never creates a new Buffer post, and can only write the missing GitHub receipt.

## Credentials and checks

Only the announcement job has `contents: write`, to record the public card and
create-only claim/receipt files on the `linkedin-announcements` orphan branch
without modifying release tags or immutable release assets. It has no PyPI OIDC
permission. Discovery/preview jobs have `contents: read`; preview receives no
Buffer key. Authenticated API requests
refuse redirects; anonymous downloads have bounded allowlisted HTTPS origins
and no ambient proxy credentials. Raw API errors, signed URLs and credentials
are never logged. Mutations are not retried.

Offline checks:

```sh
python3 -B -m unittest discover -s tests -p 'test_release_*.py' -v
```

Run the rendering tests in the audited artwork environment with Python 3.13 on
Linux:

```sh
work=$(mktemp -d)
bash tools/check_release_artwork.sh "$work/renderer"
```

These checks cover rendering, both channel summaries, full-copy/UTF-16 bounds,
exact review hashes, workflow routing and pre-checkout approval, historical-tool
refusals and canonical selected-source verification, public package verification,
fixed-origin requests, disabled posting, expected refusals, durable claims,
reruns and uncertain-outcome reconciliation using synthetic mocked services.
They do not certify a live Buffer connection or LinkedIn delivery. No live
posting test is required or performed just to install this integration.

API references: [Buffer image posts](https://developers.buffer.com/examples/create-image-post.md),
[scheduling](https://developers.buffer.com/guides/posts-and-scheduling.md),
[key setup](https://support.buffer.com/en-us/articles/how-to-create-your-buffer-api-key-ShIgYVwM6j).
