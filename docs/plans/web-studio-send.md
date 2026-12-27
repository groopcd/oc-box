# Studio text Send foundation

This slice added no browser route, button, composer, named-HTTPS integration or
automatic send. `web_studio_send` holds the host-internal checks for one
explicitly authorized user action on the existing private workspace owner.
Native OpenCode Home and the normal native controls are unchanged.

`oc-box web` runs these checks from its manager page. In its attached mode it
skips the child, location-switch, staged-revert, directory, active-state and
empty-inbox checks below. The one-use `StudioSend` operation that ran them over
its own managed relay has been removed.

## Audited native operation

The official [V2 API reference](https://opencode.ai/docs/api) and the
unmodified **2.4.1** server's `/openapi.json` describe `session.prompt`:
`POST /api/session/{sessionID}/prompt` durably admits one input and requests
agent execution unless `resume` is false. The production request has exactly
three fields: nonblank `text`, `delivery: "queue"`, and `resume: true`. The
native server assigns the message ID. The adapter verifies the bounded
`200` `Session.Inbox.User` acknowledgment, exact session and text, `user` type,
`queue` delivery, native message ID and timestamp.

- **Refused:** this operation did not attempt the native POST.
- **Queued:** a matching acknowledgment was verified while the authorized
  selection and owner were still current, with confirmed transport cleanup.
  Execution was requested, not observed; this does not prove a running or
  completed turn, a reply, successful model resolution or permission approval.
- **Unconfirmed:** the write was attempted but queue admission could not be
  confirmed. The input may be queued or executing. Do not retry automatically.
  Inspect the exact conversation in native OpenCode before manually trying again.

The adapter checks the private server's exact version and loopback origin,
native default project, registered in-container directory, project ID,
session ID and subpath. It refuses child, fork, archived, observed staged
revert and recorded location-switch cases, even if a moved session came
back. Before the final scope check, the selected session must not appear
active and its native inbox must be empty. These observations are not proof
that there are no jobs, shell activity or pending forms. Native 2.4.1 offers
no conditional prompt POST; a concurrent native move, staged revert or
execution change between checks and admission remains possible. An observed
staged revert is refused rather than implicitly committed. This is a gate
for any future serving review, not a race-free mutation claim.

The body is capped at 8 KiB and text at 4 KiB UTF-8. Existing native rules,
agents, models, mandatory permissions and forms remain authoritative; this
operation does not set or bypass them. Explicit agent/model selection,
steering, attachments, commands, forms, permission replies, interruption,
execution tracking and streaming are out of scope. Use native OpenCode to
inspect a turn or respond to a prompt. There is no transcript refresh, host
database inspection, config reload, terminal action or vault access.

## Trusted integration contract

Authenticate and authorize the browser, workspace and explicit Send gesture
before constructing `SendScope`. Bind one opaque browser session handle, the
verified owner generation, immutable container ID and private endpoint/project,
plus the exact selected session and selection generation. Never construct these
from request fields, a catalog, an ID guessed from the owner, or a stale browser
report.

The named pairing/owner profile is pinned separately. `SendScope` accepts any
canonical stable 2.x release; that is not a reason to widen that profile.

## Verification

```sh
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_web_studio_send.py -v
python3 -B tests/smoke_web_studio_send_v2.py --opencode /path/to/opencode-2.4.1
```

The native smoke uses a fresh synthetic 2.4.1 private service. It runs the
preflight, request body and acknowledgment checks against it and posts a
test-only `resume: false` body. It verifies the native schema and inbox
acknowledgment with no foreground work or inference. Separate tests verify the
exact production `resume: true` body, refusals and reply framing; they do not
exercise execution, policy enforcement during real model calls, browser
admission, HTTPS or live Podman.
