# Studio Chat: transcript check after Send

> **Changed:** `--send-only` no longer has the Original OpenCode view.

This applies to `--send-only`, where Chat sits beside the Original OpenCode
view. The full live Studio instead keeps refreshing the transcript itself.

After an explicit Chat **Send** returns the existing authenticated `queued`
receipt, Chat schedules one snapshot from the original native root. It uses
the same document-bound, signed, read-only action as **Refresh transcript**.
The check starts after 750 ms, shares the existing one-in-flight Chat action
limit, and expires six seconds after scheduling. It does not send text,
authenticate a new document, open the Original OpenCode view, or start a
provider or execution.

The browser receipt contains only the status, not the native ID of the queued
input. The transcript projects message IDs, roles and display text, but no
turn attribution or terminal state. An unchanged transcript, new assistant
text, and even text matching the submitted prompt cannot establish what this
Send did. Chat therefore stops after one snapshot, never infers completion,
and points to **Refresh transcript** for later checks. A failed or invalid
snapshot does not replace the last verified transcript. A refusal or
unconfirmed Send schedules no check.

The check belongs to the original document, root, selection generation and
visible Chat view. Hiding the document, switching away, or observing parent
navigation cancels it; returning does not restart it. An explicit refresh or
new Chat action before the check starts takes precedence. The existing host
route continues to validate the owner, expiry and revocation through response
delivery. An unavailable route ends the check without retry; the browser
does not infer why it became unavailable. Manual refresh still uses the
same explicit control and serialization. Neither kind of read edits either
view's draft or clears the uncertain-Send fence.

The focused DOM cases use a synthetic transport. They do not establish
native completion evidence, browser or host acceptance, or provider behavior.
