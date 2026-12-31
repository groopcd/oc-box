# Studio: stock 2.4.1 plain-text Send

> Removed: Studio no longer contains this code. Kept as a record of the wire contract.

The digest-pinned 2.4.1 executable
(`ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152`)
contains `dropzone-B3eq3GUn.js` (composer and plain-text Send), `solid-CXP1Pa9f.js`
(session sequencing), `session-message-Df9soIsu.js` (browser message ID), and
`promise-BNJNLAvU.js` (generated HTTP client). The retained 2.4.1 OpenAPI
agrees that Send is `POST /api/session/<id>/prompt`, without query parameters,
with an `application/json` body and a `200 {"data": ...}` inbox admission.
The plain composer sends a browser-generated `id`, `text`, `delivery`
(`steer` or `queue`), empty `files`/`agents`/`skills`, and `metadata` containing
`displayText`, empty `comments`/`attachments`, `agent`, and `model`
(`modelID`, `providerID`, optional `variant`). It omits `resume`.

The separate internal `OriginalPairTransport.bind(..., stock_session=<id>,
stock_send=True)` opt-in, which `oc-box web --send-only` turns on, requires the
original selected-root mount and connected event stream. It admits only this
request on the original native role with the exact Origin, original issued
cookie, registered worker, and current owner. It accepts a bounded plain-text
subset and sends the original validated body unchanged, with fixed headers and
no owner credential. The same worker makes fresh counted `/api/info` and root
detail checks. The root must still be unarchived, in the original project and
directory, without a staged revert; a steer also requires the stock selection
to match the already-current native agent and model. This is a preflight check,
not a native atomic precondition. Native state may change after the check.

The 16 message IDs are non-evicting for that original launch, with one Send
in flight. Stock tries the same ID again after an error; this does not
repeat the mutation. The exact native reply is released only after a bounded
matching inbox acknowledgement, credential-exclusion check and exact OGD v3
retirement. This is proof of admission, not model completion or an enduring
timeline entry. A failed acknowledgement after possible dispatch fences
further sends and, if the original worker is still admissible, returns a
fixed relay-labelled `409` that the stock SDK can display. Loss of the
worker/owner or a failed browser write may mean no response; that does not
mean Send was prevented. There is no replay, fallback or target switch.

The isolated regression joins the existing original-owner and real local
OGD v3 pipe fixtures to synthetic HTTP. It does not activate a launcher
route or establish that a real stock browser reaches the composer. The
separate [stock composer context](studio-manager-stock-composer.md) opt-in
handles projected provider/model/agent catalogs and checked same-session
agent/model setters. `POST .../revert/commit` for staged reverts and
attachment, command, inbox edit/cancel, form and permission flows are
still closed. There is no new timeline refresh or event recovery policy
in the Send lane.
