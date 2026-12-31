# Studio: stock OpenCode 2.4.1 composer context

> Removed: Studio no longer contains this code. Kept as a record of the wire contract.

The pinned executable and generated SDK identified in
[stock Send](studio-manager-stock-send.md) use the already-reviewed scoped
`GET /api/location` to obtain the directory, then make the following exact
composer requests. `solid-CXP1Pa9f.js` supplies `{location: {directory}}`;
`promise-BNJNLAvU.js` serializes it as `URLSearchParams`. There is no `types`
parameter on the model request.

| Method and target | Body |
|---|---|
| `GET /api/provider?location%5Bdirectory%5D=<pinned directory>` | None |
| `GET /api/model?location%5Bdirectory%5D=<pinned directory>` | None |
| `GET /api/agent?location%5Bdirectory%5D=<pinned directory>` | None |
| `POST /api/session/<selected-root>/agent` | `{"agent":"…"}` |
| `POST /api/session/<selected-root>/model` | `{"model":{"id":"…","providerID":"…","variant":"…"}}`; variant is optional |

`OriginalPairTransport.bind(..., stock_session=<id>, stock_composer=True)`
opts in independently of `stock_send`. It requires the checked stock entry
and original connected stream, same native role, exact issued cookie,
fresh owner/native identity and counted OGD v3 retirement. Setters also
require exact native Origin. Catalogs remain directory-scoped, allow two
uses per path in the original launch, and return no redirect or continuation.
The response preserves the `{location, data}` shape consumed by `Md` and
`Nd` in `current-DcmQlL4X.js`, but is an explicit projection. Provider/model
headers, request bodies, TLS/settings, agent system instructions, and
permission rules do not go to the browser. The empty compatibility fields
on the agent rows do not represent the workspace's actual permissions.
Those are enforced natively. Display labels are normal workspace metadata;
the projection is not a general redactor for secrets deliberately put in labels.

Setters accept only an advertised visible primary/all agent or an advertised
enabled, non-deprecated chat model on an available provider; an explicit
variant must be advertised for that model. Admission uses fresh checked
catalogs and the same original unarchived root and directory, with no staged
revert. The response is the exact native `204` only after a checked readback
of the same selection and verified retirement of all exchanges. This is not
a native atomic comparison: another native client can change session state
after the checks. The launch permits twelve setter attempts and serializes
them with Send. A possibly dispatched but unverified setter fences both
setters and Send and returns a fixed error if the original worker is still
admissible. The relay never retries, switches targets or claims an absent
response proves no effect.

This is not a complete directory sync or an observed stock browser mount.
In particular, the native directory sync also starts scoped command, skill,
integration, MCP server/resource, reference and shell reads and a global
form lookup; those siblings are not opened by this batch. Directory/model
default changes, provider connection/authentication, staged-revert commits,
attachments, command execution, forms, and any wider session mutation are
still out of scope. Native configuration can exceed the catalog projection's
size or shape limits. The focused synthetic test exercises the original
read/write route and counted retirement, not a real provider, browser,
engine, or release acceptance. No launcher activation is added here.
