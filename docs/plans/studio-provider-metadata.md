# Studio: unserved provider/model metadata comparison

> **Removed:** the installed Studio path was deleted. This page is kept as a
> design record; some of the files and commands it names are gone.

The [stock 2.4.1 composer](studio-manager-stock-composer.md) projects scoped
`/api/provider` and `/api/model` replies. The selected-root detail has an
explicit model reference when the session has selected one. The unserved
adapter in `web_studio_provider_metadata.py` compares those metadata against a
host review whose values must be independent of the catalog being checked.

One short comparison takes a checked root projection, the two stock catalog
projections, and a second checked root projection, in that order. Each must
belong to the same review and the exact original prepared resident lease.
The comparator checks the lease again before returning and rejects the
disposable provider fixture even after its temporary startup arm is removed.
The batch is restricted to the reviewed root, project, directory, provider,
selectable and upstream model IDs, an exact variant choice (including no
variant), and exact advertised package fields. It refuses auto-activation,
provider alias/integration rows for the selected provider, duplicate catalog
identities and variants, and fallback to a default or a different model. Two
matching root reads are a snapshot check, not an atomic future-send guard.

The adapter is a consumer, not a read producer or a host review UI. Before
using it live, a separate internal producer must bind the projected values
and timestamps to the exact counted, retired native exchanges and reject
archived roots, children and staged reverts before projecting detail. An
ordinary catalog dict or an observer asserting that a read happened cannot
replace that producer. There is no new authenticated fetch or browser route,
and no consumer of raw request settings, headers, bodies or credentials.
The [separate unserved Send choice prerequisite](studio-provider-endpoint.md)
compares the same narrow projection rules using fixed counted reads at the two
existing Send boundaries; it does not consume this adapter's observation.

Even a complete match returns `ENDPOINT_UNSUPPORTED`, not an approval. The
audited projections expose no credential-free resolved outbound endpoint.
Reading arbitrary raw `settings` (including `baseURL`), relying on a package
default, or confusing the resident's loopback API address with the provider
destination does not establish that endpoint. Provider-, model-, and
variant-level options can differ; a snapshot cannot prove network containment
or original-child-only credential custody. The installed Studio input gate
remains closed. Synthetic tests cover the comparator and its refusals, not
live native/provider behavior or an integrated policy.
