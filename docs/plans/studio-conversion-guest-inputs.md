# Private Studio conversion deployment inputs

> **Removed:** the installed Studio path and its acceptance harness were deleted.
> This page is kept as a design record; the files and commands it names are gone.

The approval runner does not provision the test guest or sign deployment inputs.
Its root embedding must obtain the expected SHA-256 from the independently
authenticated disposable-guest authority. A hash computed from the incoming
record is not authorization. The standard ordered entry still refuses without
this embedding, and the common installed live-driver gate remains closed.

The existing `ConversionApprovalInput` takes the following non-inheritable
descriptors:

- A root-owned, fully sealed memfd containing at most 4 KiB of JSON, and its
  independently approved SHA-256. The record must be
  `studio-conversion-deployment-v2`; the earlier unbound format is refused.
- Five original namespace FDs in this order: initial network, initial user,
  approval network, guardian network, and separate loopback-only browser
  network. The record's `namespaces` array supplies the corresponding
  `[device, inode]` pairs. The authority must hold these exact namespaces
  through the run. The record's `link` object supplies `approval_index`,
  `guardian_index`, `approval_mac`, `guardian_mac`, `uplink`, `uplink_index`,
  and `resolver` for the existing reviewed topology. The consumer does not
  configure the interfaces, routes or forwarding.
- A root-owned, fully sealed memfd reopened read-only for the prebuilt warm
  SDK tar. Its bytes and the candidate's SDK policy must match the approved
  record. The embedding can call `conversion_deployment_inputs.warm_sdk`
  before starting a guest. The ordered runner repeats this check before the
  first case. It reads both npm lock inventories and the archived package
  manifests, and accepts only a single uncompressed tar with regular files and
  directories under the inventoried package locations. It does not extract
  files. The private install still checks the resulting inventory before
  accepting cache reuse. The warm archive never substitutes for the isolated
  registry preflight.

The remaining record fields are:

| Field | Required binding |
| --- | --- |
| `boot`, `source`, `runner` | Current boot UUID as 32 lowercase hex digits without hyphens; full frozen candidate and runner Git commits. |
| `case`, `account` | `conversion-approve`; object with `name: "studio-firefox"` and the measured integer `uid` and `gid` of that fixed guest account. |
| `sha256` | Exact digests named `interpreter`, `ip`, `nft`, `catatonit`, `preflight_python`, and `warm_sdk`. The preflight Python digest must come from the reviewed frozen stage image and is rechecked against the actual stage ELF before the registry grant. The existing Debian Podman and pasta pins still apply. |
| `artifacts` | `stage_reference` from the frozen candidate's `STAGE_IMAGES["x86_64"]`, and SHA-256 values `base_image`, `preflight_image`, and `native` for the existing staged `image.archive`, `preflight-image.archive`, and vendor OpenCode ELF. The conversion launcher rechecks the exact copies before creating a scope. |
| `sdk_policy_sha256` | Canonical candidate SDK override digest from `conversion_case_provision.sdk_policy_sha256()`. The archive must come from that policy and contain the corresponding installed inventory. |

There is no CLI, mutable-file or local self-signing fallback. The existing
registry guardian still limits the one attempt to its approved DNS and
registry HTTPS pass. No live deployment, signed artifact, or egress acceptance
is established by the offline validation tests.

The ordered runner passes the exact approval cutoff into its approval-specific
Git, logind, and file-read workers. It requires bounded output, EOF, and a
verified direct-child reap before accepting a result. This does not bound
synchronous account, path, mount, or deployment checks, or guarantee that a
worker stuck in kernel I/O can be reaped. An unconfirmed cleanup cannot publish
an approval result.
