# Stopped Studio root preflight (unserved)

> **Removed:** the installed Studio path was deleted. This page is kept as a
> design record; some of the files and commands it names are gone.

The private `web_studio_guest_root_preflight.probe` checks one explicitly
selected session against the original pinned prepared store and the private
caller's verified stopped-original mount projection. It only supports the
audited markerless stock OpenCode 2.4.1 layout. It derives the candidate
project ID independently from the projected directory, checks its exact
persisted project record, then tests for the exact nonarchived, local root
under both that project and directory. Foreign, child, archived, remote
workspace and absent selections are indistinguishable as scoped absence.
No native row fields, diagnostics or store paths leave the check.

The SQLite connection only sees a bounded in-memory image reconstructed
with the prepared worker's original descriptor and WAL/wal-index checks.
Do not treat an inconsistent checkpoint or changed original pins as
absence, rebind an old selection to new pins, or look in the old main
database instead. An intact image with an unknown schema is a different
refusal from an unverified location. The preflight does not create or
write store files, interpret queued work, run standalone OpenCode or
make any engine call. The filesystem may account for ordinary read
access timestamps.

**Stopped location boundary:** Stock 2.4.1
[`Project.resolve`](https://github.com/anomalyco/opencode/blob/6f0514052a3c859894ad01bb14cc14dda1e44b96/packages/core/src/project.ts)
resolves the path and searches for `.git` and `.hg` through the guest's
ancestors before deriving the markerless ID. Original host pins can
refuse visible competing markers but cannot prove guest-only ancestors
or the canonical location of the guest mount destination. A persisted
project row is not an authoritative current location either. A match is
positive evidence only about the original *persisted* projection, not
proof that the native service will resolve it as its current location.
The current stopped path has no held pre-start guest rootfs/namespace proof,
and its normal prepared host pins are captured only after passive start;
neither gap is filled by an untrusted caller's path or by this result.

The installed launcher separately keeps the named private-home identity
through passive boot. Before reserving startup, it observes the empty
mount count on the pinned local engine and holds a no-follow descriptor
at the expected store path. It rechecks the native volume creation
identity and host directory before dispatch and after passive mount.
The prepared capture must adopt that same directory and mount. This
does not interpret the stopped database or prove a guest Location, and
the production input gate is still required before either startup or
pairing.

## Canonical guest location after passive boot

The fixed prepared carrier checks the canonical project inside the
already-running original passive guest. It uses the same sealed scope,
pin adoption and authority pipes as the existing native-spawn decision.
It does not derive guest facts from the stopped store or ask the engine
to start a second worker.

The adopter compares its mount namespace and root to the passive guest's
PID 1. It walks the project from that root through no-follow directory
descriptors. The only allowed mount boundaries in that chain are the
adopted project and, if on the chain, the adopted private home. Both guest
paths must resolve to the original adopted directory identities and mount
IDs. Refusal to prove those paths or namespace prevents native spawn.

The adopter retains the first observation's descriptors across the
existing native-spawn grant, then repeats the checks and compares ancestor
identities and mount IDs before native spawn. The supervisor
also checks the kernel working directory after entering the adopted cwd.
The path walk is depth-bounded and uses the existing deadline. There is no
scope-record or readiness ABI change, alternate path, native invocation
by the witness, or new engine operation. The existing grant still
independently checks the retained generation, private home and stop
intent. Refusals follow the existing prepared-carrier handling.

Git and Mercurial projects can proceed to the same live pre-pair check
as any other verified project. The separate optional markerless witness
can inspect only the two names, from `/` through the project itself,
on the canonical guest descriptors. A marker of any type or an
inconclusive lookup yields no markerless evidence; marker contents
are neither read nor followed. A markerless claim across a handoff
would require an unchanged canonical observation and matching ancestor
timestamps from both marker probes. The carrier does not request that
optional witness or use it for spawn or pairing.

This is a post-boot, pre-spawn filesystem observation for the private
prepared carrier, including its disposable fixture mode. It is not a
pre-boot namespace proof, a lock against outside changes after the final
observation, an attestation of native `workspaceID`, or a production input
or provider grant. The separate pre-pair check below remains required.
Static source and payload checks do not establish that the exact `/proc`
observations and deadline work on an external rootless Podman host.

## Prepared resident live check before pairing

The existing held resident's explicit-root pairing path independently verifies
the live 2.4.1 service. Its counted mint worker opens the pinned loopback
connection, verifies the kernel peer and authenticates the native PID and
version. On that same connection, it uses the held owner's authentication to
perform only these bounded GETs, in order, within the original mint deadline:

1. `/api/location` (4 KiB body): the native default directory, project
   directory and canonical project directory must all equal the original
   pinned workspace directory. The old `global` sentinel is not proof here.
2. `/api/session/<explicit-root>` (8 KiB body): the exact unarchived root,
   with the same project ID and directory, no parent, and no subpath.
3. `/api/location` again: the same directory and project evidence must agree.

The reads are sequential, length-framed JSON, with fresh owner checks and no
browser input. Only then can that worker submit the existing `/api/pair` POST
under its unchanged admission gate. Failure closes pairing without a link,
query override, retry, alternate root, Home fallback or replacement owner.
Legacy/non-selected paths keep their prior contracts. The stopped-store
result is neither an input to nor a substitute for this live check. This adds
no startup, production provider approval, or Send/manager authorization.

**Remaining native ABI boundary:** `session.get` returns the stored session's
public projection, and 2.4.1's `Location.PublicRef` omits `workspaceID`. An
exact projected directory and project ID therefore do not prove the
underlying session's workspace binding. `/api/location` independently reports
the service's resolved default Location, which may be cached; repeated reads
are not an atomic snapshot, a fresh filesystem re-resolution, or protection
against concurrent writers. In stock 2.4.1 a cold location GET can initialize
native Location services and persist project metadata. “GET-only” describes
the pre-pair requests, not a guarantee of zero writes by the already running
native process. There is still no audited pre-start guest namespace proof or
native ABI that atomically binds all of this evidence through mint and use.
Only static review and syntax checks cover this change; native wire and
timing behavior were not exercised.
