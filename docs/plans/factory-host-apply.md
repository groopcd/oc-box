# Factory: the host checks and writes an apply

Built on `feat/factory-host-apply`, from `feat/factory-phase4` (`1865cad1`).

## Problem

The user types a code on the host, but the engine inside the workspace container
computes the digest, decides what the preconditions are and writes the files. A
hostile container can write something other than what was shown.

## Threat model

Hostile: every process in the container (the engine included), the workspace
home (stored bundles, state, the engine's own modules), and **everything under
the project folder, `.git` included**, which the container can change at any
moment, also while the host is writing.

Trusted: the host kernel, Podman's isolation, the user's Python and oc-box on the
host, the private workspace state folder on the host (registry, Factory state),
and the host screens.

The new risk: the writer now runs with the user's full rights on the host. A
mistake there is worse than the bug being fixed, so the writer must never reach
anything outside the project folder, whatever the container does.

## Approach

1. The engine **exports** the result as data: new contents, plus the Git objects
   that prove what the base commit holds.
2. The coordinator (host) **verifies** it and derives everything the user is
   shown: file list, line counts, flags, blockers and the diff. It keeps the
   verified write set in memory and computes its digest.
3. The confirmation **names that digest**.
4. The coordinator **writes** exactly the held bytes, then reads them back.

The engine no longer writes the checkout for an apply (`stage-apply` and
`stage-diff` are removed). No Git runs on the host.

### Rejected

- *Host Git on the project*: `.git/config`, hooks, filters and fsmonitor are
  container-written, so this is a way to run code on the host; and it needs Git
  on the host.
- *Let the engine write, then check and revert*: unapproved content lands first
  and reverting races the same processes.
- *Pause the container while writing*: breaks "never start or stop a
  container", needs cgroup support, and guarantees nothing once unpaused.

## Reading and verifying the result

`stage-export` pages, in base64, a file the preceding `stage-describe` wrote.
It is a list of records, each a line of JSON followed, as they are, by the bytes
whose number ends the line, so that neither side holds the whole of it:

```text
["oc-box-export", 2]
["object", "commit" | "tree" | "blob", SIZE]   then SIZE bytes
["entry", PATH, "100644", SIZE]                then SIZE bytes of new content
["entry", PATH, null, null]                    a deletion
["crlf", PATH]
["end"]
```

The host writes the pages into a private temporary file and reads it record by
record, keeping the new content.

- The host computes each object's ID itself (`<type> <size>\0<content>`, SHA-1
  or SHA-256 as the base commit's length says) and never takes a label.
- From the **base commit ID it already holds** it walks commit → root tree →
  subtrees. The old mode and object ID of every path come from that walk, never
  from the engine. A missing tree is an error. (A Merkle proof: without a hash
  second preimage the container cannot claim other old content.) A mode an old
  Git wrote, 100664 say, is read as Git reads it (100644 or 100755), also in what
  the workspace's writer derives, so both name the same write set.
- Old blobs (up to 1 MiB each, 128 MiB in all) are only for the diff; one is
  used only under the ID the walk proved.
- Limits: 20,000 entries, 128 MiB new content (and apart from that of old), path
  depth and length as before. A no-change entry, duplicate path or
  file-below-file is refused. Each path is measured (2,048 bytes, 64 parts, 255
  bytes a name) as its record is read, before it is kept or split into its
  folders, and there is at most one old content for each entry, and no more
  trees than the changed folders can need (the limit on those, and the root).
  That does not bound the folders: equal folders share one tree and new ones
  need none. So the host and both writers count the distinct folders above the
  changed files against the stages' limit (100,000) before any is spelled out.
- Memory, measured at 20,000 entries with 128 MiB on each side: the workspace's
  engine adds up to 256 MiB (both sides of one large file) while it describes or
  writes a result. The coordinator adds 145 MiB to read one and keeps the new
  content of every result it can still apply, so up to 512 MiB for four
  unfinished runs. Apply adds one converted copy of a CRLF file at a time. At
  100,000 folders, apply adds 4 MiB to plan, 3 MiB to read its journal back and
  21 MiB for the record of the folders it made.
- Blocked, as before and now on the host: unsafe paths (`.git` in any spelling,
  control and format characters, `..`), submodules and `.gitmodules`, links that
  leave the tree, folders Git would read as a repository, and `.oc-box-id` at
  the top (the host's workspace marker; new).
- Flags come from the host's own classification. The engine's "ignored" and
  "git-hook" flags, which need Git configuration, are added on top: it can add a
  warning for a changed path, listed after the host's own, never remove one.
- Where the export leaves out what a file held before, the whole new content is
  shown and the file is flagged.
- The diff is rendered on the host with `difflib`. Beyond a size limit, per file
  and for the whole result, a changed stretch is shown as removed and added
  whole, so crafted content cannot stall the coordinator or hide anything. Binary and large files are summed up and
  flagged, as before.

The export carries no claim the host relies on except "these are the new bytes",
and those are exactly what is shown and written. `crlf` (paths Git checks out
with CRLF, by attributes and configuration) is a **hint** naming files to look
at, so the host needs neither Git nor a configuration parser. The host itself
decides whether such a file holds the committed text with CRLF, and writing it
with CRLF is then part of the digest and said on the confirmation. No
`core.filemode` hint is taken: every mode comparison is strict.

## Binding the confirmation

- Digest: the `oc-box-factory-apply-v1` hash over base, per path the proven old
  `(mode, ID)`, new mode and SHA-256 of the new content, and the paths that are
  written with CRLF, as the checkout is when the view is made.
- A run view asked with `writes` carries `result.write_set`, and `result.crlf`
  where there are such paths. The writer refuses if they differ by then.
- `orch_apply` carries `write_set`. The coordinator refuses (`write-mismatch`)
  unless it equals the digest of the write set it holds for that head, checked
  again under the lock that enters `applying`. The held object is what is
  written; nothing is fetched again.
- Clients send the digest **of the view they showed**. The CLI takes
  `--write-set`, printed by `factory show`, because `--head` alone names a label
  the container chose.

## Writing safely

The writer is the journaled writer (originals renamed aside), moved to
`factory_checkout.py` and fed from host-read facts. **Nothing is published from
the checkout's staging folder**, which the workspace can change:

- A new file is created without a name (`O_TMPFILE`) in its destination folder,
  written, given its attributes, and only then linked to its name, which fails
  rather than replace. Nothing else can reach it before that. A filesystem that
  cannot do this gets no host write (see below).
- A symbolic link is created directly at its name, which also fails rather than
  replace.
- Before a file gets its name, the host records its inode in its own state.
  Rollback removes only those, and the final check compares with them.
- Folders that must go are removed with `rmdir`, and made again by a rollback,
  empty, with their mode and group. One with attributes of its own is refused.

- **Root**: the registered project folder, opened without following links, and
  matched against the recorded filesystem identity of the workspace through that
  same descriptor.
- **Paths**: every component opened relative to the previous descriptor with
  `O_NOFOLLOW`; no `..`. A folder swapped for a link fails. A rename cannot take
  an opened folder out of the project: rename does not cross mounts.
- **Other mounts**: every folder, file to replace and `.git` must be on the
  mount of the folder holding it, by the mount ID in `/proc/self/fdinfo`. A bind
  mount of the same filesystem keeps the device number, and Podman does not list
  one made outside it. Where the ID cannot be read, nothing is written.
- **Nothing is replaced**: originals and emptied folders are moved with
  `renameat2(RENAME_NOREPLACE)`, as the workspace can fill a backup slot first.
  The host refuses a filesystem without it, before anything moves, and never
  moves plainly while undoing: where the rename is rejected then, it leaves
  what it cannot move, keeps the originals and the record, and says so
  (`stuck`). Only the workspace's writer and its recovery look at the name
  first and rename plainly. The journal copy in the staging folder is oc-box's
  own and is still replaced by its next state.
- **Durability**: the staging folder, what is set aside in it and every folder
  above a changed path are synced once the originals are aside, again before
  the apply is recorded as done, and before recovery drops a backup or the
  record. A folder that cannot be synced fails the apply or leaves it to recover.
- **Git folder**: `.git` must be a real folder in the project, without
  `commondir`. A `.git` file (linked worktree, submodule) or link is refused:
  following it would let the container choose where the host writes. Apply could
  not work there before either (rename across mounts fails).
- **Mounts**: paths below a mount the container has inside the project (added
  volumes, read-only ones included) are refused; so is another device, as
  before. The host must not write where the container sees something else.
- **Modes**: only `100644`, `100755`, `120000`; no set-ID or other bits. An
  existing file keeps its permissions and attributes (read before anything
  moves), only execution changes.
- **Hard links**: no existing inode is ever written into. A file another name
  also points to is replaced, the other name keeps its content.
- **Owners**: a file of another user is refused.
- **Special files**: reads use `O_NONBLOCK` and require a regular file, with
  size limits, so a FIFO or endless file cannot hang or exhaust the host.

### What the host reads from `.git`

All of it is container-written, so it only serves to avoid surprising an honest
user; none of it can widen what is written or where.

- `HEAD`, loose refs, `packed-refs`, and the reftable format (which leaves
  `refs/heads/.invalid` in `HEAD`): must be at base.
- The index (versions 2–4): affected paths must be staged as at base. A split
  index is refused (it cannot be checked).
- A merge, rebase, cherry-pick or revert in progress refuses.
- CRLF: a file named in the `crlf` hint that equals the committed content with
  every line ending in CRLF counts as clean and is written with CRLF.
- `config` is not read.

The data-loss guarantee does not rest on any of that: each file to be replaced
must hold the **proven** base content.

### Concurrent changes

A file is renamed aside and then compared, so an edit made since the check is
seen; new files are added with a link that fails if the name is taken. After
writing, HEAD, the originals and now **every written and removed path** are read
again; a difference rolls the apply back, keeps what someone else wrote, and
reports "Files changed during apply were kept".

This cannot stop a process in the running container from changing a file a
moment later. No writer can while that process has write access to the folder.
The promise is: apply writes exactly what was confirmed and nothing else, and
says when the checkout did not hold it when it finished.

## Recovery

- Before moving anything the host writes the journal to **its own** Factory state
  folder (`apply-journal.json`), and the same journal into `.git/oc-box-apply/`
  as before, so that an older release can recover after a downgrade.
- A journal holds each folder apply makes or removes as a number (one of its
  files, and how deep), never by name: the names of 100,000 folders can take
  200 MiB. Every path shows at least twice in the diff of at
  most 8 MiB, so by number the largest journal stays below 50 MiB, under the 64
  MiB it may be. The copy in the project names folders, as earlier releases do,
  while that stays within the 16 MiB they read.
- The host recovers only from its own journal; the copy in the project is never
  followed. The workspace writes that copy, so the host does not even parse it:
  it reads how it begins, the state and the ID, which stand first. A copy that
  does not begin so refuses an apply as incomplete and leaves a recovery to the
  host's record. In the workspace's own recovery, which follows the copy, every
  count, size and number is bounded before use. A staging folder with more names
  than an apply leaves (40,000 files, or 1.26 million emptied folders) is not
  touched further, so everything in it stays. A set-aside original in `.git/oc-box-apply/old` is put back only if
  it holds the committed content, or if it is the very file the running apply
  moved there (a save made during the apply goes back where it was). It is
  opened first and that open file is linked, never by name, never replacing;
  there is no rename fallback. Where an original can then not be put back,
  recovery is **incomplete**: it names the file and keeps its journal, until the
  path is filled again (`git checkout`), after which the altered copy is saved.
- The journal in the project has a state older releases do not know, so after a
  downgrade they refuse rather than undo it their way.
- **Nothing is deleted on a look at its name.** A rollback moves what has to
  leave a path aside in one step, looks at where it went, and gives back what is
  not its new file. A set-aside file is deleted only if the record shows it loses
  nothing (an original Git holds, or an unchanged new file of this apply);
  anything else goes to `oc-box-saved`. A folder is removed by a rollback only if
  apply is recorded to have made it. What is left: Linux has no delete by inode,
  so a process that writes into the private staging folder between that proof
  and the deletion could have a file it put there deleted.
- The host record is dropped only once the staging folder is confirmed gone.
  Until then recovery is incomplete and stays the host's, never the container's.
- **Only nothing at a name means gone.** A file, link or pipe where the staging
  folder or a folder of the checkout belongs is not absence: what lies beyond was
  not looked at. Recovery is then incomplete, and a deletion is not confirmed.
  The exception is what this apply put there itself (a file it restored, or
  wrote, where a folder was).
- **One commit point**: the host record saying `committed`. The copy in the
  project follows it and cannot undo it. Before anything is undone the host
  record is durably set back to `applying`; if that fails nothing is undone and
  the run is uncertain.
- A journal with no host copy is from an older release (or planted): it is
  recovered **inside the container** by the engine, as before. The host never
  acts on instructions the container wrote.
- Each record has a random ID, also in the copy. If the staging folder holds an
  unfinished journal with another ID (an older release ran an apply after a
  downgrade), the host's record must not be replayed on it: that one is
  recovered first, in the container. The host then follows its own record, which
  the container's word does not settle.
- An interrupted apply keeps the run `uncertain`/blocked and offers recovery, as
  now. `close()` and SIGTERM wait for a running apply.

## What the user sees

The host confirmation screen:

- the file list, flags and diff are the host's; every file is listed, also past
  the 200 a view holds; `d` at the code prompt reads the whole diff;
- one line saying the files were checked on this computer, and that checks and
  reviews are what the workspace reported;
- the same code; new refusals are worded (`write-mismatch`, `apply-outdated`).

Textual, Studio and the Factory screens in OpenCode show the coordinator's data,
so they show the host's list and diff with no change of their own. Apply stays
impossible from the container.

## Older runs and releases

- Results stored by earlier releases are read through the new describe and export;
  nothing is migrated. A ready run is verified when loaded.
- An unfinished apply of an older release is recovered in the container.
- A coordinator still running an older release cannot give a digest: new screens
  refuse to apply and say to stop and start the workspace.
- Screens of an older release send no digest: refused by the new coordinator.

## Filesystems the host cannot write

Refusing them would take apply away where it worked before. By the user's
decision the earlier method is offered there, the workspace writing the files,
behind a warning that must be acknowledged.

- The host probes for `O_TMPFILE` before anything is written, on each view and on
  each apply. Only `EOPNOTSUPP` and `EISDIR` count; any other trouble leaves the
  host writer to refuse for what it is.
- The need is `unprotected` in the run view's apply needs, sent as
  `ack_unprotected`. It is not stored with the result. The probe of the apply
  request chooses the writer, and nothing switches afterwards: a refusal or a
  failure of either writer is never tried the other way.
- The engine's `stage-write` builds the same write set from the stored result
  and writes only if its digest, with the CRLF paths, is the confirmed one. That
  guards against mistakes, not against a hostile workspace, which runs this code.
- What is lost: the host no longer ensures that only the changes shown are
  written, and takes the workspace's word that they were.
- The workspace writer prepares files under names in the staging folder, as
  earlier releases did, and its journal has no host copy, so recovery is the
  engine's (`stage-recover`). An unfinished host journal refuses this writer.
- Line endings are chosen ignoring modes, which such filesystems often make up;
  the writer itself follows `core.filemode`.
- It refuses nothing the earlier releases' apply did: it moves removed folders
  aside whole, so their owner and attributes need no check, and it asks Git for
  the Git folder, `HEAD` and the index. That folder and the common one must be
  in the project: the path is resolved, refused if it leaves, and opened from
  the root through no link and no other mount. vfat has no hard links, which the
  earlier apply needed too.
- A recovery that is not complete, and one that kept what was there, names every
  path that does not hold its original. The coordinator keeps the list in memory
  and serves it in pages; recovering again makes it again.

## What stays trusted, and what this does not fix

- The container keeps write access to the project and `.git`. It can edit files
  before or after an apply, and plant Git hooks or configuration that run when
  the user runs Git **on the host**. That is how oc-box mounts projects and is
  unchanged; review with `git diff` remains the user's job.
- Check results and reviewer verdicts are reports from the workspace. A hostile
  container can forge them. They are advice; the host-checked diff is the fact.
- Which commit is the base is reported by the workspace when a run starts. It is
  shown, the diff is exact against it, and files must hold it.
- The OpenCode screens run in the container. Only the host screen is evidence.

## Behaviour changes to know

- `factory apply` needs `--write-set`.
- A split index, a linked worktree or submodule checkout (`.git` as a file) and
  paths under a container mount are refused.
- On a filesystem without `O_TMPFILE` (network shares, and likely Windows drives
  in WSL) the host does not write; see below.
- An executable bit that differs counts as a change even with
  `core.filemode=false`. A folder with ACLs or other attributes is not removed.
- While a coordinator from before an upgrade runs, apply is refused.
- A checkout whose Git folder the host user cannot write is refused.

No maintainer-only decision blocks this. Two further steps would need one:
pausing the container while writing, and mounting `.git` read-only.
