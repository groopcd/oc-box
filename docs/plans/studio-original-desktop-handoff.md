# Installed Studio: Original crop desktop handoff

> **Removed:** the installed Studio path and its acceptance harness were deleted.
> This page is kept as a design record; the files and commands it names are gone.

The exact-area adapter accepts a `DesktopAdmission` only from an active
projection in `tools/studio_installed_fixture/original_capture_admission.py`.
There is no independent CLI, public socket, environment flag or caller-supplied
profile/check callback. The installed exercise's general live-driver gate
remains authoritative.

## Ordered deployment integration

1. In the already admitted **root disposable-guest supervisor**, load the
   capture module and its fixture imports from the same hash-pinned candidate
   used by the installed exercise. If loading outside the exercise, use a
   private package namespace and verify each fixture module against the
   candidate blobs before import. Use the reviewed isolated interpreter
   (`-I -S -B`). No import or path from the desktop account grants authority.
2. The ordered supervisor supplies the independently verified login session
   ID for each browser case. Immediately before the browser's direct launch,
   the runner reads the display from that exact logind session and submits it
   to the capture module's active, local GNOME/Xorg checks. A staged login or
   lingering user manager does not establish an active seat.
3. Enter `build_worker(candidate_fixture_directory, fresh_build_directory,
   candidate_fixture_hashes, role=case.name, boot=boot,
   admission_sha256=case.admission_sha256, deadline=build_deadline)`.
   `candidate_fixture_hashes` is the seven-name map for `_FILES` (four C files
   and three headers), from the independently verified candidate Git blobs.
   The module opens a root-controlled source tree and copies only those bytes.
   It builds once with the stock compiler and fixed arguments, and retains
   the read-only binary descriptor and its measured digest. The fresh build
   directory and its parents must be root-controlled. Retain it with the
   private batch until normal disposable-guest teardown.
4. The ordered runner enters `queue_desktop(build, role=case.name, uid=case.uid, gid=case.gid,
   boot=boot, admission_sha256=case.admission_sha256,
   source_commit=source_commit, session=session, display=display,
   deadline=queue_deadline)`. It returns the receiver of a private unnamed
   `SOCK_SEQPACKET` pair. Only that receiver descends through the exact direct
   worker, runner, and exercise launches, separately from the result channel.
   Each child sets close-on-exec and each spawning parent closes its copy
   immediately after `Popen`. Conversion cases have no capture slot. The
   root supervisor must remain alive for the browser case.
5. In the authenticated ordered browser exercise, call the one-shot
   `context.take_original_capture()` inside the sealed fixture import lifetime
   and give its socket directly to
   `receive_desktop(wire, role=case_name, boot=context.boot,
   admission_sha256=context.admission_sha256, source_commit=context.source_commit,
   source=candidate_fixture_directory, deadline=case_deadline)`. Use the
   root-controlled original candidate fixture directory, rather than the
   exercise's staged import copies. The capture loan checks the root
   socket creator and message credentials, exact packet/EOF and fd count,
   exact role/boot/UID/GID/case/source, and independently reads back the
   stock desktop/daemon and binary pins. Close the incoming channel before
   operating on the desktop. Keep the returned lease through that case.
6. To launch `StockBrowser`, get the exact `(home, desktop)` from
   `lease.browser_environment(deadline=...)` and use the browser bytes pinned
   by the ordered case. After the installed case has bound its selected tab
   and the separate approved UI steps show Original, enter
   `lease.bind(browser, tab, window=reviewed_xid, deadline=...)` and call the
   existing installed `observe_original_pair(..., desktop=projection, ...)`
   within that context. This reuses the same Xorg/authority connection across
   XRes, focus, map state, document containment and the crop brackets. The
   primary case driver still owns the Send/owner-tab match; it may supply that
   exact digest as `owner_tab_sha256` to `bind` when already available. A
   projection is single-use. Approval of the three exact rectangles is
   separate from the privileged loan.

The isolated exercise starts a new session with `/dev/null`. It uses the
root supervisor's separate controlling terminal through `take_studio_operator()`.
For the primary pair, the operator sees one private invitation and two
independently reviewed crop requests for the same original tab. Only the
original bounded `AreaReview` is returned to `AreaCapture`, after the matching
approval and a binding recheck. The capture descriptor itself provides no
operator approval.

## Host and guest requirements

This is only for the reviewed fresh, isolated Debian 13 amd64 QEMU/KVM guest
booting the signed `7.3.4+deb13-amd64` kernel. The ordered deployment must
verify the writable guest disk, isolate the two fixture accounts, and keep
exclusive custody of the desktop and PipeWire graph for the case.

The fixed lane uses the signed GNOME Shell 48.7 / libmutter 48.7 stock Xorg
session on `seat0`, the login's private GDM Xauthority and direct
`/usr/bin/dbus-daemon` session listener, the stock user systemd
`pipewire.service`/`pipewire.socket` and PipeWire 1.4.2.
Local audio-service overrides refuse. The module does not reconfigure those
services or infer unrestricted graph isolation from their names. The guest
requires the stock `gcc-14` amd64 compiler, binutils/C library, libsystemd
headers and libraries, PipeWire/SPA development packages, available
`unix_diag`, pidfds, and permitted same-user access to the pinned process
metadata and accepted socket fd. The operator relay needs a separate
foreground controlling tty that leaves the browser focused.

A stock-package match and offline checks do not demonstrate the exact live
GDM/logind/systemd response shape, access to the activated PipeWire peer, or
the browser's rendered Original crops. Any missing loan, unsupported response,
changed identity, missing capability or uncertain retirement leaves the visual
result unavailable. Do not send descriptors, raw coordinates, process data or
pixels to a host report.

## Separate ordered Xorg actor endpoint

The Xorg trace broker uses a second browser-only endpoint. Its root monitor
must create `xorg_click_broker.private_pair()` itself, keep the monitor side,
and forward only the actor side to the admitted ordered root supervisor.
The peer remains an unnamed, non-inheritable UNIX `SOCK_SEQPACKET`. Leave
`SO_PASSCRED` disabled on the actor side until the exercise constructs the
broker; the Original capture receiver is a different socket with credentials
already enabled for its queued root packet.

Supply `xorg_actor_endpoints` to `_run_workspace_only_v2_cases` as an exact
two-key map: `{"brave": XorgActorControl(brave_peer, brave_monitor_pid),
"firefox": XorgActorControl(firefox_peer, firefox_monitor_pid)}`. The supervisor
owns unspent endpoints through failure and keeps each monitor alive for its
case. The ordered runner transfers each actor endpoint once with the exact
child launch, closing its own copy after each spawn. The internal browser
tail is:

```text
... original-capture-fd-v1 <capture-fd> <capture-root-pid> \
    xorg-actor-fd-v1 <actor-fd> <root-monitor-pid>
```

Workers parse and set close-on-exec before forwarding; the two sockets and
the result socket must have distinct kernel identities. Neither conversion
case accepts an Xorg actor argument.

In the sealed exercise, load
`_installed_studio_fixture.xorg_click_broker` through the candidate fixture
loader, then call `context.take_xorg_actor()` once. It returns the exact
`ActorActionBroker` using that module's own `BatchInputs` and `CaseBinding`
types, scoped to the authenticated ordered case and its absolute monotonic
deadline. It obtains the live root monitor pidfd with `SO_PEERPIDFD`; there
is no PID-only fallback. Close the broker before leaving the case. The
ordered accessor has no public path, environment selector or report-channel
authority. A capture-only deployment can omit the map; the Xorg accessor
then refuses.

The ordered deployment appends a third browser-only slot after the Xorg slot:
`studio-operator-fd-v1 <operator-fd> <root-supervisor-pid>`. The root main
thread owns both protocols and all exact loader waits. It acquires the actor
and original runner pidfds using their fixed launch commands under the
original direct worker. After each approved preparation it acknowledges the
actor, then serves the next independently scheduled broker step. The broker
binds the stock browser child and the Xorg listener independently; the actor's
placement and pidfd loans are comparisons against those pins. A terminal
`READY` or crop approval supplies no Send or native completion evidence.

The ordered guest invocation requires `--studio-browser-plan`, its
`--expect-studio-browser-plan-sha256`, and `--studio-xorg-object`. These
are root-controlled input files; their paths do not go to any case account.
The plan is private JSON with `format` set to
`oc-box-studio-primary-plan-v1`, `conmon_sha256` and `crun_sha256`, and
three point maps (`brave`, `firefox`, and `brave_repeat`). The primary maps
use the exact keys in `PrimaryPlan._POINTS`; `brave_repeat` uses the
exact `RepeatPlan._POINTS`. Each value is a pair of screen coordinates.
The root brokers use the respective plan's fixed `actions()` order. The object must
match the existing stock Xorg BPF SHA-256; the runner does not build or
select a replacement. The installed production input verifier remains
closed; this transport does not establish live browser acceptance.

For either primary browser, the reviewed point map may additionally contain
`manager-show-original`, `open-sessions`, `open-logs`, `open-storage`, and
`open-terminals` as a complete set. After the two rendered turns the fixture
returns to the same Original OpenCode view and visits those four approved
panels. `storage-refresh` is optional within that extended plan and runs once
between opening Storage and opening Terminals. Its separate trace must hit
**Refresh storage**, and the scoped view must show inventory with size fields
still unknown. That does not satisfy the existing inventory-and-measurement
row; there is no host metric comparison or **Measure usage** step here.

The optional `oc-box-studio-primary-plan-v2` extends either primary browser’s
point map with closed action slots. `sessions-refresh` and
`sessions-favorite` must appear together; `sessions-inspect-tree` may follow
them. `storage-measure` requires `storage-refresh` and a different point.
The broker follows that order around the original panel visits and uses one
distinct trace for each action. Brave repeat retains its original point map.
These slots do not provide a host metric comparison, mirror observation,
or deferred receipt. Inspect tree also requires the exact archived
synthetic tree to have been prepared in the original store.

Brave repeat is a separate owner and stock window on the same stopped
workspace. The exercise can consume `context.take_studio_repeat()` only
after the primary's ordinary browser exit, exact owner reap, and stopped
readback. The accessor must return a fresh `ActorActionBroker` and
`ExerciseOperator` for the same case, with broker owner role `repeat`,
operator slot `repeat-workflow`, and the fixed `RepeatPlan`. The repeat
monitor must bind the new stock browser process and use that plan's
`actions()`; it does not reset or reuse the primary broker. The repeat
descriptors are sent in one authenticated frame and are never inherited
at startup. Before sending them, the root supervisor checks the original
browser and foreground pidfds are reaped, checks the original registration
and takes its lifecycle lock. The installed exercise independently checks
both successful exits and the exact stopped container, store, project, and
home before requesting the loan and again before starting the repeat owner.
The handoff does not supply a Send, cleanup, or acceptance result.
