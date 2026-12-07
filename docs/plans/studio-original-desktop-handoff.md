# Installed Studio: Original crop desktop handoff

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

The isolated exercise starts a new session with `/dev/null`. It cannot use
the adapter's direct `/dev/tty` reviewer. A separately authenticated operator
relay must validate a fresh display of the exact ordered `AreaReview.rects`,
the retained stage/binding and deadline, and the two-sample, hidden-cursor
scope. The adapter should return the original `AreaReview` object to
`AreaCapture` only after that decision and a binding recheck. The capture
descriptor itself provides no operator approval. Until the separate relay is
integrated, ordered capture refuses at review.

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
