# Installed Studio read-only VM fixture

> **Removed:** the installed Studio path and its acceptance harness were deleted.
> This page is kept as a design record; the files and commands it names are gone.

This is a focused observation of the normal installed
`oc-box web --studio --read-only --session …` path. It has a separate runner,
report and exit from the full external acceptance batch. Its result is
`INCOMPLETE` (exit 1), including when all available observations succeed:
the fixture does not test a refused mutation or independently identify
stock user/assistant rows and the stock draft. An unchanged seed archive
supports the observed no-Send run; it is not proof of mutation refusal.

## Guest and inputs

- Use the already-authorized disposable x86-64 graphical Linux VM, with
  working loopback as its sole interface, no host shares, and a fresh
  writable guest disk. Keep the outer VM/disposal supervisor separate.
  Run one browser per fresh non-root desktop account/store; the fixture
  retains evidence and will refuse a second run against a nonempty store.
- Use a system Podman that passes the installed engine's stock rootless
  overlay witness. Its `/usr/bin/podman`, distro config, standard graph
  store under the account home, `/run/user/<uid>`, and stock `catatonit`
  must qualify through normal discovery. Use no storage overrides, engine
  shim, extra mounts, hooks, user containers config or remote handle.
  Supply a private owned block-backed work parent outside the account
  home and both clean, separate, full-history checkouts. Python 3.11+
  needs offline `venv`/`ensurepip` and pidfds.
- Install the exact official 2.4.1 ELF as canonical,
  root-owned executable `/usr/bin/opencode` in the disposable guest before
  the run. Expected SHA-256:
  `ec93043f18f8a6b4d8e71ec9260e292ba6f91b66b142782135d40f0b58b0c152`.
  The prepared container gets the same bytes at
  `/opt/oc-box/runtime/bin/opencode`; the fixture checks their digest and
  version there. Do not copy native host services, configs, or credentials.
- Transfer the pinned wheel from the separately selected clean runtime
  commit and the driver checkout. Installation is offline and noneditable.
  The runner compares package and installed files with the admitted Git
  source. Also stage the reviewed uncompressed single-image OCI archive.
  The retained Python slim fixture has archive SHA-256
  `e714e45ef0ed1672a55bb5a09891b98231154188b6a03c6726a45e80a92fb82b`,
  manifest `1284ed9f6807edb3fb05db99bce501971395b964ea445bc6d19d4eb5712ffeb6`,
  and config/image ID
  `fc433adf148d2ac0f7880a71d2b0e6a3dcbe8789ffe2f357012577277cad6a64`.
  Its native Python is in `/usr/local/bin`; the fixture prepares the
  runtime's fixed `/usr/bin/python3` path in that new OCI writable layer.
- Use a vendor-provenance stock Brave or Firefox ELF at its canonical
  system path, with an ordinary fresh default profile in the guest
  account. The observer uses the existing local desktop bus and the
  already-running path-based AT-SPI bus from the stock desktop. If those
  readbacks do not qualify, retain the incomplete result. Do not change
  browser/accessibility settings or use debug flags, an alternate profile,
  DOM injection, headless automation, traffic rewriting or a lab browser.

Run from the unrecorded controlling desktop terminal:

```sh
python3 -I -S -B /path/to/driver/tools/run_studio_read_only_podman.py \
  --confirm-disposable-desktop-and-read-approval \
  --expect-driver-commit DRIVER_COMMIT \
  --source /path/to/clean/runtime --expect-commit RUNTIME_COMMIT \
  --work-dir /var/lib/private-studio-fixture \
  --wheel /path/to/oc_box-VERSION-py3-none-any.whl \
  --expect-wheel-sha256 WHEEL_SHA256 \
  --image-archive /path/to/fixture.oci --expect-image-sha256 ARCHIVE_SHA256 \
  --expect-image-manifest MANIFEST_SHA256 --expect-image-id CONFIG_SHA256 \
  --expect-podman-sha256 SYSTEM_PODMAN_SHA256 \
  --browser firefox --browser-elf /usr/lib64/firefox/firefox \
  --expect-browser-sha256 BROWSER_SHA256
```

The confirmation authorizes the runner to answer **only** the exact
foreground read approval for the synthetic workspace and preselected root.
Leave one normal tab and open the one-use link once through the browser UI.
Keep the terminal visible without changing browser focus during samples.
Follow the on-screen read and draft gestures with ordinary guest mouse and
keyboard input. Never press Send or Enter in either editor. The script does
not dispatch browser events, read the stock editor, or accept an
operator-authored evidence file.

The driver binds the manager document and its sibling native iframe to the
original owner's two IPv4 loopback listening sockets, generation, same
browser tab and exact root route. It checks the visible seed roles in
first-party Chat and the exact local draft before and after the view switch.
The installed launcher owns browser drain, verified archive, native EOF
and reap, and final stop/release. The driver separately checks the exact
foreground child and PTY EOF, listener absence, same stopped container,
released lock, and seed archive/checkpoint and host native readback.
Close the browser normally when prompted. Keep only the private fixed
`read-only-result.json` as evidence, without terminal scrollback or the
pairing link. An unconfirmed original owner may remain held; the VM
supervisor owns its eventual disposal. The report never substitutes guest
disposal for a verified workspace stop.
