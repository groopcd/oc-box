# Common web shell v1

> **This is not what `oc-box web` serves today.** `oc-box web` opens the
> [live 3-pane Studio](web-studio.md), with its own chat, composer and inspector
> and no Dashboard layout. This page describes the earlier native-iframe shell
> (Studio, Dashboard and Chat focus layouts, plus a metadata-only manager), which
> the launcher still opens as the browser relay of the
> [guided interrupted-subagent repair](cli.md#guided-repair-of-an-interrupted-subagent).

**Version scope:** “v1” names this web-shell contract, not OpenCode 1.x.

The [1.8/1.9 release guide](releases/1.8-1.9.md) records how this shell was
separated from the offline design demo.

The compact session index is no longer served.
This outer shell adapts the final [Studio mockup](mockups/web-manager.html)
shown in the [README concept image](assets/readme-web-studio-demo.png): a two-tier
masthead, session rail, central conversation header and workspace inspector.
The masthead shows only the final component of the registered in-container
project path and a neutral **Workspace guest** label, not a named account or
sign-in control. Studio's desktop panes start at 248 px and 278 px with 10 px
dividers; narrow windows use on-demand panes.

The native guest pairing boundary is unchanged. Studio, Dashboard, Chat focus
and the metadata-only workspace manager share the same native iframe and
membership/selection routes. The concept's custom transcript, composer,
synthetic metrics and activity, and simulated host actions are not part of
this port. The manager adapts the seven-view no-chat layout from the same
approved mockup (`21e966ce80d2dde4db853c5a784ef10b28d90af4`); it is not the local
Full TUI or a browser gateway to host management.

- **Status** shows the workspace label, verified TUI membership and the
  retained browser selection. It supports explicit refresh and opt-in
  membership follow; there are no resource readings, host registry, or
  activity entries.
- **Settings** stages display density, whether workspace details open, and
  whether the visible Status panel follows TUI membership. Follow is off by
  default, uses a 1–60 second interval, and pauses on a failed check until a
  successful explicit refresh. It never follows private history.
  Apply affects only this page; Reset to defaults stages defaults, and Revert
  or Esc discards unapplied changes. Reload resets the preferences. There is
  no browser storage or host/native settings write.
- **Sessions** lists selected-source metadata in a searchable table. Archive
  filters apply only to workspace history. Favorites are page-local filters
  for verified rows, not a way to restore an unavailable membership or
  history entry. An explicit row open returns to the last chat layout and
  uses the existing native selection checks.
- **Terminals**, **Logs**, **Storage**, and **Backup/restore** provide local host
  guidance only. The browser manager cannot attach to terminals, read logs or
  storage, or read or write backups.

The manager tabs wrap on narrow screens. Use Left/Right, Home/End, or 1–7 on a
focused manager tab; Tab moves into the active view. Switching views does not
load history or change the mounted native conversation.

Choosing **History** or **Archived** makes an explicit request to the same
bounded private catalog for the registered in-container project directory.
History groups non-archived and archived records separately; Archived filters to
records marked archived in that native catalog. Neither view implies TUI
membership or reads host archives. Incomplete or unverifiable results are
unavailable; opening a row verifies the selected native identity.
Mirroring is eligible on canonical stable OpenCode **`2.x.y`** releases such as
`2.3.2`, with no leading zeroes or version suffixes. Eligibility is not a claim
that every release has been tested or that its contracts cannot change.
For native 1.x, see the [legacy guide](legacy/README.md#features-that-require-opencode-2x).

The first-party shell at `/auth/oc-box-sessions` mirrors verified native TUI tab
membership from one existing private workspace service. It owns exactly one
outer tabstrip and one unmodified native app iframe, `#native`. Native browser
internal tabs are separate client-local state, not synchronized TUI membership.

Initial selection is resolved by `web_sessions.resolve_initial_selection`:
an explicit launcher session override wins, then a URL-selected existing private
session, then a configured reader's verified native report. Without a configured
reader, a launcher-declared ID may be used only if it is an actual verified TUI
member, labeled as a declaration rather than current focus. No first-tab,
timestamp, activity-map or history guess is used. Multiple TUI clients are not
resolved magically. An unknown initial target leaves the frame unselected with
explicit tab choices and native Home navigation.
An explicit existing private ID can still be shown if TUI membership is
unavailable; the open count is then unknown, not a fabricated zero/open row.

`Gateway(..., selection_snapshot_reader=read_snapshot)` is an injectable,
trusted-code-only initial-selection seam. It calls
`read_snapshot(box, data, connection)` for an authenticated document/catalog
request. The default is `None` and performs no focus/report lookup.
Production `open_web_session()` always supplies `ui_state.read_snapshot`; the `None`
default is for direct Gateway consumers, not a stale-owner selection fallback.
The native reader returns a frozen `Snapshot` with `status`, exact `selected`
conversation, ordered root `tabs`, separately verified `activeRoot`, and `source`.
A valid snapshot supplies the full tab membership, not merely a selection guess
against older persisted membership. Titles are fetched through that same private
service. When the exact route is a child, the iframe opens that child while the
outer strip highlights its root; the child is not fabricated as another open tab.
Explicit CLI/URL selections still win without discarding reported membership.

The original trusted dictionary seam
`{"status": "verified", "selectedSessionID": ID, "source": LABEL}` remains supported
for direct catalog members only. Unavailable/malformed/error reports leave
selection explicit, without falling back to an old owner's declaration. Fresh
reporting requires the public-SDK helper's protocol handshake, matching owner
generation, native identity checks and a snapshot recheck as described in
[ui-state.md](ui-state.md). Public APIs can change within a major release.

## Saved membership fallback

Without a usable fresh report, the shell can show saved tab order but cannot
infer focus, even from a single saved tab. It reads native tab preferences and
the known private `.local/state/opencode/latest/tui/tabs.json` layout through
pinned, validated paths in the container home. This file layout is not a public
API. The reader verifies displayed IDs through native session GETs on that same
private service and rechecks the saved snapshot after those lookups. A missing
file, unavailable scope or incompatible response does not authorize searching
alternate paths, opening history or guessing a session. A valid empty scope
stays empty. If neither source yields a usable catalog, the shell keeps its
unavailable/index behavior and offers **Open native OpenCode Home**.
An explicitly requested session still requires its own identity verification.

Compatible saved membership works without the reporting helper, including when
attaching to an existing owner. This browsing policy does not widen the separate
automatic owner startup/default-session allowlist, history sync/recovery,
attachment or sharing support, or native pairing and authentication. Native-only
checks do not by themselves establish composed-browser or host acceptance.

## Navigation and refresh

An explicit TUI-tab click selects the native ID route, updates the shell query
and ARIA highlight, and does not send prompts or change permissions/location.
Native SPA URL changes are observed through standard same-origin `location`,
`load`, `popstate`/`hashchange` and a one-second timer. A different ID must pass
read-only identity verification in this same private DB before being highlighted.
Foreign server prefixes, Home, drafts and cross-origin frames assert no active
TUI session. No private stores, native DOM/composer selectors or history-method
patches are used.

Refresh is explicit and non-overlapping with URL-verification requests. It
changes membership controls, never iframe `src` or the loaded draft. A selected
ID that disappears from TUI membership remains visible as a retained browser
selection outside the TUI-open count. Explicit tab changes and whole-page reloads
can navigate/reload native content; draft persistence across those actions is
the native client's responsibility.

## Optional addon boundary

The default fix has no addon enabled or imported. Trusted launcher code may set
`Gateway(..., shell_addon_scripts=(...))` (or its trusted
`Gateway.shell_addon_scripts` default) to the tuple
`("/auth/oc-box-attachments.js",)`. That separately implemented feature owns and
authenticates its script route. Browser input/query parameters cannot set this
hook. Do not introduce a wrapper around this shell, another iframe, or another
outer TUI tabstrip. The browser attachment addon retains its separate native
`2.2.6`/`2.3.0` allowlist.

After common script initialization:

- `window.ocBoxWebShell.version === 1`.
- `.frame` is the sole `#native` iframe.
- `.controls` is the optional `#session-controls` container.
- `.status` is the separate `#addon-status` status area.
- `.selection()` returns a frozen `{sessionID, nativeRoute, activeRoot, member, origin}` or
  `null`. It returns null during pending frame loads or when current public frame
  URL does not match the verified selection. This is not native composer
  readiness, TUI focus, execution inactivity or grant authorization.
  `sessionID` remains the exact routed child when applicable; nullable
  `activeRoot` is a separately verified member, never a replacement route.
- `.refresh()` requests an explicit membership refresh without changing frame
  content.
- Window `oc-box:selection-changed` and `oc-box:frame-ready` CustomEvents carry
  that same selection object or null in `detail`. Frame-ready means a browser
  document load, not a native application/composer readiness guarantee.

Addons must recheck selection at user actions and retain their own consent,
activity, one-use/session-binding and admission checks. No prompt, file bytes,
draft state or native-private object crosses this event/API boundary. No iframe
postMessage or native model output selects host resources.

All shell documents, JS, CSS, catalog and selection-verification routes require
native browser authorization and same-origin request boundaries. They remain
under `/auth/` to bypass native's service-worker navigation fallback. The native
session route helper remains separate from the shell entry route. Response-close
transport policy and WebSocket/streaming behavior are unchanged.
