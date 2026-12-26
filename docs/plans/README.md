# Design and investigation records

[Documentation](../README.md) / Design records

Plans preserve the reasoning and observations from a particular stage of
development. A plan's original proposal, later implementation and validation
updates are distinct; read its source and scope qualifications.

## Launcher and workspaces

- [Factory inside OpenCode](factory-native-ui.md): the native screens, the
  container-to-host channel, its security and the build plan.
- [Exit-time history synchronization timeout](exit-sync-activity-timeout.md):
  investigation, recovery design and follow-up observations.
- [Known-working native OpenCode fallback](native-runtime-fallback.md): update
  preflight and the pending automatic fallback.
- [Workspace resource monitoring and limit changes](workspace-resource-monitor.md):
  first-release design for monitoring, warnings, increases and reset planning.
- [Host-owned terminal input](trusted-terminal-input.md): possible clipboard
  and click authorization outside a raw PTY input stream.
- [Host uninstall](uninstall.md): launcher-only removal and the pending full
  cleanup.
- [Podman 5.8.1 uninstall evidence](uninstall-podman-diagnostic.md): source
  audit and guest diagnostic.

## Parts that `oc-box web` uses

- [Manager tab binding](studio-manager-tab-binding.md): origins, pairing and
  manager document possession.
- [Stock plain-text Send](studio-manager-stock-send.md): Send from the Original
  OpenCode view.
- [Chat transcript check after Send](studio-manager-chat-updates.md): the single
  follow-up read in Send-only mode.
- [Conversation reader](web-studio-conversation.md): bounded transcript
  projection.
- [Text Send](web-studio-send.md): the strict send operation and its outcomes.
- [Transcript view](web-studio-transcript-view.md): plain-text transcript
  component.
- [Composer smoke receipt](web-studio-composer-view.md): dated browser check of
  the composer.
- [Guest duplex worker](web-guest-duplex-worker.md): private byte tunnel into
  the container.
- [Browser worker drain](web-guest-worker-drain.md): accounting for accepted
  connections.

## Internal parts that are not activated

- [Browser workspace runtime](web-runtime.md): named sign-in, TLS preparation
  and remaining gates.
- [Staged named enrollment](web-enrollment-stage.md): host-reviewed account
  enrollment.
- [Named owner and stop fence](web-named-stop-fence.md): durable stop intent for
  a named owner.
- [Named Studio browser controller](web-named-studio-browser.md): selection,
  transcript and Send from the page.
- [Named recent-session catalog](web-named-studio-catalog.md): bounded session
  list.
- [Named chat dispatcher](web-named-studio-chat.md): conversation and Send
  routes.
- [Named selection](web-studio-named-selection.md): binding a page selection to
  the named owner.
- [Page selection registry](web-studio-selection.md): approved session per page.
- [Conversation route backend](web-studio-read-route.md): one authenticated read.
- [Shell composition](web-studio-shell-composition.md): first-party Chat inside
  the earlier web shell.
- [Guest admission](web-studio-guest.md): confirmation and page grants for a
  guest.
- [Stock composer context](studio-manager-stock-composer.md): provider, model
  and agent projections.
- [Control attach exchange](web-studio-attach-exchange.md): unwired handshake on
  the control stream.

## Records of removed or superseded work

- [Studio browser manager plan](studio-browser-manager.md): the plan to make
  every manager tab functional.
- [Studio integration gates](studio-integration-gates.md): earlier
  authorization, stop and removal gates.
- [Stock runtime contracts](studio-stock-contracts.md): native and Podman
  guarantees wanted for full Studio.
- [Owning guest proof](web-studio-guest-owner.md): original workspace owner
  evidence.
- [Guest chat provider fixture](web-studio-guest-provider.md): disposable
  in-container provider.
- [Private managed Gateway](web-studio-managed-gateway.md): includes the durable
  guest fence that still ships.
- [Stable 1.8 and development 1.9](stable-1.8-devel-1.9.md): initial feature
  parity, release gates, and the bug/security backport policy.

For current commands, use the [CLI reference](../cli.md). For acceptance status
and publication requirements, use [Testing](../testing.md),
[Project status](../project-status.md) and the
[release records](../releases/README.md).
