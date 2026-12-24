# Design and investigation records

[Documentation](../README.md) / Design records

Plans preserve the reasoning and observations from a particular stage of
development. A plan's original proposal, later implementation and validation
updates are distinct; read its source and scope qualifications.

- [Exit-time history synchronization timeout](exit-sync-activity-timeout.md):
  investigation, recovery design and follow-up observations.
- [Native 2.3 recovery preparation for stable 1.6](native-2.3-recovery.md):
  historical scope and original validation requirements, not a new host pass.
- [Factory inside OpenCode](factory-native-ui.md): the native screens (reading
  is built), the container-to-host channel, its security and the build plan.
- [Host-owned terminal input](trusted-terminal-input.md): possible clipboard
  and click authorization outside a raw PTY input stream.
- [Browser workspace runtime](web-runtime.md): workspace layouts,
  deferred TLS preparation and remaining named sign-in gates.
- [Workspace resource monitoring and limit changes](workspace-resource-monitor.md):
  continuous monitoring, OpenCode warnings, bounded increases and reset planning.
- [Stable 1.8 and development 1.9](stable-1.8-devel-1.9.md): initial feature
  parity, release gates, and the bug/security backport policy.

For current commands, use the [CLI reference](../cli.md). For acceptance
status and publication requirements, use [Testing](../testing.md) and the
[1.7 release notes](../releases/1.7.md).
