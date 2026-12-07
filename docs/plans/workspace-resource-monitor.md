# Workspace resource monitoring and limit changes

This is the first-release design, not a description of current CLI behavior.
The motivating failure was a native OpenCode TUI abort after its workspace hit
a 2,048-task cgroup limit. MCP processes multiplied across historical session
directories. Git reported thread creation failures just before the abort.
The TUI, Node and uv failures would be hard to correlate from current usage
alone: tasks exiting can restore headroom before the next status refresh.

## 1. Observe pressure before OpenCode starts

**Owner: workspace runtime.** Start one bounded, stdlib-only guest monitor
after verifying the running container and before starting native OpenCode.
It reads kernel counters directly and survives client exit. A host supervisor
samples verified running registered workspaces, even with no dashboard open.
Its view includes the visible cgroup ancestors and shared host headroom.
Neither sampler needs a
`podman exec` per sample or a native OpenCode query. Guest observations are
informational; they cannot authorize a host change.

Sample tasks (including threads), memory, swap, CPU and I/O limits, usage and
pressure. Include denial, OOM, reclaim and throttling deltas where available.
Check descriptor headroom on verified native processes where readable. Disk
usage stays with the existing explicit TUI size scan; storage limits and
quotas are outside this release. Poll cheap counters about once a second
with a bounded faster cadence during startup or rising pressure. Distinguish
live, saved, unlimited, stale and unavailable values. Key baselines to the
exact run and cgroup identity, so a restart or replacement cannot inherit
another run's counters. Retain a bounded host incident summary of peaks and
denials even if the native UI crashes or the cgroup disappears.

**Gate:** Reproduce fast task pressure on an isolated workspace; observe it
before and after the OpenCode client exits. Verify parent limits and live
external changes are reflected. A missing or unreadable counter must not
become a healthy or zero reading.

## 2. Warn in OpenCode and in both dashboard views

**Owner: native UI and dashboard.** A capability-checked OpenCode V2
[TUI plugin](https://opencode.ai/docs/build/plugins/cli) reads a bounded,
versioned guest snapshot and shows a deduplicated toast and a read-only
resource view. It reports the resource, observed value and ceiling, and
whether an increase succeeded, was withheld, reached its ceiling or could
not be verified. Use the existing host status and bounded incident reporting
on clients without the plugin capability. No MCP server, model prompt or
resource-control RPC is needed.

- **Selected workspace:** Add resource status below the existing gauges.
  Show headroom, saved and live limits, the binding scope, active policy, and
  the last action. Preserve the existing reviewed CPU and memory controls.
- **Top Workspaces box:** Count healthy, warning, critical and unavailable
  states across **all** running workspaces. Provide all-running details and
  a compact status per workspace in the inventory. Keep both wide and compact
  views usable. Dashboard Pause pauses presentation, not the monitor.

Use the existing batched Status refresh with no per-row engine calls or
workspace leases. Demo stays synthetic and read-only views expose no controls.
Apply capability and freshness checks before presenting guest notifications;
the host dashboard uses the verified host view.

**Gate:** With multiple workspaces under different pressures, verify both
views, selection changes, narrow terminals, stale data and monitoring with
the dashboard closed. Confirm OpenCode warnings in an interactive native TUI.

## 3. Raise limits automatically on approved workspaces

**Owner: host resource control.** The first release includes automatic
increases for **tasks, CPU, memory and swap**. Each resource is
independently off until the host user explicitly reviews and saves a finite
ceiling, step and cooldown. Monitor everywhere the readings are verifiable.
Enable an actuator only on a verified backend with sufficient headroom.

| Resource | First-release actuator and constraints |
|---|---|
| Tasks | Increase the exact container's task limit through local Podman. Check ancestor task headroom including sibling use. |
| CPU | Increase the CPU quota on sustained quota throttling with runnable work and spare effective CPU capacity. A saturated host or tighter ancestor quota cannot justify an increase. |
| RAM | Increase the memory ceiling on verified memory pressure, with a host and ancestor reserve. Preserve the swap-only allowance unless a swap increase was independently authorized. |
| Swap | Increase the swap-only allowance only where swap is available and the host has reserve. Translate RAM plus swap for Podman and verify both kernel limits. Do not configure host swap. |
[Podman update](https://docs.podman.io/en/latest/markdown/podman-update.1.html)
supports the cgroup resources. A requested actuator that cannot run must
give a fixed reason and stay inactive.

Reuse the exact-engine, exact-container and readback checks in the existing
host limit update path. Serialize budget decisions across workspaces that
share a parent and use the existing lifecycle gate and stop intent. Require
proof that the container is in an ordinary workspace run before changing it;
recovery readers, staged replacement and uncertain transitions are ineligible.
Use bounded increases only. Verify each affected field and preserve unrelated
limits. A failed readback after submission is uncertain; pause that actuator
and require reconciliation. Live increases do not change saved baselines
or authorize a replay after restart, restore or replacement.

**Gate:** On a disposable host, demonstrate verified live increases for all
four resources. Exercise delegated controllers, insufficient headroom,
cooldowns, external updates, concurrent workspaces and stop races.

## 4. Put policy and permanent limits under `oc-box reset`

**Owner: launcher CLI and documentation.** Introduce a non-mutating
`reset --plan` view. Command help groups options by their effect without
inspecting a workspace. The plan resolves the exact workspace and reports the
required action for a combination of settings:

1. **Save only / next client:** host monitor policies and workspace preferences
   that do not alter the container. Temporary start options do not rewrite
   durable policy. Explain when normal reattach or restart is needed.
2. **Apply in place:** permanent CPU, memory, swap and task limits where the
   underlying contract permits it.
   Support a positively stopped workspace without starting it or replacing its
   OS layer; verify the persisted Podman configuration and confirm
   kernel readback on the next launch. Offer explicit live application only
   on verified supported resources. Keep automatic policy and saved baseline
   separate from one live increase.
3. **Recreate the container OS:** structural changes such as a different
   distro, a changed device mapping or creation-only Podman options. Show
   what the existing rebuild preserves and what it discards.

For settings-only invocations, take the least disruptive verified path.
Preserve plain `reset` as an explicit rebuild; provide `--recreate` for
callers that deliberately want the old rebuild behavior with settings.
If an in-place operation is unsupported, report why and require an explicit
recreation request where recreation would help. Never turn a failed or
uncertain update into a rebuild. Refuse mixed plans that cannot be applied
as reviewed. Use a recoverable, exact-resource intent for the stopped-container
update and registry write; verify rather than guessing which side completed.
Preserve existing ownership, vault and lifecycle fences.

**Gate:** Classify every existing reset option in help and test the routing,
including unchanged settings, mixed options, explicit recreation, and guarded
refusals. Verify that policy-only and supported stopped in-place changes
preserve the container ID, project, private home and an installed OS file.
Update the CLI reference, generated manuals and Bash completion together.
