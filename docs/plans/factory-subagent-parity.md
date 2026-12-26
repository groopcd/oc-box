# Subagent parity for Factory agents

[Documentation](../README.md) / [Design records](README.md)

Status, 26 December 2026: **design, not built**. A trial is done; the design
below waits for approval.

## Goal

A Factory builder can use what an OpenCode `general` subagent can use in the
same workspace (tools, web, MCP servers, plugins, skills and instructions),
while Factory keeps its file sandbox and its apply confirmation.

## Decided

1. Agents stay sandboxed: a private copy of the committed files. The workspace
   home, uncommitted and ignored files and the checkout stay hidden. Running
   agents as ordinary subagents in Git worktrees was rejected, because they
   could read every secret in the workspace and edit the checkout.
2. Permission rules come from the workspace's `general` subagent, not from
   Factory's own deny list.
3. A tool gets only the keys the user names for it. The model key stays outside.
4. Builders and the conflict resolver get the full set. The planner may read and
   use the web and MCP tools, but not edit or run commands. Reviewers stay as
   they are.
5. The old review and Python implementation workflows are removed. No stable
   release has shipped them.

## Trial

[`tools/prototypes/factory_parity/probe.py`](../../tools/prototypes/factory_parity/probe.py)
runs one real Factory sandbox with stock OpenCode 2.6.7 on source `d0efa76`,
inside a workspace container on Linux 7.3. A fake model makes the tool calls;
web and MCP calls are real. It is not a host acceptance run.

| Capability | Result | What it needs |
| --- | --- | --- |
| HTTPS from `webfetch`, `curl`, Git and Node | Works through the existing proxy; Node needs `NODE_USE_ENV_PROXY=1` | A mode that allows every public host |
| Plain HTTP | Fails: the proxy only opens tunnels to port 443 | Extend the proxy |
| Name lookup | Fails: the private network has no DNS. A tool that checks an address before fetching refuses | A DNS forwarder. Binding port 53 in a private namespace works; the forwarder is not built |
| `websearch` | "Web search cancelled" with no provider configured; works with `websearch.provider` set to `exa`, without a key | Set the provider |
| Remote MCP server without sign-in (Exa) | Works | |
| Local MCP servers started with `uvx` (DuckDuckGo) and `npx` (Brave Search) | Work, and are downloaded on every agent start; connected after about 5 s, and missing from a turn that starts at once | Wait for the servers before the first prompt |
| MCP key in an environment variable | Reached the service, which refused the dummy key | Pass only named variables |
| Global `AGENTS.md` and skills | Work from a copy in the agent's configuration folder | A setup snapshot |
| Plugins | Load from a copy together with their `node_modules` | See below |
| Nested subagents | Run | See below |

`opencode-sandbox` shows why copying the setup is not enough. Without its
packages it does not load. With them, but without the container's
`OPENCODE_DISABLE_SANDBOX`, it blocks **every** shell command. Factory builds an
agent's environment from nothing and refuses `OPENCODE_*` extras, so it has to
set this itself. With the variable, the shell works and all plugins load.

The `general` subagent's resolved rules in this setup were: allow everything,
ask before reading `.env` files, ask before shell commands (from the user's own
configuration), deny questions and the browser. They did **not** deny starting
subagents, although the OpenCode documentation says they do by default. So the
rules must be read from the workspace, not written down in Factory.

The trial also found two gaps in Factory's engine that parity would open:

1. **An agent counts as done when its own session is idle.** With a subagent
   running a 20-second command, the parent was idle after 0.8 s. Factory would
   stop the agent and lose that work.
2. **A subagent's question is not seen.** A subagent inherits the session's
   rules, and its approval request belongs to its own session. Factory reads
   only the agent's session, so the agent would wait until its time limit.

## Real runs on Factory as it is

Five runs on the same source, with GitHub Copilot (`claude-sonnet-5` for every
role; one run used `gpt-5.3-codex` as reviewer) on a small synthetic project.
The coordinator, engine, sandbox, relay, agents and model were real. `podman
exec`, the workspace owner and the workspace server were stand-ins. About 111
model requests and 713,000 tokens.

Two runs reached apply. Three ended with `failed (checks)`, which deletes the
finished work:

| Cause | What happened |
| --- | --- |
| The planner proposed a check that cannot run | `python -m pytest` without pytest installed, in two runs. Those checks failed on the unchanged code too, and in one run both reviewers approved |
| The change added a dependency | The check copy installs the unchanged requirements, so the new import failed |

In the third failed run an agent was also refused network access, pinned a
version from memory that was not the latest, and a reviewer without network
confirmed it as the latest.

Smaller findings: the two reviewers run one after the other; a failed check is
reported with the detail `Review 2 of 2`; and a `run` permission answer can list
the same pattern twice.

## Design

### Setup snapshot

The engine builds it inside the workspace for each builder, resolver and
planner. The host never reads it. It copies listed things only:

- `AGENTS.md`, skills and plugins, and the packages plugins import (bound read
  only rather than copied, since they can be large);
- from the configuration: `plugins`, `permissions` and `agents` rules,
  `websearch`, and for each MCP server only its type, command or URL, timeout
  and whether it is enabled;
- never providers, credentials, sign-ins or the data folder.

Plugin paths are rewritten to the copy. The engine also sets
`OC_BOX_CONTAINER`, `OPENCODE_DISABLE_SANDBOX` and `PIP_REQUIRE_VIRTUALENV` as
the workspace has them. A command line or URL that itself contains a key would be
copied with it, so the plan approval screen lists each server, its command or
address and its named variables. Reviewers get none of this.

### Rules

| Run permission | Builder and resolver |
| --- | --- |
| `ask` | The `general` subagent's rules, unchanged |
| `auto` | The same, with every `ask` turned into `allow`; `deny` stays |

The planner also denies editing and shell commands. MCP tools follow the same
rules, so they run without asking where the rules allow them, including tools
that post or delete something. Adding an `ask` rule to the OpenCode
configuration covers subagents and Factory alike.

### Subagents and background work

An agent is done only when its session and every child session are idle, no
background command is running, no approval waits on any of them and no input is
queued. Approvals are read for all sessions of the agent's server and name the
subagent that asked. Subagents spend the agent's model budget. A subagent that
asks for another model fails with a fixed reason, because only the run's model
is relayed.

### Network

The private network namespace stays. The changes are a DNS forwarder, a proxy
that also carries plain HTTP and other ports, and `NODE_USE_ENV_PROXY`. Only
public addresses are reachable. A local or private service, such as a model
server, is reachable only when the user names its host and port. Asking before a
new website is off by default and stays available as a run option. Programs that
ignore proxy settings, such as SSH and raw TCP or UDP clients, still do not work.

Sharing the container's network instead would fix those, but agents could then
reach every service on the container's and host's loopback addresses, and one
that runs commands would be a way out of the sandbox.

### Keys

| Key | Where it stays |
| --- | --- |
| Model | Outside the sandbox, as now |
| Local MCP server | The named variables are set inside the sandbox |
| Remote MCP server with header keys | A relay outside adds the header, like the model relay |
| OAuth MCP sign-in, or a web search provider that needs a stored sign-in | Not available at first; the run says so |

### Threat model

What gets worse: an agent that reads a hostile web page, MCP result or package
can send anything it can read to anywhere public. That is the committed files
and history, the named keys and the copied setup. It can also act through MCP
tools that change things elsewhere.

What stays: agents cannot read the workspace home, uncommitted or ignored files,
or write to the checkout. Nothing is applied without the host confirmation.
Reviewers have no web or MCP tools, and checks run offline. A builder's diff can
still carry text written to mislead a reviewer.

## Build plan

Step 2.0 comes from the real runs and was not part of the approved plan.

| Step | Milestone | Done when |
| --- | --- | --- |
| 2.0 (proposed) | Finished work is not lost to a bad check | The planner knows which tools a check has; a check that cannot run is shown with the plan; a run whose checks failed keeps its results; a check that also failed on the unchanged code can be applied after an acknowledgement |
| 2a | Old workflows removed | Their commands, screens, tests and documentation are gone; the orchestrator tests pass |
| 2b | Setup snapshot and container variables | Instructions, skills, plugins and a shell command work in an agent |
| 2c | Subagent rules, subagents and background work | Both engine gaps have a test that fails before and passes after |
| 2d | Network | DNS and plain HTTP work; private addresses are refused unless named |
| 2e | MCP servers and web search | Servers are ready before the first prompt; a failure shows a fixed reason |
| 2f | Screens, documentation and invariants | The approval screen lists tools and keys; the invariants match |

Step 2 changes these written rules in
[Architecture invariants](../architecture-invariants.md): agents get more than
model, note and approved-host sockets; named keys may enter a sandbox; and the
planner loads more than the project's configuration.

## Not tested

OAuth sign-ins, the header relay, stored web search sign-ins, image and
classification tools, a local model server through a named address, the DNS
forwarder, real models using these tools, and any host or virtual machine run.

## Roadmap

| Phase | Work |
| --- | --- |
| 1 | This trial and design |
| 2 | Subagent parity; remove the old workflows |
| 3 | Real tasks and providers, in Tumbleweed and Fedora virtual machines |
| 4 | Work is not lost: retry or drop a builder, fix rounds, re-verify on newer commits, live usage |
| 5 | Verification: the user's own required checks, a second reviewer model, opt-in saved run reports |
| 6 | Steering: comments on plans and diffs, "ask me first" |
| 7 | Terminal and desktop alerts; Factory in Studio over SSH |
| 8 | UI checking: a headless browser and screenshot checks |
| 9 | Staged tasks, a queue, schedules, more package managers, research reports, a study of older kernels without weakening the sandbox |
| 10 | Stable release: documentation, security audit, virtual machine acceptance |

Saved run reports (phase 5) will change the rule that goals, plans and findings
stay in memory.

## Reproducing

```bash
uv run --no-project --with-editable . --with cryptography \
  python -B tools/prototypes/factory_parity/probe.py
```

Run it inside a workspace container. It copies the setup from
`~/.config/opencode` (`--setup` selects another) and sends real web and MCP
requests.
