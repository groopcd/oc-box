# Subagent parity for Factory agents

[Documentation](../README.md) / [Design records](README.md)

Status, 27 December 2026: **approved, mostly built; not publishable yet**. A
failed check still blocks apply: applying changes whose check also failed before
them was proposed and declined.

## Where it stands

Built on `feat/factory-subagent-parity`, tested at `a6d9acbe`: the setup
snapshot, subagent rules and subagents, `ask` confirming shell commands and
configuration edits, the open network with host and local addresses refused, keys
kept outside or given only to listed local servers, kept work after failed
checks, checks tried before building, package and service requests with the
planner as supervisor, and removal of the old workflows.

Checked at `a6d9acbe`: openSUSE Tumbleweed and Fedora virtual machines with real
rootless Podman and a fake model (no SELinux denial from Factory), including
`ask`, host addresses, requests and an upgrade from the development branch. Real
model runs used an earlier commit, `fc83ffc9`.

Built since, tested in a workspace container and not on a virtual machine:

- The fixes of an independent security check. An agent's server starts from
  committed content after installing, the virtual environment is off its `PATH`,
  only skill folders and listed plugin options are shared, edits through
  committed links to configuration are asked about, and the conflict resolver
  takes no configuration from agents' work.
- The plan lists the MCP servers builders get, local servers of a project's own
  configuration start only when listed, your `policies` outrank the project's as
  in the workspace, and the documentation describes what agents can do.

**Blocks publishing:** the virtual machine check of the final commit.

To close phase 2: repeat the virtual machine check on the final commit, then
report.

The full suite has three failures that the development branch also has: the
thread count in `test_podman_uninstall_guest` and two release pruning tests in
`test_installation_prune`.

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
4. Builders and the conflict resolver get the full set; since the security check
   the resolver, which works on the builders' changes, takes no project
   configuration and no local servers. The planner may read and use the web, but
   not edit or run commands, and gets no MCP servers or tools. Reviewers stay as
   they are.
5. The old review and Python implementation workflows are removed. No stable
   release has shipped them.
6. `opencode-sandbox` stays off in agents, as in the workspace. It is for
   OpenCode used without oc-box.
7. The private network with DNS and a wider proxy, for now.
8. A local service is reachable only when the user or the run's model enables it.
9. MCP tools run without asking where the subagent rules allow it.
10. Agents can get packages they need, agreed with whatever controls the run.
11. The planner may replace a check that fails on the unchanged code, but drop
    none, and the plan shows what it replaced.
12. A local server starts only when the user listed it, also one that the
    project's own configuration defines.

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
| Python and npm packages installed by the agent | Work, inside its own folder | |
| System packages installed by the agent | Refused: the agent is not root | A request to the engine |
| A system package installed by the workspace while an agent runs | The running agent can use it at once (tried with `tree`) | |

`opencode-sandbox` shows why copying the setup is not enough, although agents do
not need it: it must be left switched off, not merely copied. Without its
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
planner (for the planner without the MCP servers, for the resolver without local
ones). The host never reads it. It
copies listed things only:

- `AGENTS.md` and instruction files, copied, and the skill, plugin and other
  folders of the configuration with the packages plugins import, bound read only,
  since they can be large;
- from the configuration: `plugins`, `policies`, `instructions`, `skills`,
  `agents` definitions, a few plain settings, `websearch`, and for each MCP
  server how to start it, or a relay address; your `policies` go into the agent's
  user-level configuration too, so that a project's cannot override them;
- never providers, credentials, sign-ins, permission rules or the data folder.

Paths are rewritten to where the agent finds them. The engine also sets
`OC_BOX_CONTAINER` and `OPENCODE_DISABLE_SANDBOX` as the workspace has them. A
listed local server's command line is copied as it is, so the plan lists each
server with, for a local one, its program and the names of its variables, never
a command line or an address. Reviewers get none of this.

The committed project configuration can define servers too, and the agent's own
OpenCode reads it. So builders get a policy denying by name each unlisted local
server it declares, a guard plugin removes any other local server that is not
listed, and a planner gets a policy denying every MCP server. See
[the invariants](../architecture-invariants.md).

### Rules

| Run permission | Builder and resolver |
| --- | --- |
| `ask` | The `general` subagent's rules, with every shell command confirmed |
| `auto` | The same, with every `ask` turned into `allow`; `deny` stays |

The planner's session allows only reading and the web, as far as those rules do.
For builders and the resolver, MCP tools follow the same rules, so they run
without asking where the rules allow them, including tools that post or delete
something. Adding an `ask` rule to the OpenCode configuration covers subagents
and Factory alike.

### Subagents and background work

An agent is done only when its session and every child session are idle, no
background command is running (one left for two minutes no longer counts), no
approval waits on any of them and no input is queued. Approvals are read for all
sessions of the agent's server and say when a subagent asked. Subagents spend the
agent's model budget and can use only the run's model, the only one relayed.

### Packages and other requests

An agent can already install Python and npm packages for itself. It cannot
install system packages, and nothing it installs reaches the check copy. A
request tool covers both, and local services: the agent names what it wants and
why.

The planner's session stays open as the run's supervisor. It is read only. It can
approve, refuse with a reason or suggest something else, and the agent can reply.
The reviewers take no part, so they stay independent. The user sees every
request and decision. A request spends the run's model budget.

| Request | Effect | Who decides |
| --- | --- | --- |
| Python or npm package for the run | Also installed in the other agents' and the check copies | The supervisor |
| System package | Installed by the engine into the workspace container, which the main session shares until `oc-box reset` | The user; the supervisor if the run allows it |
| Local service | That host and port are opened to the run | The supervisor for services on the user's list; otherwise the user |

The engine enforces the limits whatever the supervisor says: package names only,
from the public Python and npm registries or the distribution's configured
repositories, with no addresses, files or options. A system package's scripts run
as root in the workspace container, outside the agent sandbox, which is why it is
not the supervisor's by default. A local service that runs commands would be a way
out of the sandbox, which is why the supervisor cannot open an unlisted one.

As built (step 2f): the tool is `factory_request`; a decision the supervisor cannot
give goes to the user; package copies take Python wheels only and no npm scripts;
system packages take no version. See the [CLI reference](../cli.md#factory--package-and-service-requests)
and [the invariants](../architecture-invariants.md).

### Network

The private network namespace stays. The changes are a DNS forwarder, a proxy
that also carries plain HTTP and other ports, and `NODE_USE_ENV_PROXY`. Only
public addresses are reachable. A local or private service, such as a model
server, is reachable only when its host and port are enabled (see above). The
engine can still ask about each new website, but no run option turns that on.
Programs that ignore proxy settings, such as SSH and raw TCP or UDP clients,
still do not work.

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
Reviewers have no web or MCP tools, except that the user can let the second
reviewer fetch pages (phase 5), and checks run offline. A builder's diff can
still carry text written to mislead a reviewer, and a page can mislead a
reviewer that reads it, which can also send out what it reads.

### Accepted limits

The maintainer accepted these after the security review.

- `ask` confirms the agent's shell commands and edits of configuration. An agent
  can still edit a script that the project's own plugin or MCP server runs, and
  it then runs without a prompt, with the listed servers' keys available.
  Formatters are not among them: they are off in `ask`.
- Skill folders from the user's setup are shared whole (each folder that is
  shared), and allowed plugin settings are passed to agents as written, so a
  secret placed in either reaches agents. Nothing filters it.
- The supervisor approves npm packages without asking the user. A later agent's
  listed Node MCP server could load one while holding its key. It was found by
  reading the code, not demonstrated. Listed keys are readable by agents anyway.
- The check for links to keys knows the usual key and sign-in files and
  OpenCode's data folder, not every place a secret may be kept.
- Check verdicts, those of the user's required checks too, are what the engine in
  the workspace container reports, so a hostile workspace could report a pass.
  Wanted later, not built: the host runs the required checks itself.

## Build plan

Step 2.0 comes from the real runs.

| Step | Milestone | Done when |
| --- | --- | --- |
| 2.0 | Finished work is not lost to a bad check | The planner sees how its checks do on the unchanged code and can replace one that cannot run; the plan shows it; a run whose checks failed keeps its work until discarded, still without apply |
| 2a | Old workflows removed | Their commands, screens, tests and documentation are gone; the orchestrator tests pass |
| 2b | Setup snapshot and container variables | Instructions, skills, plugins and a shell command work in an agent |
| 2c | Subagent rules, subagents and background work | Both engine gaps have a test that fails before and passes after |
| 2d | Network | DNS and plain HTTP work; private addresses are refused unless named |
| 2e | MCP servers and web search | Servers are ready before the first prompt; a failure shows a fixed reason |
| 2f | Package and service requests with a supervisor | A missing test tool is requested, approved and present in the check copy |
| 2g | Screens, documentation and invariants | The approval screen lists tools and keys; the invariants match |

Step 2 changes these written rules in
[Architecture invariants](../architecture-invariants.md): agents get more than
model, note and approved-host sockets; named keys may enter a sandbox; the
planner loads more than the project's configuration and stays open during the
run; and the engine may install packages in the workspace container.

## Not tested

OAuth and stored web search sign-ins (agents do not get them), a local model
server through a named address, and real models using MCP servers. No virtual
machine run has used MCP servers or their relay, shown the plan's list or tried
the block on unlisted servers, and none covers a commit after `a6d9acbe`.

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
| 8 | UI checking: a headless browser and screenshot checks (screenshot checks built; no browser tool for agents and no pictures in Studio) |
| 9 | Staged tasks, a queue, schedules, more package managers, research reports, a study of older kernels without weakening the sandbox |
| 10 | Stable release: documentation, security audit, virtual machine acceptance |

Phases 5 and 6 are built; see [the invariants](../architecture-invariants.md)
and the [CLI reference](../cli.md). Saved run reports are the one exception to
the rule that goals, plans and findings stay in memory.

## Reproducing

```bash
uv run --no-project --with-editable . --with cryptography \
  python -B tools/prototypes/factory_parity/probe.py
```

Run it inside a workspace container. It copies the setup from
`~/.config/opencode` (`--setup` selects another) and sends real web and MCP
requests.
