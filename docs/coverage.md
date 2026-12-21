# Agent support matrix

This matrix is the source of truth for Kontext agent support. “Supported” is
not a logo on a list: it means we state exactly which lifecycle events reach
Kontext, which of those can stop an action, and how the integration is
installed.

The decision path and local authorization ledger are the same for every
supported hook. What varies is the event surface the agent exposes.

## Live agent support

| Agent | Events recorded | Can block | Installation | Status and limits |
| --- | --- | --- | --- | --- |
| Claude Code | Session start/end; user-prompt-submit; pre-tool-use; successful and failed post-tool-use; stop and subagent-stop | Pre-tool-use only | `kontext setup` installs a managed Claude Code hook configuration | Supported. Session lifecycle, stop and subagent-stop hooks run asynchronously, so they record context but do not hold up the agent. |
| Claude Cowork | The Claude Code hook event format: session start/end, pre-tool-use, and successful or failed post-tool-use | Pre-tool-use only | Configure the Cowork hook to invoke `kontext hook --agent cowork …` | Supported at the hook-protocol level. Cowork runs Claude Code inside a per-session VM; deployment and hook configuration are owned by that environment, not by `kontext setup`. |
| Codex | Session start; pre-tool-use; post-tool-use; user-prompt-submit; stop | Pre-tool-use. Codex can also receive a block result for post-tool-use or user-prompt-submit events. | `kontext setup` adds user hooks and enables the Codex hooks feature; trust the hooks once in the Codex CLI's `/hooks`. | Supported. User-scoped setup is currently macOS-only. Hook status verifies the configuration, not that a hook has executed. |
| Cursor (IDE agent and `cursor-agent` CLI) | Session start/end; prompt submit (IDE only); pre-tool-use for shell, read, write, delete, grep and subagent calls; MCP calls through `beforeMCPExecution`/`afterMCPExecution`, which name the server; successful and failed post-tool-use; stop | Pre-tool-use only | Managed installs write `/Library/Application Support/Cursor/hooks.json`, which Cursor reads before team, project and user hooks and a user cannot turn off. Self-serve installs write the user's `~/.cursor/hooks.json`, leaving out events an earlier machine-wide file already covers. | Supported from Cursor 2.4. Cursor's WebSearch and WebFetch tools fire no hook, so they are neither recorded nor blockable. A hook that crashes or times out lets the call run. |
| Antigravity (app, CLI and IDE) | Session start; prompt submit (the first model call of a run); pre-tool-use for every tool, with MCP calls named after their server; successful and failed post-tool-use; stop | Pre-tool-use only | `kontext setup` adds a named `kontext` hook to `~/.gemini/config/hooks.json`, which every Antigravity surface reads without a restart | Supported from 2.29.0. Antigravity documents no machine-wide hooks file, so a person can switch the hook off; Inventory then reports it as not wired, and a self-serve daemon restores it. Organization packages do not install it. Hooks carry no tool output, and a command that exits non-zero reports as a success. A sub-agent is its own session. A hook that crashes or times out blocks the call in Antigravity, so the installed command passes when the binary is missing. |
| OpenCode v1 | Session creation, prompt, tool requests, terminal tool outcomes including failures, idle, subagent stop and deletion | Pre-tool-use only | Per-user `plugins/kontext.js` loaded at startup | Tested on macOS with 1.19.4. Isolated homes need their own plugin. See the limits below. |
| Other agents | — | — | — | Not yet a shipped integration. A compatible hook adapter can use the local runtime, but it is not covered by this matrix until its event contract and enforcement behavior are documented and tested. |

Managed Claude hooks identify Cowork from the working directory, transcript
path, or session path under the current user's Claude session storage. Both
`local_<uuid>` session directories and Claude's eight-character lowercase
hexadecimal session directories are recognized.

For Cedar v2 policy scoping, Claude Cowork uses the Claude Code agent identity.
Its `mcp__workspace__bash` tool is evaluated as a shell, including shell block
rules. Hook and ledger records still identify the agent as Cowork.

### OpenCode v1

The plugin awaits the local decision in `tool.execute.before`. A deny throws
before execution. An allow, a missing binary or a timeout leaves OpenCode's
permissions in charge. The plugin can be disabled or replaced by the user.
It cannot cover a call that skips OpenCode's plugin callbacks, or a later
plugin's changes to arguments. A terminal `message.part.updated` supplies the
outcome even when the tool fails and the after callback never runs.
An interrupted client may exit before delivering its last event.

The Cedar agent ID is `anomaly-opencode`, independent of the model. The adapter
normalizes native tools such as `bash` and `read` and matches MCP servers by
the prefix OpenCode adds to each tool. If two server names produce the same
prefix or both match, the adapter keeps the native tool name. Catalog lookup
can resolve remote MCP aliases from unambiguous enabled HTTP(S) servers in
readable user and project JSON or JSONC. Dynamic configuration, conflicting
names or an unreadable layer can prevent a match.

Discovery checks for the CLI, app and user configuration. Last activity uses
modification times from the legacy storage tree, SQLite database and write-ahead
log without reading session contents. The authority scan reports user shell
permissions, configured MCP servers and plugin names. It includes MCP and
plugin metadata from up to 32 recent OpenCode working directories observed
by the daemon under the user's home. It does not execute plugins or inventory
their source. Project permissions do not replace the reported user default.

An idle event records a stop because the user can resume the session. Deletion
records a session end. A child session retains its own ledger ID. When OpenCode
reports its parent, the child's idle event also records a subagent stop on the
parent. When OpenCode supplies the delegated session ID on a terminal Task
result, the parent action records it as `context_json.hook_metadata.child_session_id`
alongside the existing session and tool call IDs. Missing results leave the
call unlinked. Prompt turns, tool calls and tool-linked model usage share the
existing ledger and capture settings.
The plugin buffers counters for up to 256 assistant messages per session
and sends them on idle or deletion. Interrupted sessions can lose buffered
usage. Token counts do not imply a known price.

`kontext doctor` reports installed wiring and the most recent local pre-tool
decision, including Cedar mode and verdict when available. Start a new session
and make a tool call to check a fresh decision. The Claude Code verification
probe does not exercise the OpenCode plugin.

Session and tool exports use the existing collector protocol. Set
`KONTEXT_OPENCODE_EXPORTS=1` **on the daemon** only with a collector that
accepts OpenCode wiring, prompt turns and usage. Otherwise hosted inventory
stays discovery-only and these turns and usage remain pending locally.

## What every supported hook records

For each event that reaches the runtime, Kontext records the agent, session,
event type, tool name, available tool input and outcome, policy decision, and
redacted evidence in the local authorization ledger. Managed deployments can
also export those records to the Kontext dashboard.

The fields are limited by the event sent by the agent. In particular, Kontext
does not reconstruct full model reasoning or conversation history, and it does
not claim an action completed when it only received a pre-action event.

## Enforcement boundary

Enforcement is available only where the agent offers a synchronous callback
before the consequential action runs. That is why the matrix calls out the
exact blocking points instead of describing an entire agent as simply
“enforced.” Start in observe mode, inspect the resulting ledger, then enable
the boundaries you are prepared to own.

## Deployment support

`kontext setup` is the self-serve managed deployment path. It currently
supports macOS and installs the local daemon plus the supported hook set. On a
managed Mac the package owns the machine-wide files and the user daemon handles
Antigravity and OpenCode. A cloud or managed-agent environment can run the same local
runtime next to the agent, provided it configures one of the supported hook
contracts and supplies the required local storage and daemon lifecycle.

For the runtime model and data boundary, see the [Guard documentation](guard.md).
