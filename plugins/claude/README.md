# Kontext plugin for Claude

Runs Kontext inside a session that Claude hosts: a Claude Cowork cloud task
or a Claude Code cloud session. Such a session runs in a fresh Linux VM on
Anthropic's side, so nothing installed on a laptop sees it. A plugin is the
one package Claude loads into that VM.

One plugin serves both products. A workspace gets one zip, with its install
token and API address inside.

## What is in it

```
.claude-plugin/plugin.json   name and version
hooks/hooks.json             eight hook events, all calling one script
scripts/kontext-hook.sh      makes the bundled kontext runnable and calls it
runtime/kontext-linux-*      kontext without the step-safety model, built by build.sh
config.env                   a workspace's key and API address, not in this repo
```

The script does one thing: it copies the binary for the VM's CPU to
`~/.kontext-plugin/bin/kontext`, because plugin files arrive without an exec
bit. Then it runs `kontext plugin-hook <event>`, which is where the logic is
(`internal/pluginsession`):

1. It works out which kind of hosted session this is. Anywhere else it does
   nothing, because the regular install covers that machine.
2. It reads the `KONTEXT_` lines of `config.env`. A value already in the
   environment wins.
3. It writes the daemon's config to `~/.kontext-plugin/managed.json`. The
   token is not in it, only a reference to the environment variable.
4. A hook that finds no daemon starts one. The VM pauses when idle and the
   daemon does not survive that, so this happens again after a pause.
5. While the session's network policy refuses the API host, a tool call is
   denied with a message that says which host to allow and where.
6. It answers the hook as `kontext hook` does on any managed endpoint.

A plugin that cannot set itself up never stops the session. It logs why to
`~/.kontext-plugin/hook.log` and lets the call through. Only two things
block: a policy decision, and the refused API host in step 5.

## Who the user is

The user's email comes from `KONTEXT_USER_EMAIL`, then
`CLAUDE_CODE_USER_EMAIL`, then the account in Claude's config file. A Claude
Code cloud session has the second. A Cowork cloud task has none of them. It
does report its Claude account id, and the API names the user from another
endpoint in the same workspace that reported the same account with an email
of its own: a laptop, or a Claude Code cloud session.

## One row per person in Inventory

Every task is a new VM, so every task enrols as a new endpoint. To keep
Inventory from growing by a row per task, the daemon sends a device key made
from the Claude account id and the kind of session (`cowork-cloud`,
`claude-code-cloud` or `cowork-local-vm`), keyed with the workspace's id. A
Mac sends such a key made from its hardware id.

When a session first reports its key, the API folds away the workspace's
other endpoints with that key that were last seen before it started. So
Inventory lists one row per person and kind of session, next to any session
that is running now. Nothing is deleted: a folded session's calls stay in
Activity.

- Two sessions of one person at once are both listed. The older one can
  drop out for a few seconds when the newer one starts, until it reports
  again.
- A session that names no Claude account sends no key and keeps its own row.
  So does a session whose environment sets `KONTEXT_NO_CLAUDE_ACCOUNT` or
  `KONTEXT_NO_DEVICE_KEY`.
- Sessions on a package older than this keep their rows until someone
  removes them in Inventory.

## When the API host is not allowed

A hosted session reaches the internet through a proxy that lets only listed
hosts through. If the Kontext API is not on the list, the daemon gets no
policy and uploads nothing, and every call would run unchecked and
unrecorded. So the plugin asks the proxy, on session start and before a tool
call, whether it lets the API host through.

- Only a refusal by the proxy blocks. An API that is down, a timeout or a
  proxy error blocks nothing.
- A session that works asks once a minute. A refused one asks on every call,
  so the first call after the host is allowed goes through.
- `KONTEXT_BLOCK_WHEN_REFUSED=0` turns the check off.

What an admin sets up so nobody meets that message:

- **Cowork.** In Organization settings > Capabilities, allow the API host.
  One setting covers every member.
- **Claude Code cloud.** There is no organization-wide list. Create an
  organization-shared cloud environment with the API host under Allowed
  domains and make it the organization default. A member can still use an
  environment of their own. If it lacks the host, their tool calls are
  denied with the instructions.

## Build

The package without a key, the same for every workspace:

```bash
sh build.sh --no-config
```

A workspace's zip:

```bash
cp config.env.example config.env
```

Put the workspace's install token into `config.env`, then:

```bash
sh build.sh
```

Both land in `dist/`. A zip built with `config.env` holds the key: keep it as
you keep the key. An Owner uploads it in Claude under Organization settings >
Plugins & skills and sets it to Required.

## Releases

Every kontext release from 1.26.0 on has the package without a key attached,
built from that release's sources by `.github/workflows/claude-plugin-release.yml`:

- `kontext-claude-plugin-<version>.zip`
- `checksums_claude_plugin.txt`, its SHA-256 in the format of `checksums.txt`

The package is not signed. Claude asks for no signature on a plugin, and the
two programs inside run only on Linux. Whoever adds a key to the package
should check it against the checksum first.

To attach the package to a release that has none, run "Claude Plugin Release"
by hand with the release's tag.

## Test

```bash
sh build.sh --no-config
```

```bash
sh test/smoke.sh
```

The second command plays Claude in a container with nothing installed: the
first hook of a session, a tool call, a pause, six hooks at once, a missing
token, a Cowork task with no email, and a proxy that refuses the API host. It
needs Docker and no Python. The API address points at a closed port, so it
does not cover enrolment, policy or upload.

The Go tests are in `internal/pluginsession` and
`cmd/kontext/plugin_hook_test.go`.

`sh test/check-package.sh <zip> [version]` is the check a package passes
before it is published: no settings file and so no key, no top-level `bin/`,
every file in place and the right version. `sh test/check-package-test.sh`
tests that check.

## Known gaps

- The key sits in the zip and in the VM, readable by every member's session
  and by the agent. Use a token made for the plugin, not the one laptops use,
  so it can be revoked on its own.
- The session runs as root and can rewrite these hooks.
- Every new task is a new VM and a new endpoint. Inventory folds a person's
  earlier ones away, see "One row per person in Inventory", but only when
  the next session of that kind starts.
- A task that is killed in the middle of a turn can lose up to 10 seconds of
  calls. The daemon uploads at the end of each turn and every 10 seconds.
- The first tool call of a session can wait up to 3 seconds for the policy.
  After that it is decided with what the daemon has, which allows.
- Not yet seen in a real session: a deny rule blocking a command, the daemon
  coming back after an idle pause, and the organization-wide Required
  rollout.
