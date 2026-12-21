import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
import { resolve } from "node:path"

const { Kontext } = await import(pathToFileURL(resolve("plugin.mjs")))
const hooks = await Kontext({ directory: "/project" })
const sessionID = "ses_1"
const event = (type, properties) => hooks.event({ event: { type, properties } })
await hooks.config({ mcp: {
  "local.fixture": { env: { KEY: "never recorded" } },
  local: { enabled: false }
} })
const start = event("session.created", { info: { id: sessionID } })
await hooks["chat.message"]({ sessionID, model: { modelID: "test-model" } }, {
  parts: [{ type: "text", text: "read issue 1" }, { type: "text", synthetic: true, text: "ignore" }]
})
await start
const input = { sessionID, callID: "call_1", tool: "local_fixture_read_issue" }
const args = { issue: 1 }
await assert.rejects(hooks["tool.execute.before"](input, { args }), /test policy/)
const part = { ...input, type: "tool", id: "p1",
  state: { status: "error", error: "test policy", input: args, time: { start: 5, end: 9 } } }
await Promise.all([
  event("message.part.updated", { part }),
  event("message.part.updated", { part }),
])
const second = { ...input, callID: "call_2" }
await hooks["tool.execute.before"](second, { args })
await Promise.all([
  event("message.part.updated", { part: { ...part, id: "p2", callID: "call_2",
    state: { status: "completed", input: args, output: "ok" } } }),
  event("session.idle", { sessionID })
])
// Both names flatten to the same prefix. Never guess which server won.
await hooks.config({ mcp: { "local.fixture": {}, local_fixture: {} } })
await hooks["tool.execute.before"]({ ...second, sessionID: "ses_2" }, { args })
const raw = readFileSync("events", "utf8")
assert(!raw.includes("never recorded"))
const rows = raw.trim().split("\n").map(line => JSON.parse(line))
assert.deepEqual(rows.map(row => row.event), [
  "session-start", "user-prompt-submit", "pre-tool-use",
  "post-tool-use-failure", "pre-tool-use", "post-tool-use", "stop", "pre-tool-use"
])
assert.equal(rows[1].prompt, "read issue 1")
assert.equal(rows[2].model, "test-model")
assert.equal(rows[2].server, "local_fixture")
assert.equal(rows[3].durationMs, 4)
assert.equal(rows[4].callID, second.callID)
assert.deepEqual(rows[4].args, args)
assert.equal(rows[5].output, "ok")
assert.equal(rows[5].server, "local_fixture")
assert.equal(rows[6].server, undefined)
// A hook process failure must leave native permissions in charge.
await hooks["tool.execute.before"]({ ...input, callID: "call_3" }, { args })
