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
const part = { ...input, type: "tool", id: "p1", messageID: "m1",
  state: { status: "error", error: "test policy", input: args, time: { start: 5, end: 9 } } }
await Promise.all([
  event("message.part.updated", { part }),
  event("message.part.updated", { part }),
])
const info = { id: "m1", role: "assistant", sessionID, modelID: "test-model", time: { created: 4, completed: 9 },
  tokens: { input: 5, output: 2, reasoning: 1, cache: { write: 0, read: 3 } }, metadata: "never recorded" }
await event("message.updated", { info })
await event("message.updated", { info })
const second = { ...input, callID: "call_2" }
await hooks["tool.execute.before"](second, { args })
await Promise.all([
  event("message.part.updated", { part: { ...part, id: "p2", callID: "call_2", messageID: "m2",
    state: { status: "completed", input: args, output: "ok" } } }),
  event("message.updated", { info: { ...info, id: "m2" } }),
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
assert.deepEqual(rows[6].usage.map(row => row.id), ["m1", "m2"])
assert.deepEqual(rows[6].usage[0], {
  id: "m1", model: "test-model", created: 4, input: 5, output: 2, reasoning: 1, cacheWrite: 0, cacheRead: 3,
  tools: [{ tool: input.tool, callID: "call_1", server: "local_fixture" }]
})
assert.equal(rows[6].usage[1].tools[0].callID, "call_2")
// A hook process failure must leave native permissions in charge.
await hooks["tool.execute.before"]({ ...input, callID: "call_3" }, { args })

const offset = readFileSync("events", "utf8").length
await event("session.created", { info: { id: "child", parentID: sessionID } })
await event("session.idle", { sessionID: "child" })
await event("session.deleted", { info: { id: "child" } })
const child = readFileSync("events", "utf8").slice(offset).trim().split("\n")
  .map(line => JSON.parse(line))
assert.deepEqual(child.map(row => [row.sessionID, row.event]), [
  ["child", "session-start"], ["child", "stop"], [sessionID, "subagent-stop"], ["child", "session-end"]
])
