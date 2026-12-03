// The Tasks extension on the wire (2026-07-28 JSON-RPC over stdio, no SDK client:
// the SDK client has no requester for this revision of the extension yet).

import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TASKS = 'io.modelcontextprotocol/tasks'
// Passes the schema (the SDK validates arguments before the tool runs) but nothing
// listens there: the audit fails to connect, so no database is needed for these tests.
const CLOSED_DB = 'postgresql://airlock:x@127.0.0.1:1/none'

const proc = spawn(process.execPath, ['index.mjs'], { cwd: ROOT, stdio: ['pipe', 'pipe', 'ignore'] })
after(() => proc.kill())
const replies = new Map()
let buf = ''
proc.stdout.setEncoding('utf8')
proc.stdout.on('data', (d) => {
  buf += d
  let i
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i)
    buf = buf.slice(i + 1)
    try {
      const m = JSON.parse(line)
      if (m.id != null) replies.set(m.id, m)
    } catch {}
  }
})

let nextId = 1
async function rpc(method, params, { tasks = true } = {}) {
  const id = nextId++
  const _meta = {
    'io.modelcontextprotocol/protocolVersion': '2026-07-28',
    'io.modelcontextprotocol/clientCapabilities': tasks ? { extensions: { [TASKS]: {} } } : {},
    'io.modelcontextprotocol/clientInfo': { name: 'tasks-test', version: '0' },
  }
  proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params: { ...params, _meta } }) + '\n')
  for (let k = 0; k < 150; k++) {
    if (replies.has(id)) return replies.get(id)
    await new Promise((r) => setTimeout(r, 100))
  }
  throw new Error(`no reply to ${method}`)
}

async function until(taskId) {
  for (let k = 0; k < 50; k++) {
    const r = await rpc('tasks/get', { taskId })
    if (r.result?.status !== 'working') return r
    await new Promise((res) => setTimeout(res, r.result.pollIntervalMs ?? 200))
  }
  throw new Error('task never finished')
}

test('server/discover advertises the Tasks extension', async () => {
  const r = await rpc('server/discover', {})
  assert.ok(TASKS in (r.result.capabilities.extensions ?? {}))
})

test('an audit becomes a task for a client that declared the extension', async () => {
  const r = await rpc('tools/call', { name: 'audit_supabase_rls', arguments: { db_url: CLOSED_DB } })
  assert.equal(r.result.resultType, 'task')
  assert.equal(r.result.status, 'working')
  assert.ok(r.result.taskId && r.result.ttlMs > 0 && r.result.pollIntervalMs > 0)
  const done = await until(r.result.taskId)
  assert.equal(done.result.resultType, 'complete')
  assert.equal(done.result.status, 'completed')
  // The task's result is the ordinary tool result — here, the connection error.
  assert.equal(done.result.result.isError, true)
  assert.match(done.result.result.content[0].text, /Airlock error/)
})

test('without the extension the same call answers synchronously', async () => {
  const r = await rpc('tools/call', { name: 'audit_supabase_rls', arguments: {} }, { tasks: false })
  assert.notEqual(r.result.resultType, 'task')
  assert.equal(r.result.isError, true)
})

test('quick tools never become tasks', async () => {
  const r = await rpc('tools/call', { name: 'generate_fix', arguments: { finding_kind: 'rls_disabled', table_name: 'x' } })
  assert.notEqual(r.result.resultType, 'task')
  assert.match(r.result.content[0].text, /ENABLE ROW LEVEL SECURITY/i)
})

test('tasks/update is refused (no Airlock task waits for input); unknown ids are refused', async () => {
  const r = await rpc('tools/call', { name: 'get_findings', arguments: { db_url: CLOSED_DB } })
  const upd = await rpc('tasks/update', { taskId: r.result.taskId, inputResponses: {} })
  assert.equal(upd.error?.code, -32602)
  const unknown = await rpc('tasks/get', { taskId: 'nope' })
  assert.equal(unknown.error?.code, -32602)
})

test('tasks/cancel on a finished task leaves it as it was', async () => {
  const r = await rpc('tools/call', { name: 'get_findings', arguments: { db_url: CLOSED_DB } })
  await until(r.result.taskId)
  const c = await rpc('tasks/cancel', { taskId: r.result.taskId })
  assert.equal(c.result.resultType, 'complete')
  const g = await rpc('tasks/get', { taskId: r.result.taskId })
  assert.equal(g.result.status, 'completed')
})
