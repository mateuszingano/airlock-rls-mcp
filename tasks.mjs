// Background audits — the official Tasks extension (io.modelcontextprotocol/tasks,
// schema 2026-07-28; https://github.com/modelcontextprotocol/ext-tasks).
//
// A client that declares the extension in a request's capabilities gets a task
// handle back from the audit tools at once (resultType "task") and polls
// tasks/get until the audit is done; the agent isn't blocked on a big schema.
// Every other client — and every 2025-era connection, which carries no per-request
// capabilities — gets the same tool, synchronous, exactly as before.
//
// SDK 2.4 has no receiver for this revision of the extension (the package
// @modelcontextprotocol/ext-tasks only serves the 2025-11-25 one), so it is wired
// here on the low-level server: the capability, tasks/get|cancel|update, and the
// tool callback that answers with a handle. Tasks live in this process (stdio:
// one process per client) for TASK_TTL_MS.

import { randomUUID } from 'node:crypto'
import { CLIENT_CAPABILITIES_META_KEY, ProtocolError, INVALID_PARAMS } from '@modelcontextprotocol/server'
import * as z from 'zod/v4'

export const TASKS_EXTENSION = 'io.modelcontextprotocol/tasks'

/** The tools worth running in the background: they read a whole database catalog. */
export const TASK_TOOLS = new Set(['audit_supabase_rls', 'get_findings'])

const TASK_TTL_MS = 60 * 60_000
const POLL_INTERVAL_MS = 1_000

/** Did this request's client declare the Tasks extension? (Only 2026-07-28 requests carry it.) */
export function clientWantsTasks(ctx) {
  const declared = ctx?.mcpReq?.envelope?.[CLIENT_CAPABILITIES_META_KEY]?.extensions ?? {}
  return TASKS_EXTENSION in declared
}

/**
 * Install the extension on an McpServer. Returns `start(name, args)`, which a tool
 * callback returns in place of its result: it records the task, runs
 * `runTool(name, args)` (the ordinary CallToolResult) in the background, and
 * answers with the handle.
 */
export function installTasks(server, runTool) {
  /** taskId → { task, result?, error? } */
  const tasks = new Map()

  const now = () => new Date().toISOString()
  const sweep = () => {
    for (const [id, t] of tasks) if (Date.now() - Date.parse(t.task.createdAt) > TASK_TTL_MS) tasks.delete(id)
  }
  const update = (t, fields) => Object.assign(t.task, fields, { lastUpdatedAt: now() })
  const lookup = (taskId) => {
    sweep()
    const t = tasks.get(taskId)
    if (!t) throw new ProtocolError(INVALID_PARAMS, `Unknown or expired task: ${taskId}`)
    return t
  }
  /** The DetailedTask for the task's current status. */
  const detailed = (t) =>
    t.task.status === 'completed' ? { ...t.task, result: t.result }
    : t.task.status === 'failed' ? { ...t.task, error: t.error }
    : { ...t.task }

  server.server.registerCapabilities({ extensions: { [TASKS_EXTENSION]: {} } })

  const byId = { params: z.looseObject({ taskId: z.string() }) }

  server.server.setRequestHandler('tasks/get', byId, async (params) => ({
    resultType: 'complete',
    ...detailed(lookup(params.taskId)),
  }))

  // Cooperative: an audit already talking to the database finishes, but its
  // result is dropped and the task stays cancelled.
  server.server.setRequestHandler('tasks/cancel', byId, async (params) => {
    const t = lookup(params.taskId)
    if (t.task.status === 'working') update(t, { status: 'cancelled', statusMessage: 'Cancelled by the client.' })
    return { resultType: 'complete' }
  })

  // No Airlock task ever waits for input, so there is never a request to answer.
  server.server.setRequestHandler('tasks/update', byId, async (params) => {
    lookup(params.taskId)
    throw new ProtocolError(INVALID_PARAMS, 'This task is not waiting for input.')
  })

  return function start(name, args) {
    sweep()
    const created = now()
    const t = {
      task: {
        taskId: randomUUID(),
        status: 'working',
        statusMessage: 'Reading the database catalog (tables, policies, grants, functions)…',
        createdAt: created,
        lastUpdatedAt: created,
        ttlMs: TASK_TTL_MS,
        pollIntervalMs: POLL_INTERVAL_MS,
      },
    }
    tasks.set(t.task.taskId, t)

    // The tool's handler checks its own arguments and returns errors as an isError
    // result, so a bad call ends as a completed task whose result says what's
    // wrong — the same thing the synchronous call would return.
    Promise.resolve()
      .then(() => runTool(name, args))
      .then((result) => {
        if (t.task.status !== 'working') return
        t.result = result
        const s = result?.structuredContent
        update(t, {
          status: 'completed',
          statusMessage: result?.isError
            ? 'Finished with an error — see the result.'
            : s && typeof s.problems === 'number'
              ? `Audit finished: ${s.problems} problem(s), ${s.warnings ?? 0} warning(s).`
              : 'Audit finished.',
        })
      })
      .catch((err) => {
        if (t.task.status !== 'working') return
        t.error = { code: -32603, message: String(err?.message || err) }
        update(t, { status: 'failed', statusMessage: t.error.message })
      })

    return { resultType: 'task', ...t.task }
  }
}
