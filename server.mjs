// Airlock MCP — the protocol layer, on the official MCP TypeScript SDK (v2).
//
// The SDK serves both protocol eras from this one factory: a 2025-era client
// (Cursor, Claude Desktop…) opens with `initialize` and is served exactly as
// before; a 2026-07-28 client discovers the server with `server/discover` and
// sends its version and capabilities on every request. Tool names, arguments and
// results are the ones in tools.mjs — unchanged across eras.

import { fileURLToPath } from 'node:url'
import { McpServer, fromJsonSchema } from '@modelcontextprotocol/server'
import { loadSkills } from '@modelcontextprotocol/server/ext/skills/node'
import { TOOLS, SERVER_INFO, callTool } from './tools.mjs'
import { MONITOR_TOOLS } from './monitor.mjs'
import { installTasks, clientWantsTasks, TASK_TOOLS } from './tasks.mjs'

/** Every tool, in a fixed order (the spec asks for deterministic tools/list). */
export const ALL_TOOLS = [...TOOLS, ...MONITOR_TOOLS]

// The "how to audit RLS" skill (skills/auditoria-rls), served through the Skills
// extension (io.modelcontextprotocol/skills) to clients that support it. Optional
// by design: the SDK's attach() is experimental and most clients don't read
// skills yet, so if the folder can't be loaded the server runs on tools alone.
export const SKILLS = await loadSkills(fileURLToPath(new URL('./skills', import.meta.url))).catch((err) => {
  console.error(`airlock-mcp: skills not loaded (${err?.message || err}) — serving tools only`)
  return null
})

/** One server instance, as the SDK's serving entry points expect from a factory. */
export function buildServer() {
  const server = new McpServer(SERVER_INFO)
  SKILLS?.attach(server)
  const startTask = installTasks(server, callTool)
  for (const tool of ALL_TOOLS) {
    server.registerTool(
      tool.name,
      {
        description: tool.description,
        // The JSON Schemas the tools always had: same arguments in every era.
        inputSchema: fromJsonSchema(tool.inputSchema),
      },
      // The audits run in the background for a client that declared the Tasks
      // extension; everyone else gets the synchronous result, as always.
      async (args, ctx) =>
        TASK_TOOLS.has(tool.name) && clientWantsTasks(ctx)
          ? startTask(tool.name, args ?? {})
          : callTool(tool.name, args ?? {})
    )
  }
  return server
}
