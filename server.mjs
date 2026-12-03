// Airlock MCP — the protocol layer, on the official MCP TypeScript SDK (v2).
//
// The SDK serves both protocol eras from this one factory: a 2025-era client
// (Cursor, Claude Desktop…) opens with `initialize` and is served exactly as
// before; a 2026-07-28 client discovers the server with `server/discover` and
// sends its version and capabilities on every request. Tool names, arguments and
// results are the ones in tools.mjs — unchanged across eras.

import { McpServer, fromJsonSchema } from '@modelcontextprotocol/server'
import { TOOLS, SERVER_INFO, callTool } from './tools.mjs'
import { MONITOR_TOOLS } from './monitor.mjs'

/** Every tool, in a fixed order (the spec asks for deterministic tools/list). */
export const ALL_TOOLS = [...TOOLS, ...MONITOR_TOOLS]

/** One server instance, as the SDK's serving entry points expect from a factory. */
export function buildServer() {
  const server = new McpServer(SERVER_INFO)
  for (const tool of ALL_TOOLS) {
    server.registerTool(
      tool.name,
      {
        description: tool.description,
        // The JSON Schemas the tools always had: same arguments in every era.
        inputSchema: fromJsonSchema(tool.inputSchema),
      },
      async (args) => callTool(tool.name, args ?? {})
    )
  }
  return server
}
