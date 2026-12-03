#!/usr/bin/env node
// Airlock MCP — stdio entry. Starts with no credentials: every tool takes what it
// needs (a URL, a connection string, an API key) as arguments, so the server comes
// up and lists its tools anywhere (Glama checks exactly that).

import { serveStdio } from '@modelcontextprotocol/server/stdio'
import { buildServer, ALL_TOOLS } from './server.mjs'

// 'serve' (the default) keeps answering 2025-era clients that open with initialize.
const handle = serveStdio(buildServer, { legacy: 'serve' })

process.on('SIGINT', () => {
  void handle.close()
})

// stderr only — stdout is the JSON-RPC channel.
console.error(`airlock-mcp running (stdio). Tools: ${ALL_TOOLS.map((t) => t.name).join(', ')}`)
