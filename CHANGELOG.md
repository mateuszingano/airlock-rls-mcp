# Changelog

## 0.3.0 — MCP 2.0 (protocol 2026-07-28)

### Added
- **Protocol 2026-07-28**, alongside the 2025 one. The server runs on the official MCP TypeScript SDK v2 (`@modelcontextprotocol/server` 2.4): 2025-era clients that open with `initialize` are served as before; 2026-07-28 clients get `server/discover` and per-request `_meta`.
- **Skill `auditoria-rls`** over the Skills extension (`io.modelcontextprotocol/skills`): when to audit, the order of the tools, P0/P1/P2 ranking of the engine's finding kinds, the traps that leak with RLS on, and the rule never to audit production without the user's yes. Optional: clients that don't read skills see only the tools, and the server runs without it if the folder is missing.
- **Background audits** over the Tasks extension (`io.modelcontextprotocol/tasks`, schema 2026-07-28): `audit_supabase_rls` and `get_findings` return a task handle to a client that declares the extension; `tasks/get`, `tasks/cancel` and `tasks/update` are served. Every other client gets the same tools synchronously.
- **"Which schema?"** (elicitation, 2026-07-28 multi round-trip): when `audit_supabase_rls` or `get_findings` finds nothing to audit in the given schema, a client that declared elicitation is asked which schema to audit and the audit re-runs there. Clients without elicitation get the result as before.
- Monitor tools read the key from **`AIRLOCK_API_KEY`** in the server environment (set it once in the MCP client config, so it never passes through the conversation); `api_key` is now optional and wins when given.
- `npm test`: the 2025-era smoke test plus 2026-07-28 tests (connection with no credentials, tools, skill, tasks, and an audit of a sample schema with two planted leaks when `AIRLOCK_TEST_DB_URL` is set).

### Changed
- **Node.js 20 or newer** (required by the SDK v2).
- Engine `airlock-rls` ^0.7.0 (0.7 only adds the GitHub Action's PR comment; the audit API is unchanged).
- `tools/list` is in a fixed alphabetical order (the 2026-07-28 spec asks for a deterministic one). Tool names, arguments and results are unchanged.
- Arguments are validated against each tool's published schema before the tool runs. A missing required argument now reads `Input validation error: … must have required property 'db_url'` instead of `Airlock error: db_url is required …` — still an `isError` result naming the argument.

### Fixed
- Monitor tools called `https://app.shipsealed.com`, which doesn't exist: they now call `https://monitor.shipsealed.com` (tested end to end — list, start, run, findings, attestation).
- `initialize` no longer echoes back any protocol version the client asks for; the SDK negotiates one the server supports.

## 0.2.0

- Engine 0.6 and full coverage in the tool descriptions.
