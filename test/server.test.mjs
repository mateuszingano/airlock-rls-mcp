// The server over stdio, spoken to by the official SDK client on the 2026-07-28
// protocol (no initialize; server/discover + per-request _meta). The 2025-era
// path — initialize, raw JSON-RPC — is covered byte for byte by smoke.mjs.
//
// The audit test needs a throwaway Postgres: AIRLOCK_TEST_DB_URL, e.g.
//   docker run --rm -d -p 54329:5432 -e POSTGRES_PASSWORD=postgres postgres:17
//   AIRLOCK_TEST_DB_URL=postgresql://postgres:postgres@127.0.0.1:54329/postgres npm test
// Without it that one test is skipped; the rest need nothing.

import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { Client } from '@modelcontextprotocol/client'
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const EXPECTED_TOOLS = [
  'audit_supabase_rls',
  'explain_finding',
  'generate_fix',
  'get_findings',
  'get_monitor_attestation',
  'get_monitor_findings',
  'get_monitor_run',
  'list_monitor_projects',
  'scan_site_for_exposed_key',
  'start_monitor_run',
]

async function connect(mode) {
  const client = new Client({ name: 'airlock-test', version: '0' }, { versionNegotiation: { mode } })
  // No Supabase credentials in the environment: the server must come up anyway (Glama).
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/SUPABASE|AIRLOCK_API_KEY/i.test(k)))
  await client.connect(new StdioClientTransport({ command: process.execPath, args: ['index.mjs'], cwd: ROOT, env, stderr: 'ignore' }))
  return client
}

const clients = []
after(async () => {
  for (const c of clients) await c.close().catch(() => {})
})

test('a 2026-07-28 client connects on the modern era, with no credentials', async () => {
  const client = await connect({ pin: '2026-07-28' })
  clients.push(client)
  assert.equal(client.getProtocolEra(), 'modern')
  const { tools } = await client.listTools()
  assert.deepEqual(tools.map((t) => t.name).sort(), EXPECTED_TOOLS)
  // Same arguments as before: db_url is still the one required argument of the audit.
  const audit = tools.find((t) => t.name === 'audit_supabase_rls')
  assert.deepEqual(audit.inputSchema.required, ['db_url'])
})

test('auto negotiation lands on the modern era', async () => {
  const client = await connect('auto')
  clients.push(client)
  assert.equal(client.getProtocolEra(), 'modern')
})

test('a tool call round-trips on the modern era', async () => {
  const client = await connect({ pin: '2026-07-28' })
  clients.push(client)
  const r = await client.callTool({ name: 'generate_fix', arguments: { finding_kind: 'rls_disabled', table_name: 'profiles' } })
  assert.notEqual(r.isError, true)
  assert.match(r.content[0].text, /ENABLE ROW LEVEL SECURITY/i)
})

test('the auditoria-rls skill is served to a client that reads skills', async () => {
  const { SkillsClient } = await import('@modelcontextprotocol/client/ext/skills')
  const client = await connect({ pin: '2026-07-28' })
  clients.push(client)
  const skills = new SkillsClient(client)
  const { skills: entries } = await skills.list()
  const entry = entries.find((e) => e.frontmatter.name === 'auditoria-rls')
  assert.ok(entry, `skills: ${entries.map((e) => e.frontmatter.name).join(', ')}`)
  const manifest = await skills.read(entry)
  assert.equal(manifest.verified, true)
  assert.match(String(manifest.content ?? manifest.text ?? JSON.stringify(manifest)), /never production without a yes/i)
})

const DB = process.env.AIRLOCK_TEST_DB_URL

test('an empty schema makes the server ask which one to audit (elicitation)', { skip: !DB && 'set AIRLOCK_TEST_DB_URL to run' }, async () => {
  const { default: pg } = await import('pg')
  const db = new pg.Client({ connectionString: DB })
  await db.connect()
  const asked = []
  try {
    await db.query(`
      drop schema if exists airlock_mcp_empty cascade; create schema airlock_mcp_empty;
      drop schema if exists airlock_mcp_app cascade; create schema airlock_mcp_app;
      create table airlock_mcp_app.no_rls (id int primary key);
    `)
    const client = new Client({ name: 'airlock-test', version: '0' }, { versionNegotiation: { mode: { pin: '2026-07-28' } }, capabilities: { elicitation: {} } })
    client.setRequestHandler('elicitation/create', async (request) => {
      asked.push(request.params.message)
      return { action: 'accept', content: { schema: 'airlock_mcp_app' } }
    })
    await client.connect(new StdioClientTransport({ command: process.execPath, args: ['index.mjs'], cwd: ROOT, stderr: 'ignore' }))
    clients.push(client)
    const r = await client.callTool({ name: 'audit_supabase_rls', arguments: { db_url: DB, schema: 'airlock_mcp_empty' } })
    assert.equal(asked.length, 1)
    assert.match(asked[0], /airlock_mcp_empty/)
    assert.equal(r.structuredContent.schema, 'airlock_mcp_app') // re-ran on the answered schema
    assert.ok(r.structuredContent.findings.some((f) => f.kind === 'rls_disabled'))
  } finally {
    await db.query('drop schema if exists airlock_mcp_empty cascade; drop schema if exists airlock_mcp_app cascade').catch(() => {})
    await db.end()
  }
})

test('a client without elicitation gets the plain result for an empty schema', async () => {
  const client = await connect({ pin: '2026-07-28' })
  clients.push(client)
  // No database reachable here: what matters is that no question comes back.
  const r = await client.callTool({ name: 'audit_supabase_rls', arguments: { db_url: 'postgresql://x:y@127.0.0.1:1/none' } })
  assert.equal(r.isError, true)
})
test('audits a sample schema and finds the planted leaks', { skip: !DB && 'set AIRLOCK_TEST_DB_URL to run' }, async () => {
  const { default: pg } = await import('pg')
  const db = new pg.Client({ connectionString: DB })
  await db.connect()
  try {
    await db.query(`
      do $$ begin
        if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin; end if;
        if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
      end $$;
      drop schema if exists airlock_mcp_test cascade;
      create schema airlock_mcp_test;
      grant usage on schema airlock_mcp_test to anon, authenticated;
      -- Leak 1: RLS never switched on.
      create table airlock_mcp_test.no_rls (id int primary key, secret text);
      grant select on airlock_mcp_test.no_rls to anon;
      -- Leak 2: RLS on, but a policy that lets everyone read every row.
      create table airlock_mcp_test.notes (id int primary key, body text);
      alter table airlock_mcp_test.notes enable row level security;
      create policy "read all" on airlock_mcp_test.notes for select using (true);
      grant select on airlock_mcp_test.notes to anon;
    `)
    const client = await connect({ pin: '2026-07-28' })
    clients.push(client)
    const r = await client.callTool({ name: 'audit_supabase_rls', arguments: { db_url: DB, schema: 'airlock_mcp_test' } })
    assert.notEqual(r.isError, true, r.content?.[0]?.text)
    assert.equal(r.structuredContent.passed, false)
    const kinds = r.structuredContent.findings.map((f) => f.kind)
    assert.ok(kinds.includes('rls_disabled'), `found: ${kinds.join(', ')}`)
    assert.ok(kinds.includes('permissive_true'), `found: ${kinds.join(', ')}`)
  } finally {
    await db.query('drop schema if exists airlock_mcp_test cascade').catch(() => {})
    await db.end()
  }
})
