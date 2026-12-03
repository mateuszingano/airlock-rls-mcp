---
name: auditoria-rls
description: Audit a Supabase project's Row Level Security with the Airlock tools — which tools to run and in what order, how to rank findings as P0/P1/P2, and the traps that leak data even when RLS looks on. Use when building, reviewing or shipping a Supabase app, or when asked whether its data can leak.
---

# Supabase RLS audit (Airlock)

## When to use

- A Supabase app is being built, reviewed or about to ship.
- Someone asks "can my data leak?", "is RLS right?", or pastes a policy.
- After a migration that creates tables, policies, views, functions or buckets.

## Fixed rule: never production without a yes

Audit **staging or a local database by default** (`supabase status` gives the local
connection string). Run against production only after the user has said, in this
conversation, that the target is production and that it's fine. The audit only
reads catalog metadata, but a production connection string is still a credential:
ask, don't assume. If you can't tell which environment a URL is, ask.

## Order of the tools

1. **`scan_site_for_exposed_key`** — if the app is deployed, start here: give it the
   public URL. A `service_role` / `sb_secret_` key in the bundle bypasses every
   policy, so nothing else matters until it's rotated. No credentials needed.
2. **`audit_supabase_rls`** — the database audit, as a readable report. Pass
   `db_url` (a read-only role is enough) and `schema` when the tables aren't in
   `public`. Use `allow` only for policies the user confirms are meant to be open.
3. **`get_findings`** — same audit as structured JSON, when you need to loop over
   the findings (to group them, count them, or fix them one by one).
4. **`explain_finding`** — for each finding kind you're about to act on: what it
   means and why it's dangerous. Use it before proposing a fix.
5. **`generate_fix`** — the exact SQL for one finding (kind + table, + policy name
   when there is one). Put it in a migration; never run it on the user's database
   yourself.
6. Re-run step 2 after the fix lands to confirm the finding is gone.

The `*_monitor_*` tools are for accounts on the hosted Airlock Monitor (an API key
from its dashboard): they read the scheduled runs of a connected project.

## Ranking the findings

| Rank | Means | Finding kinds |
| --- | --- | --- |
| **P0 — fix now** | Anyone can read or change data right now, or the proof is already in hand. | `service_role_exposed`, `env_file_exposed`, `rls_disabled` (on a table the API roles can reach), `permissive_true`, `anon_unscoped`, `matview_exposed`, every `cross_tenant_*` finding (DAST-proven), `policy_trusts_user_metadata` |
| **P1 — fix before shipping** | A signed-in user can reach other users' rows, or a hole needs one more step. | `authenticated_unscoped`, `write_unscoped`, `update_using_unscoped`, `delete_unscoped`, `anon_executes_definer`, `view_bypasses_rls`, `public_bucket` holding user files |
| **P2 — review** | Not a leak by itself, but it widens the blast radius or hides one. | `write_unchecked`, `or_branch_unscoped`, `helper_scoped`, `security_definer`, `definer_search_path_mutable`, `realtime_exposure`, `bypassrls_role`, `owner_bypasses_rls`, `default_privileges_to_api_roles` |

`fail` findings block a merge; `warn` findings don't. When the report says a leak
was **confirmed** (real rows read with the anon key), treat it as P0 whatever its
kind. Report P0s first, with the table and the one-line fix, then P1, then a count
of P2s.

## Traps that leak with RLS "on"

- **`SECURITY DEFINER` functions** run as their owner and skip the caller's RLS.
  If `anon` or `authenticated` can execute one, it is a back door around every
  policy. Pin `search_path` (`set search_path = ''`) and revoke execute from the
  API roles unless the function is meant to be public.
- **Views without `security_invoker = true`** run with the view owner's rights and
  ignore RLS on the tables underneath. On Postgres 15+ create them
  `with (security_invoker = true)`, or keep them out of exposed schemas.
- **`USING (true)` / `WITH CHECK (true)`** is "everyone, every row" — RLS is on and
  protects nothing. Also look for `OR` branches that end up true for anyone.
- **Tables with RLS off** are fully readable and writable through the API as soon
  as `anon` or `authenticated` holds a grant — and Supabase grants them by default.
- **Storage buckets** marked public serve every file to anyone with the URL,
  whatever the `storage.objects` policies say. Keep user files in private buckets
  with policies tied to `auth.uid()`.
- Policies on `auth.jwt() -> 'user_metadata'` trust data every user can edit for
  themselves; use `app_metadata` or a table the user can't write.
