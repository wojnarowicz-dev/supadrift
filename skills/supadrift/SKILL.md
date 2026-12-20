---
name: supadrift
description: Use when auditing Supabase SQL migrations for missing RLS, unsafe SECURITY DEFINER search_path, or GRANT/REVOKE drift between migrations and a live database.
---

# supadrift

Read-only permission checker. It never writes to the database and never applies the repair SQL it prints. Connection strings and keys come only from the environment or `.env`; an address in argv is refused with exit `2`.

## When to run

- Offline RLS and `SECURITY DEFINER` audit of `supabase/migrations` (no database).
- Live drift: migrations versus the permissions actually in force.
- CI output as JSON or SARIF 2.1.0.

Skip it for structural schema diffs (columns, indexes, constraints). Use `--help` for the full flag list.

## Commands

Always non-interactive. Prefer `npx`. Do not pass a database URL as an argument.

```bash
npx supadrift --help
npx supadrift --version
npx supadrift --rls --migrations supabase/migrations
npx supadrift --rls --migrations supabase/migrations --json
npx supadrift --rls --migrations supabase/migrations --format json
npx supadrift --rls --migrations supabase/migrations --format sarif --sarif-base .
npx supadrift --via-cli --migrations supabase/migrations --no-fix
npx supadrift --migrations supabase/migrations --json --hide-target --no-fix
npx supadrift --migrations supabase/migrations --sarif supadrift.sarif --sarif-base . --hide-target --no-fix
```

MCP stdio server: pass `--mcp` (alias: `mcp`). Do not combine `--mcp` with other flags in the same invocation.

Live drift without `--via-cli` needs `SUPADRIFT_DB_URL`, `SUPABASE_DB_URL`, or `DATABASE_URL`. `--via-cli` uses a project already linked in the Supabase CLI.

## Exit codes

| code | meaning |
|---|---|
| `0` | clean — checked, and the permission layer matches |
| `1` | findings |
| `2` | error — could not check |

`--rls` exits `1` when findings exist, including `--rls --format sarif`.

Live drift with `--sarif` or `--format sarif` exits `0` when findings exist so code scanning can ingest the file. A fatal error still exits `2`.

Missing migrations, a damaged SQL file, or no database connection is exit `2`, never a silent clean run.

## Verify

1. `npx supadrift --version` prints a version and exits `0`.
2. `npx supadrift --help` lists `--rls`, `--json`, `--format`, `--sarif`, and `--via-cli`.
3. Offline: run `--rls --migrations supabase/migrations`. Exit `0` or `1` means the files were read; exit `2` means they were not.
4. JSON: `--json` or `--format json` writes parseable JSON on stdout.
5. SARIF: `--format sarif` writes a SARIF 2.1.0 document (`version` is `2.1.0`).
6. Live drift: a missing connection exits `2`. A successful compare prints `summary: actionable=...`.
7. Treat exit `2` as "did not check", not as clean.
