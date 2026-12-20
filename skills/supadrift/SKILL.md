---
name: supadrift
description: Use when auditing Supabase SQL migrations for RLS gaps, SECURITY DEFINER search_path, GRANT or REVOKE drift, or permission mismatches against a live database.
---

# supadrift

Read-only permission checker. Compares SQL migrations with the live database, or audits migrations offline. It never writes to the database and never applies the repair SQL it prints.

## When to run

- Migrations change `GRANT`, `REVOKE`, RLS, policies, triggers, or `SECURITY DEFINER` functions
- You need to know whether live privileges match the files
- You need an offline RLS or `search_path` audit with no database
- You need SARIF for code scanning or JSON for a script

Skip it for table, column, index, or constraint diffs. Those belong to a schema differ.

## Commands

Every command is non-interactive. The database address comes only from `SUPADRIFT_DB_URL`, `SUPABASE_DB_URL`, `DATABASE_URL`, or `.env`. A connection string in argv is refused.

```bash
npx supadrift --help
npx supadrift --version
npx supadrift --rls --migrations supabase/migrations
npx supadrift --via-cli --migrations supabase/migrations
npx supadrift --migrations supabase/migrations --json --no-fix
npx supadrift --rls --migrations supabase/migrations --format json
npx supadrift --rls --migrations supabase/migrations --format sarif --sarif-base .
npx supadrift --via-cli --migrations supabase/migrations --sarif supadrift.sarif --sarif-base . --hide-target --no-fix
npx supadrift --mcp
```

`--via-cli` needs a project linked in the Supabase CLI. Direct mode needs Node 18 or newer. `--mcp` starts a stdio server; do not use it as a one-shot check.

## Exit codes

| code | drift mode | `--rls` |
|---|---|---|
| `0` | checked and clean; `--sarif` or `--format sarif` also exit `0` when findings exist | no findings |
| `1` | findings | findings, including `--format sarif` |
| `2` | could not check | could not check |

Exit `2` is not a clean run. Treat a missing report the same way.

## SARIF and JSON

- `--json` or `--format json`: machine-readable stdout
- `--format sarif`: SARIF 2.1.0 on stdout
- `--sarif <file>`: write SARIF to a file
- `--sarif-base <dir>`: repository root for relative paths in SARIF
- `--hide-target`: strip host and project ref from logs
- `--no-fix`: omit the repair migration from the report

## Verification

1. `npx supadrift --version` prints the installed version and exits `0`.
2. `npx supadrift --help` lists `--rls`, `--json`, `--format`, and `--sarif`.
3. `npx supadrift --rls --migrations supabase/migrations` exits `0` only when the files have no RLS or `search_path` findings.
4. Re-run that audit with `--format json` and confirm `findings` is an array.
5. For live drift, run `--json --no-fix`. Exit `0` with `summary.actionable` equal to `0` means checked and matching. Exit `2` means the check did not run.
6. Never paste a connection string into the command line.
