<div align="center">

# supadrift

**Compares the permissions your SQL migrations describe with the ones your Supabase database enforces.**

[![CI](https://github.com/wojnarowicz-dev/supadrift/actions/workflows/ci.yml/badge.svg)](https://github.com/wojnarowicz-dev/supadrift/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/supadrift.svg)](https://www.npmjs.com/package/supadrift)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<sub>Claude Code plugin · MCP server · GitHub Action · Node 18+ · Linux and Windows</sub>

[Quick start](#quick-start) · [What it checks](#what-it-checks) · [MCP](#mcp) · [Reference](docs/reference.md) · [Polski](README.pl.md)

![supadrift catching permission drift in a dark terminal](https://raw.githubusercontent.com/wojnarowicz-dev/supadrift/main/docs/demo.svg)

</div>

Schema diff tools compare tables, columns, and indexes. supadrift compares who is allowed to do what: `GRANT`/`REVOKE` on functions, RLS policies, `SECURITY DEFINER` `search_path`, and table or column grants. It is read-only, independent of Supabase, and documented in full in [docs/reference.md](docs/reference.md).

Supabase Security Advisor looks only at the database. File-only linters look only at the migrations. The gap between those two views is a real class of bug: a `revoke` without a matching `grant`, a policy that exists only in production, or a `SECURITY DEFINER` function whose `search_path` both sides agree on and both get wrong.

## Quick start

```bash
npx supadrift --via-cli --migrations supabase/migrations
```

Node 18 or newer. `--via-cli` reads a project already linked in the Supabase CLI and needs no password. Without the CLI, put the address in `SUPADRIFT_DB_URL` or `.env` — never as an argument. The report defaults to English; `--lang pl` switches it to Polish.

`--help` lists every flag. Exit code `2` means the tool could not check, which is not the same as a clean run.

This page describes 0.3.0. npm still serves 0.2.1; until 0.3.0 is published, install the current code in your project with `npm install -D github:wojnarowicz-dev/supadrift` and the command above will use it.

```
$ npx supadrift --via-cli --migrations supabase/migrations
supadrift — migration and database drift
--------------------------------------------------------------------------
migrations : supabase/migrations
           1 files, 2 functions, 1 grant / 2 revoke
database   : Supabase CLI (--linked), project directory: notes-app
           2 functions in schema public

function drift              : 1
no callable role            : 1

IN BOTH, BUT DIFFERENT  (1)
--------------------------------------------------------------------------
  public.restore_note(uuid)
      service_role     the database has EXECUTE, the migrations do NOT have this grant
      last privilege change in migrations: 20240110120000_notes.sql:21 (revoke public, anon, authenticated)

NO CALLABLE ROLE  (1)
--------------------------------------------------------------------------
  public.restore_note(uuid)     dead: in migrations
      apart from the owner (postgres) nobody holds EXECUTE
      revoke without a matching grant: 20240110120000_notes.sql:21 (from public, anon, authenticated)
      the missing half of the pair is most likely:
        grant execute on function public.restore_note(uuid) to service_role;

summary: actionable=2  explained=0  notApplicable=0  unreachable=0
```

The database grants `EXECUTE` on `restore_note` to `service_role`; the migrations do not. After the revoke from `public`, only the owner can call the function.

| exit | meaning |
|---|---|
| `0` | clean — checked, and the permission layer matches |
| `1` | drift found |
| `2` | error — could not check |

## What it checks

| what | what it checks |
|---|---|
| functions and procedures | existence, `EXECUTE`, `SECURITY DEFINER`, `search_path` |
| intent check | whether anything can call the function at all |
| `SECURITY DEFINER` | `search_path` contains `pg_temp`, and it is last |
| tables | `ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` |
| table grants | privileges per role, including column-level grants |
| policies | command, kind, roles, `USING`, `WITH CHECK` |
| triggers | table triggers and event triggers |
| intent check for tables | RLS enabled with zero policies |

Atlas, pg-schema-diff, and Liquibase remain the right tools for structural schema drift. Details: [docs/reference.md — Scope](docs/reference.md#scope).

Offline RLS audit, with no database:

```bash
npx supadrift --rls --migrations supabase/migrations
```

## Connecting

The database address comes only from `SUPADRIFT_DB_URL`, `SUPABASE_DB_URL`, `DATABASE_URL`, or `.env`. A connection string in `argv` is refused. Prefer a read-only role with `CONNECT` and no table grants; catalogues are enough. `--hide-target` strips the host from logs. Full instructions: [docs/reference.md — Connecting](docs/reference.md#connecting).

## GitHub Action

```yaml
name: Supabase RLS Audit
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  supadrift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: wojnarowicz-dev/supadrift@main
        with:
          path: supabase/migrations
          mode: rls
          format: sarif
          sarif-file: supadrift.sarif
          fail-on-findings: true
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: supadrift.sarif
          category: supadrift
```

Live drift against a database, with SARIF uploaded to code scanning, is in [`examples/supadrift-workflow.yml`](examples/supadrift-workflow.yml). Details: [docs/reference.md — In CI](docs/reference.md#in-ci).

## MCP

```json
{
  "mcpServers": {
    "supadrift": {
      "command": "npx",
      "args": ["-y", "supadrift", "--mcp"]
    }
  }
}
```

The stdio server exposes `supadrift_rls_audit` and `supadrift_inspect_migrations`. See [docs/reference.md](docs/reference.md#mcp-server-claude-code--cursor).

## Reference

Everything else lives in [docs/reference.md](docs/reference.md):

- [Connecting](docs/reference.md#connecting) and the read-only role
- [How it works](docs/reference.md#how-it-works-step-by-step) and [Scope](docs/reference.md#scope)
- [Exception lists](docs/reference.md#exception-lists--supadriftjson)
- [What "clean" means](docs/reference.md#what-clean-means)
- [Options](docs/reference.md#options)
- [In CI](docs/reference.md#in-ci) and SARIF
- [Known answer](docs/reference.md#known-answer)

Related MIT tools: [odd-one-out](https://github.com/wojnarowicz-dev/odd-one-out), [looks-clean](https://github.com/wojnarowicz-dev/looks-clean), [said-vs-done](https://github.com/wojnarowicz-dev/said-vs-done).

From a clone: `npm install` then `node bin/supadrift.js --help`. Installed from the registry, the command is `supadrift` or `npx supadrift`.

Polish documentation: [README.pl.md](README.pl.md). Changelog: [CHANGELOG.md](CHANGELOG.md). Licence: [MIT](LICENSE).
