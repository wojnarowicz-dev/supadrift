<div align="center">

# supadrift

**Catch Supabase schema, migration, and RLS policy drift before deploy.**

[![CI](https://github.com/wojnarowicz-dev/supadrift/actions/workflows/ci.yml/badge.svg)](https://github.com/wojnarowicz-dev/supadrift/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/supadrift.svg)](https://www.npmjs.com/package/supadrift)
[![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<sub>Claude Code plugin · MCP server · GitHub Action · Node 18+ · macOS, Linux, and Windows</sub>

[Requirements](#requirements) · [Install](#install) · [GitHub Action](#github-action) · [What it checks](#what-it-checks) · [MCP](#mcp) · [Reference](docs/reference.md)

![supadrift catching permission drift in a dark terminal](https://raw.githubusercontent.com/wojnarowicz-dev/supadrift/main/docs/demo.svg)

</div>

supadrift is a read-only CLI that compares who is allowed to do what in SQL migrations with the permissions a Supabase database actually enforces. Run one command against the migrations, read the finding, and stop a missing RLS policy or a drifted grant before it reaches production.

```bash
npx supadrift --rls --migrations supabase/migrations
```

A real offline run against the clone example reports a table created without Row Level Security and exits `1`:

```text
supadrift — RLS & Security Policy Audit
Migrations: examples/migrations (1 file(s))
Checked: 2 table(s), 1 policy/policies, 0 function(s)

[ERROR] [supadrift/rls-not-enabled] 001_init.sql:5
  Table public.items is created without ALTER TABLE public.items ENABLE ROW LEVEL SECURITY.

Summary: 1 finding(s) (1 error(s), 0 warning(s)).
```

```yaml
steps:
  - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
  - uses: wojnarowicz-dev/supadrift@v0
```

## Requirements

- Node.js 18 or newer
- One runtime dependency: `pg`, loaded only when connecting to a live database
- macOS, Linux, and Windows

## Install

```bash
npx supadrift --rls --migrations supabase/migrations                 # offline RLS audit
npx supadrift --rls --migrations supabase/migrations --format sarif  # SARIF 2.1.0 on stdout
npx supadrift --rls --migrations supabase/migrations --format github # CI annotations
npx supadrift --version                                             # print the installed version
```

Use with Claude Code (v2.1.337+): `/plugin install wojnarowicz-dev/supadrift`

From a clone, confirm the install with `npx supadrift --version` and `npx supadrift --rls --migrations examples/migrations`. The example files exit `1`. The `examples/migrations` directory ships with the clone; it is not included in the npm package.

The CLI prints the resolved absolute path on the `Migrations:` line; the block above shows the directory as passed. Exit `1` means findings were reported.

## Quick start

For your own project:

```bash
npx supadrift --rls --migrations supabase/migrations
```

To compare the migrations with the live database through a linked Supabase CLI:

```bash
npx supadrift --via-cli --migrations supabase/migrations
```

`--via-cli` reads a project already linked in the Supabase CLI and needs no password. Without the CLI, put the address in `SUPADRIFT_DB_URL` or `.env` — never as an argument. The report defaults to English; `--lang pl` switches it to Polish.

`--help` lists every flag. Exit code `2` means the tool could not check, which is not the same as a clean run.

This page describes 0.3.0. npm still serves 0.2.1; until 0.3.0 is published, install the current code in your project with `npm install -D github:wojnarowicz-dev/supadrift` and the command above will use it.

The demo reports `IN BOTH, BUT DIFFERENT` for `public.restore_note(uuid)`: the database grants `EXECUTE` to `service_role`; the migrations do not. After the revoke from `public`, the same function is listed under `NO CALLABLE ROLE` — only the owner can call it.

The demo SVG runs `supadrift --via-cli --migrations supabase/migrations`, which compares migrations against a linked database. That is a different mode from the offline `--rls` audit above.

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

21 rules: 17 drift rules in `src/rules.js` and 4 offline RLS rules in `src/rls-audit.js`. Counted on Node.js with `node -e "console.log(require('./src/rules').RULES.length + require('./src/rls-audit').RLS_RULES.length)"`.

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

permissions: {}

jobs:
  supadrift:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
        with:
          persist-credentials: false
      - uses: wojnarowicz-dev/supadrift@v0
```

The action annotates the pull request diff by default. Live drift against a database, and optional SARIF upload to code scanning, are in [`examples/supadrift-workflow.yml`](examples/supadrift-workflow.yml). Details: [docs/reference.md — In CI](docs/reference.md#in-ci).

Optional: `supadrift init` writes `.github/workflows/supadrift.yml`. `--dry-run` prints the file and writes nothing. In Claude Code, `/supadrift-init` shows the preview and writes only after you confirm.

<details>
<summary>Upload SARIF to code scanning</summary>

```yaml
permissions: {}

jobs:
  supadrift:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0
        with:
          persist-credentials: false
      - uses: wojnarowicz-dev/supadrift@v0
        with:
          upload-sarif: true
```

</details>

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

Changelog: [CHANGELOG.md](CHANGELOG.md). Licence: [MIT](LICENSE).
