---
description: Audit SQL migrations for RLS and permission drift
argument-hint: [migrations-dir]
allowed-tools: Bash, Read, Glob, Grep
---

Audit local SQL migrations with the read-only `supadrift` CLI. Do not apply SQL, do not write to a database, and never paste a connection string into a command.

The migrations directory is `$ARGUMENTS` when the user passed one. Otherwise use `supabase/migrations` if it exists, then `examples/migrations` if that exists.

1. Run `node "${CLAUDE_PLUGIN_ROOT}/bin/supadrift.js" --version` and confirm it prints a version and exits `0`.
2. Run the offline audit:

```bash
node "${CLAUDE_PLUGIN_ROOT}/bin/supadrift.js" --rls --migrations <migrations-dir>
```

3. Inspect the report: each finding has a severity, a `ruleId`, a file and line, and a message. Record the process exit code.
4. Treat exit codes as:
   - `0` — checked, no findings
   - `1` — findings were reported
   - `2` — the tool could not check; this is not a clean run
5. If a live database comparison is requested and a linked Supabase CLI project is available, run `node "${CLAUDE_PLUGIN_ROOT}/bin/supadrift.js" --via-cli --migrations <migrations-dir>`. If there is no CLI link, tell the user to set `SUPADRIFT_DB_URL` in the environment. Never put the address in argv.
6. Propose safe migration fixes from the findings and from any repair SQL the CLI prints. Prefer the smallest `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`, policy, `GRANT`/`REVOKE`, or `SET search_path` change that addresses the finding. Do not apply those statements unless the user asks.
7. Summarize findings, the exit code, and the proposed migration text.
