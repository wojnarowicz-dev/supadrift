# Changelog

All notable changes to this project are documented in this file.

## Unreleased

* Unexpected CLI failures exit `2` with a one-line message. Stack traces print only with `--debug`, `DEBUG=1`, or `SUPADRIFT_DEBUG=1`. Exit `1` remains reserved for findings.
* The published CLI entry is `bin/supadrift.mjs`. It loads `src/cli.mjs` inside one `try/catch` and exits `2` with a one-line `supadrift:` message when the module is missing or another internal error escapes. `bin/supadrift.js` remains a compatibility launcher.
* Offline `--rls` silences `rls-no-policies` only when RLS is enabled, the table has zero policies, and the final migration state revokes `TRUNCATE`/`ALL` from `public`, `anon`, and `authenticated` with no remaining privileges for those roles. A later narrower `REVOKE` can restore the lock-down after a temporary `GRANT`. A missing `GRANT` alone is not treated as a lock-down.
* A pure `FOR INSERT ... WITH CHECK (true)` policy is a warning only when the table has no permissive `SELECT`/`UPDATE`/`DELETE`/`ALL` policy for `public` or `anon` and the table has no owner or tenant column such as `user_id`. Tenant columns copied by `LIKE`, `INHERITS`, or `PARTITION OF` are snapshotted at child creation, so a later parent recreate cannot drop them. A `LIKE` child whose parent has no complete declared column list stays an error. Tenant columns kept across a later `CREATE TABLE IF NOT EXISTS` stay errors. Tenant tables and wide-open `UPDATE`/`DELETE`/`ALL` policies stay errors.
* Last-resort CLI crash output redacts connection passwords before writing stderr.
* `SECURITY DEFINER` with no `SET search_path`, or with `pg_temp` first, stays an error. `SET search_path = public` without trailing `pg_temp` is a warning. `SET search_path = ''` is a clean pass.
* `--rls [dir]` accepts a directory. When that directory has no `.sql` files, one nested migrations tree is used and logged to stderr. Several trees exit `2`, quote paths with spaces, and leave stdout empty for `--json`. Discovery skips `node_modules`, `.git`, `dist`, `build`, `fixtures`, `test`, and symlinks, and stops at depth 5. Live drift mode keeps the named `--migrations` directory and does not switch to a nested tree. SQL files may start with a UTF-8 BOM and use CRLF.
* Marketplace and Claude Code plugin listing metadata: `action.yml` uses the `database` / `orange` badge, `.pre-commit-hooks.yaml` exposes an offline `--rls` hook, `plugin.json` uses the one-line drift promise, and `README.md` opens with a real RLS finding, a zero-config command, and `uses: wojnarowicz-dev/supadrift@v0`.
* Optional `supadrift init` writes a least-privilege `.github/workflows/supadrift.yml`. `--dry-run` prints the workflow and writes nothing; `--force` overwrites an existing file. The Claude Code command `/supadrift-init` previews the workflow and writes it only after confirmation. Init help and errors follow `--lang`, and the generated workflow keeps the on-disk migrations directory spelling, including a symlink or junction to that directory.
* Claude Code can install this repository as a plugin with `/plugin install wojnarowicz-dev/supadrift`. The plugin ships `.claude-plugin/plugin.json` and the `/supadrift` command, which runs the local CLI against SQL migrations.
* The Claude Code command and skill run the bundled `bin/supadrift.js` through `node "${CLAUDE_PLUGIN_ROOT}/bin/supadrift.js"` so the directory scanner can confirm which code runs.
* The step summary overflow note uses the singular `finding` when one extra row is hidden. SARIF `helpUri` values point at per-rule anchors in `docs/reference.md`. Workflow Actions are pinned to commit SHAs. The GitHub Action lowercases `format`, keeps `json` stdout parseable, prints one set of annotations for `GITHUB`, and removes a generated temp SARIF when `sarif-file` is empty and upload is off. On exit 2, `format: json` leaves the CLI JSON on stdout and writes the could-not-check diagnostic to stderr.
* GitHub Action writes a Markdown job summary, prints a human finding summary instead of raw SARIF JSON, skips `npm ci` in offline `rls` mode, emits pull request annotations by default, and can upload SARIF with a SHA-pinned `upload-sarif` step.
* CLI `--format github` prints GitHub workflow commands. `--quiet` / `-q` suppresses non-essential stdout while keeping exit codes and machine-readable formats.
* SARIF 2.1.0 rule definitions include `helpUri`, `help`, and GitHub `security-severity`, `tags`, and `precision` properties.
* `SECURITY.md`, weekly Dependabot updates, and least-privilege workflow permissions harden the supply chain.
* Drift `--format github` redacts secrets, keeps the SARIF exit contract when `--sarif` writes a file, and the Action reports a failed audit as "could not check" instead of a clean pass. SARIF upload still runs after findings when `upload-sarif` is enabled.
* The Action deletes a leftover SARIF file before each run, reports exit code 2 as "could not complete the check", and uploads SARIF only when the report file exists.
* Drift SARIF, `--format github`, and the Action step summary use English by default. `--lang pl` keeps the Polish finding text. The step summary escapes HTML and Markdown in table cells and lists at most 50 findings.
* English SARIF also translates catalog tokens such as `(not set)`, `(none)`, `(all)`, `table`, and `event`. Search-path schema names stay unchanged.

* `SET search_path = ''` on a `SECURITY DEFINER` function is read as an explicit empty path. The drift check reported it as `(not set)` and suggested replacing it with `public, pg_temp`. The offline `--rls` audit already accepted it. A missing path, `public` alone, and a misplaced `pg_temp` are still reported. When the database already has the empty path, the repair keeps `''` instead of emitting `set search_path = , pg_temp`. A live path of only `pg_temp` stays `pg_temp`.

## 0.3.0 — 2026-12-20

CLI and documentation polish.

* The drift report and the repair migration default to English (`IN BOTH, BUT DIFFERENT`, `NO CALLABLE ROLE`, `CLEAN.`). Polish remains available with `--lang pl`, or when `LANG=pl*` and `--lang` is not passed. English output also translates unset `search_path` (`(not set)`), empty grants (`(none)`), and trigger field labels (`timing`, `level`).
* The README is a short landing page. Deep documentation lives in `docs/reference.md`. `docs/demo.svg` shows a real English finding from a generic notes example.

* Offline RLS audit SARIF locations follow the latest `ALTER POLICY`, `CREATE OR REPLACE FUNCTION`, and `ALTER FUNCTION` that established the current finding. A later `DISABLE ROW LEVEL SECURITY` is reported as disabled and anchored to that statement.
* `--rls`, the GitHub Action, and the MCP `supadrift_rls_audit` tool read `allowNoPolicy` and `allowSearchPath` from `supadrift.json`. Search-path exceptions accept a bare function name and a compact signature key, matching the existing checker.
* The GitHub Action `fail-on-findings` input fails the job when SARIF findings are present in both `rls` and `drift` modes. `--rls --format sarif` still exits `1` when findings exist.
* Drift mode `--format sarif` still writes the `--fix` repair migration when both flags are passed.
* Offline RLS audit treats an omitted applicable `USING` or `WITH CHECK` as true, reports `ALTER FUNCTION ... RESET search_path`, keeps SARIF locations on the statement that left a `SECURITY DEFINER` function unsafe, and anchors zero-policy findings to the later `ENABLE ROW LEVEL SECURITY` or `DROP POLICY`. The GitHub Action still counts findings when `sarif-file` is empty.
* A no-op `DROP POLICY IF EXISTS` no longer moves a zero-policy finding. `ALTER POLICY` without a modeled `CREATE POLICY` does not treat omitted clauses as unrestricted writes.
* `--version` and `-v` print the version from `package.json` and exit `0`.
* `--help` and CLI error messages default to English. Polish is available with `--lang pl`, or when `LANG=pl*` and `--lang` is not passed. Polish help and errors now use diacritics.
* Unknown options and unexpected positional arguments report a clear English message by default (`unexpected positional argument: (content omitted)`). The argument value is still never echoed.
* An invalid `--lang` value is not printed. SARIF path warnings and read-only driver errors follow the same language as the rest of the CLI. Library calls that omit a language stay in English, so tests do not depend on the host locale.
* `--version` is handled after argument parsing, so `--only -v` is a filter value and `--version --bogus` still reports the unknown option. Locale detection follows POSIX order (`LC_ALL`, then `LC_MESSAGES`, then `LANG`), and the last `--lang` flag wins.
* Every `--lang` occurrence is validated. A missing value, a value that starts with `-`, or an invalid value exits `2` even when a later `--lang` is valid, so flags such as `--json`, `--help`, `-v`, and `--via-cli` are no longer swallowed.

## 0.2.1

**Nothing about the exit codes, and nothing about what is reported.** One
number in the summary was under-reporting, and two lists that nothing held
together now are held.

* **`explained` counts all four `--allow-*` lists.** Three of them removed
  their items without counting them, so "there are no such cases" and "there
  are, somebody looked at them and set them aside" reached a build as the same
  number. On the database this tool was built for that was six tables, each
  with a paragraph of reasoning written beside it in `supadrift.json`, and the
  field reported two. It now reports eight, and the run prints their names — on
  screen and under `setAside` in the JSON — because a number with nothing
  behind it is a request to be trusted.
* **The set of checks lives in one place.** It was written out by hand in the
  Scope table on both pages, in the `--no-*` switches of the help, and in an
  anonymous array of eight variable names that counted how many checks a run
  had no opinion on. A test now holds all three to `src/checks.js`, in both
  directions: a check with no row on the page is red, and a switch with no
  check behind it is red.

## 0.2.0

**If you run this in CI, read this line.** The exit codes have NOT moved, and
that is deliberate: `2` already meant "I could not check" and `1` already
meant "there are findings". What is new is that a machine can now see the same
thing without parsing prose — and that **`--json` finally writes a body when
the run fails**. It used to produce an exit code and an empty stream, so a
reader of the file alone could not tell "could not check" from "did not
start".

```json
{
  "summary": { "actionable": 0, "explained": 0, "notApplicable": 0,
               "unreachable": 1,
               "unreachableIs": { "aQuestionForAPerson": 0, "couldNotBeRead": 1 } },
  "error": "..."
}
```

Every successful run carries the same four numbers, on screen and in the JSON.

**`1` is state-based here, and that is a departure from the sibling tools.**
They report what is NEW, because each keeps a snapshot of the previous run.
This one keeps none — it compares migrations against a live database, and
there is nothing to diff against. Making it differential would mean inventing
a baseline; making it quiet by default would remove the only thing it can tell
a build today. So findings still fail the build, exactly as in 0.1.x.

**What the four numbers do and do not count.** `notApplicable` counts CHECKS
switched off with `--no-tables` and friends, not items — switching off a check
removes an opinion, not a finding. `explained` counts what **all four**
`--allow-*` lists set aside, plus what the migrations do not model.

The other three lists used to drop their items without counting them, so "there
are no such cases" and "there are, somebody looked at them and set them aside"
reached a build as the same number. On the project this tool was built for that
was six tables, each with a paragraph of reasoning written beside it in
`supadrift.json`, and the field reported two. It now reports eight — and the run
prints their names, on screen and under `setAside` in the JSON, because a number
with nothing behind it is a request to be trusted.
