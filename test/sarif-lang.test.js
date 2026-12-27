'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { markdownSummary, humanSummary } = require('../src/github-format');

const BIN = path.join(__dirname, '..', 'bin', 'supadrift.js');

const POLISH = [
  /jest w migracjach/,
  /nie ma jej w bazie/,
  /nie ma go w bazie/,
  /nie ma w bazie/,
  /nie ma jej w zadnej migracji/,
  /nie ma go w zadnej migracji/,
  /Postgres przepisuje/,
  /po swojemu/,
  /sprawdzono /,
  /kotwica/,
  /migracje nadaja/,
  /wlaczone/,
  /wylaczone/,
  /Funkcja jest w migracjach/,
  /Tabela jest w migracjach/,
  /Polityka jest w migracjach/,
  /Wyzwalacz jest w migracjach/,
  /Migracja tworzy/,
];

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFakeSupabase(dir) {
  const impl = path.join(dir, 'fake-supabase.js');
  fs.writeFileSync(impl, `'use strict';
const fs = require('fs');
const args = process.argv.slice(2);
if (args.includes('--version')) {
  process.stdout.write('2.0.0\\n');
  process.exit(0);
}
const fileFlag = args.indexOf('-f');
const sql = fileFlag === -1 ? '' : fs.readFileSync(args[fileFlag + 1], 'utf8');
let rows = [];
if (sql.includes('pg_event_trigger')) rows = [];
else if (sql.includes('pg_trigger')) rows = [];
else if (sql.includes('pg_default_acl')) {
  rows = [{ schema: '', owner: 'postgres', objtype: 'r', acl: [], server_version: '150000' }];
} else if (sql.includes('pg_policy')) rows = [];
else if (sql.includes('attacl')) rows = [];
else if (sql.includes('relrowsecurity')) rows = [];
else if (sql.includes('pg_proc')) rows = [];
process.stdout.write(JSON.stringify(rows) + '\\n');
`, 'utf8');

  if (process.platform === 'win32') {
    const cmd = path.join(dir, 'fake-supabase.cmd');
    fs.writeFileSync(cmd, '@echo off\r\n"' + process.execPath + '" "' + impl + '" %*\r\n', 'utf8');
    return cmd;
  }
  const bin = path.join(dir, 'fake-supabase');
  fs.writeFileSync(bin, '#!/usr/bin/env node\n' + fs.readFileSync(impl, 'utf8'), 'utf8');
  fs.chmodSync(bin, 0o755);
  return bin;
}

function assertNoPolish(label, text) {
  for (const pattern of POLISH) {
    assert.doesNotMatch(text, pattern, label + ' leaked Polish matching ' + pattern);
  }
}

function runDrift(extraArgs) {
  const project = makeTempDir('supadrift-sarif-lang-');
  const migrations = path.join(project, 'migrations');
  fs.mkdirSync(migrations);
  fs.writeFileSync(path.join(migrations, '20260101000000_fn.sql'),
    'CREATE FUNCTION public.only_in_migrations() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;\n',
    'utf8');
  const fake = writeFakeSupabase(project);
  const r = spawnSync(process.execPath, [
    BIN, '--via-cli', '--workdir', project, '--migrations', migrations,
    '--sarif-base', project, '--no-fix',
  ].concat(extraArgs), {
    encoding: 'utf8',
    timeout: 30000,
    cwd: project,
    env: Object.assign({}, process.env, {
      SUPADRIFT_SUPABASE_BIN: fake,
      SUPADRIFT_DB_URL: undefined,
      LANG: 'C',
      LC_ALL: 'C',
    }),
  });
  return { project, result: r };
}

test('drift SARIF, GitHub annotations, and step summary stay English by default and with --lang en', () => {
  for (const langArgs of [[], ['--lang', 'en']]) {
    const sarifRun = runDrift(['--format', 'sarif'].concat(langArgs));
    try {
      assert.equal(sarifRun.result.status, 0, 'stderr: ' + sarifRun.result.stderr);
      const doc = JSON.parse(sarifRun.result.stdout);
      assert.ok(doc.runs[0].results.length > 0, 'fixture must produce drift findings');
      assertNoPolish('SARIF', sarifRun.result.stdout);
      assertNoPolish('human summary', humanSummary(doc));
      assertNoPolish('step summary', markdownSummary(doc));
    } finally {
      fs.rmSync(sarifRun.project, { recursive: true, force: true });
    }

    const githubRun = runDrift(['--format', 'github'].concat(langArgs));
    try {
      assert.match(githubRun.result.stdout, /^::(error|warning|notice) /m, githubRun.result.stderr);
      assertNoPolish('GitHub annotations', githubRun.result.stdout);
    } finally {
      fs.rmSync(githubRun.project, { recursive: true, force: true });
    }
  }
});
