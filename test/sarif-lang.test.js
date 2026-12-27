'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { markdownSummary, humanSummary, formatGithubOutput, findingsFromSarif } = require('../src/github-format');
const { buildExpected } = require('../src/expected');
const {
  introspect, introspectTables, introspectPolicies, introspectTriggers, introspectEventTriggers,
  introspectColumnAcls, introspectDefaultAcl,
} = require('../src/introspect');
const {
  compare, compareTables, comparePolicies, compareTriggers, compareEventTriggers,
} = require('../src/compare');
const { checkOwnerOnly, checkRlsWithoutPolicy } = require('../src/intent');
const { checkSecurityDefiner } = require('../src/secdef');
const { compareTableGrants } = require('../src/tablegrants');
const { buildSarif } = require('../src/sarif');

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
  /\(nie ustawiony\)/,
  /\(nic\)/,
  /\(wszystkie\)/,
  /tabelowy/,
  /zdarzeniowy/,
];

const drv = (rows) => ({ query: async () => rows, close: async () => {} });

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

async function catalogTokenContext() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-sarif-tokens-'));
  fs.writeFileSync(path.join(dir, '20260101000000_start.sql'), [
    'create table public.t (id uuid primary key, status text);',
    'revoke all on table public.t from anon;',
    'create function public.plain() returns void language plpgsql as $$ begin end; $$;',
    'create trigger t_touch before update of status on public.t',
    '  for each row execute function public.plain();',
  ].join('\n'), 'utf8');

  const expected = buildExpected(dir, { schemas: ['public'] });
  const functions = await introspect(drv([{
    schema: 'public', name: 'plain', argtypes: [], owner: 'postgres', kind: 'f',
    returns: 'void', body: '', security_definer: false, config: ['search_path=public'],
    acl: ['postgres=X/postgres'], acl_is_default: false,
  }]), { schemas: ['public'] });
  const tables = await introspectTables(drv([{
    schema: 'public', name: 't', rls: false, force_rls: false, kind: 'r', owner: 'postgres',
    acl: ['anon=r/postgres'], acl_is_default: false,
  }]), { schemas: ['public'] });
  const policies = await introspectPolicies(drv([]), { schemas: ['public'] });
  const triggers = await introspectTriggers(drv([{
    schema: 'public', table_name: 't', name: 't_touch',
    tgtype: 1 | 2 | 16, enabled: 'O',
    function_name: 'public.plain', update_columns: [],
    when_expr: null, is_constraint: false,
  }, {
    schema: 'public', table_name: 't', name: 'only_db',
    tgtype: 1 | 2 | 16, enabled: 'O',
    function_name: 'public.plain', update_columns: [],
    when_expr: null, is_constraint: false,
  }]), { schemas: ['public'] });
  const eventTriggers = await introspectEventTriggers(drv([{
    name: 'ensure_rls', event: 'ddl_command_end', enabled: 'O',
    function_schema: 'public', function_name: 'public.plain', tags: [],
  }]));
  const columns = await introspectColumnAcls(drv([]), { schemas: ['public'] });
  const defaults = await introspectDefaultAcl(drv([{
    schema: '', owner: 'postgres', objtype: 'r', acl: [], server_version: '150000',
  }]), { schemas: ['public'] });

  return {
    dir,
    ctx: {
      result: compare(expected.functions, functions.functions),
      intent: checkOwnerOnly(expected.functions, functions.functions, {}),
      secdef: checkSecurityDefiner(expected.functions, functions.functions, {}),
      tableResult: compareTables(expected.tables, tables),
      tableGrants: compareTableGrants(expected.tables, tables, columns, defaults, {}),
      policyResult: comparePolicies(expected.policies, policies),
      triggerResult: compareTriggers(expected.triggers, triggers, {}),
      eventTriggerResult: compareEventTriggers(expected.eventTriggers, eventTriggers, {}),
      rlsIntent: checkRlsWithoutPolicy(expected.tables, tables, expected.policies, policies, {}),
      expectedInfo: expected,
      actualInfo: { functions: functions.functions, tables, policies },
      target: '(test)',
      options: { migrationsDir: dir, schemas: ['public'], asOf: null },
    },
  };
}

test('English SARIF, GitHub annotations, and step summary translate catalog tokens', async () => {
  const { ctx, dir } = await catalogTokenContext();
  try {
    for (const lang of [undefined, 'en']) {
      const { doc } = buildSarif(ctx, {
        baseDir: dir, migrationsDir: dir, version: '0.3.0', lang,
      });
      const sarif = JSON.stringify(doc);
      const github = formatGithubOutput(findingsFromSarif(doc));
      const summary = markdownSummary(doc);
      assert.ok(doc.runs[0].results.length > 0, 'fixture must produce catalog-token findings');
      assert.match(sarif, /\(not set\)/);
      assert.match(sarif, /\(none\)/);
      assert.match(sarif, /\(all\)/);
      assert.match(sarif, /\[table\]/);
      assert.match(sarif, /\[event\]/);
      assertNoPolish('SARIF lang=' + lang, sarif);
      assertNoPolish('GitHub annotations lang=' + lang, github);
      assertNoPolish('human summary lang=' + lang, humanSummary(doc));
      assertNoPolish('step summary lang=' + lang, summary);
    }

    const polish = buildSarif(ctx, {
      baseDir: dir, migrationsDir: dir, version: '0.3.0', lang: 'pl',
    }).doc;
    const polishText = JSON.stringify(polish);
    assert.match(polishText, /\(nie ustawiony\)/);
    assert.match(polishText, /\(nic\)/);
    assert.match(polishText, /\(wszystkie\)/);
    assert.match(polishText, /\[tabelowy\]/);
    assert.match(polishText, /\[zdarzeniowy\]/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('English SARIF keeps search_path schema names that match catalog tokens', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-sarif-path-'));
  fs.writeFileSync(path.join(dir, '20260101000000_paths.sql'), [
    'create function public.token_path() returns void language plpgsql',
    'set search_path = jest',
    'as $$ begin end; $$;',
    'create function public.proto_path() returns void language plpgsql',
    'set search_path = constructor',
    'as $$ begin end; $$;',
  ].join('\n'), 'utf8');

  try {
    const expected = buildExpected(dir, { schemas: ['public'] });
    const functions = await introspect(drv([
      {
        schema: 'public', name: 'token_path', argtypes: [], owner: 'postgres', kind: 'f',
        returns: 'void', body: '', security_definer: false, config: ['search_path=public'],
        acl: ['postgres=X/postgres'], acl_is_default: true,
      },
      {
        schema: 'public', name: 'proto_path', argtypes: [], owner: 'postgres', kind: 'f',
        returns: 'void', body: '', security_definer: false, config: ['search_path=public'],
        acl: ['postgres=X/postgres'], acl_is_default: true,
      },
    ]), { schemas: ['public'] });
    const ctx = {
      result: compare(expected.functions, functions.functions),
      intent: [],
      secdef: [],
      tableResult: null,
      tableGrants: [],
      policyResult: null,
      triggerResult: null,
      eventTriggerResult: null,
      rlsIntent: [],
      expectedInfo: expected,
      actualInfo: { functions: functions.functions, tables: new Map(), policies: new Map() },
      target: '(test)',
      options: { migrationsDir: dir, schemas: ['public'], asOf: null },
    };
    const { doc } = buildSarif(ctx, {
      baseDir: dir, migrationsDir: dir, version: '0.3.0', lang: 'en',
    });
    const text = doc.runs[0].results.map((r) => r.message.text).join('\n');
    assert.match(text, /search_path: migrations "jest", database "public"/);
    assert.match(text, /search_path: migrations "constructor", database "public"/);
    assert.doesNotMatch(text, /migrations "present"/);
    assert.doesNotMatch(text, /migrations "undefined"/);
    assertNoPolish('search_path SARIF', JSON.stringify(doc));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
