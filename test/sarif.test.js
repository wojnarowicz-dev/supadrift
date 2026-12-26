'use strict';

// SARIF 2.1.0.
//
// The file is checked against the OFFICIAL OASIS SCHEMA (ajv), not by eye.
// The schema lives in test/fixtures/sarif-schema-2.1.0.json so the tests
// can run without the network.
//
// Beyond the schema we also check GitHub code scanning requirements that
// the schema does NOT enforce, and without which an alert will not appear
// or will appear without an anchor: relative paths with forward slashes,
// startLine >= 1, level from the allowed set, a valid ruleIndex.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const Ajv = require('ajv-draft-04');  // the OASIS schema is draft-04
const addFormats = require('ajv-formats');

const { buildExpected } = require('../src/expected');
const { introspect, introspectTables, introspectPolicies, introspectTriggers, introspectEventTriggers } = require('../src/introspect');
const { compare, compareTables, comparePolicies, compareTriggers, compareEventTriggers } = require('../src/compare');
const { checkOwnerOnly, checkRlsWithoutPolicy } = require('../src/intent');
const { checkSecurityDefiner } = require('../src/secdef');
const { buildSarif, collectFindings } = require('../src/sarif');
const { RULES } = require('../src/rules');

const SCHEMA = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'sarif-schema-2.1.0.json'), 'utf8')
);

function validator() {
  const ajv = new Ajv({ allErrors: true, strict: false });
  addFormats(ajv);
  return ajv.compile(SCHEMA);
}

const drv = (rows) => ({ query: async () => rows, close: async () => {} });

// Migrations and database chosen to fire AS MANY rules as possible at once.
const MIGRATIONS = {
  '20260101000000_start.sql': [
    'create table public.t (id uuid primary key, tajne text);',
    'alter table public.t enable row level security;',
    'revoke all on table public.t from anon, authenticated;',
    'create policy "t_select" on public.t for select to authenticated using (a = 1);',
    'create table public.bez_polityk (id uuid);',
    'alter table public.bez_polityk enable row level security;',
    '',
    'create function public.martwa() returns void language plpgsql',
    'security definer set search_path = public',
    'as $$ begin end; $$;',
    'revoke all on function public.martwa() from public, anon, authenticated;',
    '',
    'create function public.brakuje_w_bazie() returns void language plpgsql as $$ begin end; $$;',
    '',
    'create function public.zdrowa() returns void language plpgsql',
    'security definer set search_path = public, pg_temp',
    'as $$ begin end; $$;',
    'revoke all on function public.zdrowa() from public;',
    'grant execute on function public.zdrowa() to service_role;',
    '',
    'create trigger t_touch before update on public.t',
    '  for each row execute function public.zdrowa();',
  ].join('\n'),
};

const fnRow = (name, over) => Object.assign({
  schema: 'public', name, argtypes: [], owner: 'postgres', kind: 'f',
  returns: 'void', body: '', security_definer: true, config: ['search_path=public'],
  acl: ['postgres=X/postgres'], acl_is_default: false,
}, over);

async function buildContext() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-sarif-'));
  for (const [n, b] of Object.entries(MIGRATIONS)) fs.writeFileSync(path.join(dir, n), b, 'utf8');

  const e = buildExpected(dir, { schemas: ['public'] });

  const a = await introspect(drv([
    // grant drift: the database has service_role, the migrations do not
    fnRow('martwa', { acl: ['postgres=X/postgres', 'service_role=X/postgres'] }),
    // search_path drift: migrations "public, pg_temp", database "public"
    fnRow('zdrowa', { acl: ['postgres=X/postgres', 'service_role=X/postgres'] }),
    // function only in the database
    fnRow('tylko_w_bazie', { config: [], security_definer: false, acl_is_default: true, acl: [] }),
  ]), { schemas: ['public'] });

  const at = await introspectTables(drv([
    // RLS off in the database, on in the migration
    { schema: 'public', name: 't', rls: false, force_rls: false, kind: 'r', owner: 'postgres', acl: [], acl_is_default: true },
    { schema: 'public', name: 'bez_polityk', rls: true, force_rls: false, kind: 'r', owner: 'postgres', acl: [], acl_is_default: true },
    { schema: 'public', name: 'tylko_w_bazie', rls: false, force_rls: false, kind: 'r', owner: 'postgres', acl: [], acl_is_default: true },
  ]), { schemas: ['public'] });

  const ap = await introspectPolicies(drv([
    // a different role than in the migration + different text
    { schema: 'public', table_name: 't', name: 't_select', cmd: 'r', permissive: true, roles: ['anon'], using_expr: '(a = 2)', check_expr: null },
  ]), { schemas: ['public'] });

  const atr = await introspectTriggers(drv([]), { schemas: ['public'] });
  const aev = await introspectEventTriggers(drv([
    { name: 'ensure_rls', event: 'ddl_command_end', enabled: 'O',
      function_schema: 'public', function_name: 'public.zdrowa', tags: [] },
  ]));

  const ctx = {
    result: compare(e.functions, a.functions),
    intent: checkOwnerOnly(e.functions, a.functions, {}),
    secdef: checkSecurityDefiner(e.functions, a.functions, {}),
    tableResult: compareTables(e.tables, at),
    tableGrants: null,
    policyResult: comparePolicies(e.policies, ap),
    triggerResult: compareTriggers(e.triggers, atr, {}),
    eventTriggerResult: compareEventTriggers(e.eventTriggers, aev, {}),
    rlsIntent: checkRlsWithoutPolicy(e.tables, at, e.policies, ap, {}),
    expectedInfo: e,
    actualInfo: { functions: a.functions, tables: at, policies: ap },
    target: '(test)',
    options: { migrationsDir: dir, schemas: ['public'], asOf: null },
  };
  return { ctx, dir };
}

// --- schema -----------------------------------------------------------------

test('the document passes the official SARIF 2.1.0 schema', async () => {
  const { ctx, dir } = await buildContext();
  try {
    const { doc, findingCount } = buildSarif(ctx, {
      baseDir: dir, migrationsDir: dir, version: '0.1.0',
    });
    assert.ok(findingCount > 0, 'a test without findingCount would check nothing');

    const validate = validator();
    const ok = validate(doc);
    if (!ok) {
      const description = validate.errors.slice(0, 8)
        .map((e) => '  ' + e.instancePath + ' ' + e.message).join('\n');
      assert.fail('the document does NOT pass the schema:\n' + description);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('the validator actually rejects a non-conforming document — negative control', () => {
  const validate = validator();
  assert.equal(validate({ version: '2.1.0' }), false, 'missing runs must be rejected');
  assert.equal(validate({ version: '1.0.0', runs: [] }), false, 'a wrong version must be rejected');
  assert.equal(validate({ version: '2.1.0', runs: [{}] }), false, 'a run without tool must be rejected');
});

// --- GitHub code scanning requirements --------------------------------------

test('GitHub requirements that the schema does not enforce', async () => {
  const { ctx, dir } = await buildContext();
  try {
    const { doc } = buildSarif(ctx, { baseDir: dir, migrationsDir: dir, version: '0.1.0' });
    const run = doc.runs[0];

    assert.equal(doc.version, '2.1.0');
    assert.equal(run.tool.driver.name, 'supadrift');
    assert.ok(run.tool.driver.rules.length > 0);

    const outside = buildSarif(ctx, {
      baseDir: path.join(dir, 'nested'),
      migrationsDir: dir,
      version: '0.1.0',
    });
    assert.ok(outside.warnings.length > 0, 'a path outside the base directory must warn');
    assert.match(outside.warnings[0], /path is outside the base directory/);
    const outsidePl = buildSarif(ctx, {
      baseDir: path.join(dir, 'nested'),
      migrationsDir: dir,
      version: '0.1.0',
      lang: 'pl',
    });
    assert.match(outsidePl.warnings[0], /ścieżka poza katalogiem bazowym/);

    for (const r of run.results) {
      assert.equal(r.level, 'note', 'level must be note, never error — see README');
      assert.ok(r.message.text.length > 0);
      assert.ok(r.partialFingerprints.supadriftKey, 'without a fingerprint GitHub loses alerts when lines shift');

      const reg = run.tool.driver.rules[r.ruleIndex];
      assert.ok(reg, 'ruleIndex must point at an existing rule');
      assert.equal(reg.id, r.ruleId, 'ruleIndex and ruleId must point at the same thing');

      const loc = r.locations[0].physicalLocation;
      const uri = loc.artifactLocation.uri;
      assert.ok(!path.isAbsolute(uri), 'absolute path: GitHub will not match it (' + uri + ')');
      assert.ok(!uri.includes('\\'), 'backslash in URI: ' + uri);
      assert.ok(!uri.startsWith('..'), 'path outside the repository: ' + uri);
      assert.ok(loc.region.startLine >= 1, 'startLine must be >= 1');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('every rule in the catalog has a full set of descriptions and a unique identifier', () => {
  const seen = new Set();
  for (const r of RULES) {
    assert.match(r.id, /^supadrift\/[a-z-]+$/, 'id: ' + r.id);
    assert.ok(!seen.has(r.id), 'duplicate id: ' + r.id);
    seen.add(r.id);
    assert.ok(r.name && /^[A-Za-z]+$/.test(r.name), 'name must be PascalCase: ' + r.id);
    assert.ok(r.short && r.short.length > 10 && !r.short.includes('\n'),
      'shortDescription must be a single line: ' + r.id);
    assert.ok(r.full && r.full.length > r.short.length,
      'fullDescription must explain more than short: ' + r.id);
  }
});

test('an object without a source file gets an anchor and says so plainly', async () => {
  const { ctx, dir } = await buildContext();
  try {
    const { doc } = buildSarif(ctx, { baseDir: dir, migrationsDir: dir, version: '0.1.0' });
    const withoutFile = doc.runs[0].results.filter((r) => /nie ma jej w zadnej migracji|nie ma go w zadnej migracji/.test(r.message.text));
    assert.ok(withoutFile.length > 0, 'the scenario must include objects that exist only in the database');
    for (const r of withoutFile) {
      assert.match(r.message.text, /kotwica\s+wskazuje najnowsza migracje/,
        'the fallbackFile anchor must be named plainly, so nobody reads it as the error location');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('findings in SARIF and in the report come from one function', async () => {
  // collectFindings() is the source for both outputs — that way they cannot drift apart.
  const { ctx, dir } = await buildContext();
  try {
    const list = collectFindings(ctx);
    const { doc } = buildSarif(ctx, { baseDir: dir, migrationsDir: dir, version: '0.1.0' });
    assert.equal(doc.runs[0].results.length, list.length);
    assert.deepEqual(
      doc.runs[0].results.map((r) => r.ruleId).sort(),
      list.map((z) => z.ruleId).sort()
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('fingerprints are stable across runs and different for different findingCount', async () => {
  const a = await buildContext();
  const b = await buildContext();
  try {
    const dA = buildSarif(a.ctx, { baseDir: a.dir, migrationsDir: a.dir, version: '0.1.0' }).doc;
    const dB = buildSarif(b.ctx, { baseDir: b.dir, migrationsDir: b.dir, version: '0.1.0' }).doc;
    const fp = (d) => d.runs[0].results.map((r) => r.partialFingerprints.supadriftKey);
    assert.deepEqual(fp(dA), fp(dB), 'the same state must produce the same fingerprints');
    assert.equal(new Set(fp(dA)).size, fp(dA).length, 'fingerprints must differ between findings');
  } finally {
    fs.rmSync(a.dir, { recursive: true, force: true });
    fs.rmSync(b.dir, { recursive: true, force: true });
  }
});
