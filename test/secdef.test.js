'use strict';

// SECURITY DEFINER and search_path.
//
// The key case is the third test: `set search_path = public` LOOKS closed
// and is not — pg_temp is searched first for relation names until it is
// listed explicitly. That is the difference that set two functions in the
// checked project apart from the other thirteen.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildExpected } = require('../src/expected');
const { introspect } = require('../src/introspect');
const { compare } = require('../src/compare');
const { checkSecurityDefiner, classify } = require('../src/secdef');

const drv = (rows) => ({ query: async () => rows, close: async () => {} });

function expectedFrom(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-sd-'));
  try {
    for (const [n, b] of Object.entries(files)) fs.writeFileSync(path.join(dir, n), b, 'utf8');
    return buildExpected(dir, { schemas: ['public'] });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const row = (name, over) => Object.assign({
  schema: 'public', name, argtypes: [], owner: 'postgres', kind: 'f',
  returns: 'void', body: '', security_definer: true,
  config: ['search_path=public, pg_temp'],
  acl: ['postgres=X/postgres', 'service_role=X/postgres'], acl_is_default: false,
}, over);

async function check(files, rows, allow) {
  const e = expectedFrom(files);
  const a = await introspect(drv(rows), { schemas: ['public'] });
  return {
    e, a,
    findings: checkSecurityDefiner(e.functions, a.functions, { allow }),
    drift: compare(e.functions, a.functions),
  };
}

const fn = (name, opts) => 'create function public.' + name + '() returns void\n'
  + 'language plpgsql\n'
  + (opts.definer === false ? '' : 'security definer\n')
  + (opts.sp ? 'set search_path = ' + opts.sp + '\n' : '')
  + 'as $$ begin end; $$;\n'
  + 'revoke all on function public.' + name + '() from public;\n'
  + 'grant execute on function public.' + name + '() to service_role;\n';

// --- classification ---------------------------------------------------------

test('classification alone', () => {
  assert.equal(classify(null), 'brak-search-path');
  assert.equal(classify([]), 'brak-search-path');
  assert.equal(classify(['public']), 'bez-pg_temp');
  assert.equal(classify(['pg_catalog']), 'bez-pg_temp');
  assert.equal(classify(['pg_temp', 'public']), 'pg_temp-nie-na-koncu');
  assert.equal(classify(['public', 'pg_temp']), null);
  assert.equal(classify(['pg_catalog', 'pg_temp']), null);
});

// --- what is a finding ------------------------------------------------------

test('search_path = public looks closed, and is not', async () => {
  const { findings } = await check(
    { '001.sql': fn('take_rate_slot', { sp: 'public' }) },
    [row('take_rate_slot', { config: ['search_path=public'] })]
  );
  assert.equal(findings.length, 1);
  assert.equal(findings[0].kind, 'bez-pg_temp');
  assert.equal(findings[0].where, 'w obu');
  assert.deepEqual(findings[0].suggestion.values, ['public', 'pg_temp']);
});

test('a missing search_path at all is reported more sharply and comes first', async () => {
  const { findings } = await check(
    {
      '001.sql': fn('bez', {}) + fn('z_public', { sp: 'public' })
        + fn('ok1', { sp: 'public, pg_temp' }) + fn('ok2', { sp: 'public, pg_temp' }),
    },
    [
      row('bez', { config: [] }),
      row('z_public', { config: ['search_path=public'] }),
      row('ok1'), row('ok2'),
    ]
  );
  assert.equal(findings.length, 2);
  assert.equal(findings[0].text, 'public.bez()', 'a missing setting comes before an incomplete one');
  assert.equal(findings[0].kind, 'brak-search-path');
  assert.deepEqual(findings[0].suggestion.values, ['public', 'pg_temp']);
  assert.match(findings[0].suggestion.why, /SECURITY DEFINER w tym zestawie/);
});

test('the repair does not substitute someone else\'s schema for a function with a different search_path', async () => {
  // rls_auto_enable has pg_catalog. The majority has public, pg_temp. The
  // repair MUST read "pg_catalog, pg_temp", because otherwise it would
  // change the meaning of the function.
  const { findings } = await check(
    {
      '001.sql': fn('a', { sp: 'public, pg_temp' }) + fn('b', { sp: 'public, pg_temp' })
        + fn('rls_auto_enable', { sp: "'pg_catalog'" }),
    },
    [
      row('a'), row('b'),
      row('rls_auto_enable', { config: ['search_path=pg_catalog'] }),
    ]
  );
  assert.equal(findings.length, 1);
  assert.equal(findings[0].text, 'public.rls_auto_enable()');
  assert.deepEqual(findings[0].suggestion.values, ['pg_catalog', 'pg_temp']);
  assert.match(findings[0].suggestion.why, /istniejacej listy/);
});

test('pg_temp not at the end is also a finding', async () => {
  const { findings } = await check(
    { '001.sql': fn('f', { sp: 'pg_temp, public' }) },
    [row('f', { config: ['search_path=pg_temp, public'] })]
  );
  assert.equal(findings[0].kind, 'pg_temp-nie-na-koncu');
  assert.deepEqual(findings[0].suggestion.values, ['public', 'pg_temp']);
});

// --- what we do NOT report --------------------------------------------------

test('the complete public, pg_temp stays silent', async () => {
  const { findings } = await check(
    { '001.sql': fn('f', { sp: 'public, pg_temp' }) },
    [row('f')]
  );
  assert.deepEqual(findings, []);
});

test('SECURITY INVOKER is not a case for this check', async () => {
  const { findings } = await check(
    { '001.sql': fn('set_updated_at', { definer: false, sp: 'public' }) },
    [row('set_updated_at', { security_definer: false, config: ['search_path=public'] })]
  );
  assert.deepEqual(findings, [],
    'the function runs with the caller\'s privileges; substitution gives them nothing');
});

test('the exception list silences, by name or full signature', async () => {
  const files = { '001.sql': fn('cron_only', { sp: 'public' }) };
  const rows = [row('cron_only', { config: ['search_path=public'] })];
  assert.equal((await check(files, rows)).findings.length, 1);
  for (const entry of ['cron_only', 'public.cron_only', 'public.cron_only()']) {
    assert.deepEqual((await check(files, rows, [entry])).findings, [], 'exception: ' + entry);
  }
});

// --- reading syntax ---------------------------------------------------------

test('quoted values are read the same as bare ones', async () => {
  const e = expectedFrom({ '001.sql': fn('f', { sp: "'public', 'pg_temp'" }) });
  assert.deepEqual(e.functions.get('public.f()').searchPath, ['public', 'pg_temp']);
});

test('SET ... TO ... is read the same as SET ... = ...', async () => {
  const e = expectedFrom({
    '001.sql': 'create function public.f() returns void language plpgsql\n'
      + 'security definer set search_path to public, pg_temp as $$ begin end; $$;',
  });
  assert.deepEqual(e.functions.get('public.f()').searchPath, ['public', 'pg_temp']);
});

test('ALTER FUNCTION ... SET search_path lands in the same place', async () => {
  const e = expectedFrom({
    '001.sql': fn('f', { sp: 'public' }),
    '002.sql': 'alter function public.f() set search_path = public, pg_temp;',
  });
  assert.deepEqual(e.functions.get('public.f()').searchPath, ['public', 'pg_temp']);
});

test('CREATE OR REPLACE overwrites settings, because that is what Postgres does', async () => {
  const e = expectedFrom({
    '001.sql': fn('f', { sp: 'public, pg_temp' }),
    '002.sql': 'create or replace function public.f() returns void language plpgsql\n'
      + 'security definer set search_path = public as $$ begin end; $$;',
  });
  assert.deepEqual(e.functions.get('public.f()').searchPath, ['public'],
    'replacing the body without pg_temp undoes the lock-down and must be visible');
});

test('search_path in the function body is not the function setting', async () => {
  const e = expectedFrom({
    '001.sql': 'create function public.f() returns void language plpgsql security definer\n'
      + "set search_path = public, pg_temp as $$ begin execute 'set search_path = zle'; end; $$;",
  });
  assert.deepEqual(e.functions.get('public.f()').searchPath, ['public', 'pg_temp']);
});

// --- drift between files and the database -----------------------------------

test('a different search_path between the migration and the database is drift', async () => {
  const { drift } = await check(
    { '001.sql': fn('f', { sp: 'public, pg_temp' }) },
    [row('f', { config: ['search_path=public'] })]
  );
  assert.equal(drift.different.length, 1);
  assert.deepEqual(drift.different[0].attrs, [
    { what: 'search_path', inMigrations: 'public, pg_temp', inDb: 'public' },
  ]);
});

test('changing SECURITY DEFINER to INVOKER between files and the database is drift', async () => {
  const { drift } = await check(
    { '001.sql': fn('f', { sp: 'public, pg_temp' }) },
    [row('f', { security_definer: false })]
  );
  assert.deepEqual(drift.different[0].attrs, [
    { what: 'SECURITY DEFINER', inMigrations: 'definer', inDb: 'invoker' },
  ]);
});

test('a function that only has a grant in migrations is not compared on attributes', async () => {
  const { drift } = await check(
    { '001.sql': 'grant execute on function public.obca() to service_role;' },
    [row('obca', { config: ['search_path=public'] })]
  );
  // We still compare grants — that is the core of the tool. But not
  // search_path and SECURITY DEFINER, because without CREATE in the
  // directory we do not know what the migration says about them, and
  // guessing would report a finding on every such function.
  assert.equal(drift.different.length, 1);
  assert.deepEqual(drift.different[0].attrs, []);
  assert.ok(drift.different[0].roles.length > 0);
});
