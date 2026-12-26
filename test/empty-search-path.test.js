'use strict';

// SET search_path = '' pins the path to nothing: every relation outside
// pg_catalog must be schema-qualified. Postgres stores it in pg_proc.proconfig
// as search_path="" and the drift check must read that as SET, not as missing.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildExpected } = require('../src/expected');
const { introspect, searchPathOf } = require('../src/introspect');
const { compare } = require('../src/compare');
const { checkSecurityDefiner, classify, fmt, suggestFor } = require('../src/secdef');

const row = (name, config) => ({
  schema: 'public', name, argtypes: [], owner: 'postgres', kind: 'f',
  returns: 'void', body: '', security_definer: true, config,
  acl: ['postgres=X/postgres'], acl_is_default: false,
});

async function images(clauses, configs) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-empty-path-'));
  try {
    const sql = Object.entries(clauses).map(([name, clause]) => `create function public.${name}() returns void
language plpgsql security definer ${clause} as $$ begin end; $$;
revoke all on function public.${name}() from public;`).join('\n');
    fs.writeFileSync(path.join(dir, '20240101000000_notes.sql'), sql, 'utf8');
    const expected = buildExpected(dir, { schemas: ['public'] });
    const actual = await introspect(
      { query: async () => Object.entries(configs).map(([name, config]) => row(name, config)) },
      { schemas: ['public'] },
    );
    return { expected: expected.functions, actual: actual.functions };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('proconfig search_path="" is an explicit empty path, not a missing one', () => {
  assert.deepEqual(searchPathOf(['search_path=""']), ['']);
  assert.deepEqual(searchPathOf(['search_path=']), ['']);
  assert.equal(searchPathOf(['statement_timeout=5s']), null);
  assert.deepEqual(searchPathOf(['search_path=public, pg_temp']), ['public', 'pg_temp']);
  assert.deepEqual(searchPathOf(['search_path="My Schema", pg_temp']), ['my schema', 'pg_temp']);
});

test('an empty search_path is accepted in the migrations and in the database', async () => {
  const { expected, actual } = await images(
    { purge_notes: "set search_path = ''", archive_notes: "set search_path to ''" },
    { purge_notes: ['search_path=""'], archive_notes: ['search_path=""'] },
  );
  assert.equal(checkSecurityDefiner(expected, actual).length, 0);
  assert.equal(compare(expected, actual).different.length, 0);
});

test('a missing search_path, public alone and a misplaced pg_temp are still reported', async () => {
  const { expected, actual } = await images(
    { no_path: '', only_public: 'set search_path = public', temp_first: 'set search_path = pg_temp, public' },
    { no_path: null, only_public: ['search_path=public'], temp_first: ['search_path=pg_temp, public'] },
  );
  const found = checkSecurityDefiner(expected, actual).map((f) => f.key).sort();
  assert.deepEqual(found, ['public.no_path()', 'public.only_public()', 'public.temp_first()']);
});

test('an empty path in the migrations and no path in the database is still drift', async () => {
  const { expected, actual } = await images(
    { purge_notes: "set search_path = ''" }, { purge_notes: null },
  );
  const [finding] = checkSecurityDefiner(expected, actual);
  assert.equal(finding.inMigrations, null);
  assert.notEqual(finding.inDb, null);
  assert.equal(finding.searchPathInMigrations, "''");
  assert.equal(compare(expected, actual).different.length, 1);
});

test('neighbours with an empty path never become the suggested repair', async () => {
  // An empty path breaks a body that uses unqualified names, so it is a choice
  // for the author and not something to paste from a majority.
  const { expected, actual } = await images(
    { a: "set search_path = ''", b: "set search_path = ''", c: '' },
    { a: ['search_path=""'], b: ['search_path=""'], c: null },
  );
  const [finding, ...rest] = checkSecurityDefiner(expected, actual);
  assert.equal(rest.length, 0);
  assert.equal(finding.key, 'public.c()');
  assert.deepEqual(finding.suggestion.values, ['public', 'pg_temp']);
});

test('only a path that is empty as a whole is accepted', () => {
  assert.equal(classify(['']), null);
  assert.notEqual(classify(['', 'public']), null);
  assert.notEqual(classify([]), null);
  assert.equal(fmt(['']), "''");
  assert.equal(fmt(['', 'public']), "'', public");
});

test('an empty path already in the database is not rewritten by the repair', async () => {
  const { expected, actual } = await images(
    { purge_notes: '' }, { purge_notes: ['search_path=""'] },
  );
  const [finding] = checkSecurityDefiner(expected, actual);
  assert.equal(finding.key, 'public.purge_notes()');
  assert.equal(finding.searchPathInDb, "''");
  assert.deepEqual(finding.suggestion.values, ["''"]);
  assert.equal(finding.suggestion.values.join(', '), "''");
});

test('an empty entry inside a longer path is dropped from the repair SQL', async () => {
  const { expected, actual } = await images(
    { mixed_path: 'set search_path = public' },
    { mixed_path: ['search_path="", public'] },
  );
  const [finding] = checkSecurityDefiner(expected, actual);
  assert.equal(finding.key, 'public.mixed_path()');
  assert.deepEqual(finding.suggestion.values, ['public', 'pg_temp']);
  assert.equal(finding.suggestion.values.join(', '), 'public, pg_temp');
});

test('a database path of only pg_temp is not rewritten to public', async () => {
  const { expected, actual } = await images(
    { temp_only: '' }, { temp_only: ['search_path=pg_temp'] },
  );
  const [finding] = checkSecurityDefiner(expected, actual);
  assert.equal(finding.key, 'public.temp_only()');
  assert.equal(finding.inDb, null);
  assert.deepEqual(finding.suggestion.values, ['pg_temp']);
});

test('suggestFor keeps pg_temp when it is the only non-empty schema', () => {
  const majority = { values: ['public', 'pg_temp'], why: 'majority' };
  assert.deepEqual(suggestFor(['pg_temp'], majority).values, ['pg_temp']);
  assert.deepEqual(suggestFor(['', 'pg_temp'], majority).values, ['pg_temp']);
});
