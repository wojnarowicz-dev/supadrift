'use strict';

// Tables: RLS and FORCE.
//
// The core is in the first test. CREATE TABLE does not enable RLS — Postgres
// leaves the table open. A migration that creates a table and does not say
// `enable row level security` therefore describes a table WITHOUT protection,
// even if protection is on in the production database (because someone
// enabled it by hand or an event trigger did). A fresh environment will
// then get an open table.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildExpected } = require('../src/expected');
const { introspectTables } = require('../src/introspect');
const { compareTables, total } = require('../src/compare');

const fakeDriver = (rows) => ({ query: async () => rows, close: async () => {} });

const row = (name, over) => Object.assign({
  schema: 'public', name, rls: false, force_rls: false, kind: 'r', owner: 'postgres',
}, over);

function dirWith(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-tab-'));
  for (const [n, b] of Object.entries(files)) fs.writeFileSync(path.join(dir, n), b, 'utf8');
  return dir;
}

async function analyze(files, rows) {
  const dir = dirWith(files);
  try {
    const expected = buildExpected(dir, { schemas: ['public'] });
    const actual = await introspectTables(fakeDriver(rows), { schemas: ['public'] });
    return { expected, actual, result: compareTables(expected.tables, actual) };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('CREATE TABLE without enable row level security means a table WITHOUT RLS', async () => {
  const { expected } = await analyze(
    { '001.sql': 'create table public.t (id uuid primary key, x text);' }, []
  );
  const t = expected.tables.get('public.t');
  assert.equal(t.rls, false, 'Postgres does not enable RLS when creating a table');
  assert.equal(t.force, false);
});

test('missing enable in the migration with RLS on in the database is drift', async () => {
  const { result } = await analyze(
    { '001.sql': 'create table public.t (id uuid primary key);' },
    [row('t', { rls: true })]
  );
  assert.equal(result.different.length, 1);
  assert.deepEqual(result.different[0].flags, [{ flag: 'rls', inMigrations: false, inDb: true }]);
});

test('enable row level security is read', async () => {
  const { result, expected } = await analyze(
    {
      '001.sql': 'create table public.t (id uuid primary key);\n'
        + 'alter table public.t enable row level security;',
    },
    [row('t', { rls: true })]
  );
  assert.equal(expected.tables.get('public.t').rls, true);
  assert.equal(total(result), 0);
});

test('FORCE and NO FORCE — NO FORCE must not be read as FORCE', async () => {
  const a = await analyze(
    {
      '001.sql': 'create table public.t (id uuid);\n'
        + 'alter table public.t enable row level security;\n'
        + 'alter table public.t force row level security;',
    },
    [row('t', { rls: true, force_rls: true })]
  );
  assert.equal(a.expected.tables.get('public.t').force, true);
  assert.equal(total(a.result), 0);

  const b = await analyze(
    {
      '001.sql': 'create table public.t (id uuid);\n'
        + 'alter table public.t enable row level security;\n'
        + 'alter table public.t force row level security;',
      '002.sql': 'alter table public.t no force row level security;',
    },
    [row('t', { rls: true, force_rls: true })]
  );
  assert.equal(b.expected.tables.get('public.t').force, false, 'NO FORCE must win');
  assert.deepEqual(b.result.different[0].flags, [{ flag: 'force', inMigrations: false, inDb: true }]);
});

test('disable row level security undoes an earlier enable', async () => {
  const { expected } = await analyze(
    {
      '001.sql': 'create table public.t (id uuid);\nalter table public.t enable row level security;',
      '002.sql': 'alter table public.t disable row level security;',
    },
    []
  );
  assert.equal(expected.tables.get('public.t').rls, false);
});

test('a function body with semicolons does not confuse the table parser', async () => {
  const sql = [
    'create table public.t (id uuid primary key);',
    'create function public.f() returns trigger language plpgsql as $$',
    'begin',
    "  alter table public.udawana enable row level security;",
    '  return new;',
    'end;',
    '$$;',
    'alter table public.t enable row level security;',
  ].join('\n');
  const { expected } = await analyze({ '001.sql': sql }, []);
  assert.deepEqual([...expected.tables.keys()], ['public.t'],
    'ALTER TABLE in a function body is not a migration statement');
  assert.equal(expected.tables.get('public.t').rls, true);
});

test('rename moves RLS state onto the new name', async () => {
  const { expected } = await analyze(
    {
      '001.sql': 'create table public.stara (id uuid);\n'
        + 'alter table public.stara enable row level security;',
      '002.sql': 'alter table public.stara rename to nowa;',
    },
    []
  );
  assert.equal(expected.tables.has('public.stara'), false);
  assert.equal(expected.tables.get('public.nowa').rls, true);
});

test('drop table removes the table from the image', async () => {
  const { expected } = await analyze(
    {
      '001.sql': 'create table public.t (id uuid);',
      '002.sql': 'drop table if exists public.t;',
    },
    []
  );
  assert.equal(expected.tables.size, 0);
});

test('three categories for tables', async () => {
  const { result } = await analyze(
    {
      '001.sql': 'create table public.tylko_w_plikach (id uuid);\n'
        + 'alter table public.tylko_w_plikach enable row level security;',
    },
    [row('tylko_w_bazie', { rls: false })]
  );
  assert.equal(result.onlyInMigrations.length, 1);
  assert.equal(result.onlyInMigrations[0].text, 'public.tylko_w_plikach');
  assert.equal(result.onlyInDb.length, 1);
  assert.equal(result.onlyInDb[0].text, 'public.tylko_w_bazie');
  assert.equal(result.onlyInDb[0].rls, false);
  assert.equal(result.different.length, 0);
});

test('alter table on a table outside the directory is still seen', async () => {
  const { expected } = await analyze(
    { '001.sql': 'alter table public.obca enable row level security;' }, []
  );
  const t = expected.tables.get('public.obca');
  assert.equal(t.declared, false, 'no CREATE in this directory');
  assert.equal(t.rls, true);
});
