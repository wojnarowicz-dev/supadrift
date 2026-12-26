'use strict';

// Grants on tables and columns.
//
// Each of these tests corresponds to a bug this check made before it was
// confronted with a real database. In order: an empty baseline, column
// grants taken as table grants, and "on all tables in schema" read as a
// table named "all".

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildExpected } = require('../src/expected');
const {
  introspectTables, introspectColumnAcls, introspectDefaultAcl,
} = require('../src/introspect');
const { compareTableGrants, replay, allPrivsFor } = require('../src/tablegrants');

const drv = (rows) => ({ query: async () => rows, close: async () => {} });

function dirWith(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-tg-'));
  for (const [n, b] of Object.entries(files)) fs.writeFileSync(path.join(dir, n), b, 'utf8');
  return dir;
}

function expectedFrom(files) {
  const dir = dirWith(files);
  try {
    return buildExpected(dir, { schemas: ['public'] });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// Narrowed baseline, exactly as in the checked project:
// a new table gets Dxtm for anon/authenticated/service_role, without SELECT.
const DEFAULTS = [{
  schema: 'public', owner: 'postgres', objtype: 'r',
  acl: ['postgres=arwdDxtm/postgres', 'anon=Dxtm/postgres',
    'authenticated=Dxtm/postgres', 'service_role=Dxtm/postgres'],
  server_version: '170006',
}];

const tab = (name, acl) => ({
  schema: 'public', name, rls: true, force_rls: false, kind: 'r',
  owner: 'postgres', acl, acl_is_default: false,
});

async function analyze(files, tableRows, columnRows = []) {
  const e = expectedFrom(files);
  const at = await introspectTables(drv(tableRows), { schemas: ['public'] });
  const ac = await introspectColumnAcls(drv(columnRows), { schemas: ['public'] });
  const da = await introspectDefaultAcl(drv(DEFAULTS));
  return { e, findings: compareTableGrants(e.tables, at, ac, da, {}) };
}

// --- baseline ---------------------------------------------------------------

test('the pg_default_acl baseline is used, not an empty ACL', async () => {
  // The migration creates a table and revokes access from anon/authenticated.
  // service_role is not mentioned here EVEN ONCE — and still has Dxtm in
  // the database from default privileges. A model without a baseline would
  // report drift here that does not exist.
  const { findings } = await analyze(
    {
      '001.sql': 'create table public.rate_limits (id uuid);\n'
        + 'revoke all on table public.rate_limits from anon, authenticated;',
    },
    [tab('rate_limits', ['postgres=arwdDxtm/postgres', 'service_role=Dxtm/postgres'])]
  );
  assert.deepEqual(findings, []);
});

test('a missing baseline in the database produces drift, because service_role is already gone there', async () => {
  const { findings } = await analyze(
    {
      '001.sql': 'create table public.rate_limits (id uuid);\n'
        + 'revoke all on table public.rate_limits from anon, authenticated;',
    },
    [tab('rate_limits', ['postgres=arwdDxtm/postgres'])]
  );
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].roles, [{
    role: 'service_role',
    inMigrations: 'maintain, references, trigger, truncate',
    inDb: '(nic)',
  }]);
});

test('grant all adds the full set on top of the baseline', async () => {
  const { findings } = await analyze(
    {
      '001.sql': 'create table public.t (id uuid);\n'
        + 'revoke all on table public.t from anon, authenticated;\n'
        + 'grant all on table public.t to service_role;',
    },
    [tab('t', ['postgres=arwdDxtm/postgres', 'service_role=arwdDxtm/postgres'])]
  );
  assert.deepEqual(findings, []);
});

test('MAINTAIN enters ALL only from Postgres 17', () => {
  assert.ok(allPrivsFor(170006).includes('maintain'));
  assert.ok(!allPrivsFor(160004).includes('maintain'));
});

// --- column grants ----------------------------------------------------------

test('grant select (columns) is not a table grant', async () => {
  // reviews: revoke all from anon/authenticated, then only SELECT on columns.
  // relacl then has neither anon nor authenticated — and that is correct.
  const cols = ['id', 'author', 'body'];
  const { findings } = await analyze(
    {
      '001.sql': 'create table public.reviews (id uuid, author text, body text);\n'
        + 'revoke all on table public.reviews from anon, authenticated;\n'
        + 'grant select (id, author, body) on table public.reviews to anon, authenticated;\n'
        + 'grant all on table public.reviews to service_role;',
    },
    [tab('reviews', ['postgres=arwdDxtm/postgres', 'service_role=arwdDxtm/postgres'])],
    cols.map((c) => ({
      schema: 'public', table_name: 'reviews', column_name: c,
      acl: ['anon=r/postgres', 'authenticated=r/postgres'],
    }))
  );
  assert.deepEqual(findings, []);
});

test('a missing column in the database is reported with the column name', async () => {
  const { findings } = await analyze(
    {
      '001.sql': 'create table public.reviews (id uuid, tajne text);\n'
        + 'revoke all on table public.reviews from anon, authenticated;\n'
        + 'grant select (id, tajne) on table public.reviews to anon;',
    },
    [tab('reviews', ['postgres=arwdDxtm/postgres', 'service_role=Dxtm/postgres'])],
    [{ schema: 'public', table_name: 'reviews', column_name: 'id', acl: ['anon=r/postgres'] }]
  );
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].columns, [
    { column: 'tajne', role: 'anon', inMigrations: 'select', inDb: '(nic)' },
  ]);
});

test('a column grant in the database that migrations do not know about is reported', async () => {
  const { findings } = await analyze(
    {
      '001.sql': 'create table public.reviews (id uuid, tajne text);\n'
        + 'revoke all on table public.reviews from anon, authenticated;',
    },
    [tab('reviews', ['postgres=arwdDxtm/postgres', 'service_role=Dxtm/postgres'])],
    [{ schema: 'public', table_name: 'reviews', column_name: 'tajne', acl: ['anon=r/postgres'] }]
  );
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0].columns, [
    { column: 'tajne', role: 'anon', inMigrations: '(nic)', inDb: 'select' },
  ]);
});

test('revoke all on a table also removes column grants', () => {
  const ops = [
    { op: 'grant', all: false, privs: [], roles: ['anon'], columnPrivs: [{ name: 'select', columns: ['a'] }] },
    { op: 'revoke', all: true, privs: [], roles: ['anon'], columnPrivs: [] },
  ];
  const out = replay(ops, new Map(), 170006);
  assert.equal(out.columns.size, 0, 'Postgres docs: revoke on a table removes columns');
});

test('migration order decides: revoke, then a column grant, the grant remains', () => {
  const ops = [
    { op: 'revoke', all: true, privs: [], roles: ['anon'], columnPrivs: [] },
    { op: 'grant', all: false, privs: [], roles: ['anon'], columnPrivs: [{ name: 'select', columns: ['a'] }] },
  ];
  const out = replay(ops, new Map(), 170006);
  assert.deepEqual([...out.columns.get('a').get('anon')], ['select']);
});

// --- reading syntax ---------------------------------------------------------

test('grant without the word TABLE is still a table grant', async () => {
  const e = expectedFrom({
    '001.sql': 'create table public.t (id uuid);\ngrant select on public.t to anon;',
  });
  const ops = e.tables.get('public.t').ops;
  assert.equal(ops.length, 1);
  assert.deepEqual(ops[0].privs, ['select']);
  assert.deepEqual(ops[0].roles, ['anon']);
});

test('ON ALL TABLES IN SCHEMA does not create a table named "all"', async () => {
  const e = expectedFrom({
    '001.sql': 'revoke all on all tables in schema storage from anon, authenticated;',
  });
  assert.deepEqual([...e.tables.keys()], [], 'no table at all, and certainly not public.all');
  assert.equal(e.notes.filter((n) => n.kind === 'hurtowe').length, 1,
    'but it must still be recorded, because it covers tables');
});

test('the privilege list and the role list are read in full', async () => {
  const e = expectedFrom({
    '001.sql': 'create table public.t (id uuid);\n'
      + 'grant select, insert, update on table public.t to anon, authenticated, service_role;',
  });
  const op = e.tables.get('public.t').ops[0];
  assert.deepEqual(op.privs.sort(), ['insert', 'select', 'update']);
  assert.deepEqual(op.roles, ['anon', 'authenticated', 'service_role']);
});

test('a partial revoke removes only the named privileges', async () => {
  const { findings } = await analyze(
    {
      '001.sql': 'create table public.t (id uuid);\n'
        + 'grant all on table public.t to service_role;\n'
        + 'revoke select, insert, update, delete on table public.t from service_role;\n'
        + 'revoke all on table public.t from anon, authenticated;',
    },
    [tab('t', ['postgres=arwdDxtm/postgres', 'service_role=Dxtm/postgres'])]
  );
  assert.deepEqual(findings, [], 'truncate, references, trigger, maintain remain');
});

test('grant/revoke on a function does not enter the table model', async () => {
  const e = expectedFrom({
    '001.sql': 'create function public.f() returns void as $$ begin end; $$;\n'
      + 'revoke all on function public.f() from public;\n'
      + 'grant execute on function public.f() to service_role;',
  });
  assert.equal(e.tables.size, 0);
});
