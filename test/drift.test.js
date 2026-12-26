'use strict';

// This test reconstructs the bug that supadrift was written for:
// a revoke without a grant in migration 20260901130000, fixed only in 20260901150000.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildExpected, OWNER } = require('../src/expected');
const { introspect, parseAclItem } = require('../src/introspect');
const { compare, total } = require('../src/compare');
const { assertReadOnly } = require('../src/db/readonly');
const { argTypesFromTokens } = require('../src/signature');
const { tokenize } = require('../src/tokenizer');

// --- migration directory standing in for a real one -------------------------

const FILES = {
  '20260829130000_rate_limits.sql': [
    'create or replace function public.take_rate_slot(',
    '  p_user uuid, p_action text, p_window_seconds integer, p_max integer)',
    'returns boolean language plpgsql security definer as $$',
    'begin',
    '  insert into public.rate_limits(user_id, action) values (p_user, p_action);',
    '  return true;',
    'end;',
    '$$;',
    'revoke all on function public.take_rate_slot(uuid, text, integer, integer)',
    '  from public, anon, authenticated;',
    'grant execute on function public.take_rate_slot(uuid, text, integer, integer)',
    '  to service_role;',
  ].join('\n'),

  // Migration with the bug: the revoke is there, the grant is not.
  '20260901130000_rate_limit_release.sql': [
    'create or replace function public.release_rate_slot(p_user uuid, p_action text)',
    'returns void language plpgsql security definer as $$',
    'begin',
    '  update public.rate_limits set hits = greatest(0, hits - 1);',
    'end;',
    '$$;',
    'revoke all on function public.release_rate_slot(uuid, text)',
    '  from public, anon, authenticated;',
  ].join('\n'),

  // The repair.
  '20260901150000_release_rate_slot_grant.sql': [
    'revoke all     on function public.release_rate_slot(uuid, text)',
    '                 from public, anon, authenticated;',
    'grant  execute on function public.release_rate_slot(uuid, text)',
    '                 to service_role;',
  ].join('\n'),
};

function fixtureDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-test-'));
  for (const [name, body] of Object.entries(FILES)) {
    fs.writeFileSync(path.join(dir, name), body, 'utf8');
  }
  return dir;
}

// Database: today's state, AFTER the repair — both functions have the grant.
const DB_ROWS = [
  {
    schema: 'public', name: 'take_rate_slot',
    argtypes: ['uuid', 'text', 'integer', 'integer'],
    owner: 'postgres', kind: 'f', security_definer: true,
    acl: ['postgres=X/postgres', 'service_role=X/postgres'], acl_is_default: false,
  },
  {
    schema: 'public', name: 'release_rate_slot',
    argtypes: ['uuid', 'text'],
    owner: 'postgres', kind: 'f', security_definer: true,
    acl: ['postgres=X/postgres', 'service_role=X/postgres'], acl_is_default: false,
  },
];

const fakeDriver = (rows) => ({ query: async () => rows, close: async () => {} });

async function run(asOf) {
  const dir = fixtureDir();
  try {
    const expected = buildExpected(dir, { asOf, schemas: ['public'] });
    const actual = await introspect(fakeDriver(DB_ROWS), { schemas: ['public'] });
    return { expected, actual, result: compare(expected.functions, actual.functions) };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// --- known answer -----------------------------------------------------------

test('state before the repair: revoke without a grant drifts on release_rate_slot', async () => {
  const { result } = await run('20260901140000');

  assert.equal(total(result), 1, 'exactly one drift');
  assert.equal(result.different.length, 1);

  const d = result.different[0];
  assert.equal(d.text, 'public.release_rate_slot(uuid, text)');
  assert.deepEqual(d.roles, [{ role: 'service_role', kind: 'brak-w-migracji' }]);

  // points at the right file and the right line
  const last = d.touched[d.touched.length - 1];
  assert.equal(last.file, '20260901130000_rate_limit_release.sql');
  assert.equal(last.kind, 'revoke');
});

test('negative control: after the repair there is zero drift', async () => {
  const { result } = await run(null);
  assert.equal(total(result), 0);
  assert.deepEqual(result.different, []);
  assert.deepEqual(result.onlyInDb, []);
  assert.deepEqual(result.onlyInMigrations, []);
});

test('healthy sibling take_rate_slot stays silent in both runs', async () => {
  for (const asOf of ['20260901140000', null]) {
    const { result } = await run(asOf);
    const hits = [...result.different, ...result.onlyInDb, ...result.onlyInMigrations]
      .filter((x) => x.text.includes('take_rate_slot'));
    assert.deepEqual(hits, [], 'take_rate_slot has a complete revoke+grant and must not be reported');
  }
});

test('a revoke from the migration itself actually removes public from the model', async () => {
  const { expected } = await run('20260901140000');
  const f = expected.functions.get('public.release_rate_slot(uuid,text)');
  assert.ok(f);
  const roles = [...f.acl.keys()].filter((r) => r !== OWNER);
  assert.deepEqual(roles, [], 'after revoke from public nobody remains except the owner');
});

// --- three categories -------------------------------------------------------

test('category: present in migrations, missing from the database', async () => {
  const dir = fixtureDir();
  try {
    const expected = buildExpected(dir, { schemas: ['public'] });
    const actual = await introspect(fakeDriver([DB_ROWS[0]]), { schemas: ['public'] });
    const result = compare(expected.functions, actual.functions);
    assert.equal(result.onlyInMigrations.length, 1);
    assert.equal(result.onlyInMigrations[0].text, 'public.release_rate_slot(uuid, text)');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('category: present in the database, missing from migrations', async () => {
  const dir = fixtureDir();
  try {
    const expected = buildExpected(dir, { schemas: ['public'] });
    const extra = DB_ROWS.concat([{
      schema: 'public', name: 'nieznana_funkcja', argtypes: [],
      owner: 'postgres', kind: 'f', security_definer: false,
      acl: [], acl_is_default: true,
    }]);
    const actual = await introspect(fakeDriver(extra), { schemas: ['public'] });
    const result = compare(expected.functions, actual.functions);
    assert.equal(result.onlyInDb.length, 1);
    assert.equal(result.onlyInDb[0].text, 'public.nieznana_funkcja()');
    assert.deepEqual(result.onlyInDb[0].roles, ['public'], 'proacl NULL means EXECUTE for public');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- details ----------------------------------------------------------------

test('signatures join despite different argument spellings', () => {
  assert.deepEqual(argTypesFromTokens(tokenize('p_user uuid, p_action text')), ['uuid', 'text']);
  assert.deepEqual(argTypesFromTokens(tokenize('uuid, text')), ['uuid', 'text']);
  assert.deepEqual(argTypesFromTokens(tokenize('p_a int, p_b timestamptz')),
    ['integer', 'timestamp with time zone']);
  assert.deepEqual(argTypesFromTokens(tokenize('out p_x int, p_y text')), ['text'],
    'an OUT argument does not enter the signature');
});

test('proacl: an empty grantee is the public role, a star is the grant option', () => {
  const bez = (x) => ({ grantee: x.grantee, execute: x.execute, grantOption: x.grantOption, grantor: x.grantor });
  assert.deepEqual(bez(parseAclItem('=X/postgres')),
    { grantee: '', execute: true, grantOption: false, grantor: 'postgres' });
  assert.deepEqual(bez(parseAclItem('service_role=X*/postgres')),
    { grantee: 'service_role', execute: true, grantOption: true, grantor: 'postgres' });
  assert.equal(parseAclItem('anon=r/postgres').execute, false);
  assert.deepEqual([...parseAclItem('service_role=arwdDxtm/postgres').privs].sort(),
    ['delete', 'insert', 'maintain', 'references', 'select', 'trigger', 'truncate', 'update']);
});

test('create or replace does not wipe earlier grants', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-cor-'));
  try {
    fs.writeFileSync(path.join(dir, '001.sql'),
      'create function public.g() returns void as $$ begin end; $$;\n'
      + 'revoke all on function public.g() from public;\n'
      + 'grant execute on function public.g() to service_role;\n');
    fs.writeFileSync(path.join(dir, '002.sql'),
      'create or replace function public.g() returns void as $$ begin end; $$;\n');
    const e = buildExpected(dir, { schemas: ['public'] });
    const f = e.functions.get('public.g()');
    assert.deepEqual([...f.acl.keys()].filter((r) => r !== OWNER), ['service_role']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('what the parser does not model is reported, not silently skipped', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-notes-'));
  try {
    fs.writeFileSync(path.join(dir, '001.sql'),
      'alter default privileges in schema public grant execute on functions to service_role;\n'
      + 'grant execute on all functions in schema public to service_role;\n'
      + 'do $$ begin execute (select 1); grant execute on function public.h() to anon; end; $$;\n');
    const e = buildExpected(dir, { schemas: ['public'] });
    const kinds = e.notes.map((n) => n.kind).sort();
    assert.deepEqual(kinds, ['hurtowe', 'nieobslugiwane', 'nieobslugiwane']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- security ---------------------------------------------------------------

test('the gate rejects anything that is not a single SELECT', () => {
  const bad = [
    'grant execute on function public.f() to anon',
    'create function x() returns void as $$ $$',
    'drop function public.f()',
    'update pg_proc set proname = 1',
    'select 1; drop table t',
    'do $$ begin end $$',
  ];
  for (const sql of bad) assert.throws(() => assertReadOnly(sql), undefined, sql);
  assert.doesNotThrow(() => assertReadOnly('select 1 from pg_catalog.pg_proc'));
  assert.throws(() => assertReadOnly('delete from t', 'pl'), /wysyła wyłącznie SELECT/);
  assert.throws(() => assertReadOnly('delete from t'), /sends only SELECT/);
});

test('a credential in an argument stops the program', () => {
  const { refuseCredentialsInArgv } = require('../src/secrets');
  assert.throws(() => refuseCredentialsInArgv(['--db-url', 'postgresql://u:p@h/db']));
  assert.throws(() => refuseCredentialsInArgv(['--key=sb_secret_abcdef']));
  assert.doesNotThrow(() => refuseCredentialsInArgv(['--via-cli', '--only', 'rate_slot']));
});

test('redaction removes the password from the URL and tokens', () => {
  const { registerSecret, redact } = require('../src/secrets');
  registerSecret('postgresql://supadrift_ro:TajneHaslo123@db.example.supabase.co:5432/postgres');
  const out = redact('blad: nie mozna polaczyc z postgresql://supadrift_ro:TajneHaslo123@db.example.supabase.co:5432/postgres (haslo TajneHaslo123)');
  assert.ok(!out.includes('TajneHaslo123'), out);
});
