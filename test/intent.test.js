'use strict';

// Intent check. The most important test in this file is the first one: the
// deploy day of migration 20260901130000, when the database matched the files
// CHARACTER FOR CHARACTER and both were wrong. Drift is zero there — and that
// is exactly why this check has to exist separately.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildExpected } = require('../src/expected');
const { introspect } = require('../src/introspect');
const { compare, total } = require('../src/compare');
const { checkOwnerOnly } = require('../src/intent');

const fakeDriver = (rows) => ({ query: async () => rows, close: async () => {} });

function dirWith(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-intent-'));
  for (const [name, body] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), body, 'utf8');
  }
  return dir;
}

async function analyze(files, rows, opts = {}) {
  const dir = dirWith(files);
  try {
    const expected = buildExpected(dir, { schemas: ['public'] });
    const actual = await introspect(fakeDriver(rows), { schemas: ['public'] });
    return {
      expected,
      actual,
      drift: compare(expected.functions, actual.functions),
      intent: checkOwnerOnly(expected.functions, actual.functions, opts),
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const fn = (over) => Object.assign({
  schema: 'public', name: 'f', argtypes: [], owner: 'postgres', kind: 'f',
  returns: 'void', body: '', security_definer: true,
  acl: ['postgres=X/postgres'], acl_is_default: false,
}, over);

// --- deploy day -------------------------------------------------------------

const TAKE = [
  'create function public.take_rate_slot(p_user uuid, p_action text)',
  'returns boolean language plpgsql security definer as $$ begin return true; end; $$;',
  'revoke all on function public.take_rate_slot(uuid, text) from public, anon, authenticated;',
  'grant execute on function public.take_rate_slot(uuid, text) to service_role;',
].join('\n');

const RELEASE_BUGGED = [
  'create function public.release_rate_slot(p_user uuid, p_action text)',
  'returns void language plpgsql security definer as $$ begin update t set a = 1; end; $$;',
  'revoke all on function public.release_rate_slot(uuid, text) from public, anon, authenticated;',
].join('\n');

test('deploy day: drift is zero, and the function is still dead', async () => {
  const { drift, intent } = await analyze(
    {
      '20260829130000_rate_limits.sql': TAKE,
      '20260901130000_rate_limit_release.sql': RELEASE_BUGGED,
    },
    [
      fn({ name: 'take_rate_slot', argtypes: ['uuid', 'text'], returns: 'boolean',
        acl: ['postgres=X/postgres', 'service_role=X/postgres'] }),
      // Database exactly as the migration ordered: after revoke nobody remains.
      fn({ name: 'release_rate_slot', argtypes: ['uuid', 'text'],
        acl: ['postgres=X/postgres'] }),
    ]
  );

  assert.equal(total(drift), 0, 'comparing files with the database has NOTHING to say here');

  assert.equal(intent.length, 1, 'and the function is dead and someone has to say so');
  assert.equal(intent[0].text, 'public.release_rate_slot(uuid, text)');
  assert.equal(intent[0].where, 'w obu', 'dead in both the files and the database');
  assert.equal(intent[0].inMigrations, true);
  assert.equal(intent[0].inDb, true);
  assert.equal(intent[0].excusedByDefinerCaller, false);
  assert.deepEqual(intent[0].callers, [], 'the caller is outside the database, not in SQL');
});

test('points at the unpaired revoke down to the file and line', async () => {
  const { intent } = await analyze(
    { '20260901130000_rate_limit_release.sql': RELEASE_BUGGED },
    [fn({ name: 'release_rate_slot', argtypes: ['uuid', 'text'], acl: ['postgres=X/postgres'] })]
  );
  assert.equal(intent.length, 1);
  const rev = intent[0].touched.filter((t) => t.kind === 'revoke').pop();
  assert.equal(rev.file, '20260901130000_rate_limit_release.sql');
  assert.deepEqual(rev.roles, ['public', 'anon', 'authenticated']);
});

test('suggests the missing role from a sibling in the same migration file', async () => {
  const both = [
    'create function public.a() returns void as $$ begin end; $$;',
    'revoke all on function public.a() from public;',
    'grant execute on function public.a() to service_role;',
    'create function public.b() returns void as $$ begin end; $$;',
    'revoke all on function public.b() from public;',
  ].join('\n');
  const { intent } = await analyze(
    { '001_rodzina.sql': both },
    [fn({ name: 'a', acl: ['postgres=X/postgres', 'service_role=X/postgres'] }),
      fn({ name: 'b', acl: ['postgres=X/postgres'] })]
  );
  assert.equal(intent.length, 1);
  assert.equal(intent[0].text, 'public.b()');
  assert.equal(intent[0].suggestion.role, 'service_role');
  assert.match(intent[0].suggestion.why, /tego samego pliku/);
});

// --- what we do NOT report --------------------------------------------------

test('a trigger function without grants is a normal state, not a finding', async () => {
  const sql = [
    'create function public.set_updated_at() returns trigger language plpgsql as $$',
    'begin new.updated_at = now(); return new; end; $$;',
    'revoke all on function public.set_updated_at() from public, anon, authenticated;',
  ].join('\n');
  const { intent } = await analyze(
    { '001.sql': sql },
    [fn({ name: 'set_updated_at', returns: 'trigger', acl: ['postgres=X/postgres'] })]
  );
  assert.deepEqual(intent, [], 'Postgres checks EXECUTE on a trigger function at CREATE TRIGGER');
});

test('an event-trigger function is not reported either', async () => {
  const { intent } = await analyze(
    { '000_nic.sql': '-- directory with no declarations, but not empty' },
    [fn({ name: 'rls_auto_enable', returns: 'event_trigger', acl: ['postgres=X/postgres'] })]
  );
  assert.deepEqual(intent, []);
});

test('a function called from SECURITY DEFINER is reported more weakly and with a reason', async () => {
  const sql = [
    'create function public.helper() returns void language plpgsql as $$ begin end; $$;',
    'revoke all on function public.helper() from public, anon, authenticated;',
    'create function public.entry() returns void language plpgsql security definer as $$',
    'begin perform public.helper(); end; $$;',
    'revoke all on function public.entry() from public;',
    'grant execute on function public.entry() to authenticated;',
  ].join('\n');
  const { intent } = await analyze(
    { '001.sql': sql },
    [fn({ name: 'helper', acl: ['postgres=X/postgres'] }),
      fn({ name: 'entry', body: 'begin perform public.helper(); end;',
        acl: ['postgres=X/postgres', 'authenticated=X/postgres'] })]
  );
  assert.equal(intent.length, 1);
  assert.equal(intent[0].text, 'public.helper()');
  assert.equal(intent[0].excusedByDefinerCaller, true);
  assert.deepEqual(intent[0].callers, ['public.entry()']);
});

test('a function that public can still call is not dead', async () => {
  const { intent } = await analyze(
    { '001.sql': 'create function public.otwarta() returns void as $$ begin end; $$;' },
    [fn({ name: 'otwarta', acl: [], acl_is_default: true })]
  );
  assert.deepEqual(intent, []);
});

test('the exception list silences functions that were closed on purpose', async () => {
  const sql = [
    'create function public.tylko_cron() returns void language plpgsql as $$ begin end; $$;',
    'revoke all on function public.tylko_cron() from public, anon, authenticated;',
  ].join('\n');
  const rows = [fn({ name: 'tylko_cron', acl: ['postgres=X/postgres'] })];

  const without = await analyze({ '001.sql': sql }, rows);
  assert.equal(without.intent.length, 1);

  for (const entry of ['tylko_cron', 'public.tylko_cron', 'public.tylko_cron()']) {
    const withAllow = await analyze({ '001.sql': sql }, rows, { allow: [entry] });
    assert.deepEqual(withAllow.intent, [], 'exception given as ' + entry);
  }
});

test('dead only in migrations or only in the database is distinguishable', async () => {
  const sql = [
    'create function public.f() returns void as $$ begin end; $$;',
    'revoke all on function public.f() from public;',
  ].join('\n');

  // the database has the grant, the migrations do not
  const a = await analyze({ '001.sql': sql },
    [fn({ acl: ['postgres=X/postgres', 'service_role=X/postgres'] })]);
  assert.equal(a.intent[0].where, 'w migracjach');

  // the migrations have the grant, the database does not
  const b = await analyze(
    { '001.sql': sql + '\ngrant execute on function public.f() to service_role;' },
    [fn({ acl: ['postgres=X/postgres'] })]
  );
  assert.equal(b.intent[0].where, 'w bazie');
});
