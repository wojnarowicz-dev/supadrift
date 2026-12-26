'use strict';

// What the --allow-* switches set aside, and whether that shows up in the summary.
//
// WHY A SEPARATE FILE. Three checks have an exception list and each keeps it
// in its own way: --allow-owner-only (functions closed on purpose),
// --allow-no-policy (tables with RLS and no policies), --allow-search-path
// (SECURITY DEFINER with the search_path it should have). All three filtered
// their entries with `continue` and did NOT count them. A set-aside entry
// stopped existing.
//
// This is exactly the difference the `summary` field was created for:
// "there are no such cases" and "there are, someone reviewed them and set
// them aside" must be different numbers. A fourth switch, --allow-manual,
// did this correctly from the start — it moves triggers onto a `manual`
// list that is visible — so the other three stayed silent next to one that
// spoke, and nobody compared them.
//
// CRITERION: for each of the three checks, the same thing once without an
// exception and once with one must produce one fewer finding and one more
// set-aside entry. The sum stays constant — nothing disappears.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildExpected } = require('../src/expected');
const { introspect, introspectTables, introspectPolicies } = require('../src/introspect');
const { checkOwnerOnly, checkRlsWithoutPolicy } = require('../src/intent');
const { checkSecurityDefiner } = require('../src/secdef');

const drv = (rows) => ({ query: async () => rows, close: async () => {} });

function expectedFrom(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-expl-'));
  try {
    for (const [n, b] of Object.entries(files)) fs.writeFileSync(path.join(dir, n), b, 'utf8');
    return buildExpected(dir, { schemas: ['public'] });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const fnRow = (over) => Object.assign({
  schema: 'public', name: 'f', argtypes: [], owner: 'postgres', kind: 'f',
  returns: 'void', body: '', security_definer: true,
  acl: ['postgres=X/postgres'], acl_is_default: false,
}, over);

const tabRow = (name, over) => Object.assign({
  schema: 'public', name, rls: true, force_rls: false, kind: 'r', owner: 'postgres',
}, over);

// One sentence about each check: the same input, once without the exception
// list and once with it.
const para = async (without, withAllow) => ({ without: await without(), withAllow: await withAllow() });

test('--allow-owner-only: a set-aside function is counted, not lost', async () => {
  const sql = [
    'create function public.tylko_cron() returns void language plpgsql as $$ begin end; $$;',
    'revoke all on function public.tylko_cron() from public, anon, authenticated;',
  ].join('\n');
  const rows = [fnRow({ name: 'tylko_cron' })];

  const run = async (allow) => {
    const e = expectedFrom({ '001.sql': sql });
    const a = await introspect(drv(rows), { schemas: ['public'] });
    return checkOwnerOnly(e.functions, a.functions, { allow });
  };
  const { without, withAllow } = await para(() => run([]), () => run(['tylko_cron']));

  assert.equal(without.length, 1, 'without an exception: one finding');
  assert.deepEqual(without.setAside, [], 'without an exception nothing was set aside');

  assert.equal(withAllow.length, 0, 'with an exception: zero findings');
  assert.equal(withAllow.setAside.length, 1, 'with an exception: one set-aside entry');
  assert.equal(withAllow.setAside[0].key, without[0].key, 'exactly that finding was set aside');
  assert.equal(withAllow.length + withAllow.setAside.length, without.length, 'the sum matches — nothing disappears');
});

test('--allow-no-policy: a set-aside table is counted, not lost', async () => {
  const files = {
    '001.sql': 'create table public.rate_limits (id uuid);\n'
      + 'alter table public.rate_limits enable row level security;',
  };
  const run = async (allow) => {
    const e = expectedFrom(files);
    const at = await introspectTables(drv([tabRow('rate_limits')]), { schemas: ['public'] });
    const ap = await introspectPolicies(drv([]), { schemas: ['public'] });
    return checkRlsWithoutPolicy(e.tables, at, e.policies, ap, { allow });
  };
  const { without, withAllow } = await para(() => run([]), () => run(['rate_limits']));

  assert.equal(without.length, 1);
  assert.deepEqual(without.setAside, []);
  assert.equal(withAllow.length, 0);
  assert.equal(withAllow.setAside.length, 1);
  assert.equal(withAllow.setAside[0].key, without[0].key);
});

test('--allow-search-path: a set-aside function is counted, not lost', async () => {
  const sql = 'create function public.g() returns void\n'
    + 'language plpgsql\nsecurity definer\n'
    + 'as $$ begin end; $$;\n'
    + 'revoke all on function public.g() from public;\n'
    + 'grant execute on function public.g() to service_role;\n';
  const rows = [fnRow({
    name: 'g', config: null,
    acl: ['postgres=X/postgres', 'service_role=X/postgres'],
  })];

  const run = async (allow) => {
    const e = expectedFrom({ '001.sql': sql });
    const a = await introspect(drv(rows), { schemas: ['public'] });
    return checkSecurityDefiner(e.functions, a.functions, { allow });
  };
  const { without, withAllow } = await para(() => run([]), () => run(['g']));

  assert.equal(without.length, 1);
  assert.deepEqual(without.setAside, []);
  assert.equal(withAllow.length, 0);
  assert.equal(withAllow.setAside.length, 1);
  assert.equal(withAllow.setAside[0].key, without[0].key);
});

// THE ARRAY MUST STAY AN ARRAY. Set-aside entries hang off it as a
// NON-ENUMERABLE property, and that is not decoration: JSON.stringify in
// --json and assert.deepEqual in four test files walk these three arrays.
// If the property were enumerable, the JSON output shape would change for
// everyone who reads it by machine, and that is a price this fix is not worth.
test('set-aside entries do not change the array shape or the JSON', async () => {
  const sql = [
    'create function public.tylko_cron() returns void language plpgsql as $$ begin end; $$;',
    'revoke all on function public.tylko_cron() from public, anon, authenticated;',
  ].join('\n');
  const e = expectedFrom({ '001.sql': sql });
  const a = await introspect(drv([fnRow({ name: 'tylko_cron' })]), { schemas: ['public'] });
  const withAllow = checkOwnerOnly(e.functions, a.functions, { allow: ['tylko_cron'] });

  assert.ok(Array.isArray(withAllow));
  assert.equal(JSON.stringify(withAllow), '[]', 'JSON sees an empty array');
  assert.deepEqual(withAllow, [], 'deepEqual against [] still passes');
  assert.equal(Object.keys(withAllow).length, 0, 'no enumerable key');
  assert.equal(withAllow.setAside.length, 1, 'and it is still counted');
});
