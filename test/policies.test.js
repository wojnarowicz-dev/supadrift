'use strict';

// Policies and the table counterpart of the intent check.
//
// The hardest thing here is one fact, and it is not syntax: Postgres does NOT
// store the expression text, only a tree, and reconstructs the text in its
// own way. A string-to-string comparison would report drift on every policy.
// The first block of tests makes sure normalization strips what Postgres
// adds itself, and NOT ONE BIT more.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildExpected } = require('../src/expected');
const { introspectPolicies, introspectTables } = require('../src/introspect');
const { comparePolicies, compareTables, total } = require('../src/compare');
const { checkRlsWithoutPolicy } = require('../src/intent');
const { normalizeExpr } = require('../src/expr');

const fakeDriver = (rows) => ({ query: async () => rows, close: async () => {} });

function dirWith(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-pol-'));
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

const polRow = (over) => Object.assign({
  schema: 'public', table_name: 't', name: 'p', cmd: 'r', permissive: true,
  roles: ['authenticated'], using_expr: null, check_expr: null,
}, over);

// --- expression normalization -----------------------------------------------

test('normalization strips what pg_get_expr adds', () => {
  const pairs = [
    ['(select auth.uid()) = user_id', '(( SELECT auth.uid() AS uid) = user_id)'],
    ['auth.uid() = user_id', '(auth.uid() = user_id)'],
    ['user_id = (select auth.uid())', '(user_id = ( SELECT auth.uid() AS uid))'],
    ['true', 'true'],
  ];
  for (const [mig, db] of pairs) {
    assert.equal(normalizeExpr(mig), normalizeExpr(db), mig);
  }
});

test('normalization does NOT erase a real difference', () => {
  assert.notEqual(normalizeExpr('status = 1'), normalizeExpr('status = 2'));
  assert.notEqual(normalizeExpr('a = user_id'), normalizeExpr('b = user_id'));
  assert.notEqual(normalizeExpr('true'), normalizeExpr('false'));
  assert.notEqual(
    normalizeExpr('(select auth.uid()) = user_id'),
    normalizeExpr('(select auth.uid()) = owner_id')
  );
});

// --- reading CREATE POLICY --------------------------------------------------

test('default values are read the way Postgres does', () => {
  const e = expectedFrom({ '001.sql': 'create policy p on public.t using (true);' });
  const p = e.policies.get('public.t:p');
  assert.equal(p.cmd, 'all', 'missing FOR means ALL');
  assert.deepEqual(p.roles, ['public'], 'missing TO means public, that is every role');
  assert.equal(p.permissive, true, 'missing AS means PERMISSIVE');
  assert.equal(p.check, null);
});

test('full form with quotes, several roles, and with check', () => {
  const sql = [
    'create policy "reviews_write_own"',
    '  on public.reviews',
    '  as restrictive',
    '  for update',
    '  to anon, authenticated',
    '  using ((select auth.uid()) = user_id)',
    '  with check ((select auth.uid()) = user_id);',
  ].join('\n');
  const p = expectedFrom({ '001.sql': sql }).policies.get('public.reviews:reviews_write_own');
  assert.ok(p);
  assert.equal(p.permissive, false);
  assert.equal(p.cmd, 'update');
  assert.deepEqual(p.roles, ['anon', 'authenticated']);
  assert.equal(p.using, normalizeExpr('(( SELECT auth.uid() AS uid) = user_id)'));
  assert.equal(p.check, normalizeExpr('(( SELECT auth.uid() AS uid) = user_id)'));
  assert.match(p.usingRaw, /auth\.uid/);
});

test('drop policy if exists + create policy — the pattern from these migrations', () => {
  const e = expectedFrom({
    '001.sql': 'create policy "x" on public.t for select to authenticated using (a = 1);',
    '002.sql': 'drop policy if exists "x" on public.t;\n'
      + 'create policy "x" on public.t for select to authenticated using (a = 2);',
  });
  assert.equal(e.policies.size, 1);
  assert.equal(e.policies.get('public.t:x').using, normalizeExpr('a = 2'));
});

test('drop policy without a following create removes the policy', () => {
  const e = expectedFrom({
    '001.sql': 'create policy "x" on public.t using (true);',
    '002.sql': 'drop policy "x" on public.t;',
  });
  assert.equal(e.policies.size, 0);
});

test('drop table takes its policies with it', () => {
  const e = expectedFrom({
    '001.sql': 'create table public.t (id uuid);\n'
      + 'create policy "x" on public.t using (true);',
    '002.sql': 'drop table public.t;',
  });
  assert.equal(e.policies.size, 0);
  assert.equal(e.tables.size, 0);
});

test('renaming a table moves its policies', () => {
  const e = expectedFrom({
    '001.sql': 'create table public.stara (id uuid);\n'
      + 'create policy "x" on public.stara using (true);',
    '002.sql': 'alter table public.stara rename to nowa;',
  });
  assert.deepEqual([...e.policies.keys()], ['public.nowa:x']);
});

test('CREATE POLICY inside a function body is not a migration statement', () => {
  const sql = [
    'create function public.f() returns void language plpgsql as $$',
    'begin',
    "  execute 'create policy udawana on public.t using (true)';",
    'end;',
    '$$;',
  ].join('\n');
  assert.equal(expectedFrom({ '001.sql': sql }).policies.size, 0);
});

// --- comparison -------------------------------------------------------------

async function cmp(files, rows, opts) {
  const e = expectedFrom(files);
  const a = await introspectPolicies(fakeDriver(rows), { schemas: ['public'] });
  return { e, a, result: comparePolicies(e.policies, a, opts) };
}

test('a policy written differently but meaning the same is not drift', async () => {
  const { result } = await cmp(
    { '001.sql': 'create policy "p" on public.t for select to authenticated using ((select auth.uid()) = user_id);' },
    [polRow({ using_expr: '(( SELECT auth.uid() AS uid) = user_id)' })]
  );
  assert.equal(total(result), 0);
});

test('a different role is hard drift', async () => {
  const { result } = await cmp(
    { '001.sql': 'create policy "p" on public.t for select to authenticated using (true);' },
    [polRow({ roles: ['anon', 'authenticated'], using_expr: 'true' })]
  );
  assert.equal(result.different.length, 1);
  const d = result.different[0].diffs.find((x) => x.what === 'role');
  assert.deepEqual([d.inMigrations, d.inDb], ['authenticated', 'anon, authenticated']);
  assert.equal(d.soft, false);
});

test('a different command and a different kind are hard drifts', async () => {
  const { result } = await cmp(
    { '001.sql': 'create policy "p" on public.t as restrictive for update to authenticated using (true);' },
    [polRow({ cmd: 'r', permissive: true, using_expr: 'true' })]
  );
  const kinds = result.different[0].diffs.map((x) => x.what).sort();
  assert.deepEqual(kinds, ['polecenie', 'rodzaj']);
});

test('missing WITH CHECK on one side is hard drift, not soft', async () => {
  const { result } = await cmp(
    { '001.sql': 'create policy "p" on public.t for select to authenticated using (true) with check (true);' },
    [polRow({ using_expr: 'true', check_expr: null })]
  );
  const d = result.different[0].diffs;
  assert.equal(d.length, 1);
  assert.equal(d[0].what, 'WITH CHECK');
  assert.equal(d[0].soft, false);
  assert.deepEqual([d[0].inMigrations, d[0].inDb], ['jest', 'brak']);
});

test('different expression text is reported as soft', async () => {
  const { result } = await cmp(
    { '001.sql': 'create policy "p" on public.t for select to authenticated using (status = 1);' },
    [polRow({ using_expr: '(status = 2)' })]
  );
  const d = result.different[0].diffs[0];
  assert.equal(d.what, 'USING — tresc');
  assert.equal(d.soft, true);
});

test('--no-policy-expr silences only the text, and the rest stays', async () => {
  const { result } = await cmp(
    { '001.sql': 'create policy "p" on public.t for select to authenticated using (status = 1);' },
    [polRow({ using_expr: '(status = 2)' })],
    { compareExpr: false }
  );
  assert.equal(total(result), 0);
});

test('three categories for policies', async () => {
  const { result } = await cmp(
    { '001.sql': 'create policy "tylko_w_plikach" on public.t using (true);' },
    [polRow({ name: 'tylko_w_bazie', using_expr: 'true' })]
  );
  assert.equal(result.onlyInMigrations.length, 1);
  assert.equal(result.onlyInDb.length, 1);
  assert.equal(result.different.length, 0);
});

// --- RLS without policies ---------------------------------------------------

async function bare(files, tableRows, polRows, allow) {
  const e = expectedFrom(files);
  const at = await introspectTables(fakeDriver(tableRows), { schemas: ['public'] });
  const ap = await introspectPolicies(fakeDriver(polRows), { schemas: ['public'] });
  return checkRlsWithoutPolicy(e.tables, at, e.policies, ap, { allow });
}

const tabRow = (name, over) => Object.assign({
  schema: 'public', name, rls: true, force_rls: false, kind: 'r', owner: 'postgres',
}, over);

test('RLS enabled and zero policies is reported on both sides', async () => {
  const f = await bare(
    {
      '001.sql': 'create table public.rate_limits (id uuid);\n'
        + 'alter table public.rate_limits enable row level security;',
    },
    [tabRow('rate_limits')], []
  );
  assert.equal(f.length, 1);
  assert.equal(f[0].text, 'public.rate_limits');
  assert.equal(f[0].where, 'w obu');
});

test('a table with a policy stays silent', async () => {
  const f = await bare(
    {
      '001.sql': 'create table public.t (id uuid);\n'
        + 'alter table public.t enable row level security;\n'
        + 'create policy "p" on public.t for select to authenticated using (true);',
    },
    [tabRow('t')], [polRow({ using_expr: 'true' })]
  );
  assert.deepEqual(f, []);
});

test('a table without RLS is not a case for this check', async () => {
  const f = await bare(
    { '001.sql': 'create table public.t (id uuid);' },
    [tabRow('t', { rls: false })], []
  );
  assert.deepEqual(f, []);
});

test('the exception list silences, and accepts a name with or without a schema', async () => {
  const files = {
    '001.sql': 'create table public.rate_limits (id uuid);\n'
      + 'alter table public.rate_limits enable row level security;',
  };
  for (const entry of ['public.rate_limits', 'rate_limits', 'PUBLIC.RATE_LIMITS']) {
    const f = await bare(files, [tabRow('rate_limits')], [], [entry]);
    assert.deepEqual(f, [], 'exception given as ' + entry);
  }
});

test('an exception does not silence a DIFFERENT table in the same state', async () => {
  const f = await bare(
    {
      '001.sql': 'create table public.rate_limits (id uuid);\n'
        + 'alter table public.rate_limits enable row level security;\n'
        + 'create table public.nowa (id uuid);\n'
        + 'alter table public.nowa enable row level security;',
    },
    [tabRow('rate_limits'), tabRow('nowa')], [], ['public.rate_limits']
  );
  assert.equal(f.length, 1);
  assert.equal(f[0].text, 'public.nowa', 'the new table in this state must speak up on its own');
});

test('FORCE is recorded, because it changes the scope of the lock-down', async () => {
  const f = await bare(
    {
      '001.sql': 'create table public.t (id uuid);\n'
        + 'alter table public.t enable row level security;\n'
        + 'alter table public.t force row level security;',
    },
    [tabRow('t', { force_rls: true })], []
  );
  assert.equal(f[0].force, true);
});

test('a policy only in the database: missing policies are visible only in migrations', async () => {
  const f = await bare(
    {
      '001.sql': 'create table public.t (id uuid);\n'
        + 'alter table public.t enable row level security;',
    },
    [tabRow('t')], [polRow({ using_expr: 'true' })]
  );
  assert.equal(f.length, 1);
  assert.equal(f[0].where, 'w migracjach');
});
