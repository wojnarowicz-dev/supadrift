'use strict';

// Triggers.
//
// The known answer is in the first test: `ensure_rls` exists in the database
// and is in no migration, because CREATE EVENT TRIGGER requires a superuser
// and is installed by hand. That is the class of thing that lives only in
// one environment — the function is on both sides, the privileges match,
// and the attachment is nowhere in the repository.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { buildExpected } = require('../src/expected');
const { introspectTriggers, introspectEventTriggers, decodeTgType } = require('../src/introspect');
const { compareTriggers, compareEventTriggers, total } = require('../src/compare');

const drv = (rows) => ({ query: async () => rows, close: async () => {} });

function expectedFrom(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-tr-'));
  try {
    for (const [n, b] of Object.entries(files)) fs.writeFileSync(path.join(dir, n), b, 'utf8');
    return buildExpected(dir, { schemas: ['public'] });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// tgtype mask: row=1 before=2 insert=4 delete=8 update=16 truncate=32 instead=64
const TG = { row: 1, before: 2, insert: 4, delete: 8, update: 16, truncate: 32, instead: 64 };
const mask = (...names) => names.reduce((n, x) => n | TG[x], 0);

const trg = (over) => Object.assign({
  schema: 'public', table_name: 't', name: 'trg',
  tgtype: mask('row', 'before', 'update'), enabled: 'O',
  function_name: 'public.set_updated_at', update_columns: [],
  when_expr: null, is_constraint: false,
}, over);

const evt = (over) => Object.assign({
  name: 'ensure_rls', event: 'ddl_command_end', enabled: 'O',
  // function_schema mirrors the column returned by EVENT_TRIGGERS_SQL —
  // --schema scoping follows it.
  function_schema: 'public',
  function_name: 'public.rls_auto_enable',
  tags: ['CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO'],
}, over);

async function check(files, trgRows, evtRows, allow) {
  const e = expectedFrom(files);
  const at = await introspectTriggers(drv(trgRows), { schemas: ['public'] });
  const ae = await introspectEventTriggers(drv(evtRows), { schemas: ['public'] });
  return {
    e,
    tab: compareTriggers(e.triggers, at, { allow }),
    ev: compareEventTriggers(e.eventTriggers, ae, { allow }),
  };
}

// --- KNOWN ANSWER -----------------------------------------------------------

test('ensure_rls is in the database and in no migration', async () => {
  const { e, ev } = await check(
    // The migration creates only the FUNCTION. The attachment is missing
    // and cannot be there: CREATE EVENT TRIGGER requires a superuser.
    {
      '20260902120000_rls_auto_enable.sql':
        'create or replace function public.rls_auto_enable() returns event_trigger\n'
        + "language plpgsql security definer set search_path to 'pg_catalog', 'pg_temp'\n"
        + 'as $$ begin end; $$;',
    },
    [], [evt()]
  );

  assert.equal(e.eventTriggers.size, 0, 'no migration creates the trigger');
  assert.ok(e.functions.has('public.rls_auto_enable()'), 'but the function IS in the migrations');

  assert.equal(ev.onlyInDb.length, 1);
  assert.equal(ev.onlyInDb[0].text, 'event trigger ensure_rls');
  assert.equal(ev.onlyInDb[0].kind, 'zdarzeniowy');
  assert.equal(ev.onlyInDb[0].def.fn, 'public.rls_auto_enable');
  assert.equal(total(ev), 1, 'must raise the exit code');
});

test('allowManual moves it to a separate list, but does not hide it', async () => {
  const NOTHING = { '000_nic.sql': '-- directory with no declarations, but not empty' };
  const { ev } = await check(NOTHING, [], [evt()], ['ensure_rls']);
  assert.deepEqual(ev.onlyInDb, []);
  assert.equal(ev.manual.length, 1);
  assert.equal(ev.manual[0].text, 'event trigger ensure_rls');
  assert.equal(total(ev), 0, 'an agreed manual step does not fail CI');
});

// --- table triggers ---------------------------------------------------------

test('seven shapes from real migrations replay without drift', async () => {
  const files = {
    '001.sql': [
      'create trigger subscriptions_set_updated_at',
      '  before update on public.subscriptions',
      '  for each row execute function public.set_updated_at();',
      'create trigger subscriptions_grant_review_credits',
      '  after insert or update of status on public.subscriptions',
      '  for each row execute function public.grant_review_credits();',
      'create trigger reviews_replied_at',
      '  before insert or update on public.reviews',
      '  for each row execute function public.reviews_touch_replied_at();',
    ].join('\n'),
  };
  const rows = [
    trg({ table_name: 'subscriptions', name: 'subscriptions_set_updated_at' }),
    trg({
      table_name: 'subscriptions', name: 'subscriptions_grant_review_credits',
      tgtype: mask('row', 'insert', 'update'), // after = no before bit
      function_name: 'public.grant_review_credits', update_columns: ['status'],
    }),
    trg({
      table_name: 'reviews', name: 'reviews_replied_at',
      tgtype: mask('row', 'before', 'insert', 'update'),
      function_name: 'public.reviews_touch_replied_at',
    }),
  ];
  const { tab } = await check(files, rows, []);
  assert.equal(total(tab), 0);
});

test('event order does not matter', async () => {
  const { tab } = await check(
    {
      '001.sql': 'create trigger trg before update or insert on public.t\n'
        + '  for each row execute function public.set_updated_at();',
    },
    [trg({ tgtype: mask('row', 'before', 'insert', 'update') })], []
  );
  assert.equal(total(tab), 0);
});

test('a different function is drift', async () => {
  const { tab } = await check(
    {
      '001.sql': 'create trigger trg before update on public.t\n'
        + '  for each row execute function public.set_updated_at();',
    },
    [trg({ function_name: 'public.cos_innego' })], []
  );
  assert.equal(tab.different.length, 1);
  assert.deepEqual(tab.different[0].diffs, [
    { what: 'funkcja', inMigrations: 'public.set_updated_at', inDb: 'public.cos_innego', soft: false },
  ]);
});

test('UPDATE OF narrowed to columns is compared', async () => {
  const { tab } = await check(
    {
      '001.sql': 'create trigger trg after update of status on public.t\n'
        + '  for each row execute function public.set_updated_at();',
    },
    [trg({ tgtype: mask('row', 'update'), update_columns: [] })], []
  );
  const d = tab.different[0].diffs.find((x) => x.what === 'UPDATE OF');
  assert.deepEqual([d.inMigrations, d.inDb], ['status', '(wszystkie)']);
});

test('before versus after and row versus statement', async () => {
  const { tab } = await check(
    {
      '001.sql': 'create trigger trg before update on public.t\n'
        + '  for each statement execute function public.set_updated_at();',
    },
    [trg({ tgtype: mask('row', 'update') })], []
  );
  const kinds = tab.different[0].diffs.map((x) => x.what).sort();
  assert.deepEqual(kinds, ['moment', 'poziom']);
});

test('missing FOR EACH means STATEMENT, as in Postgres', async () => {
  const e = expectedFrom({
    '001.sql': 'create trigger trg before update on public.t execute function public.f();',
  });
  assert.equal(e.triggers.get('public.t:trg').level, 'statement');
});

test('a trigger in the migrations that is missing from the database', async () => {
  const { tab } = await check(
    {
      '001.sql': 'create trigger trg before update on public.t\n'
        + '  for each row execute function public.set_updated_at();',
    },
    [], []
  );
  assert.equal(tab.onlyInMigrations.length, 1);
  assert.equal(tab.onlyInMigrations[0].text, 'public.t :: trg');
});

test('drop trigger removes it from the image', async () => {
  const e = expectedFrom({
    '001.sql': 'create trigger trg before update on public.t for each row execute function public.f();',
    '002.sql': 'drop trigger if exists trg on public.t;',
  });
  assert.equal(e.triggers.size, 0);
});

test('ALTER TABLE ... DISABLE TRIGGER changes state, and does not remove it', async () => {
  const e = expectedFrom({
    '001.sql': 'create trigger trg before update on public.t for each row execute function public.f();',
    '002.sql': 'alter table public.t disable trigger trg;',
  });
  assert.equal(e.triggers.get('public.t:trg').enabled, 'D');
});

test('disabled in the database, enabled in the migration is drift', async () => {
  const { tab } = await check(
    {
      '001.sql': 'create trigger trg before update on public.t\n'
        + '  for each row execute function public.set_updated_at();',
    },
    [trg({ enabled: 'D' })], []
  );
  const d = tab.different[0].diffs.find((x) => x.what === 'stan');
  assert.deepEqual([d.inMigrations, d.inDb], ['wlaczony', 'WYLACZONY']);
});

test('WHEN clause: missing on one side is hard, different text is soft', async () => {
  const a = await check(
    {
      '001.sql': 'create trigger trg before update on public.t for each row\n'
        + '  when (new.x is distinct from old.x) execute function public.f();',
    },
    [trg({ function_name: 'public.f', when_expr: null })], []
  );
  const d1 = a.tab.different[0].diffs.find((x) => x.what === 'WHEN');
  assert.equal(d1.soft, false);

  const b = await check(
    {
      '001.sql': 'create trigger trg before update on public.t for each row\n'
        + '  when (new.x is distinct from old.x) execute function public.f();',
    },
    [trg({ function_name: 'public.f', when_expr: '(new.y IS DISTINCT FROM old.y)' })], []
  );
  const d2 = b.tab.different[0].diffs.find((x) => x.what === 'WHEN — tresc');
  assert.equal(d2.soft, true);
});

// --- decoding tgtype --------------------------------------------------------

test('tgtype decodes the way Postgres encodes it', () => {
  assert.deepEqual(decodeTgType(mask('row', 'before', 'update')),
    { timing: 'before', level: 'row', events: ['update'] });
  assert.deepEqual(decodeTgType(mask('row', 'insert', 'update')),
    { timing: 'after', level: 'row', events: ['insert', 'update'] });
  assert.deepEqual(decodeTgType(mask('instead', 'row', 'delete')),
    { timing: 'instead of', level: 'row', events: ['delete'] });
  assert.deepEqual(decodeTgType(mask('truncate')),
    { timing: 'after', level: 'statement', events: ['truncate'] });
});

// --- event triggers ---------------------------------------------------------

test('an event trigger from migrations is read together with its tags', () => {
  const e = expectedFrom({
    '001.sql': "create event trigger ensure_rls on ddl_command_end\n"
      + "  when tag in ('CREATE TABLE', 'SELECT INTO')\n"
      + '  execute function public.rls_auto_enable();',
  });
  const t = e.eventTriggers.get('ensure_rls');
  assert.equal(t.event, 'ddl_command_end');
  assert.deepEqual(t.tags, ['CREATE TABLE', 'SELECT INTO']);
  assert.equal(t.fn, 'public.rls_auto_enable');
});

test('a different tag set is drift', async () => {
  const { ev } = await check(
    {
      '001.sql': "create event trigger ensure_rls on ddl_command_end\n"
        + "  when tag in ('CREATE TABLE') execute function public.rls_auto_enable();",
    },
    [], [evt()]
  );
  const d = ev.different[0].diffs.find((x) => x.what === 'TAG');
  assert.deepEqual([d.inMigrations, d.inDb], ['CREATE TABLE', 'CREATE TABLE, CREATE TABLE AS, SELECT INTO']);
});

test('drop and alter event trigger are read', () => {
  const a = expectedFrom({
    '001.sql': 'create event trigger e on ddl_command_end execute function public.f();',
    '002.sql': 'drop event trigger if exists e;',
  });
  assert.equal(a.eventTriggers.size, 0);

  const b = expectedFrom({
    '001.sql': 'create event trigger e on ddl_command_end execute function public.f();',
    '002.sql': 'alter event trigger e disable;',
  });
  assert.equal(b.eventTriggers.get('e').enabled, 'D');
});

// --- THERE WAS A BUG: event triggers were not scoped ------------------------
//
// An event trigger is an object of the whole database, so it is easy to
// forget that a --schema restriction applies to it too. Without that filter
// every Supabase project reported six of the platform's own triggers
// (pgrst_ddl_watch, issue_pg_cron_access and similar) as "in the database,
// missing from migrations".

const PLATFORM_TRIGGERS = [
  ['pgrst_ddl_watch', 'extensions.pgrst_ddl_watch'],
  ['pgrst_drop_watch', 'extensions.pgrst_drop_watch'],
  ['issue_pg_cron_access', 'extensions.grant_pg_cron_access'],
  ['issue_pg_graphql_access', 'extensions.grant_pg_graphql_access'],
  ['issue_pg_net_access', 'extensions.grant_pg_net_access'],
  ['issue_graphql_placeholder', 'extensions.set_graphql_placeholder'],
].map(([name, fn]) => ({
  name, event: 'ddl_command_end', enabled: 'O',
  function_schema: 'extensions', function_name: fn, tags: [],
}));

const OURS = {
  name: 'rls_guard', event: 'ddl_command_end', enabled: 'O',
  function_schema: 'public', function_name: 'public.enforce_rls',
  tags: ['CREATE TABLE'],
};

test('Supabase platform triggers are outside the public schema scope', async () => {
  const ae = await introspectEventTriggers(drv(PLATFORM_TRIGGERS.concat([OURS])), { schemas: ['public'] });
  assert.deepEqual([...ae.keys()], ['rls_guard'],
    'six platform triggers calling functions from extensions must not be reported');
});

test('the same trigger IS seen when we check the schema of its function', async () => {
  const ae = await introspectEventTriggers(drv(PLATFORM_TRIGGERS), { schemas: ['extensions'] });
  assert.equal(ae.size, 6, 'the filter must scope, not hide permanently');
});

test('event-trigger scope follows the function schema, not the name', async () => {
  const ae = await introspectEventTriggers(drv([OURS]), { schemas: ['inny_schemat'] });
  assert.equal(ae.size, 0);
});
