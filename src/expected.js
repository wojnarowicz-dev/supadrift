'use strict';

// ---------------------------------------------------------------------------
// EXPECTED image — reconstructed from migrations on disk
// ---------------------------------------------------------------------------
//
// We read migrations in filename order and replay them on a privilege model.
// We do not execute any SQL — this is a pure simulation.
//
// FUNCTION PRIVILEGE MODEL, because this is where the whole bug we want to
// catch sits:
//
//   On CREATE FUNCTION, Postgres grants EXECUTE to role `public` automatically.
//   Every role then inherits the right to call THROUGH `public` — including
//   service_role, even though nobody granted it anything explicitly.
//
//   REVOKE ... FROM public removes that in one stroke from EVERYONE who had
//   it only that way. If after such a revoke there is no grant for a specific
//   role, only the function's owner can still call it.
//
// So a revoke without a grant is not a typo — it is a state change that our
// model must reproduce the same way the database does.

const fs = require('fs');
const path = require('path');
const { splitStatements } = require('./tokenizer');
const {
  readQualifiedName, argTypesFromTokens, splitTopLevel, sigKey, sigText, skipParens, readType,
} = require('./signature');
const { normalizeExpr } = require('./expr');

const OWNER = '__owner__'; // owner: always present on both sides; we do not compare it

/** An error after which a report must not be printed. Exit code 2, not 0 and not 1. */
function fatal(msg) {
  const e = new Error(msg);
  e.supadriftExit = 2;
  e.supadriftFatal = true;
  return e;
}

function buildExpected(migrationsDir, opts = {}) {
  const asOf = opts.asOf || null;
  const schemas = opts.schemas || ['public'];
  const lang = opts.lang === 'pl' ? 'pl' : 'en';
  const { t } = require('./lang');

  // ROBUSTNESS. The checks below are fatal, not warnings, and that is a
  // deliberate decision. A tool that prints "clean" when migrations could not
  // be read is worse than none: it claims it checked, and it checked nothing.
  // We prefer a failure with code 2 over zero findings with code 0.
  let all;
  try {
    all = fs.readdirSync(migrationsDir)
      .filter((f) => f.toLowerCase().endsWith('.sql'))
      .sort();
  } catch (e) {
    throw fatal(t(lang, 'migrationsUnreadable', migrationsDir, e.message));
  }

  if (all.length === 0) {
    throw fatal(t(lang, 'migrationsEmpty', migrationsDir));
  }

  const files = asOf ? all.filter((f) => f.slice(0, asOf.length) <= asOf) : all;
  if (files.length === 0) {
    throw fatal(t(lang, 'asOfFiltersAll', asOf, all.length));
  }

  const functions = new Map();
  const tables = new Map();
  const policies = new Map();
  const triggers = new Map();
  const eventTriggers = new Map();
  const notes = [];
  const stats = {
    statements: 0, creates: 0, drops: 0, grants: 0, revokes: 0, tables: 0, policies: 0,
  };

  const damaged = [];

  for (const file of files) {
    let sql;
    try {
      sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    } catch (e) {
      // EACCES, EISDIR, the file disappeared mid-run — each of these means we
      // DID NOT READ this migration. Skipping it silently would falsify the result.
      damaged.push({ file, kind: 'nie-do-odczytania', text: e.code || e.message });
      continue;
    }

    // A zero byte in a SQL file means this is not text someone wrote:
    // a truncated write, a wrong codec, a binary file under a .sql name.
    if (sql.indexOf(String.fromCharCode(0)) !== -1) {
      damaged.push({ file, kind: 'bajt-zerowy', text: t(lang, 'nulByte') });
      continue;
    }

    const issues = [];
    let stmts;
    try {
      stmts = splitStatements(sql, issues);
    } catch (e) {
      damaged.push({ file, kind: 'blad-tokenizacji', text: e.message });
      continue;
    }
    for (const it of issues) {
      damaged.push({
        file, kind: it.kind,
        text: it.line ? t(lang, 'damagedLine', it.line) : t(lang, 'damagedEof'),
      });
    }

    for (const st of stmts) {
      stats.statements++;
      applyStatement(st, {
        file, sql, functions, tables, policies, triggers, eventTriggers, notes, stats, schemas,
      });
    }
  }

  if (damaged.length) {
    throw fatal(t(lang, 'damagedMigrations', damaged.length,
      damaged.map((u) => '  ' + u.file + '  [' + u.kind + '] ' + u.text).join('\n')));
  }

  // Keep only the schemas we care about.
  for (const [k, f] of functions) if (!schemas.includes(f.schema)) functions.delete(k);
  for (const [k, t] of tables) if (!schemas.includes(t.schema)) tables.delete(k);
  for (const [k, p] of policies) if (!schemas.includes(p.schema)) policies.delete(k);
  for (const [k, tr] of triggers) if (!schemas.includes(tr.schema)) triggers.delete(k);

  return { functions, tables, policies, triggers, eventTriggers, notes, files, stats };
}

function applyStatement(st, ctx) {
  const t = st.tokens;
  const w = (i) => (t[i] && t[i].t === 'word' && !t[i].q ? t[i].v : null);
  const head = w(0);

  if (head === 'create') return onCreate(st, ctx);
  if (head === 'drop') {
    if (w(1) === 'owned') {
      ctx.notes.push(note(st, ctx, 'nieobslugiwane', 'DROP OWNED — moze usunac funkcje i uprawnienia'));
      return undefined;
    }
    return onDrop(st, ctx);
  }
  if (head === 'grant' || head === 'revoke') return onGrantRevoke(st, ctx);
  if (head === 'alter') return onAlter(st, ctx);
  if (head === 'do') return onDo(st, ctx);
  if (head === 'security' && w(1) === 'label') {
    ctx.notes.push(note(st, ctx, 'nieobslugiwane', 'SECURITY LABEL — nie modelowane'));
  }
  if (head === 'reassign') {
    ctx.notes.push(note(st, ctx, 'nieobslugiwane', 'REASSIGN OWNED — zmienia wlasciciela funkcji'));
  }
  return undefined;
}

function note(st, ctx, kind, text) {
  return { file: ctx.file, line: st.line, kind, text };
}

// --- CREATE FUNCTION --------------------------------------------------------

function onCreate(st, ctx) {
  const t = st.tokens;
  let i = 1;
  if (t[i] && t[i].v === 'or' && t[i + 1] && t[i + 1].v === 'replace') i += 2;
  while (t[i] && t[i].t === 'word' && !t[i].q
    && ['temp', 'temporary', 'global', 'local', 'unlogged'].includes(t[i].v)) i++;

  const kindWord = t[i] && t[i].t === 'word' && !t[i].q ? t[i].v : null;
  if (kindWord === 'table') return onCreateTable(st, ctx, i + 1);
  if (kindWord === 'policy') return onCreatePolicy(st, ctx, i + 1);
  if (kindWord === 'trigger') return onCreateTrigger(st, ctx, i + 1, false);
  if (kindWord === 'constraint' && t[i + 1] && t[i + 1].v === 'trigger') {
    return onCreateTrigger(st, ctx, i + 2, true);
  }
  if (kindWord === 'event' && t[i + 1] && t[i + 1].v === 'trigger') {
    return onCreateEventTrigger(st, ctx, i + 2);
  }
  if (kindWord !== 'function' && kindWord !== 'procedure') return;
  i++;

  const qn = readQualifiedName(t, i);
  if (!qn) return;
  i = qn.next;

  let argtypes = [];
  if (t[i] && t[i].t === 'punct' && t[i].v === '(') {
    const end = skipParens(t, i);
    argtypes = argTypesFromTokens(t.slice(i + 1, end - 1));
    i = end;
  }

  const schema = qn.schema || 'public';
  const key = sigKey(schema, qn.name, argtypes);
  const returns = readReturns(t, i);
  const body = readBody(t);
  const securityDefiner = findSeq(t, i, ['security', 'definer']) !== -1;
  const settings = readFunctionSettings(t, i);
  const searchPath = settings.has('search_path') ? settings.get('search_path').values : null;
  ctx.stats.creates++;

  const existing = ctx.functions.get(key);
  if (existing) {
    // CREATE OR REPLACE does not touch privileges — Postgres keeps the existing ACL.
    // But it OVERWRITES settings and the body, so we rewrite those.
    existing.replacedIn.push(ctx.file);
    existing.declared = true;
    existing.returns = returns;
    existing.body = body;
    existing.securityDefiner = securityDefiner;
    existing.settings = settings;
    existing.searchPath = searchPath;
    existing.lastChangedIn = ctx.file;
    existing.lastChangedLine = st.line;
    return;
  }

  ctx.functions.set(key, {
    key,
    schema,
    name: qn.name,
    argtypes,
    text: sigText(schema, qn.name, argtypes),
    kind: kindWord,
    returns,
    body,
    securityDefiner,
    settings,
    searchPath,
    declared: true,
    createdIn: ctx.file,
    createdLine: st.line,
    lastChangedIn: ctx.file,
    lastChangedLine: st.line,
    replacedIn: [],
    owner: null,
    // Default ACL after CREATE: owner + PUBLIC.
    acl: new Map([[OWNER, mkPriv()], ['public', mkPriv()]]),
    touched: [],
  });
}

function mkPriv(grantOption = false) {
  return { execute: true, grantOption };
}

/**
 * Return type. Needed for one thing: a function that returns `trigger`
 * or `event_trigger` is not called directly. Postgres checks EXECUTE on it
 * at CREATE TRIGGER, not on every trigger firing — missing grants are the
 * normal state there, and reporting them would be a false alarm.
 */
function readReturns(t, from) {
  const idx = findWord(t, from, 'returns');
  if (idx === -1) return null;
  let k = idx + 1;
  if (t[k] && t[k].t === 'word' && !t[k].q && t[k].v === 'setof') k++;
  if (t[k] && t[k].t === 'word' && !t[k].q && t[k].v === 'table') return 'table';
  const rt = readType(t, k);
  return rt ? rt.type : null;
}

/**
 * Settings attached to a function: SET name = value [, ...].
 * We care mainly about search_path, because in a SECURITY DEFINER function
 * it decides whose objects the code running with the owner's privileges will see.
 */
function readFunctionSettings(t, from) {
  const settings = new Map();
  let depth = 0;
  for (let i = from; i < t.length; i++) {
    if (t[i].t === 'punct') {
      if (t[i].v === '(') depth++;
      else if (t[i].v === ')') depth--;
      continue;
    }
    if (depth !== 0) continue;
    if (t[i].t !== 'word' || t[i].q || t[i].v !== 'set') continue;

    const nameTok = t[i + 1];
    if (!nameTok || nameTok.t !== 'word') continue;
    const name = nameTok.q ? nameTok.v : nameTok.v.toLowerCase();

    let k = i + 2;
    if (t[k] && ((t[k].t === 'punct' && t[k].v === '=') || (t[k].t === 'word' && t[k].v === 'to'))) {
      k++;
    } else if (t[k] && t[k].t === 'word' && t[k].v === 'from' && t[k + 1] && t[k + 1].v === 'current') {
      settings.set(name, { values: null, fromCurrent: true });
      i = k + 1;
      continue;
    } else {
      continue;
    }

    const values = [];
    for (;;) {
      const v = t[k];
      if (!v || (v.t !== 'word' && v.t !== 'str' && v.t !== 'num')) break;
      values.push(String(v.v).toLowerCase());
      k++;
      if (t[k] && t[k].t === 'punct' && t[k].v === ',') { k++; continue; }
      break;
    }
    if (values.length) settings.set(name, { values, fromCurrent: false });
    i = k - 1;
  }
  return settings;
}

/** Function body — needed only to build the SQL call graph. */
function readBody(t) {
  const d = t.find((x) => x.t === 'dollar');
  if (d) return d.v;
  const asIdx = findWord(t, 0, 'as');
  if (asIdx !== -1 && t[asIdx + 1] && t[asIdx + 1].t === 'str') return t[asIdx + 1].v;
  return null;
}

// --- TABLES: RLS and FORCE --------------------------------------------------
//
// CREATE TABLE does **not enable** RLS. A table without an explicit
// `alter table ... enable row level security` is open to anyone who has
// SELECT on it — and `anon` and `authenticated` have that in Supabase from
// a grant on the public schema. That is why missing this one line in a
// migration is a silent opening of the table, not a stylistic detail.
//
// FORCE is a separate thing and we track it separately: RLS by default does
// NOT apply to the table owner. Until FORCE is set, policies do not bind
// whoever created the table — usually the `postgres` role, which runs
// migrations and more than one maintenance job.

function tableKey(schema, name) {
  return (schema || 'public') + '.' + name;
}

function onCreateTable(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i].v === 'if' && t[i + 1] && t[i + 1].v === 'not'
    && t[i + 2] && t[i + 2].v === 'exists') i += 3;

  const qn = readQualifiedName(t, i);
  if (!qn) return;
  const schema = qn.schema || 'public';
  const key = tableKey(schema, qn.name);
  ctx.stats.tables++;
  if (ctx.tables.has(key)) {
    ctx.tables.get(key).declared = true;
    return;
  }
  ctx.tables.set(key, {
    key, schema, name: qn.name,
    // CREATE TABLE does not enable RLS and does not set FORCE. Neither of
    // these states appears on its own — it must be stated explicitly in a migration.
    rls: false,
    force: false,
    declared: true,
    createdIn: ctx.file,
    createdLine: st.line,
    lastPolicyFile: null,
    lastPolicyLine: 0,
    touched: [],
    ops: [],
  });
}

function ensureTable(ctx, schema, name) {
  const key = tableKey(schema, name);
  let tb = ctx.tables.get(key);
  if (!tb) {
    tb = {
      key, schema: schema || 'public', name,
      rls: false, force: false,
      declared: false, createdIn: null, createdLine: 0,
      lastPolicyFile: null, lastPolicyLine: 0, touched: [], ops: [],
    };
    ctx.tables.set(key, tb);
  }
  return tb;
}

function onAlterTable(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i].v === 'if' && t[i + 1] && t[i + 1].v === 'exists') i += 2;
  if (t[i] && t[i].t === 'word' && t[i].v === 'only') i++;

  const qn = readQualifiedName(t, i);
  if (!qn) return;
  i = qn.next;
  if (t[i] && t[i].t === 'punct' && t[i].v === '*') i++;

  const schema = qn.schema || 'public';

  const ren = findSeq(t, i, ['rename', 'to']);
  if (ren !== -1) {
    const nn = readQualifiedName(t, ren + 2);
    if (nn) {
      const oldKey = tableKey(schema, qn.name);
      const old = ctx.tables.get(oldKey);
      if (old) {
        ctx.tables.delete(old.key);
        old.name = nn.name;
        old.key = tableKey(schema, nn.name);
        old.touched.push({ file: ctx.file, line: st.line, kind: 'rename' });
        ctx.tables.set(old.key, old);
      }
      // Policies follow the table.
      for (const [pk, p] of [...ctx.policies]) {
        if (policyTableKey(p) !== oldKey) continue;
        ctx.policies.delete(pk);
        p.table = nn.name;
        p.key = policyKey(schema, nn.name, p.name);
        ctx.policies.set(p.key, p);
      }
    }
    return;
  }

  // ALTER TABLE ... ENABLE/DISABLE TRIGGER — a disabled trigger exists
  // but does not fire; from a runtime point of view that is the same as its absence.
  if (alterTableTrigger(st, ctx, schema, qn.name, i)) return;

  // Order matters: NO FORCE contains FORCE.
  const enable = findSeq(t, i, ['enable', 'row', 'level', 'security']);
  const disable = findSeq(t, i, ['disable', 'row', 'level', 'security']);
  const noForce = findSeq(t, i, ['no', 'force', 'row', 'level', 'security']);
  const force = findSeq(t, i, ['force', 'row', 'level', 'security']);

  if (enable === -1 && disable === -1 && noForce === -1 && force === -1) return;

  const tb = ensureTable(ctx, schema, qn.name);
  if (enable !== -1) { tb.rls = true; tb.touched.push(mark(ctx, st, 'enable rls')); }
  if (disable !== -1) { tb.rls = false; tb.touched.push(mark(ctx, st, 'disable rls')); }
  if (noForce !== -1) { tb.force = false; tb.touched.push(mark(ctx, st, 'no force rls')); }
  else if (force !== -1) { tb.force = true; tb.touched.push(mark(ctx, st, 'force rls')); }
}

function mark(ctx, st, kind) {
  return { file: ctx.file, line: st.line, kind };
}

function onDropTable(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i].v === 'if' && t[i + 1] && t[i + 1].v === 'exists') i += 2;
  const list = readObjectList(t, i);
  for (const tgt of list.items) {
    const key = tableKey(tgt.schema || 'public', tgt.name);
    ctx.tables.delete(key);
    // Policies disappear with the table — otherwise they would remain as ghosts.
    for (const [pk, p] of ctx.policies) if (policyTableKey(p) === key) ctx.policies.delete(pk);
  }
}

// --- POLICIES ---------------------------------------------------------------
//
// CREATE POLICY name ON table [AS PERMISSIVE|RESTRICTIVE] [FOR command]
//   [TO roles] [USING (expression)] [WITH CHECK (expression)]
//
// Defaults matter more than usual here, because almost nobody writes them,
// and they decide the policy's reach:
//   AS   -> PERMISSIVE  (policies combine with OR; they do not narrow)
//   FOR  -> ALL
//   TO   -> public      (that is EVERY role, including anon)

function policyTableKey(p) {
  return p.schema + '.' + p.table;
}

function policyKey(schema, table, name) {
  return schema + '.' + table + ':' + name;
}

function rawBetween(ctx, from, to) {
  if (!ctx.sql || !from || !to) return null;
  return ctx.sql.slice(from.pos, to.pos).trim();
}

function onCreatePolicy(st, ctx, i) {
  const t = st.tokens;
  if (!t[i] || t[i].t !== 'word') return;
  const name = t[i].q ? t[i].v : t[i].v;
  i++;
  if (!t[i] || t[i].t !== 'word' || t[i].v !== 'on') return;
  i++;
  const qn = readQualifiedName(t, i);
  if (!qn) return;
  i = qn.next;

  const schema = qn.schema || 'public';
  const pol = {
    key: policyKey(schema, qn.name, name),
    schema, table: qn.name, name,
    permissive: true,
    cmd: 'all',
    roles: ['public'],
    using: null, usingRaw: null,
    check: null, checkRaw: null,
    createdIn: ctx.file, line: st.line,
    lastChangedIn: ctx.file, lastChangedLine: st.line,
    declared: true,
  };
  readPolicyClauses(t, i, ctx, pol);
  ctx.stats.policies++;
  ctx.policies.set(pol.key, pol);
  markTablePolicyChange(ctx, pol.schema, pol.table, st);
}

const POLICY_CLAUSE_STOP = ['using', 'with'];

function readPolicyClauses(t, i, ctx, pol) {
  while (i < t.length) {
    const tk = t[i];
    if (tk.t !== 'word' || tk.q) { i++; continue; }

    if (tk.v === 'as' && t[i + 1] && t[i + 1].t === 'word') {
      pol.permissive = t[i + 1].v !== 'restrictive';
      i += 2; continue;
    }
    if (tk.v === 'for' && t[i + 1] && t[i + 1].t === 'word') {
      pol.cmd = t[i + 1].v;
      i += 2; continue;
    }
    if (tk.v === 'rename' && t[i + 1] && t[i + 1].v === 'to') {
      i += 2; continue; // handled separately in onAlterPolicy
    }
    if (tk.v === 'to') {
      let end = i + 1;
      while (end < t.length && !(t[end].t === 'word' && !t[end].q
        && POLICY_CLAUSE_STOP.includes(t[end].v))) end++;
      const roles = readRoleList(t.slice(i + 1, end));
      if (roles.length) pol.roles = roles;
      i = end; continue;
    }
    if (tk.v === 'using' && t[i + 1] && t[i + 1].t === 'punct' && t[i + 1].v === '(') {
      const end = skipParens(t, i + 1);
      pol.using = normalizeExpr(t.slice(i + 2, end - 1));
      pol.usingRaw = rawBetween(ctx, t[i + 2], t[end - 1]);
      i = end; continue;
    }
    if (tk.v === 'with' && t[i + 1] && t[i + 1].t === 'word' && t[i + 1].v === 'check'
      && t[i + 2] && t[i + 2].t === 'punct' && t[i + 2].v === '(') {
      const end = skipParens(t, i + 2);
      pol.check = normalizeExpr(t.slice(i + 3, end - 1));
      pol.checkRaw = rawBetween(ctx, t[i + 3], t[end - 1]);
      i = end; continue;
    }
    i++;
  }
}

function onAlterPolicy(st, ctx, i) {
  const t = st.tokens;
  if (!t[i] || t[i].t !== 'word') return;
  const name = t[i].v;
  i++;
  if (!t[i] || t[i].v !== 'on') return;
  i++;
  const qn = readQualifiedName(t, i);
  if (!qn) return;
  i = qn.next;
  const schema = qn.schema || 'public';
  const key = policyKey(schema, qn.name, name);

  const ren = findSeq(t, i, ['rename', 'to']);
  if (ren !== -1 && t[ren + 2] && t[ren + 2].t === 'word') {
    const pol = ctx.policies.get(key);
    if (pol) {
      ctx.policies.delete(key);
      pol.name = t[ren + 2].v;
      pol.key = policyKey(schema, qn.name, pol.name);
      pol.lastChangedIn = ctx.file;
      pol.lastChangedLine = st.line;
      ctx.policies.set(pol.key, pol);
      markTablePolicyChange(ctx, schema, qn.name, st);
    }
    return;
  }

  let pol = ctx.policies.get(key);
  if (!pol) {
    pol = {
      key, schema, table: qn.name, name,
      permissive: true, cmd: 'all', roles: ['public'],
      using: null, usingRaw: null, check: null, checkRaw: null,
      createdIn: null, line: st.line, declared: false,
      lastChangedIn: ctx.file, lastChangedLine: st.line,
    };
    ctx.policies.set(key, pol);
  }
  readPolicyClauses(t, i, ctx, pol);
  pol.lastChangedIn = ctx.file;
  pol.lastChangedLine = st.line;
  markTablePolicyChange(ctx, schema, qn.name, st);
}

function onDropPolicy(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i].v === 'if' && t[i + 1] && t[i + 1].v === 'exists') i += 2;
  if (!t[i] || t[i].t !== 'word') return;
  const name = t[i].v;
  i++;
  if (!t[i] || t[i].v !== 'on') return;
  i++;
  const qn = readQualifiedName(t, i);
  if (!qn) return;
  const key = policyKey(qn.schema || 'public', qn.name, name);
  const existed = ctx.policies.has(key);
  ctx.policies.delete(key);
  // DROP POLICY IF EXISTS of an absent policy does not change table state.
  if (existed) markTablePolicyChange(ctx, qn.schema || 'public', qn.name, st);
}

function markTablePolicyChange(ctx, schema, table, st) {
  const tb = ctx.tables.get(tableKey(schema, table));
  if (!tb) return;
  tb.lastPolicyFile = ctx.file;
  tb.lastPolicyLine = st.line;
}

// --- DROP FUNCTION ----------------------------------------------------------

function onDrop(st, ctx) {
  const t = st.tokens;
  let i = 1;
  const kindWord = t[i] && t[i].t === 'word' ? t[i].v : null;
  if (kindWord === 'table') return onDropTable(st, ctx, i + 1);
  if (kindWord === 'policy') return onDropPolicy(st, ctx, i + 1);
  if (kindWord === 'trigger') return onDropTrigger(st, ctx, i + 1);
  if (kindWord === 'event' && t[i + 1] && t[i + 1].v === 'trigger') {
    return onDropEventTrigger(st, ctx, i + 2);
  }
  if (kindWord !== 'function' && kindWord !== 'procedure' && kindWord !== 'routine') return;
  i++;
  if (t[i] && t[i].v === 'if' && t[i + 1] && t[i + 1].v === 'exists') i += 2;

  const targets = readObjectList(t, i);
  for (const tgt of targets.items) {
    ctx.stats.drops++;
    for (const key of resolveKeys(ctx.functions, tgt)) ctx.functions.delete(key);
  }
}

// --- GRANT / REVOKE ---------------------------------------------------------

const PRIV_WORDS = new Set([
  'select', 'insert', 'update', 'delete', 'truncate', 'references', 'trigger',
  'create', 'connect', 'temporary', 'temp', 'usage', 'set', 'alter', 'maintain',
]);

function onGrantRevoke(st, ctx) {
  const t = st.tokens;
  const isGrant = t[0].v === 'grant';
  let i = 1;

  if (!isGrant && t[i] && t[i].v === 'grant' && t[i + 1] && t[i + 1].v === 'option' && t[i + 2] && t[i + 2].v === 'for') {
    i += 3;
  }

  // GRANT role TO role — membership, not a privilege on an object. We
  // recognize it by the absence of the word ON.
  const onIdx = findWord(t, i, 'on');
  if (onIdx === -1) return;

  let execute = false;
  let sawOtherPriv = false;
  for (let k = i; k < onIdx; k++) {
    if (t[k].t !== 'word' || t[k].q) continue;
    if (t[k].v === 'execute') execute = true;
    else if (t[k].v === 'all') execute = true; // ALL [PRIVILEGES]
    else if (t[k].v === 'privileges') continue;
    else if (PRIV_WORDS.has(t[k].v)) sawOtherPriv = true;
  }

  i = onIdx + 1;
  const objWord = t[i] && t[i].t === 'word' && !t[i].q ? t[i].v : null;

  // GRANT ... ON ALL {FUNCTIONS|TABLES|SEQUENCES} IN SCHEMA x — bulk,
  // not modelled. This must be checked BEFORE the table branch, otherwise
  // `on all tables in schema storage` would be taken as a table named "all".
  if (objWord === 'all' && t[i + 1] && t[i + 1].t === 'word'
    && ['functions', 'routines', 'procedures', 'tables', 'sequences'].includes(t[i + 1].v)) {
    ctx.notes.push(note(st, ctx, 'hurtowe',
      (isGrant ? 'GRANT' : 'REVOKE') + ' ON ALL ' + t[i + 1].v.toUpperCase()
      + ' IN SCHEMA — obejmuje funkcje, ale nie jest modelowane wprost'));
    return;
  }
  // Tables. `ON TABLE t` and `ON t` (TABLE is the default object kind).
  const NON_TABLE = ['sequence', 'database', 'schema', 'domain', 'type',
    'language', 'foreign', 'large', 'tablespace', 'parameter'];
  if (objWord === 'table' || (objWord && !NON_TABLE.includes(objWord)
    && objWord !== 'function' && objWord !== 'procedure' && objWord !== 'routine')) {
    return onTableGrantRevoke(st, ctx, isGrant, onIdx, objWord === 'table' ? i + 1 : i);
  }

  if (objWord !== 'function' && objWord !== 'procedure' && objWord !== 'routine') {
    return; // sequence, schema, database — out of our scope
  }
  if (!execute && sawOtherPriv) return;
  i++;

  const objs = readObjectList(t, i);
  i = objs.next;

  const kw = isGrant ? 'to' : 'from';
  const kwIdx = findWord(t, i, kw);
  if (kwIdx === -1) return;
  const roleEnd = findRoleListEnd(t, kwIdx + 1);
  const roles = readRoleList(t.slice(kwIdx + 1, roleEnd));
  const withGrantOption = isGrant && findSeq(t, roleEnd, ['with', 'grant', 'option']) !== -1;

  if (isGrant) ctx.stats.grants++; else ctx.stats.revokes++;

  for (const tgt of objs.items) {
    const keys = resolveKeys(ctx.functions, tgt);
    if (keys.length === 0) {
      // A privilege on a function whose CREATE is not in this directory. We still
      // record it — if it is also missing from the database, that is drift worth reporting.
      const schema = tgt.schema || 'public';
      const key = sigKey(schema, tgt.name, tgt.argtypes);
      ctx.functions.set(key, {
        key, schema, name: tgt.name, argtypes: tgt.argtypes,
        text: sigText(schema, tgt.name, tgt.argtypes),
        kind: 'function',
        returns: null,
        body: null,
        securityDefiner: false,
        settings: new Map(),
        searchPath: null,
        declared: false,
        createdIn: null,
        createdLine: 0,
        lastChangedIn: null,
        lastChangedLine: 0,
        replacedIn: [],
        owner: null,
        acl: new Map([[OWNER, mkPriv()], ['public', mkPriv()]]),
        touched: [],
      });
      if (tgt.argtypes === null) {
        ctx.notes.push(note(st, ctx, 'bez-podpisu',
          'uprawnienie do ' + tgt.name + ' bez listy argumentow — nie da sie wskazac przeciazenia'));
      }
      keys.push(key);
    }
    for (const key of keys) {
      const f = ctx.functions.get(key);
      if (!f) continue;
      for (const role of roles) {
        if (isGrant) f.acl.set(role, mkPriv(withGrantOption));
        else f.acl.delete(role);
      }
      f.touched.push({
        file: ctx.file, line: st.line,
        kind: isGrant ? 'grant' : 'revoke',
        roles: roles.slice(),
      });
    }
  }
}

// --- TRIGGERS ---------------------------------------------------------------
//
// We already saw trigger functions earlier — but the function itself does
// nothing. The ATTACHMENT does. `create trigger` can remain in one environment
// with no trace in anything we checked so far: the function exists on both
// sides, the privileges match, and the trigger fires for only one of them.
//
// Event triggers (`create event trigger`) are worse still, because they
// require a superuser. On Supabase the `postgres` role that runs
// `supabase db push` is NOT a superuser — so such a trigger cannot be
// deployed by a migration and is necessarily created by hand. That is exactly
// how `rls_guard` appeared in the project this tool was built for. This is
// the class of things that live in only one environment and that the
// repository knows nothing about.

const TRIGGER_EVENTS = new Set(['insert', 'update', 'delete', 'truncate']);

function triggerKey(schema, table, name) {
  return schema + '.' + table + ':' + name;
}

function onCreateTrigger(st, ctx, i, isConstraint) {
  const t = st.tokens;
  if (!t[i] || t[i].t !== 'word') return;
  const name = t[i].v;
  i++;

  let timing = null;
  if (t[i] && t[i].t === 'word' && !t[i].q) {
    if (t[i].v === 'before') { timing = 'before'; i++; }
    else if (t[i].v === 'after') { timing = 'after'; i++; }
    else if (t[i].v === 'instead' && t[i + 1] && t[i + 1].v === 'of') { timing = 'instead of'; i += 2; }
  }

  const events = [];
  const updateColumns = [];
  for (;;) {
    if (!t[i] || t[i].t !== 'word' || t[i].q || !TRIGGER_EVENTS.has(t[i].v)) break;
    const ev = t[i].v;
    events.push(ev);
    i++;
    // UPDATE OF col1, col2 — a restriction to columns. Skipping it would
    // report "the trigger is in both and the same" when in fact it fires differently.
    if (ev === 'update' && t[i] && t[i].t === 'word' && !t[i].q && t[i].v === 'of') {
      i++;
      for (;;) {
        if (!t[i] || t[i].t !== 'word') break;
        updateColumns.push(t[i].q ? t[i].v : t[i].v.toLowerCase());
        i++;
        if (t[i] && t[i].t === 'punct' && t[i].v === ',') { i++; continue; }
        break;
      }
    }
    if (t[i] && t[i].t === 'word' && !t[i].q && t[i].v === 'or') { i++; continue; }
    break;
  }

  const onIdx = findWord(t, i, 'on');
  if (onIdx === -1) return;
  const qn = readQualifiedName(t, onIdx + 1);
  if (!qn) return;
  i = qn.next;
  const schema = qn.schema || 'public';

  // Default is FOR EACH STATEMENT — Postgres assumes that when nothing is written.
  let level = 'statement';
  const forIdx = findSeq(t, i, ['for']);
  if (forIdx !== -1) {
    let k = forIdx + 1;
    if (t[k] && t[k].v === 'each') k++;
    if (t[k] && t[k].t === 'word' && (t[k].v === 'row' || t[k].v === 'statement')) level = t[k].v;
  }

  let when = null;
  let whenRaw = null;
  const whenIdx = findWord(t, i, 'when');
  if (whenIdx !== -1 && t[whenIdx + 1] && t[whenIdx + 1].t === 'punct' && t[whenIdx + 1].v === '(') {
    const end = skipParens(t, whenIdx + 1);
    when = normalizeExpr(t.slice(whenIdx + 2, end - 1));
    whenRaw = rawBetween(ctx, t[whenIdx + 2], t[end - 1]);
  }

  const execIdx = findWord(t, i, 'execute');
  let fn = null;
  if (execIdx !== -1) {
    let k = execIdx + 1;
    if (t[k] && t[k].t === 'word' && (t[k].v === 'function' || t[k].v === 'procedure')) k++;
    const f = readQualifiedName(t, k);
    if (f) fn = (f.schema || 'public') + '.' + f.name;
  }

  const key = triggerKey(schema, qn.name, name);
  ctx.triggers.set(key, {
    key, schema, table: qn.name, name,
    timing, events, updateColumns, level,
    when, whenRaw, fn,
    constraint: !!isConstraint,
    enabled: 'O',
    createdIn: ctx.file, line: st.line,
  });
}

function onDropTrigger(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i].v === 'if' && t[i + 1] && t[i + 1].v === 'exists') i += 2;
  if (!t[i] || t[i].t !== 'word') return;
  const name = t[i].v;
  const onIdx = findWord(t, i + 1, 'on');
  if (onIdx === -1) return;
  const qn = readQualifiedName(t, onIdx + 1);
  if (!qn) return;
  ctx.triggers.delete(triggerKey(qn.schema || 'public', qn.name, name));
}

function onCreateEventTrigger(st, ctx, i) {
  const t = st.tokens;
  if (!t[i] || t[i].t !== 'word') return;
  const name = t[i].v;
  i++;
  const onIdx = findWord(t, i, 'on');
  if (onIdx === -1) return;
  const event = t[onIdx + 1] && t[onIdx + 1].t === 'word' ? t[onIdx + 1].v : null;

  const tags = [];
  const tagIdx = findSeq(t, onIdx, ['when', 'tag', 'in']);
  if (tagIdx !== -1 && t[tagIdx + 3] && t[tagIdx + 3].v === '(') {
    const end = skipParens(t, tagIdx + 3);
    for (const g of splitTopLevel(t.slice(tagIdx + 4, end - 1), ',')) {
      if (g[0] && g[0].t === 'str') tags.push(String(g[0].v).toUpperCase());
    }
  }

  const execIdx = findWord(t, onIdx, 'execute');
  let fn = null;
  if (execIdx !== -1) {
    let k = execIdx + 1;
    if (t[k] && t[k].t === 'word' && (t[k].v === 'function' || t[k].v === 'procedure')) k++;
    const f = readQualifiedName(t, k);
    if (f) fn = (f.schema || 'public') + '.' + f.name;
  }

  ctx.eventTriggers.set(name, {
    key: name, name, event, tags: tags.sort(), fn,
    enabled: 'O', createdIn: ctx.file, line: st.line,
  });
}

function onDropEventTrigger(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i].v === 'if' && t[i + 1] && t[i + 1].v === 'exists') i += 2;
  if (t[i] && t[i].t === 'word') ctx.eventTriggers.delete(t[i].v);
}

function onAlterEventTrigger(st, ctx, i) {
  const t = st.tokens;
  if (!t[i] || t[i].t !== 'word') return;
  const et = ctx.eventTriggers.get(t[i].v);
  if (!et) return;
  if (findWord(t, i, 'disable') !== -1) et.enabled = 'D';
  else if (findSeq(t, i, ['enable', 'replica']) !== -1) et.enabled = 'R';
  else if (findSeq(t, i, ['enable', 'always']) !== -1) et.enabled = 'A';
  else if (findWord(t, i, 'enable') !== -1) et.enabled = 'O';
}

/** ALTER TABLE t {ENABLE|DISABLE} [REPLICA|ALWAYS] TRIGGER {name|ALL|USER} */
function alterTableTrigger(st, ctx, schema, table, i) {
  const t = st.tokens;
  const trigIdx = findWord(t, i, 'trigger');
  if (trigIdx === -1) return false;
  const disable = findWord(t, i, 'disable') !== -1;
  let state = 'O';
  if (disable) state = 'D';
  else if (findSeq(t, i, ['enable', 'replica']) !== -1) state = 'R';
  else if (findSeq(t, i, ['enable', 'always']) !== -1) state = 'A';

  const target = t[trigIdx + 1] && t[trigIdx + 1].t === 'word' ? t[trigIdx + 1].v : null;
  for (const [k, tr] of ctx.triggers) {
    if (tr.schema !== schema || tr.table !== table) continue;
    if (target === 'all' || target === 'user' || tr.name === target) tr.enabled = state;
  }
  return true;
}

// --- TABLE GRANTS -----------------------------------------------------------
//
// This differs from functions in two ways, and both can mislead.
//
// 1. CREATE TABLE does NOT grant anything to role `public` — unlike CREATE FUNCTION.
//    On Supabase, ALTER DEFAULT PRIVILEGES is in effect, so a new table gets
//    grants from pg_default_acl. The baseline cannot be read from migrations;
//    we take it from the database at comparison time (see src/tablegrants.js).
//
// 2. COLUMN grants (`grant select (a, b) on table t to r`) do not live
//    in pg_class.relacl, but in pg_attribute.attacl. A model that does not
//    know them would report "the migration grants select to role anon, the
//    database does not" on every table that uses them — that is, it would
//    lie exactly where privileges are most carefully chosen.
//
// A table-level REVOKE ALSO removes column grants: that is what the Postgres
// documentation says, and that is how we replay it.

const TABLE_PRIVS = new Set([
  'select', 'insert', 'update', 'delete', 'truncate', 'references', 'trigger', 'maintain',
]);

/** Reads a privilege list, including optional column lists. */
function readPrivileges(t, from, to) {
  const items = [];
  let all = false;
  for (const grp of splitTopLevel(t.slice(from, to), ',')) {
    if (!grp.length) continue;
    let k = 0;
    if (grp[k].t !== 'word' || grp[k].q) continue;
    const name = grp[k].v;
    if (name === 'all') { all = true; continue; }
    if (name === 'privileges') continue;
    if (!TABLE_PRIVS.has(name)) continue;
    k++;
    let columns = null;
    if (grp[k] && grp[k].t === 'punct' && grp[k].v === '(') {
      const end = skipParens(grp, k);
      columns = splitTopLevel(grp.slice(k + 1, end - 1), ',')
        .map((g) => (g[0] && g[0].t === 'word' ? (g[0].q ? g[0].v : g[0].v.toLowerCase()) : null))
        .filter(Boolean);
    }
    items.push({ name, columns });
  }
  return { items, all };
}

function onTableGrantRevoke(st, ctx, isGrant, onIdx, objStart) {
  const t = st.tokens;
  const privStart = isGrant ? 1 : (t[1] && t[1].v === 'grant' ? 4 : 1);
  const { items, all } = readPrivileges(t, privStart, onIdx);
  if (!all && !items.length) return;

  const objs = readObjectList(t, objStart);
  const kw = isGrant ? 'to' : 'from';
  const kwIdx = findWord(t, objs.next, kw);
  if (kwIdx === -1) return;
  const roleEnd = findRoleListEnd(t, kwIdx + 1);
  const roles = readRoleList(t.slice(kwIdx + 1, roleEnd));
  if (!roles.length) return;

  for (const tgt of objs.items) {
    const tb = ensureTable(ctx, tgt.schema || 'public', tgt.name);
    tb.ops.push({
      op: isGrant ? 'grant' : 'revoke',
      all,
      privs: items.filter((x) => x.columns === null).map((x) => x.name),
      columnPrivs: items.filter((x) => x.columns !== null),
      roles,
      file: ctx.file,
      line: st.line,
    });
  }
}

// --- ALTER ------------------------------------------------------------------

function onAlter(st, ctx) {
  const t = st.tokens;
  const w = (i) => (t[i] && t[i].t === 'word' && !t[i].q ? t[i].v : null);

  if (w(1) === 'default' && w(2) === 'privileges') {
    ctx.notes.push(note(st, ctx, 'nieobslugiwane',
      'ALTER DEFAULT PRIVILEGES — zmienia uprawnienia funkcji tworzonych pozniej, nie jest modelowane'));
    return;
  }
  if (w(1) === 'table') return onAlterTable(st, ctx, 2);
  if (w(1) === 'policy') return onAlterPolicy(st, ctx, 2);
  if (w(1) === 'event' && w(2) === 'trigger') return onAlterEventTrigger(st, ctx, 3);
  if (w(1) !== 'function' && w(1) !== 'procedure' && w(1) !== 'routine') return;

  let i = 2;
  const qn = readQualifiedName(t, i);
  if (!qn) return;
  i = qn.next;
  let argtypes = null;
  if (t[i] && t[i].t === 'punct' && t[i].v === '(') {
    const end = skipParens(t, i);
    argtypes = argTypesFromTokens(t.slice(i + 1, end - 1));
    i = end;
  }
  const keys = resolveKeys(ctx.functions, { schema: qn.schema, name: qn.name, argtypes });

  // ALTER FUNCTION ... SET search_path = ... — a second path to the same state
  // as SET in CREATE FUNCTION, so it must land in the same place in the model.
  const settings = readFunctionSettings(t, i);
  let mutated = false;
  if (settings.size) {
    for (const key of keys) {
      const f = ctx.functions.get(key);
      if (!f) continue;
      for (const [name, val] of settings) f.settings.set(name, val);
      if (settings.has('search_path')) f.searchPath = settings.get('search_path').values;
    }
    if (settings.has('search_path')) mutated = true;
  }
  if (findSeq(t, i, ['reset', 'all']) !== -1) {
    mutated = true;
    for (const key of keys) {
      const f = ctx.functions.get(key);
      if (!f) continue;
      f.settings = new Map();
      f.searchPath = null;
    }
  } else if (findSeq(t, i, ['reset', 'search_path']) !== -1) {
    mutated = true;
    for (const key of keys) {
      const f = ctx.functions.get(key);
      if (!f) continue;
      f.settings.delete('search_path');
      f.searchPath = null;
    }
  }
  if (findSeq(t, i, ['security', 'definer']) !== -1) {
    mutated = true;
    for (const key of keys) if (ctx.functions.get(key)) ctx.functions.get(key).securityDefiner = true;
  }
  if (findSeq(t, i, ['security', 'invoker']) !== -1) {
    mutated = true;
    for (const key of keys) if (ctx.functions.get(key)) ctx.functions.get(key).securityDefiner = false;
  }
  if (mutated) {
    for (const key of keys) {
      const f = ctx.functions.get(key);
      if (!f) continue;
      f.lastChangedIn = ctx.file;
      f.lastChangedLine = st.line;
    }
  }

  const ownerIdx = findSeq(t, i, ['owner', 'to']);
  if (ownerIdx === -1) return;
  const owner = readRoleName(t, ownerIdx + 2);
  if (!owner) return;
  for (const key of keys) {
    const f = ctx.functions.get(key);
    if (f) f.owner = owner;
  }
}

function onDo(st, ctx) {
  const body = st.tokens.find((x) => x.t === 'dollar');
  if (!body) return;
  if (/(^|[^a-z_])(grant|revoke)([^a-z_]|$)/i.test(body.v)) {
    ctx.notes.push(note(st, ctx, 'nieobslugiwane',
      'blok DO zawiera GRANT/REVOKE — dynamiczny SQL nie jest odgrywany przez supadrift'));
  }
}

// --- helpers ----------------------------------------------------------------

function findWord(t, from, word) {
  let depth = 0;
  for (let i = from; i < t.length; i++) {
    if (t[i].t === 'punct') {
      if (t[i].v === '(') depth++;
      else if (t[i].v === ')') depth--;
      continue;
    }
    if (depth === 0 && t[i].t === 'word' && !t[i].q && t[i].v === word) return i;
  }
  return -1;
}

function findSeq(t, from, words) {
  for (let i = from; i + words.length <= t.length; i++) {
    let ok = true;
    for (let k = 0; k < words.length; k++) {
      const tk = t[i + k];
      if (!tk || tk.t !== 'word' || tk.q || tk.v !== words[k]) { ok = false; break; }
    }
    if (ok) return i;
  }
  return -1;
}

/** Object list: name[(arguments)] [, ...] */
function readObjectList(t, i) {
  const items = [];
  for (;;) {
    const qn = readQualifiedName(t, i);
    if (!qn) break;
    i = qn.next;
    let argtypes = null;
    if (t[i] && t[i].t === 'punct' && t[i].v === '(') {
      const end = skipParens(t, i);
      argtypes = argTypesFromTokens(t.slice(i + 1, end - 1));
      i = end;
    }
    items.push({ schema: qn.schema, name: qn.name, argtypes });
    if (t[i] && t[i].t === 'punct' && t[i].v === ',') { i++; continue; }
    break;
  }
  return { items, next: i };
}

const ROLE_STOP = new Set(['with', 'cascade', 'restrict', 'granted', 'by']);

function findRoleListEnd(t, i) {
  for (; i < t.length; i++) {
    if (t[i].t === 'word' && !t[i].q && ROLE_STOP.has(t[i].v)) return i;
  }
  return t.length;
}

function readRoleName(t, i) {
  if (!t[i]) return null;
  if (t[i].t === 'word' && !t[i].q && t[i].v === 'group') i++;
  if (!t[i] || t[i].t !== 'word') return null;
  return t[i].q ? t[i].v : t[i].v.toLowerCase();
}

function readRoleList(toks) {
  const out = [];
  for (const grp of splitTopLevel(toks, ',')) {
    const r = readRoleName(grp, 0);
    if (r) out.push(r);
  }
  return out;
}

/** Maps a target (name + optional arguments) onto keys of existing functions. */
function resolveKeys(functions, tgt) {
  const schema = tgt.schema || 'public';
  if (tgt.argtypes !== null) {
    const key = sigKey(schema, tgt.name, tgt.argtypes);
    return functions.has(key) ? [key] : [];
  }
  const out = [];
  for (const [k, f] of functions) if (f.schema === schema && f.name === tgt.name) out.push(k);
  return out;
}

module.exports = { buildExpected, OWNER };
