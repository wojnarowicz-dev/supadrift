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
const { errorMessage, errorCode, taggedError } = require('./errors');

/** @typedef {import('./types').Token} Token */
/** @typedef {import('./types').TokenIssue} TokenIssue */
/** @typedef {import('./types').Statement} Statement */
/** @typedef {import('./types').FunctionRecord} FunctionRecord */
/** @typedef {import('./types').TableRecord} TableRecord */
/** @typedef {import('./types').PolicyRecord} PolicyRecord */
/** @typedef {import('./types').TriggerRecord} TriggerRecord */
/** @typedef {import('./types').EventTriggerRecord} EventTriggerRecord */
/** @typedef {import('./types').ModelNote} ModelNote */
/** @typedef {import('./types').ExpectedImage} ExpectedImage */
/** @typedef {import('./types').AclPriv} AclPriv */
/** @typedef {import('./types').Touch} Touch */
/** @typedef {import('./types').FunctionSetting} FunctionSetting */
/** @typedef {import('./types').TableGrantOp} TableGrantOp */
/** @typedef {import('./errors').SupadriftError} SupadriftError */

/**
 * @typedef {{
 *   file: string,
 *   sql: string,
 *   functions: Map<string, FunctionRecord>,
 *   tables: Map<string, TableRecord>,
 *   policies: Map<string, PolicyRecord>,
 *   triggers: Map<string, TriggerRecord>,
 *   eventTriggers: Map<string, EventTriggerRecord>,
 *   notes: ModelNote[],
 *   stats: ExpectedImage['stats'],
 *   schemas: string[]
 * }} ApplyCtx
 */

/**
 * @typedef {{ schema: string | null, name: string, argtypes: string[] | null }} ObjectTarget
 */

const OWNER = '__owner__'; // owner: always present on both sides; we do not compare it

/**
 * @param {string} msg
 * @returns {SupadriftError}
 */
function fatal(msg) {
  return taggedError(msg, 2, true);
}

/**
 * @param {string} migrationsDir
 * @param {{ asOf?: string | null, schemas?: string[], lang?: string }} [opts]
 * @returns {ExpectedImage}
 */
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
    throw fatal(t(lang, 'migrationsUnreadable', migrationsDir, errorMessage(e)));
  }

  if (all.length === 0) {
    throw fatal(t(lang, 'migrationsEmpty', migrationsDir));
  }

  const files = asOf ? all.filter((f) => f.slice(0, asOf.length) <= asOf) : all;
  if (files.length === 0) {
    throw fatal(t(lang, 'asOfFiltersAll', asOf, all.length));
  }

  /** @type {Map<string, FunctionRecord>} */
  const functions = new Map();
  /** @type {Map<string, TableRecord>} */
  const tables = new Map();
  /** @type {Map<string, PolicyRecord>} */
  const policies = new Map();
  /** @type {Map<string, TriggerRecord>} */
  const triggers = new Map();
  /** @type {Map<string, EventTriggerRecord>} */
  const eventTriggers = new Map();
  /** @type {ModelNote[]} */
  const notes = [];
  const stats = {
    statements: 0, creates: 0, drops: 0, grants: 0, revokes: 0, tables: 0, policies: 0,
  };

  /** @type {{ file: string, kind: string, text: string }[]} */
  const damaged = [];

  for (const file of files) {
    let sql;
    try {
      sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      if (sql.charCodeAt(0) === 0xFEFF) sql = sql.slice(1);
    } catch (e) {
      // EACCES, EISDIR, the file disappeared mid-run — each of these means we
      // DID NOT READ this migration. Skipping it silently would falsify the result.
      damaged.push({ file, kind: 'nie-do-odczytania', text: errorCode(e) || errorMessage(e) });
      continue;
    }

    // A zero byte in a SQL file means this is not text someone wrote:
    // a truncated write, a wrong codec, a binary file under a .sql name.
    if (sql.indexOf(String.fromCharCode(0)) !== -1) {
      damaged.push({ file, kind: 'bajt-zerowy', text: t(lang, 'nulByte') });
      continue;
    }

    /** @type {TokenIssue[]} */
    const issues = [];
    /** @type {Statement[]} */
    let stmts;
    try {
      stmts = splitStatements(sql, issues);
    } catch (e) {
      damaged.push({ file, kind: 'blad-tokenizacji', text: errorMessage(e) });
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

  resolveInheritedColumns(tables);

  // Keep only the schemas we care about.
  for (const [k, f] of functions) if (!schemas.includes(f.schema)) functions.delete(k);
  for (const [k, t] of tables) if (!schemas.includes(t.schema)) tables.delete(k);
  for (const [k, p] of policies) if (!schemas.includes(p.schema)) policies.delete(k);
  for (const [k, tr] of triggers) if (!schemas.includes(tr.schema)) triggers.delete(k);

  return { functions, tables, policies, triggers, eventTriggers, notes, files, stats };
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 */
function applyStatement(st, ctx) {
  const t = st.tokens;
  /** @param {number} i */
  const w = (i) => (t[i] && t[i]?.t === 'word' && !t[i]?.q ? t[i]?.v : null);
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

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {string} kind
 * @param {string} text
 * @returns {ModelNote}
 */
function note(st, ctx, kind, text) {
  return { file: ctx.file, line: st.line, kind, text };
}

// --- CREATE FUNCTION --------------------------------------------------------

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 */
function onCreate(st, ctx) {
  const t = st.tokens;
  let i = 1;
  if (t[i] && t[i]?.v === 'or' && t[i + 1] && t[i + 1]?.v === 'replace') i += 2;
  for (;;) {
    const tempTok = t[i];
    if (!tempTok || tempTok.t !== 'word' || tempTok.q
      || !['temp', 'temporary', 'global', 'local', 'unlogged'].includes(tempTok.v)) break;
    i++;
  }

  const kindWord = t[i] && t[i]?.t === 'word' && !t[i]?.q ? t[i]?.v : null;
  if (kindWord === 'table') return onCreateTable(st, ctx, i + 1);
  if (kindWord === 'policy') return onCreatePolicy(st, ctx, i + 1);
  if (kindWord === 'trigger') return onCreateTrigger(st, ctx, i + 1, false);
  if (kindWord === 'constraint' && t[i + 1] && t[i + 1]?.v === 'trigger') {
    return onCreateTrigger(st, ctx, i + 2, true);
  }
  if (kindWord === 'event' && t[i + 1] && t[i + 1]?.v === 'trigger') {
    return onCreateEventTrigger(st, ctx, i + 2);
  }
  if (kindWord !== 'function' && kindWord !== 'procedure') return;
  i++;

  const qn = readQualifiedName(t, i);
  if (!qn) return;
  i = qn.next;

  /** @type {string[]} */
  let argtypes = [];
  if (t[i] && t[i]?.t === 'punct' && t[i]?.v === '(') {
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
  const searchPathSetting = settings.get('search_path');
  const searchPath = searchPathSetting ? searchPathSetting.values : null;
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

/**
 * @param {boolean} [grantOption]
 * @returns {AclPriv}
 */
function mkPriv(grantOption = false) {
  return { execute: true, grantOption };
}

/**
 * Return type. Needed for one thing: a function that returns `trigger`
 * or `event_trigger` is not called directly. Postgres checks EXECUTE on it
 * at CREATE TRIGGER, not on every trigger firing — missing grants are the
 * normal state there, and reporting them would be a false alarm.
 */
/**
 * @param {Token[]} t
 * @param {number} from
 * @returns {string | null}
 */
function readReturns(t, from) {
  const idx = findWord(t, from, 'returns');
  if (idx === -1) return null;
  let k = idx + 1;
  if (t[k] && t[k]?.t === 'word' && !t[k]?.q && t[k]?.v === 'setof') k++;
  if (t[k] && t[k]?.t === 'word' && !t[k]?.q && t[k]?.v === 'table') return 'table';
  const rt = readType(t, k);
  return rt ? rt.type : null;
}

/**
 * Settings attached to a function: SET name = value [, ...].
 * We care mainly about search_path, because in a SECURITY DEFINER function
 * it decides whose objects the code running with the owner's privileges will see.
 */
/**
 * @param {Token[]} t
 * @param {number} from
 * @returns {Map<string, FunctionSetting>}
 */
function readFunctionSettings(t, from) {
  /** @type {Map<string, FunctionSetting>} */
  const settings = new Map();
  let depth = 0;
  for (let i = from; i < t.length; i++) {
    const tok = t[i];
    if (!tok) continue;
    if (tok.t === 'punct') {
      if (tok.v === '(') depth++;
      else if (tok.v === ')') depth--;
      continue;
    }
    if (depth !== 0) continue;
    if (tok.t !== 'word' || tok.q || tok.v !== 'set') continue;

    const nameTok = t[i + 1];
    if (!nameTok || nameTok.t !== 'word') continue;
    const name = nameTok.q ? nameTok.v : nameTok.v.toLowerCase();

    let k = i + 2;
    const eq = t[k];
    if (eq && ((eq.t === 'punct' && eq.v === '=') || (eq.t === 'word' && eq.v === 'to'))) {
      k++;
    } else if (eq && eq.t === 'word' && eq.v === 'from' && t[k + 1] && t[k + 1]?.v === 'current') {
      settings.set(name, { values: null, fromCurrent: true });
      i = k + 1;
      continue;
    } else {
      continue;
    }

    /** @type {string[]} */
    const values = [];
    for (;;) {
      const v = t[k];
      if (!v || (v.t !== 'word' && v.t !== 'str' && v.t !== 'num')) break;
      values.push(String(v.v).toLowerCase());
      k++;
      if (t[k] && t[k]?.t === 'punct' && t[k]?.v === ',') { k++; continue; }
      break;
    }
    if (values.length) settings.set(name, { values, fromCurrent: false });
    i = k - 1;
  }
  return settings;
}

/** Function body — needed only to build the SQL call graph. */
/**
 * @param {Token[]} t
 * @returns {string | null}
 */
function readBody(t) {
  const d = t.find((x) => x.t === 'dollar');
  if (d) return d.v;
  const asIdx = findWord(t, 0, 'as');
  const asTok = asIdx !== -1 ? t[asIdx + 1] : undefined;
  if (asTok && asTok.t === 'str') return asTok.v;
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

/**
 * @param {string | null | undefined} schema
 * @param {string} name
 * @returns {string}
 */
function tableKey(schema, name) {
  return (schema || 'public') + '.' + name;
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onCreateTable(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i]?.v === 'if' && t[i + 1] && t[i + 1]?.v === 'not'
    && t[i + 2] && t[i + 2]?.v === 'exists') i += 3;

  const qn = readQualifiedName(t, i);
  if (!qn) return;
  const schema = qn.schema || 'public';
  const key = tableKey(schema, qn.name);
  ctx.stats.tables++;
  const columns = readCreateTableColumns(t, qn.next);
  const inheritsFrom = readCreateTableParents(t, qn.next, schema);
  const existingTable = ctx.tables.get(key);
  if (existingTable) {
    existingTable.declared = true;
    existingTable.columns = mergeColumnNames(existingTable.columns, columns);
    existingTable.inheritsFrom = mergeColumnNames(existingTable.inheritsFrom, inheritsFrom);
    snapshotInheritedColumns(ctx, existingTable);
    return;
  }
  /** @type {TableRecord} */
  const created = {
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
    columns,
    inheritsFrom,
  };
  ctx.tables.set(key, created);
  snapshotInheritedColumns(ctx, created);
}

/**
 * @param {string[] | undefined} current
 * @param {string[] | undefined} added
 * @returns {string[]}
 */
function mergeColumnNames(current, added) {
  const out = (current || []).slice();
  for (const name of added || []) {
    if (!out.includes(name)) out.push(name);
  }
  return out;
}

const TABLE_CONSTRAINT_HEADS = new Set([
  'constraint', 'primary', 'unique', 'check', 'foreign', 'exclude', 'like',
]);

/** @param {Token[]} tokens @param {number} start @returns {string[]} */
function readCreateTableColumns(tokens, start) {
  let i = start;
  while (tokens[i] && !(tokens[i]?.t === 'punct' && tokens[i]?.v === '(')) i++;
  if (!tokens[i]) return [];
  const end = skipParens(tokens, i);
  /** @type {string[]} */
  const columns = [];
  for (const grp of splitTopLevel(tokens.slice(i + 1, end - 1), ',')) {
    const head = grp[0];
    if (!head || head.t !== 'word') continue;
    const name = head.q ? head.v : head.v.toLowerCase();
    if (!head.q && TABLE_CONSTRAINT_HEADS.has(name)) continue;
    columns.push(name);
  }
  return columns;
}

/**
 * Parent tables named by LIKE, INHERITS, or PARTITION OF.
 *
 * @param {Token[]} tokens
 * @param {number} start
 * @param {string} defaultSchema
 * @returns {string[]}
 */
function readCreateTableParents(tokens, start, defaultSchema) {
  /** @type {string[]} */
  const parents = [];
  const addParent = (/** @type {number} */ i) => {
    const qn = readQualifiedName(tokens, i);
    if (!qn) return;
    const key = tableKey(qn.schema || defaultSchema, qn.name);
    if (!parents.includes(key)) parents.push(key);
  };

  if (tokens[start] && tokens[start]?.t === 'word' && !tokens[start]?.q
    && tokens[start]?.v === 'partition'
    && tokens[start + 1] && tokens[start + 1]?.t === 'word' && !tokens[start + 1]?.q
    && tokens[start + 1]?.v === 'of') {
    addParent(start + 2);
  }

  let i = start;
  while (tokens[i] && !(tokens[i]?.t === 'punct' && tokens[i]?.v === '(')) i++;
  if (tokens[i]) {
    const end = skipParens(tokens, i);
    for (const grp of splitTopLevel(tokens.slice(i + 1, end - 1), ',')) {
      const head = grp[0];
      if (!head || head.t !== 'word' || head.q || head.v !== 'like') continue;
      const qn = readQualifiedName(grp, 1);
      if (!qn) continue;
      const key = tableKey(qn.schema || defaultSchema, qn.name);
      if (!parents.includes(key)) parents.push(key);
    }
    const inheritsAt = findWord(tokens, end, 'inherits');
    if (inheritsAt !== -1 && tokens[inheritsAt + 1] && tokens[inheritsAt + 1]?.v === '(') {
      const inheritsEnd = skipParens(tokens, inheritsAt + 1);
      for (const grp of splitTopLevel(tokens.slice(inheritsAt + 2, inheritsEnd - 1), ',')) {
        const qn = readQualifiedName(grp, 0);
        if (!qn) continue;
        const key = tableKey(qn.schema || defaultSchema, qn.name);
        if (!parents.includes(key)) parents.push(key);
      }
    }
  }
  return parents;
}

/**
 * Copy columns from LIKE / INHERITS / PARTITION OF parents. An unresolved
 * parent marks the child as having unknown columns, so an always-true
 * INSERT policy stays an error.
 *
 * @param {Map<string, TableRecord>} tables
 * @returns {void}
 */
function resolveInheritedColumns(tables) {
  let changed = true;
  let guard = 0;
  while (changed && guard < 32) {
    changed = false;
    guard++;
    for (const tbl of tables.values()) {
      for (const parentKey of tbl.inheritsFrom || []) {
        const parent = tables.get(parentKey);
        if (!parentColumnsComplete(parent)) {
          if (!tbl.columnsUnknown) {
            tbl.columnsUnknown = true;
            changed = true;
          }
          continue;
        }
        const before = (tbl.columns || []).length;
        tbl.columns = mergeColumnNames(tbl.columns, parent && parent.columns);
        if ((tbl.columns || []).length !== before) changed = true;
      }
    }
  }
}

/**
 * A parent is a complete column source only when CREATE TABLE recorded its
 * columns. A GRANT/ALTER-only record, or CREATE TABLE AS, is incomplete.
 *
 * @param {TableRecord | undefined} parent
 * @returns {boolean}
 */
function parentColumnsComplete(parent) {
  if (!parent || !parent.declared || parent.columnsUnknown) return false;
  if ((parent.columns || []).length > 0) return true;
  return (parent.inheritsFrom || []).length > 0;
}

/**
 * Copy the parent's columns at child creation time. LIKE is a snapshot, so a
 * later drop and recreate of the parent must not erase columns already copied.
 *
 * @param {ApplyCtx} ctx
 * @param {TableRecord} tbl
 * @returns {void}
 */
function snapshotInheritedColumns(ctx, tbl) {
  for (const parentKey of tbl.inheritsFrom || []) {
    const parent = ctx.tables.get(parentKey);
    if (!parentColumnsComplete(parent)) {
      tbl.columnsUnknown = true;
      continue;
    }
    tbl.columns = mergeColumnNames(tbl.columns, parent && parent.columns);
  }
}

/**
 * @param {ApplyCtx} ctx
 * @param {string | null | undefined} schema
 * @param {string} name
 * @returns {TableRecord}
 */
function ensureTable(ctx, schema, name) {
  const key = tableKey(schema, name);
  let tb = ctx.tables.get(key);
  if (!tb) {
    tb = {
      key, schema: schema || 'public', name,
      rls: false, force: false,
      declared: false, createdIn: null, createdLine: 0,
      lastPolicyFile: null, lastPolicyLine: 0, touched: [], ops: [], columns: [],
      inheritsFrom: [],
    };
    ctx.tables.set(key, tb);
  }
  return tb;
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
/** @param {Statement} st @param {ApplyCtx} ctx @param {string} schema @param {string} table @param {number} from @returns {void} */
function recordAddedColumns(st, ctx, schema, table, from) {
  const t = st.tokens;
  for (let i = from; i < t.length; i++) {
    const tok = t[i];
    if (!tok || tok.t !== 'word' || tok.q || tok.v !== 'add') continue;
    let j = i + 1;
    if (t[j] && t[j]?.t === 'word' && !t[j]?.q && t[j]?.v === 'column') j++;
    if (t[j] && t[j]?.t === 'word' && !t[j]?.q && t[j]?.v === 'if'
      && t[j + 1] && t[j + 1]?.v === 'not' && t[j + 2] && t[j + 2]?.v === 'exists') {
      j += 3;
    }
    const col = t[j];
    if (!col || col.t !== 'word') continue;
    const name = col.q ? col.v : col.v.toLowerCase();
    if (!col.q && TABLE_CONSTRAINT_HEADS.has(name)) continue;
    const tb = ensureTable(ctx, schema, table);
    if (!tb.columns) tb.columns = [];
    if (!tb.columns.includes(name)) tb.columns.push(name);
  }
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onAlterTable(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i]?.v === 'if' && t[i + 1] && t[i + 1]?.v === 'exists') i += 2;
  if (t[i] && t[i]?.t === 'word' && t[i]?.v === 'only') i++;

  const qn = readQualifiedName(t, i);
  if (!qn) return;
  i = qn.next;
  if (t[i] && t[i]?.t === 'punct' && t[i]?.v === '*') i++;

  const schema = qn.schema || 'public';
  recordAddedColumns(st, ctx, schema, qn.name, i);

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

/**
 * @param {ApplyCtx} ctx
 * @param {Statement} st
 * @param {string} kind
 * @returns {Touch}
 */
function mark(ctx, st, kind) {
  return { file: ctx.file, line: st.line, kind };
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onDropTable(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i]?.v === 'if' && t[i + 1] && t[i + 1]?.v === 'exists') i += 2;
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

/**
 * @param {PolicyRecord} p
 * @returns {string}
 */
function policyTableKey(p) {
  return p.schema + '.' + p.table;
}

/**
 * @param {string} schema
 * @param {string} table
 * @param {string} name
 * @returns {string}
 */
function policyKey(schema, table, name) {
  return schema + '.' + table + ':' + name;
}

/**
 * @param {ApplyCtx} ctx
 * @param {Token | undefined} from
 * @param {Token | undefined} to
 * @returns {string | null}
 */
function rawBetween(ctx, from, to) {
  if (!ctx.sql || !from || !to) return null;
  return ctx.sql.slice(from.pos, to.pos).trim();
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onCreatePolicy(st, ctx, i) {
  const t = st.tokens;
  const nameTok = t[i];
  if (!nameTok || nameTok.t !== 'word') return;
  const name = nameTok.v;
  i++;
  if (!t[i] || t[i]?.t !== 'word' || t[i]?.v !== 'on') return;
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

/**
 * @param {Token[]} t
 * @param {number} i
 * @param {ApplyCtx} ctx
 * @param {PolicyRecord} pol
 */
function readPolicyClauses(t, i, ctx, pol) {
  while (i < t.length) {
    const tk = t[i];
    if (!tk || tk.t !== 'word' || tk.q) { i++; continue; }

    if (tk.v === 'as' && t[i + 1] && t[i + 1]?.t === 'word') {
      pol.permissive = t[i + 1]?.v !== 'restrictive';
      i += 2; continue;
    }
    if (tk.v === 'for' && t[i + 1] && t[i + 1]?.t === 'word') {
      const cmdTok = t[i + 1];
      if (cmdTok) pol.cmd = cmdTok.v;
      i += 2; continue;
    }
    if (tk.v === 'rename' && t[i + 1] && t[i + 1]?.v === 'to') {
      i += 2; continue; // handled separately in onAlterPolicy
    }
    if (tk.v === 'to') {
      let end = i + 1;
      while (end < t.length) {
        const stop = t[end];
        if (stop && stop.t === 'word' && !stop.q && POLICY_CLAUSE_STOP.includes(stop.v)) break;
        end++;
      }
      const roles = readRoleList(t.slice(i + 1, end));
      if (roles.length) pol.roles = roles;
      i = end; continue;
    }
    if (tk.v === 'using' && t[i + 1] && t[i + 1]?.t === 'punct' && t[i + 1]?.v === '(') {
      const end = skipParens(t, i + 1);
      pol.using = normalizeExpr(t.slice(i + 2, end - 1));
      pol.usingRaw = rawBetween(ctx, t[i + 2], t[end - 1]);
      i = end; continue;
    }
    if (tk.v === 'with' && t[i + 1] && t[i + 1]?.t === 'word' && t[i + 1]?.v === 'check'
      && t[i + 2] && t[i + 2]?.t === 'punct' && t[i + 2]?.v === '(') {
      const end = skipParens(t, i + 2);
      pol.check = normalizeExpr(t.slice(i + 3, end - 1));
      pol.checkRaw = rawBetween(ctx, t[i + 3], t[end - 1]);
      i = end; continue;
    }
    i++;
  }
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onAlterPolicy(st, ctx, i) {
  const t = st.tokens;
  const nameTok = t[i];
  if (!nameTok || nameTok.t !== 'word') return;
  const name = nameTok.v;
  i++;
  if (!t[i] || t[i]?.v !== 'on') return;
  i++;
  const qn = readQualifiedName(t, i);
  if (!qn) return;
  i = qn.next;
  const schema = qn.schema || 'public';
  const key = policyKey(schema, qn.name, name);

  const ren = findSeq(t, i, ['rename', 'to']);
  const renamed = ren !== -1 ? t[ren + 2] : undefined;
  if (renamed && renamed.t === 'word') {
    const pol = ctx.policies.get(key);
    if (pol) {
      ctx.policies.delete(key);
      pol.name = renamed.v;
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
  if (!pol) return;
  readPolicyClauses(t, i, ctx, pol);
  pol.lastChangedIn = ctx.file;
  pol.lastChangedLine = st.line;
  markTablePolicyChange(ctx, schema, qn.name, st);
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onDropPolicy(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i]?.v === 'if' && t[i + 1] && t[i + 1]?.v === 'exists') i += 2;
  const dropPolTok = t[i];
  if (!dropPolTok || dropPolTok.t !== 'word') return;
  const name = dropPolTok.v;
  i++;
  if (!t[i] || t[i]?.v !== 'on') return;
  i++;
  const qn = readQualifiedName(t, i);
  if (!qn) return;
  const key = policyKey(qn.schema || 'public', qn.name, name);
  const existed = ctx.policies.has(key);
  ctx.policies.delete(key);
  // DROP POLICY IF EXISTS of an absent policy does not change table state.
  if (existed) markTablePolicyChange(ctx, qn.schema || 'public', qn.name, st);
}

/**
 * @param {ApplyCtx} ctx
 * @param {string} schema
 * @param {string} table
 * @param {Statement} st
 */
function markTablePolicyChange(ctx, schema, table, st) {
  const tb = ctx.tables.get(tableKey(schema, table));
  if (!tb) return;
  tb.lastPolicyFile = ctx.file;
  tb.lastPolicyLine = st.line;
}

// --- DROP FUNCTION ----------------------------------------------------------

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 */
function onDrop(st, ctx) {
  const t = st.tokens;
  let i = 1;
  const kindWord = t[i] && t[i]?.t === 'word' ? t[i]?.v : null;
  if (kindWord === 'table') return onDropTable(st, ctx, i + 1);
  if (kindWord === 'policy') return onDropPolicy(st, ctx, i + 1);
  if (kindWord === 'trigger') return onDropTrigger(st, ctx, i + 1);
  if (kindWord === 'event' && t[i + 1] && t[i + 1]?.v === 'trigger') {
    return onDropEventTrigger(st, ctx, i + 2);
  }
  if (kindWord !== 'function' && kindWord !== 'procedure' && kindWord !== 'routine') return;
  i++;
  if (t[i] && t[i]?.v === 'if' && t[i + 1] && t[i + 1]?.v === 'exists') i += 2;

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

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 */
function onGrantRevoke(st, ctx) {
  const t = st.tokens;
  const head = t[0];
  if (!head) return;
  const isGrant = head.v === 'grant';
  let i = 1;

  if (!isGrant && t[i] && t[i]?.v === 'grant' && t[i + 1] && t[i + 1]?.v === 'option' && t[i + 2] && t[i + 2]?.v === 'for') {
    i += 3;
  }

  // GRANT role TO role — membership, not a privilege on an object. We
  // recognize it by the absence of the word ON.
  const onIdx = findWord(t, i, 'on');
  if (onIdx === -1) return;

  let execute = false;
  let sawOtherPriv = false;
  for (let k = i; k < onIdx; k++) {
    const tok = t[k];
    if (!tok || tok.t !== 'word' || tok.q) continue;
    if (tok.v === 'execute') execute = true;
    else if (tok.v === 'all') execute = true; // ALL [PRIVILEGES]
    else if (tok.v === 'privileges') continue;
    else if (PRIV_WORDS.has(tok.v)) sawOtherPriv = true;
  }

  i = onIdx + 1;
  const objWord = t[i] && t[i]?.t === 'word' && !t[i]?.q ? t[i]?.v : null;

  // GRANT ... ON ALL {FUNCTIONS|TABLES|SEQUENCES} IN SCHEMA x — bulk,
  // not modelled. This must be checked BEFORE the table branch, otherwise
  // `on all tables in schema storage` would be taken as a table named "all".
  const bulkObj = t[i + 1];
  if (objWord === 'all' && bulkObj && bulkObj.t === 'word'
    && ['functions', 'routines', 'procedures', 'tables', 'sequences'].includes(bulkObj.v)) {
    ctx.notes.push(note(st, ctx, 'hurtowe',
      (isGrant ? 'GRANT' : 'REVOKE') + ' ON ALL ' + bulkObj.v.toUpperCase()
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

/**
 * @param {string} schema
 * @param {string} table
 * @param {string} name
 * @returns {string}
 */
function triggerKey(schema, table, name) {
  return schema + '.' + table + ':' + name;
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 * @param {boolean} isConstraint
 */
function onCreateTrigger(st, ctx, i, isConstraint) {
  const t = st.tokens;
  const trigNameTok = t[i];
  if (!trigNameTok || trigNameTok.t !== 'word') return;
  const name = trigNameTok.v;
  i++;

  let timing = null;
  if (t[i] && t[i]?.t === 'word' && !t[i]?.q) {
    if (t[i]?.v === 'before') { timing = 'before'; i++; }
    else if (t[i]?.v === 'after') { timing = 'after'; i++; }
    else if (t[i]?.v === 'instead' && t[i + 1] && t[i + 1]?.v === 'of') { timing = 'instead of'; i += 2; }
  }

  /** @type {string[]} */
  const events = [];
  /** @type {string[]} */
  const updateColumns = [];
  for (;;) {
    const evTok = t[i];
    if (!evTok || evTok.t !== 'word' || evTok.q || !TRIGGER_EVENTS.has(evTok.v)) break;
    const ev = evTok.v;
    events.push(ev);
    i++;
    // UPDATE OF col1, col2 — a restriction to columns. Skipping it would
    // report "the trigger is in both and the same" when in fact it fires differently.
    if (ev === 'update' && t[i] && t[i]?.t === 'word' && !t[i]?.q && t[i]?.v === 'of') {
      i++;
      for (;;) {
        const colTok = t[i];
        if (!colTok || colTok.t !== 'word') break;
        updateColumns.push(colTok.q ? colTok.v : colTok.v.toLowerCase());
        i++;
        if (t[i] && t[i]?.t === 'punct' && t[i]?.v === ',') { i++; continue; }
        break;
      }
    }
    if (t[i] && t[i]?.t === 'word' && !t[i]?.q && t[i]?.v === 'or') { i++; continue; }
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
    if (t[k] && t[k]?.v === 'each') k++;
    const levelTok = t[k];
    if (levelTok && levelTok.t === 'word' && (levelTok.v === 'row' || levelTok.v === 'statement')) {
      level = levelTok.v;
    }
  }

  let when = null;
  let whenRaw = null;
  const whenIdx = findWord(t, i, 'when');
  if (whenIdx !== -1 && t[whenIdx + 1] && t[whenIdx + 1]?.t === 'punct' && t[whenIdx + 1]?.v === '(') {
    const end = skipParens(t, whenIdx + 1);
    when = normalizeExpr(t.slice(whenIdx + 2, end - 1));
    whenRaw = rawBetween(ctx, t[whenIdx + 2], t[end - 1]);
  }

  const execIdx = findWord(t, i, 'execute');
  let fn = null;
  if (execIdx !== -1) {
    let k = execIdx + 1;
    if (t[k] && t[k]?.t === 'word' && (t[k]?.v === 'function' || t[k]?.v === 'procedure')) k++;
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

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onDropTrigger(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i]?.v === 'if' && t[i + 1] && t[i + 1]?.v === 'exists') i += 2;
  const dropTrigTok = t[i];
  if (!dropTrigTok || dropTrigTok.t !== 'word') return;
  const name = dropTrigTok.v;
  const onIdx = findWord(t, i + 1, 'on');
  if (onIdx === -1) return;
  const qn = readQualifiedName(t, onIdx + 1);
  if (!qn) return;
  ctx.triggers.delete(triggerKey(qn.schema || 'public', qn.name, name));
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onCreateEventTrigger(st, ctx, i) {
  const t = st.tokens;
  const etNameTok = t[i];
  if (!etNameTok || etNameTok.t !== 'word') return;
  const name = etNameTok.v;
  i++;
  const onIdx = findWord(t, i, 'on');
  if (onIdx === -1) return;
  const eventTok = t[onIdx + 1];
  const event = eventTok && eventTok.t === 'word' ? eventTok.v : null;

  /** @type {string[]} */
  const tags = [];
  const tagIdx = findSeq(t, onIdx, ['when', 'tag', 'in']);
  if (tagIdx !== -1 && t[tagIdx + 3] && t[tagIdx + 3]?.v === '(') {
    const end = skipParens(t, tagIdx + 3);
    for (const g of splitTopLevel(t.slice(tagIdx + 4, end - 1), ',')) {
      const tagTok = g[0];
      if (tagTok && tagTok.t === 'str') tags.push(String(tagTok.v).toUpperCase());
    }
  }

  const execIdx = findWord(t, onIdx, 'execute');
  let fn = null;
  if (execIdx !== -1) {
    let k = execIdx + 1;
    if (t[k] && t[k]?.t === 'word' && (t[k]?.v === 'function' || t[k]?.v === 'procedure')) k++;
    const f = readQualifiedName(t, k);
    if (f) fn = (f.schema || 'public') + '.' + f.name;
  }

  ctx.eventTriggers.set(name, {
    key: name, name, event, tags: tags.sort(), fn,
    enabled: 'O', createdIn: ctx.file, line: st.line,
  });
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onDropEventTrigger(st, ctx, i) {
  const t = st.tokens;
  if (t[i] && t[i]?.v === 'if' && t[i + 1] && t[i + 1]?.v === 'exists') i += 2;
  const dropName = t[i];
  if (dropName && dropName.t === 'word') ctx.eventTriggers.delete(dropName.v);
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {number} i
 */
function onAlterEventTrigger(st, ctx, i) {
  const t = st.tokens;
  if (!t[i] || t[i]?.t !== 'word') return;
  const et = ctx.eventTriggers.get(t[i]?.v);
  if (!et) return;
  if (findWord(t, i, 'disable') !== -1) et.enabled = 'D';
  else if (findSeq(t, i, ['enable', 'replica']) !== -1) et.enabled = 'R';
  else if (findSeq(t, i, ['enable', 'always']) !== -1) et.enabled = 'A';
  else if (findWord(t, i, 'enable') !== -1) et.enabled = 'O';
}

/** ALTER TABLE t {ENABLE|DISABLE} [REPLICA|ALWAYS] TRIGGER {name|ALL|USER} */
/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {string} schema
 * @param {string} table
 * @param {number} i
 * @returns {boolean}
 */
function alterTableTrigger(st, ctx, schema, table, i) {
  const t = st.tokens;
  const trigIdx = findWord(t, i, 'trigger');
  if (trigIdx === -1) return false;
  const disable = findWord(t, i, 'disable') !== -1;
  let state = 'O';
  if (disable) state = 'D';
  else if (findSeq(t, i, ['enable', 'replica']) !== -1) state = 'R';
  else if (findSeq(t, i, ['enable', 'always']) !== -1) state = 'A';

  const target = t[trigIdx + 1] && t[trigIdx + 1]?.t === 'word' ? t[trigIdx + 1]?.v : null;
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
/**
 * @param {Token[]} t
 * @param {number} from
 * @param {number} to
 * @returns {{ items: { name: string, columns: string[] | null }[], all: boolean }}
 */
function readPrivileges(t, from, to) {
  /** @type {{ name: string, columns: string[] | null }[]} */
  const items = [];
  let all = false;
  for (const grp of splitTopLevel(t.slice(from, to), ',')) {
    if (!grp.length) continue;
    let k = 0;
    const head = grp[k];
    if (!head || head.t !== 'word' || head.q) continue;
    const name = head.v;
    if (name === 'all') { all = true; continue; }
    if (name === 'privileges') continue;
    if (!TABLE_PRIVS.has(name)) continue;
    k++;
    /** @type {string[] | null} */
    let columns = null;
    if (grp[k] && grp[k]?.t === 'punct' && grp[k]?.v === '(') {
      const end = skipParens(grp, k);
      columns = splitTopLevel(grp.slice(k + 1, end - 1), ',')
        .map((g) => {
          const col = g[0];
          return col && col.t === 'word' ? (col.q ? col.v : col.v.toLowerCase()) : null;
        })
        .filter((col) => typeof col === 'string');
    }
    items.push({ name, columns });
  }
  return { items, all };
}

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 * @param {boolean} isGrant
 * @param {number} onIdx
 * @param {number} objStart
 */
function onTableGrantRevoke(st, ctx, isGrant, onIdx, objStart) {
  const t = st.tokens;
  const privStart = isGrant ? 1 : (t[1] && t[1]?.v === 'grant' ? 4 : 1);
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

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 */
function onAlter(st, ctx) {
  const t = st.tokens;
  /** @param {number} i */
  const w = (i) => (t[i] && t[i]?.t === 'word' && !t[i]?.q ? t[i]?.v : null);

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
  /** @type {string[] | null} */
  let argtypes = null;
  if (t[i] && t[i]?.t === 'punct' && t[i]?.v === '(') {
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
      const sp = settings.get('search_path');
      if (sp) f.searchPath = sp.values;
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
    for (const key of keys) {
      const fn = ctx.functions.get(key);
      if (fn) fn.securityDefiner = true;
    }
  }
  if (findSeq(t, i, ['security', 'invoker']) !== -1) {
    mutated = true;
    for (const key of keys) {
      const fn = ctx.functions.get(key);
      if (fn) fn.securityDefiner = false;
    }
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

/**
 * @param {Statement} st
 * @param {ApplyCtx} ctx
 */
function onDo(st, ctx) {
  const body = st.tokens.find((x) => x.t === 'dollar');
  if (!body) return;
  if (/(^|[^a-z_])(grant|revoke)([^a-z_]|$)/i.test(body.v)) {
    ctx.notes.push(note(st, ctx, 'nieobslugiwane',
      'blok DO zawiera GRANT/REVOKE — dynamiczny SQL nie jest odgrywany przez supadrift'));
  }
}

// --- helpers ----------------------------------------------------------------

/**
 * @param {Token[]} t
 * @param {number} from
 * @param {string} word
 * @returns {number}
 */
function findWord(t, from, word) {
  let depth = 0;
  for (let i = from; i < t.length; i++) {
    const tok = t[i];
    if (!tok) continue;
    if (tok.t === 'punct') {
      if (tok.v === '(') depth++;
      else if (tok.v === ')') depth--;
      continue;
    }
    if (depth === 0 && tok.t === 'word' && !tok.q && tok.v === word) return i;
  }
  return -1;
}

/**
 * @param {Token[]} t
 * @param {number} from
 * @param {string[]} words
 * @returns {number}
 */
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

/**
 * @param {Token[]} t
 * @param {number} i
 * @returns {{ items: ObjectTarget[], next: number }}
 */
function readObjectList(t, i) {
  /** @type {ObjectTarget[]} */
  const items = [];
  for (;;) {
    const qn = readQualifiedName(t, i);
    if (!qn) break;
    i = qn.next;
    /** @type {string[] | null} */
    let argtypes = null;
    if (t[i] && t[i]?.t === 'punct' && t[i]?.v === '(') {
      const end = skipParens(t, i);
      argtypes = argTypesFromTokens(t.slice(i + 1, end - 1));
      i = end;
    }
    items.push({ schema: qn.schema, name: qn.name, argtypes });
    if (t[i] && t[i]?.t === 'punct' && t[i]?.v === ',') { i++; continue; }
    break;
  }
  return { items, next: i };
}

const ROLE_STOP = new Set(['with', 'cascade', 'restrict', 'granted', 'by']);

/**
 * @param {Token[]} t
 * @param {number} i
 * @returns {number}
 */
function findRoleListEnd(t, i) {
  for (; i < t.length; i++) {
    const tok = t[i];
    if (tok && tok.t === 'word' && !tok.q && ROLE_STOP.has(tok.v)) return i;
  }
  return t.length;
}

/**
 * @param {Token[]} t
 * @param {number} i
 * @returns {string | null}
 */
function readRoleName(t, i) {
  let idx = i;
  const first = t[idx];
  if (!first) return null;
  if (first.t === 'word' && !first.q && first.v === 'group') idx++;
  const tok = t[idx];
  if (!tok || tok.t !== 'word') return null;
  return tok.q ? tok.v : tok.v.toLowerCase();
}

/**
 * @param {Token[]} toks
 * @returns {string[]}
 */
function readRoleList(toks) {
  /** @type {string[]} */
  const out = [];
  for (const grp of splitTopLevel(toks, ',')) {
    const r = readRoleName(grp, 0);
    if (r) out.push(r);
  }
  return out;
}

/**
 * @param {Map<string, FunctionRecord>} functions
 * @param {ObjectTarget} tgt
 * @returns {string[]}
 */
function resolveKeys(functions, tgt) {
  const schema = tgt.schema || 'public';
  if (tgt.argtypes !== null) {
    const key = sigKey(schema, tgt.name, tgt.argtypes);
    return functions.has(key) ? [key] : [];
  }
  /** @type {string[]} */
  const out = [];
  for (const [k, f] of functions) if (f.schema === schema && f.name === tgt.name) out.push(k);
  return out;
}

module.exports = { buildExpected, OWNER };
