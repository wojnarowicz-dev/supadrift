'use strict';

// ---------------------------------------------------------------------------
// Intent check: a function nobody can call
// ---------------------------------------------------------------------------
//
// Comparing files with the database has one blind spot, and it sits exactly
// where it hurts most: IT WILL NOT SEE A BUG IN WHICH FILES AND DATABASE ARE
// WRONG IN THE SAME WAY. On the day migration 20240115120000 went to
// production, the database matched it character for character. Drift was
// zero. The function was dead.
//
// This check compares nothing with anything. It looks at one image and asks:
// after these privileges, is there anyone left who can call this function?
//
//   REVOKE ... FROM public removes EXECUTE from everyone who had it only
//   through role `public` — and at function creation, everyone has it that
//   way. If after such a revoke there is no GRANT EXECUTE, only the owner
//   remains. No Supabase client connects as the owner: edge functions run
//   as service_role, the browser as anon or authenticated. The function is
//   therefore callable by nobody — and nobody will report it, because from
//   the database's point of view the privileges are exactly as ordered.
//
// WHEN THIS IS NOT A BUG — and why we do not report it:
//
//   1. A trigger function (`returns trigger`, `returns event_trigger`).
//      Postgres checks EXECUTE on it at CREATE TRIGGER, not on every
//      firing. Missing grants are the normal state there.
//   2. A function called only from the body of another SECURITY DEFINER
//      function belonging to the same owner. During that call the current
//      user IS the owner, so the check passes. This is a deliberate and
//      correct pattern, so we report it separately and more weakly.
//   3. A function listed explicitly on the exception list (--allow-owner-only).
//
// The rest is suspicious and worth a sentence in the report.

const { OWNER } = require('./expected');
const { withSetAside } = require('./summary');

/** @typedef {import('./types').FunctionRecord} FunctionRecord */
/** @typedef {import('./types').TableRecord} TableRecord */
/** @typedef {import('./types').PolicyRecord} PolicyRecord */
/** @typedef {import('./types').AclPriv} AclPriv */

const TRIGGER_RETURNS = new Set(['trigger', 'event_trigger', 'pg_catalog.trigger']);

/**
 * @param {Map<string, AclPriv> | null | undefined} acl
 * @returns {string[]}
 */
function nonOwnerRoles(acl) {
  if (!acl) return [];
  /** @type {string[]} */
  const out = [];
  for (const [r, p] of acl) {
    if (r === OWNER) continue;
    if (p && p.execute === false) continue;
    out.push(r);
  }
  return out.sort();
}

/**
 * @param {...(FunctionRecord | undefined)} fns
 * @returns {boolean}
 */
function isTriggerFn(...fns) {
  for (const f of fns) {
    if (f && f.returns && TRIGGER_RETURNS.has(String(f.returns).toLowerCase())) return true;
  }
  return false;
}

/**
 * Who in this set of functions calls the function of the given name from a
 * SQL body. Matching is by name plus parenthesis — we do not distinguish
 * overloads, because for "does anyone call it at all" that is enough, and
 * a miss in that direction costs at most a milder finding instead of a sharp one.
 */
/**
 * @param {Map<string, FunctionRecord>} functions
 * @returns {Map<string, FunctionRecord[]>}
 */
function buildCallers(functions) {
  /** @type {Map<string, FunctionRecord[]>} */
  const byName = new Map();
  for (const f of functions.values()) {
    const named = byName.get(f.name);
    if (named) named.push(f);
    else byName.set(f.name, [f]);
  }

  /** @type {Map<string, FunctionRecord[]>} */
  const callers = new Map(); // name -> [{text, securityDefiner, owner}]
  for (const caller of functions.values()) {
    if (!caller.body) continue;
    for (const name of byName.keys()) {
      if (name === caller.name) continue;
      // The call may be schema-qualified (public.f()) or bare (f()).
      // We allow any qualifier — we do not distinguish schemas, because for
      // the question "does anyone call it from SQL at all" that is enough.
      const re = new RegExp(
        '(^|[^A-Za-z0-9_.])([A-Za-z_][A-Za-z0-9_]*\\s*\\.\\s*)?' + escapeRe(name) + '\\s*\\(',
        'i'
      );
      if (!re.test(caller.body)) continue;
      const list = callers.get(name);
      if (list) list.push(caller);
      else callers.set(name, [caller]);
    }
  }
  return callers;
}

/**
 * @param {unknown} s
 * @returns {string}
 */
function escapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, (c) => '\\' + c);
}

/**
 * The role that most likely should receive EXECUTE. We do not guess from
 * thin air: we look at neighbors. First at functions created in the same
 * migration file, then at the whole set. This is exactly how the bug is
 * recognized by hand — "the sibling from the same family has the full set;
 * this one is missing the other half of the pair".
 */
/**
 * @param {FunctionRecord} fn
 * @param {Map<string, FunctionRecord>} functions
 */
function suggestRole(fn, functions) {
  /**
   * @param {(other: FunctionRecord) => boolean} pred
   */
  const tally = (pred) => {
    /** @type {Map<string, number>} */
    const counts = new Map();
    for (const other of functions.values()) {
      if (other.key === fn.key) continue;
      if (!pred(other)) continue;
      for (const r of nonOwnerRoles(other.acl)) {
        if (r === 'public') continue;
        counts.set(r, (counts.get(r) || 0) + 1);
      }
    }
    let best = null;
    for (const [r, n] of counts) if (!best || n > best.n) best = { role: r, n };
    return best;
  };

  if (fn.createdIn) {
    const same = tally((o) => o.createdIn === fn.createdIn);
    if (same) return { role: same.role, why: 'inna funkcja z tego samego pliku migracji' };
  }
  const any = tally(() => true);
  if (any) return { role: any.role, why: 'najczestsza rola w tym zestawie migracji' };
  return null;
}

/**
 * @param {Map<string, FunctionRecord>} expected
 * @param {Map<string, FunctionRecord>} actual
 * @param {{ allow?: string[] }} [opts]
 */
function checkOwnerOnly(expected, actual, opts = {}) {
  const allow = new Set((opts.allow || []).map((s) => s.toLowerCase()));
  // WHAT THE EXCEPTION LIST SET ASIDE. Without this, a removed item stopped
  // existing and the `explained` field had nothing to count it from — see
  // withSetAside in src/summary.js.
  /** @type {import('./types').CompareItem[]} */
  const setAside = [];
  const callersInMigrations = buildCallers(expected);
  const callersInDb = buildCallers(actual);

  /** @type {import('./types').CompareItem[]} */
  const findings = [];
  const keys = new Set([...expected.keys(), ...actual.keys()]);

  for (const key of [...keys].sort()) {
    const e = expected.get(key);
    const a = actual.get(key);
    const ref = a || e;
    if (!ref) continue;

    const deadInMigrations = !!e && nonOwnerRoles(e.acl).length === 0;
    const deadInDb = !!a && nonOwnerRoles(a.acl).length === 0;
    if (!deadInMigrations && !deadInDb) continue;

    if (isTriggerFn(e, a)) continue;
    if (allowed(allow, ref)) {
      setAside.push({ key, text: ref.text, why: '--allow-owner-only' });
      continue;
    }

    const callers = dedupe([
      ...(callersInMigrations.get(ref.name) || []),
      ...(callersInDb.get(ref.name) || []),
    ]);
    // A SECURITY DEFINER caller of the same owner excuses missing grants.
    const definerCallers = callers.filter((c) => c.securityDefiner === true);

    findings.push({
      key,
      text: ref.text,
      owner: a ? a.owner : null,
      inMigrations: deadInMigrations,
      inDb: deadInDb,
      where: deadInMigrations && deadInDb ? 'w obu'
        : deadInMigrations ? 'w migracjach' : 'w bazie',
      declaredIn: e ? e.createdIn : null,
      declaredLine: e ? (e.createdLine || 1) : 1,
      touched: e ? e.touched : [],
      callers: callers.map((c) => c.text),
      excusedByDefinerCaller: definerCallers.length > 0,
      suggestion: e ? suggestRole(e, expected) : null,
    });
  }

  // Worst case first: dead on both sides and nobody calls it from SQL.
  /** @param {import('./types').CompareItem} f */
  const rank = (f) => (f.excusedByDefinerCaller ? 2 : 0) + (f.where === 'w obu' ? 0 : 1);
  findings.sort((x, y) => rank(x) - rank(y) || (x.key < y.key ? -1 : 1));
  return withSetAside(findings, setAside);
}

/**
 * @param {Set<string>} allow
 * @param {FunctionRecord} fn
 * @returns {boolean}
 */
function allowed(allow, fn) {
  return allow.has(fn.key.toLowerCase())
    || allow.has((fn.schema + '.' + fn.name).toLowerCase())
    || allow.has(fn.name.toLowerCase());
}

/**
 * @param {FunctionRecord[]} list
 * @returns {FunctionRecord[]}
 */
function dedupe(list) {
  const seen = new Set();
  /** @type {FunctionRecord[]} */
  const out = [];
  for (const x of list) {
    if (seen.has(x.key)) continue;
    seen.add(x.key);
    out.push(x);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Intent check for tables: RLS enabled, zero policies
// ---------------------------------------------------------------------------
//
// This is the same shape of bug as with functions, one floor up. Enabling
// RLS with no policy is NOT a syntax error or drift — it is a state in
// which the table stops being visible to every role subject to RLS.
// Only roles with BYPASSRLS remain (on Supabase: service_role) and the
// owner, if FORCE is not set.
//
// AND NOW THE MOST IMPORTANT THING: these two cases look identical —
//
//   a) a table INTENTIONALLY for service_role only, e.g. an event queue
//      that only an edge function reaches;
//   b) someone enabled RLS and forgot to add a policy.
//
// No database query distinguishes them, because the difference sits in
// intent, not in the catalog. So the only honest solution is an exception
// list: tables from (a) are written once into the config and stop speaking
// up, and every new table in this state reports itself. Silence then means
// "checked and intended", not "I cannot check".

/**
 * @param {Map<string, TableRecord>} expectedTables
 * @param {Map<string, TableRecord>} actualTables
 * @param {Map<string, PolicyRecord>} expectedPolicies
 * @param {Map<string, PolicyRecord>} actualPolicies
 * @param {{ allow?: string[] }} [opts]
 */
function checkRlsWithoutPolicy(expectedTables, actualTables, expectedPolicies, actualPolicies, opts = {}) {
  const allow = new Set((opts.allow || []).map((s) => s.toLowerCase()));
  /** @type {import('./types').CompareItem[]} */
  const setAside = [];                                 // same as above

  /**
   * @param {Map<string, PolicyRecord>} policies
   */
  const countBy = (policies) => {
    /** @type {Map<string, number>} */
    const n = new Map();
    for (const p of policies.values()) {
      const k = p.schema + '.' + p.table;
      n.set(k, (n.get(k) || 0) + 1);
    }
    return n;
  };
  const inMig = countBy(expectedPolicies);
  const inDb = countBy(actualPolicies);

  /** @type {import('./types').CompareItem[]} */
  const findings = [];
  for (const key of [...new Set([...expectedTables.keys(), ...actualTables.keys()])].sort()) {
    const e = expectedTables.get(key);
    const a = actualTables.get(key);

    const migCount = inMig.get(key) || 0;
    const dbCount = inDb.get(key) || 0;
    const bareInMigrations = !!e && e.rls === true && !(migCount > 0);
    const bareInDb = !!a && a.rls === true && !(dbCount > 0);
    if (!bareInMigrations && !bareInDb) continue;

    const dot = key.indexOf('.');
    const short = dot === -1 ? key : key.slice(dot + 1);
    if (allow.has(key.toLowerCase()) || allow.has(short.toLowerCase())) {
      setAside.push({ key, text: key, why: '--allow-no-policy' });
      continue;
    }

    findings.push({
      key,
      text: key,
      inMigrations: bareInMigrations,
      inDb: bareInDb,
      where: bareInMigrations && bareInDb ? 'w obu'
        : bareInMigrations ? 'w migracjach' : 'w bazie',
      force: a ? a.force : (e ? e.force : false),
      owner: a ? a.owner : null,
      declaredIn: e ? e.createdIn : null,
      declaredLine: e ? (e.createdLine || 1) : 1,
    });
  }
  return withSetAside(findings, setAside);
}

module.exports = {
  checkOwnerOnly, checkRlsWithoutPolicy, nonOwnerRoles, buildCallers, suggestRole,
};
