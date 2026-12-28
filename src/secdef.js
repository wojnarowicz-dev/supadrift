'use strict';

// ---------------------------------------------------------------------------
// SECURITY DEFINER and search_path
// ---------------------------------------------------------------------------
//
// A SECURITY DEFINER function runs with the owner's privileges. That means
// every name not written with a schema qualifier is looked up through the
// search_path IN EFFECT AT CALL TIME — and the caller sets that path if the
// function does not pin it itself. The caller then puts their own schema
// in front of public, and their `quota_usage` or their `now()` runs with
// the function owner's privileges.
//
// Hence `set search_path = ...` in the definition. And hence the SECOND
// half of this rule, which is easy to forget:
//
//   PG_TEMP MUST BE ON THE LIST, AND IT MUST BE LAST.
//
// The temporary schema is searched FIRST for RELATION names unless it is
// listed explicitly. Any user can create a table of any name in their
// pg_temp. `set search_path = public` therefore protects nothing for
// tables: pg_temp still comes before public. Only writing `pg_temp` at
// the end of the list moves it to the end of the search order.
//
// This is exactly that difference:
//   set search_path = public              <- pg_temp is STILL first
//   set search_path = public, pg_temp     <- pg_temp last, as it should be
//
// Qualifying names in the body (public.quota_usage) closes this path
// separately and is good when present — but it does not excuse the setting,
// because one unqualified name added six months later is enough.
//
// WHAT WE DO NOT REPORT. SECURITY INVOKER functions. They run with the
// caller's privileges, so substitution gives an attacker nothing they did
// not already have.

const { withSetAside } = require('./summary');

/** @typedef {import('./types').FunctionRecord} FunctionRecord */

const HYGIENE = {
  BRAK: 'brak-search-path',
  BEZ_PG_TEMP: 'bez-pg_temp',
  PG_TEMP_NIE_OSTATNI: 'pg_temp-nie-na-koncu',
};

/** SET search_path = '' - the function resolves no unqualified name outside pg_catalog. */
/**
 * @param {string[] | null | undefined} searchPath
 * @returns {boolean}
 */
function isEmptyPath(searchPath) {
  return !!searchPath && searchPath.length === 1 && searchPath[0] === '';
}

/**
 * @param {string[] | null | undefined} searchPath
 * @returns {string | null}
 */
function classify(searchPath) {
  if (!searchPath || searchPath.length === 0) return HYGIENE.BRAK;
  if (isEmptyPath(searchPath)) return null;
  const idx = searchPath.indexOf('pg_temp');
  if (idx === -1) return HYGIENE.BEZ_PG_TEMP;
  if (idx !== searchPath.length - 1) return HYGIENE.PG_TEMP_NIE_OSTATNI;
  return null;
}

/**
 * @param {string[] | null | undefined} searchPath
 * @returns {string}
 */
function fmt(searchPath) {
  if (!searchPath || !searchPath.length) return '(nie ustawiony)';
  if (isEmptyPath(searchPath)) return "''";
  return searchPath.map((s) => (s === '' ? "''" : s)).join(', ');
}

/**
 * The fix is computed separately for each function, not taken from the
 * majority: a function that already has `search_path = pg_catalog` must not
 * be "fixed" to `public, pg_temp` — that would substitute a different schema
 * under its names. The majority is used only where there is nothing to fill in.
 */
/**
 * @param {string[] | null | undefined} searchPath
 * @param {{ values: string[], why: string } | null} majority
 */
function suggestFor(searchPath, majority) {
  // An empty path is already the strictest pin. Appending pg_temp would emit
  // `set search_path = , pg_temp` and widen a safe setting.
  if (isEmptyPath(searchPath)) {
    return { values: ["''"], why: 'pusta sciezka zostaje pusta' };
  }
  if (searchPath && searchPath.length) {
    // Drop empty entries, but keep a path that is only pg_temp. That path is
    // already accepted, and replacing it with public would change name lookup.
    const schemas = searchPath.filter((s) => s !== '');
    if (schemas.length) {
      const withoutTemp = schemas.filter((s) => s !== 'pg_temp');
      return { values: withoutTemp.concat(['pg_temp']), why: 'dopisane pg_temp na koncu istniejacej listy' };
    }
  }
  if (majority) return { values: majority.values, why: majority.why };
  return { values: ['public', 'pg_temp'], why: 'ustawienie zalecane w dokumentacji Postgresa' };
}

/** The most common valid search_path among the remaining SECURITY DEFINER functions. */
/**
 * @param {Map<string, FunctionRecord>} functions
 * @param {string} skipKey
 */
function majorityPattern(functions, skipKey) {
  /** @type {Map<string, number>} */
  const counts = new Map();
  for (const f of functions.values()) {
    if (f.key === skipKey) continue;
    if (!f.securityDefiner) continue;
    if (classify(f.searchPath) !== null) continue;
    // Pasting an empty path into another function breaks its unqualified names.
    if (isEmptyPath(f.searchPath)) continue;
    const k = (f.searchPath || []).join(', ');
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  let best = null;
  for (const [k, n] of counts) if (!best || n > best.n) best = { k, n };
  if (!best) return null;
  return {
    values: best.k.split(', '),
    why: best.n + ' ' + plural(best.n, 'inna funkcja', 'inne funkcje', 'innych funkcji')
      + ' SECURITY DEFINER w tym zestawie ma dokladnie takie ustawienie',
  };
}

/**
 * @param {number} n
 * @param {string} one
 * @param {string} few
 * @param {string} many
 * @returns {string}
 */
function plural(n, one, few, many) {
  if (n === 1) return one;
  const t = n % 10;
  const h = n % 100;
  if (t >= 2 && t <= 4 && !(h >= 12 && h <= 14)) return few;
  return many;
}

/**
 * @param {Map<string, FunctionRecord>} expected
 * @param {Map<string, FunctionRecord>} actual
 * @param {{ allow?: string[] }} [opts]
 */
function checkSecurityDefiner(expected, actual, opts = {}) {
  const allow = new Set((opts.allow || []).map((s) => s.toLowerCase()));
  /** @type {import('./types').CompareItem[]} */
  const findings = [];
  // WHAT THE EXCEPTION LIST SET ASIDE — see withSetAside in src/summary.js.
  /** @type {import('./types').CompareItem[]} */
  const setAside = [];

  for (const key of [...new Set([...expected.keys(), ...actual.keys()])].sort()) {
    const e = expected.get(key);
    const a = actual.get(key);
    const ref = a || e;
    if (!ref) continue;

    const secdefInMigrations = !!e && e.securityDefiner === true;
    const secdefInDb = !!a && a.securityDefiner === true;
    if (!secdefInMigrations && !secdefInDb) continue;

    const inMigrations = secdefInMigrations ? classify(e.searchPath) : null;
    const inDb = secdefInDb ? classify(a.searchPath) : null;
    if (inMigrations === null && inDb === null) continue;

    if (allow.has(ref.key.toLowerCase())
      || allow.has((ref.schema + '.' + ref.name).toLowerCase())
      || allow.has(ref.name.toLowerCase())) {
      setAside.push({ key, text: ref.text, why: '--allow-search-path' });
      continue;
    }

    const base = a && secdefInDb ? a.searchPath : (e ? e.searchPath : null);
    const suggestion = suggestFor(base, majorityPattern(expected, key) || majorityPattern(actual, key));

    findings.push({
      key,
      text: ref.text,
      kind: inDb || inMigrations,
      inMigrations,
      inDb,
      where: inMigrations && inDb ? 'w obu' : inMigrations ? 'w migracjach' : 'w bazie',
      searchPathInMigrations: e && secdefInMigrations ? fmt(e.searchPath) : null,
      searchPathInDb: a && secdefInDb ? fmt(a.searchPath) : null,
      declaredIn: e ? e.createdIn : null,
      declaredLine: e ? (e.createdLine || 1) : 1,
      suggestion,
    });
  }

  // A missing setting is worse than an incomplete one, so it goes first.
  /** @param {import('./types').CompareItem} f */
  const rank = (f) => (f.kind === HYGIENE.BRAK ? 0 : f.kind === HYGIENE.BEZ_PG_TEMP ? 1 : 2);
  findings.sort((x, y) => rank(x) - rank(y) || (x.key < y.key ? -1 : 1));
  return withSetAside(findings, setAside);
}

module.exports = { checkSecurityDefiner, classify, suggestFor, majorityPattern, HYGIENE, fmt };
