'use strict';

// ---------------------------------------------------------------------------
// Comparison in three categories
// ---------------------------------------------------------------------------
//
//   1. in the migration, missing from the database   — the migration was not deployed
//   2. in the database, missing from the migration   — someone changed the database by hand
//   3. in both, but different                        — this is where the real bugs sit
//
// The third category is the most important and the least visible. The first
// and second jump out at the next environment rebuild. The third can live
// for months: the code works, the tests pass, and one role has one privilege
// too few or too many.
//
// OWNER. We do not compare the owner entry. Postgres writes it into the ACL
// automatically when the function is created, and no migration grants it
// explicitly — comparing it would report drift on every function and drown
// the signal. Exception: if a migration explicitly grants a privilege to the
// role that is the owner, we compare, because then there is something to compare.

const { OWNER } = require('./expected');

/** @typedef {import('./types').FunctionRecord} FunctionRecord */
/** @typedef {import('./types').TableRecord} TableRecord */
/** @typedef {import('./types').PolicyRecord} PolicyRecord */
/** @typedef {import('./types').TriggerRecord} TriggerRecord */
/** @typedef {import('./types').EventTriggerRecord} EventTriggerRecord */
/** @typedef {import('./types').AclPriv} AclPriv */

/**
 * @param {Map<string, FunctionRecord>} expected
 * @param {Map<string, FunctionRecord>} actual
 * @param {{ ignoreRoles?: string[] }} [opts]
 */
function compare(expected, actual, opts = {}) {
  const ignoreRoles = new Set(opts.ignoreRoles || []);

  /** @type {import("./types").CompareItem[]} */
  const onlyInMigrations = [];
  /** @type {import("./types").CompareItem[]} */
  const onlyInDb = [];
  /** @type {import("./types").CompareItem[]} */
  const different = [];

  const keys = new Set([...expected.keys(), ...actual.keys()]);

  for (const key of [...keys].sort()) {
    const e = expected.get(key);
    const a = actual.get(key);

    if (e && !a) {
      onlyInMigrations.push({
        key, text: e.text,
        declaredIn: e.createdIn,
        declaredLine: e.createdLine || 1,
        declared: e.declared,
        roles: rolesOf(e.acl, ignoreRoles),
      });
      continue;
    }
    if (!e && a) {
      onlyInDb.push({
        key, text: a.text,
        owner: a.owner,
        securityDefiner: a.securityDefiner,
        roles: rolesOf(a.acl, ignoreRoles),
      });
      continue;
    }

    if (!e || !a) continue;

    const roleDiffs = diffAcl(e, a, ignoreRoles);
    const attrDiffs = diffAttrs(e, a);
    if (roleDiffs.length || attrDiffs.length) {
      different.push({
        key, text: a.text,
        owner: a.owner,
        declaredIn: e.createdIn,
        declaredLine: e.createdLine || 1,
        touched: e.touched,
        roles: roleDiffs,
        attrs: attrDiffs,
      });
    }
  }

  return { onlyInMigrations, onlyInDb, different };
}

/**
 * @param {Map<string, AclPriv>} acl
 * @param {Set<string>} ignoreRoles
 * @returns {string[]}
 */
function rolesOf(acl, ignoreRoles) {
  return [...acl.keys()]
    .filter((r) => r !== OWNER && !ignoreRoles.has(r))
    .sort();
}

/**
 * @param {FunctionRecord} e
 * @param {FunctionRecord} a
 * @param {Set<string>} ignoreRoles
 */
function diffAcl(e, a, ignoreRoles) {
  // Skip the owner, unless the migration grants them a privilege by name.
  const ownerNamedInMigration = a.owner != null && e.acl.has(a.owner);

  /** @type {Map<string, AclPriv>} */
  const expRoles = new Map();
  for (const [r, p] of e.acl) {
    if (r === OWNER) continue;
    if (ignoreRoles.has(r)) continue;
    if (a.owner && r === a.owner && !ownerNamedInMigration) continue;
    expRoles.set(r, p);
  }

  /** @type {Map<string, AclPriv>} */
  const actRoles = new Map();
  for (const [r, p] of a.acl) {
    if (r === OWNER) {
      if (ownerNamedInMigration && a.owner) actRoles.set(a.owner, p);
      continue;
    }
    if (ignoreRoles.has(r)) continue;
    if (!p.execute) continue; // an entry without EXECUTE is out of scope
    actRoles.set(r, p);
  }

  /** @type {{ role: string, kind: string, inMigrations?: boolean, inDb?: boolean }[]} */
  const out = [];
  for (const r of new Set([...expRoles.keys(), ...actRoles.keys()])) {
    const expPriv = expRoles.get(r);
    const actPriv = actRoles.get(r);
    const inMig = !!(expPriv && expPriv.execute);
    const inDb = actRoles.has(r);
    if (inMig && !inDb) {
      out.push({ role: r, kind: 'brak-w-bazie' });
    } else if (!inMig && inDb) {
      out.push({ role: r, kind: 'brak-w-migracji' });
    } else if (inMig && inDb) {
      const go1 = !!(expPriv && expPriv.grantOption);
      const go2 = !!(actPriv && actPriv.grantOption);
      if (go1 !== go2) {
        out.push({ role: r, kind: 'inna-opcja-nadawania', inMigrations: go1, inDb: go2 });
      }
    }
  }
  out.sort((x, y) => (x.role < y.role ? -1 : x.role > y.role ? 1 : 0));
  return out;
}

/**
 * Function properties other than the privilege list. We compare them ONLY
 * when we actually saw CREATE in the migrations — if the catalog contains
 * only a grant on a function created elsewhere, we do not know what the
 * migration says about it, and pretending we do would produce false findings.
 */
/**
 * @param {FunctionRecord} e
 * @param {FunctionRecord} a
 */
function diffAttrs(e, a) {
  /** @type {{ what: string, inMigrations: string, inDb: string }[]} */
  const out = [];
  if (!e.declared) return out;

  if (e.securityDefiner !== undefined && e.securityDefiner !== a.securityDefiner) {
    out.push({
      what: 'SECURITY DEFINER',
      inMigrations: e.securityDefiner ? 'definer' : 'invoker',
      inDb: a.securityDefiner ? 'definer' : 'invoker',
    });
  }

  const ep = e.searchPath ? e.searchPath.join(', ') : null;
  const ap = a.searchPath ? a.searchPath.join(', ') : null;
  if (ep !== ap) {
    out.push({
      what: 'search_path',
      inMigrations: ep === null ? '(nie ustawiony)' : (ep || "''"),
      inDb: ap === null ? '(nie ustawiony)' : (ap || "''"),
    });
  }
  return out;
}

/**
 * @param {{ onlyInMigrations: unknown[], onlyInDb: unknown[], different: unknown[] } | null | undefined} result
 * @returns {number}
 */
function total(result) {
  if (!result) return 0;
  return result.onlyInMigrations.length + result.onlyInDb.length + result.different.length;
}

// --- tables: RLS and FORCE --------------------------------------------------
//
// The same three categories, but we compare two flags instead of a role list.
// A difference in RLS is more serious than in FORCE, and we describe it that
// way: RLS off means "anyone with SELECT sees every row", and missing FORCE
// means "policies do not apply to the table owner".

/**
 * @param {Map<string, TableRecord>} expected
 * @param {Map<string, TableRecord>} actual
 */
function compareTables(expected, actual) {
  /** @type {import("./types").CompareItem[]} */
  const onlyInMigrations = [];
  /** @type {import("./types").CompareItem[]} */
  const onlyInDb = [];
  /** @type {import("./types").CompareItem[]} */
  const different = [];

  for (const key of [...new Set([...expected.keys(), ...actual.keys()])].sort()) {
    const e = expected.get(key);
    const a = actual.get(key);

    if (e && !a) {
      onlyInMigrations.push({
        key, text: key, declaredIn: e.createdIn, declaredLine: e.createdLine || 1,
        declared: e.declared, rls: e.rls, force: e.force,
      });
      continue;
    }
    if (!e && a) {
      onlyInDb.push({ key, text: key, owner: a.owner, rls: a.rls, force: a.force, partitioned: a.partitioned });
      continue;
    }

    if (!e || !a) continue;

    /** @type {{ flag: string, inMigrations: boolean, inDb: boolean }[]} */
    const flags = [];
    if (e.rls !== a.rls) flags.push({ flag: 'rls', inMigrations: e.rls, inDb: a.rls });
    if (e.force !== a.force) flags.push({ flag: 'force', inMigrations: e.force, inDb: a.force });
    if (flags.length) {
      different.push({
        key, text: key, owner: a.owner, declaredIn: e.createdIn,
        declaredLine: e.createdLine || 1, touched: e.touched, flags,
      });
    }
  }

  return { onlyInMigrations, onlyInDb, different };
}

// --- policies ---------------------------------------------------------------
//
// We compare strictly what Postgres does not rewrite: the command, the kind
// (permissive/restrictive), the role list, and the mere PRESENCE or absence
// of USING and WITH CHECK. Expression bodies are compared after normalization
// and marked separately — see src/expr.js for why.

/**
 * @param {Map<string, PolicyRecord>} expected
 * @param {Map<string, PolicyRecord>} actual
 * @param {{ compareExpr?: boolean }} [opts]
 */
function comparePolicies(expected, actual, opts = {}) {
  const compareExpr = opts.compareExpr !== false;

  /** @type {import("./types").CompareItem[]} */
  const onlyInMigrations = [];
  /** @type {import("./types").CompareItem[]} */
  const onlyInDb = [];
  /** @type {import("./types").CompareItem[]} */
  const different = [];

  for (const key of [...new Set([...expected.keys(), ...actual.keys()])].sort()) {
    const e = expected.get(key);
    const a = actual.get(key);

    if (e && !a) {
      onlyInMigrations.push({
        key, text: describePolicy(e), table: e.schema + '.' + e.table,
        declaredIn: e.createdIn, cmd: e.cmd, roles: e.roles, def: e,
      });
      continue;
    }
    if (!e && a) {
      onlyInDb.push({
        key, text: describePolicy(a), table: a.schema + '.' + a.table,
        cmd: a.cmd, roles: a.roles, permissive: a.permissive,
      });
      continue;
    }

    if (!e || !a) continue;

    /** @type {{ what: string, inMigrations: unknown, inDb: unknown, soft: boolean }[]} */
    const diffs = [];
    if (e.cmd !== a.cmd) diffs.push({ what: 'polecenie', inMigrations: e.cmd, inDb: a.cmd, soft: false });
    if (e.permissive !== a.permissive) {
      diffs.push({
        what: 'rodzaj',
        inMigrations: e.permissive ? 'permissive' : 'restrictive',
        inDb: a.permissive ? 'permissive' : 'restrictive',
        soft: false,
      });
    }
    const er = [...e.roles].sort().join(', ');
    const ar = [...a.roles].sort().join(', ');
    if (er !== ar) diffs.push({ what: 'role', inMigrations: er, inDb: ar, soft: false });

    /** @type {['USING' | 'WITH CHECK', 'using' | 'check'][]} */
    const clauses = [['USING', 'using'], ['WITH CHECK', 'check']];
    for (const [clause, key] of clauses) {
      const eVal = key === 'using' ? e.using : e.check;
      const aVal = key === 'using' ? a.using : a.check;
      const eRaw = key === 'using' ? e.usingRaw : e.checkRaw;
      const aRaw = key === 'using' ? a.usingRaw : a.checkRaw;
      const eHas = eVal !== null;
      const aHas = aVal !== null;
      if (eHas !== aHas) {
        diffs.push({
          what: clause, inMigrations: eHas ? 'jest' : 'brak', inDb: aHas ? 'jest' : 'brak', soft: false,
        });
      } else if (eHas && aHas && compareExpr && eVal !== aVal) {
        diffs.push({
          what: clause + ' — tresc',
          inMigrations: eRaw || eVal,
          inDb: aRaw || aVal,
          soft: true,
        });
      }
    }

    if (diffs.length) {
      different.push({
        key, text: describePolicy(a), table: a.schema + '.' + a.table,
        declaredIn: e.createdIn, diffs, def: e,
      });
    }
  }

  return { onlyInMigrations, onlyInDb, different };
}

/**
 * @param {PolicyRecord} p
 * @returns {string}
 */
function describePolicy(p) {
  return p.schema + '.' + p.table + ' :: "' + p.name + '"';
}

// --- triggers ---------------------------------------------------------------
//
// A trigger function is not the same thing as a trigger. The function can
// exist on both sides with identical privileges while the ATTACHMENT exists
// in only one environment — and then it does not fire anywhere else. That is
// why this is a separate check, not a detail of the function check.
//
// `allow` moves an item from the drift list onto a separate list "outside
// migrations, deliberately". It does NOT silence it: an event trigger created
// by hand because it needs a superuser must stay visible in every report —
// otherwise in six months nobody will remember that a fresh environment does
// not get it.

/**
 * @param {Map<string, TriggerRecord>} expected
 * @param {Map<string, TriggerRecord>} actual
 * @param {{ allow?: string[], compareExpr?: boolean }} [opts]
 */
function compareTriggers(expected, actual, opts = {}) {
  const allow = new Set((opts.allow || []).map((s) => s.toLowerCase()));
  const compareExpr = opts.compareExpr !== false;

  /** @type {import("./types").CompareItem[]} */
  const onlyInMigrations = [];
  /** @type {import("./types").CompareItem[]} */
  const onlyInDb = [];
  /** @type {import("./types").CompareItem[]} */
  const different = [];
  /** @type {import("./types").CompareItem[]} */
  const manual = [];

  /** @param {TriggerRecord} t */
  const allowed = (t) => allow.has(t.key.toLowerCase()) || allow.has(t.name.toLowerCase());

  for (const key of [...new Set([...expected.keys(), ...actual.keys()])].sort()) {
    const e = expected.get(key);
    const a = actual.get(key);

    if (e && !a) {
      onlyInMigrations.push({ key, text: describeTrigger(e), declaredIn: e.createdIn, def: e });
      continue;
    }
    if (!e && a) {
      const row = { key, text: describeTrigger(a), def: a, kind: 'tabelowy' };
      if (allowed(a)) manual.push(row); else onlyInDb.push(row);
      continue;
    }

    if (!e || !a) continue;

    /** @type {{ what: string, inMigrations: unknown, inDb: unknown, soft: boolean }[]} */
    const diffs = [];
    if (e.fn !== a.fn) diffs.push({ what: 'funkcja', inMigrations: e.fn, inDb: a.fn, soft: false });
    if (e.timing !== a.timing) diffs.push({ what: 'moment', inMigrations: e.timing, inDb: a.timing, soft: false });
    if (e.level !== a.level) diffs.push({ what: 'poziom', inMigrations: e.level, inDb: a.level, soft: false });
    /** @param {TriggerRecord} x */
    const ev = (x) => [...x.events].sort().join(', ');
    if (ev(e) !== ev(a)) diffs.push({ what: 'zdarzenia', inMigrations: ev(e), inDb: ev(a), soft: false });
    /** @param {TriggerRecord} x */
    const uc = (x) => [...x.updateColumns].sort().join(', ') || '(wszystkie)';
    if (uc(e) !== uc(a)) diffs.push({ what: 'UPDATE OF', inMigrations: uc(e), inDb: uc(a), soft: false });
    if (e.enabled !== a.enabled) {
      diffs.push({
        what: 'stan', inMigrations: enabledText(e.enabled), inDb: enabledText(a.enabled), soft: false,
      });
    }
    if ((e.when !== null) !== (a.when !== null)) {
      diffs.push({
        what: 'WHEN', inMigrations: e.when === null ? 'brak' : 'jest',
        inDb: a.when === null ? 'brak' : 'jest', soft: false,
      });
    } else if (e.when !== null && compareExpr && e.when !== a.when) {
      diffs.push({
        what: 'WHEN — tresc', inMigrations: e.whenRaw || e.when, inDb: a.whenRaw || a.when, soft: true,
      });
    }

    if (diffs.length) {
      different.push({ key, text: describeTrigger(a), declaredIn: e.createdIn, diffs, def: e });
    }
  }

  return { onlyInMigrations, onlyInDb, different, manual };
}

/**
 * @param {Map<string, EventTriggerRecord>} expected
 * @param {Map<string, EventTriggerRecord>} actual
 * @param {{ allow?: string[] }} [opts]
 */
function compareEventTriggers(expected, actual, opts = {}) {
  const allow = new Set((opts.allow || []).map((s) => s.toLowerCase()));
  /** @type {import("./types").CompareItem[]} */
  const onlyInMigrations = [];
  /** @type {import("./types").CompareItem[]} */
  const onlyInDb = [];
  /** @type {import("./types").CompareItem[]} */
  const different = [];
  /** @type {import("./types").CompareItem[]} */
  const manual = [];

  for (const key of [...new Set([...expected.keys(), ...actual.keys()])].sort()) {
    const e = expected.get(key);
    const a = actual.get(key);

    if (e && !a) {
      onlyInMigrations.push({ key, text: describeEventTrigger(e), declaredIn: e.createdIn, def: e });
      continue;
    }
    if (!e && a) {
      const row = { key, text: describeEventTrigger(a), def: a, kind: 'zdarzeniowy' };
      if (allow.has(a.name.toLowerCase())) manual.push(row); else onlyInDb.push(row);
      continue;
    }

    if (!e || !a) continue;

    /** @type {{ what: string, inMigrations: unknown, inDb: unknown, soft: boolean }[]} */
    const diffs = [];
    if (e.fn !== a.fn) diffs.push({ what: 'funkcja', inMigrations: e.fn, inDb: a.fn, soft: false });
    if (e.event !== a.event) diffs.push({ what: 'zdarzenie', inMigrations: e.event, inDb: a.event, soft: false });
    /** @param {EventTriggerRecord} x */
    const tg = (x) => x.tags.join(', ') || '(wszystkie)';
    if (tg(e) !== tg(a)) diffs.push({ what: 'TAG', inMigrations: tg(e), inDb: tg(a), soft: false });
    if (e.enabled !== a.enabled) {
      diffs.push({
        what: 'stan', inMigrations: enabledText(e.enabled), inDb: enabledText(a.enabled), soft: false,
      });
    }
    if (diffs.length) {
      different.push({ key, text: describeEventTrigger(a), declaredIn: e.createdIn, diffs, def: e });
    }
  }

  return { onlyInMigrations, onlyInDb, different, manual };
}

/**
 * @param {string} code
 * @returns {string}
 */
function enabledText(code) {
  /** @type {Record<string, string>} */
  const labels = { O: 'wlaczony', D: 'WYLACZONY', R: 'tylko replika', A: 'zawsze' };
  return labels[code] || String(code);
}

/**
 * @param {TriggerRecord} t
 * @returns {string}
 */
function describeTrigger(t) {
  return t.schema + '.' + t.table + ' :: ' + t.name;
}

/**
 * @param {EventTriggerRecord} t
 * @returns {string}
 */
function describeEventTrigger(t) {
  return 'event trigger ' + t.name;
}

module.exports = {
  compare, compareTables, comparePolicies, compareTriggers, compareEventTriggers,
  enabledText, total,
};
