'use strict';

// ---------------------------------------------------------------------------
// Grants on tables and columns
// ---------------------------------------------------------------------------
//
// Three things distinguish this from function grants, and each of them, if
// skipped, produces findings that do not exist.
//
// 1. THE BASELINE IS NOT EMPTY. CREATE FUNCTION grants EXECUTE to role
//    `public`; CREATE TABLE grants nothing — but on Supabase ALTER DEFAULT
//    PRIVILEGES is in effect, set outside migrations. A new table therefore
//    receives grants that the migrations directory does not mention at all.
//    This baseline cannot be guessed from the files: we read it from
//    pg_default_acl and start the replay from it.
//
//    (In the project this tool was built for, the baseline for tables created
//    by `postgres` in the public schema is anon=Dxtm, authenticated=Dxtm,
//    service_role=Dxtm — that is TRUNCATE/REFERENCES/TRIGGER/MAINTAIN, with
//    no SELECT and no write. Someone narrowed the stock Supabase setting,
//    and that only becomes visible here.)
//
// 2. COLUMN GRANTS are in pg_attribute.attacl, not in pg_class.relacl.
//    `grant select (a, b) on table t to anon` leaves relacl WITHOUT anon.
//
// 3. A TABLE-LEVEL REVOKE ALSO REMOVES COLUMN GRANTS. That is what the
//    Postgres documentation says, and that is how we replay it — otherwise
//    `revoke all ... from anon` in one migration and `grant select (columns)
//    ... to anon` in the next would produce a result that depends on order
//    in the wrong way.

const { defaultAclKey } = require('./introspect');

/** @typedef {import('./types').TableRecord} TableRecord */
/** @typedef {import('./types').TableGrantOp} TableGrantOp */

const ALL_PRIVS_BASE = ['select', 'insert', 'update', 'delete', 'truncate', 'references', 'trigger'];

/**
 * @param {number} serverVersion
 * @returns {string[]}
 */
function allPrivsFor(serverVersion) {
  // MAINTAIN arrived in Postgres 17. On an older server ALL does not include
  // it, and counting it would create drift on every `grant all`.
  return serverVersion >= 170000
    ? ALL_PRIVS_BASE.concat(['maintain'])
    : ALL_PRIVS_BASE.slice();
}

/**
 * @param {Map<string, Set<string>>} acl
 * @returns {Map<string, Set<string>>}
 */
function cloneAcl(acl) {
  /** @type {Map<string, Set<string>>} */
  const out = new Map();
  for (const [role, privs] of acl) out.set(role, new Set(privs));
  return out;
}

/**
 * Replays operations from the migrations onto the baseline from the database.
 * @returns {{table: Map<string,Set<string>>, columns: Map<string, Map<string,Set<string>>>}}
 */
/**
 * @param {TableGrantOp[] | undefined} ops
 * @param {Map<string, Set<string>> | undefined} baseline
 * @param {number} serverVersion
 */
function replay(ops, baseline, serverVersion) {
  const table = cloneAcl(baseline || new Map());
  /** @type {Map<string, Map<string, Set<string>>>} */
  const columns = new Map(); // column -> Map<role, Set<priv>>
  const ALL = allPrivsFor(serverVersion);

  for (const op of ops || []) {
    const privs = op.all ? ALL : op.privs;

    for (const role of op.roles) {
      if (op.op === 'grant') {
        if (privs.length) {
          if (!table.has(role)) table.set(role, new Set());
          const rolePrivs = table.get(role);
          if (rolePrivs) for (const p of privs) rolePrivs.add(p);
        }
        for (const cp of op.columnPrivs || []) {
          for (const col of cp.columns || []) {
            if (!columns.has(col)) columns.set(col, new Map());
            const perCol = columns.get(col);
            if (!perCol) continue;
            if (!perCol.has(role)) perCol.set(role, new Set());
            const colPrivs = perCol.get(role);
            if (colPrivs) colPrivs.add(cp.name);
          }
        }
      } else {
        if (op.all) {
          table.delete(role);
          // A table-level REVOKE also removes column grants.
          for (const perCol of columns.values()) perCol.delete(role);
        } else {
          const cur = table.get(role);
          if (cur) {
            for (const p of privs) cur.delete(p);
            if (cur.size === 0) table.delete(role);
          }
          for (const p of privs) {
            for (const perCol of columns.values()) {
              const s = perCol.get(role);
              if (s) { s.delete(p); if (s.size === 0) perCol.delete(role); }
            }
          }
          for (const cp of op.columnPrivs || []) {
            for (const col of cp.columns || []) {
              const perCol = columns.get(col);
              const s = perCol && perCol.get(role);
              if (s && perCol) { s.delete(cp.name); if (s.size === 0) perCol.delete(role); }
            }
          }
        }
      }
    }
  }

  for (const [col, perCol] of [...columns]) if (perCol.size === 0) columns.delete(col);
  return { table, columns };
}

/**
 * @param {Set<string>} s
 * @returns {string}
 */
function setText(s) {
  return [...s].sort().join(', ') || '(nic)';
}

/**
 * @param {Set<string>} a
 * @param {Set<string>} b
 * @returns {boolean}
 */
function sameSet(a, b) {
  if (a.size !== b.size) return false;
  for (const x of a) if (!b.has(x)) return false;
  return true;
}

/**
 * @param {Map<string, TableRecord>} expectedTables
 * @param {Map<string, TableRecord>} actualTables
 * @param {Map<string, Map<string, Map<string, Set<string>>>>} actualColumns
 * @param {{ bySchemaOwner: Map<string, Map<string, Set<string>>>, serverVersion: number }} defaults
 * @param {{ ignoreRoles?: string[] }} [opts]
 */
function compareTableGrants(expectedTables, actualTables, actualColumns, defaults, opts = {}) {
  const ignoreRoles = new Set(opts.ignoreRoles || []);
  /** @type {import('./types').CompareItem[]} */
  const findings = [];

  for (const key of [...expectedTables.keys()].sort()) {
    const e = expectedTables.get(key);
    const a = actualTables.get(key);
    if (!e || !a) continue; // a missing table in the database is reported by a separate check

    const owner = a.owner || '';
    const baseline = defaults.bySchemaOwner.get(defaultAclKey(e.schema, owner))
      || defaults.bySchemaOwner.get(defaultAclKey(String(), owner))
      || new Map();
    const want = replay(e.ops, baseline, defaults.serverVersion);

    const roleDiffs = [];
    const actualAcl = a.acl || new Map();
    const roles = new Set([...want.table.keys(), ...actualAcl.keys()]);
    for (const role of [...roles].sort()) {
      if (role === '__owner__' || ignoreRoles.has(role)) continue;
      const w = want.table.get(role) || new Set();
      const g = actualAcl.get(role) || new Set();
      if (!sameSet(w, g)) {
        roleDiffs.push({ role, inMigrations: setText(w), inDb: setText(g) });
      }
    }

    const colDiffs = [];
    const gotCols = actualColumns.get(key) || new Map();
    const cols = new Set([...want.columns.keys(), ...gotCols.keys()]);
    for (const col of [...cols].sort()) {
      const wRoles = want.columns.get(col) || new Map();
      const gRoles = gotCols.get(col) || new Map();
      const cr = new Set([...wRoles.keys(), ...gRoles.keys()]);
      for (const role of [...cr].sort()) {
        if (role === '__owner__' || ignoreRoles.has(role)) continue;
        const w = wRoles.get(role) || new Set();
        const g = gRoles.get(role) || new Set();
        if (!sameSet(w, g)) {
          colDiffs.push({ column: col, role, inMigrations: setText(w), inDb: setText(g) });
        }
      }
    }

    if (roleDiffs.length || colDiffs.length) {
      findings.push({
        key, text: key, owner: a.owner || null,
        declaredIn: e.createdIn,
        roles: roleDiffs,
        columns: colDiffs,
        baseline: [...baseline].filter(([r]) => r !== '__owner__')
          .map(([r, p]) => r + '=' + setText(p)).sort(),
      });
    }
  }

  return findings;
}

module.exports = { compareTableGrants, replay, allPrivsFor, setText };
