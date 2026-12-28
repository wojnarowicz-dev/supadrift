'use strict';

const path = require('path');
const crypto = require('crypto');
const { buildExpected } = require('./expected');
const { classify, HYGIENE } = require('./secdef');
const { replay } = require('./tablegrants');
const { resolveSqlMigrationsDir } = require('./migrations-dir');
const { RLS_META, enrichRules, sarifReportingDescriptor } = require('./rule-meta');

const SARIF_SCHEMA = 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json';
const INFO_URI = 'https://github.com/wojnarowicz-dev/supadrift';

/** @typedef {import('./types').RuleDef} RuleDef */
/** @typedef {import('./types').TableRecord} TableRecord */
/** @typedef {import('./types').PolicyRecord} PolicyRecord */
/** @typedef {import('./types').FunctionRecord} FunctionRecord */
/** @typedef {import('./types').Finding} Finding */

/** @type {RuleDef[]} */
const RLS_RULES = [
  {
    id: 'supadrift/rls-not-enabled',
    name: 'RlsNotEnabled',
    defaultLevel: 'error',
    short: 'Table created without enabling Row Level Security (RLS).',
    full: 'PostgreSQL creates tables with Row Level Security disabled by default. On Supabase, '
      + 'tables in exposed schemas such as public without ALTER TABLE ... ENABLE ROW LEVEL SECURITY '
      + 'can be read or modified directly through PostgREST.',
  },
  {
    id: 'supadrift/rls-no-policies',
    name: 'RlsNoPolicies',
    defaultLevel: 'warning',
    short: 'Table has RLS enabled but defines zero RLS policies.',
    full: 'Enabling Row Level Security without defining any policies denies all access for '
      + 'non-bypass roles (anon and authenticated). This often indicates an incomplete migration '
      + 'or an unintended silent lockout. A table that enables RLS and revokes anon and '
      + 'authenticated with no remaining grants to public, anon, or authenticated is treated as '
      + 'an intentional service_role-only table and is not reported.',
  },
  {
    id: 'supadrift/rls-permissive-write',
    name: 'RlsPermissiveWritePolicy',
    defaultLevel: 'error',
    short: 'Overly permissive RLS policy allows unrestricted writes (USING (true) or WITH CHECK (true)).',
    full: 'A permissive RLS policy on INSERT, UPDATE, DELETE, or ALL with an always-true predicate '
      + '(USING (true) or WITH CHECK (true)) for public, anon, or authenticated allows any caller '
      + 'in that role to mutate rows without ownership or authorization checks. A pure INSERT '
      + 'WITH CHECK (true) policy with no wide-open SELECT, UPDATE, DELETE, or ALL policy on the '
      + 'same table is reported as a warning.',
  },
  {
    id: 'supadrift/security-definer-missing-search-path',
    name: 'SecurityDefinerMissingSearchPath',
    defaultLevel: 'error',
    short: 'SECURITY DEFINER function is missing an explicit SET search_path.',
    full: 'A SECURITY DEFINER function runs with the privileges of its owner. Without an explicit '
      + "SET search_path clause, a caller can hijack unqualified object resolution and escalate "
      + "privileges. SET search_path = '' is accepted. An explicit SET search_path = public "
      + '(or another schema list) that omits pg_temp is reported as a warning.',
  },
];

const ENRICHED_RLS_RULES = enrichRules(RLS_RULES, RLS_META);
/** @type {Map<string, RuleDef>} */
const RLS_RULE_MAP = new Map(ENRICHED_RLS_RULES.map((r) => [r.id, r]));
const WRITE_COMMANDS = new Set(['insert', 'update', 'delete', 'all']);
const EXPOSURE_COMMANDS = new Set(['select', 'update', 'delete', 'all']);
const EXPOSED_ROLES = new Set(['public', 'anon', 'authenticated']);
const INSERT_EXPOSURE_ROLES = new Set(['public', 'anon']);
const SERVICE_ROLE_LOCK_ROLES = ['public', 'anon', 'authenticated'];
const TENANT_COLUMNS = new Set([
  'user_id', 'owner_id', 'account_id', 'tenant_id', 'organization_id',
  'role', 'plan', 'subscription_status',
]);

/**
 * @param {unknown} expr
 * @returns {string}
 */
function stripSqlComments(expr) {
  return String(expr)
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\r\n]*/g, ' ');
}

/**
 * @param {unknown} expr
 * @returns {boolean}
 */
function isAlwaysTrueExpr(expr) {
  if (!expr) return false;
  let s = stripSqlComments(expr).trim().toLowerCase();
  // Strip balanced outer parentheses
  while (s.startsWith('(') && s.endsWith(')')) {
    let depth = 0;
    let wrapsWhole = true;
    for (let i = 0; i < s.length; i++) {
      if (s[i] === '(') depth++;
      else if (s[i] === ')') {
        depth--;
        if (depth === 0 && i < s.length - 1) {
          wrapsWhole = false;
          break;
        }
      }
    }
    if (!wrapsWhole) break;
    s = s.slice(1, -1).trim();
  }
  const normalized = s.replace(/\s+/g, ' ');
  if (normalized === 'not false') return true;
  const compact = s.replace(/\s+/g, '');
  return compact === 'true'
    || compact === '1=1'
    || compact === 'true=true'
    || compact === "'t'::boolean"
    || compact === "'t'::bool"
    || compact === "'true'::boolean"
    || compact === "'true'::bool"
    || compact === '1=1::int'
    || compact === '1=1::integer'
    || compact === '1::int=1'
    || compact === '1::int=1::int';
}

/**
 * @param {TableRecord} tbl
 * @param {string} kind
 */
function lastTouch(tbl, kind) {
  const hits = (tbl.touched || []).filter((t) => t.kind === kind);
  return hits.length ? hits[hits.length - 1] : null;
}

/**
 * @param {string[]} files
 * @param {{ file: string, line: number } | null} a
 * @param {{ file: string, line: number } | null} b
 */
function laterLocation(files, a, b) {
  if (!a) return b;
  if (!b) return a;
  const ai = files.indexOf(a.file);
  const bi = files.indexOf(b.file);
  if (ai !== bi) return ai > bi ? a : b;
  return (a.line || 0) >= (b.line || 0) ? a : b;
}

/**
 * @param {string[] | undefined} roles
 * @returns {string[]}
 */
function exposedRolesOf(roles) {
  const list = (roles && roles.length ? roles : ['public']).map((r) => String(r).toLowerCase());
  return list.filter((r) => EXPOSED_ROLES.has(r));
}

/**
 * Replay migration GRANT/REVOKE ops from an empty baseline and decide whether
 * the table is the canonical Supabase service_role-only pattern: RLS is on,
 * anon and authenticated were revoked, and no exposed role still holds a grant.
 *
 * @param {TableRecord} tbl
 * @returns {boolean}
 */
function isServiceRoleOnlyTable(tbl) {
  if (!tbl.rls) return false;
  const ops = tbl.ops || [];
  /** @type {Map<string, boolean>} */
  const truncateRevoked = new Map();
  for (const role of SERVICE_ROLE_LOCK_ROLES) truncateRevoked.set(role, false);

  for (const op of ops) {
    const coversTruncate = op.op === 'revoke' && (op.all || (op.privs || []).includes('truncate'));
    const grantsAccess = op.op === 'grant';
    for (const role of op.roles || []) {
      const name = String(role).toLowerCase();
      if (!truncateRevoked.has(name)) continue;
      if (coversTruncate) truncateRevoked.set(name, true);
      if (grantsAccess) truncateRevoked.set(name, false);
    }
  }
  for (const role of SERVICE_ROLE_LOCK_ROLES) {
    if (!truncateRevoked.get(role)) return false;
  }

  const replayed = replay(ops, new Map(), 150000);
  for (const role of EXPOSED_ROLES) {
    const privs = replayed.table.get(role);
    if (privs && privs.size) return false;
  }
  for (const perCol of replayed.columns.values()) {
    for (const role of EXPOSED_ROLES) {
      const privs = perCol.get(role);
      if (privs && privs.size) return false;
    }
  }
  return true;
}

/** @param {TableRecord | undefined} tbl @returns {boolean} */
function tableHasTenantColumn(tbl) {
  const columns = (tbl && tbl.columns) || [];
  return columns.some((name) => TENANT_COLUMNS.has(String(name).toLowerCase()));
}

/**
 * @param {PolicyRecord} pol
 * @returns {boolean}
 */
function selectAlwaysTrue(pol) {
  const hasUsing = predicatePresent(pol.using, pol.usingRaw);
  if (!hasUsing) return pol.declared !== false;
  return isAlwaysTrueExpr(pol.using || pol.usingRaw);
}

/**
 * True when the table has a permissive SELECT/UPDATE/DELETE/ALL policy for an
 * exposed role whose predicate is always true.
 *
 * @param {PolicyRecord[]} tablePolicies
 * @returns {boolean}
 */
function tableHasWideOpenExposure(tablePolicies) {
  for (const pol of tablePolicies) {
    if (pol.permissive === false) continue;
    const roles = (pol.roles && pol.roles.length ? pol.roles : ['public']).map((r) => String(r).toLowerCase());
    if (!roles.some((r) => INSERT_EXPOSURE_ROLES.has(r))) continue;
    const cmd = String(pol.cmd || 'all').toLowerCase();
    if (!EXPOSURE_COMMANDS.has(cmd)) continue;
    if (cmd === 'select') {
      if (selectAlwaysTrue(pol)) return true;
      continue;
    }
    const predicates = writePredicates(cmd, pol);
    if (predicates.usingTrue || predicates.checkTrue) return true;
  }
  return false;
}

/**
 * @param {TableRecord} tbl
 * @param {string[]} files
 */
function noPolicyLocation(tbl, files) {
  const enable = lastTouch(tbl, 'enable rls');
  const enableLoc = enable ? { file: enable.file, line: enable.line || 1 } : null;
  const policyLoc = tbl.lastPolicyFile
    ? { file: tbl.lastPolicyFile, line: tbl.lastPolicyLine || 1 }
    : null;
  const loc = laterLocation(files || [], enableLoc, policyLoc);
  if (loc) return loc;
  return {
    file: tbl.createdIn || tbl.declaredIn || null,
    line: tbl.createdLine || tbl.declaredLine || 1,
  };
}

/**
 * @param {unknown} normalized
 * @param {unknown} raw
 * @returns {boolean}
 */
function predicatePresent(normalized, raw) {
  return (normalized !== null && normalized !== undefined && String(normalized).trim() !== '')
    || (raw !== null && raw !== undefined && String(raw).trim() !== '');
}

/**
 * @param {string} cmd
 * @param {PolicyRecord} pol
 */
function writePredicates(cmd, pol) {
  const hasUsing = predicatePresent(pol.using, pol.usingRaw);
  const hasCheck = predicatePresent(pol.check, pol.checkRaw);
  const usingTrueExpr = isAlwaysTrueExpr(pol.using || pol.usingRaw);
  const checkTrueExpr = isAlwaysTrueExpr(pol.check || pol.checkRaw);
  // CREATE POLICY defaults an omitted applicable clause to true. ALTER POLICY
  // leaves an omitted clause unchanged, so a policy whose CREATE was never
  // seen cannot treat a missing clause as true.
  const omittedDefaultsToTrue = pol.declared !== false;
  const out = {
    usingTrue: false,
    checkTrue: false,
    usingOmitted: false,
    checkOmitted: false,
  };

  if (cmd === 'insert') {
    // INSERT policies use WITH CHECK only. An omitted WITH CHECK defaults to true.
    if (!hasCheck) {
      if (omittedDefaultsToTrue) {
        out.checkTrue = true;
        out.checkOmitted = true;
      }
    } else {
      out.checkTrue = checkTrueExpr;
    }
    return out;
  }

  if (cmd === 'delete') {
    if (!hasUsing) {
      if (omittedDefaultsToTrue) {
        out.usingTrue = true;
        out.usingOmitted = true;
      }
    } else {
      out.usingTrue = usingTrueExpr;
    }
    return out;
  }

  // UPDATE and ALL use USING for existing rows. WITH CHECK defaults to USING
  // when omitted, and to true when both clauses are omitted.
  if (!hasUsing) {
    if (omittedDefaultsToTrue) {
      out.usingTrue = true;
      out.usingOmitted = true;
    }
  } else {
    out.usingTrue = usingTrueExpr;
  }
  if (!hasCheck) {
    if (!hasUsing) {
      if (omittedDefaultsToTrue) {
        out.checkTrue = true;
        out.checkOmitted = true;
      }
    } else {
      out.checkTrue = usingTrueExpr;
    }
  } else {
    out.checkTrue = checkTrueExpr;
  }
  return out;
}

/**
 * @param {string} ruleId
 * @param {string} key
 * @returns {string}
 */
function fingerprintOf(ruleId, key) {
  return crypto.createHash('sha256')
    .update(ruleId + String.fromCharCode(31) + key)
    .digest('hex')
    .slice(0, 16);
}

/**
 * Offline RLS & Security Policy Audit on SQL migration files.
 *
 * @param {string} migrationsDir
 * @param {{ schemas?: string[], asOf?: string|null, allowNoPolicy?: string[], allowSearchPath?: string[] }} [opts]
 */
function auditRlsMigrations(migrationsDir, opts = {}) {
  const schemas = (opts.schemas && opts.schemas.length) ? opts.schemas : ['public'];
  const schemaSet = new Set(schemas.map((s) => String(s).toLowerCase()));
  const allowNoPolicy = new Set((opts.allowNoPolicy || []).map((s) => String(s).toLowerCase()));
  const allowSearchPath = new Set((opts.allowSearchPath || []).map((s) => String(s).toLowerCase()));
  const resolved = resolveSqlMigrationsDir(
    migrationsDir,
    'directory contains no .sql file at all: ' + path.resolve(migrationsDir)
      + '\n\nAn empty expected image compared against a database would produce a result\n'
      + 'that must not be trusted, so supadrift stops here. Check the --migrations path.'
      + '\nIf this is a repository root, pass the nested supabase/migrations directory.'
  );
  const resolvedDir = resolved.dir;

  const expected = buildExpected(resolvedDir, {
    schemas,
    asOf: opts.asOf || null,
  });

  /** @type {Finding[]} */
  const findings = [];

  // Index policies by schema.table
  /** @type {Map<string, PolicyRecord[]>} */
  const policiesByTable = new Map();
  for (const pol of expected.policies.values()) {
    const tKey = pol.schema + '.' + pol.table;
    const bucket = policiesByTable.get(tKey);
    if (bucket) bucket.push(pol);
    else policiesByTable.set(tKey, [pol]);
  }

  // 1. Tables without RLS & 2. Tables with RLS enabled but 0 policies
  let tablesChecked = 0;
  for (const tbl of expected.tables.values()) {
    if (!tbl.declared) continue;
    if (!schemaSet.has(String(tbl.schema).toLowerCase())) continue;
    tablesChecked++;
    const fullName = tbl.schema + '.' + tbl.name;

    if (!tbl.rls) {
      const disabled = lastTouch(tbl, 'disable rls');
      findings.push({
        ruleId: 'supadrift/rls-not-enabled',
        level: 'error',
        severity: 'high',
        key: fullName,
        object: fullName,
        file: disabled ? disabled.file : (tbl.createdIn || tbl.declaredIn || null),
        line: disabled ? (disabled.line || 1) : (tbl.createdLine || tbl.declaredLine || 1),
        message: disabled
          ? 'Table ' + fullName + ' has Row Level Security disabled by ALTER TABLE '
            + fullName + ' DISABLE ROW LEVEL SECURITY.'
          : 'Table ' + fullName + ' is created without ALTER TABLE ' + fullName
            + ' ENABLE ROW LEVEL SECURITY.',
      });
    } else {
      const tablePolicies = policiesByTable.get(fullName) || [];
      const exposedPolicies = tablePolicies.filter((pol) => exposedRolesOf(pol.roles).length > 0);
      if (exposedPolicies.length === 0
        && tablePolicies.length === 0
        && !isServiceRoleOnlyTable(tbl)
        && !allowNoPolicy.has(fullName.toLowerCase())
        && !allowNoPolicy.has(String(tbl.name).toLowerCase())) {
        const loc = noPolicyLocation(tbl, expected.files);
        findings.push({
          ruleId: 'supadrift/rls-no-policies',
          level: 'warning',
          severity: 'medium',
          key: fullName,
          object: fullName,
          file: loc.file,
          line: loc.line,
          message: 'Table ' + fullName + ' has Row Level Security enabled with 0 policies defined '
            + '(all non-bypass queries will be silently denied).',
        });
      }
    }
  }

  // 3. Overly permissive RLS write policies
  let policiesChecked = 0;
  for (const pol of expected.policies.values()) {
    if (!schemaSet.has(String(pol.schema).toLowerCase())) continue;
    policiesChecked++;
    if (pol.permissive === false) continue;

    const cmd = String(pol.cmd || 'all').toLowerCase();
    if (!WRITE_COMMANDS.has(cmd)) continue;

    const roles = (pol.roles && pol.roles.length ? pol.roles : ['public']).map((r) => String(r).toLowerCase());
    const exposed = roles.filter((r) => EXPOSED_ROLES.has(r));
    if (exposed.length === 0) continue;

    const predicates = writePredicates(cmd, pol);
    const usingTrue = predicates.usingTrue;
    const checkTrue = predicates.checkTrue;

    const clauses = [];
    if (usingTrue) clauses.push(predicates.usingOmitted ? 'an omitted USING clause (defaults to true)' : 'USING (true)');
    if (checkTrue) clauses.push(predicates.checkOmitted ? 'an omitted WITH CHECK clause (defaults to true)' : 'WITH CHECK (true)');

    if (clauses.length > 0) {
      const fullName = pol.schema + '.' + pol.table;
      const tablePolicies = policiesByTable.get(fullName) || [];
      const table = expected.tables.get(fullName);
      const insertOnly = cmd === 'insert'
        && !tableHasWideOpenExposure(tablePolicies)
        && !tableHasTenantColumn(table);
      findings.push({
        ruleId: 'supadrift/rls-permissive-write',
        level: insertOnly ? 'warning' : 'error',
        severity: insertOnly ? 'medium' : 'high',
        key: fullName + '::' + pol.name,
        object: pol.name + ' on ' + fullName,
        file: pol.lastChangedIn || pol.createdIn || null,
        line: pol.lastChangedLine || pol.line || 1,
        message: 'Policy "' + pol.name + '" on ' + fullName + ' allows unrestricted '
          + cmd.toUpperCase() + ' for role(s) ' + exposed.join(', ')
          + ' via ' + clauses.join(' and ') + '.',
      });
    }
  }

  // 4. SECURITY DEFINER functions missing SET search_path
  let functionsChecked = 0;
  for (const fn of expected.functions.values()) {
    if (!fn.declared) continue;
    if (!schemaSet.has(String(fn.schema).toLowerCase())) continue;
    functionsChecked++;
    if (!fn.securityDefiner) continue;

    const hygiene = classify(fn.searchPath);
    if (hygiene !== null) {
      const fnLabel = fn.text || (fn.schema + '.' + fn.name);
      if (allowSearchPath.has(String(fn.key || '').toLowerCase())
        || allowSearchPath.has(fnLabel.toLowerCase())
        || allowSearchPath.has((fn.schema + '.' + fn.name).toLowerCase())
        || allowSearchPath.has(String(fn.name).toLowerCase())) {
        continue;
      }
      let reason;
      if (hygiene === HYGIENE.BRAK) {
        reason = "is missing SET search_path (add SET search_path = '' or SET search_path = public, pg_temp).";
      } else if (hygiene === HYGIENE.BEZ_PG_TEMP) {
        reason = "has SET search_path without pg_temp at the end (add pg_temp last, e.g. SET search_path = public, pg_temp, or use SET search_path = '').";
      } else {
        reason = "has pg_temp before other schemas in SET search_path (move pg_temp to the end, e.g. SET search_path = public, pg_temp).";
      }
      const incompletePin = hygiene === HYGIENE.BEZ_PG_TEMP;
      findings.push({
        ruleId: 'supadrift/security-definer-missing-search-path',
        level: incompletePin ? 'warning' : 'error',
        severity: incompletePin ? 'medium' : 'high',
        key: fn.key || fnLabel,
        object: fnLabel,
        file: fn.lastChangedIn || fn.createdIn || fn.declaredIn || null,
        line: fn.lastChangedLine || fn.createdLine || fn.line || fn.declaredLine || 1,
        message: 'SECURITY DEFINER function ' + fnLabel + ' ' + reason,
      });
    }
  }

  return {
    migrationsDir: path.resolve(resolvedDir),
    files: expected.files,
    schemas,
    counts: {
      files: expected.files.length,
      tables: tablesChecked,
      policies: policiesChecked,
      functions: functionsChecked,
      findings: findings.length,
      errors: findings.filter((f) => f.level === 'error').length,
      warnings: findings.filter((f) => f.level === 'warning').length,
    },
    findings,
  };
}

/**
 * Build an OASIS SARIF 2.1.0 document from RLS audit findings.
 *
 * @param {ReturnType<typeof auditRlsMigrations>} audit
 * @param {{ baseDir?: string, version?: string }} [opts]
 */
function buildRlsSarif(audit, opts = {}) {
  const baseDir = opts.baseDir ? path.resolve(opts.baseDir) : process.cwd();
  const version = opts.version || require('../package.json').version;
  const fallbackFile = audit.files.length ? audit.files[audit.files.length - 1] : null;
  /** @type {string[]} */
  const warnings = [];

  /** @type {RuleDef[]} */
  const usedRules = [];
  /** @type {Map<string, number>} */
  const ruleIndexById = new Map();
  for (const f of audit.findings) {
    if (!ruleIndexById.has(f.ruleId)) {
      const mapped = RLS_RULE_MAP.get(f.ruleId);
      if (!mapped) continue;
      ruleIndexById.set(f.ruleId, usedRules.length);
      usedRules.push(mapped);
    }
  }

  /** @param {string} file */
  const relativeUri = (file) => {
    const abs = path.resolve(audit.migrationsDir, file);
    const rel = path.relative(baseDir, abs).split(path.sep).join('/');
    if (rel.startsWith('..')) {
      warnings.push('Path is outside baseDir: ' + rel);
    }
    return rel;
  };

  const results = audit.findings.map((f) => {
    const file = f.file || fallbackFile;
    /** @type {{ ruleId: string, ruleIndex: number | undefined, level: string | undefined, message: { text: string }, partialFingerprints: { supadriftKey: string }, locations?: object[] }} */
    const item = {
      ruleId: f.ruleId,
      ruleIndex: ruleIndexById.get(f.ruleId),
      level: f.level,
      message: { text: f.message },
      partialFingerprints: { supadriftKey: fingerprintOf(f.ruleId, f.key || f.ruleId) },
    };
    if (file) {
      item.locations = [{
        physicalLocation: {
          artifactLocation: { uri: relativeUri(file) },
          region: { startLine: Math.max(1, f.line || 1) },
        },
      }];
    }
    return item;
  });

  const doc = {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'supadrift',
          version,
          informationUri: INFO_URI,
          rules: usedRules.map((r) => sarifReportingDescriptor(r, r.defaultLevel || 'error')),
        },
      },
      automationDetails: { id: 'supadrift/rls-audit/' + audit.schemas.join('+') },
      results,
    }],
  };

  return { doc, warnings, findingCount: results.length };
}

/**
 * @param {ReturnType<typeof auditRlsMigrations>} audit
 * @returns {string}
 */
function renderRlsReport(audit) {
  /** @type {string[]} */
  const lines = [];
  lines.push('supadrift — RLS & Security Policy Audit');
  lines.push('Migrations: ' + audit.migrationsDir + ' (' + audit.counts.files + ' file(s))');
  lines.push('Checked: ' + audit.counts.tables + ' table(s), '
    + audit.counts.policies + ' policy/policies, '
    + audit.counts.functions + ' function(s)');
  lines.push('');

  if (audit.findings.length === 0) {
    lines.push('CLEAN — 0 RLS or security policy issues found.');
    return lines.join('\n');
  }

  for (const f of audit.findings) {
    const loc = f.file ? (f.file + ':' + (f.line || 1)) : '(unknown file)';
    lines.push('[' + String(f.level || 'warning').toUpperCase() + '] [' + f.ruleId + '] ' + loc);
    lines.push('  ' + f.message);
  }
  lines.push('');
  lines.push('Summary: ' + audit.counts.findings + ' finding(s) ('
    + audit.counts.errors + ' error(s), ' + audit.counts.warnings + ' warning(s)).');
  return lines.join('\n');
}

module.exports = {
  RLS_RULES: ENRICHED_RLS_RULES,
  auditRlsMigrations,
  buildRlsSarif,
  renderRlsReport,
  isAlwaysTrueExpr,
};
