'use strict';

const HELP_URI = 'https://github.com/wojnarowicz-dev/supadrift/blob/main/docs/reference.md';

/** @typedef {import('./types').RuleDef} RuleDef */

/**
 * @param {unknown} ruleId
 * @returns {string}
 */
function helpAnchorForRule(ruleId) {
  const id = String(ruleId || '');
  if (id === 'supadrift/rls-audit' || id.startsWith('supadrift/rls-audit/')) {
    return 'rule-rls-audit';
  }
  return 'rule-' + id.replace(/^supadrift\//, '');
}

/**
 * @param {unknown} ruleId
 * @returns {string}
 */
function helpUriForRule(ruleId) {
  return HELP_URI + '#' + helpAnchorForRule(ruleId);
}

const DRIFT_META = {
  'supadrift/function-grant-drift': { severity: '7.5', tags: ['security', 'supabase', 'drift', 'grant'] },
  'supadrift/function-attribute-drift': { severity: '7.0', tags: ['security', 'supabase', 'drift', 'function'] },
  'supadrift/function-missing-in-db': { severity: '5.0', tags: ['security', 'supabase', 'drift'] },
  'supadrift/function-missing-in-migrations': { severity: '6.0', tags: ['security', 'supabase', 'drift'] },
  'supadrift/function-unreachable': { severity: '6.5', tags: ['security', 'supabase', 'grant'] },
  'supadrift/security-definer-search-path': { severity: '8.5', tags: ['security', 'supabase', 'security-definer'] },
  'supadrift/table-rls-drift': { severity: '8.0', tags: ['security', 'supabase', 'rls', 'drift'] },
  'supadrift/table-missing-in-db': { severity: '5.0', tags: ['security', 'supabase', 'drift'] },
  'supadrift/table-missing-in-migrations': { severity: '6.5', tags: ['security', 'supabase', 'drift'] },
  'supadrift/table-grant-drift': { severity: '7.5', tags: ['security', 'supabase', 'drift', 'grant'] },
  'supadrift/rls-without-policy': { severity: '6.5', tags: ['security', 'supabase', 'rls'] },
  'supadrift/policy-drift': { severity: '7.0', tags: ['security', 'supabase', 'rls', 'drift'] },
  'supadrift/policy-missing-in-db': { severity: '7.5', tags: ['security', 'supabase', 'rls', 'drift'] },
  'supadrift/policy-missing-in-migrations': { severity: '6.5', tags: ['security', 'supabase', 'rls', 'drift'] },
  'supadrift/trigger-drift': { severity: '5.5', tags: ['security', 'supabase', 'drift', 'trigger'] },
  'supadrift/trigger-missing-in-db': { severity: '5.0', tags: ['security', 'supabase', 'drift', 'trigger'] },
  'supadrift/trigger-missing-in-migrations': { severity: '5.5', tags: ['security', 'supabase', 'drift', 'trigger'] },
};

const RLS_META = {
  'supadrift/rls-not-enabled': { severity: '9.0', tags: ['security', 'supabase', 'rls'] },
  'supadrift/rls-no-policies': { severity: '6.5', tags: ['security', 'supabase', 'rls'] },
  'supadrift/rls-permissive-write': { severity: '8.8', tags: ['security', 'supabase', 'rls'] },
  'supadrift/security-definer-missing-search-path': { severity: '8.5', tags: ['security', 'supabase', 'security-definer'] },
};

const ENGLISH_SHORT = {
  'supadrift/function-grant-drift': 'EXECUTE grants on a function differ between the migrations and the database.',
  'supadrift/function-attribute-drift': 'Function search_path or SECURITY DEFINER differs between the migrations and the database.',
  'supadrift/function-missing-in-db': 'The function is in the migrations and missing from the database.',
  'supadrift/function-missing-in-migrations': 'The function is in the database and missing from every migration.',
  'supadrift/function-unreachable': 'After REVOKE, no EXECUTE grant remains, so only the owner can call the function.',
  'supadrift/security-definer-search-path': 'A SECURITY DEFINER function does not pin pg_temp last on search_path.',
  'supadrift/table-rls-drift': 'ROW LEVEL SECURITY or FORCE differs between the migrations and the database.',
  'supadrift/table-missing-in-db': 'The table is in the migrations and missing from the database.',
  'supadrift/table-missing-in-migrations': 'The table is in the database and missing from every migration.',
  'supadrift/table-grant-drift': 'Table or column grants differ between the migrations and the database.',
  'supadrift/rls-without-policy': 'RLS is enabled with zero policies, so only BYPASSRLS roles can access the table.',
  'supadrift/policy-drift': 'The policy differs between the migrations and the database.',
  'supadrift/policy-missing-in-db': 'The policy is in the migrations and missing from the database.',
  'supadrift/policy-missing-in-migrations': 'The policy is in the database and missing from every migration.',
  'supadrift/trigger-drift': 'The trigger differs between the migrations and the database.',
  'supadrift/trigger-missing-in-db': 'The trigger is in the migrations and missing from the database.',
  'supadrift/trigger-missing-in-migrations': 'The trigger is in the database and missing from every migration.',
  'supadrift/rls-not-enabled': 'Table created without enabling Row Level Security (RLS).',
  'supadrift/rls-no-policies': 'Table has RLS enabled but defines zero RLS policies.',
  'supadrift/rls-permissive-write': 'Overly permissive RLS policy allows unrestricted writes (USING (true) or WITH CHECK (true)).',
  'supadrift/security-definer-missing-search-path': 'A SECURITY DEFINER function has no explicit SET search_path.',
};

const ENGLISH_HELP = {
  'supadrift/function-grant-drift': 'EXECUTE grants on a function differ between the migrations and the database. PostgreSQL grants EXECUTE to public when a function is created, so a missing half of a revoke/grant pair changes who can call it.',
  'supadrift/function-attribute-drift': 'The function definition differs in SECURITY DEFINER or search_path. The usual cause is an undeployed migration or a CREATE OR REPLACE that overwrote the setting.',
  'supadrift/function-missing-in-db': 'The migrations create this function, but it is not present in the database. The migration was probably not applied in this environment.',
  'supadrift/function-missing-in-migrations': 'The function exists in the database and was not created by any migration file. A fresh environment built from this repository will not get it.',
  'supadrift/function-unreachable': 'After REVOKE, no EXECUTE grant remains, so only the owner can call the function. Supabase clients such as anon, authenticated, and service_role cannot call it.',
  'supadrift/security-definer-search-path': 'A SECURITY DEFINER function must pin search_path, and pg_temp must be listed last. SET search_path = public still searches pg_temp first.',
  'supadrift/table-rls-drift': 'ROW LEVEL SECURITY or FORCE ROW LEVEL SECURITY differs between the migrations and the database. CREATE TABLE does not enable RLS by itself.',
  'supadrift/table-missing-in-db': 'The migrations create this table, but it is not present in the database. The migration was probably not applied.',
  'supadrift/table-missing-in-migrations': 'The table exists in the database and was not created by any migration in this directory. A fresh environment will not get it.',
  'supadrift/table-grant-drift': 'Table or column privileges differ between the migrations and the database. The baseline includes pg_default_acl because Supabase default privileges can grant access outside migrations.',
  'supadrift/rls-without-policy': 'RLS is enabled and the table has zero policies, so only BYPASSRLS roles can access it. Use allowNoPolicy when that lock-down is intentional.',
  'supadrift/policy-drift': 'A policy differs in command, kind, roles, or USING/WITH CHECK presence. Expression text is compared after normalisation because PostgreSQL rewrites expressions.',
  'supadrift/policy-missing-in-db': 'The migrations create this policy, but it is not present in the database. If the table has RLS, the roles that policy covered may now be locked out.',
  'supadrift/policy-missing-in-migrations': 'The policy exists in the database and is missing from the migrations. A fresh environment will have narrower access than production.',
  'supadrift/trigger-drift': 'A trigger differs in function, timing, events, UPDATE OF columns, level, or enabled state between the files and the database.',
  'supadrift/trigger-missing-in-db': 'The migrations create this trigger, but it is not present in the database. The trigger function exists, but nothing calls it.',
  'supadrift/trigger-missing-in-migrations': 'The trigger binding exists only in this database. A fresh environment will not get it. Event triggers often have to be created by hand because they need a superuser.',
  'supadrift/rls-not-enabled': 'The table was created without enabling Row Level Security. On Supabase, tables in exposed schemas such as public can then be read or modified through PostgREST.',
  'supadrift/rls-no-policies': 'RLS is enabled and the table defines zero policies, which denies access for anon and authenticated. This often means an incomplete migration or an unintended lockout. A table that enables RLS and revokes anon and authenticated with no remaining grants to public, anon, or authenticated is treated as service_role-only and is not reported.',
  'supadrift/rls-permissive-write': 'A permissive write policy uses an always-true predicate for public, anon, or authenticated, so any caller in that role can mutate rows without an ownership check. A pure INSERT WITH CHECK (true) policy with no wide-open SELECT, UPDATE, DELETE, or ALL policy on the same table is a warning.',
  'supadrift/security-definer-missing-search-path': 'A SECURITY DEFINER function with no explicit SET search_path is an error. An explicit SET search_path that omits pg_temp is a warning. SET search_path = \'\' is accepted.',
};

/**
 * @param {RuleDef} rule
 * @returns {string}
 */
function englishHelp(rule) {
  const mapped = Object.prototype.hasOwnProperty.call(ENGLISH_HELP, rule.id)
    ? ENGLISH_HELP[/** @type {keyof typeof ENGLISH_HELP} */ (rule.id)]
    : undefined;
  return mapped || rule.fullEn || rule.shortEn || rule.short;
}

/**
 * @param {RuleDef} rule
 * @param {Record<string, { severity: string, tags: string[] }>} table
 * @returns {RuleDef}
 */
function enrichRule(rule, table) {
  const meta = table[rule.id];
  if (!meta) throw new Error('missing SARIF metadata for ' + rule.id);
  const text = englishHelp(rule);
  const shortMapped = Object.prototype.hasOwnProperty.call(ENGLISH_SHORT, rule.id)
    ? ENGLISH_SHORT[/** @type {keyof typeof ENGLISH_SHORT} */ (rule.id)]
    : undefined;
  return Object.assign({}, rule, {
    shortEn: shortMapped || rule.shortEn || rule.short,
    fullEn: text,
    helpUri: helpUriForRule(rule.id),
    help: {
      text,
      markdown: text,
    },
    properties: {
      'security-severity': meta.severity,
      tags: meta.tags.slice(),
      precision: 'high',
    },
  });
}

/**
 * @param {RuleDef[]} rules
 * @param {Record<string, { severity: string, tags: string[] }>} table
 * @returns {RuleDef[]}
 */
function enrichRules(rules, table) {
  return rules.map((rule) => enrichRule(rule, table));
}

/**
 * @param {RuleDef} rule
 * @param {string} defaultLevel
 * @param {string} [lang]
 */
function sarifReportingDescriptor(rule, defaultLevel, lang) {
  const english = lang !== 'pl';
  return {
    id: rule.id,
    name: rule.name,
    shortDescription: { text: english ? (rule.shortEn || rule.short) : rule.short },
    fullDescription: { text: english ? (rule.fullEn || rule.full) : rule.full },
    helpUri: rule.helpUri,
    help: rule.help,
    defaultConfiguration: { level: defaultLevel },
    properties: rule.properties,
  };
}

module.exports = {
  HELP_URI,
  helpAnchorForRule,
  helpUriForRule,
  DRIFT_META,
  RLS_META,
  enrichRule,
  enrichRules,
  sarifReportingDescriptor,
};
