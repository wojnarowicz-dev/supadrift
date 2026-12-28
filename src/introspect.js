'use strict';

// ---------------------------------------------------------------------------
// ACTUAL image — read from the database
// ---------------------------------------------------------------------------
//
// One query, constant, with nothing concatenated from the outside. There is
// no interpolation here, so there is nothing to inject. Schema filtering is
// done on the JavaScript side so the query can remain a constant string.
//
// WHAT WE READ AND WHY THIS IN PARTICULAR
//   proargtypes  INPUT argument types — these, not names, form a function's
//                identity in Postgres; we join to the migration on them
//   proacl       privilege list; NULL means "default", that is the owner
//                plus EXECUTE for `public` — and that NULL is the whole trap,
//                because it looks like "no privileges" and means "for everyone"
//   proowner     owner; we skip that entry when comparing, because on the
//                migration side nobody writes it explicitly
//   pg_depend    we filter out functions belonging to extensions (deptype 'e') —
//                pgcrypto or uuid-ossp will never be in the migrations directory
//                and reporting them as drift would be pure noise

const SYSTEM_SCHEMAS = new Set(['pg_catalog', 'information_schema', 'pg_toast']);

const FUNCTIONS_SQL = [
  'select',
  '  n.nspname as schema,',
  '  p.proname as name,',
  '  to_jsonb(coalesce(',
  '    (select array_agg(pg_catalog.format_type(u.t, null) order by u.o)',
  '       from unnest(p.proargtypes) with ordinality as u(t, o)),',
  "    array[]::text[])) as argtypes,",
  '  pg_catalog.pg_get_userbyid(p.proowner) as owner,',
  '  p.prokind::text as kind,',
  '  pg_catalog.format_type(p.prorettype, null) as returns,',
  '  p.prosrc as body,',
  '  p.prosecdef as security_definer,',
  '  to_jsonb(coalesce(p.proconfig, array[]::text[])) as config,',
  '  to_jsonb(coalesce(p.proacl::text[], array[]::text[])) as acl,',
  '  (p.proacl is null) as acl_is_default',
  'from pg_catalog.pg_proc p',
  'join pg_catalog.pg_namespace n on n.oid = p.pronamespace',
  "where p.prokind in ('f', 'p')",
  "  and n.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')",
  '  and not exists (',
  '    select 1 from pg_catalog.pg_depend d',
  "    where d.classid = 'pg_catalog.pg_proc'::regclass",
  '      and d.objid = p.oid',
  "      and d.deptype = 'e')",
  'order by 1, 2, 3',
].join('\n');

// Ordinary tables ('r') and partitioned tables ('p'). RLS does not apply to views.
const TABLES_SQL = [
  'select',
  '  n.nspname as schema,',
  '  c.relname as name,',
  '  c.relrowsecurity as rls,',
  '  c.relforcerowsecurity as force_rls,',
  '  c.relkind::text as kind,',
  '  pg_catalog.pg_get_userbyid(c.relowner) as owner,',
  '  to_jsonb(coalesce(c.relacl::text[], array[]::text[])) as acl,',
  '  (c.relacl is null) as acl_is_default',
  'from pg_catalog.pg_class c',
  'join pg_catalog.pg_namespace n on n.oid = c.relnamespace',
  "where c.relkind in ('r', 'p')",
  "  and n.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')",
  '  and not exists (',
  '    select 1 from pg_catalog.pg_depend d',
  "    where d.classid = 'pg_catalog.pg_class'::regclass",
  '      and d.objid = c.oid',
  "      and d.deptype = 'e')",
  'order by 1, 2',
].join('\n');

// polroles containing OID 0 means `public` — that is EVERY role, including anon.
// We record this explicitly, because an empty grantee is easy to confuse with no grantee.
const POLICIES_SQL = [
  'select',
  '  n.nspname as schema,',
  '  c.relname as table_name,',
  '  p.polname as name,',
  '  p.polcmd::text as cmd,',
  '  p.polpermissive as permissive,',
  '  to_jsonb(coalesce(',
  '    (select array_agg(',
  "       case when r = 0 then 'public' else pg_catalog.pg_get_userbyid(r) end",
  '       order by r)',
  '       from unnest(p.polroles) r),',
  "    array[]::text[])) as roles,",
  '  pg_catalog.pg_get_expr(p.polqual, p.polrelid) as using_expr,',
  '  pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) as check_expr',
  'from pg_catalog.pg_policy p',
  'join pg_catalog.pg_class c on c.oid = p.polrelid',
  'join pg_catalog.pg_namespace n on n.oid = c.relnamespace',
  "where n.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')",
  'order by 1, 2, 3',
].join('\n');

const CMD_NAMES = { r: 'select', a: 'insert', w: 'update', d: 'delete', '*': 'all' };

// Column grants live separately, in pg_attribute.attacl. A table that uses
// them has EMPTY relacl for those roles — a model without this query would
// report drift on it that does not exist.
const COLUMNS_SQL = [
  'select',
  '  n.nspname as schema,',
  '  c.relname as table_name,',
  '  a.attname as column_name,',
  '  to_jsonb(a.attacl::text[]) as acl',
  'from pg_catalog.pg_attribute a',
  'join pg_catalog.pg_class c on c.oid = a.attrelid',
  'join pg_catalog.pg_namespace n on n.oid = c.relnamespace',
  'where a.attacl is not null',
  "  and c.relkind in ('r', 'p')",
  "  and n.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')",
  'order by 1, 2, 3',
].join('\n');

// Baseline for a new table. On Supabase, ALTER DEFAULT PRIVILEGES is set
// outside migrations, so a freshly created table does NOT start with an empty ACL.
// Without this, every table would look drifted.
const DEFAULT_ACL_SQL = [
  'select',
  "  coalesce(n.nspname, '') as schema,",
  '  pg_catalog.pg_get_userbyid(d.defaclrole) as owner,',
  '  d.defaclobjtype::text as objtype,',
  '  to_jsonb(coalesce(d.defaclacl::text[], array[]::text[])) as acl,',
  "  current_setting('server_version_num') as server_version",
  'from pg_catalog.pg_default_acl d',
  'left join pg_catalog.pg_namespace n on n.oid = d.defaclnamespace',
  "where d.defaclobjtype = 'r'",
].join('\n');

// TRIGGERS.
//
// `not t.tgisinternal` is a necessary condition here, not cosmetics: Postgres
// creates its own hidden triggers for EVERY foreign key. Without this filter
// the report would drown in items like "RI_ConstraintTrigger_c_12345", which
// nobody will ever write in a migration.
//
// tgtype is a bitmask; we decode it in JavaScript (see decodeTgType),
// because that is clearer than seven CASE expressions in SQL.
const TRIGGERS_SQL = [
  'select',
  '  n.nspname as schema,',
  '  c.relname as table_name,',
  '  t.tgname as name,',
  '  t.tgtype::int as tgtype,',
  '  t.tgenabled::text as enabled,',
  "  fnn.nspname || '.' || p.proname as function_name,",
  '  to_jsonb(coalesce(',
  '    (select array_agg(a.attname order by u.ord)',
  '       from unnest(t.tgattr) with ordinality as u(num, ord)',
  '       join pg_catalog.pg_attribute a',
  '         on a.attrelid = t.tgrelid and a.attnum = u.num),',
  "    array[]::text[])) as update_columns,",
  '  pg_catalog.pg_get_expr(t.tgqual, t.tgrelid) as when_expr,',
  '  (t.tgconstraint <> 0) as is_constraint',
  'from pg_catalog.pg_trigger t',
  'join pg_catalog.pg_class c on c.oid = t.tgrelid',
  'join pg_catalog.pg_namespace n on n.oid = c.relnamespace',
  'join pg_catalog.pg_proc p on p.oid = t.tgfoid',
  'join pg_catalog.pg_namespace fnn on fnn.oid = p.pronamespace',
  'where not t.tgisinternal',
  "  and n.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')",
  '  and not exists (',
  '    select 1 from pg_catalog.pg_depend d',
  "    where d.classid = 'pg_catalog.pg_trigger'::regclass",
  '      and d.objid = t.oid',
  "      and d.deptype = 'e')",
  'order by 1, 2, 3',
].join('\n');

// Event triggers are objects of the WHOLE DATABASE, not of a schema — that is
// why there is no nspname filter here and why they cannot be assigned to any table.
const EVENT_TRIGGERS_SQL = [
  'select',
  '  e.evtname as name,',
  '  e.evtevent as event,',
  '  e.evtenabled::text as enabled,',
  '  fnn.nspname as function_schema,',
  "  fnn.nspname || '.' || p.proname as function_name,",
  '  to_jsonb(coalesce(e.evttags, array[]::text[])) as tags',
  'from pg_catalog.pg_event_trigger e',
  'join pg_catalog.pg_proc p on p.oid = e.evtfoid',
  'join pg_catalog.pg_namespace fnn on fnn.oid = p.pronamespace',
  'where not exists (',
  '  select 1 from pg_catalog.pg_depend d',
  "  where d.classid = 'pg_catalog.pg_event_trigger'::regclass",
  '    and d.objid = e.oid',
  "    and d.deptype = 'e')",
  'order by 1',
].join('\n');

const { sigKey, sigText, normalizeType } = require('./signature');
const { normalizeExpr } = require('./expr');

/** @typedef {import('./types').Driver} Driver */
/** @typedef {import('./types').FunctionRecord} FunctionRecord */
/** @typedef {import('./types').TableRecord} TableRecord */
/** @typedef {import('./types').PolicyRecord} PolicyRecord */
/** @typedef {import('./types').TriggerRecord} TriggerRecord */
/** @typedef {import('./types').EventTriggerRecord} EventTriggerRecord */
/** @typedef {import('./types').AclPriv} AclPriv */
/** @typedef {import('./types').FunctionSetting} FunctionSetting */

/**
 * @param {Driver} driver
 * @param {{ schemas?: string[] }} [opts]
 * @returns {Promise<{ functions: Map<string, FunctionRecord>, schemasSeen: string[] }>}
 */
async function introspect(driver, opts = {}) {
  const schemas = opts.schemas || ['public'];
  const rows = await driver.query(FUNCTIONS_SQL);

  /** @type {Map<string, FunctionRecord>} */
  const functions = new Map();
  /** @type {Set<string>} */
  const schemasSeen = new Set();

  for (const row of rows) {
    const schema = String(row.schema);
    if (SYSTEM_SCHEMAS.has(schema)) continue;
    schemasSeen.add(schema);
    if (!schemas.includes(schema)) continue;

    const argtypes = asArray(row.argtypes).map((t) => normalizeType(t));
    const name = String(row.name);
    const key = sigKey(schema, name, argtypes);
    const owner = String(row.owner);

    functions.set(key, {
      key,
      schema,
      name,
      argtypes,
      text: sigText(schema, name, argtypes),
      kind: row.kind === 'p' ? 'procedure' : 'function',
      // The return type and body are used only to filter out triggers and for
      // the call graph. The body never goes into the report — it is content
      // from the database, so we treat it as data, not as anything to print.
      returns: row.returns === null || row.returns === undefined ? null : String(row.returns),
      body: row.body === null || row.body === undefined ? null : String(row.body),
      owner,
      settings: parseProconfig(asArray(row.config)),
      searchPath: searchPathOf(asArray(row.config)),
      securityDefiner: row.security_definer === true || row.security_definer === 't',
      aclIsDefault: row.acl_is_default === true || row.acl_is_default === 't',
      acl: parseAclList(asArray(row.acl), owner, row.acl_is_default === true || row.acl_is_default === 't'),
      declared: true,
      createdIn: null,
      createdLine: 0,
      lastChangedIn: null,
      lastChangedLine: 0,
      replacedIn: [],
      touched: [],
    });
  }

  return { functions, schemasSeen: [...schemasSeen].sort() };
}

/**
 * @param {unknown} v
 * @returns {unknown[]}
 */
function asArray(v) {
  if (Array.isArray(v)) return v;
  if (v === null || v === undefined) return [];
  if (typeof v === 'string') {
    try {
      /** @type {unknown} */
      const p = JSON.parse(v);
      return Array.isArray(p) ? p : [];
    } catch {
      return [];
    }
  }
  return [];
}

/**
 * proacl is a list of entries `grantee=privileges/grantor`.
 * An empty grantee means role `public`. The letter X is EXECUTE; a star
 * after it is WITH GRANT OPTION.
 */
/**
 * @param {unknown[]} items
 * @param {string} owner
 * @param {boolean} isDefault
 * @returns {Map<string, AclPriv>}
 */
function parseAclList(items, owner, isDefault) {
  /** @type {Map<string, AclPriv>} */
  const acl = new Map();
  if (isDefault || items.length === 0) {
    // NULL in proacl = default privileges: owner + EXECUTE for `public`.
    acl.set('__owner__', { execute: true, grantOption: true, grantor: owner });
    acl.set('public', { execute: true, grantOption: false, grantor: owner });
    return acl;
  }
  for (const raw of items) {
    const e = parseAclItem(String(raw));
    if (!e) continue;
    const role = e.grantee === '' ? 'public' : e.grantee;
    const key = role === owner ? '__owner__' : role;
    acl.set(key, { execute: e.execute, grantOption: e.grantOption, grantor: e.grantor });
  }
  return acl;
}

/**
 * proconfig is an array of strings "name=value". For search_path the value is
 * a comma-separated list of schemas, which Postgres stores exactly as it was
 * given — including quotes, if there were any.
 */
/**
 * @param {unknown[]} items
 * @returns {Map<string, FunctionSetting>}
 */
function parseProconfig(items) {
  /** @type {Map<string, FunctionSetting>} */
  const out = new Map();
  for (const raw of items) {
    const s = String(raw);
    const eq = s.indexOf('=');
    if (eq === -1) continue;
    const name = s.slice(0, eq).trim().toLowerCase();
    out.set(name, { values: splitSettingValue(s.slice(eq + 1)), fromCurrent: false });
  }
  return out;
}

/**
 * @param {string} v
 * @returns {string[]}
 */
function splitSettingValue(v) {
  /** @type {string[]} */
  const out = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (c === undefined) continue;
    if (c === '"') {
      if (inQuotes && v[i + 1] === '"') { cur += '"'; i++; continue; }
      inQuotes = !inQuotes;
      continue;
    }
    if (c === ',' && !inQuotes) { out.push(cur.trim().toLowerCase()); cur = ''; continue; }
    cur += c;
  }
  // search_path="" is SET search_path = '': one empty entry, not an absent setting.
  if (cur.trim() || out.length === 0) out.push(cur.trim().toLowerCase());
  return out;
}

/**
 * @param {unknown[]} items
 * @returns {string[] | null}
 */
function searchPathOf(items) {
  const cfg = parseProconfig(items);
  const sp = cfg.get('search_path');
  return sp ? sp.values : null;
}

/**
 * @param {string} s
 */
function parseAclItem(s) {
  let i = 0;
  let grantee = '';
  if (s[0] === '"') {
    i = 1;
    for (; i < s.length; i++) {
      const ch = s[i];
      if (ch === '"') {
        if (s[i + 1] === '"') { grantee += '"'; i++; continue; }
        i++;
        break;
      }
      if (ch !== undefined) grantee += ch;
    }
  } else {
    while (i < s.length && s[i] !== '=') {
      const ch = s[i];
      if (ch !== undefined) grantee += ch;
      i++;
    }
  }
  if (s[i] !== '=') return null;
  i++;
  const slash = s.lastIndexOf('/');
  const privs = slash === -1 ? s.slice(i) : s.slice(i, slash);
  const grantor = slash === -1 ? '' : s.slice(slash + 1).replace(/^"|"$/g, '');

  let execute = false;
  let grantOption = false;
  const named = new Set();
  for (let k = 0; k < privs.length; k++) {
    const ch = privs[k];
    if (ch === undefined || ch === '*') continue;
    if (ch === 'X') {
      execute = true;
      if (privs[k + 1] === '*') grantOption = true;
    }
    const name = Object.prototype.hasOwnProperty.call(LETTER_TO_PRIV, ch)
      ? LETTER_TO_PRIV[/** @type {keyof typeof LETTER_TO_PRIV} */ (ch)]
      : undefined;
    if (name) named.add(name);
  }
  return { grantee, execute, grantOption, grantor, privs: named };
}

const LETTER_TO_PRIV = {
  r: 'select', a: 'insert', w: 'update', d: 'delete',
  D: 'truncate', x: 'references', t: 'trigger', m: 'maintain',
  X: 'execute', U: 'usage', C: 'create', c: 'connect', T: 'temporary', s: 'set', A: 'alter_system',
};

/**
 * @param {unknown} v
 * @returns {boolean}
 */
const yes = (v) => v === true || v === 't' || v === 'true';

/**
 * @param {Driver} driver
 * @param {{ schemas?: string[] }} [opts]
 * @returns {Promise<Map<string, TableRecord>>}
 */
async function introspectTables(driver, opts = {}) {
  const schemas = opts.schemas || ['public'];
  const rows = await driver.query(TABLES_SQL);

  /** @type {Map<string, TableRecord>} */
  const tables = new Map();
  for (const row of rows) {
    const schema = String(row.schema);
    if (SYSTEM_SCHEMAS.has(schema)) continue;
    if (!schemas.includes(schema)) continue;
    const name = String(row.name);
    const key = schema + '.' + name;
    tables.set(key, {
      key, schema, name,
      rls: yes(row.rls),
      force: yes(row.force_rls),
      partitioned: row.kind === 'p',
      owner: String(row.owner),
      acl: parseTableAcl(asArray(row.acl), String(row.owner)),
      aclIsDefault: yes(row.acl_is_default),
      declared: true,
      createdIn: null,
      createdLine: 0,
      lastPolicyFile: null,
      lastPolicyLine: 0,
      touched: [],
      ops: [],
    });
  }
  return tables;
}

/**
 * @param {Driver} driver
 * @param {{ schemas?: string[] }} [opts]
 * @returns {Promise<Map<string, PolicyRecord>>}
 */
async function introspectPolicies(driver, opts = {}) {
  const schemas = opts.schemas || ['public'];
  const rows = await driver.query(POLICIES_SQL);

  /** @type {Map<string, PolicyRecord>} */
  const policies = new Map();
  for (const row of rows) {
    const schema = String(row.schema);
    if (SYSTEM_SCHEMAS.has(schema)) continue;
    if (!schemas.includes(schema)) continue;

    const table = String(row.table_name);
    const name = String(row.name);
    const usingRaw = row.using_expr === null || row.using_expr === undefined
      ? null : String(row.using_expr);
    const checkRaw = row.check_expr === null || row.check_expr === undefined
      ? null : String(row.check_expr);

    policies.set(schema + '.' + table + ':' + name, {
      key: schema + '.' + table + ':' + name,
      schema, table, name,
      cmd: (typeof row.cmd === 'string' && Object.prototype.hasOwnProperty.call(CMD_NAMES, row.cmd)
        ? CMD_NAMES[/** @type {keyof typeof CMD_NAMES} */ (row.cmd)]
        : String(row.cmd)),
      permissive: yes(row.permissive),
      roles: asArray(row.roles).map(String).sort(),
      using: normalizeExpr(usingRaw),
      usingRaw,
      check: normalizeExpr(checkRaw),
      checkRaw,
    });
  }
  return policies;
}

// Postgres ACL letters for relations.
const PRIV_LETTERS = {
  r: 'select', a: 'insert', w: 'update', d: 'delete',
  D: 'truncate', x: 'references', t: 'trigger', m: 'maintain',
};

/** @returns {Map<string, Set<string>>} role -> set of privileges */
/**
 * @param {unknown[]} items
 * @param {string | null} owner
 * @returns {Map<string, Set<string>>}
 */
function parseTableAcl(items, owner) {
  /** @type {Map<string, Set<string>>} */
  const acl = new Map();
  for (const raw of items) {
    const e = parseAclItem(String(raw));
    if (!e) continue;
    const role = e.grantee === '' ? 'public' : e.grantee;
    acl.set(role === owner ? '__owner__' : role, e.privs);
  }
  return acl;
}

/**
 * @param {Driver} driver
 * @param {{ schemas?: string[] }} [opts]
 * @returns {Promise<Map<string, Map<string, Map<string, Set<string>>>>>}
 */
async function introspectColumnAcls(driver, opts = {}) {
  const schemas = opts.schemas || ['public'];
  const rows = await driver.query(COLUMNS_SQL);
  // key: schema.table  ->  Map<column, Map<role, Set<priv>>>
  /** @type {Map<string, Map<string, Map<string, Set<string>>>>} */
  const out = new Map();
  for (const row of rows) {
    const schema = String(row.schema);
    if (!schemas.includes(schema)) continue;
    const tkey = schema + '.' + String(row.table_name);
    if (!out.has(tkey)) out.set(tkey, new Map());
    const cols = out.get(tkey);
    if (cols) cols.set(String(row.column_name), parseTableAcl(asArray(row.acl), null));
  }
  return out;
}

/** Baseline key. We separate with a character that cannot appear in a name. */
/**
 * @param {string} schema
 * @param {string} owner
 * @returns {string}
 */
function defaultAclKey(schema, owner) {
  return schema + String.fromCharCode(31) + owner;
}

/**
 * @param {Driver} driver
 * @param {{ schemas?: string[] }} [opts]
 */
async function introspectDefaultAcl(driver, opts = {}) {
  const rows = await driver.query(DEFAULT_ACL_SQL);
  /** @type {Map<string, Map<string, Set<string>>>} */
  const bySchemaOwner = new Map();
  let serverVersion = 0;
  for (const row of rows) {
    serverVersion = parseInt(String(row.server_version), 10) || serverVersion;
    const schema = String(row.schema || '');
    const owner = String(row.owner);
    bySchemaOwner.set(defaultAclKey(schema, owner), parseTableAcl(asArray(row.acl), owner));
  }
  return { bySchemaOwner, serverVersion };
}

// tgtype bitmask, straight from the Postgres definition.
const TG_ROW = 1;
const TG_BEFORE = 2;
const TG_INSERT = 4;
const TG_DELETE = 8;
const TG_UPDATE = 16;
const TG_TRUNCATE = 32;
const TG_INSTEAD = 64;

/**
 * @param {unknown} tgtype
 */
function decodeTgType(tgtype) {
  const n = Number(tgtype) || 0;
  /** @type {string[]} */
  const events = [];
  if (n & TG_INSERT) events.push('insert');
  if (n & TG_UPDATE) events.push('update');
  if (n & TG_DELETE) events.push('delete');
  if (n & TG_TRUNCATE) events.push('truncate');
  return {
    timing: (n & TG_INSTEAD) ? 'instead of' : (n & TG_BEFORE) ? 'before' : 'after',
    level: (n & TG_ROW) ? 'row' : 'statement',
    events,
  };
}

/**
 * @param {Driver} driver
 * @param {{ schemas?: string[] }} [opts]
 * @returns {Promise<Map<string, TriggerRecord>>}
 */
async function introspectTriggers(driver, opts = {}) {
  const schemas = opts.schemas || ['public'];
  const rows = await driver.query(TRIGGERS_SQL);

  /** @type {Map<string, TriggerRecord>} */
  const triggers = new Map();
  for (const row of rows) {
    const schema = String(row.schema);
    if (SYSTEM_SCHEMAS.has(schema)) continue;
    if (!schemas.includes(schema)) continue;

    const table = String(row.table_name);
    const name = String(row.name);
    const key = schema + '.' + table + ':' + name;
    const d = decodeTgType(row.tgtype);
    const whenRaw = row.when_expr === null || row.when_expr === undefined
      ? null : String(row.when_expr);

    triggers.set(key, {
      key, schema, table, name,
      timing: d.timing,
      level: d.level,
      events: d.events,
      updateColumns: asArray(row.update_columns).map(String),
      fn: String(row.function_name),
      when: normalizeExpr(whenRaw),
      whenRaw,
      constraint: yes(row.is_constraint),
      enabled: String(row.enabled),
    });
  }
  return triggers;
}

// SCOPE. An event trigger is an object of the WHOLE DATABASE, not of a schema —
// and that is exactly what makes it easy to forget to constrain. Every other
// check asks only about --schema; this one without a filter reported Supabase
// platform triggers (pgrst_ddl_watch, issue_pg_cron_access and similar), which
// sit in EVERY project and will never be in someone else's migrations.
//
// We scope by the schema of the function the trigger calls: if that function
// does not belong to a schema we are checking, the trigger is not ours either.
/**
 * @param {Driver} driver
 * @param {{ schemas?: string[] }} [opts]
 * @returns {Promise<Map<string, EventTriggerRecord>>}
 */
async function introspectEventTriggers(driver, opts = {}) {
  const schemas = opts.schemas || ['public'];
  const rows = await driver.query(EVENT_TRIGGERS_SQL);
  /** @type {Map<string, EventTriggerRecord>} */
  const out = new Map();
  for (const row of rows) {
    if (!schemas.includes(String(row.function_schema))) continue;
    const name = String(row.name);
    out.set(name, {
      key: name, name,
      event: String(row.event),
      tags: asArray(row.tags).map((x) => String(x).toUpperCase()).sort(),
      fn: String(row.function_name),
      enabled: String(row.enabled),
    });
  }
  return out;
}

module.exports = {
  introspect, introspectTables, introspectPolicies,
  introspectTriggers, introspectEventTriggers, decodeTgType,
  TRIGGERS_SQL, EVENT_TRIGGERS_SQL,
  introspectColumnAcls, introspectDefaultAcl,
  parseTableAcl, defaultAclKey, PRIV_LETTERS, COLUMNS_SQL, DEFAULT_ACL_SQL,
  FUNCTIONS_SQL, TABLES_SQL, POLICIES_SQL,
  parseAclItem, parseProconfig, searchPathOf,
};
