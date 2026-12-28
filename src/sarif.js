'use strict';

// ---------------------------------------------------------------------------
// SARIF 2.1.0 output
// ---------------------------------------------------------------------------
//
// WHY. A terminal report has to be remembered and run. An annotation on a
// line in a pull request speaks up on its own. That is the whole difference.
//
// A SUBSET, NOT THE WHOLE STANDARD. SARIF has many more fields than GitHub
// code scanning reads. We emit what GitHub actually uses — the rest would
// only enlarge the file and give the illusion that it means something.
//
// PATHS. `artifactLocation.uri` MUST be a relativeUri against the repository
// root and written with forward slashes, otherwise GitHub will not match it
// to a file and the alert will appear without an anchor. Hence --sarif-base.
//
// ANCHOR FOR OBJECTS THAT ARE NOT IN THE MIGRATIONS. A finding "in the
// database, missing from migrations" by definition has no source file.
// GitHub will not show an alert without a location, so we anchor such
// findings on the NEWEST migration, on the first line, and we say so
// plainly in the message. The anchor points at a place in the migration
// set; it does not claim that the bug sits in that file.

const path = require('path');
const crypto = require('crypto');
const { RULES, rule } = require('./rules');
const { total } = require('./compare');
const { sarifReportingDescriptor } = require('./rule-meta');

const SCHEMA = 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json';

/**
 * @param {unknown} v
 * @returns {string[]}
 */
function strings(v) {
  if (!Array.isArray(v)) return [];
  return v.map((x) => String(x));
}

/**
 * @param {unknown} v
 * @returns {Record<string, unknown>[]}
 */
function records(v) {
  if (!Array.isArray(v)) return [];
  /** @type {Record<string, unknown>[]} */
  const out = [];
  for (const item of v) {
    if (item && typeof item === 'object') out.push(/** @type {Record<string, unknown>} */ (item));
  }
  return out;
}

/**
 * @param {unknown} v
 * @returns {{ role?: string, why?: string, values?: string[] } | null}
 */
function suggestionOf(v) {
  if (!v || typeof v !== 'object') return null;
  return /** @type {{ role?: string, why?: string, values?: string[] }} */ (v);
}

/**
 * @param {unknown} v
 * @returns {{ createdIn?: string | null, line?: number } | null}
 */
function defOf(v) {
  if (!v || typeof v !== 'object') return null;
  return /** @type {{ createdIn?: string | null, line?: number }} */ (v);
}

/**
 * @param {unknown} v
 * @returns {Loc | null}
 */
function locOf(v) {
  const def = defOf(v);
  if (!def || typeof def.createdIn !== 'string') return null;
  return { file: def.createdIn, line: def.line || 1 };
}

// Everything is `note`. The rationale is in the README, the "In CI" section.
const POZIOM = 'note';

/**
 * @typedef {import('./types').Finding} Finding
 * @typedef {import('./types').Touch} Touch
 * @typedef {{ file: string, line: number }} Loc
 * @typedef {{
 *   key: string,
 *   declaredIn?: string | null,
 *   declaredLine?: number,
 *   touched?: Touch[],
 *   roles?: { kind?: string, role?: string, inMigrations?: unknown, inDb?: unknown }[],
 *   flags?: { what?: string, flag?: string, inMigrations?: unknown, inDb?: unknown }[],
 *   diffs?: { what?: string, inMigrations?: unknown, inDb?: unknown, soft?: boolean }[],
 *   def?: Record<string, unknown>,
 *   attrs?: unknown,
 *   owner?: string | null,
 *   suggestion?: { role?: string, why?: string, values?: string[] } | null,
 *   excusedByDefinerCaller?: boolean,
 *   where?: string,
 *   kind?: string | null,
 *   rls?: boolean,
 *   force?: boolean,
 *   columns?: { column?: string, role?: string, inMigrations?: string, inDb?: string }[],
 *   cmd?: string
 * }} DriftItem
 * @typedef {{
 *   result: import('./types').CompareResult,
 *   expectedInfo: import('./types').ExpectedImage,
 *   intent?: import('./types').CompareItem[] | null,
 *   tableResult?: import('./types').CompareResult | null,
 *   policyResult?: import('./types').CompareResult | null,
 *   rlsIntent?: import('./types').CompareItem[] | null,
 *   secdef?: import('./types').CompareItem[] | null,
 *   tableGrants?: import('./types').CompareItem[] | null,
 *   triggerResult?: import('./types').CompareResult | null,
 *   eventTriggerResult?: import('./types').CompareResult | null,
 *   options?: { schemas?: string[] }
 * }} SarifCtx
 */

/**
 * @param {number} n
 * @param {string} jeden
 * @param {string} kilka
 * @param {string} wiele
 * @returns {string}
 */
function plural(n, jeden, kilka, wiele) {
  if (n === 1) return n + ' ' + jeden;
  const t = n % 10;
  const h = n % 100;
  return n + ' ' + (t >= 2 && t <= 4 && !(h >= 12 && h <= 14) ? kilka : wiele);
}

/**
 * @param {string} lang
 * @param {string} en
 * @param {string} pl
 * @returns {string}
 */
function tr(lang, en, pl) {
  return lang === 'pl' ? pl : en;
}

const TOKEN = {
  'brak-w-bazie': { en: 'missing in the database', pl: 'brak-w-bazie' },
  'brak-w-migracji': { en: 'missing in the migrations', pl: 'brak-w-migracji' },
  'inna-opcja-nadawania': { en: 'different grant option', pl: 'inna-opcja-nadawania' },
  'w obu': { en: 'in both', pl: 'w obu' },
  'w migracjach': { en: 'in migrations', pl: 'w migracjach' },
  'w bazie': { en: 'in the database', pl: 'w bazie' },
  polecenie: { en: 'command', pl: 'polecenie' },
  rodzaj: { en: 'kind', pl: 'rodzaj' },
  zdarzenia: { en: 'events', pl: 'zdarzenia' },
  stan: { en: 'state', pl: 'stan' },
  funkcja: { en: 'function', pl: 'funkcja' },
  moment: { en: 'timing', pl: 'moment' },
  poziom: { en: 'level', pl: 'poziom' },
  zdarzenie: { en: 'event', pl: 'zdarzenie' },
  jest: { en: 'present', pl: 'jest' },
  brak: { en: 'absent', pl: 'brak' },
  wlaczony: { en: 'enabled', pl: 'wlaczony' },
  WYLACZONY: { en: 'DISABLED', pl: 'WYLACZONY' },
  'tylko replika': { en: 'replica only', pl: 'tylko replika' },
  zawsze: { en: 'always', pl: 'zawsze' },
  'WHEN — tresc': { en: 'WHEN — body', pl: 'WHEN — tresc' },
  'USING — tresc': { en: 'USING — body', pl: 'USING — tresc' },
  'WITH CHECK — tresc': { en: 'WITH CHECK — body', pl: 'WITH CHECK — tresc' },
  'brak-search-path': { en: 'no-search-path', pl: 'brak-search-path' },
  'bez-pg_temp': { en: 'missing-pg_temp', pl: 'bez-pg_temp' },
  'pg_temp-nie-na-koncu': { en: 'pg_temp-not-last', pl: 'pg_temp-nie-na-koncu' },
  tabelowy: { en: 'table', pl: 'tabelowy' },
  zdarzeniowy: { en: 'event', pl: 'zdarzeniowy' },
  '(nic)': { en: '(none)', pl: '(nic)' },
  '(wszystkie)': { en: '(all)', pl: '(wszystkie)' },
  '(nie ustawiony)': { en: '(not set)', pl: '(nie ustawiony)' },
};

/**
 * @param {string} lang
 * @param {unknown} value
 * @returns {unknown}
 */
function show(lang, value) {
  if (typeof value !== 'string' || !Object.prototype.hasOwnProperty.call(TOKEN, value)) return value;
  const token = TOKEN[/** @type {keyof typeof TOKEN} */ (value)];
  return lang === 'pl' ? token.pl : token.en;
}

/**
 * @param {string} lang
 * @param {unknown} value
 * @returns {unknown}
 */
function showSearchPath(lang, value) {
  return value === '(nie ustawiony)' ? tr(lang, '(not set)', '(nie ustawiony)') : value;
}

/**
 * @param {string} lang
 * @param {unknown} value
 * @returns {unknown}
 */
function showGrantList(lang, value) {
  return value === '(nic)' ? tr(lang, '(none)', '(nic)') : value;
}

/** The last place in the migrations that touched this object. */
/**
 * @param {Touch[] | undefined} touched
 * @returns {Loc | null}
 */
function fromTouched(touched) {
  if (!touched || !touched.length) return null;
  const t = touched[touched.length - 1];
  return t && t.file ? { file: t.file, line: t.line || 1 } : null;
}

/**
 * Collects every finding into one flat list.
 * `file` may be null — then the anchor lands on the newest migration.
 */
/**
 * @param {SarifCtx} ctx
 * @param {string} lang
 * @returns {Finding[]}
 */
function collectFindings(ctx, lang) {
  const language = lang === 'pl' ? 'pl' : 'en';
  /** @type {Finding[]} */
  const w = [];
  const counts = {
    funkcji: ctx.expectedInfo.functions.size,
    tabel: ctx.expectedInfo.tables.size,
    polityk: ctx.expectedInfo.policies.size,
    wyzwalaczy: ctx.expectedInfo.triggers.size,
  };
  /**
   * @param {number} n
   * @param {string} jeden
   * @param {string} kilka
   * @param {string} wiele
   * @param {string} enOne
   * @param {string} enMany
   */
  const population = (n, jeden, kilka, wiele, enOne, enMany) => language === 'pl'
    ? '  (sprawdzono ' + plural(n, jeden, kilka, wiele) + ')'
    : '  (checked ' + n + ' ' + (n === 1 ? enOne : enMany) + ')';

  /**
   * @param {string} ruleId
   * @param {string} key
   * @param {string} msg
   * @param {Loc | null} loc
   */
  const add = (ruleId, key, msg, loc) => {
    w.push({ ruleId, key, message: msg, file: loc ? loc.file : null, line: loc ? loc.line : 1 });
  };

  // --- functions -------------------------------------------------------------
  for (const d of ctx.result.different) {
    const loc = fromTouched(d.touched) || (d.declaredIn ? { file: d.declaredIn, line: d.declaredLine || 1 } : null);
    for (const r of records(d.roles)) {
      const co = r.kind === 'brak-w-bazie'
        ? tr(language,
          'migrations grant EXECUTE to role ' + r.role + ', the database does not have that grant',
          'migracje nadaja EXECUTE roli ' + r.role + ', w bazie tego nadania nie ma')
        : r.kind === 'brak-w-migracji'
          ? tr(language,
            'the database has EXECUTE for role ' + r.role + ', the migrations do not have that grant',
            'baza ma EXECUTE dla roli ' + r.role + ', w migracjach tego nadania nie ma')
          : tr(language,
            'role ' + r.role + ' differs in the WITH GRANT OPTION',
            'rola ' + r.role + ' rozni sie opcja WITH GRANT OPTION');
      add('supadrift/function-grant-drift', d.key + '|' + r.role,
        d.text + ' — ' + co + '.' + population(counts.funkcji, 'funkcje', 'funkcje', 'funkcji', 'function', 'functions'), loc);
    }
    for (const a of records(d.attrs)) {
      add('supadrift/function-attribute-drift', d.key + '|' + a.what,
        d.text + ' — ' + a.what + ': '
        + tr(language, 'migrations', 'migracje') + ' "' + showSearchPath(language, a.inMigrations) + '", '
        + tr(language, 'database', 'baza') + ' "' + showSearchPath(language, a.inDb) + '".', loc);
    }
  }
  for (const d of ctx.result.onlyInMigrations) {
    add('supadrift/function-missing-in-db', d.key,
      d.text + ' — ' + tr(language,
        'present in the migrations, missing from the database.',
        'jest w migracjach, nie ma jej w bazie.'),
      d.declaredIn ? { file: d.declaredIn, line: d.declaredLine || 1 } : null);
  }
  for (const d of ctx.result.onlyInDb) {
    add('supadrift/function-missing-in-migrations', d.key,
      d.text + ' — ' + tr(language,
        'present in the database (owner ' + d.owner + '), missing from every migration.',
        'jest w bazie (wlasciciel ' + d.owner + '), nie ma jej w zadnej migracji.'), null);
  }
  for (const f of ctx.intent || []) {
    const loc = fromTouched(f.touched) || (f.declaredIn ? { file: f.declaredIn, line: f.declaredLine || 1 } : null);
    const hint = suggestionOf(f.suggestion) && !f.excusedByDefinerCaller
      ? tr(language,
        ' The missing half of the pair is most likely: grant execute on function ' + f.text
          + ' to ' + (suggestionOf(f.suggestion) || {}).role + ';',
        ' Brakujaca polowa pary najpewniej: grant execute on function ' + f.text
          + ' to ' + (suggestionOf(f.suggestion) || {}).role + ';')
      : '';
    add('supadrift/function-unreachable', f.key,
      f.text + ' — ' + tr(language,
        'after revoke no EXECUTE grant remains (dead: ' + show(language, f.where) + ').',
        'po revoke nie zostalo zadne nadanie EXECUTE (martwa: ' + f.where + ').')
      + hint, loc);
  }
  for (const f of ctx.secdef || []) {
    add('supadrift/security-definer-search-path', f.key,
      f.text + ' — ' + show(language, f.kind) + ' (' + show(language, f.where) + '). '
      + tr(language, 'Fix: alter function ', 'Poprawka: alter function ')
      + f.text + ' set search_path = ' + ((suggestionOf(f.suggestion) || {}).values || []).join(', ') + ';',
      f.declaredIn ? { file: f.declaredIn, line: f.declaredLine || 1 } : null);
  }

  // --- tables ----------------------------------------------------------------
  if (ctx.tableResult) {
    for (const d of ctx.tableResult.different) {
      const loc = fromTouched(d.touched) || (d.declaredIn ? { file: d.declaredIn, line: d.declaredLine || 1 } : null);
      for (const f of records(d.flags)) {
        const flagLabel = f.flag === 'rls' ? 'ROW LEVEL SECURITY' : 'FORCE ROW LEVEL SECURITY';
        add('supadrift/table-rls-drift', d.key + '|' + f.flag,
          d.text + ' — ' + flagLabel + ': '
          + tr(language, 'migrations ', 'migracje ')
          + (f.inMigrations ? tr(language, 'enabled', 'wlaczone') : tr(language, 'disabled', 'wylaczone'))
          + tr(language, ', database ', ', baza ')
          + (f.inDb ? tr(language, 'enabled', 'wlaczone') : tr(language, 'disabled', 'wylaczone')) + '.'
          + population(counts.tabel, 'tabele', 'tabele', 'tabel', 'table', 'tables'), loc);
      }
    }
    for (const d of ctx.tableResult.onlyInMigrations) {
      add('supadrift/table-missing-in-db', d.key,
        d.text + ' — ' + tr(language,
          'present in the migrations, missing from the database.',
          'jest w migracjach, nie ma jej w bazie.'),
        d.declaredIn ? { file: d.declaredIn, line: d.declaredLine || 1 } : null);
    }
    for (const d of ctx.tableResult.onlyInDb) {
      add('supadrift/table-missing-in-migrations', d.key,
        d.text + ' — ' + tr(language,
          'present in the database (RLS ' + (d.rls ? 'enabled' : 'DISABLED')
            + '), missing from every migration.',
          'jest w bazie (RLS ' + (d.rls ? 'wlaczone' : 'WYLACZONE')
            + '), nie ma jej w zadnej migracji.'), null);
    }
  }
  for (const d of ctx.tableGrants || []) {
    const loc = d.declaredIn ? { file: d.declaredIn, line: d.declaredLine || 1 } : null;
    for (const r of records(d.roles)) {
      add('supadrift/table-grant-drift', d.key + '|' + r.role,
        d.text + ' — ' + tr(language, 'role ', 'rola ') + r.role + ': '
        + tr(language, 'migrations', 'migracje') + ' [' + showGrantList(language, r.inMigrations) + '], '
        + tr(language, 'database', 'baza') + ' [' + showGrantList(language, r.inDb) + '].', loc);
    }
    for (const c of records(d.columns)) {
      add('supadrift/table-grant-drift', d.key + '|' + c.column + '|' + c.role,
        d.text + ', ' + tr(language, 'column ', 'kolumna ') + c.column
        + tr(language, ', role ', ', rola ') + c.role
        + ': ' + tr(language, 'migrations', 'migracje') + ' [' + showGrantList(language, c.inMigrations) + '], '
        + tr(language, 'database', 'baza') + ' [' + showGrantList(language, c.inDb) + '].', loc);
    }
  }
  for (const f of ctx.rlsIntent || []) {
    add('supadrift/rls-without-policy', f.key,
      f.text + ' — ' + tr(language,
        'RLS enabled with zero policies (' + show(language, f.where) + '); FORCE '
          + (f.force ? 'enabled' : 'disabled') + '. If that is intentional, add the table '
          + 'to allowNoPolicy in supadrift.json.',
        'RLS wlaczone przy zerze polityk (' + f.where + '); FORCE '
          + (f.force ? 'wlaczone' : 'wylaczone') + '. Jesli tak ma byc, dopisz tabele '
          + 'do allowNoPolicy w supadrift.json.'),
      f.declaredIn ? { file: f.declaredIn, line: f.declaredLine || 1 } : null);
  }

  // --- policies --------------------------------------------------------------
  if (ctx.policyResult) {
    for (const d of ctx.policyResult.different) {
      const loc = locOf(d.def);
      for (const f of records(d.diffs)) {
        add('supadrift/policy-drift', d.key + '|' + f.what,
          d.text + ' — ' + show(language, f.what) + ': '
          + tr(language, 'migrations', 'migracje') + ' "' + show(language, f.inMigrations) + '", '
          + tr(language, 'database', 'baza') + ' "' + show(language, f.inDb) + '".'
          + (f.soft ? tr(language,
            ' Postgres rewrites expressions in its own form, so this difference may be only another spelling of the same thing.',
            ' Postgres przepisuje wyrazenia po swojemu, wiec ta roznica moze byc tylko innym zapisem tego samego.') : '')
          + population(counts.polityk, 'polityke', 'polityki', 'polityk', 'policy', 'policies'), loc);
      }
    }
    for (const d of ctx.policyResult.onlyInMigrations) {
      add('supadrift/policy-missing-in-db', d.key,
        d.text + ' — ' + d.cmd + tr(language, ' for ', ' dla ') + strings(d.roles).join(', ')
        + '; ' + tr(language,
          'present in the migrations, missing from the database.',
          'jest w migracjach, nie ma w bazie.'),
        locOf(d.def));
    }
    for (const d of ctx.policyResult.onlyInDb) {
      add('supadrift/policy-missing-in-migrations', d.key,
        d.text + ' — ' + d.cmd + tr(language, ' for ', ' dla ') + strings(d.roles).join(', ')
        + '; ' + tr(language,
          'present in the database, missing from the migrations.',
          'jest w bazie, nie ma w migracjach.'),
        null);
    }
  }

  // --- triggers --------------------------------------------------------------
  for (const res of [ctx.triggerResult, ctx.eventTriggerResult]) {
    if (!res) continue;
    for (const d of res.different) {
      const loc = locOf(d.def);
      for (const f of records(d.diffs)) {
        add('supadrift/trigger-drift', d.key + '|' + f.what,
          d.text + ' — ' + show(language, f.what) + ': '
          + tr(language, 'migrations', 'migracje') + ' "' + show(language, f.inMigrations) + '", '
          + tr(language, 'database', 'baza') + ' "' + show(language, f.inDb) + '".'
          + population(counts.wyzwalaczy, 'wyzwalacz', 'wyzwalacze', 'wyzwalaczy', 'trigger', 'triggers'), loc);
      }
    }
    for (const d of res.onlyInMigrations) {
      add('supadrift/trigger-missing-in-db', d.key,
        d.text + ' — ' + tr(language,
          'present in the migrations, missing from the database; the function exists, but nothing calls it.',
          'jest w migracjach, nie ma go w bazie; funkcja istnieje, ale nic jej nie wola.'),
        locOf(d.def));
    }
    for (const d of res.onlyInDb) {
      add('supadrift/trigger-missing-in-migrations', d.key,
        d.text + ' [' + show(language, d.kind) + '] — ' + tr(language,
          'present in the database, missing from every migration; a fresh environment will not get it.',
          'jest w bazie, nie ma go w zadnej migracji; swieze srodowisko go nie dostanie.'), null);
    }
  }

  return w;
}

/**
 * @param {string} ruleId
 * @param {string} key
 * @returns {string}
 */
function fingerprintOf(ruleId, key) {
  // We separate with a character that cannot appear in a rule id or in an
  // object key — otherwise two different findings could produce the same fingerprintOf.
  return crypto.createHash('sha256')
    .update(ruleId + String.fromCharCode(31) + key)
    .digest('hex')
    .slice(0, 16);
}

/**
 * @param {SarifCtx} ctx
 * @param {{ baseDir: string, migrationsDir: string, version: string, lang?: string }} opts
 * @returns {{ doc: object, warnings: string[], findingCount: number }}
 */
function buildSarif(ctx, opts) {
  const { t } = require('./lang');
  const lang = opts.lang === 'pl' ? 'pl' : 'en';
  const found = collectFindings(ctx, lang);
  /** @type {string[]} */
  const warnings = [];

  // fallbackFile anchor: newest migration, line 1.
  const migrationFiles = ctx.expectedInfo.files || [];
  const fallbackFile = migrationFiles.length ? migrationFiles[migrationFiles.length - 1] : null;

  /** @type {import('./types').RuleDef[]} */
  const usedRules = [];
  /** @type {Map<string, number>} */
  const ruleIndexByName = new Map();
  for (const z of found) {
    if (!ruleIndexByName.has(z.ruleId)) {
      ruleIndexByName.set(z.ruleId, usedRules.length);
      usedRules.push(rule(z.ruleId));
    }
  }

  /** @param {string} file */
  const relativeUri = (file) => {
    const abs = path.resolve(opts.migrationsDir, file);
    const rel = path.relative(opts.baseDir, abs).split(path.sep).join('/');
    if (rel.startsWith('..')) {
      warnings.push(t(lang, 'sarifPathOutside', rel));
    }
    return rel;
  };

  const results = found.map((z) => {
    const withoutFile = !z.file;
    const file = z.file || fallbackFile;
    const tekst = withoutFile
      ? z.message + tr(lang,
        ' This object has no source file in the migrations — the anchor points at the newest migration in the set, not at the error location.',
        ' Ten obiekt nie ma pliku zrodlowego w migracjach — kotwica wskazuje najnowsza migracje w zestawie, a nie miejsce bledu.')
      : z.message;

    /** @type {{ ruleId: string, ruleIndex: number | undefined, level: string, message: { text: string }, partialFingerprints: { supadriftKey: string }, locations?: object[] }} */
    const wynik = {
      ruleId: z.ruleId,
      ruleIndex: ruleIndexByName.get(z.ruleId),
      level: POZIOM,
      message: { text: tekst },
      partialFingerprints: { supadriftKey: fingerprintOf(z.ruleId, z.key || z.ruleId) },
    };
    if (file) {
      wynik.locations = [{
        physicalLocation: {
          artifactLocation: { uri: relativeUri(file) },
          region: { startLine: Math.max(1, z.line || 1) },
        },
      }];
    }
    return wynik;
  });

  const doc = {
    $schema: SCHEMA,
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'supadrift',
          version: opts.version,
          informationUri: 'https://github.com/wojnarowicz-dev/supadrift',
          rules: usedRules.map((r) => sarifReportingDescriptor(r, POZIOM, lang)),
        },
      },
      automationDetails: { id: 'supadrift/' + ((ctx.options && ctx.options.schemas) || ['public']).join('+') },
      results,
    }],
  };

  return { doc, warnings, findingCount: results.length };
}

module.exports = { buildSarif, collectFindings, RULES, total };
