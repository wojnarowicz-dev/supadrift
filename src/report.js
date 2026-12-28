'use strict';

// ---------------------------------------------------------------------------
// Report and ready-to-paste repair migration
// ---------------------------------------------------------------------------
//
// supadrift DOES NOT APPLY the repair. It prints it for you to paste. The
// difference matters: a tool that changes privileges itself must have
// permission to change them — and then it stops being a read-only tool and
// becomes one more thing that can break production at 3 a.m.
//
// Neither the report nor the repair migration contains a credential. The
// database address is shown as host and database name only, without user or
// password.
//
// Default language is English. Polish is selected with --lang pl (or a pl*
// locale), matching the rest of the CLI.

const ROLE_OK = /^[a-z_][a-z0-9_$]*$/;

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
 * @returns {string[]}
 */
function strings(v) {
  if (!Array.isArray(v)) return [];
  return v.map((x) => String(x));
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
 * @typedef {import('./types').Touch} Touch
 * @typedef {import('./types').Lang} Lang
 * @typedef {{
 *   key?: string,
 *   text?: string,
 *   schema?: string,
 *   table?: string,
 *   name?: string,
 *   declaredIn?: string | null,
 *   declaredLine?: number,
 *   touched?: Touch[],
 *   roles?: { role?: string, kind?: string, inMigrations?: string, inDb?: string }[],
 *   declared?: boolean,
 *   securityDefiner?: boolean,
 *   flags?: { what?: string, flag?: string, inMigrations?: unknown, inDb?: unknown }[],
 *   diffs?: { what?: string, inMigrations?: unknown, inDb?: unknown, soft?: boolean }[],
 *   def?: ReportItem,
 *   owner?: string | null,
 *   suggestion?: { role?: string, why?: string, values?: string[] } | null,
 *   callers?: string[],
 *   where?: string,
 *   kind?: string,
 *   baseline?: string[],
 *   columns?: { column?: string, role?: string, inMigrations?: string, inDb?: string }[],
 *   rls?: boolean,
 *   force?: boolean,
 *   cmd?: string,
 *   permissive?: boolean,
 *   using?: string | null,
 *   usingRaw?: string | null,
 *   check?: string | null,
 *   checkRaw?: string | null,
 *   event?: string,
 *   tags?: string[],
 *   fn?: string | null,
 *   enabled?: string,
 *   timing?: string | null,
 *   events?: string[],
 *   updateColumns?: string[],
 *   level?: string,
 *   whenRaw?: string | null,
 *   searchPathInMigrations?: string | null,
 *   searchPathInDb?: string | null,
 *   inMigrations?: unknown,
 *   inDb?: unknown,
 *   excusedByDefinerCaller?: boolean,
 *   file?: string | null,
 *   line?: number,
 *   why?: string,
 *   attrs?: unknown
 * }} ReportItem
 * @typedef {{
 *   onlyInMigrations: ReportItem[],
 *   onlyInDb: ReportItem[],
 *   different: ReportItem[],
 *   manual?: ReportItem[]
 * }} ReportCompare
 * @typedef {{
 *   result: import('./types').CompareResult,
 *   expectedInfo: import('./types').ExpectedImage,
 *   actualInfo: { functions: Map<string, unknown>, tables?: Map<string, unknown>, policies?: Map<string, unknown> },
 *   target: string,
 *   options: import('./types').CliOptions,
 *   lang?: string,
 *   intent?: import('./types').CompareItem[] | null,
 *   tableResult?: import('./types').CompareResult | null,
 *   policyResult?: import('./types').CompareResult | null,
 *   secdef?: import('./types').CompareItem[] | null,
 *   tableGrants?: import('./types').CompareItem[] | null,
 *   triggerResult?: import('./types').CompareResult | null,
 *   eventTriggerResult?: import('./types').CompareResult | null,
 *   rlsIntent?: import('./types').CompareItem[] | null
 * }} ReportCtx
 */

/**
 * @param {unknown} v
 * @returns {ReportItem | null | undefined}
 */
function asItem(v) {
  if (v == null) return v;
  if (typeof v !== 'object') return null;
  return /** @type {ReportItem} */ (v);
}

/**
 * @param {string} role
 * @returns {string}
 */
function q(role) {
  return ROLE_OK.test(role) ? role : '"' + role.replace(/"/g, '""') + '"';
}

const { enabledText, total } = require('./compare');

const RULE = '-'.repeat(74);

/**
 * @param {ReportCtx | null | undefined} ctx
 * @returns {Lang}
 */
function langOf(ctx) {
  if (ctx && ctx.options && ctx.options.lang === 'pl') return 'pl';
  if (ctx && ctx.lang === 'pl') return 'pl';
  return 'en';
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
  'w obu': { en: 'in both', pl: 'w obu' },
  'w migracjach': { en: 'in migrations', pl: 'w migracjach' },
  'w bazie': { en: 'in the database', pl: 'w bazie' },
  tabelowy: { en: 'table', pl: 'tabelowy' },
  zdarzeniowy: { en: 'event', pl: 'zdarzeniowy' },
  'brak-search-path': { en: 'no-search-path', pl: 'brak-search-path' },
  'bez-pg_temp': { en: 'missing-pg_temp', pl: 'bez-pg_temp' },
  'pg_temp-nie-na-koncu': { en: 'pg_temp-not-last', pl: 'pg_temp-nie-na-koncu' },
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
  '(nic)': { en: '(none)', pl: '(nic)' },
  '(wszystkie)': { en: '(all)', pl: '(wszystkie)' },
  '(nie ustawiony)': { en: '(not set)', pl: '(nie ustawiony)' },
  wlaczony: { en: 'enabled', pl: 'wlaczony' },
  WYLACZONY: { en: 'DISABLED', pl: 'WYLACZONY' },
  'tylko replika': { en: 'replica only', pl: 'tylko replika' },
  zawsze: { en: 'always', pl: 'zawsze' },
  nieobslugiwane: { en: 'unmodelled', pl: 'nieobslugiwane' },
  hurtowe: { en: 'bulk', pl: 'hurtowe' },
  'bez-podpisu': { en: 'no-signature', pl: 'bez-podpisu' },
  'WHEN — tresc': { en: 'WHEN — body', pl: 'WHEN — tresc' },
  'USING — tresc': { en: 'USING — body', pl: 'USING — tresc' },
  'WITH CHECK — tresc': { en: 'WITH CHECK — body', pl: 'WITH CHECK — tresc' },
};

const NOTE_TEXT = {
  'DROP OWNED — moze usunac funkcje i uprawnienia':
    'DROP OWNED — can drop functions and privileges',
  'SECURITY LABEL — nie modelowane':
    'SECURITY LABEL — not modelled',
  'REASSIGN OWNED — zmienia wlasciciela funkcji':
    'REASSIGN OWNED — changes the function owner',
  'ALTER DEFAULT PRIVILEGES — zmienia uprawnienia funkcji tworzonych pozniej, nie jest modelowane':
    'ALTER DEFAULT PRIVILEGES — changes privileges of functions created later; not modelled',
  'blok DO zawiera GRANT/REVOKE — dynamiczny SQL nie jest odgrywany przez supadrift':
    'DO block contains GRANT/REVOKE — dynamic SQL is not replayed by supadrift',
  'inna funkcja z tego samego pliku migracji':
    'another function in the same migration file',
  'najczestsza rola w tym zestawie migracji':
    'the most common role in this set of migrations',
  'dopisane pg_temp na koncu istniejacej listy':
    'pg_temp appended to the existing list',
  'pusta sciezka zostaje pusta':
    'the empty path stays empty',
  'ustawienie zalecane w dokumentacji Postgresa':
    'the setting recommended in the Postgres documentation',
};

/**
 * @param {string} lang
 * @param {unknown} value
 * @returns {string}
 */
function show(lang, value) {
  if (value == null) return '';
  const s = String(value);
  if (Object.prototype.hasOwnProperty.call(TOKEN, s)) {
    const token = TOKEN[/** @type {keyof typeof TOKEN} */ (s)];
    return (lang === 'pl' ? token.pl : token.en) || token.en;
  }
  if (lang !== 'pl' && s.includes('(nic)')) return s.split('(nic)').join('(none)');
  if (lang !== 'pl' && Object.prototype.hasOwnProperty.call(NOTE_TEXT, s)) {
    return NOTE_TEXT[/** @type {keyof typeof NOTE_TEXT} */ (s)];
  }
  if (lang !== 'pl') {
    const grantAll = /^(GRANT|REVOKE) ON ALL ([A-Z]+) IN SCHEMA — obejmuje funkcje, ale nie jest modelowane wprost$/.exec(s);
    if (grantAll) {
      return grantAll[1] + ' ON ALL ' + grantAll[2]
        + ' IN SCHEMA — covers functions, but is not modelled directly';
    }
    const noSig = /^uprawnienie do (.+) bez listy argumentow — nie da sie wskazac przeciazenia$/.exec(s);
    if (noSig) {
      return 'privilege on ' + noSig[1] + ' without an argument list — the overload cannot be identified';
    }
    const majority = /^(\d+) (inna funkcja|inne funkcje|innych funkcji) SECURITY DEFINER w tym zestawie ma dokladnie takie ustawienie$/.exec(s);
    if (majority) {
      const n = Number(majority[1]);
      return n + (n === 1
        ? ' other SECURITY DEFINER function in this set has exactly this setting'
        : ' other SECURITY DEFINER functions in this set have exactly this setting');
    }
  }
  return s;
}

/**
 * @param {ReportCtx} ctx
 * @returns {string}
 */
function renderReport(ctx) {
  const lang = langOf(ctx);
  const { result, expectedInfo, actualInfo, target, options } = ctx;
  /** @type {string[]} */
  const L = [];

  L.push(tr(lang,
    'supadrift — migration and database drift',
    'supadrift — rozjazd migracji i bazy'));
  L.push(RULE);
  L.push(tr(lang, 'migrations : ', 'migracje : ') + options.migrationsDir);
  L.push('           ' + expectedInfo.files.length + tr(lang, ' files, ', ' plikow, ')
    + expectedInfo.functions.size + tr(lang, ' functions, ', ' funkcji, ')
    + expectedInfo.stats.grants + ' grant / '
    + expectedInfo.stats.revokes + ' revoke'
    + (options.asOf ? tr(lang, '   [as of ', '   [stan na ') + options.asOf + ']' : ''));
  L.push(tr(lang, 'database   : ', 'baza     : ') + target);
  L.push('           ' + actualInfo.functions.size
    + tr(lang, ' functions in schema ', ' funkcji w schemacie ')
    + options.schemas.join(', '));
  const tbl = ctx.tableResult;
  if (tbl) {
    L.push('           ' + ctx.expectedInfo.tables.size
      + tr(lang, ' tables in migrations, ', ' tabel w migracjach, ')
      + (ctx.actualInfo.tables || new Map()).size + tr(lang, ' in the database', ' w bazie'));
  }
  if (ctx.policyResult) {
    L.push('           ' + ctx.expectedInfo.policies.size
      + tr(lang, ' policies in migrations, ', ' polityk w migracjach, ')
      + (ctx.actualInfo.policies || new Map()).size + tr(lang, ' in the database', ' w bazie'));
  }
  // This line is the only place a reader learns WHAT was checked. If a check
  // ran, it must be named here — otherwise "clean" means less than it appears.
  const scopeLines = [tr(lang,
    'functions — EXECUTE (grant / revoke)',
    'funkcje — EXECUTE (grant / revoke)')];
  if (ctx.intent) scopeLines.push(tr(lang, 'intent check', 'kontrola zamiaru'));
  if (ctx.secdef) scopeLines.push('SECURITY DEFINER — search_path');
  if (tbl) scopeLines.push(tr(lang, 'tables — RLS and FORCE', 'tabele — RLS i FORCE'));
  if (ctx.tableGrants) {
    scopeLines.push(tr(lang, 'grants on tables and columns', 'nadania na tabelach i kolumnach'));
  }
  if (ctx.policyResult) scopeLines.push(tr(lang, 'policies', 'polityki'));
  if (ctx.rlsIntent) scopeLines.push(tr(lang, 'RLS with no policies', 'RLS bez polityk'));
  if (ctx.triggerResult) {
    scopeLines.push(tr(lang, 'table and event triggers', 'wyzwalacze tabelowe i zdarzeniowe'));
  }
  L.push(tr(lang, 'checks     : ', 'scopeLines   : ') + scopeLines.length
    + tr(lang, ' checks', ' kontrol'));
  for (const z of scopeLines) L.push('           - ' + z);
  L.push('');

  const n = result.onlyInMigrations.length + result.onlyInDb.length + result.different.length;
  const intent = ctx.intent || [];
  const nt = tbl ? tbl.onlyInMigrations.length + tbl.onlyInDb.length + tbl.different.length : 0;
  const pl = ctx.policyResult;
  const np = pl ? pl.onlyInMigrations.length + pl.onlyInDb.length + pl.different.length : 0;
  const bareCount = (ctx.rlsIntent || []).length;
  const sdCount = (ctx.secdef || []).length;
  const tgCount = (ctx.tableGrants || []).length;
  const trCount = (ctx.triggerResult ? total(ctx.triggerResult) : 0)
    + (ctx.eventTriggerResult ? total(ctx.eventTriggerResult) : 0);
  const manCount = (ctx.triggerResult ? (ctx.triggerResult.manual || []).length : 0)
    + (ctx.eventTriggerResult ? (ctx.eventTriggerResult.manual || []).length : 0);

  if (n === 0 && intent.length === 0 && nt === 0 && np === 0 && bareCount === 0 && sdCount === 0 && tgCount === 0 && trCount === 0) {
    L.push(tr(lang, 'CLEAN.', 'CZYSTO.'));
    L.push('');
    L.push(tr(lang,
      'Every function from the migrations exists in the database and has',
      'Kazda funkcja z migracji istnieje w bazie i ma kogo, kto moze ja'));
    L.push(tr(lang,
      'someone who can call it; EXECUTE grants match role for role.',
      'wywolac; nadania EXECUTE zgadzaja sie co do roli.'));
    if (tbl) {
      L.push(tr(lang,
        'RLS and FORCE on tables are the same on both sides.',
        'RLS i FORCE na tabelach sa takie same po obu stronach.'));
    }
    if (pl) {
      L.push(tr(lang,
        'Policies match on command, roles, and expression bodies.',
        'Polityki zgadzaja sie co do polecenia, rol i tresci wyrazen.'));
    }
    if (ctx.secdef) {
      L.push(tr(lang,
        'Every SECURITY DEFINER function has search_path with pg_temp last.',
        'Kazda funkcja SECURITY DEFINER ma search_path z pg_temp na koncu.'));
    }
    if (ctx.tableGrants) {
      L.push(tr(lang,
        'Table and column grants match privilege for privilege.',
        'Nadania na tabelach i kolumnach zgadzaja sie co do uprawnienia.'));
    }
    if (ctx.triggerResult) {
      L.push(tr(lang, 'Triggers are the same on both sides', 'Wyzwalacze sa po obu stronach te same')
        + (manCount
          ? tr(lang, ' (apart from agreed manual steps, below).', ' (poza uzgodnionymi krokami recznymi, nizej).')
          : '.'));
    }
  } else {
    L.push(tr(lang, 'function drift              : ', 'rozjazd funkcji            : ') + n);
    if (ctx.intent) {
      L.push(tr(lang, 'no callable role            : ', 'nie ma kto wolac           : ') + intent.length);
    }
    if (ctx.secdef) {
      L.push(tr(lang, 'search_path without pg_temp : ', 'search_path bez pg_temp    : ') + sdCount);
    }
    if (tbl) {
      L.push(tr(lang, 'table RLS/FORCE drift       : ', 'rozjazd tabel RLS/FORCE    : ') + nt);
    }
    if (ctx.tableGrants) {
      L.push(tr(lang, 'table grant drift           : ', 'rozjazd nadan na tabelach  : ') + tgCount);
    }
    if (pl) L.push(tr(lang, 'policy drift                : ', 'rozjazd polityk            : ') + np);
    if (ctx.rlsIntent) {
      L.push(tr(lang, 'RLS with no policy at all   : ', 'RLS bez zadnej polityki    : ') + bareCount);
    }
    if (ctx.triggerResult) {
      L.push(tr(lang, 'trigger drift               : ', 'rozjazd wyzwalaczy         : ') + trCount);
    }
  }
  L.push('');

  section(L, tr(lang, 'IN BOTH, BUT DIFFERENT', 'JEST W OBU, ALE INACZEJ'), result.different.length, () => {
    for (const d of result.different) {
      L.push('  ' + d.text);
      for (const r of records(d.roles)) {
        if (r.kind === 'brak-w-bazie') {
          L.push('      ' + pad(q(String(r.role || ''))) + tr(lang,
            ' migrations grant EXECUTE, the database does NOT have this grant',
            ' migracja nadaje EXECUTE, w bazie tego nadania NIE MA'));
        } else if (r.kind === 'brak-w-migracji') {
          L.push('      ' + pad(q(String(r.role || ''))) + tr(lang,
            ' the database has EXECUTE, the migrations do NOT have this grant',
            ' baza ma EXECUTE, w migracjach tego nadania NIE MA'));
        } else {
          L.push('      ' + pad(q(String(r.role || ''))) + ' WITH GRANT OPTION: '
            + tr(lang, 'migrations ', 'migracja ') + yn(lang, r.inMigrations)
            + tr(lang, ', database ', ', baza ') + yn(lang, r.inDb));
        }
      }
      for (const at of records(d.attrs)) {
        L.push('      ' + show(lang, at.what));
        L.push(tr(lang, '          migrations: ', '          migracje: ') + show(lang, at.inMigrations));
        L.push(tr(lang, '          database  : ', '          baza    : ') + show(lang, at.inDb));
      }
      const last = lastTouch(lang, d.touched);
      if (last) L.push(tr(lang, '      last privilege change in migrations: ', '      ostatnia zmiana uprawnien w migracjach: ') + last);
      else if (d.declaredIn) L.push(tr(lang, '      created in: ', '      utworzona w: ') + d.declaredIn);
      L.push('');
    }
  });

  section(L, tr(lang, 'IN MIGRATIONS, NOT IN THE DATABASE', 'JEST W MIGRACJI, NIE MA W BAZIE'), result.onlyInMigrations.length, () => {
    for (const d of result.onlyInMigrations) {
      L.push('  ' + d.text);
      L.push('      ' + (d.declared
        ? tr(lang,
          'created in migration ' + d.declaredIn + ', missing from the database',
          'utworzona w migracji ' + d.declaredIn + ', w bazie jej nie ma')
        : tr(lang,
          'migrations grant privileges on it, but never create it',
          'migracje nadaja jej uprawnienia, ale nigdzie jej nie tworza')));
      if (strings(d.roles).length) {
        L.push(tr(lang, '      migrations grant EXECUTE to: ', '      migracje nadaja EXECUTE dla: ')
          + strings(d.roles).join(', '));
      }
      L.push('');
    }
  });

  section(L, tr(lang, 'IN THE DATABASE, NOT IN MIGRATIONS', 'JEST W BAZIE, NIE MA W MIGRACJI'), result.onlyInDb.length, () => {
    for (const d of result.onlyInDb) {
      L.push('  ' + d.text);
      L.push(tr(lang, '      owner: ', '      wlasciciel: ') + d.owner
        + (d.securityDefiner ? ', SECURITY DEFINER' : '')
        + tr(lang, '; EXECUTE for: ', '; EXECUTE dla: ')
        + (strings(d.roles).length ? strings(d.roles).join(', ') : tr(lang, '(nobody except the owner)', '(nikt poza wlascicielem)')));
      L.push('');
    }
  });

  section(L, tr(lang, 'NO CALLABLE ROLE', 'NIE MA KTO WOLAC'), intent.length, () => {
    L.push(tr(lang,
      'After a revoke from `public` no EXECUTE grant remains. Only the owner',
      'Po revoke od `public` nie zostalo zadne nadanie EXECUTE. Funkcje moze'));
    L.push(tr(lang,
      'can call the function, and no Supabase client is the owner:',
      'wywolac wylacznie jej wlasciciel, a zaden klient Supabase nim nie jest:'));
    L.push(tr(lang,
      'edge functions run as service_role, the browser as anon or',
      'edge functions chodza jako service_role, przegladarka jako anon albo'));
    L.push(tr(lang,
      'authenticated. This is NOT drift — files and database can match',
      'authenticated. To NIE jest rozjazd — pliki i baza moga sie tu zgadzac'));
    L.push(tr(lang,
      'exactly and both be wrong.',
      'co do znaku i obie byc w bledzie.'));
    L.push('');
    for (const f of intent) {
      L.push('  ' + f.text + tr(lang, '     dead: ', '     martwa: ') + show(lang, f.where));
      if (f.owner) {
        L.push(tr(lang,
          '      apart from the owner (' + f.owner + ') nobody holds EXECUTE',
          '      poza wlascicielem (' + f.owner + ') EXECUTE nie ma nikt'));
      } else {
        L.push(tr(lang,
          '      apart from the owner nobody holds EXECUTE',
          '      poza wlascicielem EXECUTE nie ma nikt'));
      }

      const rev = lastRevoke(lang, f.touched);
      if (rev) L.push(tr(lang, '      revoke without a matching grant: ', '      revoke bez pary: ') + rev);
      else if (f.declaredIn) L.push(tr(lang, '      created in: ', '      utworzona w: ') + f.declaredIn);

      if (f.excusedByDefinerCaller) {
        L.push(tr(lang, '      called from SECURITY DEFINER: ', '      wolana z SECURITY DEFINER: ')
          + strings(f.callers).join(', '));
        L.push(tr(lang,
          '      during that call the current user is the owner, so missing',
          '      przy takim wywolaniu biezacym uzytkownikiem jest wlasciciel,'));
        L.push(tr(lang,
          '      grants may be intentional — check, and if so add it to --allow-owner-only',
          '      wiec brak nadan moze byc zamierzony — sprawdz i, jesli tak,'));
        if (lang === 'pl') L.push('      dopisz ja do --allow-owner-only');
      } else if (strings(f.callers).length) {
        L.push(tr(lang, '      called from: ', '      wolana z: ') + strings(f.callers).join(', '));
      } else {
        L.push(tr(lang,
          '      no other SQL function calls it — the caller is outside the database',
          '      zadna inna funkcja SQL jej nie wola — wolajacy jest poza baza'));
        L.push(tr(lang,
          '      (edge function, client), and that caller is not the owner',
          '      (edge function, klient), a on nie jest wlascicielem'));
      }

      if (suggestionOf(f.suggestion) && !f.excusedByDefinerCaller) {
        L.push(tr(lang,
          '      the missing half of the pair is most likely:',
          '      brakujaca polowa pary najpewniej brzmi:'));
        L.push('        grant execute on function ' + f.text + ' to ' + q(String((suggestionOf(f.suggestion) || {}).role || '')) + ';');
        L.push(tr(lang, '      (hint from: ', '      (podpowiedz z: ') + show(lang, (suggestionOf(f.suggestion) || {}).why) + ')');
      }
      L.push('');
    }
  });

  if (tbl) {
    section(L, tr(lang, 'TABLES — IN BOTH, BUT DIFFERENT', 'TABELE — JEST W OBU, ALE INACZEJ'), tbl.different.length, () => {
      for (const d of tbl.different) {
        L.push('  ' + d.text);
        for (const f of records(d.flags)) {
          if (f.flag === 'rls') {
            L.push('      ROW LEVEL SECURITY   '
              + tr(lang, 'migrations: ', 'migracje: ') + onoff(lang, f.inMigrations)
              + tr(lang, '   database: ', '   baza: ') + onoff(lang, f.inDb));
            if (!f.inMigrations && f.inDb) {
              L.push(tr(lang,
                '      A fresh environment built from these migrations gets this table',
                '      Swieze srodowisko postawione z tych migracji dostanie te tabele'));
              L.push(tr(lang,
                '      WITHOUT RLS. In Supabase anon and authenticated have SELECT on the',
                '      BEZ RLS. W Supabase anon i authenticated maja SELECT na schemacie'));
              L.push(tr(lang,
                '      public schema, so it would be open to everyone.',
                '      public, wiec bylaby otwarta dla kazdego.'));
            } else if (f.inMigrations && !f.inDb) {
              L.push(tr(lang,
                '      Migrations say to enable RLS, and it is off in the database —',
                '      Migracje kaza wlaczyc RLS, a w bazie jest wylaczone —'));
              L.push(tr(lang,
                '      this table is open in production right now.',
                '      ta tabela jest teraz otwarta na produkcji.'));
            }
          } else {
            L.push('      FORCE ROW LEVEL SECURITY   '
              + tr(lang, 'migrations: ', 'migracje: ') + onoff(lang, f.inMigrations)
              + tr(lang, '   database: ', '   baza: ') + onoff(lang, f.inDb));
            L.push(tr(lang,
              '      Without FORCE, policies do not apply to the table owner ('
                + (d.owner || 'the owner') + ').',
              '      Bez FORCE polityki nie dotycza wlasciciela tabeli ('
                + (d.owner || 'wlasciciela') + ').'));
          }
        }
        if (d.declaredIn) L.push(tr(lang, '      created in: ', '      utworzona w: ') + d.declaredIn);
        L.push('');
      }
    });

    section(L, tr(lang, 'TABLES — IN MIGRATIONS, NOT IN THE DATABASE', 'TABELE — JEST W MIGRACJI, NIE MA W BAZIE'), tbl.onlyInMigrations.length, () => {
      for (const d of tbl.onlyInMigrations) {
        L.push('  ' + d.text);
        L.push('      ' + (d.declared
          ? tr(lang, 'created in migration ' + d.declaredIn, 'utworzona w migracji ' + d.declaredIn)
          : tr(lang, 'migrations alter it, but never create it', 'migracje ja zmieniaja, ale nigdzie nie tworza'))
          + tr(lang, '; migrations: RLS ', '; byRule migracji RLS ') + onoff(lang, d.rls)
          + ', FORCE ' + onoff(lang, d.force));
        L.push('');
      }
    });

    section(L, tr(lang, 'TABLES — IN THE DATABASE, NOT IN MIGRATIONS', 'TABELE — JEST W BAZIE, NIE MA W MIGRACJI'), tbl.onlyInDb.length, () => {
      for (const d of tbl.onlyInDb) {
        L.push('  ' + d.text);
        L.push(tr(lang, '      owner: ', '      wlasciciel: ') + d.owner
          + '; RLS ' + onoff(lang, d.rls) + ', FORCE ' + onoff(lang, d.force));
        if (!d.rls) {
          L.push(tr(lang,
            '      RLS is off and the table is not in the migrations — check it first',
            '      RLS wylaczone i tabeli nie ma w migracjach — sprawdz ja jako pierwsza'));
        }
        L.push('');
      }
    });
  }

  const tg = ctx.tableGrants || [];
  section(L, tr(lang, 'TABLES — GRANTS', 'TABELE — NADANIA'), tg.length, () => {
    L.push(tr(lang,
      'Watch the baseline: CREATE TABLE grants nothing to `public`, but',
      'Uwaga na linie bazowa: CREATE TABLE nie nadaje niczego roli `public`,'));
    L.push(tr(lang,
      'ALTER DEFAULT PRIVILEGES on Supabase still grants something to new tables,',
      'ale ALTER DEFAULT PRIVILEGES w Supabase nadaje cos nowym tabelom mimo'));
    L.push(tr(lang,
      'and that is invisible in the migrations. supadrift reads that baseline',
      'to, i tego nie widac w migracjach. supadrift czyta ta linie z bazy'));
    L.push(tr(lang,
      'from the database (pg_default_acl) and only then replays grant/revoke.',
      '(pg_default_acl) i dopiero od niej odgrywa grant/revoke z plikow.'));
    L.push('');
    for (const d of tg) {
      L.push('  ' + d.text);
      if (strings(d.baseline).length) {
        L.push(tr(lang, '      new-table baseline: ', '      linia bazowa nowej tabeli: ')
          + strings(d.baseline).map((entry) => show(lang, entry)).join('; '));
      }
      for (const r of records(d.roles)) {
        L.push(tr(lang, '      role ', '      rola ') + r.role);
        L.push(tr(lang, '          migrations: ', '          migracje: ') + show(lang, r.inMigrations));
        L.push(tr(lang, '          database  : ', '          baza    : ') + show(lang, r.inDb));
      }
      for (const c of records(d.columns)) {
        L.push(tr(lang, '      column ', '      kolumna ') + c.column
          + tr(lang, ', role ', ', rola ') + c.role);
        L.push(tr(lang, '          migrations: ', '          migracje: ') + show(lang, c.inMigrations));
        L.push(tr(lang, '          database  : ', '          baza    : ') + show(lang, c.inDb));
      }
      if (d.declaredIn) L.push(tr(lang, '      created in: ', '      utworzona w: ') + d.declaredIn);
      L.push('');
    }
  });

  const pol = ctx.policyResult;
  if (pol) {
    section(L, tr(lang, 'POLICIES — IN BOTH, BUT DIFFERENT', 'POLITYKI — JEST W OBU, ALE INACZEJ'), pol.different.length, () => {
      for (const d of pol.different) {
        L.push('  ' + d.text);
        for (const f of records(d.diffs)) {
          L.push('      ' + show(lang, f.what));
          L.push(tr(lang, '          migrations: ', '          migracje: ') + show(lang, f.inMigrations));
          L.push(tr(lang, '          database  : ', '          baza    : ') + show(lang, f.inDb));
          if (f.soft) {
            L.push(tr(lang,
              '          (Postgres rewrites expressions in its own form — this difference',
              '          (Postgres przepisuje wyrazenia po swojemu — ta roznica moze'));
            L.push(tr(lang,
              '           may be only another spelling of the same thing. Look yourself.)',
              '           byc tylko innym zapisem tego samego. Spojrz okiem.)'));
          }
        }
        if (d.declaredIn) L.push(tr(lang, '      created in: ', '      utworzona w: ') + d.declaredIn);
        L.push('');
      }
    });

    section(L, tr(lang, 'POLICIES — IN MIGRATIONS, NOT IN THE DATABASE', 'POLITYKI — JEST W MIGRACJI, NIE MA W BAZIE'), pol.onlyInMigrations.length, () => {
      for (const d of pol.onlyInMigrations) {
        L.push('  ' + d.text);
        L.push('      ' + d.cmd + tr(lang, ' for ', ' dla ') + strings(d.roles).join(', ')
          + (d.declaredIn ? tr(lang, '; created in ', '; utworzona w ') + d.declaredIn : ''));
        L.push(tr(lang,
          '      This policy is NOT in production — if the table has RLS,',
          '      Na produkcji tej polityki NIE MA — jesli tabela ma RLS,'));
        L.push(tr(lang,
          '      those roles cannot reach the data right now.',
          '      to znaczy, ze te dane sa teraz niedostepne dla tych rol.'));
        L.push('');
      }
    });

    section(L, tr(lang, 'POLICIES — IN THE DATABASE, NOT IN MIGRATIONS', 'POLITYKI — JEST W BAZIE, NIE MA W MIGRACJI'), pol.onlyInDb.length, () => {
      for (const d of pol.onlyInDb) {
        L.push('  ' + d.text);
        L.push('      ' + d.cmd + tr(lang, ' for ', ' dla ') + strings(d.roles).join(', ')
          + (d.permissive ? ', permissive' : ', restrictive'));
        L.push(tr(lang,
          '      A fresh environment will not get it — access there will be narrower',
          '      Swieze srodowisko jej nie dostanie — dostep bedzie tam wezszy'));
        L.push(tr(lang, '      than in production.', '      niz na produkcji.'));
        L.push('');
      }
    });
  }

  const trg = ctx.triggerResult;
  const evt = ctx.eventTriggerResult;
  if (trg || evt) {
    /**
     * @param {'onlyInDb' | 'onlyInMigrations' | 'different' | 'manual'} f
     */
    const both = (f) => [...(trg ? (trg[f] || []) : []), ...(evt ? (evt[f] || []) : [])];

    section(L, tr(lang, 'TRIGGERS — IN THE DATABASE, NOT IN MIGRATIONS', 'WYZWALACZE — JEST W BAZIE, NIE MA W MIGRACJI'), both('onlyInDb').length, () => {
      L.push(tr(lang,
        'A trigger function is not the same thing as a trigger. The function can',
        'Funkcja wyzwalacza to nie to samo co wyzwalacz. Funkcja moze byc po obu'));
      L.push(tr(lang,
        'exist on both sides with the same privileges while the ATTACHMENT exists',
        'stronach i miec te same uprawnienia, a PODPIECIE istniec tylko tutaj —'));
      L.push(tr(lang,
        'only here — then a fresh environment gets a function that nothing calls.',
        'wtedy swieze srodowisko dostanie funkcje, ktorej nic nie wola.'));
      L.push('');
      for (const d of both('onlyInDb')) {
        L.push('  ' + d.text + '   [' + show(lang, d.kind) + ']');
        L.push('      ' + describeDef(lang, asItem(d.def)));
        if (d.kind === 'zdarzeniowy') {
          L.push(tr(lang,
            '      CREATE EVENT TRIGGER requires a superuser, so `supabase db push`',
            '      CREATE EVENT TRIGGER wymaga superusera, wiec `supabase db push`'));
          L.push(tr(lang,
            '      (the postgres role) will NOT create it. If it was created by hand',
            '      (rola postgres) go NIE zalozy. Jesli zostal zalozony recznie i tak'));
          L.push(tr(lang,
            '      and that is intended, list it in allowManual in supadrift.json with',
            '      ma byc, wpisz go do allowManual w supadrift.json razem z powodem —'));
          L.push(tr(lang,
            '      the reason — it will then be printed separately as a known manual step.',
            '      bedzie wtedy wypisywany osobno, jako znany krok reczny.'));
        }
        L.push('');
      }
    });

    section(L, tr(lang, 'TRIGGERS — IN MIGRATIONS, NOT IN THE DATABASE', 'WYZWALACZE — JEST W MIGRACJI, NIE MA W BAZIE'), both('onlyInMigrations').length, () => {
      for (const d of both('onlyInMigrations')) {
        L.push('  ' + d.text);
        L.push('      ' + describeDef(lang, asItem(d.def)));
        if (d.declaredIn) L.push(tr(lang, '      created in: ', '      utworzony w: ') + d.declaredIn);
        L.push(tr(lang,
          '      The migration creates it, the database does not — the function never fires.',
          '      Migracja go zaklada, w bazie go nie ma — funkcja sie nie odpala.'));
        L.push('');
      }
    });

    section(L, tr(lang, 'TRIGGERS — IN BOTH, BUT DIFFERENT', 'WYZWALACZE — JEST W OBU, ALE INACZEJ'), both('different').length, () => {
      for (const d of both('different')) {
        L.push('  ' + d.text);
        for (const f of records(d.diffs)) {
          L.push('      ' + show(lang, f.what));
          L.push(tr(lang, '          migrations: ', '          migracje: ') + show(lang, f.inMigrations));
          L.push(tr(lang, '          database  : ', '          baza    : ') + show(lang, f.inDb));
          if (f.soft) {
            L.push(tr(lang,
              '          (Postgres rewrites expressions — this may be only another spelling)',
              '          (Postgres przepisuje wyrazenia — moze byc tylko inny zapis)'));
          }
        }
        if (d.declaredIn) L.push(tr(lang, '      created in: ', '      utworzony w: ') + d.declaredIn);
        L.push('');
      }
    });

    const man = both('manual');
    if (man.length) {
      L.push(tr(lang, 'OUTSIDE MIGRATIONS, DELIBERATELY', 'POZA MIGRACJAMI, SWIADOMIE')
        + '  (' + man.length + ')');
      L.push(RULE);
      L.push(tr(lang,
        'The items below are in the database, missing from migrations, and agreed',
        'Ponizsze sa w bazie, nie ma ich w migracjach i jest to uzgodnione'));
      L.push(tr(lang,
        '(allowManual in supadrift.json). They do not count towards the exit code,',
        '(allowManual w supadrift.json). Nie licza sie do kodu wyjscia, ale sa'));
      L.push(tr(lang,
        'but they are printed in every report: a fresh environment will NOT get',
        'wypisywane w kazdym raporcie: swieze srodowisko ich NIE DOSTANIE,'));
      L.push(tr(lang,
        'them until someone performs the manual step.',
        'dopoki ktos nie wykona kroku recznego.'));
      L.push('');
      for (const d of man) {
        L.push('  ' + d.text + '   [' + show(lang, d.kind) + ']');
        L.push('      ' + describeDef(lang, asItem(d.def)));
        L.push('');
      }
    }
  }

  const sd = ctx.secdef || [];
  section(L, tr(lang, 'SECURITY DEFINER WITHOUT A FULL SEARCH_PATH', 'SECURITY DEFINER BEZ PELNEGO SEARCH_PATH'), sd.length, () => {
    L.push(tr(lang,
      'A SECURITY DEFINER function runs with the owner\'s privileges, so every',
      'Funkcja SECURITY DEFINER chodzi z uprawnieniami wlasciciela, wiec kazda'));
    L.push(tr(lang,
      'unqualified name is resolved through search_path — and the CALLER sets',
      'nazwa bez kwalifikacji schematu jest szukana po search_path — a ten'));
    L.push(tr(lang,
      'that path unless the function pins it itself.',
      'ustawia WOLAJACY, jesli funkcja nie przybije go sobie sama.'));
    L.push('');
    L.push(tr(lang,
      'The second half of the rule, easy to forget: pg_temp must be ON THE LIST',
      'Druga polowa reguly, o ktorej latwo zapomniec: pg_temp musi byc NA LISCIE'));
    L.push(tr(lang,
      'and it must be LAST. The temporary schema is searched FIRST for relation',
      'i musi byc OSTATNI. Schemat tymczasowy jest przeszukiwany dla nazw relacji'));
    L.push(tr(lang,
      'names until it is listed explicitly — and any user can create a table of',
      'jako PIERWSZY, dopoki nie wymieni sie go jawnie — a zalozyc w nim tabele'));
    L.push(tr(lang, 'any name there.', 'o dowolnej nazwie moze kazdy uzytkownik.'));
    L.push('');
    L.push(tr(lang,
      '    set search_path = public              <- pg_temp is STILL first',
      '    set search_path = public              <- pg_temp NADAL pierwszy'));
    L.push(tr(lang,
      '    set search_path = public, pg_temp     <- pg_temp last, as it should be',
      '    set search_path = public, pg_temp     <- pg_temp ostatni, tak ma byc'));
    L.push('');
    for (const f of sd) {
      L.push('  ' + f.text + '     ' + show(lang, f.kind) + ' (' + show(lang, f.where) + ')');
      if (f.searchPathInMigrations !== null) {
        L.push(tr(lang, '      migrations: ', '      migracje: ') + show(lang, f.searchPathInMigrations));
      }
      if (f.searchPathInDb !== null) {
        L.push(tr(lang, '      database  : ', '      baza    : ') + show(lang, f.searchPathInDb));
      }
      if (f.declaredIn) L.push(tr(lang, '      created in: ', '      utworzona w: ') + f.declaredIn);
      L.push(tr(lang, '      fix:', '      poprawka:'));
      L.push('        alter function ' + f.text + ' set search_path = '
        + ((suggestionOf(f.suggestion) || {}).values || []).join(', ') + ';');
      L.push('      (' + show(lang, (suggestionOf(f.suggestion) || {}).why) + ')');
      L.push('');
    }
  });

  const bare = ctx.rlsIntent || [];
  section(L, tr(lang, 'TABLES WITH RLS BUT NO POLICY AT ALL', 'TABELE Z RLS, ALE BEZ ZADNEJ POLITYKI'), bare.length, () => {
    L.push(tr(lang,
      'RLS enabled and zero policies means the table is reachable only by',
      'RLS wlaczone i zero polityk znaczy, ze tabela jest dostepna wylacznie'));
    L.push(tr(lang,
      'roles with BYPASSRLS (on Supabase: service_role).',
      'dla rol z BYPASSRLS (w Supabase: service_role)'));
    L.push(tr(lang,
      'Sometimes that is exactly the intent. If so, list the table on the',
      'Czasem dokladnie o to chodzi. Jesli tak — wpisz tabele na liste'));
    L.push(tr(lang,
      'exception list (allowNoPolicy in supadrift.json or --allow-no-policy),',
      'wyjatkow (allowNoPolicy w supadrift.json albo --allow-no-policy),'));
    L.push(tr(lang,
      'so silence here means "checked", not "overlooked".',
      'zeby cisza w tym miejscu znaczyla "sprawdzone", a nie "przeoczone".'));
    L.push('');
    for (const f of bare) {
      L.push('  ' + f.text + tr(lang, '     no policies: ', '     bez polityk: ') + show(lang, f.where));
      L.push('      FORCE ' + onoff(lang, f.force)
        + (f.force
          ? tr(lang, ' — not even the owner can reach it', ' — nie siega tam nawet wlasciciel')
          : tr(lang,
            ' — the owner (' + (f.owner || 'postgres') + ') can still reach it despite RLS',
            ' — wlasciciel (' + (f.owner || 'postgres') + ') siega mimo RLS')));
      if (f.declaredIn) L.push(tr(lang, '      created in: ', '      utworzona w: ') + f.declaredIn);
      L.push('');
    }
  });

  // Index by rule. It comes from THE SAME function as SARIF output
  // (src/sarif.js, collectFindings()), so the two outputs cannot drift —
  // and the identifier you see here is the one you grep for in Security.
  /** @type {import('./types').Finding[]} */
  let findingIndex = [];
  try {
    findingIndex = require('./sarif').collectFindings(ctx, lang);
  } catch { findingIndex = []; }
  if (findingIndex.length) {
    L.push(tr(lang, 'FINDINGS BY RULE', 'ZGLOSZENIA WEDLUG REGUL') + '  (' + findingIndex.length + ')');
    L.push(RULE);
    /** @type {Map<string, import('./types').Finding[]>} */
    const byRule = new Map();
    for (const z of findingIndex) {
      const bucket = byRule.get(z.ruleId);
      if (bucket) bucket.push(z);
      else byRule.set(z.ruleId, [z]);
    }
    for (const [id, list] of [...byRule].sort()) {
      L.push('  ' + id + '   (' + list.length + ')');
      for (const z of list) {
        L.push('      ' + (z.file ? z.file + ':' + z.line
          : tr(lang, '(no file in migrations)', '(brak pliku w migracjach)')));
      }
    }
    L.push('');
  }

  if (expectedInfo.notes.length) {
    L.push(tr(lang,
      'WHAT SUPADRIFT DID NOT READ FROM THE MIGRATIONS',
      'CZEGO SUPADRIFT NIE ODCZYTAL Z MIGRACJI'));
    L.push(RULE);
    L.push(tr(lang,
      'The statements below can affect function privileges and are not',
      'Ponizsze instrukcje moga wplywac na uprawnienia funkcji, a nie sa'));
    L.push(tr(lang,
      'represented in the model. As long as anything is listed here, "clean"',
      'odwzorowane w modelu. Dopoki tu cokolwiek stoi, "czysto" znaczy'));
    L.push(tr(lang, 'means "clean apart from that".', '"czysto poza tym".'));
    L.push('');
    for (const nt of expectedInfo.notes) {
      L.push('  ' + nt.file + ':' + nt.line + '  [' + show(lang, nt.kind) + '] ' + show(lang, nt.text));
    }
    L.push('');
  }

  return L.join('\n');
}

/**
 * @param {string[]} L
 * @param {string} title
 * @param {number} count
 * @param {() => void} body
 */
function section(L, title, count, body) {
  if (!count) return;
  L.push(title + '  (' + count + ')');
  L.push(RULE);
  body();
}

/**
 * @param {string} s
 * @returns {string}
 */
function pad(s) {
  return (s + '                    ').slice(0, Math.max(16, s.length + 1));
}

/**
 * @param {string} lang
 * @param {unknown} b
 * @returns {string}
 */
function yn(lang, b) { return b ? tr(lang, 'yes', 'tak') : tr(lang, 'no', 'nie'); }

/**
 * @param {string} lang
 * @param {unknown} b
 * @returns {string}
 */
function onoff(lang, b) {
  return b ? tr(lang, 'ON', 'WLACZONE') : tr(lang, 'off', 'wylaczone');
}

/**
 * @param {string} lang
 * @param {Touch[] | undefined} touched
 * @returns {string | null}
 */
function lastTouch(lang, touched) {
  if (!touched || !touched.length) return null;
  const t = touched[touched.length - 1];
  if (!t) return null;
  return t.file + ':' + t.line + ' (' + t.kind + ' ' + (t.roles || []).join(', ') + ')';
}

/**
 * @param {string} lang
 * @param {Touch[] | undefined} touched
 * @returns {string | null}
 */
function lastRevoke(lang, touched) {
  if (!touched) return null;
  for (let i = touched.length - 1; i >= 0; i--) {
    const item = touched[i];
    if (item && item.kind === 'revoke') {
      return item.file + ':' + item.line
        + tr(lang, ' (from ', ' (od ') + (item.roles || []).join(', ') + ')';
    }
  }
  return null;
}

// --- repair migration -------------------------------------------------------

/**
 * @param {ReportCtx} ctx
 * @returns {string}
 */
function renderFix(ctx) {
  const lang = langOf(ctx);
  const { result } = ctx;
  /** @type {string[]} */
  const L = [];
  const stamp = timestamp();

  L.push('-- ' + '='.repeat(74));
  L.push(tr(lang,
    '-- Repair migration generated by supadrift',
    '-- Migracja naprawcza wygenerowana przez supadrift'));
  L.push('-- ' + stamp + tr(lang, '   checks: functions, EXECUTE', '   scopeLines: funkcje, EXECUTE'));
  L.push('-- ' + '='.repeat(74));
  L.push('--');
  L.push(tr(lang,
    '-- DIRECTION. The statements below bring the DATABASE to the state described',
    '-- KIERUNEK. Ponizsze polecenia doprowadzaja BAZE do stanu, ktory opisuja'));
  L.push(tr(lang,
    '-- by the MIGRATIONS — because the migrations live in the repository and they',
    '-- MIGRACJE — bo to migracje sa w repozytorium i to one odtworza kazde'));
  L.push(tr(lang,
    '-- are what will rebuild every later environment.',
    '-- nastepne srodowisko.'));
  L.push('--');
  L.push(tr(lang,
    '-- Before you paste: every drift has two possible truths. Either the database',
    '-- Zanim wkleisz: przy kazdym rozjazdzie sa dwie mozliwe prawdy. Albo baza'));
  L.push(tr(lang,
    '-- drifted and must be rolled back (this file does that), or the migrations',
    '-- odjechala i trzeba ja cofnac (to robi ten plik), albo to migracje sa'));
  L.push(tr(lang,
    '-- are incomplete and the missing line belongs IN A NEW MIGRATION, instead of',
    '-- niepelne i brakujaca linie trzeba DOPISAC DO NOWEJ MIGRACJI, zamiast'));
  L.push(tr(lang,
    '-- revoking the privilege from the database. The choice belongs to a person,',
    '-- zdejmowac uprawnienie z bazy. Wybor nalezy do czlowieka, dlatego'));
  L.push(tr(lang,
    '-- which is why supadrift applies nothing itself.',
    '-- supadrift niczego sam nie stosuje.'));
  L.push('--');
  L.push(tr(lang, '-- File name to save as:', '-- Nazwa pliku do zapisania:'));
  L.push('--   supabase/migrations/' + stamp + '_supadrift_fix.sql');
  L.push('-- ' + '='.repeat(74));
  L.push('');

  let wrote = false;

  for (const d of result.different) {
    const add = records(d.roles).filter((r) => r.kind === 'brak-w-bazie');
    const del = records(d.roles).filter((r) => r.kind === 'brak-w-migracji');
    const go = records(d.roles).filter((r) => r.kind === 'inna-opcja-nadawania');
    if (!add.length && !del.length && !go.length) continue;
    wrote = true;

    L.push('-- ' + '-'.repeat(70));
    L.push('-- ' + d.text);
    const last = lastTouch(lang, d.touched);
    if (last) {
      L.push(tr(lang,
        '-- last privilege change in migrations: ',
        '-- ostatnia zmiana uprawnien w migracjach: ') + last);
    }
    L.push('-- ' + '-'.repeat(70));
    for (const r of add) {
      L.push('grant execute on function ' + d.text + ' to ' + q(String(r.role || '')) + ';');
    }
    for (const r of del) {
      L.push(tr(lang,
        '-- the database has this grant, the migrations do not. If it was intentional,',
        '-- baza ma to nadanie, migracje go nie znaja. Jesli bylo zamierzone,'));
      L.push(tr(lang,
        '-- do NOT run the line below — add the grant to a migration instead.',
        '-- NIE wykonuj ponizszej linii — dopisz zamiast tego grant do migracji.'));
      L.push('revoke execute on function ' + d.text + ' from ' + q(String(r.role || '')) + ';');
    }
    for (const r of go) {
      if (r.inMigrations) {
        L.push('grant execute on function ' + d.text + ' to ' + q(String(r.role || '')) + ' with grant option;');
      } else {
        L.push('revoke grant option for execute on function ' + d.text + ' from ' + q(String(r.role || '')) + ';');
        L.push('grant execute on function ' + d.text + ' to ' + q(String(r.role || '')) + ';');
      }
    }
    L.push('');
  }

  for (const d of result.onlyInMigrations) {
    wrote = true;
    L.push('-- ' + '-'.repeat(70));
    L.push(tr(lang, '-- MISSING FROM THE DATABASE: ', '-- BRAK W BAZIE: ') + d.text);
    L.push(tr(lang,
      '-- The function body cannot be reconstructed from privileges alone. Most likely',
      '-- Tresci funkcji nie da sie odtworzyc z samych uprawnien. Najpewniej'));
    L.push(tr(lang,
      '-- migration ' + (d.declaredIn || '(unknown)') + ' was never deployed.',
      '-- migracja ' + (d.declaredIn || '(nieznana)') + ' nie zostala wdrozona.'));
    L.push(tr(lang,
      '-- Check `supabase migration list` and deploy the missing migration,',
      '-- Sprawdz `supabase migration list` i wdroz brakujaca migracje,'));
    L.push(tr(lang,
      '-- instead of creating the function by hand.',
      '-- zamiast tworzyc funkcje recznie.'));
    L.push('-- ' + '-'.repeat(70));
    L.push('');
  }

  for (const d of result.onlyInDb) {
    wrote = true;
    L.push('-- ' + '-'.repeat(70));
    L.push(tr(lang, '-- MISSING FROM MIGRATIONS: ', '-- BRAK W MIGRACJACH: ') + d.text);
    L.push(tr(lang,
      '-- This function exists in the database, but no migration in this directory',
      '-- Ta funkcja istnieje w bazie, ale nie powstala z zadnej migracji'));
    L.push(tr(lang,
      '-- created it, so a fresh environment will not get it.',
      '-- w tym katalogu, wiec swieze srodowisko jej nie dostanie.'));
    L.push(tr(lang,
      '-- The right repair is to ADD it to a migration. The drop below is',
      '-- Wlasciwa naprawa to DOPISANIE jej do migracji. Usuniecie ponizej'));
    L.push(tr(lang,
      '-- commented out on purpose — uncomment only if you know it is leftover.',
      '-- jest zakomentowane celowo — odkomentuj tylko, jesli wiesz, ze to'));
    if (lang === 'pl') L.push('-- pozostalosc.');
    L.push('-- drop function ' + d.text + ';');
    L.push('-- ' + '-'.repeat(70));
    L.push('');
  }

  const tbl = ctx.tableResult;
  if (tbl) {
    for (const d of tbl.different) {
      wrote = true;
      L.push('-- ' + '-'.repeat(70));
      L.push(tr(lang, '-- TABLE: ', '-- TABELA: ') + d.text);
      L.push('-- ' + '-'.repeat(70));
      for (const f of records(d.flags)) {
        if (f.flag === 'rls') {
          if (f.inMigrations) L.push('alter table ' + d.text + ' enable row level security;');
          else {
            L.push(tr(lang,
              '-- The database has RLS, the migrations do not mention it. Disabling it',
              '-- Baza ma RLS, migracje o nim nie mowia. Wylaczenie go na produkcji'));
            L.push(tr(lang,
              '-- in production OPENS this table. The right repair is almost always the',
              '-- OTWIERA te tabele. Wlasciwa naprawa jest prawie zawsze odwrotna:'));
            L.push(tr(lang,
              '-- opposite: add `enable row level security` to a new migration.',
              '-- dopisz `enable row level security` do nowej migracji.'));
            L.push('-- alter table ' + d.text + ' disable row level security;');
          }
        } else if (f.inMigrations) {
          L.push('alter table ' + d.text + ' force row level security;');
        } else {
          L.push('-- alter table ' + d.text + ' no force row level security;');
        }
      }
      L.push('');
    }
    for (const d of tbl.onlyInDb) {
      wrote = true;
      L.push('-- ' + '-'.repeat(70));
      L.push(tr(lang, '-- TABLE IN THE DATABASE, NOT IN MIGRATIONS: ', '-- TABELA W BAZIE, NIE W MIGRACJACH: ')
        + d.text + '   (RLS ' + onoff(lang, d.rls) + ', FORCE ' + onoff(lang, d.force) + ')');
      L.push(tr(lang,
        '-- A fresh environment will not get it. Add it to a migration.',
        '-- Swieze srodowisko jej nie dostanie. Dopisz ja do migracji.'));
      L.push('-- ' + '-'.repeat(70));
      L.push('');
    }
    for (const d of tbl.onlyInMigrations) {
      wrote = true;
      L.push('-- ' + '-'.repeat(70));
      L.push(tr(lang, '-- TABLE IN MIGRATIONS, NOT IN THE DATABASE: ', '-- TABELA W MIGRACJACH, NIE W BAZIE: ') + d.text);
      L.push(tr(lang,
        '-- Most likely migration ' + (d.declaredIn || '(unknown)') + ' was never deployed.',
        '-- Najpewniej migracja ' + (d.declaredIn || '(nieznana)') + ' nie zostala wdrozona.'));
      L.push('-- ' + '-'.repeat(70));
      L.push('');
    }
  }

  for (const res of [ctx.triggerResult, ctx.eventTriggerResult]) {
    if (!res) continue;
    for (const d of [...res.different, ...res.onlyInMigrations]) {
      if (!d.def) continue;
      wrote = true;
      L.push('-- ' + '-'.repeat(70));
      L.push(tr(lang, '-- TRIGGER: ', '-- WYZWALACZ: ') + d.text);
      if (d.diffs) {
        for (const f of records(d.diffs)) {
          L.push('-- ' + show(lang, f.what) + ': '
            + tr(lang, 'migrations=', 'migracje=') + show(lang, f.inMigrations)
            + tr(lang, ' database=', ' baza=') + show(lang, f.inDb));
        }
      }
      L.push(tr(lang,
        '-- The statements below restore the attachment FROM THE MIGRATIONS.',
        '-- Ponizsze odtwarza podpiecie Z MIGRACJI.'));
      L.push('-- ' + '-'.repeat(70));
      L.push(renderTrigger(asItem(d.def) || {}));
      L.push('');
    }
    for (const d of res.onlyInDb) {
      wrote = true;
      L.push('-- ' + '-'.repeat(70));
      L.push(tr(lang, '-- TRIGGER IN THE DATABASE, NOT IN MIGRATIONS: ', '-- WYZWALACZ W BAZIE, NIE W MIGRACJACH: ') + d.text);
      L.push('-- ' + describeDef(lang, asItem(d.def)));
      L.push(tr(lang,
        '-- A fresh environment will not get it. The right repair is to add it to',
        '-- Swieze srodowisko go nie dostanie. Wlasciwa naprawa to dopisanie go'));
      L.push(tr(lang,
        '-- a migration — and if that is impossible (an event trigger needs a',
        '-- do migracji — a jesli sie nie da (event trigger wymaga superusera),'));
      L.push(tr(lang,
        '-- superuser), document the manual step and list it in allowManual.',
        '-- to udokumentowanie kroku recznego i wpisanie do allowManual.'));
      L.push('-- ' + '-'.repeat(70));
      L.push('');
    }
  }

  const pol = ctx.policyResult;
  if (pol) {
    for (const d of [...pol.different, ...pol.onlyInMigrations]) {
      if (!d.def) continue;
      wrote = true;
      L.push('-- ' + '-'.repeat(70));
      L.push(tr(lang, '-- POLICY: ', '-- POLITYKA: ') + d.text);
      if (d.diffs) {
        for (const f of records(d.diffs)) {
          L.push('-- ' + show(lang, f.what) + ': '
            + tr(lang, 'migrations=', 'migracje=') + show(lang, f.inMigrations)
            + tr(lang, ' database=', ' baza=') + show(lang, f.inDb));
        }
      }
      L.push(tr(lang,
        '-- The statements below restore the definition FROM THE MIGRATIONS. If the',
        '-- Ponizsze odtwarza definicje Z MIGRACJI. Jesli to baza ma racje,'));
      L.push(tr(lang,
        '-- database is right, do not run this — fix the migration.',
        '-- nie wykonuj tego — popraw migracje.'));
      L.push('-- ' + '-'.repeat(70));
      L.push(renderPolicy(asItem(d.def) || {}));
      L.push('');
    }
    for (const d of pol.onlyInDb) {
      wrote = true;
      L.push('-- ' + '-'.repeat(70));
      L.push(tr(lang, '-- POLICY IN THE DATABASE, NOT IN MIGRATIONS: ', '-- POLITYKA W BAZIE, NIE W MIGRACJACH: ') + d.text);
      L.push('-- ' + d.cmd + tr(lang, ' for ', ' dla ') + strings(d.roles).join(', ')
        + tr(lang, '. A fresh environment will not get it.', '. Swieze srodowisko jej nie dostanie.'));
      L.push(tr(lang,
        '-- The right repair is to add it to a migration, not to drop it.',
        '-- Wlasciwa naprawa to dopisanie jej do migracji, nie usuniecie.'));
      L.push('-- drop policy if exists "' + String(d.text || '').split('"')[1] + '" on ' + d.table + ';');
      L.push('-- ' + '-'.repeat(70));
      L.push('');
    }
  }

  for (const d of ctx.tableGrants || []) {
    wrote = true;
    L.push('-- ' + '-'.repeat(70));
    L.push(tr(lang, '-- GRANTS: ', '-- NADANIA: ') + d.text);
    L.push(tr(lang,
      '-- The statements below bring the database to the state described by the migrations.',
      '-- Ponizsze doprowadza baze do stanu opisanego przez migracje.'));
    L.push('-- ' + '-'.repeat(70));
    for (const r2 of records(d.roles)) {
      L.push('revoke all on table ' + d.text + ' from ' + q(String(r2.role || '')) + ';');
      if (r2.inMigrations !== '(nic)') {
        L.push('grant ' + r2.inMigrations + ' on table ' + d.text + ' to ' + q(String(r2.role || '')) + ';');
      }
    }
    for (const c of records(d.columns)) {
      if (c.inMigrations !== '(nic)') {
        L.push('grant ' + c.inMigrations + ' (' + c.column + ') on table ' + d.text + ' to ' + q(String(c.role || '')) + ';');
      } else {
        L.push('revoke ' + c.inDb + ' (' + c.column + ') on table ' + d.text + ' from ' + q(String(c.role || '')) + ';');
      }
    }
    L.push('');
  }

  for (const f of ctx.secdef || []) {
    wrote = true;
    L.push('-- ' + '-'.repeat(70));
    L.push('-- SEARCH_PATH: ' + f.text + '   (' + show(lang, f.kind) + ', ' + show(lang, f.where) + ')');
    if (f.searchPathInDb !== null) {
      L.push(tr(lang, '-- currently in the database: ', '-- w bazie teraz: ') + show(lang, f.searchPathInDb));
    }
    L.push('-- ' + show(lang, (suggestionOf(f.suggestion) || {}).why));
    L.push(tr(lang,
      '-- Changes ONLY the setting: it does not touch the body, signature, owner, or grants.',
      '-- Zmienia SAMO ustawienie: nie rusza ciala, podpisu, wlasciciela ani nadan.'));
    L.push(tr(lang,
      '-- Remember that CREATE OR REPLACE in a migration OVERWRITES settings — if',
      '-- Pamietaj, ze CREATE OR REPLACE w migracji NADPISUJE ustawienia — jesli'));
    L.push(tr(lang,
      '-- this function is ever replaced, the fix must land there as well.',
      '-- ta funkcja bedzie kiedys podmieniana, poprawka musi trafic takze tam.'));
    L.push('-- ' + '-'.repeat(70));
    L.push('alter function ' + f.text + ' set search_path = ' + ((suggestionOf(f.suggestion) || {}).values || []).join(', ') + ';');
    L.push('');
  }

  for (const f of ctx.rlsIntent || []) {
    wrote = true;
    L.push('-- ' + '-'.repeat(70));
    L.push(tr(lang, '-- RLS WITH NO POLICIES: ', '-- RLS BEZ POLITYK: ') + f.text
      + '   (' + show(lang, f.where) + ')');
    L.push(tr(lang,
      '-- Two possible truths, both look the same in the database:',
      '-- Dwie mozliwe prawdy, obie wygladaja w bazie tak samo:'));
    L.push(tr(lang,
      '--   a) this is intended — the table is for service_role only. Then add it',
      '--   a) tak ma byc — tabela wylacznie dla service_role. Wtedy dopisz ja'));
    L.push('--      ' + tr(lang, 'to supadrift.json:  "allowNoPolicy": ["', 'do supadrift.json:  "allowNoPolicy": ["')
      + f.text + '"]');
    L.push(tr(lang,
      '--   b) someone forgot the policy. Then write it and add a migration.',
      '--   b) ktos zapomnial polityki. Wtedy napisz ja i add migracja.'));
    L.push(tr(lang,
      '-- supadrift will not guess which of those is true.',
      '-- supadrift nie zgadnie, ktora z nich jest prawdziwa.'));
    L.push('-- ' + '-'.repeat(70));
    L.push('');
  }

  for (const f of ctx.intent || []) {
    wrote = true;
    L.push('-- ' + '-'.repeat(70));
    L.push(tr(lang, '-- NO CALLABLE ROLE: ', '-- NIE MA KTO WOLAC: ') + f.text
      + tr(lang, '   (dead: ', '   (martwa: ') + show(lang, f.where) + ')');
    const rev = lastRevoke(lang, f.touched);
    if (rev) L.push(tr(lang, '-- revoke without a matching grant: ', '-- revoke bez pary: ') + rev);
    if (f.excusedByDefinerCaller) {
      L.push(tr(lang,
        '-- NOTE: called from SECURITY DEFINER (' + strings(f.callers).join(', ') + '), so missing',
        '-- UWAGA: wolana z SECURITY DEFINER (' + strings(f.callers).join(', ') + '), wiec brak'));
      L.push(tr(lang,
        '-- grants may be intentional. Check before granting anything.',
        '-- nadan moze byc zamierzony. Sprawdz, zanim cokolwiek nadasz.'));
    } else if (!strings(f.callers).length) {
      L.push(tr(lang,
        '-- No SQL function calls it, so the caller is outside the database and is NOT',
        '-- Zadna funkcja SQL jej nie wola, wiec wolajacy jest poza baza i NIE jest'));
      L.push(tr(lang,
        '-- the owner. Check which role the caller uses, and grant EXECUTE to that role.',
        '-- wlascicielem. Sprawdz, jaka rola laczy sie wolajacy, i nadaj EXECUTE jej.'));
    }
    L.push('-- ' + '-'.repeat(70));
    if (suggestionOf(f.suggestion) && !f.excusedByDefinerCaller) {
      L.push(tr(lang, '-- Hint from: ', '-- Podpowiedz z: ') + show(lang, (suggestionOf(f.suggestion) || {}).why)
        + tr(lang, '. CONFIRM it before you run it.', '. POTWIERDZ ja, zanim wykonasz.'));
      L.push('grant execute on function ' + f.text + ' to ' + q(String((suggestionOf(f.suggestion) || {}).role || '')) + ';');
    } else {
      L.push('-- grant execute on function ' + f.text + ' to '
        + tr(lang, '<role>', '<rola>') + ';');
    }
    L.push('');
  }

  if (!wrote) {
    L.push(tr(lang,
      '-- Nothing to repair: supadrift found neither drift nor a function',
      '-- Nie ma czego naprawiac: supadrift nie znalazl ani rozjazdu,'));
    L.push(tr(lang, '-- that nobody can call.', '-- ani funkcji, ktorej nie ma kto wolac.'));
    L.push('');
  }

  return L.join('\n');
}

/**
 * @param {string} lang
 * @param {ReportItem | null | undefined} d
 * @returns {string}
 */
function describeDef(lang, d) {
  if (!d) return '';
  if (d.event) {
    return 'on ' + d.event
      + (d.tags && d.tags.length ? ' when tag in (' + d.tags.join(', ') + ')' : '')
      + '  ->  ' + d.fn + '()'
      + (d.enabled && d.enabled !== 'O' ? '   [' + show(lang, enabledText(d.enabled)) + ']' : '');
  }
  return (d.timing || '') + ' ' + (d.events || []).join(' or ')
    + (d.updateColumns && d.updateColumns.length ? ' of ' + d.updateColumns.join(', ') : '')
    + ' for each ' + (d.level || '') + '  ->  ' + d.fn + '()'
    + (d.enabled && d.enabled !== 'O' ? '   [' + show(lang, enabledText(d.enabled)) + ']' : '');
}

/**
 * @param {ReportItem} d
 * @returns {string}
 */
function renderTrigger(d) {
  if (d.event) {
    return 'drop event trigger if exists ' + d.name + ';\n'
      + 'create event trigger ' + d.name + ' on ' + d.event
      + (d.tags && d.tags.length
        ? '\n  when tag in (' + d.tags.map((x) => "'" + x + "'").join(', ') + ')' : '')
      + '\n  execute function ' + d.fn + '();';
  }
  return 'drop trigger if exists ' + d.name + ' on ' + d.schema + '.' + d.table + ';\n'
    + 'create trigger ' + d.name + '\n'
    + '  ' + d.timing + ' ' + strings(d.events).join(' or ')
    + (d.updateColumns && d.updateColumns.length ? ' of ' + d.updateColumns.join(', ') : '')
    + ' on ' + d.schema + '.' + d.table + '\n'
    + '  for each ' + d.level
    + (d.whenRaw ? '\n  when (' + d.whenRaw + ')' : '')
    + '\n  execute function ' + d.fn + '();';
}

/**
 * @param {ReportItem} p
 * @returns {string}
 */
function renderPolicy(p) {
  const tbl = p.schema + '.' + p.table;
  /** @type {string[]} */
  const L = [
    'drop policy if exists "' + p.name + '" on ' + tbl + ';',
    'create policy "' + p.name + '"',
    '  on ' + tbl,
  ];
  if (!p.permissive) L.push('  as restrictive');
  if (p.cmd && p.cmd !== 'all') L.push('  for ' + p.cmd);
  L.push('  to ' + (Array.isArray(p.roles) ? p.roles.map((role) => q(String(role))).join(', ') : ''));
  if (p.usingRaw || p.using) L.push('  using (' + (p.usingRaw || p.using) + ')');
  if (p.checkRaw || p.check) L.push('  with check (' + (p.checkRaw || p.check) + ')');
  return L.join('\n') + ';';
}

/**
 * @param {Date} [d]
 * @returns {string}
 */
function timestamp(d = new Date()) {
  /**
   * @param {number} x
   * @param {number} [n]
   */
  const p = (x, n = 2) => String(x).padStart(n, '0');
  return d.getUTCFullYear() + p(d.getUTCMonth() + 1) + p(d.getUTCDate())
    + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds());
}

module.exports = { renderReport, renderFix, timestamp };
