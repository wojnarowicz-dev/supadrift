#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

const secrets = require('../src/secrets');
const { summaryOf, exitCodeFor } = require('../src/summary');
const { switchedOff } = require('../src/checks');
const { detectLang, invalidLang, readLangFlag, t, helpText } = require('../src/lang');

// CO BYLO WIADOMO O PRZEBIEGU, ZANIM PADL. Opcje zyja wewnatrz main(), a
// ostatnia siatka lapie blad na poziomie modulu — wiec przy --json sciezka
// "nie dalo sie" nie wypisywala zadnego JSON-a. Maszyna dostawala kod 2 i
// pusty strumien, czyli musiala zgadnac, czy narzedzie w ogole ruszylo.
//
// To jest dokladnie ten przypadek, na ktorym temu narzedziu zalezy najbardziej:
// "nie dalem rady sprawdzic" ma wygladac inaczej niz "sprawdzone i czysto",
// takze dla czytelnika, ktory czyta wylacznie plik.
let lastOptions = null;
const { buildExpected } = require('../src/expected');
const {
  introspect, introspectTables, introspectPolicies, introspectColumnAcls, introspectDefaultAcl,
  introspectTriggers, introspectEventTriggers,
} = require('../src/introspect');
const {
  compare, compareTables, comparePolicies, compareTriggers, compareEventTriggers, total,
} = require('../src/compare');
const { checkOwnerOnly, checkRlsWithoutPolicy } = require('../src/intent');
const { checkSecurityDefiner } = require('../src/secdef');
const { compareTableGrants } = require('../src/tablegrants');
const { renderReport, renderFix } = require('../src/report');
const { buildSarif } = require('../src/sarif');
const { auditRlsMigrations, buildRlsSarif, renderRlsReport } = require('../src/rls-audit');
const { startMcpServer } = require('../src/mcp');

function parseArgs(argv, lang) {
  const o = {
    migrationsDir: null,
    viaCli: false,
    workdir: null,
    schemas: [],
    asOf: null,
    only: null,
    ignoreRoles: [],
    intent: true,
    tables: true,
    policies: true,
    secdef: true,
    grants: true,
    triggers: true,
    policyExpr: true,
    config: null,
    hideTarget: false,
    sarifFile: null,
    sarifBase: null,
    allowOwnerOnly: [],
    allowNoPolicy: [],
    allowSearchPath: [],
    allowManual: [],
    fixFile: null,
    showFix: true,
    json: false,
    format: null,
    rls: false,
    mcp: false,
    envFile: null,
    help: false,
    lang: lang || 'en',
    version: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const need = () => {
      const v = argv[++i];
      if (v === undefined) throw exitError(t(lang, 'optionNeedsValue', a), 2);
      return v;
    };
    switch (a) {
      case '-h': case '--help': o.help = true; break;
      case '-v': case '--version': o.version = true; break;
      case '--lang': {
        const got = readLangFlag(argv, i);
        if (!got || got.missing) throw exitError(t(lang, 'langNeedsValue'), 2);
        if (got.value !== 'en' && got.value !== 'pl') throw exitError(t(lang, 'langUnknown'), 2);
        o.lang = got.value;
        i = got.nextIndex;
        break;
      }
      case '--migrations': o.migrationsDir = need(); break;
      case '--via-cli': o.viaCli = true; break;
      case '--workdir': o.workdir = need(); break;
      case '--schema': o.schemas.push(need()); break;
      case '--as-of': o.asOf = need(); break;
      case '--only': o.only = need(); break;
      case '--ignore-role': o.ignoreRoles.push(need()); break;
      case '--no-intent': o.intent = false; break;
      case '--no-tables': o.tables = false; break;
      case '--no-policies': o.policies = false; break;
      case '--no-secdef': o.secdef = false; break;
      case '--no-grants': o.grants = false; break;
      case '--no-triggers': o.triggers = false; break;
      case '--allow-manual': o.allowManual.push(need()); break;
      case '--no-policy-expr': o.policyExpr = false; break;
      case '--config': o.config = need(); break;
      case '--hide-target': o.hideTarget = true; break;
      case '--sarif': o.sarifFile = need(); break;
      case '--sarif-base': o.sarifBase = need(); break;
      case '--allow-owner-only': o.allowOwnerOnly.push(need()); break;
      case '--allow-no-policy': o.allowNoPolicy.push(need()); break;
      case '--allow-search-path': o.allowSearchPath.push(need()); break;
      case '--fix': o.fixFile = need(); break;
      case '--no-fix': o.showFix = false; break;
      case '--json': o.json = true; break;
      case '--format': {
        const fmt = need().toLowerCase();
        if (fmt !== 'text' && fmt !== 'json' && fmt !== 'sarif') {
          throw exitError('Invalid --format value (supported: text, json, sarif)', 2);
        }
        o.format = fmt;
        if (fmt === 'json') o.json = true;
        break;
      }
      case '--rls': o.rls = true; break;
      case '--mcp': o.mcp = true; break;
      case 'mcp':
        if (i === 0) { o.mcp = true; break; }
        throw exitError(t(lang, 'unexpectedPositional') + '\n\n' + helpText(lang), 2);
      case '--env-file': o.envFile = need(); break;
      default: {
        // NIE odbijamy tresci nierozpoznanego argumentu. Nierozpoznanym
        // argumentem bywa haslo wklejone omylkowo w zle miejsce, a komunikat
        // o bledzie idzie do logu CI, ktorego historia powloki nie obejmuje.
        // W tym miejscu nie ma jeszcze czego zarejestrowac w redact(), wiec
        // jedyna obrona jest nie wypisywac tego wcale.
        if (a.startsWith('--lang=')) {
          const got = readLangFlag(argv, i);
          if (!got || got.missing) throw exitError(t(lang, 'langNeedsValue'), 2);
          if (got.value !== 'en' && got.value !== 'pl') throw exitError(t(lang, 'langUnknown'), 2);
          o.lang = got.value;
          break;
        }
        if (!a.startsWith('-')) {
          throw exitError(t(lang, 'unexpectedPositional') + '\n\n' + helpText(lang), 2);
        }
        throw exitError(t(lang, 'unknownOption', a.split('=')[0]) + '\n\n' + helpText(lang), 2);
      }
    }
  }
  if (!o.schemas.length) o.schemas = ['public'];
  return o;
}

function exitError(msg, code) {
  const e = new Error(msg);
  e.supadriftExit = code || 2;
  return e;
}

/**
 * Listy wyjatkow z pliku. Sa faktem o projekcie, a nie o jednym uruchomieniu —
 * dlatego maja miejsce w repozytorium, obok migracji, a nie w historii powloki.
 * Plik NIE MOZE zawierac poswiadczen i supadrift ich stad nie czyta.
 */
function loadConfig(o, lang) {
  const candidates = o.config
    ? [path.resolve(o.config)]
    : [
      path.join(process.cwd(), 'supadrift.json'),
      path.join(path.dirname(path.dirname(o.migrationsDir)), 'supadrift.json'),
    ];
  for (const file of candidates) {
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
    let cfg;
    try {
      cfg = JSON.parse(text);
    } catch (e) {
      // Komunikat V8 potrafi zawierac FRAGMENT PLIKU. Zostawiamy samo
      // polozenie bledu — plik konfiguracyjny nie ma prawa zawierac
      // poswiadczen, ale nie budujemy bezpieczenstwa na cudzej dyscyplinie.
      const position = /position (\d+)/.exec(String(e.message));
      throw exitError(t(lang, 'configUnreadable', file)
        + (position ? t(lang, 'configJsonPosition', position[1]) : t(lang, 'configJsonInvalid')), 2);
    }
    for (const k of ['allowOwnerOnly', 'allowNoPolicy', 'allowSearchPath', 'allowManual', 'ignoreRoles']) {
      if (Array.isArray(cfg[k])) o[k] = o[k].concat(cfg[k].map(String));
    }
    return file;
  }
  if (o.config) throw exitError(t(lang, 'configMissing', o.config), 2);
  return null;
}

function resolveMigrationsDir(given, lang) {
  const candidates = given
    ? [given]
    : [path.join(process.cwd(), 'supabase', 'migrations'), path.join(process.cwd(), 'migrations')];
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isDirectory()) return path.resolve(c);
  }
  throw exitError(t(lang, 'migrationsMissing', candidates.join(', ')), 2);
}

async function openDriver(o, lang) {
  if (o.viaCli) {
    const cli = require('../src/db/cli');
    const workdir = o.workdir || cli.guessWorkdir(o.migrationsDir) || process.cwd();
    const driver = await cli.open({ workdir, lang });
    if (o.hideTarget) {
      driver.describe = t(lang, 'hiddenCliTarget', secrets.fingerprint(workdir));
    }
    return driver;
  }
  const found = secrets.findConnectionString({
    cwd: process.cwd(),
    envFile: o.envFile ? path.resolve(o.envFile) : undefined,
  });
  if (!found) {
    throw exitError(t(lang, 'noConnection', secrets.ENV_KEYS.join(', ')), 2);
  }
  secrets.registerSecret(found.url);
  if (o.hideTarget) secrets.registerTarget(found.url);
  const pg = require('../src/db/pg');
  const driver = await pg.open(found.url, { lang });
  driver.describe = o.hideTarget
    ? t(lang, 'hiddenDirectTarget', secrets.fingerprint(found.url))
    : driver.describe + '   [' + found.source + ']';
  return driver;
}

function filterOnly(map, fragment) {
  if (!fragment) return map;
  const f = fragment.toLowerCase();
  const out = new Map();
  for (const [k, v] of map) if (v.name.toLowerCase().includes(f)) out.set(k, v);
  return out;
}

async function main() {
  const argv = process.argv.slice(2);
  const lang = detectLang(argv, process.env);
  secrets.refuseCredentialsInArgv(argv, lang);

  const badLang = invalidLang(argv);
  if (badLang !== null) {
    throw exitError(badLang === '' ? t(lang, 'langNeedsValue') : t(lang, 'langUnknown'), 2);
  }

  const o = parseArgs(argv, lang);
  lastOptions = o;
  if (o.help) { process.stdout.write(helpText(lang) + '\n'); return 0; }
  if (o.version) {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
    process.stdout.write(pkg.version + '\n');
    return 0;
  }

  if (o.mcp) {
    await new Promise((resolve) => {
      const rl = startMcpServer(process.stdin, process.stdout);
      rl.on('close', resolve);
    });
    return 0;
  }

  if (o.rls) {
    o.migrationsDir = resolveMigrationsDir(o.migrationsDir, lang);
    o.configFile = loadConfig(o, lang);
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
    const audit = auditRlsMigrations(o.migrationsDir, {
      schemas: o.schemas,
      asOf: o.asOf,
      allowNoPolicy: o.allowNoPolicy,
      allowSearchPath: o.allowSearchPath,
    });
    const sarifBuilt = (o.format === 'sarif' || o.sarifFile)
      ? buildRlsSarif(audit, {
        baseDir: path.resolve(o.sarifBase || process.cwd()),
        version: pkg.version,
      })
      : null;

    if (o.sarifFile && sarifBuilt) {
      fs.mkdirSync(path.dirname(path.resolve(o.sarifFile)), { recursive: true });
      fs.writeFileSync(path.resolve(o.sarifFile), JSON.stringify(sarifBuilt.doc, null, 2) + '\n', 'utf8');
      for (const w of sarifBuilt.warnings) process.stderr.write('supadrift: ' + w + '\n');
    }

    if (o.format === 'sarif' && sarifBuilt) {
      process.stdout.write(JSON.stringify(sarifBuilt.doc, null, 2) + '\n');
    } else if (o.format === 'json' || o.json) {
      process.stdout.write(JSON.stringify(audit, null, 2) + '\n');
    } else {
      process.stdout.write(renderRlsReport(audit) + '\n');
    }
    return audit.findings.length > 0 ? 1 : 0;
  }

  o.migrationsDir = resolveMigrationsDir(o.migrationsDir, lang);
  o.configFile = loadConfig(o, lang);
  // Ustawienia z .env (np. SUPADRIFT_SSL_CA) musza dojsc do sterownika tak samo
  // jak adres polaczenia — inaczej wpis obok adresu nie robilby nic.
  secrets.applyDotenvSettings({
    cwd: process.cwd(),
    envFile: o.envFile ? path.resolve(o.envFile) : undefined,
  });

  const expectedInfo = buildExpected(o.migrationsDir, { asOf: o.asOf, schemas: o.schemas, lang });

  const driver = await openDriver(o, lang);
  let actualInfo;
  let actualTables = new Map();
  let actualPolicies = new Map();
  let actualColumns = new Map();
  let defaultAcl = { bySchemaOwner: new Map(), serverVersion: 0 };
  let actualTriggers = new Map();
  let actualEventTriggers = new Map();
  try {
    actualInfo = await introspect(driver, { schemas: o.schemas });
    if (o.tables || o.policies) actualTables = await introspectTables(driver, { schemas: o.schemas });
    if (o.policies) actualPolicies = await introspectPolicies(driver, { schemas: o.schemas });
    if (o.triggers) {
      actualTriggers = await introspectTriggers(driver, { schemas: o.schemas });
      actualEventTriggers = await introspectEventTriggers(driver, { schemas: o.schemas });
    }
    if (o.grants) {
      actualColumns = await introspectColumnAcls(driver, { schemas: o.schemas });
      defaultAcl = await introspectDefaultAcl(driver);
    }
  } finally {
    await driver.close();
  }

  const expectedFns = filterOnly(expectedInfo.functions, o.only);
  const actualFns = filterOnly(actualInfo.functions, o.only);

  const result = compare(expectedFns, actualFns, { ignoreRoles: o.ignoreRoles });
  const intent = o.intent
    ? checkOwnerOnly(expectedFns, actualFns, { allow: o.allowOwnerOnly })
    : null;

  const tableResult = o.tables ? compareTables(expectedInfo.tables, actualTables) : null;
  const policyResult = o.policies
    ? comparePolicies(expectedInfo.policies, actualPolicies, { compareExpr: o.policyExpr })
    : null;
  const tableGrants = o.grants
    ? compareTableGrants(expectedInfo.tables, actualTables, actualColumns, defaultAcl,
      { ignoreRoles: o.ignoreRoles })
    : null;
  const triggerResult = o.triggers
    ? compareTriggers(expectedInfo.triggers, actualTriggers,
      { allow: o.allowManual, compareExpr: o.policyExpr })
    : null;
  const eventTriggerResult = o.triggers
    ? compareEventTriggers(expectedInfo.eventTriggers, actualEventTriggers, { allow: o.allowManual })
    : null;
  const secdef = o.secdef
    ? checkSecurityDefiner(expectedFns, actualFns, { allow: o.allowSearchPath })
    : null;
  const rlsIntent = o.policies
    ? checkRlsWithoutPolicy(expectedInfo.tables, actualTables,
      expectedInfo.policies, actualPolicies, { allow: o.allowNoPolicy })
    : null;

  const ctx = {
    result,
    intent,
    tableResult,
    policyResult,
    secdef,
    tableGrants,
    triggerResult,
    eventTriggerResult,
    rlsIntent,
    expectedInfo: { ...expectedInfo, functions: expectedFns },
    actualInfo: {
      ...actualInfo, functions: actualFns, tables: actualTables, policies: actualPolicies,
    },
    target: driver.describe,
    options: o,
  };
  const findings = total(result) + (intent ? intent.length : 0)
    + (tableResult ? total(tableResult) : 0)
    + (policyResult ? total(policyResult) : 0)
    + (rlsIntent ? rlsIntent.length : 0)
    + (secdef ? secdef.length : 0)
    + (tableGrants ? tableGrants.length : 0)
    + (triggerResult ? total(triggerResult) : 0)
    + (eventTriggerResult ? total(eventTriggerResult) : 0);

  // CZTERY STANY, JEDEN WIERSZ, BO BUDOWANIE CZYTA JEDNA LICZBE. Czlowiek
  // przy terminalu odrozni "trzy rozjazdy" od "nie dalem rady polaczyc sie
  // z baza". Zadanie w CI dostaje kod wyjscia i bez tego pola obie te rzeczy
  // docieraja do niego identyczne.
  //
  // NIE DOTYCZY to liczba KONTROLI wylaczonych przelacznikiem, nie pozycji:
  // --no-tables zdejmuje cala kontrole, a nie jakas liczbe znalezisk.
  //
  // LISTA JEST W src/checks.js, NIE TUTAJ. Stala tu wypisana recznie osmioma
  // nazwami zmiennych i byla TRZECIA reczna kopia tego samego zbioru — obok
  // tabeli "Scope" na obu stronach i przelacznikow --no-* w pomocy. Kontrola
  // dopisana bez dopisania jej tutaj nie podnosila tej liczby i nikt by sie
  // o tym nie dowiedzial.
  const offOf = switchedOff({
    result, intent, secdef, tableResult, tableGrants,
    policyResult, triggerResult, eventTriggerResult, rlsIntent,
  });

  // WYJASNIONE liczy TERAZ WSZYSTKIE CZTERY PRZELACZNIKI --allow-*.
  // --allow-manual robil to od poczatku: przenosi wyzwalacze na liste `manual`,
  // ktora widac. Pozostale trzy odfiltrowywaly swoje pozycje przez `continue`
  // i NIE liczyly ich, wiec "nie ma takich przypadkow" docieralo tu identyczne
  // jak "sa, ktos je obejrzal i odlozyl" — a to jest ta jedna roznica, dla
  // ktorej to pole powstalo. Teraz kazda z tych trzech kontroli oddaje liste
  // zdjetych pozycji (setAside), i to ona jest liczona; nadal nie jest to
  // liczba zmyslona, tylko pozycje, ktore naprawde byly kandydatami.
  const manualAside = (triggerResult && triggerResult.manual ? triggerResult.manual.length : 0)
    + (eventTriggerResult && eventTriggerResult.manual ? eventTriggerResult.manual.length : 0);
  const allowAside = [intent, rlsIntent, secdef]
    .reduce((n, x) => n + (x && x.setAside ? x.setAside.length : 0), 0);

  const summary = summaryOf({
    actionable: findings,
    explained: manualAside + allowAside + (expectedInfo.notes ? expectedInfo.notes.length : 0),
    notApplicable: offOf,
    couldNotBeRead: 0,        // doszlismy tutaj, wiec baza odpowiedziala
  });

  const fixSql = renderFix(ctx);

  if (o.format === 'sarif') {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));
    const { doc, warnings } = buildSarif(ctx, {
      baseDir: path.resolve(o.sarifBase || process.cwd()),
      migrationsDir: o.migrationsDir,
      version: pkg.version,
      lang,
    });
    const sarifJson = secrets.redact(JSON.stringify(doc, null, 2)) + '\n';
    process.stdout.write(sarifJson);
    if (o.sarifFile) {
      fs.mkdirSync(path.dirname(path.resolve(o.sarifFile)), { recursive: true });
      fs.writeFileSync(path.resolve(o.sarifFile), sarifJson, 'utf8');
    }
    for (const ostrz of warnings) process.stderr.write('supadrift: ' + ostrz + '\n');
    return exitCodeFor(summary, { sarif: true });
  }

  if (o.json) {
    process.stdout.write(secrets.redact(JSON.stringify({
      summary,
      migrations: { dir: o.migrationsDir, files: expectedInfo.files.length, asOf: o.asOf },
      scope: 'functions:execute',
      schemas: o.schemas,
      counts: {
        onlyInMigrations: result.onlyInMigrations.length,
        onlyInDb: result.onlyInDb.length,
        different: result.different.length,
        ownerOnly: intent ? intent.length : null,
        tables: tableResult ? total(tableResult) : null,
        policies: policyResult ? total(policyResult) : null,
        rlsWithoutPolicy: rlsIntent ? rlsIntent.length : null,
        searchPath: secdef ? secdef.length : null,
        tableGrants: tableGrants ? tableGrants.length : null,
        triggers: triggerResult ? total(triggerResult) : null,
        eventTriggers: eventTriggerResult ? total(eventTriggerResult) : null,
        total: findings,
      },
      result,
      ownerOnly: intent,
      tables: tableResult,
      policies: policyResult,
      rlsWithoutPolicy: rlsIntent,
      searchPath: secdef,
      tableGrants,
      triggers: triggerResult,
      eventTriggers: eventTriggerResult,
      unmodelled: expectedInfo.notes,
      // TO SAMO, CO WIDZI CZLOWIEK PRZY TERMINALU. `explained` rosnie o to,
      // co zdjely listy --allow-*, a czytajacy maszynowo dostawalby sama
      // liczbe: wlasciwosc `setAside` jest NIEPRZELICZALNA, zeby nie zmienic
      // ksztaltu trzech istniejacych tablic, wiec JSON.stringify jej nie
      // widzi i trzeba ja podac osobno. Liczba bez nazw jest prosba o zaufanie.
      setAside: [intent, rlsIntent, secdef]
        .flatMap((x) => (x && x.setAside ? x.setAside : [])),
    }, null, 2)) + '\n');
  } else {
    process.stdout.write(secrets.redact(renderReport(ctx)) + '\n');
    process.stdout.write('\n' + t(lang, 'summaryLine',
      summary.actionable, summary.explained, summary.notApplicable, summary.unreachable) + '\n');
    // LICZBA, ZA KTORA STOJA NAZWY. `wyjasnione` rosnie teraz o to, co zdjely
    // listy --allow-*, i liczba bez nazw jest prosba o zaufanie. Kto wpisal
    // wyjatek pol roku temu, ten musi miec jak zobaczyc, co on dzisiaj ucisza.
    if (allowAside > 0) {
      const co = [intent, rlsIntent, secdef]
        .flatMap((x) => (x && x.setAside ? x.setAside : []));
      process.stdout.write(t(lang, 'setAsideCount', allowAside) + '\n');
      for (const s of co.slice(0, 10)) {
        process.stdout.write('     ' + s.text + '   (' + s.why + ')\n');
      }
      if (co.length > 10) process.stdout.write(t(lang, 'setAsideMore', co.length - 10) + '\n');
    }
    if (o.showFix && findings > 0) {
      process.stdout.write('\n' + t(lang, 'repairHeading') + '\n');
      process.stdout.write('-'.repeat(74) + '\n');
      process.stdout.write(secrets.redact(fixSql) + '\n');
    }
  }

  if (o.sarifFile) {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));
    const { doc, warnings, findingCount } = buildSarif(ctx, {
      baseDir: path.resolve(o.sarifBase || process.cwd()),
      migrationsDir: o.migrationsDir,
      version: pkg.version,
      lang,
    });
    fs.mkdirSync(path.dirname(path.resolve(o.sarifFile)), { recursive: true });
    fs.writeFileSync(path.resolve(o.sarifFile), secrets.redact(JSON.stringify(doc, null, 2)), "utf8");
    if (!o.json) {
      process.stdout.write(t(lang, 'sarifWritten', path.resolve(o.sarifFile), findingCount) + '\n');
    }
    for (const ostrz of warnings) process.stderr.write('supadrift: ' + ostrz + '\n');
  }

  if (o.fixFile) {
    fs.writeFileSync(path.resolve(o.fixFile), secrets.redact(fixSql), 'utf8');
    if (!o.json) process.stdout.write(t(lang, 'fixWritten', path.resolve(o.fixFile)) + '\n');
  }

  // Z --sarif wynik idzie do zakladki Security, a nie do wyniku budowania.
  // Zgloszenia NIE moga wywracac budowania — inaczej pierwsze zetkniecie
  // z narzedziem konczy sie jego wylaczeniem. Blad krytyczny to co innego:
  // ten nadal daje 2, bo "nie udalo sie sprawdzic" nie jest tym samym co
  // "sprawdzone i czysto" (patrz README, sekcja o odpornosci).
  return exitCodeFor(summary, { sarif: !!o.sarifFile });
}

// Ostatnia siatka. Wszystko ponizej main() moze wybuchnac POZA lancuchem
// obietnic — zdarzenie z gniazda, timer, blad w bibliotece. Node wypisalby
// wtedy surowy obiekt bledu razem ze stosem i ominal redact(). Te dwa
// handlery istnieja po to, zeby taka droga nie istniala.
function onFatalError(kind, err) {
  const text = err && err.stack && process.env.SUPADRIFT_DEBUG === '1'
    ? err.stack
    : (err && err.message ? err.message : String(err));
  process.stderr.write('\nsupadrift: ' + kind + ': ' + secrets.redact(text) + '\n');
  process.exitCode = 2;
}
process.on('uncaughtException', (e) => onFatalError(t(detectLang(process.argv.slice(2), process.env), 'fatalUnhandled'), e));
process.on('unhandledRejection', (e) => onFatalError(t(detectLang(process.argv.slice(2), process.env), 'fatalRejection'), e));

main()
  .then((code) => { process.exitCode = code; })
  .catch((err) => {
    const code = err && err.supadriftExit ? err.supadriftExit : 2;
    // Zanim zniknie: jesli ktos prosil o JSON, dostaje go takze tutaj — z
    // czterema stanami, ktore mowia, ze nic nie zostalo odczytane.
    if (lastOptions && lastOptions.json) {
      const summary = summaryOf({ couldNotBeRead: 1 });
      process.stdout.write(secrets.redact(JSON.stringify({
        summary,
        error: err && err.message ? err.message : String(err),
      }, null, 2)) + '\n');
    }
    process.stderr.write('\nsupadrift: ' + secrets.redact(err && err.message ? err.message : String(err)) + '\n');
    if (process.env.SUPADRIFT_DEBUG === '1' && err && err.stack) {
      process.stderr.write(secrets.redact(err.stack) + '\n');
    }
    process.exitCode = code;
  });
