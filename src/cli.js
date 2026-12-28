'use strict';

// Register crash handlers before any other module load. A throw while
// requiring the CLI would otherwise print a raw stack and exit 1, which
// is reserved for schema/RLS findings.
/**
 * @returns {boolean}
 */
function debugEnabled() {
  if (process.env.SUPADRIFT_DEBUG === '1' || process.env.DEBUG === '1') return true;
  return process.argv.slice(2).includes('--debug');
}

/**
 * @param {unknown} err
 * @returns {string}
 */
function crashMessage(err) {
  if (err instanceof Error) return err.message;
  if (err && typeof err === 'object' && 'message' in err) {
    const message = /** @type {{ message?: unknown }} */ (err).message;
    if (typeof message === 'string') return message;
  }
  return String(err);
}

/**
 * @param {unknown} text
 * @returns {string}
 */
function firstLine(text) {
  const lines = String(text == null ? '' : text).split(/\r?\n/);
  for (const line of lines) {
    if (line.trim() !== '') return line;
  }
  return 'internal error';
}

/**
 * @param {unknown} err
 * @returns {string}
 */
function crashStack(err) {
  if (err && typeof err === 'object' && 'stack' in err
    && typeof (/** @type {{ stack?: unknown }} */ (err).stack) === 'string') {
    return /** @type {{ stack: string }} */ (err).stack;
  }
  return '';
}

/**
 * @param {string} kind
 * @param {unknown} err
 */
function emitInternalCrash(kind, err) {
  const text = redactCrashText(firstLine(crashMessage(err)));
  process.stderr.write('\nsupadrift: ' + (kind ? kind + ': ' : '') + text + '\n');
  if (debugEnabled()) {
    const stack = redactCrashText(crashStack(err));
    if (stack) process.stderr.write(stack + '\n');
  }
  process.exit(2);
}

/**
 * Redact credentials from a crash line. The secrets module may not be
 * loaded yet when the handler is registered, so a failed require falls
 * back to stripping a password from a URL shape.
 *
 * @param {unknown} text
 * @returns {string}
 */
function redactCrashText(text) {
  const raw = String(text == null ? '' : text);
  try {
    return require('./secrets').redact(raw);
  } catch {
    return raw.replace(/([a-z+]+:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, '$1$2:[USUNIETE]@');
  }
}

process.on('uncaughtException', (e) => emitInternalCrash('unhandled error', e));
process.on('unhandledRejection', (e) => emitInternalCrash('unhandled rejection', e));

const fs = require('fs');
const path = require('path');

const secrets = require('./secrets');
const { summaryOf, exitCodeFor } = require('./summary');
const { switchedOff } = require('./checks');
const { detectLang, invalidLang, readLangFlag, t, helpText } = require('./lang');

// WHAT WAS KNOWN ABOUT THE RUN BEFORE IT FAILED. Options live inside main(),
// and the last-resort handlers catch errors at module level — so with --json
// the "could not" path printed no JSON at all. The machine got exit code 2
// and an empty stream, and had to guess whether the tool even started.
//
// This is exactly the case this tool cares about most:
// "I could not check" must look different from "checked and clean",
// including for a reader who only reads the file.
/** @type {CliOptions | null} */
let lastOptions = null;
const { buildExpected } = require('./expected');
const {
  introspect, introspectTables, introspectPolicies, introspectColumnAcls, introspectDefaultAcl,
  introspectTriggers, introspectEventTriggers,
} = require('./introspect');
const {
  compare, compareTables, comparePolicies, compareTriggers, compareEventTriggers, total,
} = require('./compare');
const { checkOwnerOnly, checkRlsWithoutPolicy } = require('./intent');
const { checkSecurityDefiner } = require('./secdef');
const { compareTableGrants } = require('./tablegrants');
const { renderReport, renderFix } = require('./report');
const { buildSarif } = require('./sarif');
const { auditRlsMigrations, buildRlsSarif, renderRlsReport } = require('./rls-audit');
const { findingsFromSarif, formatGithubOutput } = require('./github-format');
const { startMcpServer } = require('./mcp');
const { loadConfigFile } = require('./config');
const { runInit } = require('./init');
const { taggedError, errorMessage, errorExit } = require('./errors');
const { resolveSqlMigrationsDir } = require('./migrations-dir');

/** @typedef {import('./types').CliOptions} CliOptions */
/** @typedef {import('./types').Lang} Lang */
/** @typedef {import('./errors').SupadriftError} SupadriftError */

/**
 * @param {string[]} argv
 * @param {string} lang
 * @returns {CliOptions}
 */
function parseArgs(argv, lang) {
  /** @type {CliOptions} */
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
    lang: lang === 'pl' ? 'pl' : 'en',
    version: false,
    quiet: false,
    debug: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === undefined) continue;
    const need = () => {
      const v = argv[++i];
      if (v === undefined) throw exitError(t(lang, 'optionNeedsValue', a), 2);
      return v;
    };
    switch (a) {
      case '-h': case '--help': o.help = true; break;
      case '-v': case '--version': o.version = true; break;
      case '-q': case '--quiet': o.quiet = true; break;
      case '--debug': o.debug = true; break;
      case '--lang': {
        const got = readLangFlag(argv, i);
        if (!got || got.missing) throw exitError(t(lang, 'langNeedsValue'), 2);
        if (got.value !== 'en' && got.value !== 'pl') throw exitError(t(lang, 'langUnknown'), 2);
        o.lang = got.value === 'pl' ? 'pl' : 'en';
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
        if (fmt !== 'text' && fmt !== 'json' && fmt !== 'sarif' && fmt !== 'github') {
          throw exitError('Invalid --format value (supported: text, json, sarif, github)', 2);
        }
        o.format = /** @type {import('./types').OutputFormat} */ (fmt);
        if (fmt === 'json') o.json = true;
        break;
      }
      case '--rls': {
        o.rls = true;
        const next = argv[i + 1];
        if (next !== undefined && next !== '' && !String(next).startsWith('-')) {
          o.migrationsDir = next;
          i++;
        }
        break;
      }
      case '--mcp': o.mcp = true; break;
      case 'mcp':
        if (i === 0) { o.mcp = true; break; }
        throw exitError(t(lang, 'unexpectedPositional') + '\n\n' + helpText(lang), 2);
      case '--env-file': o.envFile = need(); break;
      default: {
        // Do NOT echo the unrecognized argument. An unrecognized argument
        // is sometimes a password pasted in the wrong place, and the error
        // message goes to the CI log, which shell history does not cover.
        // At this point there is nothing yet to register with redact(), so
        // the only defense is not to print it at all.
        if (a.startsWith('--lang=')) {
          const got = readLangFlag(argv, i);
          if (!got || got.missing) throw exitError(t(lang, 'langNeedsValue'), 2);
          if (got.value !== 'en' && got.value !== 'pl') throw exitError(t(lang, 'langUnknown'), 2);
          o.lang = got.value === 'pl' ? 'pl' : 'en';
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

/**
 * @param {string} msg
 * @param {number} [code]
 * @returns {SupadriftError}
 */
function exitError(msg, code) {
  return taggedError(msg, code || 2);
}

/**
 * Exception lists from the file. They are a fact about the project, not about
 * one run — so they belong in the repository, next to the migrations, not in
 * shell history. The file MUST NOT contain credentials, and supadrift does
 * not read credentials from it.
 */
/**
 * @param {CliOptions} o
 * @param {string} lang
 * @returns {string | null}
 */
function loadConfig(o, lang) {
  let loaded;
  try {
    loaded = loadConfigFile({
      configPath: o.config,
      cwd: process.cwd(),
      migrationsDir: o.migrationsDir,
      lang,
    });
  } catch (e) {
    throw exitError(errorMessage(e), errorExit(e) || 2);
  }
  if (!loaded) return null;
  /** @type {(keyof import('./types').ConfigLists)[]} */
  const listKeys = ['allowOwnerOnly', 'allowNoPolicy', 'allowSearchPath', 'allowManual', 'ignoreRoles'];
  for (const k of listKeys) {
    o[k] = o[k].concat(loaded.lists[k]);
  }
  return loaded.file;
}

/**
 * @param {string | null} given
 * @param {string} lang
 * @param {{ discoverNested?: boolean }} [opts]
 * @returns {string}
 */
function resolveMigrationsDir(given, lang, opts = {}) {
  const candidates = given
    ? [given]
    : [path.join(process.cwd(), 'supabase', 'migrations'), path.join(process.cwd(), 'migrations')];
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isDirectory()) {
      const resolved = path.resolve(c);
      if (!opts.discoverNested) return resolved;
      try {
        const found = resolveSqlMigrationsDir(resolved, t(lang, 'migrationsEmpty', resolved));
        if (found.discovered) {
          process.stderr.write('supadrift: using migrations directory ' + found.dir.replace(/\\/g, '/') + '\n');
        }
        return found.dir;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        const tagged = exitError(message, errorExit(err) || 2);
        if (err && typeof err === 'object' && 'supadriftEmptyStdout' in err
          && /** @type {{ supadriftEmptyStdout?: unknown }} */ (err).supadriftEmptyStdout) {
          tagged.supadriftEmptyStdout = true;
        }
        throw tagged;
      }
    }
  }
  throw exitError(t(lang, 'migrationsMissing', candidates.join(', ')), 2);
}

/**
 * @param {CliOptions} o
 * @param {string} lang
 * @returns {Promise<import('./types').Driver>}
 */
async function openDriver(o, lang) {
  if (o.viaCli) {
    const cli = require('./db/cli');
    const workdir = o.workdir || (o.migrationsDir ? cli.guessWorkdir(o.migrationsDir) : null) || process.cwd();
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
  const pg = require('./db/pg');
  const driver = await pg.open(found.url, { lang });
  driver.describe = o.hideTarget
    ? t(lang, 'hiddenDirectTarget', secrets.fingerprint(found.url))
    : driver.describe + '   [' + found.source + ']';
  return driver;
}

/**
 * @template {{ name: string }} T
 * @param {Map<string, T>} map
 * @param {string | null} fragment
 * @returns {Map<string, T>}
 */
function filterOnly(map, fragment) {
  if (!fragment) return map;
  const f = fragment.toLowerCase();
  const out = new Map();
  for (const [k, v] of map) if (v.name.toLowerCase().includes(f)) out.set(k, v);
  return out;
}

/**
 * @returns {string}
 */
function readPackageVersion() {
  /** @type {unknown} */
  const raw = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  if (!raw || typeof raw !== 'object' || typeof (/** @type {{ version?: unknown }} */ (raw).version) !== 'string') {
    throw exitError('invalid package.json', 2);
  }
  return /** @type {{ version: string }} */ (raw).version;
}

async function main() {
  const argv = process.argv.slice(2);
  const lang = detectLang(argv, process.env);
  secrets.refuseCredentialsInArgv(argv, lang);

  const badLang = invalidLang(argv);
  if (badLang !== null) {
    throw exitError(badLang === '' ? t(lang, 'langNeedsValue') : t(lang, 'langUnknown'), 2);
  }

  if (argv[0] === 'init') {
    return runInit(argv.slice(1), { cwd: process.cwd(), lang });
  }

  const o = parseArgs(argv, lang);
  lastOptions = o;
  if (o.help) { process.stdout.write(helpText(lang) + '\n'); return 0; }
  if (o.version) {
    process.stdout.write(readPackageVersion() + '\n');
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
    o.migrationsDir = resolveMigrationsDir(o.migrationsDir, lang, { discoverNested: true });
    o.configFile = loadConfig(o, lang);
    const audit = auditRlsMigrations(o.migrationsDir, {
      schemas: o.schemas,
      asOf: o.asOf,
      allowNoPolicy: o.allowNoPolicy,
      allowSearchPath: o.allowSearchPath,
    });
    const sarifBuilt = (o.format === 'sarif' || o.format === 'github' || o.sarifFile)
      ? buildRlsSarif(audit, {
        baseDir: path.resolve(o.sarifBase || process.cwd()),
        version: readPackageVersion(),
      })
      : null;

    if (o.sarifFile && sarifBuilt) {
      fs.mkdirSync(path.dirname(path.resolve(o.sarifFile)), { recursive: true });
      fs.writeFileSync(path.resolve(o.sarifFile), JSON.stringify(sarifBuilt.doc, null, 2) + '\n', 'utf8');
      for (const w of sarifBuilt.warnings) process.stderr.write('supadrift: ' + w + '\n');
    }

    if (o.format === 'sarif' && sarifBuilt) {
      process.stdout.write(JSON.stringify(sarifBuilt.doc, null, 2) + '\n');
    } else if (o.format === 'github' && sarifBuilt) {
      process.stdout.write(secrets.redact(formatGithubOutput(findingsFromSarif(sarifBuilt.doc))));
    } else if (o.format === 'json' || o.json) {
      process.stdout.write(JSON.stringify(audit, null, 2) + '\n');
    } else if (!o.quiet) {
      process.stdout.write(renderRlsReport(audit) + '\n');
    }
    return audit.findings.length > 0 ? 1 : 0;
  }

  o.migrationsDir = resolveMigrationsDir(o.migrationsDir, lang);
  o.configFile = loadConfig(o, lang);
  // Settings from .env (e.g. SUPADRIFT_SSL_CA) must reach the driver the same
  // way as the connection address — otherwise an entry next to the address
  // would do nothing.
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

  // FOUR STATES, ONE LINE, BECAUSE THE BUILD READS ONE NUMBER. A person
  // at the terminal can tell "three drifts" from "I could not connect
  // to the database". A CI job gets an exit code, and without this field
  // both of those arrive looking identical.
  //
  // THIS COUNTS CHECKS switched off by a flag, not items:
  // --no-tables removes a whole check, not some number of findings.
  //
  // THE LIST LIVES IN src/checks.js, NOT HERE. It used to be written out
  // by hand as eight variable names and was the THIRD hand-written copy
  // of the same set — next to the "Scope" table on both pages and the
  // --no-* switches in the help. A check added without adding it here
  // did not raise this count, and nobody would have found out.
  const offOf = switchedOff({
    result, intent, secdef, tableResult, tableGrants,
    policyResult, triggerResult, eventTriggerResult, rlsIntent,
  });

  // EXPLAINED NOW COUNTS ALL FOUR --allow-* FLAGS.
  // --allow-manual did this from the start: it moves triggers onto the `manual`
  // list, which is visible. The other three filtered their items with `continue`
  // and did NOT count them, so "there are no such cases" arrived here looking
  // identical to "there are, someone looked at them and set them aside" — and
  // that is the one distinction this field was created for. Each of those three
  // checks now returns the list of set-aside items (setAside), and that is what
  // is counted; this is still not an invented number, only items that really
  // were candidates.
  const manualAside = (triggerResult && triggerResult.manual ? triggerResult.manual.length : 0)
    + (eventTriggerResult && eventTriggerResult.manual ? eventTriggerResult.manual.length : 0);
  const allowAside = [intent, rlsIntent, secdef]
    .reduce((n, x) => n + (x && x.setAside ? x.setAside.length : 0), 0);

  const summary = summaryOf({
    actionable: findings,
    explained: manualAside + allowAside + (expectedInfo.notes ? expectedInfo.notes.length : 0),
    notApplicable: offOf,
    couldNotBeRead: 0,        // we reached this point, so the database answered
  });

  const fixSql = renderFix(ctx);

  if (o.format === 'sarif' || o.format === 'github') {
    const { doc, warnings } = buildSarif(ctx, {
      baseDir: path.resolve(o.sarifBase || process.cwd()),
      migrationsDir: o.migrationsDir,
      version: readPackageVersion(),
      lang,
    });
    const sarifJson = secrets.redact(JSON.stringify(doc, null, 2)) + '\n';
    if (o.format === 'github') {
      /** @type {unknown} */
      const sarifDoc = JSON.parse(sarifJson);
      process.stdout.write(secrets.redact(formatGithubOutput(findingsFromSarif(sarifDoc))));
    } else {
      process.stdout.write(sarifJson);
    }
    if (o.sarifFile) {
      fs.mkdirSync(path.dirname(path.resolve(o.sarifFile)), { recursive: true });
      fs.writeFileSync(path.resolve(o.sarifFile), sarifJson, 'utf8');
    }
    for (const ostrz of warnings) process.stderr.write('supadrift: ' + ostrz + '\n');
    if (o.fixFile) {
      fs.writeFileSync(path.resolve(o.fixFile), secrets.redact(fixSql), 'utf8');
    }
    return exitCodeFor(summary, { sarif: o.format === 'sarif' || !!o.sarifFile });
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
      // THE SAME THING A PERSON SEES AT THE TERMINAL. `explained` grows by
      // what the --allow-* lists set aside, and a machine reader would get
      // only the number: the `setAside` property is NON-ENUMERABLE so as not
      // to change the shape of three existing arrays, so JSON.stringify does
      // not see it and it has to be supplied separately. A number without
      // names is a request for trust.
      setAside: [intent, rlsIntent, secdef]
        .flatMap((x) => (x && x.setAside ? x.setAside : [])),
    }, null, 2)) + '\n');
  } else if (!o.quiet) {
    process.stdout.write(secrets.redact(renderReport(ctx)) + '\n');
    process.stdout.write('\n' + t(lang, 'summaryLine',
      summary.actionable, summary.explained, summary.notApplicable, summary.unreachable) + '\n');
    // A NUMBER THAT NAMES STAND BEHIND. `explained` now grows by what the
    // --allow-* lists set aside, and a number without names is a request for
    // trust. Whoever added an exception six months ago must be able to see
    // what it silences today.
    if (allowAside > 0) {
      const co = [intent, rlsIntent, secdef]
        .flatMap((x) => (x && x.setAside ? x.setAside : []));
      process.stdout.write(t(lang, 'setAsideCount', allowAside) + '\n');
      for (const s of co.slice(0, 10)) {
        const item = s && typeof s === 'object' ? /** @type {{ text?: unknown, why?: unknown }} */ (s) : {};
        process.stdout.write('     ' + String(item.text || '') + '   (' + String(item.why || '') + ')\n');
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
    const { doc, warnings, findingCount } = buildSarif(ctx, {
      baseDir: path.resolve(o.sarifBase || process.cwd()),
      migrationsDir: o.migrationsDir,
      version: readPackageVersion(),
      lang,
    });
    fs.mkdirSync(path.dirname(path.resolve(o.sarifFile)), { recursive: true });
    fs.writeFileSync(path.resolve(o.sarifFile), secrets.redact(JSON.stringify(doc, null, 2)), "utf8");
    if (!o.json && !o.quiet) {
      process.stdout.write(t(lang, 'sarifWritten', path.resolve(o.sarifFile), findingCount) + '\n');
    }
    for (const ostrz of warnings) process.stderr.write('supadrift: ' + ostrz + '\n');
  }

  if (o.fixFile) {
    fs.writeFileSync(path.resolve(o.fixFile), secrets.redact(fixSql), 'utf8');
    if (!o.json && !o.quiet) process.stdout.write(t(lang, 'fixWritten', path.resolve(o.fixFile)) + '\n');
  }

  // With --sarif the result goes to the Security tab, not to the build result.
  // Findings MUST NOT fail the build — otherwise the first encounter with the
  // tool ends with it being switched off. A fatal error is different:
  // that still returns 2, because "could not check" is not the same as
  // "checked and clean" (see README, the section on robustness).
  return exitCodeFor(summary, { sarif: !!o.sarifFile });
}

/** @returns {Promise<void>} */
async function runCli() {
  try {
    const code = await main();
    process.exitCode = code;
  } catch (err) {
    const tagged = errorExit(err);
    const unexpected = tagged === undefined;
    // Catch means the check could not run. Findings exit 1 from main();
    // this path is always exit 2.
    const raw = err instanceof Error ? err.message : String(err);
    const message = unexpected ? firstLine(raw) : raw;
    // Before exiting: if someone asked for JSON, they get it here too — with
    // the four states that say nothing was read.
    const emptyStdout = err && typeof err === 'object' && 'supadriftEmptyStdout' in err
      && /** @type {{ supadriftEmptyStdout?: unknown }} */ (err).supadriftEmptyStdout;
    if (lastOptions && lastOptions.json && !emptyStdout) {
      const summary = summaryOf({ couldNotBeRead: 1 });
      process.stdout.write(secrets.redact(JSON.stringify({
        summary,
        error: message,
      }, null, 2)) + '\n');
    }
    process.stderr.write('\nsupadrift: ' + secrets.redact(message) + '\n');
    if ((debugEnabled() || (lastOptions && lastOptions.debug))
      && err instanceof Error && typeof err.stack === 'string') {
      process.stderr.write(secrets.redact(err.stack) + '\n');
    }
    process.exitCode = 2;
  }
}

module.exports = { runCli };
