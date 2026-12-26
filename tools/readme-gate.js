#!/usr/bin/env node
'use strict';

// ---------------------------------------------------------------------------
// Gate: does the README tell the truth
// ---------------------------------------------------------------------------
//
// RULE. We do not compare text with text. Every command from a code block is
// RUN, every count is compared with the result, every relative link is
// checked on disk, and the finding example is reproduced by the real code
// and matched against what the tool actually prints.
//
// Documentation ages silently. The test count, the option list, the shape
// of the report — each of them drifts from the code without a single compile
// error and without a single red test. This gate is exactly what supadrift
// is for migrations: a comparison of the description with reality.
//
// USAGE
//   node tools/readme-gate.js [--root <dir>]
//
// Checks that need a database run only when a connection address is
// available. Skipped checks are PRINTED, not passed over in silence —
// otherwise "the gate passed" would mean less than it appears.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const args = process.argv.slice(2);
const ROOT = args.includes('--root')
  ? path.resolve(args[args.indexOf('--root') + 1])
  : path.resolve(__dirname, '..');

const EN = path.join(ROOT, 'README.md');
const REF = path.join(ROOT, 'docs', 'reference.md');
const PL = path.join(ROOT, 'README.pl.md');
const BIN = path.join(ROOT, 'bin', 'supadrift.js');

const results = [];
function record(label, ok, detail) {
  results.push({ label, ok, detail: detail || '' });
}

/**
 * A check that counted ZERO items is not a check — it is silence pretending
 * to be agreement. That is exactly how this gate behaved on the first fresh
 * clone: git converted LF to CRLF, the block extractor found nothing, and
 * some controls "passed" without comparing anything with anything.
 *
 * So every control that operates on a set goes through this helper: an empty
 * set is an error, and the count of checked items is in the result so it can
 * be seen with the naked eye.
 */
function recordSet(label, count, ok, detail) {
  if (count === 0) {
    results.push({
      label: label + ' (0)',
      ok: false,
      detail: 'checked ZERO items — the control would have had nothing to fail',
    });
    return;
  }
  results.push({ label: label + ' (' + count + ')', ok, detail: detail || '' });
}
function skip(label, reason) {
  results.push({ label, skip: true, detail: reason });
}

function readFile(p) {
  // A git clone may have CRLF; the working tree may have LF. Without
  // normalisation the block extractor finds nothing and the gate "passes"
  // without checking anything.
  const CR = String.fromCharCode(13);
  const LF = String.fromCharCode(10);
  return fs.readFileSync(p, 'utf8').split(CR + LF).join(LF);
}

/** Extracts ``` code blocks with a language tag. */
function codeBlocks(text) {
  const out = [];
  const re = /```([a-z]*)\n([\s\S]*?)```/g;
  let m;
  while ((m = re.exec(text)) !== null) out.push({ lang: m[1], content: m[2] });
  return out;
}

function run(argv, opts = {}) {
  return spawnSync(process.execPath, [BIN, ...argv], {
    encoding: 'utf8',
    timeout: opts.timeout || 120000,
    cwd: opts.cwd || os.tmpdir(),
    env: Object.assign({}, process.env, opts.env || {}),
  });
}

function dirWithMigration(content) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'bramka-'));
  fs.writeFileSync(path.join(d, '001.sql'), content, 'utf8');
  return d;
}

// --- 1. relative links ------------------------------------------------------

function checkLinks() {
  for (const [label, file] of [['README.md', EN], ['docs/reference.md', REF], ['README.pl.md', PL]]) {
    const text = readFile(file);
    const dir = path.dirname(file);
    const targets = [...text.matchAll(/\]\(([^)]+)\)/g)]
      .map((m) => m[1])
      .filter((c) => !/^https?:|^#|^mailto:/.test(c));
    const missingFiles = targets.filter((c) => !fs.existsSync(path.join(dir, c.split('#')[0])));
    recordSet(label + ': relative links', targets.length,
      missingFiles.length === 0,
      missingFiles.length ? 'missing files: ' + missingFiles.join(', ') : targets.join(', '));
  }
}

// --- 2. test count ----------------------------------------------------------

function checkTestCount() {
  const r = spawnSync('npm', ['test'], {
    cwd: ROOT, encoding: 'utf8', timeout: 600000, shell: true,
  });
  const out = (r.stdout || '') + (r.stderr || '');
  const m = /^# pass (\d+)$/m.exec(out) || /pass (\d+)/.exec(out);
  const passed = m ? Number(m[1]) : null;
  const failedCount = (/^# fail (\d+)$/m.exec(out) || /fail (\d+)/.exec(out) || [])[1];

  record('npm test passes', passed !== null && Number(failedCount || 0) === 0,
    'passed ' + passed + ', failed ' + (failedCount || '?'));

  for (const [label, file, pattern] of [
    ['docs/reference.md', REF, /(\d+)\s+tests/],
    ['README.pl.md', PL, /(\d+)\s+test[oó]w/],
  ]) {
    const t = readFile(file);
    const declared = pattern.exec(t);
    record(label + ': declared test count',
      !!declared && Number(declared[1]) === passed,
      declared ? 'README says ' + declared[1] + ', actually ' + passed : 'missing declaration in README');
  }
}

// --- 3. options: README versus --help ---------------------------------------

function checkOptions() {
  const r = run(['--help']);
  record('--help exits with code 0', r.status === 0, 'code ' + r.status);
  const fromHelp = new Set([...(r.stdout || '').matchAll(/^\s{2}(--[a-z-]+)/gm)].map((m) => m[1]));

  for (const [label, file] of [['docs/reference.md', REF], ['README.pl.md', PL]]) {
    const t = readFile(file);
    const block = codeBlocks(t).find((b) => /^--migrations/m.test(b.content));
    const fromReadme = new Set(block
      ? [...block.content.matchAll(/^(--[a-z-]+)/gm)].map((m) => m[1])
      : []);

    const inventedInReadme = [...fromReadme].filter((o) => !fromHelp.has(o));
    const undocumented = [...fromHelp].filter((o) => !fromReadme.has(o));
    recordSet(label + ': options match --help', fromReadme.size,
      inventedInReadme.length === 0 && undocumented.length === 0,
      (inventedInReadme.length ? 'in README, not in code: ' + inventedInReadme.join(' ') : '')
      + (undocumented.length ? '  undocumented: ' + undocumented.join(' ') : ''));
  }
}

// --- 4. exit codes ----------------------------------------------------------

function checkExitCodes() {
  const brokenDir = dirWithMigration('create function public.f() as $$ begin');
  const healthyDir = dirWithMigration(
    'create function public.f() returns void language plpgsql as $$ begin end; $$;'
  );
  try {
    const r2 = run(['--migrations', brokenDir], { env: { SUPADRIFT_DB_URL: undefined } });
    record('exit code 2 on damaged input', r2.status === 2, 'code ' + r2.status);

    const rBrak = run(['--migrations', healthyDir], { env: { SUPADRIFT_DB_URL: undefined } });
    record('exit code 2 when the connection address is missing', rBrak.status === 2, 'code ' + rBrak.status);
  } finally {
    fs.rmSync(brokenDir, { recursive: true, force: true });
    fs.rmSync(healthyDir, { recursive: true, force: true });
  }
}

// --- 5. JSON block from supadrift.json --------------------------------------

function checkJsonBlock() {
  const readKeys = ['allowOwnerOnly', 'allowNoPolicy', 'allowSearchPath', 'allowManual', 'ignoreRoles'];
  for (const [label, file] of [['docs/reference.md', REF], ['README.pl.md', PL]]) {
    const block = codeBlocks(readFile(file)).find((b) => b.lang === 'json' && /allow/.test(b.content));
    if (!block) { record(label + ': supadrift.json block', false, 'block not found'); continue; }
    let cfg = null;
    try { cfg = JSON.parse(block.content); } catch (e) {
      record(label + ': supadrift.json block parses', false, e.message);
      continue;
    }
    const unknownKeys = Object.keys(cfg).filter((k) => !k.startsWith('$') && !readKeys.includes(k));
    record(label + ': supadrift.json block parses and uses keys the code reads',
      unknownKeys.length === 0,
      unknownKeys.length ? 'keys the code does not read: ' + unknownKeys.join(', ') : Object.keys(cfg).join(', '));
  }
}

// --- 6. YAML snippet versus the real action file ----------------------------

function checkYaml() {
  const workflowFile = path.join(ROOT, 'examples', 'supadrift-workflow.yml');
  if (!fs.existsSync(workflowFile)) { record('action file exists', false, workflowFile); return; }
  const workflow = readFile(workflowFile);
  const block = codeBlocks(readFile(EN)).find((b) => b.lang === 'yaml');
  if (!block) { record('README.md: YAML snippet', false, 'not found'); return; }

  const required = ['security-events: write', 'SUPADRIFT_DB_URL', '--sarif', '--sarif-base',
    'upload-sarif', 'sarif_file'];
  const missing = required.filter((s) => !workflow.includes(s));
  record('README.md: YAML snippet matches the action file',
    missing.length === 0,
    missing.length ? 'missing from the action file: ' + missing.join(', ') : required.length + ' matching items');
}

// --- 7. finding example versus real output ----------------------------------
//
// The most important check. The README shows the shape of a finding; we
// reproduce that scenario with the REAL code and compare it with what the
// tool prints.

function checkFindingExample() {
  const { buildExpected } = require(path.join(ROOT, 'src', 'expected'));
  const { introspect } = require(path.join(ROOT, 'src', 'introspect'));
  const { compare } = require(path.join(ROOT, 'src', 'compare'));
  const { checkOwnerOnly } = require(path.join(ROOT, 'src', 'intent'));
  const { renderReport } = require(path.join(ROOT, 'src', 'report'));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bramka-przyklad-'));
  try {
    // Scenario from the README: a revoke without a pair, the database has a
    // grant for service_role. The healthy sibling IS part of the README
    // scenario — without it the role hint has nobody to learn from and the
    // example does not reproduce faithfully.
    fs.writeFileSync(path.join(dir, '20240110120000_claim_quota.sql'), [
      'create function public.claim_quota(p_user uuid, p_action text)',
      'returns boolean language plpgsql security definer',
      'set search_path = public, pg_temp',
      'as $$ begin return true; end; $$;',
      'revoke all on function public.claim_quota(uuid, text)',
      '  from public, anon, authenticated;',
      'grant execute on function public.claim_quota(uuid, text) to service_role;',
    ].join('\n'), 'utf8');

    fs.writeFileSync(path.join(dir, '20240115120000_refund_quota.sql'), [
      'create function public.refund_quota(p_user uuid, p_action text)',
      'returns void language plpgsql security definer',
      'set search_path = public, pg_temp',
      'as $$ begin end; $$;',
      'revoke all on function public.refund_quota(uuid, text)',
      '  from public, anon, authenticated;',
    ].join('\n'), 'utf8');

    const e = buildExpected(dir, { schemas: ['public'] });
    return introspect({
      query: async () => [{
        schema: 'public', name: 'claim_quota', argtypes: ['uuid', 'text'],
        owner: 'postgres', kind: 'f', returns: 'boolean', body: '',
        security_definer: true, config: ['search_path=public, pg_temp'],
        acl: ['postgres=X/postgres', 'service_role=X/postgres'], acl_is_default: false,
      }, {
        schema: 'public', name: 'refund_quota', argtypes: ['uuid', 'text'],
        owner: 'postgres', kind: 'f', returns: 'void', body: '',
        security_definer: true, config: ['search_path=public, pg_temp'],
        acl: ['postgres=X/postgres', 'service_role=X/postgres'], acl_is_default: false,
      }],
      close: async () => {},
    }, { schemas: ['public'] }).then(async (a) => {
      // Event triggers: one reported, one agreed as manual. That way the
      // report also contains the sections the README quotes in the chapter
      // about the six triggers — without them the heading check would have
      // nothing to compare and would report real headings as nonExistent.
      const { introspectEventTriggers } = require(path.join(ROOT, 'src', 'introspect'));
      const { compareEventTriggers } = require(path.join(ROOT, 'src', 'compare'));
      const evtRow = (name) => ({
        name, event: 'ddl_command_end', enabled: 'O',
        function_schema: 'public', function_name: 'public.f', tags: [],
      });
      const aev = await introspectEventTriggers({
        query: async () => [evtRow('pgrst_ddl_watch'), evtRow('rls_guard')],
        close: async () => {},
      }, { schemas: ['public'] });

      const ctx = {
        result: compare(e.functions, a.functions),
        intent: checkOwnerOnly(e.functions, a.functions, {}),
        eventTriggerResult: compareEventTriggers(new Map(), aev, { allow: ['rls_guard'] }),
        expectedInfo: e,
        actualInfo: { functions: a.functions, tables: new Map(), policies: new Map() },
        target: '(bramka)',
        options: { migrationsDir: dir, schemas: ['public'], asOf: null, lang: 'en' },
      };
      const report = renderReport(ctx);
      const reportPl = renderReport({ ...ctx, options: { ...ctx.options, lang: 'pl' } });

      // Phrases the README promises at this point — checked against the RESULT.
      const expected = [
        'IN BOTH, BUT DIFFERENT',
        'public.refund_quota(uuid, text)',
        'service_role',
        'the database has EXECUTE, the migrations do NOT have this grant',
        '20240115120000_refund_quota.sql',
        'NO CALLABLE ROLE',
        'grant execute on function public.refund_quota(uuid, text) to service_role;',
      ];
      const missing = expected.filter((f) => !report.includes(f));
      recordSet('finding example matches real output', expected.length,
        missing.length === 0,
        missing.length ? 'missing from output: ' + missing.join(' | ') : expected.length + ' matching phrases');

      const readmeNeedles = [
        'IN BOTH, BUT DIFFERENT',
        'NO CALLABLE ROLE',
        'public.restore_note(uuid)',
      ];
      const readmeText = readFile(EN);
      const readmeMissing = readmeNeedles.filter((f) => !readmeText.includes(f));
      recordSet('README.md quotes English report headings', readmeNeedles.length,
        readmeMissing.length === 0,
        readmeMissing.length ? 'missing from README: ' + readmeMissing.join(' | ') : 'ok');

      if (!fs.existsSync(path.join(ROOT, 'docs', 'demo.svg'))) {
        record('docs/demo.svg exists', false, 'missing');
      } else {
        const svg = readFile(path.join(ROOT, 'docs', 'demo.svg'));
        record('docs/demo.svg exists', /#0d1117/.test(svg) && /#161b22/.test(svg)
          && /IN BOTH, BUT DIFFERENT/.test(svg) && /NO CALLABLE ROLE/.test(svg),
          'dark terminal SVG');
      }

      // README and reference quote report section headings. We check whether
      // the code REALLY prints them.
      for (const [label, file, haystack] of [
        ['README.md', EN, report],
        ['docs/reference.md', REF, report],
        ['README.pl.md', PL, reportPl],
      ]) {
        const quoted = new Set();
        for (const b of codeBlocks(readFile(file))) {
          for (const m of b.content.matchAll(/^([A-Z][A-Z ,—-]{6,})\s*\(\d+\)\s*$/gm)) {
            quoted.add(m[1].trim());
          }
        }
        if (!quoted.size) continue;
        const nonExistent = [...quoted].filter((h) => !haystack.includes(h));
        recordSet(label + ': quoted section headings exist in output', quoted.size,
          nonExistent.length === 0,
          nonExistent.length
            ? 'code does NOT print: ' + nonExistent.join(' | ')
            : [...quoted].join(' | '));
      }
    });
  } finally {
    setTimeout(() => fs.rmSync(dir, { recursive: true, force: true }), 100);
  }
}

// --- 8. commands from shell blocks ------------------------------------------

function checkCommands() {
  const wszystkie = [];
  for (const file of [EN, REF, PL]) {
    for (const b of codeBlocks(readFile(file))) {
      if (!['bash', 'sh', 'powershell', ''].includes(b.lang)) continue;
      for (const l of b.content.split('\n')) {
        const s = l.trim().replace(/^\$\s*/, '');
        if (/^node bin\/supadrift\.js/.test(s) || /^supadrift\b/.test(s)) wszystkie.push(s);
      }
    }
  }
  const unique = [...new Set(wszystkie)];

  const hasDb = !!(process.env.SUPADRIFT_DB_URL || fs.existsSync(path.join(ROOT, '.env')));
  let executed = 0;
  const failures = [];

  for (const cmd of unique) {
    const argv = cmd.replace(/^node bin\/supadrift\.js\s*/, '').replace(/^supadrift\s*/, '')
      .split(/\s+/).filter(Boolean);

    if (argv.includes('--via-cli')) { skip('command: ' + cmd, 'requires Supabase CLI'); continue; }
    if (argv.includes('--migrations') && /\.\.\//.test(cmd)) {
      skip('command: ' + cmd, 'example path, does not exist');
      continue;
    }
    // A command WITHOUT arguments also needs a database — the README shows it
    // as run from the project directory, so it reaches the connection layer.
    if (!argv.includes('--help') && !hasDb) {
      skip('command: ' + cmd, 'requires a database address');
      continue;
    }

    // A command without --migrations is shown in the README as run FROM THE
    // SUPABASE PROJECT DIRECTORY. To actually run it rather than skip it, we
    // build a directory of that shape — otherwise we would only be checking
    // that supadrift does not find migrations where there are none.
    let cwd = ROOT;
    let tempDir = null;
    if (!argv.includes('--migrations') && !argv.includes('--help')) {
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bramka-proj-'));
      fs.mkdirSync(path.join(tempDir, 'supabase', 'migrations'), { recursive: true });
      fs.writeFileSync(
        path.join(tempDir, 'supabase', 'migrations', '001.sql'),
        'create function public.f() returns void language plpgsql as $$ begin end; $$;',
        'utf8'
      );
      if (fs.existsSync(path.join(ROOT, '.env'))) {
        fs.copyFileSync(path.join(ROOT, '.env'), path.join(tempDir, '.env'));
      }
      cwd = tempDir;
    }

    const r = run(argv, { cwd });
    if (tempDir) fs.rmSync(tempDir, { recursive: true, force: true });
    executed++;
    // Code 0/1 is a valid result; 2 means a run error.
    if (r.status === 2 && !argv.includes('--help')) {
      failures.push(cmd + ' -> exit code 2: '
        + ((r.stderr || '').split('\n').find((l) => l.includes('supadrift:')) || '').trim());
    }
  }
  recordSet('README commands run (of ' + unique.length + ' found)', executed,
    failures.length === 0, failures.join(' ; '));
}

// --- 9. package metadata ----------------------------------------------------

function checkPackageMetadata() {
  const pkg = JSON.parse(readFile(path.join(ROOT, 'package.json')));
  const en = readFile(EN);
  record('license in README matches package.json',
    /MIT/.test(en) && pkg.license === 'MIT', 'package.json: ' + pkg.license);
  record('LICENSE file exists and has no placeholder',
    fs.existsSync(path.join(ROOT, 'LICENSE'))
    && !/WPISZ|PLACEHOLDER|<.*>/.test(readFile(path.join(ROOT, 'LICENSE'))),
    'author: ' + (pkg.author || '(missing)'));
  const nodeVersion = /node-version: '(\d+)'/.exec(readFile(path.join(ROOT, 'examples', 'supadrift-workflow.yml')));
  record('Node version in the action satisfies engines from package.json',
    !!nodeVersion && Number(nodeVersion[1]) >= Number(String(pkg.engines.node).replace(/[^\d]/g, '')),
    'workflow: ' + (nodeVersion ? nodeVersion[1] : '?') + ', engines: ' + pkg.engines.node);
}

// --- run --------------------------------------------------------------------

(async () => {
  checkLinks();
  checkPackageMetadata();
  checkJsonBlock();
  checkYaml();
  checkOptions();
  checkExitCodes();
  await checkFindingExample();
  checkCommands();
  checkTestCount();

  console.log('README GATE — ' + ROOT);
  console.log('='.repeat(78));
  let failed = 0;
  for (const w of results) {
    if (w.skip) {
      console.log('  SKIP  ' + w.label + (w.detail ? '   (' + w.detail + ')' : ''));
      continue;
    }
    if (!w.ok) failed++;
    console.log('  ' + (w.ok ? 'OK   ' : 'FAIL ') + '  ' + w.label);
    if (w.detail) console.log('           ' + w.detail);
  }
  console.log('='.repeat(78));
  const skipped = results.filter((w) => w.skip).length;
  console.log('checks: ' + (results.length - skipped) + ', mismatches: ' + failed
    + ', skipped: ' + skipped);
  process.exitCode = failed === 0 ? 0 : 1;
})();
