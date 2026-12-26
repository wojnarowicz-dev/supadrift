'use strict';

// Resilience: what supadrift does when the input is broken.
//
// THERE IS ONE CRITERION AND NO EXCEPTION TO IT:
//   fail loudly or pass. NEVER silently return zero.
//
// "Clean" on unread migrations is the worst possible result of this tool —
// it tells a person they checked, when they checked nothing.
// So every scenario is run TWICE: once broken, once with a healthy directory.
// The healthy run proves that the phrase "CZYSTO" and code 0 can appear here
// at all — without that, the broken-case test means nothing, because it
// would also pass if the tool did not work at all.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { buildExpected } = require('../src/expected');
const BIN = path.join(__dirname, '..', 'bin', 'supadrift.js');

const HEALTHY = [
  'create function public.f() returns void language plpgsql as $$',
  'begin',
  '  update public.t set a = 1;',
  'end;',
  '$$;',
  'revoke all on function public.f() from public;',
  'grant execute on function public.f() to service_role;',
].join('\n');

function dirWith(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-odp-'));
  for (const [n, b] of Object.entries(files)) fs.writeFileSync(path.join(dir, n), b, 'utf8');
  return dir;
}

/** Runs buildExpected and says whether it threw loudly. */
function attempt(dir, opts) {
  try {
    const e = buildExpected(dir, Object.assign({ schemas: ['public'] }, opts));
    return { threw: false, functionCount: e.functions.size, fileCount: e.files.length };
  } catch (err) {
    return { threw: true, code: err.supadriftExit, fatal: !!err.supadriftFatal, msg: err.message };
  }
}

/**
 * The core of the test: a broken/healthy pair on the same input shape.
 * The broken one MUST fail. The healthy one MUST pass — otherwise we do
 * not know whether the first half proved anything.
 */
function pair(scenario, makeBroken, makeHealthy, opts) {
  const dU = makeBroken();
  const dZ = makeHealthy();
  try {
    const u = attempt(dU, opts);
    const z = attempt(dZ, opts);

    assert.equal(u.threw, true, scenario + ': broken input MUST fail, not return a result');
    assert.equal(u.code, 2, scenario + ': exit code must be 2 (error), not 0 or 1');
    assert.equal(u.fatal, true, scenario + ': must be marked as a fatal error');

    assert.equal(z.threw, false, scenario + ': HEALTHY input must pass — otherwise the test proves nothing');
    assert.ok(z.functionCount > 0, scenario + ': the healthy run must actually read something');
    return u;
  } finally {
    fs.rmSync(dU, { recursive: true, force: true });
    fs.rmSync(dZ, { recursive: true, force: true });
  }
}

// --- scenarios --------------------------------------------------------------

test('unterminated dollar quoting: fails, and does not pretend it read the function', () => {
  const u = pair('unterminated $$',
    () => dirWith({ '001.sql': 'create function public.f() returns void as $$\nbegin\n  update t set a = 1;\n' }),
    () => dirWith({ '001.sql': HEALTHY }));
  assert.match(u.msg, /niedomkniete-cytowanie-dolarowe/);
});

test('unterminated text literal: fails', () => {
  const u = pair('unterminated literal',
    () => dirWith({ '001.sql': HEALTHY + "\ncomment on function public.f() is 'nigdy nie domkniete" }),
    () => dirWith({ '001.sql': HEALTHY }));
  assert.match(u.msg, /niedomkniety-literal/);
});

test('unterminated block comment: fails', () => {
  const u = pair('unterminated comment',
    () => dirWith({ '001.sql': '/* a description that never ends\n' + HEALTHY }),
    () => dirWith({ '001.sql': '/* a description that does end */\n' + HEALTHY }));
  assert.match(u.msg, /niedomkniety-komentarz-blokowy/);
});

test('unbalanced parentheses: fails', () => {
  const u = pair('parentheses',
    () => dirWith({ '001.sql': HEALTHY + '\ncreate table public.t (id uuid, x text' }),
    () => dirWith({ '001.sql': HEALTHY + '\ncreate table public.t (id uuid, x text);' }));
  assert.match(u.msg, /niezbilansowane-nawiasy/);
});

test('binary file under a .sql name: fails on the zero byte', () => {
  const u = pair('zero byte',
    () => dirWith({ '001.sql': 'create function public.f()' + String.fromCharCode(0) + ' returns void;' }),
    () => dirWith({ '001.sql': HEALTHY }));
  assert.match(u.msg, /bajt-zerowy/);
});

test('empty directory: fails, instead of printing clean', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-odp-'));
  const healthyDir = dirWith({ '001.sql': HEALTHY });
  try {
    const u = attempt(dir);
    const z = attempt(healthyDir);
    assert.equal(u.threw, true, 'an empty directory must not produce a result');
    assert.equal(u.code, 2);
    assert.match(u.msg, /no \.sql file at all/);
    assert.equal(z.threw, false, 'a healthy directory must pass');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(healthyDir, { recursive: true, force: true });
  }
});

test('directory does not exist: fails', () => {
  const missing = path.join(os.tmpdir(), 'supadrift-nie-ma-' + Date.now());
  const u = attempt(missing);
  assert.equal(u.threw, true);
  assert.equal(u.code, 2);
  assert.match(u.msg, /cannot read migrations directory/);
});

test('unreadable .sql file: fails, and does not silently skip it', () => {
  // A directory under a .sql file name yields EISDIR — a deterministic
  // stand-in for missing permissions that works the same on every system.
  const u = pair('unreadable',
    () => {
      const d = dirWith({ '001.sql': HEALTHY });
      fs.mkdirSync(path.join(d, '002_nieczytelny.sql'));
      return d;
    },
    () => dirWith({ '001.sql': HEALTHY, '002_czytelny.sql': 'grant execute on function public.f() to anon;' }));
  assert.match(u.msg, /nie-do-odczytania/);
});

test('--as-of that filters everything: fails, instead of comparing an empty image', () => {
  const dir = dirWith({ '20260101000000_a.sql': HEALTHY });
  try {
    const u = attempt(dir, { asOf: '20250101000000' });
    const z = attempt(dir, { asOf: '20270101000000' });
    assert.equal(u.threw, true);
    assert.match(u.msg, /filters out ALL/);
    assert.equal(z.threw, false, 'a sensible --as-of must work');
    assert.ok(z.functionCount > 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- through the command line: exit code and absence of the "CZYSTO" phrase --

function run(args) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    timeout: 30000,
    // A directory without .env and without supadrift.json: otherwise the test
    // would read the developer's files and pass or fail depending on their machine.
    cwd: os.tmpdir(),
    env: Object.assign({}, process.env, {
      SUPADRIFT_DB_URL: undefined, LANG: 'C', LC_ALL: 'C', LC_MESSAGES: 'C',
    }),
  });
}

test('broken directory: code 2 and not a word about cleanliness', () => {
  const broken = dirWith({ '001.sql': 'create function public.f() as $$ begin' });
  try {
    const r = run(['--migrations', broken]);
    const out = (r.stdout || '') + (r.stderr || '');
    assert.equal(r.status, 2, 'exit code must be 2');
    assert.ok(!/CZYSTO/.test(out), 'the word CZYSTO must not appear when input was not read');
    assert.ok(!/\bCLEAN\./.test(out), 'CLEAN. must not appear when input was not read');
    assert.ok(!/rozjazd functionCount\s*:\s*0/.test(out), 'zero drift findings must not appear either');
    assert.match(out, /niedomkniete-cytowanie-dolarowe/);
  } finally {
    fs.rmSync(broken, { recursive: true, force: true });
  }
});

test('unparseable database URL: code 2, not code 0', () => {
  const healthy = dirWith({ '001.sql': HEALTHY });
  try {
    const r = spawnSync(process.execPath, [BIN, '--migrations', healthy], {
      encoding: 'utf8',
      timeout: 30000,
      cwd: os.tmpdir(),
      env: Object.assign({}, process.env, {
        SUPADRIFT_DB_URL: 'to-nie-jest-adres', LANG: 'C', LC_ALL: 'C', LC_MESSAGES: 'C',
      }),
    });
    const out = (r.stdout || '') + (r.stderr || '');
    assert.equal(r.status, 2);
    assert.ok(!/CZYSTO/.test(out));
    assert.ok(!/\bCLEAN\./.test(out));
  } finally {
    fs.rmSync(healthy, { recursive: true, force: true });
  }
});

test('truncated supadrift.json: code 2, not code 0', () => {
  const dir = dirWith({ '001.sql': HEALTHY });
  try {
    fs.writeFileSync(path.join(dir, 'supadrift.json'), '{ "allowManual": ["ensure_rls"');
    const r = spawnSync(process.execPath, [BIN, '--migrations', dir, '--config', path.join(dir, 'supadrift.json')], {
      encoding: 'utf8',
      timeout: 30000,
      cwd: os.tmpdir(),
      env: Object.assign({}, process.env, {
        SUPADRIFT_DB_URL: undefined, LANG: 'C', LC_ALL: 'C', LC_MESSAGES: 'C',
      }),
    });
    const out = (r.stdout || '') + (r.stderr || '');
    assert.equal(r.status, 2);
    assert.ok(!/CZYSTO/.test(out));
    assert.ok(!/\bCLEAN\./.test(out));
    assert.match(out, /invalid JSON|JSON error at position/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('positive control: healthy input REACHES the connection attempt', () => {
  // Without this, every test above would also pass if supadrift failed
  // always and everywhere. Here it must get as far as the connection layer
  // and only then report the missing address.
  const healthy = dirWith({ '001.sql': HEALTHY });
  try {
    const r = run(['--migrations', healthy]);
    const out = (r.stdout || '') + (r.stderr || '');
    assert.equal(r.status, 2);
    assert.match(out, /No connection address/,
      'healthy migrations must pass parsing and reach the connection');
    assert.ok(!/niedomkniete|bajt-zerowy|no \.sql file at all/.test(out));
  } finally {
    fs.rmSync(healthy, { recursive: true, force: true });
  }
});
