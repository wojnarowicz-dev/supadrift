'use strict';

// Exit-code contract: findings are 1, "could not check" is 2.
// An unexpected internal error must never look like a finding, and must
// never dump a raw stack unless the operator asked for debug output.

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const BIN = path.join(__dirname, '..', 'bin', 'supadrift.js');
const BIN_MJS = path.join(__dirname, '..', 'bin', 'supadrift.mjs');

function makeTempMigrations(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-exit-'));
  for (const [name, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), content, 'utf8');
  }
  return dir;
}

function run(args, env) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    timeout: 30000,
    env: Object.assign({}, process.env, {
      SUPADRIFT_DB_URL: undefined,
      LANG: 'C',
      LC_ALL: 'C',
      LC_MESSAGES: 'C',
      DEBUG: undefined,
      SUPADRIFT_DEBUG: undefined,
    }, env || {}),
  });
}

function runInjectedInternalError(extraArgs, env) {
  const dir = makeTempMigrations({
    '20260101000000_ok.sql': [
      'CREATE TABLE public.ok (id uuid PRIMARY KEY);',
      'ALTER TABLE public.ok ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "ok_read" ON public.ok FOR SELECT TO authenticated USING (auth.uid() = id);',
    ].join('\n'),
  });
  const script = [
    'const Module = require("module");',
    'const orig = Module.prototype.require;',
    'Module.prototype.require = function(id) {',
    '  const exp = orig.apply(this, arguments);',
    '  if (String(id).includes("rls-audit") && exp && typeof exp.auditRlsMigrations === "function") {',
    '    exp.auditRlsMigrations = () => { throw new Error("boom internal\\nsecond line"); };',
    '  }',
    '  return exp;',
    '};',
    'process.argv = ' + JSON.stringify([process.argv[0], BIN, '--rls', '--migrations', dir].concat(extraArgs || [])) + ';',
    'require(' + JSON.stringify(BIN) + ');',
  ].join('\n');
  try {
    return spawnSync(process.execPath, ['-e', script], {
      encoding: 'utf8',
      timeout: 30000,
      env: Object.assign({}, process.env, {
        SUPADRIFT_DB_URL: undefined,
        LANG: 'C',
        LC_ALL: 'C',
        DEBUG: undefined,
        SUPADRIFT_DEBUG: undefined,
      }, env || {}),
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('findings still exit 1, which is distinct from an internal error', () => {
  const dir = makeTempMigrations({
    '20260101000000_open.sql': 'CREATE TABLE public.unprotected (id int primary key);\n',
  });
  try {
    const r = run(['--rls', '--migrations', dir]);
    assert.equal(r.status, 1, 'stderr: ' + r.stderr);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('unexpected internal error exits 2 with a one-line message and no stack', () => {
  const r = runInjectedInternalError();
  assert.equal(r.status, 2, 'stderr: ' + r.stderr);
  assert.notEqual(r.status, 1);
  const err = r.stderr || '';
  assert.match(err, /boom internal/);
  assert.doesNotMatch(err, /second line/);
  assert.doesNotMatch(err, /\n\s+at /);
  const lines = err.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  assert.equal(lines.length, 1, 'expected a single diagnostic line, got: ' + JSON.stringify(err));
});

test('DEBUG=1 prints the stack for an unexpected internal error and still exits 2', () => {
  const r = runInjectedInternalError([], { DEBUG: '1' });
  assert.equal(r.status, 2, 'stderr: ' + r.stderr);
  assert.match(r.stderr || '', /boom internal/);
  assert.match(r.stderr || '', /\n\s+at /);
});

test('--debug prints the stack for an unexpected internal error and still exits 2', () => {
  const r = runInjectedInternalError(['--debug']);
  assert.equal(r.status, 2, 'stderr: ' + r.stderr);
  assert.match(r.stderr || '', /boom internal/);
  assert.match(r.stderr || '', /\n\s+at /);
});

test('--debug is a recognized flag and --help documents it', () => {
  const help = run(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout || '', /--debug/);

  const unknown = run(['--debug', '--help']);
  assert.equal(unknown.status, 0, 'stderr: ' + unknown.stderr);
});

test('bin/supadrift.mjs uses only node:* top-level imports and exits 2 when cli.mjs is missing', () => {
  const src = fs.readFileSync(BIN_MJS, 'utf8');
  const topImports = [...src.matchAll(/^import\s.+from\s+['"]([^'"]+)['"]/gm)].map((m) => m[1]);
  assert.deepStrictEqual(topImports, []);
  assert.match(src, /await import\('\.\.\/src\/cli\.mjs'\)/);

  const isolated = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-mjs-'));
  const isolatedBin = path.join(isolated, 'bin');
  fs.mkdirSync(isolatedBin);
  fs.copyFileSync(BIN_MJS, path.join(isolatedBin, 'supadrift.mjs'));
  try {
    const r = spawnSync(process.execPath, [path.join(isolatedBin, 'supadrift.mjs'), '--help'], {
      encoding: 'utf8',
      timeout: 15000,
    });
    const err = r.stderr || '';
    assert.deepStrictEqual({ status: r.status, stdout: r.stdout || '' }, { status: 2, stdout: '' });
    const lines = err.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    assert.deepStrictEqual({ lineCount: lines.length, prefix: lines[0].startsWith('supadrift:') }, { lineCount: 1, prefix: true });
    assert.doesNotMatch(err, /\n\s+at /);
  } finally {
    fs.rmSync(isolated, { recursive: true, force: true });
  }
});

test('uncaught crash redacts a password in the error message', () => {
  const cliPath = path.join(__dirname, '..', 'src', 'cli.js');
  const script = [
    'require(' + JSON.stringify(cliPath) + ');',
    'throw new Error("connect postgresql://u:SecretPass99@h/db failed");',
  ].join('\n');
  const r = spawnSync(process.execPath, ['-e', script], {
    encoding: 'utf8',
    timeout: 15000,
    env: Object.assign({}, process.env, {
      DEBUG: undefined,
      SUPADRIFT_DEBUG: undefined,
    }),
  });
  assert.equal(r.status, 2, 'stderr: ' + r.stderr);
  assert.doesNotMatch(r.stderr || '', /SecretPass99/);
  assert.match(r.stderr || '', /USUNIETE/);
});

test('a tagged CLI error still exits 2 and is not reported as a finding', () => {
  const r = run(['--no-such-flag']);
  assert.equal(r.status, 2);
  assert.match(r.stderr || '', /unknown option: --no-such-flag/);
  assert.doesNotMatch(r.stderr || '', /\n\s+at /);
});
