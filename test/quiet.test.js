'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const BIN = path.join(__dirname, '..', 'bin', 'supadrift.js');

function makeTempMigrations(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-quiet-'));
  for (const [name, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), content, 'utf8');
  }
  return dir;
}

function run(args) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    timeout: 15000,
    env: Object.assign({}, process.env, { LANG: 'C', LC_ALL: 'C' }),
  });
}

test('CLI --help documents --quiet and -q', () => {
  const r = run(['--help']);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /--quiet/);
  assert.match(r.stdout, /-q/);
});

test('--quiet suppresses the RLS text report and keeps exit code 1', () => {
  const dir = makeTempMigrations({
    '20260101000000_open.sql': 'CREATE TABLE public.unprotected (id int primary key);\n',
  });
  try {
    const loud = run(['--rls', '--migrations', dir]);
    assert.equal(loud.status, 1);
    assert.match(loud.stdout, /RLS|finding|unprotected/i);

    const quiet = run(['--rls', '--migrations', dir, '--quiet']);
    assert.equal(quiet.status, 1, 'stderr: ' + quiet.stderr);
    assert.equal((quiet.stdout || '').trim(), '');

    const shortFlag = run(['--rls', '--migrations', dir, '-q']);
    assert.equal(shortFlag.status, 1);
    assert.equal((shortFlag.stdout || '').trim(), '');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('--quiet keeps machine-readable JSON and SARIF on stdout', () => {
  const dir = makeTempMigrations({
    '20260101000000_open.sql': 'CREATE TABLE public.unprotected (id int primary key);\n',
  });
  try {
    const json = run(['--rls', '--migrations', dir, '--format', 'json', '--quiet']);
    assert.equal(json.status, 1, 'stderr: ' + json.stderr);
    const payload = JSON.parse(json.stdout);
    assert.ok(Array.isArray(payload.findings));
    assert.ok(payload.findings.length > 0);

    const sarif = run(['--rls', '--migrations', dir, '--format', 'sarif', '--quiet']);
    assert.equal(sarif.status, 1, 'stderr: ' + sarif.stderr);
    const doc = JSON.parse(sarif.stdout);
    assert.equal(doc.version, '2.1.0');
    assert.ok(doc.runs[0].results.length > 0);

    const github = run(['--rls', '--migrations', dir, '--format', 'github', '--quiet']);
    assert.equal(github.status, 1, 'stderr: ' + github.stderr);
    assert.match(github.stdout, /^::error /m);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('--quiet still prints a clean RLS run exit code 0 with empty text stdout', () => {
  const dir = makeTempMigrations({
    '20260101000000_safe.sql': [
      'CREATE TABLE public.profiles (id uuid PRIMARY KEY);',
      'ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "profiles_read" ON public.profiles FOR SELECT TO authenticated USING (auth.uid() = id);',
    ].join('\n'),
  });
  try {
    const r = run(['--rls', '--migrations', dir, '--quiet']);
    assert.equal(r.status, 0, 'stderr: ' + r.stderr + '\nstdout: ' + r.stdout);
    assert.equal((r.stdout || '').trim(), '');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
