'use strict';

// CLI contract: --version, --help language, and parse errors.
//
// These used to be untested. --version and -v exited 2 as unknown options,
// --help was Polish-only without diacritics, and a positional argument was
// reported with the typo "text pominieta".

const test = require('node:test');
const assert = require('node:assert');
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

const BIN = path.join(__dirname, '..', 'bin', 'supadrift.js');
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));

function run(args, env) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    cwd: os.tmpdir(),
    env: Object.assign({}, process.env, {
      SUPADRIFT_DB_URL: undefined,
      LANG: 'C',
      LC_ALL: 'C',
      LC_MESSAGES: 'C',
    }, env || {}),
    timeout: 30000,
  });
}

test('--version prints package.json version and exits 0', () => {
  const r = run(['--version']);
  assert.equal(r.status, 0);
  assert.equal((r.stdout || '').trim(), pkg.version);
  assert.equal((r.stderr || '').trim(), '');
});

test('-v prints package.json version and exits 0', () => {
  const r = run(['-v']);
  assert.equal(r.status, 0);
  assert.equal((r.stdout || '').trim(), pkg.version);
});

test('default --help is English and exits 0', () => {
  const r = run(['--help']);
  assert.equal(r.status, 0);
  const out = r.stdout || '';
  assert.match(out, /^USAGE$/m);
  assert.match(out, /compares SQL migrations on disk/);
  assert.match(out, /--lang en/);
  assert.match(out, /--version/);
  assert.doesNotMatch(out, /UŻYCIE|UZYCIE|porownuje|porównuje/);
});

test('--lang pl --help is Polish with diacritics and exits 0', () => {
  const r = run(['--lang', 'pl', '--help']);
  assert.equal(r.status, 0);
  const out = r.stdout || '';
  assert.match(out, /^UŻYCIE$/m);
  assert.match(out, /porównuje migracje SQL/);
  assert.match(out, /KOD WYJŚCIA/);
  assert.doesNotMatch(out, /porownuje|UZYCIE|WYJSCIA/);
});

test('LANG=pl selects Polish help when --lang is absent', () => {
  const r = run(['--help'], { LANG: 'pl_PL.UTF-8', LC_ALL: '', LC_MESSAGES: '' });
  assert.equal(r.status, 0);
  assert.match(r.stdout || '', /porównuje migracje SQL/);
});

test('--lang en overrides LANG=pl', () => {
  const r = run(['--lang', 'en', '--help'], { LANG: 'pl_PL.UTF-8', LC_ALL: '', LC_MESSAGES: '' });
  assert.equal(r.status, 0);
  assert.match(r.stdout || '', /compares SQL migrations on disk/);
});

test('LC_ALL=C overrides LANG=pl_PL.UTF-8 for --help', () => {
  const r = run(['--help'], { LANG: 'pl_PL.UTF-8', LC_ALL: 'C', LC_MESSAGES: 'pl_PL.UTF-8' });
  assert.equal(r.status, 0);
  assert.match(r.stdout || '', /compares SQL migrations on disk/);
  assert.doesNotMatch(r.stdout || '', /porównuje migracje SQL/);
});

test('the last --lang flag wins', () => {
  const r = run(['--lang', 'en', '--lang', 'pl', '--help']);
  assert.equal(r.status, 0);
  assert.match(r.stdout || '', /porównuje migracje SQL/);
  assert.doesNotMatch(r.stdout || '', /compares SQL migrations on disk/);
});

test('--only -v is not treated as --version', () => {
  const r = run(['--only', '-v']);
  const out = (r.stdout || '') + (r.stderr || '');
  assert.notEqual(r.status, 0);
  assert.notEqual((r.stdout || '').trim(), pkg.version);
  assert.doesNotMatch(out, new RegExp('^' + pkg.version.replace(/\./g, '\\.') + '$', 'm'));
});

test('--version --bogus does not ignore the unknown option', () => {
  const r = run(['--version', '--bogus']);
  assert.equal(r.status, 2);
  assert.match(r.stderr || '', /unknown option: --bogus/);
  assert.notEqual((r.stdout || '').trim(), pkg.version);
});

test('unknown option exits 2 with an English message by default', () => {
  const r = run(['--no-such-flag']);
  assert.equal(r.status, 2);
  const err = r.stderr || '';
  assert.match(err, /unknown option: --no-such-flag/);
  assert.match(err, /^USAGE$/m);
});

test('unknown option with --lang pl is reported in Polish', () => {
  const r = run(['--lang', 'pl', '--no-such-flag']);
  assert.equal(r.status, 2);
  assert.match(r.stderr || '', /nieznana opcja: --no-such-flag/);
  assert.match(r.stderr || '', /UŻYCIE/);
});

test('unexpected positional argument exits 2 and does not echo the value', () => {
  const secret = 'PLAINTEXT_POSITIONAL_9f3a';
  const r = run([secret]);
  assert.equal(r.status, 2);
  const out = (r.stdout || '') + (r.stderr || '');
  assert.match(out, /unexpected positional argument: \(content omitted\)/);
  assert.ok(!out.includes(secret), 'a positional argument must not be echoed');
});

test('an invalid --lang value is not echoed', () => {
  const secret = 'PLAINTEXT_LANG_SECRET_9f3a';
  const r = run(['--lang', secret]);
  assert.equal(r.status, 2);
  const out = (r.stdout || '') + (r.stderr || '');
  assert.match(out, /unknown language \(supported: en, pl\)/);
  assert.ok(!out.includes(secret), 'an invalid --lang value must not be echoed');
  const eq = run(['--lang=' + secret]);
  const eqOut = (eq.stdout || '') + (eq.stderr || '');
  assert.equal(eq.status, 2);
  assert.ok(!eqOut.includes(secret), 'an invalid --lang= value must not be echoed');
});

test('unexpected positional argument with --lang pl uses Polish diacritics', () => {
  const r = run(['--lang', 'pl', 'stray-arg']);
  assert.equal(r.status, 2);
  const err = r.stderr || '';
  assert.match(err, /nieoczekiwany argument pozycyjny: \(treść pominięta\)/);
  assert.ok(!err.includes('stray-arg'));
  assert.doesNotMatch(err, /text pominieta|tresc pominieta/);
});

function assertRejectedLang(args) {
  const r = run(args);
  const out = (r.stdout || '') + (r.stderr || '');
  assert.equal(r.status, 2);
  assert.match(r.stderr || '', /option --lang requires a value \(en or pl\)/);
  assert.doesNotMatch(out, /USAGE|UŻYCIE|porównuje migracje SQL|compares SQL migrations on disk/);
  assert.notEqual((r.stdout || '').trim(), pkg.version);
}

test('--lang --json --lang pl --help exits 2 and does not swallow --json', () => {
  assertRejectedLang(['--lang', '--json', '--lang', 'pl', '--help']);
});

test('--lang --help --lang pl exits 2 and does not swallow --help', () => {
  assertRejectedLang(['--lang', '--help', '--lang', 'pl']);
});

test('--lang -v --lang pl exits 2 and does not swallow -v', () => {
  assertRejectedLang(['--lang', '-v', '--lang', 'pl']);
});

test('--lang --via-cli --lang pl exits 2 and does not swallow --via-cli', () => {
  assertRejectedLang(['--lang', '--via-cli', '--lang', 'pl']);
});

test('valid repeated --lang en --lang pl --help still exits 0 in Polish', () => {
  const r = run(['--lang', 'en', '--lang', 'pl', '--help']);
  assert.equal(r.status, 0);
  assert.match(r.stdout || '', /porównuje migracje SQL/);
  assert.doesNotMatch(r.stdout || '', /compares SQL migrations on disk/);
});

test('--lang=en --help still exits 0 in English', () => {
  const r = run(['--lang=en', '--help']);
  assert.equal(r.status, 0);
  assert.match(r.stdout || '', /compares SQL migrations on disk/);
});
