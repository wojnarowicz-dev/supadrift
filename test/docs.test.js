'use strict';

// README and CONTRIBUTING claims that a reader will type. Each assertion
// is checked against the files on disk or against a real CLI run.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'supadrift.js');

function read(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
}

test('README.md states requirements before install and documents Claude Code', () => {
  const text = read('README.md');
  const requirements = text.search(/^## Requirements$/m);
  const install = text.search(/^## Install$/m);
  assert.ok(requirements >= 0, 'README.md needs a Requirements heading');
  assert.ok(install >= 0, 'README.md needs an Install heading');
  assert.ok(requirements < install, 'Requirements must appear above Install');
  assert.match(text, /Node\.js 18/);
  assert.match(text, /macOS, Linux, and Windows/);
  assert.match(text, /\/plugin install wojnarowicz-dev\/supadrift/);
  assert.match(text, /npx supadrift --version/);
  assert.match(text, /npx supadrift --rls --migrations examples\/migrations/);
  assert.doesNotMatch(text, /README\.pl\.md|docs\/[^\s)]+\.pl\.md/);
  assert.match(text, /Catch Supabase schema, migration, and RLS policy drift before deploy/);
  assert.match(text, /uses: wojnarowicz-dev\/supadrift@v0/);
});

test('README.md quotes the real offline audit of examples/migrations', () => {
  const result = spawnSync(process.execPath, [BIN, '--rls', '--migrations', 'examples/migrations'], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 30000,
    env: Object.assign({}, process.env, { SUPADRIFT_DB_URL: '', LANG: 'C', LC_ALL: 'C' }),
  });
  assert.equal(result.status, 1, 'example migrations must exit 1');
  const readme = read('README.md');
  for (const line of (result.stdout || '').split('\n')) {
    if (!line.trim()) continue;
    if (line.startsWith('Migrations:')) {
      assert.match(readme, /Migrations: examples\/migrations \(1 file\(s\)\)/);
      continue;
    }
    assert.ok(readme.includes(line), 'README.md is missing CLI line: ' + line);
  }
  assert.match(readme, /exit(?:s| code)? `?1`?/i);
});

test('README.md rule count matches the catalogs and names the reproduce command', () => {
  const { RULES } = require('../src/rules');
  const { RLS_RULES } = require('../src/rls-audit');
  const total = RULES.length + RLS_RULES.length;
  const text = read('README.md');
  assert.match(text, new RegExp('\\b' + total + ' rules\\b'));
  assert.match(text, /src\/rules\.js/);
  assert.match(text, /src\/rls-audit\.js/);
  assert.match(text, /require\('\.\/src\/rules'\)\.RULES\.length \+ require\('\.\/src\/rls-audit'\)\.RLS_RULES\.length/);
});

test('CONTRIBUTING.md names the one-line command that reproduces CI', () => {
  const text = read('CONTRIBUTING.md');
  assert.match(text, /Verifying your change/);
  assert.match(text, /npm ci && npm test && npm run gate/);
});
