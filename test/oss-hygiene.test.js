'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');

function read(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
}

test('SECURITY.md reports through GitHub Security Advisories and stays English', () => {
  const text = read('SECURITY.md');
  assert.match(text, /GitHub Security Advisories/i);
  assert.match(text, /https:\/\/github\.com\/wojnarowicz-dev\/supadrift\/security\/advisories/);
  assert.doesNotMatch(text, /\+\d[\d\s().-]{7,}|phone|telephone|street|address:/i);
  assert.match(text, /Report suspected vulnerabilities/);
});

test('dependabot.yml updates npm and github-actions weekly', () => {
  const text = read('.github/dependabot.yml');
  assert.match(text, /package-ecosystem:\s*npm/);
  assert.match(text, /package-ecosystem:\s*github-actions/);
  const weekly = text.match(/interval:\s*weekly/g) || [];
  assert.ok(weekly.length >= 2, 'both ecosystems must use a weekly schedule');
});

test('repository workflows use empty top-level permissions and persist-credentials false', () => {
  for (const file of ['.github/workflows/ci.yml', '.github/workflows/action.yml', '.github/workflows/release.yml']) {
    const text = read(file);
    assert.match(text, /^permissions:\s*\{\}/m, file + ' top-level permissions');
    assert.match(text, /persist-credentials:\s*false/, file + ' checkout persist-credentials');
    assert.match(text, /permissions:\n(?:[ \t]+.+\n)+/, file + ' job-level permissions');
  }
  const release = read('.github/workflows/release.yml');
  assert.match(release, /id-token:\s*write/);
  assert.match(release, /contents:\s*read/);
});

test('README GitHub Action snippet is a one-line uses call with hardened defaults', () => {
  const text = read('README.md');
  const blocks = [...text.matchAll(/```yaml\n([\s\S]*?)```/g)].map((m) => m[1]);
  assert.ok(blocks.length > 0, 'README.md must keep a YAML snippet');
  const block = blocks.find((candidate) => /permissions:\s*\{\}/.test(candidate) && /runs-on:\s*ubuntu-24\.04/.test(candidate));
  assert.ok(block, 'README.md must keep a hardened workflow snippet');
  assert.match(block, /permissions:\s*\{\}/);
  assert.match(block, /runs-on:\s*ubuntu-24\.04/);
  assert.match(block, /actions\/checkout@d23441a48e516b6c34aea4fa41551a30e30af803/);
  assert.match(block, /persist-credentials:\s*false/);
  assert.match(block, /uses:\s*wojnarowicz-dev\/supadrift@v0\s*$/m);
  assert.doesNotMatch(block, /path:\s*supabase\/migrations/);
  assert.doesNotMatch(block, /fail-on-findings:\s*true/);
  assert.doesNotMatch(text, /README\.pl\.md|docs\/[^\s)]+\.pl\.md/);
});

test('example workflow uses hardened permissions, checkout, and runner', () => {
  const text = read('examples/supadrift-workflow.yml');
  assert.match(text, /^permissions:\s*\{\}/m);
  assert.match(text, /runs-on:\s*ubuntu-24\.04/);
  assert.match(text, /actions\/checkout@d23441a48e516b6c34aea4fa41551a30e30af803/);
  assert.match(text, /persist-credentials:\s*false/);
  assert.match(text, /contents:\s*read/);
  assert.match(text, /security-events:\s*write/);
});

test('package.json exposes a clean exports field and keeps the published files list', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.version, '0.3.0');
  assert.ok(pkg.exports, 'exports field is required');
  assert.equal(pkg.exports['.'], './src/index.js');
  assert.equal(pkg.exports['./package.json'], './package.json');
  for (const entry of ['bin', 'src', 'README.md', 'LICENSE', 'CHANGELOG.md']) {
    assert.ok(pkg.files.includes(entry), 'files must include ' + entry);
  }
  assert.ok(pkg.files.includes('SECURITY.md'), 'files must include SECURITY.md');
});
