'use strict';

// Whether the page tells the truth about the tool.
//
// THIS DID NOT EXIST AT ALL. Three sibling tools have a layer that runs
// every command shown in the README and compares the result with what the
// page promises. Here there was nothing — and the README is the one thing
// a person reads BEFORE running anything.
//
// WE START FROM THE VERY FIRST LINE ANYONE TYPES: `npx supadrift`.
// A wrong package name sends the reader to someone else's package or
// nowhere, and no local run will show that — because locally the package
// name is not used at all.
//
// WHAT THIS LAYER DOES NOT DO: it does not run commands that need a LIVE
// database. This tool compares migrations with a real Postgres, so most
// examples on the page need a connection the test has no right to assume.
// What can be checked without a database is checked, and that is written
// plainly so nobody takes this layer for full coverage.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'supadrift.js');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

const PAGES = ['README.md', 'README.pl.md', 'docs/reference.md']
  .filter((f) => fs.existsSync(path.join(ROOT, f)));

// `npx <name>` — the package name and whatever follows it.
const NPX = /\bnpx\s+([a-z0-9@._-]+)([^\n`]*)/gi;

function npxLines(text) {
  return [...text.matchAll(NPX)].map((m) => ({
    pkg: m[1],
    // A DOT AT THE END CAN BE AN ARGUMENT, NOT PUNCTUATION. A dot glued to
    // a word ends a sentence; a lone dot is a directory. Mixing those two
    // in a sibling tool made the gate run a bare subcommand, get exit 2,
    // and call that a pass.
    rest: (m[2] || '')
      .replace(/(?<=[A-Za-z0-9])[.,;:]$/, '')
      .replace(/[,;:]$/, '')
      .trim(),
  }));
}

test('every page has an npx line', () => {
  assert.ok(PAGES.length > 0, 'there is no README at all');
  for (const page of PAGES) {
    const lines = npxLines(fs.readFileSync(path.join(ROOT, page), 'utf8'));
    assert.ok(lines.length > 0, page + ': not a single npx line');
  }
});

test('npx on the page names THIS package', () => {
  for (const page of PAGES) {
    const lines = npxLines(fs.readFileSync(path.join(ROOT, page), 'utf8'));
    for (const l of lines) {
      assert.equal(l.pkg.replace(/@.*$/, ''), pkg.name,
        page + ': the page says "npx ' + l.pkg + '", and the package is named ' + pkg.name);
    }
  }
});

test('published pages stay isolated from private identifiers', () => {
  const pages = ['README.md', 'README.pl.md', 'docs/reference.md', 'docs/demo.svg', 'CHANGELOG.md'];
  for (const page of pages) {
    const text = fs.readFileSync(path.join(ROOT, page), 'utf8');
    assert.doesNotMatch(text, /@gmail\.com/i, page + ': email address');
    assert.doesNotMatch(text, /private project|prywatnego projektu/i, page + ': private project mention');
  }
});

test('the npx name is a key in bin', () => {
  const binNames = Object.keys(pkg.bin || {});
  assert.ok(binNames.includes(pkg.name),
    'npx will find the package and have nothing to run; bin: ' + binNames.join(', '));
});

// SWITCHES FROM THE npx LINE MUST EXIST. We do not run the full comparison —
// that needs a database — but the tool rejects an unknown switch immediately,
// without connecting to anything, and that is enough to catch a stale example.
test('switches from the npx line are known to the tool', () => {
  for (const page of PAGES) {
    const lines = npxLines(fs.readFileSync(path.join(ROOT, page), 'utf8'));
    for (const l of lines) {
      const flags = l.rest.split(/\s+/).filter((a) => a.startsWith('--'));
      for (const flag of flags) {
        const r = spawnSync(process.execPath, [BIN, flag, '--migrations', __dirname],
          { cwd: ROOT, encoding: 'utf8', timeout: 60000,
            env: Object.assign({}, process.env, { SUPADRIFT_DB_URL: '' }) });
        const out = (r.stdout || '') + (r.stderr || '');
        assert.ok(!/nieznany przelacznik|unknown option|Nieznana opcja/i.test(out),
          page + ': ' + flag + ' — the tool does not know it: ' + out.slice(0, 120));
      }
    }
  }
});
