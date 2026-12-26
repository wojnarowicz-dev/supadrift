'use strict';

// Check set: one fact in the code, and every statement measured against it.
//
// WHY THIS EXISTS. The check set was listed by hand in three places a person
// reads before trusting anything here: the "Scope" table on both pages, the
// `--no-*` switches in help, and the unnamed array of eight variable names
// in bin/supadrift.js that counts how many checks were turned off. Nothing
// compared them to each other.
//
// A check added without a table row is a check nobody knows is running.
// A row without a check is a promise nothing fulfills.
// And `notApplicable` was a third hand-written copy of the same list.
//
// This is the same shape found in looks-clean: the command header promised
// a narrower set than the line directly under it, and two gates stayed green
// over the contradiction because neither compared them to each other.
// The fix is the same: do NOT compare two strings to each other; compare
// each string to the CODE. src/checks.js is the fact; the table and help
// are claims about it.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const { CHECKS, CHECK_FLAGS, switchedOff } = require('../src/checks');

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'bin', 'supadrift.js');

const help = () => {
  const r = spawnSync(process.execPath, [CLI, '--help'], { encoding: 'utf8', maxBuffer: 1e9 });
  return (r.stdout || '') + (r.stderr || '');
};

// "Scope" table rows: the first cell is the check name.
function scopeRows(page, heading) {
  const lines = fs.readFileSync(path.join(ROOT, page), 'utf8').split(/\r?\n/);
  const at = lines.findIndex((l) => l.trim() === heading);
  assert.notEqual(at, -1, page + ': missing heading ' + heading);
  const rows = [];
  for (let i = at + 1; i < lines.length; i++) {
    const l = lines[i];
    if (!/^\s*\|/.test(l)) { if (rows.length) break; else continue; }
    const cells = l.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
    if (/^-+$/.test(cells[0].replace(/:/g, ''))) continue;      // separator line
    rows.push(cells[0].replace(/`/g, ''));
  }
  return rows;
}

test('every check has a row in the Scope table on both pages', () => {
  for (const [page, heading, lang] of [
    ['docs/reference.md', '## Scope', 'en'],
    ['README.pl.md', '## Zakres', 'pl'],
  ]) {
    const rows = scopeRows(page, heading);
    // eventTriggerResult shares a name with triggerResult — one row per NAME,
    // because that is how a person reads it: "triggers" is one table entry.
    const names = [...new Set(CHECKS.map((c) => c[lang]))];
    const missing = names.filter((n) => !rows.some((r) => r === n));
    assert.deepEqual(missing, [], page + ': table does not list: ' + missing.join(', '));
  }
});

test('every --no-* switch from the check list is in help', () => {
  const h = help();
  const missing = CHECK_FLAGS.filter((f) => !h.includes(f));
  assert.deepEqual(missing, [], 'help does not offer: ' + missing.join(', '));
});

// THE OTHER DIRECTION, and this is the half whose absence let the original
// defect through. A gate that only asks "does every check have a label"
// walks past a label that no check stands behind.
test('every --no-* switch in help turns off an existing check', () => {
  const h = help();
  const inHelp = [...new Set([...h.matchAll(/^\s+(--no-[a-z-]+)/gm)].map((m) => m[1]))];
  // --no-policy-expr and --no-fix do not turn off a CHECK: the first narrows
  // policy comparison, the second only skips printing the repair migration.
  const NOT_A_CHECK = { '--no-policy-expr': 'narrows comparison, not a check', '--no-fix': 'print only' };
  const orphans = inHelp.filter((f) => !CHECK_FLAGS.includes(f) && !NOT_A_CHECK[f]);
  assert.deepEqual(orphans, [], 'help offers switches with no check: ' + orphans.join(', '));
});

test('notApplicable counts checks, not entries', () => {
  const all = {};
  for (const c of CHECKS) all[c.key] = [];
  assert.equal(switchedOff(all), 0, 'nothing switched off');

  const withoutTables = { ...all, tableResult: null };
  assert.equal(switchedOff(withoutTables), 1, '--no-tables is ONE check');

  // --no-triggers removes two checks, and that is how it should be counted:
  // table triggers and event triggers are two different comparisons under
  // one switch.
  const withoutTriggers = { ...all, triggerResult: null, eventTriggerResult: null };
  assert.equal(switchedOff(withoutTriggers), 2, '--no-triggers is two checks');

  const none = {};
  assert.equal(switchedOff(none), CHECKS.length, 'a missing result counts as switched off');
});
