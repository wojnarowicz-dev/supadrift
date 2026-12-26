'use strict';

// Four states and the exit code that follows from them.
//
// WHY SEPARATE FROM THE REST. A full run of this tool needs a LIVE
// database: it compares migrations with the privileges actually in force.
// Every summary shape can therefore be seen only when you have a database
// in that state — and the rule that derives the exit code from the summary
// must be checkable without one. So it is asked directly, with summaries
// written here, not produced by a run.
//
// THE FIRST LINE IS WHY THIS EXISTS. "I could not connect to the database"
// is not the same as "the privileges match", and the difference between
// them is one number that the build reads.

const test = require('node:test');
const assert = require('node:assert');

const { summaryOf, exitCodeFor } = require('../src/summary');

const S = (parts) => summaryOf(parts);

test('could not connect and nothing was left to decide: code 2', () => {
  assert.equal(exitCodeFor(S({ couldNotBeRead: 1 }), {}), 2);
});

test('could not read part of the input, but something was reported: not 2, because an answer stands', () => {
  assert.equal(exitCodeFor(S({ actionable: 3, couldNotBeRead: 1 }), {}), 1);
});

test('there is drift: code 1', () => {
  assert.equal(exitCodeFor(S({ actionable: 3 }), {}), 1);
});

test('clean: code 0', () => {
  assert.equal(exitCodeFor(S({ actionable: 0, explained: 4, notApplicable: 2 }), {}), 0);
});

// --sarif hands the result to the Security tab, not to the build result.
// The first encounter with a tool that breaks the build is the last.
test('--sarif: drift does not fail the build', () => {
  assert.equal(exitCodeFor(S({ actionable: 3 }), { sarif: true }), 0);
});

// ...but a missing read still fails, because that is not a finding but a
// missing answer, and no tab replaces that.
test('--sarif: a missing read still yields 2', () => {
  assert.equal(exitCodeFor(S({ couldNotBeRead: 1 }), { sarif: true }), 2);
});

// EXPLAINED AND NOT-APPLICABLE NEVER LIGHT ANYTHING UP. A trigger set aside
// by --allow-manual and a check turned off by --no-tables are answers, not
// work to do.
test('explained and notApplicable do not change the code', () => {
  assert.equal(exitCodeFor(S({ explained: 9, notApplicable: 5 }), {}), 0);
});

test('the field always has the same four numbers plus the breakdown', () => {
  const s = S({ actionable: 1, explained: 2, notApplicable: 3, couldNotBeRead: 4 });
  assert.deepEqual(Object.keys(s).sort(),
    ['actionable', 'explained', 'notApplicable', 'unreachable', 'unreachableIs'].sort());
  assert.equal(s.unreachable, 4);
  // The breakdown exists even here, where it is the whole of unreachable:
  // in said-vs-done those two halves differ, and the same field must mean
  // the same thing in all four tools.
  assert.deepEqual(s.unreachableIs, { aQuestionForAPerson: 0, couldNotBeRead: 4 });
});
