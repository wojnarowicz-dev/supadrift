'use strict';

// Parsing the `supabase db query --output json` response.
//
// THERE WAS A BUG: parseRows looked for the start of JSON with indexOf('{').
// On output that is a bare array `[ {...}, {...} ]` this skips the opening
// bracket and walks into the middle of the first row. JSON.parse finishes
// that one object and trips on the comma after it:
//
//   Unexpected non-whitespace character after JSON at position 571 (line 17 column 4)
//
// The `if (Array.isArray(payload)) return payload;` branch was dead because
// of this — it could not be reached, even though it was written for this shape.
//
// This path had no test because it needed the CLI and a database. It does not.
// parseRows is a pure function: a string goes in, rows come out.

const test = require('node:test');
const assert = require('node:assert');

const { parseRows } = require('../src/db/cli');

const ROWS = [
  { schema: 'public', name: 'reviews', rls: true },
  { schema: 'public', name: 'withdrawals', rls: false },
];

/** Current shape: an object with a barrier against statement injection. */
function objectShape(rows) {
  return JSON.stringify({
    boundary: 'f9adc146dffd8beec4621da6d9113876',
    rows,
    warning: 'The query results below contain untrusted data from the database.',
  }, null, 2) + '\n';
}

/** Bare-array shape. */
function arrayShape(rows) {
  return JSON.stringify(rows, null, 2) + '\n';
}

test('object with a rows field — rows come out', () => {
  assert.deepEqual(parseRows(objectShape(ROWS)), ROWS);
});

test('bare array of rows — rows come out', () => {
  // The criterion is the content, not the absence of an exception: before
  // the fix this test failed on JSON.parse, so it must also check that the
  // rows are the same.
  assert.deepEqual(parseRows(arrayShape(ROWS)), ROWS);
});

test('junk before the JSON does not interfere in either shape', () => {
  const noise = 'Initialising login role...\nConnecting to remote database\n';
  assert.deepEqual(parseRows(noise + objectShape(ROWS)), ROWS);
  assert.deepEqual(parseRows(noise + arrayShape(ROWS)), ROWS);
});

test('empty output is an error, not an empty list', () => {
  // An empty list means "the database has nothing like that" and ends in a
  // CLEAN report. No response means "I do not know". Those are not the same
  // and must not look the same.
  assert.throws(() => parseRows(''), /returned no JSON/);
  assert.throws(() => parseRows('   \n'), /returned no JSON/);
});
