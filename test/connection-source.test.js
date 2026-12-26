'use strict';

const test = require('node:test');
const assert = require('node:assert');

const { findConnectionString } = require('../src/secrets');

test('connection source names the environment variable in English', () => {
  const before = process.env.SUPADRIFT_DB_URL;
  process.env.SUPADRIFT_DB_URL = 'postgres://reader:hidden@localhost/notes';
  try {
    const found = findConnectionString();
    assert.equal(found.source, 'environment variable SUPADRIFT_DB_URL');
  } finally {
    if (before === undefined) delete process.env.SUPADRIFT_DB_URL;
    else process.env.SUPADRIFT_DB_URL = before;
  }
});
