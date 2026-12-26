'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { tokenize, splitStatements } = require('../src/tokenizer');

const words = (st) => st.tokens.map((t) => (t.t === 'dollar' ? '<$>' : t.v)).join(' ');

test('a plpgsql body full of semicolons does not split the statement', () => {
  const sql = [
    'create or replace function public.f() returns void language plpgsql as $$',
    'begin',
    '  update t set a = 1;',
    '  update t set b = 2;',
    'end;',
    '$$;',
    'revoke all on function public.f() from public;',
  ].join('\n');
  const st = splitStatements(sql);
  assert.equal(st.length, 2, 'a naive split on semicolon would give 5');
  assert.match(words(st[0]), /^create or replace function public \. f \( \)/);
  assert.match(words(st[1]), /^revoke all on function/);
});

test('a dollar tag with a name', () => {
  const sql = 'create function f() as $body$ begin; end; $body$; select 1;';
  const st = splitStatements(sql);
  assert.equal(st.length, 2);
});

test('$1 is a positional parameter, not the start of quoting', () => {
  const toks = tokenize('select $1; select $2;');
  const dollars = toks.filter((t) => t.t === 'dollar');
  assert.equal(dollars.length, 0);
  assert.equal(splitStatements('select $1; select $2;').length, 2);
});

test('a semicolon in a line comment and a block comment does not split', () => {
  const sql = 'select 1 -- ; not here\n/* nor ; here */ ; select 2;';
  assert.equal(splitStatements(sql).length, 2);
});

test('a block comment nests, as in Postgres', () => {
  const sql = '/* outer /* inner ; */ still a comment ; */ select 1;';
  const st = splitStatements(sql);
  assert.equal(st.length, 1);
  assert.equal(words(st[0]), 'select 1');
});

test('a semicolon in a literal and in a quoted identifier does not split', () => {
  assert.equal(splitStatements("select 'a;b'; select 2;").length, 2);
  assert.equal(splitStatements('select "kol;umna"; select 2;').length, 2);
});

test('a doubled apostrophe closes correctly', () => {
  const st = splitStatements("select 'to '' nie koniec ; wciaz literal'; select 2;");
  assert.equal(st.length, 2);
});

test("E'...' treats a backslash as an escape", () => {
  const bs = String.fromCharCode(92);
  const st = splitStatements("select E'" + bs + "'; ' ; select 2;");
  assert.equal(st.length, 2);
});

test('a quoted identifier keeps letter case, a plain one does not', () => {
  const toks = tokenize('SELECT "MojaKolumna" FROM T');
  assert.equal(toks[0].v, 'select');
  assert.equal(toks[1].v, 'MojaKolumna');
  assert.equal(toks[1].q, true);
  assert.equal(toks[3].v, 't');
});

test('unterminated dollar quoting does not loop', () => {
  const st = splitStatements('create function f() as $$ begin; end;');
  assert.equal(st.length, 1);
});
