'use strict';

// ---------------------------------------------------------------------------
// Comparing policy expressions
// ---------------------------------------------------------------------------
//
// PROBLEM. Postgres does not store the text you wrote. It stores a tree
// and reconstructs text from it on demand. What comes back is almost never
// what went in:
//
//   in the migration    (select auth.uid()) = user_id
//   pg_get_expr()       (( SELECT auth.uid() AS uid) = user_id)
//
// Parentheses wrapping the whole expression and a column alias in the
// subquery were added. A string-to-string comparison would report drift on
// EVERY policy and drown the signal in noise — and a tool that reports
// everything reports nothing.
//
// WHAT WE DO. We reduce both sides to a token stream and strip two things
// that Postgres adds itself:
//   1. parentheses wrapping the whole expression,
//   2. select-list aliases (`as something` just before `)`, `,`, or `from`).
//
// WHAT THIS DOES NOT FIX — and we say so plainly in the report. Postgres
// also rewrites casts (`cast(x as text)` -> `(x)::text`), expands operator
// names, and qualifies schema names. A difference in expression body is
// therefore a "look at this yourself" signal, not proof of drift. The mere
// presence or absence of USING and WITH CHECK is already hard: Postgres
// neither adds nor drops those.

const { tokenize } = require('./tokenizer');

/** @typedef {import('./types').Token} Token */

/**
 * @param {Token[]} toks
 * @returns {Token[]}
 */
function stripOuterParens(toks) {
  let t = toks;
  for (;;) {
    if (t.length < 2) return t;
    const first = t[0];
    const last = t[t.length - 1];
    if (!first || !last || first.t !== 'punct' || first.v !== '(' || last.t !== 'punct' || last.v !== ')') return t;
    let depth = 0;
    let matchesLast = true;
    for (let i = 0; i < t.length; i++) {
      const tok = t[i];
      if (!tok || tok.t !== 'punct') continue;
      if (tok.v === '(') depth++;
      else if (tok.v === ')') {
        depth--;
        if (depth === 0 && i !== t.length - 1) { matchesLast = false; break; }
      }
    }
    if (!matchesLast) return t;
    t = t.slice(1, -1);
  }
}

/**
 * @param {Token[]} toks
 * @returns {Token[]}
 */
function dropSelectAliases(toks) {
  /** @type {Token[]} */
  const out = [];
  for (let i = 0; i < toks.length; i++) {
    const tk = toks[i];
    if (!tk) continue;
    const next = toks[i + 1];
    const after = toks[i + 2];
    const isAlias = tk.t === 'word' && !tk.q && tk.v === 'as'
      && next && next.t === 'word'
      && (after === undefined
        || (after.t === 'punct' && (after.v === ')' || after.v === ','))
        || (after.t === 'word' && !after.q && after.v === 'from'));
    if (isAlias) { i++; continue; }
    out.push(tk);
  }
  return out;
}

/**
 * @param {Token[]} toks
 * @returns {string}
 */
function render(toks) {
  return toks.map((tk) => {
    if (tk.t === 'word') return tk.q ? '"' + tk.v + '"' : tk.v;
    if (tk.t === 'str') return "'" + tk.v + "'";
    if (tk.t === 'dollar') return '$$' + tk.v + '$$';
    return tk.v;
  }).join(' ');
}

/**
 * @param {string | Token[] | null | undefined} input
 * @returns {string | null}
 */
function normalizeExpr(input) {
  if (input === null || input === undefined) return null;
  const toks = typeof input === 'string' ? tokenize(input) : input;
  return render(stripOuterParens(dropSelectAliases(stripOuterParens(toks))));
}

module.exports = { normalizeExpr, stripOuterParens, dropSelectAliases, render };
