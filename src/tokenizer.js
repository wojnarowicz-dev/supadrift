'use strict';

// ---------------------------------------------------------------------------
// SQL tokenizer
// ---------------------------------------------------------------------------
//
// WHY OUR OWN, AND NOT A TREE PARSER. GRANT and REVOKE are flat, regular
// DDL — a full syntax tree adds nothing here, and it costs a dependency and
// a grammar that has to be maintained with every Postgres version.
//
// The one trap is specific: DOLLAR QUOTING. A plpgsql function body sits
// between $$ and $$ and is full of semicolons. A naive `sql.split(';')`
// cuts such a body into pieces and everything after that is guesswork.
// That is why splitting into statements walks TOKENS, not characters.
//
// Besides $$, we also handle what actually appears in migrations:
//   --  comment to end of line
//   /* */ block comment — NESTABLE in Postgres, unlike in C
//   '...'   with doubled ''    E'...' with backslash
//   "..."   identifier with doubled ""
//   $1      positional parameter — NOT the start of dollar quoting

const IDENT_START = /[A-Za-z_\u0080-\uFFFF]/;
const IDENT_CHAR = /[A-Za-z0-9_\u0080-\uFFFF]/;
const DIGIT = /[0-9]/;

// $$ or $tag$ — but not $1
const DOLLAR_TAG = /^\$([A-Za-z_\u0080-\uFFFF][A-Za-z0-9_\u0080-\uFFFF]*)?\$/;

/**
 * @typedef {import('./types').Token} Token
 * @typedef {import('./types').TokenIssue} TokenIssue
 * @typedef {import('./types').Statement} Statement
 */

/**
 * @param {string} sql
 * @param {TokenIssue[]} [issues]
 * @returns {Token[]}
 *
 * DAMAGE. The tokenizer is forgiving by design — on a truncated file it
 * does not throw, it runs to the end. That is good for robustness and FATAL
 * for trust: a file cut in the middle of a function body would yield a
 * "function", zero notes, and a "clean" report. So every unclosed construct
 * lands in `issues`, and the layer above turns that into a fatal error.
 * A silent failure to read is worse than a crash.
 */
function tokenize(sql, issues = []) {
  /** @type {Token[]} */
  const out = [];
  const n = sql.length;
  let i = 0;
  let line = 1;

  while (i < n) {
    const c = sql[i];
    if (c === undefined) break;

    if (c === '\n') { line++; i++; continue; }
    if (c === ' ' || c === '\t' || c === '\r' || c === '\f' || c === '\v') { i++; continue; }

    // comment to end of line
    if (c === '-' && sql[i + 1] === '-') {
      const e = sql.indexOf('\n', i);
      i = e === -1 ? n : e;
      continue;
    }

    // nestable block comment
    if (c === '/' && sql[i + 1] === '*') {
      const startLine = line;
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (sql[j] === '/' && sql[j + 1] === '*') { depth++; j += 2; }
        else if (sql[j] === '*' && sql[j + 1] === '/') { depth--; j += 2; }
        else { if (sql[j] === '\n') line++; j++; }
      }
      if (depth > 0) {
        issues.push({ kind: 'niedomkniety-komentarz-blokowy', line: startLine });
      }
      i = j;
      continue;
    }

    // dollar quoting — the whole reason this file exists
    if (c === '$') {
      const m = DOLLAR_TAG.exec(sql.slice(i, i + 256));
      if (m) {
        const tag = m[0];
        const startLine = line;
        const bodyStart = i + tag.length;
        const end = sql.indexOf(tag, bodyStart);
        if (end === -1) {
          issues.push({ kind: 'niedomkniete-cytowanie-dolarowe', line: startLine, tag });
        }
        const stop = end === -1 ? n : end + tag.length;
        for (let k = i; k < stop; k++) if (sql[k] === '\n') line++;
        out.push({ t: 'dollar', v: sql.slice(bodyStart, end === -1 ? n : end), pos: i, line: startLine });
        i = stop;
        continue;
      }
      // $1, $2 — positional parameter
      if (DIGIT.test(sql[i + 1] || '')) {
        let j = i + 1;
        while (j < n && DIGIT.test(sql[j] || '')) j++;
        out.push({ t: 'num', v: sql.slice(i, j), pos: i, line });
        i = j;
        continue;
      }
      out.push({ t: 'punct', v: '$', pos: i, line });
      i++;
      continue;
    }

    // prefixed literals: E'...' (backslashes), B'...', X'...', U&'...'
    if (/[eEbBxX]/.test(c) && sql[i + 1] === "'") {
      const r = readQuoted(sql, i + 1, "'", /[eE]/.test(c), line, issues);
      out.push({ t: 'str', v: r.value, pos: i, line });
      line = r.line; i = r.next;
      continue;
    }
    if (/[uU]/.test(c) && sql[i + 1] === '&' && (sql[i + 2] === "'" || sql[i + 2] === '"')) {
      const q = sql[i + 2];
      if (q !== "'" && q !== '"') { i++; continue; }
      const r = readQuoted(sql, i + 2, q, false, line, issues);
      out.push({ t: q === "'" ? 'str' : 'word', v: r.value, q: q === '"', pos: i, line });
      line = r.line; i = r.next;
      continue;
    }

    if (c === "'") {
      const r = readQuoted(sql, i, "'", false, line, issues);
      out.push({ t: 'str', v: r.value, pos: i, line });
      line = r.line; i = r.next;
      continue;
    }

    if (c === '"') {
      const r = readQuoted(sql, i, '"', false, line, issues);
      out.push({ t: 'word', v: r.value, q: true, pos: i, line });
      line = r.line; i = r.next;
      continue;
    }

    if (DIGIT.test(c)) {
      let j = i;
      while (j < n && /[0-9.eE+\-]/.test(sql[j] || '')) {
        // exponent: + and - only immediately after e/E
        if ((sql[j] === '+' || sql[j] === '-') && !/[eE]/.test(sql[j - 1] || '')) break;
        j++;
      }
      out.push({ t: 'num', v: sql.slice(i, j), pos: i, line });
      i = j;
      continue;
    }

    if (IDENT_START.test(c)) {
      let j = i;
      while (j < n && IDENT_CHAR.test(sql[j] || '')) j++;
      out.push({ t: 'word', v: sql.slice(i, j).toLowerCase(), pos: i, line });
      i = j;
      continue;
    }

    out.push({ t: 'punct', v: c, pos: i, line });
    i++;
  }

  return out;
}

const BSLASH = String.fromCharCode(92);

/**
 * @param {string} sql
 * @param {number} start
 * @param {string} quote
 * @param {boolean} backslash
 * @param {number} line
 * @param {TokenIssue[]} [issues]
 * @returns {{ value: string, next: number, line: number }}
 */
function readQuoted(sql, start, quote, backslash, line, issues = []) {
  const n = sql.length;
  let i = start + 1;
  let value = '';
  let ln = line;
  while (i < n) {
    const c = sql[i];
    if (c === undefined) break;
    if (c === '\n') ln++;
    if (backslash && c === BSLASH && i + 1 < n) { value += sql[i + 1] || ''; i += 2; continue; }
    if (c === quote) {
      if (sql[i + 1] === quote) { value += quote; i += 2; continue; } // doubling
      i++;
      return { value, next: i, line: ln };
    }
    value += c;
    i++;
  }
  // We reached end of file without a closing quote — the file is truncated.
  issues.push({
    kind: quote === "'" ? 'niedomkniety-literal' : 'niedomkniety-identyfikator',
    line,
  });
  return { value, next: n, line: ln };
}

/**
 * @param {string} sql
 * @param {TokenIssue[]} [issues]
 * @returns {Statement[]}
 */
function splitStatements(sql, issues = []) {
  const toks = tokenize(sql, issues);
  /** @type {Statement[]} */
  const out = [];
  /** @type {Token[]} */
  let cur = [];
  let depth = 0;

  for (const tk of toks) {
    if (tk.t === 'punct') {
      if (tk.v === '(') depth++;
      else if (tk.v === ')') depth = Math.max(0, depth - 1);
      else if (tk.v === ';' && depth === 0) {
        if (cur.length) out.push(mk(cur, tk.pos + 1));
        cur = [];
        continue;
      }
    }
    cur.push(tk);
  }
  if (depth !== 0) issues.push({ kind: 'niezbilansowane-nawiasy', line: 0, depth });
  if (cur.length) out.push(mk(cur, sql.length));

  /**
   * @param {Token[]} tokens
   * @param {number} end
   * @returns {Statement}
   */
  function mk(tokens, end) {
    const first = tokens[0];
    return { tokens, line: first ? first.line : 1, start: first ? first.pos : 0, end };
  }
  return out;
}

module.exports = { tokenize, splitStatements };
