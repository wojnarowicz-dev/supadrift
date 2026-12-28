'use strict';

// ---------------------------------------------------------------------------
// Function signature — a shared form for the file and for the database
// ---------------------------------------------------------------------------
//
// To compare "what the migration says" with "what is in the database", both
// sides must name the same function the same way. Postgres identifies a
// function by schema, name, and INPUT argument TYPES — not by their names.
// Therefore
//
//   public.refund_quota(p_user uuid, p_action text)   [from create]
//   public.refund_quota(uuid, text)                   [from grant]
//   proargtypes = {uuid, text}                             [from pg_proc]
//
// must yield the same key: public.refund_quota(uuid,text).
//
// OUT arguments do NOT enter the signature (they are not in proargtypes).
// INOUT and VARIADIC do.

/** @typedef {import('./types').Token} Token */

// Aliases reduced to what pg_catalog.format_type() prints.
const TYPE_ALIAS = new Map(Object.entries({
  int: 'integer', int4: 'integer',
  int2: 'smallint',
  int8: 'bigint',
  bool: 'boolean',
  varchar: 'character varying',
  char: 'character', bpchar: 'character',
  float4: 'real',
  float8: 'double precision', float: 'double precision',
  decimal: 'numeric',
  timestamptz: 'timestamp with time zone',
  timetz: 'time with time zone',
  timestamp: 'timestamp without time zone',
  time: 'time without time zone',
  serial: 'integer', serial4: 'integer', serial8: 'bigint', bigserial: 'bigint',
}));

// Words after which a type may continue beyond a single word.
const MULTIWORD = {
  double: ['precision'],
  character: ['varying'],
  bit: ['varying'],
  timestamp: ['with', 'without'],
  time: ['with', 'without'],
};

const MODES = new Set(['in', 'out', 'inout', 'variadic']);

/**
 * @param {Token[]} toks
 * @param {number} k
 * @returns {{ type: string, next: number } | null}
 */
function readType(toks, k) {
  const start = toks[k];
  if (!start || start.t !== 'word') return null;
  let i = k;
  /** @type {string[]} */
  const parts = [];

  parts.push(start.q ? start.v : start.v.toLowerCase());
  i++;
  for (;;) {
    const dot = toks[i];
    const next = toks[i + 1];
    if (!dot || dot.t !== 'punct' || dot.v !== '.' || !next || next.t !== 'word') break;
    parts.push('.', next.q ? next.v : next.v.toLowerCase());
    i += 2;
  }

  if (parts.length === 1 && !start.q) {
    const base = parts[0];
    if (base === 'timestamp' || base === 'time') {
      let j = i;
      const maybePrec = toks[j];
      if (maybePrec && maybePrec.t === 'punct' && maybePrec.v === '(') j = skipParens(toks, j);
      const zone0 = toks[j];
      const zone1 = toks[j + 1];
      const zone2 = toks[j + 2];
      if (zone0 && zone0.t === 'word' && (zone0.v === 'with' || zone0.v === 'without')
        && zone1 && zone1.v === 'time' && zone2 && zone2.v === 'zone') {
        parts.push(' ', zone0.v, ' time zone');
        i = j + 3;
      }
    } else if (base && Object.prototype.hasOwnProperty.call(MULTIWORD, base)) {
      const extras = MULTIWORD[/** @type {keyof typeof MULTIWORD} */ (base)];
      const cur = toks[i];
      if (extras && cur && cur.t === 'word' && extras.includes(cur.v)) {
        parts.push(' ', cur.v);
        i++;
      }
    }
  }

  // length/precision modifier — Postgres ignores it for function arguments
  const afterType = toks[i];
  if (afterType && afterType.t === 'punct' && afterType.v === '(') i = skipParens(toks, i);

  // array dimensions
  let dims = '';
  for (;;) {
    const bracket = toks[i];
    if (!bracket || bracket.t !== 'punct' || bracket.v !== '[') break;
    let j = i + 1;
    const maybeNum = toks[j];
    if (maybeNum && maybeNum.t === 'num') j++;
    const close = toks[j];
    if (!close || close.v !== ']') break;
    dims += '[]';
    i = j + 1;
  }

  return { type: normalizeType(parts.join('') + dims), next: i };
}

/**
 * @param {Token[]} toks
 * @param {number} i
 * @returns {number}
 */
function skipParens(toks, i) {
  let depth = 0;
  for (; i < toks.length; i++) {
    const tok = toks[i];
    if (!tok || tok.t !== 'punct') continue;
    if (tok.v === '(') depth++;
    else if (tok.v === ')') { depth--; if (depth === 0) return i + 1; }
  }
  return i;
}

const ARRAY_TAIL = /((\[\])+)$/;

/**
 * @param {unknown} raw
 * @returns {string}
 */
function normalizeType(raw) {
  let t = String(raw).trim().replace(/\s+/g, ' ');
  let dims = '';
  const m = ARRAY_TAIL.exec(t);
  if (m && m[1]) { dims = m[1]; t = t.slice(0, -dims.length); }
  const lower = t.toLowerCase();
  let bare = lower;
  for (const pfx of ['pg_catalog.', 'public.']) if (bare.startsWith(pfx)) bare = bare.slice(pfx.length);
  const mapped = TYPE_ALIAS.get(bare);
  return (mapped || bare) + dims;
}

/**
 * @param {Token[]} toks
 * @returns {string[]}
 */
function argTypesFromTokens(toks) {
  const groups = splitTopLevel(toks, ',');
  /** @type {string[]} */
  const types = [];
  for (const g of groups) {
    let t = trimDefault(g);
    if (!t.length) continue;

    let mode = 'in';
    const first = t[0];
    if (first && first.t === 'word' && !first.q && MODES.has(first.v) && t.length > 1) {
      mode = first.v;
      t = t.slice(1);
    }
    if (mode === 'out') continue; // does not enter the signature

    // Is the first token an argument name, or already a type? We decide by
    // trying: if a type read from zero consumes the WHOLE rest, there was no name.
    const whole = readType(t, 0);
    if (whole && whole.next === t.length) { types.push(whole.type); continue; }
    const after = readType(t, 1);
    if (after) { types.push(after.type); continue; }
    if (whole) { types.push(whole.type); continue; }
  }
  return types;
}

/**
 * @param {Token[]} toks
 * @returns {Token[]}
 */
function trimDefault(toks) {
  for (let i = 0; i < toks.length; i++) {
    const tok = toks[i];
    if (!tok) continue;
    if (tok.t === 'word' && !tok.q && tok.v === 'default') return toks.slice(0, i);
    if (tok.t === 'punct' && tok.v === '=') return toks.slice(0, i);
  }
  return toks;
}

/**
 * @param {Token[]} toks
 * @param {string} sep
 * @returns {Token[][]}
 */
function splitTopLevel(toks, sep) {
  /** @type {Token[][]} */
  const out = [];
  /** @type {Token[]} */
  let cur = [];
  let depth = 0;
  for (const tk of toks) {
    if (tk.t === 'punct') {
      if (tk.v === '(' || tk.v === '[') depth++;
      else if (tk.v === ')' || tk.v === ']') depth--;
      else if (tk.v === sep && depth === 0) { out.push(cur); cur = []; continue; }
    }
    cur.push(tk);
  }
  if (cur.length) out.push(cur);
  return out;
}

/**
 * @param {Token[]} toks
 * @param {number} k
 * @returns {{ schema: string | null, name: string, next: number } | null}
 */
function readQualifiedName(toks, k) {
  const start = toks[k];
  if (!start || start.t !== 'word') return null;
  const parts = [start.q ? start.v : start.v.toLowerCase()];
  let i = k + 1;
  for (;;) {
    const dot = toks[i];
    const next = toks[i + 1];
    if (!dot || dot.t !== 'punct' || dot.v !== '.' || !next || next.t !== 'word') break;
    parts.push(next.q ? next.v : next.v.toLowerCase());
    i += 2;
  }
  const name = parts[parts.length - 1];
  if (!name) return null;
  const schema = parts.length > 1 ? (parts[parts.length - 2] || null) : null;
  return { schema, name, next: i };
}

/**
 * @param {string | null | undefined} schema
 * @param {string} name
 * @param {string[] | null} argtypes
 * @returns {string}
 */
function sigKey(schema, name, argtypes) {
  const s = schema || 'public';
  return argtypes === null ? s + '.' + name + '(*)' : s + '.' + name + '(' + argtypes.join(',') + ')';
}

/**
 * @param {string | null | undefined} schema
 * @param {string} name
 * @param {string[] | null} argtypes
 * @returns {string}
 */
function sigText(schema, name, argtypes) {
  const s = schema || 'public';
  return argtypes === null ? s + '.' + name + '(...)' : s + '.' + name + '(' + argtypes.join(', ') + ')';
}

module.exports = {
  readType, readQualifiedName, argTypesFromTokens, splitTopLevel,
  normalizeType, sigKey, sigText, skipParens,
};
