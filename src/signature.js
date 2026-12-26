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

/** Reads a type starting at position k. Returns null if there is no type there. */
function readType(toks, k) {
  if (!toks[k] || toks[k].t !== 'word') return null;
  let i = k;
  const parts = [];

  parts.push(toks[i].q ? toks[i].v : toks[i].v.toLowerCase());
  i++;
  while (toks[i] && toks[i].t === 'punct' && toks[i].v === '.' && toks[i + 1] && toks[i + 1].t === 'word') {
    parts.push('.', toks[i + 1].q ? toks[i + 1].v : toks[i + 1].v.toLowerCase());
    i += 2;
  }

  if (parts.length === 1 && !toks[k].q) {
    const base = parts[0];
    if (base === 'timestamp' || base === 'time') {
      let j = i;
      if (toks[j] && toks[j].t === 'punct' && toks[j].v === '(') j = skipParens(toks, j);
      if (toks[j] && toks[j].t === 'word' && (toks[j].v === 'with' || toks[j].v === 'without')
        && toks[j + 1] && toks[j + 1].v === 'time' && toks[j + 2] && toks[j + 2].v === 'zone') {
        parts.push(' ', toks[j].v, ' time zone');
        i = j + 3;
      }
    } else if (MULTIWORD[base] && toks[i] && toks[i].t === 'word' && MULTIWORD[base].includes(toks[i].v)) {
      parts.push(' ', toks[i].v);
      i++;
    }
  }

  // length/precision modifier — Postgres ignores it for function arguments
  if (toks[i] && toks[i].t === 'punct' && toks[i].v === '(') i = skipParens(toks, i);

  // array dimensions
  let dims = '';
  while (toks[i] && toks[i].t === 'punct' && toks[i].v === '[') {
    let j = i + 1;
    if (toks[j] && toks[j].t === 'num') j++;
    if (!toks[j] || toks[j].v !== ']') break;
    dims += '[]';
    i = j + 1;
  }

  return { type: normalizeType(parts.join('') + dims), next: i };
}

function skipParens(toks, i) {
  let depth = 0;
  for (; i < toks.length; i++) {
    if (toks[i].t !== 'punct') continue;
    if (toks[i].v === '(') depth++;
    else if (toks[i].v === ')') { depth--; if (depth === 0) return i + 1; }
  }
  return i;
}

const ARRAY_TAIL = /((\[\])+)$/;

function normalizeType(raw) {
  let t = String(raw).trim().replace(/\s+/g, ' ');
  let dims = '';
  const m = ARRAY_TAIL.exec(t);
  if (m) { dims = m[1]; t = t.slice(0, -dims.length); }
  const lower = t.toLowerCase();
  let bare = lower;
  for (const pfx of ['pg_catalog.', 'public.']) if (bare.startsWith(pfx)) bare = bare.slice(pfx.length);
  const mapped = TYPE_ALIAS.get(bare);
  return (mapped || bare) + dims;
}

/** Splits argument-list tokens (what is BETWEEN the parentheses) into signature types. */
function argTypesFromTokens(toks) {
  const groups = splitTopLevel(toks, ',');
  const types = [];
  for (const g of groups) {
    let t = trimDefault(g);
    if (!t.length) continue;

    let mode = 'in';
    if (t[0].t === 'word' && !t[0].q && MODES.has(t[0].v) && t.length > 1) {
      mode = t[0].v;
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

function trimDefault(toks) {
  for (let i = 0; i < toks.length; i++) {
    if (toks[i].t === 'word' && !toks[i].q && toks[i].v === 'default') return toks.slice(0, i);
    if (toks[i].t === 'punct' && toks[i].v === '=') return toks.slice(0, i);
  }
  return toks;
}

function splitTopLevel(toks, sep) {
  const out = [];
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

/** Reads a qualified name: [schema.]name */
function readQualifiedName(toks, k) {
  if (!toks[k] || toks[k].t !== 'word') return null;
  const parts = [toks[k].q ? toks[k].v : toks[k].v.toLowerCase()];
  let i = k + 1;
  while (toks[i] && toks[i].t === 'punct' && toks[i].v === '.' && toks[i + 1] && toks[i + 1].t === 'word') {
    parts.push(toks[i + 1].q ? toks[i + 1].v : toks[i + 1].v.toLowerCase());
    i += 2;
  }
  const name = parts[parts.length - 1];
  const schema = parts.length > 1 ? parts[parts.length - 2] : null;
  return { schema, name, next: i };
}

/** Comparison key. argtypes === null means "any overload". */
function sigKey(schema, name, argtypes) {
  const s = schema || 'public';
  return argtypes === null ? s + '.' + name + '(*)' : s + '.' + name + '(' + argtypes.join(',') + ')';
}

function sigText(schema, name, argtypes) {
  const s = schema || 'public';
  return argtypes === null ? s + '.' + name + '(...)' : s + '.' + name + '(' + argtypes.join(', ') + ')';
}

module.exports = {
  readType, readQualifiedName, argTypesFromTokens, splitTopLevel,
  normalizeType, sigKey, sigText, skipParens,
};
