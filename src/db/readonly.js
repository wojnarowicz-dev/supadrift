'use strict';

// ---------------------------------------------------------------------------
// Read-only gate
// ---------------------------------------------------------------------------
//
// supadrift never creates, alters, grants, or drops. For that to be a
// property of the program rather than a promise in the README, every query
// goes through this function before it reaches a driver. There is no path
// around it — both drivers call it in their query().
//
// The check is deliberately blunt: we allow only a single SELECT.
// No writing CTEs, no extra semicolons, no DO. The queries supadrift sends
// are constant strings in this repository, so this gate must not get in
// anyone's way — and it catches every future slip.

const FORBIDDEN = [
  'insert', 'update', 'delete', 'truncate', 'merge',
  'create', 'alter', 'drop', 'grant', 'revoke', 'comment',
  'copy', 'call', 'do', 'vacuum', 'analyze', 'cluster', 'reindex',
  'refresh', 'lock', 'notify', 'listen', 'security',
];

/**
 * @param {unknown} sql
 * @param {string} [lang]
 * @returns {string}
 */
function assertReadOnly(sql, lang) {
  const { t } = require('../lang');
  const language = lang === 'pl' ? 'pl' : 'en';
  const text = String(sql);

  if (!/^\s*select\b/i.test(text)) {
    throw new Error(t(language, 'readOnlySelect'));
  }
  // A single trailing semicolon is fine; more than one statement is not.
  if (/;\s*\S/.test(text)) {
    throw new Error(t(language, 'readOnlyOne'));
  }
  // Mutating words outside literals and quoted identifiers.
  const stripped = text
    .replace(/'(?:[^']|'')*'/g, "''")
    .replace(/"(?:[^"]|"")*"/g, '""');
  for (const word of FORBIDDEN) {
    const re = new RegExp('(^|[^A-Za-z_])' + word + '([^A-Za-z_]|$)', 'i');
    if (re.test(stripped)) {
      throw new Error(t(language, 'readOnlyWord', word.toUpperCase()));
    }
  }
  return text;
}

module.exports = { assertReadOnly, FORBIDDEN };
