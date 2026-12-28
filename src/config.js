'use strict';

const fs = require('fs');
const path = require('path');
const { t } = require('./lang');
const { errorMessage, taggedError } = require('./errors');

/** @typedef {import('./types').ConfigLists} ConfigLists */
/** @typedef {import('./errors').SupadriftError} SupadriftError */

/** @type {(keyof ConfigLists)[]} */
const LIST_KEYS = ['allowOwnerOnly', 'allowNoPolicy', 'allowSearchPath', 'allowManual', 'ignoreRoles'];

/**
 * @param {string} msg
 * @param {number} [code]
 * @returns {SupadriftError}
 */
function configError(msg, code) {
  return taggedError(msg, code || 2);
}

/**
 * @returns {ConfigLists}
 */
function emptyLists() {
  return {
    allowOwnerOnly: [],
    allowNoPolicy: [],
    allowSearchPath: [],
    allowManual: [],
    ignoreRoles: [],
  };
}

/**
 * @param {unknown} cfg
 * @returns {ConfigLists}
 */
function listsFromConfig(cfg) {
  const lists = emptyLists();
  if (!cfg || typeof cfg !== 'object') return lists;
  const rec = /** @type {Record<string, unknown>} */ (cfg);
  for (const k of LIST_KEYS) {
    const value = rec[k];
    if (Array.isArray(value)) lists[k] = value.map(String);
  }
  return lists;
}

/**
 * Load exception lists from supadrift.json.
 *
 * Search order matches the CLI: an explicit --config path, then
 * `<cwd>/supadrift.json`, then the Supabase project directory that contains
 * the migrations folder (`<migrations>/../../supadrift.json`).
 *
 * @param {{ configPath?: string|null, cwd?: string, migrationsDir?: string|null, lang?: string }} [opts]
 * @returns {{ file: string, lists: ConfigLists } | null}
 */
function loadConfigFile(opts = {}) {
  const lang = opts.lang === 'pl' ? 'pl' : 'en';
  const cwd = opts.cwd || process.cwd();
  const candidates = opts.configPath
    ? [path.resolve(opts.configPath)]
    : [
      path.join(cwd, 'supadrift.json'),
      opts.migrationsDir
        ? path.join(path.dirname(path.dirname(path.resolve(opts.migrationsDir))), 'supadrift.json')
        : null,
    ].filter((file) => typeof file === 'string');

  for (const file of candidates) {
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
    /** @type {unknown} */
    let cfg;
    try {
      cfg = JSON.parse(text);
    } catch (e) {
      const position = /position (\d+)/.exec(errorMessage(e));
      throw configError(t(lang, 'configUnreadable', file)
        + (position && position[1] ? t(lang, 'configJsonPosition', position[1]) : t(lang, 'configJsonInvalid')), 2);
    }
    return { file, lists: listsFromConfig(cfg) };
  }
  if (opts.configPath) throw configError(t(lang, 'configMissing', opts.configPath), 2);
  return null;
}

module.exports = { loadConfigFile, listsFromConfig, LIST_KEYS };
