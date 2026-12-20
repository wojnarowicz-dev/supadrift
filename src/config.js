'use strict';

const fs = require('fs');
const path = require('path');
const { t } = require('./lang');

const LIST_KEYS = ['allowOwnerOnly', 'allowNoPolicy', 'allowSearchPath', 'allowManual', 'ignoreRoles'];

function configError(msg, code) {
  const e = new Error(msg);
  e.supadriftExit = code || 2;
  return e;
}

function emptyLists() {
  return {
    allowOwnerOnly: [],
    allowNoPolicy: [],
    allowSearchPath: [],
    allowManual: [],
    ignoreRoles: [],
  };
}

function listsFromConfig(cfg) {
  const lists = emptyLists();
  if (!cfg || typeof cfg !== 'object') return lists;
  for (const k of LIST_KEYS) {
    if (Array.isArray(cfg[k])) lists[k] = cfg[k].map(String);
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
 * @returns {{ file: string, lists: ReturnType<typeof emptyLists> } | null}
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
    ].filter(Boolean);

  for (const file of candidates) {
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
    let cfg;
    try {
      cfg = JSON.parse(text);
    } catch (e) {
      const position = /position (\d+)/.exec(String(e.message));
      throw configError(t(lang, 'configUnreadable', file)
        + (position ? t(lang, 'configJsonPosition', position[1]) : t(lang, 'configJsonInvalid')), 2);
    }
    return { file, lists: listsFromConfig(cfg) };
  }
  if (opts.configPath) throw configError(t(lang, 'configMissing', opts.configPath), 2);
  return null;
}

module.exports = { loadConfigFile, listsFromConfig, LIST_KEYS };
