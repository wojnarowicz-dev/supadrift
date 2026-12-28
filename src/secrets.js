'use strict';

// ---------------------------------------------------------------------------
// Credentials: where they may come from, and how not to let them leak
// ---------------------------------------------------------------------------
//
// RULE. The connection address and key come ONLY from an environment
// variable or from a .env file. Never from a command-line argument.
//
// An argument is not private. It lands in shell history (~/.bash_history,
// ConsoleHost_history.txt), in the CI log, in `ps` visible to every user
// on the machine, and in an error message that a person later pastes into
// a ticket. An environment variable is not perfect, but it does not stay
// on disk after the session.
//
// So supadrift REFUSES to start when it sees a credential in argv — it
// does not warn, it exits. A warning that can be scrolled past protects
// nothing: the key is already in history by then.

const fs = require('fs');
const path = require('path');
const { t, detectLang } = require('./lang');
const { taggedError } = require('./errors');

const ENV_KEYS = ['SUPADRIFT_DB_URL', 'SUPABASE_DB_URL', 'DATABASE_URL'];

// Shapes that must never appear in an argument.
const CREDENTIAL_SHAPES = [
  { re: /^postgres(ql)?:\/\//i, what: 'credPostgresUrl' },
  { re: /^sb_secret_/, what: 'credServiceKey' },
  { re: /^sbp_/, what: 'credAccessToken' },
  { re: /^eyJ[A-Za-z0-9_-]{10,}\./, what: 'credJwt' },
];

/**
 * @param {string[]} argv
 * @param {string} [lang]
 */
function refuseCredentialsInArgv(argv, lang) {
  const language = lang || detectLang(argv, process.env);
  for (const raw of argv) {
    const arg = raw.includes('=') ? raw.slice(raw.indexOf('=') + 1) : raw;
    for (const s of CREDENTIAL_SHAPES) {
      if (s.re.test(arg) || s.re.test(raw)) {
        throw taggedError(t(language, 'credentialInArgv', t(language, s.what)), 2);
      }
    }
  }
}

/**
 * @param {string} file
 * @returns {Map<string, string>}
 */
function loadDotenv(file) {
  /** @type {Map<string, string>} */
  const out = new Map();
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    return out;
  }
  for (const line of text.split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.startsWith('#')) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(s);
    if (!m) continue;
    let v = (m[2] || '').trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    } else {
      const h = v.indexOf(' #');
      if (h !== -1) v = v.slice(0, h).trim();
    }
    if (m[1]) out.set(m[1], v);
  }
  return out;
}

/**
 * @param {{ cwd?: string, envFile?: string }} [opts]
 * @returns {{url:string, source:string}|null}
 */
function findConnectionString(opts = {}) {
  const cwd = opts.cwd || process.cwd();
  const envFile = opts.envFile || path.join(cwd, '.env');

  for (const k of ENV_KEYS) {
    if (process.env[k]) return { url: process.env[k], source: 'environment variable ' + k };
  }
  const dot = loadDotenv(envFile);
  for (const k of ENV_KEYS) {
    const url = dot.get(k);
    if (url) return { url, source: path.basename(envFile) + ' -> ' + k };
  }
  return null;
}

/**
 * Settings (not credentials) that may also be given in .env.
 * Without this, a person writes SUPADRIFT_SSL_CA next to the address, in
 * the same file, and nothing happens — because the driver reads only
 * process.env. The difference "the address from .env works, the setting
 * next to it does not" is exactly the kind of surprise that costs an hour.
 */
const SETTING_KEYS = [
  'SUPADRIFT_SSL_CA',
  'SUPADRIFT_SSL_NO_VERIFY',
  'SUPADRIFT_SUPABASE_BIN',
  'SUPADRIFT_DEBUG',
];

/**
 * Copies settings from .env into process.env, but NEVER overwrites what
 * is already in the environment — an explicit value takes precedence over
 * the file.
 * @returns {string[]} names of the keys that were copied
 */
/**
 * @param {{ cwd?: string, envFile?: string }} [opts]
 * @returns {string[]}
 */
function applyDotenvSettings(opts = {}) {
  const cwd = opts.cwd || process.cwd();
  const envFile = opts.envFile || path.join(cwd, '.env');
  const dot = loadDotenv(envFile);
  /** @type {string[]} */
  const applied = [];
  for (const k of SETTING_KEYS) {
    const value = dot.get(k);
    if (process.env[k] === undefined && value !== undefined) {
      process.env[k] = value;
      applied.push(k);
    }
  }
  return applied;
}

// --- redaction --------------------------------------------------------------

const secrets = new Set();

/**
 * @param {unknown} value
 */
function registerSecret(value) {
  if (typeof value !== 'string') return;
  const v = value.trim();
  if (v.length >= 6) secrets.add(v);
  // separately the password from the address, because libraries can print it on its own
  const m = /^[a-z+]+:\/\/([^:@/]+):([^@/]+)@/i.exec(v);
  if (m && m[2] && m[2].length >= 4) secrets.add(decodeURIComponent(m[2]));
  if (m && m[2] && m[2].length >= 4) secrets.add(m[2]);
}

/**
 * @param {unknown} text
 * @returns {string}
 */
function redact(text) {
  let s = String(text === undefined || text === null ? '' : text);
  for (const sec of secrets) {
    if (!sec) continue;
    s = s.split(sec).join('[USUNIETE]');
  }
  // password in an address, even when it was not registered
  s = s.replace(/([a-z+]+:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, '$1$2:[USUNIETE]@');
  // tokens with a recognizable shape
  s = s.replace(/\bsb_secret_[A-Za-z0-9_-]+/g, 'sb_secret_[USUNIETE]');
  s = s.replace(/\bsbp_[A-Za-z0-9]+/g, 'sbp_[USUNIETE]');
  s = s.replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, '[USUNIETY-JWT]');
  return s;
}

/**
 * Registers everything that identifies the TARGET, not only the credential:
 * the hostname and — for Supabase — the project id itself, which also sits
 * in the pooler username (`role.<ref>`). Used with --hide-target, when the
 * report will go to a log that a stranger will read.
 */
/**
 * @param {string} url
 */
function registerTarget(url) {
  try {
    const u = new URL(url);
    if (u.hostname) {
      secrets.add(u.hostname);
      const m = /^db\.([a-z0-9]{16,})\.supabase\.co$/i.exec(u.hostname);
      if (m && m[1]) secrets.add(m[1]);
    }
    if (u.username) {
      const dot = u.username.indexOf('.');
      if (dot > 0) secrets.add(u.username.slice(dot + 1));
    }
  } catch { /* unrecognized address — nothing to register */ }
}

/** A short, irreversible fingerprint of the target — lets two runs be told apart. */
/**
 * @param {unknown} value
 * @returns {string}
 */
function fingerprint(value) {
  return require('crypto').createHash('sha256').update(String(value)).digest('hex').slice(0, 8);
}

/** The connection address in a form suitable for printing. */
/**
 * @param {string} url
 * @returns {string}
 */
function describeTarget(url) {
  try {
    const u = new URL(url);
    return u.hostname + ':' + (u.port || '5432') + u.pathname;
  } catch {
    return '(nierozpoznany adres)';
  }
}

module.exports = {
  ENV_KEYS, SETTING_KEYS, refuseCredentialsInArgv, loadDotenv, findConnectionString,
  applyDotenvSettings,
  registerSecret, registerTarget, fingerprint, redact, describeTarget,
};
