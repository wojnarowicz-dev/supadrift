'use strict';

// ---------------------------------------------------------------------------
// Driver: through the Supabase CLI (`supabase db query --linked`)
// ---------------------------------------------------------------------------
//
// The convenient path, not the minimal one. You do not need the database
// password — supadrift sees no credential here, because it uses the one the
// CLI already holds. The cost is that this credential is powerful (Management
// API), so for regular use, and especially for CI, a read-only role and the
// direct path are better. The README covers this in the Connecting section.
//
// Our assertReadOnly() gate applies here the same way as there.

const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { assertReadOnly } = require('./readonly');
const { redact, ENV_KEYS } = require('../secrets');
const { t } = require('../lang');
const { errorMessage, taggedError } = require('../errors');

// The subprocess does NOT NEED the database address — it runs with the CLI's
// own token. An inherited environment would hand the password to a foreign
// binary that has nothing to do with it, and would show it in `ps` to every
// user on the machine. We strip it.
function cleanEnvironment() {
  const env = Object.assign({}, process.env);
  for (const k of ENV_KEYS.concat(['PGPASSWORD', 'PGPASSFILE', 'PGSERVICE'])) delete env[k];
  return env;
}

const CANDIDATES = process.env.SUPADRIFT_SUPABASE_BIN
  ? [process.env.SUPADRIFT_SUPABASE_BIN]
  : ['supabase', 'supabase.cmd', 'supabase.exe'];

/**
 * @param {string[]} args
 * @param {string} cwd
 */
function run(args, cwd) {
  let last = null;
  for (const bin of CANDIDATES) {
    // .cmd and .bat are NOT executable files for CreateProcess — spawnSync
    // without a shell returns ENOENT on them. Installing the Supabase CLI
    // through npm yields exactly `supabase.cmd`, so without this exception
    // this path did not work at all on Windows.
    const viaShell = /\.(cmd|bat)$/i.test(bin);
    const r = spawnSync(bin, args, {
      cwd,
      env: cleanEnvironment(),
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      windowsHide: true,
      shell: viaShell,
    });
    if (r.error && /** @type {NodeJS.ErrnoException} */ (r.error).code === 'ENOENT') { last = r; continue; }
    return r;
  }
  return last || { error: new Error('could not find the supabase program') };
}

/**
 * @param {{ workdir?: string, lang?: string }} [opts]
 * @returns {Promise<import('../types').Driver>}
 */
async function open(opts = {}) {
  const workdir = opts.workdir || process.cwd();
  const lang = opts.lang === 'pl' ? 'pl' : 'en';

  const probe = run(['--version'], workdir);
  if (probe.error) {
    throw taggedError(t(lang, 'supabaseMissing'), 2);
  }

  return {
    describe: (lang === 'pl'
      ? 'Supabase CLI (--linked), katalog projektu: '
      : 'Supabase CLI (--linked), project directory: ') + workdir,
    /** @param {string} sql */
    async query(sql) {
      assertReadOnly(sql, lang);
      const tmp = path.join(
        fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-')),
        'query.sql'
      );
      fs.writeFileSync(tmp, sql, 'utf8');
      try {
        const r = run(['db', 'query', '--linked', '--output', 'json', '-f', tmp], workdir);
        if ('error' in r && r.error) throw new Error(redact(String(r.error.message)));
        if (!('status' in r) || r.status !== 0) {
          const status = 'status' in r ? r.status : null;
          const stderr = 'stderr' in r ? r.stderr : '';
          const stdout = 'stdout' in r ? r.stdout : '';
          throw new Error(t(lang, 'supabaseQueryFailed', status,
            redact(String(stderr || stdout || '').trim())));
        }
        return parseRows(String(('stdout' in r && r.stdout) || ''), lang);
      } finally {
        try { fs.rmSync(path.dirname(tmp), { recursive: true, force: true }); } catch { /* ignore */ }
      }
    },
    async close() { /* nothing to close */ },
  };
}

/**
 * @param {string} stdout
 * @param {string} lang
 * @returns {Record<string, unknown>[]}
 */
function parseRows(stdout, lang) {
  const language = lang === 'pl' ? 'pl' : 'en';
  // The earlier of '{' and '['. The CLI today returns an object
  // {boundary, rows, warning}, but it also has the shape of a bare array of
  // rows. Searching only for '{' skipped the array's opening bracket and
  // walked into the middle of the first row — JSON.parse finished that one
  // object and then tripped on the comma after it.
  const brace = stdout.indexOf('{');
  const bracket = stdout.indexOf('[');
  const start = brace === -1 ? bracket
    : bracket === -1 ? brace
      : Math.min(brace, bracket);
  if (start === -1) throw new Error(t(language, 'supabaseNoJson'));
  /** @type {unknown} */
  let payload;
  try {
    payload = JSON.parse(stdout.slice(start));
  } catch (e) {
    throw new Error(t(language, 'supabaseBadJson', errorMessage(e)));
  }
  if (Array.isArray(payload)) return /** @type {Record<string, unknown>[]} */ (payload);
  if (payload && typeof payload === 'object' && Array.isArray(/** @type {{ rows?: unknown }} */ (payload).rows)) {
    return /** @type {Record<string, unknown>[]} */ (/** @type {{ rows: unknown[] }} */ (payload).rows);
  }
  throw new Error(t(language, 'supabaseNoRows'));
}

/** Guesses the Supabase project directory from the migrations path. */
/**
 * @param {string} migrationsDir
 * @returns {string | null}
 */
function guessWorkdir(migrationsDir) {
  const norm = path.resolve(migrationsDir);
  const parent = path.dirname(norm);
  if (path.basename(norm).toLowerCase() === 'migrations'
    && path.basename(parent).toLowerCase() === 'supabase') {
    return path.dirname(parent);
  }
  return null;
}

module.exports = { open, guessWorkdir, parseRows, cleanEnvironment };
