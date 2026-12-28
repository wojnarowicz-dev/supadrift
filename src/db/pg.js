'use strict';

// ---------------------------------------------------------------------------
// Driver: direct connection to Postgres
// ---------------------------------------------------------------------------
//
// The recommended path. We take the address only from an environment variable
// or from .env (see src/secrets.js), and it should point at a role created
// specifically for supadrift, with no privileges beyond CONNECT — the
// instructions are in the README, in the Connecting section.
//
// Read-only is enforced here in three ways at once:
//   1. assertReadOnly() on every query, on our side,
//   2. the session set to read only,
//   3. a READ ONLY transaction, closed with ROLLBACK.
// None of them is enough on its own. Together they mean a write will not
// go through even through a mistake in a future change to this file.

const { assertReadOnly } = require('./readonly');
const { registerSecret, describeTarget, redact } = require('../secrets');
const { t } = require('../lang');
const { errorMessage, errorCode, taggedError } = require('../errors');

// TLS.
//
// By default we verify the certificate. The Supabase pooler presents a
// certificate signed by its own CA, which is not in Node's trust store — the
// connection then fails with "self-signed certificate in certificate chain",
// BEFORE the password even goes on the wire.
//
// The right answer is to point at that CA, not to turn verification off.
// The certificate is downloaded from the Supabase dashboard and passed through
// SUPADRIFT_SSL_CA. Verification then stays ON, only with a different trust
// anchor.
//
// SUPADRIFT_SSL_NO_VERIFY=1 remains as an emergency hatch, but it is a last
// resort: it disables server authentication, so the connection no longer
// defends against impersonation of the database.
/**
 * @param {string} url
 * @param {string} [lang]
 */
function sslFor(url, lang) {
  const language = lang === 'pl' ? 'pl' : 'en';
  if (/[?&]sslmode=disable\b/i.test(url)) return false;

  const caPath = process.env.SUPADRIFT_SSL_CA;
  if (caPath) {
    let ca;
    try {
      ca = require('fs').readFileSync(caPath, 'utf8');
    } catch (e) {
      throw taggedError(t(language, 'sslCaUnreadable', caPath, errorCode(e) || errorMessage(e)), 2, true);
    }
    if (!/-----BEGIN CERTIFICATE-----/.test(ca)) {
      throw taggedError(t(language, 'sslCaNotPem', caPath), 2, true);
    }
    return { rejectUnauthorized: true, ca };
  }

  // Certificate verification can be turned off only explicitly and only
  // through the environment — there is no command-line switch for it.
  if (process.env.SUPADRIFT_SSL_NO_VERIFY === '1') {
    return { rejectUnauthorized: false };
  }
  return { rejectUnauthorized: true };
}

/**
 * @param {string} url
 * @param {{ lang?: string }} [opts]
 * @returns {Promise<import('../types').Driver>}
 */
async function open(url, opts = {}) {
  const lang = opts.lang === 'pl' ? 'pl' : 'en';
  registerSecret(url);

  let Client;
  try {
    ({ Client } = require('pg'));
  } catch {
    throw taggedError(t(lang, 'pgMissing'), 2);
  }

  const client = new Client({
    connectionString: url,
    ssl: sslFor(url, lang),
    application_name: 'supadrift (read-only)',
    statement_timeout: 30000,
    connectionTimeoutMillis: 15000,
  });

  // Client is an EventEmitter and can report an error ASYNCHRONOUSLY, after
  // a successful connection — a dropped session, a server restart, a timeout.
  // An 'error' event with no listener crashes the process through Node's
  // INTERNAL mechanism, which prints the raw error object and skips our
  // redact(). This listener exists solely so that path does not exist.
  client.on('error', (e) => {
    process.stderr.write('\nsupadrift: ' + t(lang, 'pgAsyncError')
      + redact(e && e.message ? e.message : String(e)) + '\n');
    process.exitCode = 2;
  });

  await client.connect();
  await client.query('set session characteristics as transaction read only');

  return {
    describe: (lang === 'pl' ? 'polaczenie bezposrednie -> ' : 'direct connection -> ')
      + describeTarget(url),
    /** @param {string} sql */
    async query(sql) {
      assertReadOnly(sql, lang);
      await client.query('begin read only');
      try {
        const res = await client.query(sql);
        return res.rows;
      } finally {
        await client.query('rollback');
      }
    },
    async close() {
      try { await client.end(); } catch { /* closing must not hide the result */ }
    },
  };
}

module.exports = { open, sslFor };
