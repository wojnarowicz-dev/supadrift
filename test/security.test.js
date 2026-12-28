'use strict';

// Regression tests from the security audit.
//
// Each one corresponds to a specific path a credential could take out.
// Three of them describe bugs that WERE in the code and were found only
// by a negative test — that is why they stay here permanently.

const test = require('node:test');
const assert = require('node:assert');
const { spawnSync } = require('child_process');
const path = require('path');
const os = require('os');
const fs = require('fs');

const secrets = require('../src/secrets');
const { cleanEnvironment } = require('../src/db/cli');

const BIN = path.join(__dirname, '..', 'bin', 'supadrift.js');
const PASSWORD = 'PLAINTEXT_SEKRET_9f3a';

function run(args, env) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    cwd: os.tmpdir(),   // do not read the developer's .env or supadrift.json
    env: Object.assign({}, process.env, {
      SUPADRIFT_DB_URL: undefined, LANG: 'C', LC_ALL: 'C', LC_MESSAGES: 'C',
    }, env || {}),
    timeout: 30000,
  });
}

// --- THERE WAS A BUG: an unrecognized argument was echoed in full -----------

test('an unrecognized argument is not echoed to the output', () => {
  const r = run([PASSWORD]);
  assert.equal(r.status, 2);
  const out = (r.stdout || '') + (r.stderr || '');
  assert.ok(!out.includes(PASSWORD),
    'the argument text must not reach the message — a CI log is not shell history');
  assert.match(out, /unexpected positional argument: \(content omitted\)/);
});

test('the option name is echoed, because it helps, and it is not a credential', () => {
  const r = run(['--nie-ma-takiej']);
  assert.match((r.stderr || ''), /unknown option: --nie-ma-takiej/);
});

test('an option with a value echoes only the name, without the value', () => {
  const r = run(['--nie-ma-takiej=' + PASSWORD]);
  const out = (r.stdout || '') + (r.stderr || '');
  assert.ok(!out.includes(PASSWORD));
});

// --- credential in argv -----------------------------------------------------

test('an address in argv is rejected, and its text is not repeated', () => {
  const r = run(['--db-url', 'postgresql://u:' + PASSWORD + '@h:5432/postgres']);
  assert.equal(r.status, 2);
  const out = (r.stdout || '') + (r.stderr || '');
  assert.ok(!out.includes(PASSWORD));
  assert.match(out, /shell history/);
});

// --- THERE WAS A BUG: the subprocess inherited the password -----------------

test('the supabase subprocess does not get the database URL in the environment', () => {
  const before = process.env.SUPADRIFT_DB_URL;
  process.env.SUPADRIFT_DB_URL = 'postgresql://u:' + PASSWORD + '@h/db';
  process.env.PGPASSWORD = PASSWORD;
  try {
    const env = cleanEnvironment();
    for (const k of secrets.ENV_KEYS.concat(['PGPASSWORD', 'PGPASSFILE', 'PGSERVICE'])) {
      assert.equal(env[k], undefined, k + ' must not reach a foreign binary');
    }
    assert.ok(env.PATH || env.Path, 'the rest of the environment must remain');
  } finally {
    if (before === undefined) delete process.env.SUPADRIFT_DB_URL;
    else process.env.SUPADRIFT_DB_URL = before;
    delete process.env.PGPASSWORD;
  }
});

// --- redaction --------------------------------------------------------------

test('redact removes the password even when it stands apart from the URL', () => {
  secrets.registerSecret('postgresql://rola:' + PASSWORD + '@db.przyklad.supabase.co:5432/postgres');
  const out = secrets.redact('blad uwierzytelnienia dla hasla ' + PASSWORD + ' (kod 28P01)');
  assert.ok(!out.includes(PASSWORD));
});

test('redact removes the password from a URL nobody registered', () => {
  const out = secrets.redact('nie mozna polaczyc: postgresql://ktos:NieZarejestrowane1@h:5432/db');
  assert.ok(!out.includes('NieZarejestrowane1'), out);
});

test('redact removes tokens of a recognizable shape', () => {
  assert.ok(!secrets.redact('klucz sb_secret_abcdef123456').includes('abcdef123456'));
  assert.ok(!secrets.redact('token sbp_0123456789abcdef').includes('0123456789abcdef'));
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.cGF5bG9hZA.c2lnbmF0dXJl';
  assert.ok(!secrets.redact('naglowek ' + jwt).includes(jwt));
});

// --- hiding the target ------------------------------------------------------

test('registerTarget removes the host and the project identifier', () => {
  const ref = 'abcdefghijklmnop';
  secrets.registerTarget('postgresql://ro:x@db.' + ref + '.supabase.co:5432/postgres');
  const out = secrets.redact('getaddrinfo ENOTFOUND db.' + ref + '.supabase.co, projekt ' + ref);
  assert.ok(!out.includes(ref), 'the project ref also identifies the target: ' + out);
});

test('registerTarget extracts the ref from the pool username', () => {
  const ref = 'qrstuvwxyz012345';
  secrets.registerTarget('postgresql://supadrift_ro.' + ref + ':x@aws-0-eu.pooler.supabase.com:5432/postgres');
  assert.ok(!secrets.redact('uzytkownik supadrift_ro.' + ref).includes(ref));
});

test('the target fingerprint is short, stable, and irreversible', () => {
  const a = secrets.fingerprint('postgresql://u:p@h/db');
  assert.equal(a, secrets.fingerprint('postgresql://u:p@h/db'));
  assert.notEqual(a, secrets.fingerprint('postgresql://u:p@inny/db'));
  assert.match(a, /^[0-9a-f]{8}$/);
});

test('describeTarget never returns the user or the password', () => {
  const d = secrets.describeTarget('postgresql://rola:' + PASSWORD + '@h.example.com:5432/postgres');
  assert.ok(!d.includes(PASSWORD));
  assert.ok(!d.includes('rola'));
  assert.equal(d, 'h.example.com:5432/postgres');
  assert.equal(secrets.describeTarget('nie-url'), '(nierozpoznany adres)');
});

// --- THERE WAS A GAP: a net under errors outside the promise chain ----------

test('the process has handlers for errors outside the promise chain', () => {
  const cli = fs.readFileSync(path.join(__dirname, '..', 'src', 'cli.js'), 'utf8');
  const mjs = fs.readFileSync(path.join(__dirname, '..', 'bin', 'supadrift.mjs'), 'utf8');
  // Without them Node prints a raw error object with a stack and bypasses redact().
  assert.match(cli, /process\.on\('uncaughtException'/);
  assert.match(cli, /process\.on\('unhandledRejection'/);
  assert.match(cli, /secrets\.redact/);
  assert.match(mjs, /await import\('\.\.\/src\/cli\.mjs'\)/);
  assert.match(mjs, /process\.exitCode = 2/);
});

test('the pg driver has a listener for an asynchronous connection error', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'db', 'pg.js'), 'utf8');
  assert.match(src, /client\.on\('error'/);
});

// --- configuration ----------------------------------------------------------

test('a JSON error in the config does not quote the file contents', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-sec-'));
  try {
    fs.writeFileSync(path.join(dir, 'supadrift.json'), '{ "allowManual": "' + PASSWORD + '" bledny }');
    const r = spawnSync(process.execPath, [BIN, '--migrations', dir], {
      encoding: 'utf8', cwd: dir, timeout: 30000,
      env: Object.assign({}, process.env, { SUPADRIFT_DB_URL: undefined }),
    });
    const out = (r.stdout || '') + (r.stderr || '');
    assert.ok(!out.includes(PASSWORD), 'the V8 message can quote a fragment of the file: ' + out);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- TLS: verification stays on ---------------------------------------------
//
// The Supabase pool presents a certificate signed by its own CA, which is
// not in Node's store. The right answer is to POINT AT that CA, not to
// turn checking off — these tests make sure the easier wrong path did not
// become the default.

const { sslFor } = require('../src/db/pg');

const ADDRESS = 'postgresql://u:p@h:5432/postgres';

function withCa(text) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-ca-'));
  const file = path.join(dir, 'ca.crt');
  fs.writeFileSync(file, text);
  return { dir, file };
}

function withoutSslEnv(fn) {
  const before = {
    ca: process.env.SUPADRIFT_SSL_CA,
    nv: process.env.SUPADRIFT_SSL_NO_VERIFY,
  };
  delete process.env.SUPADRIFT_SSL_CA;
  delete process.env.SUPADRIFT_SSL_NO_VERIFY;
  try { return fn(); } finally {
    if (before.ca === undefined) delete process.env.SUPADRIFT_SSL_CA;
    else process.env.SUPADRIFT_SSL_CA = before.ca;
    if (before.nv === undefined) delete process.env.SUPADRIFT_SSL_NO_VERIFY;
    else process.env.SUPADRIFT_SSL_NO_VERIFY = before.nv;
  }
}

test('by default the server certificate IS verified', () => {
  withoutSslEnv(() => {
    assert.deepEqual(sslFor(ADDRESS), { rejectUnauthorized: true });
  });
});

test('SUPADRIFT_SSL_CA loads the CA and does NOT weaken verification', () => {
  const { dir, file } = withCa('-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n');
  try {
    withoutSslEnv(() => {
      process.env.SUPADRIFT_SSL_CA = file;
      const o = sslFor(ADDRESS);
      assert.equal(o.rejectUnauthorized, true, 'pointing at a CA must not turn checking off');
      assert.match(o.ca, /BEGIN CERTIFICATE/);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a missing CA file fails loudly, instead of silently falling back to defaults', () => {
  withoutSslEnv(() => {
    process.env.SUPADRIFT_SSL_CA = path.join(os.tmpdir(), 'nie-ma-' + Date.now() + '.crt');
    assert.throws(() => sslFor(ADDRESS), (e) => e.supadriftExit === 2 && e.supadriftFatal === true);
  });
});

test('a file that is not PEM also fails loudly', () => {
  const { dir, file } = withCa('to nie jest certyfikat');
  try {
    withoutSslEnv(() => {
      process.env.SUPADRIFT_SSL_CA = file;
      const beforeLang = process.env.LANG;
      process.env.LANG = 'pl_PL.UTF-8';
      try {
        assert.throws(() => sslFor(ADDRESS), /does not look like a PEM certificate/);
        assert.throws(() => sslFor(ADDRESS, 'pl'), /nie wygląda na certyfikat PEM/);
      } finally {
        if (beforeLang === undefined) delete process.env.LANG;
        else process.env.LANG = beforeLang;
      }
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('turning verification off requires an explicit variable and is not in argv', () => {
  withoutSslEnv(() => {
    process.env.SUPADRIFT_SSL_NO_VERIFY = '1';
    assert.deepEqual(sslFor(ADDRESS), { rejectUnauthorized: false });
  });
  const src = fs.readFileSync(BIN, 'utf8');
  assert.ok(!/--ssl-no-verify|--insecure/.test(src),
    'turning TLS off must not be exposed as a command-line switch');
});

test('settings from .env reach the driver, but do not override the environment', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-set-'));
  try {
    fs.writeFileSync(path.join(dir, '.env'),
      'SUPADRIFT_DB_URL=postgresql://u:p@h/db\nSUPADRIFT_SSL_CA=/z/pliku.crt\n');
    withoutSslEnv(() => {
      const a = secrets.applyDotenvSettings({ envFile: path.join(dir, '.env') });
      assert.ok(a.includes('SUPADRIFT_SSL_CA'), 'an entry from .env must reach the environment');
      assert.equal(process.env.SUPADRIFT_SSL_CA, '/z/pliku.crt');

      process.env.SUPADRIFT_SSL_CA = '/ze/srodowiska.crt';
      secrets.applyDotenvSettings({ envFile: path.join(dir, '.env') });
      assert.equal(process.env.SUPADRIFT_SSL_CA, '/ze/srodowiska.crt',
        'an explicitly given value takes precedence over the file');
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
