'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const {
  toPosix, quotePath, findNestedMigrationDirs, resolveSqlMigrationsDir,
} = require('../src/migrations-dir');
const { auditRlsMigrations } = require('../src/rls-audit');

const BIN = path.join(__dirname, '..', 'bin', 'supadrift.mjs');

test('Windows separators normalize to POSIX and paths with spaces are quoted', () => {
  assert.deepStrictEqual(
    {
      posix: toPosix('C:\\Users\\Ann Example\\supabase\\migrations'),
      quoted: quotePath('C:\\Users\\Ann Example\\supabase\\migrations'),
      plain: quotePath('/tmp/supabase/migrations'),
    },
    {
      posix: 'C:/Users/Ann Example/supabase/migrations',
      quoted: '"C:/Users/Ann Example/supabase/migrations"',
      plain: '/tmp/supabase/migrations',
    }
  );
});

test('UTF-8 BOM and CRLF migrations are read as ordinary SQL', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-bom-'));
  const sql = '\uFEFFCREATE TABLE public.ok (id uuid PRIMARY KEY);\r\n'
    + 'ALTER TABLE public.ok ENABLE ROW LEVEL SECURITY;\r\n'
    + 'CREATE POLICY "ok_read" ON public.ok FOR SELECT TO authenticated USING (auth.uid() = id);\r\n';
  fs.writeFileSync(path.join(dir, '20260101000000_ok.sql'), sql, 'utf8');
  try {
    const audit = auditRlsMigrations(dir);
    assert.deepStrictEqual(audit.findings, []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('discovery skips test/fixtures and does not merge two migrations trees', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-discover-'));
  const real = path.join(root, 'apps', 'web', 'supabase', 'migrations');
  const skipped = path.join(root, 'test', 'supabase', 'migrations');
  fs.mkdirSync(real, { recursive: true });
  fs.mkdirSync(skipped, { recursive: true });
  fs.writeFileSync(path.join(real, '001.sql'), 'CREATE TABLE public.ok (id int);\n', 'utf8');
  fs.writeFileSync(path.join(skipped, '001.sql'), 'CREATE TABLE public.skipped (id int);\n', 'utf8');
  try {
    const found = findNestedMigrationDirs(root).map((p) => toPosix(p));
    assert.deepStrictEqual(found, [toPosix(real)]);
    const resolved = resolveSqlMigrationsDir(root);
    assert.deepStrictEqual(
      { dir: toPosix(resolved.dir), discovered: resolved.discovered },
      { dir: toPosix(real), discovered: true }
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('CLI --json --rls on multiple nested trees exits 2 with empty stdout', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-many-json-'));
  const a = path.join(root, 'pkg a', 'supabase', 'migrations');
  const b = path.join(root, 'pkg b', 'supabase', 'migrations');
  fs.mkdirSync(a, { recursive: true });
  fs.mkdirSync(b, { recursive: true });
  fs.writeFileSync(path.join(a, '001.sql'), 'CREATE TABLE public.a (id int);\n', 'utf8');
  fs.writeFileSync(path.join(b, '001.sql'), 'CREATE TABLE public.b (id int);\n', 'utf8');
  try {
    const r = spawnSync(process.execPath, [BIN, '--rls', '--migrations', root, '--json'], {
      encoding: 'utf8',
      timeout: 30000,
    });
    assert.deepStrictEqual({ status: r.status, stdout: r.stdout || '' }, { status: 2, stdout: '' });
    assert.match(r.stderr || '', /"[^"]*pkg a\/supabase\/migrations"/);
    assert.match(r.stderr || '', /"[^"]*pkg b\/supabase\/migrations"/);
    assert.equal(/^[\x00-\x7F]*$/.test(r.stderr || ''), true);

    const sarif = spawnSync(process.execPath, [BIN, '--rls', '--migrations', root, '--format', 'sarif'], {
      encoding: 'utf8',
      timeout: 30000,
    });
    assert.deepStrictEqual({ status: sarif.status, stdout: sarif.stdout || '' }, { status: 2, stdout: '' });
    assert.equal(/^[\x00-\x7F]*$/.test(sarif.stderr || ''), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('drift mode does not auto-discover a nested migrations tree', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-drift-root-'));
  const nested = path.join(root, 'apps', 'web', 'supabase', 'migrations');
  fs.mkdirSync(nested, { recursive: true });
  fs.writeFileSync(path.join(nested, '001.sql'), 'CREATE TABLE public.ok (id int);\n', 'utf8');
  try {
    const r = spawnSync(process.execPath, [BIN, '--migrations', root], {
      encoding: 'utf8',
      timeout: 30000,
      env: Object.assign({}, process.env, {
        SUPADRIFT_DB_URL: undefined,
        LANG: 'C',
        LC_ALL: 'C',
      }),
    });
    assert.deepStrictEqual({ status: r.status }, { status: 2 });
    assert.match(r.stderr || '', /no \.sql file/i);
    assert.doesNotMatch(r.stderr || '', /using migrations directory/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
