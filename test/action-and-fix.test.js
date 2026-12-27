'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'supadrift.js');
const ACTION = path.join(ROOT, 'action.yml');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function extractActionRunScript() {
  const yml = fs.readFileSync(ACTION, 'utf8').replace(/\r\n/g, '\n');
  const marker = 'id: run';
  const idx = yml.indexOf(marker);
  assert.ok(idx !== -1, 'action.yml must contain the run step');
  const runIdx = yml.indexOf('run: |', idx);
  assert.ok(runIdx !== -1, 'action.yml run step must contain a bash script');
  const lines = yml.slice(runIdx + 'run: |'.length).split(/\n/);
  const body = [];
  for (const line of lines) {
    if (line.startsWith('    - ')) break;
    if (line.startsWith('  ') && !line.startsWith('        ') && line.trim() !== '') break;
    body.push(line.startsWith('        ') ? line.slice(8) : line);
  }
  return body.join('\n')
    .replace(/\$\{\{\s*github\.action_path\s*\}\}/g, ROOT)
    .replace(/\$GITHUB_ACTION_PATH/g, ROOT);
}

function writeFakeSupabase(dir) {
  const impl = path.join(dir, 'fake-supabase.js');
  fs.writeFileSync(impl, `'use strict';
const fs = require('fs');
const args = process.argv.slice(2);
if (args.includes('--version')) {
  process.stdout.write('2.0.0\\n');
  process.exit(0);
}
const fileFlag = args.indexOf('-f');
const sql = fileFlag === -1 ? '' : fs.readFileSync(args[fileFlag + 1], 'utf8');
let rows = [];
if (sql.includes('pg_event_trigger')) rows = [];
else if (sql.includes('pg_trigger')) rows = [];
else if (sql.includes('pg_default_acl')) {
  rows = [{ schema: '', owner: 'postgres', objtype: 'r', acl: [], server_version: '150000' }];
} else if (sql.includes('pg_policy')) rows = [];
else if (sql.includes('attacl')) rows = [];
else if (sql.includes('relrowsecurity')) rows = [];
else if (sql.includes('pg_proc')) rows = [];
process.stdout.write(JSON.stringify(rows) + '\\n');
`, 'utf8');

  if (process.platform === 'win32') {
    const cmd = path.join(dir, 'fake-supabase.cmd');
    fs.writeFileSync(cmd, '@echo off\r\n"' + process.execPath + '" "' + impl + '" %*\r\n', 'utf8');
    return cmd;
  }
  const bin = path.join(dir, 'fake-supabase');
  fs.writeFileSync(bin, '#!/usr/bin/env node\n' + fs.readFileSync(impl, 'utf8'), 'utf8');
  fs.chmodSync(bin, 0o755);
  return bin;
}

function runAction(opts) {
  const work = makeTempDir('supadrift-action-');
  const outputFile = path.join(work, 'github-output.txt');
  fs.writeFileSync(outputFile, '', 'utf8');
  const sarifFile = opts.sarifFile === '' ? '' : path.join(work, 'supadrift.sarif');
  const script = extractActionRunScript();
  const env = Object.assign({}, process.env, {
    INPUT_PATH: opts.migrationsDir,
    INPUT_MODE: opts.mode,
    INPUT_FORMAT: opts.format || 'sarif',
    INPUT_SARIF_FILE: sarifFile,
    INPUT_FAIL_ON_FINDINGS: opts.failOnFindings,
    INPUT_SCHEMAS: 'public',
    INPUT_ANNOTATIONS: 'true',
    INPUT_UPLOAD_SARIF: 'false',
    GITHUB_ACTION_PATH: ROOT,
    GITHUB_OUTPUT: outputFile,
    RUNNER_TEMP: work,
    LANG: 'C',
    LC_ALL: 'C',
  }, opts.env || {});
  const r = spawnSync('bash', ['-c', script], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: work,
    env,
  });
  const output = fs.readFileSync(outputFile, 'utf8');
  return { result: r, work, sarifFile, output };
}

test('GitHub Action fail-on-findings fails the job in rls mode when findings exist', () => {
  const migrations = makeTempDir('supadrift-action-rls-');
  fs.writeFileSync(path.join(migrations, '20260101000000_open.sql'),
    'CREATE TABLE public.unprotected (id int primary key);\n', 'utf8');

  const failing = runAction({
    migrationsDir: migrations,
    mode: 'rls',
    failOnFindings: 'true',
  });
  try {
    assert.notEqual(failing.result.status, 0, 'stderr: ' + failing.result.stderr + '\nstdout: ' + failing.result.stdout);
    assert.match(failing.output, /findings_count=[1-9]/);
  } finally {
    fs.rmSync(failing.work, { recursive: true, force: true });
  }

  const allowed = runAction({
    migrationsDir: migrations,
    mode: 'rls',
    failOnFindings: 'false',
  });
  try {
    assert.equal(allowed.result.status, 0, 'stderr: ' + allowed.result.stderr + '\nstdout: ' + allowed.result.stdout);
  } finally {
    fs.rmSync(allowed.work, { recursive: true, force: true });
    fs.rmSync(migrations, { recursive: true, force: true });
  }
});

function extractActionDecisionScript() {
  const script = extractActionRunScript();
  const idx = script.indexOf('if [ "$INPUT_FAIL_ON_FINDINGS" = "true" ]');
  assert.ok(idx !== -1, 'action.yml must keep the fail-on-findings decision');
  return script.slice(idx);
}

test('GitHub Action fail-on-findings fails the job in drift mode when findings exist', () => {
  const project = makeTempDir('supadrift-action-drift-');
  const migrations = path.join(project, 'migrations');
  fs.mkdirSync(migrations);
  fs.writeFileSync(path.join(migrations, '20260101000000_fn.sql'),
    'CREATE FUNCTION public.only_in_migrations() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;\n',
    'utf8');
  const fake = writeFakeSupabase(project);
  const sarifFile = path.join(project, 'drift.sarif');
  const drift = spawnSync(process.execPath, [
    BIN, '--via-cli', '--workdir', project, '--migrations', migrations,
    '--format', 'sarif', '--sarif', sarifFile, '--sarif-base', project, '--no-fix',
  ], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: project,
    env: Object.assign({}, process.env, {
      SUPADRIFT_SUPABASE_BIN: fake,
      SUPADRIFT_DB_URL: undefined,
      LANG: 'C',
      LC_ALL: 'C',
    }),
  });

  try {
    assert.equal(drift.status, 0, 'drift --format sarif keeps exit 0; stderr: ' + drift.stderr);
    const doc = JSON.parse(fs.readFileSync(sarifFile, 'utf8'));
    const findingsCount = doc.runs[0].results.length;
    assert.ok(findingsCount > 0, 'drift fixture must produce findings');

    const decision = extractActionDecisionScript();
    const failing = spawnSync('bash', ['-c', decision], {
      encoding: 'utf8',
      timeout: 10000,
      env: Object.assign({}, process.env, {
        EXIT_CODE: '0',
        FINDINGS_COUNT: String(findingsCount),
        INPUT_FAIL_ON_FINDINGS: 'true',
      }),
    });
    assert.equal(failing.status, 1, 'fail-on-findings must fail drift mode when findings exist; stderr: ' + failing.stderr);

    const allowed = spawnSync('bash', ['-c', decision], {
      encoding: 'utf8',
      timeout: 10000,
      env: Object.assign({}, process.env, {
        EXIT_CODE: '0',
        FINDINGS_COUNT: String(findingsCount),
        INPUT_FAIL_ON_FINDINGS: 'false',
      }),
    });
    assert.equal(allowed.status, 0, 'fail-on-findings false must keep a successful drift run green');
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('GitHub Action fail-on-findings still fails drift mode when sarif-file is empty', () => {
  const project = makeTempDir('supadrift-action-empty-sarif-');
  const migrations = path.join(project, 'migrations');
  fs.mkdirSync(migrations);
  fs.writeFileSync(path.join(migrations, '20260101000000_fn.sql'),
    'CREATE FUNCTION public.only_in_migrations() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;\n',
    'utf8');
  const fake = writeFakeSupabase(project);
  const work = makeTempDir('supadrift-action-empty-run-');
  const outputFile = path.join(work, 'github-output.txt');
  fs.writeFileSync(outputFile, '', 'utf8');

  // The composite action talks to the database directly. Inject --via-cli so
  // this offline test can drive drift mode through the same SARIF counting path.
  const script = extractActionRunScript().replace(
    'node "' + ROOT + '/bin/supadrift.js" "${ARGS[@]}"',
    'node "' + ROOT + '/bin/supadrift.js" --via-cli --workdir "' + project + '" "${ARGS[@]}"'
  );

  try {
    assert.match(script, /--via-cli/);
    const r = spawnSync('bash', ['-c', script], {
      encoding: 'utf8',
      timeout: 30000,
      cwd: project,
      env: Object.assign({}, process.env, {
        INPUT_PATH: migrations,
        INPUT_MODE: 'drift',
        INPUT_FORMAT: 'sarif',
        INPUT_SARIF_FILE: '',
        INPUT_FAIL_ON_FINDINGS: 'true',
        INPUT_SCHEMAS: 'public',
        INPUT_ANNOTATIONS: 'false',
        GITHUB_ACTION_PATH: ROOT,
        GITHUB_OUTPUT: outputFile,
        RUNNER_TEMP: work,
        SUPADRIFT_SUPABASE_BIN: fake,
        SUPADRIFT_DB_URL: undefined,
        LANG: 'C',
        LC_ALL: 'C',
      }),
    });
    const output = fs.readFileSync(outputFile, 'utf8');
    assert.notEqual(r.status, 0, 'stderr: ' + r.stderr + '\nstdout: ' + r.stdout);
    assert.match(output, /findings_count=[1-9]/, 'empty sarif-file must still count drift findings; output: ' + output);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('CLI --rls --format sarif still exits 1 when findings exist', () => {
  const dir = makeTempDir('supadrift-rls-exit-');
  fs.writeFileSync(path.join(dir, '20260101000000_open.sql'),
    'CREATE TABLE public.unprotected (id int primary key);\n', 'utf8');
  const r = spawnSync(process.execPath, [BIN, '--rls', '--migrations', dir, '--format', 'sarif'], {
    encoding: 'utf8',
    timeout: 15000,
  });
  assert.equal(r.status, 1, 'stderr: ' + r.stderr);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('CLI drift --format github --sarif exits 0 when findings exist', () => {
  const project = makeTempDir('supadrift-github-sarif-exit-');
  const migrations = path.join(project, 'migrations');
  fs.mkdirSync(migrations);
  fs.writeFileSync(path.join(migrations, '20260101000000_fn.sql'),
    'CREATE FUNCTION public.only_in_migrations() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;\n',
    'utf8');
  const fake = writeFakeSupabase(project);
  const sarifFile = path.join(project, 'drift.sarif');
  const r = spawnSync(process.execPath, [
    BIN, '--via-cli', '--workdir', project, '--migrations', migrations,
    '--format', 'github', '--sarif', sarifFile, '--sarif-base', project, '--no-fix',
  ], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: project,
    env: Object.assign({}, process.env, {
      SUPADRIFT_SUPABASE_BIN: fake,
      SUPADRIFT_DB_URL: undefined,
      LANG: 'C',
      LC_ALL: 'C',
    }),
  });
  try {
    assert.equal(r.status, 0, 'drift --format github --sarif must keep the SARIF exit contract; stderr: ' + r.stderr);
    assert.match(r.stdout, /^::(error|warning|notice) /m);
    assert.equal(fs.existsSync(sarifFile), true);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('CLI drift --format github redacts secrets from annotations', () => {
  const project = makeTempDir('supadrift-github-redact-');
  const migrations = path.join(project, 'migrations');
  fs.mkdirSync(migrations);
  const secret = 'sb_secret_abcdef123456';
  fs.writeFileSync(path.join(migrations, '20260101000000_policy.sql'),
    [
      'CREATE TABLE public.notes (id uuid PRIMARY KEY, body text);',
      'ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "notes_read" ON public.notes FOR SELECT TO authenticated USING (body = \'' + secret + '\');',
    ].join('\n'),
    'utf8');
  const fakeImpl = path.join(project, 'fake-supabase-secret.js');
  fs.writeFileSync(fakeImpl, `'use strict';
const fs = require('fs');
const args = process.argv.slice(2);
if (args.includes('--version')) { process.stdout.write('2.0.0\\n'); process.exit(0); }
const fileFlag = args.indexOf('-f');
const sql = fileFlag === -1 ? '' : fs.readFileSync(args[fileFlag + 1], 'utf8');
let rows = [];
if (sql.includes('pg_event_trigger')) rows = [];
else if (sql.includes('pg_trigger')) rows = [];
else if (sql.includes('pg_default_acl')) rows = [{ schema: '', owner: 'postgres', objtype: 'r', acl: [], server_version: '150000' }];
else if (sql.includes('pg_policy')) rows = [{ schema: 'public', table_name: 'notes', name: 'notes_read', cmd: 'r', permissive: true, roles: ['authenticated'], using_expr: 'true', check_expr: null }];
else if (sql.includes('attacl')) rows = [];
else if (sql.includes('relrowsecurity')) rows = [{ schema: 'public', name: 'notes', rls: true, force_rls: false, kind: 'r', owner: 'postgres', acl: [], acl_is_default: true }];
else if (sql.includes('pg_proc')) rows = [];
process.stdout.write(JSON.stringify(rows) + '\\n');
`, 'utf8');
  let fake;
  if (process.platform === 'win32') {
    fake = path.join(project, 'fake-supabase-secret.cmd');
    fs.writeFileSync(fake, '@echo off\r\n"' + process.execPath + '" "' + fakeImpl + '" %*\r\n', 'utf8');
  } else {
    fake = path.join(project, 'fake-supabase-secret');
    fs.writeFileSync(fake, '#!/usr/bin/env node\n' + fs.readFileSync(fakeImpl, 'utf8'), 'utf8');
    fs.chmodSync(fake, 0o755);
  }
  const r = spawnSync(process.execPath, [
    BIN, '--via-cli', '--workdir', project, '--migrations', migrations,
    '--format', 'github', '--sarif-base', project, '--no-fix',
  ], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: project,
    env: Object.assign({}, process.env, {
      SUPADRIFT_SUPABASE_BIN: fake,
      SUPADRIFT_DB_URL: undefined,
      LANG: 'C',
      LC_ALL: 'C',
    }),
  });
  try {
    assert.match(r.stdout, /^::(error|warning|notice) /m, 'stdout: ' + r.stdout + '\nstderr: ' + r.stderr);
    assert.doesNotMatch(r.stdout, new RegExp(secret));
    assert.match(r.stdout, /USUNIETE|USUNIETY/);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('CLI drift --format sarif still writes the --fix migration file', () => {
  const project = makeTempDir('supadrift-fix-sarif-');
  const migrations = path.join(project, 'migrations');
  fs.mkdirSync(migrations);
  fs.writeFileSync(path.join(migrations, '20260101000000_fn.sql'),
    'CREATE FUNCTION public.only_in_migrations() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;\n',
    'utf8');
  const fake = writeFakeSupabase(project);
  const fixFile = path.join(project, 'repair.sql');

  const r = spawnSync(process.execPath, [
    BIN, '--via-cli', '--workdir', project, '--migrations', migrations,
    '--format', 'sarif', '--fix', fixFile, '--sarif-base', project,
  ], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: project,
    env: Object.assign({}, process.env, {
      SUPADRIFT_SUPABASE_BIN: fake,
      SUPADRIFT_DB_URL: undefined,
      LANG: 'C',
      LC_ALL: 'C',
    }),
  });

  try {
    assert.equal(r.status, 0, 'stderr: ' + r.stderr + '\nstdout: ' + r.stdout);
    const doc = JSON.parse(r.stdout);
    assert.equal(doc.version, '2.1.0');
    assert.ok(doc.runs[0].results.length > 0);
    assert.equal(fs.existsSync(fixFile), true, ' --fix must write the repair migration even with --format sarif');
    const fixSql = fs.readFileSync(fixFile, 'utf8');
    assert.ok(fixSql.length > 0);
    assert.match(fixSql, /only_in_migrations|GRANT|CREATE|DROP|REVOKE/i);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});
