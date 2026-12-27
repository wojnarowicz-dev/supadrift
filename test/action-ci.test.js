'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { extractActionRunScript } = require('./helpers/action-script');

const ROOT = path.join(__dirname, '..');
const ACTION = path.join(ROOT, 'action.yml');
const BIN = path.join(ROOT, 'bin', 'supadrift.js');

function readAction() {
  return fs.readFileSync(ACTION, 'utf8').replace(/\r\n/g, '\n');
}

function extractRunBlocks(yml) {
  const blocks = [];
  const lines = yml.split(/\n/);
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s+run: \|/.test(lines[i])) continue;
    const indent = lines[i].match(/^(\s*)/)[1].length + 2;
    const body = [];
    for (let j = i + 1; j < lines.length; j++) {
      const line = lines[j];
      if (line.trim() === '') {
        body.push('');
        continue;
      }
      const lineIndent = line.match(/^(\s*)/)[1].length;
      if (lineIndent < indent) break;
      body.push(line.slice(indent));
    }
    blocks.push(body.join('\n'));
  }
  return blocks;
}

test('action.yml never interpolates github.action_path or inputs inside run scripts', () => {
  const yml = readAction();
  const blocks = extractRunBlocks(yml);
  assert.ok(blocks.length >= 2, 'install and run scripts must exist');
  for (const block of blocks) {
    assert.doesNotMatch(block, /\$\{\{\s*github\.action_path\s*\}\}/);
    assert.doesNotMatch(block, /\$\{\{\s*inputs\./);
    assert.doesNotMatch(block, /\$\{\{\s*steps\./);
    if (block.includes('supadrift.js') || block.includes('npm ci')) {
      assert.match(block, /\$GITHUB_ACTION_PATH/);
    }
  }
  assert.match(yml, /GITHUB_ACTION_PATH:\s*\$\{\{\s*github\.action_path\s*\}\}/);
});

test('action.yml skips npm ci in offline rls mode and installs only for live drift', () => {
  const yml = readAction();
  assert.match(yml, /INPUT_MODE/);
  const install = extractRunBlocks(yml)[0];
  assert.match(install, /INPUT_MODE/);
  assert.match(install, /npm ci/);
  assert.match(install, /rls/);
});

test('action.yml does not dump raw SARIF JSON to stdout', () => {
  const yml = readAction();
  const run = extractRunBlocks(yml).find((b) => b.includes('findings_count'));
  assert.ok(run, 'run step script missing');
  assert.match(run, /INPUT_FORMAT.*=.*"sarif"/);
  assert.match(run, /github-format\.js/);
  assert.doesNotMatch(run, /if \[ "\$INPUT_FORMAT" = "sarif" \]; then\n\s+cat "\$OUT_FILE"/);
});

test('action.yml exposes annotations and SHA-pinned upload-sarif inputs', () => {
  const yml = readAction();
  assert.match(yml, /^\s+annotations:/m);
  assert.match(yml, /default:\s*'true'/);
  assert.match(yml, /^\s+upload-sarif:/m);
  assert.match(
    yml,
    /github\/codeql-action\/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c/
  );
  assert.match(yml, /# v4\.39\.7/);
  assert.match(yml, /always\(\)\s*&&\s*inputs\.upload-sarif\s*==\s*'true'/);
  assert.match(yml, /steps\.sarif-present\.outputs\.exists\s*==\s*'true'/);
  assert.match(yml, /\[ -f "\$SARIF_PATH" \]/);
});

function runFailingAction(opts) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-action-fail-'));
  const outputFile = path.join(work, 'github-output.txt');
  const summaryFile = path.join(work, 'step-summary.md');
  fs.writeFileSync(outputFile, '', 'utf8');
  fs.writeFileSync(summaryFile, '', 'utf8');
  const sarifFile = path.join(work, 'supadrift.sarif');
  if (opts.staleSarif) {
    fs.writeFileSync(sarifFile, JSON.stringify({
      version: '2.1.0',
      runs: [{ results: [] }],
    }, null, 2), 'utf8');
  }
  const env = Object.assign({}, process.env, {
    INPUT_PATH: opts.migrationsDir,
    INPUT_MODE: opts.mode || 'rls',
    INPUT_FORMAT: 'sarif',
    INPUT_SARIF_FILE: sarifFile,
    INPUT_FAIL_ON_FINDINGS: 'true',
    INPUT_SCHEMAS: 'public',
    INPUT_ANNOTATIONS: 'true',
    GITHUB_ACTION_PATH: ROOT,
    GITHUB_OUTPUT: outputFile,
    GITHUB_STEP_SUMMARY: summaryFile,
    RUNNER_TEMP: work,
    LANG: 'C',
    LC_ALL: 'C',
  }, opts.env || {});
  if (opts.clearDbUrl) {
    delete env.SUPADRIFT_DB_URL;
    delete env.SUPABASE_DB_URL;
    delete env.DATABASE_URL;
  }
  const r = spawnSync('bash', ['-c', extractActionRunScript()], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: work,
    env,
  });
  return { result: r, work, summaryFile, sarifFile };
}

function assertCouldNotCheck(run) {
  const summary = fs.readFileSync(run.summaryFile, 'utf8');
  const combined = (run.result.stdout || '') + summary;
  assert.equal(run.result.status, 2, 'stderr: ' + run.result.stderr + '\nstdout: ' + run.result.stdout);
  assert.doesNotMatch(run.result.stdout, /0 findings \(clean pass\)/);
  assert.doesNotMatch(summary, /Clean pass: 0 findings/);
  assert.match(combined, /could not complete the check/i);
  assert.match(combined, /exit code 2/i);
  assert.match(run.result.stdout, /^::error::/m);
}

test('action format json on exit 2 keeps stdout JSON.parse-able', () => {
  const workHint = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-json-exit2-'));
  const run = runFailingAction({
    migrationsDir: path.join(workHint, 'missing-migrations'),
    env: { INPUT_FORMAT: 'json' },
  });
  try {
    assert.equal(run.result.status, 2, 'stderr: ' + run.result.stderr + '\nstdout: ' + run.result.stdout);
    const parsed = JSON.parse(run.result.stdout);
    assert.equal(typeof parsed, 'object');
    assert.ok(parsed.error, 'exit 2 JSON must include the error; stdout: ' + run.result.stdout);
    assert.doesNotMatch(run.result.stdout, /could not check/i);
    assert.doesNotMatch(run.result.stdout, /^::error::/m);
    const summary = fs.readFileSync(run.summaryFile, 'utf8');
    assert.match(summary, /could not complete the check/i);
  } finally {
    fs.rmSync(run.work, { recursive: true, force: true });
    fs.rmSync(workHint, { recursive: true, force: true });
  }
});

test('action run does not write a clean summary when the migrations directory is missing', () => {
  const workHint = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-missing-path-'));
  const run = runFailingAction({
    migrationsDir: path.join(workHint, 'missing-migrations'),
  });
  try {
    assertCouldNotCheck(run);
  } finally {
    fs.rmSync(run.work, { recursive: true, force: true });
    fs.rmSync(workHint, { recursive: true, force: true });
  }
});

test('action run ignores a stale SARIF file when the audit cannot check', () => {
  const workHint = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-stale-sarif-'));
  const run = runFailingAction({
    migrationsDir: path.join(workHint, 'missing-migrations'),
    staleSarif: true,
  });
  try {
    assertCouldNotCheck(run);
    assert.equal(fs.existsSync(run.sarifFile), false, 'stale SARIF must be removed before a failed run can be summarized');
  } finally {
    fs.rmSync(run.work, { recursive: true, force: true });
    fs.rmSync(workHint, { recursive: true, force: true });
  }
});

test('action run does not write a clean summary in drift mode without a database URL', () => {
  const migrations = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-drift-nodb-'));
  fs.writeFileSync(path.join(migrations, '20260101000000_ok.sql'), 'CREATE TABLE public.t (id int);\n', 'utf8');
  const run = runFailingAction({
    migrationsDir: migrations,
    mode: 'drift',
    staleSarif: true,
    clearDbUrl: true,
  });
  try {
    assertCouldNotCheck(run);
  } finally {
    fs.rmSync(run.work, { recursive: true, force: true });
    fs.rmSync(migrations, { recursive: true, force: true });
  }
});

test('offline rls mode runs without the pg package', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-no-pg-'));
  fs.writeFileSync(
    path.join(dir, '20260101000000_open.sql'),
    'CREATE TABLE public.unprotected (id int primary key);\n',
    'utf8'
  );
  const r = spawnSync(process.execPath, [BIN, '--rls', '--migrations', dir], {
    encoding: 'utf8',
    timeout: 15000,
    env: Object.assign({}, process.env, {
      NODE_PATH: '',
      LANG: 'C',
      LC_ALL: 'C',
    }),
  });
  try {
    assert.equal(r.status, 1, 'stderr: ' + r.stderr);
    assert.doesNotMatch((r.stderr || '') + (r.stdout || ''), /Cannot find module 'pg'/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('action run writes a Markdown summary and a human stdout report instead of SARIF JSON', () => {
  const migrations = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-action-summary-mig-'));
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-action-summary-'));
  fs.writeFileSync(
    path.join(migrations, '20260101000000_open.sql'),
    'CREATE TABLE public.unprotected (id int primary key);\n',
    'utf8'
  );
  const outputFile = path.join(work, 'github-output.txt');
  const summaryFile = path.join(work, 'step-summary.md');
  fs.writeFileSync(outputFile, '', 'utf8');
  fs.writeFileSync(summaryFile, '', 'utf8');
  const sarifFile = path.join(work, 'supadrift.sarif');
  const script = extractActionRunScript();
  const r = spawnSync('bash', ['-c', script], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: work,
    env: Object.assign({}, process.env, {
      INPUT_PATH: migrations,
      INPUT_MODE: 'rls',
      INPUT_FORMAT: 'sarif',
      INPUT_SARIF_FILE: sarifFile,
      INPUT_FAIL_ON_FINDINGS: 'false',
      INPUT_SCHEMAS: 'public',
      INPUT_ANNOTATIONS: 'true',
      INPUT_UPLOAD_SARIF: 'false',
      GITHUB_ACTION_PATH: ROOT,
      GITHUB_OUTPUT: outputFile,
      GITHUB_STEP_SUMMARY: summaryFile,
      RUNNER_TEMP: work,
      LANG: 'C',
      LC_ALL: 'C',
    }),
  });
  try {
    assert.equal(r.status, 0, 'stderr: ' + r.stderr + '\nstdout: ' + r.stdout);
    assert.doesNotMatch(r.stdout, /"\$schema"\s*:\s*"https:\/\/raw.githubusercontent.com\/oasis-tcs\/sarif-spec/);
    assert.doesNotMatch(r.stdout, /"version": "2.1.0"/);
    assert.match(r.stdout, /finding/i);
    assert.match(r.stdout, /^::error /m);
    const summary = fs.readFileSync(summaryFile, 'utf8');
    assert.match(summary, /\| Rule \| Severity \| Location \| Message \|/);
    assert.match(summary, /supadrift\/rls-not-enabled/);
    assert.ok(fs.existsSync(sarifFile));
    const doc = JSON.parse(fs.readFileSync(sarifFile, 'utf8'));
    assert.equal(doc.version, '2.1.0');
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
    fs.rmSync(migrations, { recursive: true, force: true });
  }
});

function runFormattedAction(opts) {
  const migrations = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-action-fmt-mig-'));
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-action-fmt-'));
  fs.writeFileSync(
    path.join(migrations, '20260101000000_open.sql'),
    'CREATE TABLE public.unprotected (id int primary key);\n',
    'utf8'
  );
  const outputFile = path.join(work, 'github-output.txt');
  const summaryFile = path.join(work, 'step-summary.md');
  fs.writeFileSync(outputFile, '', 'utf8');
  fs.writeFileSync(summaryFile, '', 'utf8');
  const sarifFile = opts.sarifFile === '' ? '' : path.join(work, 'supadrift.sarif');
  const r = spawnSync('bash', ['-c', extractActionRunScript()], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: work,
    env: Object.assign({}, process.env, {
      INPUT_PATH: migrations,
      INPUT_MODE: 'rls',
      INPUT_FORMAT: opts.format,
      INPUT_SARIF_FILE: sarifFile,
      INPUT_FAIL_ON_FINDINGS: 'false',
      INPUT_SCHEMAS: 'public',
      INPUT_ANNOTATIONS: 'true',
      INPUT_UPLOAD_SARIF: opts.uploadSarif || 'false',
      GITHUB_ACTION_PATH: ROOT,
      GITHUB_OUTPUT: outputFile,
      GITHUB_STEP_SUMMARY: summaryFile,
      RUNNER_TEMP: work,
      LANG: 'C',
      LC_ALL: 'C',
    }),
  });
  return { result: r, work, migrations, outputFile, sarifFile };
}

test('action format json and JSON print stdout that JSON.parse accepts', () => {
  for (const format of ['json', 'JSON']) {
    const run = runFormattedAction({ format });
    try {
      assert.equal(run.result.status, 0, 'stderr: ' + run.result.stderr + '\nstdout: ' + run.result.stdout);
      const parsed = JSON.parse(run.result.stdout);
      assert.equal(typeof parsed, 'object');
      assert.doesNotMatch(run.result.stdout, /^::(error|warning|notice)/m);
    } finally {
      fs.rmSync(run.work, { recursive: true, force: true });
      fs.rmSync(run.migrations, { recursive: true, force: true });
    }
  }
});

test('action format GITHUB prints one set of annotations, not two', () => {
  const run = runFormattedAction({ format: 'GITHUB' });
  try {
    assert.equal(run.result.status, 0, 'stderr: ' + run.result.stderr + '\nstdout: ' + run.result.stdout);
    const annotations = run.result.stdout.split('\n').filter((line) => /^::(error|warning|notice)/.test(line));
    assert.ok(annotations.length > 0, 'expected annotations; stdout: ' + run.result.stdout);
    const unique = new Set(annotations);
    assert.equal(annotations.length, unique.size, 'duplicate annotations: ' + run.result.stdout);
    const errorLines = annotations.filter((line) => line.startsWith('::error '));
    assert.equal(errorLines.length, 1, 'expected one rls-not-enabled annotation; stdout: ' + run.result.stdout);
  } finally {
    fs.rmSync(run.work, { recursive: true, force: true });
    fs.rmSync(run.migrations, { recursive: true, force: true });
  }
});

test('action with empty sarif-file leaves the output empty and removes the temp SARIF', () => {
  const run = runFormattedAction({ format: 'sarif', sarifFile: '' });
  try {
    assert.equal(run.result.status, 0, 'stderr: ' + run.result.stderr + '\nstdout: ' + run.result.stdout);
    const output = fs.readFileSync(run.outputFile, 'utf8');
    assert.match(output, /findings_count=[1-9]/);
    assert.match(output, /^sarif_file=$/m);
    const leftovers = fs.readdirSync(run.work).filter((name) => /sarif/i.test(name));
    assert.deepEqual(leftovers, [], 'temp SARIF must be removed when sarif-file is empty: ' + leftovers.join(', '));
  } finally {
    fs.rmSync(run.work, { recursive: true, force: true });
    fs.rmSync(run.migrations, { recursive: true, force: true });
  }
});

test('action run writes a clean pass summary when there are 0 findings', () => {
  const migrations = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-action-clean-mig-'));
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-action-clean-'));
  fs.writeFileSync(
    path.join(migrations, '20260101000000_safe.sql'),
    [
      'CREATE TABLE public.profiles (id uuid PRIMARY KEY);',
      'ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "profiles_read" ON public.profiles FOR SELECT TO authenticated USING (auth.uid() = id);',
    ].join('\n'),
    'utf8'
  );
  const outputFile = path.join(work, 'github-output.txt');
  const summaryFile = path.join(work, 'step-summary.md');
  fs.writeFileSync(outputFile, '', 'utf8');
  fs.writeFileSync(summaryFile, '', 'utf8');
  const script = extractActionRunScript();
  const r = spawnSync('bash', ['-c', script], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: work,
    env: Object.assign({}, process.env, {
      INPUT_PATH: migrations,
      INPUT_MODE: 'rls',
      INPUT_FORMAT: 'sarif',
      INPUT_SARIF_FILE: path.join(work, 'supadrift.sarif'),
      INPUT_FAIL_ON_FINDINGS: 'true',
      INPUT_SCHEMAS: 'public',
      INPUT_ANNOTATIONS: 'true',
      GITHUB_ACTION_PATH: ROOT,
      GITHUB_OUTPUT: outputFile,
      GITHUB_STEP_SUMMARY: summaryFile,
      RUNNER_TEMP: work,
      LANG: 'C',
      LC_ALL: 'C',
    }),
  });
  try {
    assert.equal(r.status, 0, 'stderr: ' + r.stderr + '\nstdout: ' + r.stdout);
    const summary = fs.readFileSync(summaryFile, 'utf8');
    assert.match(summary, /0 findings|clean|pass/i);
    assert.doesNotMatch(r.stdout, /"version": "2.1.0"/);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
    fs.rmSync(migrations, { recursive: true, force: true });
  }
});
