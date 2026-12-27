'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const BIN = path.join(__dirname, '..', 'bin', 'supadrift.js');
const {
  escapeData,
  escapeProperty,
  formatGithubAnnotation,
  formatGithubOutput,
  humanSummary,
  markdownSummary,
  escapeCell,
  writeActionReport,
} = require('../src/github-format');

function makeTempMigrations(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-github-'));
  for (const [name, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), content, 'utf8');
  }
  return dir;
}

test('escapeData encodes percent, CR, and LF and leaves colon and comma', () => {
  assert.equal(escapeData('100% done'), '100%25 done');
  assert.equal(escapeData('a\rb'), 'a%0Db');
  assert.equal(escapeData('a\nb'), 'a%0Ab');
  assert.equal(escapeData('keep: comma, here'), 'keep: comma, here');
});

test('escapeProperty encodes percent, CR, LF, colon, and comma', () => {
  assert.equal(escapeProperty('a:b,c%d\re\nf'), 'a%3Ab%2Cc%25d%0De%0Af');
});

test('formatGithubAnnotation emits error and warning workflow commands', () => {
  const errorLine = formatGithubAnnotation({
    level: 'error',
    file: 'supabase/migrations/0001.sql',
    line: 4,
    ruleId: 'supadrift/rls-not-enabled',
    message: 'Table created without RLS.',
  });
  assert.equal(
    errorLine,
    '::error file=supabase/migrations/0001.sql,line=4::[supadrift/rls-not-enabled] Table created without RLS.'
  );

  const warningLine = formatGithubAnnotation({
    level: 'warning',
    file: 'notes.sql',
    line: 2,
    ruleId: 'supadrift/rls-no-policies',
    message: 'RLS enabled with zero policies.',
  });
  assert.equal(
    warningLine,
    '::warning file=notes.sql,line=2::[supadrift/rls-no-policies] RLS enabled with zero policies.'
  );
});

test('formatGithubAnnotation maps note to notice and escapes reserved characters', () => {
  const line = formatGithubAnnotation({
    level: 'note',
    file: 'dir/odd,name:file.sql',
    line: 1,
    ruleId: 'supadrift/function-grant-drift',
    message: '100% mismatch\nsecond line',
  });
  assert.equal(
    line,
    '::notice file=dir/odd%2Cname%3Afile.sql,line=1::[supadrift/function-grant-drift] 100%25 mismatch%0Asecond line'
  );
});

test('formatGithubOutput joins one command per finding', () => {
  const out = formatGithubOutput([
    { level: 'error', file: 'a.sql', line: 1, ruleId: 'supadrift/rls-not-enabled', message: 'open' },
    { level: 'warning', file: 'b.sql', line: 3, ruleId: 'supadrift/rls-no-policies', message: 'locked' },
  ]);
  assert.equal(
    out,
    '::error file=a.sql,line=1::[supadrift/rls-not-enabled] open\n'
    + '::warning file=b.sql,line=3::[supadrift/rls-no-policies] locked\n'
  );
});

test('humanSummary and markdownSummary describe findings and a clean pass', () => {
  const dirty = {
    runs: [{
      results: [{
        ruleId: 'supadrift/rls-not-enabled',
        level: 'error',
        message: { text: 'Table created without RLS.' },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: '0001.sql' },
            region: { startLine: 1 },
          },
        }],
      }],
    }],
  };
  const human = humanSummary(dirty);
  assert.match(human, /1 finding/);
  assert.match(human, /supadrift\/rls-not-enabled/);
  assert.doesNotMatch(human, /"\$schema"|\"version\": \"2.1.0\"/);

  const md = markdownSummary(dirty);
  assert.match(md, /\| Rule \| Severity \| Location \| Message \|/);
  assert.match(md, /supadrift\/rls-not-enabled/);
  assert.match(md, /0001\.sql:1/);
  assert.match(md, /Table created without RLS/);

  const clean = { runs: [{ results: [] }] };
  assert.match(humanSummary(clean), /0 findings|clean|pass/i);
  assert.match(markdownSummary(clean), /0 findings|clean|pass/i);
  assert.doesNotMatch(markdownSummary(clean), /\| Rule \| Severity \| Location \| Message \|/);
});

test('CLI --format github prints workflow commands and keeps the RLS exit code', () => {
  const dir = makeTempMigrations({
    '20260101000000_open.sql': 'CREATE TABLE public.unprotected (id int primary key);\n',
  });
  const r = spawnSync(process.execPath, [
    BIN, '--rls', '--migrations', dir, '--sarif-base', dir, '--format', 'github',
  ], { encoding: 'utf8', timeout: 15000 });

  try {
    assert.equal(r.status, 1, 'stderr: ' + r.stderr + '\nstdout: ' + r.stdout);
    assert.match(r.stdout, /^::error file=20260101000000_open\.sql,line=1::\[supadrift\/rls-not-enabled\] /m);
    assert.doesNotMatch(r.stdout, /"\$schema"/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI --format github escapes reserved characters in the message body', () => {
  const line = formatGithubAnnotation({
    level: 'error',
    file: 'x.sql',
    line: 1,
    ruleId: 'supadrift/rls-permissive-write',
    message: 'USING (true) is 100% open',
  });
  assert.match(line, /100%25 open/);
  assert.doesNotMatch(line, /100% open/);
});

test('writeActionReport does not treat a stale clean SARIF as success after exit 2', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-stale-report-'));
  const summaryFile = path.join(work, 'step-summary.md');
  const sarifPath = path.join(work, 'stale.sarif');
  fs.writeFileSync(summaryFile, '', 'utf8');
  fs.writeFileSync(sarifPath, JSON.stringify({ version: '2.1.0', runs: [{ results: [] }] }), 'utf8');
  const chunks = [];
  const original = process.stdout.write;
  process.stdout.write = (chunk) => {
    chunks.push(String(chunk));
    return true;
  };
  try {
    writeActionReport({
      sarifPath,
      format: 'sarif',
      annotations: 'true',
      stepSummary: summaryFile,
      exitCode: 2,
    });
  } finally {
    process.stdout.write = original;
  }
  const out = chunks.join('');
  const summary = fs.readFileSync(summaryFile, 'utf8');
  try {
    assert.doesNotMatch(out, /0 findings \(clean pass\)/);
    assert.doesNotMatch(summary, /Clean pass: 0 findings/);
    assert.match(out + summary, /could not complete the check/i);
    assert.match(out, /^::error::/m);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
});

test('writeActionReport keeps json stdout empty on exit 2 and still writes the step summary', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-json-exit2-report-'));
  const summaryFile = path.join(work, 'step-summary.md');
  fs.writeFileSync(summaryFile, '', 'utf8');
  const missing = path.join(work, 'missing.sarif');
  const stdout = [];
  const stderr = [];
  const originalOut = process.stdout.write;
  const originalErr = process.stderr.write;
  process.stdout.write = (chunk) => {
    stdout.push(String(chunk));
    return true;
  };
  process.stderr.write = (chunk) => {
    stderr.push(String(chunk));
    return true;
  };
  try {
    writeActionReport({
      sarifPath: missing,
      format: 'JSON',
      annotations: 'true',
      stepSummary: summaryFile,
      exitCode: 2,
    });
  } finally {
    process.stdout.write = originalOut;
    process.stderr.write = originalErr;
  }
  const out = stdout.join('');
  const err = stderr.join('');
  const summary = fs.readFileSync(summaryFile, 'utf8');
  try {
    assert.equal(out, '', 'json exit 2 must not append text to stdout; stdout: ' + out);
    assert.match(summary, /could not complete the check/i);
    assert.match(err, /could not complete the check/i);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
});

test('writeActionReport does not call a missing SARIF file a clean pass', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-missing-sarif-'));
  const summaryFile = path.join(work, 'step-summary.md');
  fs.writeFileSync(summaryFile, '', 'utf8');
  const missing = path.join(work, 'missing.sarif');
  const chunks = [];
  const original = process.stdout.write;
  process.stdout.write = (chunk) => {
    chunks.push(String(chunk));
    return true;
  };
  try {
    writeActionReport({
      sarifPath: missing,
      format: 'sarif',
      annotations: 'true',
      stepSummary: summaryFile,
    });
  } finally {
    process.stdout.write = original;
  }
  const out = chunks.join('');
  const summary = fs.readFileSync(summaryFile, 'utf8');
  try {
    assert.doesNotMatch(out, /0 findings \(clean pass\)/);
    assert.doesNotMatch(summary, /Clean pass: 0 findings/);
    assert.match(out + summary, /could not check|SARIF report missing|failed/i);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
});

test('escapeCell neutralizes HTML, backticks, and table pipes', () => {
  const escaped = escapeCell('notes|<script>`x`');
  assert.equal(escaped.includes('<'), false);
  assert.equal(escaped.includes('>'), false);
  assert.equal(escaped.includes('`'), false);
  assert.match(escaped, /\\\|/);
  assert.match(escaped, /&lt;script&gt;/);
});

function findingsDoc(count) {
  const results = [];
  for (let i = 1; i <= count; i++) {
    results.push({
      ruleId: 'supadrift/rls-not-enabled',
      level: 'error',
      message: { text: 'Finding ' + i },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: 'm' + i + '.sql' },
          region: { startLine: 1 },
        },
      }],
    });
  }
  return { runs: [{ results }] };
}

test('markdownSummary caps the findings table at 50 rows', () => {
  const md = markdownSummary(findingsDoc(53));
  const dataRows = md.split('\n').filter((line) => line.startsWith('| supadrift/'));
  assert.equal(dataRows.length, 50);
  assert.match(md, /\.\.\.and 3 more findings/);
  assert.doesNotMatch(md, /Finding 51/);
});

test('markdownSummary omits the overflow note at exactly 50 findings', () => {
  const md = markdownSummary(findingsDoc(50));
  const dataRows = md.split('\n').filter((line) => line.startsWith('| supadrift/'));
  assert.equal(dataRows.length, 50);
  assert.doesNotMatch(md, /\.\.\.and \d+ more finding/);
});

test('markdownSummary uses the singular overflow note for 51 findings', () => {
  const md = markdownSummary(findingsDoc(51));
  const dataRows = md.split('\n').filter((line) => line.startsWith('| supadrift/'));
  assert.equal(dataRows.length, 50);
  assert.match(md, /\.\.\.and 1 more finding$/m);
  assert.doesNotMatch(md, /\.\.\.and 1 more findings/);
});

test('markdownSummary uses the plural overflow note for 52 findings', () => {
  const md = markdownSummary(findingsDoc(52));
  const dataRows = md.split('\n').filter((line) => line.startsWith('| supadrift/'));
  assert.equal(dataRows.length, 50);
  assert.match(md, /\.\.\.and 2 more findings/);
});

function captureActionReport(opts) {
  const chunks = [];
  const original = process.stdout.write;
  process.stdout.write = (chunk) => {
    chunks.push(String(chunk));
    return true;
  };
  try {
    writeActionReport(opts);
  } finally {
    process.stdout.write = original;
  }
  return chunks.join('');
}

test('writeActionReport skips annotations when format is json or JSON', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-json-report-'));
  const sarifPath = path.join(work, 'report.sarif');
  fs.writeFileSync(sarifPath, JSON.stringify(findingsDoc(1)), 'utf8');
  try {
    for (const format of ['json', 'JSON']) {
      const out = captureActionReport({
        sarifPath,
        format,
        annotations: 'true',
      });
      assert.equal(out, '', 'format ' + format + ' must not append annotations; stdout: ' + out);
    }
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
});

test('writeActionReport treats format GITHUB as github and does not reprint annotations', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-github-case-'));
  const sarifPath = path.join(work, 'report.sarif');
  fs.writeFileSync(sarifPath, JSON.stringify(findingsDoc(1)), 'utf8');
  try {
    const out = captureActionReport({
      sarifPath,
      format: 'GITHUB',
      annotations: 'true',
    });
    assert.equal(out, '', 'format GITHUB must not reprint annotations; stdout: ' + out);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
});

test('CLI --help documents --format github', () => {
  const r = spawnSync(process.execPath, [BIN, '--help'], { encoding: 'utf8', timeout: 15000 });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /--format <text\|json\|sarif\|github>/);
});
