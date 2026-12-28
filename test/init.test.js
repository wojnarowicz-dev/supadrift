'use strict';

// `supadrift init` writes a GitHub Actions workflow. These tests pin the
// contract: dry-run is read-only, a fresh write lands in a temp directory,
// an existing file is left alone unless --force is passed, and paths stay
// safe on Windows (CRLF checkouts, backslash separators).

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

const ROOT = path.join(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'supadrift.js');
const WORKFLOW_REL = path.join('.github', 'workflows', 'supadrift.yml');
const CHECKOUT_SHA = 'd23441a48e516b6c34aea4fa41551a30e30af803';
const SETUP_NODE_SHA = '249970729cb0ef3589644e2896645e5dc5ba9c38';

function run(args, cwd, env) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    cwd: cwd || os.tmpdir(),
    env: Object.assign({}, process.env, {
      SUPADRIFT_DB_URL: undefined,
      LANG: 'C',
      LC_ALL: 'C',
      LC_MESSAGES: 'C',
    }, env || {}),
    timeout: 30000,
  });
}

function tempProject(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix || 'supadrift-init-'));
}

function writeMigrations(project, relDir) {
  const dir = path.join(project, relDir);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(
    path.join(dir, '001_init.sql'),
    'create table public.items (id bigint primary key);\n',
    'utf8'
  );
  return dir;
}

function listRelFiles(dir) {
  const out = [];
  function walk(current, rel) {
    for (const name of fs.readdirSync(current)) {
      const next = path.join(current, name);
      const childRel = rel ? rel + '/' + name : name;
      if (fs.statSync(next).isDirectory()) walk(next, childRel);
      else out.push(childRel);
    }
  }
  walk(dir, '');
  return out.sort();
}

function workflowPath(project) {
  return path.join(project, WORKFLOW_REL);
}

function assertPinnedWorkflow(yaml) {
  assert.match(yaml, /permissions:/);
  assert.match(yaml, /contents:\s*read/);
  assert.match(yaml, new RegExp('actions/checkout@' + CHECKOUT_SHA));
  assert.match(yaml, new RegExp('actions/setup-node@' + SETUP_NODE_SHA));
  assert.doesNotMatch(yaml, /actions\/checkout@v\d/);
  assert.doesNotMatch(yaml, /actions\/setup-node@v\d/);
  assert.doesNotMatch(yaml, /\\/);
}

test('--dry-run prints the workflow and writes no files', () => {
  const project = tempProject();
  try {
    writeMigrations(project, path.join('supabase', 'migrations'));
    const before = listRelFiles(project);
    const r = run(['init', '--dry-run'], project);
    assert.equal(r.status, 0, (r.stderr || '') + (r.stdout || ''));
    const yaml = r.stdout || '';
    assertPinnedWorkflow(yaml);
    assert.match(yaml, /supabase\/migrations/);
    assert.equal(fs.existsSync(workflowPath(project)), false);
    assert.equal(fs.existsSync(path.join(project, '.github')), false);
    assert.deepEqual(listRelFiles(project), before);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('init writes .github/workflows/supadrift.yml in a fresh directory', () => {
  const project = tempProject();
  try {
    writeMigrations(project, path.join('supabase', 'migrations'));
    const r = run(['init'], project);
    assert.equal(r.status, 0, (r.stderr || '') + (r.stdout || ''));
    const dest = workflowPath(project);
    assert.equal(fs.existsSync(dest), true);
    const yaml = fs.readFileSync(dest, 'utf8');
    assertPinnedWorkflow(yaml.replace(/\r\n/g, '\n'));
    assert.match(yaml.replace(/\r\n/g, '\n'), /supabase\/migrations/);
    assert.match(r.stdout || '', /supadrift\.yml/);
    assert.doesNotMatch((r.stdout || '') + (r.stderr || ''), /[╔╗╚╝║═]/);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('init detects a custom migrations directory when supabase/migrations is absent', () => {
  const project = tempProject();
  try {
    writeMigrations(project, 'migrations');
    const r = run(['init', '--dry-run'], project);
    assert.equal(r.status, 0, (r.stderr || '') + (r.stdout || ''));
    const yaml = r.stdout || '';
    assert.match(yaml, /(?:--migrations |path: )migrations\b/);
    assert.doesNotMatch(yaml, /(?:--migrations |path: )supabase\/migrations\b/);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('init refuses to overwrite an existing workflow without --force', () => {
  const project = tempProject();
  try {
    writeMigrations(project, path.join('supabase', 'migrations'));
    const dest = workflowPath(project);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    const original = 'name: keep-me\n';
    fs.writeFileSync(dest, original, 'utf8');
    const r = run(['init'], project);
    assert.notEqual(r.status, 0);
    const out = (r.stdout || '') + (r.stderr || '');
    assert.match(out, /already exists/i);
    assert.match(out, /--force/);
    assert.equal(fs.readFileSync(dest, 'utf8'), original);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('init --force overwrites an existing workflow', () => {
  const project = tempProject();
  try {
    writeMigrations(project, path.join('supabase', 'migrations'));
    const dest = workflowPath(project);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, 'name: keep-me\n', 'utf8');
    const r = run(['init', '--force'], project);
    assert.equal(r.status, 0, (r.stderr || '') + (r.stdout || ''));
    const yaml = fs.readFileSync(dest, 'utf8').replace(/\r\n/g, '\n');
    assert.notEqual(yaml, 'name: keep-me\n');
    assertPinnedWorkflow(yaml);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('init treats a CRLF workflow as existing and keeps YAML paths POSIX-safe', () => {
  const project = tempProject();
  try {
    writeMigrations(project, path.join('supabase', 'migrations'));
    const dest = workflowPath(project);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, 'name: keep-me\r\npermissions: {}\r\n', 'utf8');

    const refused = run(['init'], project);
    assert.notEqual(refused.status, 0);
    assert.match((refused.stdout || '') + (refused.stderr || ''), /already exists/i);
    assert.equal(fs.readFileSync(dest, 'utf8'), 'name: keep-me\r\npermissions: {}\r\n');

    const preview = run(['init', '--dry-run'], project);
    assert.equal(preview.status, 0, (preview.stderr || '') + (preview.stdout || ''));
    const yaml = preview.stdout || '';
    assertPinnedWorkflow(yaml);
    assert.equal(yaml.includes('\r\n'), false, 'dry-run YAML must use LF line endings');
    assert.match(yaml, /supabase\/migrations/);
    assert.equal(yaml.includes('supabase\\migrations'), false);

    const forced = run(['init', '--force'], project);
    assert.equal(forced.status, 0, (forced.stderr || '') + (forced.stdout || ''));
    const written = fs.readFileSync(dest, 'utf8');
    assert.equal(written.includes('\r\n'), false, 'written YAML must use LF line endings');
    assertPinnedWorkflow(written);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('commands/supadrift-init.md runs the bundled CLI and never invokes npx', () => {
  const command = path.join(ROOT, 'commands', 'supadrift-init.md');
  assert.ok(fs.existsSync(command), 'commands/supadrift-init.md is missing');
  const text = fs.readFileSync(command, 'utf8').replace(/\r\n/g, '\n');
  assert.ok(text.trim().length > 0, 'commands/supadrift-init.md is empty');
  assert.match(text, /node "\$\{CLAUDE_PLUGIN_ROOT\}\/bin\/supadrift\.js" init --dry-run/);
  assert.doesNotMatch(text, /npx/);
  assert.match(text, /confirm/i);
  assert.match(text, /\.github\/workflows\/supadrift\.yml/);
  const frontmatter = text.split('---\n')[1] || '';
  const description = /^description:\s*(.+)$/m.exec(frontmatter);
  assert.ok(description, 'command YAML needs a description');
});

test('init --lang pl prints Polish help and the existing-file error', () => {
  const project = tempProject();
  try {
    const help = run(['init', '--lang', 'pl', '--help'], project);
    assert.equal(help.status, 0, (help.stderr || '') + (help.stdout || ''));
    assert.match(help.stdout || '', /UŻYCIE/);
    assert.match(help.stdout || '', /wypisz workflow na stdout/);
    assert.doesNotMatch(help.stdout || '', /print the workflow to stdout/);

    writeMigrations(project, path.join('supabase', 'migrations'));
    const dest = workflowPath(project);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, 'name: keep-me\n', 'utf8');
    const refused = run(['init', '--lang', 'pl'], project);
    assert.notEqual(refused.status, 0);
    assert.match((refused.stdout || '') + (refused.stderr || ''), /już istnieje/);
    assert.equal(fs.readFileSync(dest, 'utf8'), 'name: keep-me\n');
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('init keeps the on-disk migrations directory spelling in the workflow path', () => {
  const project = tempProject();
  try {
    writeMigrations(project, path.join('Supabase', 'Migrations'));
    const r = run(['init', '--dry-run'], project);
    assert.equal(r.status, 0, (r.stderr || '') + (r.stdout || ''));
    const yaml = r.stdout || '';
    const names = fs.readdirSync(project);
    const supabase = names.find((name) => name.toLowerCase() === 'supabase');
    assert.ok(supabase, 'expected a supabase directory');
    const nested = fs.readdirSync(path.join(project, supabase));
    const migrations = nested.find((name) => name.toLowerCase() === 'migrations');
    assert.ok(migrations, 'expected a migrations directory');
    assert.match(yaml, new RegExp('path: ' + supabase + '/' + migrations + '\\s*$', 'm'));
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('init follows a symlink or junction to the migrations directory', () => {
  const project = tempProject();
  try {
    const real = path.join(project, 'db', 'migrations');
    fs.mkdirSync(real, { recursive: true });
    fs.writeFileSync(path.join(real, '001_init.sql'), 'create table public.items (id bigint primary key);\n', 'utf8');
    fs.mkdirSync(path.join(project, 'supabase'));
    const link = path.join(project, 'supabase', 'migrations');
    try {
      fs.symlinkSync(real, link, process.platform === 'win32' ? 'junction' : 'dir');
    } catch (err) {
      assert.fail('could not create a directory link for the migrations path: ' + err.message);
    }
    const r = run(['init', '--dry-run'], project);
    assert.equal(r.status, 0, (r.stderr || '') + (r.stdout || ''));
    assert.match(r.stdout || '', /path: supabase\/migrations\s*$/m);
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
  }
});

test('package.json has no install hook that would run init automatically', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const scripts = pkg.scripts || {};
  for (const name of ['preinstall', 'install', 'postinstall', 'prepare']) {
    assert.equal(scripts[name], undefined, name + ' must not run init on install');
  }
});
