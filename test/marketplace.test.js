'use strict';

// Marketplace and Claude Code plugin listing contract. These files are what
// GitHub Marketplace and the plugin directory read before anyone runs the CLI.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');

const REQUIRED_KEYWORDS = [
  'cli',
  'static-analysis',
  'code-quality',
  'github-action',
  'claude-code',
  'developer-tools',
  'mit',
  'supabase',
  'postgres',
  'rls',
  'database-migrations',
  'drift-detection',
  'security',
];

const MARKETPLACE_CATEGORIES = [
  'chat',
  'code quality',
  'code review',
  'continuous integration',
  'dependency management',
  'deployment',
  'learning',
  'localization',
  'mobile',
  'monitoring',
  'project management',
  'publishing',
  'recently added',
  'security',
  'support',
  'testing',
  'utilities',
];

function read(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
}

function proseOutsideCode(text) {
  return text
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`[^`]+`/g, ' ')
    .replace(/!\[[^\]]*\]\([^)]+\)/g, ' ')
    .replace(/\[[^\]]*\]\([^)]+\)/g, ' ');
}

test('action.yml is Marketplace-ready: composite runtime, unique name, short description, Feather badge', () => {
  const yml = read('action.yml');
  assert.match(yml, /using:\s*'composite'|using:\s*'node24'/);
  assert.doesNotMatch(yml, /using:\s*'node20'/);
  const name = /^name:\s*'([^']+)'/m.exec(yml);
  assert.ok(name, 'action.yml needs a quoted name');
  assert.match(name[1], /supadrift/i);
  assert.equal(MARKETPLACE_CATEGORIES.includes(name[1].trim().toLowerCase()), false);
  const description = /^description:\s*'([^']+)'/m.exec(yml);
  assert.ok(description, 'action.yml needs a quoted description');
  assert.ok(description[1].length <= 125, 'description must be <= 125 characters, got ' + description[1].length);
  assert.match(yml, /^branding:\n  icon: 'database'\n  color: 'orange'\n/m);
});

test('.pre-commit-hooks.yaml exposes a minimal offline supadrift hook', () => {
  const text = read('.pre-commit-hooks.yaml');
  assert.match(text, /^- id: supadrift$/m);
  assert.match(text, /^  name: supadrift$/m);
  assert.match(text, /^  description: Catch Supabase schema, migration, and RLS policy drift before deploy\.$/m);
  assert.match(text, /^  entry: supadrift$/m);
  assert.match(text, /^  language: node$/m);
  assert.match(text, /^  args: \['--rls'\]$/m);
  assert.match(text, /^  pass_filenames: false$/m);
  assert.doesNotMatch(text, /npx/);
});

test('package.json keywords include the Marketplace and plugin listing set, without duplicates or a version bump', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.version, '0.3.0');
  assert.ok(Array.isArray(pkg.keywords));
  assert.equal(pkg.keywords.length, new Set(pkg.keywords).size, 'keywords must be deduped');
  for (const keyword of REQUIRED_KEYWORDS) {
    assert.ok(pkg.keywords.includes(keyword), 'missing keyword ' + keyword);
  }
});

test('Claude Code command files run the bundled CLI through CLAUDE_PLUGIN_ROOT and never invoke npx', () => {
  for (const rel of ['commands/supadrift.md', 'commands/supadrift-init.md', 'skills/supadrift/SKILL.md']) {
    const text = read(rel);
    assert.match(text, /node "\$\{CLAUDE_PLUGIN_ROOT\}\//, rel + ' must invoke the bundled CLI');
    assert.doesNotMatch(text, /\bnpx\b/, rel + ' must not invoke npx');
  }
});

test('README.md opens with a one-sentence promise, real RLS output, a zero-config command, and a 3-line Action snippet', () => {
  const text = read('README.md');
  const head = text.split(/^## Requirements$/m)[0];
  assert.match(head, /\*\*Catch Supabase schema, migration, and RLS policy drift before deploy\.\*\*/);
  assert.match(head, /npx supadrift --rls --migrations supabase\/migrations/);
  assert.match(head, /\[ERROR\] \[supadrift\/rls-not-enabled\] 001_init\.sql:5/);
  assert.match(head, /Table public\.items is created without ALTER TABLE public\.items ENABLE ROW LEVEL SECURITY\./);
  const yaml = /```yaml\n([\s\S]*?)```/.exec(head);
  assert.ok(yaml, 'the first screen needs a GitHub Action snippet');
  const lines = yaml[1].trim().split('\n');
  assert.equal(lines.length, 3, 'the first Action snippet must be 3 lines, got: ' + JSON.stringify(lines));
  assert.match(yaml[1], /uses:\s*wojnarowicz-dev\/supadrift@v0/);
  const words = proseOutsideCode(text).match(/[A-Za-z0-9']+/g) || [];
  assert.ok(words.length >= 40, 'README.md needs at least 40 prose words outside code blocks');
  const examples = [
    /npx supadrift --rls --migrations supabase\/migrations/,
    /npx supadrift --rls --migrations supabase\/migrations --format sarif/,
    /npx supadrift --via-cli --migrations supabase\/migrations/,
  ];
  for (const example of examples) {
    assert.match(text, example);
  }
  assert.doesNotMatch(text, /README\.pl\.md|docs\/[^\s)]+\.pl\.md/);
  assert.doesNotMatch(text, new RegExp(['Senior', 'Code AI'].join(''), 'i'));
});

test('the repository tree does not mention the banned vendor name', () => {
  const skip = new Set(['.git', 'node_modules']);
  const banned = new RegExp(['Senior', 'Code AI'].join(''), 'i');
  const hits = [];
  function walk(dir) {
    for (const name of fs.readdirSync(dir)) {
      if (skip.has(name)) continue;
      const abs = path.join(dir, name);
      const stat = fs.statSync(abs);
      if (stat.isDirectory()) {
        walk(abs);
        continue;
      }
      if (!/\.(md|js|json|yml|yaml|svg|txt)$/i.test(name) && name !== 'LICENSE') continue;
      const text = fs.readFileSync(abs, 'utf8');
      if (banned.test(text)) hits.push(path.relative(ROOT, abs));
    }
  }
  walk(ROOT);
  assert.deepEqual(hits, []);
});
