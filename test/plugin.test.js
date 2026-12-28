'use strict';

// Claude Code plugin contract: the manifest and the slash command have to
// exist, parse, and stay in sync with package.json. A stale version or an
// empty command file would install, then do nothing useful.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const MANIFEST = path.join(ROOT, '.claude-plugin', 'plugin.json');
const COMMAND = path.join(ROOT, 'commands', 'supadrift.md');

function read(file) {
  return fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
}

test('Claude Code plugin.json is valid JSON and matches package.json', () => {
  const pkg = JSON.parse(read(path.join(ROOT, 'package.json')));
  const raw = read(MANIFEST);
  let plugin;
  try {
    plugin = JSON.parse(raw);
  } catch (err) {
    assert.fail('plugin.json is not valid JSON: ' + err.message);
  }

  assert.equal(plugin.name, 'supadrift');
  assert.equal(plugin.version, pkg.version);
  assert.equal(typeof plugin.description, 'string');
  assert.ok(plugin.description.trim().length > 0, 'description must be non-empty');
  assert.equal(typeof plugin.author, 'object');
  assert.equal(plugin.author.name, 'Aleksander Wojnarowicz');
  assert.equal(plugin.license, 'MIT');
  assert.equal(typeof plugin.repository, 'string');
  assert.ok(plugin.repository.trim().length > 0, 'repository must be non-empty');
  assert.match(plugin.repository, /github\.com\/wojnarowicz-dev\/supadrift/);
  assert.ok(Array.isArray(plugin.keywords), 'keywords must be an array');
  assert.ok(plugin.keywords.length > 0, 'keywords must be non-empty');
  for (const keyword of plugin.keywords) {
    assert.equal(typeof keyword, 'string');
    assert.ok(keyword.trim().length > 0, 'each keyword must be non-empty');
  }
});

test('commands/supadrift.md exists and is non-empty', () => {
  assert.ok(fs.existsSync(COMMAND), 'commands/supadrift.md is missing');
  const text = read(COMMAND).trim();
  assert.ok(text.length > 0, 'commands/supadrift.md is empty');
  assert.match(text, /node "\$\{CLAUDE_PLUGIN_ROOT\}\/bin\/supadrift\.js"/);
  assert.doesNotMatch(text, /npx /);
  assert.match(text, /--rls/);
  assert.match(text, /exit code/i);
  const frontmatter = text.split('---\n')[1] || '';
  const description = /^description:\s*(.+)$/m.exec(frontmatter);
  assert.ok(description, 'command YAML needs a description');
  assert.equal(description[1].includes('\n'), false);
  assert.doesNotMatch(description[1], /^\s*[\[{]/);
});

test('commands/supadrift-init.md previews with the bundled CLI and does not invoke npx', () => {
  const command = path.join(ROOT, 'commands', 'supadrift-init.md');
  assert.ok(fs.existsSync(command), 'commands/supadrift-init.md is missing');
  const text = read(command).trim();
  assert.ok(text.length > 0, 'commands/supadrift-init.md is empty');
  assert.match(text, /node "\$\{CLAUDE_PLUGIN_ROOT\}\/bin\/supadrift\.js" init --dry-run/);
  assert.doesNotMatch(text, /npx /);
  assert.match(text, /confirm/i);
  const frontmatter = text.split('---\n')[1] || '';
  const description = /^description:\s*(.+)$/m.exec(frontmatter);
  assert.ok(description, 'command YAML needs a description');
});

test('skills/supadrift/SKILL.md runs the bundled CLI and does not invoke npx', () => {
  const skill = path.join(ROOT, 'skills', 'supadrift', 'SKILL.md');
  assert.ok(fs.existsSync(skill), 'skills/supadrift/SKILL.md is missing');
  const text = read(skill);
  assert.match(text, /node "\$\{CLAUDE_PLUGIN_ROOT\}\/bin\/supadrift\.js"/);
  assert.doesNotMatch(text, /npx /);
});
