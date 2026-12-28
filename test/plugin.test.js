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
  return fs.readFileSync(file, 'utf8');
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
  assert.match(text, /npx supadrift/);
  assert.match(text, /--rls/);
  assert.match(text, /exit code/i);
});
