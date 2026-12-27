'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('node:assert/strict');

const ROOT = path.join(__dirname, '..', '..');
const ACTION = path.join(ROOT, 'action.yml');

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

module.exports = { extractActionRunScript, ROOT, ACTION };
