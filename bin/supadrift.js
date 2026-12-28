#!/usr/bin/env node
'use strict';

// Compatibility launcher. The ESM entry is bin/supadrift.mjs; this file keeps
// existing `node bin/supadrift.js` invocations working.

/** @returns {boolean} */
function debugEnabled() {
  return process.env.DEBUG === '1' || process.argv.slice(2).includes('--debug');
}

/** @param {unknown} err @returns {string} */
function crashMessage(err) {
  const message = err instanceof Error ? err.message : String(err);
  const line = String(message).split(/\r?\n/).find((part) => part.trim() !== '');
  return line || 'internal error';
}

/** @param {unknown} text @returns {string} */
function redactCrashText(text) {
  const raw = String(text == null ? '' : text);
  try {
    return require('../src/secrets').redact(raw);
  } catch {
    return raw.replace(/([a-z+]+:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, '$1$2:[hidden]@');
  }
}

/** @param {unknown} err @returns {void} */
function emitCrash(err) {
  process.stderr.write('supadrift: ' + redactCrashText(crashMessage(err)) + '\n');
  if (debugEnabled() && err instanceof Error && typeof err.stack === 'string') {
    process.stderr.write(redactCrashText(err.stack) + '\n');
  }
  process.exitCode = 2;
}

import('./supadrift.mjs').catch(emitCrash);
