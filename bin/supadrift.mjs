#!/usr/bin/env node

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

/** @param {unknown} err @returns {void} */
function emitCrash(err) {
  process.stderr.write('supadrift: ' + crashMessage(err) + '\n');
  if (debugEnabled() && err instanceof Error && typeof err.stack === 'string') {
    process.stderr.write(err.stack + '\n');
  }
  process.exitCode = 2;
}

try {
  const cli = await import('../src/cli.mjs');
  await cli.runCli();
} catch (err) {
  emitCrash(err);
}
