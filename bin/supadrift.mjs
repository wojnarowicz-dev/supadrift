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

/** @param {unknown} text @returns {Promise<string>} */
async function redactCrashText(text) {
  const raw = String(text == null ? '' : text);
  try {
    const secrets = await import('../src/secrets.js');
    const redact = typeof secrets.redact === 'function'
      ? secrets.redact
      : (secrets.default && typeof secrets.default.redact === 'function' ? secrets.default.redact : null);
    if (redact) return redact(raw);
  } catch {
    // secrets.js may be missing when the CLI itself failed to load.
  }
  return raw.replace(/([a-z+]+:\/\/)([^:@\s/]+):([^@\s/]+)@/gi, '$1$2:[hidden]@');
}

/** @param {unknown} err @returns {Promise<void>} */
async function emitCrash(err) {
  process.stderr.write('supadrift: ' + await redactCrashText(crashMessage(err)) + '\n');
  if (debugEnabled() && err instanceof Error && typeof err.stack === 'string') {
    process.stderr.write(await redactCrashText(err.stack) + '\n');
  }
  process.exitCode = 2;
}

try {
  const cli = await import('../src/cli.mjs');
  await cli.runCli();
} catch (err) {
  await emitCrash(err);
}
