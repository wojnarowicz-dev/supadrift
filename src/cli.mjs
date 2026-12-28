import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const cli = require('./cli.js');

/** @returns {Promise<void>} */
export async function runCli() {
  await cli.runCli();
}
