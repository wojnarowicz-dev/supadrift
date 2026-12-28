'use strict';

/**
 * @typedef {Error & { supadriftExit?: number, supadriftFatal?: boolean, supadriftEmptyStdout?: boolean }} SupadriftError
 */

/**
 * @param {unknown} err
 * @returns {string}
 */
function errorMessage(err) {
  if (err instanceof Error) return err.message;
  if (err && typeof err === 'object' && 'message' in err) {
    const message = /** @type {{ message?: unknown }} */ (err).message;
    if (typeof message === 'string') return message;
  }
  return String(err);
}

/**
 * @param {unknown} err
 * @returns {string | undefined}
 */
function errorCode(err) {
  if (err && typeof err === 'object' && 'code' in err) {
    const code = /** @type {{ code?: unknown }} */ (err).code;
    if (typeof code === 'string') return code;
  }
  return undefined;
}

/**
 * @param {unknown} err
 * @returns {number | undefined}
 */
function errorExit(err) {
  if (err && typeof err === 'object' && 'supadriftExit' in err) {
    const code = /** @type {{ supadriftExit?: unknown }} */ (err).supadriftExit;
    if (typeof code === 'number') return code;
  }
  return undefined;
}

/**
 * @param {string} msg
 * @param {number} [code]
 * @param {boolean} [fatal]
 * @returns {SupadriftError}
 */
function taggedError(msg, code, fatal) {
  const err = /** @type {SupadriftError} */ (new Error(msg));
  err.supadriftExit = code === undefined ? 2 : code;
  if (fatal) err.supadriftFatal = true;
  return err;
}

module.exports = { errorMessage, errorCode, errorExit, taggedError };
