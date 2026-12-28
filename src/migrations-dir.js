'use strict';

const fs = require('fs');
const path = require('path');
const { taggedError } = require('./errors');

/** @typedef {import('./errors').SupadriftError} SupadriftError */

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'fixtures', 'test']);
const MAX_DEPTH = 5;

/** @param {string} value @returns {string} */
function toPosix(value) {
  return String(value).replace(/\\/g, '/');
}

/** @param {string} name @returns {string} */
function lowerName(name) {
  return String(name).toLowerCase();
}

/** @param {string} filePath @returns {string} */
function quotePath(filePath) {
  const posix = toPosix(filePath);
  return /\s/.test(posix) ? '"' + posix + '"' : posix;
}

/** @param {string} dir @returns {string[]} */
function listDirectSqlFiles(dir) {
  return fs.readdirSync(dir)
    .filter((f) => f.toLowerCase().endsWith('.sql'))
    .sort((a, b) => toPosix(a).localeCompare(toPosix(b)));
}

/** @param {string} dir @returns {boolean} */
function hasDirectSqlFiles(dir) {
  try {
    return listDirectSqlFiles(dir).length > 0;
  } catch {
    return false;
  }
}

/**
 * @param {fs.Dirent} ent
 * @returns {boolean}
 */
function isWalkableDir(ent) {
  if (ent.isSymbolicLink()) return false;
  return ent.isDirectory();
}

/**
 * Find nested migrations directories that contain `.sql` files.
 * Matches `supabase/migrations` and `migrations`, case-insensitively.
 *
 * @param {string} root
 * @returns {string[]}
 */
function findNestedMigrationDirs(root) {
  /** @type {string[]} */
  const found = [];
  const absRoot = path.resolve(root);

  /**
   * @param {string} dir
   * @param {number} depth
   * @returns {void}
   */
  function walk(dir, depth) {
    if (depth > MAX_DEPTH) return;
    /** @type {fs.Dirent[]} */
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => toPosix(a.name).localeCompare(toPosix(b.name)));
    for (const ent of entries) {
      if (!isWalkableDir(ent)) continue;
      const name = lowerName(ent.name);
      if (SKIP_DIRS.has(name)) continue;
      const full = path.join(dir, ent.name);
      const parent = lowerName(path.basename(dir));
      const isMigrations = name === 'migrations';
      const isSupabaseMigrations = isMigrations && parent === 'supabase';
      if ((isSupabaseMigrations || isMigrations) && hasDirectSqlFiles(full)) {
        found.push(full);
      }
      walk(full, depth + 1);
    }
  }

  walk(absRoot, 0);
  const unique = [...new Set(found.map((p) => path.resolve(p)))];
  unique.sort((a, b) => toPosix(a).localeCompare(toPosix(b)));
  return unique;
}

/**
 * @param {string[]} dirs
 * @returns {string}
 */
function formatDetectedPaths(dirs) {
  return dirs.map((p) => '  ' + quotePath(p)).join('\n');
}

/**
 * Resolve a migrations directory without merging independent trees.
 *
 * @param {string} dir
 * @param {string} [emptyMessage]
 * @returns {{ dir: string, discovered: boolean }}
 */
function resolveSqlMigrationsDir(dir, emptyMessage) {
  const abs = path.resolve(dir);
  if (hasDirectSqlFiles(abs)) return { dir: abs, discovered: false };

  const nested = findNestedMigrationDirs(abs);
  if (nested.length === 1) {
    const only = nested[0];
    if (only) return { dir: only, discovered: true };
  }
  if (nested.length > 1) {
    const err = taggedError(
      'directory contains no .sql file at all: ' + toPosix(abs)
        + '\nFound multiple migrations directories; refusing to merge them:\n'
        + formatDetectedPaths(nested)
        + '\nPoint --migrations at one of those directories.',
      2,
      true
    );
    err.supadriftEmptyStdout = true;
    throw err;
  }
  if (emptyMessage) throw taggedError(emptyMessage, 2, true);
  return { dir: abs, discovered: false };
}

module.exports = {
  MAX_DEPTH,
  SKIP_DIRS,
  toPosix,
  quotePath,
  listDirectSqlFiles,
  hasDirectSqlFiles,
  findNestedMigrationDirs,
  findNestedSupabaseMigrations: findNestedMigrationDirs,
  resolveSqlMigrationsDir,
};
