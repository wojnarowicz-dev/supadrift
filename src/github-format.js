'use strict';

const fs = require('fs');
const { redact } = require('./secrets');

// GitHub Actions workflow commands and CI summaries.
// Escaping follows actions/toolkit: data escapes %, CR, LF; properties also
// escape colon and comma so file paths cannot break the command parser.

/**
 * @typedef {{
 *   ruleId?: string,
 *   level?: string,
 *   message?: string | { text?: string },
 *   file?: string,
 *   line?: number,
 *   locations?: { physicalLocation?: { artifactLocation?: { uri?: string }, region?: { startLine?: number } } }[]
 * }} GithubFinding
 */

/**
 * @typedef {{ runs?: { results?: GithubFinding[] }[] }} SarifDoc
 */

/**
 * @param {unknown} value
 * @returns {string}
 */
function toCommandValue(value) {
  if (value === undefined || value === null) return '';
  return String(value);
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function escapeData(value) {
  return toCommandValue(value)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function escapeProperty(value) {
  return toCommandValue(value)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A')
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

/**
 * @param {unknown} level
 * @returns {string}
 */
function commandForLevel(level) {
  switch (level) {
    case 'error':
      return 'error';
    case 'warning':
      return 'warning';
    case 'note':
    case 'none':
      return 'notice';
    default:
      return 'warning';
  }
}

/**
 * @param {GithubFinding} finding
 * @returns {string}
 */
function formatGithubAnnotation(finding) {
  const command = commandForLevel(finding.level);
  const props = [];
  if (finding.file) props.push('file=' + escapeProperty(finding.file));
  if (finding.line) props.push('line=' + escapeProperty(String(finding.line)));
  const prefix = props.length ? '::' + command + ' ' + props.join(',') + '::' : '::' + command + '::';
  const message = typeof finding.message === 'string'
    ? finding.message
    : (finding.message && finding.message.text) || '';
  const body = '[' + finding.ruleId + '] ' + message;
  return prefix + escapeData(body);
}

/**
 * @param {GithubFinding[]} findings
 * @returns {string}
 */
function formatGithubOutput(findings) {
  if (!findings.length) return '';
  return findings.map(formatGithubAnnotation).join('\n') + '\n';
}

/**
 * @param {unknown} doc
 * @returns {GithubFinding[]}
 */
function resultsOf(doc) {
  if (!doc || typeof doc !== 'object') return [];
  const runs = /** @type {{ runs?: unknown }} */ (doc).runs;
  if (!Array.isArray(runs) || !runs[0] || typeof runs[0] !== 'object') return [];
  const results = /** @type {{ results?: unknown }} */ (runs[0]).results;
  return Array.isArray(results) ? /** @type {GithubFinding[]} */ (results) : [];
}

/**
 * @param {GithubFinding} result
 * @returns {string}
 */
function locationOf(result) {
  const loc = result.locations && result.locations[0] && result.locations[0].physicalLocation;
  if (!loc) return '';
  const uri = loc.artifactLocation && loc.artifactLocation.uri ? loc.artifactLocation.uri : '';
  const line = loc.region && loc.region.startLine ? loc.region.startLine : 1;
  return uri ? uri + ':' + line : '';
}

/**
 * @param {unknown} doc
 * @returns {GithubFinding[]}
 */
function findingsFromSarif(doc) {
  return resultsOf(doc).map((result) => ({
    ruleId: result.ruleId,
    level: result.level || 'warning',
    message: result.message && typeof result.message === 'object' && result.message.text
      ? result.message.text
      : (typeof result.message === 'string' ? result.message : ''),
    file: (() => {
      const loc = result.locations && result.locations[0] && result.locations[0].physicalLocation;
      return loc && loc.artifactLocation ? loc.artifactLocation.uri : '';
    })(),
    line: (() => {
      const loc = result.locations && result.locations[0] && result.locations[0].physicalLocation;
      return loc && loc.region && loc.region.startLine ? loc.region.startLine : 1;
    })(),
  }));
}

/**
 * @param {unknown} doc
 * @returns {string}
 */
function humanSummary(doc) {
  const results = resultsOf(doc);
  if (results.length === 0) {
    return 'supadrift: 0 findings (clean pass)\n';
  }
  const lines = ['supadrift: ' + results.length + ' finding' + (results.length === 1 ? '' : 's')];
  for (const result of results) {
    const loc = locationOf(result);
    lines.push(
      '[' + (result.level || 'warning') + '] [' + result.ruleId + ']'
      + (loc ? ' ' + loc : '')
      + ' '
      + ((result.message && typeof result.message === 'object' && result.message.text)
        || (typeof result.message === 'string' ? result.message : ''))
    );
  }
  return lines.join('\n') + '\n';
}

const SUMMARY_ROW_CAP = 50;

/**
 * @param {unknown} value
 * @returns {string}
 */
function escapeCell(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/`/g, '&#96;')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

/**
 * @param {unknown} doc
 * @returns {string}
 */
function markdownSummary(doc) {
  const results = resultsOf(doc);
  if (results.length === 0) {
    return '## supadrift\n\nClean pass: 0 findings.\n';
  }
  const rows = [
    '## supadrift',
    '',
    '| Rule | Severity | Location | Message |',
    '| --- | --- | --- | --- |',
  ];
  const visible = results.slice(0, SUMMARY_ROW_CAP);
  for (const result of visible) {
    rows.push(
      '| ' + escapeCell(result.ruleId)
      + ' | ' + escapeCell(result.level || 'warning')
      + ' | ' + escapeCell(locationOf(result))
      + ' | ' + escapeCell(result.message && typeof result.message === 'object'
        ? result.message.text
        : result.message)
      + ' |'
    );
  }
  if (results.length > SUMMARY_ROW_CAP) {
    const extra = results.length - SUMMARY_ROW_CAP;
    rows.push('');
    rows.push('...and ' + extra + ' more finding' + (extra === 1 ? '' : 's'));
  }
  rows.push('');
  return rows.join('\n');
}

/**
 * @param {unknown} exitCode
 */
function couldNotCheckSummary(exitCode) {
  const code = exitCode || 2;
  return {
    human: 'supadrift: could not check — could not complete the check (exit code ' + code + ')\n',
    markdown: '## supadrift\n\nCould not check: could not complete the check (exit code ' + code + ').\n',
    annotation: '::error::supadrift could not complete the check (exit code ' + code + ')\n',
  };
}

/**
 * @param {{ sarifPath?: string, format?: string, annotations?: string, stepSummary?: string, exitCode?: string | number | null }} opts
 */
function writeActionReport(opts) {
  const sarifPath = opts.sarifPath;
  const format = String(opts.format || 'sarif').toLowerCase();
  const annotations = opts.annotations !== 'false';
  const summaryPath = opts.stepSummary || process.env.GITHUB_STEP_SUMMARY;
  const exitCode = opts.exitCode != null && opts.exitCode !== ''
    ? Number(opts.exitCode)
    : null;
  const failedCheck = exitCode !== null && Number.isFinite(exitCode) && exitCode !== 0 && exitCode !== 1;

  if (failedCheck || !sarifPath || !fs.existsSync(sarifPath)) {
    const missing = couldNotCheckSummary(failedCheck ? exitCode : 2);
    if (format === 'json') {
      process.stderr.write(redact(missing.human));
    } else {
      process.stdout.write(redact(missing.human));
      if (annotations) process.stdout.write(redact(missing.annotation));
    }
    if (summaryPath) fs.appendFileSync(summaryPath, redact(missing.markdown), 'utf8');
    return;
  }

  /** @type {unknown} */
  const doc = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));

  if (format === 'sarif') {
    process.stdout.write(redact(humanSummary(doc)));
  }

  if (annotations && format !== 'github' && format !== 'json') {
    process.stdout.write(redact(formatGithubOutput(findingsFromSarif(doc))));
  }

  if (summaryPath) {
    fs.appendFileSync(summaryPath, redact(markdownSummary(doc)), 'utf8');
  }
}

if (require.main === module) {
  writeActionReport({
    sarifPath: process.env.SARIF_PATH,
    format: process.env.INPUT_FORMAT || 'sarif',
    annotations: process.env.INPUT_ANNOTATIONS || 'true',
    stepSummary: process.env.GITHUB_STEP_SUMMARY,
    exitCode: process.env.EXIT_CODE,
  });
}

module.exports = {
  escapeData,
  escapeProperty,
  formatGithubAnnotation,
  formatGithubOutput,
  findingsFromSarif,
  humanSummary,
  markdownSummary,
  escapeCell,
  writeActionReport,
};
