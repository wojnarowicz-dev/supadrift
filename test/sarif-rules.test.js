'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const Ajv = require('ajv-draft-04');
const addFormats = require('ajv-formats');

const { RULES } = require('../src/rules');
const { RLS_RULES, auditRlsMigrations, buildRlsSarif } = require('../src/rls-audit');
const { helpUriForRule } = require('../src/rule-meta');
const { buildSarif } = require('../src/sarif');
const { buildExpected } = require('../src/expected');
const { introspect } = require('../src/introspect');
const { compare } = require('../src/compare');

const SCHEMA = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'sarif-schema-2.1.0.json'), 'utf8')
);

function validator() {
  const ajv = new Ajv({ allErrors: true, strict: false });
  addFormats(ajv);
  return ajv.compile(SCHEMA);
}

function assertRuleMetadata(rule) {
  assert.equal(typeof rule.helpUri, 'string', rule.id + ' helpUri');
  assert.match(rule.helpUri, /^https:\/\//, rule.id + ' helpUri must be https');
  assert.ok(rule.help && typeof rule.help.text === 'string' && rule.help.text.length > 10, rule.id + ' help.text');
  assert.ok(rule.help && typeof rule.help.markdown === 'string' && rule.help.markdown.length > 10, rule.id + ' help.markdown');
  assert.ok(rule.properties, rule.id + ' properties');
  assert.match(String(rule.properties['security-severity']), /^\d+(\.\d+)?$/, rule.id + ' security-severity');
  const score = Number(rule.properties['security-severity']);
  assert.ok(score >= 0 && score <= 10, rule.id + ' security-severity range');
  assert.ok(Array.isArray(rule.properties.tags) && rule.properties.tags.length > 0, rule.id + ' tags');
  assert.equal(rule.properties.precision, 'high', rule.id + ' precision');
}

function sarifRuleFromCatalog(rule) {
  return {
    id: rule.id,
    name: rule.name,
    shortDescription: { text: rule.short },
    fullDescription: { text: rule.full },
    helpUri: rule.helpUri,
    help: rule.help,
    properties: rule.properties,
    defaultConfiguration: { level: rule.defaultLevel || 'note' },
  };
}

function helpAnchorFromUri(helpUri) {
  const hash = String(helpUri).lastIndexOf('#');
  return hash === -1 ? '' : String(helpUri).slice(hash + 1);
}

test('every catalog helpUri ends with a docs/reference.md rule anchor', () => {
  const reference = fs.readFileSync(path.join(__dirname, '..', 'docs', 'reference.md'), 'utf8');
  const rules = RULES.concat(RLS_RULES);
  assert.ok(rules.length > 0);
  for (const rule of rules) {
    assert.match(rule.helpUri, /#rule-[a-z0-9-]+$/, rule.id + ' helpUri must end with #<anchor>');
    const anchor = helpAnchorFromUri(rule.helpUri);
    assert.match(
      reference,
      new RegExp('<a id="' + anchor.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '"></a>'),
      rule.id + ' anchor ' + anchor + ' must exist in docs/reference.md'
    );
  }
  assert.equal(
    helpUriForRule('supadrift/rls-audit/public'),
    'https://github.com/wojnarowicz-dev/supadrift/blob/main/docs/reference.md#rule-rls-audit'
  );
  assert.match(reference, /<a id="rule-rls-audit"><\/a>/);
});

test('every drift catalog rule carries SARIF helpUri, help, and GitHub properties', () => {
  assert.ok(RULES.length > 0);
  for (const rule of RULES) assertRuleMetadata(rule);
});

test('every RLS catalog rule carries SARIF helpUri, help, and GitHub properties', () => {
  assert.ok(RLS_RULES.length > 0);
  for (const rule of RLS_RULES) assertRuleMetadata(rule);
});

test('RLS SARIF rule definitions include helpUri, help, and security-severity', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-sarif-rules-'));
  fs.writeFileSync(
    path.join(dir, '20260101000000_open.sql'),
    'CREATE TABLE public.unprotected (id int primary key);\n',
    'utf8'
  );
  try {
    const audit = auditRlsMigrations(dir);
    const { doc } = buildRlsSarif(audit, { baseDir: dir, version: '0.3.0' });
    const validate = validator();
    assert.equal(validate(doc), true, JSON.stringify(validate.errors));
    assert.ok(doc.runs[0].tool.driver.rules.length > 0);
    for (const rule of doc.runs[0].tool.driver.rules) assertRuleMetadata(rule);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('drift SARIF rule definitions include helpUri, help, and security-severity', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-sarif-drift-rules-'));
  fs.writeFileSync(
    path.join(dir, '20260101000000_fn.sql'),
    'CREATE FUNCTION public.only_in_migrations() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;\n',
    'utf8'
  );
  try {
    const expected = buildExpected(dir, { schemas: ['public'] });
    const actual = await introspect({ query: async () => [], close: async () => {} }, { schemas: ['public'] });
    const ctx = {
      result: compare(expected.functions, actual.functions),
      intent: [],
      tableResult: null,
      policyResult: null,
      secdef: [],
      tableGrants: [],
      triggerResult: null,
      eventTriggerResult: null,
      rlsIntent: [],
      expectedInfo: expected,
      actualInfo: { functions: actual.functions, tables: new Map(), policies: new Map() },
      target: '(test)',
      options: { migrationsDir: dir, schemas: ['public'], asOf: null },
    };
    const { doc, findingCount } = buildSarif(ctx, {
      baseDir: dir, migrationsDir: dir, version: '0.3.0',
    });
    assert.ok(findingCount > 0);
    const validate = validator();
    assert.equal(validate(doc), true, JSON.stringify(validate.errors));
    for (const rule of doc.runs[0].tool.driver.rules) assertRuleMetadata(rule);
    for (const rule of RULES) {
      const emitted = sarifRuleFromCatalog(rule);
      assert.equal(emitted.helpUri, rule.helpUri);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
