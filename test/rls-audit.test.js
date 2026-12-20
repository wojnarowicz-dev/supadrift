'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const Ajv = require('ajv-draft-04');
const addFormats = require('ajv-formats');

const { auditRlsMigrations, buildRlsSarif, renderRlsReport } = require('../src/rls-audit');

const BIN = path.join(__dirname, '..', 'bin', 'supadrift.js');
const SARIF_SCHEMA = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'sarif-schema-2.1.0.json'), 'utf8')
);

function makeValidator() {
  const ajv = new Ajv({ allErrors: true, strict: false });
  addFormats(ajv);
  return ajv.compile(SARIF_SCHEMA);
}

function makeTempMigrations(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-rls-'));
  for (const [name, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), content, 'utf8');
  }
  return dir;
}

test('RLS audit: safe migrations produce 0 findings and valid empty SARIF 2.1.0', () => {
  const dir = makeTempMigrations({
    '20260101000000_safe.sql': [
      'CREATE TABLE public.profiles (id uuid PRIMARY KEY, bio text);',
      'ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "profiles_read_public" ON public.profiles FOR SELECT TO anon, authenticated USING (true);',
      'CREATE POLICY "profiles_update_own" ON public.profiles FOR UPDATE TO authenticated USING (auth.uid() = id) WITH CHECK (auth.uid() = id);',
      "CREATE FUNCTION public.safe_empty_sp() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $ BEGIN END; $;",
      'CREATE FUNCTION public.safe_explicit_sp() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN END; $$;',
      'CREATE FUNCTION public.invoker_fn() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  assert.equal(audit.findings.length, 0, JSON.stringify(audit.findings, null, 2));
  assert.equal(audit.counts.tables, 1);
  assert.equal(audit.counts.policies, 2);

  const { doc } = buildRlsSarif(audit, { baseDir: dir, version: '0.2.1' });
  const validate = makeValidator();
  assert.equal(validate(doc), true, JSON.stringify(validate.errors));
  assert.equal(doc.runs[0].results.length, 0);
  assert.match(renderRlsReport(audit), /CLEAN/);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: detects missing RLS, RLS with 0 policies, permissive write policies, and SECURITY DEFINER without search_path', () => {
  const dir = makeTempMigrations({
    '20260101000000_issues.sql': [
      'CREATE TABLE public.open_notes (id uuid PRIMARY KEY, body text);',
      '',
      'CREATE TABLE public.locked_items (id uuid PRIMARY KEY);',
      'ALTER TABLE public.locked_items ENABLE ROW LEVEL SECURITY;',
      '',
      'CREATE TABLE public.posts (id uuid PRIMARY KEY, author_id uuid);',
      'ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "posts_insert_any" ON public.posts FOR INSERT TO anon WITH CHECK (true);',
      'CREATE POLICY "posts_delete_any" ON public.posts FOR DELETE TO authenticated USING (true);',
      'CREATE POLICY "posts_all_public" ON public.posts FOR ALL TO public USING (true) WITH CHECK (true);',
      '',
      'CREATE FUNCTION public.unsafe_definer() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  const byRule = new Map();
  for (const f of audit.findings) {
    byRule.set(f.ruleId, (byRule.get(f.ruleId) || 0) + 1);
  }

  assert.equal(byRule.get('supadrift/rls-not-enabled'), 1);
  assert.equal(byRule.get('supadrift/rls-no-policies'), 1);
  assert.equal(byRule.get('supadrift/rls-permissive-write'), 3);
  assert.equal(byRule.get('supadrift/security-definer-missing-search-path'), 1);
  assert.equal(audit.counts.findings, 6);
  assert.equal(audit.counts.errors, 5);
  assert.equal(audit.counts.warnings, 1);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('CLI --rls --format sarif outputs valid OASIS SARIF 2.1.0 and exits 1 when findings exist', () => {
  const dir = makeTempMigrations({
    '20260101000000_cli.sql': [
      'CREATE TABLE public.unprotected (id int primary key);',
      'CREATE FUNCTION public.bad_fn() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;',
    ].join('\n'),
  });

  const r = spawnSync(process.execPath, [BIN, '--rls', '--migrations', dir, '--sarif-base', dir, '--format', 'sarif'], {
    encoding: 'utf8',
    timeout: 30000,
  });

  assert.equal(r.status, 1, 'Expected exit code 1 when findings exist; stderr: ' + r.stderr);
  const doc = JSON.parse(r.stdout);
  const validate = makeValidator();
  assert.equal(validate(doc), true, JSON.stringify(validate.errors));
  assert.equal(doc.version, '2.1.0');
  assert.equal(doc.runs[0].tool.driver.name, 'supadrift');
  assert.equal(doc.runs[0].results.length, 2);
  assert.equal(doc.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, '20260101000000_cli.sql');
  assert.ok(doc.runs[0].results[0].locations[0].physicalLocation.region.startLine >= 1);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: detects SQL comment bypass and always-true variants in USING / WITH CHECK', () => {
  const dir = makeTempMigrations({
    '20260102000000_comments.sql': [
      'CREATE TABLE public.docs (id uuid PRIMARY KEY, body text);',
      'ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "docs_ins_comment" ON public.docs FOR INSERT TO authenticated WITH CHECK (true -- allow all',
      ');',
      'CREATE POLICY "docs_upd_block_comment" ON public.docs FOR UPDATE TO anon USING (/* bypass */ true);',
      'CREATE POLICY "docs_del_not_false" ON public.docs FOR DELETE TO authenticated USING (NOT FALSE);',
      `CREATE POLICY "docs_ins_cast" ON public.docs FOR INSERT TO anon WITH CHECK ('t'::boolean);`,
      'CREATE POLICY "docs_upd_int_cast" ON public.docs FOR UPDATE TO authenticated USING (1 = 1::int);',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  const perm = audit.findings.filter((f) => f.ruleId === 'supadrift/rls-permissive-write');
  assert.equal(perm.length, 5, JSON.stringify(perm, null, 2));

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: flags SECURITY DEFINER with SET search_path = public (missing pg_temp) and reports accurate createdLine', () => {
  const dir = makeTempMigrations({
    '20260103000000_secdef.sql': [
      '-- line 1 comment',
      '-- line 2 comment',
      'CREATE TABLE public.items (id uuid PRIMARY KEY);',
      'ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "items_read" ON public.items FOR SELECT TO authenticated USING (true);',
      '',
      '-- line 7 comment',
      '-- line 8 comment',
      'CREATE FUNCTION public.missing_pg_temp() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN END; $$;',
      'CREATE FUNCTION public.pg_temp_first() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_temp, public AS $$ BEGIN END; $$;',
      'CREATE FUNCTION public.safe_fn() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN END; $$;',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  const secdef = audit.findings.filter((f) => f.ruleId === 'supadrift/security-definer-missing-search-path');
  assert.equal(secdef.length, 2, JSON.stringify(secdef, null, 2));

  const f1 = secdef.find((f) => f.object.includes('missing_pg_temp'));
  const f2 = secdef.find((f) => f.object.includes('pg_temp_first'));
  assert.ok(f1, 'missing_pg_temp should be flagged');
  assert.equal(f1.line, 9, 'expected accurate createdLine 9, got ' + f1.line);
  assert.ok(f2, 'pg_temp_first should be flagged');
  assert.equal(f2.line, 10, 'expected accurate createdLine 10, got ' + f2.line);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('CLI --help documents --rls, --format, --sarif, and --mcp', () => {
  const r = spawnSync(process.execPath, [BIN, '--help'], { encoding: 'utf8', timeout: 15000 });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /--rls/);
  assert.match(r.stdout, /--format/);
  assert.match(r.stdout, /--sarif/);
  assert.match(r.stdout, /--mcp/);
});

test('RLS audit: SARIF locations follow ALTER POLICY, CREATE OR REPLACE, and ALTER FUNCTION', () => {
  const dir = makeTempMigrations({
    '20260101000000_create.sql': [
      'CREATE TABLE public.docs (id uuid PRIMARY KEY, body text);',
      'ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "docs_update" ON public.docs FOR UPDATE TO authenticated USING (auth.uid() = id) WITH CHECK (auth.uid() = id);',
      "CREATE FUNCTION public.guard(p_id uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$ BEGIN END; $$;",
    ].join('\n'),
    '20260102000000_alter.sql': [
      '-- later policy rewrite',
      'ALTER POLICY "docs_update" ON public.docs USING (true) WITH CHECK (true);',
      '',
      'CREATE OR REPLACE FUNCTION public.guard(p_id uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;',
    ].join('\n'),
    '20260103000000_alter_fn.sql': [
      '-- later function attribute change',
      'ALTER FUNCTION public.guard(uuid) SECURITY DEFINER;',
      'ALTER FUNCTION public.guard(uuid) RESET ALL;',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  const policy = audit.findings.find((f) => f.ruleId === 'supadrift/rls-permissive-write');
  assert.ok(policy, JSON.stringify(audit.findings, null, 2));
  assert.equal(policy.file, '20260102000000_alter.sql');
  assert.equal(policy.line, 2);

  const fn = audit.findings.find((f) => f.ruleId === 'supadrift/security-definer-missing-search-path');
  assert.ok(fn, JSON.stringify(audit.findings, null, 2));
  assert.equal(fn.file, '20260103000000_alter_fn.sql');
  assert.equal(fn.line, 3);

  const { doc } = buildRlsSarif(audit, { baseDir: dir, version: '0.2.1' });
  const policyResult = doc.runs[0].results.find((r) => r.ruleId === 'supadrift/rls-permissive-write');
  const fnResult = doc.runs[0].results.find((r) => r.ruleId === 'supadrift/security-definer-missing-search-path');
  assert.equal(policyResult.locations[0].physicalLocation.artifactLocation.uri, '20260102000000_alter.sql');
  assert.equal(policyResult.locations[0].physicalLocation.region.startLine, 2);
  assert.equal(fnResult.locations[0].physicalLocation.artifactLocation.uri, '20260103000000_alter_fn.sql');
  assert.equal(fnResult.locations[0].physicalLocation.region.startLine, 3);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: disabled RLS is reported as disabled and points at DISABLE ROW LEVEL SECURITY', () => {
  const dir = makeTempMigrations({
    '20260101000000_create.sql': [
      'CREATE TABLE public.notes (id uuid PRIMARY KEY);',
      'ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "notes_read" ON public.notes FOR SELECT TO authenticated USING (true);',
    ].join('\n'),
    '20260102000000_disable.sql': [
      '-- turn RLS back off',
      'ALTER TABLE public.notes DISABLE ROW LEVEL SECURITY;',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  const finding = audit.findings.find((f) => f.ruleId === 'supadrift/rls-not-enabled');
  assert.ok(finding, JSON.stringify(audit.findings, null, 2));
  assert.match(finding.message, /disabled/i);
  assert.doesNotMatch(finding.message, /created without/i);
  assert.equal(finding.file, '20260102000000_disable.sql');
  assert.equal(finding.line, 2);

  const { doc } = buildRlsSarif(audit, { baseDir: dir, version: '0.2.1' });
  const result = doc.runs[0].results.find((r) => r.ruleId === 'supadrift/rls-not-enabled');
  assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, '20260102000000_disable.sql');
  assert.equal(result.locations[0].physicalLocation.region.startLine, 2);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: allowSearchPath accepts a bare function name and a compact signature key', () => {
  const dir = makeTempMigrations({
    '20260101000000_fn.sql': [
      'CREATE TABLE public.ok (id uuid PRIMARY KEY);',
      'ALTER TABLE public.ok ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "ok_read" ON public.ok FOR SELECT TO authenticated USING (true);',
      'CREATE FUNCTION public.cron_only(p_id uuid, p_tag text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;',
    ].join('\n'),
  });

  const bare = auditRlsMigrations(dir, { allowSearchPath: ['cron_only'] });
  assert.equal(
    bare.findings.filter((f) => f.ruleId === 'supadrift/security-definer-missing-search-path').length,
    0,
    JSON.stringify(bare.findings, null, 2)
  );

  const compact = auditRlsMigrations(dir, { allowSearchPath: ['public.cron_only(uuid,text)'] });
  assert.equal(
    compact.findings.filter((f) => f.ruleId === 'supadrift/security-definer-missing-search-path').length,
    0,
    JSON.stringify(compact.findings, null, 2)
  );

  const spaced = auditRlsMigrations(dir, { allowSearchPath: ['public.cron_only(uuid, text)'] });
  assert.equal(spaced.findings.filter((f) => f.ruleId === 'supadrift/security-definer-missing-search-path').length, 0);

  const unmatched = auditRlsMigrations(dir, { allowSearchPath: ['other_fn'] });
  assert.equal(
    unmatched.findings.filter((f) => f.ruleId === 'supadrift/security-definer-missing-search-path').length,
    1
  );

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: omitted write predicates default to true and are reported', () => {
  const dir = makeTempMigrations({
    '20260101000000_omit.sql': [
      'CREATE TABLE public.docs (id uuid PRIMARY KEY);',
      'ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "docs_insert_open" ON public.docs FOR INSERT TO authenticated;',
      'CREATE POLICY "docs_delete_open" ON public.docs FOR DELETE TO anon;',
      'CREATE POLICY "docs_update_open" ON public.docs FOR UPDATE TO authenticated;',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  const perm = audit.findings.filter((f) => f.ruleId === 'supadrift/rls-permissive-write');
  assert.equal(perm.length, 3, JSON.stringify(perm, null, 2));
  assert.ok(perm.some((f) => /docs_insert_open/.test(f.object)));
  assert.ok(perm.some((f) => /docs_delete_open/.test(f.object)));
  assert.ok(perm.some((f) => /docs_update_open/.test(f.object)));

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: RESET search_path reopens a SECURITY DEFINER finding at the RESET line', () => {
  const dir = makeTempMigrations({
    '20260101000000_fn.sql': [
      'CREATE TABLE public.ok (id uuid PRIMARY KEY);',
      'ALTER TABLE public.ok ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "ok_read" ON public.ok FOR SELECT TO authenticated USING (true);',
      "CREATE FUNCTION public.guard() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$ BEGIN END; $$;",
    ].join('\n'),
    '20260102000000_reset.sql': [
      'ALTER FUNCTION public.guard() SET work_mem = "64MB";',
      'ALTER FUNCTION public.guard() RESET search_path;',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  const fn = audit.findings.find((f) => f.ruleId === 'supadrift/security-definer-missing-search-path');
  assert.ok(fn, JSON.stringify(audit.findings, null, 2));
  assert.equal(fn.file, '20260102000000_reset.sql');
  assert.equal(fn.line, 2);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: unrelated ALTER FUNCTION SET does not move the search_path finding', () => {
  const dir = makeTempMigrations({
    '20260101000000_fn.sql': [
      'CREATE TABLE public.ok (id uuid PRIMARY KEY);',
      'ALTER TABLE public.ok ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "ok_read" ON public.ok FOR SELECT TO authenticated USING (true);',
      'CREATE FUNCTION public.guard() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;',
    ].join('\n'),
    '20260102000000_workmem.sql': [
      'ALTER FUNCTION public.guard() SET work_mem = "64MB";',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  const fn = audit.findings.find((f) => f.ruleId === 'supadrift/security-definer-missing-search-path');
  assert.ok(fn, JSON.stringify(audit.findings, null, 2));
  assert.equal(fn.file, '20260101000000_fn.sql');
  assert.equal(fn.line, 4);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: zero-policy findings point at later ENABLE RLS or DROP POLICY', () => {
  const enabledLater = makeTempMigrations({
    '20260101000000_create.sql': [
      'CREATE TABLE public.locked (id uuid PRIMARY KEY);',
    ].join('\n'),
    '20260102000000_enable.sql': [
      'ALTER TABLE public.locked ENABLE ROW LEVEL SECURITY;',
    ].join('\n'),
  });
  const later = auditRlsMigrations(enabledLater);
  const enabled = later.findings.find((f) => f.ruleId === 'supadrift/rls-no-policies');
  assert.ok(enabled, JSON.stringify(later.findings, null, 2));
  assert.equal(enabled.file, '20260102000000_enable.sql');
  assert.equal(enabled.line, 1);
  fs.rmSync(enabledLater, { recursive: true, force: true });

  const dropped = makeTempMigrations({
    '20260101000000_create.sql': [
      'CREATE TABLE public.locked (id uuid PRIMARY KEY);',
      'ALTER TABLE public.locked ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "locked_read" ON public.locked FOR SELECT TO authenticated USING (true);',
    ].join('\n'),
    '20260102000000_drop.sql': [
      'DROP POLICY "locked_read" ON public.locked;',
    ].join('\n'),
  });
  const afterDrop = auditRlsMigrations(dropped);
  const gone = afterDrop.findings.find((f) => f.ruleId === 'supadrift/rls-no-policies');
  assert.ok(gone, JSON.stringify(afterDrop.findings, null, 2));
  assert.equal(gone.file, '20260102000000_drop.sql');
  assert.equal(gone.line, 1);
  fs.rmSync(dropped, { recursive: true, force: true });
});

test('RLS audit: DROP POLICY IF EXISTS of a missing policy does not move the zero-policy location', () => {
  const dir = makeTempMigrations({
    '20260101000000_create.sql': [
      'CREATE TABLE public.locked (id uuid PRIMARY KEY);',
      'ALTER TABLE public.locked ENABLE ROW LEVEL SECURITY;',
    ].join('\n'),
    '20260102000000_noop.sql': [
      'DROP POLICY IF EXISTS "missing" ON public.locked;',
    ].join('\n'),
  });

  const audit = auditRlsMigrations(dir);
  const finding = audit.findings.find((f) => f.ruleId === 'supadrift/rls-no-policies');
  assert.ok(finding, JSON.stringify(audit.findings, null, 2));
  assert.equal(finding.file, '20260101000000_create.sql');
  assert.equal(finding.line, 2);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('RLS audit: ALTER POLICY without CREATE does not treat omitted clauses as true', () => {
  const roleOnly = makeTempMigrations({
    '20260101000000_alter.sql': [
      'CREATE TABLE public.docs (id uuid PRIMARY KEY, owner uuid);',
      'ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;',
      'ALTER POLICY "docs_update" ON public.docs TO authenticated;',
    ].join('\n'),
  });
  const roleAudit = auditRlsMigrations(roleOnly);
  assert.equal(
    roleAudit.findings.filter((f) => f.ruleId === 'supadrift/rls-permissive-write').length,
    0,
    JSON.stringify(roleAudit.findings, null, 2)
  );
  fs.rmSync(roleOnly, { recursive: true, force: true });

  const checkOnly = makeTempMigrations({
    '20260101000000_alter.sql': [
      'CREATE TABLE public.docs (id uuid PRIMARY KEY, owner uuid);',
      'ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;',
      'ALTER POLICY "docs_update" ON public.docs WITH CHECK (auth.uid() = owner);',
    ].join('\n'),
  });
  const checkAudit = auditRlsMigrations(checkOnly);
  assert.equal(
    checkAudit.findings.filter((f) => f.ruleId === 'supadrift/rls-permissive-write').length,
    0,
    JSON.stringify(checkAudit.findings, null, 2)
  );
  fs.rmSync(checkOnly, { recursive: true, force: true });

  const explicitTrue = makeTempMigrations({
    '20260101000000_alter.sql': [
      'CREATE TABLE public.docs (id uuid PRIMARY KEY, owner uuid);',
      'ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;',
      'ALTER POLICY "docs_update" ON public.docs USING (true);',
    ].join('\n'),
  });
  const trueAudit = auditRlsMigrations(explicitTrue);
  const perm = trueAudit.findings.filter((f) => f.ruleId === 'supadrift/rls-permissive-write');
  assert.equal(perm.length, 1, JSON.stringify(trueAudit.findings, null, 2));
  fs.rmSync(explicitTrue, { recursive: true, force: true });
});
