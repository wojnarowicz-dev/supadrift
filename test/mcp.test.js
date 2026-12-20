'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const BIN = path.join(__dirname, '..', 'bin', 'supadrift.js');

function runMcpSession(args, messages) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN, ...args], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (code) => {
      const lines = stdout.split(/\r?\n/).filter((l) => l.trim().length > 0);
      const responses = lines.map((l) => JSON.parse(l));
      resolve({ code, responses, stderr });
    });

    for (const msg of messages) {
      child.stdin.write(JSON.stringify(msg) + '\n');
    }
    child.stdin.end();
  });
}

test('MCP stdio server handles initialize, ping, tools/list, and tools/call', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-mcp-'));
  fs.writeFileSync(path.join(dir, '20260101000000_init.sql'), [
    'CREATE TABLE public.accounts (id uuid PRIMARY KEY);',
    'CREATE FUNCTION public.risky() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;',
  ].join('\n'), 'utf8');

  const { code, responses, stderr } = await runMcpSession(['--mcp'], [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0.0' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'ping' },
    { jsonrpc: '2.0', id: 3, method: 'tools/list' },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'supadrift_rls_audit', arguments: { migrationsDir: dir, format: 'json' } } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'supadrift_rls_audit', arguments: { migrationsDir: dir, format: 'sarif' } } },
    { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'supadrift_inspect_migrations', arguments: { migrationsDir: dir } } },
  ]);

  assert.equal(code, 0, 'stderr: ' + stderr);
  assert.equal(stderr, '');
  assert.equal(responses.length, 6);

  assert.equal(responses[0].id, 1);
  assert.equal(responses[0].result.serverInfo.name, 'supadrift');
  assert.equal(responses[1].id, 2);
  assert.deepEqual(responses[1].result, {});

  assert.equal(responses[2].id, 3);
  const toolNames = responses[2].result.tools.map((t) => t.name);
  assert.ok(toolNames.includes('supadrift_rls_audit'));
  assert.ok(toolNames.includes('supadrift_inspect_migrations'));

  const auditPayload = JSON.parse(responses[3].result.content[0].text);
  assert.equal(auditPayload.counts.findings, 2);

  const sarifPayload = JSON.parse(responses[4].result.content[0].text);
  assert.equal(sarifPayload.version, '2.1.0');
  assert.equal(sarifPayload.runs[0].results.length, 2);

  const inspectPayload = JSON.parse(responses[5].result.content[0].text);
  assert.equal(inspectPayload.tables.length, 1);
  assert.equal(inspectPayload.functions.length, 1);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('MCP stdio server also works via mcp subcommand', async () => {
  const { code, responses } = await runMcpSession(['mcp'], [
    { jsonrpc: '2.0', id: 1, method: 'ping' },
  ]);
  assert.equal(code, 0);
  assert.equal(responses.length, 1);
  assert.deepEqual(responses[0].result, {});
});

test('MCP stdio server obeys JSON-RPC 2.0 notifications, missing method (-32600), invalid format, and accurate line numbers', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-mcp-reg-'));
  fs.writeFileSync(path.join(dir, '20260104000000_lines.sql'), [
    '-- line 1',
    '-- line 2',
    'CREATE TABLE public.orders (id uuid PRIMARY KEY);',
    '-- line 4',
    '-- line 5',
    'CREATE FUNCTION public.late_fn() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;',
  ].join('\n'), 'utf8');

  const { code, responses, stderr } = await runMcpSession(['--mcp'], [
    // Notification without id MUST NOT produce a response
    { jsonrpc: '2.0', method: 'ping' },
    // Missing method MUST return -32600 Invalid Request
    { jsonrpc: '2.0', id: 10 },
    // Invalid format MUST return isError: true
    { jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'supadrift_rls_audit', arguments: { migrationsDir: dir, format: 'xml' } } },
    // Inspect migrations MUST report accurate createdLine
    { jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'supadrift_inspect_migrations', arguments: { migrationsDir: dir } } },
  ]);

  assert.equal(code, 0, 'stderr: ' + stderr);
  assert.equal(responses.length, 3, 'notification without id must not emit response: ' + JSON.stringify(responses));

  assert.equal(responses[0].id, 10);
  assert.equal(responses[0].error.code, -32600);

  assert.equal(responses[1].id, 11);
  assert.equal(responses[1].result.isError, true);

  assert.equal(responses[2].id, 12);
  const inspected = JSON.parse(responses[2].result.content[0].text);
  assert.equal(inspected.tables[0].line, 3);
  assert.equal(inspected.functions[0].line, 6);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('MCP supadrift_rls_audit honors allowNoPolicy and allowSearchPath from supadrift.json', async () => {
  const project = fs.mkdtempSync(path.join(os.tmpdir(), 'supadrift-mcp-cfg-'));
  const migrations = path.join(project, 'supabase', 'migrations');
  fs.mkdirSync(migrations, { recursive: true });
  fs.writeFileSync(path.join(migrations, '20260101000000_cfg.sql'), [
    'CREATE TABLE public.quota_usage (id uuid PRIMARY KEY);',
    'ALTER TABLE public.quota_usage ENABLE ROW LEVEL SECURITY;',
    'CREATE FUNCTION public.cron_only() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;',
  ].join('\n'), 'utf8');
  fs.writeFileSync(path.join(project, 'supadrift.json'), JSON.stringify({
    allowNoPolicy: ['public.quota_usage'],
    allowSearchPath: ['cron_only'],
  }, null, 2) + '\n', 'utf8');

  const { code, responses, stderr } = await runMcpSession(['--mcp'], [
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'supadrift_rls_audit', arguments: { migrationsDir: migrations, format: 'json' } } },
  ]);

  assert.equal(code, 0, 'stderr: ' + stderr);
  const auditPayload = JSON.parse(responses[0].result.content[0].text);
  assert.equal(auditPayload.counts.findings, 0, JSON.stringify(auditPayload.findings, null, 2));

  fs.rmSync(project, { recursive: true, force: true });
});
