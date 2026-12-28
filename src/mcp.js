'use strict';

const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { auditRlsMigrations, buildRlsSarif, renderRlsReport } = require('./rls-audit');
const { buildExpected } = require('./expected');
const { loadConfigFile } = require('./config');
const { resolveSqlMigrationsDir } = require('./migrations-dir');

/** @type {unknown} */
const PKG_RAW = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
if (!PKG_RAW || typeof PKG_RAW !== 'object'
  || typeof (/** @type {{ name?: unknown }} */ (PKG_RAW).name) !== 'string'
  || typeof (/** @type {{ version?: unknown }} */ (PKG_RAW).version) !== 'string') {
  throw new Error('invalid package.json');
}
const PKG = {
  name: /** @type {{ name: string }} */ (PKG_RAW).name,
  version: /** @type {{ version: string }} */ (PKG_RAW).version,
};
const PROTOCOL_VERSION = '2024-11-05';

const TOOLS = [
  {
    name: 'supadrift_rls_audit',
    description: 'Audit SQL migration files offline for missing Row Level Security (RLS), tables with RLS enabled and zero policies, overly permissive write policies (USING (true) / WITH CHECK (true)), and SECURITY DEFINER functions missing SET search_path.',
    inputSchema: {
      type: 'object',
      properties: {
        migrationsDir: {
          type: 'string',
          description: 'Path to the SQL migrations directory (e.g. "supabase/migrations").',
        },
        schemas: {
          type: 'array',
          items: { type: 'string' },
          description: 'PostgreSQL schemas to audit (default: ["public"]).',
        },
        asOf: {
          type: 'string',
          description: 'Optional migration filename cutoff (inclusive).',
        },
        format: {
          type: 'string',
          enum: ['json', 'sarif', 'text'],
          description: 'Output format (default: "json").',
        },
      },
      required: ['migrationsDir'],
    },
  },
  {
    name: 'supadrift_inspect_migrations',
    description: 'Parse Supabase SQL migrations offline and return an inventory of declared tables (with RLS status), policies, and SECURITY DEFINER functions.',
    inputSchema: {
      type: 'object',
      properties: {
        migrationsDir: {
          type: 'string',
          description: 'Path to the SQL migrations directory.',
        },
        schemas: {
          type: 'array',
          items: { type: 'string' },
          description: 'PostgreSQL schemas to include (default: ["public"]).',
        },
        asOf: {
          type: 'string',
          description: 'Optional migration filename cutoff (inclusive).',
        },
      },
      required: ['migrationsDir'],
    },
  },
];

/**
 * @param {unknown} name
 * @param {Record<string, unknown>} [args]
 */
function handleToolCall(name, args = {}) {
  if (name === 'supadrift_rls_audit') {
    const dir = args.migrationsDir;
    if (!dir || typeof dir !== 'string') {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Missing required argument: migrationsDir' }],
      };
    }
    const requested = path.resolve(dir);
    if (!fs.existsSync(requested) || !fs.statSync(requested).isDirectory()) {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Migrations directory not found: ' + requested }],
      };
    }
    let resolved;
    try {
      resolved = resolveSqlMigrationsDir(requested).dir;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        isError: true,
        content: [{ type: 'text', text: message }],
      };
    }
    const loaded = loadConfigFile({
      cwd: process.cwd(),
      migrationsDir: resolved,
      lang: 'en',
    });
    const lists = loaded ? loaded.lists : { allowNoPolicy: [], allowSearchPath: [] };
    const audit = auditRlsMigrations(resolved, {
      schemas: Array.isArray(args.schemas) && args.schemas.length
        ? args.schemas.filter((s) => typeof s === 'string')
        : ['public'],
      asOf: typeof args.asOf === 'string' ? args.asOf : null,
      allowNoPolicy: lists.allowNoPolicy,
      allowSearchPath: lists.allowSearchPath,
    });
    const format = args.format || 'json';
    if (format !== 'json' && format !== 'sarif' && format !== 'text') {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Invalid format "' + format + '" (supported: json, sarif, text)' }],
      };
    }
    let text;
    if (format === 'sarif') {
      const { doc } = buildRlsSarif(audit, { baseDir: process.cwd(), version: PKG.version });
      text = JSON.stringify(doc, null, 2);
    } else if (format === 'text') {
      text = renderRlsReport(audit);
    } else {
      text = JSON.stringify(audit, null, 2);
    }
    return { content: [{ type: 'text', text }] };
  }

  if (name === 'supadrift_inspect_migrations') {
    const dir = args.migrationsDir;
    if (!dir || typeof dir !== 'string') {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Missing required argument: migrationsDir' }],
      };
    }
    const requested = path.resolve(dir);
    if (!fs.existsSync(requested) || !fs.statSync(requested).isDirectory()) {
      return {
        isError: true,
        content: [{ type: 'text', text: 'Migrations directory not found: ' + requested }],
      };
    }
    let resolved;
    try {
      resolved = resolveSqlMigrationsDir(requested).dir;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        isError: true,
        content: [{ type: 'text', text: message }],
      };
    }
    const schemas = Array.isArray(args.schemas) && args.schemas.length
      ? args.schemas.filter((s) => typeof s === 'string')
      : ['public'];
    const expected = buildExpected(resolved, {
      schemas: schemas.length ? schemas : ['public'],
      asOf: typeof args.asOf === 'string' ? args.asOf : null,
    });
    const summary = {
      migrationsDir: resolved,
      files: expected.files,
      tables: Array.from(expected.tables.values())
        .filter((t) => t.declared)
        .map((t) => ({
          schema: t.schema,
          name: t.name,
          rls: Boolean(t.rls),
          forceRls: Boolean(t.force),
          file: t.createdIn || t.declaredIn || null,
          line: t.createdLine || t.declaredLine || 1,
        })),
      policies: Array.from(expected.policies.values()).map((p) => ({
        schema: p.schema,
        table: p.table,
        name: p.name,
        cmd: p.cmd,
        roles: p.roles,
        permissive: p.permissive !== false,
        using: p.usingRaw || p.using || null,
        check: p.checkRaw || p.check || null,
        file: p.createdIn || null,
        line: p.line || 1,
      })),
      functions: Array.from(expected.functions.values())
        .filter((f) => f.declared)
        .map((f) => ({
          schema: f.schema,
          name: f.name,
          signature: f.text,
          securityDefiner: Boolean(f.securityDefiner),
          searchPath: f.searchPath || null,
          file: f.createdIn || f.declaredIn || null,
          line: f.createdLine || f.line || f.declaredLine || 1,
        })),
    };
    return { content: [{ type: 'text', text: JSON.stringify(summary, null, 2) }] };
  }

  return {
    isError: true,
    content: [{ type: 'text', text: 'Unknown tool: ' + name }],
  };
}

/**
 * @param {unknown} msg
 */
function handleMessage(msg) {
  const incoming = msg && typeof msg === 'object' && !Array.isArray(msg)
    ? /** @type {{ jsonrpc?: unknown, method?: unknown, id?: unknown }} */ (msg)
    : null;
  if (!incoming || incoming.jsonrpc !== '2.0' || typeof incoming.method !== 'string' || !incoming.method) {
    return {
      jsonrpc: '2.0',
      id: incoming && incoming.id !== undefined ? incoming.id : null,
      error: { code: -32600, message: 'Invalid Request' },
    };
  }

  const rec = /** @type {{ id?: unknown, method: string, params?: unknown }} */ (msg);
  const { id, method, params } = rec;

  // JSON-RPC 2.0 notifications omit id and must not receive a response
  if (id === undefined) {
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: PKG.name, version: PKG.version },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }

  if (method === 'tools/call') {
    const paramRec = params && typeof params === 'object' && !Array.isArray(params)
      ? /** @type {{ name?: unknown, arguments?: unknown }} */ (params)
      : {};
    const toolName = paramRec.name;
    const toolArgs = paramRec.arguments && typeof paramRec.arguments === 'object' && !Array.isArray(paramRec.arguments)
      ? /** @type {Record<string, unknown>} */ (paramRec.arguments)
      : {};
    try {
      const result = handleToolCall(toolName, toolArgs);
      return { jsonrpc: '2.0', id, result };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
        },
      };
    }
  }

  if (id === undefined) return null;
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: 'Method not found: ' + method },
  };
}

function startMcpServer(input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    /** @type {unknown} */
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      const errResp = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      };
      output.write(JSON.stringify(errResp) + '\n');
      return;
    }
    const resp = handleMessage(msg);
    if (resp !== null) {
      output.write(JSON.stringify(resp) + '\n');
    }
  });
  rl.on('error', (err) => {
    process.stderr.write('[supadrift mcp] stream error: ' + err.message + '\n');
  });
  return rl;
}

module.exports = { startMcpServer, handleMessage, TOOLS };
