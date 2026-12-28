'use strict';

/**
 * Shared JSDoc contracts for the CLI, migration model, and report shapes.
 * Runtime code does not import this module; other files reference these names
 * with `@typedef {import('./types').Name}`.
 */

/**
 * @typedef {'en' | 'pl'} Lang
 */

/**
 * @typedef {'text' | 'json' | 'sarif' | 'github'} OutputFormat
 */

/**
 * @typedef {{
 *   migrationsDir: string | null,
 *   viaCli: boolean,
 *   workdir: string | null,
 *   schemas: string[],
 *   asOf: string | null,
 *   only: string | null,
 *   ignoreRoles: string[],
 *   intent: boolean,
 *   tables: boolean,
 *   policies: boolean,
 *   secdef: boolean,
 *   grants: boolean,
 *   triggers: boolean,
 *   policyExpr: boolean,
 *   config: string | null,
 *   hideTarget: boolean,
 *   sarifFile: string | null,
 *   sarifBase: string | null,
 *   allowOwnerOnly: string[],
 *   allowNoPolicy: string[],
 *   allowSearchPath: string[],
 *   allowManual: string[],
 *   fixFile: string | null,
 *   showFix: boolean,
 *   json: boolean,
 *   format: OutputFormat | null,
 *   rls: boolean,
 *   mcp: boolean,
 *   envFile: string | null,
 *   help: boolean,
 *   lang: Lang,
 *   version: boolean,
 *   quiet: boolean,
 *   debug: boolean,
 *   configFile?: string | null
 * }} CliOptions
 */

/**
 * @typedef {{
 *   allowOwnerOnly: string[],
 *   allowNoPolicy: string[],
 *   allowSearchPath: string[],
 *   allowManual: string[],
 *   ignoreRoles: string[]
 * }} ConfigLists
 */

/**
 * @typedef {{ t: 'word' | 'str' | 'dollar' | 'num' | 'punct', v: string, q?: boolean, pos: number, line: number }} Token
 */

/**
 * @typedef {{ kind: string, line: number, tag?: string, depth?: number }} TokenIssue
 */

/**
 * @typedef {{ tokens: Token[], line: number, start: number, end: number }} Statement
 */

/**
 * @typedef {{ execute: boolean, grantOption: boolean, grantor?: string }} AclPriv
 */

/**
 * @typedef {{ file: string, line: number, kind: string, roles?: string[] }} Touch
 */

/**
 * @typedef {{ values: string[] | null, fromCurrent: boolean }} FunctionSetting
 */

/**
 * @typedef {{
 *   key: string,
 *   schema: string,
 *   name: string,
 *   argtypes: string[] | null,
 *   text: string,
 *   kind: string,
 *   returns: string | null,
 *   body: string | null,
 *   securityDefiner: boolean,
 *   settings: Map<string, FunctionSetting>,
 *   searchPath: string[] | null,
 *   declared: boolean,
 *   createdIn: string | null,
 *   createdLine: number,
 *   lastChangedIn: string | null,
 *   lastChangedLine: number,
 *   replacedIn: string[],
 *   owner: string | null,
 *   acl: Map<string, AclPriv>,
 *   touched: Touch[],
 *   aclIsDefault?: boolean,
 *   declaredIn?: string | null,
 *   declaredLine?: number,
 *   line?: number
 * }} FunctionRecord
 */

/**
 * @typedef {{
 *   op: 'grant' | 'revoke',
 *   all: boolean,
 *   privs: string[],
 *   columnPrivs: { name: string, columns: string[] | null }[],
 *   roles: string[],
 *   file: string,
 *   line: number
 * }} TableGrantOp
 */

/**
 * @typedef {{
 *   key: string,
 *   schema: string,
 *   name: string,
 *   rls: boolean,
 *   force: boolean,
 *   declared: boolean,
 *   createdIn: string | null,
 *   createdLine: number,
 *   lastPolicyFile: string | null,
 *   lastPolicyLine: number,
 *   touched: Touch[],
 *   ops: TableGrantOp[],
 *   columns?: string[],
 *   inheritsFrom?: string[],
 *   columnsUnknown?: boolean,
 *   owner?: string,
 *   partitioned?: boolean,
 *   acl?: Map<string, Set<string>>,
 *   aclIsDefault?: boolean,
 *   declaredIn?: string | null,
 *   declaredLine?: number
 * }} TableRecord
 */

/**
 * @typedef {{
 *   key: string,
 *   schema: string,
 *   table: string,
 *   name: string,
 *   permissive: boolean,
 *   cmd: string,
 *   roles: string[],
 *   using: string | null,
 *   usingRaw: string | null,
 *   check: string | null,
 *   checkRaw: string | null,
 *   createdIn?: string | null,
 *   line?: number,
 *   lastChangedIn?: string,
 *   lastChangedLine?: number,
 *   declared?: boolean
 * }} PolicyRecord
 */

/**
 * @typedef {{
 *   key: string,
 *   schema: string,
 *   table: string,
 *   name: string,
 *   timing: string | null,
 *   events: string[],
 *   updateColumns: string[],
 *   level: string,
 *   when: string | null,
 *   whenRaw: string | null,
 *   fn: string | null,
 *   constraint: boolean,
 *   enabled: string,
 *   createdIn?: string,
 *   line?: number
 * }} TriggerRecord
 */

/**
 * @typedef {{
 *   key: string,
 *   name: string,
 *   event: string | null,
 *   tags: string[],
 *   fn: string | null,
 *   enabled: string,
 *   createdIn?: string,
 *   line?: number
 * }} EventTriggerRecord
 */

/**
 * @typedef {{ file: string, line: number, kind: string, text: string }} ModelNote
 */

/**
 * @typedef {{
 *   functions: Map<string, FunctionRecord>,
 *   tables: Map<string, TableRecord>,
 *   policies: Map<string, PolicyRecord>,
 *   triggers: Map<string, TriggerRecord>,
 *   eventTriggers: Map<string, EventTriggerRecord>,
 *   notes: ModelNote[],
 *   files: string[],
 *   stats: { statements: number, creates: number, drops: number, grants: number, revokes: number, tables: number, policies: number }
 * }} ExpectedImage
 */

/**
 * @typedef {{ query: (sql: string) => Promise<Record<string, unknown>[]>, close: () => Promise<void>, describe: string }} Driver
 */

/**
 * @typedef {{
 *   ruleId: string,
 *   key?: string,
 *   message: string,
 *   file: string | null,
 *   line: number,
 *   level?: string,
 *   severity?: string,
 *   object?: string
 * }} Finding
 */

/**
 * @typedef {{
 *   actionable: number,
 *   explained: number,
 *   notApplicable: number,
 *   unreachable: number,
 *   unreachableIs: { aQuestionForAPerson: number, couldNotBeRead: number }
 * }} ScanSummary
 */

/**
 * @typedef {{
 *   key: string,
 *   text?: string,
 *   declaredIn?: string | null,
 *   declaredLine?: number,
 *   touched?: Touch[],
 *   roles?: unknown,
 *   flags?: unknown,
 *   diffs?: unknown,
 *   attrs?: unknown,
 *   def?: unknown,
 *   owner?: string | null,
 *   declared?: boolean,
 *   securityDefiner?: boolean,
 *   callers?: unknown,
 *   suggestion?: unknown,
 *   where?: string,
 *   kind?: string | null,
 *   baseline?: unknown,
 *   columns?: unknown,
 *   cmd?: string,
 *   excusedByDefinerCaller?: boolean,
 *   rls?: boolean,
 *   force?: boolean,
 *   events?: unknown,
 *   [key: string]: unknown
 * }} CompareItem
 */

/**
 * @typedef {{
 *   onlyInMigrations: CompareItem[],
 *   onlyInDb: CompareItem[],
 *   different: CompareItem[],
 *   manual?: CompareItem[]
 * }} CompareResult
 */

/**
 * @typedef {{
 *   id: string,
 *   name: string,
 *   short: string,
 *   full: string,
 *   shortEn?: string,
 *   fullEn?: string,
 *   defaultLevel?: string,
 *   helpUri?: string,
 *   help?: { text: string, markdown: string },
 *   properties?: { 'security-severity': string, tags: string[], precision: string }
 * }} RuleDef
 */

module.exports = {};
