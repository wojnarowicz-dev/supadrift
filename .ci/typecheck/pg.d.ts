/**
 * Minimal `pg` module types for the isolated typecheck toolchain.
 * The published package ships no declarations; this file keeps `tsc`
 * independent of whether the root runtime dependency is installed.
 */
declare module 'pg' {
  export interface ClientConfig {
    connectionString?: string;
    ssl?: boolean | { rejectUnauthorized?: boolean; ca?: string };
    application_name?: string;
    statement_timeout?: number;
    connectionTimeoutMillis?: number;
  }

  export interface QueryResult {
    rows: Record<string, unknown>[];
  }

  export class Client {
    constructor(config?: ClientConfig);
    on(event: 'error', listener: (err: Error) => void): this;
    connect(): Promise<void>;
    query(queryText: string): Promise<QueryResult>;
    end(): Promise<void>;
  }
}
