// Runs an entry point of apps/api/src in its own process, as the image does, with nothing but the
// given variables in its environment.
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export interface ProcessResult {
  /** Exit code; -1 when killed by the timeout, e.g. by a pool that keeps the process alive. */
  status: number;
  stdout: string;
  stderr: string;
}

export function runEntryPoint(
  script: 'cli.ts' | 'index.ts' | 'db/setup.ts',
  env: Record<string, string>,
  args: string[] = [],
): Promise<ProcessResult> {
  const path = fileURLToPath(new URL(`../../../apps/api/src/${script}`, import.meta.url));
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [path, ...args],
      { env, encoding: 'utf8', timeout: 20_000 },
      (error, stdout, stderr) => {
        const code = error === null ? 0 : error.code;
        resolve({ status: typeof code === 'number' ? code : -1, stdout, stderr });
      },
    );
  });
}

/** The PG* variables of a connection URL. */
export function pgEnv(connection: string): Record<string, string> {
  const url = new URL(connection);
  return {
    PGHOST: url.hostname,
    PGPORT: url.port,
    PGDATABASE: url.pathname.slice(1),
    PGUSER: url.username,
    PGPASSWORD: url.password,
  };
}
