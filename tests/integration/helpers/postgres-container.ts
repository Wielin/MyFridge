// Throwaway PostgreSQL for integration tests (PLAN F1.1, F1.3): plain `docker run`, no
// Testcontainers (zero new dependencies, SPEC B-7). Same image and digest as the db service in
// infra/compose.yaml, so tests run against exactly what production runs.
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import postgres from 'postgres';
import { parse } from 'yaml';

const LABEL = 'myfridge-test=postgres';
const repoRoot = fileURLToPath(new URL('../../../', import.meta.url));

export interface PostgresContainer {
  /** Superuser connection URL to the `postgres` database on 127.0.0.1. */
  url: string;
  stop: () => void;
}

function docker(args: string[], env?: NodeJS.ProcessEnv): string {
  const res = spawnSync('docker', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, ...env },
  });
  if (res.status !== 0) {
    throw new Error(`docker ${args[0] ?? ''} failed (${String(res.status)}): ${res.stderr}`);
  }
  return res.stdout.trim();
}

/** The db image from infra/compose.yaml (pinned by digest). */
export function composeDbImage(): string {
  const compose = parse(readFileSync(`${repoRoot}infra/compose.yaml`, 'utf8')) as {
    services: { db: { image: string } };
  };
  return compose.services.db.image;
}

export async function startPostgres(): Promise<PostgresContainer> {
  // Containers left by a killed run (no Ryuk reaper): remove them first.
  const stale = docker(['ps', '-aq', '--filter', `label=${LABEL}`]);
  if (stale !== '') docker(['rm', '-f', ...stale.split('\n')]);

  const password = randomBytes(18).toString('base64url');
  const id = docker(
    [
      'run',
      '-d',
      '--rm',
      '--label',
      LABEL,
      '-e',
      'POSTGRES_USER=postgres',
      // Name only: the value comes from this process's environment, so the password is not in
      // the docker command line (ps, error messages, CI logs).
      '-e',
      'POSTGRES_PASSWORD',
      // Random host port, loopback only.
      '-p',
      '127.0.0.1::5432',
      // Data in memory; durability does not matter for a test database.
      '--tmpfs',
      '/var/lib/postgresql/data',
      composeDbImage(),
      '-c',
      'fsync=off',
      '-c',
      'full_page_writes=off',
    ],
    { POSTGRES_PASSWORD: password },
  );
  const stop = (): void => {
    spawnSync('docker', ['rm', '-f', id], { stdio: 'ignore' });
  };

  try {
    const port = docker(['port', id, '5432/tcp']).split('\n')[0]?.split(':').pop() ?? '';
    const url = `postgres://postgres:${password}@127.0.0.1:${port}/postgres`;
    // The entrypoint's temporary init server does not listen on TCP, so the first successful
    // TCP query means the final server is up.
    const deadline = Date.now() + 60_000;
    for (;;) {
      const sql = postgres(url, { max: 1, connect_timeout: 2, onnotice: () => undefined });
      try {
        await sql`select 1`;
        return { url, stop };
      } catch (error) {
        if (Date.now() > deadline) throw error;
        await new Promise((resolve) => setTimeout(resolve, 250));
      } finally {
        await sql.end();
      }
    }
  } catch (error) {
    stop();
    throw error;
  }
}
