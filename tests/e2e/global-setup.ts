// Starts the whole stack from the images, with a TLS terminator and the browsers in front of it
// (tests/e2e/compose.yaml), and removes it afterwards. Never reads the developer's .env.
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeCa, makeLeaf } from '../infra/helpers/certs.ts';
import { appOrigin, browsersPort, project, webPort } from './helpers/stack.ts';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));

export default function globalSetup(): () => void {
  const workDir = mkdtempSync(join(tmpdir(), 'myfridge-e2e-'));
  const certs = join(workDir, 'certs');
  mkdirSync(certs);
  const leaf = makeLeaf(certs, 'fridge', makeCa(workDir), {
    dnsNames: [new URL(appOrigin).hostname],
    days: 2,
  });
  // Read by the unprivileged user of the container; it lives as long as this run.
  chmodSync(leaf.keyPath, 0o644);

  const secret = (): string => randomBytes(24).toString('base64url');
  const settings: Record<string, string> = {
    POSTGRES_PASSWORD: secret(),
    MYFRIDGE_OWNER_PASSWORD: secret(),
    MYFRIDGE_APP_PASSWORD: secret(),
    TOTP_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
    APP_ORIGIN: appOrigin,
    TRUSTED_PROXY: '172.31.250.10',
    WEB_BIND: '127.0.0.1',
    WEB_PORT: String(webPort),
    E2E_BROWSERS_PORT: String(browsersPort),
    E2E_BROWSERS_SECRET: process.env.E2E_BROWSERS_SECRET ?? '',
    E2E_CERTS: certs,
  };
  const envFile = join(workDir, 'e2e.env');
  writeFileSync(
    envFile,
    Object.entries(settings)
      .map(([name, value]) => `${name}=${value}\n`)
      .join(''),
    { mode: 0o600 },
  );
  // A variable of the shell would win over the file.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !(k in settings)));

  const compose = (args: string[]): string => {
    const files = ['-f', 'infra/compose.yaml', '-f', 'tests/e2e/compose.yaml'];
    const res = spawnSync(
      'docker',
      ['compose', '-p', project, '--env-file', envFile, ...files, ...args],
      { cwd: repoRoot, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    );
    if (res.status !== 0) {
      throw new Error(`docker compose ${args.join(' ')} failed:\n${res.stdout}${res.stderr}`);
    }
    return res.stdout;
  };
  const stop = (): void => {
    try {
      compose(['down', '-v', '--remove-orphans']);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  };

  try {
    compose(['up', '-d', '--build', '--wait', '--wait-timeout', '180']);
    // For the CLI of the API (tests/e2e/helpers/accounts.ts); workers inherit the environment.
    process.env.E2E_API_CONTAINER = compose(['ps', '-q', 'api']).trim();
  } catch (error) {
    stop();
    throw error;
  }
  return stop;
}
