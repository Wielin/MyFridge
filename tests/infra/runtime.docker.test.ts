// Runtime hardening and egress checks against the real stack (PLAN F0.3, SPEC §6.5, B-8).
// Needs Docker. Run with `pnpm test:infra` (excluded from `pnpm test`).
//
// Starts its own compose project (separate name, volume, port and env file with a random
// password), so it never reads the developer's .env or touches a running development stack,
// and removes everything afterwards.
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const project = 'myfridge-verify';
// Different host port than a dev stack on 8080, so both can run at once.
const webPort = process.env.VERIFY_WEB_PORT ?? '18080';
const workDir = mkdtempSync(join(tmpdir(), 'myfridge-verify-'));
/** Stand-in for the root .env (same keys as .env.example). */
const envFile = join(workDir, 'verify.env');
const dbPassword = randomBytes(24).toString('base64url');

// The shell environment wins over --env-file in Compose: drop a stray value.
const env = { ...process.env };
delete env.POSTGRES_PASSWORD;

/** Compose with a port override file so the verify stack does not collide with dev. */
const overrideFile = join(workDir, 'ports.override.yaml');

function compose(args: string[], allowFail = false): { status: number; out: string } {
  const res = spawnSync(
    'docker',
    [
      'compose',
      '-p',
      project,
      '--env-file',
      envFile,
      '-f',
      'infra/compose.yaml',
      '-f',
      overrideFile,
      ...args,
    ],
    // stdin closed: `exec` must not swallow anything.
    { cwd: repoRoot, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  );
  const out = `${res.stdout}${res.stderr}`;
  if (!allowFail && res.status !== 0) {
    throw new Error(`docker compose ${args.join(' ')} failed (${String(res.status)}):\n${out}`);
  }
  return { status: res.status ?? -1, out };
}

/** Runs a Node one-liner inside the api container (distroless: no shell). */
function nodeInApi(code: string): { status: number; out: string } {
  return compose(['exec', '-T', 'api', '/nodejs/bin/node', '-e', code], true);
}

interface Inspect {
  Config: { User: string; Env: string[] | null };
  HostConfig: {
    ReadonlyRootfs: boolean;
    CapDrop: string[] | null;
    CapAdd: string[] | null;
    Memory: number;
    PidsLimit: number | null;
    Privileged: boolean;
    SecurityOpt: string[] | null;
    PortBindings: Record<string, unknown> | null;
  };
}

function inspect(service: string): Inspect {
  const id = compose(['ps', '-q', service]).out.trim();
  const json = execFileSync('docker', ['inspect', id], { encoding: 'utf8' });
  const [first] = JSON.parse(json) as Inspect[];
  if (first === undefined) throw new Error(`no container for ${service}`);
  return first;
}

beforeAll(() => {
  writeFileSync(envFile, `POSTGRES_PASSWORD=${dbPassword}\n`, { mode: 0o600 });
  writeFileSync(
    overrideFile,
    `services:\n  web:\n    ports: !override\n      - '127.0.0.1:${webPort}:8080'\n`,
  );
  compose(['up', '-d', '--build', '--wait', '--wait-timeout', '180']);
}, 600_000);

afterAll(() => {
  compose(['down', '-v', '--remove-orphans'], true);
  rmSync(workDir, { recursive: true, force: true });
}, 120_000);

describe('stack is up', () => {
  it('serves GET /api/health through web with 200', async () => {
    const res = await fetch(`http://127.0.0.1:${webPort}/api/health`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ status: 'ok' });
  });

  it('serves the static page', async () => {
    const res = await fetch(`http://127.0.0.1:${webPort}/`);
    expect(res.status).toBe(200);
    expect(res.headers.get('server')).toBe('nginx'); // server_tokens off: no version
  });

  it('rejects an oversized body at the gateway with 413 (B-10)', async () => {
    const res = await fetch(`http://127.0.0.1:${webPort}/api/health`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ x: 'a'.repeat(70_000) }),
    });
    expect(res.status).toBe(413);
  });
});

describe('secrets (B-9)', () => {
  it('passes the database password from the env file to the database only', () => {
    const dbEnv = inspect('db').Config.Env ?? [];
    expect(dbEnv).toContain(`POSTGRES_PASSWORD=${dbPassword}`);
    const apiEnv = inspect('api').Config.Env ?? [];
    expect(apiEnv.some((line) => line.includes(dbPassword))).toBe(false);
  });
});

describe('API container hardening (docker inspect)', () => {
  it('runs as a non-root user with a read-only root filesystem', () => {
    const api = inspect('api');
    expect(api.Config.User).not.toBe('');
    expect(api.Config.User).not.toMatch(/^(0|root)(:|$)/);
    expect(api.HostConfig.ReadonlyRootfs).toBe(true);
  });

  it('drops all capabilities, is not privileged and cannot gain privileges', () => {
    const api = inspect('api');
    expect(api.HostConfig.CapDrop).toContain('ALL');
    expect(api.HostConfig.CapAdd ?? []).toEqual([]);
    expect(api.HostConfig.Privileged).toBe(false);
    expect(api.HostConfig.SecurityOpt).toContain('no-new-privileges:true');
  });

  it('has memory and pids limits and no published ports', () => {
    const api = inspect('api');
    expect(api.HostConfig.Memory).toBeGreaterThan(0);
    expect(api.HostConfig.PidsLimit).toBeGreaterThan(0);
    expect(Object.keys(api.HostConfig.PortBindings ?? {})).toEqual([]);
  });

  it('cannot write outside /tmp', () => {
    const res = nodeInApi(
      "try { require('fs').writeFileSync('/app/probe', 'x'); process.exit(1) }" +
        " catch (e) { console.log(e.code); process.exit(e.code === 'EROFS' ? 0 : 2) }",
    );
    expect(res.out).toContain('EROFS');
    expect(res.status).toBe(0);
  });
});

describe('egress (B-8, SPEC §6.5)', () => {
  it("API: fetch('https://example.com') fails", () => {
    const res = nodeInApi(
      "fetch('https://example.com', { signal: AbortSignal.timeout(5000) })" +
        ".then(() => process.exit(1), (e) => { console.log('blocked', e.cause?.code ?? e.name); process.exit(0) })",
    );
    expect(res.out).toContain('blocked');
    expect(res.status).toBe(0);
  });

  it('API: a raw TCP connection to a public IP fails (no DNS involved)', () => {
    const res = nodeInApi(
      "require('net').connect({ host: '1.1.1.1', port: 443, timeout: 4000 })" +
        ".on('connect', () => process.exit(1))" +
        ".on('error', (e) => { console.log('blocked', e.code); process.exit(0) })" +
        ".on('timeout', () => { console.log('blocked timeout'); process.exit(0) })",
    );
    expect(res.out).toContain('blocked');
    expect(res.status).toBe(0);
  });

  it('database: a raw TCP connection to a public IP fails', () => {
    const res = compose(
      [
        'exec',
        '-T',
        'db',
        'sh',
        '-c',
        // Guard against a false "blocked" when nc is missing from the image.
        'command -v nc >/dev/null || exit 3; nc -z -w 4 1.1.1.1 443 && echo REACHED || echo blocked',
      ],
      true,
    );
    expect(res.status).toBe(0);
    expect(res.out).toContain('blocked');
    expect(res.out).not.toContain('REACHED');
  });

  it('the internal network has no gateway to the outside (Internal: true)', () => {
    const json = execFileSync('docker', ['network', 'inspect', `${project}_internal`], {
      encoding: 'utf8',
    });
    const [net] = JSON.parse(json) as { Internal: boolean }[];
    expect(net?.Internal).toBe(true);
  });

  it('API still reaches the database on the internal network', () => {
    const res = nodeInApi(
      "require('net').connect(5432, 'db', function () { console.log('db ok'); this.end() })" +
        ".on('error', (e) => { console.log('error', e.code); process.exit(1) })",
    );
    expect(res.out).toContain('db ok');
    expect(res.status).toBe(0);
  });
});
