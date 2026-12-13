// Runtime hardening, edge and egress checks against the real stack
// (PLAN F0.3, F0.4, SPEC §6.5, B-6, B-8, B-9, B-10, K6, ADR 0004).
// Needs Docker. Run with `pnpm test:infra` (excluded from `pnpm test`).
//
// Starts its own compose project (separate name, volume, port and env file with a random
// password), so it never reads the developer's .env or touches a running development stack,
// and removes everything afterwards. TLS ends at an external reverse proxy (ADR 0004), so this
// suite checks web as the proxy sees it: plain HTTP on the published port.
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
const webPort = Number(process.env.VERIFY_WEB_PORT ?? '18080');
const workDir = mkdtempSync(join(tmpdir(), 'myfridge-verify-'));
/** Stand-in for the root .env (same keys as .env.example). */
const envFile = join(workDir, 'verify.env');
const dbPassword = randomBytes(24).toString('base64url');
const baseUrl = `http://127.0.0.1:${String(webPort)}`;

// The shell environment wins over --env-file in Compose: drop stray values.
const fromEnvFile = new Set(['POSTGRES_PASSWORD', 'WEB_BIND', 'WEB_PORT']);
const env = Object.fromEntries(
  Object.entries(process.env).filter(([name]) => !fromEnvFile.has(name)),
);

function compose(args: string[], allowFail = false): { status: number; out: string } {
  const res = spawnSync(
    'docker',
    ['compose', '-p', project, '--env-file', envFile, '-f', 'infra/compose.yaml', ...args],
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
  Mounts: { Type: string; Destination: string; RW: boolean }[];
  HostConfig: {
    ReadonlyRootfs: boolean;
    CapDrop: string[] | null;
    CapAdd: string[] | null;
    Memory: number;
    PidsLimit: number | null;
    Privileged: boolean;
    SecurityOpt: string[] | null;
    PortBindings: Record<string, { HostIp: string; HostPort: string }[]> | null;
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
  writeFileSync(
    envFile,
    [
      `POSTGRES_PASSWORD=${dbPassword}`,
      // Empty on purpose: the default must be loopback, never all interfaces.
      'WEB_BIND=',
      `WEB_PORT=${String(webPort)}`,
      '',
    ].join('\n'),
    { mode: 0o600 },
  );
  compose(['up', '-d', '--build', '--wait', '--wait-timeout', '180']);
}, 600_000);

afterAll(() => {
  compose(['down', '-v', '--remove-orphans'], true);
  rmSync(workDir, { recursive: true, force: true });
}, 120_000);

describe('web as the single entry point (ADR 0004)', () => {
  it('[F0.4][B-6] serves GET /api/health through web with 200', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ status: 'ok' });
  });

  it('[F0.4][B-6] sends HSTS (at least a year) and no server version', async () => {
    const res = await fetch(`${baseUrl}/`);
    expect(res.status).toBe(200);
    expect(res.headers.get('strict-transport-security')).toMatch(
      /max-age=(3153[6-9]\d{3}|[4-9]\d{7}|\d{9,})/,
    );
    expect(res.headers.get('server')).toBe('nginx');
  });

  it('rejects an oversized body with 413 before the API (B-10)', async () => {
    const res = await fetch(`${baseUrl}/api/health`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ x: 'a'.repeat(70_000) }),
    });
    expect(res.status).toBe(413);
    // [F0.4][B-6] `always`: HSTS also on error responses.
    expect(res.headers.get('strict-transport-security')).toMatch(/max-age=\d+/);
  });

  it('[F0.4][B-6] publishes only web, on loopback when WEB_BIND is empty; api and db have none', () => {
    const bindings = inspect('web').HostConfig.PortBindings ?? {};
    expect(Object.keys(bindings)).toEqual(['8080/tcp']);
    expect(bindings['8080/tcp']).toEqual([{ HostIp: '127.0.0.1', HostPort: String(webPort) }]);
    for (const name of ['api', 'db']) {
      expect(Object.keys(inspect(name).HostConfig.PortBindings ?? {}), name).toEqual([]);
    }
  });

  it('[F0.4][ADR 0004] runs exactly db, api and web', () => {
    const running = compose(['ps', '--services']).out.trim().split('\n').sort();
    expect(running).toEqual(['api', 'db', 'web']);
  });

  it('[F0.4][B-8] web runs non-root, read-only, without capabilities', () => {
    const web = inspect('web');
    expect(web.Config.User).not.toBe('');
    expect(web.Config.User).not.toMatch(/^(0|root)(:|$)/);
    expect(web.HostConfig.ReadonlyRootfs).toBe(true);
    expect(web.HostConfig.CapDrop).toContain('ALL');
    expect(web.HostConfig.CapAdd ?? []).toEqual([]);
    expect(web.HostConfig.SecurityOpt).toContain('no-new-privileges:true');
  });
});

describe('secrets (B-9)', () => {
  it('passes the database password from the env file to the database only', () => {
    const dbEnv = inspect('db').Config.Env ?? [];
    expect(dbEnv).toContain(`POSTGRES_PASSWORD=${dbPassword}`);
    for (const name of ['api', 'web']) {
      const envLines = inspect(name).Config.Env ?? [];
      expect(
        envLines.some((line) => line.includes(dbPassword)),
        name,
      ).toBe(false);
    }
  });

  it('[F0.4][K6] no container holds a DNS token or ACME settings', () => {
    for (const name of ['api', 'web', 'db']) {
      const envLines = inspect(name).Config.Env ?? [];
      expect(
        envLines.filter((line) => /CLOUDFLARE|ACME|DNS_TOKEN/i.test(line)),
        name,
      ).toEqual([]);
    }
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
