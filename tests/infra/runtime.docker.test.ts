// Runtime hardening, TLS edge and egress checks against the real stack
// (PLAN F0.3, F0.4, SPEC §6.5, B-6, B-8, B-9, K6).
// Needs Docker. Run with `pnpm test:infra` (excluded from `pnpm test`).
//
// Starts its own compose project (separate name, volume, port and env file with a random
// password and a fake DNS token), so it never reads the developer's .env or touches a running
// development stack, and removes everything afterwards. Let's Encrypt is not reachable from
// CI, so the proxy gets a certificate from a throwaway test CA instead of the certs volume;
// certbot is started on its own to check its hardening and how it handles the token.
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { checkTls } from '../../infra/check-tls.ts';
import { makeCa, makeLeaf, type TestCa } from './helpers/certs.ts';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const project = 'myfridge-verify';
// Different host port than a dev stack on 443, so both can run at once.
const proxyPort = Number(process.env.VERIFY_PROXY_PORT ?? '18443');
const DOMAIN = 'app.myfridge.test';
const workDir = mkdtempSync(join(tmpdir(), 'myfridge-verify-'));
/** Stand-in for the root .env (same keys as .env.example). */
const envFile = join(workDir, 'verify.env');
const dbPassword = randomBytes(24).toString('base64url');
const dnsToken = `fake-cf-token-${randomBytes(16).toString('hex')}`;
/** Laid out like a certbot lineage: <certDir>/live/myfridge/{fullchain,privkey}.pem. */
const certDir = join(workDir, 'certs');
let ca: TestCa;

// The shell environment wins over --env-file in Compose: drop stray values.
const fromEnvFile = new Set([
  'POSTGRES_PASSWORD',
  'CLOUDFLARE_API_TOKEN',
  'DOMAIN',
  'ACME_EMAIL',
  'ACME_SERVER',
  'BIND_ADDR',
]);
const env = Object.fromEntries(
  Object.entries(process.env).filter(([name]) => !fromEnvFile.has(name)),
);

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
  Mounts: { Type: string; Destination: string; RW: boolean }[];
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

/** GET/POST over HTTPS to the proxy, trusting only the test CA and checking the name. */
function https(
  path: string,
  init: { method?: string; body?: string } = {},
): Promise<{
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        servername: DOMAIN,
        path,
        method: init.method ?? 'GET',
        ca: ca.pem,
        headers: { host: DOMAIN, 'content-type': 'application/json' },
      },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => (body += chunk));
        res.on('end', () => {
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body });
        });
      },
    );
    req.on('error', reject);
    req.end(init.body);
  });
}

/** Runs a command in a container of the verify project (shell images only). */
function sh(service: string, script: string): { status: number; out: string } {
  return compose(['exec', '-T', service, 'sh', '-c', script], true);
}

beforeAll(() => {
  writeFileSync(
    envFile,
    [
      `POSTGRES_PASSWORD=${dbPassword}`,
      `CLOUDFLARE_API_TOKEN=${dnsToken}`,
      `DOMAIN=${DOMAIN}`,
      'ACME_EMAIL=',
      // Unresolvable on purpose: certbot must never talk to a real CA from a test run.
      'ACME_SERVER=https://acme.invalid/directory',
      'BIND_ADDR=',
      '',
    ].join('\n'),
    { mode: 0o600 },
  );

  ca = makeCa(workDir);
  const leaf = makeLeaf(workDir, 'leaf', ca, { dnsNames: [DOMAIN], days: 90 });
  const lineage = join(certDir, 'live', 'myfridge');
  mkdirSync(lineage, { recursive: true });
  writeFileSync(join(lineage, 'fullchain.pem'), leaf.cert + ca.pem);
  writeFileSync(join(lineage, 'privkey.pem'), leaf.key);
  // The proxy runs as uid 101 and must read the bind mount; test-only key, so world-readable.
  for (const path of [workDir, certDir, join(certDir, 'live'), lineage]) chmodSync(path, 0o755);
  chmodSync(join(lineage, 'privkey.pem'), 0o644);

  writeFileSync(
    overrideFile,
    [
      'services:',
      '  proxy:',
      '    ports: !override',
      `      - '127.0.0.1:${String(proxyPort)}:8443'`,
      '    volumes: !override',
      `      - '${certDir}:/certs:ro'`,
      '    depends_on: !override',
      '      web:',
      '        condition: service_healthy',
      '',
    ].join('\n'),
  );
  // Only proxy and what it depends on; certbot is started separately below.
  compose(['up', '-d', '--build', '--wait', '--wait-timeout', '180', 'proxy']);
}, 600_000);

afterAll(() => {
  compose(['down', '-v', '--remove-orphans'], true);
  rmSync(workDir, { recursive: true, force: true });
}, 120_000);

describe('stack is up behind the TLS proxy', () => {
  it('[F0.4][B-6] serves GET /api/health over HTTPS through proxy and web with 200', async () => {
    const res = await https('/api/health');
    expect(res.status).toBe(200);
    expect(JSON.parse(res.body)).toEqual({ status: 'ok' });
  });

  it('[F0.4][B-6] sends HSTS (at least a year) and no server version', async () => {
    const res = await https('/');
    expect(res.status).toBe(200);
    expect(res.headers['strict-transport-security']).toMatch(
      /max-age=(3153[6-9]\d{3}|[4-9]\d{7}|\d{9,})/,
    );
    expect(res.headers.server).toBe('nginx');
  });

  it('[F0.4][B-6] passes the deployment check (pnpm check:tls) with the test CA', async () => {
    const result = await checkTls({
      host: DOMAIN,
      address: '127.0.0.1',
      port: proxyPort,
      ca: ca.pem,
    });
    expect(result.problems).toEqual([]);
    expect(result.ok).toBe(true);
  });

  it('[F0.4][B-6] refuses plain HTTP on the TLS port', async () => {
    const res = await fetch(`http://127.0.0.1:${String(proxyPort)}/api/health`);
    expect(res.status).toBe(400);
    expect(await res.text()).not.toContain('"status":"ok"');
  });

  it('rejects an oversized body at the edge with 413 (B-10)', async () => {
    const res = await https('/api/health', {
      method: 'POST',
      body: JSON.stringify({ x: 'a'.repeat(70_000) }),
    });
    expect(res.status).toBe(413);
    // [F0.4][B-6] `always`: HSTS also on error responses.
    expect(res.headers['strict-transport-security']).toMatch(/max-age=\d+/);
  });

  it('[F0.4][B-6] publishes only the proxy port; web, api and db have none', () => {
    const proxy = inspect('proxy');
    expect(Object.keys(proxy.HostConfig.PortBindings ?? {})).toEqual(['8443/tcp']);
    for (const name of ['web', 'api', 'db']) {
      expect(Object.keys(inspect(name).HostConfig.PortBindings ?? {}), name).toEqual([]);
    }
  });

  it('[F0.4][B-6] proxy reaches web but not api (no route to the internal network)', () => {
    const web = sh('proxy', 'wget -q -T 3 -O /dev/null http://web:8080/ && echo REACHED');
    expect(web.out).toContain('REACHED');
    const api = sh(
      'proxy',
      'wget -q -T 3 -O /dev/null http://api:3000/health && echo REACHED || echo blocked',
    );
    expect(api.out).toContain('blocked');
    expect(api.out).not.toContain('REACHED');
  });

  it('[F0.4][B-8] proxy runs non-root, read-only, without capabilities', () => {
    const proxy = inspect('proxy');
    expect(proxy.Config.User).not.toBe('');
    expect(proxy.Config.User).not.toMatch(/^(0|root)(:|$)/);
    expect(proxy.HostConfig.ReadonlyRootfs).toBe(true);
    expect(proxy.HostConfig.CapDrop).toContain('ALL');
    expect(proxy.HostConfig.CapAdd ?? []).toEqual([]);
    expect(proxy.HostConfig.SecurityOpt).toContain('no-new-privileges:true');
    const certs = proxy.Mounts.find((m) => m.Destination === '/certs');
    expect(certs?.RW).toBe(false);
  });
});

describe('secrets (B-9)', () => {
  it('passes the database password from the env file to the database only', () => {
    const dbEnv = inspect('db').Config.Env ?? [];
    expect(dbEnv).toContain(`POSTGRES_PASSWORD=${dbPassword}`);
    const apiEnv = inspect('api').Config.Env ?? [];
    expect(apiEnv.some((line) => line.includes(dbPassword))).toBe(false);
  });

  it('[F0.4][K6] the DNS token is in no running container except certbot', () => {
    for (const name of ['api', 'web', 'db', 'proxy']) {
      const envLines = inspect(name).Config.Env ?? [];
      expect(
        envLines.some((line) => line.includes(dnsToken)),
        name,
      ).toBe(false);
    }
  });
});

describe('certbot container (B-9, K6)', () => {
  const credentials = '/tmp/cloudflare.ini';

  beforeAll(() => {
    // ACME_SERVER is unresolvable, so it can never issue anything; it only has to start.
    compose(['up', '-d', '--build', '--no-deps', 'certbot']);
    // The entrypoint writes the credentials file before the first certbot run.
    const deadline = Date.now() + 30_000;
    while (sh('certbot', `test -s ${credentials}`).status !== 0) {
      if (Date.now() > deadline) throw new Error(`${credentials} never appeared`);
    }
  }, 120_000);

  it('[F0.4][B-9] receives the token from the env file (positive control)', () => {
    const envLines = inspect('certbot').Config.Env ?? [];
    expect(envLines).toContain(`CLOUDFLARE_API_TOKEN=${dnsToken}`);
  });

  it('[F0.4][B-8] runs non-root, read-only, without capabilities', () => {
    const certbot = inspect('certbot');
    expect(certbot.Config.User).not.toBe('');
    expect(certbot.Config.User).not.toMatch(/^(0|root)(:|$)/);
    expect(certbot.HostConfig.ReadonlyRootfs).toBe(true);
    expect(certbot.HostConfig.CapDrop).toContain('ALL');
    expect(certbot.HostConfig.CapAdd ?? []).toEqual([]);
    expect(certbot.HostConfig.SecurityOpt).toContain('no-new-privileges:true');
  });

  it('[F0.4][B-9] keeps the credentials file on tmpfs, readable only by its owner', () => {
    const res = sh(
      'certbot',
      `stat -c '%a %u' ${credentials}; id -u; grep ' /tmp ' /proc/mounts | cut -d' ' -f3`,
    );
    const [mode = '', uid = '', fsType = ''] = res.out.trim().split('\n');
    expect(mode).toBe(`600 ${uid}`);
    expect(fsType).toBe('tmpfs');
  });

  it('[F0.4][B-9] child processes of the entrypoint do not inherit the token', () => {
    // Processes whose parent is PID 1 (the entrypoint): certbot runs, then `sleep`.
    // `docker exec` processes have parent 0 and get the container env, so they are skipped.
    const res = sh(
      'certbot',
      `for d in /proc/[0-9]*; do
         [ "$(cut -d' ' -f4 "$d/stat" 2>/dev/null)" = 1 ] || continue
         if tr '\\0' '\\n' < "$d/environ" | grep -q '${dnsToken}'; then echo "token $d"; else echo "clean $d"; fi
       done
       tr '\\0' '\\n' < /proc/1/environ | grep -q '${dnsToken}' && echo 'pid1 token'`,
    );
    const lines = res.out.trim().split('\n');
    // Control: the entrypoint itself started with the token, and has at least one child.
    expect(lines).toContain('pid1 token');
    expect(lines.filter((line) => line.startsWith('clean')).length).toBeGreaterThan(0);
    expect(lines.filter((line) => line.startsWith('token'))).toEqual([]);
  });

  it('[F0.4][B-9] never writes the token to the certs volume or the log', () => {
    const grep = sh(
      'certbot',
      `grep -rl '${dnsToken}' /etc/letsencrypt && echo FOUND || echo clean`,
    );
    expect(grep.out).toContain('clean');
    expect(compose(['logs', 'certbot'], true).out).not.toContain(dnsToken);
  });

  it('[F0.4][K6] can write the certs volume as its own user', () => {
    const res = sh(
      'certbot',
      'touch /etc/letsencrypt/.probe && rm /etc/letsencrypt/.probe && echo WROTE',
    );
    expect(res.out).toContain('WROTE');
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
