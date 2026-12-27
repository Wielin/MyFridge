// Runtime hardening, edge and egress checks against the real stack
// (PLAN F0.3, F0.4, SPEC §6.5, B-6, B-8, B-9, B-10, K6, ADR 0004), and its database: roles,
// migrations from the image and the CLI (PLAN F2.1, SPEC B-2, A-1, ADR 0005).
// Needs Docker. Run with `pnpm test:infra` (excluded from `pnpm test`).
//
// Starts its own compose project (separate name, volume, port and env file with a random
// password), so it never reads the developer's .env or touches a running development stack,
// and removes everything afterwards. TLS ends at an external reverse proxy (ADR 0004), so this
// suite checks web as the proxy sees it: plain HTTP on the published port.
import { setTimeout as pause } from 'node:timers/promises';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Authenticator } from '../integration/helpers/totp.ts';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const project = 'myfridge-verify';
// Different host port than a dev stack on 8080, so both can run at once.
const webPort = Number(process.env.VERIFY_WEB_PORT ?? '18080');
const workDir = mkdtempSync(join(tmpdir(), 'myfridge-verify-'));
/** Stand-in for the root .env (same keys as .env.example). */
const envFile = join(workDir, 'verify.env');
/** The superuser's password; the two roles below have their own (PLAN F2.1). */
const dbPassword = randomBytes(24).toString('base64url');
const ownerPassword = randomBytes(24).toString('base64url');
const appPassword = randomBytes(24).toString('base64url');
/** Encrypts TOTP secrets (PLAN F2.3); only the API may hold it. */
const totpKey = randomBytes(32).toString('base64');
const baseUrl = `http://127.0.0.1:${String(webPort)}`;

// The shell environment wins over --env-file in Compose: drop stray values.
const fromEnvFile = new Set([
  'POSTGRES_PASSWORD',
  'MYFRIDGE_OWNER_PASSWORD',
  'MYFRIDGE_APP_PASSWORD',
  'WEB_BIND',
  'WEB_PORT',
  'APP_ORIGIN',
  'TRUSTED_PROXY',
  'TOTP_ENCRYPTION_KEY',
]);
const env = Object.fromEntries(
  Object.entries(process.env).filter(([name]) => !fromEnvFile.has(name)),
);

interface ComposeResult {
  status: number;
  /** stdout and stderr together. */
  out: string;
  stdout: string;
}

function compose(args: string[], allowFail = false): ComposeResult {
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
  return { status: res.status ?? -1, out, stdout: res.stdout };
}

/** Runs a Node one-liner inside the api container (distroless: no shell). */
function nodeInApi(code: string): ComposeResult {
  return compose(['exec', '-T', 'api', '/nodejs/bin/node', '-e', code], true);
}

/** Rows of a query, run as the superuser over the db container's local socket. */
function query<T>(select: string): T[] {
  const { stdout } = compose([
    'exec',
    '-T',
    'db',
    'psql',
    '-U',
    'postgres',
    '-d',
    'myfridge',
    '-v',
    'ON_ERROR_STOP=1',
    '-qAtc',
    `select coalesce(json_agg(t), '[]') from (${select}) t`,
  ]);
  return JSON.parse(stdout) as T[];
}

interface Inspect {
  Image: string;
  State: { Status: string; ExitCode: number; StartedAt: string; FinishedAt: string };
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
  // -a: the one-off migrate service has finished by the time it is inspected.
  const id = compose(['ps', '-a', '-q', service]).out.trim();
  const json = execFileSync('docker', ['inspect', id], { encoding: 'utf8' });
  const [first] = JSON.parse(json) as Inspect[];
  if (first === undefined) throw new Error(`no container for ${service}`);
  return first;
}

const appOrigin = 'https://fridge.example';

function writeEnvFile(trustedProxy: string): void {
  writeFileSync(
    envFile,
    [
      `POSTGRES_PASSWORD=${dbPassword}`,
      `MYFRIDGE_OWNER_PASSWORD=${ownerPassword}`,
      `MYFRIDGE_APP_PASSWORD=${appPassword}`,
      `APP_ORIGIN=${appOrigin}`,
      `TRUSTED_PROXY=${trustedProxy}`,
      `TOTP_ENCRYPTION_KEY=${totpKey}`,
      // Empty on purpose: the default must be loopback, never all interfaces.
      'WEB_BIND=',
      `WEB_PORT=${String(webPort)}`,
      '',
    ].join('\n'),
    { mode: 0o600 },
  );
}

beforeAll(() => {
  // A documentation address; the accounts block below sets the real one.
  writeEnvFile('192.0.2.10');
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

  /** The status of the answer to a GET with this Host, or 'closed' when there was none. */
  const statusWithHost = (host: string, path: string): Promise<number | 'closed'> =>
    new Promise((resolve, reject) => {
      const outgoing = request(`${baseUrl}${path}`, { headers: { host } }, (reply) => {
        reply.resume();
        resolve(reply.statusCode ?? 0);
      });
      outgoing.on('error', (error: NodeJS.ErrnoException) => {
        // The server hung up; anything else, e.g. a refused connection, proves nothing.
        if (error.code === 'ECONNRESET') resolve('closed');
        else reject(error);
      });
      outgoing.end();
    });

  it('[F2.4][ZN3] refuses every Host except the domain of the application, for pages and the API', async () => {
    const own = new URL(appOrigin).host;
    for (const path of ['/', '/api/health']) {
      // Control: the domain from APP_ORIGIN works, so a refusal comes from the name.
      expect(await statusWithHost(own, path), `${own}${path}`).toBe(200);
      for (const host of [
        'evil.example',
        `${own}.evil.example`,
        `evil-${own}`,
        `evil.${own}`,
        // Built on the names of the health check.
        'localhost.evil.example',
        '127.0.0.1.evil.example',
        '192.0.2.99',
      ]) {
        const status = await statusWithHost(host, path);
        if (status === 'closed') continue;
        expect(status, `${host}${path}`).toBeGreaterThanOrEqual(400);
        expect(status, `${host}${path}`).toBeLessThan(500);
      }
    }
  });

  it('[F2.4][ZN3] web does not start without a usable name in APP_ORIGIN', () => {
    const start = (origin: string): ComposeResult =>
      compose(
        ['run', '--rm', '--no-deps', '-T', '-e', `APP_ORIGIN=${origin}`, 'web', 'nginx', '-t'],
        true,
      );
    // Control: a good one, also with a port, passes the check of the configuration.
    for (const origin of [appOrigin, `${appOrigin}:8443`, 'http://localhost:8080']) {
      expect(start(origin).status, origin).toBe(0);
    }
    for (const origin of ['', 'https://', 'https://a.example" 1; default "1', 'https://*']) {
      const { status, out } = start(origin);
      expect(status, origin).not.toBe(0);
      expect(out, origin).toMatch(/APP_ORIGIN/);
    }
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

describe('[F2.6] headers and files of the web application (B-4, ZN9)', () => {
  /** The policy as directive -> sources; fails unless the answer carries exactly one. */
  function policyOf(res: Response): Map<string, string[]> {
    const header = res.headers.get('content-security-policy') ?? '';
    // fetch joins repeated headers with a comma, which no directive of ours contains.
    expect(header, res.url).not.toBe('');
    expect(header, res.url).not.toContain(',');
    const directives = header
      .split(';')
      .map((part) => part.trim().split(/\s+/))
      .filter(([name]) => name !== undefined && name !== '');
    const policy = new Map(directives.map(([name = '', ...sources]) => [name, sources]));
    expect(policy.size, 'a repeated directive is ignored by browsers').toBe(directives.length);
    return policy;
  }

  /** Pages, a file, the API, and refusals of web and of the API. */
  const everyKind = async (): Promise<Response[]> => {
    const page = await fetch(`${baseUrl}/`);
    const asset = /(?:src|href)="(\/_app\/[^"]+)"/.exec(await page.clone().text())?.[1];
    if (asset === undefined) throw new Error('the page refers to no file of the application');
    return [
      page,
      await fetch(`${baseUrl}${asset}`),
      await fetch(`${baseUrl}/_app/none.js`),
      await fetch(`${baseUrl}/api/health`),
      await fetch(`${baseUrl}/api/session`),
      await fetch(`${baseUrl}/api/health`, { method: 'POST', body: 'a'.repeat(70_000) }),
    ];
  };

  it('[F2.6][B-4] every answer carries the policy of B-4, without unsafe-inline for scripts', async () => {
    const answers = await everyKind();
    expect(answers.map(({ status }) => status)).toEqual([200, 200, 404, 200, 401, 413]);
    for (const res of answers) {
      const policy = policyOf(res);
      for (const name of ['default-src', 'connect-src', 'worker-src']) {
        expect(policy.get(name), `${name} of ${res.url}`).toEqual(["'self'"]);
      }
      const scripts = policy.get('script-src') ?? [];
      expect(scripts, res.url).toContain("'self'");
      for (const source of scripts) {
        expect(source, res.url).toMatch(/^'(self|sha256-[A-Za-z0-9+/]{43}=)'$/);
      }
      // Not covered by default-src.
      expect(policy.get('base-uri'), res.url).toEqual(["'none'"]);
      expect(policy.get('form-action'), res.url).toEqual(["'self'"]);
      expect(policy.get('object-src'), res.url).toEqual(["'none'"]);
      // Nothing else may loosen it, e.g. script-src-elem or a style source of another host.
      const loose = [...policy].filter(([, sources]) =>
        sources.some((source) => /unsafe-(inline|eval)|\*|^https?:|^data:|^blob:/.test(source)),
      );
      expect(loose, res.url).toEqual([]);
    }
  });

  it('[F2.6][B-4] the policy allows exactly the inline scripts of the page that is served', async () => {
    const res = await fetch(`${baseUrl}/`);
    const html = await res.clone().text();
    const inline = [...html.matchAll(/<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(
      (m) =>
        `'sha256-${createHash('sha256')
          .update(m[1] ?? '')
          .digest('base64')}'`,
    );
    expect(inline.length).toBeGreaterThan(0);
    const allowed = (policyOf(res).get('script-src') ?? []).filter((s) => s.startsWith("'sha256-"));
    expect(allowed.sort()).toEqual([...new Set(inline)].sort());
  });

  it('[F2.6][ZN9] no answer may be shown in a frame', async () => {
    for (const res of await everyKind()) {
      expect(policyOf(res).get('frame-ancestors'), res.url).toEqual(["'none'"]);
      expect(res.headers.get('x-frame-options'), res.url).toBe('DENY');
    }
  });

  it('[F2.6][B-4] every answer forbids guessing of types and sending of the address', async () => {
    for (const res of await everyKind()) {
      expect(res.headers.get('x-content-type-options'), res.url).toBe('nosniff');
      expect(res.headers.get('referrer-policy'), res.url).toBe('no-referrer');
      expect(res.headers.get('strict-transport-security'), res.url).toMatch(/max-age=\d+/);
    }
  });

  it('[F2.6][B-4] an address of the application gets the page, a missing file 404 and no page', async () => {
    const start = await (await fetch(`${baseUrl}/`)).text();
    for (const path of ['/login', '/invitation', '/a/b/c']) {
      const res = await fetch(`${baseUrl}${path}`);
      expect(res.status, path).toBe(200);
      expect(res.headers.get('content-type'), path).toMatch(/^text\/html/);
      expect(await res.text(), path).toBe(start);
    }
    // The last two are pages of the nginx image.
    const missing = ['/_app/none.js', '/_app/immutable/none.css', '/none.js', '/none.wasm'];
    for (const path of [...missing, '/index.html', '/50x.html']) {
      const res = await fetch(`${baseUrl}${path}`);
      expect(res.status, path).toBe(404);
      expect(await res.text(), path).not.toContain('_app/immutable');
    }
  });

  it('[F2.6][ZN7] the page is never taken from a cache, and the API keeps its single no-store', async () => {
    // Also a missing file: an error kept for a year would outlive its repair.
    const missing = '/_app/immutable/none.js';
    for (const path of ['/', '/login', '/api/health', '/api/session', missing]) {
      const res = await fetch(`${baseUrl}${path}`);
      expect(res.headers.get('cache-control'), path).toBe('no-store');
    }
    // Names with a hash of the content: a new build has new names.
    const [, asset] = await everyKind();
    expect(asset?.url).toContain('/_app/immutable/');
    expect(asset?.headers.get('cache-control')).toMatch(/max-age=31536000.*immutable/);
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

describe('[F2.1] database of the stack: roles, migrations, connection (B-2, ADR 0005)', () => {
  const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');

  it('[F2.1][B-2] migrate finished successfully before the API started, from the same image', () => {
    const migrate = inspect('migrate');
    const api = inspect('api');
    expect(migrate.State).toMatchObject({ Status: 'exited', ExitCode: 0 });
    expect(Date.parse(migrate.State.FinishedAt)).toBeLessThanOrEqual(
      Date.parse(api.State.StartedAt),
    );
    expect(migrate.Image).toBe(api.Image);
  });

  it('[F2.1][B-2] the schema comes from the migration files inside the image', () => {
    const dir = join(repoRoot, 'apps/api/migrations');
    const expected = readdirSync(dir)
      .filter((name) => name.endsWith('.sql'))
      .sort()
      .map((name) => ({
        version: name.replace(/\.sql$/, ''),
        checksum: sha256(readFileSync(join(dir, name))),
      }));
    expect(expected.length).toBeGreaterThan(0);
    // Nothing from the host is mounted, so the files the runner read are the image's own.
    for (const name of ['migrate', 'api']) {
      expect(
        inspect(name).Mounts.filter((mount) => mount.Type !== 'tmpfs'),
        name,
      ).toEqual([]);
    }
    const applied = query<{ version: string; checksum: string }>(
      'select version, checksum from schema_migrations order by version',
    );
    expect(applied).toEqual(expected);
  });

  it('[F2.1][B-2] only postgres is a superuser; myfridge_owner owns the tables without extra rights', () => {
    const roles = query<{ rolname: string; elevated: boolean }>(
      `select rolname, rolsuper or rolbypassrls or rolcreaterole or rolcreatedb or rolreplication
         as elevated
       from pg_roles where rolname !~ '^pg_' order by rolname`,
    );
    expect(roles).toEqual([
      { rolname: 'myfridge_app', elevated: false },
      { rolname: 'myfridge_owner', elevated: false },
      { rolname: 'postgres', elevated: true },
    ]);
    const owners = query<{ tableowner: string }>(
      `select distinct tableowner from pg_tables where schemaname = 'public'`,
    );
    expect(owners).toEqual([{ tableowner: 'myfridge_owner' }]);
  });

  /** Roles connected over the network; the psql of query() uses the local socket. */
  const connectedRoles = (): string[] =>
    query<{ usename: string }>(
      `select distinct usename from pg_stat_activity
       where datname = 'myfridge' and client_addr is not null order by usename`,
    ).map((row) => row.usename);

  it('[F2.1][B-2] the API is connected to the database, as myfridge_app only', async () => {
    expect((await fetch(`${baseUrl}/api/health`)).status).toBe(200);
    await expect.poll(connectedRoles, { timeout: 10_000 }).toEqual(['myfridge_app']);
  });

  it('[F2.1][B-9] the API holds only its own database password and the TOTP key, web none', () => {
    const holds = (name: string): string[] => {
      const lines = (inspect(name).Config.Env ?? []).join('\n');
      return Object.entries({
        superuser: dbPassword,
        owner: ownerPassword,
        app: appPassword,
        'TOTP key': totpKey,
      })
        .filter(([, secret]) => lines.includes(secret))
        .map(([secretName]) => secretName);
    };
    expect({ api: holds('api'), web: holds('web'), db: holds('db') }).toEqual({
      api: ['app', 'TOTP key'],
      web: [],
      db: ['superuser'],
    });
  });

  it('[F2.1][B-2] running migrate again changes nothing and keeps the data', async () => {
    const state = (): unknown => ({
      journal: query(
        'select version, checksum, applied_at from schema_migrations order by version',
      ),
      // A dropped and recreated table gets a new oid, a rewritten one a new relfilenode.
      relations: query(
        `select relname, oid::text, relfilenode::text, relowner::text, relacl::text from pg_class
         where relnamespace = 'public'::regnamespace order by relname`,
      ),
      policies: query('select oid::text, polname from pg_policy order by oid'),
      households: query('select id, name from households order by id'),
    });
    const psql = ['exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'myfridge', '-qc'];
    compose([...psql, `insert into households (name) values ('Dom przed ponowną migracją')`]);
    const before = state();
    expect(before).toMatchObject({ households: [{ name: 'Dom przed ponowną migracją' }] });

    // `run --rm` removes the container: its output is checked here, it is in no service log.
    const output = compose(['run', '--rm', '-T', 'migrate']).out;
    expect(output).toMatch(/no new migrations/);
    for (const secret of [dbPassword, ownerPassword, appPassword]) {
      expect(output.includes(secret), 'password in the output of migrate').toBe(false);
    }

    expect(state()).toEqual(before);
    // A new connection from the API container with its own settings: the password still works.
    const login = nodeInApi(
      "import('postgres').then(async ({ default: connect }) => { const sql = connect();" +
        ' const [row] = await sql`select current_user as role`; console.log(row.role); await sql.end() })',
    );
    expect(login.status, login.out).toBe(0);
    expect(login.stdout.trim()).toBe('myfridge_app');
    await expect.poll(connectedRoles, { timeout: 10_000 }).toEqual(['myfridge_app']);
  });

  it('[F2.1][A-1] the CLI in the image creates a founder code; only its hash is stored, nothing is logged', () => {
    // The documented command (PLAN F2.1 (i)); the api service has no superuser password.
    const run = compose(['run', '--rm', '-T', 'api', 'dist/cli.js', 'founder-code']);
    expect(run.stdout).toMatch(/^[A-Za-z0-9_-]{43}\n$/);
    const code = run.stdout.trim();

    const rows = query<{ hash: string; valid: boolean; row: string }>(
      `select encode(code_hash, 'hex') as hash, expires_at > now() as valid,
              to_jsonb(founder_codes)::text as row
       from founder_codes`,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ hash: sha256(code), valid: true });
    expect(rows[0]?.row).not.toContain(code);

    // `run --rm` removes the CLI container, so its own stderr is checked here, not in the logs.
    const stderr = run.out.slice(run.stdout.length);
    const serviceLogs = compose(['logs', '--no-color']).out;
    // Guard against an empty log: the API logs its start.
    expect(serviceLogs).toMatch(/listening/i);
    const logs = `${stderr}\n${serviceLogs}`;
    for (const secret of [code, dbPassword, ownerPassword, appPassword]) {
      expect(logs.includes(secret), 'secret in the container logs').toBe(false);
    }
  });
});

describe('[F2.1] accounts through web, with the reverse proxy on the same machine', () => {
  // This process plays a reverse proxy on the Docker host: web sees it as the gateway of its
  // network, so that address is TRUSTED_PROXY (ZN2, ADR 0004).
  const password = 'zielony rower jedzie nad morze';

  beforeAll(async () => {
    const probe = `probe-${randomBytes(6).toString('hex')}`;
    await fetch(`${baseUrl}/`, { headers: { 'user-agent': probe } });
    // The access log of web starts with the address of its peer.
    const peerInLog = (): string | undefined => {
      const { stdout } = compose(['logs', '--no-color', '--no-log-prefix', 'web']);
      const line = stdout.split('\n').find((entry) => entry.includes(probe));
      return /^(\d+\.\d+\.\d+\.\d+) /.exec(line ?? '')?.[1];
    };
    // expect.poll works only inside a test.
    const deadline = Date.now() + 10_000;
    let peer = peerInLog();
    while (peer === undefined && Date.now() < deadline) {
      await pause(200);
      peer = peerInLog();
    }
    if (peer === undefined) throw new Error('the probe is not in the access log of web');
    writeEnvFile(peer);
    compose(['up', '-d', '--force-recreate', '--no-deps', '--wait', 'api', 'web']);
    // The connections kept open to the old container are dead; fetch finds out by failing.
    const healthy = (): Promise<boolean> =>
      fetch(`${baseUrl}/api/health`).then(
        (res) => res.ok,
        () => false,
      );
    const limit = Date.now() + 10_000;
    while (!(await healthy())) {
      if (Date.now() > limit) throw new Error('web does not answer after it was recreated');
      await pause(200);
    }
  }, 180_000);

  /** A request as the reverse proxy forwards it for this client. */
  const post = (path: string, body: unknown, client: string, cookie?: string): Promise<Response> =>
    fetch(`${baseUrl}/api${path}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: appOrigin,
        'x-forwarded-for': client,
        'x-forwarded-proto': 'https',
        ...(cookie === undefined ? {} : { cookie }),
      },
      body: JSON.stringify(body),
    });

  it('[F2.1][A-1] a code from the CLI in the image opens an account, which signs in through web', async () => {
    const founderCode = compose([
      'run',
      '--rm',
      '-T',
      'api',
      'dist/cli.js',
      'founder-code',
    ]).stdout.trim();
    const client = '203.0.113.1';
    const account = { username: 'zalozyciel', password };
    const registration = { ...account, founderCode, displayName: 'Ala' };
    // The list of popular passwords is in the image too.
    const popular = await post(
      '/register',
      { ...registration, password: '12345678901234' },
      client,
    );
    expect(popular.status).toBe(400);
    expect(await popular.json()).toMatchObject({ error: 'weak_password', reason: 'common' });

    expect((await post('/register', registration, client)).status).toBe(201);
    const login = await post('/login', account, client);
    expect(login.status).toBe(200);
    const [cookie = ''] = login.headers.getSetCookie();
    expect(cookie).toMatch(/^__Host-session=[A-Za-z0-9_-]{43,};/);
    for (const attribute of [/;\s*httponly/i, /;\s*secure/i, /;\s*samesite=strict/i]) {
      expect(cookie).toMatch(attribute);
    }
    const session = await fetch(`${baseUrl}/api/session`, {
      headers: { cookie: cookie.split(';')[0] ?? '', 'x-forwarded-for': client },
    });
    expect(session.status).toBe(200);
    expect(await session.json()).toMatchObject({ user: { username: 'zalozyciel' } });

    const [stored] = query<{ hash: string }>('select password_hash as hash from user_credentials');
    expect(stored?.hash).toMatch(/^\$argon2id\$/);
  });

  it('[F2.3][A-3] the image has what TOTP needs: setup, confirmation and a login with a code', async () => {
    const { stdout } = compose(['run', '--rm', '-T', 'api', 'dist/cli.js', 'founder-code']);
    const client = '203.0.113.2';
    const account = { username: 'z-telefonem', password };
    const registration = { ...account, founderCode: stdout.trim(), displayName: 'Ola' };
    expect((await post('/register', registration, client)).status).toBe(201);
    const cookieOf = (reply: Response): string =>
      reply.headers.getSetCookie()[0]?.split(';')[0] ?? '';
    const session = cookieOf(await post('/login', account, client));

    const setup = await post('/totp/setup', { password }, client, session);
    expect(setup.status, 'setup').toBe(200);
    const { secret } = (await setup.json()) as { secret: string };
    // Real time here: the code of the next step is accepted too, and it is not the used one.
    const phone = new Authenticator(secret, { now: () => new Date(), advance: () => undefined });
    const confirm = await post('/totp/confirm', { code: phone.code() }, client, session);
    expect(confirm.status, 'confirmation').toBe(200);

    const waiting = cookieOf(await post('/login', account, client));
    const login = await post('/login/totp', { code: phone.code(1) }, client, waiting);
    expect(login.status, 'login with a code').toBe(200);
  });

  it('[F2.5][A-10] reset-admin from the image gives the admin access again, without the lost phone', async () => {
    const cli = (...args: string[]): string =>
      compose(['run', '--rm', '-T', 'api', 'dist/cli.js', ...args]).stdout;
    const client = '203.0.113.3';
    const account = { username: 'jedyny-admin', password };
    const registration = {
      ...account,
      founderCode: cli('founder-code').trim(),
      displayName: 'Ewa',
    };
    expect((await post('/register', registration, client)).status).toBe(201);
    const cookieOf = (reply: Response): string =>
      reply.headers.getSetCookie()[0]?.split(';')[0] ?? '';
    let session = cookieOf(await post('/login', account, client));
    const household = await post('/households', { name: 'Dom' }, client, session);
    expect(household.status, 'household').toBe(201);
    session = cookieOf(household);
    const setup = await post('/totp/setup', { password }, client, session);
    expect(setup.status, 'TOTP setup').toBe(200);
    const { secret } = (await setup.json()) as { secret: string };
    const phone = new Authenticator(secret, { now: () => new Date(), advance: () => undefined });
    const confirm = await post('/totp/confirm', { code: phone.code() }, client, session);
    expect(confirm.status, 'TOTP confirmation').toBe(200);

    // The documented command (PLAN F2.5); the image has no pnpm.
    const printed = cli('reset-admin', account.username);
    expect(printed).toMatch(/^[A-Za-z0-9_-]{22,}\n$/);
    const code = printed.trim();
    const newPassword = 'niebieski czajnik gwizdze cicho';
    const reset = await post(
      '/password/reset',
      { username: account.username, code, newPassword },
      client,
    );
    expect(reset.status, 'reset').toBe(204);
    const login = await post('/login', { ...account, password: newPassword }, client);
    expect(login.status, 'login').toBe(200);
    expect(await login.json()).toMatchObject({ totpRequired: false });

    const events = query<{ actor: string | null }>(
      `select actor_user_id as actor from audit_events where event_type = 'auth.admin_reset'`,
    );
    expect(events).toEqual([{ actor: null }]);
    expect(compose(['logs', '--no-color']).out.includes(code), 'code in the logs').toBe(false);
  });

  it('[F2.1][A-2] the limit counts the real client: a forged entry does not help, a neighbour is not blocked', async () => {
    const attacker = '203.0.113.7';
    const attempt = async (forwardedFor: string): Promise<number> => {
      const username = `nikt${randomBytes(4).toString('hex')}`;
      return (await post('/login', { username, password }, forwardedFor)).status;
    };
    const statuses: number[] = [];
    for (let i = 0; i < 6; i += 1) {
      // The proxy appends the address it sees to whatever the client sent.
      statuses.push(await attempt(`198.51.100.${String(i + 1)}, ${attacker}`));
    }
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
    expect(await attempt('203.0.113.8')).toBe(401);
  });

  it('[F2.1][B-5] a foreign Origin is refused through web too', async () => {
    const reply = await fetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://evil.example' },
      body: JSON.stringify({ username: 'zalozyciel', password }),
    });
    expect(reply.status).toBe(403);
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
