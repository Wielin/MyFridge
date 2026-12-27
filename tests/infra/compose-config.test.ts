// Static guards for container hardening and the single entry point behind an external TLS
// reverse proxy (PLAN F0.3, F0.4, SPEC B-6, B-7, B-8, B-9, B-10, K6, ADR 0004), and for the
// database roles and one-off migrations of the stack (PLAN F2.1, SPEC B-2, B-9, ADR 0005).
// Reads infra/compose.yaml, the Dockerfiles and the web nginx config; no Docker needed.
// Runtime checks (docker inspect, egress) live in runtime.docker.test.ts.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';

const repoFile = (path: string): string =>
  readFileSync(fileURLToPath(new URL(`../../${path}`, import.meta.url)), 'utf8');

interface Service {
  image?: string;
  build?: unknown;
  user?: string;
  read_only?: boolean;
  cap_drop?: string[];
  cap_add?: string[];
  security_opt?: string[];
  mem_limit?: string;
  pids_limit?: number;
  privileged?: boolean;
  network_mode?: string;
  ports?: string[];
  networks?: string[];
  environment?: Record<string, string> | string[];
  env_file?: unknown;
  volumes?: string[];
  tmpfs?: string[];
  restart?: string;
  depends_on?: Record<string, { condition?: string }>;
}

interface Compose {
  services: Record<string, Service>;
  networks: Record<string, { internal?: boolean } | null>;
  volumes?: Record<string, unknown>;
  secrets?: unknown;
}

interface RootCompose {
  include?: { path: string; env_file?: string | string[] }[];
}

const compose = parse(repoFile('infra/compose.yaml')) as Compose;
const services = compose.services;
const service = (name: string): Service => {
  const found = services[name];
  if (found === undefined) throw new Error(`service ${name} missing in infra/compose.yaml`);
  return found;
};

/** Environment of a service as [key, value] pairs (map or list syntax). */
function envEntries(svc: Service): [string, string][] {
  const env = svc.environment ?? {};
  return Array.isArray(env)
    ? env.map((line) => {
        const [key = '', ...rest] = line.split('=');
        return [key, rest.join('=')];
      })
    : Object.entries(env);
}

const DOCKERFILES = ['apps/api/Dockerfile', 'apps/web/Dockerfile'];
const DIGEST_REF = /^[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}$/;

/** FROM lines of a Dockerfile as [image, stageName?]. */
function fromLines(dockerfile: string): { image: string; stage: string | undefined }[] {
  return [...dockerfile.matchAll(/^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$/gim)].map(
    (m) => ({ image: m[1] ?? '', stage: m[2] }),
  );
}

/** Instructions of the last (runtime) stage of a Dockerfile. */
function lastStage(dockerfile: string): string {
  const parts = dockerfile.split(/^FROM\s/im);
  return parts[parts.length - 1] ?? '';
}

describe('images (B-7: pinned by digest, multi-stage)', () => {
  it('pins every compose image to a digest', () => {
    for (const [name, svc] of Object.entries(services)) {
      // Built services name a local tag; their bases are checked in the Dockerfiles.
      if (svc.build !== undefined) continue;
      expect(svc.image, `${name}: neither image nor build`).toBeDefined();
      expect(svc.image, name).toMatch(DIGEST_REF);
    }
  });

  it('pins every external FROM to a digest', () => {
    for (const path of DOCKERFILES) {
      const froms = fromLines(repoFile(path));
      expect(froms.length, path).toBeGreaterThan(0);
      const stages = new Set(froms.flatMap((f) => (f.stage === undefined ? [] : [f.stage])));
      for (const { image } of froms) {
        if (stages.has(image)) continue; // FROM <earlier stage>
        expect(image, path).toMatch(DIGEST_REF);
      }
    }
  });

  it('builds the API in stages and ships no package manager in the runtime stage', () => {
    const dockerfile = repoFile('apps/api/Dockerfile');
    expect(fromLines(dockerfile).length).toBeGreaterThanOrEqual(2);
    expect(dockerfile).toMatch(/pnpm install --frozen-lockfile/);
    const runtime = lastStage(dockerfile);
    expect(runtime).not.toMatch(/\b(pnpm|corepack|npm|apt-get|apk)\b/);
    expect(runtime).toMatch(/^USER\s+(?!0\b|root\b)\S+/m);
  });
});

describe('[F2.6] web image (B-7, B-8)', () => {
  it('[F2.6][B-7] is built in stages from the lockfile; the runtime stage has no Node or pnpm', () => {
    const dockerfile = repoFile('apps/web/Dockerfile');
    expect(fromLines(dockerfile).length).toBeGreaterThanOrEqual(2);
    expect(dockerfile).toMatch(/pnpm install --frozen-lockfile/);
    const runtime = lastStage(dockerfile);
    expect(runtime).toMatch(/^nginxinc\/nginx-unprivileged:/);
    expect(runtime).not.toMatch(/\b(node|pnpm|corepack|npm|apt-get|apk)\b/);
    expect(runtime).toMatch(/^USER\s+(?!0\b|root\b)\S+/m);
  });
});

describe('API container (B-8, B-10)', () => {
  const api = service('api');

  it('runs as a non-root user', () => {
    expect(api.user).toBeDefined();
    expect(api.user).not.toMatch(/^(0|root)(:|$)/);
  });

  it('has a read-only root filesystem', () => {
    expect(api.read_only).toBe(true);
  });

  it('drops all capabilities and adds none back', () => {
    expect(api.cap_drop).toContain('ALL');
    expect(api.cap_add ?? []).toEqual([]);
  });

  it('cannot gain privileges', () => {
    expect(api.privileged).not.toBe(true);
    expect(api.security_opt).toContain('no-new-privileges:true');
  });

  it('has memory and process limits', () => {
    expect(api.mem_limit).toMatch(/^\d+[mg]$/);
    expect(api.pids_limit).toBeGreaterThan(0);
  });

  it('is reachable only through the internal network (no published ports)', () => {
    expect(api.ports).toBeUndefined();
    expect(api.network_mode).toBeUndefined();
    expect(api.networks).toEqual(['internal']);
  });
});

describe('networks (B-8: API egress blocked)', () => {
  it('marks the internal network as internal (no gateway to the internet)', () => {
    expect(compose.networks.internal?.internal).toBe(true);
  });

  it('keeps the database on the internal network only, without ports', () => {
    const db = service('db');
    expect(db.networks).toEqual(['internal']);
    expect(db.ports).toBeUndefined();
  });

  // TLS ends at an external reverse proxy (ADR 0004): web is the only entry point, published
  // on WEB_BIND (the address the proxy forwards to), loopback by default.
  it('[F0.4][B-6] publishes a port only from web: 8080 on WEB_BIND/WEB_PORT, loopback by default', () => {
    for (const [name, svc] of Object.entries(services)) {
      if (name === 'web') continue;
      expect(svc.ports, name).toBeUndefined();
    }
    expect(service('web').ports).toEqual(['${WEB_BIND:-127.0.0.1}:${WEB_PORT:-8080}:8080']);
  });

  it('[F0.4][B-6] web is the only service on edge; it bridges to api on internal', () => {
    expect(service('web').networks).toEqual(['edge', 'internal']);
    for (const [name, svc] of Object.entries(services)) {
      if (name === 'web') continue;
      expect(svc.networks ?? [], name).not.toContain('edge');
    }
  });

  // migrate is the one-off service of PLAN F2.1 (roles and migrations), not a running one.
  it('[F0.4][ADR 0004] has exactly db, migrate, api and web: no TLS proxy or certbot in the stack', () => {
    expect(Object.keys(services).sort()).toEqual(['api', 'db', 'migrate', 'web']);
    expect(Object.keys(compose.networks).sort()).toEqual(['edge', 'internal']);
  });
});

describe('every service', () => {
  it('[F0.4][B-8] runs as a non-root user with a read-only root filesystem and a pids limit', () => {
    for (const [name, svc] of Object.entries(services)) {
      expect(svc.user, name).toBeDefined();
      expect(svc.user, name).not.toMatch(/^(0|root)(:|$)/);
      expect(svc.read_only, name).toBe(true);
      expect(svc.pids_limit, name).toBeGreaterThan(0);
      expect(svc.cap_add ?? [], name).toEqual([]);
    }
  });

  it('has a memory limit, drops all capabilities and is not privileged', () => {
    for (const [name, svc] of Object.entries(services)) {
      expect(svc.mem_limit, name).toMatch(/^\d+[mg]$/);
      expect(svc.cap_drop, name).toContain('ALL');
      expect(svc.privileged, name).not.toBe(true);
      expect(svc.security_opt, name).toContain('no-new-privileges:true');
    }
  });

  it('never loads a whole env file into a container (secrets go through `secrets:`)', () => {
    for (const [name, svc] of Object.entries(services)) {
      expect(svc.env_file, name).toBeUndefined();
    }
  });

  it('takes every secret-like value from .env, never as a literal (B-9)', () => {
    for (const [name, svc] of Object.entries(services)) {
      for (const [key, value] of envEntries(svc)) {
        if (/PASSWORD|SECRET|TOKEN|KEY/i.test(key)) {
          // Required interpolation, e.g. ${POSTGRES_PASSWORD:?message}.
          expect(value, `${name}: ${key}`).toMatch(/^\$\{[A-Z][A-Z0-9_]*:\?[^}]*\}$/);
        }
      }
    }
  });

  it('does not give the API the database owner password (least privilege)', () => {
    const values = envEntries(service('api')).map(([, value]) => value);
    expect(values.join('\n')).not.toContain('POSTGRES_PASSWORD');
  });
});

describe('[F2.1] database roles and one-off migrations (B-2, B-9, ADR 0005)', () => {
  /** Password variables of .env that a service definition refers to, anywhere in it. */
  const passwordsOf = (name: string): string[] =>
    [
      ...new Set(
        [...JSON.stringify(service(name)).matchAll(/\$\{([A-Z0-9_]*PASSWORD)/g)].map(
          (m) => m[1] ?? '',
        ),
      ),
    ].sort();

  it('[F2.1][B-2] the API starts only after migrate succeeded, and migrate after a healthy db', () => {
    expect(service('api').depends_on?.migrate?.condition).toBe('service_completed_successfully');
    expect(service('migrate').depends_on?.db?.condition).toBe('service_healthy');
  });

  it('[F2.1][B-2] migrate is a one-off run of the API image on the internal network only', () => {
    const migrate = service('migrate');
    expect(migrate.image).toBe(service('api').image);
    // Restarting a finished service would run the migrations in a loop.
    expect(migrate.restart ?? 'no').toMatch(/^(no|on-failure(:\d+)?)$/);
    expect(migrate.networks).toEqual(['internal']);
    expect(migrate.ports).toBeUndefined();
    // The migration files come from the image, not from the host.
    expect(migrate.volumes ?? []).toEqual([]);
  });

  it('[F2.1][B-2] the database superuser is postgres, not the role that owns the tables', () => {
    expect(Object.fromEntries(envEntries(service('db'))).POSTGRES_USER).toBe('postgres');
  });

  it('[F2.1][B-9] every service gets only the database passwords it uses', () => {
    expect({
      db: passwordsOf('db'),
      migrate: passwordsOf('migrate'),
      api: passwordsOf('api'),
      web: passwordsOf('web'),
    }).toEqual({
      db: ['POSTGRES_PASSWORD'],
      migrate: ['MYFRIDGE_APP_PASSWORD', 'MYFRIDGE_OWNER_PASSWORD', 'POSTGRES_PASSWORD'],
      api: ['MYFRIDGE_APP_PASSWORD'],
      web: [],
    });
  });
});

describe('[F2.1] settings of the API (B-5, ZN2)', () => {
  it('[F2.1][B-5] the API gets its origin and the address of the reverse proxy from .env, both required', () => {
    const env = Object.fromEntries(envEntries(service('api')));
    // Without a default: a guess would switch off the Origin check or the limit per IP.
    expect(env.APP_ORIGIN).toMatch(/^\$\{APP_ORIGIN:\?[^}]+\}$/);
    expect(env.TRUSTED_PROXY).toMatch(/^\$\{TRUSTED_PROXY:\?[^}]+\}$/);
  });

  it('[F2.4][ZN3] web gets the address of the application from .env, required', () => {
    const env = Object.fromEntries(envEntries(service('web')));
    expect(env.APP_ORIGIN).toMatch(/^\$\{APP_ORIGIN:\?[^}]+\}$/);
  });

  it('[F2.3][B-9] only the API gets the key that encrypts TOTP secrets, from .env and required', () => {
    const env = Object.fromEntries(envEntries(service('api')));
    expect(env.TOTP_ENCRYPTION_KEY).toMatch(/^\$\{TOTP_ENCRYPTION_KEY:\?[^}]+\}$/);
    // Next to the database it would leave with the first stolen backup (ZN10).
    const holders = Object.keys(services).filter((name) =>
      JSON.stringify(service(name)).includes('TOTP_ENCRYPTION_KEY'),
    );
    expect(holders).toEqual(['api']);
  });
});

describe('secrets come from the root .env (B-9)', () => {
  const root = parse(repoFile('compose.yaml')) as RootCompose;

  it('root compose.yaml includes infra/compose.yaml with ./.env', () => {
    expect(root.include).toEqual([{ path: 'infra/compose.yaml', env_file: '.env' }]);
  });

  it('uses no Docker secret files (everything comes from .env)', () => {
    expect(compose.secrets).toBeUndefined();
  });

  it('.env.example lists every variable infra/compose.yaml reads, with an empty value', () => {
    const example = repoFile('.env.example');
    const used = new Set(
      [...repoFile('infra/compose.yaml').matchAll(/\$\{([A-Z][A-Z0-9_]*)/g)].map((m) => m[1]),
    );
    expect(used.size).toBeGreaterThan(0);
    for (const name of used) {
      expect(example, `${String(name)} missing in .env.example`).toMatch(
        new RegExp(`^${String(name)}=$`, 'm'),
      );
    }
    // No filled-in values at all in the template.
    for (const line of example.split('\n')) {
      if (line.trim() === '' || line.startsWith('#')) continue;
      expect(line, line).toMatch(/^[A-Z][A-Z0-9_]*=$/);
    }
  });

  it('.env is ignored by git and by the Docker build context', () => {
    expect(repoFile('.gitignore')).toMatch(/^\.env$/m);
    expect(repoFile('.dockerignore')).toMatch(/^\*\*\/\.env$/m);
  });
});

describe('no DNS token or TLS keys in the stack (B-9, K6, ADR 0004)', () => {
  // The certificate and the DNS token live outside the stack (ADR 0004).
  it('[F0.4][K6] no service, the API above all, references a DNS token or ACME settings', () => {
    for (const [name, svc] of Object.entries(services)) {
      expect(JSON.stringify(svc), name).not.toMatch(/CLOUDFLARE|CF_|ACME|DNS_TOKEN/i);
    }
  });

  it('[F0.4][K6] neither infra/compose.yaml nor .env.example asks for a DNS token', () => {
    expect(repoFile('infra/compose.yaml')).not.toMatch(/CLOUDFLARE|ACME_/);
    expect(repoFile('.env.example')).not.toMatch(/^(CLOUDFLARE_API_TOKEN|ACME_\w+|DOMAIN)=/m);
  });

  it('[F0.4][B-9] no service mounts a certificate or private key', () => {
    expect(compose.volumes ?? {}).not.toHaveProperty('certs');
    for (const [name, svc] of Object.entries(services)) {
      for (const volume of svc.volumes ?? []) {
        expect(volume, name).not.toMatch(/cert|letsencrypt|\.pem|\.key/i);
      }
    }
  });
});

describe('web nginx config: what the browser gets through the proxy (B-6, B-10)', () => {
  // Read per test, so a missing file fails each test instead of the whole module.
  const directives = (name: string): string[] =>
    [
      ...repoFile('infra/nginx/web.conf') // One directive per line, ending in `;` (a quoted value may contain `;` itself).
        .matchAll(new RegExp(`^\\s*${name}\\s+(.+);\\s*$`, 'gm')),
    ].map((m) => (m[1] ?? '').trim());

  // Set here, under version control and test, whatever the reverse proxy is.
  it('[F0.4][B-6] sends HSTS for at least a year on every response, without preload', () => {
    const headers = directives('add_header').filter((h) => /^Strict-Transport-Security\b/i.test(h));
    expect(headers).toHaveLength(1);
    const [hsts = ''] = headers;
    expect(hsts).toMatch(/\balways$/);
    expect(hsts).not.toMatch(/preload/i);
    const maxAge = Number(/max-age=(\d+)/.exec(hsts)?.[1] ?? 'NaN');
    expect(maxAge).toBeGreaterThanOrEqual(31_536_000);
  });

  it('[F0.4][B-6] listens on plain 8080 only (TLS ends at the reverse proxy)', () => {
    expect(directives('listen')).toEqual(['8080']);
  });

  it('[F0.4][B-10] hides the version, caps the body at 64k and forwards only to the API', () => {
    expect(directives('server_tokens')).toEqual(['off']);
    expect(directives('client_max_body_size')).toEqual(['64k']);
    expect(directives('proxy_pass')).toEqual(['http://api:3000/']);
  });

  it('[F2.1][A-2] passes on the scheme the proxy set and appends its own peer to X-Forwarded-For', () => {
    // $scheme here is plain http, so the scheme comes from the header. The peer of web is
    // appended: the API then sees whether the request came through the reverse proxy (ZN2).
    const headers = directives('proxy_set_header');
    expect(headers).toContain('X-Forwarded-Proto $http_x_forwarded_proto');
    expect(headers).toContain('X-Forwarded-For $proxy_add_x_forwarded_for');
    expect(headers.join('\n')).not.toMatch(/X-Forwarded-Proto \$scheme/);
  });

  it('[F2.6][B-4] sets headers only for the whole server: a location with one loses the others', () => {
    const headers = directives('add_header');
    expect(headers.length).toBeGreaterThanOrEqual(6);
    for (const header of headers) expect(header).toMatch(/ always$/);
    const locations = [
      ...repoFile('infra/nginx/web.conf').matchAll(/^ *location [^{]*\{([^}]*)\}/gm),
    ];
    expect(locations.length).toBeGreaterThanOrEqual(2);
    for (const [text] of locations) expect(text).not.toMatch(/add_header/);
  });
});
