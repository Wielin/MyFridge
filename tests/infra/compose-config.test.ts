// Static guards for container hardening and the TLS edge (PLAN F0.3, F0.4,
// SPEC B-6, B-7, B-8, B-9, B-10, K6).
// Reads infra/compose.yaml and the Dockerfiles; no Docker needed.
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

const DOCKERFILES = [
  'apps/api/Dockerfile',
  'apps/web/Dockerfile',
  'infra/certbot/Dockerfile',
  'infra/proxy/Dockerfile',
];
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

  // F0.3 had web publish 127.0.0.1:8080; F0.4 puts the TLS proxy in front (ADR 0003).
  it('[F0.4][B-6] publishes a port only from proxy: 443 -> 8443 on BIND_ADDR, loopback by default', () => {
    for (const [name, svc] of Object.entries(services)) {
      if (name === 'proxy') continue;
      expect(svc.ports, name).toBeUndefined();
    }
    expect(service('proxy').ports).toEqual(['${BIND_ADDR:-127.0.0.1}:443:8443']);
  });

  it('[F0.4][B-6] proxy sits on edge only: it reaches web, never api or db', () => {
    expect(service('proxy').networks).toEqual(['edge']);
    expect(service('web').networks).toEqual(['edge', 'internal']);
  });

  it('[F0.4][K6] certbot is alone on its own network with internet access', () => {
    const certbot = service('certbot');
    expect(certbot.networks).toEqual(['acme']);
    expect(compose.networks.acme?.internal ?? false).toBe(false);
    for (const [name, svc] of Object.entries(services)) {
      if (name === 'certbot') continue;
      expect(svc.networks ?? [], name).not.toContain('acme');
    }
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

const CF_TOKEN = 'CLOUDFLARE_API_TOKEN';

/** All environment values of a service joined, to look for references to a variable. */
/** Everything a service definition can pass on: environment, build args, command, labels. */
const envText = (svc: Service): string =>
  [...envEntries(svc).map(([key, value]) => `${key}=${value}`), JSON.stringify(svc)].join('\n');

describe('DNS token (B-9, K6)', () => {
  it('[F0.4][B-9][K6] certbot gets the Cloudflare token from .env (required)', () => {
    const entry = envEntries(service('certbot')).find(([key]) => key === CF_TOKEN);
    expect(entry?.[1]).toMatch(new RegExp(`^\\$\\{${CF_TOKEN}:\\?[^}]*\\}$`));
  });

  it('[F0.4][K6] no other service, the API above all, references the token', () => {
    for (const [name, svc] of Object.entries(services)) {
      if (name === 'certbot') continue;
      expect(envText(svc), name).not.toContain(CF_TOKEN);
      expect(envText(svc), name).not.toMatch(/CLOUDFLARE|CF_/);
    }
  });

  it('[F0.4][K6] the token is interpolated in infra/compose.yaml exactly once (certbot)', () => {
    // Counts `${CLOUDFLARE_API_TOKEN`: every interpolation hands the value to some container.
    const matches = repoFile('infra/compose.yaml').match(/\$\{CLOUDFLARE_API_TOKEN\b/g) ?? [];
    expect(matches).toHaveLength(1);
  });

  it('[F0.4][B-9] the credentials file is written to tmpfs with umask 077, never to the volume', () => {
    const entrypoint = repoFile('infra/certbot/entrypoint.sh');
    expect(entrypoint).toMatch(/^umask 077$/m);
    expect(entrypoint).toMatch(/--dns-cloudflare-credentials\s+\/tmp\//);
    expect(entrypoint).not.toMatch(/\/etc\/letsencrypt\/[^\s]*\.ini/);
    // Tracing would print the token into the container log.
    expect(entrypoint).not.toMatch(/^\s*set\s+-[a-z]*x/m);
    expect(service('certbot').tmpfs ?? []).toEqual(
      expect.arrayContaining([expect.stringMatching(/^\/tmp(:|$)/)]),
    );
  });
});

describe('certificates volume (B-6)', () => {
  const mounts = (svc: Service): string[] =>
    (svc.volumes ?? []).filter((v) => v.split(':')[0] === 'certs');

  it('[F0.4][B-6] certbot writes the certs volume, proxy mounts it read-only, nobody else sees it', () => {
    expect(compose.volumes).toHaveProperty('certs');
    expect(mounts(service('certbot'))).toEqual(['certs:/etc/letsencrypt']);
    expect(mounts(service('proxy'))).toEqual(['certs:/certs:ro']);
    for (const [name, svc] of Object.entries(services)) {
      if (name === 'certbot' || name === 'proxy') continue;
      expect(mounts(svc), name).toEqual([]);
    }
  });

  it('[F0.4][B-6] proxy starts only after certbot has a certificate', () => {
    const proxy = parse(repoFile('infra/compose.yaml')) as {
      services: { proxy: { depends_on?: Record<string, { condition?: string }> } };
    };
    expect(proxy.services.proxy.depends_on?.certbot?.condition).toBe('service_healthy');
  });
});

describe('proxy TLS configuration (B-6)', () => {
  // Read per test, so a missing file fails each test instead of the whole module.
  const directives = (name: string): string[] =>
    [
      ...repoFile('infra/proxy/proxy.conf') // One directive per line, ending in `;` (a quoted value may contain `;` itself).
        .matchAll(new RegExp(`^\\s*${name}\\s+(.+);\\s*$`, 'gm')),
    ].map((m) => (m[1] ?? '').trim());

  it('[F0.4][B-6] sends HSTS for at least a year on every response', () => {
    const headers = directives('add_header').filter((h) => /^Strict-Transport-Security\b/i.test(h));
    expect(headers).toHaveLength(1);
    const [hsts = ''] = headers;
    expect(hsts).toMatch(/\balways$/);
    const maxAge = Number(/max-age=(\d+)/.exec(hsts)?.[1] ?? 'NaN');
    expect(maxAge).toBeGreaterThanOrEqual(31_536_000);
  });

  it('[F0.4][B-6] allows only TLS 1.2 and 1.3', () => {
    expect(directives('ssl_protocols')).toEqual(['TLSv1.2 TLSv1.3']);
  });

  it('[F0.4][B-6] listens only with TLS, on 8443', () => {
    const listens = directives('listen');
    expect(listens.length).toBeGreaterThan(0);
    for (const listen of listens) expect(listen).toMatch(/^8443 ssl\b/);
  });

  it('[F0.4][B-6] reads the certificate from the certbot lineage on the read-only volume', () => {
    expect(directives('ssl_certificate')).toEqual(['/certs/live/myfridge/fullchain.pem']);
    expect(directives('ssl_certificate_key')).toEqual(['/certs/live/myfridge/privkey.pem']);
  });

  it('[F0.4][B-10] hides the version, caps the body at 64k and forwards only to web', () => {
    expect(directives('server_tokens')).toEqual(['off']);
    expect(directives('client_max_body_size')).toEqual(['64k']);
    const upstreams = directives('proxy_pass');
    expect(upstreams.length).toBeGreaterThan(0);
    for (const upstream of upstreams) expect(upstream).toBe('http://web:8080');
  });
});
