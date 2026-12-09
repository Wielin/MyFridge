// Static guards for container hardening (PLAN F0.3, SPEC B-7, B-8, B-10).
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
}

interface Compose {
  services: Record<string, Service>;
  networks: Record<string, { internal?: boolean } | null>;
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

  it('publishes a port only from web, and only on loopback', () => {
    for (const [name, svc] of Object.entries(services)) {
      if (name === 'web') continue;
      expect(svc.ports, name).toBeUndefined();
    }
    const ports = service('web').ports ?? [];
    expect(ports.length).toBeGreaterThan(0);
    for (const port of ports) {
      expect(port).toMatch(/^127\.0\.0\.1:\d+:\d+$/);
    }
  });
});

describe('every service', () => {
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
