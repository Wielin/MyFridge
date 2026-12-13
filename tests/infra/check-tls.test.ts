// The TLS check used against the deployed domain (PLAN F0.4 "Auto": HSTS and certificate
// validity, SPEC B-6). Runs against local HTTPS servers with a throwaway CA, so every rule
// is shown to pass on a good endpoint and to fail on a bad one.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import {
  createServer as createNetServer,
  type AddressInfo,
  type Server as NetServer,
} from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { checkTls, type CheckTlsOptions } from '../../infra/check-tls.ts';
import { makeCa, makeLeaf, type TestCa, type TestLeaf } from './helpers/certs.ts';

const HOST = 'app.myfridge.test';
const YEAR = 31_536_000;
const DAY_MS = 86_400_000;
const HSTS_GOOD = `max-age=${String(YEAR)}; includeSubDomains`;

const dir = mkdtempSync(join(tmpdir(), 'myfridge-check-tls-'));
let ca: TestCa;
let otherCa: TestCa;
let leaf: TestLeaf;
const servers: Server[] = [];
const netServers: NetServer[] = [];

/** HTTPS server on 127.0.0.1 with the given certificate and HSTS header (none if undefined). */
async function serve(cert: TestLeaf, hsts: string | undefined): Promise<number> {
  const server = createServer({ cert: cert.cert, key: cert.key }, (_req, res) => {
    if (hsts !== undefined) res.setHeader('Strict-Transport-Security', hsts);
    res.end('ok');
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return (server.address() as AddressInfo).port;
}

const codes = (result: { problems: { code: string }[] }): string[] =>
  result.problems.map((p) => p.code);

let goodPort: number;

function opts(extra: Partial<CheckTlsOptions> = {}): CheckTlsOptions {
  return { host: HOST, address: '127.0.0.1', port: goodPort, ca: ca.pem, ...extra };
}

beforeAll(async () => {
  ca = makeCa(dir, 'ca');
  otherCa = makeCa(dir, 'other-ca');
  leaf = makeLeaf(dir, 'leaf', ca, { dnsNames: [HOST], days: 90 });
  goodPort = await serve(leaf, HSTS_GOOD);
}, 60_000);

afterAll(() => {
  for (const server of servers) server.close();
  for (const server of netServers) server.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('certificate (B-6)', () => {
  it('[F0.4][B-6] trusted certificate for the host with a year of HSTS → ok', async () => {
    const result = await checkTls(opts());
    expect(result.problems).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.hsts).toBe(HSTS_GOOD);
    expect(result.daysLeft).toBeGreaterThanOrEqual(89);
    expect(result.daysLeft).toBeLessThanOrEqual(90);
  });

  it('[F0.4][B-6] certificate from a CA the client does not trust → untrusted', async () => {
    const result = await checkTls(opts({ ca: otherCa.pem }));
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain('untrusted');
  });

  it('[F0.4][B-6] without the test CA the system store does not trust it → untrusted', async () => {
    const noCa = opts();
    delete noCa.ca;
    const result = await checkTls(noCa);
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain('untrusted');
  });

  it('[F0.4][B-6] certificate for another name → hostname', async () => {
    const result = await checkTls(opts({ host: 'other.myfridge.test' }));
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain('hostname');
  });

  it('[F0.4][B-6] 13 days left (below the 14-day minimum) → expiring', async () => {
    const now = new Date(leaf.notAfter.getTime() - 13 * DAY_MS);
    const result = await checkTls(opts({ now }));
    expect(result.ok).toBe(false);
    expect(codes(result)).toEqual(['expiring']);
    expect(result.daysLeft).toBe(13);
  });

  it('[F0.4][B-6] exactly 14 days left → ok (boundary)', async () => {
    const now = new Date(leaf.notAfter.getTime() - 14 * DAY_MS);
    const result = await checkTls(opts({ now }));
    expect(result.problems).toEqual([]);
    expect(result.daysLeft).toBe(14);
  });

  it('[F0.4][B-6] past notAfter → expired', async () => {
    const now = new Date(leaf.notAfter.getTime() + DAY_MS);
    const result = await checkTls(opts({ now }));
    expect(result.ok).toBe(false);
    expect(codes(result)).toContain('expired');
  });

  it('[F0.4][B-6] a really expired certificate (rejected in the handshake) → exactly expired', async () => {
    const from = new Date(Date.now() - 60 * DAY_MS);
    const to = new Date(Date.now() - 2 * DAY_MS);
    const expired = makeLeaf(dir, 'expired', ca, {
      dnsNames: [HOST],
      days: 1,
      validity: { from, to },
    });
    const port = await serve(expired, HSTS_GOOD);
    const result = await checkTls(opts({ port }));
    expect(result.ok).toBe(false);
    expect(codes(result)).toEqual(['expired']);
  });

  it('[F0.4][B-6] plain HTTP (no TLS) on the port → exactly connect', async () => {
    const server = createNetServer((socket) => {
      socket.end('HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok');
    });
    netServers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const result = await checkTls(opts({ port }));
    expect(result.ok).toBe(false);
    expect(codes(result)).toEqual(['connect']);
  });

  it('[F0.4][B-6] custom minimum: 30 days required, 20 left → expiring', async () => {
    const now = new Date(leaf.notAfter.getTime() - 20 * DAY_MS);
    const result = await checkTls(opts({ now, minDaysLeft: 30 }));
    expect(codes(result)).toEqual(['expiring']);
  });

  it('[F0.4][B-6] nothing listening → connect, not ok', async () => {
    const server = createServer();
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve();
      });
    });
    const result = await checkTls(opts({ port }));
    expect(result.ok).toBe(false);
    expect(codes(result)).toEqual(['connect']);
  });
});

describe('HSTS (B-6)', () => {
  const cases: { name: string; hsts: string | undefined; expected: string[] }[] = [
    { name: 'header missing', hsts: undefined, expected: ['hsts-missing'] },
    { name: 'max-age=300', hsts: 'max-age=300', expected: ['hsts-short'] },
    {
      name: 'one second short of a year',
      hsts: `max-age=${String(YEAR - 1)}; includeSubDomains`,
      expected: ['hsts-short'],
    },
    { name: 'max-age=0 (HSTS switched off)', hsts: 'max-age=0', expected: ['hsts-short'] },
    { name: 'no max-age directive', hsts: 'includeSubDomains', expected: ['hsts-invalid'] },
    { name: 'non-numeric max-age', hsts: 'max-age=year', expected: ['hsts-invalid'] },
    { name: 'exactly one year', hsts: `max-age=${String(YEAR)}`, expected: [] },
    { name: 'two years, preload', hsts: 'max-age=63072000; preload', expected: [] },
    { name: 'quoted, upper case', hsts: `MAX-AGE="${String(YEAR)}"`, expected: [] },
  ];

  for (const { name, hsts, expected } of cases) {
    it(`[F0.4][B-6] ${name} → ${expected.length === 0 ? 'ok' : expected.join(', ')}`, async () => {
      const port = await serve(leaf, hsts);
      const result = await checkTls(opts({ port }));
      expect(codes(result)).toEqual(expected);
      expect(result.ok).toBe(expected.length === 0);
    });
  }
});

describe('command line (pnpm check:tls)', () => {
  const script = fileURLToPath(new URL('../../infra/check-tls.ts', import.meta.url));

  // Async: the HTTPS servers live in this process, so a blocking spawn would deadlock.
  function cli(args: string[]): Promise<{ status: number | null; out: string }> {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [script, ...args], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let out = '';
      child.stdout.on('data', (chunk: Buffer) => (out += chunk.toString()));
      child.stderr.on('data', (chunk: Buffer) => (out += chunk.toString()));
      child.on('error', reject);
      child.on('close', (status) => {
        resolve({ status, out });
      });
    });
  }

  it('[F0.4][B-6] good endpoint → exit 0', async () => {
    const res = await cli([
      HOST,
      '--address',
      '127.0.0.1',
      '--port',
      String(goodPort),
      '--ca',
      ca.certPath,
    ]);
    expect(res.out).toMatch(/OK/);
    expect(res.status).toBe(0);
  });

  it('[F0.4][B-6] missing HSTS → exit 1 and names the problem', async () => {
    const port = await serve(leaf, undefined);
    const res = await cli([
      HOST,
      '--address',
      '127.0.0.1',
      '--port',
      String(port),
      '--ca',
      ca.certPath,
    ]);
    expect(res.out).toContain('hsts-missing');
    expect(res.status).toBe(1);
  });

  it('[F0.4][B-6] untrusted certificate (no --ca) → exit 1', async () => {
    const res = await cli([HOST, '--address', '127.0.0.1', '--port', String(goodPort)]);
    expect(res.out).toContain('untrusted');
    expect(res.status).toBe(1);
  });

  it('[F0.4][B-6] --min-days is honoured: 365 days required of a 90-day certificate → exit 1', async () => {
    const res = await cli([
      HOST,
      '--address',
      '127.0.0.1',
      '--port',
      String(goodPort),
      '--ca',
      ca.certPath,
      '--min-days',
      '365',
    ]);
    expect(res.out).toContain('expiring');
    expect(res.status).toBe(1);
  });

  it('[F0.4] unreadable --ca file → exit 2 with a message, no stack trace', async () => {
    const res = await cli([HOST, '--ca', join(dir, 'missing.pem')]);
    expect(res.out).toContain('missing.pem');
    expect(res.out).not.toMatch(/\n\s+at /);
    expect(res.status).toBe(2);
  });

  for (const bad of [
    ['--port', 'https'],
    ['--port', '0'],
    ['--port', '70000'],
    ['--min-days', '-5'],
    ['--min-days', 'soon'],
  ]) {
    it(`[F0.4] invalid ${bad.join(' ')} → exit 2 with usage`, async () => {
      const res = await cli([HOST, ...bad]);
      expect(res.out).toMatch(/usage/i);
      expect(res.status).toBe(2);
    });
  }

  it('[F0.4] no host given → exit 2 with usage', async () => {
    const res = await cli([]);
    expect(res.out).toMatch(/usage/i);
    expect(res.status).toBe(2);
  });
});
