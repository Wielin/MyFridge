// TLS and HSTS check for the public endpoint (PLAN F0.4 "Auto", SPEC B-6).
//
//   pnpm check:tls app.example.com             # through DNS, system trust store
//   pnpm check:tls app.example.com --address 100.64.0.10 --port 443 --ca ca.pem --min-days 14
//
// Exit code: 0 = OK, 1 = problems found (each printed with its code), 2 = usage error.
// Runs on Node's type stripping: no build step, erasable TypeScript only.
import { readFileSync } from 'node:fs';
import { request } from 'node:https';
import { TLSSocket } from 'node:tls';
import { parseArgs } from 'node:util';

export type ProblemCode =
  | 'connect'
  | 'untrusted'
  | 'hostname'
  | 'expired'
  | 'expiring'
  | 'hsts-missing'
  | 'hsts-invalid'
  | 'hsts-short';

export interface Problem {
  code: ProblemCode;
  detail: string;
}

export interface CheckTlsOptions {
  /** DNS name the certificate must be valid for (also sent as SNI and Host). */
  host: string;
  /** Address to connect to instead of resolving `host` (e.g. 127.0.0.1 in tests). */
  address?: string;
  port?: number;
  /** Trust anchor (PEM) used instead of the system store. */
  ca?: string;
  /** Minimum days the certificate must still be valid. Default 14. */
  minDaysLeft?: number;
  /** Minimum HSTS max-age in seconds. Default 31536000 (one year). */
  minHstsMaxAge?: number;
  /** Clock for the expiry check. Default: now. */
  now?: Date;
}

export interface CheckTlsResult {
  ok: boolean;
  problems: Problem[];
  daysLeft?: number;
  hsts?: string;
}

const DAY_MS = 86_400_000;
const TIMEOUT_MS = 10_000;

/** OpenSSL verification errors that mean "no trusted chain to this certificate". */
const UNTRUSTED = new Set([
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_UNTRUSTED',
  'CERT_REJECTED',
  'CERT_SIGNATURE_FAILURE',
  'INVALID_CA',
]);

function problemFromError(error: NodeJS.ErrnoException): Problem {
  const code = error.code ?? '';
  const detail = `${code} ${error.message}`.trim();
  if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') return { code: 'hostname', detail };
  if (code === 'CERT_HAS_EXPIRED') return { code: 'expired', detail };
  if (UNTRUSTED.has(code)) return { code: 'untrusted', detail };
  return { code: 'connect', detail };
}

/** Problems with a Strict-Transport-Security header value (RFC 6797 §6.1). */
export function hstsProblems(value: string | undefined, minMaxAge: number): Problem[] {
  if (value === undefined || value.trim() === '') {
    return [{ code: 'hsts-missing', detail: 'no Strict-Transport-Security header' }];
  }
  const maxAge = value
    .split(';')
    .map((directive) => directive.trim().split('='))
    .find(([name]) => name?.trim().toLowerCase() === 'max-age');
  const raw = maxAge?.[1]?.trim().replace(/^"(.*)"$/, '$1');
  if (raw === undefined || !/^\d+$/.test(raw)) {
    return [{ code: 'hsts-invalid', detail: `no numeric max-age in "${value}"` }];
  }
  const seconds = Number(raw);
  if (seconds < minMaxAge) {
    return [
      {
        code: 'hsts-short',
        detail: `max-age=${String(seconds)} is below ${String(minMaxAge)}`,
      },
    ];
  }
  return [];
}

export function checkTls(options: CheckTlsOptions): Promise<CheckTlsResult> {
  const minDaysLeft = options.minDaysLeft ?? 14;
  const minHstsMaxAge = options.minHstsMaxAge ?? 31_536_000;
  const now = options.now ?? new Date();

  return new Promise((resolve) => {
    const fail = (problem: Problem): void => {
      resolve({ ok: false, problems: [problem] });
    };
    const req = request(
      {
        host: options.address ?? options.host,
        port: options.port ?? 443,
        servername: options.host,
        path: '/',
        method: 'GET',
        headers: { host: options.host },
        // Full verification: chain and name. Never disabled.
        rejectUnauthorized: true,
        ...(options.ca === undefined ? {} : { ca: options.ca }),
        // No connection reuse between checks.
        agent: false,
        timeout: TIMEOUT_MS,
      },
      (res) => {
        res.resume();
        if (!(res.socket instanceof TLSSocket)) {
          fail({ code: 'connect', detail: 'not a TLS connection' });
          return;
        }
        const cert = res.socket.getPeerCertificate();
        const problems: Problem[] = [];

        const validTo = new Date(cert.valid_to);
        const daysLeft = Math.floor((validTo.getTime() - now.getTime()) / DAY_MS);
        if (daysLeft < 0) {
          problems.push({ code: 'expired', detail: `expired on ${validTo.toISOString()}` });
        } else if (daysLeft < minDaysLeft) {
          problems.push({
            code: 'expiring',
            detail: `${String(daysLeft)} days left, at least ${String(minDaysLeft)} required`,
          });
        }

        const header = res.headers['strict-transport-security'];
        problems.push(...hstsProblems(header, minHstsMaxAge));

        resolve({
          ok: problems.length === 0,
          problems,
          daysLeft,
          ...(header === undefined ? {} : { hsts: header }),
        });
      },
    );
    req.on('timeout', () => {
      req.destroy(Object.assign(new Error('timed out'), { code: 'ETIMEDOUT' }));
    });
    req.on('error', (error: NodeJS.ErrnoException) => {
      fail(problemFromError(error));
    });
    req.end();
  });
}

const USAGE =
  'usage: check-tls <host> [--address <ip>] [--port <n>] [--ca <pem file>] [--min-days <n>]';

async function main(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        address: { type: 'string' },
        port: { type: 'string' },
        ca: { type: 'string' },
        'min-days': { type: 'string' },
      },
    });
  } catch (error) {
    console.error(`${(error as Error).message}\n${USAGE}`);
    return 2;
  }
  const { values, positionals } = parsed;
  const [host] = positionals;
  const port = values.port === undefined ? 443 : Number(values.port);
  const minDays = values['min-days'] === undefined ? 14 : Number(values['min-days']);
  if (
    host === undefined ||
    positionals.length > 1 ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65_535 ||
    !Number.isInteger(minDays) ||
    minDays < 0
  ) {
    console.error(USAGE);
    return 2;
  }

  let ca: string | undefined;
  if (values.ca !== undefined) {
    try {
      ca = readFileSync(values.ca, 'utf8');
    } catch (error) {
      console.error(`cannot read --ca ${values.ca}: ${(error as Error).message}`);
      return 2;
    }
  }

  const result = await checkTls({
    host,
    port,
    minDaysLeft: minDays,
    ...(values.address === undefined ? {} : { address: values.address }),
    ...(ca === undefined ? {} : { ca }),
  });

  if (result.ok) {
    console.log(
      `OK ${host}: certificate valid for ${String(result.daysLeft)} more days, HSTS "${String(result.hsts)}"`,
    );
    return 0;
  }
  console.error(`FAIL ${host}`);
  for (const problem of result.problems) console.error(`  ${problem.code}: ${problem.detail}`);
  return 1;
}

if (import.meta.main) {
  process.exitCode = await main(process.argv.slice(2));
}
