// HTTP application factory (PLAN F0.3, F2.1, F2.2).
import Fastify, { type FastifyInstance } from 'fastify';
import type { Database } from './db/context.ts';
import { ApiError, installErrorHandlers, tooMany, unauthorized } from './errors.ts';
import { RequestLimit } from './limits.ts';
import { argon2Passwords, limitConcurrency, type PasswordHasher } from './password.ts';
import { recordRoutes } from './route-registry.ts';
import { accountRoutes } from './routes/accounts.ts';
import { householdRoutes } from './routes/households.ts';
import { PasswordCheck } from './services.ts';
import { findSession, sessionTokenHash } from './sessions.ts';

/** Request body limit in bytes (SPEC B-10). Receipt drafts (R-5) fit well below this. */
export const BODY_LIMIT_BYTES = 64 * 1024;
/** Argon2id needs 19 MiB per hash and the container has 256 MB. */
const PARALLEL_HASHES = 4;

export interface AppOptions {
  database: Database;
  /** The only accepted Origin of state-changing requests (B-5), e.g. https://fridge.example. */
  appOrigin: string;
  /** Address of the external reverse proxy as `web` sees it (ZN2, ADR 0004). */
  trustedProxy: string;
  /** Clock for sessions, codes and limits. Default: the system clock. */
  now?: () => Date;
  /** Default: argon2Passwords. */
  passwords?: PasswordHasher;
  logger?: boolean | { stream: { write: (line: string) => void } };
}

const READING = new Set(['GET', 'HEAD', 'OPTIONS']);

export function buildApp(options: AppOptions): FastifyInstance {
  const { database, appOrigin, trustedProxy, now = () => new Date() } = options;
  const passwords = limitConcurrency(options.passwords ?? argon2Passwords, PARALLEL_HASHES);
  const passwordCheck = new PasswordCheck(database, passwords, now);
  const requests = new RequestLimit();

  const app = Fastify({
    bodyLimit: BODY_LIMIT_BYTES,
    // Default serializers log method, URL and status only: no headers, cookies or bodies.
    logger: options.logger ?? false,
    // Exactly two hops (ZN2). Hop 0 is the peer of the API: `web`, or another service of the
    // internal network, all of which are ours.
    // Hop 1 is the peer of `web`, appended by it to X-Forwarded-For; it is trusted only when it is
    // the reverse proxy. request.ip is the first address after that, so a forged one is not used.
    trustProxy: (address, hop) => hop === 0 || (hop === 1 && address === trustedProxy),
    // No automatic HEAD routes: the registry lists exactly what can be called.
    exposeHeadRoutes: false,
  });
  recordRoutes(app);
  installErrorHandlers(app);
  app.decorateRequest('session', null);
  app.addHook('onReady', () => passwordCheck.prepare());

  // In this order, all before the body is read. Also for unknown routes.
  app.addHook('onRequest', async (request, reply) => {
    // Answers hold personal data and depend on the session (ZN7).
    reply.header('cache-control', 'no-store');

    const wait = requests.count(request.ip, now());
    if (wait !== undefined) throw tooMany('too_many_requests', wait);

    // CSRF (B-5), next to SameSite=Strict. Browsers send Origin with every such request.
    if (!READING.has(request.method) && request.headers.origin !== appOrigin) {
      throw new ApiError(403, 'foreign_origin');
    }

    if (request.is404) return;
    const { access } = request.routeOptions.config;
    if (access === undefined) throw new Error('the route does not say who may call it');
    if (access.kind === 'public') return;
    const tokenHash = sessionTokenHash(request.headers.cookie);
    const session =
      tokenHash === undefined ? undefined : await findSession(database, tokenHash, now());
    if (session === undefined) throw unauthorized();
    request.session = session;
  });

  app.get(
    '/health',
    { config: { access: { kind: 'public', reason: 'health check of the container' } } },
    () => ({ status: 'ok' }),
  );
  const services = { database, now, passwords, passwordCheck };
  accountRoutes(app, services);
  householdRoutes(app, services);

  return app;
}
