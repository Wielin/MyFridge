// HTTP application factory (PLAN F0.3). Routes and plugins are added in later phases.
import Fastify, { type FastifyInstance } from 'fastify';

/** Request body limit in bytes (SPEC B-10). Receipt drafts (R-5) fit well below this. */
export const BODY_LIMIT_BYTES = 64 * 1024;

export interface AppOptions {
  logger?: boolean;
}

export function buildApp(options: AppOptions = {}): FastifyInstance {
  const app = Fastify({
    bodyLimit: BODY_LIMIT_BYTES,
    // Default serializers log method, URL and status only: no headers, cookies or bodies.
    logger: options.logger ?? false,
    // Do not trust X-Forwarded-* yet: the trusted reverse proxy is pinned in F2 (ADR 0004).
    trustProxy: false,
  });

  app.get('/health', () => ({ status: 'ok' }));

  return app;
}
