// Errors of the API: what a client may learn, and what goes to the log (SPEC D-4, B-9).
import { ZodError } from '@myfridge/schemas';
import type { FastifyError, FastifyInstance } from 'fastify';
import { InvitationNotFoundError, NotAMemberError, ResetCodeNotFoundError } from './db/context.ts';

/** An expected refusal: `{ error: code, ...details }` with this status. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, string>;
  /** Seconds, sent as Retry-After. */
  readonly retryAfter: number | undefined;

  constructor(
    status: number,
    code: string,
    options: { details?: Record<string, string>; retryAfter?: number } = {},
  ) {
    super(code);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = options.details ?? {};
    this.retryAfter = options.retryAfter;
  }
}

export const unauthorized = (): ApiError => new ApiError(401, 'unauthorized');
/** The same for a foreign resource and for one that does not exist (B-1). */
export const notFound = (): ApiError => new ApiError(404, 'not_found');
/** The same for an unknown, a used, a revoked and an expired invitation (ZN6). */
export const invalidInvitation = (): ApiError => new ApiError(403, 'invalid_invitation');
/** The same for an unknown login and an unknown, a used, a replaced and an expired code (ZN6). */
export const invalidResetCode = (): ApiError => new ApiError(403, 'invalid_reset_code');
export const tooMany = (code: string, retryAfter: number): ApiError =>
  new ApiError(429, code, { retryAfter });

interface DatabaseFailure {
  code: string;
  constraint: string | undefined;
}

/** The driver's error, also inside Drizzle's wrapper; undefined for any other error. */
function databaseFailure(error: unknown): DatabaseFailure | undefined {
  for (let current = error; current instanceof Error; current = current.cause) {
    if (current.name === 'PostgresError' && 'code' in current) {
      const constraint = 'constraint_name' in current ? String(current.constraint_name) : undefined;
      return { code: String(current.code), constraint };
    }
  }
  return undefined;
}

export function isUniqueViolation(error: unknown, constraint: string): boolean {
  const failure = databaseFailure(error);
  return failure?.code === '23505' && failure.constraint === constraint;
}

/**
 * What the log may hold about an unexpected error. Drizzle's message and stack repeat the query
 * with its parameters (hashes, logins), so a database error is reduced to its codes.
 */
function loggable(error: unknown): Record<string, unknown> {
  const failure = databaseFailure(error);
  if (failure !== undefined) return { database: failure };
  if (error instanceof Error && error.cause === undefined) return { stack: error.stack };
  return { kind: error instanceof Error ? error.name : typeof error };
}

export function installErrorHandlers(app: FastifyInstance): void {
  app.setErrorHandler<FastifyError | ApiError | ZodError>((thrown, request, reply) => {
    let error = thrown;
    if (thrown instanceof InvitationNotFoundError) error = invalidInvitation();
    if (thrown instanceof ResetCodeNotFoundError) error = invalidResetCode();
    if (error instanceof ApiError) {
      if (error.retryAfter !== undefined) reply.header('retry-after', String(error.retryAfter));
      return reply.code(error.status).send({ error: error.code, ...error.details });
    }
    if (error instanceof NotAMemberError) return reply.code(404).send({ error: 'not_found' });
    if (error instanceof ZodError) return reply.code(400).send({ error: 'invalid_request' });
    // Fastify's own refusals: malformed JSON, a body over the limit, a wrong content type.
    const status = 'statusCode' in error ? error.statusCode : undefined;
    if (status !== undefined && status >= 400 && status < 500) {
      const code = status === 413 ? 'body_too_large' : 'invalid_request';
      return reply.code(status).send({ error: code });
    }
    request.log.error(loggable(error), 'request failed');
    return reply.code(500).send({ error: 'internal_error' });
  });
  app.setNotFoundHandler((_request, reply) => reply.code(404).send({ error: 'unknown_route' }));
}
