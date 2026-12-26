// How a route works in the household named in its path (SPEC B-1, ADR 0007): membership and role
// come from the database at every request, never from the client or the session.
import type { FastifyRequest } from 'fastify';
import type { Database, HouseholdOptions, Member, Tx } from './db/context.ts';
import { ApiError, notFound } from './errors.ts';
import { sessionOf } from './services.ts';

/** What the parameter schemas of @myfridge/schemas have in common. */
interface ParamsSchema<P> {
  safeParse: (params: unknown) => { success: true; data: P } | { success: false };
}

/**
 * Returns a function that runs `work` as a member of the household in the path. The role needed
 * is the one in the registry (`config.access`). A malformed identifier is a missing resource.
 */
export const householdAccess =
  <P extends { householdId: string }>(
    database: Database,
    schema: ParamsSchema<P>,
    options?: HouseholdOptions,
  ) =>
  async <T>(
    request: FastifyRequest,
    work: (tx: Tx, member: Member, params: P) => Promise<T>,
  ): Promise<T> => {
    const { access } = request.routeOptions.config;
    if (access?.kind !== 'household') throw new Error('not marked as a household route');
    const params = schema.safeParse(request.params);
    if (!params.success) throw notFound();
    const { userId } = sessionOf(request);
    return database.withHousehold(
      params.data.householdId,
      userId,
      (tx, member) => {
        if (access.role === 'admin' && member.role !== 'admin') {
          throw new ApiError(403, 'forbidden');
        }
        return work(tx, member, params.data);
      },
      options,
    );
  };
