import { sessionOrError } from '#lib/guard.ts';

// For everybody: with an account or without one.
export const load = async () => ({ session: await sessionOrError() });
