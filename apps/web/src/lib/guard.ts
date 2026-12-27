import { error, redirect } from '@sveltejs/kit';
import { getSession, RequestError, type Session } from '#lib/api.ts';
import { messageFor } from '#lib/messages.ts';

/** Data for a `load` function: without a session the login screen, after a failure the error one. */
export async function orError<T>(data: Promise<T>): Promise<T> {
  try {
    return await data;
  } catch (failure) {
    if (failure instanceof RequestError && failure.status === 401) redirect(303, '/login');
    error(503, messageFor(failure));
  }
}

/** The session, or undefined when nobody is signed in. */
export const sessionOrError = (): Promise<Session | undefined> => orError(getSession());

/** An admin gets nothing from the API before turning TOTP on (A-3). */
export const needsTotp = ({ household, totpEnabled }: Session): boolean =>
  household?.role === 'admin' && !totpEnabled;
