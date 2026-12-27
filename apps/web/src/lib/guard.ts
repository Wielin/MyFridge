import { error } from '@sveltejs/kit';
import { getSession, type Session } from '#lib/api.ts';
import { messageFor } from '#lib/messages.ts';

/** The session for a `load` function; a failure of the server becomes the error screen. */
export async function sessionOrError(): Promise<Session | undefined> {
  try {
    return await getSession();
  } catch (failure) {
    error(503, messageFor(failure));
  }
}
