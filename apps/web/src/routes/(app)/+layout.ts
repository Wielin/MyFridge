import { redirect } from '@sveltejs/kit';
import { sessionOrError } from '#lib/guard.ts';

// Every screen of this group is only for a signed-in person. This decides what to show; the data
// itself is guarded by the API.
export const load = async () => {
  const session = await sessionOrError();
  if (session === undefined) redirect(303, '/login');
  return { session };
};
