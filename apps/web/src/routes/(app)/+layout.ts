import { redirect } from '@sveltejs/kit';
import { needsTotp, sessionOrError } from '#lib/guard.ts';
import type { LayoutLoadEvent } from './$types';

// Every screen of this group is only for a signed-in person. This decides what to show; the data
// itself is guarded by the API. Reading the address makes it run at every change of the screen.
export const load = async ({ url }: LayoutLoadEvent) => {
  const { pathname } = url;
  const session = await sessionOrError();
  if (session === undefined) redirect(303, '/login');
  if (needsTotp(session) && pathname !== '/account/totp') redirect(303, '/account/totp');
  return { session };
};
