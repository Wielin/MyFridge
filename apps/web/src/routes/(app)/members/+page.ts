import { redirect } from '@sveltejs/kit';
import { getInvitations, getMembers } from '#lib/api.ts';
import { orError } from '#lib/guard.ts';
import type { PageLoadEvent } from './$types';

export const load = async ({ parent }: PageLoadEvent) => {
  const { household } = (await parent()).session;
  if (household === null) redirect(303, '/');
  const [members, invitations] = await orError(
    Promise.all([
      getMembers(household.id),
      household.role === 'admin' ? getInvitations(household.id) : [],
    ]),
  );
  return { household, members, invitations };
};
