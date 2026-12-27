import { redirect } from '@sveltejs/kit';
import { sessionOrError } from '#lib/guard.ts';

export const load = async () => {
  if ((await sessionOrError()) !== undefined) redirect(303, '/');
};
