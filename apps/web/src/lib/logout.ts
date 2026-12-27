import { endSession } from '#lib/api.ts';
import { startAgain, tellOtherTabs } from '#lib/tabs.ts';

/**
 * Removes everything the application keeps in this browser (ZN7). The only such place: whoever adds
 * another store, e.g. offline data (F4.2) or a push subscription (F5.1), clears it here.
 */
async function clearClientData(): Promise<void> {
  localStorage.clear();
  sessionStorage.clear();
  for (const name of await caches.keys()) await caches.delete(name);
}

/** After the session has ended on the server: cleans this browser and leaves every tab. */
export async function leaveBrowser(): Promise<void> {
  try {
    await clearClientData();
  } finally {
    tellOtherTabs();
    startAgain();
  }
}

/** Throws when the server did not end the session; then nothing changes here either. */
export async function logOut(): Promise<void> {
  await endSession();
  await leaveBrowser();
}
