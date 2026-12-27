import { endSession } from '#lib/api.ts';

/**
 * Removes everything the application keeps in this browser (ZN7). The only such place: whoever adds
 * another store, e.g. offline data (F4.2) or a push subscription (F5.1), clears it here.
 */
async function clearClientData(): Promise<void> {
  localStorage.clear();
  sessionStorage.clear();
  for (const name of await caches.keys()) await caches.delete(name);
}

/** Tells the other tabs of this browser that the session is over. */
const CHANNEL = 'logout';

/** A new document: no variable of the application survives it. */
const leave = (): void => {
  window.location.replace('/login');
};

/** For a screen with data: leaves it when another tab logs out. Returns the way to stop. */
export function followLogout(): () => void {
  const channel = new BroadcastChannel(CHANNEL);
  channel.addEventListener('message', leave);
  return () => {
    channel.close();
  };
}

/** Throws when the server did not end the session; then nothing changes here either. */
export async function logOut(): Promise<void> {
  await endSession();
  try {
    await clearClientData();
  } finally {
    // Last: this tab hears it too and leaves at once.
    const channel = new BroadcastChannel(CHANNEL);
    channel.postMessage(null);
    channel.close();
    leave();
  }
}
