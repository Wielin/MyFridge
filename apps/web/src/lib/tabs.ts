// The tabs of one browser share the session, so a change in one makes the others out of date: they
// would show the data of one person and act as another (ZN7).

/** One object for the whole tab, because it does not hear its own messages. */
let channel: BroadcastChannel | undefined;
const shared = (): BroadcastChannel => (channel ??= new BroadcastChannel('session'));

/** After a login, a logout, or joining or leaving a household. */
export function tellOtherTabs(): void {
  shared().postMessage(null);
}

/** Runs `change` when another tab says so. Returns the way to stop. */
export function followOtherTabs(change: () => void): () => void {
  shared().addEventListener('message', change);
  return () => {
    shared().removeEventListener('message', change);
  };
}

/** A new document, so no variable of the application survives; whoever is signed in goes on to `/`. */
export const startAgain = (): void => {
  window.location.replace('/login');
};
