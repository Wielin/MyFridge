import { refreshAll } from '$app/navigation';
import { RequestError } from '#lib/api.ts';
import { messageFor } from '#lib/messages.ts';

/** What a form or a button does: one run at a time, its error in words, a step-up on the way. */
export class Action {
  failure = $state<string>();
  /** The work that waits until the person confirms who they are (A-4), see StepUp.svelte. */
  waiting = $state<() => Promise<void>>();
  /** Before asking "are you sure?": while one action runs, the next one would be dropped. */
  busy = false;

  async run(work: () => Promise<void>): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    // Removed first, so that a screen reader reads the same message again.
    this.failure = undefined;
    try {
      await work();
    } catch (error) {
      const code = error instanceof RequestError ? error.code : undefined;
      if (code === 'step_up_required') this.waiting = work;
      // Other rights than this screen was drawn for: the guards of the routes choose another one.
      else if (code === 'unauthorized' || code === 'totp_setup_required') await refreshAll();
      else this.failure = messageFor(error);
    } finally {
      this.busy = false;
    }
  }

  /** The person has confirmed who they are. */
  async resume(): Promise<void> {
    const work = this.waiting;
    this.waiting = undefined;
    if (work !== undefined) await this.run(work);
  }

  /** Closes the question; nothing has been done. */
  giveUp = (): void => {
    this.waiting = undefined;
  };
}
