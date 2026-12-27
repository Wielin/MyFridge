<script lang="ts">
  import { Action } from '#lib/action.svelte.ts';
  import { stepUp } from '#lib/api.ts';
  import Dialog from '#lib/Dialog.svelte';
  import Field from '#lib/Field.svelte';
  import { oneTimeCodeField } from '#lib/fields.ts';
  import FormError from '#lib/FormError.svelte';

  /** Shown while `action.waiting` is set; goes on with that work afterwards (A-4). */
  const { action }: { action: Action } = $props();

  let password = $state('');
  let code = $state('');
  const confirmation = new Action();

  async function confirm(): Promise<void> {
    try {
      await stepUp(password, code.replace(/\s/g, ''));
    } finally {
      // Used up or wrong.
      code = '';
    }
    await action.resume();
  }

  function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    return confirmation.run(confirm);
  }
</script>

<Dialog title="Potwierdź tożsamość" onclose={action.giveUp}>
  <form method="post" onsubmit={submit}>
    <p>Ta zmiana wymaga ponownego podania hasła i kodu.</p>
    {#if confirmation.failure !== undefined}<FormError message={confirmation.failure} />{/if}
    <Field
      label="Hasło"
      bind:value={password}
      name="password"
      type="password"
      autocomplete="current-password"
    />
    <Field
      label="Kod"
      bind:value={code}
      {...oneTimeCodeField}
      help="Z aplikacji uwierzytelniającej albo kod zapasowy."
    />
    <div class="actions">
      <button>Potwierdź</button>
      <button type="button" class="secondary" onclick={action.giveUp}>Anuluj</button>
    </div>
  </form>
</Dialog>
