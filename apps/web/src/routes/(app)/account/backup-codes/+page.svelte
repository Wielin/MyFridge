<script lang="ts">
  import { Action } from '#lib/action.svelte.ts';
  import { renewBackupCodes } from '#lib/api.ts';
  import BackupCodes from '#lib/BackupCodes.svelte';
  import FormError from '#lib/FormError.svelte';
  import StepUp from '#lib/StepUp.svelte';
  import Title from '#lib/Title.svelte';

  let codes = $state<string[]>();
  const action = new Action();

  const renew = (): Promise<void> =>
    action.run(async () => {
      codes = await renewBackupCodes();
    });
</script>

{#if codes !== undefined}
  <BackupCodes {codes} />
{:else}
  <Title text="Nowe kody zapasowe" />
  <h1>Nowe kody zapasowe</h1>
  {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
  <p>
    Zastąpią wszystkie dotychczasowe, także te jeszcze nieużyte. Pozostałe urządzenia zostaną
    wylogowane.
  </p>
  <div><button type="button" onclick={renew}>Utwórz nowe kody</button></div>
{/if}
{#if action.waiting !== undefined}<StepUp {action} />{/if}
