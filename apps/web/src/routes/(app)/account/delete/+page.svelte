<script lang="ts">
  import { Action } from '#lib/action.svelte.ts';
  import { deleteAccount } from '#lib/api.ts';
  import Confirm from '#lib/Confirm.svelte';
  import Field from '#lib/Field.svelte';
  import FormError from '#lib/FormError.svelte';
  import { leaveBrowser } from '#lib/logout.ts';
  import StepUp from '#lib/StepUp.svelte';
  import Title from '#lib/Title.svelte';

  let password = $state('');
  let asking = $state(false);
  const action = new Action();

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    asking = !action.busy;
  }

  function answerYes(): void {
    asking = false;
    void action.run(async () => {
      await deleteAccount(password);
      await leaveBrowser();
    });
  }
</script>

<Title text="Usunięcie konta" />

<h1>Usunięcie konta</h1>
<p>
  Konta nie da się przywrócić. Dane gospodarstwa zostaną, a przy Twoich wpisach pojawi się „usunięty
  użytkownik”.
</p>
<form method="post" onsubmit={submit}>
  {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
  <Field
    label="Hasło"
    bind:value={password}
    name="password"
    type="password"
    autocomplete="current-password"
  />
  <div><button class="danger">Usuń konto</button></div>
</form>

{#if asking}
  <Confirm
    title="Usunąć konto na zawsze?"
    action="Usuń konto"
    onconfirm={answerYes}
    onclose={() => (asking = false)}
  >
    <p>Tej operacji nie można cofnąć.</p>
  </Confirm>
{/if}
{#if action.waiting !== undefined}<StepUp {action} />{/if}
