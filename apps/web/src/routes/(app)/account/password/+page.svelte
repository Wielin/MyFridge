<script lang="ts">
  import { Action } from '#lib/action.svelte.ts';
  import { changePassword } from '#lib/api.ts';
  import Field from '#lib/Field.svelte';
  import FormError from '#lib/FormError.svelte';
  import NewPassword from '#lib/NewPassword.svelte';
  import StepUp from '#lib/StepUp.svelte';
  import Title from '#lib/Title.svelte';
  import type { PageProps } from './$types';

  const { data }: PageProps = $props();

  let current = $state('');
  let password = $state('');
  let done = $state(false);
  const action = new Action();

  function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    done = false;
    return action.run(async () => {
      await changePassword(current, password);
      current = '';
      password = '';
      done = true;
    });
  }
</script>

<Title text="Zmiana hasła" />

<h1>Zmiana hasła</h1>
<p role="status">
  {#if done}Hasło zostało zmienione. Pozostałe urządzenia zostały wylogowane.{/if}
</p>
<form method="post" onsubmit={submit}>
  {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
  <!-- For password managers: whose password this is. -->
  <input value={data.session.user.username} autocomplete="username" readonly hidden />
  <Field
    label="Obecne hasło"
    bind:value={current}
    name="password"
    type="password"
    autocomplete="current-password"
  />
  <NewPassword label="Nowe hasło" bind:value={password} />
  <div><button>Zmień hasło</button></div>
</form>
{#if action.waiting !== undefined}<StepUp {action} />{/if}
