<script lang="ts">
  import { resolve } from '$app/paths';
  import { Action } from '#lib/action.svelte.ts';
  import { resetPassword } from '#lib/api.ts';
  import Field from '#lib/Field.svelte';
  import { pastedCodeField, usernameField } from '#lib/fields.ts';
  import FormError from '#lib/FormError.svelte';
  import NewPassword from '#lib/NewPassword.svelte';
  import Title from '#lib/Title.svelte';

  let username = $state('');
  let code = $state('');
  let password = $state('');
  let done = $state(false);
  const action = new Action();

  function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    return action.run(async () => {
      await resetPassword(username.trim(), code.trim(), password);
      done = true;
    });
  }
</script>

<Title text="Nowe hasło" />

<h1>Nowe hasło</h1>
<p role="status">
  {#if done}Hasło zostało zmienione, a wszystkie urządzenia wylogowane.{/if}
</p>
{#if !done}
  <form method="post" onsubmit={submit}>
    {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
    <Field label="Login" bind:value={username} {...usernameField} />
    <Field
      label="Kod resetu"
      bind:value={code}
      name="reset-code"
      {...pastedCodeField}
      help="Od administratora gospodarstwa. Ważny 15 minut, działa raz."
    />
    <NewPassword label="Nowe hasło" bind:value={password} />
    <button>Ustaw nowe hasło</button>
  </form>
{/if}
<a class="step" href={resolve('/(public)/login')}>{done ? 'Zaloguj się' : 'Wróć do logowania'}</a>
