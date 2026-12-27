<script lang="ts">
  import type { Snippet } from 'svelte';
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { Action } from '#lib/action.svelte.ts';
  import { logIn, type NewAccount } from '#lib/api.ts';
  import Field from '#lib/Field.svelte';
  import { usernameField } from '#lib/fields.ts';
  import FormError from '#lib/FormError.svelte';
  import NewPassword from '#lib/NewPassword.svelte';
  import { tellOtherTabs } from '#lib/tabs.ts';

  interface Props {
    submitLabel: string;
    register: (account: NewAccount) => Promise<void>;
    /** Fields that come first. */
    children?: Snippet;
  }

  const { submitLabel, register, children }: Props = $props();

  let username = $state('');
  let displayName = $state('');
  let password = $state('');
  const action = new Action();

  async function create(): Promise<void> {
    const login = username.trim();
    await register({ username: login, displayName, password });
    try {
      await logIn(login, password);
      tellOtherTabs();
    } catch {
      // The account exists, so this form must not be sent again.
      await goto(resolve('/(public)/login'), { replace: true });
      return;
    }
    await goto(resolve('/(app)'), { replace: true });
  }

  function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    return action.run(create);
  }
</script>

<form method="post" onsubmit={submit}>
  {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
  {@render children?.()}
  <Field
    label="Login"
    bind:value={username}
    {...usernameField}
    help="Do logowania: od 3 do 32 znaków, litery a–z, cyfry, kropka, myślnik lub podkreślenie."
  />
  <Field
    label="Nazwa wyświetlana"
    bind:value={displayName}
    name="display-name"
    autocomplete="nickname"
    maxlength={100}
    help="Imię lub nick, który zobaczą domownicy."
  />
  <NewPassword label="Hasło" bind:value={password} />
  <button>{submitLabel}</button>
</form>
