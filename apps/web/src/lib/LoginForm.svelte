<script lang="ts">
  import { Action } from '#lib/action.svelte.ts';
  import { confirmLogin, logIn, RequestError } from '#lib/api.ts';
  import Field from '#lib/Field.svelte';
  import { oneTimeCodeField, usernameField } from '#lib/fields.ts';
  import { focus } from '#lib/focus.ts';
  import FormError from '#lib/FormError.svelte';
  import { tellOtherTabs } from '#lib/tabs.ts';
  import Title from '#lib/Title.svelte';

  const { ondone }: { ondone: () => Promise<void> } = $props();

  let step = $state<'password' | 'code'>('password');
  let username = $state('');
  let password = $state('');
  let code = $state('');
  let expired = $state(false);
  const action = new Action();

  async function givePassword(): Promise<void> {
    const { totpRequired } = await logIn(username.trim(), password);
    // Also before the code: the session this browser had is over.
    tellOtherTabs();
    password = '';
    if (totpRequired) step = 'code';
    else await ondone();
  }

  async function giveCode(): Promise<void> {
    try {
      // Apps show codes as "123 456".
      await confirmLogin(code.replace(/\s/g, ''));
    } catch (error) {
      code = '';
      // The login waits for its code only for some minutes.
      if (!(error instanceof RequestError && error.code === 'unauthorized')) throw error;
      step = 'password';
      expired = true;
      return;
    }
    tellOtherTabs();
    await ondone();
  }

  function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    expired = false;
    return action.run(step === 'password' ? givePassword : giveCode);
  }
</script>

<Title text={step === 'password' ? 'Logowanie' : 'Kod logowania'} />

<!-- method: without it a submit before the script starts would put the password in the address. -->
<form method="post" onsubmit={submit}>
  <h1>{step === 'password' ? 'Logowanie' : 'Potwierdź logowanie'}</h1>
  {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
  {#if expired}<FormError message="Logowanie trwało zbyt długo. Zacznij od nowa." />{/if}
  {#if step === 'password'}
    <Field label="Login" bind:value={username} {...usernameField} />
    <Field
      label="Hasło"
      bind:value={password}
      name="password"
      type="password"
      autocomplete="current-password"
    />
    <button>Zaloguj się</button>
  {:else}
    <Field
      label="Kod"
      bind:value={code}
      {...oneTimeCodeField}
      help="Sześć cyfr z aplikacji uwierzytelniającej albo jeden z kodów zapasowych."
      {@attach focus}
    />
    <button>Potwierdź</button>
  {/if}
</form>
