<script lang="ts">
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { confirmLogin, logIn, RequestError } from '#lib/api.ts';
  import FormError from '#lib/FormError.svelte';
  import { messageFor } from '#lib/messages.ts';

  let step = $state<'password' | 'code'>('password');
  let username = $state('');
  let password = $state('');
  let code = $state('');
  let failure = $state<string>();
  let busy = false;

  const open = (): Promise<void> => goto(resolve('/(app)'), { replace: true });

  async function givePassword(): Promise<void> {
    const { totpRequired } = await logIn(username.trim(), password);
    password = '';
    if (totpRequired) step = 'code';
    else await open();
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
      failure = 'Logowanie trwało zbyt długo. Zacznij od nowa.';
      return;
    }
    await open();
  }

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (busy) return;
    busy = true;
    // Removed first, so that a screen reader reads the same message again.
    failure = undefined;
    try {
      await (step === 'password' ? givePassword() : giveCode());
    } catch (error) {
      failure = messageFor(error);
    } finally {
      busy = false;
    }
  }

  const focus = (input: HTMLInputElement): void => {
    input.focus();
  };
</script>

<svelte:head>
  <title>{step === 'password' ? 'Logowanie' : 'Kod logowania'} – MyFridge</title>
</svelte:head>

<main>
  <p class="brand">MyFridge</p>
  <!-- method: without it a submit before the script starts would put the password in the address. -->
  <form method="post" onsubmit={submit}>
    {#if step === 'password'}
      <h1>Logowanie</h1>
      {#if failure !== undefined}<FormError message={failure} />{/if}
      <div>
        <label for="username">Login</label>
        <input
          id="username"
          name="username"
          bind:value={username}
          autocomplete="username"
          autocapitalize="none"
          spellcheck="false"
          required
        />
      </div>
      <div>
        <label for="password">Hasło</label>
        <input
          id="password"
          name="password"
          type="password"
          bind:value={password}
          autocomplete="current-password"
          required
        />
      </div>
      <button>Zaloguj się</button>
    {:else}
      <h1>Potwierdź logowanie</h1>
      {#if failure !== undefined}<FormError message={failure} />{/if}
      <div>
        <label for="code">Kod</label>
        <input
          id="code"
          name="code"
          bind:value={code}
          autocomplete="one-time-code"
          autocapitalize="none"
          spellcheck="false"
          aria-describedby="code-help"
          required
          {@attach focus}
        />
        <p id="code-help" class="help">
          Sześć cyfr z aplikacji uwierzytelniającej albo jeden z kodów zapasowych.
        </p>
      </div>
      <button>Potwierdź</button>
    {/if}
  </form>
</main>

<style>
  main {
    display: grid;
    gap: 1.5rem;
    max-width: 24rem;
    margin: 0 auto;
    padding: 3rem 1rem;
  }

  .brand {
    font-size: 1.25rem;
    font-weight: 700;
    color: var(--accent);
  }

  form {
    display: grid;
    gap: 1.25rem;
  }

  label {
    display: block;
    margin-bottom: 0.25rem;
    font-weight: 600;
  }

  .help {
    margin-top: 0.25rem;
    color: var(--quiet);
  }
</style>
