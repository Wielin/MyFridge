<script lang="ts">
  import { Action } from '#lib/action.svelte.ts';
  import { confirmTotp, replaceTotp, setUpTotp, type TotpSetup } from '#lib/api.ts';
  import BackupCodes from '#lib/BackupCodes.svelte';
  import Field from '#lib/Field.svelte';
  import { oneTimeCodeField } from '#lib/fields.ts';
  import { focus } from '#lib/focus.ts';
  import FormError from '#lib/FormError.svelte';
  import { needsTotp } from '#lib/guard.ts';
  import Qr from '#lib/Qr.svelte';
  import StepUp from '#lib/StepUp.svelte';
  import Title from '#lib/Title.svelte';
  import type { PageProps } from './$types';

  const { data }: PageProps = $props();
  const replacing = $derived(data.session.totpEnabled);

  let password = $state('');
  let code = $state('');
  let setup = $state<TotpSetup>();
  let backupCodes = $state<string[]>();
  const action = new Action();

  function start(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    return action.run(async () => {
      setup = await (replacing ? replaceTotp() : setUpTotp(password));
      password = '';
    });
  }

  function confirm(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    return action.run(async () => {
      backupCodes = await confirmTotp(code.replace(/\s/g, ''));
    });
  }
</script>

{#if backupCodes !== undefined}
  <BackupCodes codes={backupCodes} />
{:else}
  <Title text="Drugi składnik" />
  {#if setup === undefined}
    <h1>{replacing ? 'Przenieś drugi składnik' : 'Włącz drugi składnik'}</h1>
    {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
    {#if needsTotp(data.session)}
      <p>Administrator gospodarstwa musi go włączyć, zanim zacznie korzystać z aplikacji.</p>
    {/if}
    <p>
      {#if replacing}
        Stary telefon działa, dopóki nie potwierdzisz nowego. Potem przestaną działać także dotychczasowe
        kody zapasowe.
      {:else}
        Przy logowaniu oprócz hasła podasz kod z aplikacji uwierzytelniającej w telefonie, np. Aegis,
        Google Authenticator lub Hasła na iPhonie.
      {/if}
    </p>
    <form method="post" onsubmit={start}>
      {#if !replacing}
        <Field
          label="Hasło"
          bind:value={password}
          name="password"
          type="password"
          autocomplete="current-password"
        />
      {/if}
      <div><button>Dalej</button></div>
    </form>
  {:else}
    <h1 tabindex="-1" {@attach focus}>Dodaj konto w aplikacji</h1>
    {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
    <p>Zeskanuj kod w aplikacji uwierzytelniającej.</p>
    <Qr text={setup.uri} label="Kod QR dla aplikacji uwierzytelniającej" />
    <p>
      Aplikacja jest na tym samym telefonie?
      <!-- eslint-disable-next-line svelte/no-navigation-without-resolve -- otpauth:, not a page -->
      <a href={setup.uri}>Otwórz w aplikacji</a> albo wpisz klucz ręcznie.
    </p>
    <Field
      label="Klucz do wpisania ręcznie"
      value={(setup.secret.match(/.{1,4}/g) ?? []).join(' ')}
      readonly
    />
    <form method="post" onsubmit={confirm}>
      <Field
        label="Kod"
        bind:value={code}
        {...oneTimeCodeField}
        help="Sześć cyfr, które aplikacja teraz pokazuje."
      />
      <div><button>Włącz</button></div>
    </form>
  {/if}
{/if}
{#if action.waiting !== undefined}<StepUp {action} />{/if}
