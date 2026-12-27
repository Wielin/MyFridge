<script lang="ts">
  import { onMount } from 'svelte';
  import { goto, refreshAll } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { page } from '$app/state';
  import { Action } from '#lib/action.svelte.ts';
  import { acceptInvitation, registerInvited } from '#lib/api.ts';
  import FormError from '#lib/FormError.svelte';
  import LoginForm from '#lib/LoginForm.svelte';
  import NewAccount from '#lib/NewAccount.svelte';
  import Title from '#lib/Title.svelte';
  import { followOtherTabs, tellOtherTabs } from '#lib/tabs.ts';
  import type { PageProps } from './$types';

  const { data }: PageProps = $props();

  // After `#`, so the browser sends it to no server (ADR 0009). It stays in the address until it is
  // used, so that a reload does not lose the invitation.
  const token = $derived(page.url.hash.slice(1));
  let hasAccount = $state(false);
  const action = new Action();

  // The token in the address survives a reload; the name on the screen must be the one who joins.
  onMount(() =>
    followOtherTabs(() => {
      window.location.reload();
    }),
  );

  const join = (): Promise<void> =>
    action.run(async () => {
      await acceptInvitation(token);
      tellOtherTabs();
      await goto(resolve('/(app)'), { replace: true });
    });
</script>

{#if token !== '' && data.session === undefined && hasAccount}
  <LoginForm ondone={refreshAll} />
{:else}
  <Title text="Zaproszenie" />
  <h1>Zaproszenie do gospodarstwa</h1>
  {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
  {#if token === ''}
    <FormError message="Zaproszenie jest nieważne: w linku brakuje kodu. Otwórz cały link." />
  {:else if data.session === undefined}
    <p>
      Załóż konto, żeby dołączyć. Zaproszenie jest dla jednej osoby. Przyjmij je tylko od kogoś, kogo
      znasz: wszystko, co dodasz, zobaczą domownicy.
    </p>
    <NewAccount
      submitLabel="Załóż konto i dołącz"
      register={(account) => registerInvited(account, token)}
    />
    <button type="button" class="secondary" onclick={() => (hasAccount = true)}>Mam już konto</button>
  {:else if data.session.household === null}
    <p>Zalogowano jako {data.session.user.displayName}.</p>
    <p>Przyjmij zaproszenie tylko od kogoś, kogo znasz: wszystko, co dodasz, zobaczą domownicy.</p>
    <button type="button" onclick={join}>Dołącz</button>
  {:else}
    <p>
      Należysz już do gospodarstwa „{data.session.household.name}”. Żeby dołączyć do innego, najpierw
      z niego wyjdź, a potem otwórz ten link jeszcze raz.
    </p>
    <a class="step" href={resolve('/(app)')}>Wróć na początek</a>
  {/if}
{/if}
