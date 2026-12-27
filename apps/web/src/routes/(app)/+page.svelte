<script lang="ts">
  import { resolve } from '$app/paths';
  import NewHousehold from '#lib/NewHousehold.svelte';
  import type { PageProps } from './$types';

  const { data }: PageProps = $props();
  const { user, household } = $derived(data.session);
</script>

<svelte:head><title>MyFridge</title></svelte:head>

<h1>{household?.name ?? 'Nie masz jeszcze gospodarstwa'}</h1>
<p>Zalogowano jako {user.displayName}</p>
{#if household === null}
  <p>Załóż własne albo otwórz link z zaproszeniem od osoby, która już je ma.</p>
  <NewHousehold />
{/if}
<nav aria-label="Główna">
  {#if household !== null}
    <a class="step" href={resolve('/(app)/members')}>Domownicy</a>
  {/if}
  <a class="step" href={resolve('/(app)/account')}>Konto</a>
</nav>

<style>
  nav {
    display: grid;
    justify-items: start;
  }
</style>
