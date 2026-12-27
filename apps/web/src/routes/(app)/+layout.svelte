<script lang="ts">
  import { onMount, type Snippet } from 'svelte';
  import { resolve } from '$app/paths';
  import FormError from '#lib/FormError.svelte';
  import { logOut } from '#lib/logout.ts';
  import { followOtherTabs, startAgain } from '#lib/tabs.ts';

  const { children }: { children: Snippet } = $props();

  let failed = $state(false);
  let busy = false;

  onMount(() => followOtherTabs(startAgain));

  async function leave(): Promise<void> {
    if (busy) return;
    busy = true;
    failed = false;
    try {
      await logOut();
    } catch {
      failed = true;
    } finally {
      busy = false;
    }
  }
</script>

<header>
  <a href={resolve('/(app)')}>MyFridge</a>
  <button type="button" class="secondary" onclick={leave}>Wyloguj się</button>
</header>
<main>
  {#if failed}
    <FormError message="Nie udało się wylogować. Sprawdź połączenie i spróbuj ponownie." />
  {/if}
  {@render children()}
</main>

<style>
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    padding: 0.5rem 1rem;
    background: var(--card);
    border-bottom: 1px solid #d5ddd8;
  }

  a {
    display: inline-flex;
    align-items: center;
    min-height: 3rem;
    font-weight: 700;
    color: var(--accent);
    text-decoration: none;
  }

  main {
    display: grid;
    gap: 1rem;
    max-width: 40rem;
    margin: 0 auto;
    padding: 1.5rem 1rem;
  }
</style>
