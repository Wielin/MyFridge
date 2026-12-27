<script lang="ts">
  import type { Snippet } from 'svelte';

  const { children }: { children: Snippet } = $props();
</script>

<main>
  <p class="brand">MyFridge</p>
  {@render children()}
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
</style>
