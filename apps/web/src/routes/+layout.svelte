<script lang="ts">
  import type { Snippet } from 'svelte';
  import '../app.css';

  const { children }: { children: Snippet } = $props();

  let restored = $state(false);

  // The browser may bring a page back from its memory exactly as it was, also after a logout in
  // another tab (ZN7). The old content goes first, so it is not seen while the server is asked.
  function startAgain(event: PageTransitionEvent): void {
    if (!event.persisted) return;
    restored = true;
    window.location.reload();
  }
</script>

<svelte:window onpageshow={startAgain} />

{#if !restored}
  {@render children()}
{/if}
