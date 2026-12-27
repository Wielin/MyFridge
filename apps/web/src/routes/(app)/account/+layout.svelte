<script lang="ts">
  import type { Snippet } from 'svelte';
  import { resolve } from '$app/paths';
  import { page } from '$app/state';
  import { needsTotp } from '#lib/guard.ts';
  import type { LayoutData } from './$types';

  const { data, children }: { data: LayoutData; children: Snippet } = $props();
  // Before TOTP is on, an admin has no other screen to go to (A-3).
  const hasWayBack = $derived(page.url.pathname !== '/account' && !needsTotp(data.session));
</script>

{#if hasWayBack}
  <div><a class="step" href={resolve('/(app)/account')}>Wróć do konta</a></div>
{/if}
{@render children()}
