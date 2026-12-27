<script lang="ts">
  import type { PageProps } from './$types';

  const { data }: PageProps = $props();
  const { user, household } = $derived(data.session);
</script>

<svelte:head><title>MyFridge</title></svelte:head>

<h1>{household?.name ?? 'Nie masz jeszcze gospodarstwa'}</h1>
<p>Zalogowano jako {user.displayName}</p>
