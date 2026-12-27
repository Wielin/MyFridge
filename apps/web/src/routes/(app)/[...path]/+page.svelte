<script lang="ts">
  import { resolve } from '$app/paths';
</script>

<svelte:head><title>Nie ma takiej strony – MyFridge</title></svelte:head>

<h1>Nie ma takiej strony</h1>
<p><a href={resolve('/(app)')}>Wróć na początek</a></p>

<style>
  a {
    color: var(--accent);
  }
</style>
