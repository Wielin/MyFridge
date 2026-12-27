<script lang="ts">
  import { resolve } from '$app/paths';
  import Title from '#lib/Title.svelte';
</script>

<Title text="Nie ma takiej strony" />

<h1>Nie ma takiej strony</h1>
<p><a href={resolve('/(app)')}>Wróć na początek</a></p>

<style>
  a {
    color: var(--accent);
  }
</style>
