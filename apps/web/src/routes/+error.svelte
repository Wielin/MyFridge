<script lang="ts">
  import { page } from '$app/state';
  import Title from '#lib/Title.svelte';
</script>

<Title text="Błąd" />

<main>
  <h1>Nie udało się otworzyć strony</h1>
  <p role="alert">{page.error?.message}</p>
  <button type="button" onclick={() => window.location.reload()}>Spróbuj ponownie</button>
</main>

<style>
  main {
    display: grid;
    gap: 1rem;
    justify-items: start;
    max-width: 30rem;
    margin: 0 auto;
    padding: 2rem 1rem;
  }
</style>
