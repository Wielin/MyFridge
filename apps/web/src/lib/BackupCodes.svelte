<script lang="ts">
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import CopyButton from '#lib/CopyButton.svelte';
  import { focus } from '#lib/focus.ts';
  import Title from '#lib/Title.svelte';

  /** The only moment the codes are seen: the server keeps their hashes (A-3). */
  const { codes }: { codes: string[] } = $props();
</script>

<Title text="Kody zapasowe" />

<h1 tabindex="-1" {@attach focus}>Kody zapasowe</h1>
<p>
  Zapisz je teraz w bezpiecznym miejscu, innym niż telefon. Nie pokażemy ich drugi raz. Każdy kod
  działa raz i zastępuje kod z aplikacji, gdy nie masz telefonu.
</p>
<ul>
  {#each codes as code (code)}<li>{code}</li>{/each}
</ul>
<CopyButton text={codes.join('\n')} label="Kopiuj kody" />
<div>
  <button type="button" onclick={() => goto(resolve('/(app)'), { refreshAll: true })}
    >Mam zapisane kody</button
  >
</div>

<style>
  ul {
    display: grid;
    gap: 0.25rem;
    padding: 1rem;
    font-family: ui-monospace, monospace;
    font-size: 0.95rem;
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 0.5rem;
  }
</style>
