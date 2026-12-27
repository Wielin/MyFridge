<script lang="ts">
  import { resolve } from '$app/paths';
  import Title from '#lib/Title.svelte';
  import type { PageProps } from './$types';

  const { data }: PageProps = $props();
  const { user, totpEnabled } = $derived(data.session);
</script>

<Title text="Konto" />

<h1>Konto</h1>
<p>{user.displayName} <span class="help">({user.username})</span></p>
<ul>
  <li><a class="step" href={resolve('/(app)/account/password')}>Zmień hasło</a></li>
  <li>
    <a class="step" href={resolve('/(app)/account/totp')}
      >{totpEnabled ? 'Przenieś drugi składnik na inny telefon' : 'Włącz drugi składnik'}</a
    >
  </li>
  {#if totpEnabled}
    <li><a class="step" href={resolve('/(app)/account/backup-codes')}>Nowe kody zapasowe</a></li>
  {/if}
  <li><a class="step" href={resolve('/(app)/account/delete')}>Usuń konto</a></li>
</ul>
