<script lang="ts">
  import { resolve } from '$app/paths';
  import { register } from '#lib/api.ts';
  import Field from '#lib/Field.svelte';
  import { pastedCodeField } from '#lib/fields.ts';
  import NewAccount from '#lib/NewAccount.svelte';
  import Title from '#lib/Title.svelte';

  let founderCode = $state('');
</script>

<Title text="Nowe konto" />

<h1>Nowe konto</h1>
<p>
  Masz zaproszenie od domownika? Nie wypełniaj tego formularza: otwórz jego link albo zeskanuj kod QR.
</p>
<NewAccount
  submitLabel="Załóż konto"
  register={(account) => register(account, founderCode.trim())}
>
  <Field
    label="Kod założyciela"
    bind:value={founderCode}
    name="founder-code"
    {...pastedCodeField}
    help="Od osoby, która prowadzi serwer. Ważny 24 godziny, działa raz."
  />
</NewAccount>
<a class="step" href={resolve('/(public)/login')}>Mam już konto</a>
