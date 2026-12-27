<script lang="ts">
  import Field from '#lib/Field.svelte';

  // Shown on request instead of typed twice: with 14 characters on a phone a slip is easy.
  let { label, value = $bindable() }: { label: string; value: string } = $props();
  const id = $props.id();
  let visible = $state(false);
</script>

<div>
  <Field
    {label}
    bind:value
    name="new-password"
    type={visible ? 'text' : 'password'}
    autocomplete="new-password"
    autocapitalize="none"
    spellcheck={false}
    help="Od 14 do 128 znaków. Najłatwiej zapamiętać kilka słów."
  />
  <div class="show">
    <input {id} type="checkbox" bind:checked={visible} />
    <label for={id}>Pokaż hasło</label>
  </div>
</div>

<style>
  .show {
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }

  .show label {
    flex: 1;
    margin: 0;
    padding: 0.75rem 0;
    font-weight: 400;
  }
</style>
