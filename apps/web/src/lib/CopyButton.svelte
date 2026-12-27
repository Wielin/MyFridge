<script lang="ts">
  const { text, label }: { text: string; label: string } = $props();

  let result = $state('');

  async function copy(): Promise<void> {
    // Emptied first, so that a screen reader reads the same result again.
    result = '';
    try {
      await navigator.clipboard.writeText(text);
      result = 'Skopiowano.';
    } catch {
      result = 'Nie udało się skopiować. Zaznacz tekst i skopiuj go ręcznie.';
    }
  }
</script>

<div>
  <button type="button" class="secondary" onclick={copy}>{label}</button>
  <span role="status">{result}</span>
</div>

<style>
  div {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.75rem;
  }
</style>
