<script lang="ts">
  const { message }: { message: string } = $props();
</script>

<p role="alert">{message}</p>

<style>
  p {
    padding: 0.75rem;
    color: var(--error);
    background: var(--error-paper);
    border-left: 4px solid var(--error);
    border-radius: 0.25rem;
  }
</style>
