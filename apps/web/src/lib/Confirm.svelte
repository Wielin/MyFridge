<script lang="ts">
  import type { Snippet } from 'svelte';
  import Dialog from '#lib/Dialog.svelte';

  interface Props {
    title: string;
    /** The label of the button that does it. */
    action: string;
    onconfirm: () => void;
    onclose: () => void;
    children: Snippet;
  }

  const { title, action, onconfirm, onclose, children }: Props = $props();
</script>

<Dialog {title} {onclose}>
  <div class="text">{@render children()}</div>
  <!-- The harmless answer comes first, so it is the one with the focus. -->
  <div class="actions">
    <button type="button" class="secondary" onclick={onclose}>Anuluj</button>
    <button type="button" class="danger" onclick={onconfirm}>{action}</button>
  </div>
</Dialog>

<style>
  .text {
    display: grid;
    gap: 0.5rem;
    margin-bottom: 1.25rem;
  }
</style>
