<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    title: string;
    /** Also after the Escape key and the "back" gesture. */
    onclose: () => void;
    children: Snippet;
  }

  const { title, onclose, children }: Props = $props();
  const id = $props.id();

  // Modal: the browser keeps the focus inside and gives it back after `close`.
  const open = (dialog: HTMLDialogElement): (() => void) => {
    dialog.showModal();
    return () => {
      dialog.close();
    };
  };
</script>

<dialog aria-labelledby={id} {onclose} {@attach open}>
  <h2 {id}>{title}</h2>
  {@render children()}
</dialog>

<style>
  dialog {
    width: min(26rem, calc(100vw - 2rem));
    padding: 1.25rem;
    color: inherit;
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 0.75rem;
  }

  dialog::backdrop {
    background: rgb(0 0 0 / 50%);
  }

  h2 {
    margin-bottom: 1rem;
  }
</style>
