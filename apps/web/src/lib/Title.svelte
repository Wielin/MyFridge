<script lang="ts">
  // A component of its own, because a screen of several steps changes its title inside a block.
  const { text }: { text: string } = $props();
</script>

<svelte:head><title>{text} – MyFridge</title></svelte:head>
