<script lang="ts">
  import encodeQR from 'qr';

  // Drawn here, in the browser: the text is a secret and goes to no service.
  const { text, label }: { text: string; label: string } = $props();

  /** The quiet zone scanners need around the code. */
  const BORDER = 4;
  const rows = $derived(encodeQR(text, 'raw', { border: BORDER }));
  const path = $derived(
    rows
      .flatMap((row, y) =>
        row.map((dark, x) => (dark ? `M${String(x)} ${String(y)}h1v1h-1z` : '')),
      )
      .join(''),
  );
</script>

<svg
  role="img"
  aria-label={label}
  viewBox={`0 0 ${String(rows.length)} ${String(rows.length)}`}
  shape-rendering="crispEdges"
>
  <rect width="100%" height="100%" fill="#fff" />
  <path d={path} fill="#000" />
</svg>

<style>
  svg {
    display: block;
    width: min(100%, 18rem);
  }
</style>
