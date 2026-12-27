<script lang="ts">
  import type { HTMLInputAttributes } from 'svelte/elements';

  interface Props extends HTMLInputAttributes {
    label: string;
    help?: string;
    value: string;
  }

  let { label, help, value = $bindable(), ...rest }: Props = $props();
  const id = $props.id();
</script>

<div>
  <label for={id}>{label}</label>
  <input
    {id}
    bind:value
    aria-describedby={help === undefined ? undefined : `${id}-help`}
    required
    {...rest}
  />
  {#if help !== undefined}<p id={`${id}-help`} class="help">{help}</p>{/if}
</div>
