<script lang="ts">
  import { refreshAll } from '$app/navigation';
  import { Action } from '#lib/action.svelte.ts';
  import { createHousehold, RequestError } from '#lib/api.ts';
  import Field from '#lib/Field.svelte';
  import { pastedCodeField } from '#lib/fields.ts';
  import FormError from '#lib/FormError.svelte';

  let name = $state('');
  let founderCode = $state('');
  /** Only the server knows whether the account still has the right from its registration (A-5). */
  let needsCode = $state(false);
  const action = new Action();

  async function create(): Promise<void> {
    try {
      await createHousehold(name, needsCode ? founderCode.trim() : undefined);
    } catch (error) {
      if (error instanceof RequestError && error.code === 'founder_code_required') needsCode = true;
      throw error;
    }
    await refreshAll();
  }

  function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    return action.run(create);
  }
</script>

<form method="post" onsubmit={submit}>
  {#if action.failure !== undefined}<FormError message={action.failure} />{/if}
  <Field
    label="Nazwa gospodarstwa"
    bind:value={name}
    name="household"
    autocomplete="off"
    maxlength={100}
  />
  {#if needsCode}
    <Field
      label="Kod założyciela"
      bind:value={founderCode}
      name="founder-code"
      {...pastedCodeField}
      help="Ważny 24 godziny, działa raz."
    />
  {/if}
  <button>Załóż gospodarstwo</button>
</form>
