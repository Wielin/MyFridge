<script lang="ts">
  import { goto, refreshAll } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { Action } from '#lib/action.svelte.ts';
  import {
    createInvitation,
    createResetCode,
    leaveHousehold,
    removeMember,
    revokeInvitation,
    setRole,
    type Member,
  } from '#lib/api.ts';
  import Confirm from '#lib/Confirm.svelte';
  import CopyButton from '#lib/CopyButton.svelte';
  import Field from '#lib/Field.svelte';
  import FormError from '#lib/FormError.svelte';
  import { moment } from '#lib/messages.ts';
  import Qr from '#lib/Qr.svelte';
  import StepUp from '#lib/StepUp.svelte';
  import { tellOtherTabs } from '#lib/tabs.ts';
  import Title from '#lib/Title.svelte';
  import type { PageProps } from './$types';

  /** Asked before a change that is hard to undo. */
  interface Question {
    title: string;
    text: string;
    action: string;
    /** The person it is about, unless it is oneself. */
    who?: string;
    work: () => Promise<void>;
  }

  const { data }: PageProps = $props();
  const { household, members, invitations } = $derived(data);
  const isAdmin = $derived(household.role === 'admin');

  const action = new Action();
  let question = $state<Question>();
  let created = $state<{ id: string; url: string; expiresAt: string }>();
  /** Not after it was withdrawn or used: the link would only mislead. */
  const invitation = $derived(invitations.some(({ id }) => id === created?.id) ? created : undefined);
  let reset = $state<{ name: string; code: string; expiresAt: string }>();

  const invite = (): Promise<void> =>
    action.run(async () => {
      created = await createInvitation(household.id);
      await refreshAll();
    });

  const revoke = (id: string): Promise<void> =>
    action.run(async () => {
      await revokeInvitation(household.id, id);
      await refreshAll();
    });

  const giveResetCode = ({ id, displayName }: Member): Promise<void> =>
    action.run(async () => {
      reset = undefined;
      reset = { name: displayName, ...(await createResetCode(household.id, id)) };
    });

  /** Not during another action, or the answer would be lost without a word. */
  function ask(next: Question): void {
    if (!action.busy) question = next;
  }

  function askAboutRole({ id, displayName, role }: Member): void {
    const promoted = role === 'member';
    ask({
      title: promoted ? 'Nadać rolę administratora?' : 'Odebrać rolę administratora?',
      text: promoted
        ? 'Administrator może zapraszać i usuwać domowników. Ta osoba zostanie wylogowana, a po zalogowaniu włączy drugi składnik.'
        : 'Ta osoba zostanie wylogowana, a otwarte zaproszenia i kody resetu przestaną działać.',
      action: promoted ? 'Nadaj rolę administratora' : 'Odbierz rolę administratora',
      who: displayName,
      work: async () => {
        await setRole(household.id, id, promoted ? 'admin' : 'member');
        await refreshAll();
      },
    });
  }

  function askAboutRemoving({ id, displayName }: Member): void {
    ask({
      title: 'Usunąć z gospodarstwa?',
      text: 'Ta osoba zostanie wylogowana i straci dostęp do danych gospodarstwa. Jej konto zostanie.',
      action: 'Usuń z gospodarstwa',
      who: displayName,
      work: async () => {
        await removeMember(household.id, id);
        await refreshAll();
      },
    });
  }

  function askAboutLeaving(): void {
    ask({
      title: 'Opuścić gospodarstwo?',
      text: 'Stracisz dostęp do jego danych. Wrócić można tylko z nowym zaproszeniem.',
      action: 'Opuść gospodarstwo',
      work: async () => {
        await leaveHousehold(household.id);
        tellOtherTabs();
        await goto(resolve('/(app)'), { refreshAll: true });
      },
    });
  }

  function answerYes({ work }: Question): void {
    question = undefined;
    void action.run(work);
  }
</script>

<Title text="Domownicy" />

<h1>Domownicy</h1>
{#if action.failure !== undefined}<FormError message={action.failure} />{/if}

<ul>
  {#each members as member (member.id)}
    <li>
      <p><strong>{member.displayName}</strong> <span class="help">({member.username})</span></p>
      <p>{member.role === 'admin' ? 'administrator' : 'domownik'}</p>
      {#if isAdmin && member.id !== data.session.user.id}
        <div class="actions">
          <button type="button" class="secondary" onclick={() => askAboutRole(member)}
            >{member.role === 'admin'
              ? 'Odbierz rolę administratora'
              : 'Nadaj rolę administratora'}</button
          >
          <button type="button" class="secondary" onclick={() => giveResetCode(member)}
            >Kod resetu hasła</button
          >
          <button type="button" class="secondary" onclick={() => askAboutRemoving(member)}
            >Usuń z gospodarstwa</button
          >
        </div>
      {/if}
    </li>
  {/each}
</ul>

{#if reset !== undefined}
  <section>
    <Field label={`Kod resetu dla: ${reset.name}`} value={reset.code} readonly />
    <p class="help">
      Ważny do {moment(reset.expiresAt)}, działa raz. Przekaż go tylko tej osobie: wpisze go na ekranie
      logowania pod „Nie pamiętam hasła”. Nie pokażemy go drugi raz.
    </p>
    <CopyButton text={reset.code} label="Kopiuj kod" />
  </section>
{/if}

{#if isAdmin}
  <section>
    <h2>Zaproszenia</h2>
    <div><button type="button" onclick={invite}>Zaproś domownika</button></div>
    {#if invitation !== undefined}
      <p>Pokaż kod osobie, którą zapraszasz, albo wyślij jej link. Działa raz.</p>
      <Qr text={invitation.url} label="Kod QR zaproszenia" />
      <Field label="Link zaproszenia" value={invitation.url} readonly />
      <CopyButton text={invitation.url} label="Kopiuj link" />
    {/if}
    {#if invitations.length === 0}
      <p>Nie ma otwartych zaproszeń.</p>
    {:else}
      <ul>
        {#each invitations as { id, expiresAt } (id)}
          <li class="invitation">
            <span>Ważne do {moment(expiresAt)}</span>
            <button type="button" class="secondary" onclick={() => revoke(id)}>Odwołaj</button>
          </li>
        {/each}
      </ul>
    {/if}
  </section>
{/if}

<div>
  <button type="button" class="secondary" onclick={askAboutLeaving}>Opuść gospodarstwo</button>
</div>

{#if question !== undefined}
  {@const asked = question}
  <Confirm
    title={asked.title}
    action={asked.action}
    onconfirm={() => {
      answerYes(asked);
    }}
    onclose={() => (question = undefined)}
  >
    {#if asked.who !== undefined}<p><strong>{asked.who}</strong></p>{/if}
    <p>{asked.text}</p>
  </Confirm>
{/if}
{#if action.waiting !== undefined}<StepUp {action} />{/if}

<style>
  ul,
  section {
    display: grid;
    gap: 0.75rem;
  }

  li {
    display: grid;
    gap: 0.5rem;
    padding: 1rem;
    background: var(--card);
    border: 1px solid #d5ddd8;
    border-radius: 0.5rem;
  }

  .invitation {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
  }
</style>
