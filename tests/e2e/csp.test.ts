// The Content Security Policy at work in the browser (PLAN F2.6, SPEC B-4, K15). The header itself
// is checked in tests/infra/runtime.docker.test.ts; that ordinary use causes no violation, in
// every E2E test (tests/e2e/helpers/app.ts).
import { addMember, createHousehold } from './helpers/accounts.ts';
import { expect, loginHeading, logInWithCode, test } from './helpers/app.ts';

test('[F2.6][B-4][B-8] injected scripts, handlers and foreign connections are blocked', async ({
  page,
  cspViolations,
}) => {
  await page.goto('/login');
  await expect(loginHeading(page)).toBeVisible();
  expect(cspViolations).toEqual([]);

  const ran = await page.evaluate(async () => {
    const target = window as unknown as { injected?: string };
    const script = document.createElement('script');
    script.textContent = 'window.injected = "script"';
    document.body.append(script);
    const holder = document.createElement('div');
    holder.innerHTML = '<img src="/none.png" onerror="window.injected = \'handler\'">';
    document.body.append(holder);
    await new Promise((resolve) => {
      holder.querySelector('img')?.addEventListener('error', resolve);
    });
    const connected = await fetch('https://foreign.example/').then(
      () => true,
      () => false,
    );
    return { injected: target.injected ?? null, connected };
  });
  expect(ran).toEqual({ injected: null, connected: false });
  // Blocked by the policy, not by chance.
  await expect
    .poll(() => cspViolations.map((violation) => violation.split(' ')[0]).sort())
    .toEqual(['connect-src', 'script-src-attr', 'script-src-elem']);
  cspViolations.length = 0;
});

test('[F2.6][B-4][K15] names with markup are shown as text', async ({ page }) => {
  const markup = '<img src=x onerror=alert(1)>';
  // With TOTP on: an admin without it sees no data at all (A-3).
  const household = await createHousehold(`Dom ${markup}`, `Ala ${markup}`);
  await addMember(household, `Ola ${markup}`);
  const dialogs: string[] = [];
  page.on('dialog', (dialog) => {
    dialogs.push(dialog.message());
    void dialog.dismiss();
  });
  await logInWithCode(page, household.admin, household.codes[0]);
  await expect(page.getByText(`Ala ${markup}`)).toBeVisible();
  await expect(page.getByText(`Dom ${markup}`)).toBeVisible();
  await page.getByRole('link', { name: 'Domownicy' }).click();
  // Also in the question before a change, which repeats the name.
  const row = page.getByRole('listitem').filter({ hasText: `Ola ${markup}` });
  await row.getByRole('button', { name: 'Usuń z gospodarstwa' }).click();
  await expect(page.getByRole('dialog').getByText(`Ola ${markup}`)).toBeVisible();
  await expect(page.locator('img[src="x"]')).toHaveCount(0);
  expect(dialogs).toEqual([]);
});
