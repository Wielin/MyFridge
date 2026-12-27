// What an admin does with members, and the step-up before it (PLAN F2.6, SPEC A-4, A-7, A-8, A-9).
import type { Page } from '@playwright/test';
import { addMember, createHousehold, membersOf } from './helpers/accounts.ts';
import {
  changesSentBy,
  expect,
  expectAccessible,
  fillLogin,
  logIn,
  loginHeading,
  logInWithCode,
  replaceClipboard,
  test,
  timeIn,
} from './helpers/app.ts';

const alert = 'alert';
const row = (page: Page, name: string) => page.getByRole('listitem').filter({ hasText: name });
const dialog = (page: Page) => page.getByRole('dialog');
const stepUp = (page: Page) => page.getByRole('dialog', { name: 'Potwierdź tożsamość' });

async function confirmIdentity(page: Page, password: string, code = ''): Promise<void> {
  await stepUp(page).getByLabel('Hasło').fill(password);
  await stepUp(page).getByLabel('Kod').fill(code);
  await stepUp(page).getByRole('button', { name: 'Potwierdź' }).click();
}

/** Clicks an action of a member and agrees to the question. */
async function act(page: Page, name: string, action: string): Promise<void> {
  await row(page, name).getByRole('button', { name: action }).click();
  await dialog(page).getByRole('button', { name: action }).click();
}

test('[F2.6][A-4][A-7] a promotion needs the password and a code', async ({ page, otherPhone }) => {
  test.slow();
  const household = await createHousehold('Dom nad rzeką');
  const { admin, codes } = household;
  const ola = await addMember(household, 'Ola');
  const olaPage = await otherPhone();
  await logIn(olaPage, ola);
  await logInWithCode(page, admin, codes[0]);
  await page.goto('/members');

  const promote = row(page, 'Ola').getByRole('button', { name: 'Nadaj rolę administratora' });
  await promote.click();
  await expect(dialog(page)).toContainText('Ola');
  await expectAccessible(page);
  await page.keyboard.press('Escape');
  await expect(dialog(page)).toHaveCount(0);
  await expect(promote).toBeFocused();

  await act(page, 'Ola', 'Nadaj rolę administratora');
  await expect(stepUp(page)).toBeVisible();
  await expect(stepUp(page).getByLabel('Hasło')).toBeFocused();
  await expectAccessible(page);
  await confirmIdentity(page, 'to nie jest dobre haslo', codes[1]);
  await expect(stepUp(page).getByRole(alert)).toHaveText(/Nieprawidłowe hasło lub kod/);
  await expectAccessible(page);
  await confirmIdentity(page, admin.password, 'AAAA-AAAA-AAAA-AAAA-AAAA-AAAA');
  await expect(stepUp(page).getByRole(alert)).toHaveText(/Nieprawidłowe hasło lub kod/);
  // Giving up changes nothing.
  await page.keyboard.press('Escape');
  await expect(dialog(page)).toHaveCount(0);
  expect(await membersOf(household)).toEqual(['Ala: admin', 'Ola: member']);

  await act(page, 'Ola', 'Nadaj rolę administratora');
  await confirmIdentity(page, admin.password, codes[1]);
  // The role itself; the word is also a part of the buttons.
  await expect(row(page, 'Ola').getByText('administrator', { exact: true })).toBeVisible();
  await expect(promote).toHaveCount(0);
  await expect(dialog(page)).toHaveCount(0);
  expect(await membersOf(household)).toEqual(['Ala: admin', 'Ola: admin']);

  // Other rights: Ola signs in again and has to turn TOTP on first (A-1, A-3).
  await olaPage.reload();
  await expect(loginHeading(olaPage)).toBeVisible();
  await fillLogin(olaPage, ola);
  await expect(olaPage.getByRole('heading', { name: 'Włącz drugi składnik' })).toBeVisible();

  // For some minutes the confirmation is enough for the next action too.
  await act(page, 'Ola', 'Odbierz rolę administratora');
  await expect(row(page, 'Ola').getByText('domownik', { exact: true })).toBeVisible();
  expect(await membersOf(household)).toEqual(['Ala: admin', 'Ola: member']);
});

test('[F2.6][A-8] a removed member is gone from the list and signed out', async ({
  page,
  otherPhone,
}) => {
  const household = await createHousehold('Dom nad rzeką');
  const { admin, codes } = household;
  const ola = await addMember(household, 'Ola');
  await addMember(household, 'Ela');
  const olaPage = await otherPhone();
  await logIn(olaPage, ola);
  await logInWithCode(page, admin, codes[0]);
  await page.goto('/members');
  // Nobody removes themselves here: that is what leaving is for.
  await expect(row(page, 'Ala')).toBeVisible();
  await expect(row(page, 'Ala').getByRole('button')).toHaveCount(0);

  await act(page, 'Ola', 'Usuń z gospodarstwa');
  await confirmIdentity(page, admin.password, codes[1]);
  await expect(row(page, 'Ola')).toHaveCount(0);
  await expect(row(page, 'Ela')).toBeVisible();
  expect(await membersOf(household)).toEqual(['Ala: admin', 'Ela: member']);

  await olaPage.getByRole('link', { name: 'Domownicy' }).click();
  await expect(loginHeading(olaPage)).toBeVisible();
  await expect(olaPage.getByText('Dom nad rzeką')).toHaveCount(0);
});

test('[F2.6][A-9] a member sets a new password with a code from the admin', async ({
  page,
  otherPhone,
}) => {
  test.slow();
  const household = await createHousehold('Dom nad rzeką');
  const { admin, codes } = household;
  const ola = await addMember(household, 'Ola');
  await logInWithCode(page, admin, codes[0]);
  await page.goto('/members');
  await row(page, 'Ola').getByRole('button', { name: 'Kod resetu hasła' }).click();
  const answer = page.waitForResponse(
    (response) => response.url().endsWith('/reset-code') && response.status() === 201,
  );
  await confirmIdentity(page, admin.password, codes[1]);
  const { expiresAt } = (await (await answer).json()) as { expiresAt: string };
  const shown = page.getByLabel('Kod resetu dla: Ola');
  await expect(shown).toBeVisible();
  await expect(page.getByText(/Ważny do/)).toContainText(await timeIn(page, expiresAt));
  await expectAccessible(page);
  const code = await shown.inputValue();
  const copied = await replaceClipboard(page);
  await page.getByRole('button', { name: 'Kopiuj kod' }).click();
  await expect(page.getByRole('status')).toHaveText('Skopiowano.');
  expect(await copied()).toBe(code);

  const olaPage = await otherPhone();
  await olaPage.goto('/login');
  await olaPage.getByRole('link', { name: 'Nie pamiętam hasła' }).click();
  await expect(olaPage.getByRole('heading', { name: 'Nowe hasło' })).toBeVisible();
  await expectAccessible(olaPage);
  const reset = olaPage.getByRole('button', { name: 'Ustaw nowe hasło' });
  const newPassword = 'niebieski tramwaj wraca do zajezdni';
  await olaPage.getByLabel('Login').fill(ola.username);
  await olaPage.getByLabel('Kod resetu').fill('zly-kod');
  await olaPage.getByLabel('Nowe hasło', { exact: true }).fill(newPassword);
  await reset.click();
  await expect(olaPage.getByRole(alert)).toHaveText(/Nieprawidłowy login lub kod/);
  await olaPage.getByLabel('Kod resetu').fill(` ${code} `);
  await olaPage.getByLabel('Nowe hasło', { exact: true }).fill('za krótkie');
  await reset.click();
  await expect(olaPage.getByRole(alert)).toHaveText(/co najmniej 14 znaków/);
  await expectAccessible(olaPage);
  await olaPage.getByLabel('Nowe hasło', { exact: true }).fill(newPassword);
  await reset.click();
  await expect(olaPage.getByRole('status')).toHaveText(/Hasło zostało zmienione/);
  await expectAccessible(olaPage);

  await olaPage.getByRole('link', { name: 'Zaloguj się' }).click();
  await fillLogin(olaPage, ola);
  await expect(olaPage.getByRole(alert)).toHaveText('Nieprawidłowy login lub hasło.');
  await fillLogin(olaPage, { ...ola, password: newPassword });
  await expect(olaPage.getByRole('heading', { name: 'Dom nad rzeką' })).toBeVisible();

  // Shown once (A-9).
  await page.reload();
  await expect(row(page, 'Ola')).toBeVisible();
  await expect(shown).toHaveCount(0);
});

test('[F2.6][A-8] a removal is never agreed to and then dropped', async ({ page }) => {
  const household = await createHousehold('Dom nad rzeką');
  const { admin, codes } = household;
  await addMember(household, 'Ola');
  await logInWithCode(page, admin, codes[0]);
  await page.goto('/members');
  const sent = changesSentBy(page);
  // A slow network: the first action is still on its way.
  let go = (): void => undefined;
  const slow = new Promise<void>((resolve) => {
    go = resolve;
  });
  await page.route('**/reset-code', async (route) => {
    await slow;
    await route.continue();
  });
  await row(page, 'Ola').getByRole('button', { name: 'Kod resetu hasła' }).click();
  await expect.poll(() => sent.length).toBe(1);
  await row(page, 'Ola').getByRole('button', { name: 'Usuń z gospodarstwa' }).click();
  // No question that could be answered in vain.
  await expect(dialog(page)).toHaveCount(0);
  go();
  await expect(stepUp(page)).toBeVisible();
  await page.keyboard.press('Escape');
  await act(page, 'Ola', 'Usuń z gospodarstwa');
  await confirmIdentity(page, admin.password, codes[1]);
  await expect(row(page, 'Ola')).toHaveCount(0);
  expect(await membersOf(household)).toEqual(['Ala: admin']);
});
