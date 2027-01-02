// The own account: password, second factor, backup codes, deleting it
// (PLAN F2.6, SPEC A-1, A-3, A-4, A-7, A-11).
import type { Page } from '@playwright/test';
import {
  addMember,
  createAccount,
  createHousehold,
  enableTotp,
  membersOf,
  phoneWith,
  signIn,
  type Account,
} from './helpers/accounts.ts';
import {
  changesSentBy,
  expect,
  expectAccessible,
  fillLogin,
  logIn,
  loginHeading,
  logInWithCode,
  logoutButton,
  readQr,
  test,
  confirmIdentity,
  stepUp,
} from './helpers/app.ts';

const alert = 'alert';
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
const heading = (page: Page, name: string) =>
  page.getByRole('heading', { level: 1, name, exact: true });

/** `title`: only then is it the new screen that a test looks at. */
async function openAccount(page: Page, link: string, title: string): Promise<void> {
  await page.goto('/');
  await page.getByRole('link', { name: 'Konto', exact: true }).click();
  await expect(heading(page, 'Konto')).toBeVisible();
  await expectAccessible(page);
  await page.getByRole('link', { name: link }).click();
  await expect(heading(page, title)).toBeVisible();
}

/**
 * The answer to a login from a phone nobody has used yet. Not from the address the tests prepare
 * their data from: after five failures the API would refuse that one (A-2).
 */
async function loginStatus(phone: Page, { username, password }: Account): Promise<number> {
  await phone.goto('/login');
  return phone.evaluate(
    async (body) => {
      const response = await fetch('/api/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      return response.status;
    },
    { username, password },
  );
}

test('[F2.6][A-1] a new password signs the other devices out, not this one', async ({
  page,
  otherPhone,
}) => {
  const account = await createAccount('Ala z Lasu');
  const other = await otherPhone();
  await logIn(other, account);
  await logIn(page, account);
  await openAccount(page, 'Zmień hasło', 'Zmiana hasła');
  const current = page.getByLabel('Obecne hasło');
  const next = page.getByLabel('Nowe hasło', { exact: true });
  const change = button(page, 'Zmień hasło');
  const newPassword = 'niebieski tramwaj wraca do zajezdni';
  await expect(current).toHaveAttribute('autocomplete', 'current-password');
  await expect(next).toHaveAttribute('autocomplete', 'new-password');
  // Tells a password manager whose password it is.
  await expect(page.locator('form input[autocomplete="username"]')).toHaveValue(account.username);
  await expectAccessible(page);

  await current.fill('to nie jest dobre haslo');
  await next.fill(newPassword);
  await change.click();
  await expect(page.getByRole(alert)).toHaveText('Nieprawidłowe hasło.');
  await current.fill(account.password);
  await next.fill('za krótkie');
  await change.click();
  await expect(page.getByRole(alert)).toHaveText(/co najmniej 14 znaków/);
  expect(await loginStatus(await otherPhone(), account)).toBe(200);

  await next.fill(newPassword);
  await change.click();
  await expect(page.getByRole('status')).toHaveText(/Hasło zostało zmienione/);
  await expect(next).toHaveValue('');
  await expectAccessible(page);
  await page.goto('/');
  await expect(page.getByText('Ala z Lasu')).toBeVisible();
  await other.reload();
  await expect(loginHeading(other)).toBeVisible();
  expect(await loginStatus(await otherPhone(), account)).toBe(401);
  expect(await loginStatus(await otherPhone(), { ...account, password: newPassword })).toBe(200);
});

test('[F10.1][A-4] with TOTP on, a new password needs a code too', async ({ page, otherPhone }) => {
  const account = await createAccount('Ala z Lasu');
  const { backupCodes } = await enableTotp(await signIn(account), account);
  await logInWithCode(page, account, backupCodes[0]);
  await openAccount(page, 'Zmień hasło', 'Zmiana hasła');
  const newPassword = 'niebieski tramwaj wraca do zajezdni';
  await page.getByLabel('Obecne hasło').fill(account.password);
  await page.getByLabel('Nowe hasło', { exact: true }).fill(newPassword);
  await button(page, 'Zmień hasło').click();
  await expect(stepUp(page)).toBeVisible();
  await expectAccessible(page);
  await page.keyboard.press('Escape');
  await expect(stepUp(page)).toHaveCount(0);
  expect(await loginStatus(await otherPhone(), account), 'giving up changes nothing').toBe(200);

  // What was typed is still there.
  await button(page, 'Zmień hasło').click();
  await confirmIdentity(page, account.password, backupCodes[1]);
  await expect(page.getByRole('status')).toHaveText(/Hasło zostało zmienione/);
  await expect(stepUp(page)).toHaveCount(0);
  expect(await loginStatus(await otherPhone(), account)).toBe(401);
  expect(await loginStatus(await otherPhone(), { ...account, password: newPassword })).toBe(200);
});

test('[F2.6][A-3] a member can turn TOTP on of their own will', async ({ page }) => {
  const household = await createHousehold('Dom nad rzeką');
  const ola = await addMember(household, 'Ola');
  await logIn(page, ola);
  await openAccount(page, 'Włącz drugi składnik', 'Włącz drugi składnik');
  await page.getByLabel('Hasło', { exact: true }).fill(ola.password);
  await button(page, 'Dalej').click();
  const uri = new URL(
    await readQr(page.getByRole('img', { name: 'Kod QR dla aplikacji uwierzytelniającej' })),
  );
  const phone = phoneWith(uri.searchParams.get('secret') ?? '');
  await page.getByLabel('Kod', { exact: true }).fill(phone.code());
  await button(page, 'Włącz').click();
  await expect(heading(page, 'Kody zapasowe')).toBeVisible();
  await button(page, 'Mam zapisane kody').click();
  await logoutButton(page).click();
  // Until then the session lives, and the login screen would lead back into the application.
  await expect(loginHeading(page)).toBeVisible();
  await logInWithCode(page, ola, phone.code(1));
  await expect(heading(page, 'Dom nad rzeką')).toBeVisible();
});

test('[F2.6][A-3][A-4] moving TOTP to another phone needs a step-up and ends the old one', async ({
  page,
}) => {
  const account = await createAccount('Ala z Lasu');
  const { phone: old, backupCodes } = await enableTotp(await signIn(account), account);
  await logInWithCode(page, account, backupCodes[0]);
  await openAccount(page, 'Przenieś drugi składnik na inny telefon', 'Przenieś drugi składnik');
  await expectAccessible(page);
  await button(page, 'Dalej').click();
  await expect(page.getByRole('dialog', { name: 'Potwierdź tożsamość' })).toBeVisible();
  await expect(page.getByRole('img')).toHaveCount(0);
  await confirmIdentity(page, account.password, backupCodes[1]);
  const uri = new URL(
    await readQr(page.getByRole('img', { name: 'Kod QR dla aplikacji uwierzytelniającej' })),
  );
  const phone = phoneWith(uri.searchParams.get('secret') ?? '');
  expect(phone.secret).not.toBe(old.secret);
  await page.getByLabel('Kod', { exact: true }).fill(phone.code());
  await button(page, 'Włącz').click();
  await expect(heading(page, 'Kody zapasowe')).toBeVisible();
  const codes = await page.getByRole('listitem').allTextContents();
  await button(page, 'Mam zapisane kody').click();
  await logoutButton(page).click();

  await expect(loginHeading(page)).toBeVisible();
  await fillLogin(page, account);
  for (const useless of [old.code(1), backupCodes[2] ?? '']) {
    await page.getByLabel('Kod').fill(useless);
    await button(page, 'Potwierdź').click();
    await expect(page.getByRole(alert)).toHaveText(/Nieprawidłowy kod/);
    await expect(page.getByLabel('Kod')).toHaveValue('');
  }
  await page.getByLabel('Kod').fill(codes[0]?.trim() ?? '');
  await button(page, 'Potwierdź').click();
  await expect(page.getByText('Ala z Lasu')).toBeVisible();
});

test('[F2.6][A-3][A-4] new backup codes replace the old ones after a step-up', async ({ page }) => {
  const account = await createAccount('Ala z Lasu');
  const { backupCodes } = await enableTotp(await signIn(account), account);
  await logInWithCode(page, account, backupCodes[0]);
  await openAccount(page, 'Nowe kody zapasowe', 'Nowe kody zapasowe');
  await expect(page.getByText('Pozostałe urządzenia zostaną wylogowane.')).toBeVisible();
  await expectAccessible(page);
  await button(page, 'Utwórz nowe kody').click();
  await page.getByRole('dialog').getByRole('button', { name: 'Anuluj' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(heading(page, 'Nowe kody zapasowe')).toBeVisible();
  await button(page, 'Utwórz nowe kody').click();
  await confirmIdentity(page, account.password, backupCodes[1]);
  await expect(heading(page, 'Kody zapasowe')).toBeVisible();
  const codes = (await page.getByRole('listitem').allTextContents()).map((code) => code.trim());
  expect(new Set(codes).size).toBe(10);
  expect(codes.filter((code) => backupCodes.includes(code))).toEqual([]);
  await expectAccessible(page);
  await button(page, 'Mam zapisane kody').click();
  await expect(page.getByText(codes[0] ?? '')).toHaveCount(0);

  const client = await signIn(account);
  expect((await client.send('POST', '/login/totp', { code: backupCodes[2] })).status).toBe(401);
  expect((await client.send('POST', '/login/totp', { code: codes[0] })).status).toBe(200);
});

test('[F2.6][A-11] deleting the account needs the password and a clear yes', async ({
  page,
  context,
  otherPhone,
}) => {
  const household = await createHousehold('Dom nad rzeką');
  const ola = await addMember(household, 'Ola');
  await logIn(page, ola);
  await openAccount(page, 'Usuń konto', 'Usunięcie konta');
  const password = page.getByLabel('Hasło', { exact: true });
  const question = page.getByRole('dialog');
  const sent = changesSentBy(page);
  await expectAccessible(page);
  await password.fill('to nie jest dobre haslo');
  await button(page, 'Usuń konto').click();
  await expect(question).toBeVisible();
  await expectAccessible(page);
  await question.getByRole('button', { name: 'Usuń konto' }).click();
  await expect(page.getByRole(alert)).toHaveText('Nieprawidłowe hasło.');
  await password.fill(ola.password);
  await button(page, 'Usuń konto').click();
  await question.getByRole('button', { name: 'Anuluj' }).click();
  await expect(question).toHaveCount(0);
  expect(sent).toEqual(['DELETE /api/account']);
  expect(await membersOf(household)).toEqual(['Ala: admin', 'Ola: member']);

  await page.evaluate(() => {
    localStorage.setItem('left-over', 'Ola');
  });
  await button(page, 'Usuń konto').click();
  await question.getByRole('button', { name: 'Usuń konto' }).click();
  await expect(loginHeading(page)).toBeVisible();
  // The browser is cleaned as after a logout (ZN7).
  expect(await page.evaluate(() => localStorage.length)).toBe(0);
  expect(await context.cookies()).toEqual([]);
  expect(await membersOf(household)).toEqual(['Ala: admin']);
  expect(await loginStatus(await otherPhone(), ola)).toBe(401);
});

test('[F2.6][A-4][A-7][A-11] the only admin confirms the identity and still cannot go', async ({
  page,
}) => {
  const household = await createHousehold('Dom nad rzeką');
  const { admin, codes } = household;
  await logInWithCode(page, admin, codes[0]);
  await openAccount(page, 'Usuń konto', 'Usunięcie konta');
  await page.getByLabel('Hasło', { exact: true }).fill(admin.password);
  await button(page, 'Usuń konto').click();
  await page.getByRole('dialog').getByRole('button', { name: 'Usuń konto' }).click();
  await confirmIdentity(page, admin.password, codes[1]);
  await expect(page.getByRole(alert)).toHaveText(/jedyny administrator/);
  await expect(logoutButton(page)).toBeVisible();
  expect(await membersOf(household)).toEqual(['Ala: admin']);
});

test('[F2.6][A-4][A-7][A-11] an admin who is not the only one can leave and delete the account', async ({
  page,
  otherPhone,
}) => {
  const household = await createHousehold('Dom nad rzeką');
  const { id, admin, client, codes } = household;
  const ola = await addMember(household, 'Ola');
  const { members } = (await (await client.send('GET', `/households/${id}/members`)).json()) as {
    members: { id: string; username: string }[];
  };
  const olaId = members.find(({ username }) => username === ola.username)?.id ?? '';
  await client.post('/step-up', { password: admin.password, code: codes[0] });
  await client.post(`/households/${id}/members/${olaId}/promote`, {});

  await logInWithCode(page, admin, codes[1]);
  await page.goto('/members');
  await button(page, 'Opuść gospodarstwo').click();
  await page.getByRole('dialog').getByRole('button', { name: 'Opuść gospodarstwo' }).click();
  await expect(heading(page, 'Nie masz jeszcze gospodarstwa')).toBeVisible();

  await openAccount(page, 'Usuń konto', 'Usunięcie konta');
  await page.getByLabel('Hasło', { exact: true }).fill(admin.password);
  await button(page, 'Usuń konto').click();
  await page.getByRole('dialog').getByRole('button', { name: 'Usuń konto' }).click();
  await confirmIdentity(page, admin.password, codes[2]);
  await expect(loginHeading(page)).toBeVisible();
  expect(await loginStatus(await otherPhone(), admin)).toBe(401);
});
