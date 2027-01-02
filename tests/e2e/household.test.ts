// From a founder code to a household of two people, invitations, joining and leaving
// (PLAN F2.6, SPEC A-1, A-3, A-5, A-6, A-7, D20-D23, N-2).
import {
  addMember,
  ApiClient,
  createAccount,
  createHousehold,
  founderCode,
  invite,
  membersOf,
  newPerson,
  phoneWith,
  signIn,
  type Account,
} from './helpers/accounts.ts';
import {
  changesSentBy,
  confirmIdentity,
  expect,
  expectAccessible,
  fillLogin,
  logIn,
  loginHeading,
  logInWithCode,
  logoutButton,
  readQr,
  replaceClipboard,
  stepUp,
  test,
} from './helpers/app.ts';
import { appOrigin } from './helpers/stack.ts';
import type { Page } from '@playwright/test';

const alert = 'alert';
const heading = (page: Page, name: string) =>
  page.getByRole('heading', { level: 1, name, exact: true });
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });

async function fillNewAccount(page: Page, person: Account): Promise<void> {
  await page.getByLabel('Login').fill(person.username);
  await page.getByLabel('Nazwa wyświetlana').fill(person.displayName);
  await page.getByLabel('Hasło', { exact: true }).fill(person.password);
}

test('[F2.6][A-1][A-3][A-5][A-6] from a founder code to a household of two people', async ({
  page,
  otherPhone,
}) => {
  test.slow();
  const ala = newPerson('Ala');
  await page.goto('/login');
  await page.getByRole('link', { name: 'Mam kod założyciela' }).click();
  await expect(heading(page, 'Nowe konto')).toBeVisible();
  await expectAccessible(page);
  await page.getByLabel('Kod założyciela').fill(` ${founderCode()} `);
  await fillNewAccount(page, ala);
  await button(page, 'Załóż konto').click();

  // Signed in at once, and the code is not needed a second time (A-5).
  await expect(heading(page, 'Nie masz jeszcze gospodarstwa')).toBeVisible();
  await expect(page.getByLabel('Kod założyciela')).toHaveCount(0);
  await expectAccessible(page);
  await page.getByLabel('Nazwa gospodarstwa').fill('Dom nad rzeką');
  await button(page, 'Załóż gospodarstwo').click();

  // An admin sees nothing else before TOTP is on (A-3).
  await expect(heading(page, 'Włącz drugi składnik')).toBeVisible();
  await expectAccessible(page);
  for (const path of ['/', '/members', '/account']) {
    await page.goto(path);
    await expect(heading(page, 'Włącz drugi składnik'), path).toBeVisible();
  }
  await page.getByLabel('Hasło', { exact: true }).fill('to nie jest dobre haslo');
  await button(page, 'Dalej').click();
  await expect(page.getByRole(alert)).toHaveText('Nieprawidłowe hasło.');
  await page.getByLabel('Hasło', { exact: true }).fill(ala.password);
  await button(page, 'Dalej').click();

  const picture = page.getByRole('img', { name: 'Kod QR dla aplikacji uwierzytelniającej' });
  await expect(picture).toBeVisible();
  await expectAccessible(page);
  const uri = new URL(await readQr(picture));
  expect(uri.protocol).toBe('otpauth:');
  expect(uri.searchParams.get('issuer')).toBe('MyFridge');
  expect(decodeURIComponent(uri.pathname)).toContain(ala.username);
  const secret = uri.searchParams.get('secret') ?? '';
  // For whoever cannot scan: the same secret as text (N-2).
  const typed = await page.getByLabel('Klucz do wpisania ręcznie').inputValue();
  expect(typed.replace(/\s/g, '')).toBe(secret);
  // And for whoever has the app on this very phone and cannot scan its own screen.
  await expect(page.getByRole('link', { name: 'Otwórz w aplikacji' })).toHaveAttribute(
    'href',
    uri.href,
  );

  const phone = phoneWith(secret);
  await page.getByLabel('Kod', { exact: true }).fill(phone.wrong());
  await button(page, 'Włącz').click();
  await expect(page.getByRole(alert)).toHaveText(/Nieprawidłowy kod/);
  const code = phone.code();
  await page.getByLabel('Kod', { exact: true }).fill(`${code.slice(0, 3)} ${code.slice(3)}`);
  await button(page, 'Włącz').click();

  await expect(heading(page, 'Kody zapasowe')).toBeVisible();
  const codes = await page.getByRole('listitem').allTextContents();
  expect(new Set(codes).size).toBe(10);
  await expectAccessible(page);
  const copied = await replaceClipboard(page);
  await button(page, 'Kopiuj kody').click();
  await expect(page.getByRole('status')).toHaveText('Skopiowano.');
  expect((await copied()).split('\n')).toEqual(codes);
  await button(page, 'Mam zapisane kody').click();

  await expect(heading(page, 'Dom nad rzeką')).toBeVisible();
  await expectAccessible(page);
  // Shown once: "back" does not bring them again (A-3).
  await page.goBack();
  await expect(heading(page, 'Przenieś drugi składnik')).toBeVisible();
  await expect(page.getByText(codes[0] ?? '')).toHaveCount(0);

  await page.goto('/');
  await page.getByRole('link', { name: 'Domownicy' }).click();
  await expect(heading(page, 'Domownicy')).toBeVisible();
  await button(page, 'Zaproś domownika').click();
  // Whoever comes in stays, so the admin confirms who they are (A-4).
  await expect(stepUp(page)).toBeVisible();
  await expect(page.getByLabel('Link zaproszenia')).toHaveCount(0);
  await confirmIdentity(page, ala.password, codes[1]);
  const qr = page.getByRole('img', { name: 'Kod QR zaproszenia' });
  await expect(qr).toBeVisible();
  await expectAccessible(page);
  const link = await readQr(qr);
  expect(link).toMatch(new RegExp(`^${appOrigin}/invitation#[\\w-]{43}$`));
  expect(await page.getByLabel('Link zaproszenia').inputValue()).toBe(link);

  // The other person scans the code with their own phone.
  const ola = newPerson('Ola');
  const olaPage = await otherPhone();
  await olaPage.goto(link);
  await expect(heading(olaPage, 'Zaproszenie do gospodarstwa')).toBeVisible();
  await expectAccessible(olaPage);
  await fillNewAccount(olaPage, ola);
  await button(olaPage, 'Załóż konto i dołącz').click();
  await expect(heading(olaPage, 'Dom nad rzeką')).toBeVisible();
  await expect(olaPage.getByText('Ola')).toBeVisible();
  // The used link is not left in the address.
  await expect(olaPage).toHaveURL('/');

  await olaPage.getByRole('link', { name: 'Domownicy' }).click();
  await expect(olaPage.getByRole('listitem').filter({ hasText: 'Ala' })).toContainText(
    'administrator',
  );
  // A member has none of the actions of an admin.
  await expect(button(olaPage, 'Opuść gospodarstwo')).toBeVisible();
  await expect(button(olaPage, 'Zaproś domownika')).toHaveCount(0);
  await expect(olaPage.getByRole('listitem').getByRole('button')).toHaveCount(0);
  await expectAccessible(olaPage);

  await page.reload();
  await expect(page.getByRole('listitem').filter({ hasText: 'Ola' })).toContainText('domownik');
  await expect(page.getByText('Nie ma otwartych zaproszeń.')).toBeVisible();

  // One invitation is for one person.
  const third = await otherPhone();
  await third.goto(link);
  await fillNewAccount(third, newPerson('Ktoś trzeci'));
  await button(third, 'Załóż konto i dołącz').click();
  await expect(third.getByRole(alert)).toHaveText(/Zaproszenie jest nieważne/);
  await expectAccessible(third);
});

test('[F2.6][A-1][D23] a refused registration says why and keeps what was typed', async ({
  page,
}) => {
  const taken = await createAccount();
  const person = newPerson('Ala');
  const code = founderCode();
  await page.goto('/register');
  const submit = button(page, 'Załóż konto');
  const password = page.getByLabel('Hasło', { exact: true });
  await page.getByLabel('Kod założyciela').fill('zly-kod');
  await fillNewAccount(page, person);
  await submit.click();
  await expect(page.getByRole(alert)).toHaveText(/Kod założyciela jest nieważny/);

  await page.getByLabel('Kod założyciela').fill(code);
  for (const [weak, message] of [
    ['za krótkie', /co najmniej 14 znaków/],
    [`moje konto ${person.username}`, /nie może zawierać loginu/],
    ['moje ulubione myfridge', /nie może zawierać nazwy aplikacji/],
  ] as const) {
    await password.fill(weak);
    await submit.click();
    await expect(page.getByRole(alert)).toHaveText(message);
  }
  await expectAccessible(page);

  await password.fill(person.password);
  await page.getByLabel('Login').fill('zażółć gęślą');
  await submit.click();
  await expect(page.getByRole(alert)).toHaveText(/zgodnie z opisem/);
  await page.getByLabel('Login').fill(taken.username);
  await submit.click();
  await expect(page.getByRole(alert)).toHaveText(/Ten login jest zajęty/);
  await expect(page.getByLabel('Kod założyciela')).toHaveValue(code);
  await expect(page.getByLabel('Nazwa wyświetlana')).toHaveValue('Ala');

  // Nothing above has used the code up. Keyboards of phones add a space after a suggested word.
  await page.getByLabel('Login').fill(`${person.username} `);
  await submit.click();
  await expect(heading(page, 'Nie masz jeszcze gospodarstwa')).toBeVisible();
});

test('[F2.6][N-2] a new password can be seen and is offered to a password manager', async ({
  page,
}) => {
  await page.goto('/register');
  const password = page.getByLabel('Hasło', { exact: true });
  await expect(password).toHaveAttribute('autocomplete', 'new-password');
  await expect(page.getByLabel('Login')).toHaveAttribute('autocomplete', 'username');
  await expect(password).toHaveAttribute('type', 'password');
  await password.fill('zielony rower');
  await page.getByLabel('Pokaż hasło').check();
  await expect(password).toHaveAttribute('type', 'text');
  await expect(password).toHaveValue('zielony rower');
  await page.getByLabel('Pokaż hasło').uncheck();
  await expect(password).toHaveAttribute('type', 'password');
});

test('[F2.6][A-1] whoever is signed in is not offered another account', async ({ page }) => {
  await logIn(page, await createAccount('Ala z Lasu'));
  await page.goto('/register');
  await expect(page.getByText('Ala z Lasu')).toBeVisible();
  await expect(page).toHaveURL('/');
});

test('[F2.6][A-6] whoever has an account joins after signing in', async ({ page }) => {
  const household = await createHousehold('Dom nad rzeką');
  const ola = await createAccount('Ola');
  await page.goto(await invite(household));
  await button(page, 'Mam już konto').click();
  await expectAccessible(page);
  await fillLogin(page, ola);
  // Joining is a decision of its own, not a side effect of the login (D21).
  await expect(button(page, 'Dołącz')).toBeVisible();
  expect(await membersOf(household)).toEqual(['Ala: admin']);
  await expectAccessible(page);
  await button(page, 'Dołącz').click();
  await expect(heading(page, 'Dom nad rzeką')).toBeVisible();
  await expect(page).toHaveURL('/');
  expect(await membersOf(household)).toEqual(['Ala: admin', 'Ola: member']);
});

test('[F2.6][A-6][D22] a member of another household is told to leave it first', async ({
  page,
}) => {
  const other = await createHousehold('Dom drugi');
  const household = await createHousehold('Dom pierwszy');
  const ola = await addMember(household, 'Ola');
  await logIn(page, ola);
  await page.goto(await invite(other));
  await expect(page.getByText(/Należysz już do gospodarstwa/)).toBeVisible();
  await expect(button(page, 'Dołącz')).toHaveCount(0);
  await expectAccessible(page);
  expect(await membersOf(household)).toContain('Ola: member');
  expect(await membersOf(other)).toEqual(['Ala: admin']);
});

test('[F2.6][A-6] a link without its secret part does not pretend to be an invitation', async ({
  page,
}) => {
  await page.goto('/invitation');
  await expect(page.getByRole(alert)).toHaveText(/Zaproszenie jest nieważne/);
  await expect(page.getByLabel('Login')).toHaveCount(0);
  await expectAccessible(page);
});

test('[F2.6][A-6] an invitation can be copied and withdrawn', async ({ page, otherPhone }) => {
  const household = await createHousehold('Dom nad rzeką');
  await logInWithCode(page, household.admin, household.codes[0]);
  await page.goto('/members');
  await expect(page.getByText('Nie ma otwartych zaproszeń.')).toBeVisible();
  await button(page, 'Zaproś domownika').click();
  await confirmIdentity(page, household.admin.password, household.codes[1]);
  const link = await page.getByLabel('Link zaproszenia').inputValue();

  const copied = await replaceClipboard(page);
  await button(page, 'Kopiuj link').click();
  await expect(page.getByRole('status')).toHaveText('Skopiowano.');
  expect(await copied()).toBe(link);
  await page.evaluate(() => {
    navigator.clipboard.writeText = () => Promise.reject(new Error('denied'));
  });
  await button(page, 'Kopiuj link').click();
  await expect(page.getByRole('status')).toHaveText(/Nie udało się skopiować/);

  // After a reload only the date is left: the server does not know the link (ZN6).
  await page.reload();
  const open = page.getByRole('listitem').filter({ hasText: 'Ważne do' });
  await expect(open).toHaveCount(1);
  await expect(page.getByLabel('Link zaproszenia')).toHaveCount(0);
  await expectAccessible(page);
  await open.getByRole('button', { name: 'Odwołaj' }).click();
  await expect(page.getByText('Nie ma otwartych zaproszeń.')).toBeVisible();

  const other = await otherPhone();
  await other.goto(link);
  await fillNewAccount(other, newPerson('Ola'));
  await button(other, 'Załóż konto i dołącz').click();
  await expect(other.getByRole(alert)).toHaveText(/Zaproszenie jest nieważne/);
});

test('[F2.6][A-6] withdrawing the invitation on the screen takes its link away too', async ({
  page,
}) => {
  const household = await createHousehold('Dom nad rzeką');
  await logInWithCode(page, household.admin, household.codes[0]);
  await page.goto('/members');
  await button(page, 'Zaproś domownika').click();
  await confirmIdentity(page, household.admin.password, household.codes[1]);
  await expect(page.getByLabel('Link zaproszenia')).toBeVisible();
  await button(page, 'Odwołaj').click();
  await expect(page.getByText('Nie ma otwartych zaproszeń.')).toBeVisible();
  await expect(page.getByLabel('Link zaproszenia')).toHaveCount(0);
  await expect(page.getByRole('img', { name: 'Kod QR zaproszenia' })).toHaveCount(0);
});

test('[F2.6][A-5][A-7] after leaving, a new household needs a new founder code', async ({
  page,
}) => {
  const household = await createHousehold('Dom nad rzeką');
  const ola = await addMember(household, 'Ola');
  await logIn(page, ola);
  await page.getByRole('link', { name: 'Domownicy' }).click();
  const sent = changesSentBy(page);
  await button(page, 'Opuść gospodarstwo').click();
  const question = page.getByRole('dialog');
  await expect(question).toBeVisible();
  await expectAccessible(page);
  await question.getByRole('button', { name: 'Anuluj' }).click();
  await expect(question).toHaveCount(0);
  expect(sent).toEqual([]);
  expect(await membersOf(household)).toContain('Ola: member');

  await button(page, 'Opuść gospodarstwo').click();
  await question.getByRole('button', { name: 'Opuść gospodarstwo' }).click();
  await expect(heading(page, 'Nie masz jeszcze gospodarstwa')).toBeVisible();
  await expect(page.getByText('Dom nad rzeką')).toHaveCount(0);
  expect(await membersOf(household)).toEqual(['Ala: admin']);

  await page.getByLabel('Nazwa gospodarstwa').fill('Dom Oli');
  await button(page, 'Załóż gospodarstwo').click();
  const code = page.getByLabel('Kod założyciela');
  await expect(code).toBeVisible();
  await expectAccessible(page);
  await code.fill('zly-kod');
  await button(page, 'Załóż gospodarstwo').click();
  await expect(page.getByRole(alert)).toHaveText(/Kod założyciela jest nieważny/);
  await code.fill(` ${founderCode()} `);
  await button(page, 'Załóż gospodarstwo').click();
  await expect(heading(page, 'Włącz drugi składnik')).toBeVisible();
});

test('[F2.6][A-7] the only admin cannot leave and is told why', async ({ page }) => {
  const household = await createHousehold('Dom nad rzeką');
  await addMember(household, 'Ola');
  await logInWithCode(page, household.admin, household.codes[0]);
  await page.goto('/members');
  await button(page, 'Opuść gospodarstwo').click();
  await page.getByRole('dialog').getByRole('button', { name: 'Opuść gospodarstwo' }).click();
  await expect(page.getByRole(alert)).toHaveText(/jedyny administrator/);
  await expectAccessible(page);
  expect(await membersOf(household)).toEqual(['Ala: admin', 'Ola: member']);
});

test('[F2.6][A-1] a session that ends during work leads to the login screen', async ({ page }) => {
  const household = await createHousehold('Dom nad rzeką');
  await logInWithCode(page, household.admin, household.codes[0]);
  await page.goto('/members');
  await expect(button(page, 'Zaproś domownika')).toBeVisible();
  await page.context().clearCookies();
  await button(page, 'Zaproś domownika').click();
  await expect(loginHeading(page)).toBeVisible();
  await expect(page.getByText('Ala')).toHaveCount(0);
});

test('[F2.6][A-1] a new account whose login fails is not registered again', async ({ page }) => {
  const person = newPerson('Ala');
  await page.goto('/register');
  await page.getByLabel('Kod założyciela').fill(founderCode());
  await fillNewAccount(page, person);
  await page.route('**/api/login', (route) => route.abort());
  await button(page, 'Załóż konto').click();
  await expect(loginHeading(page)).toBeVisible();
  await page.unroute('**/api/login');
  await fillLogin(page, person);
  await expect(heading(page, 'Nie masz jeszcze gospodarstwa')).toBeVisible();
  const again = await new ApiClient().send('POST', '/register', {
    ...person,
    founderCode: founderCode(),
  });
  expect(again.status).toBe(409);
  expect((await (await signIn(person)).send('GET', '/session')).status).toBe(200);
});

test('[F2.6][ZN7][D21] an open invitation follows the account of the other tabs', async ({
  page,
  context,
}) => {
  const household = await createHousehold('Dom nad rzeką');
  const ola = await createAccount('Ola');
  const link = await invite(household);
  await logIn(page, ola);
  await page.goto(link);
  await expect(page.getByText('Zalogowano jako Ola')).toBeVisible();

  const other = await context.newPage();
  await other.goto('/');
  await logoutButton(other).click();
  await expect(loginHeading(other)).toBeVisible();
  // The name is gone, the invitation is not.
  await expect(button(page, 'Załóż konto i dołącz')).toBeVisible();
  await expect(page.getByText('Ola')).toHaveCount(0);
  await expect(page).toHaveURL(link);

  await fillLogin(other, await createAccount('Ela'));
  await expect(logoutButton(other)).toBeVisible();
  // Whoever joins now is the person on the screen.
  await expect(page.getByText('Zalogowano jako Ela')).toBeVisible();
  await button(page, 'Dołącz').click();
  await expect(heading(page, 'Dom nad rzeką')).toBeVisible();
  expect(await membersOf(household)).toEqual(['Ala: admin', 'Ela: member']);
});

test('[F2.6][ZN7] another account or no household in one tab changes the others too', async ({
  page,
  context,
}) => {
  const household = await createHousehold('Dom nad rzeką');
  const ola = await addMember(household, 'Ola');
  await logIn(page, ola);
  await page.goto('/members');
  await expect(page.getByRole('listitem').filter({ hasText: 'Ala' })).toBeVisible();
  // The session ends without a logout, and somebody else signs in.
  await context.clearCookies();
  const other = await context.newPage();
  const ela = await addMember(household, 'Ela');
  await logIn(other, ela);
  await expect(page.getByText('Zalogowano jako Ela')).toBeVisible();

  await other.goto('/members');
  await button(other, 'Opuść gospodarstwo').click();
  await other.getByRole('dialog').getByRole('button', { name: 'Opuść gospodarstwo' }).click();
  await expect(heading(other, 'Nie masz jeszcze gospodarstwa')).toBeVisible();
  await expect(heading(page, 'Nie masz jeszcze gospodarstwa')).toBeVisible();
  await expect(page.getByText('Dom nad rzeką')).toHaveCount(0);
});

test('[F2.6][A-1] a list that cannot be loaded is an error or a login, never half a screen', async ({
  page,
}) => {
  const household = await createHousehold('Dom nad rzeką');
  await logIn(page, await addMember(household, 'Ola'));
  await page.route('**/api/households/*/members', (route) =>
    route.fulfill({ status: 500, json: { error: 'internal_error' } }),
  );
  await page.goto('/members');
  await expect(page.getByRole(alert)).toHaveText(/Coś poszło nie tak/);
  await expect(heading(page, 'Domownicy')).toHaveCount(0);
  await page.unroute('**/api/households/*/members');
  await page.route('**/api/households/*/members', async (route) => {
    // The session ends between the two requests of the screen.
    await page.context().clearCookies();
    await route.fulfill({ status: 401, json: { error: 'unauthorized' } });
  });
  await page.reload();
  await expect(loginHeading(page)).toBeVisible();
});
