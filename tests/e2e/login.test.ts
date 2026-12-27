// Login, the second step and logout in the browser (PLAN F2.6, SPEC A-1, A-2, A-3, N-2, ZN7).
import { ApiClient, createAccount, enableTotp, signIn } from './helpers/accounts.ts';
import {
  expect,
  expectAccessible,
  fillLogin,
  logIn,
  loginHeading,
  logoutButton,
  test,
} from './helpers/app.ts';

const alert = 'alert';

test('[F2.6][A-1] without a session every address leads to the login screen', async ({ page }) => {
  for (const path of ['/', '/there-is-no-such-page']) {
    await page.goto(path);
    await expect(loginHeading(page), path).toBeVisible();
    await expect(page, path).toHaveURL('/login');
  }
  await expect(page).toHaveTitle(/Logowanie/);
});

test('[F2.6][A-1] a login opens the application and lasts after a reload', async ({
  page,
  context,
}) => {
  const account = await createAccount('Ala z Lasu');
  await logIn(page, account);
  await expect(page).toHaveURL('/');
  await expect(page.getByText('Ala z Lasu')).toBeVisible();

  const cookies = await context.cookies();
  expect(cookies).toHaveLength(1);
  expect(cookies[0]).toMatchObject({
    name: '__Host-session',
    httpOnly: true,
    secure: true,
    sameSite: 'Strict',
    path: '/',
  });

  await page.reload();
  await expect(page.getByText('Ala z Lasu')).toBeVisible();
  // Whoever is signed in has nothing to do on the login screen.
  await page.goto('/login');
  await expect(logoutButton(page)).toBeVisible();
  await expect(page).toHaveURL('/');
});

test('[F2.6][A-1] the form works with the keyboard, a password manager and pasted text', async ({
  page,
}) => {
  const account = await createAccount();
  await page.goto('/login');
  const username = page.getByLabel('Login');
  const field = page.getByLabel('Hasło');
  await expect(username).toHaveAttribute('autocomplete', 'username');
  await expect(field).toHaveAttribute('autocomplete', 'current-password');
  await expect(field).toHaveAttribute('type', 'password');
  // A page that blocks pasting cancels the event.
  const pasteAllowed = await field.evaluate((input) =>
    input.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true })),
  );
  expect(pasteAllowed).toBe(true);
  // Keyboards of phones add a space after a suggested word.
  await username.fill(`${account.username} `);
  await field.fill(account.password);
  await field.press('Enter');
  await expect(logoutButton(page)).toBeVisible();
});

test('[F2.6][A-2] a wrong password and an unknown account look exactly the same', async ({
  page,
}) => {
  const account = await createAccount();
  await page.goto('/login');
  const messages: (string | null)[] = [];
  for (const username of [account.username, 'nikt-taki']) {
    await fillLogin(page, { username, password: 'to nie jest dobre haslo' });
    await expect(page.getByRole(alert)).toHaveText('Nieprawidłowy login lub hasło.');
    messages.push(await page.getByRole('main').textContent());
    await expect(page).toHaveURL('/login');
    // A second try starts from an empty message, or the check above would see the old one.
    await page.reload();
  }
  expect(messages[0]).toBe(messages[1]);
});

test('[F2.6][A-2] after five failures the screen says how long to wait', async ({ page }) => {
  const account = await createAccount();
  await page.goto('/login');
  for (let failure = 1; failure <= 5; failure += 1) {
    const answer = page.waitForResponse('**/api/login');
    await fillLogin(page, { ...account, password: 'to nie jest dobre haslo' });
    expect((await answer).status()).toBe(401);
  }
  // The right password does not help now, and the message must not suggest that it is wrong.
  await fillLogin(page, account);
  await expect(page.getByRole(alert)).toHaveText('Zbyt wiele prób. Spróbuj ponownie za 1 minutę.');
  await expectAccessible(page);

  // The time comes from the server: later blocks are longer.
  await page.route('**/api/login', (route) =>
    route.fulfill({
      status: 429,
      headers: { 'retry-after': '240' },
      json: { error: 'too_many_attempts' },
    }),
  );
  await page.getByRole('button', { name: 'Zaloguj się' }).click();
  await expect(page.getByRole(alert)).toHaveText('Zbyt wiele prób. Spróbuj ponownie za 4 minuty.');
});

test('[F2.6][A-1] a server that does not answer is not reported as a wrong password', async ({
  page,
}) => {
  await page.goto('/login');
  await page.route('**/api/login', (route) => route.abort());
  await fillLogin(page, { username: 'ktokolwiek', password: 'jakiekolwiek haslo' });
  await expect(page.getByRole(alert)).toHaveText(/Brak połączenia z serwerem/);
  await page.unroute('**/api/login');
  await page.route('**/api/login', (route) =>
    route.fulfill({ status: 502, contentType: 'text/html', body: '<h1>Bad Gateway</h1>' }),
  );
  await page.getByRole('button', { name: 'Zaloguj się' }).click();
  await expect(page.getByRole(alert)).toHaveText(/Coś poszło nie tak/);
});

test('[F2.6][A-3] an account with TOTP shows nothing before the right code', async ({ page }) => {
  const account = await createAccount('Ala z kodem');
  const { phone } = await enableTotp(await signIn(account), account);
  await page.goto('/login');
  await fillLogin(page, account);
  const code = page.getByLabel('Kod');
  await expect(code).toBeVisible();
  await expect(code).toHaveAttribute('autocomplete', 'one-time-code');
  await expect(page.getByLabel('Hasło')).toHaveCount(0);
  await expect(page.getByText('Ala z kodem')).toHaveCount(0);
  await expectAccessible(page);

  await code.fill(phone.wrong());
  await page.getByRole('button', { name: 'Potwierdź' }).click();
  await expect(page.getByRole(alert)).toHaveText(/Nieprawidłowy kod/);
  await expect(page.getByText('Ala z kodem')).toHaveCount(0);
  await expectAccessible(page);

  // The way authenticator apps show it.
  const right = phone.code(1);
  await code.fill(`${right.slice(0, 3)} ${right.slice(3)}`);
  await page.getByRole('button', { name: 'Potwierdź' }).click();
  await expect(page.getByText('Ala z kodem')).toBeVisible();
  await expect(page).toHaveURL('/');
});

test('[F2.6][A-3] a backup code opens the application without the phone', async ({ page }) => {
  const account = await createAccount('Ala bez telefonu');
  const { backupCodes } = await enableTotp(await signIn(account), account);
  await page.goto('/login');
  await fillLogin(page, account);
  // Typed key by key: the field must take every character and the whole length.
  await page.getByLabel('Kod').pressSequentially(backupCodes[0] ?? '');
  await page.getByRole('button', { name: 'Potwierdź' }).click();
  await expect(page.getByText('Ala bez telefonu')).toBeVisible();
});

test('[F2.6][A-3] leaving the code step leads back to the password, not into the application', async ({
  page,
}) => {
  const account = await createAccount('Ala z kodem');
  await enableTotp(await signIn(account), account);
  await page.goto('/login');
  await fillLogin(page, account);
  await expect(page.getByLabel('Kod')).toBeVisible();
  await page.goto('/');
  await expect(page.getByLabel('Hasło')).toBeVisible();
  await expect(page.getByText('Ala z kodem')).toHaveCount(0);
});

test('[F2.6][A-3] when the time for the code is over, the login starts from the password', async ({
  page,
  context,
}) => {
  const account = await createAccount();
  await enableTotp(await signIn(account), account);
  await page.goto('/login');
  await fillLogin(page, account);
  await expect(page.getByLabel('Kod')).toBeVisible();
  // For the server the same as a waiting session that has expired.
  await context.clearCookies();
  await page.getByLabel('Kod').fill('123456');
  await page.getByRole('button', { name: 'Potwierdź' }).click();
  await expect(page.getByRole(alert)).toHaveText(/trwało zbyt długo/);
  await expect(page.getByLabel('Hasło')).toHaveValue('');
});

test('[F2.6][A-1] a failing server is shown as an error with a way out, not as a login', async ({
  page,
}) => {
  const account = await createAccount('Ala z Lasu');
  await logIn(page, account);
  await page.route('**/api/session', (route) =>
    route.fulfill({ status: 500, json: { error: 'internal_error' } }),
  );
  await page.reload();
  await expect(page.getByRole(alert)).toHaveText(/Coś poszło nie tak/);
  await expect(loginHeading(page)).toHaveCount(0);
  await expectAccessible(page);
  await page.unroute('**/api/session');
  await page.getByRole('button', { name: 'Spróbuj ponownie' }).click();
  await expect(page.getByText('Ala z Lasu')).toBeVisible();
});

test('[F2.6][N-2] an unknown address says so and leads back to the start', async ({ page }) => {
  await logIn(page, await createAccount('Ala z Lasu'));
  await page.goto('/there-is-no-such-page');
  await expect(page.getByRole('heading', { name: 'Nie ma takiej strony' })).toBeVisible();
  await expect(page).toHaveTitle(/Nie ma takiej strony/);
  await expectAccessible(page);
  await page.getByRole('link', { name: 'Wróć na początek' }).click();
  await expect(page.getByText('Ala z Lasu')).toBeVisible();
});

test('[F2.6][ZN7] after a logout "back" shows no data and nothing stays in the browser', async ({
  page,
  context,
}) => {
  const account = await createAccount('Ala z Lasu');
  await logIn(page, account);
  await expect(page.getByText('Ala z Lasu')).toBeVisible();
  // Leaves the screen with the data behind in the history.
  await page.goto('/there-is-no-such-page');
  const [cookie] = await context.cookies();
  // Whatever later screens keep in the browser goes away with the logout too.
  await page.evaluate(async () => {
    localStorage.setItem('left-over', 'Ala z Lasu');
    sessionStorage.setItem('left-over', 'Ala z Lasu');
    await caches.open('left-over');
    (window as unknown as { leftOver?: string }).leftOver = 'Ala z Lasu';
  });

  await logoutButton(page).click();
  await expect(loginHeading(page)).toBeVisible();
  expect(await context.cookies()).toEqual([]);
  expect(
    await page.evaluate(async () => [
      localStorage.length,
      sessionStorage.getItem('left-over'),
      await caches.keys(),
      // A new document, so no variable of the application is left either.
      (window as unknown as { leftOver?: string }).leftOver ?? null,
    ]),
  ).toEqual([0, null, [], null]);
  // The session ended on the server, so a copy of the cookie is worth nothing.
  const copy = new ApiClient(`__Host-session=${cookie?.value ?? ''}`);
  expect((await copy.send('GET', '/session')).status).toBe(401);

  const asked = page.waitForResponse('**/api/session');
  await page.goBack();
  // The browser did go back, to the screen that had shown the name, and the server refused.
  expect((await asked).status()).toBe(401);
  await expect(loginHeading(page)).toBeVisible();
  await expect(page.getByText('Ala z Lasu')).toHaveCount(0);
  await expect(logoutButton(page)).toHaveCount(0);
});

test('[F2.6][ZN7] a logout after the session has expired still cleans the browser', async ({
  page,
  context,
}) => {
  await logIn(page, await createAccount());
  await page.evaluate(() => {
    localStorage.setItem('left-over', 'Ala z Lasu');
  });
  await context.clearCookies();
  await logoutButton(page).click();
  await expect(loginHeading(page)).toBeVisible();
  expect(await page.evaluate(() => localStorage.length)).toBe(0);
});

test('[F2.6][ZN7] a logout in one tab takes the data off the screen of the others', async ({
  page,
  context,
}) => {
  await logIn(page, await createAccount('Ala z Lasu'));
  const other = await context.newPage();
  await other.goto('/');
  await expect(other.getByText('Ala z Lasu')).toBeVisible();
  await logoutButton(page).click();
  await expect(loginHeading(page)).toBeVisible();
  // Nobody touches the other tab.
  await expect(loginHeading(other)).toBeVisible();
  await expect(other.getByText('Ala z Lasu')).toHaveCount(0);
});

test('[F2.6][ZN7] a page restored from the memory of the browser asks the server again', async ({
  page,
  context,
}) => {
  const account = await createAccount('Ala z Lasu');
  await logIn(page, account);
  // The session ends in another tab.
  await context.clearCookies();
  await expect(page.getByText('Ala z Lasu')).toBeVisible();
  // What the browser does with a page from its back/forward cache.
  await page.evaluate(() =>
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })),
  );
  await expect(loginHeading(page)).toBeVisible();
  await expect(page.getByText('Ala z Lasu')).toHaveCount(0);
});

test('[F2.6][ZN7] a logout that did not reach the server is not reported as done', async ({
  page,
}) => {
  const account = await createAccount('Ala z Lasu');
  await logIn(page, account);
  await page.route('**/api/logout', (route) => route.abort());
  await logoutButton(page).click();
  await expect(page.getByRole(alert)).toHaveText(/Nie udało się wylogować/);
  await expectAccessible(page);
  await expect(loginHeading(page)).toHaveCount(0);
  await page.unroute('**/api/logout');
  await logoutButton(page).click();
  await expect(loginHeading(page)).toBeVisible();
});

test('[F2.6][N-2] the login and the start screen have no WCAG 2.2 A or AA violations', async ({
  page,
}) => {
  const account = await createAccount();
  await page.goto('/login');
  await expect(loginHeading(page)).toBeVisible();
  await expectAccessible(page);
  await fillLogin(page, { ...account, password: 'to nie jest dobre haslo' });
  await expect(page.getByRole(alert)).toBeVisible();
  await expectAccessible(page);
  await fillLogin(page, account);
  await expect(logoutButton(page)).toBeVisible();
  await expectAccessible(page);
});
