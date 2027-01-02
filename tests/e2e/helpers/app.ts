// The `test` of all E2E files: every test is a new client with its own address and fails on any
// violation of the Content Security Policy (SPEC B-4).
import { randomInt } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import {
  test as base,
  expect,
  type BrowserContext,
  type Locator,
  type Page,
} from '@playwright/test';
import decodeQR from 'qr/decode.js';
import type { Account } from './accounts.ts';

export { expect };

interface Fixtures {
  /** Violations seen so far. A test that provokes one takes it out of the list. */
  cspViolations: string[];
  /** A phone of another person: other cookies and address, the same watch over the policy. */
  otherPhone: () => Promise<Page>;
}

// Read by the TLS terminator (tests/e2e/tls.conf); addresses of RFC 2544, used by nobody.
const clientAddress = (): Record<string, string> => ({
  'x-test-client': `198.18.${String(randomInt(256))}.${String(randomInt(1, 255))}`,
});

/**
 * Pages of which a test is taking a picture: in WebKit, Playwright adds an empty inline style for
 * it, which the policy rightly blocks. Only that one violation, once
 * per picture.
 */
const photographed = new WeakSet<Page>();

/** Returns the way to stop, before Playwright takes its own pictures of a context that closes. */
async function watchViolations(context: BrowserContext, seen: string[]): Promise<() => void> {
  let watching = true;
  await context.exposeBinding('reportCspViolation', ({ page }, violation: string) => {
    if (!watching) return;
    if (violation.trim() === 'style-src-elem inline' && photographed.delete(page)) return;
    seen.push(violation);
  });
  await context.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (event) => {
      const { reportCspViolation } = window as unknown as {
        reportCspViolation: (violation: string) => void;
      };
      reportCspViolation(`${event.effectiveDirective} ${event.blockedURI} ${event.sample}`);
    });
  });
  return () => {
    watching = false;
  };
}

export const test = base.extend<Fixtures>({
  // eslint-disable-next-line no-empty-pattern -- Playwright accepts only a destructuring pattern
  extraHTTPHeaders: async ({}, use) => {
    await use(clientAddress());
  },
  cspViolations: [
    async ({ context }, use) => {
      const seen: string[] = [];
      await watchViolations(context, seen);
      await use(seen);
      expect(seen, 'violations of the Content Security Policy').toEqual([]);
    },
    { auto: true },
  ],
  otherPhone: async ({ browser, contextOptions, cspViolations }, use) => {
    const phones: { context: BrowserContext; stopWatching: () => void }[] = [];
    await use(async () => {
      const context = await browser.newContext({
        ...contextOptions,
        extraHTTPHeaders: clientAddress(),
      });
      phones.push({ context, stopWatching: await watchViolations(context, cspViolations) });
      return context.newPage();
    });
    for (const { context, stopWatching } of phones) {
      stopWatching();
      await context.close();
    }
  },
});

/** axe-core, WCAG 2.2 A and AA (SPEC N-2). */
export async function expectAccessible(page: Page): Promise<void> {
  const { violations, passes } = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(passes.length, 'axe-core checked something').toBeGreaterThan(0);
  expect(
    violations.map(({ id, nodes }) => ({ id, nodes: nodes.map(({ html }) => html) })),
    'accessibility violations',
  ).toEqual([]);
}

export async function fillLogin(
  page: Page,
  { username, password }: Pick<Account, 'username' | 'password'>,
): Promise<void> {
  await page.getByLabel('Login').fill(username);
  await page.getByLabel('Hasło').fill(password);
  await page.getByRole('button', { name: 'Zaloguj się' }).click();
}

export const loginHeading = (page: Page) => page.getByRole('heading', { name: 'Logowanie' });
export const logoutButton = (page: Page) => page.getByRole('button', { name: 'Wyloguj się' });

/** Signs in on the login screen and waits for the start screen. */
export async function logIn(page: Page, account: Account): Promise<void> {
  await page.goto('/login');
  await fillLogin(page, account);
  await expect(logoutButton(page)).toBeVisible();
}

/** Signs in with the second step; `code` is a TOTP or a backup code. */
export async function logInWithCode(page: Page, account: Account, code = ''): Promise<void> {
  await page.goto('/login');
  await fillLogin(page, account);
  await page.getByLabel('Kod').fill(code);
  await page.getByRole('button', { name: 'Potwierdź' }).click();
  await expect(logoutButton(page)).toBeVisible();
}

/** What a camera pointed at the element reads: the picture on the screen, not the page behind it. */
export async function readQr(picture: Locator): Promise<string> {
  const page = picture.page();
  await picture.scrollIntoViewIfNeeded();
  if (page.context().browser()?.browserType().name() === 'webkit') photographed.add(page);
  const png = (await picture.screenshot()).toString('base64');
  // The report of the violation comes a moment later.
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));
  photographed.delete(page);
  // The browser unpacks the PNG, on an empty page where the policy of the application is not in force.
  const desk = await page.context().newPage();
  const { width, height, dots } = await desk.evaluate(async (data) => {
    const image = new Image();
    image.src = `data:image/png;base64,${data}`;
    await image.decode();
    const canvas = document.createElement('canvas');
    canvas.width = image.width;
    canvas.height = image.height;
    const context = canvas.getContext('2d');
    if (context === null) throw new Error('no canvas');
    context.drawImage(image, 0, 0);
    const { data: rgba } = context.getImageData(0, 0, image.width, image.height);
    // One character per pixel: a list of millions of numbers takes the browser half a minute.
    let dots = '';
    for (let i = 0; i < rgba.length; i += 4) {
      const [red = 0, green = 0, blue = 0] = rgba.subarray(i, i + 3);
      dots += red + green + blue < 384 ? '#' : '.';
    }
    return { width: image.width, height: image.height, dots };
  }, png);
  await desk.close();
  const pixels = Array.from(dots, (dot) => (dot === '#' ? 0 : 255));
  return decodeQR({
    width,
    height,
    data: Uint8Array.from(pixels.flatMap((shade) => [shade, shade, shade, 255])),
  });
}

/**
 * The clipboard of a test browser cannot be read, so the page gets one that can. Returns the way to
 * read what was copied.
 */
export async function replaceClipboard(page: Page): Promise<() => Promise<string>> {
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: (text: string) => {
          (window as unknown as { copied: string }).copied = text;
          return Promise.resolve();
        },
      },
    });
  });
  return () => page.evaluate(() => (window as unknown as { copied: string }).copied);
}

/** Changes the page has asked the server for so far, e.g. "DELETE /api/account". */
export function changesSentBy(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (request) => {
    if (request.method() !== 'GET') {
      sent.push(`${request.method()} ${new URL(request.url()).pathname}`);
    }
  });
  return sent;
}

/** Hour and minute of a moment as a person in this browser reads them. */
export const timeIn = (page: Page, iso: string): Promise<string> =>
  page.evaluate((moment) => {
    const at = new Date(moment);
    return [at.getHours(), at.getMinutes()].map((part) => String(part).padStart(2, '0')).join(':');
  }, iso);

/** The question before a sensitive action (A-4). */
export const stepUp = (page: Page): Locator =>
  page.getByRole('dialog', { name: 'Potwierdź tożsamość' });

export async function confirmIdentity(page: Page, password: string, code = ''): Promise<void> {
  await stepUp(page).getByLabel('Hasło').fill(password);
  await stepUp(page).getByLabel('Kod').fill(code);
  await stepUp(page).getByRole('button', { name: 'Potwierdź' }).click();
}
