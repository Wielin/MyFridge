// The `test` of all E2E files: every test is a new client with its own address and fails on any
// violation of the Content Security Policy (SPEC B-4).
import { randomInt } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { test as base, expect, type Page } from '@playwright/test';
import type { Account } from './accounts.ts';

export { expect };

interface Fixtures {
  /** Violations seen so far. A test that provokes one takes it out of the list. */
  cspViolations: string[];
}

export const test = base.extend<Fixtures>({
  // Read by the TLS terminator (tests/e2e/tls.conf); addresses of RFC 2544, used by nobody.
  // eslint-disable-next-line no-empty-pattern -- Playwright accepts only a destructuring pattern
  extraHTTPHeaders: async ({}, use) => {
    await use({
      'x-test-client': `198.18.${String(randomInt(256))}.${String(randomInt(1, 255))}`,
    });
  },
  cspViolations: [
    async ({ context }, use) => {
      const seen: string[] = [];
      await context.exposeBinding('reportCspViolation', (_source, violation: string) => {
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
      await use(seen);
      expect(seen, 'violations of the Content Security Policy').toEqual([]);
    },
    { auto: true },
  ],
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
