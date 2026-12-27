// End-to-end tests of the web application (PLAN F2.6): `pnpm test:e2e`, needs Docker.
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defineConfig, devices } from '@playwright/test';
import { appOrigin, browsersPort } from './tests/e2e/helpers/stack.ts';

// Part of the address of the browser server, so that no other program or web page can use it while
// the tests run. The workers load this file again and inherit the first value.
const secret = (process.env.E2E_BROWSERS_SECRET ??= randomBytes(24).toString('base64url'));

export default defineConfig({
  testDir: 'tests/e2e',
  testMatch: '**/*.test.ts',
  globalSetup: './tests/e2e/global-setup.ts',
  // Screens of failed tests; nothing is written to the repository.
  outputDir: join(tmpdir(), 'myfridge-e2e-results'),
  reporter: 'list',
  forbidOnly: true,
  // A flaky test is a finding, not something to run again.
  retries: 0,
  workers: 2,
  // Two browsers and the whole stack on one small machine, right after building the images.
  timeout: 60_000,
  expect: { timeout: 10_000 },
  use: {
    baseURL: appOrigin,
    connectOptions: { wsEndpoint: `ws://127.0.0.1:${String(browsersPort)}/${secret}` },
    // The certificate comes from a throwaway CA.
    ignoreHTTPSErrors: true,
    locale: 'pl-PL',
    actionTimeout: 10_000,
    screenshot: 'only-on-failure',
  },
  projects: [
    { name: 'pixel', use: { ...devices['Pixel 7'] } },
    { name: 'iphone', use: { ...devices['iPhone 15'] } },
  ],
});
