// Guards the end-to-end tests and the checks of apps/web (PLAN F2.6, SPEC B-7).
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import playwright from '../../playwright.config.ts';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const read = (path: string): string => readFileSync(join(repoRoot, path), 'utf8');

interface Compose {
  services: Record<string, { image?: string; ports?: string[]; command?: string[] }>;
}

const compose = parse(read('tests/e2e/compose.yaml')) as Compose;
const root = JSON.parse(read('package.json')) as {
  scripts: Record<string, string>;
  devDependencies: Record<string, string>;
};

describe('[F2.6][B-7] stack of the E2E tests', () => {
  it('pins every image to a digest and publishes ports only on loopback', () => {
    const services = Object.values(compose.services);
    expect(services.length).toBeGreaterThan(0);
    for (const { image, ports = [] } of services) {
      expect(image).toMatch(/^[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}$/);
      for (const port of ports) expect(port).toMatch(/^127\.0\.0\.1:/);
    }
  });

  it('lets only the test runner use the browsers: their address holds a secret', () => {
    const command = compose.services.browsers?.command ?? [];
    expect(command[command.indexOf('--path') + 1]).toMatch(/^\/\$\{E2E_BROWSERS_SECRET:\?/);
    const { wsEndpoint } = playwright.use?.connectOptions ?? {};
    expect(wsEndpoint).toMatch(/^ws:\/\/127\.0\.0\.1:\d+\/[\w-]{32,}$/);
  });

  it('runs the browsers of the same Playwright version as the test runner', () => {
    const image = compose.services.browsers?.image ?? '';
    const version = /^mcr\.microsoft\.com\/playwright:v(\d+\.\d+\.\d+)-/.exec(image)?.[1];
    expect(version).toBe(root.devDependencies['@playwright/test']);
  });

  it('runs every test in Chromium and in WebKit, once', () => {
    const projects = playwright.projects?.map(({ name, use }) => [name, use?.defaultBrowserType]);
    expect(projects).toEqual([
      ['pixel', 'chromium'],
      ['iphone', 'webkit'],
    ]);
    // A second try would hide a flaky test.
    expect(playwright.retries).toBe(0);
    expect(playwright.forbidOnly).toBe(true);
  });

  it('Renovate moves the image and the package in one PR', () => {
    const { packageRules } = JSON.parse(read('renovate.json')) as {
      packageRules: { matchPackageNames?: string[]; groupName?: string }[];
    };
    // The last matching rule names the group, so this one has to come after the general ones.
    const names = ['@playwright/test', 'mcr.microsoft.com/playwright'];
    const last = packageRules.at(-1);
    expect(last?.matchPackageNames).toEqual(expect.arrayContaining(names));
    expect(last?.groupName).toBeDefined();
  });
});

describe('[F2.6][B-4] inline scripts of the build', () => {
  const script = join(repoRoot, 'apps/web/scripts/csp-hashes.ts');
  const run = (html: string): { status: number | null; stdout: string; stderr: string } => {
    const dir = mkdtempSync(join(tmpdir(), 'myfridge-csp-'));
    try {
      const page = join(dir, 'page.html');
      writeFileSync(page, html);
      return spawnSync(process.execPath, [script, page], { encoding: 'utf8' });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it('prints an nginx map with the hash of every inline script', () => {
    // SHA-256 of `alert(1)`, from openssl: printf 'alert(1)' | openssl dgst -sha256 -binary | base64
    const hash = execFileSync('openssl', ['dgst', '-sha256', '-binary'], { input: 'alert(1)' });
    const { status, stdout } = run(
      '<!doctype html><script src="/a.js"></script><script>alert(1)</script>',
    );
    expect(status).toBe(0);
    expect(stdout).toContain(`'sha256-${hash.toString('base64')}'`);
    expect(stdout.match(/sha256-/g)).toHaveLength(1);
  });

  it.each([
    ['a page without an inline script', '<!doctype html><script src="/a.js"></script>'],
    ['an event handler', '<script>alert(1)</script><body onload="alert(1)">'],
    ['a style element', '<script>alert(1)</script><style>p{}</style>'],
    ['a style attribute', '<script>alert(1)</script><p style="color:red">x</p>'],
    [
      'a script from another host',
      '<script>alert(1)</script><script src="//cdn.example/a.js"></script>',
    ],
  ])('stops the build on %s', (_what, html) => {
    const { status, stderr } = run(html);
    expect(status).not.toBe(0);
    expect(stderr).toMatch(/csp-hashes: /);
  });
});

describe('[F2.6] type check of the Svelte components', () => {
  it('is a part of `pnpm typecheck`, and warnings fail it too', () => {
    expect(root.scripts.typecheck).toMatch(/--filter @myfridge\/web check\b/);
    const { scripts } = JSON.parse(read('apps/web/package.json')) as {
      scripts: Record<string, string>;
    };
    expect(scripts.check).toMatch(/svelte-check .*--fail-on-warnings/);
  });

  it('the tool rejects a component with a type error', () => {
    const { status, stdout } = spawnSync(
      join(repoRoot, 'apps/web/node_modules/.bin/svelte-check'),
      ['--no-tsconfig', '--workspace', join(repoRoot, 'tests/tooling/fixtures/svelte-check')],
      { encoding: 'utf8' },
    );
    expect(status).toBe(1);
    expect(stdout).toMatch(/type-error\.svelte[\s\S]*not assignable to type 'number'/);
  });
});
