// Guards the security-relevant lint rules from PLAN F0.1 (B-7 tooling, XSS ban on {@html}).
// If someone weakens eslint.config.js, these tests fail.
import { fileURLToPath } from 'node:url';
import { ESLint } from 'eslint';
import { describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const fixture = (name: string): string =>
  fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

// Fixtures are excluded from `pnpm lint`; `ignore: false` lints them anyway.
const eslint = new ESLint({ cwd: repoRoot, ignore: false });

async function lint(name: string): Promise<ESLint.LintResult> {
  const [result] = await eslint.lintFiles([fixture(name)]);
  if (result === undefined) {
    throw new Error(`ESLint returned no result for ${name}`);
  }
  return result;
}

function ruleIds(result: ESLint.LintResult): (string | null)[] {
  return result.messages.map((message) => message.ruleId);
}

describe('eslint security rules', () => {
  it('[F0.1][B-4] rejects {@html} in Svelte components', async () => {
    const result = await lint('at-html.svelte');
    expect(ruleIds(result)).toContain('svelte/no-at-html-tags');
    expect(result.errorCount).toBeGreaterThan(0);
  });

  it('rejects explicit any in TypeScript', async () => {
    const result = await lint('explicit-any.ts');
    expect(ruleIds(result)).toContain('@typescript-eslint/no-explicit-any');
    expect(result.errorCount).toBeGreaterThan(0);
  });

  it('[F1.2][B-2] rejects database driver imports outside apps/api/src/db', async () => {
    const result = await lint('apps/api/src/routes/direct-db.ts');
    const restricted = result.messages.filter((m) => m.ruleId === 'no-restricted-imports');
    // Both the driver (postgres) and the Drizzle driver binding (drizzle-orm/postgres-js).
    expect(restricted).toHaveLength(2);
    expect(restricted[0]?.message).toMatch(/withHousehold/);
  });

  const flaggedLines = (result: ESLint.LintResult, rules: string[]): number[] =>
    [
      ...new Set(result.messages.filter((m) => rules.includes(m.ruleId ?? '')).map((m) => m.line)),
    ].sort((x, y) => x - y);

  it('[F1.2][B-2] rejects other drivers, re-exports and dynamic imports outside apps/api/src/db', async () => {
    const result = await lint('apps/api/src/routes/other-drivers.ts');
    expect(flaggedLines(result, ['no-restricted-imports', 'no-restricted-syntax'])).toEqual([
      4, 5, 6, 10,
    ]);
  });

  it('[F1.2][B-2] rejects raw SQL and RLS context settings outside apps/api/src/db', async () => {
    const result = await lint('apps/web/src/raw-context.ts');
    expect(flaggedLines(result, ['no-restricted-syntax'])).toEqual([5, 6, 7]);
  });

  it('[F1.2][B-2] rejects raw execution and other ways out of the context transaction', async () => {
    const result = await lint('apps/api/src/routes/tx-escape.ts');
    expect(flaggedLines(result, ['no-restricted-imports', 'no-restricted-syntax'])).toEqual([
      3, 9, 10, 11, 12,
    ]);
  });

  it('[F1.2][B-2] rejects a database driver in shared packages', async () => {
    const result = await lint('packages/example/src/direct.ts');
    expect(flaggedLines(result, ['no-restricted-imports'])).toEqual([2]);
  });

  it('[F1.2][B-2] allows the driver inside apps/api/src/db, the single access point', async () => {
    const result = await lint('apps/api/src/db/allowed.ts');
    expect(result.messages.filter((m) => m.ruleId === 'no-restricted-imports')).toEqual([]);
  });

  it.each(['clean.ts', 'clean.svelte'])('accepts clean file %s', async (name) => {
    const result = await lint(name);
    expect(result.fatalErrorCount).toBe(0);
    expect(result.messages).toEqual([]);
  });
});
