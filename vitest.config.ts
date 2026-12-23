import { configDefaults, defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/**/*.test.ts', '{apps,packages}/*/src/**/*.test.ts'],
    // Tests that need Docker run separately: `pnpm test:infra` (vitest.infra.config.ts) and
    // `pnpm test:integration` (vitest.integration.config.ts).
    exclude: [
      ...configDefaults.exclude,
      '**/*.docker.test.ts',
      'tests/integration/**',
      'tests/security/api/**',
    ],
    // Type-aware linting in tests/tooling is slow on a cold start.
    testTimeout: 30_000,
  },
});
