// Integration tests against a real PostgreSQL 16 (PLAN F1.1, F1.3; no database mocks).
// Needs Docker. Run with `pnpm test:integration` (excluded from `pnpm test`).
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/integration/**/*.test.ts'],
    globalSetup: ['tests/integration/global-setup.ts'],
    testTimeout: 30_000,
    hookTimeout: 90_000,
    // Roles are cluster-wide: files must not bootstrap them at the same time.
    fileParallelism: false,
  },
});
