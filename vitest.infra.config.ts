// Docker-backed checks (PLAN F0.3): container hardening and egress on the real stack.
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/**/*.docker.test.ts'],
    testTimeout: 60_000,
    // One compose project per run; files must not start stacks in parallel.
    fileParallelism: false,
  },
});
