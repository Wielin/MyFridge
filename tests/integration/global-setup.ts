// One PostgreSQL container per `pnpm test:integration` run; every test file creates its own
// database in it (helpers/db.ts).
import type { TestProject } from 'vitest/node';
import { startPostgres } from './helpers/postgres-container.ts';

declare module 'vitest' {
  export interface ProvidedContext {
    pgAdminUrl: string;
  }
}

export default async function setup(project: TestProject): Promise<() => void> {
  const container = await startPostgres();
  project.provide('pgAdminUrl', container.url);
  return container.stop;
}
