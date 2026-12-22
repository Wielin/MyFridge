// Negative fixture (PLAN F1.2, SPEC B-2): other ways of reaching a database driver from
// application code. Every marked line must be rejected by the lint rule.
// @ts-expect-error -- negative fixture: the package is not installed
import { Pool } from 'pg'; // line 4
import { drizzle } from 'drizzle-orm/node-postgres'; // line 5
export { default as driver } from 'postgres'; // line 6

export const pool: unknown = Pool;
export const orm: unknown = drizzle;
export const lazy = (): Promise<unknown> => import('postgres'); // line 10
