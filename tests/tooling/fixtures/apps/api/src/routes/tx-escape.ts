// Negative fixture (PLAN F1.2, SPEC B-2, ADR 0006): ways out of the context transaction.
// Every marked line must be rejected by the lint rule.
import { createRequire } from 'node:module'; // line 3
import { sql } from 'drizzle-orm';

declare const tx: { execute: (query: unknown) => Promise<unknown> };
const role = ['admin'];

export const forge = (): Promise<unknown> => tx.execute(sql`select ${role[0]}`); // line 9
export const computed: unknown = sql['raw']; // line 10
export const { raw } = sql; // line 11
export const loader = createRequire(import.meta.url); // line 12
