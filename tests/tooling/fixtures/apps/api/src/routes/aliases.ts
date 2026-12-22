// Negative fixture (PLAN F1.2, SPEC B-2, ADR 0006): the same escapes under another name or
// spelling. Every marked line must be rejected by the lint rule.
import { sql, sql as q } from 'drizzle-orm'; // line 3
import * as orm from 'drizzle-orm'; // line 4
export { sql as renamed } from 'drizzle-orm'; // line 5

declare const tx: { execute: (query: unknown) => Promise<unknown>; _: { session: unknown } };

export const aliased: unknown = q.raw('select 1'); // line 9
export const namespaced: unknown = orm.sql.raw('select 1'); // line 10
export const copy = sql; // line 11
export const computed = (): Promise<unknown> => tx['execute'](sql`select 1`); // line 12
export const { execute } = tx; // line 13
export const internals: unknown = tx._.session; // line 14
export const upperCase = sql`select SET_CONFIG(${'x'}, ${'y'}, false)`; // line 15
export const setting = 'SET APP.Household_Id = 1'; // line 16
export const template = (): Promise<unknown> => import(`postgres`); // line 17
