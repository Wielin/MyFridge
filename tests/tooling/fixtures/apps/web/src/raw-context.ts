// Negative fixture (PLAN F1.2, SPEC B-2): raw SQL and RLS context settings outside
// apps/api/src/db. Every marked line must be rejected by the lint rule.
import { sql } from 'drizzle-orm';

export const raw = sql.raw('select 1'); // line 5
export const forged = sql`select set_config('app.household_id', ${'x'}, false)`; // line 6
export const name = 'app.user_id'; // line 7
