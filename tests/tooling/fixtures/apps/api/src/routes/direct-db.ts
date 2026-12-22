// Negative fixture (PLAN F1.2, SPEC B-2): application code outside apps/api/src/db reaches the
// database driver directly, bypassing withHousehold. The lint rule must reject both imports.
import { drizzle } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';

export const db = drizzle(postgres('postgres://localhost/myfridge'));
