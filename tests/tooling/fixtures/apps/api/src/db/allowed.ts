// Positive fixture (PLAN F1.2): the database module itself may use the driver.
import { drizzle } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';

export const db = drizzle(postgres('postgres://localhost/myfridge'));
