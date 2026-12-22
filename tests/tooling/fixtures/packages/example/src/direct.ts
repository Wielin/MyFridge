// Negative fixture (PLAN F1.2, SPEC B-2): shared packages must not reach the database either.
import postgres from 'postgres'; // line 2

export const client: unknown = postgres;
