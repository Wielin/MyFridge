// Founder codes (SPEC A-1, A-5, D20; PLAN F2.1): one-time, valid for 24 hours, stored as a hash.
import { createHash, randomBytes } from 'node:crypto';
import { sql } from 'drizzle-orm';
import type { Database } from './db/context.ts';
import { founderCodes } from './db/schema.ts';

/** 256 bits: a plain SHA-256 is enough, there is nothing to guess (unlike a password). */
const CODE_BYTES = 32;

/** SHA-256 of the code as printed: the form kept in the database. */
export const founderCodeHash = (code: string): Buffer => createHash('sha256').update(code).digest();

/** Stores a new code and returns it; the only moment the code itself exists on the server. */
export async function createFounderCode(database: Database): Promise<string> {
  const code = randomBytes(CODE_BYTES).toString('base64url');
  const codeHash = founderCodeHash(code);
  await database.withFounderCode(codeHash, (tx) =>
    // The database clock on both ends: created_at defaults to the same now().
    tx.insert(founderCodes).values({ codeHash, expiresAt: sql`now() + interval '24 hours'` }),
  );
  return code;
}
