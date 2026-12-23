// Passwords (SPEC A-1, D23, B-10; PLAN F2.1): Argon2id, and the rules a new password must meet.
import { readFileSync } from 'node:fs';
import { hash, verify } from '@node-rs/argon2';
import { ApiError } from './errors.ts';

export interface PasswordHasher {
  /** An encoded Argon2id hash with its own random salt. */
  hash: (password: string) => Promise<string>;
  verify: (hash: string, password: string) => Promise<boolean>;
}

/** OWASP Password Storage Cheat Sheet: 19 MiB, two passes, one lane. */
const ARGON2ID = {
  algorithm: 2, // Algorithm.Argon2id, a const enum that isolatedModules cannot read
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
};

export const argon2Passwords: PasswordHasher = {
  hash: (password) => hash(password, ARGON2ID),
  // The parameters come from the encoded hash.
  verify: (encoded, password) => verify(encoded, password),
};

/** At most `limit` hashes at once, the rest wait: 19 MiB each in a 256 MB container (B-10). */
export function limitConcurrency(hasher: PasswordHasher, limit: number): PasswordHasher {
  let running = 0;
  const waiting: (() => void)[] = [];
  const run = async <T>(work: () => Promise<T>): Promise<T> => {
    // A finished job hands its place over directly, so nobody can slip in between.
    if (running >= limit) await new Promise<void>((resolve) => waiting.push(resolve));
    else running += 1;
    try {
      return await work();
    } finally {
      const next = waiting.shift();
      if (next === undefined) running -= 1;
      else next();
    }
  };
  return {
    hash: (password) => run(() => hasher.hash(password)),
    verify: (encoded, password) => run(() => hasher.verify(encoded, password)),
  };
}

const MIN_LENGTH = 14;
const MAX_LENGTH = 128;
const APP_NAME = 'myfridge';

let commonPasswords: Set<string> | undefined;
/** Lower case; where the list comes from: apps/api/data/README.md. */
function isCommon(password: string): boolean {
  commonPasswords ??= new Set(
    readFileSync(new URL('../data/common-passwords.txt', import.meta.url), 'utf8')
      .trimEnd()
      .split('\n'),
  );
  return commonPasswords.has(password);
}

/** The same text typed on another keyboard may be encoded differently ("ż" or "z" + dot). */
export const normalizePassword = (password: string): string => password.normalize('NFC');

/** Refuses a new password that breaks the rules of D23, saying which one. */
export function checkNewPassword(password: string, username: string): void {
  const refuse = (reason: string): never => {
    throw new ApiError(400, 'weak_password', { details: { reason } });
  };
  const text = normalizePassword(password);
  const length = Array.from(text).length;
  if (length < MIN_LENGTH) refuse('too_short');
  if (length > MAX_LENGTH) refuse('too_long');
  const lower = text.toLowerCase();
  if (isCommon(lower)) refuse('common');
  if (lower.includes(APP_NAME)) refuse('contains_app_name');
  if (lower.includes(username)) refuse('contains_username');
}
