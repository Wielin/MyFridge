// Request bodies shared by the API and the web client (SPEC D1, PLAN F2.2). Every object is
// strict: an unknown field, e.g. `role` or `householdId`, is an error, never ignored (B-3).
import { z } from 'zod';

/** What `parse` throws, so that callers need no dependency of their own. */
export { ZodError } from 'zod';

/** Same rule as the users.username CHECK constraint; upper case is folded first (A-1). */
const username = z
  .string()
  .toLowerCase()
  .regex(/^[a-z0-9][a-z0-9._-]{2,31}$/);
/**
 * One line of text that people see. No control characters (PostgreSQL refuses U+0000) and no
 * direction overrides, which can make one name look like another.
 */
const label = z
  .string()
  .trim()
  .min(1)
  .max(100)
  .regex(/^[^\p{Cc}\u202a-\u202e\u2066-\u2069]*$/u);
/** Longer than any accepted password; the rules themselves are checked on the server (D23). */
const password = z.string().min(1).max(1024);
const founderCode = z.string().min(1).max(128);

export const registerBody = z.strictObject({
  founderCode,
  username,
  displayName: label,
  password,
});
export const loginBody = z.strictObject({ username, password });
export const logoutBody = z.strictObject({});
export const changePasswordBody = z.strictObject({
  currentPassword: password,
  newPassword: password,
});
export const createHouseholdBody = z.strictObject({
  name: label,
  founderCode: founderCode.optional(),
});
export const renameHouseholdBody = z.strictObject({ name: label });
export const householdParams = z.strictObject({ householdId: z.uuid() });
