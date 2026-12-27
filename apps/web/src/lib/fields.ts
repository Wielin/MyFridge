// Attributes that tell phones and password managers what a field is for.
const asTyped = { autocapitalize: 'none', spellcheck: false } as const;

export const usernameField = { name: 'username', autocomplete: 'username', ...asTyped } as const;
/** From the phone, or a backup code. */
export const oneTimeCodeField = {
  name: 'code',
  autocomplete: 'one-time-code',
  ...asTyped,
} as const;
/** A long code to paste: of a founder or for a password reset. */
export const pastedCodeField = { autocomplete: 'off', ...asTyped } as const;
