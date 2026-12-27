import { RequestError } from '#lib/api.ts';

/** Refusals of the API in words; the rest is a failure the person can do nothing about. */
const MESSAGES: Readonly<Record<string, string>> = {
  offline: 'Brak połączenia z serwerem. Sprawdź sieć i spróbuj ponownie.',
  invalid_credentials: 'Nieprawidłowy login lub hasło.',
  invalid_code: 'Nieprawidłowy kod. Poczekaj na następny i spróbuj ponownie.',
};

const UNEXPECTED = 'Coś poszło nie tak. Spróbuj ponownie za chwilę.';

/** "1 minutę", "3 minuty", "12 minut"; rounded up, so the wait is never announced too short. */
export function minutes(seconds: number): string {
  const count = Math.max(1, Math.ceil(seconds / 60));
  const form = new Intl.PluralRules('pl').select(count);
  const word = form === 'one' ? 'minutę' : form === 'few' ? 'minuty' : 'minut';
  return `${String(count)} ${word}`;
}

export function messageFor(error: unknown): string {
  if (!(error instanceof RequestError)) return UNEXPECTED;
  if (error.status === 429) {
    return `Zbyt wiele prób. Spróbuj ponownie za ${minutes(error.retryAfter ?? 60)}.`;
  }
  // Object.hasOwn: the code comes from an answer and must not find e.g. `constructor`.
  return Object.hasOwn(MESSAGES, error.code) ? (MESSAGES[error.code] ?? UNEXPECTED) : UNEXPECTED;
}
