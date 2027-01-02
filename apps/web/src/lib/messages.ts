import { RequestError } from '#lib/api.ts';

/** Refusals of the API in words; the rest is a failure the person can do nothing about. */
const MESSAGES: Readonly<Record<string, string>> = {
  offline: 'Brak połączenia z serwerem. Sprawdź sieć i spróbuj ponownie.',
  invalid_credentials: 'Nieprawidłowy login lub hasło.',
  invalid_code: 'Nieprawidłowy kod. Poczekaj na następny i spróbuj ponownie.',
  invalid_request: 'Sprawdź, czy wszystkie pola są wypełnione zgodnie z opisem.',
  username_taken: 'Ten login jest zajęty. Wybierz inny.',
  invalid_founder_code:
    'Kod założyciela jest nieważny: ma błąd, został już użyty albo minęły 24 godziny.',
  founder_code_required:
    'Do założenia gospodarstwa potrzebny jest kod założyciela od osoby, która prowadzi serwer.',
  invalid_invitation:
    'Zaproszenie jest nieważne: zostało użyte, odwołane albo wygasło. Poproś o nowe.',
  already_in_household: 'Należysz już do gospodarstwa. Najpierw z niego wyjdź.',
  invalid_reset_code: 'Nieprawidłowy login lub kod, albo kod wygasł. Kod jest ważny 15 minut.',
  wrong_password: 'Nieprawidłowe hasło.',
  step_up_failed: 'Nieprawidłowe hasło lub kod. Użyty kod nie zadziała drugi raz.',
  totp_locked:
    'Kody z telefonu są zablokowane po 100 błędnych próbach. Użyj kodu zapasowego, a potem zmień hasło i potwierdź to kolejnym kodem zapasowym. Bez nich poproś administratora o kod resetu hasła.',
  last_admin: 'To jedyny administrator gospodarstwa. Najpierw nadaj tę rolę innej osobie.',
  household_changed: 'Twoje gospodarstwo właśnie się zmieniło. Odśwież stronę i spróbuj ponownie.',
  totp_already_set: 'Drugi składnik jest już włączony. Odśwież stronę.',
  no_totp_setup: 'Konfiguracja została przerwana. Odśwież stronę i zacznij od nowa.',
};

/** The rules of D23, by the reason the API gives. */
const WEAK_PASSWORD: Readonly<Record<string, string>> = {
  too_short: 'Hasło musi mieć co najmniej 14 znaków.',
  too_long: 'Hasło może mieć najwyżej 128 znaków.',
  common: 'To hasło jest na liście popularnych haseł. Wybierz inne.',
  contains_app_name: 'Hasło nie może zawierać nazwy aplikacji.',
  contains_username: 'Hasło nie może zawierać loginu.',
};

const UNEXPECTED = 'Coś poszło nie tak. Spróbuj ponownie za chwilę.';

/** "1 minutę", "3 minuty", "12 minut"; rounded up, so the wait is never announced too short. */
export function minutes(seconds: number): string {
  const count = Math.max(1, Math.ceil(seconds / 60));
  const form = new Intl.PluralRules('pl').select(count);
  const word = form === 'one' ? 'minutę' : form === 'few' ? 'minuty' : 'minut';
  return `${String(count)} ${word}`;
}

/** Object.hasOwn: the key comes from an answer and must not find e.g. `constructor`. */
const lookUp = (texts: Readonly<Record<string, string>>, key: string): string | undefined =>
  Object.hasOwn(texts, key) ? texts[key] : undefined;

export function messageFor(error: unknown): string {
  if (!(error instanceof RequestError)) return UNEXPECTED;
  if (error.status === 429) {
    return `Zbyt wiele prób. Spróbuj ponownie za ${minutes(error.retryAfter ?? 60)}.`;
  }
  if (error.code === 'weak_password') {
    return lookUp(WEAK_PASSWORD, error.reason ?? '') ?? 'To hasło jest za słabe. Wybierz inne.';
  }
  return lookUp(MESSAGES, error.code) ?? UNEXPECTED;
}

/** Date and time of an answer of the API, e.g. "28.12.2026, 14:05". */
export const moment = (iso: string): string =>
  new Intl.DateTimeFormat('pl', { dateStyle: 'short', timeStyle: 'short' }).format(new Date(iso));
