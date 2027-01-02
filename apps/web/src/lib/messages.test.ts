import { describe, expect, it } from 'vitest';
import { RequestError } from '#lib/api.ts';
import { messageFor, minutes } from '#lib/messages.ts';

describe('[F2.6][A-2] waiting time in words', () => {
  it.each([
    [0, '1 minutę'],
    [1, '1 minutę'],
    [60, '1 minutę'],
    [61, '2 minuty'],
    [240, '4 minuty'],
    [241, '5 minut'],
    [720, '12 minut'],
    [900, '15 minut'],
    [1320, '22 minuty'],
  ])('%i s: %s', (seconds, text) => {
    expect(minutes(seconds)).toBe(text);
  });

  it('is given for every limit, whatever its code', () => {
    for (const code of ['too_many_attempts', 'too_many_requests']) {
      expect(messageFor(new RequestError(code, 429, 120))).toBe(
        'Zbyt wiele prób. Spróbuj ponownie za 2 minuty.',
      );
    }
  });
});

describe('[F2.6][A-1] a refused password', () => {
  const refused = (reason?: string): string =>
    messageFor(new RequestError('weak_password', 400, undefined, reason));

  it('comes with the rule of D23 it breaks', () => {
    const reasons = ['too_short', 'too_long', 'common', 'contains_app_name', 'contains_username'];
    expect(refused('too_short')).toContain('14 znaków');
    expect(refused('too_long')).toContain('128 znaków');
    expect(new Set(reasons.map(refused)).size).toBe(reasons.length);
  });

  it('is explained in general when the rule is unknown', () => {
    for (const reason of [undefined, 'constructor', '<img src=x>']) {
      expect(refused(reason)).toBe('To hasło jest za słabe. Wybierz inne.');
    }
  });
});

describe('[F10.1][A-3] a phone locked after many wrong codes', () => {
  it('says what still works', () => {
    const text = messageFor(new RequestError('totp_locked', 403));
    expect(text).toContain('Użyj kodu zapasowego');
    // One to sign in and one to confirm the change.
    expect(text).toContain('kolejnym kodem zapasowym');
    expect(text).toContain('zmień hasło');
  });
});

describe('[F2.6][B-4] errors of the server on the screen', () => {
  it('never shows a code or a text it does not know', () => {
    for (const error of [
      new RequestError('internal_error', 500),
      new RequestError('constructor', 400),
      new RequestError('<img src=x>', 400),
      new Error('secret detail'),
      'secret detail',
    ]) {
      expect(messageFor(error)).toBe('Coś poszło nie tak. Spróbuj ponownie za chwilę.');
    }
  });
});
