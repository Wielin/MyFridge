# ADR 0006: Model RLS i konteksty dostępu do bazy

- Status: przyjęta
- Data: 2026-12-20
- Faza: F1.2
- Wymagania: B-1, B-2, K2, A-1, A-5, A-7, A-8, A-11, D-4

## Kontekst

SPEC B-2 wymaga RLS na każdej tabeli z `household_id` i kontekstu ustawianego wyłącznie w
transakcji (`set_config(..., true)`), bo pula połączeń przenosi ustawienia sesyjne między
żądaniami (K2). Tabele `users` i `sessions` nie mają `household_id`, a trzymają loginy i dane
logowania. Logowanie i odczyt sesji dzieją się, zanim wiadomo, kim jest użytkownik i w którym
jest gospodarstwie. Aplikacja nie przechowuje adresów e-mail; logowanie to login i hasło (SPEC
A-1, A-6, zmiana z 2026-12-20). RLS ma być drugą warstwą: błąd w API (np. identyfikator
gospodarstwa wzięty z żądania zamiast z sesji) nie może otworzyć cudzych danych.

## Decyzja

1. **RLS włączone i wymuszone (`FORCE`) na każdej tabeli aplikacji**, także na `users`,
   `user_credentials` i `sessions`. Rola właściciela też podlega politykom i bez kontekstu widzi
   0 wierszy; jedyny wyjątek to odczyt i usuwanie wpisów audytu starszych niż 90 dni (D-4, F6.1).
   Polityki są przypisane do konkretnych ról (`to myfridge_app`).
2. **Dwanaście kontekstów, jeden moduł** (`apps/api/src/db/context.ts`), każdy to jedna transakcja z
   ustawieniami lokalnymi:

   | Kontekst                                       | Ustawienia                                                                                  | Widać i wolno                                                                                        |
   | ---------------------------------------------- | ------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
   | `withHousehold(household, user)`               | `app.household_id`, `app.user_id`, `app.household_role`                                     | dane gospodarstwa, jego członkowie i ich konta (bez hashy haseł), własne sesje; admin więcej (pkt 3) |
   | `withNewHousehold(user)`                       | nowy losowy `app.household_id`, rola `admin`, `app.user_id`                                 | utworzenie gospodarstwa i własnego członkostwa admina (A-5)                                          |
   | `withUser(user)`                               | `app.user_id`                                                                               | własne konto, własne członkostwa i ich gospodarstwa (wybór gospodarstwa), bez zmian członkostw       |
   | `withLogin(username)`                          | `app.login_username`                                                                        | dokładnie jedno konto o tym loginie i jego hash (sprawdzenie hasła, rejestracja)                     |
   | `withSession(tokenHash)`                       | `app.session_token_hash` (SHA-256)                                                          | dokładnie jedna sesja o tym hashu (odczyt, przedłużenie, wylogowanie)                                |
   | `withFounderCode(codeHash)`                    | `app.founder_code_hash` (SHA-256)                                                           | dokładnie jeden kod założyciela o tym hashu (utworzenie w CLI, odczyt), dodany w F2.1                |
   | `withRegistration(username, codeHash)`         | `app.login_username`, `app.founder_code_hash`, nowy losowy `app.user_id`                    | nowe konto, jego hash i prawo do gospodarstwa oraz zużycie tego kodu, w jednej transakcji (F2.1)     |
   | `withInvitation(tokenHash)`                    | `app.invitation_token_hash` (SHA-256)                                                       | dokładnie jedno zaproszenie o tym hashu (F2.4, ADR 0009)                                             |
   | `withJoining(user, tokenHash)`                 | `app.user_id`, `app.invitation_token_hash`, `app.household_id` z zaproszenia                | własne członkostwo domownika w gospodarstwie z ważnego zaproszenia i zużycie tego zaproszenia (F2.4) |
   | `withInvitedRegistration(username, tokenHash)` | jak wyżej oraz `app.login_username`, nowy losowy `app.user_id`                              | to samo dla konta, które powstaje w tej transakcji (F2.4)                                            |
   | `withPasswordReset(username, codeHash)`        | `app.login_username`, `app.reset_code_hash` (SHA-256), potem `app.user_id` właściciela kodu | kod resetu wystawiony dla tego loginu i własne dane tego konta (F2.5, ADR 0010)                      |
   | `withAdminReset(username)`                     | `app.login_username`, potem `app.household_id` i `app.admin_reset_user_id`                  | tylko CLI: utworzenie kodu resetu dla admina gospodarstwa (F2.5, ADR 0010)                           |

3. **Członkostwo i rola są sprawdzane w bazie.** `withHousehold` w tej samej transakcji czyta
   członkostwo pary (gospodarstwo, użytkownik); brak wiersza kończy się `NotAMemberError` przed
   jakąkolwiek pracą. Dopiero potem ustawia `app.household_role` z odczytanej roli. Polityki
   pozwalają tylko adminowi zmieniać role i usuwać członków, zmieniać nazwę i usuwać gospodarstwo
   oraz widzieć i usuwać sesje członków (A-8). Domownik może usunąć tylko własne członkostwo
   (wyjście z gospodarstwa). Reguła ostatniego admina (A-7) zostaje w API. Każdy dodaje
   wyłącznie własne członkostwo (D21, zmiana z F2.4): admina w gospodarstwie utworzonym w tej samej
   transakcji albo domownika z ważnym zaproszeniem. Admin nikogo nie dopisuje.
4. **Hashe haseł w osobnej tabeli `user_credentials`**, widocznej tylko dla właściciela konta i
   kontekstu logowania tego konta. RLS działa na wierszach, nie na kolumnach, więc wspólna tabela
   pokazałaby domownikom nawzajem swoje hashe.
5. **Konta zmienia tylko ich właściciel** (`users`, `user_credentials`: `UPDATE` i `DELETE` tylko
   dla `app.user_id`).
6. **Audyt:** aplikacja zapisuje zdarzenia swojego gospodarstwa albo bez gospodarstwa (np.
   nieudane logowanie), nigdy z cudzym `actor_user_id`; czyta tylko zdarzenia swojego
   gospodarstwa. Zdarzenia bez gospodarstwa zapisuje się bez `RETURNING`.
7. **Identyfikatory są sprawdzane przed pierwszym zapytaniem** (UUID, reguła loginu, 32 bajty
   hashu). Wartości kontekstu odczytują funkcje SQL `app_*()` (bez `SECURITY DEFINER`, ze stałym
   `search_path`); pusty lub brakujący kontekst daje `NULL`, więc żaden wiersz nie pasuje.
8. **Jedyny punkt dostępu egzekwuje linter** (`eslint.config.js`): poza `apps/api/src/db`, w
   `apps/**` i `packages/**`, nie da się zaimportować sterownika (statycznie, dynamicznie ani przez
   reeksport, także przez `require` i `createRequire`), użyć `sql.raw` (również jako
   `sql['raw']` lub przez destrukturyzację), wywołać `execute` na transakcji (także jako
   `tx['execute']`), sięgnąć do `tx._` ani zapisać tekstu z `set_config` lub nazwą ustawienia
   `app.*`, niezależnie od wielkości liter. `sql` nie może zmienić nazwy (alias, kopia, import
   przestrzeni nazw `drizzle-orm`), a dynamiczny import musi mieć nazwę modułu wpisaną wprost,
   bo inaczej reguły by ich nie rozpoznały. Moduł bazy nie eksportuje klienta.

## Rozważone alternatywy

- **`users` i `sessions` bez RLS, ochrona tylko w API:** prościej, ale jeden błąd w zapytaniu
  ujawniłby loginy i hashe innego gospodarstwa. Odrzucone (decyzja właściciela).
- **Zaufanie do pary (gospodarstwo, użytkownik) podanej przez API:** RLS nie chroniłoby przed
  najgroźniejszym błędem API, czyli identyfikatorem gospodarstwa z żądania. Odrzucone po
  przeglądzie bezpieczeństwa F1.2.
- **Sprawdzanie członkostwa w samych politykach:** polityka `memberships` odwołująca się do
  `memberships` kończy się rekursją; funkcja `SECURITY DEFINER` wymagałaby roli z `BYPASSRLS` albo
  wyłączenia `FORCE`. Odrzucone na rzecz odczytu w helperze i roli w ustawieniu lokalnym.
- **Osobna tabela zdarzeń uwierzytelniania bez RLS:** dwie tabele audytu do retencji i eksportu.
  Odrzucone.
- **Test architektury skanujący importy zamiast reguły lintera:** dubluje ESLint, który już
  działa w CI i w edytorze. Odrzucone; regułę pilnują fikstury w `tests/tooling/fixtures`.

## Konsekwencje

- Każde zapytanie aplikacji wymaga wyboru kontekstu; zapytanie bez niego zwraca 0 wierszy
  zamiast cudzych danych (fail closed).
- RLS chroni przed błędem logiki, nie przed wstrzyknięciem SQL: każda rola może wywołać
  `set_config`. Pierwszą linią obrony są zapytania parametryzowane (Drizzle, postgres.js).
- `UPDATE` i `DELETE` bez `WHERE` podlegają tylko politykom `UPDATE`/`DELETE` (bez polityki
  `SELECT`), więc te polityki muszą być szczelne same; testy sprawdzają to dla
  każdej tabeli z politykami `UPDATE` lub `DELETE` dla `myfridge_app`.
- Odmowa w środku transakcji przerywa całą jednostkę pracy; API traktuje ją jako błąd całej
  operacji. `INSERT ... RETURNING` wymaga, żeby nowy wiersz był widoczny w tym samym kontekście.
- Admin widzi hashe tokenów sesji członków swojego gospodarstwa (potrzebne do A-8); hash nie
  pozwala się zalogować. Konto należy najwyżej do jednego gospodarstwa (D22), czego pilnuje
  ograniczenie `memberships_one_household` w bazie (F2.2), więc admin nie sięga przez wspólną osobę
  do drugiego gospodarstwa.
- Linter wychwytuje typowe pomyłki, nie celowe obejście: nazwę ustawienia sklejoną z kawałków
  i podaną jako parametr szablonu `sql` w zwykłym zapytaniu można przemycić. To ryzyko
  szczątkowe, pilnowane przeglądem kodu; model zagrożeń nie zakłada złośliwego programisty.
- Dziennik audytu gospodarstwa czyta każdy jego członek. SPEC D-4 nie ogranicza odczytu do
  admina; zawężenie, jeśli będzie potrzebne, to jedna zmiana polityki `audit_select` przy
  ekranie dziennika.
- Obowiązki dla Etapu 2 (API): `household_id` zawsze z sesji (B-1); ostatni admin (A-7);
  przy usuwaniu domownika najpierw sesje, potem członkostwo (A-8); jednolite odpowiedzi i
  fikcyjny hash przy logowaniu i rejestracji (enumeracja kont, A-2); dołączenie z zaproszenia
  ma własne konteksty (F2.4, ADR 0009), tak samo reset hasła kodem i awaryjne CLI (F2.5, ADR 0010). `NotAMemberError` API mapuje na jeden kod dla
  gospodarstwa nieistniejącego i obcego.
- **Kod założyciela (F2.1, D20):** tabela `founder_codes` ma politykę tylko dla własnego kontekstu,
  więc żaden kontekst żądania, także admina gospodarstwa, nie wypisze ani nie utworzy kodów. Nie
  chroni to przed błędem, w którym API samo wywoła `withFounderCode` z wymyślonym hashem: tworzenie
  kodów należy wyłącznie do CLI. `myfridge_app` nie ma prawa `UPDATE`, a baza odrzuca
  ważność ponad 24 h i cudzy czas utworzenia, więc kodu nie da się przedłużyć. Zużycie kodu to jego
  usunięcie: z dwóch równoległych transakcji wiersz znajduje jedna.
- **Prawo do gospodarstwa (F2.1, D20):** `household_grants` ma wiersz dla konta założonego kodem.
  Polityka pozwala go dodać tylko w transakcji, w której powstaje konto, więc zalogowana osoba nie
  nada prawa sobie ani innym. `withNewHousehold` przyjmuje opcjonalnie hash kodu dla konta bez prawa.
- **Liczniki logowań (F2.1, A-2):** `login_attempts` widzi i zmienia tylko kontekst logowania danego
  loginu. Każdy kontekst może natomiast usunąć liczniki starsze niż doba, żeby zgadywanie loginów nie
  zapełniło tabeli.
- **TOTP i kody zapasowe (F2.3, D21):** `totp_credentials` i `backup_codes` widzi i zmienia tylko
  właściciel konta (`app.user_id`), także w kontekście admina gospodarstwa. Aplikacja nie ma prawa
  `DELETE` na `totp_credentials`.
- Migracje z danymi jako `myfridge_owner` też podlegają politykom; będą wymagały własnej polityki
  albo opisanego wyjątku.
