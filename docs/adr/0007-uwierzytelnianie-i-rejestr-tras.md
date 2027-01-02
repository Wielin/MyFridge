# ADR 0007: Uwierzytelnianie, limity i rejestr tras

- Status: przyjęta
- Data: 2026-12-23
- Faza: F2.1, F2.2 (blok A2)
- Wymagania: A-1, A-2, A-5, B-1, B-3, B-5, B-10, D20, D22, D23

## Kontekst

SPEC wymaga haseł z Argon2id, sesji po stronie serwera, limitów prób per konto i per IP oraz testu
dostępu do cudzych zasobów na każdej trasie. SPEC §5 (K3) wskazuje samodzielnie napisane
uwierzytelnianie jako ryzyko, więc każda reguła ma jedno miejsce w kodzie i własny test. Limity i
sesje muszą dać się sprawdzić na sterowanym zegarze.

## Decyzja

1. **Zasady wspólne dla każdej trasy są w jednym hooku** (`apps/api/src/app.ts`), przed odczytem treści:
   `Cache-Control: no-store`, limit żądań, `Origin` dla metod zmieniających stan (brak nagłówka też
   daje 403), sesja.
2. **Rejestr tras.** Każda trasa podaje w `config.access`, kto może ją wywołać: `public`, `account` (z
   powodem) albo `household` (z rolą i listą identyfikatorów od klienta). Z tego samego wpisu
   korzysta kod (sesja, rola) i test IDOR. Trasa bez wpisu odpowiada błędem 500 i oblewa test.
3. **Sesja:** losowy token 256 bitów w ciasteczku `__Host-session`, w bazie jego SHA-256. Wygasa po 7
   dniach bezczynności i najpóźniej 30 dni od zalogowania. Nowy identyfikator po logowaniu, po utworzeniu gospodarstwa i po zmianie hasła; dwa ostatnie nie przedłużają 30 dni.
   To odstępstwo od NIST SP 800-63B-4, który dla kont z drugim składnikiem zaleca 24 h i 1 h bezczynności
   (30 dni to zalecenie dla kont z samym hasłem). Aplikacja służy domownikom na ich własnych telefonach, po
   kilka razy dziennie, a codzienne logowanie skłaniałoby do słabszych haseł. Ryzyko ograniczają: step-up
   ważny 5 minut przed akcjami wrażliwymi (ADR 0008), ciasteczko niedostępne dla skryptów oraz kończenie
   innych sesji przy zmianie hasła, telefonu i kodów zapasowych.
4. **Hasła:** Argon2id (19 MiB, 2 przebiegi, OWASP), najwyżej 4 obliczenia naraz, reszta czeka. Hasło
   jest sprowadzane do postaci NFC, żeby „ż” z różnych klawiatur było tym samym znakiem.
5. **Limit prób:** próba liczy się jako nieudana przed sprawdzeniem hasła i jest cofana, gdy hasło
   było dobre, więc równoległe próby nie obchodzą limitu. Od 5. porażki blokada 1, 2, 4, 8 i dalej po
   15 minut; 15 spokojnych minut zeruje licznik. Dobre hasło zeruje licznik konta, ale nie adresu,
   inaczej własne konto odnawiałoby próby na cudzych. Publiczny adres IPv6 liczy się jako cała sieć `/64`, a prywatny (LAN, Tailscale) osobno, bo tam jedno `/64` mają wszystkie urządzenia.
6. **Liczniki:** per konto w bazie (przetrwają restart, także dla nieistniejących loginów), per adres
   i limit żądań (300 na minutę) w pamięci procesu, bo działa jeden proces API, a baza nie
   przechowuje adresów.
   **Osobny licznik w sesji** (bramka bezpieczeństwa 1, ustalenie U6, decyzja właściciela z 2027-01-01):
   zmiana hasła, step-up, włączenie TOTP i usunięcie konta liczą próby pod kluczem `session:<id konta>`, z tymi
   samymi limitami i bez licznika adresu. Liczniki logowania może zapełnić każdy, kto zna login, więc wspólny
   pozwalał domownikowi trwale odebrać adminowi step-up, a z nim usunięcie tego domownika. Polityka RLS
   dopuszcza do licznika sesji tylko kontekst tego konta.
7. **Zależności:** `@node-rs/argon2` i `zod`. Ciasteczka i limity to kilkadziesiąt linii własnego kodu.

## Rozważone alternatywy

- **`@fastify/cookie`, `@fastify/session`, `@fastify/rate-limit`:** trzy paczki z zależnościami przechodnimi
  na jedno ciasteczko i dwa liczniki; limit z wtyczki nie przyjmuje zegara z testu. Odrzucone (B-7).
- **`node:crypto` `argon2`** zamiast paczki: SPEC K3 i PLAN wskazują `@node-rs/argon2`. Do rozważenia, gdy
  interfejs w Node będzie stabilny.
- **Licznik per adres w bazie:** wymagałby przechowywania adresów lub ich hashy. Odrzucone.
- **Opóźnianie odpowiedzi zamiast 429:** trzyma otwarte połączenia, co ułatwia wyczerpanie zasobów.
  Odrzucone.

## Konsekwencje

- Posiadacz ważnego kodu założyciela może sprawdzać, które loginy są zajęte (409 nie zużywa kodu, żeby
  literówka nie kosztowała nowego kodu). Przyjęte: kod dostaje od właściciela serwera zaufana osoba i
  działa on najwyżej 24 h.
- Restart API zeruje liczniki adresów, ale nie kont.
- Kto zna sam login, może blokować nowe logowanie i reset hasła, za każdym razem najwyżej na 15 minut, ale automat
  odnowi blokadę bez końca (ustalenie U10). Otwartej sesji to nie dotyka. Kto nie ma otwartej sesji, wejdzie
  dopiero po odcięciu napastnika na reverse proxy lub zaporze; dostęp tylko przez Tailscale lub LAN ogranicza, kto może to zrobić.
- Hasło w sesji ma te same limity co logowanie, więc skradziona sesja nie służy do zgadywania hasła. Kto
  ma skradzioną sesję, zyskuje najwyżej drugie tyle prób i może nimi blokować akcje wrażliwe właściciela.
- Drugi proces API wymagałby przeniesienia liczników z pamięci.
