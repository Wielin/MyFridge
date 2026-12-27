# ADR 0011: CSP dla SvelteKit i testy E2E na prawdziwym stosie

- Status: przyjęta
- Data: 2026-12-27
- Faza: F2.6
- Wymagania: A-1, A-3, A-6, B-4, B-7, B-8, N-2, D2, K1, K15, ZN7, ZN9

## Kontekst

B-4 wymaga CSP bez `unsafe-inline` dla skryptów. `adapter-static` umieszcza jednak w stronie skrypt
startowy inline, którego treść zmienia się z każdym buildem (nazwy plików zawierają skrót treści).
SvelteKit nie ma opcji, która wyniosłaby go do pliku. Sam potrafi dopisać CSP, ale przy statycznym
buildzie tylko w znaczniku `meta`, a tam przeglądarki ignorują `frame-ancestors` (ZN9).

Testy E2E mają działać na obrazach ze stosu. WebKit 27.2 nie zapisuje ciasteczka `Secure` ze strony
`http://localhost` (sprawdzone 2026-12-27; Chromium je przyjmuje), więc logowanie w emulacji iPhone'a
nie zadziała bez TLS.

## Decyzja

1. **Polityka jest w nagłówku z `infra/nginx/web.conf`**, na każdej odpowiedzi, także API i błędach:
   `default-src`, `connect-src` i `worker-src` równe `'self'`, `object-src` i `base-uri` równe `'none'`,
   `form-action 'self'`, `frame-ancestors 'none'`. Do `script-src 'self'` dochodzi tylko skrót SHA-256
   skryptu startowego.
2. **Skrót liczy build obrazu** z tej samej strony, którą potem serwuje `web`
   (`apps/web/scripts/csp-hashes.ts`), i zapisuje go jako mapę nginx. Bez tego pliku nginx nie wstaje.
   Skrypt przerywa build, gdy strona zawiera coś, co polityka zablokuje: styl inline, atrybut `on*`
   albo skrypt z innego adresu.
3. **Style też tylko z plików.** Jedyny styl inline miał element SvelteKit czytający tytuły stron
   czytnikom ekranu. Build usuwa ten atrybut (`vite.config.ts`), a te same reguły są w `app.css`.
4. **`'wasm-unsafe-eval'` dochodzi dopiero w F7.3**, razem z OCR. SPEC B-4 go dopuszcza, bo Tesseract.js
   uruchamia WebAssembly, a przeglądarki bez tego słowa blokują jego kompilację. Jest to wyjątek węższy
   niż `'unsafe-eval'`: nie pozwala wykonać tekstu jako JavaScriptu. Do F7.3 nic z niego nie korzysta.
5. **Pozostałe nagłówki:** `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
   `Referrer-Policy: no-referrer`. Strona ma `Cache-Control: no-store`, a pliki ze skrótem treści w
   nazwie są przechowywane przez rok. Brakujący plik to 404, nigdy strona aplikacji.
   Wszystkie `add_header` są na poziomie `server`, bo jeden taki wpis w `location` kasuje pozostałe.
6. **Wylogowanie ma jedno miejsce czyszczenia danych** (`apps/web/src/lib/logout.ts`) i kończy się
   wczytaniem nowego dokumentu, więc żadna zmienna aplikacji go nie przeżywa (ZN7). F4.2 i F5.1
   dopisują swoje dane w tym miejscu. Karty jednej przeglądarki mają wspólną sesję, więc o wylogowaniu,
   zalogowaniu oraz dołączeniu do gospodarstwa i wyjściu z niego pozostałe dowiadują się przez
   `BroadcastChannel` (`apps/web/src/lib/tabs.ts`) i wczytują się od nowa.
7. **E2E (`pnpm test:e2e`)** stawia osobny projekt Compose z tych samych obrazów i dokłada dwie usługi
   testowe: `tls` (nginx w roli zewnętrznego reverse proxy z ADR 0004) i `browsers` (Chromium i WebKit z
   obrazu Playwright). W kodzie aplikacji nie ma wyjątku dla testów. Każdy test pada przy dowolnym
   naruszeniu CSP.
8. **Kody QR rysuje przeglądarka** (`apps/web/src/lib/Qr.svelte`): link zaproszenia i sekret TOTP nie
   trafiają do żadnej usługi. Paczka `qr` nie ma zależności ani skryptów instalacyjnych i ma podpisane
   pochodzenie (B-7). Bierzemy z niej samą siatkę pól, a SVG powstaje w szablonie, bo gotowy tekst SVG
   wymagałby `{@html}`. Testy odczytują kod z obrazu ekranu tak, jak zrobiłby to aparat.

## Rozważone alternatywy

- **CSP w znaczniku `meta`:** nie obsługuje `frame-ancestors`, a dwie polityki w dwóch miejscach łatwo
  rozjechać. Odrzucone.
- **`nonce`:** wymaga serwera generującego stronę przy każdym żądaniu; stały nonce nic nie chroni.
  Odrzucone.
- **`'unsafe-hashes'` ze skrótem stylu SvelteKit:** luzuje politykę dla atrybutów z powodu jednego
  elementu. Odrzucone.
- **E2E po `http://localhost` z wyjątkiem dla `Secure`:** testowałoby inną aplikację niż wdrożona.
  Odrzucone.
- **Przeglądarki pobierane przez `playwright install`:** pliki spoza lockfile, bez przypiętej sumy w repo,
  i pakiety systemowe instalowane jako root. Odrzucone na rzecz obrazu przypiętego digestem (B-7).

## Konsekwencje

- Wersja obrazu Playwright i paczki `@playwright/test` musi być ta sama; pilnuje tego test i wspólna
  grupa Renovate.
- Obraz przeglądarek ma około 3,6 GB, więc CI trwa dłużej.
- `web` dostaje etap budowania z Node i pnpm; obraz końcowy to nadal sam nginx.
- Każdy styl lub skrypt inline z nowej biblioteki wyjdzie w E2E jako naruszenie. Rozwiązaniem jest
  usunięcie go, a nie `'unsafe-inline'`.
- WebKit z obrazu to nie Safari na iPhonie: zachowanie na urządzeniu sprawdzają kroki ręczne (N-5).
