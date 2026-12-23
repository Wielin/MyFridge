# ADR 0004: TLS poza stosem aplikacji

- Status: przyjęta
- Data: 2026-12-13
- Faza: F0.4
- Zastępuje: ADR 0003
- Wymagania: B-6 (HTTPS, HSTS), B-8 (utwardzenie kontenerów), B-9 (sekrety), B-10 (limity),
  K6 (token DNS)

## Kontekst

ADR 0003 dodał do stosu własny brzeg TLS: kontener `proxy` (nginx) i `certbot` (Let's Encrypt
DNS-01 z tokenem Cloudflare). Właściciel ma już działający reverse proxy z certyfikatem
Let's Encrypt (DNS-01) dla swojej domeny, który obsługuje jego pozostałe usługi. Drugi brzeg TLS
w stosie MyFridge dublowałby go i wprowadzał do stosu token DNS z uprawnieniem do całej strefy.

## Decyzja

1. **TLS kończy się w zewnętrznym reverse proxy właściciela.** Stos MyFridge to `db`, `api`,
   `web`. Nie ma w nim kontenerów `proxy` ani `certbot`, wolumenu z certyfikatami, tokenu DNS ani
   klucza prywatnego TLS (K6). Konfiguracja i utrzymanie reverse proxy, certyfikatu i sieci
   należą do wdrożenia, nie do repozytorium.
2. **`web` jest jedynym punktem wejścia.** Publikuje `${WEB_BIND:-127.0.0.1}:${WEB_PORT:-8080}`
   → 8080 (zwykły HTTP). Puste `WEB_BIND` = loopback, nigdy wszystkie interfejsy domyślnie.
   `api` i `db` zostają wyłącznie w sieci `internal` (ADR 0002).
3. **Nagłówki bezpieczeństwa ustawia aplikacja.** HSTS (`max-age=31536000; includeSubDomains`,
   `always`, bez `preload`), `server_tokens off` i limit treści 64 KiB są w
   `infra/nginx/web.conf`, więc są pod kontrolą wersji i testów niezależnie od reverse proxy.
   W tym samym pliku dojdzie CSP (F2.6).
4. **`X-Forwarded-*`** (uzupełnione w F2.1). `web` przekazuje `X-Forwarded-Proto` od reverse proxy, a
   do `X-Forwarded-For` dopisuje adres swojego nadawcy. API ufa dwóm hopom: `web` i reverse proxy
   o adresie z `TRUSTED_PROXY` w `.env` (ZN2). Gdy reverse proxy działa na tej samej maszynie, `web`
   widzi bramę swojej sieci Dockera i to ona jest tym adresem. Założenie wdrożeniowe: port `web`
   osiąga tylko reverse proxy.

## Weryfikacja

- `tests/infra/compose-config.test.ts`: tylko `web` publikuje port i domyślnie na loopbacku, w
  stosie są dokładnie `db`, `api`, `web`, żadna usługa nie odwołuje się do tokenu DNS ani nie
  montuje certyfikatu, `web.conf` ma HSTS ≥ rok z `always`, limit 64k i jeden upstream.
- `tests/infra/runtime.docker.test.ts`: `/api/health` przez `web`, HSTS i 413 na żywym stosie,
  port `web` związany z `127.0.0.1` przy pustym `WEB_BIND`, brak tokenu w kontenerach,
  utwardzenie i blokada egress bez zmian.
- `pnpm check:tls <domena>` na wdrożeniu: certyfikat (zaufanie, nazwa, ≥ 14 dni) i HSTS z `web`
  przechodzący przez reverse proxy.

## Rozważone alternatywy

- **Własny brzeg TLS w stosie (ADR 0003):** samowystarczalny i testowany w CI, ale dubluje
  istniejący reverse proxy i wnosi do stosu token DNS. Odrzucony; kod w `6c075fe`.
- **Brzeg TLS jako opcjonalny profil Compose:** podwaja konfigurację i testy. Odrzucone.

## Konsekwencje

- Stos nie przechowuje żadnego sekretu TLS ani DNS; wymagania B-6 (certyfikat) i B-9/K6 (token
  DNS) w części dotyczącej certyfikatu spełnia wdrożenie, aplikacja dostarcza HSTS.
- Reverse proxy widzi cały ruch, w tym ciasteczka sesji: jest elementem zaufanym (model
  zagrożeń, F0.5).
- CI nie testuje TLS na całej ścieżce; robi to `pnpm check:tls` na wdrożeniu (krok M3 w PLAN).
- `server_name _` przyjmuje dowolny nagłówek `Host`. Zanim aplikacja zacznie budować z niego
  linki (zaproszenia, F2), `web` ma odrzucać inne nazwy niż domena aplikacji (do zrobienia w F2).
