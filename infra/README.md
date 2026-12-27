# infra

Stos Docker Compose: `db` (PostgreSQL 16), `migrate` (jednorazowo: role i migracje, z obrazu
`api`), `api` (Fastify), `web` (nginx: zbudowana aplikacja,
brama `/api`, nagłówki bezpieczeństwa; jedyny publikowany port). TLS kończy się w zewnętrznym
reverse proxy, poza tym stosem. Usługi są w `infra/compose.yaml`, punkt wejścia to `compose.yaml`
w katalogu głównym. Sieci i blokada egress: `docs/adr/0002-siec-i-egress.md`; TLS:
`docs/adr/0004-tls-poza-stosem.md`.

## Sekrety (B-9)

Wszystkie sekrety i ustawienia są w jednym pliku `.env` w katalogu głównym repo (w `.gitignore`
i `.dockerignore`). Wzór z listą zmiennych: `.env.example`.

```bash
cp .env.example .env && chmod 600 .env
```

Uzupełnić wartości. Trzy hasła bazy muszą być różne (inaczej `migrate` odmówi
pracy), każde generowane osobno:

```bash
openssl rand -base64 32
```

Główny `compose.yaml` dołącza `infra/compose.yaml` z `env_file: .env`, więc Compose podstawia
zmienne z `.env` w `infra/compose.yaml`. Brak `.env` albo pustej wymaganej zmiennej zatrzymuje
Compose błędem (`${VAR:?…}`). Każda usługa dostaje tylko swoje hasła:

| Zmienna                   | Rola bazy                           | Dostają          |
| ------------------------- | ----------------------------------- | ---------------- |
| `POSTGRES_PASSWORD`       | `postgres` (superużytkownik)        | `db`, `migrate`  |
| `MYFRIDGE_OWNER_PASSWORD` | `myfridge_owner` (właściciel tabel) | `migrate`        |
| `MYFRIDGE_APP_PASSWORD`   | `myfridge_app` (z tą łączy się API) | `migrate`, `api` |

Trzy ustawienia bez wartości domyślnej, wszystkie dla `api`, a `APP_ORIGIN` także dla `web` (brak
zatrzymuje Compose):

| Zmienna               | Co wpisać                                                                                                                                                                                                                          |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `APP_ORIGIN`          | adres aplikacji w przeglądarce, bez ścieżki i ukośnika na końcu, np. `https://fridge.example`; zmiany wysłane z innej strony są odrzucane (B-5), od niego zaczynają się linki zaproszeń, a `web` odpowiada tylko na tę nazwę (ZN3) |
| `TRUSTED_PROXY`       | adres IP reverse proxy widziany przez `web` (ZN2): adres jego maszyny albo, gdy działa na tej samej, brama sieci Dockera; zły adres daje wszystkim jeden limit prób                                                                |
| `TOTP_ENCRYPTION_KEY` | klucz szyfrujący sekrety TOTP (A-3, ZN10), raz wygenerowany: `openssl rand -base64 32`; kopię trzymaj poza tą maszyną i osobno od kopii bazy, bo z innym kluczem kody z telefonów nie działają                                     |

Bramę sieci pokazuje:

```bash
docker network inspect myfridge_edge --format '{{(index .IPAM.Config 0).Gateway}}'
```

Hasła `myfridge_owner` i `myfridge_app` ustawia przy każdym uruchomieniu `migrate`, więc zmiana w
`.env` działa po `docker compose up -d`. `POSTGRES_PASSWORD` działa tylko przy zakładaniu wolumenu.

Dlaczego nie Docker secrets: przy `read_only: true` Compose przyjmuje tylko sekrety z plików, a
sekrety trzymamy wyłącznie w `.env`. Hasła są więc zmiennymi środowiskowymi kontenerów (widać
je w `docker inspect`, co wymaga dostępu do Dockera, czyli praw roota na hoście).

Nowy sekret: zmienna w `.env.example` (pusta wartość) + `${NAZWA:?…}` w `environment:` tej
usługi, która go potrzebuje. Test `compose-config.test.ts` pilnuje obu.

## Uruchomienie

```bash
docker compose up -d --build --wait
```

`web` słucha na `WEB_BIND:WEB_PORT` z `.env` (puste = `127.0.0.1:8080`), zwykłym HTTP. Na ten
adres kieruje ruch reverse proxy z TLS. HSTS, CSP i pozostałe nagłówki bezpieczeństwa wysyła `web`
(ADR 0011); reverse proxy nie powinno ich zmieniać ani powtarzać. Reverse proxy musi przekazywać
oryginalny nagłówek `Host`: na inną nazwę niż w `APP_ORIGIN` `web` odpowiada kodem 421.

`migrate` zakłada role i stosuje nowe migracje, potem się kończy; `api` startuje dopiero po jej
sukcesie. Przy błędzie: `docker compose logs migrate`.

Sprawdzenie wdrożenia (zaufanie, nazwa, ważność ≥ 14 dni, HSTS ≥ rok):

```bash
pnpm check:tls app.example.com
```

### Kod założyciela (D20)

Rejestracja jest zamknięta. Założyciel gospodarstwa potrzebuje jednorazowego kodu z serwera
(ważny 24 h, w bazie tylko hash, osobny dla każdego gospodarstwa). Podaje go raz, przy rejestracji, a
gospodarstwo zakłada potem w aplikacji:

```bash
docker compose run --rm api dist/cli.js founder-code
```

### Jedyny admin bez hasła lub TOTP (A-10)

Polecenie wypisuje jednorazowy kod (ważny 15 minut, w bazie tylko hash) dla admina o podanym loginie.
Admin podaje go razem z nowym hasłem. Użycie kodu kończy wszystkie jego sesje, wyłącza utracone
TOTP i kasuje kody zapasowe, więc po zalogowaniu trzeba ustawić TOTP od nowa. Uruchomienie polecenia
trafia do dziennika audytu:

```bash
docker compose run --rm api dist/cli.js reset-admin LOGIN
```

### Wolumen bazy sprzed F2.1

Taki wolumen ma `myfridge_owner` jako superużytkownika, a roli `postgres` w nim nie ma, więc
`migrate` kończy się błędem logowania. Trzeba go raz odtworzyć. **To usuwa wszystkie dane bazy**,
dlatego najpierw sprawdzić, że nic w niej nie ma:

```bash
docker compose up -d --wait db && docker compose exec db psql -U myfridge_owner -d myfridge -c '\dt'
```

Pusta baza odpowiada `Did not find any relations.` Przy każdym innym wyniku, także przy błędzie
połączenia, zatrzymać się i nie wykonywać następnego kroku. Potem usunąć kontenery razem z
wolumenem:

```bash
docker compose down -v
```

I uruchomić stos od nowa:

```bash
docker compose up -d --build --wait
```

## Testy

- `pnpm test`: statyczne sprawdzenie `compose.yaml`, `infra/compose.yaml`, Dockerfile'i i
  `.env.example` (`tests/infra/compose-config.test.ts`).
- `pnpm test`: także `tests/infra/check-tls.test.ts` (skrypt `check:tls` na lokalnych serwerach
  HTTPS z jednorazowym CA).
- `pnpm test:infra`: stawia osobny projekt `myfridge-verify` (`web` na `127.0.0.1:18080`,
  własny wolumen, tymczasowy plik env z losowymi hasłami, bez czytania Twojego `.env`), sprawdza
  `docker inspect`, sekrety, role i migracje bazy, CLI z obrazu, brak tokenu DNS, read-only FS,
  egress, HSTS i limit 413 na `web`, potem usuwa wszystko (`tests/infra/runtime.docker.test.ts`).
  TLS jest poza stosem, więc całą ścieżkę sprawdza tylko `pnpm check:tls` na wdrożeniu.
- `pnpm test:e2e`: osobny projekt `myfridge-e2e` z tych samych obrazów, z testowym terminatorem TLS i
  przeglądarkami w kontenerze (`tests/e2e/compose.yaml`, ADR 0011). Porty `127.0.0.1:18081` i `:18082`,
  sieć `172.31.250.0/24`. Zrzuty z testów, które padły: `myfridge-e2e-results` w katalogu tymczasowym.
