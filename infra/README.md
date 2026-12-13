# infra

Stos Docker Compose: `proxy` (nginx, TLS i HSTS, jedyny publikowany port), `certbot` (Let's
Encrypt DNS-01 na Cloudflare), `db` (PostgreSQL 16), `api` (Fastify), `web` (nginx: pliki statyczne i brama
`/api`). Usługi są w `infra/compose.yaml`, punkt wejścia to `compose.yaml` w katalogu głównym.
Sieci i blokada egress: `docs/adr/0002-siec-i-egress.md`; TLS i certyfikaty:
`docs/adr/0003-tls-i-certyfikaty.md`.

## Sekrety (B-9)

Wszystkie sekrety i ustawienia są w jednym pliku `.env` w katalogu głównym repo (w `.gitignore`
i `.dockerignore`). Wzór z listą zmiennych: `.env.example`.

```bash
cp .env.example .env && chmod 600 .env
```

Uzupełnić wartości, np. hasło bazy:

```bash
openssl rand -base64 32
```

Główny `compose.yaml` dołącza `infra/compose.yaml` z `env_file: .env`, więc Compose podstawia
zmienne z `.env` w `infra/compose.yaml`. Brak `.env` albo pustej wymaganej zmiennej zatrzymuje
Compose błędem (`${VAR:?…}`). Każda usługa dostaje tylko swoje zmienne: `POSTGRES_PASSWORD` trafia
wyłącznie do `db`, kontener `api` go nie widzi.

Dlaczego nie Docker secrets: przy `read_only: true` Compose przyjmuje tylko sekrety z plików, a
sekrety trzymamy wyłącznie w `.env`. Hasło jest więc zmienną środowiskową kontenera `db` (widać
ją w `docker inspect`, co wymaga dostępu do Dockera, czyli praw roota na hoście).

Nowy sekret: zmienna w `.env.example` (pusta wartość) + `${NAZWA:?…}` w `environment:` tej
usługi, która go potrzebuje. Test `compose-config.test.ts` pilnuje obu.

## HTTPS: przygotowanie (raz, F0.4)

1. **Token Cloudflare.** My Profile → API Tokens → Create Token → Custom token. Uprawnienia:
   tylko `Zone` → `DNS` → `Edit`. Zone Resources: `Include` → `Specific zone` → Twoja domena.
   Zalecane: Client IP Address Filtering (publiczny adres wyjściowy VM) i data wygaśnięcia
   (pamiętać o wymianie). Cloudflare nie zawęża tokenu do rekordów TXT: token może zmienić każdy
   rekord tej strefy (ADR 0003, odchylenie od B-9).
2. **Rekord DNS (K7).** W strefie: rekord `A` `app` → adres Tailscale VM (`tailscale ip -4`),
   Proxy status: **DNS only** (szara chmurka).
3. **`.env`.** Uzupełnić `DOMAIN` (np. `app.example.com`), `BIND_ADDR` (adres Tailscale VM),
   `CLOUDFLARE_API_TOKEN`. Pierwsza próba na stagingu Let's Encrypt (limity produkcji są
   niskie):

   ```bash
   ACME_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory
   ```

   Po udanej próbie: `ACME_SERVER=` (pusta = produkcja), usunąć wolumen z certyfikatem
   stagingowym i uruchomić ponownie:

   ```bash
   docker compose down && docker volume rm myfridge_certs
   ```

## Uruchomienie

```bash
docker compose up -d --build --wait
```

Pierwszy start czeka, aż `certbot` zdobędzie certyfikat (ok. 1 min: propagacja DNS 30 s).
Postęp:

```bash
docker compose logs -f certbot
```

Sprawdzenie z maszyny w tailnecie (zaufanie, nazwa, ważność ≥ 14 dni, HSTS ≥ rok):

```bash
pnpm check:tls app.example.com
```

Certbot próbuje odnowić certyfikat co 12 h (odnawia, gdy zostaje < 30 dni), `proxy`
przeładowuje go co 12 h. Gdy zostaje < 14 dni, `certbot` jest `unhealthy`
(`docker compose ps`): sprawdzić `docker compose logs certbot` (np. wygasły token).

## Testy

- `pnpm test`: statyczne sprawdzenie `compose.yaml`, `infra/compose.yaml`, Dockerfile'i i
  `.env.example` (`tests/infra/compose-config.test.ts`).
- `pnpm test`: także `tests/infra/check-tls.test.ts` (skrypt `check:tls` na lokalnych serwerach
  HTTPS z jednorazowym CA).
- `pnpm test:infra`: stawia osobny projekt `myfridge-verify` (proxy na porcie 18443, własny
  wolumen, tymczasowy plik env z losowym hasłem i fałszywym tokenem, bez czytania Twojego
  `.env`), sprawdza `docker inspect`, sekrety, read-only FS, egress, TLS i HSTS na proxy (cert z
  jednorazowego CA, bez Let's Encrypt) oraz obsługę tokenu w certbocie, potem usuwa wszystko
  (`tests/infra/runtime.docker.test.ts`).
