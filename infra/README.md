# infra

Stos Docker Compose: `db` (PostgreSQL 16), `api` (Fastify), `web` (nginx: pliki statyczne i brama
`/api`). Usługi są w `infra/compose.yaml`, punkt wejścia to `compose.yaml` w katalogu głównym.
Sieci i blokada egress: `docs/adr/0002-siec-i-egress.md`.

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

## Uruchomienie

```bash
docker compose up -d --build --wait
```

```bash
curl -i http://127.0.0.1:8080/api/health
```

## Testy

- `pnpm test`: statyczne sprawdzenie `compose.yaml`, `infra/compose.yaml`, Dockerfile'i i
  `.env.example` (`tests/infra/compose-config.test.ts`).
- `pnpm test:infra`: stawia osobny projekt `myfridge-verify` (port 18080, własny wolumen i
  tymczasowy plik env z losowym hasłem, bez czytania Twojego `.env`), sprawdza `docker inspect`,
  sekrety, read-only FS i egress, potem usuwa wszystko (`tests/infra/runtime.docker.test.ts`).
