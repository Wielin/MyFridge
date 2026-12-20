# ADR 0005: Migracje w SQL i testowa baza przez `docker run`

- Status: przyjęta
- Data: 2026-12-20
- Faza: F1.1
- Wymagania: B-2 (role bazy, migracje inną rolą), B-7 (minimum zależności), D1 (Drizzle), K1

## Kontekst

F1.1 potrzebuje migracji schematu uruchamianych rolą `myfridge_owner` oraz testów na prawdziwym
PostgreSQL 16 (PLAN §0: bez mocków bazy). Typowe narzędzia to `drizzle-kit` (generator migracji
dla Drizzle) i Testcontainers (kontenery w testach). Polityka zależności (B-7) blokuje skrypty
instalacyjne (`strictDepBuilds`) i wymaga uzasadnienia każdej paczki:

- `drizzle-kit` ciągnie `esbuild` ze skryptem instalacyjnym i `tsx`;
- `@testcontainers/postgresql` wnosi duże drzewo zależności (m.in. `dockerode`, `ssh2` z opcjonalną
  zależnością natywną) oraz kontener Ryuk z dostępem do gniazda Dockera.

## Decyzja

1. **Migracje to ręcznie pisane pliki SQL** w `apps/api/migrations/NNNN_opis.sql`, uruchamiane
   własnym runnerem (`apps/api/src/db/migrate.ts`, ok. 80 linii):
   - każdy plik w osobnej transakcji, plik z błędem nie zostawia śladu;
   - suma SHA-256 zastosowanego pliku w `schema_migrations`, zmieniony plik zatrzymuje runner;
   - blokada doradcza (`pg_advisory_xact_lock`), więc dwa runnery nie działają naraz;
   - zastosowana migracja, której plik zniknął, też zatrzymuje runner;
   - runner odmawia pracy jako superużytkownik albo rola z `BYPASSRLS`, więc właścicielem tabel
     jest zawsze `myfridge_owner`.
2. **Uprawnienia `myfridge_app` nadawane jawnie w migracjach**, tabela po tabeli (bez
   `ALTER DEFAULT PRIVILEGES`). Nowa tabela jest dla aplikacji niedostępna, dopóki migracja jej nie
   udostępni (fail closed). `UPDATE` tylko na kolumnach, które aplikacja zmienia (sesji nie da się
   przepiąć na innego użytkownika ani zmienić jej tokenu). Dziennik audytu ma tylko `SELECT` i
   `INSERT` (D-4). Nic nie jest nadane roli `PUBLIC`.
3. **Role tworzy `bootstrapRoles`** (`apps/api/src/db/roles.ts`), uruchamiane jako superużytkownik.
   Przy każdym uruchomieniu ustawia obu rolom `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`,
   `NOCREATEROLE` i `NOREPLICATION` oraz odbiera `myfridge_app` członkostwa w innych rolach.
   Hasła ustawia z wyłączonym logowaniem instrukcji, a funkcje z przyszłych migracji nie są
   domyślnie wykonywalne dla `PUBLIC`.
4. **Schemat Drizzle** (`apps/api/src/db/schema.ts`) odwzorowuje SQL i służy do typowanych zapytań.
   Źródłem prawdy jest SQL; test porównuje tabele, kolumny, typy i `NOT NULL` z bazą po migracjach.
5. **Testy integracyjne uruchamiają PostgreSQL przez `docker run`** (`tests/integration/helpers/`):
   jeden kontener na przebieg `pnpm test:integration`, osobna baza na plik testów. Obraz i digest
   są czytane z `infra/compose.yaml`, więc testy działają na tym samym obrazie co produkcja.

## Rozważone alternatywy

- **`drizzle-kit generate`:** wygodne generowanie SQL ze schematu TS, ale wymaga wyjątku w
  `allowBuilds` dla `esbuild` i wnosi kilka paczek narzędziowych. Ręczny SQL jest też czytelniejszy
  w przeglądzie bezpieczeństwa (granty, polityki RLS od F1.2). Odrzucone.
- **Migrator z `drizzle-orm`:** wymaga dziennika `meta/_journal.json` w formacie `drizzle-kit` i nie
  sprawdza zmian w zastosowanych plikach. Odrzucone.
- **Testcontainers:** samo sprząta kontenery po przerwanym procesie (Ryuk) i czeka na gotowość
  bazy, ale wnosi dużą powierzchnię łańcucha dostaw. Przy jednym obrazie bazy i jednym autorze ta
  wygoda prawie nie jest wykorzystywana. Odrzucone.

## Konsekwencje

- Zero nowych paczek poza `drizzle-orm` i sterownikiem `postgres` (oba bez zależności i skryptów
  instalacyjnych).
- Schemat TS i SQL trzeba utrzymywać ręcznie w zgodzie; pilnuje tego test `[F1.1][D1]`.
- Kontener testowy po zabitym procesie zostaje do następnego przebiegu, który usuwa kontenery z
  etykietą `myfridge-test=postgres` (równoległe przebiegi na jednej maszynie się nie wspierają).
- Produkcyjne użycie (superużytkownik tylko do bootstrapu, jednorazowe uruchomienie ról i migracji,
  API łączy się jako `myfridge_app`) wchodzi do `infra/compose.yaml` w F2.1, razem z pierwszym
  połączeniem API z bazą. Do tego czasu `POSTGRES_USER` w `infra/compose.yaml` to wciąż
  `myfridge_owner` z prawami superużytkownika.
