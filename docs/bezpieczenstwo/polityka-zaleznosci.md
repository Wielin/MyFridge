# Polityka zależności (SPEC B-7)

Cel: ograniczyć ryzyko ataku na łańcuch dostaw npm (K1) i silnika OCR (ZM8). Zapobieganie opisuje
ten dokument; ograniczanie skutków (kontener bez roota, blokada ruchu wychodzącego, CSP) opisują B-8,
ADR 0002 i ADR 0004.

Co jest egzekwowane w repozytorium, a co jest procesem:

- **Egzekwowane i testowane:** ustawienia `pnpm-workspace.yaml`, kroki CI i konfiguracja Renovate.
  Pilnują ich `tests/tooling/ci-config.test.ts` oraz `tests/security/threat-docs.test.ts` (zgodność
  tego dokumentu z `pnpm-workspace.yaml`).
- **Proces autora:** uzasadnienie nowej zależności, przegląd diffu lockfile, wyjątki. Projekt ma
  jednego autora, więc nie ma drugiego recenzenta; autor sprawdza te punkty przed scaleniem.
- **Założenia właściciela konta GitHub** (poza repozytorium): ruleset na `main` z wymaganym statusem
  `CI` i bez force-push, 2FA na koncie, zainstalowana aplikacja Renovate. Tylko przy wymaganym
  statusie `CI` czerwony przebieg faktycznie blokuje scalenie.

## Nowa zależność

1. **Najpierw bez niej.** Biblioteka standardowa Node, istniejąca zależność albo kilkadziesiąt linii
   własnego kodu mają pierwszeństwo przed nową paczką.
2. **Uzasadnienie w opisie PR:** do czego jest potrzebna, dlaczego nie wystarcza istniejący kod, kto
   ją utrzymuje i jak często wychodzą wersje, ile zależności przechodnich wnosi, czy ma skrypty
   instalacyjne i czy publikuje z pochodzeniem (provenance). Autor nie scala PR bez uzasadnienia.
3. **Zależność deweloperska** (`devDependencies`) podlega tym samym zasadom: działa w CI i na maszynie
   autora.
4. **Pliki wykonywane w przeglądarce spoza npm** (Tesseract.js: WASM, worker, model `pol`): hostowane
   lokalnie, przypięta wersja, suma SHA-256 sprawdzana w buildzie. Docelowo od F7.3; do tego czasu
   takich plików w repo nie ma.

## Instalacja (`pnpm-workspace.yaml`)

SPEC B-7 nazywa allowlistę skryptów `onlyBuiltDependencies`; pnpm 12 używany w repo zastąpił to
ustawienie przez `allowBuilds` (pnpm ≥ 10 ze SPEC to minimum).

- `minimumReleaseAge`: wersje młodsze niż 7 dni nie są instalowane (wartość w minutach: 10080).
  Większość przejętych paczek jest wykrywana i wycofywana w ciągu kilku dni.
- `allowBuilds`: skrypty instalacyjne (`preinstall`, `install`, `postinstall`) są domyślnie
  zablokowane; każdy wpis `true` wymaga uzasadnienia w PR.
- `strictDepBuilds`: instalacja przerywa się, gdy paczka ma nieprzejrzany skrypt instalacyjny.
- `saveExact`: dokładne wersje w `package.json`, bez zakresów `^` i `~`.
- `blockExoticSubdeps`: zależności przechodnie nie mogą pochodzić z git ani z adresów URL.
- `trustPolicy`: wartość `no-downgrade` odrzuca wersję ze słabszym dowodem pochodzenia niż
  poprzednie.
- `engineStrict`: wymusza pole `engines` z `package.json` (wersja Node). Wersję pnpm wymusza pole
  `packageManager` z sumą SHA-512, z którego korzysta corepack.

## Lockfile i CI

- `pnpm-lock.yaml` jest w repozytorium; CI i obrazy Docker instalują wyłącznie przez
  `pnpm install --frozen-lockfile`.
- CI (`.github/workflows/ci.yml`): lint, typecheck, testy, OSV-Scanner na lockfile (każda znana
  podatność daje czerwony przebieg), `npm audit signatures` (podpisy i pochodzenie z rejestru), SBOM
  CycloneDX jako artefakt każdego przebiegu.
- OSV-Scanner skanuje tylko zależności z lockfile. Obrazy bazowe kontenerów (Node, distroless,
  PostgreSQL, nginx) nie są skanowane; ogranicza je przypięcie digestem i aktualizacje przez Renovate.
- W kroku instalacji nie ma żadnych sekretów; token GitHub ma tylko odczyt repozytorium.
- Akcje GitHub przypięte pełnym SHA commita, obrazy kontenerów (CI i `infra/`) przypięte digestem
  (`@sha256:`).

## Aktualizacje

- **Renovate** z tym samym opóźnieniem 7 dni co pnpm, harmonogram raz w tygodniu, grupowanie
  powiązanych paczek, odświeżanie lockfile. Renovate nigdy nie scala sam.
- Każdy PR z aktualizacją przechodzi pełne CI; autor przegląda diff `pnpm-lock.yaml` (nowe
  zależności przechodnie, zmiany źródła paczek, nowe skrypty instalacyjne).

## Wyjątki

- **Pilna poprawka bezpieczeństwa młodsza niż 7 dni:** wyjątek tylko dla tej jednej paczki i wersji
  (`minimumReleaseAgeExclude` w `pnpm-workspace.yaml`), z uzasadnieniem w PR i usunięciem wyjątku po
  upływie opóźnienia.
- **Podatność bez dostępnej poprawki:** wyjątek w `osv-scanner.toml` z powodem i datą `ignoreUntil`.
  Plik powstaje przy pierwszym takim wyjątku.

## Przegląd okresowy

Przy każdym etapie PLAN: lista zależności bezpośrednich (`pnpm ls --depth 0`) i pytanie, czy każda
jest nadal potrzebna. Usunięcie zbędnej zależności jest zawsze mile widziane.
