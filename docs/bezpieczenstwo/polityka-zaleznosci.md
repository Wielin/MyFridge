# Polityka zależności (SPEC B-7)

Cel: ograniczyć ryzyko ataku na łańcuch dostaw npm (K1) i silnika OCR (ZM8). Zapobieganie opisuje
ten dokument; ograniczanie skutków (kontener bez roota, blokada ruchu wychodzącego, CSP) opisują
B-8, ADR 0002 i ADR 0004. Ustawienia w repozytorium pilnują testy: `tests/tooling/ci-config.test.ts`
(CI i Renovate) oraz `tests/security/threat-docs.test.ts` (zgodność tego dokumentu z
`pnpm-workspace.yaml`).

## Nowa zależność

1. **Najpierw bez niej.** Biblioteka standardowa Node, istniejąca zależność albo kilkadziesiąt
   linii własnego kodu mają pierwszeństwo przed nową paczką.
2. **Uzasadnienie w opisie PR:** do czego jest potrzebna, dlaczego nie wystarcza istniejący kod,
   kto ją utrzymuje i jak często wychodzą wersje, ile zależności przechodnich wnosi, czy ma
   skrypty instalacyjne i czy publikuje z pochodzeniem (provenance). PR bez uzasadnienia nie jest
   scalany.
3. **Zależność deweloperska** (`devDependencies`) podlega tym samym zasadom: działa w CI i na
   maszynie autora.
4. **Pliki wykonywane w przeglądarce spoza npm** (Tesseract.js: WASM, worker, model `pol`):
   hostowane lokalnie, przypięta wersja, suma SHA-256 sprawdzana w buildzie (F7.3).

## Instalacja (`pnpm-workspace.yaml`)

- `minimumReleaseAge`: wersje młodsze niż 7 dni nie są instalowane (wartość w minutach: 10080).
  Większość przejętych paczek jest wykrywana i wycofywana w ciągu kilku dni.
- `allowBuilds`: skrypty instalacyjne (`preinstall`, `install`, `postinstall`) są domyślnie
  zablokowane; każdy wpis `true` wymaga uzasadnienia w PR. `strictDepBuilds` przerywa instalację,
  gdy paczka ma nieprzejrzany skrypt.
- `saveExact`: dokładne wersje w `package.json`, bez zakresów `^` i `~`.
- `blockExoticSubdeps`: zależności przechodnie nie mogą pochodzić z git ani z adresów URL.
- `trustPolicy: no-downgrade`: wersja ze słabszym dowodem pochodzenia niż poprzednie jest
  odrzucana.
- `engineStrict`: wymuszone wersje Node i pnpm (`packageManager` z sumą SHA-512 dla corepack).

## Lockfile i CI

- `pnpm-lock.yaml` jest w repozytorium; CI i obrazy Docker instalują wyłącznie przez
  `pnpm install --frozen-lockfile`.
- CI (`.github/workflows/ci.yml`): lint, typecheck, testy, OSV-Scanner na lockfile (każda znana
  podatność zatrzymuje merge), `npm audit signatures` (podpisy i pochodzenie z rejestru), SBOM
  CycloneDX jako artefakt każdego przebiegu.
- W kroku instalacji nie ma żadnych sekretów; token GitHub ma tylko odczyt repozytorium.
- Akcje GitHub przypięte pełnym SHA commita, obrazy kontenerów (CI i `infra/`) przypięte
  digestem (`@sha256:`).

## Aktualizacje

- **Renovate** z tym samym opóźnieniem 7 dni co pnpm, harmonogram raz w tygodniu, grupowanie
  powiązanych paczek, odświeżanie lockfile. Renovate nigdy nie scala sam.
- Każdy PR z aktualizacją przechodzi pełne CI; przegląd obejmuje diff `pnpm-lock.yaml` (nowe
  zależności przechodnie, zmiany źródła paczek, nowe skrypty instalacyjne).
- Wyjątek od OSV-Scanner tylko w `osv-scanner.toml` z powodem i datą `ignoreUntil`.

## Przegląd okresowy

Przy każdym etapie PLAN: lista zależności bezpośrednich (`pnpm ls --depth 0`) i pytanie, czy
każda jest nadal potrzebna. Usunięcie zbędnej zależności jest zawsze mile widziane.
