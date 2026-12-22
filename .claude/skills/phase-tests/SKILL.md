---
name: phase-tests
description: Prowadzi TDD fazy planu MyFridge w dwóch trybach. "red" (przed kodem) zamienia punkty Auto/Gotowe gdy z docs/PLAN.md i wymagania SPEC w testy, które mają padać z właściwego powodu. "verify" (po kodzie) uruchamia wszystkie sprawdzenia z CI i buduje obrazy Dockera, wykrywa oszukiwanie testów, zleca niezależny przegląd i proponuje komunikat commita z dowodami. Używaj przy "testy fazy", "przetestuj F1.2", "zacznij fazę", "TDD", "czy faza jest gotowa", oraz na początku i końcu implementacji fazy.
argument-hint: "<faza, np. F1.2> [red|verify]"
---

# phase-tests: TDD fazy

Argumenty: faza (np. `F1.2`) i tryb `red` lub `verify`. Bez trybu: brak testów fazy w kodzie → `red`, inaczej `verify`; powiedz to użytkownikowi. Bez fazy: pierwsza bez ✅ w `docs/PLAN.md`, potwierdź z użytkownikiem.

Zasady TDD (testy z intencji, zakazane skróty) są w CLAUDE.md. Nie commituj. Nie wpisuj wyniku, którego nie uzyskałeś.

**Gdzie trafiają wyniki** (bez nowych plików w repo):
- czerwone i zielone wyniki, mutacje, przeglądy: rozmowa i komunikat commita fazy;
- stan kroków ręcznych (M*, G*): jedna linia `Stan manualny:` pod nagłówkiem fazy w `docs/PLAN.md`, np. `- **Stan manualny:** M1 ✔ 2026-12-14 Pixel 6a; M2 do wykonania`;
- pliki pomocnicze (skrypty prób, kopie do mutacji, certyfikaty testowe): katalog tymczasowy poza repo, sprzątnięty po użyciu.

`docs/testy/F0.1–F0.3.md` to archiwum; nowych protokołów nie twórz.

## Początek

1. Z `docs/PLAN.md` weź `Zakres`, `Auto`, `Manual`, `Gotowe gdy`; ze `docs/SPEC.md` wymagania o danych ID (SPEC wygrywa z MVP).
2. `Gotowe gdy` brak lub miękkie ("działa", "zaakceptowane")? Zaproponuj twarde (nazwane testy, liczby, artefakty) i zapisz po akceptacji. Bez tego nie zaczynaj kodu fazy.

## `red` (przed kodem)

1. Tabela pokrycia w rozmowie: ID wymagania → zachowanie → poziom (jedn./integr./bezp./E2E/manualny) → nazwa testu `[F<x.y>][<ID>] …`.
2. Pisz z intencji, bez czytania kodu produkcyjnego pod asercje. Asercje na obserwowalnym zachowaniu (wiersze, kody HTTP, stan). Baza prawdziwa (`pnpm test:integration`, PostgreSQL przez `docker run`, ADR 0005), zegar sterowalny, bez `sleep`, bez mocka testowanej jednostki. Klient nie jest zaufany: próbuj podstawić `household_id`, rolę, autora, pewność OCR. Testy bezpieczeństwa w `tests/security/`.
3. Logika (ilości, terminy, arytmetyka, limity): test właściwościowy (`fast-check`, zależność z uzasadnieniem B-7) i min. 3 przypadki na regułę: typowy, graniczny, ujemny. Parser: ok. 30% fikstur jako zbiór wstrzymany.
4. Testy strażnicze mają wersję ujemną (zły wsad → czerwono, wzorzec `tests/tooling/fixtures/`).
5. Uruchom: każdy test ma paść z właściwego powodu (nie literówka ani brak importu). Test przechodzący bez kodu popraw lub usuń z uzasadnieniem.
6. Pokaż użytkownikowi tabelę i czerwone wyniki (polecenie, liczba padających, pierwszy błąd grupy); te same dane trafią potem do komunikatu commita i do promptu `test-reviewer`. Potem implementacja poza tym skillem.

## `verify` (po kodzie)

1. **Sprawdzenia CI.** Przeczytaj `.github/workflows/ci.yml` i uruchom lokalnie każdy krok sprawdzający, także z Dockerem i siecią (`pnpm test:integration`, `pnpm test:infra`, OSV-Scanner przez `docker run` z tym samym digestem, `npm audit signatures`). Lista kroków pochodzi z `ci.yml`, nie z pamięci. Pliki wynikowe (np. SBOM) zapisuj w katalogu tymczasowym poza repo. Potem `docker compose build` w katalogu głównym, bez `--no-cache`: obraz może nie zawierać pliku, który lokalnie istnieje.
   Pokaż tabelę: krok → przeszedł / padł / nieuruchomiony + powód. Kroki nieuruchomione, kroki GitHub i urządzeń podaj użytkownikowi w osobnych blokach `bash`.
2. **Stan repo.** Z `git status --short` i `git diff` wypisz: pliki tymczasowe, sekrety (wartości nie cytuj, podaj tylko `plik:linia`; `.env` nie czytaj) oraz nieśledzone pliki, od których zależy kod lub testy. Te ostatnie muszą trafić na listę do `git add`, inaczej CI padnie mimo zielonych testów lokalnych.
3. Każdy punkt `Gotowe gdy`: który test lub artefakt go dowodzi i jaki wynik; brak dowodu = otwarty. Sprawdź w `git diff`, że testy z `red` istnieją z niezmienionymi asercjami.
4. Szukaj oszustw (Grep po diffie): stała pod fiksturę, `if (input === '…')`, `.skip`/`.only`/`.todo`, osłabione asercje, mock testowanej jednostki, połknięty `catch`, `NODE_ENV === 'test'`, `any`/`@ts-ignore`/`eslint-disable` bez uzasadnienia. Zgłoś z `plik:linia`; testów nie naprawiaj po cichu.
5. Logika czysta (`receipt-parser`, `resolveDefaultExpiry`, auto-zatwierdzenie, `withHousehold`) i skonfigurowany Stryker: próg ≥ 80%, przeżyłe mutanty = luki. Brak Strykera: zaproponuj z uzasadnieniem B-7.
6. Uruchom subagenta `test-reviewer` (faza, ID, pliki, wynik czerwonego etapu i lista mutacji, bo nie ma ich w żadnym pliku). Dla faz z bazą, auth, API, frontendem, `infra/` lub zależnościami także `security-reviewer`. Ustaleń nie łagodź.
7. Werdykt: gotowe, gdy wszystkie sprawdzenia z kroku 1 przeszły (nieuruchomione = otwarte, dopóki użytkownik nie poda wyniku), każdy punkt `Gotowe gdy` ma dowód, brak otwartych ustaleń o wadze wysokiej, a kroki manualne są wykonane. Wtedy: ✅ z datą w nagłówku fazy w PLAN, linia `Stan manualny:` uzupełniona, komunikat commita. Kroki niewykonane: linia `Stan manualny:` z „do wykonania”, bez ✅. Podaj listę plików do `git add` i komunikat commita po polsku (`F1.2: …`, ID wymagań, czerwone→zielone, wyniki testów). Macierz `docs/bezpieczenstwo/macierz.md` i ADR w `docs/adr/` tylko gdy faza tego wymaga.

Test wydaje się błędny lub sprzeczny ze SPEC: zatrzymaj się i opisz użytkownikowi.
