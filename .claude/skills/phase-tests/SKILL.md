---
name: phase-tests
description: Prowadzi TDD fazy planu MyFridge w dwóch trybach. "red" (przed kodem) zamienia punkty Auto/Gotowe gdy z docs/PLAN.md oraz wymagania SPEC w testy, które mają padać z właściwego powodu. "verify" (po kodzie) uruchamia testy, wykrywa oszukiwanie testów, zleca niezależny przegląd i zapisuje protokół docs/testy/<faza>.md. Używaj, gdy użytkownik pisze "testy fazy", "przetestuj F1.2", "zacznij fazę", "TDD", "napisz testy najpierw", "protokół testów", "czy faza jest gotowa", "checklista manualna", albo gdy rozpoczyna lub kończy implementację fazy.
argument-hint: "<faza, np. F1.2> [red|verify]"
---

# phase-tests: TDD fazy i dowód ukończenia

Argumenty: faza (np. `F1.2`) i tryb `red` lub `verify`. Bez trybu: jeśli w kodzie brak testów fazy, wybierz `red`, w przeciwnym razie `verify`, i powiedz to użytkownikowi. Bez fazy: pierwsza bez ✅ w `docs/PLAN.md`, potwierdź z użytkownikiem.

Cel: poprawny program, nie zielone testy. Zielony wynik ma sens tylko wtedy, gdy test opisuje intencję wymagania. Zasady TDD są w CLAUDE.md (sekcja „TDD”); ten skill je wykonuje. Nigdy nie commituj ani nie pushuj. Dokumenty po polsku, kod i komentarze po angielsku. Nie wpisuj wyniku, którego nie uzyskałeś.

## Wspólny początek

1. Z `docs/PLAN.md` wyciągnij fazę: `Zakres`, `Auto`, `Manual`, `Gotowe gdy`, linię etapu. Z `docs/SPEC.md` przeczytaj wymagania o podanych ID (SPEC wygrywa z MVP).
2. **Brak `Gotowe gdy` lub jest miękkie** ("działa", "przez tydzień", "zaakceptowane")? Zatrzymaj się i zaproponuj twarde: nazwane testy, liczby, artefakty, wpisy w protokole. Zapisz je w PLAN dopiero po akceptacji użytkownika. Nie zaczynaj kodu fazy bez tego.
3. Wzorzec formatu: `docs/testy/F0.1.md`, `F0.2.md` (i kolejne istniejące).

## Tryb `red` (przed kodem produkcyjnym)

1. **Tabela pokrycia.** Dla każdego punktu `Auto` i każdego wymagania fazy: ID wymagania → opis zachowania → poziom (jednostkowy / integracyjny / bezpieczeństwa / E2E / manualny) → nazwa testu. Nazwa zaczyna się od `[F<x.y>][<ID>]`.
2. **Pisz z intencji, nie z implementacji.** Nie czytaj kodu produkcyjnego, by dopasować do niego asercje. Asercje opisują obserwowalne zachowanie: wiersze w bazie, kody HTTP, stan zapasów, treść odpowiedzi. Nie wołaj wewnętrznych funkcji, jeśli zachowanie da się sprawdzić przez granicę (API, baza).
3. **Środowisko.** Baza prawdziwa (Testcontainers PostgreSQL 16 z RLS), nigdy mock bazy. Zegar sterowalny, bez `sleep`. Nie mockuj testowanej jednostki. Klient nie jest zaufany: testy próbują podstawić `household_id`, rolę, autora, pewność OCR. Testy bezpieczeństwa w `tests/security/`.
4. **Trudne do oszukania.** Dla logiki (ilości, terminy, arytmetyka, strefy czasowe, limity) dodaj test właściwościowy (`fast-check`, jeśli zależność jest zatwierdzona; inaczej zaproponuj ją z uzasadnieniem B-7) i min. 3 przypadki na regułę: typowy, graniczny, ujemny. Parser paragonów: wydziel ok. 30% fikstur do zbioru wstrzymanego, nie oglądaj ich przy pisaniu reguł.
5. **Wersje ujemne.** Test strażniczy (lint, konfiguracja, reguła bezpieczeństwa) musi umieć zawieść: pokaż, że zły wsad daje czerwony wynik (wzorzec `tests/tooling/fixtures/`).
6. **Czerwone.** Uruchom testy fazy. Każdy ma paść z właściwego powodu, czyli niespełnione zachowanie, nie literówka, brak importu ani błąd konfiguracji. Jeśli pada z innego powodu, popraw test. Test, który przechodzi bez kodu, nic nie dowodzi: popraw lub usuń z uzasadnieniem.
7. **Zapis.** Utwórz szkic `docs/testy/<faza>.md` z sekcją „Czerwone” (polecenie, liczba padających, pierwszy błąd każdej grupy). Pokaż tabelę pokrycia i czerwone wyniki użytkownikowi. Dopiero potem implementacja (poza tym skillem), małymi krokami do zielonego.

## Tryb `verify` (po kodzie)

1. **Uruchom.** Offline: `pnpm lint`, `pnpm typecheck`, `pnpm test`. Docker/sieć (`pnpm test:integration`, `pnpm test:infra`, `docker inspect`, egress): tylko po zgodzie użytkownika, w przeciwnym razie wypisz polecenia w osobnych blokach `bash` jako kroki dla niego. Kroki GitHub i urządzenia (G*, M*): zawsze dla właściciela.
2. **Pokrycie `Gotowe gdy`.** Dla każdego punktu: który test lub artefakt go dowodzi i jaki wynik. Brak dowodu = punkt otwarty. Sprawdź, że wszystkie testy z tabeli `red` nadal istnieją i mają niezmienione asercje (porównaj z `git diff`; osłabienie lub usunięcie to ustalenie, nie poprawka).
3. **Wykrywanie oszukiwania.** Przeszukaj diff kodu produkcyjnego i testów (Grep) pod kątem:
   - stała zwrócona pod fiksturę, `if (input === '…')`, dane testowe wklejone do kodu produkcyjnego,
   - `.skip`, `.only`, `.todo`, `xit`, zakomentowane testy,
   - osłabione asercje (`toBe(x)` → `toBeDefined()`, `toThrow()` bez treści, brak asercji),
   - mock zastępujący testowaną funkcję lub bazę,
   - `catch` połykający błąd, `NODE_ENV === 'test'` w kodzie produkcyjnym,
   - `any`, `@ts-ignore`, `eslint-disable` bez uzasadnienia.
   Każde znalezisko zgłoś z `plik:linia`. Nie naprawiaj testów po cichu.
4. **Mutacje.** Jeśli faza dotyka logiki czystej (`receipt-parser`, `resolveDefaultExpiry`, decyzja auto-zatwierdzenia, `withHousehold`) i Stryker jest skonfigurowany: uruchom, próg ≥ 80%, przeżyłe mutanty wypisz jako luki w testach. Jeśli nie jest skonfigurowany: zaproponuj dodanie (z uzasadnieniem B-7).
5. **Niezależny przegląd.** Uruchom subagenta `test-reviewer` (podaj fazę, ID wymagań, listę plików testów i kodu). Dla faz z bazą, uwierzytelnianiem, API, frontendem, `infra/` lub zależnościami także `security-reviewer`. Raport podsumuj użytkownikowi; ustaleń nie ukrywaj ani nie łagodź.
6. **Protokół.** Uzupełnij `docs/testy/<faza>.md` w formacie wzorcowym: tabela nagłówkowa (Data, Środowisko, Wymagania, Wynik ogólny); Co powstało; Decyzje w ramach fazy (kandydaci na ADR oznacz); Czerwone; Testy automatyczne (test / co sprawdza / wynik); Sprawdziany ujemne; Przegląd (werdykty `test-reviewer`, `security-reviewer`); Kryterium gotowości (każdy punkt `Gotowe gdy` z dowodem); kroki ręczne M1… i GitHub G1… ("do wykonania" dopóki nie wykonane, z polami data/urządzenie/wynik). Zapis po akceptacji.
7. **Werdykt.** Faza jest gotowa tylko gdy: wszystkie punkty `Gotowe gdy` mają dowód, brak otwartych ustaleń o wadze wysokiej, kroki manualne wykonane. Wtedy podpowiedz: ✅ w PLAN (lokalnie, plik poza git), aktualizacja `docs/bezpieczenstwo/macierz.md`, ewentualny ADR w `docs/adr/`, uzasadnienie nowych zależności. Zaproponuj listę plików do `git add` i treść commita po polsku w stylu historii (`F1.2: …`, ID wymagań). Commit wykonuje użytkownik.

Jeśli test wydaje się błędny albo sprzeczny ze SPEC, zatrzymaj się i opisz to użytkownikowi; zmiana wymagania lub kryterium to jego decyzja.
