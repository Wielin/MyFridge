---
name: phase-tests
description: Przygotowuje, uruchamia i dokumentuje testy fazy planu MyFridge (np. F0.3). Mapuje punkty Auto/Manual/"Gotowe gdy" z docs/PLAN.md na testy Vitest, rozdziela testy offline od wymagających Dockera, wymusza sprawdziany ujemne i szkicuje protokół docs/testy/<faza>.md w ustalonym formacie. Używaj, gdy użytkownik pisze "testy fazy", "przetestuj F0.3", "protokół testów", "napisz testy do tej fazy", "czy faza jest gotowa", "checklista manualna", albo gdy kończy się implementacja fazy i brakuje protokołu.
argument-hint: "[faza, np. F0.3; domyślnie faza w toku]"
---

# phase-tests: testy i protokół fazy

Argument: identyfikator fazy (np. `F0.3`). Bez argumentu weź pierwszą fazę bez ✅ w `docs/PLAN.md` i potwierdź z użytkownikiem.

Dlaczego osobny skill: Definicja Ukończenia (PLAN §0) wymaga w każdej fazie testów automatycznych, checklisty manualnej i zapisanego protokołu, a format jest stały. Ten skill pilnuje, żeby protokół opisywał tylko to, co faktycznie wykonano.

Zasady stałe: nigdy nie commituj ani nie pushuj. Dokumenty po polsku, kod i komentarze po angielsku. Nie wymyślaj wyników: wpisz OK tylko dla testu, który uruchomiłeś i który przeszedł.

## Kroki

1. **Zakres fazy.** Z `docs/PLAN.md` wyciągnij `Zakres`, `Auto`, `Manual`, `Gotowe gdy` i ID wymagań (SPEC). Przeczytaj `docs/testy/F0.1.md` i `F0.2.md` jako wzorzec formatu.
2. **Mapowanie.** Dla każdego punktu `Auto` ustal: istniejący test (szukaj w `tests/**`, `apps/*/src/**/*.test.ts`, `packages/*/src/**/*.test.ts`), albo brakujący. Dla braków zaproponuj test w Vitest (później Testcontainers PostgreSQL 16, Playwright + axe-core wg PLAN §0). Pokaż tabelę: punkt PLAN → test → status (jest / do napisania / wymaga Dockera / manualny).
3. **Podział środowisk.**
   - Offline: `pnpm test`, `pnpm typecheck`, `pnpm lint`. Uruchamiaj sam.
   - Docker/sieć (`docker inspect`, egress, `pnpm test:integration`, `infra/verify.sh`): uruchamiaj tylko po zgodzie użytkownika; w przeciwnym razie wypisz jako kroki do wykonania przez niego, z gotowymi poleceniami w osobnych blokach `bash`.
   - GitHub/urządzenie (kroki G*, M* na telefonie): zawsze kroki dla właściciela.
4. **Sprawdziany ujemne.** Dla każdego testu strażniczego (lint, konfiguracja CI/compose, reguły bezpieczeństwa) pokaż, że potrafi zawieść: wzorzec z `tests/tooling/fixtures/` (zły plik wejściowy musi dać czerwony wynik, dobry zielony). Jeśli test nie ma wersji ujemnej, zaproponuj ją. Test, który nie umie zawieść, nic nie dowodzi.
5. **Testy bezpieczeństwa.** Izolację gospodarstw (RLS) testuj na prawdziwej bazie, nigdy na mocku. Klientowi nie ufamy: testy mają próbować podstawić `household_id`, rolę, autora, pewność OCR. Katalog `tests/security/`.
6. **Pisanie testów.** Gdy brakuje testów i użytkownik się zgodzi, napisz je (TypeScript strict, bez `any`, dokładne wersje zależności; każda nowa zależność wymaga uzasadnienia, B-7).
7. **Uruchomienie.** Uruchom offline'owe testy, zapisz dokładne wyniki (liczba testów, błędy).
8. **Protokół.** Pokaż szkic `docs/testy/<faza>.md` i zapisz po akceptacji. Format:
   - `# Protokół testów: F<x.y> <nazwa>`
   - tabela nagłówkowa: Data, Środowisko, Wymagania, Wynik ogólny
   - Co powstało
   - Decyzje w ramach fazy (kandydaci na ADR oznacz wprost)
   - Testy automatyczne (tabela: test / co sprawdza / wynik)
   - Sprawdziany ujemne
   - Kryterium gotowości ("Gotowe gdy" z PLAN, każdy punkt z wynikiem)
   - Kroki ręczne M1… i kroki GitHub G1… z polami na wynik, jeśli jeszcze niewykonane: "do wykonania".
9. **Podsumowanie.** Wynik: lista rzeczy zrobionych, otwartych kroków dla właściciela, oraz podpowiedź: gdy wszystko zielone, ✅ w PLAN (lokalnie, plik ignorowany przez git), aktualizacja `docs/bezpieczenstwo/macierz.md` i ewentualny ADR w `docs/adr/` (Definicja Ukończenia). Zaproponuj listę plików do `git add` i treść commita po polsku w stylu historii (`F0.3: ...`, ID wymagań); commit wykonuje użytkownik.
