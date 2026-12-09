---
name: resume
description: Wznawia pracę nad MyFridge po przerwie. Szybko czyta repo (git, CLAUDE.md, docs/PLAN.md, docs/testy/), ustala, która faza jest zrobiona i która w toku, dopasowuje niezacommitowane pliki do fazy i przedstawia kolejne kroki. Używaj na początku każdej sesji oraz zawsze, gdy użytkownik pisze "wznów", "resume", "gdzie skończyliśmy", "co dalej", "po przerwie", "jaki następny krok" lub zaczyna sesję bez konkretnego zadania. Tylko odczyt, niczego nie zmienia.
allowed-tools: Read, Grep, Glob, Bash(git status:*), Bash(git log:*), Bash(git diff:*), Bash(git branch:*), Bash(pnpm typecheck:*), Bash(pnpm test:*), Bash(ls:*)
---

# resume: start sesji po przerwie

Cel: w kilka minut odtworzyć kontekst i dać użytkownikowi krótki, konkretny raport po polsku. Pracujesz w trybie tylko do odczytu: nie edytujesz plików, nie commitujesz, nie pushujesz (CLAUDE.md).

Dlaczego tak: PLAN.md, SPEC.md, MVP.md i CLAUDE.md są w `.gitignore`, więc `git status` nie pokaże ich zmian. Czytaj je z dysku. Śledzonym zapisem postępu są `docs/testy/F<x.y>.md` oraz historia git.

## Kroki

1. **Git.** `git status --short`, `git log --oneline -10`, `git diff --stat`, `git branch -vv`. Zanotuj niezacommitowane pliki i czy gałąź wyprzedza/zostaje za `origin`.
2. **Instrukcje.** Przeczytaj `CLAUDE.md` (zasady, konwencje, stos). Pamięć z `MEMORY.md` jest już w kontekście.
3. **Plan.** W `docs/PLAN.md` znajdź nagłówki faz `### F<etap>.<n>`. Faza gotowa ma `✅ (data, protokół: ...)`. Wyznacz: ostatnią gotową, pierwszą bez ✅ (następna lub w toku). Dla niej wypisz `Zakres`, `Auto`, `Manual`, `Gotowe gdy` oraz linię `Etap N gotowy, gdy`. Nie czytaj całego pliku, jeśli nie trzeba: użyj Grep po `^###`, potem czytaj tylko właściwy fragment.
4. **Spec.** Z `docs/SPEC.md` czytaj tylko wymagania wskazane w fazie (ID jak A-1, B-7, D10). `docs/interview-notes.md` i `MVP.md` pomiń, chyba że faza tego wymaga (SPEC ma pierwszeństwo nad MVP).
5. **Protokoły.** `ls docs/testy/`. Sprawdź, czy dla fazy w toku istnieje protokół i czy kroki ręczne/GitHub (M*, G*) poprzednich faz są odhaczone. Brak odhaczenia zgłoś jako pytanie do właściciela.
6. **Dopasowanie pracy w toku.** Przypisz niezacommitowane pliki do fazy (np. `infra/`, `tests/infra/` → F0.3). Zaznacz pliki spoza zakresu fazy.
7. **Zdrowie.** Uruchom `pnpm typecheck` i `pnpm test` (testy offline, bez Dockera). Raportuj w jednej linii: zielone/czerwone + liczba testów lub pierwszy błąd. Nie uruchamiaj `docker`, instalacji ani niczego z siecią.
8. **Niespójności.** Porównaj dokumenty z rzeczywistością i zgłoś rozjazdy, np.: CLAUDE.md twierdzi "kod nie istnieje", a `apps/` istnieje; CLAUDE.md mówi, że PLAN jest śledzony, a `.gitignore` go ignoruje; faza zrobiona w kodzie, a bez ✅ lub bez protokołu; brak `docs/adr/` albo `docs/bezpieczenstwo/macierz.md`, gdy faza ich wymaga. Zgłaszaj, nie naprawiaj.

## Format raportu

Maksymalnie ok. 25 linii, po polsku, dokładnie te sekcje:

**Gdzie jesteśmy**: ostatnia gotowa faza, faza w toku, % zakresu (szacunek z kodu).
**Niezacommitowane**: pliki pogrupowane wg fazy.
**Stan zdrowia**: typecheck / testy.
**Następne kroki**: 3 do 5 kroków w kolejności, każdy z odniesieniem do `Auto`/`Manual`/`Gotowe gdy` i ID wymagań.
**Ryzyka i niespójności**: lista z kroku 8.
**Pytania do właściciela**: kroki, które może wykonać tylko on (GitHub, Docker, urządzenie mobilne).

Zakończ jedną propozycją pierwszego kroku i podpowiedzią właściwego skilla: `/phase-tests <faza>` do testów fazy. Zasada priorytetów z PLAN: przy braku czasu tniemy OCR (P1), nigdy rdzenia UX ani bezpieczeństwa (P0). Uwzględnij ją, gdy proponujesz kolejność.
