# Macierz zagrożenie → wymaganie → test

Każde zagrożenie z `model-zagrozen.md` ma tu dokładnie jeden wiersz. Kolumna „Testy / status”
zawiera wpisy rozdzielone średnikiem:

- tag testu, np. `[F0.4][K6]`, albo ścieżkę `tests/…`: test istnieje i dowodzi zabezpieczenia;
- `TODO F<x.y>`: zabezpieczenie i test powstaną w podanej fazie PLAN;
- `poza zakresem: <powód>`: funkcja nie istnieje w tej wersji;
- `akceptacja: <powód>`: ryzyko świadomie przyjęte (SPEC §5 lub ADR).

Spójność z modelem, istnienie tagów, plików testów i ADR-ów oraz format wpisów sprawdza
`tests/security/threat-docs.test.ts` (część `pnpm test`, więc także CI). Każda faza aktualizuje
wiersze swoich wymagań (DoD, PLAN §0).

| Zagrożenie                                                | Wymagania                     | Testy / status                                                                                                                                    |
| --------------------------------------------------------- | ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| K1 Łańcuch dostaw npm                                     | B-7; B-8; ADR 0002            | tests/tooling/ci-config.test.ts; tests/infra/compose-config.test.ts; tests/infra/runtime.docker.test.ts; TODO F2.6                                |
| K2 Błąd RLS z pulą połączeń                               | B-2; ADR 0006                 | tests/integration/db/rls.test.ts; tests/integration/db/schema-roles.test.ts; tests/tooling/lint-rules.test.ts                                     |
| K3 Własne uwierzytelnianie z błędem                       | A-1; A-2; A-3; A-4            | TODO F2.1; TODO F2.3; TODO F10.1                                                                                                                  |
| K4 Zaproszenie nie weryfikuje tożsamości                  | A-6; A-8                      | TODO F2.4                                                                                                                                         |
| K5 Jedyny admin traci hasło i TOTP                        | A-3; A-7; A-10; D15           | TODO F2.3; TODO F2.4; TODO F2.5                                                                                                                   |
| K6 Token API DNS                                          | B-9; ADR 0004                 | [F0.4][K6]                                                                                                                                        |
| K7 Adres Tailscale w publicznym DNS                       | D4; ADR 0004                  | akceptacja: świadomie przyjęte w SPEC §5, adres osiągalny tylko z tailnetu                                                                        |
| K8 Pamięć OCR na słabym telefonie                         | R-2; N-4; N-5                 | TODO F7.3; TODO F7.6                                                                                                                              |
| K9 Dokładność OCR poniżej 70%                             | R-3; D18                      | TODO F7.6                                                                                                                                         |
| K10 Niereprezentatywny zestaw testowy OCR                 | R-3; D18                      | TODO F7.1; TODO F7.6                                                                                                                              |
| K11 Dane wrażliwe na prawdziwych paragonach               | R-2                           | TODO F7.1                                                                                                                                         |
| K12 Zawodny web push na iOS                               | S-4; N-5; Z-3                 | TODO F5.1; akceptacja: best-effort zgodnie z SPEC §5 i N-5, widok „co wygasa” zastępuje push                                                      |
| K13 Zatrucie aliasów                                      | L-1; L-2; L-3; D10            | TODO F8.1; TODO F8.3                                                                                                                              |
| K14 Spreparowany szkic                                    | R-5; R-11; B-10               | TODO F7.4; TODO F8.3                                                                                                                              |
| K15 Stored XSS z tekstu OCR                               | B-4                           | tests/tooling/lint-rules.test.ts; TODO F2.6                                                                                                       |
| K16 Retencja kopii 5 dni                                  | D-3; D-1; D16                 | TODO F6.2; akceptacja: kompromis na rzecz prywatności (SPEC §5, D16), eksport przez admina jako ręczna kopia                                      |
| K17 Wolny rozwój przy jednym autorze                      | D18                           | akceptacja: ryzyko projektowe, kolejność etapów w PLAN stawia rdzeń i bezpieczeństwo przed OCR                                                    |
| K18 Synchronizacja offline listy                          | S-2; D12                      | TODO F4.2                                                                                                                                         |
| ZM1 IDOR między gospodarstwami                            | B-1; B-2; ADR 0006            | tests/integration/db/rls.test.ts; tests/integration/db/schema-roles.test.ts; TODO F2.2; TODO F10.1                                                |
| ZM2 Przejęcie lub zgadnięcie zaproszenia                  | A-6                           | TODO F2.4                                                                                                                                         |
| ZM3 Przejęcie konta                                       | A-1; A-2; A-3; B-5            | TODO F2.1; TODO F2.3                                                                                                                              |
| ZM4 Eskalacja Użytkownik → Admin                          | B-3; A-4; A-7                 | TODO F2.2; TODO F2.3                                                                                                                              |
| ZM5 Stored XSS z tekstu OCR                               | B-4                           | tests/tooling/lint-rules.test.ts; TODO F7.5                                                                                                       |
| ZM6 Spreparowany szkic (fałszywa pewność OCR)             | R-5; R-11                     | TODO F7.4; TODO F8.3                                                                                                                              |
| ZM7 Zatrucie aliasów lub statystyk                        | L-1; T-4; D9; D10             | TODO F8.1; TODO F8.4                                                                                                                              |
| ZM8 Łańcuch dostaw silnika OCR                            | B-7; B-4                      | TODO F7.3                                                                                                                                         |
| ZM9 Share Target i plik e-paragonu                        | R-12                          | poza zakresem: Web Share Target wycięty w SPEC §2, import e-paragonu (R-12) to P2 w opcjonalnym Etapie 9                                          |
| ZM10 Manipulacja logiką domeny                            | Z-4; R-9; R-10; D7; D11       | TODO F3.2; TODO F7.4; TODO F8.3                                                                                                                   |
| ZM11 Wyczerpanie zasobów                                  | B-10; B-8; R-5                | [F0.4][B-10]; tests/infra/compose-config.test.ts; tests/infra/runtime.docker.test.ts; TODO F2.1                                                   |
| ZM12 Wyciek w powiadomieniach i logach                    | S-4; D-4; D17                 | tests/integration/db/schema-roles.test.ts; TODO F5.1; TODO F6.1                                                                                   |
| ZN1 Zewnętrzny reverse proxy jako element zaufany         | B-6; B-9; ADR 0004            | [F0.4][ADR 0004]; [F0.4][B-6]; TODO F2.1; akceptacja: TLS poza stosem, proxy widzi ciasteczka sesji, port web dostępny tylko dla proxy (ADR 0004) |
| ZN2 Podszycie lub utrata adresu klienta (X-Forwarded-For) | A-2; ADR 0004                 | TODO F2.1                                                                                                                                         |
| ZN3 Dowolny nagłówek Host w linkach                       | A-6; ADR 0004                 | TODO F2.4                                                                                                                                         |
| ZN4 Kopie zapasowe                                        | D-3; D16                      | TODO F6.2                                                                                                                                         |
| ZN5 Cykl życia sesji i kodów jednorazowych                | A-1; A-3; A-8; A-9; ADR 0006  | tests/integration/db/rls.test.ts; TODO F2.1; TODO F2.3; TODO F2.5                                                                                 |
| ZN6 Enumeracja kont i zaproszeń                           | A-2; A-6                      | TODO F2.1; TODO F2.4                                                                                                                              |
| ZN7 Cache i kolejka offline w przeglądarce                | S-2; A-8; B-1                 | TODO F4.2; TODO F2.6                                                                                                                              |
| ZN8 Kanał web push i kontener egress                      | S-4; B-8; B-9; ADR 0002       | TODO F5.1                                                                                                                                         |
| ZN9 Clickjacking                                          | B-4                           | TODO F2.6                                                                                                                                         |
| ZN10 Kod założyciela i klucz szyfrujący TOTP              | A-1; A-3; A-10; B-2; B-9; D20 | tests/integration/db/founder-codes.test.ts; [F2.1][A-1]; [F2.1][D20]; [F2.1][B-9]; TODO F2.1; TODO F2.3; TODO F2.5                                |
