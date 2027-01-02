# ADR 0010: Reset hasła, awaryjne CLI i usunięcie konta

- Status: przyjęta
- Data: 2026-12-26
- Faza: F2.5 (blok B2)
- Wymagania: A-2, A-4, A-7, A-9, A-10, A-11, B-2, D-4, D21, K5, ZN5, ZN6

## Kontekst

Aplikacja nie wysyła e-maili (D5), więc zapomniane hasło odzyskuje się kodem od admina (A-9), a jedyny
admin kodem z polecenia na serwerze (A-10). Kod resetu otwiera cudze konto, więc musi być krótkotrwały,
jednorazowy i nie może dać adminowi więcej, niż pozwala D21. SPEC nie mówi, co dzieje się z TOTP po
resecie ani jak potwierdza się usunięcie konta.

## Decyzja

1. **Jeden mechanizm dla A-9 i A-10.** Admin (po step-up) albo CLI tworzy kod, a nowe hasło ustawia
   wyłącznie `POST /password/reset` z loginem i kodem. Nikt poza właścicielem konta nie poznaje
   nowego hasła. Reset kończy wszystkie sesje i nie tworzy nowej.
2. **Kod** ma 256 bitów, w bazie jest tylko jego SHA-256, a baza odrzuca ważność ponad 15 minut od czasu
   utworzenia. Czas utworzenia podaje API (sterowany zegar w testach), a w kodach z CLI musi to być czas
   bazy. Konto ma najwyżej jeden kod, nowszy zastępuje starszy. Użycie usuwa wiersz.
3. **Kod kończy się razem z członkostwem:** klucz obcy do `memberships` z `ON DELETE CASCADE`. Działa to
   przy każdym sposobie odejścia, a powrót do gospodarstwa nie przywraca kodu.
4. **Gdy admin traci rolę, zostaje usunięty, wychodzi lub usuwa konto, znikają wszystkie otwarte kody
   gospodarstwa** (decyzja właściciela, 2026-12-26), tak jak zaproszenia w ADR 0009. Inaczej były admin
   miałby jeszcze do 15 minut na przejęcie konta domownika bez TOTP. Robi to jedna funkcja
   (`releaseAdmin`), wspólna z regułą ostatniego admina.
5. **Kod od admina nie wyłącza TOTP**, bo admin mógłby wtedy sam wejść na konto domownika (D21).
   Wyłącza je tylko kod z CLI (`clears_totp`), w chwili użycia, razem z kodami zapasowymi. Polityka RLS nie
   pozwala adminowi gospodarstwa utworzyć takiego kodu.
6. **`reset-admin`** działa tylko dla admina gospodarstwa. Kod i wpis audytu `auth.admin_reset` powstają
   w jednej transakcji, więc bez wpisu nie ma kodu.
7. **Dwa wąskie konteksty bazy:** `withPasswordReset` (kod razem z loginem, potem prawa tego konta) i
   `withAdminReset` (tylko CLI). Oba trzymają blokadę gospodarstwa; kolejność blokad jest jak w ADR 0009.
8. **Limit prób** kodu jest wspólny z logowaniem: jeden licznik na konto i jeden na adres (ADR 0007). Hasło
   przy usunięciu konta liczy się w osobnym liczniku sesji.
   Nieznany login, zły, cudzy, zużyty, zastąpiony i wygasły kod dają tę samą odpowiedź
   `403 invalid_reset_code`, przed liczeniem hasha nowego hasła.
9. **Usunięcie konta** (`DELETE /account`) wymaga hasła, z limitem jak przy logowaniu, a na koncie z TOTP
   także świeżego step-up (`403 step_up_required`), bo usunięcia nie da się cofnąć. SPEC A-4 tej akcji nie
   wymienia; to decyzja właściciela z 2026-12-26. Konto bez TOTP nie może wykonać step-up, więc wystarcza
   samo hasło. Wiersze konta znikają przez `ON DELETE CASCADE`.
   W audycie zostaje sam identyfikator, który nie prowadzi już do żadnej osoby. Członkostwo jest
   czytane ponownie po blokadzie konta: gospodarstwo założone w tej samej chwili w innej przeglądarce daje
   `409 household_changed`, bo inaczej zostałoby bez admina.

## Rozważone alternatywy

- **Krótki kod do podyktowania:** wymagałby wolnego hasha w bazie i polegałby wyłącznie na limicie prób.
  Odrzucone.
- **Hasło tymczasowe ustawiane przez admina lub CLI:** zna je druga osoba i trzeba wymusić jego zmianę.
  Odrzucone.
- **CLI wyłączające TOTP od razu:** do czasu użycia kodu konto chroniłoby samo stare hasło. Odrzucone.
- **Unieważnianie tylko kodów odchodzącego admina:** wymaga kolumny z autorem, a mógł on znać także cudze
  kody. Odrzucone, jak w ADR 0009.

## Konsekwencje

- Domownik, który straci telefon i kody zapasowe, nie odzyska konta przez admina. Może zostać zaproszony z
  nowym kontem.
- Admin, który wystawił kod, może sam go użyć i wejść na konto domownika bez TOTP. Kod wymaga step-up, a
  jego utworzenie i użycie są w audycie; właściciel konta zauważy, że jego sesje i hasło przestały działać.
  Chroni przed tym własne TOTP domownika.
- Kto zna login, może blokować także reset, najwyżej na 15 minut na raz (przyjęte, jak w ADR 0007). Kod
  może w tym czasie wygasnąć i trzeba wystawić nowy.
- Konto domownika bez TOTP może usunąć każdy, kto ma jego sesję i hasło. Dane gospodarstwa zostają.
- Własna zmiana hasła nie unieważnia otwartego kodu od admina; kod wygasa najwyżej po 15 minutach.
- To, że `withAdminReset` woła tylko CLI, jest regułą kodu, nie bazy: CLI i API łączą się tą samą rolą
  (ryzyko szczątkowe jak przy kodzie założyciela, ADR 0006).
