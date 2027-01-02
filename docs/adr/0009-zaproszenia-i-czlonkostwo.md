# ADR 0009: Zaproszenia i członkostwo

- Status: przyjęta
- Data: 2026-12-26
- Faza: F2.4 (blok B2)
- Wymagania: A-1, A-4, A-6, A-7, A-8, B-2, D21, D22, K4, ZN3, ZN6

## Kontekst

Do istniejącego gospodarstwa wchodzi się wyłącznie z zaproszenia (D21). Link jest jedynym dowodem
prawa do wejścia (K4), więc musi być jednorazowy, krótkotrwały i odwoływalny. Gospodarstwo ma zawsze
mieć admina (A-7), także gdy dwóch adminów działa w tej samej chwili.

## Decyzja

1. **Token** ma 256 bitów, a w bazie jest tylko jego SHA-256. Link ma postać
   `<APP_ORIGIN>/invitation#<token>`: część po `#` nie trafia do żadnego serwera, więc nie ma jej w
   logach. Adres pochodzi z konfiguracji, nigdy z żądania. Token wysyła dopiero strona, w treści `POST`.
2. **Użycie i odwołanie to usunięcie wiersza**, jak przy kodzie założyciela (ADR 0006). Stany z A-6
   (użyte, odwołane) zapisuje audyt: `invitation.created`, `invitation.revoked`, `member.joined`.
   `myfridge_app` nie ma prawa `UPDATE`, a baza odrzuca ważność ponad 24 h.
3. **Członkostwo pilnuje baza.** Polityka `memberships_insert` pozwala dodać tylko siebie: jako admina
   gospodarstwa utworzonego w tej samej transakcji albo jako domownika z ważnym zaproszeniem do tego
   gospodarstwa. Admin nie dopisze nikogo, nawet przez błąd w API.
4. **Trzy wąskie konteksty bazy:** `withInvitation` (samo zaproszenie), `withJoining` (zalogowana osoba
   dołącza) i `withInvitedRegistration` (nowe konto dołącza).
5. **Jedna zmiana członków naraz w gospodarstwie:** blokada doradcza PostgreSQL do końca transakcji
   (`withHousehold` z opcją `exclusive` i konteksty dołączania). Rola jest czytana po zdobyciu blokady,
   więc admin, który właśnie stracił rolę, już nic nie zmieni. Członkostwo jest sprawdzane także
   przed blokadą, żeby obca osoba nie wstrzymywała zmian w cudzym gospodarstwie. Kolejność jest
   stała: najpierw gospodarstwo, potem konto, dzięki czemu nie ma zakleszczeń.
6. **Zmiana roli i usunięcie kończą wszystkie sesje tej osoby**, bo admin nie może wymienić cudzego
   identyfikatora (A-1, A-8). Obejmuje to sesję zapisywaną w tej samej chwili: zmiany sesji jednego
   konta mają wspólną blokadę doradczą (`lockAccount`), bo blokady wiersza z ADR 0008 admin nie może
   założyć na cudzym koncie. Kto dołącza lub wychodzi sam, dostaje nowy identyfikator, a na
   pozostałych urządzeniach loguje się ponownie.
7. **Awans i odebranie roli to osobne trasy** bez roli w treści żądania, więc zakaz pola `role` (B-3)
   nie ma wyjątków. Obie, tak jak usunięcie członka, wymagają step-up (A-4).
8. **Gdy admin traci rolę, zostaje usunięty lub wychodzi, znikają wszystkie otwarte zaproszenia
   gospodarstwa** (decyzja właściciela, 2026-12-26). Inaczej wróciłby linkiem utworzonym wcześniej.
9. **Jedna odpowiedź** `403 invalid_invitation` dla tokenu nieznanego, zużytego, odwołanego i
   wygasłego, przed liczeniem hasha hasła i przed sprawdzeniem loginu. Odmowa przy ważnym tokenie
   (zajęty login, słabe hasło, ktoś już w gospodarstwie) nie zużywa zaproszenia.
10. **`web` odpowiada tylko na nazwę z `APP_ORIGIN`** oraz `127.0.0.1` i `localhost` (healthcheck);
    reszta dostaje 421. Bez poprawnej nazwy kontener nie startuje.

## Rozważone alternatywy

- **Kolumna ze stanem zaproszenia zamiast usuwania:** druga historia obok audytu i warunek, o którym
  trzeba pamiętać w każdym zapytaniu. Odrzucone.
- **Unieważnianie tylko zaproszeń utworzonych przez odchodzącego admina:** wymaga kolumny z autorem, a
  odchodzący mógł znać także cudze linki. Odrzucone przez właściciela.
- **Blokada wiersza gospodarstwa (`FOR UPDATE`):** wymaga prawa do zmiany gospodarstwa, którego
  domownik i osoba zaproszona nie mają. Odrzucone.
- **Limit prób dla tokenu:** 256 bitów nie da się zgadnąć, a wspólny limit żądań na adres już działa.

## Konsekwencje

- Kto ma link, ten wchodzi (K4). Chronią przed tym czas, jednorazowość, odwołanie i lista członków,
  którą razem z loginami widzi każdy domownik.
- W kontekście dołączania osoba widzi dane gospodarstwa, zanim powstanie jej członkostwo, ale tylko
  z tokenem i w tej samej transakcji.
- Kto ma ważne zaproszenie, może przy rejestracji sprawdzić, czy dany login istnieje w całej
  instancji (`409 username_taken`). Wynika to z wyboru loginu przez użytkownika; ograniczają to limit
  żądań i 24 h ważności zaproszenia. Ryzyko zaakceptowane (ZN6).
- Utworzenie zaproszenia wymaga step-up (bramka bezpieczeństwa 1, ustalenie U7, decyzja właściciela z
  2027-01-01): inaczej przejęta sesja admina wystarczała, by wprowadzić osobę, która zostaje. Odwołanie
  zaproszenia go nie wymaga, bo tylko odbiera dostęp.
- Osoba usunięta zachowuje konto i może dołączyć tylko z nowym zaproszeniem.
- Reverse proxy musi przekazywać oryginalny nagłówek `Host`, inaczej każda strona da 421.
