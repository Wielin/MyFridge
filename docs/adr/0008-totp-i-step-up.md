# ADR 0008: TOTP, kody zapasowe i ponowne uwierzytelnienie

- Status: przyjęta
- Data: 2026-12-26
- Faza: F2.3 (blok B1)
- Wymagania: A-1, A-3, A-4, B-9, D-4, D21, ZN5, ZN10

## Kontekst

SPEC wymaga TOTP dla admina, jednorazowych kodów zapasowych oraz ponownego uwierzytelnienia (hasło i
TOTP) przed akcjami wrażliwymi. Serwer musi umieć odczytać sekret TOTP, więc hash nie wystarcza.
PLAN nie podaje liczb: czasu ważności step-up, limitu prób kodu ani długości kodów zapasowych.

## Decyzja

1. **Stan jest w sesji.** Po samym haśle konto z TOTP dostaje sesję `totp_pending`, ważną 10 minut i
   dobrą tylko do podania kodu i wylogowania. Step-up zapisuje w sesji `stepped_up_at` i działa 5
   minut; używanie go nie przedłuża. Obu kolumn nie da się zmienić (`myfridge_app` nie ma prawa
   `UPDATE`): większe prawa zawsze oznaczają nowy wiersz, czyli nowy identyfikator (A-1).
2. **Reguły są w rejestrze tras** (ADR 0007): `pendingTotp`, `adminWithoutTotp` i `stepUp` w
   `config.access`. Egzekwuje je wspólny hook w `app.ts`, a testy biorą listę tras z tego samego
   rejestru. Bez oznaczenia trasa jest zamknięta dla sesji czekającej i dla admina bez TOTP. Nowa akcja
   wrażliwa wymaga `stepUp: true`.
3. **TOTP:** SHA-1, 6 cyfr, 30 sekund, okno ±1 krok, sekret 160 bitów. To parametry, które obsługuje
   każda aplikacja uwierzytelniająca. Baza pamięta ostatni użyty krok, więc ten sam kod ani starszy nie
   zadziała drugi raz.
4. **Sekret** jest szyfrowany AES-256-GCM kluczem `TOTP_ENCRYPTION_KEY`, który dostaje tylko `api`.
   Identyfikator konta jest danymi uwierzytelnianymi (AAD): sekret przepisany w bazie na inne konto nie
   da się odszyfrować. Włączenie TOTP wymaga hasła (z limitem jak przy logowaniu), bo inaczej skradziona
   sesja pozwalałaby włączyć je na cudzym telefonie i odciąć właściciela. Nowy sekret czeka na potwierdzenie kodem, a do tego czasu działa stary.
   Potwierdzenie nowego telefonu wymaga step-up tak samo jak jego rozpoczęcie: kto widział porzucony
   kod QR, nie dokończy wymiany samą skradzioną sesją.
5. **Kody zapasowe:** 10 kodów po 120 bitów, w bazie SHA-256. Przy tej losowości ASVS 6.5.2 nie wymaga
   wolnego hasha. Użycie usuwa wiersz, więc z dwóch równoległych użyć udaje się jedno. Kod zapasowy działa
   też w step-up, bo bez tego osoba bez telefonu nie ustawiłaby nowego. Utworzenie nowych kodów kończy
   pozostałe sesje konta, bo ktoś mógł wejść jednym ze starych (bramka bezpieczeństwa 1, ustalenie U1).
6. **Limit prób kodu** jest jak dla haseł (ADR 0007, pkt 5), w bazie, jeden na konto: wspólny dla TOTP i
   kodów zapasowych, przy logowaniu, step-up i potwierdzaniu telefonu. Ponowne podanie hasła go nie zeruje. Sprawdzenie, licznik i
   zużycie kodu dzieją się w jednej transakcji z blokadą wiersza.
   **Blokada telefonu po 100 błędnych kodach z rzędu** (NIST SP 800-63B-4; bramka 1, ustalenie U8, decyzja
   właściciela z 2027-01-01): licznika `failures_in_a_row` nie zeruje upływ czasu, tylko dobry kod. Po
   blokadzie kody z telefonu dają `403 totp_locked`, a kody zapasowe działają dalej, bo nie da się ich zgadnąć.
   Telefon odblokowuje nowe hasło (zmiana lub reset), bo zgadujący je znał, albo ustawienie nowego telefonu. Sam kod zapasowy go
   nie odblokowuje. Step-up sprawdza blokadę przed hasłem, a licznik haseł
   zeruje dopiero po dobrym kodzie, żeby odpowiedzi nie zdradzały, czy hasło było dobre.
7. **Włączenie TOTP i zmiana telefonu** kończą pozostałe sesje konta: tamte powstały po samym haśle albo
   na zgubionym telefonie. **Jedna blokada na konto:** każda transakcja, która zmienia prawa sesji albo
   działa na ich podstawie (`lockSession`), oraz logowanie i zmiana hasła blokują wiersz
   `user_credentials`. Bez tego sesja, która w tej samej chwili dostawała nowy identyfikator,
   przeżywała zmianę hasła. Po zdobyciu blokady sesja musi nadal istnieć. Od F2.4 te same miejsca biorą
   najpierw blokadę doradczą konta, którą może wziąć także admin (ADR 0009).
8. **Zależność:** `otpauth` (SPEC K3) z jedną zależnością przechodnią `@noble/hashes`, bez skryptów
   instalacyjnych, z podpisanym pochodzeniem.

## Rozważone alternatywy

- **Osobne ciasteczko lub token między hasłem a kodem:** drugi mechanizm o tych samych zagrożeniach co
  sesja. Odrzucone.
- **Krótkie kody zapasowe z Argon2id:** łatwiej je przepisać, ale każda próba wymagałaby do 10 obliczeń
  po 19 MiB. Odrzucone (B-10).
- **Własna implementacja TOTP na `node:crypto`:** kilkadziesiąt linii, ale SPEC K3 wskazuje sprawdzoną
  bibliotekę. Własny kod mają testy, żeby nie sprawdzały biblioteki nią samą.
- **Uchwyt na wersję klucza i jego rotację:** przy 1–2 gospodarstwach wystarczą kody zapasowe i ponowne
  ustawienie TOTP. Odrzucone.

## Konsekwencje

- Wdrożenie wymaga nowej zmiennej w `.env`; bez niej Compose i API nie wystartują.
- Po utracie lub zmianie klucza kody z telefonu dają błąd 500 (z wpisem w logu), a działają tylko kody
  zapasowe. Kto ich nie ma, potrzebuje awaryjnego CLI (F2.5).
- Kto zna hasło i login, może złymi kodami blokować drugi krok logowania, najwyżej na 15 minut na raz
  (przyjęte, jak w ADR 0007).
- Kto zna hasło, ma najwyżej 100 prób z rzędu (ok. 0,03% szans), ale każdy dobry kod właściciela zaczyna
  liczenie od nowa. Częste używanie kodów zwiększa więc łączną szansę zgadującego. Może on też celowo zablokować telefon, co zajmuje
  mu ok. 5 godzin. Właściciel potrzebuje wtedy dwóch kodów zapasowych (do wejścia i do step-up przy zmianie
  hasła), kodu resetu od admina albo CLI. Porażki i blokada są w audycie (`auth.totp_failed`,
  `auth.totp_locked`).
- Licznik błędnych kodów jest wspólny dla logowania i step-up. Kto zna login i hasło, może więc złymi kodami
  wstrzymywać także step-up w otwartej sesji właściciela, a z nim zmianę hasła (ustalenie U9).
- Każde żądanie poza trasami konfiguracji czyta rolę i stan TOTP z bazy. Przy tej skali koszt jest
  pomijalny, a zmiana roli działa od razu.
- Kto zna hasło do konta bez TOTP, może je włączyć na swoim telefonie i odciąć właściciela. Dla admina
  okno kończy się wraz z obowiązkową konfiguracją; domownik zamyka je, włączając TOTP. Ryzyko zaakceptowane
  przez właściciela 2027-01-01 (ustalenie U5), tak samo jak okno ±1 krok (U4).
- Zmiana hasła na koncie z TOTP wymaga obecnego hasła i step-up (bramka 1, ustalenie U3, decyzja właściciela
  z 2027-01-01). Regułę sprawdza sama trasa, nie rejestr, bo konto bez TOTP nie może wykonać step-up.
- API nie ma trasy wyłączającej TOTP; domownik, który je włączył, może tylko zmienić telefon.
