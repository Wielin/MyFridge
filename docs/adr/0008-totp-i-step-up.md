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
   też w step-up, bo bez tego osoba bez telefonu nie ustawiłaby nowego.
6. **Limit prób kodu** jest jak dla haseł (ADR 0007, pkt 5), w bazie, jeden na konto: wspólny dla TOTP i
   kodów zapasowych, przy logowaniu, step-up i potwierdzaniu telefonu. Ponowne podanie hasła go nie zeruje. Sprawdzenie, licznik i
   zużycie kodu dzieją się w jednej transakcji z blokadą wiersza.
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
- Kto zna hasło i cierpliwie zgaduje kody, ma około 450 prób na dobę, bo licznik zeruje się po 15
  minutach ciszy. Trafia 3 z miliona kodów, więc przez rok ma około 40% szans. Każda porażka jest w
  audycie (`auth.totp_failed`), a ryzyko kończy zmiana hasła.
- Każde żądanie poza trasami konfiguracji czyta rolę i stan TOTP z bazy. Przy tej skali koszt jest
  pomijalny, a zmiana roli działa od razu.
- Kto zna hasło do konta bez TOTP, może je włączyć na swoim telefonie i odciąć właściciela. Dla admina
  okno kończy się wraz z obowiązkową konfiguracją; domownik zamyka je, włączając TOTP.
- Zmiana hasła wymaga obecnego hasła, ale nie kodu, także na koncie z TOTP (SPEC A-4 jej nie wymienia).
  Kto ma skradzioną sesję i hasło, może więc odciąć właściciela od konta; drugiego składnika nie zmieni.
- API nie ma trasy wyłączającej TOTP; domownik, który je włączył, może tylko zmienić telefon.
