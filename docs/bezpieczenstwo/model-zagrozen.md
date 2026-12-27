# Model zagrożeń MyFridge

- Wersja: szkielet startowy (F0.5, 2026-12-13); rozwijany w kolejnych fazach, kompletny w F10.3.
- Źródła: SPEC §5 (ryzyka K1–K18), MVP §11 (zagrożenia bez numerów, tu ZM1–ZM12), ADR 0002 i 0004.
- Powiązania: `macierz.md` (zagrożenie → wymaganie → test), `polityka-zaleznosci.md` (B-7).
- Pilnuje: `tests/security/threat-docs.test.ts` (każde zagrożenie ma opis i dokładnie jeden wiersz
  w macierzy).

## Zakres i założenia

MyFridge to samodzielnie hostowana PWA dla 1–2 gospodarstw domowych. Model obejmuje aplikację:
przeglądarkę na telefonie (PWA, OCR), kontenery `web`, `api`, `db` oraz kopie zapasowe. Nie obejmuje
infrastruktury właściciela (hiperwizor, sieć, reverse proxy z TLS, DNS); z niej model przyjmuje
tylko założenia zapisane w ADR 0004.

### Aktywa

- Dane gospodarstwa: zapasy, terminy, lista zakupów, aliasy, statystyki zużycia.
- Konta: hasła (hash Argon2id), sekrety TOTP, kody zapasowe, sesje.
- Integralność decyzji serwera: auto-zatwierdzanie paragonu, role, przynależność do gospodarstwa.
- Sekrety wdrożenia: hasła ról bazy, klucz szyfrujący TOTP, klucze VAPID, klucz szyfrowania kopii.
- Kopie zapasowe bazy (szyfrowane, retencja 5 dni).
- Dostępność usługi na słabym telefonie i małej VM.

### Granice zaufania

1. **Telefon → reverse proxy (TLS).** Klient nie jest zaufany: wszystko, co przychodzi z
   przeglądarki (szkic paragonu, pewność OCR, rola, `household_id`, autor), serwer sprawdza sam.
2. **Reverse proxy → `web`.** TLS kończy się poza stosem (ADR 0004). Reverse proxy jest elementem
   zaufanym: widzi cały ruch, także ciasteczka sesji (ZN1).
3. **`web` → `api` → `db`.** `api` i `db` są tylko w sieci `internal` bez wyjścia do internetu
   (ADR 0002). Aplikacja łączy się z bazą rolą bez `BYPASSRLS`; izolację gospodarstw wymusza RLS.
4. **`api` → usługi web push.** Jedyny planowany ruch wychodzący (F5.1), przez allowlistę.
5. **Kopie zapasowe → lokalizacja poza VM.** Zaszyfrowane przed opuszczeniem VM (D-3).

### Konwencja identyfikatorów

- `K1–K18`: ryzyka z SPEC §5, numeracja bez zmian.
- `ZM1–ZM12`: zagrożenia z MVP §11 w kolejności, w jakiej je tam wymieniono.
- `ZN1…`: zagrożenia dodane później (decyzje architektoniczne, przeglądy).

Część zagrożeń z MVP pokrywa się z ryzykami SPEC (np. ZM5 = K15); każde ma własny wiersz w
macierzy, a opis wskazuje odpowiednik.

## Ryzyka z SPEC §5 (K1–K18)

### K1: Atak na łańcuch dostaw npm

Przejęta paczka lub złośliwy skrypt instalacyjny uruchamia kod w CI, w obrazie API lub w
przeglądarce. **Wpływ:** wyciek danych, przejęcie serwera lub frontu. **Zabezpieczenia:**
zapobieganie według B-7 (`polityka-zaleznosci.md`) oraz ograniczanie skutków według B-8: kontener
API bez roota, z systemem plików tylko do odczytu, bez uprawnień jądra i bez wyjścia do internetu
(ADR 0002; od F5.1 z wąską allowlistą usług push, zob. ZN8); CSP `connect-src 'self'` na froncie (F2.6).

### K2: Błąd RLS z pulą połączeń

`SET` zamiast `SET LOCAL` albo zapytanie poza transakcją zostawia kontekst gospodarstwa na
połączeniu z puli i następne żądanie widzi cudze dane. **Wpływ:** wyciek między gospodarstwami.
**Zabezpieczenia:** B-2, jedyny helper `withHousehold` z `set_config(…, true)` w transakcji, test
„brak kontekstu = 0 wierszy” i test dwóch gospodarstw na każdym endpoincie (F1.2).

### K3: Samodzielnie napisane uwierzytelnianie zawiera błąd

Sesje, TOTP i limity prób są składane samodzielnie (D1). **Wpływ:** przejęcie konta.
**Zabezpieczenia:** sprawdzone biblioteki niskiego poziomu (`@node-rs/argon2`, `otpauth`), testy
według WSTG i przegląd kodu auth według ASVS V6/V7 (F2.1–F2.3, F10.1).

### K4: Zaproszenie nie weryfikuje tożsamości

Aplikacja nie zna adresów e-mail ani innych danych kontaktowych, więc kto ma link lub kod QR
zaproszenia, ten dołącza do gospodarstwa i sam ustala login. **Wpływ:** wejście obcej osoby do gospodarstwa. **Zabezpieczenia:** TTL 24 h, jednorazowość,
odwołanie, przekazanie osobiście lub kodem QR; admin widzi nowych członków i może ich usunąć (A-6,
A-8, F2.4). Gdy admin traci rolę lub odchodzi, znikają wszystkie otwarte zaproszenia, więc nie wróci
linkiem utworzonym wcześniej (ADR 0009). Działa to też w drugą stronę: link nie mówi, do czyjego
gospodarstwa prowadzi, więc ktoś obcy może podsunąć własny. Dołączenie wymaga osobnego kliknięcia, a
ekran ostrzega, żeby przyjmować zaproszenia tylko od znanych osób (F2.6). Ograniczenie opisane w
dokumentacji.

### K5: Jedyny admin traci hasło i TOTP

Bez maila nie ma samoobsługowego odzyskiwania. **Wpływ:** utrata dostępu do gospodarstwa.
**Zabezpieczenia:** kody zapasowe (A-3), wielu adminów (A-7, D15), procedura CLI z audytem (A-10): jednorazowy
kod na 15 minut, którego użycie ustawia nowe hasło i wyłącza utracone TOTP (F2.5, ADR 0010).

### K6: Token API DNS pozwala wystawiać certyfikaty dla domeny

Kto ma token DNS, może wystawić ważny certyfikat dla domeny i podszyć się pod aplikację.
**Wpływ:** podszycie się pod domenę. **Zabezpieczenia:** od ADR 0004 token DNS i certyfikat są
poza stosem aplikacji (u reverse proxy właściciela); żaden kontener MyFridge nie dostaje tokenu,
co sprawdzają testy statyczne i na żywym stosie (B-9).

### K7: Publiczny rekord DNS ujawnia adres Tailscale

Rekord domeny wskazuje prywatny adres 100.x. **Wpływ:** niewielki wyciek informacji o
infrastrukturze; adres jest osiągalny tylko z tailnetu. **Zabezpieczenia:** świadomie
zaakceptowane (SPEC §5); przy certyfikacie wildcard nazwa hosta aplikacji nie trafia do logów
Certificate Transparency. Przy certyfikacie jednodomenowym nazwa hosta trafia do logów CT; to również jest akceptowane.

### K8: Pamięć OCR na iOS Safari i słabym Androidzie

Pamięć WASM rośnie i nie maleje; kilka skanów pod rząd może zamknąć kartę. **Wpływ:** awaria
strony, utrata szkicu. **Zabezpieczenia:** skalowanie przed OCR, jeden worker zamykany po skanie,
przetwarzanie po jednym zdjęciu, ręczne dodanie jako ścieżka awaryjna (R-2, N-4, N-5, F7.3).

### K9: Dokładność OCR poniżej 70% na papierze termicznym

**Wpływ:** funkcja skanowania (P1) mało użyteczna. **Zabezpieczenia:** słownik skrótów, aliasy,
parser per sieć; OCR jest P1, więc rdzeń działa bez niego (D18). Pomiar w F7.6.

### K10: Zestaw testowy OCR jest niereprezentatywny

Autor zbiera paragony sam, więc zestaw może nie pokrywać produktów i układów. **Wpływ:** zawyżony
wynik pomiaru. **Zabezpieczenia:** paragony syntetyczne, raport per sieć, pomiar na paragonach
spoza zestawu (F7.1, F7.6).

### K11: Prawdziwe paragony zawierają dane wrażliwe

Końcówka karty, karta lojalnościowa, miejsce i czas zakupu. **Wpływ:** wyciek przez repozytorium.
**Zabezpieczenia:** zdjęcia nigdy nie opuszczają telefonu w działającej aplikacji (R-2); obrazy
testowe i oczekiwane wyniki JSON prawdziwych paragonów tylko w katalogu `/dokumenty` ignorowanym
przez git, bo repozytorium jest publiczne, a wynik pokazuje, co kupują domownicy. Do repo trafiają
wyłącznie paragony syntetyczne (F7.1).

### K12: Web push na iOS jest zawodny

Push działa tylko w PWA zainstalowanej na ekranie głównym (iOS ≥ 16.4) i bywa wstrzymywany w tle.
**Wpływ:** brak powiadomień na iPhonie. **Zabezpieczenia:** świadomie best-effort (N-5); widok
„co wygasa” na ekranie głównym (Z-3); instrukcja instalacji w aplikacji (F5.1).

### K13: Zatrucie aliasów

Pomyłka lub przejęte konto domownika uczy aplikację błędnych powiązań nazwa → produkt. **Wpływ:**
błędne auto-zatwierdzenia kolejnych paragonów. **Zabezpieczenia:** alias tylko z jawnej poprawki,
auto-zatwierdzanie po 2 potwierdzeniach, nadpisanie z potwierdzeniem, audyt, cofanie przez admina,
limit 5000 aliasów (L-1–L-3, D10, F8.1, F8.3).

### K14: Spreparowany szkic paragonu

Klient wysyła szkic z fałszywą pewnością, ujemnymi ilościami lub ogromną liczbą linii. **Wpływ:**
zatrucie danych, wyczerpanie zasobów. **Zabezpieczenia:** schemat Zod `strict` z limitami (R-5),
decyzja o auto-zatwierdzeniu wyłącznie na kryteriach serwera, pewność od klienta ignorowana (R-11),
limity zasobów (B-10).

### K15: Stored XSS z tekstu OCR

Tekst z paragonu (lub wpisany ręcznie) zawiera znaczniki, które przeglądarka wykonuje. **Wpływ:**
przejęcie sesji. **Zabezpieczenia:** domyślne escapowanie Svelte, zakaz `{@html}` wymuszony
linterem, CSP bez `unsafe-inline` dla skryptów (B-4, F2.6). Skrypt startowy SvelteKit jest
dopuszczony skrótem SHA-256 liczonym przy budowie obrazu (ADR 0011).

### K16: Retencja kopii 5 dni

Błąd zauważony po 6 dniach jest nieodwracalny. **Wpływ:** utrata danych. **Zabezpieczenia:**
świadomy kompromis na rzecz prywatności (D16); eksport przez admina jako ręczna kopia (D-1); test
odtworzenia co 120 dni (F6.2). Warunek akceptacji: cicha awaria kopii jest wykrywana (ZN4).

### K17: Wolny rozwój przy jednym autorze

**Wpływ:** niedowiezienie funkcji P0. **Zabezpieczenia:** kolejność etapów w PLAN (rdzeń i
bezpieczeństwo przed OCR), P2 wycięte, przy braku czasu tniemy OCR (D18). To ryzyko projektowe, nie bezpieczeństwa; cięcie zakresu nigdy nie dotyczy wymagań P0 bezpieczeństwa.

### K18: Synchronizacja offline listy zakupów

Operacje wykonane offline wracają z opóźnieniem, w duplikatach lub w konflikcie. **Wpływ:** rozjazd
listy. **Zabezpieczenia:** identyfikator operacji generowany przez klienta, serwer idempotentny,
„ostatni zapis wygrywa” (S-2, D12, F4.2).

## Zagrożenia z MVP §11 (ZM1–ZM12)

### ZM1: IDOR między gospodarstwami

Użytkownik podaje identyfikator zasobu innego gospodarstwa w ścieżce lub w ciele żądania.
**Wpływ:** odczyt lub zmiana cudzych danych. **Zabezpieczenia:** autoryzacja obiektowa na każdym
endpoincie (B-1) i druga warstwa w bazie, RLS (B-2); test dwóch gospodarstw na każdej trasie
(F1.2, F2.2, F10.1). Odpowiednik ryzyka K2 po stronie API.

### ZM2: Przejęcie lub zgadnięcie zaproszenia

Link lub kod QR trafia do niepowołanej osoby albo token da się zgadnąć. **Wpływ:** wejście do
gospodarstwa. **Zabezpieczenia:** losowy token, w bazie tylko hash, TTL 24 h, jednorazowość,
odwołanie (A-6, F2.4). Kod QR rysuje przeglądarka admina, bez zewnętrznej usługi (F2.6). Token stoi w linku po `#`, więc nie trafia do logów serwerów, a członkostwo bez
ważnego zaproszenia odrzuca sama baza (ADR 0009). Związane z K4.

### ZM3: Przejęcie konta

Zgadywanie hasła, kradzież sesji, CSRF. **Wpływ:** dostęp do danych gospodarstwa w imieniu ofiary.
**Zabezpieczenia:** Argon2id, limity prób per konto i per IP (A-1, A-2), sesja w ciasteczku
`HttpOnly`/`Secure`/`SameSite=Strict`, sprawdzanie `Origin` (B-5), TOTP dla admina (A-3). Samą
skradzioną sesją nie da się włączyć TOTP ani zmienić telefonu: pierwsze wymaga hasła, drugie hasła i
kodu. Usunięcie konta wymaga hasła, a przy włączonym TOTP także świeżego kodu (A-4, A-11, ADR 0010).
**Ryzyko szczątkowe:** kto zna hasło, może włączyć TOTP na koncie, które go nie ma, a ze skradzioną
sesją także zmienić hasło bez kodu (ADR 0008). Związane z K3.

### ZM4: Eskalacja Użytkownik → Admin (mass assignment)

Domownik dopisuje do żądania `role`, `householdId` lub `createdBy`. **Wpływ:** przejęcie
gospodarstwa. **Zabezpieczenia:** schematy Zod `strict`, rola i przynależność nigdy z ciała
żądania (B-3), nadanie roli Admin tylko po ponownym uwierzytelnieniu (A-4, A-7).

### ZM5: Stored XSS z tekstu OCR

Jak K15, z naciskiem na tekst przychodzący ze skanu paragonu (nazwy pozycji). **Wpływ:** wykonanie
skryptu w sesji domownika, przejęcie sesji. **Zabezpieczenia:** B-4; nazwy z OCR wyświetlane
wyłącznie jako tekst na ekranie potwierdzenia (F7.5).

### ZM6: Spreparowany szkic paragonu (w tym fałszywa pewność OCR)

Jak K14: klient omija własny interfejs i wysyła dowolny JSON, np. z pewnością 100% dla każdej
pozycji. **Wpływ:** auto-zatwierdzenie błędnych pozycji, zatrucie zapasów. **Zabezpieczenia:** R-5,
R-11; pewność OCR od klienta nie wpływa na decyzję serwera (F7.4, F8.3).

### ZM7: Zatrucie aliasów lub statystyk

Ręczne lub przez przejęte konto: błędne aliasy (K13) albo sztuczne zużycia zmieniające medianę
czasu zużycia. **Wpływ:** błędne auto-zatwierdzenia i podpowiedzi terminu. **Zabezpieczenia:** L-1,
D10; mediana tylko podpowiada i nigdy nie nadpisuje terminu użytkownika (T-4, D9).

### ZM8: Łańcuch dostaw silnika OCR (WASM, model)

Podmieniony plik WASM, worker lub model językowy Tesseract.js. **Wpływ:** wykonanie obcego kodu w
przeglądarce. **Zabezpieczenia:** pliki hostowane lokalnie, przypięte wersje, sumy SHA-256
sprawdzane w buildzie (B-7), CSP `script-src 'self' 'wasm-unsafe-eval'` z uzasadnionym wyjątkiem
(B-4, F7.3).

### ZM9: Wejście z Share Target i z pliku e-paragonu

Złośliwy plik udostępniony do aplikacji albo spreparowany PDF e-paragonu. **Wpływ:** awaria lub
wykonanie kodu w przeglądarce. **Zabezpieczenia:** Web Share Target wycięty w SPEC §2; import
e-paragonu (R-12) to P2 w opcjonalnym Etapie 9, który ma własne kryterium „uszkodzony PDF nie
blokuje UI”. W tej wersji brak powierzchni ataku.

### ZM10: Manipulacja logiką domeny

Duplikat paragonu, ujemne ilości, zużycie ponad stan, cofnięcie zmienionych pozycji. **Wpływ:**
niespójne zapasy. **Zabezpieczenia:** sztuka = rekord, brak ujemnych ilości, konflikt przy
zużyciu już zużytego (Z-4, D7), deduplikacja paragonu (R-9), cofnięcie tylko nietkniętych pozycji
(R-10, D11).

### ZM11: Wyczerpanie zasobów

Duże ciała żądań, zalew żądań, ciężkie operacje na małej VM. **Wpływ:** niedostępność usługi.
**Zabezpieczenia:** limit ciała 64 KiB w `web` i w API, limity pamięci i procesów kontenerów
(B-8, B-10), limity szkicu (R-5), najwyżej 300 żądań na minutę z jednego adresu i 4 równoległe
obliczenia Argon2id (F2.1).

### ZM12: Wyciek w powiadomieniach i logach

Treść push przechodzi przez serwery Apple/Google i jest widoczna na ekranie blokady; logi i audyt
mogą utrwalić dane osobowe. **Wpływ:** ujawnienie danych domowników. **Zabezpieczenia:** push bez
nazw produktów (S-4, D17), audyt bez danych osobowych i treści paragonów, retencja 90 dni (D-4),
logger API bez nagłówków, ciasteczek i treści żądań (F5.1, F6.1).
Dotyczy też logów dostępu nginx w `web` (adresy, ścieżki z identyfikatorami) i logów Dockera:
domyślny sterownik `json-file` nie ma rotacji, więc logi rosną bez limitu i mają inną retencję niż
90 dni z D-4. Rotacja (`logging:` w `infra/compose.yaml`) i zakres logów dostępu: F6.1.

## Zagrożenia dodane (ZN)

### ZN1: Zewnętrzny reverse proxy z TLS jest elementem zaufanym

TLS, certyfikat i token DNS są poza stosem (ADR 0004). Reverse proxy widzi cały ruch, w tym
ciasteczka sesji, a odcinek reverse proxy → `web` to zwykły HTTP. **Wpływ:** przejęcie reverse
proxy lub dostęp do portu `web` z pominięciem proxy daje podsłuch i modyfikację ruchu.
**Zabezpieczenia po stronie aplikacji:** stos nie przechowuje żadnego sekretu TLS ani DNS, `web`
domyślnie słucha tylko na loopbacku, nagłówki bezpieczeństwa (HSTS, CSP) ustawia `web`,
więc nie zależą od konfiguracji proxy. **Założenie wdrożeniowe (ADR 0004):** port `web` osiąga
tylko reverse proxy. Ryzyko szczątkowe przyjęte.
Gdy port `web` jest osiągalny z pominięciem proxy (np. `WEB_BIND` na adresie LAN bez ograniczeń),
ciasteczka `Secure` i HSTS nie chronią odcinka HTTP, a nagłówki `X-Forwarded-*` da się podrobić;
aplikacja ufa tym nagłówkom tylko od znanego hopu (ZN2, F2.1).

### ZN2: Podszycie lub utrata adresu klienta (X-Forwarded-For)

Łańcuch to reverse proxy → `web` → `api`. Gniazdo `api` widzi adres kontenera `web`, a gniazdo `web`
adres reverse proxy. Bez zaufania obu hopom wszyscy klienci mieliby w API ten sam adres, więc limit
prób per IP (A-2) stałby się jednym globalnym limitem. Po zaufaniu złemu hopowi lewy wpis
`X-Forwarded-For` jest podrabialny. **Wpływ:** jeden atakujący blokuje logowanie wszystkim
(DoS) albo omija limit per IP podając cudzy adres. **Zabezpieczenia (F2.1):** `web` dopisuje adres
nadawcy (`$proxy_add_x_forwarded_for`), a API ufa dokładnie dwóm hopom: `web` (sąsiad w sieci `internal`, której usługi uznajemy za własne) i reverse proxy o adresie z `TRUSTED_PROXY`, po czym bierze skrajnie prawy niezaufany
wpis. Kto ominie reverse proxy, jest liczony po własnym adresie. Zły `TRUSTED_PROXY` nie otwiera
obejścia, tylko daje jeden wspólny limit. Limit per konto (A-2) działa niezależnie od adresu.
**Ryzyko szczątkowe:** kto zna login, może go blokować, najwyżej na 15 minut na raz.

### ZN3: Dowolny nagłówek Host w linkach

Gdyby aplikacja budowała link zaproszenia z nagłówka `Host`, atakujący mógłby podsunąć link do
obcej domeny. **Wpływ:** przejęcie tokenu zaproszenia.
**Zabezpieczenia:** linki budowane z konfiguracji, nie z `Host`; `web` odrzuca inne nazwy niż
domena aplikacji kodem 421, a bez poprawnej nazwy nie startuje (F2.4, ADR 0009).

### ZN4: Kopie zapasowe

Kopia bazy (D-3) opuszcza VM. **Wpływ:** przejęcie VM z kluczem prywatnym `age` ujawnia wszystkie
kopie; utrata klucza prywatnego uniemożliwia odtworzenie; cicha awaria zadania kopii przy retencji
5 dni jest nieodwracalna po 6 dniach (K16). **Zabezpieczenia (F6.2):** na VM tylko klucz publiczny
`age`, klucz prywatny przechowywany osobno; miejsce docelowe w innej domenie awarii niż VM, z prawem
tylko do dopisywania; zadanie kopii zgłasza brak świeżej kopii; test odtworzenia co 120 dni (D16).

### ZN5: Cykl życia sesji i kodów jednorazowych

Utrwalenie sesji (fixation), brak rotacji identyfikatora po logowaniu lub zmianie roli, sesje bez
limitu czasu, sesje działające po usunięciu domownika lub resecie hasła, zgadywanie kodu resetu
(A-9, TTL 15 min) albo kodu zapasowego TOTP (A-3). **Wpływ:** przejęcie konta mimo hasła i TOTP.
**Zabezpieczenia:** nowy identyfikator sesji po logowaniu i zmianie uprawnień, bezwzględny i
bezczynnościowy TTL, unieważnienie wszystkich sesji przy usunięciu członka, resecie i zmianie hasła
(A-1, A-8, A-9), kody jednorazowe losowe, w bazie jako hash, z limitem prób (F2.1, F2.3, F2.5). Sesja
po samym haśle czeka na kod najwyżej 10 minut, a użyty kod TOTP nie działa drugi raz. Zmiana hasła
kończy też sesję, która w tej samej chwili dostaje nowy identyfikator (ADR 0008). Kod resetu ginie razem
z członkostwem, a wszystkie kody gospodarstwa także wtedy, gdy admin traci rolę lub odchodzi (ADR 0010).
**Ryzyko resztkowe:** admin może sam użyć kodu, który wystawił, i wejść na konto domownika bez TOTP;
zostaje po tym ślad w audycie.

### ZN6: Enumeracja kont i zaproszeń

Różne odpowiedzi lub czasy odpowiedzi dla istniejącego i nieistniejącego konta, tokenu zaproszenia
albo kodu resetu. **Wpływ:** atakujący poznaje loginy domowników i ważne tokeny, co ułatwia ZM2 i
ZM3. **Zabezpieczenia:** jednolity komunikat i kod odpowiedzi przy logowaniu (A-2), weryfikacja hasła
wykonywana także dla nieistniejącego konta, jednolita odpowiedź dla nieznanego, zużytego,
odwołanego i wygasłego tokenu (A-6) oraz kodu resetu (A-9), limity prób (F2.1, F2.4, F2.5). **Ryzyko resztkowe:** posiadacz
ważnego zaproszenia może przy rejestracji sprawdzić, czy login jest zajęty (ADR 0009).

### ZN7: Cache i kolejka offline w przeglądarce

Service worker i cache offline (S-2) trzymają dane gospodarstwa na telefonie także po wylogowaniu,
usunięciu domownika (A-8) czy zmianie konta; kolejka operacji offline może zostać wysłana po
zalogowaniu na inne konto. **Wpływ:** odczyt danych na cudzym lub zgubionym telefonie, operacje
trafiające do niewłaściwego gospodarstwa. **Zabezpieczenia (F4.2, F2.6):** wylogowanie czyści cache i
kolejkę, odpowiedzi `/api` z `Cache-Control: no-store` poza jawnie buforowanym stanem odczytu,
kolejka powiązana z kontem i gospodarstwem sesji, serwer i tak sprawdza przynależność (B-1).

### ZN8: Kanał web push i kontener egress

Klucz prywatny VAPID pozwala wysyłać powiadomienia do subskrybentów; endpointy subskrypcji też są
danymi. Od F5.1 API dostaje wąskie wyjście do usług push przez kontener egress (ADR 0002). **Wpływ:**
fałszywe powiadomienia; przejęta zależność API może wyprowadzać dane przez hosty z allowlisty
(własna subskrypcja); kontener egress to nowy punkt w sieci. **Zabezpieczenia (F5.1):** klucz VAPID
tylko w `.env` usługi API (B-9), allowlista wyłącznie hostów push, ograniczony rozmiar i częstotliwość
wiadomości, treść minimalna (S-4), test egress „usługa push osiągalna, inne hosty nie” (B-8).

### ZN9: Clickjacking

Strona aplikacji osadzona w ramce obcej strony, a użytkownik klika niewidoczne przyciski (np.
zatwierdzenie zaproszenia, usunięcie zapasów). **Wpływ:** wykonanie akcji w imieniu zalogowanego
domownika. **Zabezpieczenia (F2.6):** CSP `frame-ancestors 'none'` w nagłówku z `web.conf` (nie
działa w znaczniku meta) oraz `X-Frame-Options: DENY` dla starszych przeglądarek (B-4).

### ZN10: Kod założyciela i klucz szyfrujący TOTP

Dwa sekrety serwera, niezwiązane z żadnym kontem: kod istnieje od F2.1, klucz od F2.3. **Przejęcie** (D20):
kod założyciela odczyta ktoś obcy, np. z historii terminala albo z wiadomości, w której właściciel
serwera go przekazał. **Utrata lub wyciek klucza szyfrującego TOTP** (A-3): klucz
leży w `.env`, więc może zniknąć razem z serwerem albo wyciec z jego kopią. **Wpływ:** z cudzym kodem obca osoba
zakłada konto i własne gospodarstwo, a założyciel zostaje bez kodu; danych innych gospodarstw nie
widzi (B-2). Po utracie klucza kody z telefonu przestają działać, zostają kody zapasowe. Wyciek klucza razem z bazą ujawnia
sekrety TOTP, więc drugi składnik przestaje chronić. **Zabezpieczenia:** kod ma 256 bitów losowości,
w bazie jest tylko jego hash SHA-256, logi go nie zawierają, a baza odrzuca ważność dłuższą niż
24 h. Kodów nie da się wypisać, a konteksty gospodarstwa, konta, logowania i sesji nie mają do nich
dostępu (RLS). Rejestracja sprawdza wygaśnięcie i kasuje kod w tej samej transakcji, w której powstaje
konto, więc z dwóch równoległych użyć udaje się jedno. **Ryzyko szczątkowe:** to,
że kody tworzy wyłącznie CLI, jest regułą kodu, nie bazy, bo CLI i API łączą się tą samą rolą;
przejęty proces API mógłby utworzyć kod (ADR 0006). **Klucz TOTP (F2.3, ADR 0008):**
sekrety są szyfrowane AES-256-GCM i związane z kontem, a klucz jest tylko w zmiennej usługi `api` (B-9).
Trzeba go przechowywać osobno od kopii bazy (D-3). Po jego utracie dostęp dają kody zapasowe, a bez
nich awaryjne CLI (A-10, F2.5).
