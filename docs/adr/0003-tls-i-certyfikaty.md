# ADR 0003: TLS na brzegu i certyfikaty Let's Encrypt (DNS-01)

- Status: zastąpiona przez ADR 0004 (2026-12-13)
- Data: 2026-12-13
- Faza: F0.4
- Wymagania: B-6 (HTTPS, HSTS), B-8 (utwardzenie kontenerów), B-9 (sekrety), K6 (token DNS),
  K7 (adres Tailscale w publicznym DNS), D4 (hosting)

> Wdrożenie tej decyzji (kontenery `proxy` i `certbot`) jest w commicie `6c075fe`. ADR 0004
> przenosi TLS do istniejącego reverse proxy właściciela, poza stos; ta decyzja zostaje jako zapis
> rozważonego wariantu i punkt wyjścia, gdyby trzeba było hostować bez zewnętrznego reverse proxy.

## Kontekst

PWA, service worker i web push wymagają prawdziwego HTTPS z certyfikatem, któremu telefony ufają
bez instalowania własnego CA (D4). Serwer stoi na VM (Proxmox; awaryjnie Azure for Students lub
Oracle Free Tier) i jest osiągalny przez Tailscale, więc wyzwanie HTTP-01 nie wchodzi w grę: Let's
Encrypt nie dotrze do adresu 100.x. Zostaje DNS-01 na własnej domenie. Token API DNS pozwala
wystawić certyfikat dla domeny, więc jego wyciek to podszycie się pod nią (K6).

## Decyzja

1. **Dwa nowe kontenery** w `infra/compose.yaml`:
   - `proxy` (`nginx-unprivileged`, uid 101): jedyny publikowany port,
     `${BIND_ADDR:-127.0.0.1}:443 → 8443`. Tylko w sieci `edge`: widzi `web`, nie widzi `api`
     ani `db`. Konfiguracja `infra/proxy/proxy.conf`: TLS 1.2/1.3, HSTS
     `max-age=31536000; includeSubDomains` z `always`, `server_tokens off`, limit treści 64 KiB.
   - `certbot` (`certbot/dns-cloudflare` 5.10.0, przypięty digestem): wydaje i odnawia certyfikat
     w pętli co 12 h (`certonly --keep-until-expiring`, lineage `myfridge`, klucz ECDSA). Jedyny
     kontener z tokenem Cloudflare. Jest sam w sieci `acme` (zwykły bridge z wyjściem do
     internetu), bez dostępu do `web`, `api` i `db`.
2. **Wolumen `certs`:** `certbot` zapisuje (`/etc/letsencrypt`), `proxy` czyta (`/certs:ro`).
   Oba kontenery działają jako uid 101: certbot zapisuje klucz prywatny z prawami 0600, a proxy
   jako ten sam użytkownik może go czytać bez luzowania praw. Obraz certbota tworzy katalogi z
   właścicielem 101, więc nazwany wolumen dziedziczy tę własność i certbot nie potrzebuje roota.
3. **Token DNS (B-9, K6):** tylko w `.env` (`CLOUDFLARE_API_TOKEN`), tylko w `environment:`
   kontenera `certbot` (`${…:?}`). Entrypoint z `umask 077` zapisuje go do
   `/tmp/cloudflare.ini` na tmpfs (pamięć, znika przy restarcie) i nigdy nie włącza `set -x`.
   `unset` usuwa zmienną ze środowiska procesów potomnych (certbot, `sleep`), ale nie z
   `/proc/1/environ` samego entrypointu ani z `docker inspect`: proces działający jako uid 101 w
   tym kontenerze nadal może token odczytać. Token tworzony w Cloudflare z jednym
   uprawnieniem: Zone → DNS → Edit, tylko dla jednej strefy, z filtrem adresu IP klienta i datą
   wygaśnięcia. **Odchylenie od B-9:** Cloudflare nie pozwala zawęzić tokenu do rekordów TXT.
   Kto ma token, może zmienić każdy rekord strefy, także `A app.<domena>`, i przekierować
   użytkowników do siebie z ważnym certyfikatem wystawionym przez DNS-01 (HSTS tu nie chroni).
   Pełne spełnienie B-9 dałaby delegacja `_acme-challenge.app.<domena>` rekordem CNAME do
   osobnej strefy (lub usługi `acme-dns`) z własnym tokenem; wymaga drugiej strefy, więc na razie
   świadomie akceptujemy ryzyko (decyzja właściciela, do potwierdzenia).
4. **Odświeżanie certyfikatu w proxy:** nginx przeładowuje konfigurację co 12 h (pętla w `CMD`).
   Certbot odnawia 30 dni przed końcem, więc opóźnienie do 12 h nie ma znaczenia. Dzięki temu
   proxy nie potrzebuje dostępu do gniazda Dockera ani sygnałów od innego kontenera.
   Nieudane pierwsze wydanie jest ponawiane z wycofaniem 5 → 10 → … → 60 min (bez certyfikatu
   `proxy` nie wystartuje); po wydaniu cykl wynosi 12 h. Entrypoint obsługuje SIGTERM.
5. **Nadzór nad ważnością:** healthcheck `certbot` to `openssl x509 -checkend` na 14 dni (ten
   sam próg co `check:tls`), więc ciche niepowodzenie odnawiania (np. cofnięty token) daje
   `unhealthy` w `docker compose ps`. Nikt tego automatycznie nie zgłasza: operator sprawdza
   stan kontenerów albo uruchamia `pnpm check:tls` z crona na maszynie w tailnecie.
6. **Adres nasłuchu:** `BIND_ADDR` w `.env`. Na VM: adres Tailscale. Puste = `127.0.0.1`, nigdy
   `0.0.0.0` domyślnie. Ta sama konfiguracja działa na publicznym VPS (publiczny adres VM).
7. **K7:** rekord A `app.<domena>` wskazuje adres Tailscale (100.x), w Cloudflare w trybie
   „DNS only” (bez proxy Cloudflare, które i tak nie dotrze do 100.x). Ujawnia to prywatny adres
   w publicznym DNS, a nazwa `app.<domena>` trafia do publicznych logów Certificate
   Transparency. Świadomie akceptujemy oba (adres jest osiągalny tylko z tailnetu).
8. **HSTS bez `preload`:** wpis na listę preload trudno cofnąć, a domena może się zmienić.
9. **E-mail konta ACME opcjonalny** (`ACME_EMAIL`): pusty = rejestracja bez e-maila. To konto u
   wystawcy, nie funkcja aplikacji; nadzór nad ważnością: punkt 5.
10. **Nagłówki `X-Forwarded-*`:** ustawia je `proxy` (adres klienta, `https`), a `web` przekazuje
    je dalej bez zmian (`web` jest osiągalny tylko z `proxy` i z sieci `internal`).

## Weryfikacja

- `pnpm check:tls <domena>` (`infra/check-tls.ts`): pełna weryfikacja łańcucha i nazwy, co
  najmniej 14 dni ważności, HSTS z `max-age` ≥ rok. Kod wyjścia 0/1/2.
- Testy statyczne (`tests/infra/compose-config.test.ts`): porty, sieci, wolumen, token,
  konfiguracja nginx, utwardzenie każdej usługi.
- Testy na żywym stosie (`tests/infra/runtime.docker.test.ts`): proxy z certyfikatem z
  jednorazowego CA (CI nie łączy się z Let's Encrypt), HSTS, `check:tls` na stosie, brak tokenu
  w `api`/`web`/`db`/`proxy`, plik poświadczeń certbota na tmpfs z prawami 600.

## Rozważone alternatywy

- **Caddy z wtyczką DNS:** jeden kontener i automatyczne odnawianie, ale wymaga własnej budowy
  (`xcaddy`) z wtyczką spoza oficjalnego obrazu, a token byłby w tym samym procesie, który
  obsługuje ruch z sieci. Odrzucone na rzecz rozdzielenia ról.
- **Traefik:** wbudowany ACME, ale większy, z dużą powierzchnią konfiguracji (etykiety, gniazdo
  Dockera). Odrzucone.
- **Certyfikat `*.ts.net` (Tailscale):** nazwa tailnetu w publicznych logach CT (D4). Odrzucone.
- **Własne CA:** uciążliwe na iOS (D4). Odrzucone.
- **Docker secrets dla tokenu:** przy `read_only: true` Compose przyjmuje tylko sekrety z
  plików, a sekrety trzymamy wyłącznie w `.env` (decyzja z F0.3, ADR 0002, `infra/README.md`).

## Konsekwencje

- `web` nie publikuje już portu; lokalnie aplikacja jest pod `https://<domena>` (lub
  `https://127.0.0.1` z ostrzeżeniem o nazwie). Pierwsze uruchomienie wymaga `DOMAIN` i tokenu,
  bo `proxy` czeka, aż certbot zdobędzie certyfikat.
- Token jest widoczny w `docker inspect` kontenera `certbot` (dostęp do Dockera = root na hoście).
- `proxy` i `certbot` mają wyjście do internetu (sieci `edge` i `acme`); żaden z nich nie ma
  dostępu do bazy. Przejęty `proxy` lub `web` widzi jednak ruch, który przez nie przechodzi
  (w tym ciasteczka sesji), i może go wysłać na zewnątrz. Ryzyko szczątkowe; ewentualna
  allowlista egress na hoście (`DOCKER-USER`) dla `acme` i `edge` poza zakresem F0.4.
- `proxy` montuje cały wolumen `certs`, także `accounts/` z kluczem konta ACME. Sam klucz konta
  nie wystawi certyfikatu bez kontroli nad DNS; montowanie tylko `live/` i `archive/` wymaga
  osobnego wolumenu (dowiązania w `live/` wskazują `../../archive`). Ryzyko szczątkowe.
- `server_name _` przekazuje dowolny nagłówek `Host`. Zanim aplikacja zacznie budować z niego
  linki (zaproszenia, F2), proxy ma odrzucać inne nazwy niż `DOMAIN` (do zrobienia w F2).
- Nagłówki bezpieczeństwa aplikacji (CSP itp.) dochodzą w F2.6, w tym samym pliku proxy.
