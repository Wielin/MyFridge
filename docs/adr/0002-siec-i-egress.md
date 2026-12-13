# ADR 0002: Sieci kontenerów i blokada egress

- Status: przyjęta
- Data: 2026-12-09
- Faza: F0.3
- Wymagania: B-8 (blokada egress z API), B-10, K1 (atak na łańcuch dostaw)

> Numer 0001 jest zarezerwowany dla ADR stosu (D1–D3), który powstaje w F0.5.

## Kontekst

SPEC B-8 wymaga, żeby kontener API nie mógł łączyć się z internetem, z wyjątkiem usług web push
(F5.1). To ogranicza skutki przejętej zależności npm (K1): kod złośliwy w procesie API nie wyśle
danych na obcy serwer. Jednocześnie z telefonu (przez Tailscale) musi być dostęp do frontu i API.

## Decyzja

Dwie sieci Docker w `infra/compose.yaml`:

- `internal` z `internal: true`: Docker nie tworzy dla niej bramy ani reguł NAT, więc kontenery
  tylko w tej sieci nie mają trasy do internetu ani do hosta. Są w niej `api` i `db` i tylko tam.
  Brak `ports:` dla obu.
- `edge` (zwykła sieć bridge): wyłącznie kontener `web`.

`web` (nginx-unprivileged) jest w obu sieciach i działa jako brama: serwuje pliki statyczne i
przekazuje `/api/*` do `api:3000`. Publikuje jeden port, wyłącznie na `127.0.0.1:8080`. W F0.4
przed nim stanie proxy TLS (Let's Encrypt DNS-01), które będzie jedynym punktem wejścia.

Blokada jest sprawdzana dwiema warstwami testów: statycznie (`internal: true`, brak portów, api
tylko w `internal`) i na żywym stosie (`fetch('https://example.com')` i surowe TCP do 1.1.1.1 z
kontenerów api i db kończą się błędem, a api nadal łączy się z db).

## Rozważone alternatywy

- **Reguły iptables / `DOCKER-USER` na hoście:** dają allowlistę po IP, ale żyją poza repo,
  trudno je testować w CI i łatwo je zgubić przy przenosinach na inną VM. Odrzucone na teraz.
- **Osobny kontener proxy już w F0.3:** czystszy podział ról, ale dubluje pracę F0.4. Odrzucone,
  `web` przejmuje tę rolę tymczasowo.
- **Tylko Node permission model (`--permission --allow-net`):** to ochrona w procesie, którą
  złośliwy kod może próbować obejść; zostaje „do oceny” jako dodatkowa warstwa, nie zamiennik.

## Konsekwencje

- API nie rozwiąże nazw DNS spoza sieci Dockera i nie nawiąże żadnego połączenia wychodzącego.
- **F5.1 (web push):** `internal` zostaje bez zmian. Ruch do usług push pójdzie przez osobny
  kontener egress (np. proxy HTTP CONNECT z allowlistą domen FCM / APNs / Mozilla), który jest
  w `internal` i w sieci z wyjściem. API dostanie adres tego proxy w konfiguracji. Test egress
  rozszerzy się o przypadek „usługa push osiągalna, inne hosty nie”.
- Każdy nowy kontener z dostępem do danych trafia tylko do `internal`; test statyczny pilnuje,
  że port publikuje wyłącznie `web` i tylko na loopback. **Od F0.4 (ADR 0004):** port nadal
  publikuje wyłącznie `web`, na adresie `${WEB_BIND:-127.0.0.1}`; TLS kończy się w zewnętrznym
  reverse proxy, poza tym stosem.
