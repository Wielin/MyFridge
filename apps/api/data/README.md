# Lista popularnych haseł

`common-passwords.txt`: 70 794 popularne hasła mające co najmniej 14 znaków, małymi literami, w
kolejności ze źródła. API odrzuca hasło z tej listy bez względu na wielkość liter
(SPEC A-1, D23). Krótsze hasła i tak odpadają, więc ich tu nie ma.

- **Źródło:** słownik CERT Polska (`wordlist_pl.zip`, SHA-256
  `0008d3bad482de75a0db21fd179da9c4b8ec557697e4bfec626ac62d022869fb`) ze strony
  [rekomendacji technicznych systemów uwierzytelniania](https://cert.pl/posts/2022/01/rekomendacje-techniczne-systemow-uwierzytelniania/),
  pobrany 2026-12-23.
- **Warunki użycia:** strona nie podaje osobnej licencji; CERT Polska publikuje słownik po to, żeby
  administratorzy wdrażali nim politykę haseł zgodną z zaleceniami, i do tego służy tutaj.
- **Filtr:** poprawne UTF-8, 14–128 znaków, bez spacji na brzegach, bez znaków sterujących i bez
  wpisów z `@` (mogłyby być adresami e-mail), bez powtórzeń po zamianie na małe litery.
- **Suma kontrolna:** `common-passwords.txt.sha256`, sprawdzana przez
  `tests/security/common-passwords.test.ts`.
