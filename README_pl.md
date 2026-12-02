# Lokalny Skaner Sekretów i Danych Wrażliwych
[English README](README.md)

Zestaw dwóch narzędzi w języku Python przeznaczonych do przeprowadzania lokalnego audytu bezpieczeństwa dysków i katalogów pod kątem wycieku danych wrażliwych (haseł, kluczy API, kluczy prywatnych, danych osobowych PII).

Cały proces — od ekstrakcji tekstu i OCR po weryfikację kontekstową przez model językowy (Ollama) i przeglądanie raportu HTML — odbywa się **w 100% lokalnie (offline)**. Żadne dane ze skanowanych plików nie opuszczają komputera.

---

## Wymagania i instalacja

### 1. Środowisko Python
Zalecany jest Python 3.10+ oraz uruchomienie skryptów w izolowanym środowisku wirtualnym (`.venv`):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Instalacja podstawowych zależności:

```powershell
pip install requests pypdf python-docx fonttools
```
*(Biblioteka `fonttools` eliminuje ostrzeżenia `pypdf` przy starszych plikach PDF ze specyficznymi czcionkami Type1/CFF).*

### 2. Lokalny model LLM (Ollama)
Do kontekstowej weryfikacji znalezisk wymagana jest uruchomiona usługa [Ollama](https://ollama.com/) (domyślnie nasłuchująca na `http://127.0.0.1:11434`) oraz pobrany model (domyślnie `qwen2.5:7b`):

```powershell
ollama pull qwen2.5:7b
```

### 3. Opcjonalnie: Lokalny OCR (Tesseract)
Jeśli chcesz skanować zdjęcia (JPG, PNG itp.) oraz zeskanowane dokumenty PDF bez warstwy tekstowej:

1. Zainstaluj silnik Tesseract OCR (Windows):
   ```powershell
   winget install UB-Mannheim.TesseractOCR
   ```
   *(Upewnij się, że zainstalowany jest pakiet językowy dla języka polskiego `pol.traineddata` w folderze `tessdata`).*
2. Doinstaluj zależności Pythona w aktywnym `.venv`:
   ```powershell
   pip install pytesseract pillow pymupdf
   ```

---

## 1. Skrypt `local_secret_scanner.py`

Główny silnik skanujący, łączący szybkie filtrowanie deterministyczne (wyrażenia regularne, walidatory matematyczne, entropia Shannona) z analizą kontekstową realizowaną przez lokalny model LLM.

### Główne właściwości
* **Hybrydowa detekcja:**
  * **Wyrażenia regularne (`PATTERNS`):**
    * Klucze prywatne: `PEM`, `PGP PRIVATE KEY BLOCK`, `RSA/EC/DSA/OPENSSH/ENCRYPTED PRIVATE KEY`, klucze PuTTY (`PuTTY-User-Key-File-2/3:`).
    * Klucze chmurowe i API: AWS Access Key (`AKIA...`), OpenAI (`sk-...`), GitHub (`ghp_...`, `github_pat_...`), Stripe (`sk_live_...`).
    * Hasła w adresach połączeń (Connection Strings): `postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://`, `http(s)://`, `ftp://`, `sftp://` z osadzonym `user:pass@host`.
    * Hasła i tokeny w konfiguracjach: wyłapuje zmienne ze słowami kluczowymi (`haslo`, `password`, `passwd`, `pwd`, `pw`, `secret`, `api_key`, `access_token`, `token`, `pin`), również po znaku podkreślenia (np. `RABBITMQ_password=...`).
    * Polskie i finansowe dane PII: `PESEL`, `Dowód osobisty (PL)`, `Karta płatnicza`, `Numer konta (PL IBAN/NRB)`.
  * **Walidatory matematyczne (redukcja fałszywych alarmów):**
    * `PESEL`: weryfikacja sumy kontrolnej, poprawności zakodowanej daty urodzenia (1900–dziś) oraz odrzucanie kontekstu technicznego (np. `timestamp`, `phone`, `barcode`, `epoch`).
    * `Dowód osobisty (PL)`: pełna weryfikacja sumy kontrolnej (3 litery + 6 cyfr).
    * `Karta płatnicza`: weryfikacja prefiksów wystawców (Visa, Mastercard, Amex, Discover, Maestro) oraz algorytmu Luhna.
  * **Analiza entropii Shannona:** wykrywa nieznane klucze i tokeny o długości 20–128 znaków, zawierające $\ge 3$ klasy znaków, których entropia przekracza próg (domyślnie $H(X) \ge 4.5$ bita/znak):
    $$H(X) = -\sum_{i} p_i \log_2 p_i$$
    Automatycznie odrzuca szum techniczny (UUID, czyste hashe HEX MD5/SHA1/SHA256, adresy URL, prefiksy `data:image/`) oraz wyklucza bloki kluczy publicznych i certyfikatów (`PGP PUBLIC KEY BLOCK`, `CERTIFICATE`, `PGP SIGNATURE`).
* **Obsługa formatów plików:**
  * Pliki tekstowe i konfiguracyjne: `.txt`, `.md`, `.csv`, `.json`, `.xml`, `.yaml`, `.yml`, `.env`, `.ini`, `.cfg`, `.conf`, `.log`, `.py`, `.js`, `.ts`, `.ps1`, `.bat`, `.sh`, `.sql`, `.html`, `.pem`, `.key`, `.asc`, `.ppk`.
  * Krytyczne pliki bez rozszerzeń (`SENSITIVE_FILENAMES`): `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`, `credentials`, `.netrc`, `.env`.
  * Dokumenty: `.pdf` (z automatycznym fallbackiem OCR dla zeskanowanych stron bez tekstu, do 20 stron na plik), `.docx`.
  * Obrazy (z flagą `--ocr`): `.jpg`, `.jpeg`, `.png`, `.bmp`, `.tif`, `.tiff`, `.webp`.
  * Binarne magazyny kluczy i haseł (`BINARY_SENSITIVE_EXTENSIONS`): `.gpg`, `.pgp`, `.p12`, `.pfx`, `.kdbx`, `.jks`, `.keystore` — raportowane bezpośrednio jako ryzyko `WYSOKIE` bez próby dekodowania.
* **Ochrona przed plikami binarnymi/zaszyfrowanymi:** funkcja `is_binary_or_encrypted()` sprawdza próbkę pierwszych 8 KB pliku pod kątem bajtów zerowych (`\x00`), udziału znaków kontrolnych ($> 15\%$) oraz entropii bajtowej ($> 7.5$), pomijając pliki binarne podszywające się pod tekstowe.
* **Odporność na błędy systemu plików:** bezpieczne przechodzenie drzewa katalogów przez `os.walk(..., followlinks=False)` eliminuje błędy dostępu Windows (`WinError 1920`, `PermissionError`) oraz w locie odcina katalogi systemowe i cache (m.in. `Windows`, `Program Files`, `AppData`, `$Recycle.Bin`, `.git`, `node_modules`, `.venv`, `.cache`, `.hermes`).
* **Równoległa weryfikacja LLM:** używa `ThreadPoolExecutor` (domyślnie 4 wątki, optymalne dla kart z 8 GB vRAM). Model ocenia fragment kontekstu (okno $\pm 150$ znaków), zwraca werdykt w JSON (`is_secret`, `risk_level`, `reason`) i traktuje domyślne/słabe hasła (np. `password`, `admin`, `123456`) w plikach konfiguracyjnych jako realne ryzyko.

### Architektura i przepływ działania
1. **Walidacja startowa:** sprawdzenie połączenia z Ollamą i dostępności modelu (`check_ollama_model`) oraz silnika Tesseract (`configure_tesseract`, gdy użyto `--ocr`).
2. **Indeksowanie (`collect_files`):** zebranie listy kwalifikujących się plików z pominięciem katalogów ignorowanych, plików lock (`package-lock.json`, `yarn.lock` itp.) oraz plików zminifikowanych (`.min.js`, `.min.css`).
3. **Ekstrakcja tekstu (`extract_text`):** odczyt zawartości (z limitem rozmiaru `MAX_FILE_SIZE_MB = 20`), pominięcie binarnych/zaszyfrowanych plików tekstowych, ewentualny OCR.
4. **Wstępna detekcja:** dopasowanie reguł `PATTERNS` (z walidatorami) oraz skanowanie entropii Shannona (pomijane dla obrazów OCR). Limit `MAX_MATCHES_PER_FILE = 25` unikalnych dopasowań na plik chroni przed zablokowaniem skanera.
5. **Weryfikacja i zapis strumieniowy:** równoległe zapytania do Ollamy i natychmiastowy zapis potwierdzonych znalezisk (`f.flush()`) do pliku CSV z separatorem `;` i kodowaniem `utf-8-sig` (gotowym do otwarcia w MS Excel).

### Parametry wywołania (CLI)

| Parametr | Domyślnie | Opis |
| :--- | :--- | :--- |
| `folder` | *(wymagany)* | Ścieżka do katalogu lub dysku do przeskanowania. |
| `-o`, `--output` | `raport_sekretow.csv` | Ścieżka do wynikowego pliku CSV. |
| `-m`, `--model` | `qwen2.5:7b` | Nazwa modelu w lokalnej Ollamie. |
| `-w`, `--workers` | `4` | Liczba równoległych wątków odpytujących Ollamę. |
| `--no-llm` | `False` | Wyłącza weryfikację LLM (szybkie skanowanie samymi regułami i entropią). |
| `--no-entropy` | `False` | Wyłącza wykrywanie po wysokiej entropii Shannona. |
| `--entropy-threshold` | `4.5` | Próg entropii Shannona (w bitach na znak). |
| `--nomask` | `False` | Zapisuje pełne, niezamaskowane wartości sekretów w pliku CSV. |
| `--ocr` | `False` | Włącza OCR (Tesseract) dla zdjęć oraz zeskanowanych stron PDF. |
| `--ocr-lang` | `pol+eng` | Języki używane przez Tesseract OCR. |
| `--tesseract-cmd` | `None` | Ręczna ścieżka do `tesseract.exe` (jeśli nie ma go w `PATH`). |
| `-v`, `--verbose` | `False` | Wypisuje w konsoli także odrzucone trafienia LLM, błędy odczytu i postęp OCR. |

### Przykłady użycia

Podstawowe skanowanie projektu (z maskowaniem wartości):
```powershell
python ./local_secret_scanner.py "D:\Projekty\moj-projekt" -o raport.csv
```

Skanowanie profilu użytkownika z jawnymi wartościami i podglądem odrzuconych trafień:
```powershell
python ./local_secret_scanner.py "C:\Users\nazwa_uzytkownika" -o raport_profil.csv --nomask -v
```

Skanowanie folderu z dokumentami i skanami (włączony lokalny OCR):
```powershell
python ./local_secret_scanner.py "D:\Dokumenty_i_Skany" -o raport_ocr.csv --ocr -v
```

Szybki test bez udziału modelu LLM:
```powershell
python ./local_secret_scanner.py "D:\Kod" -o raport_szybki.csv --no-llm
```

### Struktura wynikowego pliku CSV
Plik wynikowy zawiera kolumny oddzielone średnikiem (`;`):
* `Plik` — pełna ścieżka do pliku.
* `Typ` — nazwa reguły, która wykryła znalezisko.
* `Zamaskowana_wartosc` — skrócona wartość (np. `abc...xyz`) lub pełna wartość przy użyciu `--nomask`.
* `Ryzyko` — poziom ryzyka oceniony przez LLM (`WYSOKIE`, `ŚREDNIE`, `NISKIE`, `DO_WERYFIKACJI`, `NIEZNANE`).
* `Uzasadnienie_LLM` — krótkie uzasadnienie werdyktu.
* `Fragment_kontekstu` — fragment tekstu otaczający znalezisko (maks. 200 znaków).

---

## 2. Skrypt `unmask_secrets.py`

Narzędzie towarzyszące, które przekształca raport CSV wygenerowany przez `local_secret_scanner.py` w interaktywny, w pełni lokalny raport HTML z odzyskanymi (jawnymi) wartościami sekretów.

### Główne właściwości
* **Automatyczne odmaskowywanie (`recover_secret`):**
  * Jeśli raport CSV powstał z flagą `--nomask`, wartości trafiają do HTML bezpośrednio.
  * Jeśli wartości są zamaskowane (`abc...xyz` lub `***`), skrypt otwiera oryginalny plik źródłowy (tekstowy, PDF lub DOCX), buforuje go w pamięci (`file_cache`), lokalizuje `Fragment_kontekstu` i odzyskuje pełną wartość za pomocą oryginalnego wzorca regex lub dopasowania prefiks–sufiks.
* **Samodzielny raport HTML (100% offline):**
  * Brak jakichkolwiek zewnętrznych zależności (cały CSS i JavaScript jest osadzony w jednym pliku).
  * Bezpieczeństwo renderowania: pełne escapowanie HTML (`html.escape`) chroni przed wykonaniem kodu ze skanowanych plików `.html`/`.js` w przeglądarce.
  * **Grupowanie i sortowanie:** wyniki są pogrupowane w karty dla każdego pliku i automatycznie posortowane od plików z najwyższym poziomem ryzyka (`WYSOKIE` $\rightarrow$ `ŚREDNIE` $\rightarrow$ `NISKIE` $\rightarrow$ `INNE`).
  * **Interaktywny pasek narzędzi:**
    * Wyszukiwarka na żywo (filtruje po nazwie/ścieżce pliku, typie sekretu, jawnej wartości i uzasadnieniu LLM).
    * Przyciski filtrowania po poziomie ryzyka (`Wszystkie`, `Wysokie`, `Średnie`, `Niskie`, `Inne`).
    * Dynamiczny licznik widocznych znalezisk i automatyczne ukrywanie pustych kart.
  * **Przycisk „Kopiuj ścieżkę”:** kopiuje pełną ścieżkę pliku do schowka (z wbudowanym mechanizmem fallback `execCommand` dla lokalnych adresów `file:///`).
* **Wskaźnik postępu:** wyświetla w terminalu pasek postępu przetwarzania wierszy CSV.

### Parametry wywołania (CLI)

| Parametr | Domyślnie | Opis |
| :--- | :--- | :--- |
| `input_csv` | *(wymagany)* | Ścieżka do pliku CSV wygenerowanego przez `local_secret_scanner.py`. |
| `-o`, `--output` | `raport_odmaskowany.html` | Ścieżka do wynikowego pliku HTML. |

### Przykład użycia

```powershell
python ./unmask_secrets.py "raport[ADAM].csv" -o "raport_jawny[ADAM].html"
start "raport_jawny[ADAM].html"
```

---

## Wskazówki dla systemu Windows (PowerShell)

1. **Unikaj końcowego ukośnika przed cudzysłowem:** w PowerShell zapis `"C:\Users\aept\"` może zostać zinterpretowany jako ucieczka znaku cudzysłowu. Używaj `"C:\Users\aept"` lub dla całego dysku `C:\` (bez cudzysłowu).
2. **Skanowanie całego dysku:** zapis `"C:"` oznacza bieżący katalog roboczy na dysku C, a nie katalog główny. Aby przeskanować cały dysk od korzenia, podaj `C:\`.
3. **Katalog docelowy dla raportu:** upewnij się, że folder wskazany w `-o` istnieje przed uruchomieniem skryptu (np. `mkdir C -Force`).
4. **Uruchamianie PowerShell jako Administrator:** nowe okno terminala nie ma aktywnego środowiska `.venv`. Przed uruchomieniem skryptu wykonaj:
   ```powershell
   cd D:\AI\Poszukiwanie_sekretow
   .\.venv\Scripts\Activate.ps1
   ```
5. **Nazwy plików z nawiasami kwadratowymi:** jeśli nazwa pliku raportu zawiera `[]` (np. `raport[ADAM].csv`), ujmuj ją w cudzysłów.

---

## Bezpieczeństwo pracy z wynikami

Pliki wygenerowane z flagą `--nomask` oraz raporty HTML z `unmask_secrets.py` zawierają **jawne hasła, klucze i dane osobowe**. Po zakończeniu audytu, rotacji wykrytych kluczy lub usunięciu zbędnych plików źródłowych, **trwale usuń pliki raportów z dysku** (lub przenieś je do zaszyfrowanego wolumenu).
