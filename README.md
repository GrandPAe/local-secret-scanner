# Local Secret & Sensitive Data Scanner

## Languages / Języki

- [English](README.md)
- [Polski](README_pl.md)

A pair of Python tools designed for performing a comprehensive, local security audit of drives and directories to identify leaked sensitive data (passwords, API keys, private keys, and PII).

The entire pipeline — from text extraction and OCR to contextual verification via a local LLM (Ollama) and viewing the interactive HTML report — runs **100% locally (offline)**. No data from scanned files ever leaves your machine.

## Requirements & Installation

### 1. Python Environment

Python 3.10+ is recommended, running inside an isolated virtual environment (`.venv`):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install the core dependencies:

```powershell
pip install requests pypdf python-docx fonttools
```

*(Installing `fonttools` prevents `pypdf` warnings when parsing legacy PDF files containing Type1/CFF fonts).*

### 2. Local LLM (Ollama)

Contextual verification requires a running [Ollama](https://ollama.com/) instance (default endpoint: `http://127.0.0.1:11434`) with a pulled model (default: `qwen2.5:7b`):

```powershell
ollama pull qwen2.5:7b
```

### 3. Optional: Local OCR (Tesseract)

To scan images (JPG, PNG, etc.) and scanned PDF documents without an embedded text layer:

1. Install the Tesseract OCR engine (Windows):

   ```powershell
   winget install UB-Mannheim.TesseractOCR
   ```

   *(If scanning non-English documents, ensure the corresponding language pack, e.g., `pol.traineddata`, is installed in Tesseract's `tessdata` directory).*

2. Install the Python OCR dependencies in your active `.venv`:

   ```powershell
   pip install pytesseract pillow pymupdf
   ```

## 1. `local_secret_scanner.py`

The core scanning engine, combining fast deterministic filtering (regular expressions, mathematical validators, Shannon entropy) with contextual verification performed by a local LLM.

### Key Features

* **Hybrid Detection Engine:**

  * **Regular Expressions (`PATTERNS`):**

    * Private keys: `PEM`, `PGP PRIVATE KEY BLOCK`, `RSA/EC/DSA/OPENSSH/ENCRYPTED PRIVATE KEY`, and PuTTY keys (`PuTTY-User-Key-File-2/3:`).

    * Cloud & API keys: AWS Access Key (`AKIA...`), OpenAI (`sk-...`), GitHub (`ghp_...`, `github_pat_...`), Stripe (`sk_live_...`).

    * Passwords in connection strings: `postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://`, `http(s)://`, `ftp://`, `sftp://` with embedded `user:pass@host`.

    * Passwords and tokens in configuration files: matches keywords (`password`, `passwd`, `pwd`, `pw`, `secret`, `api_key`, `access_token`, `token`, `pin`, `haslo`), including underscore-prefixed environment variables (e.g., `RABBITMQ_password=...`).

    * Financial & PII data: `Payment Card`, `Polish National ID (PESEL)`, `Polish ID Card`, `Bank Account Number (PL IBAN/NRB)`.

  * **Mathematical Validators (False-Positive Reduction):**

    * `PESEL`: validates checksum, encoded birth date (1900–today), and filters out technical contexts (e.g., `timestamp`, `phone`, `barcode`, `epoch`).

    * `Polish ID Card`: validates checksum for 3-letter + 6-digit format.

    * `Payment Card`: checks issuer prefixes (Visa, Mastercard, Amex, Discover, Maestro) and the Luhn algorithm.

  * **Shannon Entropy Analysis:** detects unknown keys and tokens between 20 and 128 characters long containing $\ge 3$ character classes whose entropy exceeds the configured threshold (default $H(X) \ge 4.5$ bits/char):

    $$
    H(X) = -\sum_{i} p_i \log_2 p_i
    $$

    Automatically filters out technical noise (UUIDs, pure hex hashes MD5/SHA1/SHA256, URLs, `data:image/` prefixes) and strips public key/certificate blocks (`PGP PUBLIC KEY BLOCK`, `CERTIFICATE`, `PGP SIGNATURE`) before entropy evaluation.

* **Supported File Formats:**

  * Text & configuration files: `.txt`, `.md`, `.csv`, `.json`, `.xml`, `.yaml`, `.yml`, `.env`, `.ini`, `.cfg`, `.conf`, `.log`, `.py`, `.js`, `.ts`, `.ps1`, `.bat`, `.sh`, `.sql`, `.html`, `.pem`, `.key`, `.asc`, `.ppk`.

  * Critical extensionless / dot files (`SENSITIVE_FILENAMES`): `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`, `credentials`, `.netrc`, `.env`.

  * Documents: `.pdf` (with automatic OCR fallback for scanned pages, capped at 20 pages per PDF), `.docx`.

  * Images (with `--ocr`): `.jpg`, `.jpeg`, `.png`, `.bmp`, `.tif`, `.tiff`, `.webp`.

  * Binary key & password vaults (`BINARY_SENSITIVE_EXTENSIONS`): `.gpg`, `.pgp`, `.p12`, `.pfx`, `.kdbx`, `.jks`, `.keystore` — reported directly as `HIGH` risk without attempting text decoding.

* **Binary & Encrypted File Protection:** `is_binary_or_encrypted()` inspects the first 8 KB of every text-extension file for null bytes (`\x00`), high control-character ratio ($> 15\%$), or high byte entropy ($> 7.5$), skipping binary/encrypted files disguised as plain text.

* **Filesystem Resilience:** safe directory traversal via `os.walk(..., followlinks=False)` prevents Windows access errors (`WinError 1920`, `PermissionError`) and prunes system/cache directories in-place (e.g., `Windows`, `Program Files`, `AppData`, `$Recycle.Bin`, `.git`, `node_modules`, `.venv`, `.cache`, `.hermes`).

* **Parallel LLM Verification:** uses `ThreadPoolExecutor` (default: 4 workers, tuned for 8 GB vRAM GPUs). The LLM evaluates a $\pm 150$-character context window, outputs a JSON verdict (`is_secret`, `risk_level`, `reason`), and flags weak/default passwords (`password`, `admin`, `123456`) in configuration files as real security risks.

### Architecture & Workflow

1. **Startup Checks:** verifies Ollama connectivity and model availability (`check_ollama_model`), plus Tesseract availability (`configure_tesseract` when `--ocr` is enabled).

2. **File Indexing (`collect_files`):** gathers eligible files while skipping ignored directories, lockfiles (`package-lock.json`, `yarn.lock`, etc.), and minified assets (`.min.js`, `.min.css`).

3. **Text Extraction (`extract_text`):** reads content (enforcing `MAX_FILE_SIZE_MB = 20`), skips binary/encrypted files, and runs OCR when applicable.

4. **Candidate Detection:** runs regex patterns (with validators) and Shannon entropy scanning (skipped for OCR images). Capped at `MAX_MATCHES_PER_FILE = 25` unique matches per file to prevent bottlenecks.

5. **Verification & Streaming Output:** sends matches to Ollama in parallel and flushes confirmed findings immediately (`f.flush()`) to a semicolon-delimited (`;`) `utf-8-sig` CSV file ready for Excel.

### CLI Arguments

| Argument | Default | Description |
| :--- | :--- | :--- |
| `folder` | *(required)* | Path to the directory or drive to scan. |
| `-o`, `--output` | `secrets_report.csv` | Output CSV file path. |
| `-m`, `--model` | `qwen2.5:7b` | Local Ollama model name. |
| `-w`, `--workers` | `4` | Number of parallel worker threads querying Ollama. |
| `--no-llm` | `False` | Disables LLM verification (fast regex + entropy scan only). |
| `--no-entropy` | `False` | Disables Shannon entropy detection. |
| `--entropy-threshold` | `4.5` | Shannon entropy threshold (bits per character). |
| `--nomask` | `False` | Writes full, unmasked secret values into the CSV report. |
| `--ocr` | `False` | Enables local OCR (Tesseract) for images and scanned PDFs. |
| `--ocr-lang` | `eng` | Tesseract language pack(s), e.g., `eng` or `pol+eng`. |
| `--tesseract-cmd` | `None` | Custom path to `tesseract.exe` if not in system `PATH`. |
| `-v`, `--verbose` | `False` | Prints rejected LLM matches, read errors, and OCR progress. |

### Usage Examples

Standard project scan (values masked):

```powershell
python ./local_secret_scanner.py "D:\Projects\my-app" -o report.csv
```

User profile scan with unmasked values and verbose output:

```powershell
python ./local_secret_scanner.py "C:\Users\aep" -o profile_report.csv --nomask -v
```

Scanning documents and scanned PDFs/images with OCR (English + Polish):

```powershell
python ./local_secret_scanner.py "D:\Documents\Scans" -o ocr_report.csv --ocr --ocr-lang eng+pol -v
```

Fast scan without LLM verification:

```powershell
python ./local_secret_scanner.py "D:\Code" -o fast_report.csv --no-llm
```

### Output CSV Schema

Columns are separated by a semicolon (`;`):

* `File` — full path to the scanned file.
* `Type` — name of the detection rule.
* `Masked_Value` — masked value (e.g., `abc...xyz`) or full value when `--nomask` is used.
* `Risk` — risk level assigned by the LLM (`HIGH`, `MEDIUM`, `LOW`, `NEEDS_REVIEW`, `UNKNOWN`).
* `LLM_Reason` — short explanation of the verdict.
* `Context_Snippet` — surrounding text snippet (up to 200 characters).

## 2. `unmask_secrets.py`

A companion tool that converts the CSV report from `local_secret_scanner.py` into a self-contained, interactive local HTML report with full (unmasked) secret values.

### Key Features

* **Automatic Unmasking (`recover_secret`):**

  * If the CSV was generated with `--nomask`, values are placed directly into the HTML report without reopening source files.

  * If values are masked (`abc...xyz` or `***`), the script opens the source file (text, PDF, or DOCX), caches its content in memory (`file_cache`), locates `Context_Snippet`, and recovers the full value via the original regex or prefix–suffix matching.

* **Self-Contained HTML Report (100% Offline):**

  * Zero external dependencies (all CSS and JavaScript are embedded in a single file).

  * Safe rendering: full HTML escaping (`html.escape`) prevents any code from scanned `.html`/`.js` files from executing in the browser.

  * **Grouping & Sorting:** findings are grouped into per-file cards and sorted automatically from highest to lowest risk (`HIGH` $\rightarrow$ `MEDIUM` $\rightarrow$ `LOW` $\rightarrow$ `OTHER`).

  * **Interactive Toolbar:**

    * Live search bar filtering across filename, path, secret type, unmasked value, and LLM reason.

    * Risk filter buttons (`All`, `High`, `Medium`, `Low`, `Other`).

    * Dynamic counter of visible findings and automatic hiding of empty file cards.

  * **Copy Path Button:** copies the full file path to the clipboard (includes an `execCommand` fallback for local `file:///` URLs).

* **Progress Indicator:** displays a single-line progress bar in the terminal while processing CSV rows.

### CLI Arguments

| Argument | Default | Description |
| :--- | :--- | :--- |
| `input_csv` | *(required)* | Path to the CSV file generated by `local_secret_scanner.py`. |
| `-o`, `--output` | `unmasked_report.html` | Path to the output HTML report. |

### Usage Example

```powershell
python ./unmask_secrets.py "profile_report.csv" -o "profile_report_unmasked.html"
start "profile_report_unmasked.html"
```

## Windows (PowerShell) Tips

1. **Avoid trailing backslashes inside quotes:** in PowerShell, `"C:\Users\<username>\"` can escape the closing quote. Use `"C:\Users\<username>"` instead, or `C:\` (without quotes) for an entire drive.

2. **Scanning a full drive:** `"C:"` refers to the current working directory on drive C, not its root. To scan from the root, pass `C:\`.

3. **Output directory must exist:** make sure the folder passed to `-o` exists before starting the scan (e.g., `mkdir reports -Force`).

4. **Running PowerShell as Administrator:** an elevated terminal starts without an active `.venv`. Activate it first:

   ```powershell
   cd D:\AI\SecretScanner
   .\.venv\Scripts\Activate.ps1
   ```

5. **Filenames with square brackets:** if a report filename contains `[]` (e.g., `report[C].csv`), always wrap it in double quotes.

## Handling Report Security

CSV reports generated with `--nomask` and HTML reports generated by `unmask_secrets.py` contain **plaintext passwords, private keys, and sensitive personal data**. Once your audit is complete and exposed credentials have been rotated or removed, **permanently delete the report files** (or move them into an encrypted container).
