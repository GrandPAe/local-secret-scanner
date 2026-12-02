import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import date
import json
import logging
import math
import os
import re
import shutil
import sys
from pathlib import Path
import requests
from pypdf import PdfReader
from docx import Document

# Opcjonalne zależności dla OCR (wymagane tylko z flagą --ocr)
try:
    import pytesseract
    from PIL import Image
    import fitz  # PyMuPDF
    OCR_DEPS_AVAILABLE = True
except ImportError:
    OCR_DEPS_AVAILABLE = False

# Wyciszenie ostrzeżeń parsera pypdf
logging.getLogger("pypdf").setLevel(logging.ERROR)

OLLAMA_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_GENERATE_URL = f"{OLLAMA_BASE_URL}/api/generate"
OLLAMA_TAGS_URL = f"{OLLAMA_BASE_URL}/api/tags"

DEFAULT_MODEL = "qwen2.5:7b"
DEFAULT_ENTROPY_THRESHOLD = 4.5
DEFAULT_WORKERS = 4
DEFAULT_OCR_LANG = "pol+eng"
MAX_FILE_SIZE_MB = 20
MAX_MATCHES_PER_FILE = 25
MAX_OCR_PDF_PAGES = 20
MIN_PDF_PAGE_TEXT_CHARS = 30

# Katalogi pomijane (porównywane bez rozróżniania wielkości liter)
IGNORED_DIRS = {
    # Systemowe Windows i junctiony profilu użytkownika
    "windows", "windows.old", "program files", "program files (x86)", "programdata",
    "$recycle.bin", "$winreagent", "system volume information", "recovery", "perflogs",
    "msocache", "boot", "config.msi", "appdata", "application data", "local settings",
    "cookies", "nethood", "printhood", "recent", "sendto", "start menu", "templates",
    "intel", "amd", "nvidia", "onedrivetemp",
    # Środowiska programistyczne, paczki, cache i narzędzia
    ".git", ".svn", ".hg", ".venv", "venv", "env", "node_modules", "__pycache__",
    ".idea", ".vscode", "dist", "build", "target", "bin", "obj", "site-packages",
    ".cache", ".npm", ".yarn", ".pnpm-store", ".nuget", ".m2", ".gradle",
    ".cargo", ".rustup", ".hermes", ".pyenv", ".nvm", ".conda",
    "anaconda3", "miniconda3", "scoop", "chocolatey",
}

IGNORED_FILES = {
    "package-lock.json", "yarn.lock", "poetry.lock", "pnpm-lock.yaml", "composer.lock"
}

TEXT_EXTENSIONS = {
    ".txt", ".md", ".csv", ".json", ".xml", ".yaml", ".yml",
    ".env", ".ini", ".cfg", ".conf", ".log", ".py", ".js", ".ts",
    ".ps1", ".bat", ".sh", ".sql", ".html",
    ".pem", ".key", ".asc", ".ppk",
}

# Krytyczne pliki tekstowe bez rozszerzenia (lub zaczynające się od kropki)
SENSITIVE_FILENAMES = {
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "credentials", ".netrc", ".env",
}

# Binarne pliki kluczy i baz haseł — raportowane po rozszerzeniu bez próby dekodowania
BINARY_SENSITIVE_EXTENSIONS = {
    ".gpg", ".pgp", ".p12", ".pfx", ".kdbx", ".jks", ".keystore",
}

IMAGE_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".bmp", ".tif", ".tiff", ".webp"
}

NON_PESEL_CONTEXT = re.compile(
    r"(?i)\b(?:timestamp|created_?at|updated_?at|phone|tel|mobile|ean|barcode|gtin|size|bytes|offset|duration|epoch)\b"
)

UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
PURE_HEX_HASH_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
URL_OR_DATA_PREFIX = re.compile(r"(?i)(?:https?://|data:image/|sha256-|sha512-)\S*$")
ENTROPY_CANDIDATE_PATTERN = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{20,128}(?![A-Za-z0-9+/=_-])")

# Bloki publiczne (niebędące sekretami), wykluczane przed badaniem entropii
PUBLIC_ARMORED_BLOCKS = re.compile(
    r"-----BEGIN (?:PGP PUBLIC KEY BLOCK|PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE|PGP SIGNATURE)-----"
    r".*?"
    r"-----END (?:PGP PUBLIC KEY BLOCK|PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE|PGP SIGNATURE)-----",
    re.DOTALL,
)

PATTERNS = {
    "Klucz prywatny (PEM/PGP/SSH)": re.compile(
        r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-[23]:"
    ),
    "AWS Access Key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Klucz API (OpenAI/GitHub/Stripe)": re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk_live_[A-Za-z0-9]{24,})\b"
    ),
    "Hasło w adresie połączenia (Connection String)": re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|https?|ftp|sftp)://[^/\s:@'\"`]+:([^/\s@'\"`]+)@[^\s'\"`]+"
    ),
    "Hasło lub token w tekście": re.compile(
        r"(?i)(?:\b|(?<=_))(?:has[lł]o|password|passwd|pwd|pw|secret|api[_-]?key|access[_-]?token|token|pin)\b\s*[:=\-]\s*['\"]?([^\s'\"`]{4,64})['\"]?"
    ),
    "PESEL": re.compile(r"\b\d{11}\b"),
    "Dowód osobisty (PL)": re.compile(r"\b[A-Z]{3}\s?\d{6}\b"),
    "Karta płatnicza": re.compile(r"\b(?:\d{4}[ -]?){3}\d{1,4}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b"),
    "Numer konta (PL IBAN/NRB)": re.compile(r"\b(?:PL)?\s?\d{2}(?:\s?\d{4}){6}\b"),
}


def configure_tesseract(tesseract_cmd: str | None, ocr_lang: str) -> None:
    """Weryfikuje dostępność bibliotek OCR oraz pliku tesseract.exe na starcie."""
    if not OCR_DEPS_AVAILABLE:
        print("[BŁĄD] Brak bibliotek OCR. Zainstaluj je komendą:")
        print("       pip install pytesseract pillow pymupdf")
        sys.exit(1)

    if tesseract_cmd:
        pytesseract.pytesseract.tesseract_cmd = tesseract_cmd
    elif not shutil.which("tesseract"):
        default_win_path = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")
        if default_win_path.is_file():
            pytesseract.pytesseract.tesseract_cmd = str(default_win_path)

    try:
        version = pytesseract.get_tesseract_version()
        available_langs = set(pytesseract.get_languages(config=""))
        print(f"[OK] Tesseract OCR {version} jest dostępny.", flush=True)
        for lang in ocr_lang.split("+"):
            if lang not in available_langs:
                print(
                    f"[UWAGA] Brak pakietu językowego '{lang}' w Tesseract. "
                    f"Dostępne: {', '.join(sorted(available_langs))}",
                    flush=True
                )
    except Exception as e:
        print(f"[BŁĄD] Nie znaleziono silnika Tesseract OCR: {e}")
        print("       Zainstaluj go (winget install UB-Mannheim.TesseractOCR) lub podaj ścieżkę przez --tesseract-cmd.")
        sys.exit(1)


def check_ollama_model(model: str) -> None:
    """Sprawdza na starcie, czy Ollama działa i czy wskazany model jest pobrany."""
    try:
        resp = requests.get(OLLAMA_TAGS_URL, timeout=5)
        resp.raise_for_status()
    except requests.RequestException as e:
        print(f"[BŁĄD] Nie można połączyć się z Ollamą pod adresem {OLLAMA_BASE_URL}.")
        print(f"       Upewnij się, że Ollama jest uruchomiona. Szczegóły: {e}")
        sys.exit(1)

    installed = [m.get("name", "") for m in resp.json().get("models", [])]
    if model in installed or f"{model}:latest" in installed:
        print(f"[OK] Ollama działa. Wybrany model '{model}' jest dostępny.", flush=True)
        return

    print(f"[BŁĄD] Model '{model}' nie jest zainstalowany w Ollamie.")
    if installed:
        print("Dostępne lokalnie modele:")
        for name in installed:
            print(f"  - {name}")
    else:
        print("Brak jakichkolwiek pobranych modeli w Ollamie.")
    print(f"\nPobierz model komendą: ollama pull {model}")
    sys.exit(1)


def is_binary_or_encrypted(raw: bytes) -> bool:
    """Wykrywa pliki binarne lub zaszyfrowane ukryte pod tekstowym rozszerzeniem."""
    sample = raw[:8192]
    if not sample:
        return False
    if b"\x00" in sample:
        return True

    control_bytes = sum(1 for b in sample if b < 32 and b not in (9, 10, 13))
    if (control_bytes / len(sample)) > 0.15:
        return True

    if len(sample) >= 512:
        counts = {}
        for b in sample:
            counts[b] = counts.get(b, 0) + 1
        byte_entropy = -sum((c / len(sample)) * math.log2(c / len(sample)) for c in counts.values())
        if byte_entropy > 7.5:
            return True

    return False


def shannon_entropy(data: str) -> float:
    """Oblicza entropię Shannona (w bitach na znak)."""
    if not data:
        return 0.0
    length = len(data)
    counts = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_high_entropy_candidate(token: str, prefix: str, threshold: float) -> bool:
    """Filtruje szum techniczny i sprawdza, czy token ma wysoką entropię."""
    if UUID_PATTERN.match(token) or PURE_HEX_HASH_PATTERN.match(token):
        return False
    if URL_OR_DATA_PREFIX.search(prefix):
        return False

    classes = sum([
        any(c.islower() for c in token),
        any(c.isupper() for c in token),
        any(c.isdigit() for c in token),
        any(c in "+/=_- " for c in token),
    ])
    if classes < 3:
        return False

    return shannon_entropy(token) >= threshold


def is_valid_pesel(pesel: str) -> bool:
    """Sprawdza sumę kontrolną ORAZ poprawność zakodowanej daty urodzenia (1900–dziś)."""
    if len(pesel) != 11 or not pesel.isdigit():
        return False

    weights = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3]
    checksum = sum(int(pesel[i]) * weights[i] for i in range(10))
    if (10 - (checksum % 10)) % 10 != int(pesel[10]):
        return False

    yy = int(pesel[0:2])
    mm = int(pesel[2:4])
    dd = int(pesel[4:6])

    if 1 <= mm <= 12:
        year, month = 1900 + yy, mm
    elif 21 <= mm <= 32:
        year, month = 2000 + yy, mm - 20
    else:
        return False

    try:
        birth_date = date(year, month, dd)
    except ValueError:
        return False

    return birth_date <= date.today()


def is_valid_polish_id(id_number: str) -> bool:
    """Weryfikuje numer polskiego dowodu osobistego (3 litery + 6 cyfr) za pomocą sumy kontrolnej."""
    clean = re.sub(r"\s+", "", id_number).upper()
    if len(clean) != 9 or not clean[:3].isalpha() or not clean[3:].isdigit():
        return False

    weights = [7, 3, 1, 9, 7, 3, 1, 7, 3]
    total = 0
    for idx, ch in enumerate(clean):
        val = (ord(ch) - ord("A") + 10) if idx < 3 else int(ch)
        total += val * weights[idx]

    return total % 10 == 0


def is_valid_credit_card(card_number: str) -> bool:
    """Sprawdza prefiks wystawcy (Visa/MC/Amex/Discover/Maestro) oraz algorytm Luhna."""
    digits_str = re.sub(r"[ -]", "", card_number)
    if not digits_str.isdigit() or not (13 <= len(digits_str) <= 19):
        return False

    if len(set(digits_str)) == 1:
        return False

    valid_prefix = (
        digits_str.startswith("4")
        or (51 <= int(digits_str[:2]) <= 55)
        or (2221 <= int(digits_str[:4]) <= 2720)
        or digits_str.startswith(("34", "37"))
        or digits_str.startswith(("6011", "65"))
        or digits_str.startswith(("50", "56", "57", "58", "6"))
    )
    if not valid_prefix:
        return False

    total = 0
    reverse_digits = digits_str[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n

    return total % 10 == 0


def mask_secret(text: str) -> str:
    clean = text.strip().replace("\n", " ")
    if len(clean) <= 6:
        return "***"
    return f"{clean[:3]}...{clean[-3:]}"


def collect_files(target_dir: Path, supported_exts: set[str]) -> list[Path]:
    """Bezpiecznie zbiera pliki, pomijając błędy dostępu (WinError 1920/5), symlinki i katalogi systemowe."""
    collected: list[Path] = []
    for root, dirs, filenames in os.walk(target_dir, followlinks=False, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if d.lower() not in IGNORED_DIRS]

        root_path = Path(root)
        for name in filenames:
            name_lower = name.lower()
            if name_lower in IGNORED_FILES or name_lower.endswith((".min.js", ".min.css")):
                continue
            p = root_path / name
            ext = p.suffix.lower()
            if (
                ext not in supported_exts
                and ext not in BINARY_SENSITIVE_EXTENSIONS
                and name_lower not in SENSITIVE_FILENAMES
            ):
                continue
            try:
                if p.is_file():
                    collected.append(p)
            except OSError:
                continue
    return collected


def extract_pdf_with_ocr_fallback(file_path: Path, use_ocr: bool, ocr_lang: str) -> str:
    """Wyciąga tekst z PDF; dla zeskanowanych stron (bez tekstu) uruchamia OCR przez PyMuPDF + Tesseract."""
    pages_text = []
    reader = PdfReader(str(file_path))
    empty_page_indices = []

    for i, page in enumerate(reader.pages):
        txt = (page.extract_text() or "").strip()
        if len(txt) >= MIN_PDF_PAGE_TEXT_CHARS:
            pages_text.append(txt)
        else:
            pages_text.append(txt)
            empty_page_indices.append(i)

    if use_ocr and empty_page_indices:
        doc = fitz.open(str(file_path))
        try:
            for page_idx in empty_page_indices[:MAX_OCR_PDF_PAGES]:
                if page_idx >= len(doc):
                    continue
                pix = doc[page_idx].get_pixmap(dpi=200)
                img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
                ocr_txt = pytesseract.image_to_string(img, lang=ocr_lang)
                if ocr_txt.strip():
                    pages_text.append(ocr_txt)
        finally:
            doc.close()

    return "\n".join(pages_text)


def extract_text(file_path: Path, use_ocr: bool, ocr_lang: str, verbose: bool = False) -> str:
    ext = file_path.suffix.lower()
    name_lower = file_path.name.lower()
    try:
        if ext in TEXT_EXTENSIONS or name_lower in SENSITIVE_FILENAMES:
            raw = file_path.read_bytes()
            if is_binary_or_encrypted(raw):
                if verbose:
                    print(f"\n  [POMINIĘTO - BINARNY/ZASZYFROWANY] {file_path}", flush=True)
                return ""
            for enc in ("utf-8", "cp1250"):
                try:
                    return raw.decode(enc)
                except UnicodeDecodeError:
                    continue
            return raw.decode("utf-8", errors="ignore")
        elif ext == ".pdf":
            return extract_pdf_with_ocr_fallback(file_path, use_ocr, ocr_lang)
        elif ext == ".docx":
            doc = Document(str(file_path))
            return "\n".join(p.text for p in doc.paragraphs)
        elif ext in IMAGE_EXTENSIONS and use_ocr:
            with Image.open(file_path) as img:
                return pytesseract.image_to_string(img, lang=ocr_lang)
    except OSError as e:
        if verbose:
            print(f"\n  [POMINIĘTO - BRAK DOSTĘPU] {file_path}: {e}", flush=True)
    except Exception as e:
        if verbose:
            print(f"\n  [BŁĄD ODCZYTU] {file_path}: {e}", flush=True)
    return ""


def verify_with_ollama(rule_name: str, file_name: str, snippet: str, model: str) -> dict:
    prompt = f"""Jesteś audytorem bezpieczeństwa. Przeanalizuj poniższy fragment z pliku "{file_name}", w którym wykryto wzorzec: "{rule_name}".
Oceń, czy to PRAWDZIWY sekret / dane wrażliwe (np. realne hasło, klucz API, klucz prywatny, token, connection string, PESEL, dowód osobisty, karta płatnicza, numer konta), czy FAŁSZYWY ALARM (np. przykład w dokumentacji, pusta zmienna, nazwa pola w kodzie bez wartości, losowy identyfikator techniczny, artefakt OCR).

WAŻNE: Słabe lub domyślne hasła (np. 'password', 'admin', 'root', '123456', 'user') zapisane w plikach konfiguracyjnych (np. docker-compose.yml, .env, .yaml, .ini, .json) lub w adresach połączeń traktuj jako PRAWDZIWE ryzyko (is_secret: true), a nie fałszywy alarm.

Fragment:
\"\"\"
{snippet}
\"\"\"

Odpowiedz WYŁĄCZNIE w formacie JSON:
{{
  "is_secret": true lub false,
  "risk_level": "WYSOKIE" lub "ŚREDNIE" lub "NISKIE",
  "reason": "krótkie uzasadnienie po polsku (maks. 15 słów)"
}}"""

    payload = {
        "model": model,
        "prompt": prompt,
        "format": "json",
        "stream": False,
        "options": {
            "temperature": 0.0,
            "num_ctx": 2048,
            "num_predict": 150
        }
    }

    try:
        response = requests.post(OLLAMA_GENERATE_URL, json=payload, timeout=30)
        response.raise_for_status()
        raw = response.json().get("response", "{}")
        return json.loads(raw)
    except Exception as e:
        return {
            "is_secret": True,
            "risk_level": "NIEZNANE",
            "reason": f"Błąd/timeout API Ollamy: {e}"
        }


def scan_directory(
    target_dir: Path,
    output_csv: Path,
    model: str,
    use_llm: bool,
    use_entropy: bool,
    entropy_threshold: float,
    workers: int,
    verbose: bool,
    no_mask: bool,
    use_ocr: bool,
    ocr_lang: str,
    tesseract_cmd: str | None,
):
    if not target_dir.exists():
        print(f"[BŁĄD] Ścieżka nie istnieje: {target_dir}")
        sys.exit(1)

    if use_llm:
        check_ollama_model(model)
    if use_ocr:
        configure_tesseract(tesseract_cmd, ocr_lang)

    supported_exts = TEXT_EXTENSIONS | {".pdf", ".docx"}
    if use_ocr:
        supported_exts |= IMAGE_EXTENSIONS

    print(f"Indeksowanie plików w: {target_dir} (pomijanie katalogów systemowych i cache)...", flush=True)
    files = collect_files(target_dir, supported_exts)
    total_files = len(files)
    print(f"Znaleziono {total_files} plików do przeskanowania.", flush=True)

    if total_files == 0:
        return

    fieldnames = ["Plik", "Typ", "Zamaskowana_wartosc", "Ryzyko", "Uzasadnienie_LLM", "Fragment_kontekstu"]
    total_findings = 0

    with output_csv.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()
        f.flush()

        for idx, file_path in enumerate(files, 1):
            pct = (idx / total_files) * 100
            short_name = file_path.name if len(file_path.name) <= 50 else file_path.name[:47] + "..."
            print(f"\r[{idx}/{total_files} | {pct:5.1f}%] {short_name:<50}", end="", flush=True)

            try:
                size_mb = file_path.stat().st_size / (1024 * 1024)
            except OSError:
                continue

            ext = file_path.suffix.lower()

            # Binarne pliki kluczy/baz haseł raportowane od razu bez dekodowania
            if ext in BINARY_SENSITIVE_EXTENSIONS:
                total_findings += 1
                reason = f"Wykryto binarny plik klucza lub magazynu haseł ({ext})"
                print(f"\n[{idx}/{total_files}] {file_path.name} -> [!] Binarny klucz/magazyn (WYSOKIE)", flush=True)
                writer.writerow({
                    "Plik": str(file_path),
                    "Typ": "Binarny plik klucza / magazynu haseł",
                    "Zamaskowana_wartosc": file_path.name,
                    "Ryzyko": "WYSOKIE",
                    "Uzasadnienie_LLM": reason,
                    "Fragment_kontekstu": f"Plik binarny: {file_path.name} ({size_mb:.2f} MB)"
                })
                f.flush()
                continue

            if size_mb > MAX_FILE_SIZE_MB:
                if verbose:
                    print(f"\n[{idx}/{total_files}] Pominięto (za duży: {size_mb:.1f} MB): {file_path.name}", flush=True)
                continue

            if use_ocr and ext in IMAGE_EXTENSIONS and verbose:
                print(f"\n[{idx}/{total_files}] OCR obrazu: {file_path.name}...", flush=True)

            content = extract_text(file_path, use_ocr, ocr_lang, verbose=verbose)
            if not content:
                continue

            matches = []
            seen_values = set()

            # 1. Reguły wzorcowe (regex + walidatory)
            for rule_name, pattern in PATTERNS.items():
                for match in pattern.finditer(content):
                    val = match.group(0)
                    if val in seen_values:
                        continue

                    if rule_name == "PESEL":
                        if not is_valid_pesel(val):
                            continue
                        prefix = content[max(0, match.start() - 60):match.start()]
                        if NON_PESEL_CONTEXT.search(prefix):
                            continue
                    elif rule_name == "Dowód osobisty (PL)":
                        if not is_valid_polish_id(val):
                            continue
                    elif rule_name == "Karta płatnicza":
                        if not is_valid_credit_card(val):
                            continue

                    seen_values.add(val)
                    matches.append((rule_name, match))

            # 2. Wykrywanie po wysokiej entropii Shannona (bez bloków kluczy publicznych i obrazów OCR)
            if use_entropy and ext not in IMAGE_EXTENSIONS:
                entropy_content = PUBLIC_ARMORED_BLOCKS.sub(lambda m: " " * len(m.group(0)), content)
                for match in ENTROPY_CANDIDATE_PATTERN.finditer(entropy_content):
                    val = match.group(0)
                    if val in seen_values:
                        continue
                    prefix = entropy_content[max(0, match.start() - 40):match.start()]
                    if is_high_entropy_candidate(val, prefix, entropy_threshold):
                        seen_values.add(val)
                        matches.append(("Wysoka entropia (potencjalny klucz/token)", match))

            if not matches:
                continue

            batch = matches[:MAX_MATCHES_PER_FILE]
            active_workers = max(1, workers) if use_llm else 1
            print(
                f"\n[{idx}/{total_files}] {file_path.name} -> {len(batch)} dopasowań (wątki: {active_workers})...",
                flush=True
            )

            def process_match(item):
                m_idx, rule_name, match = item
                matched_value = match.group(0)
                start = max(0, match.start() - 150)
                end = min(len(content), match.end() + 150)
                snippet = content[start:end].replace("\r", " ").replace("\n", " ")

                if use_llm:
                    verdict = verify_with_ollama(rule_name, file_path.name, snippet, model)
                    is_secret = verdict.get("is_secret", True)
                    risk = verdict.get("risk_level", "NIEZNANE")
                    reason = verdict.get("reason", "")
                else:
                    is_secret = True
                    risk = "DO_WERYFIKACJI"
                    reason = "Weryfikacja LLM wyłączona"

                return m_idx, rule_name, matched_value, snippet, is_secret, risk, reason

            tasks = [(m_idx, rule_name, match) for m_idx, (rule_name, match) in enumerate(batch, 1)]

            with ThreadPoolExecutor(max_workers=active_workers) as executor:
                futures = [executor.submit(process_match, t) for t in tasks]
                for future in as_completed(futures):
                    m_idx, rule_name, matched_value, snippet, is_secret, risk, reason = future.result()
                    if is_secret:
                        total_findings += 1
                        print(f"    [!] ({m_idx}/{len(batch)}) {rule_name} ({risk}): {reason}", flush=True)
                        value_to_save = (
                            matched_value.strip().replace("\n", " ")
                            if no_mask
                            else mask_secret(matched_value)
                        )
                        writer.writerow({
                            "Plik": str(file_path),
                            "Typ": rule_name,
                            "Zamaskowana_wartosc": value_to_save,
                            "Ryzyko": risk,
                            "Uzasadnienie_LLM": reason,
                            "Fragment_kontekstu": snippet[:200]
                        })
                        f.flush()
                    elif verbose:
                        print(f"    [-] ({m_idx}/{len(batch)}) Odrzucono ({rule_name}): {reason}", flush=True)

            if len(matches) > MAX_MATCHES_PER_FILE:
                print(f"    [INFO] Ograniczono weryfikację do pierwszych {MAX_MATCHES_PER_FILE} unikalnych dopasowań.", flush=True)

    print(f"\nZakończono. Zapisano {total_findings} potwierdzonych znalezisk do: {output_csv}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lokalny skaner sekretów (Regex + Entropia + OCR + Ollama)")
    parser.add_argument("folder", help="Ścieżka do folderu do przeskanowania")
    parser.add_argument("-o", "--output", default="raport_sekretow.csv", help="Plik wynikowy CSV")
    parser.add_argument("-m", "--model", default=DEFAULT_MODEL, help="Nazwa modelu w Ollama")
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Liczba równoległych zapytań do Ollamy (domyślnie {DEFAULT_WORKERS})"
    )
    parser.add_argument("--no-llm", action="store_true", help="Tylko szybkie skanowanie bez Ollamy")
    parser.add_argument("--no-entropy", action="store_true", help="Wyłącz wykrywanie po entropii Shannona")
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=DEFAULT_ENTROPY_THRESHOLD,
        help=f"Próg entropii Shannona (domyślnie {DEFAULT_ENTROPY_THRESHOLD})"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Pokazuj odrzucone dopasowania, błędy odczytu i postęp OCR")
    parser.add_argument("--nomask", action="store_true", help="Zapisuj pełne, niezamaskowane wartości w CSV")
    parser.add_argument("--ocr", action="store_true", help="Włącz lokalny OCR dla zdjęć i zeskanowanych PDF")
    parser.add_argument(
        "--ocr-lang",
        default=DEFAULT_OCR_LANG,
        help=f"Języki dla Tesseracta (domyślnie {DEFAULT_OCR_LANG})"
    )
    parser.add_argument(
        "--tesseract-cmd",
        default=None,
        help=r"Opcjonalna ścieżka do tesseract.exe (np. C:\Program Files\Tesseract-OCR\tesseract.exe)"
    )
    args = parser.parse_args()

    scan_directory(
        Path(args.folder),
        Path(args.output),
        args.model,
        use_llm=not args.no_llm,
        use_entropy=not args.no_entropy,
        entropy_threshold=args.entropy_threshold,
        workers=args.workers,
        verbose=args.verbose,
        no_mask=args.nomask,
        use_ocr=args.ocr,
        ocr_lang=args.ocr_lang,
        tesseract_cmd=args.tesseract_cmd,
    )