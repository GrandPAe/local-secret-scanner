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

# Optional dependencies for OCR (required only when using --ocr)
try:
    import pytesseract
    from PIL import Image
    import fitz  # PyMuPDF
    OCR_DEPS_AVAILABLE = True
except ImportError:
    OCR_DEPS_AVAILABLE = False

# Silence pypdf parser warnings (e.g. missing fontTools for legacy Type1 fonts)
logging.getLogger("pypdf").setLevel(logging.ERROR)

OLLAMA_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_GENERATE_URL = f"{OLLAMA_BASE_URL}/api/generate"
OLLAMA_TAGS_URL = f"{OLLAMA_BASE_URL}/api/tags"

DEFAULT_MODEL = "qwen2.5:7b"
DEFAULT_ENTROPY_THRESHOLD = 4.5
DEFAULT_WORKERS = 4
DEFAULT_OCR_LANG = "eng"
MAX_FILE_SIZE_MB = 20
MAX_MATCHES_PER_FILE = 25
MAX_OCR_PDF_PAGES = 20
MIN_PDF_PAGE_TEXT_CHARS = 30

# Directories to skip (matched case-insensitively)
IGNORED_DIRS = {
    # Windows system directories and user profile junctions
    "windows", "windows.old", "program files", "program files (x86)", "programdata",
    "$recycle.bin", "$winreagent", "system volume information", "recovery", "perflogs",
    "msocache", "boot", "config.msi", "appdata", "application data", "local settings",
    "cookies", "nethood", "printhood", "recent", "sendto", "start menu", "templates",
    "intel", "amd", "nvidia", "onedrivetemp",
    # Development environments, packages, caches, and toolchains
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

# Critical text files without standard extensions (or dot-files)
SENSITIVE_FILENAMES = {
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "credentials", ".netrc", ".env",
}

# Binary key and password vault files — reported directly by extension without decoding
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

# Public armored blocks (non-secret) excluded before entropy analysis
PUBLIC_ARMORED_BLOCKS = re.compile(
    r"-----BEGIN (?:PGP PUBLIC KEY BLOCK|PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE|PGP SIGNATURE)-----"
    r".*?"
    r"-----END (?:PGP PUBLIC KEY BLOCK|PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE|PGP SIGNATURE)-----",
    re.DOTALL,
)

PATTERNS = {
    "Private Key (PEM/PGP/SSH)": re.compile(
        r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-[23]:"
    ),
    "AWS Access Key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "API Key (OpenAI/GitHub/Stripe)": re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk_live_[A-Za-z0-9]{24,})\b"
    ),
    "Password in Connection String": re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|https?|ftp|sftp)://[^/\s:@'\"`]+:([^/\s@'\"`]+)@[^\s'\"`]+"
    ),
    "Password or Token in Text": re.compile(
        r"(?i)(?:\b|(?<=_))(?:has[lł]o|password|passwd|pwd|pw|secret|api[_-]?key|access[_-]?token|token|pin)\b\s*[:=\-]\s*['\"]?([^\s'\"`]{4,64})['\"]?"
    ),
    "Polish National ID (PESEL)": re.compile(r"\b\d{11}\b"),
    "Polish ID Card": re.compile(r"\b[A-Z]{3}\s?\d{6}\b"),
    "Payment Card": re.compile(r"\b(?:\d{4}[ -]?){3}\d{1,4}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b"),
    "Bank Account Number (PL IBAN/NRB)": re.compile(r"\b(?:PL)?\s?\d{2}(?:\s?\d{4}){6}\b"),
}


def configure_tesseract(tesseract_cmd: str | None, ocr_lang: str) -> None:
    """Verifies availability of OCR libraries and the Tesseract executable at startup."""
    if not OCR_DEPS_AVAILABLE:
        print("[ERROR] Missing OCR libraries. Install them using:")
        print("        pip install pytesseract pillow pymupdf")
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
        print(f"[OK] Tesseract OCR {version} is available.", flush=True)
        for lang in ocr_lang.split("+"):
            if lang not in available_langs:
                print(
                    f"[WARNING] Language pack '{lang}' is missing in Tesseract. "
                    f"Available: {', '.join(sorted(available_langs))}",
                    flush=True
                )
    except Exception as e:
        print(f"[ERROR] Tesseract OCR engine not found: {e}")
        print("        Install it (winget install UB-Mannheim.TesseractOCR) or specify path via --tesseract-cmd.")
        sys.exit(1)


def check_ollama_model(model: str) -> None:
    """Verifies at startup that Ollama is running and the selected model is pulled."""
    try:
        resp = requests.get(OLLAMA_TAGS_URL, timeout=5)
        resp.raise_for_status()
    except requests.RequestException as e:
        print(f"[ERROR] Cannot connect to Ollama at {OLLAMA_BASE_URL}.")
        print(f"        Make sure Ollama is running. Details: {e}")
        sys.exit(1)

    installed = [m.get("name", "") for m in resp.json().get("models", [])]
    if model in installed or f"{model}:latest" in installed:
        print(f"[OK] Ollama is running. Selected model '{model}' is available.", flush=True)
        return

    print(f"[ERROR] Model '{model}' is not installed in Ollama.")
    if installed:
        print("Locally available models:")
        for name in installed:
            print(f"  - {name}")
    else:
        print("No models are currently downloaded in Ollama.")
    print(f"\nPull the model using: ollama pull {model}")
    sys.exit(1)


def is_binary_or_encrypted(raw: bytes) -> bool:
    """Detects binary or encrypted files disguised under a text file extension."""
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
    """Calculates Shannon entropy (in bits per character)."""
    if not data:
        return 0.0
    length = len(data)
    counts = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_high_entropy_candidate(token: str, prefix: str, threshold: float) -> bool:
    """Filters out technical noise and checks whether a token exceeds the entropy threshold."""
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
    """Validates Polish PESEL checksum AND encoded birth date (1900–today)."""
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
    """Validates Polish ID card number (3 letters + 6 digits) using its checksum."""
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
    """Checks issuer prefix (Visa/MC/Amex/Discover/Maestro) and Luhn algorithm."""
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
    """Safely collects files, skipping access errors (WinError 1920/5), symlinks, and system directories."""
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
    """Extracts text from PDF; runs PyMuPDF + Tesseract OCR on scanned pages without a text layer."""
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
                    print(f"\n  [SKIPPED - BINARY/ENCRYPTED] {file_path}", flush=True)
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
            print(f"\n  [SKIPPED - ACCESS DENIED] {file_path}: {e}", flush=True)
    except Exception as e:
        if verbose:
            print(f"\n  [READ ERROR] {file_path}: {e}", flush=True)
    return ""


def verify_with_ollama(rule_name: str, file_name: str, snippet: str, model: str) -> dict:
    prompt = f"""You are a security auditor. Analyze the following snippet from the file "{file_name}", where the pattern "{rule_name}" was detected.
Determine whether this is a REAL secret / sensitive data (e.g., actual password, API key, private key, token, connection string, national ID, ID card, payment card, bank account number) or a FALSE POSITIVE (e.g., documentation example, empty variable, field name without a value, random technical identifier, OCR artifact).

IMPORTANT: Weak or default passwords (e.g., 'password', 'admin', 'root', '123456', 'user') stored in configuration files (e.g., docker-compose.yml, .env, .yaml, .ini, .json) or connection strings MUST be treated as a REAL security risk (is_secret: true), not a false positive.

Snippet:
\"\"\"
{snippet}
\"\"\"

Respond EXCLUSIVELY in JSON format:
{{
  "is_secret": true or false,
  "risk_level": "HIGH" or "MEDIUM" or "LOW",
  "reason": "brief explanation in English (max 15 words)"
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
            "risk_level": "UNKNOWN",
            "reason": f"Ollama API error/timeout: {e}"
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
        print(f"[ERROR] Path does not exist: {target_dir}")
        sys.exit(1)

    if use_llm:
        check_ollama_model(model)
    if use_ocr:
        configure_tesseract(tesseract_cmd, ocr_lang)

    supported_exts = TEXT_EXTENSIONS | {".pdf", ".docx"}
    if use_ocr:
        supported_exts |= IMAGE_EXTENSIONS

    print(f"Indexing files in: {target_dir} (skipping system and cache directories)...", flush=True)
    files = collect_files(target_dir, supported_exts)
    total_files = len(files)
    print(f"Found {total_files} files to scan.", flush=True)

    if total_files == 0:
        return

    fieldnames = ["File", "Type", "Masked_Value", "Risk", "LLM_Reason", "Context_Snippet"]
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

            # Binary key/vault files are reported immediately without decoding
            if ext in BINARY_SENSITIVE_EXTENSIONS:
                total_findings += 1
                reason = f"Detected binary key or password vault file ({ext})"
                print(f"\n[{idx}/{total_files}] {file_path.name} -> [!] Binary key/vault (HIGH)", flush=True)
                writer.writerow({
                    "File": str(file_path),
                    "Type": "Binary Key / Password Vault File",
                    "Masked_Value": file_path.name,
                    "Risk": "HIGH",
                    "LLM_Reason": reason,
                    "Context_Snippet": f"Binary file: {file_path.name} ({size_mb:.2f} MB)"
                })
                f.flush()
                continue

            if size_mb > MAX_FILE_SIZE_MB:
                if verbose:
                    print(f"\n[{idx}/{total_files}] Skipped (too large: {size_mb:.1f} MB): {file_path.name}", flush=True)
                continue

            if use_ocr and ext in IMAGE_EXTENSIONS and verbose:
                print(f"\n[{idx}/{total_files}] Running OCR on image: {file_path.name}...", flush=True)

            content = extract_text(file_path, use_ocr, ocr_lang, verbose=verbose)
            if not content:
                continue

            matches = []
            seen_values = set()

            # 1. Pattern-based rules (regex + mathematical validators)
            for rule_name, pattern in PATTERNS.items():
                for match in pattern.finditer(content):
                    val = match.group(0)
                    if val in seen_values:
                        continue

                    if rule_name == "Polish National ID (PESEL)":
                        if not is_valid_pesel(val):
                            continue
                        prefix = content[max(0, match.start() - 60):match.start()]
                        if NON_PESEL_CONTEXT.search(prefix):
                            continue
                    elif rule_name == "Polish ID Card":
                        if not is_valid_polish_id(val):
                            continue
                    elif rule_name == "Payment Card":
                        if not is_valid_credit_card(val):
                            continue

                    seen_values.add(val)
                    matches.append((rule_name, match))

            # 2. High Shannon entropy detection (excluding public key blocks and OCR images)
            if use_entropy and ext not in IMAGE_EXTENSIONS:
                entropy_content = PUBLIC_ARMORED_BLOCKS.sub(lambda m: " " * len(m.group(0)), content)
                for match in ENTROPY_CANDIDATE_PATTERN.finditer(entropy_content):
                    val = match.group(0)
                    if val in seen_values:
                        continue
                    prefix = entropy_content[max(0, match.start() - 40):match.start()]
                    if is_high_entropy_candidate(val, prefix, entropy_threshold):
                        seen_values.add(val)
                        matches.append(("High Entropy (potential key/token)", match))

            if not matches:
                continue

            batch = matches[:MAX_MATCHES_PER_FILE]
            active_workers = max(1, workers) if use_llm else 1
            print(
                f"\n[{idx}/{total_files}] {file_path.name} -> {len(batch)} matches (workers: {active_workers})...",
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
                    risk = verdict.get("risk_level", "UNKNOWN")
                    reason = verdict.get("reason", "")
                else:
                    is_secret = True
                    risk = "NEEDS_REVIEW"
                    reason = "LLM verification disabled"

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
                            "File": str(file_path),
                            "Type": rule_name,
                            "Masked_Value": value_to_save,
                            "Risk": risk,
                            "LLM_Reason": reason,
                            "Context_Snippet": snippet[:200]
                        })
                        f.flush()
                    elif verbose:
                        print(f"    [-] ({m_idx}/{len(batch)}) Rejected ({rule_name}): {reason}", flush=True)

            if len(matches) > MAX_MATCHES_PER_FILE:
                print(f"    [INFO] Verification capped at the first {MAX_MATCHES_PER_FILE} unique matches.", flush=True)

    print(f"\nFinished. Saved {total_findings} confirmed findings to: {output_csv}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Local Secret Scanner (Regex + Entropy + OCR + Ollama)")
    parser.add_argument("folder", help="Path to the directory or drive to scan")
    parser.add_argument("-o", "--output", default="secrets_report.csv", help="Output CSV file path")
    parser.add_argument("-m", "--model", default=DEFAULT_MODEL, help="Ollama model name")
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Number of parallel Ollama requests (default: {DEFAULT_WORKERS})"
    )
    parser.add_argument("--no-llm", action="store_true", help="Fast scan without Ollama verification")
    parser.add_argument("--no-entropy", action="store_true", help="Disable Shannon entropy detection")
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=DEFAULT_ENTROPY_THRESHOLD,
        help=f"Shannon entropy threshold (default: {DEFAULT_ENTROPY_THRESHOLD})"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Show rejected matches, read errors, and OCR progress")
    parser.add_argument("--nomask", action="store_true", help="Write full, unmasked secret values to CSV")
    parser.add_argument("--ocr", action="store_true", help="Enable local OCR for images and scanned PDFs")
    parser.add_argument(
        "--ocr-lang",
        default=DEFAULT_OCR_LANG,
        help=f"Tesseract OCR language pack(s) (default: {DEFAULT_OCR_LANG})"
    )
    parser.add_argument(
        "--tesseract-cmd",
        default=None,
        help=r"Optional path to tesseract.exe (e.g. C:\Program Files\Tesseract-OCR\tesseract.exe)"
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