import argparse
from collections import defaultdict
import csv
from datetime import datetime
import html
import logging
import re
from pathlib import Path
from pypdf import PdfReader
from docx import Document

logging.getLogger("pypdf").setLevel(logging.ERROR)

TEXT_EXTENSIONS = {
    ".txt", ".md", ".csv", ".json", ".xml", ".yaml", ".yml",
    ".env", ".ini", ".cfg", ".conf", ".log", ".py", ".js", ".ts",
    ".ps1", ".bat", ".sh", ".sql", ".html"
}

ENTROPY_CANDIDATE_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{20,128}(?![A-Za-z0-9+/=_-])"
)

PATTERNS = {
    "Klucz prywatny (PEM)": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    "AWS Access Key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Klucz API (OpenAI/GitHub/Stripe)": re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk_live_[A-Za-z0-9]{24,})\b"
    ),
    "Hasło w adresie połączenia (Connection String)": re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|https?|ftp|sftp)://[^/\s:@'\"`]+:([^/\s@'\"`]+)@[^\s'\"`]+"
    ),
    "Hasło lub token w tekście": re.compile(
        r"(?i)(?:\b|(?<=_))(?:has[lł]o|password|passwd|pwd|secret|api[_-]?key|access[_-]?token|token|pin)\b\s*[:=\-]\s*['\"]?([^\s'\"`]{4,64})['\"]?"
    ),
    "PESEL": re.compile(r"\b\d{11}\b"),
    "Dowód osobisty (PL)": re.compile(r"\b[A-Z]{3}\s?\d{6}\b"),
    "Karta płatnicza": re.compile(r"\b(?:\d{4}[ -]?){3}\d{1,4}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b"),
    "Numer konta (PL IBAN/NRB)": re.compile(r"\b(?:PL)?\s?\d{2}(?:\s?\d{4}){6}\b"),
    "Wysoka entropia (potencjalny klucz/token)": ENTROPY_CANDIDATE_PATTERN,
}

RISK_ORDER = {
    "WYSOKIE": 0,
    "ŚREDNIE": 1,
    "NISKIE": 2,
    "DO_WERYFIKACJI": 3,
    "NIEZNANE": 4,
}


def mask_secret(text: str) -> str:
    clean = text.strip().replace("\n", " ")
    if len(clean) <= 6:
        return "***"
    return f"{clean[:3]}...{clean[-3:]}"


def extract_text(file_path: Path) -> str:
    ext = file_path.suffix.lower()
    try:
        if ext in TEXT_EXTENSIONS:
            for enc in ("utf-8", "cp1250", "latin-1"):
                try:
                    return file_path.read_text(encoding=enc)
                except UnicodeDecodeError:
                    continue
        elif ext == ".pdf":
            reader = PdfReader(str(file_path))
            return "\n".join(page.extract_text() or "" for page in reader.pages)
        elif ext == ".docx":
            doc = Document(str(file_path))
            return "\n".join(p.text for p in doc.paragraphs)
    except Exception as e:
        print(f"\n  [BŁĄD ODCZYTU] {file_path}: {e}", flush=True)
    return ""


def recover_secret(normalized_content: str, secret_type: str, masked_val: str, context_frag: str) -> str:
    """Odzyskuje pełną wartość sekretu z treści pliku na podstawie kontekstu i wzorca."""
    if masked_val != "***" and "..." not in masked_val:
        return masked_val

    search_window = ""
    if normalized_content and context_frag:
        pos = normalized_content.find(context_frag)
        if pos != -1:
            search_window = normalized_content[pos:pos + len(context_frag) + 250]
        else:
            pos = normalized_content.find(context_frag[:80])
            if pos != -1:
                search_window = normalized_content[pos:pos + 400]

    if not search_window:
        search_window = context_frag

    pattern = PATTERNS.get(secret_type)
    if pattern and search_window:
        for match in pattern.finditer(search_window):
            candidate = match.group(0).strip()
            if mask_secret(candidate) == masked_val:
                return candidate

    if "..." in masked_val and search_window:
        prefix, suffix = masked_val.split("...", 1)
        fallback_re = re.compile(re.escape(prefix) + r".{1,200}?" + re.escape(suffix))
        m = fallback_re.search(search_window)
        if m:
            return m.group(0).strip()

    return f"[NIE UDAŁO SIĘ ODZYSKAĆ: {masked_val}]"


def normalize_risk_bucket(risk: str) -> str:
    r = risk.upper().strip()
    if r in ("WYSOKIE", "ŚREDNIE", "NISKIE"):
        return r
    return "INNE"


def risk_css_class(risk: str) -> str:
    r = risk.upper().strip()
    if r == "WYSOKIE":
        return "risk-high"
    if r == "ŚREDNIE":
        return "risk-medium"
    if r == "NISKIE":
        return "risk-low"
    return "risk-unknown"


def build_html_report(grouped: dict[str, list[dict]], total_rows: int, recovered_count: int, source_csv: str) -> str:
    def file_sort_key(item):
        file_path, entries = item
        best_rank = min(RISK_ORDER.get(e["risk"].upper(), 99) for e in entries)
        return (best_rank, file_path.lower())

    sorted_files = sorted(grouped.items(), key=file_sort_key)

    risk_counts = defaultdict(int)
    for entries in grouped.values():
        for e in entries:
            risk_counts[normalize_risk_bucket(e["risk"])] += 1

    cards_html = []
    for file_path, entries in sorted_files:
        entries_sorted = sorted(entries, key=lambda e: RISK_ORDER.get(e["risk"].upper(), 99))
        safe_path = html.escape(file_path, quote=True)
        file_name = html.escape(Path(file_path).name)

        rows_html = []
        for e in entries_sorted:
            r_cls = risk_css_class(e["risk"])
            r_bucket = normalize_risk_bucket(e["risk"])
            search_blob = html.escape(
                f"{file_path} {e['type']} {e['value']} {e['reason']} {e['risk']}".lower(),
                quote=True,
            )
            rows_html.append(f"""
                <tr class="finding-row" data-risk="{r_bucket}" data-search="{search_blob}">
                    <td><span class="badge {r_cls}">{html.escape(e["risk"])}</span></td>
                    <td class="col-type">{html.escape(e["type"])}</td>
                    <td class="col-secret"><code>{html.escape(e["value"])}</code></td>
                    <td class="col-reason">{html.escape(e["reason"])}</td>
                </tr>
            """)

        cards_html.append(f"""
        <section class="file-card">
            <div class="file-header">
                <div class="file-info">
                    <div class="file-name">{file_name} <span class="count-pill">{len(entries_sorted)}</span></div>
                    <div class="file-path">{safe_path}</div>
                </div>
                <button type="button" class="copy-btn" data-path="{safe_path}">Kopiuj ścieżkę</button>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th style="width: 115px;">Ryzyko</th>
                            <th style="width: 240px;">Typ sekretu</th>
                            <th>Wartość (jawna)</th>
                            <th style="width: 280px;">Uzasadnienie LLM</th>
                        </tr>
                    </thead>
                    <tbody>
                        {"".join(rows_html)}
                    </tbody>
                </table>
            </div>
        </section>
        """)

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    body_content = "".join(cards_html) if cards_html else '<p class="empty">Brak znalezisk w pliku wejściowym.</p>'

    return f"""<!DOCTYPE html>
<html lang="pl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Raport sekretów (jawny) — {html.escape(source_csv)}</title>
<style>
    :root {{
        --bg: #0f172a;
        --card: #1e293b;
        --card-header: #162032;
        --border: #334155;
        --text: #e2e8f0;
        --muted: #94a3b8;
        --code-bg: #0b1220;
        --btn: #2563eb;
        --btn-hover: #1d4ed8;
        --btn-ok: #16a34a;
    }}
    * {{ box-sizing: border-box; }}
    body {{
        margin: 0;
        padding: 24px;
        font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
        background: var(--bg);
        color: var(--text);
        line-height: 1.45;
    }}
    .container {{ max-width: 1400px; margin: 0 auto; }}
    header {{
        margin-bottom: 20px;
        padding-bottom: 16px;
        border-bottom: 1px solid var(--border);
    }}
    h1 {{ margin: 0 0 8px 0; font-size: 1.5rem; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .stats {{
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        margin-top: 14px;
    }}
    .stat-box {{
        background: var(--card);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 8px 14px;
        font-size: 0.9rem;
    }}
    .toolbar {{
        position: sticky;
        top: 0;
        z-index: 10;
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 12px;
        background: rgba(15, 23, 42, 0.95);
        backdrop-filter: blur(6px);
        padding: 12px 0 16px 0;
        margin-bottom: 12px;
        border-bottom: 1px solid var(--border);
    }}
    .search-input {{
        flex: 1 1 320px;
        background: var(--card);
        color: var(--text);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 9px 14px;
        font-size: 0.92rem;
        outline: none;
    }}
    .search-input:focus {{
        border-color: var(--btn);
    }}
    .filter-group {{
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
    }}
    .filter-btn {{
        background: var(--card);
        color: var(--muted);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 7px 12px;
        font-size: 0.84rem;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.15s ease;
    }}
    .filter-btn:hover {{
        color: var(--text);
        border-color: #64748b;
    }}
    .filter-btn.active {{
        background: var(--btn);
        color: #fff;
        border-color: var(--btn);
    }}
    .filter-status {{
        color: var(--muted);
        font-size: 0.86rem;
        margin-left: auto;
    }}
    .file-card {{
        background: var(--card);
        border: 1px solid var(--border);
        border-radius: 10px;
        margin-bottom: 20px;
        overflow: hidden;
    }}
    .file-header {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 16px;
        padding: 14px 18px;
        background: var(--card-header);
        border-bottom: 1px solid var(--border);
    }}
    .file-info {{ min-width: 0; }}
    .file-name {{
        font-weight: 600;
        font-size: 1.05rem;
        display: flex;
        align-items: center;
        gap: 8px;
    }}
    .count-pill {{
        background: #334155;
        color: #f8fafc;
        font-size: 0.78rem;
        padding: 2px 8px;
        border-radius: 999px;
    }}
    .file-path {{
        color: var(--muted);
        font-size: 0.84rem;
        font-family: Consolas, "Courier New", monospace;
        word-break: break-all;
        margin-top: 3px;
    }}
    .copy-btn {{
        flex-shrink: 0;
        background: var(--btn);
        color: #fff;
        border: none;
        border-radius: 6px;
        padding: 8px 14px;
        font-size: 0.85rem;
        font-weight: 500;
        cursor: pointer;
        transition: background 0.15s ease;
    }}
    .copy-btn:hover {{ background: var(--btn-hover); }}
    .copy-btn.copied {{ background: var(--btn-ok); }}
    .table-wrap {{ overflow-x: auto; }}
    table {{
        width: 100%;
        border-collapse: collapse;
        font-size: 0.9rem;
    }}
    th, td {{
        text-align: left;
        padding: 10px 14px;
        border-bottom: 1px solid var(--border);
        vertical-align: top;
    }}
    tr:last-child td {{ border-bottom: none; }}
    th {{
        color: var(--muted);
        font-weight: 600;
        font-size: 0.8rem;
        text-transform: uppercase;
        letter-spacing: 0.03em;
    }}
    .col-secret code {{
        display: inline-block;
        background: var(--code-bg);
        color: #fbbf24;
        padding: 4px 8px;
        border-radius: 5px;
        font-family: Consolas, "Courier New", monospace;
        font-size: 0.86rem;
        word-break: break-all;
        border: 1px solid #1e293b;
    }}
    .col-reason {{ color: var(--muted); font-size: 0.86rem; }}
    .badge {{
        display: inline-block;
        padding: 3px 9px;
        border-radius: 999px;
        font-size: 0.76rem;
        font-weight: 700;
        letter-spacing: 0.03em;
    }}
    .risk-high {{ background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.45); }}
    .risk-medium {{ background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.45); }}
    .risk-low {{ background: rgba(34, 197, 94, 0.2); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.45); }}
    .risk-unknown {{ background: rgba(148, 163, 184, 0.2); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.4); }}
    .empty {{ color: var(--muted); padding: 24px; text-align: center; }}
    .hidden {{ display: none !important; }}
</style>
</head>
<body>
<div class="container">
    <header>
        <h1>Lokalny raport wykrytych sekretów (jawny)</h1>
        <div class="meta">Źródło: {html.escape(source_csv)} &bull; Wygenerowano: {generated_at}</div>
        <div class="stats">
            <div class="stat-box">Plików: <strong>{len(grouped)}</strong></div>
            <div class="stat-box">Znalezisk: <strong>{total_rows}</strong> (odzyskano: {recovered_count})</div>
            <div class="stat-box"><span class="badge risk-high">WYSOKIE</span> <strong>{risk_counts["WYSOKIE"]}</strong></div>
            <div class="stat-box"><span class="badge risk-medium">ŚREDNIE</span> <strong>{risk_counts["ŚREDNIE"]}</strong></div>
            <div class="stat-box"><span class="badge risk-low">NISKIE</span> <strong>{risk_counts["NISKIE"]}</strong></div>
            <div class="stat-box"><span class="badge risk-unknown">INNE</span> <strong>{risk_counts["INNE"]}</strong></div>
        </div>
    </header>

    <div class="toolbar">
        <input type="search" id="searchInput" class="search-input" placeholder="Szukaj po nazwie pliku, ścieżce, typie lub treści sekretu...">
        <div class="filter-group" id="riskFilters">
            <button type="button" class="filter-btn active" data-risk="ALL">Wszystkie</button>
            <button type="button" class="filter-btn" data-risk="WYSOKIE">Wysokie</button>
            <button type="button" class="filter-btn" data-risk="ŚREDNIE">Średnie</button>
            <button type="button" class="filter-btn" data-risk="NISKIE">Niskie</button>
            <button type="button" class="filter-btn" data-risk="INNE">Inne</button>
        </div>
        <div class="filter-status" id="filterStatus"></div>
    </div>

    <div id="cardsContainer">
        {body_content}
    </div>
    <p id="noResults" class="empty hidden">Brak znalezisk pasujących do wybranych filtrów.</p>
</div>
<script>
const searchInput = document.getElementById('searchInput');
const filterButtons = document.querySelectorAll('#riskFilters .filter-btn');
const fileCards = document.querySelectorAll('.file-card');
const filterStatus = document.getElementById('filterStatus');
const noResults = document.getElementById('noResults');

let activeRisk = 'ALL';

function applyFilters() {{
    const query = searchInput.value.trim().toLowerCase();
    let visibleFiles = 0;
    let visibleRows = 0;

    fileCards.forEach(card => {{
        const rows = card.querySelectorAll('.finding-row');
        let cardVisibleRows = 0;

        rows.forEach(row => {{
            const rowRisk = row.getAttribute('data-risk');
            const rowSearch = row.getAttribute('data-search') || '';
            const matchesRisk = (activeRisk === 'ALL') || (rowRisk === activeRisk);
            const matchesQuery = !query || rowSearch.includes(query);

            if (matchesRisk && matchesQuery) {{
                row.classList.remove('hidden');
                cardVisibleRows++;
            }} else {{
                row.classList.add('hidden');
            }}
        }});

        const pill = card.querySelector('.count-pill');
        if (pill) pill.textContent = cardVisibleRows;

        if (cardVisibleRows > 0) {{
            card.classList.remove('hidden');
            visibleFiles++;
            visibleRows += cardVisibleRows;
        }} else {{
            card.classList.add('hidden');
        }}
    }});

    filterStatus.textContent = `Widoczne: ${{visibleRows}} znalezisk w ${{visibleFiles}} plikach`;
    if (visibleRows === 0 && fileCards.length > 0) {{
        noResults.classList.remove('hidden');
    }} else {{
        noResults.classList.add('hidden');
    }}
}}

searchInput.addEventListener('input', applyFilters);

filterButtons.forEach(btn => {{
    btn.addEventListener('click', () => {{
        filterButtons.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        activeRisk = btn.getAttribute('data-risk');
        applyFilters();
    }});
}});

applyFilters();

document.querySelectorAll('.copy-btn').forEach(btn => {{
    btn.addEventListener('click', () => {{
        const path = btn.getAttribute('data-path');
        const markCopied = () => {{
            const prev = btn.textContent;
            btn.textContent = 'Skopiowano!';
            btn.classList.add('copied');
            setTimeout(() => {{
                btn.textContent = prev;
                btn.classList.remove('copied');
            }}, 1500);
        }};
        if (navigator.clipboard && navigator.clipboard.writeText) {{
            navigator.clipboard.writeText(path).then(markCopied).catch(() => fallbackCopy(path, markCopied));
        }} else {{
            fallbackCopy(path, markCopied);
        }}
    }});
}});

function fallbackCopy(text, onDone) {{
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {{
        document.execCommand('copy');
        onDone();
    }} finally {{
        document.body.removeChild(ta);
    }}
}}
</script>
</body>
</html>
"""


def unmask_to_html(input_csv: Path, output_html: Path) -> None:
    file_cache: dict[str, str] = {}
    grouped: dict[str, list[dict]] = defaultdict(list)
    recovered_count = 0

    with input_csv.open("r", newline="", encoding="utf-8-sig") as fin:
        rows = list(csv.DictReader(fin, delimiter=";"))

    total_rows = len(rows)
    if total_rows == 0:
        print("Plik CSV jest pusty.")
        return

    print(f"Wczytano {total_rows} wierszy z: {input_csv}", flush=True)

    for idx, row in enumerate(rows, 1):
        file_str = row.get("Plik", "").strip()
        secret_type = row.get("Typ", "").strip()
        masked_val = row.get("Zamaskowana_wartosc", "").strip()
        risk = row.get("Ryzyko", "NIEZNANE").strip() or "NIEZNANE"
        reason = row.get("Uzasadnienie_LLM", "").strip()
        context_frag = row.get("Fragment_kontekstu", "")

        pct = (idx / total_rows) * 100
        fname = Path(file_str).name if file_str else "?"
        short_name = fname if len(fname) <= 45 else fname[:42] + "..."
        print(f"\r[{idx}/{total_rows} | {pct:5.1f}%] {short_name:<45}", end="", flush=True)

        if file_str not in file_cache:
            p = Path(file_str)
            if p.is_file():
                raw_text = extract_text(p)
                file_cache[file_str] = raw_text.replace("\r", " ").replace("\n", " ")
            else:
                print(f"\n  [BRAK PLIKU] {file_str}", flush=True)
                file_cache[file_str] = ""

        unmasked = recover_secret(file_cache[file_str], secret_type, masked_val, context_frag)
        if not unmasked.startswith("[NIE UDAŁO SIĘ ODZYSKAĆ:"):
            recovered_count += 1

        grouped[file_str].append({
            "type": secret_type,
            "value": unmasked,
            "risk": risk,
            "reason": reason,
        })

    report_html = build_html_report(grouped, total_rows, recovered_count, input_csv.name)
    output_html.write_text(report_html, encoding="utf-8")

    print(f"\nZakończono. Przetworzono {total_rows} wierszy w {len(grouped)} plikach (odzyskano {recovered_count}).")
    print(f"Raport HTML zapisano do: {output_html}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Generuje lokalny raport HTML z odmaskowanymi sekretami na podstawie CSV z local_secret_scanner.py"
    )
    parser.add_argument("input_csv", help="Ścieżka do wejściowego pliku CSV")
    parser.add_argument(
        "-o", "--output",
        default="raport_odmaskowany.html",
        help="Ścieżka do wynikowego pliku HTML (domyślnie raport_odmaskowany.html)"
    )
    args = parser.parse_args()

    unmask_to_html(Path(args.input_csv), Path(args.output))