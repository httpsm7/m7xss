```
 ██╗  ██╗███████╗███████╗    ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
 ╚██╗██╔╝██╔════╝██╔════╝    ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
  ╚███╔╝ ███████╗███████╗    ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
  ██╔██╗ ╚════██║╚════██║    ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
 ██╔╝ ██╗███████║███████║    ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
 ╚═╝  ╚═╝╚══════╝╚══════╝    ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
                    ⚡ ADVANCED XSS DETECTION PIPELINE v1.0.0 ⚡
```

<p align="center">
  <img src="assets/logo.svg" width="420" alt="XSS Hunter Logo"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.7+-blue?style=flat-square&logo=python" alt="Python"/>
  <img src="https://img.shields.io/badge/Dependencies-None-green?style=flat-square" alt="No deps"/>
  <img src="https://img.shields.io/badge/Payloads-1031+-red?style=flat-square" alt="Payloads"/>
  <img src="https://img.shields.io/badge/Categories-14-orange?style=flat-square" alt="Categories"/>
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=flat-square" alt="License"/>
</p>

---

## ⚡ What is XSS Hunter?

**XSS Hunter** is a standalone, zero-dependency Python 3 pipeline tool for automated XSS vulnerability detection. Feed it a file of URLs — it fires **1,031+ unique crafted payloads** at every parameter, detects **Reflected XSS**, **DOM-Based XSS**, and **Classic XSS**, then saves detailed results as JSON, CSV, and a human-readable report.

Built for penetration testers, bug bounty hunters, and security researchers.

---

## 🚀 Quick Start

```bash
# No installation needed — pure Python 3 stdlib
git clone https://github.com/yourname/xss-hunter
cd xss-hunter

# Add your authorized target URLs
echo "http://testphp.vulnweb.com/search.php?test=query" > urls.txt

# Run
python3 xss_hunter.py -f urls.txt
```

---

## 📋 Features

| Feature | Details |
|---|---|
| **1,031 Unique Payloads** | 14 carefully curated categories |
| **Reflected XSS** | Payload reflected unescaped in response |
| **DOM-Based XSS** | Fragment injection + sink/source detection |
| **Classic XSS** | `<script>` tag injection detection |
| **Multi-threaded** | Configurable thread count (default: 5) |
| **Zero Dependencies** | Pure Python 3 standard library only |
| **Pipeline Mode** | Batch scan a file of URLs |
| **Auto Parameter Injection** | Injects into ALL GET parameters |
| **Output: JSON + CSV + TXT** | Structured results for every workflow |
| **Filter Bypass Payloads** | 76 WAF/sanitizer evasion vectors |

---

## 🗂 Project Structure

```
xss-hunter/
├── xss_hunter.py              ← Main CLI entry point
├── example_urls.txt           ← Sample target URLs template
├── dashboard.html             ← Interactive visual dashboard
├── README.md                  ← This file
├── assets/
│   └── logo.svg               ← XSS Hunter bat logo (SVG)
├── core/
│   ├── __init__.py
│   └── scanner.py             ← HTTP client · XSS detector · URL builder · Results saver
├── payloads/
│   ├── __init__.py
│   └── xss_payloads.py        ← 1,031 unique XSS payload database
└── results/                   ← Auto-created · JSON + CSV + TXT saved here
```

---

## 💻 Usage

### Scan a file of URLs (recommended — pipeline mode)

```bash
python3 xss_hunter.py -f urls.txt
```

### Scan a single URL

```bash
python3 xss_hunter.py -u "http://example.com/search?q=test"
```

### With options

```bash
# 10 threads, only DOM and event_handler payloads
python3 xss_hunter.py -f urls.txt --threads 10 --categories dom event_handler

# Stealth scan — 1 thread, 1 second delay, custom output dir
python3 xss_hunter.py -f urls.txt -t 1 --delay 1 -o /tmp/xss-results

# Quick test — only 100 payloads
python3 xss_hunter.py -f urls.txt --max-payloads 100

# JSON output to stdout (pipe-friendly)
python3 xss_hunter.py -u "http://site.com/?q=1" --json-only | jq '.[] | .xss_type'

# Verbose — see every request
python3 xss_hunter.py -f urls.txt --verbose

# List all categories
python3 xss_hunter.py --list-categories

# Preview payloads in a category
python3 xss_hunter.py --list-payloads dom
```

---

## ⚙️ All Options

```
Targets:
  -f, --file FILE           File containing URLs to scan (one per line)
  -u, --url URL             Single URL to scan

Payloads:
  --categories CAT [CAT]    Specific payload categories (default: all)
  --max-payloads N          Limit number of payloads
  --list-categories         Show all available categories
  --list-payloads [CAT]     Show payloads in a category

Scan:
  -t, --threads N           Concurrent threads (default: 5)
  --timeout SECONDS         HTTP request timeout (default: 10)
  --delay SECONDS           Delay between requests (default: 0)
  --verify-ssl              Verify SSL certificates

Output:
  -o, --output DIR          Output directory (default: ./results)
  -v, --verbose             Show all requests
  -q, --quiet               Only show findings
  --json-only               Output JSON to stdout
```

---

## 📄 URLs File Format

```bash
# example_urls.txt
# Lines starting with # are ignored — one URL per line

# With parameters (scanner injects into each):
http://target.com/search?q=test
https://site.com/page?id=1&name=foo
http://app.com/filter?cat=2&sort=asc

# No parameters — scanner adds ?q=PAYLOAD automatically:
http://example.com/page
```

---

## 🎯 Payload Categories

| Category | Count | Description |
|---|---|---|
| `classic` | 79 | `<script>alert()` variants, eval tricks |
| `event_handler` | 103 | onerror, onload, onclick, 50+ handlers |
| `dom` | 88 | DOM sources & sinks, fragment injection |
| `attribute` | 53 | `" onerror=` attribute injection |
| `css` | 20 | CSS/style-based XSS, animation events |
| `filter_bypass` | 76 | WAF evasion, null bytes, encoding tricks |
| `polyglot` | 29 | Works in multiple HTML contexts |
| `svg_xml` | 30 | SVG, MathML, XML vectors |
| `url` | 48 | `javascript:`, `data:` URI schemes |
| `template` | 39 | Angular, Vue, template engine injection |
| `mutation` | 85 | mXSS, HTML parser confusion |
| `encoding` | 40 | URL/HTML/Unicode/Base64/Octal encoded |
| `advanced` | 97 | Modern JS APIs, Proxy, async, modules |
| `extended` | 183 | Additional event variants, web components |
| **TOTAL** | **1031** | **Unique, deduplicated** |

---

## 📊 Output Files

After scanning, results are saved to `./results/` (or your `-o` directory):

```
results/
├── scan_20241201_143022_vulnerabilities.json   ← FINDINGS ONLY
├── scan_20241201_143022_full.json              ← ALL results
├── scan_20241201_143022_report.csv             ← Spreadsheet
└── scan_20241201_143022_summary.txt            ← Human report
```

### Example vulnerability entry (JSON)

```json
{
  "url": "http://target.com/search?q=<img+src%3Dx+onerror%3Dalert(1)>",
  "payload": "<img src=x onerror=alert(1)>",
  "xss_type": "Reflected XSS",
  "evidence": "Unescaped <img tag with event handler reflected",
  "parameter": "q",
  "status_code": 200,
  "severity": "High",
  "confidence": "High",
  "category": "event_handler",
  "response_snippet": "...results for <img src=x onerror=alert(1)>...",
  "timestamp": "2024-12-01T14:30:22"
}
```

### Example summary report (TXT)

```
======================================================================
XSS HUNTER SCAN REPORT
Generated: 2024-12-01 14:30:22
======================================================================

SCAN STATISTICS
----------------------------------------
Total Requests:    10,620
Vulnerabilities:   3
  Reflected XSS:   2
  DOM-Based XSS:   1
  Classic XSS:     0
URLs with no XSS:  1
Scan Duration:     48.3s

VULNERABLE FINDINGS
======================================================================

[TARGET] http://testphp.vulnweb.com/search.php
------------------------------------------------------------
  Type:       Reflected XSS
  Severity:   High
  Confidence: High
  Parameter:  test
  Category:   event_handler
  Payload:    <img src=x onerror=alert(1)>
  Evidence:   Unescaped <img tag with event handler
  Full URL:   http://testphp.vulnweb.com/search.php?test=...
```

---

## 🔍 Detection Logic

### Reflected XSS
1. Payload injected into each GET parameter
2. HTTP response body is scanned for unescaped dangerous HTML
3. Pattern matching for event handlers, script tags, javascript: URIs

### DOM-Based XSS
1. Payload injected into URL fragment (`#payload`)
2. Response scanned for JS **sinks**: `innerHTML`, `eval`, `document.write`, `location.href`, etc.
3. Combined with DOM **sources**: `location.hash`, `location.search`, `window.name`

### Classic XSS
1. `<script>` tags injected directly into parameters
2. Check if script tag appears **unescaped** in response body

### Exit Codes
| Code | Meaning |
|---|---|
| `0` | Scan complete, no vulnerabilities |
| `2` | Scan complete, vulnerabilities found |
| `1` | Error |
| `130` | Interrupted (Ctrl+C) |

---

## 🛠 Examples

```bash
# Full aggressive scan
python3 xss_hunter.py -f targets.txt -t 20 -o /tmp/results

# Bug bounty — targeted DOM XSS hunt
python3 xss_hunter.py -f scope.txt --categories dom url template

# Stealth / rate-limited
python3 xss_hunter.py -f targets.txt -t 1 --delay 2 --timeout 15

# CI/CD integration — fail if XSS found
python3 xss_hunter.py -u "https://staging.app.com/?q=test" --quiet
echo "Exit: $?"  # 0 = clean, 2 = vulnerable

# Quick 100-payload check
python3 xss_hunter.py -f targets.txt --max-payloads 100 -t 10

# Browse payloads before scanning
python3 xss_hunter.py --list-payloads filter_bypass | head -30
```

---

## 🖥 Dashboard

Open `dashboard.html` in any browser for an interactive UI with:
- Live payload browser with search & category filtering
- Visual pipeline diagram
- Copy-paste command reference
- XSS type reference cards

---

## ⚠️ Legal Disclaimer

**This tool is for authorized penetration testing and security research only.**

- Only test systems you **own** or have **explicit written permission** to test
- Unauthorized use against systems you do not own is **illegal**
- The authors are not responsible for misuse or damage

Always obtain proper authorization before testing any system.

---

## 📝 License

MIT License — see [LICENSE](LICENSE) for details.
contact for more
---

<p align="center">
  Made for the dark — use responsibly ⚡
</p>
