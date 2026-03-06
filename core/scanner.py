"""
XSS Hunter - Core Scanner Engine
Detects: Classic XSS, Reflected XSS, DOM-based XSS
"""

import sys
import os
import json
import time
import hashlib
import urllib.parse
import urllib.request
import urllib.error
import http.client
import re
import ssl
import threading
from datetime import datetime
from dataclasses import dataclass, field, asdict
from typing import Optional
from enum import Enum

# Add parent directory to path for payload import
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from payloads.xss_payloads import ALL_PAYLOADS, PAYLOAD_CATEGORIES

# ─────────────────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────────────────

VERSION = "1.0.0"
BANNER = f"""
╔═══════════════════════════════════════════════════════════╗
║           XSS HUNTER v{VERSION} - Payload Scanner             ║
║      Classic | Reflected | DOM-Based XSS Detection        ║
║           1031+ Unique Payloads | Pipeline Mode           ║
╚═══════════════════════════════════════════════════════════╝
"""

# Default HTTP timeout
DEFAULT_TIMEOUT = 10
# Max redirects to follow
MAX_REDIRECTS = 3
# Default concurrency
DEFAULT_THREADS = 5
# Max response size to analyze (bytes)
MAX_RESPONSE_SIZE = 512 * 1024  # 512KB

# ─────────────────────────────────────────────────────────
# DATA MODELS
# ─────────────────────────────────────────────────────────

class XSSType(str, Enum):
    REFLECTED = "Reflected XSS"
    DOM_BASED = "DOM-Based XSS"
    CLASSIC = "Classic XSS"
    STORED = "Stored XSS (potential)"
    NO_XSS = "No XSS"
    ERROR = "Error"


@dataclass
class ScanResult:
    url: str
    payload: str
    xss_type: XSSType
    evidence: str
    parameter: str
    status_code: int
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    response_snippet: str = ""
    category: str = ""
    severity: str = ""
    confidence: str = ""

    def to_dict(self):
        d = asdict(self)
        d['xss_type'] = self.xss_type.value
        return d

    def is_vulnerable(self):
        return self.xss_type not in (XSSType.NO_XSS, XSSType.ERROR)


@dataclass
class ScanStats:
    total_urls: int = 0
    total_payloads: int = 0
    requests_sent: int = 0
    vulnerabilities_found: int = 0
    reflected_xss: int = 0
    dom_xss: int = 0
    classic_xss: int = 0
    errors: int = 0
    start_time: float = field(default_factory=time.time)

    @property
    def elapsed(self):
        return time.time() - self.start_time

    @property
    def rps(self):
        if self.elapsed > 0:
            return self.requests_sent / self.elapsed
        return 0


# ─────────────────────────────────────────────────────────
# HTTP CLIENT
# ─────────────────────────────────────────────────────────

class HTTPClient:
    """Simple HTTP client without external dependencies"""

    DEFAULT_HEADERS = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        'Accept-Encoding': 'gzip, deflate',
        'Connection': 'close',
        'Cache-Control': 'no-cache',
    }

    def __init__(self, timeout=DEFAULT_TIMEOUT, verify_ssl=False):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.ssl_ctx = ssl.create_default_context()
        if not verify_ssl:
            self.ssl_ctx.check_hostname = False
            self.ssl_ctx.verify_mode = ssl.CERT_NONE

    def get(self, url, extra_headers=None):
        """Send GET request, return (status_code, headers, body_text)"""
        headers = dict(self.DEFAULT_HEADERS)
        if extra_headers:
            headers.update(extra_headers)

        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_ctx) as resp:
                body = resp.read(MAX_RESPONSE_SIZE)
                # Try to decompress
                encoding = resp.headers.get('Content-Encoding', '')
                if encoding == 'gzip':
                    import gzip
                    body = gzip.decompress(body)
                charset = self._get_charset(resp.headers.get('Content-Type', ''))
                body_text = body.decode(charset, errors='replace')
                return resp.status, dict(resp.headers), body_text
        except urllib.error.HTTPError as e:
            try:
                body = e.read(MAX_RESPONSE_SIZE).decode('utf-8', errors='replace')
            except Exception:
                body = ""
            return e.code, {}, body
        except Exception as e:
            raise RuntimeError(f"HTTP error: {e}")

    def _get_charset(self, content_type):
        match = re.search(r'charset=([^\s;]+)', content_type, re.IGNORECASE)
        if match:
            return match.group(1).strip('"\'')
        return 'utf-8'


# ─────────────────────────────────────────────────────────
# XSS DETECTOR
# ─────────────────────────────────────────────────────────

class XSSDetector:
    """Detects XSS reflection and indicators in HTTP responses"""

    # Patterns that indicate XSS execution context
    REFLECTED_PATTERNS = [
        r'<script[^>]*>.*?alert\s*\(',
        r'onerror\s*=\s*alert\s*\(',
        r'onload\s*=\s*alert\s*\(',
        r'onmouseover\s*=\s*alert\s*\(',
        r'onfocus\s*=\s*alert\s*\(',
        r'onclick\s*=\s*alert\s*\(',
        r'javascript\s*:\s*alert\s*\(',
        r'<svg[^>]*onload\s*=\s*alert',
        r'<img[^>]*onerror\s*=\s*alert',
        r'<iframe[^>]*src\s*=\s*["\']?javascript:',
        r'<body[^>]*on\w+\s*=\s*alert',
    ]

    # DOM XSS sink patterns in response source
    DOM_SINK_PATTERNS = [
        r'document\.write\s*\(',
        r'\.innerHTML\s*=',
        r'\.outerHTML\s*=',
        r'\.insertAdjacentHTML\s*\(',
        r'eval\s*\(',
        r'setTimeout\s*\(',
        r'setInterval\s*\(',
        r'new\s+Function\s*\(',
        r'document\.execCommand\s*\(',
        r'window\.location\s*=',
        r'location\.href\s*=',
        r'location\.replace\s*\(',
        r'location\.assign\s*\(',
    ]

    # DOM XSS source patterns
    DOM_SOURCE_PATTERNS = [
        r'location\.hash',
        r'location\.search',
        r'location\.href',
        r'document\.URL',
        r'document\.documentURI',
        r'document\.referrer',
        r'window\.name',
        r'document\.cookie',
    ]

    # Dangerous HTML that shouldn't be escaped
    DANGEROUS_TAGS = [
        '<script', '<img', '<svg', '<iframe', '<body', '<input',
        '<form', '<button', '<a ', '<link', '<meta', '<object',
        '<embed', '<video', '<audio', '<details', '<marquee',
    ]

    def detect(self, url, payload, response_body, status_code, parameter=""):
        """Main detection method - returns ScanResult"""
        payload_lower = payload.lower()
        body_lower = response_body.lower()

        # Check if payload is reflected at all
        reflected = self._is_reflected(payload, response_body)

        if not reflected:
            return ScanResult(
                url=url, payload=payload,
                xss_type=XSSType.NO_XSS,
                evidence="Payload not reflected in response",
                parameter=parameter,
                status_code=status_code,
                response_snippet="",
                severity="None",
                confidence="High",
            )

        # Determine XSS type and severity
        xss_type, evidence, severity, confidence = self._classify_xss(
            payload, response_body, url
        )

        snippet = self._extract_snippet(payload, response_body)

        return ScanResult(
            url=url, payload=payload,
            xss_type=xss_type,
            evidence=evidence,
            parameter=parameter,
            status_code=status_code,
            response_snippet=snippet,
            severity=severity,
            confidence=confidence,
        )

    def _is_reflected(self, payload, body):
        """Check if the raw payload or key parts appear in response"""
        # Direct reflection
        if payload in body:
            return True
        # URL-decoded reflection
        try:
            decoded = urllib.parse.unquote(payload)
            if decoded in body and decoded != payload:
                return True
        except Exception:
            pass
        # HTML entity decoded
        for tag in self.DANGEROUS_TAGS:
            if tag.lower() in body.lower() and any(
                part in body for part in [payload[:10], payload[-10:]] if len(part) > 3
            ):
                return True
        # Check for key payload components
        key_parts = self._extract_key_parts(payload)
        return any(part.lower() in body.lower() for part in key_parts if len(part) > 4)

    def _extract_key_parts(self, payload):
        """Extract meaningful parts of payload for reflection check"""
        parts = []
        # Extract tag names
        tags = re.findall(r'<(\w+)', payload)
        parts.extend(tags)
        # Extract event handlers
        events = re.findall(r'\bon\w+\b', payload, re.IGNORECASE)
        parts.extend(events)
        # Extract javascript: scheme
        if 'javascript:' in payload.lower():
            parts.append('javascript:')
        # Extract script content
        scripts = re.findall(r'alert\([^)]*\)', payload)
        parts.extend(scripts)
        return parts

    def _classify_xss(self, payload, body, url):
        """Determine XSS type, evidence, severity, confidence"""
        body_lower = body.lower()
        payload_lower = payload.lower()

        # Check for direct script execution indicators
        for pattern in self.REFLECTED_PATTERNS:
            match = re.search(pattern, body, re.IGNORECASE | re.DOTALL)
            if match:
                # Determine if it's classic or reflected
                if 'alert(' in payload_lower or 'onerror' in payload_lower or 'onload' in payload_lower:
                    if url and '#' in url:
                        xss_type = XSSType.DOM_BASED
                    elif '<script' in payload_lower:
                        xss_type = XSSType.CLASSIC
                    else:
                        xss_type = XSSType.REFLECTED
                else:
                    xss_type = XSSType.REFLECTED

                return xss_type, f"Pattern matched: {pattern}", "High", "High"

        # Check for DOM-based indicators
        has_dom_sink = any(re.search(p, body, re.IGNORECASE) for p in self.DOM_SINK_PATTERNS)
        has_dom_source = any(re.search(p, body, re.IGNORECASE) for p in self.DOM_SOURCE_PATTERNS)

        if has_dom_sink and has_dom_source:
            return XSSType.DOM_BASED, "DOM sink + source patterns detected", "High", "Medium"
        elif has_dom_sink:
            return XSSType.DOM_BASED, "DOM sink pattern with payload reflection", "Medium", "Medium"

        # Check if dangerous payload tags appear unescaped
        for tag in ['<script', '<img ', '<svg ', '<iframe']:
            if tag in payload_lower and tag in body_lower:
                # Is it escaped?
                escaped = tag.replace('<', '&lt;')
                if escaped not in body_lower:
                    if '<script' in payload_lower:
                        return XSSType.CLASSIC, f"Unescaped {tag} tag reflected", "High", "High"
                    else:
                        return XSSType.REFLECTED, f"Unescaped {tag} tag with event handler", "High", "High"

        # Payload reflected but in safe context (e.g., inside attribute value that's escaped)
        if payload in body or payload.lower() in body_lower:
            # Check if it's in a dangerous position
            idx = body_lower.find(payload_lower[:20] if len(payload) > 20 else payload_lower)
            if idx > 0:
                context = body[max(0, idx-50):idx+len(payload)+50]
                if re.search(r'on\w+\s*=|javascript:|<script|<svg|<img', context, re.IGNORECASE):
                    return XSSType.REFLECTED, "Payload in dangerous HTML context", "High", "Medium"
                else:
                    return XSSType.REFLECTED, "Payload reflected (possibly safe context)", "Low", "Low"

        return XSSType.REFLECTED, "Partial payload reflection detected", "Low", "Low"

    def _extract_snippet(self, payload, body, context_len=150):
        """Extract relevant snippet around payload occurrence"""
        search = payload[:30] if len(payload) > 30 else payload
        idx = body.lower().find(search.lower())
        if idx == -1:
            # Try with key parts
            for part in self._extract_key_parts(payload):
                if len(part) > 3:
                    idx = body.lower().find(part.lower())
                    if idx != -1:
                        break
        if idx == -1:
            return body[:200] + "..." if len(body) > 200 else body

        start = max(0, idx - context_len // 2)
        end = min(len(body), idx + len(payload) + context_len // 2)
        snippet = body[start:end]
        # Clean whitespace
        snippet = re.sub(r'\s+', ' ', snippet).strip()
        return snippet


# ─────────────────────────────────────────────────────────
# URL BUILDER
# ─────────────────────────────────────────────────────────

class URLBuilder:
    """Builds test URLs by injecting payloads into parameters"""

    def inject_payload(self, url, payload):
        """
        Inject payload into all GET parameters of a URL.
        Returns list of (test_url, parameter_name) tuples.
        """
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if not params:
            # No parameters - try appending as query string
            test_url = url + ("&" if "?" in url else "?") + "q=" + urllib.parse.quote(payload, safe='')
            return [(test_url, "q")]

        results = []
        for param_name in params:
            # Replace value with payload
            new_params = dict(params)
            new_params[param_name] = [payload]
            new_query = urllib.parse.urlencode(new_params, doseq=True)
            new_parsed = parsed._replace(query=new_query)
            test_url = urllib.parse.urlunparse(new_parsed)
            results.append((test_url, param_name))

        return results

    def inject_into_fragment(self, url, payload):
        """Inject payload into URL fragment for DOM XSS testing"""
        parsed = urllib.parse.urlparse(url)
        new_parsed = parsed._replace(fragment=payload)
        return urllib.parse.urlunparse(new_parsed)

    def inject_into_path(self, url, payload):
        """Inject payload into URL path"""
        return url.rstrip('/') + '/' + urllib.parse.quote(payload, safe='')


# ─────────────────────────────────────────────────────────
# MAIN SCANNER
# ─────────────────────────────────────────────────────────

class XSSScanner:
    """Main XSS scanning pipeline"""

    def __init__(self, config=None):
        self.config = config or {}
        self.timeout = self.config.get('timeout', DEFAULT_TIMEOUT)
        self.threads = self.config.get('threads', DEFAULT_THREADS)
        self.verify_ssl = self.config.get('verify_ssl', False)
        self.categories = self.config.get('categories', None)  # None = all
        self.verbose = self.config.get('verbose', False)
        self.output_dir = self.config.get('output_dir', 'results')
        self.delay = self.config.get('delay', 0)
        self.max_payloads = self.config.get('max_payloads', None)

        self.http = HTTPClient(timeout=self.timeout, verify_ssl=self.verify_ssl)
        self.detector = XSSDetector()
        self.url_builder = URLBuilder()
        self.stats = ScanStats()

        self._lock = threading.Lock()
        self._results = []
        self._print_lock = threading.Lock()

        os.makedirs(self.output_dir, exist_ok=True)

    def get_payloads(self):
        """Get payloads based on configuration"""
        if self.categories:
            payloads = []
            for cat in self.categories:
                if cat in PAYLOAD_CATEGORIES:
                    payloads.extend(PAYLOAD_CATEGORIES[cat])
            payloads = list(dict.fromkeys(payloads))
        else:
            payloads = ALL_PAYLOADS

        if self.max_payloads:
            payloads = payloads[:self.max_payloads]

        return payloads

    def scan_url(self, url, payloads=None):
        """Scan a single URL with all payloads"""
        if payloads is None:
            payloads = self.get_payloads()

        url_results = []
        self.stats.total_payloads += len(payloads)

        for payload in payloads:
            results = self._test_payload(url, payload)
            url_results.extend(results)

            if self.delay > 0:
                time.sleep(self.delay)

        return url_results

    def _test_payload(self, url, payload):
        """Test a single payload against a URL, returns list of ScanResult"""
        results = []

        # Build test URLs
        test_cases = self.url_builder.inject_payload(url, payload)

        # Also test DOM XSS via fragment
        fragment_url = self.url_builder.inject_into_fragment(url, payload)
        test_cases.append((fragment_url, "#fragment"))

        for test_url, param in test_cases:
            try:
                self.stats.requests_sent += 1
                status, headers, body = self.http.get(test_url)
                result = self.detector.detect(test_url, payload, body, status, param)

                # Categorize
                result.category = self._get_payload_category(payload)

                if result.is_vulnerable():
                    with self._lock:
                        self.stats.vulnerabilities_found += 1
                        if result.xss_type == XSSType.REFLECTED:
                            self.stats.reflected_xss += 1
                        elif result.xss_type == XSSType.DOM_BASED:
                            self.stats.dom_xss += 1
                        elif result.xss_type == XSSType.CLASSIC:
                            self.stats.classic_xss += 1
                    results.append(result)
                else:
                    results.append(result)

            except Exception as e:
                self.stats.errors += 1
                results.append(ScanResult(
                    url=test_url, payload=payload,
                    xss_type=XSSType.ERROR,
                    evidence=str(e),
                    parameter=param,
                    status_code=0,
                    severity="None",
                    confidence="N/A",
                ))

        return results

    def _get_payload_category(self, payload):
        """Determine which category a payload belongs to"""
        for cat, payloads in PAYLOAD_CATEGORIES.items():
            if payload in payloads:
                return cat
        return "unknown"

    def scan_urls_from_file(self, filepath, progress_callback=None):
        """Main pipeline: read URLs from file, scan each, save results"""
        urls = self._read_urls(filepath)
        if not urls:
            print(f"[!] No URLs found in {filepath}")
            return []

        payloads = self.get_payloads()
        self.stats.total_urls = len(urls)
        self.stats.total_payloads = len(payloads)

        print(f"\n[*] Loaded {len(urls)} URLs")
        print(f"[*] Using {len(payloads)} payloads")
        print(f"[*] Output directory: {self.output_dir}")
        print(f"[*] Starting scan at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

        all_results = []
        vuln_results = []

        for i, url in enumerate(urls, 1):
            print(f"[{i}/{len(urls)}] Scanning: {url}")
            url_results = []

            # Use threading for payloads
            chunks = self._chunk_list(payloads, self.threads)
            threads = []
            chunk_results = [[] for _ in chunks]

            def scan_chunk(chunk, idx):
                for payload in chunk:
                    r = self._test_payload(url, payload)
                    chunk_results[idx].extend(r)
                    # Print vulnerable findings immediately
                    for res in r:
                        if res.is_vulnerable():
                            with self._print_lock:
                                self._print_finding(res)

            for idx, chunk in enumerate(chunks):
                t = threading.Thread(target=scan_chunk, args=(chunk, idx))
                threads.append(t)
                t.start()

            for t in threads:
                t.join()

            for cr in chunk_results:
                url_results.extend(cr)

            all_results.extend(url_results)
            url_vulns = [r for r in url_results if r.is_vulnerable()]
            vuln_results.extend(url_vulns)

            # Per-URL summary
            print(f"    → {len(url_vulns)} vulnerabilities found | "
                  f"{self.stats.requests_sent} requests | "
                  f"{self.stats.elapsed:.1f}s elapsed\n")

            if progress_callback:
                progress_callback(i, len(urls), self.stats)

        # Save results
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._save_results(all_results, vuln_results, timestamp)
        self._print_summary(vuln_results)

        return all_results

    def _read_urls(self, filepath):
        """Read URLs from file, one per line"""
        urls = []
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # Normalize URL
                        if not line.startswith(('http://', 'https://')):
                            line = 'http://' + line
                        urls.append(line)
        except FileNotFoundError:
            print(f"[!] File not found: {filepath}")
        except Exception as e:
            print(f"[!] Error reading file: {e}")
        return urls

    def _chunk_list(self, lst, n):
        """Split list into n roughly equal chunks"""
        if n <= 0:
            return [lst]
        k, m = divmod(len(lst), n)
        return [lst[i * k + min(i, m):(i + 1) * k + min(i + 1, m)] for i in range(n)]

    def _print_finding(self, result):
        """Print a vulnerability finding to console"""
        colors = {
            XSSType.REFLECTED: '\033[91m',    # Red
            XSSType.DOM_BASED: '\033[93m',     # Yellow
            XSSType.CLASSIC: '\033[95m',       # Magenta
            XSSType.STORED: '\033[91m',        # Red
        }
        reset = '\033[0m'
        color = colors.get(result.xss_type, '')

        print(f"  {color}[VULN] {result.xss_type.value}{reset}")
        print(f"    URL: {result.url[:100]}")
        print(f"    Param: {result.parameter} | Severity: {result.severity} | Confidence: {result.confidence}")
        print(f"    Payload: {result.payload[:80]}")
        print(f"    Evidence: {result.evidence}")
        if result.response_snippet:
            print(f"    Snippet: {result.response_snippet[:100]}")
        print()

    def _print_summary(self, vuln_results):
        """Print final scan summary"""
        print("\n" + "="*60)
        print("SCAN COMPLETE - SUMMARY")
        print("="*60)
        print(f"  Total URLs scanned:    {self.stats.total_urls}")
        print(f"  Total payloads used:   {self.stats.total_payloads}")
        print(f"  Total requests sent:   {self.stats.requests_sent}")
        print(f"  Time elapsed:          {self.stats.elapsed:.2f}s")
        print(f"  Requests/second:       {self.stats.rps:.1f}")
        print(f"  Errors:                {self.stats.errors}")
        print()
        print(f"  ⚠  Vulnerabilities:    {self.stats.vulnerabilities_found}")
        print(f"     Reflected XSS:      {self.stats.reflected_xss}")
        print(f"     DOM-Based XSS:      {self.stats.dom_xss}")
        print(f"     Classic XSS:        {self.stats.classic_xss}")
        print("="*60)
        print(f"\n  Results saved to: {self.output_dir}/")

    def _save_results(self, all_results, vuln_results, timestamp):
        """Save results to JSON, CSV, and text report"""
        # Full results JSON
        full_path = os.path.join(self.output_dir, f"scan_{timestamp}_full.json")
        with open(full_path, 'w') as f:
            json.dump([r.to_dict() for r in all_results], f, indent=2)

        # Vulnerabilities only JSON
        vuln_path = os.path.join(self.output_dir, f"scan_{timestamp}_vulnerabilities.json")
        with open(vuln_path, 'w') as f:
            json.dump([r.to_dict() for r in vuln_results], f, indent=2)

        # CSV report
        csv_path = os.path.join(self.output_dir, f"scan_{timestamp}_report.csv")
        self._save_csv(vuln_results, csv_path)

        # Text summary report
        txt_path = os.path.join(self.output_dir, f"scan_{timestamp}_summary.txt")
        self._save_text_report(all_results, vuln_results, txt_path, timestamp)

        print(f"\n  Saved files:")
        print(f"    {vuln_path}")
        print(f"    {csv_path}")
        print(f"    {txt_path}")

    def _save_csv(self, results, filepath):
        """Save results as CSV"""
        headers = ['url', 'parameter', 'payload', 'xss_type', 'severity',
                   'confidence', 'evidence', 'status_code', 'timestamp', 'category']
        with open(filepath, 'w') as f:
            f.write(','.join(headers) + '\n')
            for r in results:
                row = [
                    f'"{r.url}"', f'"{r.parameter}"',
                    f'"{r.payload.replace(chr(34), chr(39))}"',
                    f'"{r.xss_type.value}"', f'"{r.severity}"',
                    f'"{r.confidence}"',
                    f'"{r.evidence.replace(chr(34), chr(39))}"',
                    str(r.status_code), f'"{r.timestamp}"',
                    f'"{r.category}"'
                ]
                f.write(','.join(row) + '\n')

    def _save_text_report(self, all_results, vuln_results, filepath, timestamp):
        """Save human-readable text report"""
        vuln_by_url = {}
        for r in vuln_results:
            # Extract base URL
            parsed = urllib.parse.urlparse(r.url)
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            if base not in vuln_by_url:
                vuln_by_url[base] = []
            vuln_by_url[base].append(r)

        no_xss = [r for r in all_results if r.xss_type == XSSType.NO_XSS]

        with open(filepath, 'w') as f:
            f.write("=" * 70 + "\n")
            f.write(f"XSS HUNTER SCAN REPORT\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 70 + "\n\n")

            f.write(f"SCAN STATISTICS\n")
            f.write("-" * 40 + "\n")
            f.write(f"Total Requests:    {self.stats.requests_sent}\n")
            f.write(f"Vulnerabilities:   {len(vuln_results)}\n")
            f.write(f"  Reflected XSS:   {self.stats.reflected_xss}\n")
            f.write(f"  DOM-Based XSS:   {self.stats.dom_xss}\n")
            f.write(f"  Classic XSS:     {self.stats.classic_xss}\n")
            f.write(f"URLs with no XSS:  {len(set(r.url for r in no_xss))}\n")
            f.write(f"Scan Duration:     {self.stats.elapsed:.2f}s\n\n")

            if vuln_results:
                f.write("VULNERABLE FINDINGS\n")
                f.write("=" * 70 + "\n\n")
                for url, results in vuln_by_url.items():
                    f.write(f"[TARGET] {url}\n")
                    f.write("-" * 60 + "\n")
                    for r in results:
                        f.write(f"  Type:       {r.xss_type.value}\n")
                        f.write(f"  Severity:   {r.severity}\n")
                        f.write(f"  Confidence: {r.confidence}\n")
                        f.write(f"  Parameter:  {r.parameter}\n")
                        f.write(f"  Category:   {r.category}\n")
                        f.write(f"  Payload:    {r.payload}\n")
                        f.write(f"  Evidence:   {r.evidence}\n")
                        f.write(f"  Full URL:   {r.url[:120]}\n")
                        if r.response_snippet:
                            f.write(f"  Snippet:    {r.response_snippet[:120]}\n")
                        f.write("\n")
            else:
                f.write("NO VULNERABILITIES FOUND\n")
                f.write("All tested URLs returned clean results.\n\n")

            f.write("\nURLs WITH NO XSS DETECTED\n")
            f.write("-" * 40 + "\n")
            seen_urls = set()
            for r in all_results:
                if r.xss_type == XSSType.NO_XSS and r.url not in seen_urls:
                    parsed = urllib.parse.urlparse(r.url)
                    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                    if base not in seen_urls:
                        seen_urls.add(base)
                        f.write(f"  {base} - No XSS\n")

            f.write("\n" + "=" * 70 + "\n")
            f.write("END OF REPORT\n")
