#!/usr/bin/env python3
"""
XSS Hunter - Main CLI Entry Point
Usage: python3 xss_hunter.py -f urls.txt [options]
"""

import sys
import os
import argparse
import json
import time
from datetime import datetime

# Ensure our modules are importable
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.scanner import XSSScanner, BANNER
from payloads.xss_payloads import ALL_PAYLOADS, PAYLOAD_CATEGORIES


def parse_args():
    parser = argparse.ArgumentParser(
        prog='xss_hunter',
        description='XSS Hunter - Advanced XSS Detection Pipeline',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan all URLs in a file with all payloads
  python3 xss_hunter.py -f urls.txt

  # Scan with specific payload categories
  python3 xss_hunter.py -f urls.txt --categories classic reflected dom

  # Faster scan with more threads
  python3 xss_hunter.py -f urls.txt --threads 10

  # Scan single URL
  python3 xss_hunter.py -u "https://example.com/search?q=test"

  # Limit payloads for quick scan
  python3 xss_hunter.py -f urls.txt --max-payloads 100

  # Save results to custom directory
  python3 xss_hunter.py -f urls.txt --output /path/to/results

  # List available payload categories
  python3 xss_hunter.py --list-categories

  # Verbose output
  python3 xss_hunter.py -f urls.txt --verbose
        """
    )

    # Target options
    target = parser.add_mutually_exclusive_group()
    target.add_argument(
        '-f', '--file',
        metavar='FILE',
        help='File containing URLs to scan (one per line)'
    )
    target.add_argument(
        '-u', '--url',
        metavar='URL',
        help='Single URL to scan'
    )

    # Payload options
    parser.add_argument(
        '--categories', '-c',
        nargs='+',
        metavar='CATEGORY',
        help='Payload categories to use (default: all). Use --list-categories to see options.'
    )
    parser.add_argument(
        '--max-payloads',
        type=int,
        metavar='N',
        help='Limit number of payloads to use'
    )
    parser.add_argument(
        '--list-categories',
        action='store_true',
        help='List available payload categories and exit'
    )
    parser.add_argument(
        '--list-payloads',
        metavar='CATEGORY',
        nargs='?',
        const='all',
        help='List payloads in a category (or all)'
    )

    # Scan options
    parser.add_argument(
        '--threads', '-t',
        type=int,
        default=5,
        metavar='N',
        help='Number of concurrent threads (default: 5)'
    )
    parser.add_argument(
        '--timeout',
        type=int,
        default=10,
        metavar='SECONDS',
        help='HTTP request timeout in seconds (default: 10)'
    )
    parser.add_argument(
        '--delay',
        type=float,
        default=0,
        metavar='SECONDS',
        help='Delay between requests in seconds (default: 0)'
    )
    parser.add_argument(
        '--verify-ssl',
        action='store_true',
        default=False,
        help='Verify SSL certificates (default: False)'
    )

    # Output options
    parser.add_argument(
        '--output', '-o',
        metavar='DIR',
        default='results',
        help='Output directory for results (default: ./results)'
    )
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Verbose output (show all requests)'
    )
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Quiet mode (only show findings)'
    )
    parser.add_argument(
        '--json-only',
        action='store_true',
        help='Only output JSON results'
    )

    # Info
    parser.add_argument(
        '--version',
        action='version',
        version='XSS Hunter 1.0.0'
    )

    return parser.parse_args()


def list_categories():
    """Print available payload categories"""
    print("\nAvailable Payload Categories:")
    print("-" * 40)
    total = 0
    for cat, payloads in PAYLOAD_CATEGORIES.items():
        count = len(payloads)
        total += count
        print(f"  {cat:<20} {count:>4} payloads")
    print("-" * 40)
    print(f"  {'TOTAL':<20} {len(ALL_PAYLOADS):>4} unique payloads")


def list_payloads_in_category(category):
    """Print payloads in a category"""
    if category == 'all':
        payloads = ALL_PAYLOADS
        print(f"\nAll Payloads ({len(payloads)} total):")
    elif category in PAYLOAD_CATEGORIES:
        payloads = PAYLOAD_CATEGORIES[category]
        print(f"\n{category} Payloads ({len(payloads)} total):")
    else:
        print(f"[!] Unknown category: {category}")
        list_categories()
        return

    print("-" * 60)
    for i, p in enumerate(payloads, 1):
        print(f"  [{i:04d}] {p[:100]}")


def create_sample_urls_file():
    """Create a sample URLs file for demonstration"""
    sample = """# XSS Hunter - Sample URLs File
# Add one URL per line (with or without protocol)
# Lines starting with # are comments

# Reflected XSS test targets (parameters will be fuzzed)
http://testphp.vulnweb.com/listproducts.php?cat=1
http://testphp.vulnweb.com/search.php?test=query
http://demo.testfire.net/default.aspx?content=personal_savings
http://zero.webappsecurity.com/search.do?searchValue=test

# Add your own targets below:
# https://your-target.com/search?q=test
# https://your-target.com/page?id=1&name=test
"""
    with open('sample_urls.txt', 'w') as f:
        f.write(sample)
    print("[+] Created sample_urls.txt")
    print("    Edit this file and add your target URLs")


def main():
    args = parse_args()

    # Handle info commands
    if args.list_categories:
        list_categories()
        return 0

    if args.list_payloads is not None:
        list_payloads_in_category(args.list_payloads)
        return 0

    # Print banner
    if not args.quiet:
        print(BANNER)
        print(f"  Payloads loaded: {len(ALL_PAYLOADS)} unique")
        print(f"  Categories: {len(PAYLOAD_CATEGORIES)}")
        print()

    # Validate input
    if not args.file and not args.url:
        print("[!] Error: Provide -f FILE or -u URL")
        print()
        print("Quick start:")
        print("  1. Create a URLs file:  echo 'http://example.com/?q=test' > urls.txt")
        print("  2. Run the scanner:     python3 xss_hunter.py -f urls.txt")
        print()
        print("  Or scan a single URL:   python3 xss_hunter.py -u 'http://example.com/?q=test'")
        print()

        # Offer to create sample file
        create_sample_urls_file()
        return 1

    # Build scanner config
    config = {
        'timeout': args.timeout,
        'threads': args.threads,
        'verify_ssl': args.verify_ssl,
        'categories': args.categories,
        'verbose': args.verbose,
        'output_dir': args.output,
        'delay': args.delay,
        'max_payloads': args.max_payloads,
    }

    scanner = XSSScanner(config)

    # Show config
    if not args.quiet:
        payloads = scanner.get_payloads()
        print(f"[CONFIG]")
        print(f"  Threads:    {args.threads}")
        print(f"  Timeout:    {args.timeout}s")
        print(f"  Delay:      {args.delay}s")
        print(f"  Payloads:   {len(payloads)}")
        print(f"  Categories: {', '.join(args.categories) if args.categories else 'all'}")
        print(f"  Output dir: {args.output}")
        print()

    # Run scan
    try:
        if args.file:
            results = scanner.scan_urls_from_file(args.file)
        elif args.url:
            # Single URL scan
            url = args.url
            if not url.startswith(('http://', 'https://')):
                url = 'http://' + url

            print(f"[*] Scanning single URL: {url}")
            payloads = scanner.get_payloads()
            print(f"[*] Using {len(payloads)} payloads\n")

            scanner.stats.total_urls = 1
            results = scanner.scan_url(url, payloads)

            # Save results
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            vuln_results = [r for r in results if r.is_vulnerable()]
            scanner._save_results(results, vuln_results, timestamp)
            scanner._print_summary(vuln_results)

        # JSON output to stdout if requested
        if args.json_only:
            vuln_results = [r for r in results if r.is_vulnerable()]
            print(json.dumps([r.to_dict() for r in vuln_results], indent=2))

        # Return exit code based on findings
        vuln_count = sum(1 for r in results if r.is_vulnerable())
        return 0 if vuln_count == 0 else 2  # 2 = vulnerabilities found

    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user")
        print(f"    Requests sent: {scanner.stats.requests_sent}")
        print(f"    Findings so far: {scanner.stats.vulnerabilities_found}")
        return 130
    except Exception as e:
        print(f"\n[!] Fatal error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
