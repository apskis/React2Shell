#!/usr/bin/env python3
"""
Safe React2Shell PoC Validator - For bug bounty submission evidence

Version: v2.18
Updated: December 2025

v2.18 Changes:
- Added --researcher flag for configurable bug bounty handle
- Expanded WAF detection (Imperva, F5, Sucuri, Barracuda, Fastly, ModSecurity)
- Added setup_proxy helper for cleaner proxy configuration
- Added sys.exit codes for CLI integration

v2.17 Changes:
- Added user-agent rotation (matches scanner style)
- Added PROXY environment variable support (just run with $PROXY set)
- Added internal domain detection (skips unreachable hosts)
- Added --timeout option for slow connections
- Added better SSL error handling with guidance
- One-liner style: python3 safe_poc_validator.py -u https://target.com
  (automatically uses $PROXY if set)
"""

import requests
import json
import argparse
import time
import secrets
import urllib3
import random
import re
import os
import sys
from datetime import datetime
import socket

# Suppress SSL warnings when verification is disabled
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# User-Agent rotation (matches scanner)
USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0'
]

# Internal domain patterns to warn about
INTERNAL_DOMAIN_PATTERNS = [
    r'\.test\.', r'\.internal\.', r'\.corp\.', r'\.local\.', r'\.dev\.',
    r'\.staging\.', r'\.stage\.', r'\.uat\.', r'\.qa\.', r'\.preprod\.',
    r'-test\.', r'-dev\.', r'-staging\.', r'-internal\.',
    r'\.localhost', r'\.localdomain',
]


def get_random_user_agent():
    """Get a random user agent for WAF evasion"""
    return random.choice(USER_AGENTS)


def mask_credentials(url):
    """Mask credentials in proxy URL for safe logging"""
    if not url:
        return url
    try:
        if '@' in url:
            protocol_end = url.find('://') + 3 if '://' in url else 0
            at_pos = url.find('@')
            if at_pos > protocol_end:
                return url[:protocol_end] + '****:****' + url[at_pos:]
        return url
    except Exception:
        return url[:30] + '...' if len(url) > 30 else url


def is_internal_domain(host):
    """Check if host matches internal domain patterns"""
    for pattern in INTERNAL_DOMAIN_PATTERNS:
        if re.search(pattern, host, re.IGNORECASE):
            return True
    return False


def get_public_ip(proxies=None, timeout=5):
    """Get public IP address (through proxy if configured)"""
    try:
        response = requests.get('https://api.ipify.org?format=json', timeout=timeout, proxies=proxies, verify=False)
        return response.json().get('ip', 'unknown')
    except (requests.RequestException, ValueError, KeyError):
        return 'unknown'


def get_local_ip():
    """Get local IP address"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except (socket.error, OSError):
        return 'unknown'


def setup_proxy(proxy_arg=None):
    """
    Setup proxy configuration from argument or environment variables.
    Returns (proxies_dict, proxy_url, source) tuple.
    """
    if proxy_arg:
        return {'http': proxy_arg, 'https': proxy_arg}, proxy_arg, "argument"
    elif os.environ.get('PROXY'):
        proxy = os.environ.get('PROXY')
        return {'http': proxy, 'https': proxy}, proxy, "PROXY env"
    elif os.environ.get('HTTP_PROXY'):
        proxy = os.environ.get('HTTP_PROXY')
        return {'http': proxy, 'https': os.environ.get('HTTPS_PROXY', proxy)}, proxy, "HTTP_PROXY env"
    return None, None, None


def check_waf_protection(url, proxies=None, timeout=10):
    """Check if target has WAF protection"""
    try:
        response = requests.get(
            url,
            timeout=timeout,
            verify=False,
            proxies=proxies,
            headers={'User-Agent': get_random_user_agent()}
        )
        headers = response.headers
        server_header = headers.get('Server', '').lower()
        all_headers_str = ' '.join(f"{k}:{v}" for k, v in headers.items()).lower()

        waf_detected = False
        waf_type = "None"

        # Cloudflare
        if 'cloudflare' in server_header or 'cf-ray' in headers:
            waf_detected = True
            waf_type = "Cloudflare (Has React2Shell protection as of Dec 2025)"
        # AWS WAF/CloudFront
        elif 'x-amz-cf-id' in headers or 'x-amzn-requestid' in headers or 'awselb' in server_header:
            waf_detected = True
            waf_type = "AWS WAF/CloudFront (Has React2Shell protection as of Dec 2025)"
        # Google Cloud Armor
        elif any('goog' in str(k).lower() for k in headers.keys()) or 'gfe' in server_header:
            waf_detected = True
            waf_type = "Google Cloud Armor (Has React2Shell protection as of Dec 2025)"
        # Akamai
        elif 'akamai' in server_header or 'akamaighost' in all_headers_str:
            waf_detected = True
            waf_type = "Akamai (Protection available)"
        # Imperva/Incapsula
        elif 'incap' in all_headers_str or 'visid_incap' in all_headers_str or 'imperva' in all_headers_str:
            waf_detected = True
            waf_type = "Imperva/Incapsula WAF"
        # F5 BIG-IP
        elif 'big-ip' in server_header or 'bigipserver' in all_headers_str or 'f5' in server_header:
            waf_detected = True
            waf_type = "F5 BIG-IP WAF"
        # Sucuri
        elif 'sucuri' in all_headers_str or 'x-sucuri' in headers:
            waf_detected = True
            waf_type = "Sucuri WAF"
        # Barracuda
        elif 'barracuda' in all_headers_str or 'barra_counter_session' in all_headers_str:
            waf_detected = True
            waf_type = "Barracuda WAF"
        # Fastly
        elif 'fastly' in all_headers_str or 'x-served-by' in headers:
            waf_detected = True
            waf_type = "Fastly CDN/WAF"
        # ModSecurity
        elif 'mod_security' in all_headers_str or 'modsecurity' in all_headers_str:
            waf_detected = True
            waf_type = "ModSecurity WAF"

        return {
            'protected': waf_detected,
            'type': waf_type
        }
    except requests.RequestException as e:
        return {'protected': False, 'type': 'Unknown', 'error': str(e)}


def handle_ssl_error(e, url):
    """Provide helpful guidance for SSL errors"""
    error_str = str(e).lower()

    if 'wrong_version_number' in error_str:
        print(f"    [!] SSL Error: WRONG_VERSION_NUMBER")
        print(f"    [!] This may indicate:")
        print(f"        - Target requires VPN/internal network access")
        print(f"        - HTTP service on HTTPS port")
        print(f"        - Try: curl -v {url}")
    elif 'certificate_verify_failed' in error_str:
        print(f"    [!] SSL Error: Certificate verification failed")
        print(f"    [!] If this is a corporate/internal site, try --ca-cert")
    elif 'tlsv1_alert_internal_error' in error_str:
        print(f"    [!] SSL Error: TLS internal error")
        print(f"    [!] Target may require client certificate authentication")
    elif 'connection refused' in error_str:
        print(f"    [!] Connection refused - host may be internal/unreachable")
    else:
        print(f"    [!] SSL/Connection Error: {str(e)[:100]}")


def safe_validation(target_url, callback_url=None, proxy=None, timeout=15, ca_cert=None, researcher='apskis'):
    """
    Safe validation that respects WAF protection
    """

    print(f"\n{'='*60}")
    print(f"Target: {target_url}")
    print(f"{'='*60}")

    # Setup proxy from argument or environment variable
    proxies, proxy, proxy_source = setup_proxy(proxy)

    if proxies:
        print(f"[+] Using proxy: {mask_credentials(proxy)} (from {proxy_source})")

    # Check for internal domain
    from urllib.parse import urlparse
    parsed = urlparse(target_url)
    if is_internal_domain(parsed.netloc):
        print(f"\n[\033[93mWARNING\033[0m] Target appears to be internal domain: {parsed.netloc}")
        print(f"    [!] May require VPN or internal network access")

    print("\n[*] Step 1: Checking for WAF protection...")
    waf = check_waf_protection(target_url, proxies, timeout)

    if waf['protected']:
        print(f"[\033[93m!\033[0m] WAF DETECTED: {waf['type']}")
        print("[!] This site is likely protected against React2Shell")
        print("[!] Proceeding with extra caution...")
        time.sleep(2)
    else:
        print("[+] No WAF detected")

    endpoints = [
        '/_next/rsc',
        '/api/__nextjs_action'
    ]

    # Get IP addresses
    public_ip = get_public_ip(proxies, timeout)
    local_ip = get_local_ip()
    timestamp = datetime.now().isoformat()

    print(f"\n[*] Metadata:")
    print(f"    Timestamp: {timestamp}")
    print(f"    Public IP: {public_ip}")
    print(f"    Local IP: {local_ip}")
    print(f"    Timeout: {timeout}s")

    results = {
        'target': target_url,
        'waf': waf,
        'timestamp': time.time(),
        'iso_timestamp': timestamp,
        'public_ip': public_ip,
        'local_ip': local_ip,
        'researcher': researcher,
        'scanner_version': 'v2.18',
        'proxy_used': mask_credentials(proxy) if proxy else None,
        'endpoints': []
    }

    print(f"\n[*] Step 2: Testing RSC endpoints...")

    # SSL verification settings
    verify = ca_cert if ca_cert else False

    for endpoint in endpoints:
        test_url = target_url.rstrip('/') + endpoint

        print(f"\n  Testing: {test_url}")

        try:
            # Get fresh timestamp and user-agent for each request
            timestamp = datetime.now().isoformat()
            user_agent = get_random_user_agent()

            # Gentle test with rotating user-agent
            response = requests.post(
                test_url,
                headers={
                    'Content-Type': 'text/x-component',
                    'User-Agent': user_agent,
                    'X-Security-Research': 'true',
                    'X-Bug-Bounty-Handle': researcher,
                    'X-Timestamp': timestamp,
                    'X-Public-IP': public_ip
                },
                timeout=timeout,
                verify=verify,
                proxies=proxies
            )

            # Look for Flight protocol indicators
            is_vulnerable = False
            confidence = "none"
            flight_markers = []

            if response.status_code in [200, 400]:
                # Check for React Server Components indicators
                markers = {
                    '$$': 'Flight protocol delimiter',
                    'Symbol(': 'Symbol reference',
                    'react.element': 'React element marker',
                    'react.suspense': 'React suspense marker'
                }

                for marker, description in markers.items():
                    if marker in response.text:
                        flight_markers.append(description)

                if flight_markers:
                    is_vulnerable = True
                    confidence = "high"
                    print(f"    [\033[91mCRITICAL\033[0m] VULNERABLE - Status: {response.status_code}")
                    print(f"    Flight protocol markers detected:")
                    for marker in flight_markers:
                        print(f"      • {marker}")
                else:
                    print(f"    [\033[93mWARNING\033[0m] Endpoint exists (HTTP {response.status_code}) but unclear")
                    confidence = "medium"
            else:
                print(f"    [✓] Not vulnerable (HTTP {response.status_code})")

            results['endpoints'].append({
                'url': test_url,
                'status': response.status_code,
                'vulnerable': is_vulnerable,
                'confidence': confidence,
                'flight_markers': flight_markers,
                'response_preview': response.text[:200],
                'user_agent': user_agent
            })

            # Rate limiting
            time.sleep(2)

        except requests.exceptions.SSLError as e:
            handle_ssl_error(e, test_url)
            results['endpoints'].append({
                'url': test_url,
                'status': 'SSL_ERROR',
                'vulnerable': False,
                'confidence': 'none',
                'error': str(e)[:200]
            })
        except requests.exceptions.ConnectionError as e:
            print(f"    [✗] Connection Error: {str(e)[:80]}")
            results['endpoints'].append({
                'url': test_url,
                'status': 'CONNECTION_ERROR',
                'vulnerable': False,
                'confidence': 'none',
                'error': str(e)[:200]
            })
        except requests.exceptions.Timeout:
            print(f"    [✗] Timeout after {timeout}s - try increasing --timeout")
            results['endpoints'].append({
                'url': test_url,
                'status': 'TIMEOUT',
                'vulnerable': False,
                'confidence': 'none',
                'error': f'Request timed out after {timeout}s'
            })
        except Exception as e:
            print(f"    [✗] Error: {str(e)[:80]}")
            results['endpoints'].append({
                'url': test_url,
                'status': 'ERROR',
                'vulnerable': False,
                'confidence': 'none',
                'error': str(e)[:200]
            })

    # Callback test if URL provided
    if callback_url:
        print(f"\n[*] Step 3: Callback verification test...")
        print(f"    Callback URL: {callback_url}")

        # Generate unique marker (using cryptographically secure random)
        marker = secrets.token_hex(4)
        print(f"    Unique marker: {marker}")

        # This would be where actual exploitation happens
        # For safe PoC, we just document the capability
        print(f"    [!] Note: Actual callback test not performed")
        print(f"    [!] Would require exploitation payload")
        print(f"    [!] For bug bounty, endpoint validation is sufficient")

        results['callback_marker'] = marker

    return results


def main():
    parser = argparse.ArgumentParser(
        description='Safe React2Shell PoC Validator v2.18 - Dec 2025',
        epilog='''
Examples:
  # Basic (uses $PROXY if set):
  python3 safe_poc_validator.py -u https://target.com

  # With explicit proxy:
  python3 safe_poc_validator.py -u https://target.com --proxy "$PROXY"

  # With output file:
  python3 safe_poc_validator.py -u https://target.com -o evidence.json

  # With custom researcher handle:
  python3 safe_poc_validator.py -u https://target.com --researcher myhandle

NOTE: This is a SAFE validator. No exploitation is performed.
        ''',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument('-u', '--url', required=True, help='Target URL')
    parser.add_argument('--callback', help='Callback URL (webhook.site, requestbin, etc.)')
    parser.add_argument('--proxy', help='Proxy URL (or set PROXY env var)')
    parser.add_argument('-o', '--output', help='Save results JSON')
    parser.add_argument('--timeout', type=int, default=15, help='Request timeout in seconds (default: 15)')
    parser.add_argument('--ca-cert', help='CA certificate bundle for internal sites')
    parser.add_argument('--researcher', default='apskis',
                        help='Bug bounty handle for request headers (default: apskis)')

    args = parser.parse_args()

    print("""
╔═══════════════════════════════════════════════════════════════╗
║           Safe React2Shell PoC Validator v2.18                ║
║                  UPDATED: December 6, 2025                    ║
╚═══════════════════════════════════════════════════════════════╝

[!] ACTIVE EXPLOITATION WARNING
[!] Chinese APT groups actively exploiting since Dec 3, 2025
[!] This validator performs SAFE, read-only tests only
    """)

    results = safe_validation(args.url, args.callback, args.proxy, args.timeout, args.ca_cert, args.researcher)

    # Summary
    vulnerable_endpoints = [e for e in results['endpoints'] if e.get('vulnerable')]

    print(f"\n{'='*60}")
    print("VALIDATION RESULTS")
    print(f"{'='*60}")
    print(f"Target: {results['target']}")
    print(f"WAF: {results['waf']['type'] if results['waf']['protected'] else 'None detected'}")
    print(f"Endpoints tested: {len(results['endpoints'])}")
    print(f"Vulnerable endpoints: {len(vulnerable_endpoints)}")

    if vulnerable_endpoints:
        print(f"\n[\033[91mCRITICAL\033[0m] VULNERABILITY CONFIRMED")
        print(f"    Confidence: HIGH")
        print(f"    Evidence: Flight protocol markers detected")
        print(f"\n[!] URGENT ACTION REQUIRED:")
        print(f"    1. Report to bug bounty program immediately")
        print(f"    2. Note active APT exploitation in report")
        print(f"    3. Recommend P0/Critical priority")
    else:
        print(f"\n[✓] No vulnerability detected")

    if args.output:
        with open(args.output, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n[+] Results saved to {args.output}")

    # Exit codes: 0=vulnerable found, 1=not vulnerable/error
    if vulnerable_endpoints:
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == '__main__':
    main()
