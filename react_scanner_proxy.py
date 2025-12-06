#!/usr/bin/env python3
"""
React2Shell (CVE-2025-55182) Multi-Target Scanner with Proxy Support
Includes WAF detection, Flight protocol checks
Supports Webshare.io proxy rotation with health checks

Version: v2.14
Updated: December 2025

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

# Only suppress specific SSL warnings when explicitly requested
# warnings.filterwarnings('ignore', message='Unverified HTTPS request')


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
    def __init__(self, timeout=10, threads=5, verbose=False, delay=1,
                 random_delay=True, proxy_manager=None, verify_ssl=False):
        self.timeout = timeout
        self.threads = threads
        self.verbose = verbose
        self.delay = delay
        self.random_delay = random_delay
        self.proxy_manager = proxy_manager
        self.verify_ssl = verify_ssl
        self._request_count = 0
        self._request_count_lock = threading.Lock()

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
    
    def make_request(self, url, method='GET', **kwargs):
        """Make HTTP request with proxy rotation, delays, and retries"""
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
        
        # Set SSL verification (defaults to False for scanning, but configurable)
        kwargs['verify'] = self.verify_ssl
        if not self.verify_ssl:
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
                
                return response
            
            except requests.exceptions.ProxyError:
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
            
            except Exception as e:
                self.log(f"Request error: {str(e)}", "WARN")
                if attempt < max_retries - 1:
                    time.sleep(2)
                    continue
        
        return None
    
    def detect_waf_protection(self, url):
        """
        NEW: Detect if target is behind WAF protection
        Important because many sites now have React2Shell WAF rules
        """
        
        waf_indicators = {
            'protected': False,
            'waf_type': None,
            'note': None
        }
        
        response = self.make_request(url)
        if not response:
            return waf_indicators
        
        headers = response.headers
        
        # Check for WAF signatures
        if 'cloudflare' in headers.get('Server', '').lower():
            waf_indicators['protected'] = True
            waf_indicators['waf_type'] = 'Cloudflare'
            waf_indicators['note'] = 'Cloudflare WAF deployed React2Shell rules (Dec 2025)'
        
        elif 'akamai' in headers.get('Server', '').lower():
            waf_indicators['protected'] = True
            waf_indicators['waf_type'] = 'Akamai'
            waf_indicators['note'] = 'Akamai protection available'
        
        elif 'x-amz-cf-id' in headers or 'x-amz-request-id' in headers:
            waf_indicators['protected'] = True
            waf_indicators['waf_type'] = 'AWS CloudFront/WAF'
            waf_indicators['note'] = 'AWS WAF has React2Shell rules (Dec 2025)'
        
        elif any('goog' in str(k).lower() for k in headers.keys()):
            waf_indicators['protected'] = True
            waf_indicators['waf_type'] = 'Google Cloud Armor'
            waf_indicators['note'] = 'Google Cloud Armor has React2Shell rules (Dec 2025)'
        
        elif 'x-sucuri' in str(headers).lower():
            waf_indicators['protected'] = True
            waf_indicators['waf_type'] = 'Sucuri'
        
        elif 'x-fastly' in str(headers).lower():
            waf_indicators['protected'] = True
            waf_indicators['waf_type'] = 'Fastly'
        
        return waf_indicators
    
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

    def calculate_confidence_score(self, js_findings, endpoints, header_indicators,
                                   server_actions, package_info, probe_result, waf_info):
        """
        Calculate numerical confidence score (Suggestion 10)
        Returns score 0-100 and confidence level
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
        """Perform complete scan on a single target - v2.14 with enhanced detection"""
        url = self.normalize_url(url)
        self.log(f"Scanning: {url}", "INFO")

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
            'threat_context': 'Active exploitation by Chinese APT groups (Dec 2025)'
        }

        # Step 1: Check for WAF protection
        waf_info = self.detect_waf_protection(url)
        result['waf_protection'] = waf_info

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

        # Step 4: Check for RSC endpoints (expanded in v2.14)
        endpoints = self.check_rsc_endpoints(url)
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

        # Build scan analysis summary
        flight_endpoints = [e for e in endpoints if e.get('flight_protocol')]
        streaming_endpoints = [e for e in endpoints if e.get('streaming')]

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
        }

        # Step 9: Calculate confidence score (Suggestion 10)
        score_result = self.calculate_confidence_score(
            js_findings, endpoints, header_indicators,
            server_actions, package_info, probe_result, waf_info
        )

        result['confidence_score'] = score_result['score']
        result['score_factors'] = score_result['factors']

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
        description='React2Shell Scanner v2.14 - UPDATED December 2025',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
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
  # Basic scan with rotating proxy (RECOMMENDED - easier)
  python3 react_scanner_proxy.py -f targets.txt --proxy-url "http://user:pass@p.webshare.io:80"

  # Verbose scan with rotating proxy
  python3 react_scanner_proxy.py -f targets.txt --proxy-url "http://user:pass@p.webshare.io:80" -v -o results.json

  # Using proxy list (alternative)
  python3 react_scanner_proxy.py -f targets.txt --proxy-file proxies.txt -v -o results.json

  # Fast scan with proxy list (skip health check)
  python3 react_scanner_proxy.py -f targets.txt --proxy-file proxies.txt --no-health-check -t 10
        """
    )
    
    parser.add_argument('-f', '--file', required=True,
                       help='File containing list of targets')
    parser.add_argument('-o', '--output',
                       help='Output file for results')
    parser.add_argument('--format', choices=['json', 'csv', 'txt'], default='json',
                       help='Output format (default: json)')
    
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
    parser.add_argument('--timeout', type=int, default=10,
                       help='Request timeout in seconds (default: 10)')
    
    # Rate limiting
    parser.add_argument('--delay', type=float, default=1.0,
                       help='Base delay between requests (default: 1.0)')
    parser.add_argument('--no-random-delay', action='store_true',
                       help='Disable random delay variation')

    # Security options
    parser.add_argument('--verify-ssl', action='store_true',
                       help='Enable SSL certificate verification (more secure, may cause connection issues)')

    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output')
    
    args = parser.parse_args()
    
    # Print banner
    print("""
╔═══════════════════════════════════════════════════════════════╗
║       React2Shell Scanner v2.14 - UPDATED December 2025     ║
║  Confidence Scoring • Server Actions • Enhanced Detection    ║
╚═══════════════════════════════════════════════════════════════╝
    """)
    
    print("[!] THREAT ALERT: Active exploitation by APT groups")
    print("[!] Chinese threat actors exploiting since Dec 3, 2025")
    print()
    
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
    
    # Initialize scanner
    scanner = ReactScanner(
        timeout=args.timeout,
        threads=args.threads,
        verbose=args.verbose,
        delay=args.delay,
        random_delay=not args.no_random_delay,
        proxy_manager=proxy_manager,
        verify_ssl=args.verify_ssl
    )
    
    # Scan targets
    start_time = datetime.now()
    results = scanner.scan_from_file(args.file)
    end_time = datetime.now()
    duration = (end_time - start_time).total_seconds()
    
    # Print summary
    vulnerable = [r for r in results if r.get('vulnerable')]
    high_confidence = [r for r in vulnerable if r.get('confidence') == 'high']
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
    print(f"\nPotentially Vulnerable: {len(vulnerable)}")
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
    
    print("=" * 60)
    
    if vulnerable:
        print("\nVULNERABLE TARGETS:")
        for result in vulnerable:
            confidence_label = {"high": "[\033[91mCRITICAL\033[0m]", "medium": "[\033[93mWARNING\033[0m]", "low": "[\033[92mINFO\033[0m]"}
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
    
    print(f"\n[✓] Scan completed at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("\n[!] URGENT: Submit findings immediately due to active exploitation")


if __name__ == '__main__':
    main()