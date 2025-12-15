"""
Refactored ReactScanner class using modular components

Supports three scan modes:
- fast: Static bypasses only (free)
- smart: Static first, AI fallback (recommended)
- thorough: Full AI assistance
"""

import os
import threading
import concurrent.futures
from datetime import datetime
from typing import Optional, List, Dict, Any
from urllib.parse import urlparse

from .client import HTTPClient
from .detector import VulnerabilityDetector
from .waf_detector import WAFDetector
from .payloads import PayloadTester
from .os_fingerprint import OSFingerprinter
from .proxy_manager import ProxyManager
from .auth_bypass import generate_auth_bypass_attempts
from .waf_bypasses import get_waf_bypasses, WAFBypassGenerator
from .ai_advisor import AIAdvisor, ScanMode
from ..utils.cache import ResponseCache
from ..utils.trackers import DeadHostTracker
from ..utils.logger import LogWriter


class ReactScanner:
    """
    Main scanner class for React2Shell vulnerability detection

    Refactored to use modular components for better maintainability.

    Scan Modes:
    - fast: Static bypasses only, no AI (free)
    - smart: Static first, AI fallback when blocked (recommended)
    - thorough: Full AI assistance for all features
    """

    def __init__(
        self,
        timeout: int = 20,
        threads: int = 5,
        verbose: bool = False,
        delay: float = 1.0,
        random_delay: bool = True,
        proxy_manager: Optional[ProxyManager] = None,
        verify_ssl: bool = False,
        ca_cert: Optional[str] = None,
        skip_internal: bool = True,
        enable_cache: bool = True,
        enable_auth_bypass: bool = True,
        enable_payload_test: bool = True,
        enable_waf_bypass: bool = True,
        callback_url: Optional[str] = None,
        safe_mode: bool = False,
        enable_cve_correlation: bool = True,
        researcher: Optional[str] = None,
        log_file: Optional[str] = None,
        mode: str = 'fast',
        notifier: Optional[Any] = None
    ):
        """
        Initialize ReactScanner with modular components

        Args:
            timeout: Request timeout in seconds
            threads: Number of concurrent threads
            verbose: Enable verbose logging
            delay: Base delay between requests
            random_delay: Add random delay variation
            proxy_manager: Proxy manager instance
            verify_ssl: Verify SSL certificates
            ca_cert: Path to custom CA certificate bundle
            skip_internal: Skip internal domains
            enable_cache: Enable response caching
            enable_auth_bypass: Enable auth bypass testing
            enable_payload_test: Enable RCE payload testing
            enable_waf_bypass: Enable WAF bypass attempts
            callback_url: Callback URL for RCE verification
            safe_mode: Safe mode (indicator-only, no exploitation)
            enable_cve_correlation: Enable CVE correlation
            researcher: Bug bounty researcher handle
            log_file: Optional log file path
            mode: Scan mode - 'fast', 'smart', or 'thorough'
                  - fast: Static bypasses only (free)
                  - smart: Static first, AI fallback (recommended)
                  - thorough: Full AI assistance
            notifier: Notifier instance for Discord/Slack alerts (optional)
        """
        self.timeout = timeout
        self.threads = threads
        self.verbose = verbose
        self.delay = delay
        self.random_delay = random_delay
        self.proxy_manager = proxy_manager
        self.verify_ssl = verify_ssl
        self.ca_cert = ca_cert
        self.skip_internal = skip_internal
        self.enable_cache = enable_cache
        self.enable_auth_bypass = enable_auth_bypass
        self.safe_mode = safe_mode
        self.enable_payload_test = enable_payload_test and not safe_mode
        self.enable_waf_bypass = enable_waf_bypass and not safe_mode
        self.enable_cve_correlation = enable_cve_correlation
        self.callback_url = callback_url or os.environ.get('CALLBACK_URL')
        self.researcher = researcher
        self.notifier = notifier

        # Scan mode configuration (fast, smart, thorough)
        self.mode = mode
        self.mode_config = ScanMode.get_config(mode)

        # Initialize AI Advisor (only active in smart/thorough modes)
        self.ai_advisor = None
        if mode in ['smart', 'thorough']:
            self.ai_advisor = AIAdvisor(verbose=verbose)
            if self.ai_advisor.is_available:
                ScanMode.print_mode_info(mode)
            else:
                self.log(f"AI features requested but ANTHROPIC_API_KEY not set. Falling back to --fast mode.", "WARN")
                self.mode = 'fast'
                self.mode_config = ScanMode.get_config('fast')
        
        # Initialize logging
        self.log_writer = LogWriter(log_file) if log_file else None
        if self.log_writer:
            import sys
            sys.stdout = self.log_writer
        
        # Initialize core components
        self.response_cache = ResponseCache() if enable_cache else None
        self.dead_host_tracker = DeadHostTracker()
        
        # Initialize HTTP client
        self.http_client = HTTPClient(
            proxy_manager=proxy_manager,
            timeout=timeout,
            verify_ssl=verify_ssl,
            ca_cert=ca_cert,
            delay=delay,
            random_delay=random_delay,
            response_cache=self.response_cache,
            dead_host_tracker=self.dead_host_tracker,
            skip_internal=skip_internal,
            verbose=verbose
        )
        
        # Initialize detectors
        self.detector = VulnerabilityDetector(
            http_client=self.http_client,
            verbose=verbose
        )
        
        self.waf_detector = WAFDetector()
        
        # Initialize payload tester if enabled
        self.payload_tester = None
        if self.enable_payload_test:
            self.payload_tester = PayloadTester(
                callback_url=self.callback_url,
                timeout=timeout,
                researcher=researcher,
                ai_advisor=self.ai_advisor,
                mode_config=self.mode_config
            )
        
        # Initialize OS fingerprinter
        self.os_fingerprinter = OSFingerprinter()
        
        # Statistics
        self._request_count = 0
        self._request_count_lock = threading.Lock()
        self._auth_bypass_attempts = 0
        self._auth_bypass_successes = 0
        self._auth_bypass_blocks = 0
        self._waf_bypass_blocks = 0
        self._rce_confirmed_targets = []
        # Fingerprint tracking
        self._os_counts = {'linux': 0, 'windows': 0, 'unknown': 0}
        self._os_versions = {}  # os_version -> count (e.g., "Windows Server 2019" -> 2)
        self._react_versions_found = {}  # version -> count
        self._frameworks_detected = {}  # framework -> count
    
    def log(self, message: str, level: str = "INFO"):
        """Log message if verbose"""
        if self.verbose or level in ["FOUND", "ERROR", "WARN"]:
            timestamp = datetime.now().strftime("%H:%M:%S")
            print(f"[{timestamp}] [{level}] {message}")
    
    def normalize_url(self, url: str) -> str:
        """Ensure URL has proper format"""
        # Handle None or empty URLs
        if not url:
            return ""
        url = url.strip()
        if not url:
            return ""
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        return url
    
    def scan_target(self, url: str) -> Dict[str, Any]:
        """
        Perform complete scan on a single target
        
        Args:
            url: Target URL to scan
            
        Returns:
            Scan result dictionary
        """
        url = self.normalize_url(url)
        # Early return if URL is empty after normalization
        if not url:
            return {
                'url': url or 'invalid',
                'timestamp': datetime.now().isoformat(),
                'vulnerable': False,
                'confidence': 'none',
                'confidence_score': 0,
                'error': 'Empty or invalid URL',
                'indicators': {},
                'endpoints': [],
                'findings': {},
                'rce_confirmed': False,
            }
        
        # Determine scan mode for logging
        if self.enable_payload_test and self.payload_tester:
            callback_info = f" (with callback: {self.callback_url})" if self.callback_url else ""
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
            'auth_bypass': {},
            'rce_test': {},
            'rce_confirmed': False,
        }
        
        # Increment request counter
        with self._request_count_lock:
            self._request_count += 1

        # Step 0: Active RCE payload testing (if enabled)
        if self.enable_payload_test and self.payload_tester:
            # Get proxy if available
            proxies = None
            if self.proxy_manager:
                proxies = self.proxy_manager.get_proxy()

            # Determine SSL verification
            verify_ssl = self.ca_cert if self.ca_cert else self.verify_ssl

            # Pre-fingerprint OS and detect WAF to select appropriate payload/bypasses
            os_type = 'linux'  # Default
            waf_type = None  # Detected WAF type for vendor-specific bypasses
            try:
                # Quick header check for OS fingerprinting and WAF detection
                quick_response = self.http_client.make_request(url, method='HEAD')
                if quick_response:
                    # OS fingerprinting
                    os_info = self.os_fingerprinter.fingerprint(url, response=quick_response)
                    os_type = os_info.get('os', 'linux')
                    result['os_info'] = os_info

                    # Quick WAF detection for vendor-specific bypasses
                    quick_waf = self.waf_detector.detect_waf_protection(url, response=quick_response)
                    if quick_waf.get('protected') and quick_waf.get('waf_type'):
                        waf_type = quick_waf.get('waf_type')
                        self.log(f"[WAF] Detected: {waf_type}", "INFO")
            except Exception as e:
                if self.verbose:
                    self.log(f"Error during OS/WAF detection: {type(e).__name__}: {str(e)[:200]}", "DEBUG")

            # Run RCE payload test with detected OS type and WAF type
            rce_result = self.payload_tester.test_rce(
                url,
                proxies=proxies,
                verify_ssl=verify_ssl,
                os_type=os_type,
                enable_waf_bypass=self.enable_waf_bypass,
                waf_type=waf_type,
                log_func=self.log
            )
            result['rce_test'] = rce_result

            # If RCE confirmed, return early with critical status
            if rce_result.get('rce_confirmed'):
                result['rce_confirmed'] = True
                result['vulnerable'] = True
                result['confidence'] = 'critical'
                result['confidence_score'] = 100
                result['assessment_reason'] = f"RCE CONFIRMED via {rce_result.get('payload_used')} at {rce_result.get('successful_endpoint')}"
                self.log(f"[!!!] RCE CONFIRMED: {url}", "FOUND")

                # Track confirmed RCE
                with self._request_count_lock:
                    self._rce_confirmed_targets.append(url)

                # Send notification (Discord/Slack)
                if self.notifier:
                    self.notifier.notify_rce_confirmed(
                        url=url,
                        payload=rce_result.get('payload_used', 'unknown'),
                        endpoint=rce_result.get('successful_endpoint', 'unknown'),
                        os_type=os_type,
                        waf_bypass=rce_result.get('waf_bypass_technique'),
                        ai_generated=rce_result.get('ai_generated', False)
                    )

                return result
        
        # Step 1: Check headers and get initial response
        response, header_indicators = self.detector.check_headers(url)
        if not response:
            result['assessment_reason'] = 'Unable to connect to target'
            return result

        result['indicators'] = header_indicators

        # Step 2: Check JavaScript bundles
        js_findings = self.detector.check_javascript_bundles(url, response)
        result['findings'] = js_findings

        # Step 2b: AI Tech Detection (when regex is uncertain)
        # Only in smart/thorough modes when no clear React/RSC indicators found
        ai_tech_analysis = None
        if (self.mode_config.get('ai_tech_detect') and
            self.ai_advisor and self.ai_advisor.is_available):

            # Check if regex detection is uncertain
            has_react_version = bool(js_findings.get('react_version'))
            has_rsc_framework = bool(js_findings.get('rsc_frameworks'))
            has_rsc_indicators = bool(js_findings.get('rsc_indicators'))

            # In thorough mode, always use AI; in smart mode, only when uncertain
            should_use_ai = (
                self.mode_config.get('ai_all_tech') or  # thorough mode
                (not has_react_version and not has_rsc_framework and not has_rsc_indicators)
            )

            if should_use_ai:
                if self.verbose:
                    self.log(f"[AI] Running tech stack analysis for {url}", "DEBUG")

                # Get response headers and HTML for AI analysis
                response_headers = dict(response.headers) if hasattr(response, 'headers') else {}
                html_snippet = response.text[:2000] if hasattr(response, 'text') else ""

                ai_tech_analysis = self.ai_advisor.analyze_tech_stack(
                    target_url=url,
                    response_headers=response_headers,
                    html_snippet=html_snippet,
                    js_snippet=js_findings.get('js_snippet', '')
                )

                if ai_tech_analysis:
                    result['ai_tech_analysis'] = ai_tech_analysis

                    # Merge AI findings into js_findings if more confident
                    if ai_tech_analysis.get('confidence') in ['high', 'medium']:
                        if ai_tech_analysis.get('react_version') and not has_react_version:
                            js_findings['react_version'] = ai_tech_analysis['react_version']
                            js_findings['react_version_source'] = 'ai'

                        if ai_tech_analysis.get('framework') and not has_rsc_framework:
                            js_findings['rsc_frameworks'] = [ai_tech_analysis['framework']]
                            js_findings['framework_source'] = 'ai'

                        if ai_tech_analysis.get('rsc_indicators'):
                            existing = set(js_findings.get('rsc_indicators', []))
                            existing.update(ai_tech_analysis['rsc_indicators'])
                            js_findings['rsc_indicators'] = list(existing)

                        if ai_tech_analysis.get('vulnerable_indicators'):
                            js_findings['ai_vulnerable_indicators'] = ai_tech_analysis['vulnerable_indicators']

                    if self.verbose:
                        self.log(f"[AI] Tech analysis: {ai_tech_analysis.get('framework', 'unknown')} "
                                f"(confidence: {ai_tech_analysis.get('confidence', 'unknown')})", "DEBUG")

        # Step 3: Check RSC endpoints
        endpoints = self.detector.check_rsc_endpoints(url)

        # Step 3b: Auth bypass testing if enabled
        if self.enable_auth_bypass:
            auth_bypass_result = self._test_auth_bypasses(url, endpoints)
            result['auth_bypass'] = auth_bypass_result
        else:
            result['auth_bypass'] = {'tested': False, 'reason': 'disabled'}
        
        result['endpoints'] = endpoints
        
        # Step 4: Detect Server Actions
        server_actions = self.detector.detect_server_actions(url, response)
        result['server_actions'] = server_actions
        
        # Step 5: Check package.json
        package_info = self.detector.check_package_json(url)
        result['package_info'] = package_info
        
        # Step 6: Detect WAF protection
        waf_info = self.waf_detector.detect_waf_protection(
            url,
            response=response,
            make_request_func=self.http_client.make_request
        )
        result['waf_protection'] = waf_info
        
        # Step 7: Detect cloud provider
        cloud_info = self.waf_detector.detect_cloud_provider(
            url,
            response=response,
            make_request_func=self.http_client.make_request
        )
        result['cloud_provider'] = cloud_info
        
        # Step 8: OS fingerprinting
        os_info = self.os_fingerprinter.fingerprint(url, response=response)
        result['os_info'] = os_info

        # Track OS and version stats
        with self._request_count_lock:
            os_type = os_info.get('os', 'unknown')
            if os_type in self._os_counts:
                self._os_counts[os_type] += 1
            else:
                self._os_counts['unknown'] += 1

            # Track OS version if detected
            os_version = os_info.get('version')
            if os_version:
                self._os_versions[os_version] = self._os_versions.get(os_version, 0) + 1

            # Track React versions found
            if js_findings.get('react_version'):
                version = js_findings['react_version']
                self._react_versions_found[version] = self._react_versions_found.get(version, 0) + 1

            # Track frameworks detected
            for framework in js_findings.get('rsc_frameworks', []):
                self._frameworks_detected[framework] = self._frameworks_detected.get(framework, 0) + 1

        # Step 9: Calculate confidence score
        probe_result = {}  # Placeholder - would need active probe implementation
        score_result = self.detector.calculate_confidence_score(
            js_findings=js_findings,
            endpoints=endpoints,
            header_indicators=header_indicators,
            server_actions=server_actions,
            package_info=package_info,
            probe_result=probe_result,
            waf_info=waf_info,
            auth_bypass_results=result.get('auth_bypass')
        )
        
        result['confidence_score'] = score_result['score']
        result['confidence'] = score_result['confidence']
        result['score_factors'] = score_result['factors']
        
        # Determine vulnerability status
        if score_result['score'] >= 65:
            result['vulnerable'] = True
            result['confidence'] = 'high'
            result['assessment_reason'] = f"VULNERABLE (Score: {score_result['score']}/100): {'; '.join(score_result['factors'][:3])}"
            self.log(f"[CRITICAL] VULNERABLE (HIGH - Score: {score_result['score']}): {url}", "FOUND")
        elif score_result['score'] >= 35:
            result['vulnerable'] = True
            result['confidence'] = 'medium'
            result['assessment_reason'] = f"LIKELY VULNERABLE (Score: {score_result['score']}/100): {'; '.join(score_result['factors'][:3])}"
            self.log(f"[WARNING] VULNERABLE (MEDIUM - Score: {score_result['score']}): {url}", "FOUND")
        elif score_result['score'] >= 15:
            result['vulnerable'] = True
            result['confidence'] = 'low'
            result['assessment_reason'] = f"POSSIBLY VULNERABLE (Score: {score_result['score']}/100): {'; '.join(score_result['factors'][:3])}"
            self.log(f"[INFO] POSSIBLE (LOW - Score: {score_result['score']}): {url}", "FOUND")
        else:
            result['vulnerable'] = False
            result['assessment_reason'] = f"NOT VULNERABLE (Score: {score_result['score']}/100): Insufficient evidence"
            self.log(f"NOT VULNERABLE (Score: {score_result['score']}): {url}", "INFO")
        
        return result

    def _test_auth_bypasses(self, url: str, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Test authentication bypass techniques on discovered endpoints.
        Uses static bypasses first, then AI fallback if in smart/thorough mode.

        Args:
            url: Base URL
            endpoints: List of discovered RSC endpoints

        Returns:
            Dictionary with auth bypass test results
        """
        from urllib.parse import urlparse

        result = {
            'tested': True,
            'total_attempts': 0,
            'successful_bypasses': [],
            'blocked_attempts': 0,
            'endpoints_tested': [],
            'ai_attempts': 0,
            'ai_successes': 0
        }

        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        # Test auth bypasses for each discovered endpoint
        for endpoint_info in endpoints[:3]:  # Limit to first 3 endpoints to avoid excessive requests
            endpoint = endpoint_info.get('endpoint', '')
            if not endpoint:
                continue

            result['endpoints_tested'].append(endpoint)

            # Generate auth bypass attempts
            bypass_attempts = generate_auth_bypass_attempts(base_url, endpoint)

            # Track failed attempts for AI
            failed_static_attempts = []
            last_blocked_response = None
            static_success = False

            # STEP 1: Try ALL static bypasses first
            for desc, method, test_url, headers in bypass_attempts[:10]:
                result['total_attempts'] += 1
                with self._request_count_lock:
                    self._auth_bypass_attempts += 1

                # Use smart user-agent if AI advisor available
                if self.ai_advisor and self.ai_advisor.is_available:
                    smart_ua = self.ai_advisor.get_smart_user_agent(url)
                    if headers is None:
                        headers = {}
                    headers['User-Agent'] = smart_ua

                try:
                    # Add human-like delay if AI mode
                    if self.ai_advisor and self.ai_advisor.is_available:
                        self.ai_advisor.human_delay()

                    # Make the bypass request
                    response = self.http_client.make_request(
                        test_url,
                        method=method if method in ['GET', 'HEAD'] else 'POST',
                        use_cache=False
                    )

                    if response:
                        # Check if bypass was successful (got through to endpoint)
                        if response.status_code in [200, 201, 202]:
                            # Check for RSC/React indicators in response
                            content_type = response.headers.get('Content-Type', '')
                            if ('application/x-next-rsc' in content_type or
                                'text/x-component' in content_type or
                                response.text and ('$' in response.text[:100] or 'React' in response.text[:500])):
                                result['successful_bypasses'].append({
                                    'technique': desc,
                                    'url': test_url,
                                    'status_code': response.status_code,
                                    'source': 'static'
                                })
                                with self._request_count_lock:
                                    self._auth_bypass_successes += 1
                                self.log(f"[AUTH BYPASS] Success: {desc} on {endpoint}", "FOUND")
                                static_success = True
                                break  # Found working bypass, stop trying
                        elif response.status_code in [401, 403]:
                            result['blocked_attempts'] += 1
                            with self._request_count_lock:
                                self._auth_bypass_blocks += 1
                            failed_static_attempts.append(desc)
                            last_blocked_response = response
                            # Mark user-agent as failed
                            if self.ai_advisor and headers and 'User-Agent' in headers:
                                self.ai_advisor.mark_user_agent_failed(url, headers['User-Agent'])

                except Exception as e:
                    if self.verbose:
                        self.log(f"Auth bypass error ({desc}): {type(e).__name__}", "DEBUG")
                    failed_static_attempts.append(desc)

            # STEP 2: AI fallback (only if static failed and in smart/thorough mode)
            if not static_success and self.mode_config.get('ai_bypass') and self.ai_advisor and self.ai_advisor.is_available:
                if last_blocked_response and len(failed_static_attempts) >= 3:
                    self.log(f"[AI] Static auth bypasses failed, trying AI suggestions for {endpoint}", "INFO")

                    # Try up to 3 AI suggestions
                    for ai_attempt in range(3):
                        result['ai_attempts'] += 1

                        suggestion = self.ai_advisor.suggest_bypass(
                            block_type='auth',
                            target_url=f"{base_url}{endpoint}",
                            response_code=last_blocked_response.status_code,
                            response_body=last_blocked_response.text[:500] if last_blocked_response.text else '',
                            response_headers=dict(last_blocked_response.headers),
                            failed_attempts=failed_static_attempts,
                            waf_type=None
                        )

                        if not suggestion:
                            break

                        # Build request from AI suggestion
                        ai_headers = suggestion.get('headers', {})
                        ai_ua = suggestion.get('user_agent') or self.ai_advisor.get_smart_user_agent(url)
                        ai_headers['User-Agent'] = ai_ua

                        # Apply path modification if suggested
                        ai_url = f"{base_url}{endpoint}"
                        if suggestion.get('path_modification'):
                            ai_url = f"{base_url}{suggestion['path_modification']}{endpoint}"

                        try:
                            self.ai_advisor.human_delay(after_block=True)

                            response = self.http_client.make_request(
                                ai_url,
                                method='POST',
                                use_cache=False
                            )

                            if response and response.status_code in [200, 201, 202]:
                                content_type = response.headers.get('Content-Type', '')
                                if ('application/x-next-rsc' in content_type or
                                    'text/x-component' in content_type or
                                    response.text and ('$' in response.text[:100] or 'React' in response.text[:500])):
                                    result['successful_bypasses'].append({
                                        'technique': f"AI: {suggestion.get('technique', 'unknown')}",
                                        'url': ai_url,
                                        'status_code': response.status_code,
                                        'source': 'ai',
                                        'reason': suggestion.get('reason', '')
                                    })
                                    result['ai_successes'] += 1
                                    self.ai_advisor.log_success()
                                    self.log(f"[AI AUTH BYPASS] Success: {suggestion.get('technique')} on {endpoint}", "FOUND")
                                    break
                            else:
                                failed_static_attempts.append(f"AI: {suggestion.get('technique', 'unknown')}")
                                if response:
                                    last_blocked_response = response

                        except Exception as e:
                            if self.verbose:
                                self.log(f"AI auth bypass error: {type(e).__name__}", "DEBUG")
                            failed_static_attempts.append(f"AI: {suggestion.get('technique', 'unknown')}")

        return result

    def scan_from_file(self, filename: str, max_targets: int = 100000) -> List[Dict[str, Any]]:
        """
        Scan multiple targets from file with size limit

        Args:
            filename: Path to file containing URLs (one per line)
            max_targets: Maximum number of targets to read (default: 100000)

        Returns:
            List of scan results
        """
        targets = []
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                for i, line in enumerate(f):
                    if i >= max_targets:
                        self.log(f"Reached max targets limit ({max_targets}), stopping file read", "WARN")
                        break
                    line = line.strip()
                    if line:
                        targets.append(line)
        except Exception as e:
            self.log(f"Error reading file {filename}: {str(e)}", "ERROR")
            return []

        if not targets:
            self.log(f"No valid targets found in {filename}", "WARN")
            return []
        
        results = []

        # Per-target timeout (2 minutes default, accounts for multiple requests per target)
        per_target_timeout = self.timeout * 6  # 6x single request timeout

        # Use threading for parallel scanning
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_url = {executor.submit(self.scan_target, url): url for url in targets}

            for future in concurrent.futures.as_completed(future_to_url):
                url = future_to_url[future]
                try:
                    # Apply per-target timeout when getting result
                    result = future.result(timeout=per_target_timeout)
                    results.append(result)
                except concurrent.futures.TimeoutError:
                    self.log(f"Timeout scanning {url} (exceeded {per_target_timeout}s)", "WARN")
                    results.append({
                        'url': url,
                        'error': f'Scan timeout after {per_target_timeout}s',
                        'vulnerable': False,
                        'confidence': 'none',
                        'confidence_score': 0
                    })
                except Exception as e:
                    self.log(f"Exception scanning {url}: {str(e)}", "ERROR")
                    results.append({
                        'url': url,
                        'error': f"{type(e).__name__}: {str(e)[:200]}",
                        'vulnerable': False
                    })

        return results
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Get scanner statistics

        Returns:
            Dictionary with statistics
        """
        http_stats = self.http_client.get_stats()
        tracker_stats = self.dead_host_tracker.get_stats()

        stats = {
            'requests': self._request_count,
            'cache_hits': http_stats.get('cache_hits', 0),
            'skipped_dead': http_stats.get('skipped_dead', 0),
            'skipped_internal': http_stats.get('skipped_internal', 0),
            'proxy_blocked': http_stats.get('proxy_blocked', 0),
            'auth_bypass_attempts': self._auth_bypass_attempts,
            'auth_bypass_successes': self._auth_bypass_successes,
            'auth_bypass_blocks': self._auth_bypass_blocks,
            'waf_bypass_blocks': self._waf_bypass_blocks,
            'rce_confirmed': len(self._rce_confirmed_targets),
            'dead_hosts': tracker_stats.get('dead_hosts', 0),
            'internal_hosts': tracker_stats.get('internal_hosts', 0),
            # Fingerprint stats
            'os_counts': dict(self._os_counts),
            'os_versions': dict(self._os_versions),
            'react_versions': dict(self._react_versions_found),
            'frameworks_detected': dict(self._frameworks_detected),
            # Scan mode
            'scan_mode': self.mode,
        }

        # Add AI stats if available
        if self.ai_advisor and self.ai_advisor.is_available:
            ai_stats = self.ai_advisor.get_stats()
            stats['ai_stats'] = ai_stats

        return stats
    
    def close(self):
        """Clean up resources"""
        if self.log_writer:
            self.log_writer.close()

