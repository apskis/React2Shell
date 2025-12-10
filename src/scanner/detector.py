"""
Vulnerability detection logic for React2Shell scanner
"""

import re
import json
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urljoin

import requests

from .constants import (
    FLIGHT_PROTOCOL_PATTERNS,
    RSC_ENDPOINTS,
    VULNERABLE_REACT_VERSIONS,
    RSC_FRAMEWORK_PATTERNS,
)
from .client import HTTPClient


class VulnerabilityDetector:
    """Detects React2Shell vulnerabilities"""

    def __init__(self, http_client: HTTPClient, verbose: bool = False):
        """
        Initialize vulnerability detector

        Args:
            http_client: HTTP client instance
            verbose: Whether to log verbosely
        """
        self.client = http_client
        self.verbose = verbose

    def log(self, message: str, level: str = "INFO") -> None:
        """Log message if verbose"""
        if self.verbose:
            print(f"[{level}] {message}")

    def check_headers(self, url: str) -> Tuple[Optional[requests.Response], Dict[str, Any]]:
        """
        Check response headers for React/Next.js indicators
        
        Args:
            url: URL to check
            
        Returns:
            Tuple of (response, indicators dict)
        """
        indicators = {
            'nextjs': False,
            'react_server': False,
            'version_hint': None
        }
        
        response = self.client.make_request(url, method='GET')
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
    
    def check_javascript_bundles(self, url: str, response: Any) -> Dict[str, Any]:
        """
        Analyze JavaScript bundles for React versions
        
        Args:
            url: Base URL
            response: HTTP response object
            
        Returns:
            Findings dictionary
        """
        findings = {
            'vulnerable_version': False,
            'react_version': None,
            'server_components': False,
            'react_19_detected': False,
            'rsc_enabled': False,
            'js_bundles_analyzed': 0,
            'js_bundles_found': 0,
            'framework_detected': None,
            'rsc_frameworks': []
        }
        
        try:
            # Find JS file references
            js_pattern = r'(?:src|href)=["\']([^"\']*\.js[^"\']*)["\']'
            js_links = re.findall(js_pattern, response.text)
            findings['js_bundles_found'] = len(js_links)
            
            # Check first 10 JS files
            for js_path in js_links[:10]:
                js_url = urljoin(url, js_path)
                
                js_response = self.client.make_request(js_url)
                if not js_response:
                    continue
                
                findings['js_bundles_analyzed'] += 1
                js_content = js_response.text
                
                # React 19 detection
                if re.search(r'"version"\s*:\s*"19\.[0-2]\.', js_content):
                    findings['react_19_detected'] = True
                    self.log(f"Found React 19.x: {js_url}", "FOUND")
                
                # Check for React Server Components
                if 'react-server-dom' in js_content:
                    findings['server_components'] = True
                    findings['rsc_enabled'] = True
                    self.log(f"Found react-server-dom in {js_url}", "FOUND")
                
                # Detect specific RSC frameworks
                for framework_name, patterns in RSC_FRAMEWORK_PATTERNS.items():
                    for pattern in patterns:
                        if re.search(pattern, js_content, re.IGNORECASE):
                            if framework_name not in findings['rsc_frameworks']:
                                findings['rsc_frameworks'].append(framework_name)
                                findings['framework_detected'] = framework_name
                                self.log(f"Found {framework_name} in {js_url}", "FOUND")
                
                # Check for vulnerable versions
                version_patterns = [
                    r'react-server-dom-webpack["\']?\s*:\s*["\']19\.0\.0["\']',
                    r'react-server-dom-webpack["\']?\s*:\s*["\']19\.1\.[0-1]["\']',
                    r'react-server-dom-webpack["\']?\s*:\s*["\']19\.2\.0["\']',
                    r'react-server-dom-parcel["\']?\s*:\s*["\']19\.0\.0["\']',
                    r'react-server-dom-parcel["\']?\s*:\s*["\']19\.1\.[0-1]["\']',
                    r'react-server-dom-parcel["\']?\s*:\s*["\']19\.2\.0["\']',
                    r'react-server-dom-turbopack["\']?\s*:\s*["\']19\.0\.0["\']',
                    r'react-server-dom-turbopack["\']?\s*:\s*["\']19\.1\.[0-1]["\']',
                    r'react-server-dom-turbopack["\']?\s*:\s*["\']19\.2\.0["\']',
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
    
    def check_rsc_endpoints(self, url: str) -> List[Dict[str, Any]]:
        """
        Check for React Server Component endpoints
        
        Args:
            url: Base URL to check
            
        Returns:
            List of found endpoints
        """
        found_endpoints = []
        
        for endpoint in RSC_ENDPOINTS:
            test_url = urljoin(url, endpoint)
            
            # Try POST with RSC headers
            response = self.client.make_request(
                test_url,
                method='POST',
                headers={
                    'Content-Type': 'text/x-component',
                    'Next-Action': 'test',
                    'RSC': '1'
                }
            )
            
            if response and response.status_code in [200, 400, 405, 500]:
                is_rsc = False
                flight_markers_found = []
                streaming_detected = False
                
                if response.text:
                    # Check Flight protocol patterns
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
                    self.log(f"RSC Flight protocol CONFIRMED: {test_url}", "FOUND")
                elif streaming_detected:
                    self.log(f"RSC streaming detected: {test_url}", "FOUND")
            
            # Also try GET
            response = self.client.make_request(test_url)
            if response and response.status_code in [200, 400, 405]:
                if not any(e['url'] == test_url for e in found_endpoints):
                    found_endpoints.append({
                        'url': test_url,
                        'status': response.status_code,
                        'method': 'GET',
                        'flight_protocol': False
                    })
                    self.log(f"Found RSC endpoint: {test_url}", "FOUND")
        
        return found_endpoints
    
    def detect_server_actions(self, url: str, response: Any) -> Dict[str, Any]:
        """
        Detect Server Actions usage
        
        Args:
            url: URL being scanned
            response: HTTP response object
            
        Returns:
            Server actions detection results
        """
        server_actions = {
            'detected': False,
            'indicators': [],
            'form_actions': [],
        }
        
        try:
            html_content = response.text
            
            # Check for Server Action patterns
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
                server_actions['form_actions'] = form_actions[:5]
            
            if server_actions['detected']:
                self.log(f"Server Actions detected: {', '.join(server_actions['indicators'][:3])}", "FOUND")
        
        except Exception as e:
            self.log(f"Error detecting server actions: {str(e)}", "WARN")
        
        return server_actions
    
    def check_package_json(self, url: str) -> Dict[str, Any]:
        """
        Check for exposed package.json or build artifacts
        
        Args:
            url: Base URL to check
            
        Returns:
            Version information dictionary
        """
        version_info = {
            'found': False,
            'react_version': None,
            'next_version': None,
            'rsc_package_version': None,
            'source': None,
            'vulnerable': False,
        }
        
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
            response = self.client.make_request(test_url)
            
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
                self.log(f"VULNERABLE React version found: {version_info['react_version']}", "FOUND")
        
        return version_info
    
    def calculate_confidence_score(
        self,
        js_findings: Dict[str, Any],
        endpoints: List[Dict[str, Any]],
        header_indicators: Dict[str, Any],
        server_actions: Dict[str, Any],
        package_info: Dict[str, Any],
        probe_result: Dict[str, Any],
        waf_info: Dict[str, Any],
        auth_bypass_results: Optional[Dict[str, Any]] = None,
        **kwargs
    ) -> Dict[str, Any]:
        """
        Calculate numerical confidence score (0-100)
        
        Args:
            js_findings: JavaScript bundle analysis results
            endpoints: RSC endpoint detection results
            header_indicators: Header analysis results
            server_actions: Server actions detection results
            package_info: Package.json analysis results
            probe_result: Active probe results
            waf_info: WAF detection results
            auth_bypass_results: Auth bypass results
            **kwargs: Additional detection results
            
        Returns:
            Score dictionary with score, confidence, and factors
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
        
        # Auth bypass with Flight protocol confirmed (+30) - CRITICAL
        if auth_bypass_results and auth_bypass_results.get('flight_protocol_on_bypass'):
            score += 30
            bypass_count = auth_bypass_results.get('successful_bypass_count', 0)
            factors.append(f"+30: AUTH BYPASS + Flight protocol ({bypass_count} bypasses)")
        
        # Auth bypass found without Flight protocol (+15)
        elif auth_bypass_results and auth_bypass_results.get('successful_bypass_count', 0) > 0:
            bypass_count = auth_bypass_results.get('successful_bypass_count', 0)
            score += 15
            factors.append(f"+15: Auth bypass found ({bypass_count} bypasses, no RSC)")
        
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

